#!/usr/bin/env python3
"""Prepare an immutable, signed Lite release directory. Never upload it or copy the private key."""

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from build import BASE, TARGETS, require_current


def publish(runtime, target, sequence, key, dest, parts, expires):
    if target not in TARGETS or not 1 <= sequence <= 2147483647:
        raise ValueError("invalid target or release sequence")
    if not parts or set(parts) - {"agent", "core"}:
        raise ValueError("choose agent, core or both")
    key = key.resolve(strict=True)
    if dest.resolve() in key.parents or key.stat().st_mode & 0o077:
        raise ValueError("keep the signing key private (0600) and outside the publication directory")
    public = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout"])
    details = subprocess.check_output(["openssl", "pkey", "-pubin", "-text", "-noout"], input=public)
    if b"prime256v1" not in details:
        raise ValueError("use an ECDSA P-256 signing key")
    parent = dest / target
    parent.mkdir(parents=True, exist_ok=True)
    final = parent / str(sequence)
    if final.exists():
        raise ValueError("sequence already published, use a higher release number")
    manifest = {"format": "sb-easy-lite-v1", "target": target, "sequence": sequence, "expires": expires}
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        path = Path(tmp)
        for part in parts:
            name = "sb-easy-lite" if part == "agent" else "sing-box"
            src = runtime / name
            length = src.stat().st_size
            if not 1 <= length <= (6 if part == "agent" else 48) * 1024 * 1024:
                raise ValueError("artifact exceeds device limit")
            dst = path / name
            shutil.copyfile(src, dst)
            manifest[part] = {"size": length, "sha256": hashlib.sha256(dst.read_bytes()).hexdigest()}
        body = path / "manifest.json"
        body.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n")
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key, "-out", path / "manifest.sig", body], check=True
        )
        for item in path.iterdir():
            item.chmod(0o644)
        path.chmod(0o755)
        path.rename(final)
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("sequence", type=int)
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--component", choices=("agent", "core", "both"), default="both")
    parser.add_argument("--days", type=int, default=14)
    args = parser.parse_args()
    if not 1 <= args.days <= 365:
        parser.error("validity must be 1 to 365 days")
    parts = ["agent", "core"] if args.component == "both" else [args.component]
    runtime = BASE / args.target / "runtime"
    for part in parts:
        require_current(runtime, part, args.target)
        artifact = runtime / ("sb-easy-lite" if part == "agent" else "sing-box")
        head = artifact.read_bytes()[:64]
        machine = {"arm": 40, "arm64": 183, "amd64": 62}[args.target.split("-")[1]]
        if head[:4] != b"\x7fELF" or int.from_bytes(head[18:20], "little") != machine:
            parser.error(f"{artifact.name} does not match target")
    print(
        publish(
            runtime,
            args.target,
            args.sequence,
            args.key,
            args.output,
            parts,
            int(time.time()) + args.days * 86400,
        )
    )


if __name__ == "__main__":
    main()
