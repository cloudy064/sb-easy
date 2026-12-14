#!/usr/bin/env python3
"""Rebuild trusted release sources with no network and compare against the shipped files."""

import argparse
import hashlib
import os
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

from archive import extract, verify_hashes
from package import DEFAULT_OUTPUT, FULL_TARGETS, PRODUCT


def verify(folder, targets):
    verify_hashes(folder)
    with tempfile.TemporaryDirectory() as scratch:
        stage = Path(scratch)
        extract(folder / (PRODUCT + "-source.tar.gz"), stage)
        src = stage / PRODUCT
        env = dict(
            os.environ,
            GOPATH=str(stage / "go"),
            GOCACHE=str(stage / "gocache"),
            GOMODCACHE=str(stage / "go/pkg/mod"),
            GOFLAGS="-modcacherw",
            GOENV="off",
            GOPROXY="off",
            JOBS=os.environ.get("JOBS", "4"),
        )
        for target in targets:
            print("Building offline", target, flush=True)
            subprocess.run(
                ["unshare", "-Urn", sys.executable, "lite/build.py", target],
                cwd=src,
                env=env,
                check=True,
            )
            runtime = src / "build/lite" / target / "runtime"
            for name in ("sing-box", "sb-easy-lite", "network.sh", "cacert.pem"):
                if target.startswith("android-"):
                    with zipfile.ZipFile(folder / (PRODUCT + "-" + target + ".zip")) as package:
                        expected = package.read("bin/" + name)
                else:
                    with tarfile.open(folder / (PRODUCT + "-" + target + ".tar.gz")) as package:
                        expected = package.extractfile("sb-easy-lite/bin/" + name).read()
                if expected != (runtime / name).read_bytes():
                    raise ValueError(f"Offline build differs from the archive for {target}/{name}")
                print("PASS", target, name, hashlib.sha256(expected).hexdigest(), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--target", action="append", choices=FULL_TARGETS)
    args = parser.parse_args()
    verify(args.output.resolve(), args.target or FULL_TARGETS)
