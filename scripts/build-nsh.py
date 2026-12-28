#!/usr/bin/env python3
"""Build the shared client UI with Native Shell v0.11.0. No publisher or device access."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "nsh-ui"
VERSION = "0.11.0"
CACHE = Path(os.environ.get("NSH_CACHE_DIR", ROOT / "build" / "nsh" / VERSION)).resolve()
DIGESTS = {
    "nsh-macos-arm64.tar.gz": "0a226c02f5fed9f2259394f8aabd0ffb5bbdbdf226711ea4be429639ca91761c",
    "nsh-macos-x86_64.tar.gz": "dea350654299c81bfbaf2bfbad4a9bbc870e565da49b327f8e489cd38c0370b2",
    "nsh-windows-arm64.zip": "425ea7ea32e07f5eeb23071ad9d3536fe89c641dca3e382cf2bea0f8783706ed",
    "nsh-windows-x86_64.zip": "3872f4cb9644823488c3324f5f98fb683cda577813d0f3163d3d110a228822f6",
    "nsh-linux-x86_64.tar.gz": "518c8536ce9c4bbcf47b5827af70404027a2bb7d287c05f1537d0dbbdd4dc287",
    "nsh-linux-arm64.tar.gz": "c2b75bdb91ee7eb65af74b26f2a74f7e446e73c6675ef7db9666caea1b7040de",
    "nsh-web.tar.gz": "f40b0face8d8f6cbe5e2f0a1a9aa76c3906d915b2d586dafd8b25ce10572b10d",
    "nsh-embed-android.zip": "b241c14a66efad45cc1ae0eab13db18245f201ba8e853934e26f4dd0cce7820b",
    "nsh-embed-ios.zip": "3f0803d82c8cc8b9d795c52a884b7a3de4a7d8b7dfe9e7292c8c60e2edc9ecf2",
}


def release(name):
    path = CACHE / name
    if not path.exists():
        url = f"https://github.com/longbridge/nsh/releases/download/v{VERSION}/{name}"
        print(f"Downloading {name}", flush=True)
        with tempfile.TemporaryDirectory(dir=CACHE) as stage:
            download = Path(stage) / name
            with urllib.request.urlopen(url, timeout=120) as source, download.open("wb") as dest:
                shutil.copyfileobj(source, dest)
            download.replace(path)
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != DIGESTS[name]:
        raise SystemExit(f"SHA-256 mismatch for {path}. Remove the bad download and retry.")
    return path


def compiler(targets):
    exe = os.environ.get("NSH") or shutil.which("nsh")
    if not exe:
        machine = platform.machine().lower()
        arch = {"aarch64": "arm64", "amd64": "x86_64"}.get(machine, machine)
        system = {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}.get(platform.system())
        if not system or arch not in ("arm64", "x86_64"):
            raise SystemExit(f"Install nsh {VERSION} and set NSH to its executable.")
        ext = "zip" if system == "windows" else "tar.gz"
        exe = CACHE / ("nsh/bin/nsh.exe" if system == "windows" else "nsh/bin/nsh")
        if not exe.is_file():
            package = release(f"nsh-{system}-{arch}.{ext}")
            if system == "windows":
                with zipfile.ZipFile(package) as archive:
                    archive.extractall(CACHE)
            else:
                with tarfile.open(package) as archive:
                    archive.extractall(CACHE, filter="data")
        if "web" in targets and not (CACHE / "nsh/components/web.json").exists():
            with tarfile.open(release("nsh-web.tar.gz")) as archive:
                archive.extractall(CACHE, filter="data")
    if subprocess.check_output([exe, "--version"], text=True).split()[1] != VERSION:
        raise SystemExit(f"Set NSH to the nsh {VERSION} executable to match the SDK.")
    return exe


def font_notices(dest):
    for notice in ("OFL.txt", "RESERVED-FONT-NAMES.txt"):
        shutil.copy2(APP / "fonts" / notice, dest / notice)


def web(exe, out):
    # The release linker strips unused runtime modules. Keep its content hashes
    # and metadata, but let the host pass rows before the app's first render.
    subprocess.run([exe, "package", APP, "--target", "web", "--out", out], check=True)
    site = out / "SBEasyDirectory"
    index = (site / "index.html").read_text(encoding="utf-8")
    metadata = re.search(r'<script type="application/json" id="nsh-app">.*?</script>', index, re.S)
    if not metadata:
        raise SystemExit("Missing NSH package metadata")
    embedded = out / "embedded"
    shutil.copytree(APP / "web", embedded)
    shutil.copy2(APP / "LICENSE-APACHE.txt", embedded / "LICENSE")
    font_notices(embedded)
    for pattern in ("assets", "app.*.js", "nsh.*.js", "nsh.*.wasm", "browser.*", "facades"):
        for path in site.glob(pattern):
            if path.is_dir():
                shutil.copytree(path, embedded / path.name, ignore=shutil.ignore_patterns("*.br", "*.gz"))
            else:
                shutil.copy2(path, embedded)
    # Desktop loopback servers and simple static hosts need no special content
    # negotiation. Older WebViews can still request the original module.
    for wasm in site.glob("nsh.*.wasm.gz"):
        shutil.copyfile(wasm, embedded / (wasm.stem + ".bin"))
    (embedded / "frame.html").write_text(
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>sb-easy</title>'
        '<div id="app"></div>' + metadata[0] + '<script type="module" src="./frame.js"></script>',
        encoding="utf-8",
    )
    for relative in ("frontend/public/nsh", "agent-ui/public/nsh", "windows/ui/public/nsh",
                     "apple/Vendor/nsh/web", "linux/.nsh/web"):
        dest = ROOT / relative
        if dest.is_dir():
            if not (dest / "host.js").exists():
                raise SystemExit(f"Unexpected files in {dest}")
            shutil.rmtree(dest)
        shutil.copytree(embedded, dest)


def mobile(exe, target, out):
    base = ROOT / ("android/.nsh" if target == "android" else "apple/Vendor/nsh")
    base.mkdir(parents=True, exist_ok=True)
    sdk = "nsh.aar" if target == "android" else "NativeShell.xcframework"
    prefix = f"nsh-embed-{target}/"
    archive = release(f"nsh-embed-{target}.zip")
    if target == "ios":
        # Preserve symlinks in the Apple framework, including the Catalyst slice.
        subprocess.run(["unzip", "-q", archive, prefix + sdk + "/*", "-d", out], check=True)
        if (base / sdk).is_dir():
            shutil.rmtree(base / sdk)
        shutil.move(out / prefix / sdk, base / sdk)
    else:
        with zipfile.ZipFile(archive) as files, files.open(prefix + sdk) as src:
            with (base / sdk).open("wb") as dest:
                shutil.copyfileobj(src, dest)
    bundle = out / "bundle"
    subprocess.run([exe, "build", APP, "--release", "--out", bundle], check=True)
    assets = base / "assets/nsh"
    shutil.copytree(bundle, assets, dirs_exist_ok=True, ignore=shutil.ignore_patterns("*.map"))
    shutil.copy2(APP / "LICENSE-APACHE.txt", assets)
    font_notices(assets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets", nargs="+", choices=("web", "android", "ios", "test"))
    args = parser.parse_args()
    CACHE.mkdir(parents=True, exist_ok=True)
    exe = compiler(args.targets)
    subprocess.run([exe, "check", APP], check=True)
    for target in args.targets:
        with tempfile.TemporaryDirectory(dir=CACHE) as directory:
            if target == "web":
                web(exe, Path(directory))
            elif target == "test":
                subprocess.run([exe, "test", APP], check=True)
            else:
                mobile(exe, target, Path(directory))


if __name__ == "__main__":
    main()
