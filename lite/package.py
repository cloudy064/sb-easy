#!/usr/bin/env python3
"""Build deterministic local release archives from a reviewed Lite build."""

import argparse
import gzip
import hashlib
import io
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from build import BASE, HERE, ROOT, VERSION, core_tar, require_current

PRODUCT = "sb-easy-lite-" + VERSION
DEFAULT_OUTPUT = ROOT / "dist" / PRODUCT
ANDROID = {"android-arm64": "arm64", "android-arm": "arm", "android-amd64": "x64"}
RUNTIME = [
    "sb-easy-lite",
    "sing-box",
    "network.sh",
    "cacert.pem",
    "LICENSE.curl",
    "LICENSE.mbedtls",
    "LICENSE.sing-box",
    "engine-modules.txt",
]
EXECUTABLES = {"sb-easy-lite", "sing-box", "network.sh", "sb-easy-c-server", "device.py", "release.py"}
MAGISK = ["module.prop", "skip_mount", "service.sh", "ctl.sh", "uninstall.sh", "customize.sh"]
FULL_TARGETS = ["android-arm64", "android-arm", "linux-amd64"]
KIT = PRODUCT + "-f50-pc"


def digest(path):
    with path.open("rb") as source:
        sha = hashlib.sha256()
        while block := source.read(1024 * 1024):
            sha.update(block)
        return sha.hexdigest()


def data(value):
    if isinstance(value, Path):
        if value.is_symlink() or not value.is_file():
            raise ValueError("expected regular package input " + str(value))
        return value.read_bytes()
    return value


def mode(name, value):
    path = Path(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        raise ValueError(name)
    if (
        path.name in EXECUTABLES
        or path.suffix == ".sh"
        or (isinstance(value, Path) and value.stat().st_mode & 0o111)
    ):
        return 0o755
    return 0o644


def zip_archive(archive, entries):
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as package:
        for name, item in sorted(entries.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o100000 | mode(name, item)) << 16
            compression = zipfile.ZIP_STORED if name.endswith(".zip") else zipfile.ZIP_DEFLATED
            package.writestr(info, data(item), compress_type=compression, compresslevel=9)


def tar_archive(archive, prefix, entries):
    with (
        archive.open("wb") as dest,
        gzip.GzipFile(filename="", fileobj=dest, mode="wb", mtime=0, compresslevel=6) as gz,
        tarfile.open(fileobj=gz, mode="w|") as package,
    ):
        for name, item in sorted(entries.items()):
            raw = data(item)
            info = tarfile.TarInfo(prefix + "/" + name)
            info.mode = mode(name, item)
            info.size = len(raw)
            package.addfile(info, io.BytesIO(raw))


def tree(folder, extensions, base=ROOT):
    return {
        str(p.relative_to(base)): p
        for p in sorted((base / folder).rglob("*"))
        if p.is_file()
        and p.suffix in extensions
        and not any(part.startswith(".") for part in p.relative_to(base).parts)
    }


def modules(target):
    path = BASE / target / "runtime/engine-modules.txt"
    return sorted(
        {tuple(line.split()) for line in path.read_text().splitlines() if len(line.split()) == 2}
    )


def gomodcache():
    return Path(subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip())


def modname(text):
    return "".join("!" + c.lower() if c.isupper() else c for c in text)


def notices(target):
    text = []
    cache = gomodcache()
    for name, version in modules(target):
        folder = cache / (modname(name) + "@" + modname(version))
        files = [
            p
            for p in sorted(folder.iterdir())
            if p.is_file() and p.name.lower().startswith(("license", "licence", "copying", "notice"))
        ]
        if not files:
            raise ValueError("no license found for " + name)
        for file in files:
            text.append(f"\n===== {name} {version} / {file.name} =====\n\n")
            text.append(file.read_text(encoding="utf8", errors="replace"))
    return "".join(text).encode()


def runtime_files(target):
    runtime = BASE / target / "runtime"
    for part in ("agent", "engine"):
        require_current(runtime, part, target)
    machine = {"arm": 40, "arm64": 183, "amd64": 62}[target.split("-")[1]]
    for binary in ("sb-easy-lite", "sing-box"):
        with (runtime / binary).open("rb") as file:
            header = file.read(64)
        if header[:4] != b"\x7fELF" or int.from_bytes(header[18:20], "little") != machine:
            raise ValueError("unexpected executable target: " + target)
    files = {"bin/" + name: runtime / name for name in RUNTIME}
    if (runtime / "network.sh").read_bytes() != (HERE / "network.sh").read_bytes():
        raise ValueError("stale network policy")
    files["bin/engine-licenses.txt"] = notices(target)
    files["bin/THIRD_PARTY_NOTICES.md"] = ROOT / "c/THIRD_PARTY_NOTICES.md"
    for name in ["GPL-3.0.txt", "MPL-2.0.txt"]:
        files["bin/" + name] = HERE / "licenses" / name
    files["bin/NOTICE"] = HERE / "NOTICE"
    total = sum(len(data(value)) for value in files.values())
    if (runtime / "sb-easy-lite").stat().st_size > 2 * 1024**2 or total > 30 * 1024**2:
        raise ValueError("Lite size budget exceeded")
    return files


def android(output, target):
    arch = ANDROID[target]
    contents = runtime_files(target)
    major, minor, patch = map(int, VERSION.split("."))
    code = str(major * 1000000 + minor * 1000 + patch)
    for name in MAGISK:
        raw = (HERE / "magisk" / name).read_text()
        contents[name] = (
            raw.replace("@ARCH@", arch).replace("@VERSION@", VERSION).replace("@CODE@", code).encode()
        )
    archive = output / (PRODUCT + "-" + target + ".zip")
    zip_archive(archive, contents)
    return archive


def linux(output, target):
    files = runtime_files(target)
    files["sb-easy-lite.service"] = HERE / "linux/sb-easy-lite.service"
    files["README.md"] = ROOT / "docs/lite.md"
    tar_archive(output / (PRODUCT + "-" + target + ".tar.gz"), "sb-easy-lite", files)


def center(output, server):
    if not server.is_file() or not (ROOT / "frontend/dist/index.html").is_file():
        raise ValueError("build the center and web panel first")
    files = {
        "sb-easy-c-server": server,
        "README.md": ROOT / "docs/lite.md",
        "THIRD_PARTY_NOTICES.md": ROOT / "c/THIRD_PARTY_NOTICES.md",
    }
    files.update(tree("migrations", {".sql"}))
    assets = tree(
        "frontend/dist", {".js", ".css", ".html", ".svg", ".png", ".ico", ".woff", ".woff2", ".webp"}
    )
    if not any(b"lite-controls" in p.read_bytes() for p in assets.values() if p.suffix == ".js"):
        raise ValueError("panel does not contain Lite controls")
    if b"view=lite" not in server.read_bytes() and b"Invalid Lite label" not in server.read_bytes():
        raise ValueError("center lacks Lite telemetry")
    files.update(assets)
    tar_archive(output / (PRODUCT + "-center-linux-amd64.tar.gz"), "sb-easy-center", files)


def source(output, targets):
    # Deliberately enumerate source inputs. Never archive data/, .env, state,
    # build outputs, local key material or Git metadata.
    files = {
        str(path.relative_to(ROOT)): path
        for path in [
            ROOT / "config/runtime-versions.json",
            ROOT / "config/client-releases.json",
            ROOT / "scripts/runtime-manifest.py",
            ROOT / "scripts/test-config-sync-ui.cjs",
            ROOT / "c/CMakeLists.txt",
            ROOT / "c/THIRD_PARTY_NOTICES.md",
            ROOT / "docs/lite.md",
            ROOT / "frontend/package-lock.json",
            ROOT / "frontend/package.json",
            ROOT / "frontend/tsconfig.json",
            ROOT / "frontend/vite.config.ts",
            ROOT / "frontend/env.d.ts",
            ROOT / "frontend/index.html",
            HERE / "NOTICE",
            HERE / "VERSION",
            HERE / "magisk/skip_mount",
        ]
    }
    files.update(
        tree("lite", {".cjs", ".py", ".sh", ".go", ".patch", ".prop", ".service", ".txt", ".md"})
    )
    for subtree in ("include", "lite", "src", "tests"):
        files.update(tree("c/" + subtree, {".c", ".h", ".inc", ".py"}))
    for subtree in ("public", "src", "tests"):
        files.update(
            tree(
                "frontend/" + subtree,
                {
                    ".vue",
                    ".js",
                    ".ts",
                    ".css",
                    ".svg",
                    ".png",
                    ".ico",
                    ".woff2",
                    ".webp",
                    ".cjs",
                    ".mjs",
                },
            )
        )
    files.update(tree("migrations", {".sql"}))
    files["README.md"] = ROOT / "docs/lite.md"
    if (ROOT / "docs/lite-validation.md").is_file():
        files["docs/lite-validation.md"] = ROOT / "docs/lite-validation.md"
        files["VALIDATION.md"] = ROOT / "docs/lite-validation.md"
    files["third_party/sing-box.tar"] = core_tar()
    for name in ("curl-8.24.0.tar.xz", "mbedtls-3.6.8.tar.bz2", "cacert.pem"):
        files["build/lite/downloads/" + name] = BASE / "downloads" / name
    cache = gomodcache() / "cache/download"
    for mod, version in sorted({pair for target in targets for pair in modules(target)}):
        for ext in ("zip", "info", "mod"):
            relative = modname(mod) + "/@v/" + modname(version) + "." + ext
            files["third_party/goproxy/" + relative] = cache / relative
    tar_archive(output / (PRODUCT + "-source.tar.gz"), PRODUCT, files)


def f50_kit(path):
    # Keep the PC installer independent of server, Linux and source downloads.
    names = ["README.md", "device.py", PRODUCT + "-android-arm.zip", PRODUCT + "-android-arm64.zip"]
    if (path / "VALIDATION.md").is_file():
        names.append("VALIDATION.md")
    contents = {KIT + "/" + name: path / name for name in names}
    contents[KIT + "/SHA256SUMS"] = "".join(
        digest(path / name) + "  " + name + "\n" for name in sorted(names)
    ).encode()
    zip_archive(path / (KIT + ".zip"), contents)


def package(output, targets, server, with_source=True):
    output.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=output) as stage:
        path = Path(stage)
        for target in targets:
            if target in ANDROID:
                android(path, target)
            else:
                linux(path, target)
        if server:
            center(path, server)
        if with_source:
            source(path, targets)
        shutil.copy2(HERE / "device.py", path / "device.py")
        shutil.copy2(ROOT / "docs/lite.md", path / "README.md")
        report = ROOT / "docs/lite-validation.md"
        if report.exists():
            shutil.copy2(report, path / "VALIDATION.md")
        if {"android-arm", "android-arm64"} <= set(targets):
            f50_kit(path)
        checksums = []
        for artifact in sorted(path.iterdir()):
            checksums.append(digest(artifact) + "  " + artifact.name)
            print(artifact.name, artifact.stat().st_size, "bytes", flush=True)
        (path / "SHA256SUMS").write_text("\n".join(checksums) + "\n")
        # A partial or failed build must not replace the previous manifest.
        for artifact in sorted(path.iterdir(), key=lambda p: p.name == "SHA256SUMS"):
            artifact.replace(output / artifact.name)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--target", choices=[*ANDROID, "linux-amd64"], action="append")
    parser.add_argument("--server", type=Path, default=ROOT / "build/c-lite-center/sb-easy-c-server")
    parser.add_argument("--no-center", action="store_true")
    parser.add_argument("--no-source", action="store_true", help="For local QA only")
    args = parser.parse_args()
    package(
        args.output,
        args.target or FULL_TARGETS,
        None if args.no_center else args.server,
        not args.no_source,
    )


if __name__ == "__main__":
    main()
