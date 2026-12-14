#!/usr/bin/env python3
"""Build a Lite runtime from the repository's pinned sing-box revision."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BASE = ROOT / "build/lite"
VERSIONS = json.loads((ROOT / "config/runtime-versions.json").read_text())
CORE = VERSIONS["sing_box"]
VERSION = (HERE / "VERSION").read_text().strip()
CORE_TAR_HASH = "38780d4a3f38cecb30e4a207535bdf4ad989c0ac8adc1a85fc05bf1f3ee5b723"
TARGETS = {
    "linux-amd64": "",
    "android-arm64": "aarch64-linux-android28",
    "android-amd64": "x86_64-linux-android28",
    "android-arm": "armv7a-linux-androideabi28",
}


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def tools(target):
    if not TARGETS[target]:
        return os.environ.get("CC", "cc"), "strip"
    sdk = Path(os.environ.get("ANDROID_HOME", Path.home() / ".cache/sb-easy-android-sdk"))
    ndk = Path(os.environ.get("ANDROID_NDK_HOME", sdk / "ndk" / VERSIONS["android"]["ndk_version"]))
    folder = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    return str(folder / (TARGETS[target] + "-clang")), str(folder / "llvm-strip")


def upstream():
    # Always export the committed tree. An Android libbox checkout can have
    # overlays and platform extensions in its index and working directory.
    candidates = [
        os.environ.get("SB_EASY_LITE_SOURCE"),
        ROOT / "build/core-{}".format(CORE["version"]) / "source",
        ROOT / "android/.libbox-src",
        BASE / "upstream",
    ]
    revision = CORE["source_revision"]
    for src in candidates:
        if (
            src
            and Path(src, ".git").exists()
            and subprocess.run(
                ["git", "-C", src, "cat-file", "-e", revision + "^{commit}"],
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode
            == 0
        ):
            break
    else:
        src = BASE / "upstream"
        if not src.exists():
            run(
                "git",
                "clone",
                "--no-checkout",
                "--depth",
                "1",
                "--branch",
                "v" + CORE["version"],
                CORE["source_url"],
                src,
            )
        else:
            run("git", "-C", src, "fetch", "--depth", "1", "origin", "v" + CORE["version"])
    return src


def core_tar():
    local = ROOT / "third_party/sing-box.tar"
    if local.exists():
        archive = local.read_bytes()
    else:
        archive = subprocess.check_output(
            ["git", "-C", upstream(), "archive", "--format=tar", CORE["source_revision"]]
        )
    if hashlib.sha256(archive).hexdigest() != CORE_TAR_HASH:
        raise ValueError("Core source does not match the reviewed upstream tree")
    return archive


def source_tree(work):
    run("tar", "--no-same-owner", "-x", "-C", work, input=core_tar())
    shutil.copytree(HERE / "engine", work / "cmd/sb-lite")
    # Only the disposable Lite export receives local fixes. Leave other
    # platforms' engines and the source checkout untouched.
    for patch in sorted((HERE / "patches").glob("*.patch")):
        run("patch", "--batch", "--fuzz=0", "-p1", "-i", patch, cwd=work)


def inputs(part):
    sources = [HERE / "build.py", HERE / "VERSION", ROOT / "config/runtime-versions.json"]
    if part == "agent":
        sources += [HERE / "network.sh", HERE / "deps.sh"]
        sources += list((ROOT / "c/lite").glob("*.[ch]")) + list((ROOT / "c/include/sb").glob("*.h"))
        sources += [
            ROOT / "c/src" / s
            for s in ("util.c", "agent_client.c", "http_client.c", "json.c", "json_grisu.inc")
        ]
    else:
        sources += list((HERE / "engine").glob("*.go")) + list((HERE / "patches").glob("*.patch"))
    sha = hashlib.sha256()
    for path in sorted(sources):
        sha.update(str(path.relative_to(ROOT)).encode() + b"\0")
        sha.update(hashlib.sha256(path.read_bytes()).digest())
    return sha.hexdigest()


def attestation(out, part, target):
    binary = out / ("sb-easy-lite" if part == "agent" else "sing-box")
    return {
        "target": target,
        "version": VERSION,
        "inputs": inputs(part),
        "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
    }


def record(out, part, target):
    path = out.parent / (out.name + "-" + part + ".json")
    path.write_text(json.dumps(attestation(out, part, target), sort_keys=True) + "\n")


def require_current(out, part, target):
    path = out.parent / (out.name + "-" + part + ".json")
    if not path.is_file() or json.loads(path.read_text()) != attestation(out, part, target):
        raise ValueError(f"Rebuild {target} {part} before packaging or publishing")


def build_engine(target, out, race=False):
    cc, _ = tools(target)
    system, arch = target.split("-")
    env = dict(
        os.environ,
        GOOS=system,
        GOARCH=arch,
        CGO_ENABLED="0" if system == "linux" and not race else "1",
        CC=cc,
        GOTOOLCHAIN="local",
    )
    if system == "android":
        env["CGO_LDFLAGS"] = "-Wl,-z,max-page-size=16384"
    local_proxy = ROOT / "third_party/goproxy"
    if local_proxy.is_dir():
        env.update(GOPROXY=local_proxy.as_uri(), GOSUMDB="off")
    with tempfile.TemporaryDirectory(dir=BASE) as temp:
        work = Path(temp)
        source_tree(work)
        tags = "with_quic,with_utls,osusergo,badlinkname,tfogo_checklinkname0"
        if system == "linux":
            tags += ",netgo"
        flags = (
            ("" if race else "-s -w -buildid= ")
            + "-checklinkname=0 -X github.com/sagernet/sing-box/constant.Version="
            + CORE["version"]
        )
        run(
            "go",
            "build",
            "-p=" + os.environ.get("JOBS", "6"),
            "-trimpath",
            "-buildvcs=false",
            *(["-race"] if race else []),
            "-mod=readonly",
            "-tags",
            tags,
            "-ldflags",
            flags,
            "-o",
            out / "sing-box",
            "./cmd/sb-lite",
            env=env,
            cwd=work,
        )
        shutil.copyfile(work / "LICENSE", out / "LICENSE.sing-box")
        with (out / "engine-modules.txt").open("w") as info:
            run(
                "go",
                "list",
                "-mod=readonly",
                "-deps",
                "-tags",
                tags,
                "-f",
                "{{if .Module}}{{.Module.Path}} {{.Module.Version}}{{end}}",
                "./cmd/sb-lite",
                env=env,
                cwd=work,
                stdout=info,
            )
        modules = out / "engine-modules.txt"
        modules.write_text(
            "\n".join(sorted({line.strip() for line in modules.read_text().splitlines()} - {""})) + "\n"
        )


def build_agent(target, out, asan):
    cc, strip = tools(target)
    deps = BASE / target / "deps"
    marker = deps / "build-id"
    stamp = hashlib.sha256((HERE / "deps.sh").read_bytes()).hexdigest()
    if not marker.exists() or marker.read_text() != stamp:
        run("bash", HERE / "deps.sh", target)
        marker.write_text(stamp)
    flags = [
        "-std=c11",
        "-D_GNU_SOURCE",
        "-DSB_EASY_LITE=1",
        "-DAGENT_MAX_BODY=2097152",
        f'-DSB_EASY_VERSION="{VERSION}"',
        f'-DLITE_TARGET="{target}"',
        f'-DLITE_CORE="{CORE["version"]}"',
        "-Wall",
        "-Wextra",
        "-Wshadow",
        "-Werror",
        "-Wno-unused-parameter",
        "-ffunction-sections",
        "-ffile-prefix-map=" + str(ROOT) + "=.",
        "-fdata-sections",
        "-fstack-protector-strong",
        "-Wl,--gc-sections,-z,relro,-z,now,-z,noexecstack",
    ]
    if asan:
        cc = os.environ.get("CC", "clang")
        flags += [
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-fno-pie",
            "-no-pie",
        ]
    else:
        flags += ["-fPIE", "-pie", "-Os", "-D_FORTIFY_SOURCE=2"]
    if target.startswith("android"):
        flags += ["-Wl,-z,max-page-size=16384"]
    sources = sorted((ROOT / "c/lite").glob("*.c"))
    sources += [ROOT / "c/src" / (s + ".c") for s in ("agent_client", "http_client", "util", "json")]
    out_bin = out / "sb-easy-lite"
    run(
        cc,
        *flags,
        "-I",
        ROOT / "c/include",
        "-I",
        deps / "include",
        *sources,
        "-L",
        deps / "lib",
        "-lcurl",
        "-lmbedtls",
        "-lmbedx509",
        "-lmbedcrypto",
        "-lm",
        "-pthread",
        "-o",
        out_bin,
    )
    if not asan:
        run(strip, out_bin)
    for src, dest in [
        ("downloads/cacert.pem", "cacert.pem"),
        ("work/curl-8.24.0/COPYING", "LICENSE.curl"),
        ("work/mbedtls-3.6.8/LICENSE", "LICENSE.mbedtls"),
    ]:
        shutil.copyfile(BASE / src, out / dest)
    shutil.copyfile(HERE / "network.sh", out / "network.sh")
    (out / "network.sh").chmod(0o755)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("target", choices=TARGETS)
    p.add_argument("--only", choices=["agent", "engine"])
    debug = p.add_mutually_exclusive_group()
    debug.add_argument("--asan", action="store_true")
    debug.add_argument("--race", action="store_true")
    args = p.parse_args()
    if (args.race or args.asan) and args.target != "linux-amd64":
        p.error("sanitizer builds require linux-amd64")
    out = BASE / args.target / ("asan" if args.asan else "race" if args.race else "runtime")
    out.mkdir(parents=True, exist_ok=True)
    if args.only != "agent":
        build_engine(args.target, out, args.race)
        record(out, "engine", args.target)
    if args.only != "engine":
        build_agent(args.target, out, args.asan)
        record(out, "agent", args.target)
    for f in ("sb-easy-lite", "sing-box"):
        if (out / f).exists():
            print(f"{out / f}  {(out / f).stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
