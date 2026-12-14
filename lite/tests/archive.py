#!/usr/bin/env python3
"""Check delivered archive contents and run the actual unpacked Linux pair."""

import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

import common
from common import ROOT, Center, Device, files, until

sys.path.insert(0, str(ROOT / "lite"))
from device import Device as Installer
from device import ProvisionError
from package import DEFAULT_OUTPUT, KIT, MAGISK, PRODUCT, RUNTIME


def verify_hashes(folder):
    seen = set()
    for line in (folder / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split("  ", 1)
        assert Path(name).name == name and name not in seen
        file = folder / name
        assert file.is_file() and not file.is_symlink()
        assert hashlib.sha256(file.read_bytes()).hexdigest() == expected, name
        seen.add(name)
    assert {
        "README.md",
        "VALIDATION.md",
        "device.py",
        KIT + ".zip",
        PRODUCT + "-linux-amd64.tar.gz",
        PRODUCT + "-center-linux-amd64.tar.gz",
        PRODUCT + "-android-arm.zip",
        PRODUCT + "-android-arm64.zip",
        PRODUCT + "-source.tar.gz",
    } <= seen
    return seen


def check_kit(out, root):
    folder = root / KIT
    names = {"README.md", "VALIDATION.md", "device.py", "SHA256SUMS"}
    names.update(PRODUCT + "-android-" + abi + ".zip" for abi in ("arm", "arm64"))
    with zipfile.ZipFile(out / (KIT + ".zip")) as kit:
        assert sorted(kit.namelist()) == sorted(KIT + "/" + name for name in names)
        kit.extractall(root)
    for name in names - {"SHA256SUMS"}:
        assert (folder / name).read_bytes() == (out / name).read_bytes()
    assert (folder / "device.py").read_bytes() == (ROOT / "lite/device.py").read_bytes()
    manifest = folder / "SHA256SUMS"
    lines = manifest.read_text().splitlines()
    assert sorted(lines) == sorted(
        hashlib.sha256((folder / name).read_bytes()).hexdigest() + "  " + name
        for name in names - {"SHA256SUMS"}
    )

    class Adapter(Installer):
        sent = None

        def shell(self, script, data=b"", root=True, allowed=(0,)):
            if not root:
                return self.properties
            assert self.sent is None
            assert "magisk --install-module" in script and "reboot" not in script
            assert hashlib.sha256(data).hexdigest() in script
            self.sent = data

    for abi, arch in [("arm64-v8a", "arm64"), ("armeabi-v7a", "arm")]:
        test = Adapter("dry-run")
        test.properties = (abi + "\n28\n").encode()
        test.install_module(folder)
        assert test.sent == (folder / (PRODUCT + "-android-" + arch + ".zip")).read_bytes()

    def reject(properties):
        test = Adapter("dry-run")
        test.properties = properties
        try:
            test.install_module(folder)
        except ProvisionError:
            assert test.sent is None
            return
        raise AssertionError("invalid package reached the installer")

    reject(b"arm64-v8a\n27\n")
    reject(b"unknown-abi\n33\n")
    manifest.write_text("\n".join(lines * 2))
    reject(b"arm64-v8a\n33\n")
    manifest.write_text("\n".join(lines))
    with (folder / (PRODUCT + "-android-arm64.zip")).open("ab") as broken:
        broken.write(b"modified")
    reject(b"arm64-v8a\n33\n")
    print("PASS offline PC kit, both ABI choices, wrong OS, unknown ABI, duplicate and bad digests")


def extract(archive, root):
    with tarfile.open(archive, "r:gz") as package:
        for entry in package:
            assert (
                entry.isfile() and not entry.name.startswith("/") and ".." not in Path(entry.name).parts
            )
            path = root / entry.name
            path.parent.mkdir(exist_ok=True, parents=True)
            assert not path.exists()
            path.write_bytes(package.extractfile(entry).read())
            path.chmod(entry.mode & 0o777)


def inspect_module(archive, abi, root):
    with zipfile.ZipFile(archive) as package:
        assert package.testzip() is None
        assert sum(x.file_size for x in package.infolist()) < 30 * 1024 * 1024
        assert len(package.namelist()) == len(set(package.namelist()))
        assert set(MAGISK) | {"bin/" + name for name in RUNTIME} <= set(package.namelist())
        for name in package.namelist():
            assert ".." not in Path(name).parts and not name.startswith("/")
            assert name in MAGISK or name.startswith("bin/")
            assert not name.endswith((".json", ".key")) and not name.startswith("bin/agent-")
        assert "id=sb_easy_lite" in package.read("module.prop").decode()
        assert f'"{abi}"' in package.read("customize.sh").decode()
        for file in MAGISK:
            data = package.read(file)
            assert b"@VERSION@" not in data and b"@ARCH@" not in data
            if file.endswith(".sh"):
                subprocess.run(["/bin/sh", "-n"], input=data, check=True)
        assert package.read("bin/network.sh") == (ROOT / "lite/network.sh").read_bytes()
        for name in ["sb-easy-lite", "sing-box"]:
            entry = package.getinfo("bin/" + name)
            assert (entry.external_attr >> 16) & 0o111
            binary = package.read(entry)
            assert int.from_bytes(binary[18:20], "little") == {"arm64": 183, "arm": 40}[abi]
            assert binary == (common.BUILD / ("android-" + abi) / "runtime" / name).read_bytes()
            assert b"BEGIN PRIVATE KEY" not in binary[:64]
            path = root / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(binary)
            path.chmod(0o755)
        (root / "cacert.pem").write_bytes(package.read("bin/cacert.pem"))
        (root / "network.sh").write_bytes(package.read("bin/network.sh"))
        print("PASS", archive.name, "ZIP, module scripts, ABI, modes, checksums")


def test(out, runner, runner32):
    fileset = verify_hashes(out)
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        check_kit(out, root)
        with tarfile.open(out / (PRODUCT + "-source.tar.gz")) as sources:
            names = set(sources.getnames())
            assert all(
                PRODUCT + "/" + s in names
                for s in [
                    "lite/build.py",
                    "lite/engine/main.go",
                    "lite/patches/urltest-selection.patch",
                    "third_party/sing-box.tar",
                    "c/lite/worker.c",
                    "frontend/src/components/LiteStatus.vue",
                    "build/lite/downloads/cacert.pem",
                ]
            )
            assert all(
                not set(Path(name).parts)
                & {".git", ".env", "agent-data", "data", "device.json", "bootstrap.json"}
                for name in names
            )
        for abi in ["arm", "arm64"]:
            inspect_module(out / (PRODUCT + "-android-" + abi + ".zip"), abi, root / abi)
        for abi, wrapper in (("arm64", runner), ("arm", runner32)):
            if not wrapper:
                continue
            # Older 32-bit Bionic expects small process IDs. Keep both the
            # worker and engine inside the same disposable PID namespace.
            prefix = ["unshare", "-Urpf", "--mount-proc"] if abi == "arm" else []
            subprocess.run(
                [
                    *prefix,
                    sys.executable,
                    ROOT / "lite/tests/android_arm.py",
                    "--abi",
                    abi,
                    "--runtime",
                    root / abi,
                    "--runner",
                    wrapper,
                ],
                check=True,
                timeout=75,
            )
        for target in ["linux-amd64", "center-linux-amd64"]:
            extract(out / (PRODUCT + "-" + target + ".tar.gz"), root)
        common.AGENT = root / "sb-easy-lite/bin/sb-easy-lite"
        common.ROOT = root / "sb-easy-center"
        common.SERVER = common.ROOT / "sb-easy-c-server"
        subprocess.run(
            [sys.executable, out / "device.py", "--help"], stdout=subprocess.DEVNULL, check=True
        )
        web = root / "web"
        web.mkdir()
        (web / "index.html").write_text("archive")
        with (
            files(web) as url,
            Center(root) as center,
            Device(root, center.create(), interval=60) as dev,
        ):
            dev.ready()
            assert dev.proxy(url) == dev.proxy(url, True) == b"archive"
            updated = center.update(settings={"selector_selections": {"Proxy": "other"}})
            subprocess.run([common.AGENT, "refresh", "--state", dev.state], check=True)
            until(lambda: dev.status()["config_etag"] == updated["etag"])
            assert center.telemetry()["lite"]["node"] == "other"
            client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with client.open(center.url + "/", timeout=4) as response:
                assert b"<html" in response.read().lower()
            status = json.loads(subprocess.check_output([common.AGENT, "status", "--state", dev.state]))
            assert status["daemon"] and status["running"]
        print(
            "PASS",
            len(fileset),
            "artifact digests, actual packaged Linux agent, server, web and configuration sync",
        )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    p.add_argument("--arm-runner", type=Path)
    p.add_argument("--arm32-runner", type=Path)
    args = p.parse_args()
    test(args.output, args.arm_runner, args.arm32_runner)
