#!/usr/bin/env python3
"""Run device.py over real ADB and the Android shell without a real Magisk install.

A disposable emulator gets only temporary files under /data/local/tmp. A test
function receives the ZIP instead of Magisk. The module and shell commands use
the emulator's unprivileged shell UID and a scratch state directory.
"""

import argparse
import contextlib
import io
import json
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile
from argparse import Namespace
from pathlib import Path

from common import ROOT, Center, files, port, until, write

sys.path.insert(0, str(ROOT / "lite"))
import device as helper


def test(serial, folder):
    if not re.fullmatch(r"emulator-[0-9]+", serial):
        raise ValueError("Only use a disposable emulator")
    adb = ["adb", "-s", serial]

    def call(*args):
        return (
            subprocess.check_output([*adb, *args], stderr=subprocess.DEVNULL, timeout=45)
            .decode()
            .strip()
        )

    if call("shell", "getprop", "ro.kernel.qemu") != "1" or call("shell", "id", "-u") != "2000":
        raise ValueError("Expected an unprivileged Android emulator")
    base = "/data/local/tmp/sbe-module-" + secrets.token_hex(10)
    helper.MODULE = base + "/module"
    helper.INSTALL_DIR = base
    helper.STATE = base + "/state"

    class AndroidShell(helper.Device):
        def shell(self, script, data=b"", root=True, allowed=(0,)):
            if root:
                script = script.replace('[ "$(id -u)" = 0 ]', '[ "$(id -u)" = 2000 ]')
                script = (
                    f'''magisk() {{
                    [ "$1" = "--install-module" ] || exit 1
                    cp "$2" "{base}/received.zip"
                }}
                '''
                    + script
                )
                script = "/system/bin/sh -c " + shlex.quote(script)
            return super().shell(script, data, root=False, allowed=allowed)

    client = AndroidShell(serial)
    client.inspect()
    with contextlib.redirect_stdout(io.StringIO()):
        capabilities = client.gateway_checks()
    assert "checked" in capabilities
    forward = None
    reverse = []
    installed = False
    call("shell", "mkdir", "-m", "700", base)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp)
            client.install_module(folder)
            call("pull", base + "/received.zip", str(local / "received.zip"))
            archive = next(folder.glob("*-android-amd64.zip"))
            assert (local / "received.zip").read_bytes() == archive.read_bytes()
            mod = local / "module"
            with zipfile.ZipFile(local / "received.zip") as zipped:
                for entry in zipped.namelist():
                    if entry.startswith("bin/") or entry == "ctl.sh":
                        assert ".." not in Path(entry).parts
                        zipped.extract(entry, mod)
            ctl = mod / "ctl.sh"
            ctl.write_text(
                ctl.read_text()
                .replace("STATE=/data/adb/sb-easy-lite", "STATE=" + helper.STATE)
                .replace('[ "$(id -u)" = 0 ]', '[ "$(id -u)" = 2000 ]')
            )
            call("push", str(mod), helper.MODULE)
            call(
                "shell",
                "chmod",
                "700",
                *(helper.MODULE + "/bin/" + name for name in ["sb-easy-lite", "sing-box"]),
            )
            installed = True
            web = local / "web"
            web.mkdir()
            (web / "index.html").write_text("module-test")
            with Center(local) as center, files(web) as url:
                for service in (center.url, url):
                    ep = "tcp:" + str(urllib.parse.urlsplit(service).port)
                    call("reverse", "--no-rebind", ep, ep)
                    reverse.append(ep)
                proxy = port()
                forward = "tcp:" + call("forward", "tcp:0", f"tcp:{proxy}")
                write(local / "options.json", {"interval": 3, "port": proxy})
                write(local / "bootstrap.json", center.create())
                args = Namespace(
                    bootstrap=local / "bootstrap.json",
                    options=local / "options.json",
                    ingress="mixed",
                    interface=[],
                    probe_url=url,
                    update_base=None,
                    ca=None,
                    public_key=None,
                )
                with contextlib.redirect_stdout(io.StringIO()):
                    client.configure(args)

                def status():
                    return json.loads(client.root("ctl status", allowed=(0, 3)))

                until(lambda: status().get("center_reachable") and status().get("running"), timeout=35)

                def probe():
                    address = "socks5h://127.0.0.1:" + forward.split(":")[1]
                    result = subprocess.check_output(
                        ["curl", "-q", "--noproxy", "", "-x", address, "--max-time", "8", "-fsS", url]
                    )
                    assert result == b"module-test"

                probe()
                client.root("ctl refresh")
                client.root("ctl restart")
                until(lambda: status().get("running"))
                probe()
                client.root("ctl stop")
                assert not status()["daemon"]
                print(
                    "PASS ADB ZIP transfer, integrity, unprivileged module shim, configure, SOCKS, restart and stop"
                )
    finally:
        if installed:
            with contextlib.suppress(helper.ProvisionError):
                client.root("ctl stop")
        if forward:
            call("forward", "--remove", forward)
        for ep in reverse:
            call("reverse", "--remove", ep)
        call("shell", "rm", "-rf", base)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("serial")
    p.add_argument("folder", type=Path)
    args = p.parse_args()
    test(args.serial, args.folder)
