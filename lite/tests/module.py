#!/usr/bin/env python3
"""Isolated module scripts, including provisioning, with a real local runtime.

The Linux user namespace supplies uid 0 only inside this disposable fixture.
No Android devices or machine-level module or networking settings are used.
"""

import contextlib
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from argparse import Namespace
from pathlib import Path

from common import ROOT, RUNTIME, Center, files, port, read, until, write

sys.path.insert(0, str(ROOT / "lite"))
import device as helper


class Local(helper.Device):
    def __init__(self, root):
        self.root_dir = root

    def shell(self, script, data=b"", root=True, allowed=(0,)):
        if not root:
            assert script == "getprop ro.product.model"
            return b"F50 Test"
        assert self.code not in script
        result = subprocess.run(
            ["/bin/sh", "-c", script], input=data, capture_output=True, timeout=80, check=False
        )
        if result.returncode not in allowed:
            raise helper.ProvisionError(
                "script status " + str(result.returncode) + " " + result.stderr.decode()[-200:]
            )
        return result.stdout


def config(**kw):
    return Namespace(
        **dict(
            {
                "bootstrap": None,
                "ca": None,
                "public_key": None,
                "options": None,
                "ingress": None,
                "interface": [],
                "update_base": None,
                "probe_url": None,
            },
            **kw,
        )
    )


def run(root):
    mod = root / "module"
    state = root / "state"
    helper.MODULE = str(mod)
    helper.STATE = str(state)
    helper.SHELL = "/bin/sh"
    shutil.copytree(ROOT / "lite/magisk", mod)
    shutil.copytree(RUNTIME, mod / "bin")
    for path in mod.glob("*.sh"):
        text = (
            path.read_text()
            .replace("/system/bin/sh", "/bin/sh")
            .replace("/data/adb/sb-easy-lite", str(state))
        )
        text = (
            text.replace("@ARCH@", "x64")
            .replace("@VERSION@", "test")
            .replace("getprop sys.boot_completed", "echo 1")
        )
        path.write_text(text)
    install = """
    BOOTMODE=true; MODPATH=$1; ARCH=$2; API=$3
    ui_print() { :; }
    abort() { exit 12; }
    set_perm_recursive() { :; }
    set_perm() { chmod "$4" "$1"; }
    . "$MODPATH/customize.sh"
    """
    for abi, api, status in [("x64", "33", 0), ("arm64", "33", 12), ("x64", "26", 12)]:
        assert (
            subprocess.run(["/bin/sh", "-c", install, "test", mod, abi, api], check=False).returncode
            == status
        )
    local = Local(root)
    web = root / "web"
    web.mkdir()
    (web / "index.html").write_text("ok")
    with files(web) as url, Center(root) as center:
        auth = center.create()
        local.code = auth["code"]
        write(root / "bootstrap.json", auth)

        def status():
            return json.loads(local.root("ctl status", allowed=(0, 3)))

        def probe():
            address = "http://127.0.0.1:" + str(proxy)
            assert (
                subprocess.check_output(
                    ["curl", "-q", "--noproxy", "", "-x", address, "--max-time", "5", "-fsS", url]
                )
                == b"ok"
            )

        try:
            subprocess.run(["/bin/sh", mod / "service.sh"], check=True)
            until(lambda: status()["daemon"], description="boot service")
            proxy = port()
            write(root / "options.json", {"port": proxy, "interval": 3})
            with contextlib.redirect_stdout(io.StringIO()):
                local.configure(
                    config(
                        bootstrap=root / "bootstrap.json", options=root / "options.json", probe_url=url
                    )
                )
            until(lambda: status()["running"] and status()["center_reachable"])
            probe()
            assert (state / "device.json").stat().st_mode & 0o777 == 0o600
            assert not (state / "bootstrap.json").exists()
            assert not list(state.glob(".provision-*"))
            previous = status()["core_pid"]
            write(root / "options.json", {"listen": "0.0.0.0"})
            for args in (
                config(options=root / "options.json"),
                config(bootstrap=root / "bootstrap.json"),
            ):
                try:
                    local.configure(args)
                    raise AssertionError("invalid provision accepted")
                except helper.ProvisionError:
                    pass
                assert previous == status()["core_pid"]
                probe()
            with contextlib.redirect_stdout(io.StringIO()):
                local.configure(config(ingress="mixed"))
            until(lambda: status()["running"])
            assert read(state / "options.json")["port"] == proxy
            # A valid policy may still fail at runtime, e.g. the requested
            # port is already in use. Test the actual timed restore path.
            with socket.socket() as busy:
                busy.bind(("127.0.0.1", 0))
                busy.listen()
                write(root / "options.json", {"port": busy.getsockname()[1], "interval": 3})
                try:
                    local.configure(config(options=root / "options.json"))
                    raise AssertionError("busy listener accepted")
                except helper.ProvisionError:
                    pass
                until(lambda: status()["running"], description="previous policy restored")
                assert read(state / "options.json")["port"] == proxy
                assert not list(state.glob(".provision-*"))
                probe()
                print("PASS restored a working listener after a failed policy change", flush=True)
            local.root("ctl refresh")
            local.root("ctl restart")
            until(lambda: status()["running"])
            probe()
            launcher = int((state / "lite.lock").read_text())
            assert Path(f"/proc/{launcher}/cwd").resolve() == state
            os.kill(launcher, signal.SIGKILL)
            until(
                lambda: (
                    int((state / "lite.lock").read_text() or "0") not in (0, launcher)
                    and status()["running"]
                ),
                description="shell watchdog",
            )
            probe()
            local.root("ctl stop")
            local.root("ctl auto")
            assert not status()["daemon"]
            local.root("ctl check")
            local.root("ctl start")
            until(lambda: status()["running"])
            probe()
            subprocess.run(["/bin/sh", mod / "uninstall.sh"], check=True)
            assert not status()["daemon"]
            assert (state / "device.json").is_file() and (state / "confirmed.json").is_file()
            assert not (state / "paused").exists()
            print(
                "PASS installer checks, boot, private provisioning, invalid settings, pause, restart, watchdog, uninstall"
            )
        finally:
            local.root("ctl stop")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        os.environ["LITE_PARENT_NS"] = str(os.stat("/proc/self/ns/user").st_ino)
        os.execvp("unshare", ["unshare", "-Ur", sys.executable, __file__, "lab"])
    assert (
        os.geteuid() == 0 and str(os.stat("/proc/self/ns/user").st_ino) != os.environ["LITE_PARENT_NS"]
    )
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp))
