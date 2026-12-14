#!/usr/bin/env python3
"""Run Android ARM binaries under user-mode QEMU using an SDK Bionic sysroot.

The host cannot directly exec an ARM ELF without changing binfmt. Run the
worker entry point explicitly and trampoline engine execs through QEMU.
"""

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

from common import BUILD, Center, Device, files, until

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--runner", required=True, type=Path, help="Wrapper accepting an ARM executable and arguments"
)
parser.add_argument("--abi", choices=["arm", "arm64"], default="arm64")
parser.add_argument("--runtime", type=Path)
args = parser.parse_args()
target = "android-" + args.abi
runner, runtime = args.runner.resolve(), (args.runtime or BUILD / target / "runtime").resolve()


class ArmDevice(Device):
    def start(self):
        engine = self.root / "run-engine"
        engine.write_text(
            "#!/bin/sh\nexec " + shlex.join([str(runner), str(runtime / "sing-box")]) + ' "$@"\n'
        )
        engine.chmod(0o700)
        env = dict(
            os.environ,
            SB_LITE_BUNDLE=str(runtime),
            SB_LITE_CA=str(runtime / "cacert.pem"),
            SB_LITE_ENGINE=str(engine),
        )
        self.proc = subprocess.Popen(
            [runner, runtime / "sb-easy-lite", "worker"],
            env=env,
            cwd=self.state,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )


with tempfile.TemporaryDirectory() as scratch:
    root = Path(scratch)
    web = root / "web"
    web.mkdir()
    (web / "index.html").write_text("arm-lite")
    for binary in ("sb-easy-lite", "sing-box"):
        subprocess.run([runner, runtime / binary, "version"], check=True, timeout=8)
    try:
        with (
            files(web) as url,
            Center(root) as center,
            ArmDevice(root, center.create(), interval=3) as device,
        ):
            device.ready()
            assert center.telemetry()["lite"]["target"] == target
            assert device.proxy(url) == b"arm-lite"
            assert device.proxy(url, socks=True) == b"arm-lite"
            change = center.update(settings={"selector_selections": {"Proxy": "other"}})
            device.refresh()
            until(lambda: device.status()["config_etag"] == change["etag"])
            assert center.telemetry()["lite"]["node"] == "other"
            print(f"PASS {target} C worker + engine enrollment, HTTP, SOCKS and remote selection (QEMU)")
    except Exception:
        if (root / "device.log").is_file():
            print((root / "device.log").read_text(errors="replace")[-1000:])
        raise
