#!/usr/bin/env python3
"""Exercise the native Android x86-64 engine on isolated Linux network stacks.

Supply an Android x86-64 SDK linker and the matching Bionic shared libraries.
This avoids relying on QEMU user-mode support for netlink rules and transparent
socket options. The supervisor and network utilities are still Linux programs.
"""

import argparse
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from common import BUILD, DEFAULT_RUNTIME


def exercise(linker, libs, engine):
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        for file in ("sb-easy-lite", "network.sh", "cacert.pem"):
            shutil.copy2(DEFAULT_RUNTIME / file, root / file)
        wrapper = root / "sing-box"
        wrapper.write_text(
            "#!/bin/sh\n"
            + "export LD_LIBRARY_PATH="
            + shlex.quote(str(libs.resolve(strict=True)))
            + "\n"
            + "exec "
            + shlex.join([str(linker.resolve(strict=True)), str(engine.resolve(strict=True))])
            + ' "$@"\n'
        )
        wrapper.chmod(0o700)
        subprocess.run([wrapper, "version"], check=True, timeout=15)
        subprocess.run(
            [sys.executable, Path(__file__).with_name("gateway.py")],
            env=dict(os.environ, LITE_RUNTIME=scratch),
            check=True,
            timeout=150,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linker", type=Path, required=True)
    parser.add_argument("--libs", type=Path, required=True)
    parser.add_argument("--engine", type=Path, default=BUILD / "android-amd64/runtime/sing-box")
    args = parser.parse_args()
    exercise(args.linker, args.libs, args.engine)
