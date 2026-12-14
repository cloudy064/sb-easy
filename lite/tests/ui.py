#!/usr/bin/env python3
"""Exercise the built panel with a real local gateway and disposable center."""

import subprocess
import tempfile
from pathlib import Path

from common import BUILD, ROOT, Center, Device, until

with tempfile.TemporaryDirectory() as scratch:
    root = Path(scratch)
    with Center(root) as center:
        auth = center.create()
        center.update(settings={"custom": {"preserve": True}}, patch={"log": {"level": "warn"}})
        with Device(root, auth) as device:
            device.ready()
            until(lambda: center.telemetry()["lite"]["node"] == "direct")
            out = BUILD / "ui"
            out.mkdir(exist_ok=True)
            subprocess.run(
                [
                    "node",
                    ROOT / "lite/tests/ui.cjs",
                    center.url,
                    center.host["id"],
                    out,
                    device.state / "status.json",
                ],
                check=True,
                timeout=90,
            )
            assert center.config()["agent_settings"] == {
                "custom": {"preserve": True},
                "selector_selections": {"Proxy": "other"},
                "lite": {"mode": "direct"},
            }
            assert center.config()["patch"] == {"log": {"level": "warn"}}
            until(lambda: center.telemetry()["lite"]["mode"] == "direct")
            print("PASS real Lite UI, changes applied on device, unrelated settings preserved")
