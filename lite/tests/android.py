#!/usr/bin/env python3
"""Real Android kernel/loader and bionic, explicit emulator only. No root or system network changes."""

import argparse
import json
import secrets
import subprocess
import tempfile
import urllib.parse
from pathlib import Path

from common import BUILD, Center, files, https_center, port, until, write


def test(serial):
    if not (serial.startswith("emulator-") and serial[9:].isdigit()):
        raise ValueError("use a disposable emulator serial")
    adb = ["adb", "-s", serial]

    def call(*args):
        return (
            subprocess.check_output([*adb, *args], timeout=30, stderr=subprocess.STDOUT).decode().strip()
        )

    def shell(*args):
        return call("shell", *args)

    arch = shell("getprop", "ro.product.cpu.abi")
    target = {"x86_64": "android-amd64", "arm64-v8a": "android-arm64", "armeabi-v7a": "android-arm"}[
        arch
    ]
    print("Emulator API", shell("getprop", "ro.build.version.sdk"), target, flush=True)
    runtime = BUILD / target / "runtime"
    root = "/data/local/tmp/sbe-lite-" + secrets.token_hex(8)
    state = root + "/private"
    shell("mkdir", "-m", "700", root)
    reverse = []
    forward = None
    process = None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp)
            web = local / "web"
            web.mkdir()
            (web / "index.html").write_text("android-lite-works")
            with files(web) as url, Center(local) as center, https_center(center) as relay:
                for service in (relay.url, url):
                    endpoint = "tcp:" + str(urllib.parse.urlsplit(service).port)
                    call("reverse", "--no-rebind", endpoint, endpoint)
                    reverse.append(endpoint)
                proxy = port()
                forward = "tcp:" + call("forward", "tcp:0", f"tcp:{proxy}")
                write(local / "bootstrap.json", {**center.create(), "server": relay.url})
                write(local / "options.json", {"interval": 3, "port": proxy, "model": "Lite emulator"})
                shell("mkdir", "-m", "700", state)
                call("push", str(runtime), root + "/bin")
                shell("chmod", "700", root + "/bin/sb-easy-lite", root + "/bin/sing-box")
                print(shell(root + "/bin/sb-easy-lite", "version"), flush=True)
                print(shell(root + "/bin/sing-box", "version"), flush=True)
                call(
                    "push",
                    str(relay.cert),
                    str(local / "bootstrap.json"),
                    str(local / "options.json"),
                    state + "/",
                )

                def status():
                    current = shell(root + "/bin/sb-easy-lite", "status", "--state", state)
                    return json.loads(current)

                def start():
                    return subprocess.Popen(
                        [
                            *adb,
                            "shell",
                            "-T",
                            f"echo $$ > {root}/pid; exec {root}/bin/sb-easy-lite run --state {state}",
                        ]
                    )

                def check():
                    if process.poll() is not None:
                        raise RuntimeError("Lite stopped")
                    data = status()
                    return data.get("running") and data.get("center_reachable")

                def stop():
                    shell(f"kill -TERM $(cat {root}/pid)")
                    assert process.wait(timeout=20) == 0

                def probe(proto):
                    address = proto + "://127.0.0.1:" + forward.split(":")[1]
                    response = subprocess.check_output(
                        [
                            "curl",
                            "-q",
                            "-fsS",
                            "--noproxy",
                            "",
                            "--proxy",
                            address,
                            "--max-time",
                            "6",
                            url,
                        ]
                    )
                    assert response == b"android-lite-works"

                process = start()
                until(
                    lambda: shell(f"if [ -f {state}/status.json ]; then echo ok; fi") == "ok",
                    description="startup",
                )
                until(check, description="Android enrollment")
                probe("http")
                probe("socks5h")
                changed = center.update(settings={"selector_selections": {"Proxy": "other"}})
                until(lambda: status().get("config_etag") == changed["etag"])
                assert center.telemetry()["lite"]["node"] == "other"
                print("Managed Android gateway metrics", center.telemetry()["lite"], flush=True)
                stop()
                center.stop()
                shell("rm", state + "/status.json")
                process = start()
                until(
                    lambda: shell(f"if [ -f {state}/status.json ]; then echo ok; fi") == "ok",
                    description="restart",
                )
                until(lambda: status().get("running"), description="offline cache")
                probe("http")
                stop()
                print(
                    "Android HTTPS enrollment, HTTP, SOCKS, selector, offline restart and shutdown passed"
                )
    finally:
        if process and process.poll() is None:
            shell(f"kill -TERM $(cat {root}/pid)")
            process.wait(timeout=20)
        if forward:
            call("forward", "--remove", forward)
        for endpoint in reverse:
            call("reverse", "--remove", endpoint)
        shell("rm", "-rf", root)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("serial")
    test(p.parse_args().serial)
