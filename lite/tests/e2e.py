#!/usr/bin/env python3
"""Real HTTP center, C launcher + worker and real engine, all on ephemeral ports."""

import contextlib
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from common import (
    AGENT,
    ROOT,
    RUNTIME,
    Center,
    Device,
    files,
    generate_tls,
    https_center,
    read,
    until,
    write,
)

sys.path.insert(0, str(ROOT / "lite"))
from release import publish


class LiteTest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.web = self.root / "web"
        self.web.mkdir()
        (self.web / "index.html").write_text("through-lite")
        self.url = self.stack.enter_context(files(self.web))
        self.c = self.stack.enter_context(Center(self.root))

    def device(self, full=True, **options):
        self.d = self.stack.enter_context(Device(self.root, self.c.create(full), **options))
        self.addCleanup(self.diag)
        self.d.ready()
        return self.d

    def diag(self):
        # Keep diagnostics useful without writing credentials or raw snapshots.
        if (self.root / "device.log").exists():
            lines = (self.root / "device.log").read_text(errors="replace")
            if "AddressSanitizer" in lines or "runtime error:" in lines:
                raise AssertionError(lines[-1800:])

    def test_default_and_credentials(self):
        d = self.device(False)
        self.assertFalse((d.state / "bootstrap.json").exists())
        identity = read(d.state / "device.json")
        self.assertEqual(identity["server"], self.c.url)
        for name in ("device.json", "running.json", "confirmed.json", "status.json"):
            self.assertEqual(stat.S_IMODE((d.state / name).stat().st_mode), 0o600)
        host = next(h for h in self.c.api.request("/api/hosts") if h["id"] == self.c.host["id"])
        self.assertEqual(host["capabilities"]["platform"], "lite")
        child = subprocess.run([AGENT, "run", "--state", d.state], capture_output=True, check=False)
        self.assertNotEqual(child.returncode, 0)
        logs = (self.root / "device.log").read_text() + str(d.status())
        self.assertNotIn(self.c.code, logs)
        self.assertNotIn(identity["token"], logs)
        self.assertEqual(d.proxy(self.url), b"through-lite")
        self.assertEqual(d.proxy(self.url, socks=True), b"through-lite")
        until(lambda: self.c.telemetry()["down_total"] > 0)
        self.assertEqual(self.c.telemetry()["lite"]["ingress"], "mixed")
        self.assertEqual(d.status()["config_etag"], self.c.config()["etag"])
        api = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        url = self.c.url + "/api/agent/config-state?view=lite"
        headers = {"Authorization": "Bearer " + identity["token"]}
        with api.open(urllib.request.Request(url, headers=headers), timeout=3) as response:
            snapshot = json.load(response)
            self.assertEqual(set(snapshot), {"config", "agent_settings", "etag"})
            headers["If-None-Match"] = snapshot["etag"]
        with self.assertRaises(urllib.error.HTTPError) as result:
            api.open(urllib.request.Request(url, headers=headers), timeout=3)
        self.assertEqual(result.exception.code, 304)
        self.assertEqual(result.exception.read(), b"")
        self.assertEqual(result.exception.headers["ETag"], snapshot["etag"])
        result.exception.close()

    def test_transient_stall_and_stuck_engine(self):
        d = self.device(interval=60)
        pid = d.status()["core_pid"]
        # The worker samples every three seconds. Suspend the engine through
        # one probe and let a queued request continue on the same connection.
        os.kill(pid, signal.SIGSTOP)
        try:
            with socket.create_connection(("127.0.0.1", d.port), 2) as conn:
                conn.settimeout(7)
                conn.sendall(b"\x05\x01\x00")
                time.sleep(4.9)
                os.kill(pid, signal.SIGCONT)
                self.assertEqual(conn.recv(2, socket.MSG_WAITALL), b"\x05\x00")
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGCONT)
        d.refresh()
        self.assertEqual(d.proxy(self.url), b"through-lite")
        self.assertEqual(d.status()["core_pid"], pid)
        # A process that never answers must still be restarted automatically.
        os.kill(pid, signal.SIGSTOP)
        try:
            until(lambda: d.status()["core_pid"] not in (0, pid), timeout=15)
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGCONT)
        self.assertEqual(d.proxy(self.url, socks=True), b"through-lite")

    def test_sync_reject_recover_offline(self):
        d = self.device()
        engine = read(d.state / "running.json")
        self.assertEqual([entry["listen"] for entry in engine["inbounds"]], ["127.0.0.1"])
        self.assertNotIn("clash_api", engine["experimental"])
        initial = d.status()["core_pid"]
        d.refresh()
        time.sleep(1)
        self.assertEqual(initial, d.status()["core_pid"])
        changed = self.c.update(settings={"selector_selections": {"Proxy": "other"}})
        d.refresh()
        until(lambda changed=changed: d.status()["config_etag"] == changed["etag"])
        self.assertEqual(d.status()["telemetry"]["lite"]["node"], "other")
        previous = d.status()["core_pid"]
        # Syntax rejection before replacement and late start failure after replacement.
        for patch in (
            {"route": {"not_a_field": True}},
            {
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "selector", "tag": "Proxy", "outbounds": ["other"], "default": "other"},
                ]
            },
        ):
            self.c.update(patch=patch)
            d.refresh()
            until(lambda: d.status()["last_error"])
            self.assertEqual(d.status()["config_etag"], changed["etag"])
            self.assertEqual(d.proxy(self.url), b"through-lite")
            changed = self.c.update(patch={})
            d.refresh()
            until(
                lambda changed=changed: (
                    not d.status()["last_error"] and d.status()["config_etag"] == changed["etag"]
                )
            )
            previous = d.status()["core_pid"]
        saved = self.c.update(settings={"lite": {"mode": "direct"}})
        d.refresh()
        until(lambda: d.status()["config_etag"] == saved["etag"])
        self.assertEqual(d.status()["telemetry"]["lite"]["node"], "direct")
        self.assertNotEqual(previous, d.status()["core_pid"])
        for cmd in ("reload", "restart"):
            pid = d.status()["core_pid"]
            path = self.c.path + "/commands"
            item = self.c.api.request(path, {"command": cmd})
            d.refresh()
            until(
                lambda item=item, path=path: any(
                    q["status"] == "done" and q["id"] == item["id"] for q in self.c.api.request(path)
                )
            )
            if cmd == "restart":
                until(lambda pid=pid: pid != d.status()["core_pid"])
        pid = d.status()["core_pid"]
        os.kill(pid, signal.SIGKILL)
        until(lambda: d.status()["core_pid"] not in (0, pid), timeout=15)
        self.c.stop()
        d.stop()
        (d.state / "status.json").unlink()
        d.start()
        until(lambda: d.status()["running"] and not d.status()["center_reachable"])
        self.assertEqual(d.proxy(self.url), b"through-lite")
        self.c.start()
        d.refresh()
        d.ready()
        d.stop()
        (d.state / "confirmed.json").write_text("{")
        (d.state / "status.json").unlink()
        self.c.stop()
        d.start()
        until(lambda: d.status()["running"])
        self.assertEqual(d.proxy(self.url, True), b"through-lite")

    def test_bad_local_policy_and_origin(self):
        state = self.root / "settings"
        state.mkdir(mode=0o700)
        for config in (
            {"listen": "0.0.0.0"},
            {"ingress": "tun"},
            {"ingress": "tproxy", "interfaces": ["lo"]},
            {"port": 65536},
            {"interfaces": ["wlan0;bad"]},
            {"interface": ["ap0"]},
            {"ingress": "tun", "interfaces": ["abc\x00bad"]},
            {"listen": "192.168.0.1"},
            {"update_base": "http://example.invalid"},
            {"probe_url": "https://foo@other/"},
            {"probe_url": "http://127.0.0.1:1234@remote.invalid"},
        ):
            write(state / "options.json", config)
            self.assertNotEqual(
                subprocess.run(
                    [AGENT, "check", "--state", state], capture_output=True, check=False
                ).returncode,
                0,
            )
        write(
            state / "options.json",
            {"listen": "192.168.0.1", "username": "lite", "password": "demo-only-password"},
        )
        self.assertEqual(
            subprocess.run(
                [AGENT, "check", "--state", state], capture_output=True, check=False
            ).returncode,
            0,
        )
        for server in ("http://test.invalid", "http://127.0.0.1:77#x", "https://x@y"):
            write(state / "device.json", {"server": server, "host_id": "host", "token": "secret"})
            r = subprocess.run(
                [AGENT, "run", "--state", state], timeout=6, capture_output=True, check=False
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn(b"secret", r.stderr)

    def test_startup_probe_rollback(self):
        d = self.device(probe_url=self.url)
        tag = d.status()["config_etag"]
        bad = {"route": {"rules": [{"port": [int(self.url.rsplit(":", 1)[1])], "action": "reject"}]}}
        self.c.update(patch=bad)
        d.refresh()
        until(lambda: d.status()["last_error"])
        self.assertEqual(d.status()["config_etag"], tag)
        self.assertEqual(d.proxy(self.url), b"through-lite")
        self.assertIn("health check", d.status()["last_error"])
        self.assertEqual(read(d.state / "confirmed.json")["etag"], tag)
        previous = d.status()["core_pid"]
        for _ in range(2):
            d.refresh()
            time.sleep(1.1)
            self.assertEqual(d.status()["core_pid"], previous)
            self.assertIn("health check", d.status()["last_error"])
        repaired = self.c.update(patch={})
        d.refresh()
        until(lambda: d.status()["config_etag"] == repaired["etag"] and not d.status()["last_error"])

    def test_offline_late_listener_and_corrupt_snapshot(self):
        d = self.device()
        expected = d.status()["config_etag"]
        changed = self.c.update(settings={"selector_selections": {"Proxy": "other"}})
        d.refresh()
        until(lambda changed=changed: d.status()["config_etag"] == changed["etag"])
        d.stop()
        self.c.stop()
        (d.state / "status.json").unlink()
        broken = read(d.state / "confirmed.json")
        broken["config"]["route"]["final"] = "other"
        write(d.state / "confirmed.json", broken)
        with socket.socket() as occupied:
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            occupied.bind(("127.0.0.1", d.port))
            occupied.listen()
            d.start()
            until(lambda: not d.status()["running"])
        until(lambda: d.status()["running"] and d.status()["config_etag"] == expected, timeout=15)
        self.assertFalse(d.status()["center_reachable"])
        self.assertEqual(d.proxy(self.url), b"through-lite")

    def test_reject_local_file_and_plugin_references(self):
        d = self.device()
        expected = d.status()["core_pid"]
        for patch in [
            {"dns": {"servers": [{"type": "hosts", "tag": "untrusted", "path": "device.json"}]}},
            {"route": {"dhcp_lease_files": ["device.json"]}},
            {
                "route": {
                    "rule_set": [
                        {
                            "type": "remote",
                            "tag": "private",
                            "format": "binary",
                            "url": "https://example.invalid/lite.srs",
                            "initial_path": "device.json",
                        }
                    ]
                }
            },
            {"outbounds": [{"tag": "node", "type": "shadowsocks", "plugin": "obfs-local"}]},
        ]:
            self.c.update(patch=patch)
            d.refresh()
            until(lambda: d.status()["last_error"] == "Configuration rejected")
            self.assertEqual(expected, d.status()["core_pid"])
            self.assertEqual(d.proxy(self.url), b"through-lite")
            changed = self.c.update(patch={})
            d.refresh()
            until(lambda changed=changed: d.status()["config_etag"] == changed["etag"])

    def test_https_enrollment_legacy_and_identity(self):
        relay = self.stack.enter_context(https_center(self.c))
        relay.legacy = True
        auth = {**self.c.create(), "server": relay.url}
        d = self.stack.enter_context(Device(self.root, auth))
        self.addCleanup(self.diag)
        until(lambda: d.status()["last_error"])
        self.assertEqual(relay.calls, [])
        self.assertFalse((d.state / "device.json").exists())
        d.stop()
        (d.state / "ca.pem").write_bytes(relay.cert.read_bytes())
        d.start()
        d.ready()
        self.assertIn("/api/devices/enroll", relay.calls)
        self.assertEqual(read(d.state / "device.json")["server"], relay.url)
        snapshot = read(d.state / "confirmed.json")
        self.assertNotIn("base", snapshot)
        self.assertNotIn("patch", snapshot)
        relay.legacy = False
        relay.bad_tag = True
        changed = self.c.update(settings={"selector_selections": {"Proxy": "other"}})
        d.refresh()
        until(lambda: not d.status()["center_reachable"])
        self.assertEqual(d.status()["config_etag"], snapshot["etag"])
        self.assertEqual(d.proxy(self.url), b"through-lite")
        relay.bad_tag = False
        d.refresh()
        until(lambda: d.status()["config_etag"] == changed["etag"])
        self.assertEqual(d.status()["telemetry"]["lite"]["node"], "other")

    def test_https_and_signed_release(self):
        key = self.root / "sign.pem"
        pub = self.root / "public.pem"
        subprocess.run(
            [
                "openssl",
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
                key,
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub], check=True)
        cert, ctx = generate_tls(self.root)
        release_url = self.stack.enter_context(files(self.web, tls=ctx))
        state = self.root / "device"
        state.mkdir(mode=0o700)
        (state / "ca.pem").write_bytes(cert.read_bytes())
        (state / "update.pem").write_bytes(pub.read_bytes())
        d = self.device(update_base=release_url, probe_url=self.url)

        def stage(n):
            self.c.update(settings={"lite": {"release": n}})
            d.refresh()

        def wait_slot(phase, seq):
            def check():
                s = read(state / "slots.json")
                return s["phase"] == phase and s["active"]["sequence"] == seq

            until(check, timeout=35, description=f"slot {phase}/{seq}")

        def publish_part(n, parts, runtime=RUNTIME):
            return publish(runtime, "linux-amd64", n, key, self.web, parts, int(time.time()) + 7200)

        # Valid, signed, streamed, core-only OTA. Private test CA and a real TLS server.
        publish_part(1, ["core"])
        stage(1)
        wait_slot("committed", 1)
        self.assertEqual(read(state / "slots.json")["active"]["agent"], 0)
        self.assertEqual(d.proxy(self.url), b"through-lite")
        invalid = self.root / "invalid"
        invalid.mkdir()
        (invalid / "sb-easy-lite").write_bytes(b"invalid-executable")
        publish_part(2, ["agent"], invalid)
        stage(2)
        wait_slot("reverted", 1)
        until(lambda: d.status()["telemetry"]["lite"]["update"] == "reverted")
        self.assertFalse((state / "agent-2").exists())
        self.assertEqual(d.proxy(self.url), b"through-lite")
        # Abrupt death during probation must boot the previous pair.
        publish_part(3, ["agent"])
        stage(3)
        wait_slot("trial", 1)
        until(lambda: (state / "trial.ok").exists())
        d.proc.kill()
        d.proc.wait()
        d.proc = None
        d.start()
        wait_slot("reverted", 1)
        until(lambda: d.status()["telemetry"]["lite"]["update"] == "reverted")
        self.assertEqual(d.proxy(self.url), b"through-lite")
        # Both executable files replaced, rollback kept available.
        publish_part(4, ["core", "agent"])
        stage(4)
        wait_slot("committed", 4)
        self.assertEqual(read(state / "slots.json")["previous"]["sequence"], 1)
        self.assertEqual(d.proxy(self.url), b"through-lite")
        d.stop()
        subprocess.run([AGENT, "rollback", "--state", state], check=True)
        d.start()
        wait_slot("reverted", 1)
        until(lambda: d.status()["telemetry"]["lite"]["update"] == "reverted")
        self.assertEqual(read(state / "slots.json")["highest"], 4)
        self.assertEqual(d.proxy(self.url), b"through-lite")
        # A tampered binary cannot pass a valid manifest check.
        bundle = publish_part(5, ["agent"])
        (bundle / "sb-easy-lite").write_bytes(b"z" * (bundle / "sb-easy-lite").stat().st_size)
        stage(5)
        until(lambda: d.status()["telemetry"]["lite"]["update"] == "failed")
        self.assertEqual(read(state / "slots.json")["highest"], 4)
        self.assertFalse((state / "agent-5").exists())
        self.assertEqual(d.proxy(self.url), b"through-lite")
        # A mismatched signature cannot authorize any executable.
        d.stop()
        broken = publish_part(6, ["agent"])
        (broken / "manifest.sig").write_bytes(b"bad")
        (state / "status.json").unlink()
        self.c.update(settings={"lite": {"release": 6}})
        d.start()
        until(lambda: d.status()["telemetry"]["lite"]["update"] == "failed")
        self.assertEqual(read(state / "slots.json")["highest"], 4)
        self.assertFalse((state / "agent-6").exists())
        self.assertEqual(d.proxy(self.url), b"through-lite")
        # Correct signatures cannot authorize another architecture or an
        # expired manifest, even with an otherwise valid executable.
        for sequence in (7, 8):
            folder = publish_part(sequence, ["agent"])
            path = folder / "manifest.json"
            manifest = read(path)
            if sequence == 7:
                manifest["target"] = "android-arm64"
            else:
                manifest["expires"] = int(time.time()) - 1
            write(path, manifest)
            subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", key, "-out", folder / "manifest.sig", path],
                check=True,
            )
            changed = self.c.update(settings={"lite": {"release": sequence}})
            d.refresh()
            until(
                lambda changed=changed: (
                    d.status()["config_etag"] == changed["etag"]
                    and d.status()["telemetry"]["lite"]["update"] == "failed"
                )
            )
            self.assertEqual(read(state / "slots.json")["highest"], 4)
            self.assertFalse((state / f"agent-{sequence}").exists())
        # A later cold boot must also notice a corrupted installed core.
        d.stop()
        (state / "core-1").write_bytes(b"flash corruption")
        self.c.update(settings={"lite": {"release": 4}})
        d.start()
        wait_slot("reverted", 0)
        until(lambda: d.status()["running"] and d.status()["center_reachable"])
        self.assertEqual(read(state / "slots.json")["highest"], 4)
        self.assertEqual(d.proxy(self.url), b"through-lite")


if __name__ == "__main__":
    unittest.main(verbosity=2)
