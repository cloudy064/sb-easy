#!/usr/bin/env python3
"""Exercise the watcher against a loopback-only fixture. Never contact a panel."""
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("watcher", Path(__file__).with_name("watch-windows-diagnostics.py"))
watcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watcher)
TOKEN = "fixture.only.private"
WHEN = "2026-12-12T10:58:09.123Z"


def report(key, reason="session"):
    logs = ["recent starts=1 timeouts=0 resets=1 launches=1", WHEN + " core.activate manual-connect",
            WHEN + " flow=1 app=ChatGPT kind=ws route=proxy event=start age_ms=0",
            WHEN + " flow=1 app=ChatGPT kind=ws route=proxy event=reset age_ms=100"]
    if reason == "incident":
        logs.append(WHEN + " diagnostics.incident marked")
    return dict(report_id=key, created_at=WHEN, app_version="0.11.3-dev", core_version="1.14.3",
                reason=reason, device={"platform": "windows"}, vpn={"phase": "RUNNING"},
                network=dict(core_running=True, tun_active=True, retry_attempt=0, missed_probes=0),
                runtime_log_count=len(logs), logs=logs)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append((self.path, self.headers.get("Authorization") == "Bearer " + TOKEN))
        status, body = self.server.responses.pop(0)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if status == 302:
            self.send_header("Location", "/must-never-visit")
        self.end_headers()
        self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())


class WatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.center = f"http://127.0.0.1:{cls.server.server_port}"
        thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls.server.shutdown)

    def setUp(self):
        self.server.requests = []
        self.server.responses = []

    def invoke(self, *flags, center=None, host="chosen-id", token=TOKEN):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output), patch.dict(os.environ, SB_EASY_ADMIN_TOKEN=token):
            try:
                status = watcher.main(["--center", center or self.center, "--host-id", host, *flags])
            except SystemExit as exit:
                status = exit.code
        self.assertNotIn(TOKEN, output.getvalue())
        return status, output.getvalue()

    def test_default_reads_only_latest_matching_windows_report(self):
        self.server.responses = [(200, [{"device": {"platform": "android"}}, report("new", "manual"), report("old")])]
        status, text = self.invoke("--allow-http")
        self.assertEqual(status, 0)
        self.assertEqual(self.server.requests, [("/api/hosts/chosen-id/diagnostics", True)])
        self.assertIn("manual phase=RUNNING", text)
        self.assertIn("event=reset", text)
        self.assertNotIn("session", text)

    def test_follow_orders_and_deduplicates_without_replaying_older_reports(self):
        initial = [report("2", "manual"), report("1", "manual")]
        later = [report("4", "incident"), report("3"), *initial]
        self.server.responses = [(200, initial), (200, later), (200, later)]
        with patch.object(watcher, "time") as clock:
            clock.monotonic.side_effect = [0, 0, 0, 10, 10, 20, 20, 900]
            status, text = self.invoke("--allow-http", "--follow")
        self.assertEqual(status, 0)
        self.assertEqual(len(self.server.requests), 3)
        headers = [line.split(" phase=")[0].split()[-1] for line in text.splitlines() if " Windows " in line]
        self.assertEqual(headers, ["manual", "session", "incident"])
        self.assertEqual(text.count("event=reset"), 1)
        self.assertEqual(text.count("recent starts="), 3)
        self.assertEqual(text.count("diagnostics.incident marked"), 1)
        self.assertEqual(watcher.FOLLOW_SECONDS, 900)

    def test_follow_recovers_after_interruption_but_stops_on_auth_failure(self):
        replies = [TimeoutError(), [report("1", "incident")], watcher.ReportError("HTTP 401")]
        with patch.object(watcher, "read_reports", side_effect=replies), patch.object(watcher.time, "sleep"):
            status, text = self.invoke("--allow-http", "--follow")
        self.assertEqual(status, 1)
        self.assertIn("diagnostics.incident marked", text)
        self.assertIn("HTTP 401", text)

    def test_rejects_unsafe_inputs_before_any_request(self):
        for args, kwargs in [
            ([], {}), (["--allow-http"], dict(host="a/../b")), (["--allow-http"], dict(token="")),
            (["--allow-http"], dict(token=TOKEN + "\r\nextra")),
            (["--allow-http", "--token", TOKEN], {}),
            (["--allow-http"], dict(center=self.center + "/api?token=" + TOKEN)),
            (["--allow-http"], dict(center=self.center.replace("://", "://" + TOKEN + "@"))),
        ]:
            self.assertEqual(self.invoke(*args, **kwargs)[0], 2)
        self.assertEqual(self.server.requests, [])

    def test_rejects_redirect_errors_oversize_and_invalid_json_without_echo(self):
        self.server.responses = [(302, TOKEN), (403, TOKEN), (200, b"not-json"),
                                 (200, [None] * 21), (200, b"[]" + b" " * 4096)]
        with patch.object(watcher, "MAX_BODY", 256):
            for _ in range(5):
                self.assertEqual(self.invoke("--allow-http")[0], 1)
        self.assertEqual(self.server.requests, [("/api/hosts/chosen-id/diagnostics", True)] * 5)

    def test_untrusted_fields_and_non_timeline_lines_are_never_displayed(self):
        row = report("fixture")
        rows = [{**row, **bad} for bad in [
            {"reason": TOKEN}, {"device": {"platform": "android"}}, {"created_at": WHEN + "\n"},
            {"vpn": {"phase": "\x1b[31mRUNNING"}}, {"core_version": TOKEN}, {"network": {}},
            {"logs": [WHEN + " core.activate " + TOKEN], "runtime_log_count": 1},
            {"logs": [WHEN + " core.launch run\x1b[2J"], "runtime_log_count": 1},
            {"logs": [row["logs"][-1] + "\n" + TOKEN], "runtime_log_count": 1},
        ]]
        self.server.responses = [(200, rows)]
        status, text = self.invoke("--allow-http")
        self.assertEqual(status, 0)
        self.assertNotIn("\x1b", text)
        self.assertNotIn(WHEN, text)


if __name__ == "__main__":
    unittest.main()
