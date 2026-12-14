#!/usr/bin/env python3
"""Two local CONNECT test servers. Responses identify the actual egress.

Use --managed to exercise the production auto group's three minute cadence.
No connection to an outside website is made.
"""

import argparse
import concurrent.futures
import contextlib
import socketserver
import tempfile
import threading
import time
from pathlib import Path

from common import Center, Device, port, until


class Responder(socketserver.StreamRequestHandler):
    def headers(self):
        for _ in range(45):
            if self.rfile.readline(4096) in (b"", b"\r\n"):
                return

    def handle(self):
        self.request.settimeout(5)
        try:
            line = self.rfile.readline(4096)
            self.headers()
            if not line.startswith(b"CONNECT 127.0.0.1:") or not self.server.ok.is_set():
                return
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            line = self.rfile.readline(4096)
            self.headers()
            if line.startswith(b"HEAD "):
                self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            elif line.startswith(b"GET "):
                self.wfile.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"
                    + self.server.name
                )
        except OSError:
            pass


@contextlib.contextmanager
def proxy(name):
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Responder) as server:
        server.ok = threading.Event()
        server.name = name.encode()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield (
                server.ok,
                {
                    "type": "http",
                    "tag": name,
                    "server": "127.0.0.1",
                    "server_port": server.server_address[1],
                },
            )
        finally:
            server.shutdown()
            thread.join()


def test(root, managed, trigger):
    with Center(root) as center, proxy("A") as (first, a), proxy("B") as (second, b):
        url = "http://127.0.0.1:" + str(port()) + "/"
        tag = "auto" if managed else "lab"
        first.set()
        auth = center.create()
        group = {
            "type": "urltest",
            "tag": tag,
            "outbounds": ["A", "B"],
            "interval": "24h" if managed else "2s",
            "idle_timeout": "24h",
            "url": url,
        }
        selector = {"type": "selector", "tag": "Proxy", "outbounds": [tag, "A", "B"], "default": tag}
        center.update(patch={"outbounds": [a, b, group, selector]})
        with Device(root, auth) as device:
            device.ready()

            def current():
                return device.status()["telemetry"]["lite"]["node"]

            until(lambda: current() == "A", description="first upstream")
            core = device.status()["core_pid"]
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                assert all(
                    x == b"A" for x in pool.map(lambda i: device.proxy(url, socks=i % 2), range(64))
                )
            started = time.monotonic()
            print("PASS 64 TCP requests used A. Moving service to B.", flush=True)
            second.set()
            first.clear()
            if trigger:
                # A real failed dial expedites a health check. The original
                # request must not be replayed on a different upstream.
                device.proxy(url, expect=False)
            until(
                lambda: current() == "B",
                timeout=390 if managed and not trigger else 18,
                description="automatic failover",
            )
            assert device.proxy(url) == b"B" and device.proxy(url, socks=True) == b"B"
            assert device.status()["core_pid"] == core
            print(
                "PASS switched to B without restarting, after %.2f s" % (time.monotonic() - started),
                flush=True,
            )
            # A forced choice must stay pinned. Failure cannot silently fall back to direct.
            state = center.update(settings={"selector_selections": {"Proxy": "A"}})
            device.refresh()
            until(lambda: device.status()["config_etag"] == state["etag"])
            assert current() == "A"
            device.proxy(url, expect=False)
            first.set()
            assert device.proxy(url) == b"A"
            print("PASS manual selection pins A, failed requests resume after recovery")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--managed", action="store_true")
    parser.add_argument(
        "--trigger", action="store_true", help="Fail a client request to trigger immediate rechecking"
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp), args.managed, args.trigger)
