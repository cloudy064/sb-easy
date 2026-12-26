#!/usr/bin/env python3
"""Measure a local production build with the C server's real static-file handling."""
import argparse
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path, help="Path to sb-easy-c-server")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{sock.getsockname()[1]}"
        origin = "http://" + address
        # Do not inherit real credentials, an engine endpoint or a database.
        env = dict(
            PATH=os.environ["PATH"], HOME=temp, BIND_ADDR=address, PUBLIC_SERVER=origin,
            DATABASE_URL=f"sqlite:{temp}/panel.db", MIGRATIONS_DIR=str(ROOT / "migrations"),
            STATIC_DIR=str(ROOT / "frontend/dist"), JWT_SECRET=secrets.token_hex(32),
            ADMIN_PASSWORD=secrets.token_hex(24), WG_ENABLED="false", SINGBOX_MANAGED="false",
            SUBSCRIPTION_AUTO_REFRESH="false", LOG_LEVEL="warn",
        )
        with subprocess.Popen([args.server.resolve()], cwd=temp, env=env, stdout=subprocess.DEVNULL) as server:
            try:
                client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                for _ in range(150):
                    if server.poll() is not None:
                        raise RuntimeError("Benchmark server exited during setup")
                    try:
                        with client.open(origin + "/api/health", timeout=0.4) as response:
                            if response.status == 200:
                                break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise TimeoutError("Benchmark server did not become healthy")
                subprocess.run(
                    ["node", "frontend/benchmarks/list-benchmark.mjs", "frontend/dist"],
                    env={**os.environ, "SB_EASY_BENCH_ORIGIN": origin}, check=True, cwd=ROOT,
                )
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()


if __name__ == "__main__":
    main()
