"""Local-only fixtures. Never use the developer's running agent or real credentials."""

import contextlib
import functools
import http.server
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "c/tests"))
from config_sync_e2e import Api, port

BUILD = ROOT / "build/lite"
DEFAULT_RUNTIME = BUILD / "linux-amd64/runtime"
RUNTIME = Path(os.environ.get("LITE_RUNTIME", DEFAULT_RUNTIME)).resolve()
AGENT = RUNTIME / "sb-easy-lite"
SERVER = Path(os.environ.get("LITE_CENTER", ROOT / "build/c-lite-center/sb-easy-c-server")).resolve()


def read(path):
    return json.loads(path.read_text())


def write(path, data):
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(data))
    tmp.chmod(0o600)
    tmp.replace(path)


def until(test, timeout=18, description="condition"):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        try:
            value = test()
            if value:
                return value
        except (FileNotFoundError, ConnectionError, TimeoutError, KeyError, urllib.error.URLError):
            pass
        time.sleep(0.12)
    raise AssertionError(f"Timeout waiting for {description}")


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=18)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


class Files(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


@contextlib.contextmanager
def files(root, address="127.0.0.1", tls=None):
    server = http.server.ThreadingHTTPServer((address, 0), functools.partial(Files, directory=str(root)))
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield ("https" if tls else "http") + f"://{address}:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def profile():
    return {
        "name": "Default",
        "mode": "full",
        "template": {
            "log": {"level": "debug", "output": "must-not-be-used.log"},
            "inbounds": [{"type": "mixed", "listen": "0.0.0.0", "listen_port": 7890}],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "direct", "tag": "other"},
                {
                    "type": "selector",
                    "tag": "Proxy",
                    "outbounds": ["direct", "other"],
                    "default": "direct",
                },
            ],
            "route": {"final": "Proxy", "rules": []},
            "experimental": {"clash_api": {"external_controller": "0.0.0.0:9090"}},
        },
    }


class Center:
    def __init__(self, root, public=None, addr=None):
        self.root = root
        self.server = None
        self.port = port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.bind = addr or f"127.0.0.1:{self.port}"
        # A concurrent Android build or emulator shutdown can stall the
        # disposable SQLite fixture. Never retry a non-idempotent admin PUT.
        self.api = Api(self.url, timeout=10)
        self.public = public or self.url
        self.stack = contextlib.ExitStack()
        self.log = self.stack.enter_context((root / "server.log").open("ab"))

    def start(self):
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.root),
            "BIND_ADDR": self.bind,
            "DATABASE_URL": "sqlite:" + str(self.root / "panel.db"),
            "MIGRATIONS_DIR": str(ROOT / "migrations"),
            "JWT_SECRET": "isolated-lite-center-secret",
            "ADMIN_PASSWORD": "test-only-lite-password",
            "SINGBOX_MANAGED": "false",
            "SUBSCRIPTION_AUTO_REFRESH": "false",
            "PUBLIC_SERVER": self.public,
            "STATIC_DIR": str(ROOT / "frontend/dist"),
            "LOG_LEVEL": "warn",
        }
        self.server = subprocess.Popen(
            [SERVER], env=env, cwd=self.root, stdout=self.log, stderr=subprocess.STDOUT
        )
        until(lambda: self.api.request("/api/health"), description="isolated center")
        self.api.token = self.api.request("/api/auth/login", {"password": env["ADMIN_PASSWORD"]})[
            "token"
        ]

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *_):
        try:
            self.stop()
        finally:
            self.stack.close()

    def stop(self):
        stop(self.server)
        self.server = None

    def create(self, full=True):
        if full:
            self.api.request("/api/hosts/profiles/default", profile(), "PUT")
        self.host = self.api.request(
            "/api/hosts",
            {"name": "F50 Lab", "profile_id": "default", "capabilities": {"runs_singbox": True}},
        )
        self.path = "/api/hosts/" + self.host["id"]
        self.code = self.api.request(self.path + "/enrollment-codes", {})["code"]
        return {"server": self.public, "code": self.code}

    def config(self):
        return self.api.request(self.path + "/config-state")

    def update(self, settings=None, patch=None):
        state = self.config()
        return self.api.request(
            self.path + "/config-state",
            {
                "base_version": state["base_version"],
                "patch_version": state["patch_version"],
                "patch": state["patch"] if patch is None else patch,
                "agent_settings": state["agent_settings"] if settings is None else settings,
            },
            "PUT",
        )

    def telemetry(self):
        return self.api.request(self.path + "/telemetry")


class Device:
    def __init__(self, root, bootstrap=None, **options):
        self.root = root
        self.state = root / "device"
        self.state.mkdir(mode=0o700, exist_ok=True)
        self.port = options.get("port", port())
        self.proc = None
        self.stack = contextlib.ExitStack()
        self.log = self.stack.enter_context((root / "device.log").open("ab"))
        if bootstrap:
            write(
                self.state / "options.json",
                dict({"port": self.port, "interval": 2, "model": "F50"}, **options),
            )
            write(self.state / "bootstrap.json", bootstrap)

    def start(self):
        self.proc = subprocess.Popen(
            [AGENT, "run", "--state", self.state],
            cwd=self.root,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )

    def stop(self):
        stop(self.proc)
        if self.proc:
            assert self.proc.returncode == 0, self.proc.returncode
        self.proc = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *_):
        try:
            self.stop()
        finally:
            self.stack.close()

    def status(self):
        assert self.proc and self.proc.poll() is None, "Lite exited, see device.log"
        return read(self.state / "status.json")

    def ready(self):
        until(
            lambda: self.status()["running"] and self.status()["center_reachable"],
            description="Lite ready",
        )
        return self.status()

    def refresh(self):
        self.proc.send_signal(signal.SIGUSR1)

    def proxy(self, url, socks=False, expect=True):
        proxy = ("socks5h" if socks else "http") + f"://127.0.0.1:{self.port}"
        result = subprocess.run(
            ["curl", "-q", "-sSf", "--max-time", "5", "--noproxy", "", "--proxy", proxy, url],
            capture_output=True,
            check=False,
        )
        assert (result.returncode == 0) == expect, result.stderr
        return result.stdout


def generate_tls(root):
    import ssl

    cert, key = root / "ca.pem", root / "server-key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        stderr=subprocess.DEVNULL,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return cert, context


@contextlib.contextmanager
def https_center(center):
    """Local HTTPS reverse proxy mounted at a prefix. No request bodies in logs."""
    import http.client

    cert, ctx = generate_tls(center.root)

    class Relay(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            if not self.path.startswith("/lite/api/"):
                self.send_error(404)
                return
            dest = self.path.removeprefix("/lite")
            if self.server.legacy:
                dest = dest.removesuffix("?view=lite")
            self.server.calls.append(dest.split("?", 1)[0])
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            sent = {
                k: self.headers[k]
                for k in ("Authorization", "Content-Type", "If-None-Match")
                if k in self.headers
            }
            proxy = http.client.HTTPConnection("127.0.0.1", center.port, timeout=4)
            try:
                proxy.request(self.command, dest, body, sent)
                result = proxy.getresponse()
                payload = result.read()
                self.send_response(result.status)
                for name in ("Content-Type", "ETag"):
                    if value := result.getheader(name):
                        if name == "ETag" and self.server.bad_tag:
                            value = '"' + "1" * 64 + '"'
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            except OSError:
                self.send_error(503)
            finally:
                proxy.close()

        do_GET = do_POST = do_PUT = forward

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Relay) as relay:
        relay.socket = ctx.wrap_socket(relay.socket, server_side=True)
        relay.url = f"https://127.0.0.1:{relay.server_port}/lite"
        relay.cert = cert
        relay.calls = []
        relay.legacy = False
        relay.bad_tag = False
        worker = threading.Thread(target=relay.serve_forever, daemon=True)
        worker.start()
        try:
            yield relay
        finally:
            relay.shutdown()
            worker.join()
