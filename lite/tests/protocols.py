#!/usr/bin/env python3
"""Test Lite against a full local sing-box in an isolated loopback namespace."""

import argparse
import http.server
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path

from common import Center, Device, generate_tls, port, stop, until, write

PROTOCOLS = (
    "http",
    "socks",
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "anytls",
    "hysteria",
    "hysteria2",
    "tuic",
)


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        payload = self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def pair(protocol, cert):
    local = port()
    incoming = {"type": protocol, "tag": protocol, "listen": "127.0.0.1", "listen_port": local}
    outgoing = {"type": protocol, "tag": protocol, "server": "127.0.0.1", "server_port": local}
    password = secrets.token_hex(16)
    if protocol == "shadowsocks":
        extra = {"method": "aes-128-gcm", "password": password}
        incoming.update(extra)
        outgoing.update(extra)
    else:
        if protocol in ("http", "socks"):
            credentials = {"username": "local", "password": password}
        elif protocol in ("vmess", "vless"):
            credentials = {"uuid": str(uuid.uuid4())}
        elif protocol == "tuic":
            credentials = {"uuid": str(uuid.uuid4()), "password": password}
        elif protocol == "hysteria":
            credentials = {"auth_str": password}
            incoming.update(up_mbps=20, down_mbps=20)
            outgoing.update(up_mbps=20, down_mbps=20)
        else:
            credentials = {"password": password}
        incoming.update(users=[credentials])
        outgoing.update(credentials)
    if protocol in ("trojan", "anytls", "hysteria", "hysteria2", "tuic"):
        incoming["tls"] = {"enabled": True, "certificate_path": "ca.pem", "key_path": "server-key.pem"}
        outgoing["tls"] = {"enabled": True, "server_name": "127.0.0.1", "certificate": cert.read_text()}
    return incoming, outgoing


def exercise(root, binary):
    cert, _ = generate_tls(root)
    upstream, client = [], []
    routes, outbounds, expected = [], [], {}
    for i, protocol in enumerate(PROTOCOLS, start=2):
        source = f"127.0.0.{i}"
        incoming, outgoing = pair(protocol, cert)
        while any(row["listen_port"] == incoming["listen_port"] for row in upstream):
            incoming, outgoing = pair(protocol, cert)
        upstream.append(incoming)
        client.append(outgoing)
        expected[protocol] = source.encode()
        routes.append({"inbound": [protocol], "outbound": source})
        outbounds.append({"type": "direct", "tag": source, "inet4_bind_address": source})
    write(
        root / "upstream.json",
        {
            "log": {"disabled": True},
            "inbounds": upstream,
            "outbounds": outbounds,
            "route": {"rules": routes},
        },
    )
    client.append(
        {"type": "selector", "tag": "Proxy", "outbounds": list(PROTOCOLS), "default": PROTOCOLS[0]}
    )
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server, Center(root) as center:
        url = f"http://127.0.0.1:{server.server_port}/"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        node = subprocess.Popen([binary, "run", "-c", "upstream.json"], cwd=root)
        try:
            bootstrap = center.create()
            center.update(patch={"outbounds": client})
            with Device(root, bootstrap, interval=60) as d:
                d.ready()
                for protocol in PROTOCOLS:
                    assert node.poll() is None
                    update = center.update(settings={"selector_selections": {"Proxy": protocol}})
                    d.refresh()
                    until(
                        lambda tag=update["etag"]: d.status()["config_etag"] == tag, description=protocol
                    )
                    for socks in (False, True):
                        assert d.proxy(url, socks=socks) == expected[protocol], protocol
                    print("PASS", protocol, "via HTTP and SOCKS, confirmed by origin", flush=True)
        finally:
            stop(node)
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sing_box", type=Path, help="Full reference sing-box executable, version 1.14.3")
    args = parser.parse_args()
    if not os.environ.get("LITE_PROTOCOL_NS"):
        os.environ["LITE_PROTOCOL_NS"] = str(os.stat("/proc/self/ns/net").st_ino)
        os.execvp("unshare", ["unshare", "-Urn", sys.executable, *sys.argv])
    assert str(os.stat("/proc/self/ns/net").st_ino) != os.environ["LITE_PROTOCOL_NS"]
    assert socket.if_nameindex() == [(1, "lo")]
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp), args.sing_box.resolve(strict=True))
