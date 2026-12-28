"""Exercise the platform worker with the same framed protocol as the panel."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time


def probe(path, kind, server, options=None):
    node = {"tag": "example", "type": kind, "server": server, "server_port": 443,
            "protocol_config": options or {}}
    data = json.dumps(node).encode()
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(10)
        stream.connect(str(path))
        stream.sendall(struct.pack("!I", len(data)) + data)
        return struct.unpack("!i", stream.recv(4, socket.MSG_WAITALL))[0]


def check(directory, binary, available):
    path = directory / "probe.sock"
    env = dict(os.environ, SINGBOX_BIN=str(binary))
    errors = tempfile.TemporaryFile()
    worker = subprocess.Popen([sys.argv[1], str(path)], env=env, stderr=errors)
    try:
        for _ in range(200):
            if path.is_socket() or worker.poll() is not None:
                break
            time.sleep(0.01)
        assert path.is_socket() and path.stat().st_mode & 0o077 == 0
        latency = probe(path, "socks", "working.example")
        if available:
            assert latency >= 0
            assert probe(path, "socks", "t.example.com") == -1
            assert probe(path, "unknown", "working.example") == -2
            metadata = {"resolver": {"server": "source", "strategy": "prefer_ipv4"},
                        "servers": [{"type": "tcp", "tag": "source",
                                     "server": "resolver.example.test", "server_port": 8053}]}
            assert probe(path, "socks", "bound.example.test", {"_sb_node_dns": metadata}) >= 0
            for label, result in (("empty", -3), ("refused", -4), ("timeout", -5), ("missing", -6),
                                  ("connect", -1), ("target", -1)):
                assert probe(path, "socks", f"{label}.example.test") == result, label
            assert probe(path, "socks", "bound.example.test", {"domain_resolver": "absent"}) == -6
            metadata["servers"][0]["domain_resolver"] = "source"
            assert probe(path, "socks", "bound.example.test", {"_sb_node_dns": metadata}) == -7
            assert probe(path, "socks", "pending.example.test") == -5
        else:
            assert latency == -2
    finally:
        worker.terminate()
        worker.wait(timeout=5)
        errors.seek(0)
        assert b"stderr-private-marker" not in errors.read()
        errors.close()


if __name__ == "__main__":
    fixture = Path(__file__).resolve().parent / "fixtures" / "probe-sing-box.py"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, binary in (("installed", fixture), ("missing", root / "absent")):
            directory = root / name
            directory.mkdir()
            check(directory, binary, binary == fixture)
