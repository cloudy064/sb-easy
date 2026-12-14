#!/usr/bin/env python3
"""No host routing changes. Create a gateway, a phone and a test ISP in three new namespaces."""

import contextlib
import io
import ipaddress
import os
import secrets
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from common import ROOT, RUNTIME, Center, Device, files, stop, until

sys.path.insert(0, str(ROOT / "lite"))
from device import Device as Installer

AP4, PHONE4, WAN4, WEB4 = "10.77.0.1", "10.77.0.2", "192.0.2.1", "192.0.2.2"
AP6, PHONE6, WAN6, WEB6 = "2001:db8:1::1", "2001:db8:1::2", "2001:db8:2::1", "2001:db8:2::2"
SCRIPT = Path(__file__).resolve()


def dns_response(data):
    return (
        data[:2]
        + bytes.fromhex("81800001000100000000")
        + data[12:]
        + bytes.fromhex("c00c000100010000003c0004")
        + socket.inet_aton(WEB4)
    )


class Responder(socketserver.BaseRequestHandler):
    def handle(self):
        udp = isinstance(self.request, tuple)
        data = self.request[0] if udp else self.request.recv(8192)
        if self.server.server_address[1] == 53:
            msg = dns_response(data if udp else data[2:])
            if not udp:
                msg = struct.pack("!H", len(msg)) + msg
        else:
            msg = self.client_address[0].encode() + b" " + data
        if udp:
            self.request[1].sendto(msg, self.client_address)
        else:
            self.request.sendall(msg)


def serve():
    for addr in (WEB4, WEB6):
        for kind in (socketserver.ThreadingTCPServer, socketserver.ThreadingUDPServer):
            for port in (8200, 8201, 53):

                class Server(kind):
                    allow_reuse_address = True
                    address_family = socket.AF_INET6 if ":" in addr else socket.AF_INET

                server = Server((addr, port), Responder)
                threading.Thread(target=server.serve_forever, daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()


def run(*args):
    return subprocess.check_output(args, text=True)


@contextlib.contextmanager
def peer(iface, other, gateway, remote, gateway6, remote6):
    ns = subprocess.Popen(["unshare", "-n", "sleep", "300"])
    prefix = ["nsenter", "-t", str(ns.pid), "-n"]
    try:
        until(lambda: os.stat(f"/proc/{ns.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino)
        run("ip", "link", "add", iface, "type", "veth", "peer", "name", other)
        run("ip", "link", "set", other, "netns", str(ns.pid))
        run(*prefix, "ip", "link", "set", "lo", "up")
        for pre, dev, addr, v6 in [([], iface, gateway, gateway6), (prefix, other, remote, remote6)]:
            run(*pre, "ip", "link", "set", dev, "up")
            run(*pre, "ip", "addr", "add", addr + "/24", "dev", dev)
            run(*pre, "ip", "-6", "addr", "add", v6 + "/64", "dev", dev, "nodad")
        run(*prefix, "ip", "route", "add", "default", "via", gateway)
        run(*prefix, "ip", "-6", "route", "add", "default", "via", gateway6)
        yield prefix
    finally:
        stop(ns)


def request(addr, port, proto):
    udp = proto == "udp"
    msg = b"lite-isolated-echo"
    if port == 53:
        msg = bytes.fromhex("512301000001000000000000") + b"\x04lite\x04test\x00\x00\x01\x00\x01"
        if not udp:
            msg = struct.pack("!H", len(msg)) + msg
    with socket.socket(
        socket.AF_INET6 if ":" in addr else socket.AF_INET,
        socket.SOCK_DGRAM if udp else socket.SOCK_STREAM,
    ) as sock:
        sock.settimeout(3)
        try:
            sock.connect((addr, port))
            sock.sendall(msg)
            data = sock.recv(4096)
        except (TimeoutError, OSError):
            return "blocked"
        if port == 53:
            return "dns" if data[-4:] == socket.inet_aton(WEB4) else "wrong dns"
        return data.split(b" ")[0].decode() if data else "blocked"


def firewall():
    state = []
    for command in ("iptables-save", "ip6tables-save"):
        state += [line for line in run(command).splitlines() if line.startswith(("-A ", ":SBL"))]
    for version in ("-4", "-6"):
        state += run("ip", version, "rule", "show").splitlines()
        state += [
            line
            for line in run("ip", version, "route", "show", "table", "all").splitlines()
            if "20952" in line
        ]
    return state


def failure_paths():
    # A pre-existing chain must survive a refused install unchanged. Then
    # force a failure halfway through the IPv6 setup after IPv4 succeeded.
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        command = ["/bin/sh", RUNTIME / "network.sh", "up", "tproxy", "closed", "hotspot0"]
        original = firewall()

        class Probe(Installer):
            def shell(self, script, **kwargs):
                return subprocess.check_output(["/bin/sh", "-c", script], timeout=20)

        # The PC tool must leave route tables and firewall rules untouched.
        with contextlib.redirect_stdout(io.StringIO()):
            capabilities = Probe("lab").gateway_checks()
        assert {"forward4", "forward6", "policy", "filter", "mangle"} <= capabilities
        assert firewall() == original
        run("iptables", "-N", "SBL_GUARD")
        run("iptables", "-A", "SBL_GUARD", "-j", "RETURN")
        occupied = firewall()
        assert subprocess.run(command, cwd=root, capture_output=True, check=False).returncode
        assert firewall() == occupied
        run("iptables", "-D", "SBL_GUARD", "-j", "RETURN")
        run("iptables", "-X", "SBL_GUARD")
        wrapper = root / "ip6tables"
        wrapper.write_text(
            '#!/bin/sh\ncase "$*" in *"-I PREROUTING"*) exit 71;; esac\nexec '
            + shutil.which("ip6tables")
            + ' "$@"\n'
        )
        wrapper.chmod(0o700)
        env = dict(os.environ, PATH=temp + ":" + os.environ["PATH"])
        assert subprocess.run(command, cwd=root, env=env, check=False).returncode == 71
        assert not (root / "network.active").exists()
        assert firewall() == original
        print("PASS reserved-chain conflict and failed partial IPv6 install left original rules intact")


def exercise(root, center, phone, mode):
    def ask(addr, port, proto):
        return run(*phone, sys.executable, SCRIPT, "ask", addr, str(port), proto).strip()

    before = firewall()
    bootstrap = center.create()
    center.update(
        patch={
            "route": {"rules": [{"port": [8201], "action": "reject"}]},
            "dns": {"servers": [{"type": "udp", "tag": "lab", "server": WEB4}]},
        }
    )
    (root / "web").mkdir()
    (root / "web" / "index.html").write_text("admin ok")
    password = secrets.token_hex(14)
    with (
        files(root / "web", AP4) as admin,
        Device(
            root,
            bootstrap,
            ingress=mode,
            interfaces=["hotspot0", "usbtest0"],
            listen=AP4,
            username="test",
            password=password,
        ) as device,
    ):
        device.ready()

        def admin_ok():
            return (
                run(*phone, "curl", "-q", "--noproxy", "*", "--max-time", "3", "-fsS", admin)
                == "admin ok"
            )

        assert admin_ok()
        for kind in ("http", "socks5h"):
            command = [
                *phone,
                "curl",
                "-q",
                "--noproxy",
                "",
                "-fsS",
                "--max-time",
                "4",
                "--proxy",
                f"{kind}://{AP4}:{device.port}",
                "--config",
                "-",
                admin,
            ]
            denied = subprocess.run(command, input="", capture_output=True, text=True, check=False)
            assert denied.returncode != 0
            allowed = subprocess.run(
                command,
                input=f'proxy-user = "test:{password}"\n',
                capture_output=True,
                text=True,
                check=True,
            )
            assert allowed.stdout == "admin ok"
        assert "iif usbtest0 " in run("ip", "-4", "rule", "show")
        if mode == "tproxy":
            assert ask(AP4, 17891, "tcp") == "blocked"
        for target, gateway, admin_ip in [(WEB4, WAN4, AP4), (WEB6, WAN6, AP6)]:
            for proto in ("tcp", "udp"):
                real = ask(target, 8200, proto)
                print(mode, target, proto, "observed source", real, flush=True)
                assert ipaddress.ip_address(real) == ipaddress.ip_address(gateway), (
                    mode,
                    target,
                    proto,
                    real,
                )
                assert ask(target, 8201, proto) == "blocked", (mode, proto, "policy was bypassed")
                assert ask(admin_ip, 53, proto) == "dns", (mode, proto, "DNS interception failed")
        until(lambda: center.telemetry()["down_total"] > 0, description="forwarded bytes")
        previous = device.status()["core_pid"]
        supervisor = Path(f"/proc/{device.proc.pid}/task/{device.proc.pid}/children")
        worker = int(supervisor.read_text().split()[0])
        os.kill(worker, signal.SIGSTOP)
        try:
            os.kill(previous, signal.SIGKILL)
            # Give the client time to send an actual packet while forwarding
            # is unavailable. Closed mode must not silently return to the ISP.
            assert ask(WEB4, 8200, "tcp") == "blocked"
            assert admin_ok()
        finally:
            os.kill(worker, signal.SIGCONT)
        until(
            lambda: device.status()["core_pid"] not in (0, previous), timeout=15, description="restart"
        )
        assert ask(WEB4, 8200, "tcp") == WAN4
        assert admin_ok()
        # Check repair after the OS removes an ingress rule.
        args = ["ip", "-4", "rule", "del", "pref", "9052", "iif", "hotspot0"]
        if mode == "tproxy":
            args += ["fwmark", "0x20000000/0x20000000"]
        run(*args, "lookup", "20952")
        device.refresh()
        until(lambda: "9052:" in run("ip", "-4", "rule", "show"), description="repair")
        until(lambda: ask(WEB4, 8200, "tcp") == WAN4, description="traffic after repair")
    assert before == firewall(), (before, firewall())
    assert ask(WEB4, 8201, "tcp") == PHONE4
    print(mode, "management, traffic, recovery, repair and cleanup passed", flush=True)


def lab(modes):
    # Refuse direct invocation in an existing network namespace.
    assert (
        os.environ.get("LITE_NEW_NS")
        and str(os.stat("/proc/self/ns/net").st_ino) != os.environ["LITE_NEW_NS"]
    )
    assert socket.if_nameindex() == [(1, "lo")], "expected a fresh isolated namespace"
    run("ip", "link", "set", "lo", "up")
    run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    with (
        peer("hotspot0", "wifi0", AP4, PHONE4, AP6, PHONE6) as phone,
        peer("uplink0", "server0", WAN4, WEB4, WAN6, WEB6) as wan,
    ):
        server = subprocess.Popen(
            [*wan, sys.executable, SCRIPT, "serve"], stdout=subprocess.PIPE, text=True
        )
        try:
            assert server.stdout.readline().strip() == "ready"
            assert run(*phone, sys.executable, SCRIPT, "ask", WEB4, "8201", "tcp").strip() == PHONE4
            failure_paths()
            for mode in modes:
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    try:
                        with Center(root) as center:
                            exercise(root, center, phone, mode)
                    except Exception:
                        if (root / "device.log").exists():
                            print((root / "device.log").read_text()[-900:])
                        raise
        finally:
            stop(server)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "serve":
        serve()
    elif args and args[0] == "ask":
        print(request(args[1], int(args[2]), args[3]))
    elif args and args[0] == "lab":
        lab(args[1:])
    else:
        assert set(args) <= {"tun", "tproxy"}
        os.environ["LITE_NEW_NS"] = str(os.stat("/proc/self/ns/net").st_ino)
        os.execvp(
            "unshare",
            ["unshare", "-Urn", sys.executable, str(SCRIPT), "lab", *(args or ["tun", "tproxy"])],
        )
