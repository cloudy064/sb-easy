#!/usr/bin/env python3
"""Exercise real sing-box node dials with synthetic DNS, proxy and direct exits.

Usage: python3 android/scripts/test-node-dns.py SING_BOX RENDER [KOTLIN_FIXTURE_DIR]
Use --prepare FIXTURE_DIR RENDER before JVM tests for the managed round trip.
No TUN, external network, persistent config or node credentials are used.
"""
import copy
import json
from pathlib import Path
import socket
from socketserver import StreamRequestHandler, ThreadingTCPServer
import struct
import subprocess
import sys
import tempfile
import threading
import time

LOOPBACK = '127.0.0.1'
SPECIAL, NORMAL = 'a.nodes.example.test', 'b.other.example.test'
RESOLVER = 'resolver.example.test'
WEB, OTHER, DIRECT = 'proxy.example.test', 'other.example.test', 'direct.example.test'


def word(value):
    return struct.pack('!H', value)


def hostname(name):
    return b''.join(bytes([len(label)]) + label.encode() for label in name.split('.')) + b'\0'


def answer(query, private):
    offset = 12
    labels = []
    while query[offset]:
        size = query[offset]
        labels.append(query[offset + 1:offset + size + 1].decode())
        offset += 1 + size
    name = '.'.join(labels)
    question = query[12:offset + 5]
    qtype = int.from_bytes(question[-4:-2], 'big')

    def record(kind, data):
        return b'\xc0\x0c' + struct.pack('!HHIH', kind, 1, 2, len(data)) + data

    rcode, reply, authority = 0, b'', b''
    if private and name != SPECIAL:
        rcode = 5  # REFUSED
    elif not private and name == SPECIAL:
        reply = record(5, hostname('empty.example.test'))
        authority = record(6, hostname('ns.example.test') + hostname('hostmaster.example.test')
                           + struct.pack('!IIIII', 1, 1, 1, 1, 1))
    elif qtype == 1:
        reply = record(1, socket.inet_aton(LOOPBACK))
    header = query[:2] + struct.pack('!HHHHH', 0x8180 | rcode, 1, bool(reply), bool(authority), 0)
    return name, header + question + reply + authority


class Handler(StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        kind = self.server.kind
        if kind in ('boot', 'private'):
            while length := self.rfile.read(2):
                data = self.rfile.read(int.from_bytes(length, 'big'))
                name, reply = answer(data, kind == 'private')
                self.server.events.append((kind, name))
                self.wfile.write(word(len(reply)) + reply)
            return
        if kind != 'direct':
            version, methods = self.rfile.read(2)
            assert version == 5 and 0 in self.rfile.read(methods)
            self.wfile.write(b'\x05\x00')
            assert self.rfile.read(4) == b'\x05\x01\x00\x03'
            dst = self.rfile.read(self.rfile.read(1)[0]).decode()
            self.rfile.read(2)
            self.server.events.append((kind, dst))
            self.wfile.write(b'\x05\x00\x00\x01' + socket.inet_aton(LOOPBACK) + word(0))
        while self.rfile.readline(1024) not in (b'', b'\r\n'):
            pass
        body = kind.encode()
        self.wfile.write(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n' % len(body) + body)


def request(port, name, destination):
    with socket.create_connection((LOOPBACK, port), 5) as client:
        client.sendall(b'\x05\x01\x00')
        stream = client.makefile('rb')
        assert stream.read(2) == b'\x05\x00'
        client.sendall(b'\x05\x01\x00\x03' + bytes([len(name)]) + name.encode() + word(destination))
        head = stream.read(4)
        if len(head) < 4 or head[1] != 0:
            return None
        stream.read({1: 4, 4: 16}[head[3]] + 2)
        client.sendall(b'GET / HTTP/1.1\r\nHost: ' + name.encode() + b'\r\n\r\n')
        return stream.read().split(b'\r\n\r\n')[-1].decode()


def server_config(renderer, directory):
    source = {'mode': 'managed', 'host': {'capabilities': {'platform': 'android'}},
              'nodes': [{'type': 'socks', 'tag': 'A', 'server': SPECIAL, 'server_port': 1080,
                         'protocol_config': {'_sb_node_dns': {'resolver': 'source', 'servers': [
                             {'tag': 'source', 'type': 'tcp', 'server': RESOLVER, 'server_port': 8053}]}}},
                        {'type': 'socks', 'tag': 'B', 'server': NORMAL, 'server_port': 1080}],
              'profile': {'route': {'default_domain_resolver': {'server': 'bootstrap', 'strategy': 'prefer_ipv4'}},
                          'dns': {'servers': [{'type': 'tcp', 'tag': 'bootstrap', 'server': LOOPBACK}]}}}
    path = directory / 'request.json'
    path.write_text(json.dumps(source))
    return json.loads(subprocess.check_output([renderer, 'render', path]))


def tag(ref):
    return ref if isinstance(ref, str) else ref['server']


def exercise(binary, source, ports, events, directory, case):
    nodes = {n.get('server'): copy.deepcopy(n) for n in source['outbounds']}
    a, b = nodes[SPECIAL], nodes[NORMAL]
    assert 'domain_resolver' not in b
    a['server_port'], b['server_port'] = ports['A'], ports['B']
    fallback = source['route']['default_domain_resolver']
    definitions = {s['tag']: s for s in source['dns']['servers']}
    special = copy.deepcopy(definitions[tag(a['domain_resolver'])])
    assert special['type'] == 'tcp' and special['server'] == RESOLVER and special['server_port'] == 8053
    assert 'detour' not in special
    special['server_port'] = ports['private']
    # Replace only the DNS wire endpoints and OS-specific inbound/route plumbing.
    # Keep generated resolver tags, options, node hosts and bootstrap dependencies.
    bootstrap = {tag(fallback), tag(special['domain_resolver'])}
    assert all('detour' not in definitions[name] and name != special['tag'] for name in bootstrap)
    servers = [{'tag': name, 'type': 'tcp', 'server': LOOPBACK, 'server_port': ports['boot']}
               for name in sorted(bootstrap)] + [special]
    if case == 'rules-only':
        del a['domain_resolver']
    if case == 'global':
        fallback = special['tag']
    with socket.socket() as listener:
        listener.bind((LOOPBACK, 0))
        port = listener.getsockname()[1]
    config = {
        'log': {'level': 'debug', 'timestamp': False},
        'inbounds': [{'type': 'socks', 'listen': LOOPBACK, 'listen_port': port}],
        'outbounds': [a, b, {'type': 'direct', 'tag': 'direct'}],
        'dns': {'servers': servers, 'rules': [
            {'domain_suffix': ['nodes.example.test'], 'action': 'route', 'server': special['tag']}]},
        'route': {'default_domain_resolver': fallback, 'final': 'direct', 'rules': [
            {'domain': [WEB], 'outbound': a['tag']}, {'domain': [OTHER], 'outbound': b['tag']}]}}
    events.clear()
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen([binary, 'run', '-c', 'stdin'], cwd=directory, stdin=subprocess.PIPE,
                                   stdout=log, stderr=log)
        try:
            process.stdin.write(json.dumps(config).encode())
            process.stdin.close()
            for _ in range(200):
                assert process.poll() is None, 'sing-box startup failed'
                try:
                    with socket.create_connection((LOOPBACK, port), 0.2):
                        break
                except OSError:
                    time.sleep(0.02)
            if case == 'rules-only':
                assert request(port, WEB, 80) is None
                assert ('boot', SPECIAL) in events and ('private', SPECIAL) not in events
            elif case == 'global':
                assert request(port, OTHER, 80) is None
                assert ('private', NORMAL) in events
            else:
                assert request(port, WEB, 80) == 'A'
                assert request(port, OTHER, 80) == 'B'
                assert request(port, DIRECT, ports['direct']) == 'direct'
                assert {('boot', RESOLVER), ('private', SPECIAL), ('boot', NORMAL),
                        ('A', WEB), ('B', OTHER)} <= set(events)
                assert ('boot', SPECIAL) not in events
                assert not any(k == 'private' and n != SPECIAL for k, n in events)
        finally:
            process.terminate()
            process.wait(timeout=5)
        log.seek(0)
        output = log.read().lower()
        if case == 'rules-only':
            assert b'empty result' in output or b'no such host' in output
        elif case == 'global':
            assert b'refused' in output
        else:
            assert b'lookup failed' not in output
    print('PASS', case)


def main():
    if sys.argv[1] == '--prepare':
        fixtures = Path(sys.argv[2])
        fixtures.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            source = server_config(Path(sys.argv[3]).resolve(), Path(tmp))
            (fixtures / 'c-node-dns.json').write_text(json.dumps(source))
        return
    binary, renderer = (Path(arg).resolve() for arg in sys.argv[1:3])
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        ports, events, workers = {}, [], []
        try:
            for kind in ('boot', 'private', 'A', 'B', 'direct'):
                server = ThreadingTCPServer((LOOPBACK, 0), Handler)
                server.kind, server.events, server.daemon_threads = kind, events, True
                ports[kind] = server.server_address[1]
                threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
                workers.append(server)
            source = server_config(renderer, directory)
            for case in ('rules-only', 'global', 'managed'):
                exercise(binary, source, ports, events, directory, case)
            if len(sys.argv) == 4:
                for name in ('node-dns', 'managed-node-dns', 'managed-c-node-dns'):
                    mobile = json.loads((Path(sys.argv[3]) / (name + '.json')).read_text())
                    exercise(binary, mobile, ports, events, directory, 'android-' + name)
        finally:
            for server in workers:
                server.shutdown()
                server.server_close()


if __name__ == '__main__':
    main()
