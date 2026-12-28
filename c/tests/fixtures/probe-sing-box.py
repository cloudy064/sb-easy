#!/usr/bin/env python3
"""Offline sing-box CLI fixture for the platform latency route contracts."""
import json
import sys
import time

if sys.argv[1:] != ["-c", "stdin", "tools", "--outbound", "probe", "fetch", "https://www.gstatic.com/generate_204"]:
    sys.exit(127)
config = json.load(sys.stdin)
outbound, = config["outbounds"]
if outbound["tag"] != "probe" or outbound["type"] == "direct" or "_sb_node_dns" in outbound:
    sys.exit(127)
host = outbound["server"]
if host == "bound.example.test":
    servers = {server["tag"]: server for server in config["dns"]["servers"]}
    ref = outbound["domain_resolver"]
    assert ref["strategy"] == "prefer_ipv4"
    selected = servers[ref["server"]]
    assert selected["type"] == "tcp" and selected["server"] == "resolver.example.test"
    assert selected["server_port"] == 8053 and "detour" not in selected
    assert servers[selected["domain_resolver"]]["type"] == "local"
    assert selected["domain_resolver"] == config["route"]["default_domain_resolver"]
    sys.exit(0)
if set(config) != {"outbounds"}:
    sys.exit(127)
diagnostics = {
    "empty.example.test": "empty result",
    "refused.example.test": "rcode: REFUSED",
    "timeout.example.test": "context deadline exceeded",
    "connect.example.test": "dial tcp: connection refused",
}
if host in diagnostics:
    # Larger than a pipe buffer. A classifier must drain while the child runs.
    if host == "empty.example.test":
        sys.stderr.write("x" * 131072 + "\n")
    sys.stderr.write(f"stderr-private-marker dns: lookup failed for {host}: {diagnostics[host]}")
    sys.exit(1)
if host == "target.example.test":
    sys.stderr.write("dns: lookup failed for unrelated.example.test: empty result")
    sys.exit(1)
if host == "missing.example.test":
    sys.stderr.write("domain resolver not found: example")
    sys.exit(1)
if host == "pending.example.test":
    print(f"dns: lookup domain {host}", file=sys.stderr, flush=True)
    time.sleep(12)  # The outer deadline expires before the resolver's own timer.
    sys.exit(1)
if host == "t.example.com":
    sys.exit(1)
