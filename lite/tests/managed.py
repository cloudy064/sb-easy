#!/usr/bin/env python3
"""Default managed profile, assignment, local rule CDN, proxy and offline cached rules."""

import subprocess
import tempfile
from pathlib import Path

from common import AGENT, Center, Device, files, read, until, write
from failover import proxy


def test(root):
    web = root / "web"
    web.mkdir()
    (web / "index.html").write_text("direct")
    rules = root / "rules"
    rules.mkdir()
    (rules / "meta@sing").mkdir()
    with Center(root) as center, files(web) as url, proxy("A") as (first, a), proxy("B") as (second, b):
        first.set()
        second.set()
        auth = center.create(False)

        def add(n):
            return center.api.request(
                "/api/proxy/nodes",
                {
                    "tag": n["tag"],
                    "node_type": n["type"],
                    "server": n["server"],
                    "server_port": n["server_port"],
                    "protocol_config": {},
                },
            )["id"]

        add(a)
        selected = add(b)
        center.api.request(center.path + "/outbounds", {"node_ids": [selected]}, "PUT")
        # Validate the exact production snapshot syntax, including @sing CDN URLs.
        initial = center.config()
        tags = [n["tag"] for n in initial["config"]["outbounds"]]
        assert "A" not in tags and "B" in tags
        check = root / "check"
        check.mkdir(mode=0o700)
        write(check / "confirmed.json", initial)
        subprocess.run([AGENT, "check", "--state", check], timeout=20, check=True)
        # Exercise the same remote-rule mechanism locally, including first boot
        # and a cold restart with the control plane AND the rule origin offline.
        with files(rules) as cdn:
            remote = initial["config"]["route"]["rule_set"]
            assert len(remote) == 3
            for rule in remote:
                filename = rule["tag"] + ".json"
                write(
                    rules / "meta@sing" / filename,
                    {"version": 3, "rules": [{"domain": ["unused.invalid"]}]},
                )
                rule.update(format="source", url=cdn + "/meta@sing/" + filename)
            center.update(patch={"route": {"rule_set": remote}})
            state = root / "device"
            with Device(root, auth, probe_url=url) as device:
                device.ready()
                until(lambda: device.status()["telemetry"]["lite"]["node"] == "B")
                live = read(state / "running.json")
                assert live["route"]["final"] == "Proxy"
                assert next(n for n in live["outbounds"] if n["tag"] == "auto")["outbounds"] == ["B"]
                assert device.proxy(url) == b"direct"
                changed = center.update(settings={"lite": {"mode": "proxy"}})
                device.refresh()
                until(lambda: device.status()["config_etag"] == changed["etag"])
                assert device.proxy(url) == b"B"
                assert device.proxy(url, socks=True) == b"B"
                direct = center.update(settings={"lite": {"mode": "direct"}})
                device.refresh()
                until(lambda: device.status()["config_etag"] == direct["etag"])
                assert device.proxy(url) == b"direct"
                assert len(read(state / "running.json")["outbounds"]) == 1
                normal = center.update(settings={"selector_selections": {"Proxy": "B"}})
                device.refresh()
                until(lambda: device.status()["config_etag"] == normal["etag"])
                assert device.proxy(url) == b"direct"
                assert (state / "rules.db").stat().st_size > 0
        center.stop()
        (state / "status.json").unlink(missing_ok=True)
        with Device(root) as device:
            device.port = read(state / "options.json")["port"]
            until(lambda: device.status()["running"] and not device.status()["center_reachable"])
            assert device.proxy(url) == b"direct"
            assert device.status()["config_etag"] == normal["etag"]
        print(
            "PASS actual managed profile, node assignment, rules, forced outbound, direct and offline rule cache"
        )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp))
