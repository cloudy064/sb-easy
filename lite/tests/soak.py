#!/usr/bin/env python3
"""Measure a local release runtime through idle, load, outage and recovery.

Uses an isolated copy of the binaries, disposable loopback center and a small
HTTP origin. Sampled RSS is an upper bound because shared pages count twice.
"""

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

import common
from common import RUNTIME, Center, Device, files, until

CLOCK_TICKS = os.sysconf("SC_CLK_TCK")


def resources(launcher, core):
    worker = int((Path(f"/proc/{launcher}/task/{launcher}/children")).read_text().split()[0])
    ticks = rss = descriptors = 0
    for pid in (launcher, worker, core):
        proc = Path("/proc") / str(pid)
        stat = (proc / "stat").read_text().split()
        # Include finished children of each process, such as policy checks.
        ticks += sum(map(int, stat[13:17]))
        rss += int(stat[23]) * os.sysconf("SC_PAGE_SIZE") // 1024
        descriptors += len(list((proc / "fd").iterdir()))
    return (ticks, rss, descriptors)


def batch(url, proxy, socks, n=12):
    args = [
        "curl",
        "-q",
        "--parallel",
        "--parallel-max",
        "5",
        "--parallel-immediate",
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "6",
        "--noproxy",
        "",
        "--proxy",
        ("socks5h" if socks else "http") + "://127.0.0.1:" + str(proxy),
        "--write-out",
        "%{http_code}:%{size_download}\n",
    ]
    result = subprocess.run(
        args + ["--output", "/dev/null", url] * n, capture_output=True, timeout=20, check=False
    )
    assert result.returncode == 0 and result.stdout.splitlines() == [b"200:32768"] * n, result.stderr[
        :150
    ]
    return n


def measure(tmp, seconds, idle, pause=1.9):
    shutil.copytree(RUNTIME, tmp / "runtime")
    common.AGENT = tmp / "runtime/sb-easy-lite"
    web = tmp / "web"
    web.mkdir()
    (web / "index.html").write_bytes(os.urandom(32768))
    results = {
        "seconds_requested": seconds,
        "sha256": {
            k: hashlib.sha256((tmp / "runtime" / k).read_bytes()).hexdigest()
            for k in ("sb-easy-lite", "sing-box", "network.sh")
        },
    }
    with files(web) as url, Center(tmp) as center, Device(tmp, center.create(), interval=60) as dev:
        dev.ready()
        start = time.monotonic()

        def elapsed():
            return time.monotonic() - start

        def sample():
            state = dev.status()
            assert state["running"] and not state["last_error"], state["last_error"]
            return resources(dev.proc.pid, state["core_pid"])

        initial = sample()
        idle_samples = [initial]
        while elapsed() < idle:
            time.sleep(min(5, max(0, idle - elapsed())))
            idle_samples.append(sample())
        results.update(
            idle_seconds=round(elapsed(), 2),
            idle_cpu_percent=round(
                (idle_samples[-1][0] - initial[0]) / CLOCK_TICKS / elapsed() * 100, 4
            ),
            idle_peak_rss_kib=max(row[1] for row in idle_samples),
            idle_fds=idle_samples[-1][2],
        )
        print("Idle", results, flush=True)
        assert results["idle_cpu_percent"] < 1 and results["idle_peak_rss_kib"] < 51200
        core = dev.status()["core_pid"]
        samples = []
        requests = 0
        minute = 0
        interrupted = False
        while elapsed() < seconds:
            if not interrupted and elapsed() >= idle + (seconds - idle) * 0.40:
                center.stop()
                dev.refresh()
                until(lambda: not dev.status()["center_reachable"], timeout=15)
                requests += batch(url, dev.port, False)
                killed = time.monotonic()
                os.kill(core, signal.SIGKILL)
                until(lambda core=core: dev.status()["core_pid"] not in (0, core), timeout=15)
                core = dev.status()["core_pid"]
                requests += batch(url, dev.port, True)
                results["offline_recovery_seconds"] = round(time.monotonic() - killed, 2)
                print("Offline recovery", results["offline_recovery_seconds"], "s", flush=True)
                center.start()
                dev.refresh()
                until(lambda: dev.status()["center_reachable"] and not dev.status()["last_error"])
                interrupted = True
            socks = requests // 12 % 2 == 1
            try:
                count = batch(url, dev.port, socks)
            except (AssertionError, subprocess.TimeoutExpired):
                print(
                    "Unexpected batch failure after",
                    requests,
                    "requests at",
                    round(elapsed(), 2),
                    "s, SOCKS",
                    socks,
                    "original process alive",
                    Path(f"/proc/{core}/status").exists(),
                    "restarts",
                    dev.status()["telemetry"]["lite"]["restarts"],
                    flush=True,
                )
                print((dev.state / "events.log").read_text()[-1024:], flush=True)
                raise
            requests += count
            assert dev.status()["core_pid"] == core, "unexpected core restart"
            samples.append(sample())
            if elapsed() // 60 > minute:
                minute = int(elapsed() // 60)
                print(
                    "Elapsed",
                    round(elapsed()),
                    "s, requests",
                    requests,
                    "RSS KiB",
                    samples[-1][1],
                    "descriptors",
                    samples[-1][2],
                    flush=True,
                )
            time.sleep(min(pause, max(0, seconds - elapsed())))
        results.update(
            elapsed=round(elapsed(), 1),
            requests=requests,
            bytes=requests * 32768,
            peak_rss_kib=max(row[1] for row in samples),
            last_rss_kib=samples[-1][1],
            peak_fds=max(row[2] for row in samples),
            last_fds=samples[-1][2],
            log_bytes=sum(f.stat().st_size for f in dev.state.glob("events*.log")),
        )
        assert results["last_fds"] <= results["idle_fds"] + 8
        assert results["log_bytes"] <= 1024 * 1024
        assert interrupted
    print("PASS", json.dumps(results, sort_keys=True), flush=True)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=1800)
    parser.add_argument("--idle", type=int, default=130)
    parser.add_argument("--pause", type=float, default=1.9, help="Delay between batches in seconds")
    parser.add_argument("--result", type=Path)
    args = parser.parse_args()
    if args.idle < 10 or args.seconds < args.idle + 30 or args.pause < 0:
        parser.error("allow 10s or more idle, at least 30s of traffic and a nonnegative delay")
    with tempfile.TemporaryDirectory() as scratch:
        result = measure(Path(scratch), args.seconds, args.idle, args.pause)
    if args.result:
        args.result.write_text(json.dumps(result, indent=2) + "\n")
