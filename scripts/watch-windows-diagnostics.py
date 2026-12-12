#!/usr/bin/env python3
"""只读查看指定 Windows 设备主动上传的最新诊断摘要。

通过环境变量 SB_EASY_ADMIN_TOKEN 提供已有的中心会话令牌，账号需有该设备的读取权限。
联调期间仅显示新报告的状态、计数和新增事件。时间为 UTC，加 8 小时即北京时间。
"""
import argparse
import http.client
import json
import os
import re
import sys
import time
from urllib.parse import urlsplit

MAX_BODY = 1024 * 1024
FOLLOW_SECONDS = 15 * 60
POLL_SECONDS = 10
UTC = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z"
SUMMARY = re.compile(r"recent starts=[0-9]{1,10} timeouts=[0-9]{1,10} resets=[0-9]{1,10} launches=[0-9]{1,10}")
FLOW = (r"flow=[1-9][0-9]{0,19} app=(?:ChatGPT|Codex|SSH|RustDesk|other) kind=(?:ws|other) "
        r"route=(?:proxy|direct|tunnel|unknown) "
        r"event=(?:start|upload-end|download-end|reset|timeout|cancelled|eof|error|closed) age_ms=[0-9]{1,20}")
CORE = (r"core\.activate (?:manual-connect|command-reload|command-restart|managed-config|"
        r"local-settings|recovery|update-resume|rollback)|network\.change keep-running|"
        r"connection\.(?:start|stop) (?:begin|ok)|core\.stop (?:forced|graceful)|core\.launch run|"
        r"core\.probe-miss CORE_HEALTH_(?:TIMEOUT|FAILED)|core\.probe-recovered running|"
        r"core\.loss (?:CORE_HEALTH_(?:IDENTITY|EXITED|TIMEOUT|FAILED)|process-exit|other)|"
        r"subscription\.refresh apply|routing\.(?:set|group_set) ok|(?:interface|network) observed|"
        r"(?:core|service) ready|diagnostics\.incident marked")
EVENT = re.compile(rf"{UTC} (?:{FLOW}|{CORE})")
VERSION = r"[0-9]{1,3}(?:\.[0-9]{1,3}){2}"
PHASES = ("UNENROLLED", "STOPPED", "STARTING", "RUNNING", "ROLLING_BACK", "DEGRADED", "UNKNOWN")


class ReportError(Exception):
    pass


def read_reports(center, host_id, token):
    # http.client never follows redirects or forwards the session to an environment proxy.
    client = http.client.HTTPSConnection if center.scheme == "https" else http.client.HTTPConnection
    connection = client(center.hostname, center.port, timeout=5)
    try:
        connection.request("GET", f"/api/hosts/{host_id}/diagnostics", headers={
            "Authorization": "Bearer " + token, "Accept": "application/json", "Cache-Control": "no-store"})
        with connection.getresponse() as response:
            if response.status != 200:
                raise ReportError(f"中心请求失败（HTTP {response.status}）。请检查地址、会话和设备读取权限。")
            if response.headers.get_content_type() != "application/json":
                raise ReportError("中心未返回 JSON 诊断列表。")
            data = response.read(MAX_BODY + 1)
    finally:
        connection.close()
    if len(data) > MAX_BODY:
        raise ReportError("诊断列表超过读取上限。")
    reports = json.loads(data.decode("utf-8"))
    if not isinstance(reports, list) or len(reports) > 20:
        raise ReportError("诊断列表格式错误。")
    return reports


def windows_report(row):
    # The endpoint also stores generic free-form device logs. Only emit fixed
    # timeline records, never fields taken verbatim from another report type.
    if not isinstance(row, dict) or row.get("device") != {"platform": "windows"}:
        return None
    if row.get("reason") not in ("manual", "session", "incident"):
        return None
    fields = {"report_id": r"[A-Za-z0-9_-]{1,80}", "created_at": UTC,
              "app_version": VERSION + r"(?:-dev)?", "core_version": VERSION}
    if not all(isinstance(row.get(k), str) and re.fullmatch(pattern, row[k]) for k, pattern in fields.items()):
        return None
    vpn, network, logs = row.get("vpn"), row.get("network"), row.get("logs")
    if not isinstance(vpn, dict) or vpn.get("phase") not in PHASES or not isinstance(network, dict):
        return None
    if not all(type(network.get(k)) is bool for k in ("core_running", "tun_active")):
        return None
    if not all(type(network.get(k)) is int and 0 <= network[k] <= 1_000_000 for k in ("retry_attempt", "missed_probes")):
        return None
    if not isinstance(logs, list) or not 1 <= len(logs) <= 180:
        return None
    if type(row.get("runtime_log_count")) is not int or row["runtime_log_count"] != len(logs):
        return None
    for index, line in enumerate(logs):
        if not isinstance(line, str) or not (EVENT.fullmatch(line) or (index == 0 and SUMMARY.fullmatch(line))):
            return None
    header = (f"{row['created_at']} Windows {row['app_version']} core={row['core_version']} {row['reason']} "
              f"phase={vpn['phase']} running={network['core_running']} tun={network['tun_active']} "
              f"retry={network['retry_attempt']} missed={network['missed_probes']}")
    return row["report_id"], header, logs


def watch(center, host_id, token, follow):
    # The center returns the newest report first. Mark the whole initial page
    # seen so the second poll does not replay the preceding 19 reports.
    deadline = time.monotonic() + FOLLOW_SECONDS
    seen = set()
    previous_lines = set()
    initial = True
    retries = 0
    while time.monotonic() < deadline:
        try:
            rows = read_reports(center, host_id, token)
        except (OSError, http.client.IncompleteRead):
            if not follow or retries >= 2:
                raise
            retries += 1
            print("暂时无法连接中心，稍后重试。", file=sys.stderr)
            time.sleep(min(POLL_SECONDS, max(0, deadline - time.monotonic())))
            continue
        retries = 0
        pending = []
        for row in rows:
            report = windows_report(row)
            if report and report[0] not in seen:
                seen.add(report[0])
                pending.append(report)
        if initial and not pending:
            print("暂无符合格式的 Windows 诊断报告。", flush=True)
        for _, header, lines in pending[:1] if initial else reversed(pending):
            new = [line for line in lines if line.startswith("recent ") or line not in previous_lines]
            print("\n".join([header, *new]), flush=True)
            previous_lines = set(lines)
        if not follow:
            return
        initial = False
        time.sleep(min(POLL_SECONDS, max(0, deadline - time.monotonic())))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--center", required=True, help="管理中心根地址，包含协议和端口")
    parser.add_argument("--host-id", required=True, help="只读取这一台受管设备")
    parser.add_argument("--follow", action="store_true", help="每 10 秒检查一次，最长 15 分钟")
    parser.add_argument("--allow-http", action="store_true", help="确认允许明文传输会话令牌和诊断摘要")
    args, extra = parser.parse_known_args(argv)
    if extra:
        parser.error("不支持的参数。授权令牌只能通过环境变量提供。")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", args.host_id):
        parser.error("请提供单个设备 ID。")
    try:
        center = urlsplit(args.center)
        if (center.scheme not in ("https", "http") or not center.hostname or center.port == 0
                or center.path not in ("", "/") or center.username is not None
                or re.search(r"[\x00-\x20\x7f\\?#%]", args.center)):
            raise ValueError
    except ValueError:
        parser.error("中心地址只能包含协议、主机名和端口。")
    if center.scheme == "http" and not args.allow_http:
        parser.error("HTTP 会明文传输会话令牌和诊断摘要。确认接受后添加 --allow-http。")
    token = os.environ.get("SB_EASY_ADMIN_TOKEN", "")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,8192}", token):
        parser.error("请通过环境变量 SB_EASY_ADMIN_TOKEN 提供已有的中心会话令牌。")
    try:
        watch(center, args.host_id, token, args.follow)
    except ReportError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        print("无法读取诊断报告，请检查网络、证书和中心响应。", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
