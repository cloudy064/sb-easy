#!/usr/bin/env python3
"""Install or configure sb-easy Lite on one explicitly selected Android device.

A user-authorized ADB connection and a granted root shell are required for
installation and configuration. Requires an existing Magisk installation.
"""

import argparse
import hashlib
import io
import json
import re
import secrets
import shlex
import subprocess
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

MODULE = "/data/adb/modules/sb_easy_lite"
STATE = "/data/adb/sb-easy-lite"
SHELL = "/system/bin/sh"
ARCH = {"arm64-v8a": "android-arm64", "armeabi-v7a": "android-arm", "x86_64": "android-amd64"}
SUPPORTED = {"bootstrap.json", "options.json", "ca.pem", "update.pem"}
INSTALL_DIR = "/data/adb"


class ProvisionError(Exception):
    pass


def json_file(raw):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ProvisionError("JSON 中有重复字段。")
        return result

    if len(raw) > 8192:
        raise ProvisionError("JSON 文件超过 8 KiB。")
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ProvisionError("需要 JSON 对象。")
    return data


def bootstrap(path):
    data = json_file(path.read_bytes())
    if set(data) != {"server", "code"} or not all(
        isinstance(v, str) and v and all(c.isprintable() and not c.isspace() for c in v)
        for v in data.values()
    ):
        raise ProvisionError("请使用管理页下载的 bootstrap.json。")
    url = data["server"]
    parts = urlsplit(url)
    if (
        not parts.hostname
        or any(c in url for c in "?#@\\")
        or len(url) > 1024
        or len(data["code"]) > 2048
        or not (
            url.startswith("https://")
            or (parts.port and url.startswith(("http://127.0.0.1:", "http://[::1]:")))
        )
    ):
        raise ProvisionError("管理中心需要 HTTPS，只有本机测试地址可以用 HTTP。")
    return json.dumps(data, ensure_ascii=False).encode()


def public_pem(path, public_key):
    raw = path.read_bytes()
    header = b"PUBLIC KEY" if public_key else b"CERTIFICATE"
    if (
        len(raw) > (4096 if public_key else 1024 * 1024)
        or b"PRIVATE KEY" in raw
        or b"-----BEGIN " + header + b"-----" not in raw
    ):
        raise ProvisionError("请选择 PEM 格式的公钥或 CA 证书，禁止传入私钥。")
    cmd = (
        ["openssl", "pkey", "-pubin", "-text", "-noout"] if public_key else ["openssl", "x509", "-noout"]
    )
    check = subprocess.run(cmd, input=raw, capture_output=True, timeout=10, check=False)
    if check.returncode or (public_key and b"prime256v1" not in check.stdout):
        raise ProvisionError("证书或公钥无效，升级需要 ECDSA P-256 公钥。")
    return raw


def summary(data):
    metrics = data.get("telemetry", {}).get("lite", {})
    print(
        "服务",
        "运行中" if data.get("daemon") else "已停止",
        "· 内核",
        "运行中" if data.get("running") else "未启动",
        "· 管理中心",
        "已连接" if data.get("daemon") and data.get("center_reachable") else "未连接",
    )
    if metrics:
        print(
            "接入",
            metrics.get("ingress"),
            "· 模式",
            metrics.get("mode"),
            "· 常驻内存",
            round(metrics.get("rss_kib", 0) / 1024, 1),
            "MiB",
            "· 升级",
            metrics.get("update"),
            "#" + str(metrics.get("sequence", 0)),
        )
    if data.get("last_error"):
        print("最近事件", data["last_error"])


class Device:
    def __init__(self, serial):
        if not serial or serial.startswith("-"):
            raise ProvisionError("需要指定 adb devices 中的设备序列号。")
        self.adb = ["adb", "-s", serial, "shell", "-T"]

    def shell(self, script, data=b"", root=True, allowed=(0,)):
        remote = ("su -c " + shlex.quote(script)) if root else script
        result = subprocess.run(
            [*self.adb, remote], input=data, capture_output=True, timeout=145, check=False
        )
        if result.returncode not in allowed:
            # Neither stdout nor stderr can safely be forwarded during setup.
            raise ProvisionError("设备命令失败。请检查 ADB 授权、root 授权、模块状态和配置文件。")
        return result.stdout

    def root(self, script, **kwargs):
        return self.shell(
            f"""set -eu
umask 077
[ "$(id -u)" = 0 ]
M={MODULE}
D={STATE}
[ ! -L "$D" ] && [ -f "$M/ctl.sh" ] || exit 1
ctl() {{ {SHELL} "$M/ctl.sh" "$1"; }}
"""
            + script,
            **kwargs,
        )

    def inspect(self):
        info = (
            self.shell(
                "getprop ro.product.cpu.abi; getprop ro.build.version.sdk; getprop ro.product.model; "
                "ls -1 /sys/class/net 2>/dev/null || ip -o link show 2>/dev/null || true",
                root=False,
            )
            .decode()
            .splitlines()
        )
        abi, api, model = info[:3]
        names = re.findall(
            r"^(?:\d+: )?([A-Za-z][A-Za-z0-9_.-]{0,14})(?=[:@]|$)", "\n".join(info[3:]), re.MULTILINE
        )
        print("型号", model, "· Android API", api, "· 架构", abi, "· 安装包", ARCH.get(abi, "暂不支持"))
        print("网卡", ", ".join(n for n in names if n != "lo"))
        print("请分别打开 Wi-Fi 热点、USB 共享并确认下游网卡。不要选蜂窝上联网卡。")

    def gateway_checks(self):
        # Report only capabilities. Neither route/rule contents nor private
        # settings leave the device. This works before module installation.
        output = self.shell(
            """
[ "$(id -u)" = 0 ] || exit 1
has_tables() {
    iptables -w 2 -t "$1" -S >/dev/null 2>&1 &&
    ip6tables -w 2 -t "$1" -S >/dev/null 2>&1
}
command -v magisk >/dev/null && echo magisk
if [ -c /dev/tun ] || [ -c /dev/net/tun ]; then echo tun; fi
if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = 1 ]; then echo forward4; fi
if [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)" = 1 ]; then echo forward6; fi
if ip -4 rule show >/dev/null 2>&1 && ip -6 rule show >/dev/null 2>&1; then echo policy; fi
for table in filter nat mangle; do
    if has_tables "$table"; then echo "$table"; fi
done
if grep -qx TPROXY /proc/net/ip_tables_targets 2>/dev/null &&
   grep -qx TPROXY /proc/net/ip6_tables_targets 2>/dev/null; then echo tproxy; fi
echo checked
"""
        )
        available = set(output.decode().splitlines())
        if "checked" not in available:
            raise ProvisionError("网关检查未完成，请检查 root 授权。")
        for key, title in (
            ("magisk", "Magisk 命令"),
            ("tun", "TUN 设备"),
            ("forward4", "IPv4 转发已开启"),
            ("forward6", "IPv6 转发已开启"),
            ("policy", "双栈策略路由可读"),
            ("filter", "双栈防火墙 filter 表可读"),
            ("nat", "双栈防火墙 nat 表可读"),
            ("mangle", "双栈防火墙 mangle 表可读"),
            ("tproxy", "双栈 TPROXY 已加载"),
        ):
            print("已确认" if key in available else "未确认", "·", title)
        print("只检查当前状态。未加载的模块可能无法识别，接管效果需要从热点客户端验证。")
        return available

    def install_module(self, folder):
        abi, api = (
            self.shell("getprop ro.product.cpu.abi; getprop ro.build.version.sdk", root=False)
            .decode()
            .splitlines()
        )
        target = ARCH.get(abi)
        if not target or int(api) < 28:
            raise ProvisionError("暂不支持这台设备的 Android 版本或架构。")
        # Only select a release named in the supplied distribution manifest.
        matches = []
        for line in (folder / "SHA256SUMS").read_text().splitlines():
            found = re.fullmatch(
                r"([a-f0-9]{64})  (sb-easy-lite-\d+\.\d+\.\d+-" + target + r"\.zip)", line
            )
            if found:
                matches.append(found.groups())
        if len(matches) != 1:
            raise ProvisionError("请使用同一版本的完整交付目录，缺少对应架构的安装包或校验清单。")
        expected, name = matches[0]
        raw = (folder / name).read_bytes()
        if len(raw) > 32 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != expected:
            raise ProvisionError("安装包校验失败，设备未修改。")
        with zipfile.ZipFile(io.BytesIO(raw)) as package:
            if b"id=sb_easy_lite" not in package.read("module.prop").splitlines():
                raise ProvisionError("压缩包不是 sb-easy Lite 模块。")
        # Do not reboot the hotspot or interrupt an existing session.
        stage = INSTALL_DIR + "/.sb-easy-lite-" + secrets.token_hex(12) + ".zip"
        self.shell(
            f'''set -eu
umask 077
[ "$(id -u)" = 0 ]
command -v magisk >/dev/null
file={stage}
trap 'rm -f "$file"' EXIT
cat >"$file"
test "$(sha256sum "$file" | cut -d ' ' -f 1)" = "{expected}"
magisk --install-module "$file"
''',
            data=raw,
        )
        print(name, "已交给 Magisk 安装。请在方便时重启设备，随后执行 configure。")

    def status(self):
        data = json.loads(self.root("ctl status", allowed=(0, 3)))
        summary(data)
        return data

    def configure(self, args):
        files = {}
        if args.bootstrap:
            files["bootstrap.json"] = bootstrap(args.bootstrap)
            if self.root('[ ! -e "$D/device.json" ] || echo enrolled').strip():
                raise ProvisionError("设备已注册。修改网关设置时请移除 --bootstrap。")
        if args.ca:
            files["ca.pem"] = public_pem(args.ca, False)
        if args.public_key:
            files["update.pem"] = public_pem(args.public_key, True)
        if args.interface and args.ingress not in ("tun", "tproxy"):
            raise ProvisionError("指定网卡时需要同时指定 --ingress tun 或 tproxy。")
        if args.options or args.ingress or args.update_base or args.probe_url or args.bootstrap:
            if args.options:
                policy = json_file(args.options.read_bytes())
            else:
                current = self.root('if [ -f "$D/options.json" ]; then cat "$D/options.json"; fi')
                policy = json_file(current) if current else {}
            if not policy.get("model"):
                model = self.shell("getprop ro.product.model", root=False).decode().strip()
                if model and len(model.encode()) <= 96:
                    policy["model"] = model
            if args.ingress:
                policy["ingress"] = args.ingress
                policy.pop("interfaces", None)
                if args.ingress != "mixed":
                    if not args.interface:
                        raise ProvisionError("请用 --interface 明确指定至少一个下游网卡。")
                    policy["interfaces"] = args.interface
            if args.update_base:
                policy["update_base"] = args.update_base.rstrip("/")
            if args.probe_url:
                policy["probe_url"] = args.probe_url
            if policy.get("ingress") in ("tun", "tproxy"):
                for name in policy.get("interfaces", []):
                    if (
                        not isinstance(name, str)
                        or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,14}", name)
                        or name in ("lo", "sblite0")
                    ):
                        raise ProvisionError("网卡名称无效。")
                    if self.root(f"ip link show {name} >/dev/null 2>&1 || echo missing").strip():
                        raise ProvisionError("找不到网卡 " + name + "。请打开对应的共享方式后重试。")
            files["options.json"] = json.dumps(policy, ensure_ascii=False, allow_nan=False).encode()
        if not files:
            raise ProvisionError("请提供注册文件或需要修改的设置。")
        self.install(files)
        self.status()

    def install(self, files):
        # Files travel only over stdin. All paths in the shell are generated
        # locally, never interpolated from a registration code or user path.
        if not files or not set(files) <= SUPPORTED:
            raise ProvisionError("未知文件类型。")
        stage = ".provision-" + secrets.token_hex(12)
        prefix = f'T="$D/{stage}"\n'
        self.root(prefix + 'mkdir -p "$D"; chmod 700 "$D"; mkdir "$T"')
        try:
            for name, content in files.items():
                self.root(
                    prefix + f'cat >"$T/{name}"; test "$(wc -c < "$T/{name}")" -eq {len(content)}',
                    data=content,
                )
            names = " ".join(files)
            self.root(
                prefix
                + f'files="{names}"\n'
                + """
[ ! -e "$T/bootstrap.json" ] || [ ! -e "$D/device.json" ]
[ ! -e "$M/disable" ] && [ ! -e "$M/remove" ] || exit 1
"$M/bin/sb-easy-lite" check --state "$T" >/dev/null
was_running=0
if ctl status 2>/dev/null | grep -Eq '"running" *: *true'; then was_running=1; fi
mkdir "$T/before"
for file in $files; do
    if [ -f "$D/$file" ]; then cp "$D/$file" "$T/before/$file"; fi
done
restore() {
    ctl stop || return 1
    for file in $files; do
        if [ -f "$T/before/$file" ]; then mv "$T/before/$file" "$D/$file"
        else rm -f "$D/$file"; fi
    done
    ctl start
}
ctl stop
trap 'restore' EXIT
[ ! -e "$T/bootstrap.json" ] || [ ! -e "$D/device.json" ]
for file in $files; do mv "$T/$file" "$D/$file"; done
ctl start
# Keep first-time enrollment queued even if the uplink is still coming up.
# Never leave a working gateway down after an unsuccessful policy change.
if [ "$was_running" = 1 ]; then
    attempts=0
    until ctl status | grep -Eq '"running" *: *true'; do
        attempts=$((attempts+1))
        [ "$attempts" -lt 45 ] || exit 1
        sleep 1
    done
fi
trap - EXIT
"""
            )
        finally:
            self.root(prefix + 'rm -rf "$T"')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-s",
        "--serial",
        required=True,
        help="ADB serial, required even when only one device is attached",
    )
    commands = parser.add_subparsers(dest="action", required=True)
    inspect = commands.add_parser("inspect", help="Show Android version, architecture and interfaces")
    inspect.add_argument(
        "--gateway", action="store_true", help="Also check gateway prerequisites using root"
    )
    for action in ("status", "start", "stop", "restart", "refresh", "rollback", "version"):
        commands.add_parser(action)
    install = commands.add_parser("install", help="Install the matching Magisk module without rebooting")
    install.add_argument(
        "--folder",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Trusted release folder with SHA256SUMS",
    )
    apply = commands.add_parser("configure", help="Enroll or change the local gateway policy")
    apply.add_argument("--bootstrap", type=Path, help="One-time registration JSON from the admin panel")
    apply.add_argument("--options", type=Path, help="Replace the entire local policy from JSON")
    apply.add_argument("--ingress", choices=("mixed", "tun", "tproxy"))
    apply.add_argument(
        "--interface", action="append", help="Repeat for each authorized downstream interface"
    )
    apply.add_argument("--probe-url")
    apply.add_argument("--update-base")
    apply.add_argument("--public-key", type=Path)
    apply.add_argument("--ca", type=Path, help="Replace the agent CA trust store with this PEM bundle")
    args = parser.parse_args()
    try:
        device = Device(args.serial)
        if args.action == "inspect":
            device.inspect()
            if args.gateway:
                device.gateway_checks()
        elif args.action == "install":
            device.install_module(args.folder)
        elif args.action == "status":
            device.status()
        elif args.action == "configure":
            device.configure(args)
        elif args.action == "version":
            print(device.root("ctl version").decode().strip())
        else:
            device.root("ctl " + args.action)
            device.status()
    except ProvisionError as error:
        sys.exit(str(error))
    except (ValueError, TypeError, OSError, zipfile.BadZipFile, KeyError, subprocess.SubprocessError):
        sys.exit("请检查 Android 平台工具、设备连接和输入文件格式。")


if __name__ == "__main__":
    main()
