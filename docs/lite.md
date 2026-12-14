# sb-easy Lite 0.1.0

Lite 让 F50 这类设备专心做网关。管理中心负责分配节点、保存规则、切换出口和查看状态。设备负责转发、定期同步、故障恢复和本地回退。断开管理中心后，设备继续使用最近一次生效的配置。

**这是可试装版本。** 两个 ARM 版本和热点转发已分别在仿真和隔离网络中验证。F50 固件、Magisk 安装和真机热点仍需按本文验收。首次试装时保留 USB 管理通道，先验证本机代理，再单独开启热点接管。

## 选文件

**用电脑给 F50 安装时，只需下载并解压 `sb-easy-lite-0.1.0-f50-pc.zip`。** 里面有两种架构的模块、自动选包工具、说明和校验清单。电脑工具包本身不能在 Magisk 里安装。配套管理中心和源码在完整交付目录中单独提供。

在解压后的目录运行 `sha256sum -c SHA256SUMS`。Windows 可用 `Get-FileHash -Algorithm SHA256 文件名` 与清单逐项比对。请从可信渠道取得清单。

| 文件名后缀 | 用途 |
| --- | --- |
| `-android-arm64.zip` | Magisk 模块，适用于系统报告 `arm64-v8a` 的设备 |
| `-android-arm.zip` | Magisk 模块，适用于系统报告 `armeabi-v7a` 的 32 位设备 |
| `device.py` | 在电脑上检查设备、注册、设置网卡、暂停和回退 |
| `-linux-amd64.tar.gz` | x86-64 Linux 网关和可选 systemd 服务示例 |
| `-center-linux-amd64.tar.gz` | 配套的 C11 管理中心、网页和数据库迁移文件 |
| `-source.tar.gz` | 对应源码、固定的上游内核源码、Lite 依赖、构建脚本和测试 |
| `VALIDATION.md` | 本次实测结果和仍需真机确认的项目 |

## F50 快速安装

需要 Android 9 或更新版本、已正常工作的 Magisk、已授权的 ADB 和可用的 root shell。电脑上准备 Python 3.10+ 和 Android 平台工具。本文不涉及修改启动镜像或系统安全设置。

**1. 确认系统架构。** 在电脑上执行以下命令。把下面所有的 `SERIAL` 换成 `adb devices` 中对应设备的序列号。项目源码里的工具位于 `lite/device.py`，交付目录里直接使用 `device.py`。

```sh
adb devices
python3 device.py -s SERIAL inspect
```

没有屏幕的 F50 可以直接使用电脑端工具。把 `device.py`、`SHA256SUMS` 和对应架构的模块 ZIP 放在同一目录。下面的命令自动选包、在两端检查 SHA-256，并通过已有的 [Magisk 安装命令](https://topjohnwu.github.io/Magisk/tools.html#magisk) 提交安装。执行后请在方便时手动重启设备。

```sh
python3 device.py -s SERIAL install
```

设备有屏幕时，也可以在 Magisk 的「模块」中自行选择本地 ZIP 安装后重启。两种方式任选一种。无需开放管理端口或清空已有规则。

**2. 在管理中心添加设备。** 使用带 Lite 控件的配套管理中心。对外地址 `PUBLIC_SERVER` 应为设备能够访问并信任的 HTTPS 地址。管理员进入「设备」，新建设备，生成授权，点击下载 Lite 注册文件。已建好的设备也可在授权二维码窗口下载。

`bootstrap.json` 是一次性授权，包含管理中心地址和短期注册码。不要发给别人、提交到 Git 或放入模块 ZIP。注册码用过或过期后，请重新生成。

**3. 先试本机代理。** 电脑通过已授权的 ADB 执行下列命令。首次运行时，设备可能弹出 root 授权提示。工具通过标准输入传输文件，不把注册码、密钥或设备令牌写入命令行。

```sh
python3 device.py -s SERIAL configure --bootstrap ./bootstrap.json
python3 device.py -s SERIAL status
```

等待显示「服务 运行中」「内核 运行中」「管理中心 已连接」。第一次下载分流规则需要联网。确认注册后，安全删除电脑上的一次性文件。设备会自动删除已成功兑换的注册文件。变更设置时无需再传入它。已注册的设备会拒绝再次注册。

默认仅在设备自己的 `127.0.0.1:17890` 提供 HTTP 和 SOCKS5。此时连接热点的手机仍使用原来的系统转发。可以在电脑上临时转接这个端口来验证代理。以下为 POSIX shell 示例。

```sh
PORT=$(adb -s SERIAL forward tcp:0 tcp:17890)
curl -q --noproxy '' --max-time 12 -x "http://127.0.0.1:$PORT" https://example.com/
curl -q --noproxy '' --max-time 12 -x "socks5h://127.0.0.1:$PORT" https://example.com/
adb -s SERIAL forward --remove "tcp:$PORT"
```

**4. 按需接管热点。** 分别打开和关闭 Wi-Fi 热点、USB 网络共享，每次执行 `inspect` 比较网卡列表。有些固件的网卡始终存在，需要结合系统共享设置或 `ip addr` 确认接入侧。只选择供手机或电脑接入的下游网卡。不要选蜂窝上联网卡、回环网卡或已有 VPN 的虚拟网卡。

开启共享后可以用下列命令检查设备当前的转发条件。该检查需要 root 授权，只读取状态，不更改路由和防火墙规则。

```sh
python3 device.py -s SERIAL inspect --gateway
```

优先检查 TUN 设备、IPv4 和 IPv6 转发、双栈策略路由、filter 和 nat 表。使用 TPROXY 时重点检查策略路由、filter 和 mangle 表以及 TPROXY 加载状态。「未确认」可能是对应模块尚未加载。如果不确定，可以继续使用本机代理。

下面假设实际确认的 Wi-Fi 和 USB 下游网卡分别叫 `wlan0` 和 `rndis0`。名称仅作示例。只接管 Wi-Fi 时只填第一个。配置时先开启对应共享方式。

```sh
python3 device.py -s SERIAL configure --ingress tun --interface wlan0 --interface rndis0
python3 device.py -s SERIAL status
```

TUN 通过虚拟网卡处理流量。若固件没有可用的 TUN 设备，但内核支持 TPROXY，可改为以下方式。TPROXY 使用系统的透明转发功能。

```sh
python3 device.py -s SERIAL configure --ingress tproxy --interface wlan0
```

**5. 用接入热点的设备验收。** 关闭测试手机自身的手动代理和 VPN，依次检查热点管理页、域名解析、网页、UDP 应用和 IPv6。选一个能明确区分两个出口的测试服务，在管理页切换后建立新连接，核对服务端实际收到的来源和 Lite 计数。相同的公网 IP 或「在线」标志无法证明全部流量已经接管。分别测试 Wi-Fi、USB、热点重开、蜂窝断线恢复和整机重启。Android 的共享加速、运营商固件和防火墙可能使部分流量绕开系统规则。

遇到异常时可随时退回本机代理，或暂停整个模块。显式停止会卸载本模块的转发规则，系统原有共享方式可能恢复直连。

```sh
python3 device.py -s SERIAL configure --ingress mixed
python3 device.py -s SERIAL stop
python3 device.py -s SERIAL start
```

## 日常控制

在设备详情的「Lite 网关设置」中选择节点组和分流模式并保存。修改和设备差异一起保存，发生版本冲突时网页保留草稿。通过设备回执核实生效的配置。上报的默认出口代表默认组当前的选择，按规则分流时个别连接可能使用其他出口。

| 模式 | 行为 |
| --- | --- |
| 按规则分流 | 应用中心下发的路由规则和默认出口 |
| 统一出口 | 忽略普通路由规则，统一交给默认出口。若该组选择直连，流量仍然直连 |
| 全部直连 | 只启用直连出口，停止代理组测速和地理规则下载。保留已选节点供切回时使用 |

在「编辑设备」里限制可选节点。原有中心约定中，分配列表为空表示允许所有可用节点。自动组通常每 3 分钟探测，空闲后暂停周期探测。遇到实际拨号失败可提前探测，同一组最多每 15 秒触发一次。原请求会返回失败，应用需要重新发起。手选节点不会自动改成直连。只有选择自动组且至少有两个可用候选节点时，才有备用出口。

默认每 60 秒同步。配置没有变化时使用 ETag 返回空响应，避免重复传输配置。中心暂时不可达时继续使用本地配置。首次注册或没有本地缓存时，需要联网取得有效配置。流量合计从当前内核启动时算起，换配置重启内核后重新计数。监控页的速度是两次上报之间的平均值。

```sh
python3 device.py -s SERIAL refresh
python3 device.py -s SERIAL restart
python3 device.py -s SERIAL version
python3 device.py -s SERIAL status
```

在设备本地的 root shell 中也可以运行 `/system/bin/sh /data/adb/modules/sb_easy_lite/ctl.sh status`。同样支持 `start`、`stop`、`restart`、`refresh`、`version` 和 `rollback`。执行 `check` 前先停服务。暂停会跨重启保留，执行 `start` 可解除暂停。卸载请使用 Magisk。设备身份、离线配置和升级记录会保留在 `/data/adb/sb-easy-lite`，方便重装。转让设备前应在中心撤销该设备的授权，并按设备的数据清理流程清除私有状态。

## 本地策略

只允许在设备本地设置网卡、监听地址、探测地址和升级源。管理中心下发的入站、日志路径和控制端口不会直接套用到网关。Lite 使用独立的 C11 管理程序和精简代理内核，二者通过私有连接交换状态。设备上没有管理网页、Clash 控制端口、抓包功能、订阅编辑器或 Tailscale 进程。

下例展示双接口策略，请先改成实际网卡名。使用 `--options` 会整体替换本地策略。仅使用 `--ingress` 调整接管方式时，工具会保留其他本地设置。

```json
{
  "model": "F50",
  "interval": 60,
  "ingress": "tun",
  "interfaces": ["wlan0", "rndis0"],
  "fail_open": false,
  "port": 17890
}
```

```sh
python3 device.py -s SERIAL configure --options ./options.json
```

| 字段 | 默认值和限制 |
| --- | --- |
| `ingress` | 默认 `mixed`，也可选 `tun` 或 `tproxy` |
| `interfaces` | 透明转发模式需要 1 到 8 个不同的下游网卡名，`mixed` 使用空列表或省略 |
| `interval` | 默认 60 秒，可选 2 到 120 秒。短间隔会增加耗电和上报次数 |
| `fail_open` | 默认关闭。已接管后内核异常时保留转发拦截。设为 `true` 后会尝试撤掉本模块规则，可能走运营商直连 |
| `listen` | 默认只有回环地址。可额外填写设备在局域网的具体 IPv4 私有地址，必须同时设置 `username` 和 12 至 128 字节的 `password`。勿将真实口令写入命令行 |
| `port` | 本机和可选局域网代理共用。允许 1024 到 65535，保留 17891 给 TPROXY |
| `model` | 面板显示的设备型号。电脑工具默认读取安卓型号 |
| `probe_url` | 可选的 HTTPS 探测地址。建议使用自己控制的小型端点，支持 HEAD 和 GET，GET 返回 2xx 且不超过 32 KiB。更换配置时经本机代理验证，并覆盖托管自动组的探测地址 |
| `update_base` | 本地指定的 HTTPS 发布根目录。同时需要私有状态目录中的 `update.pem` 公钥 |

TUN 需要可用的虚拟网卡设备、系统已开启 IPv4 和 IPv6 转发，以及 IPv4 和 IPv6 的防火墙与 NAT 支持。TPROXY 需要内核、iptables 和 ip6tables 支持 TPROXY、mark 和 addrtype。两种方式都需要 `ip` 策略路由。脚本使用 `sblite0`、路由优先级 9052、路由表 20952 和 20953、标记位 `0x20000000` 与 `SBL_*` 专用链。发现已占用的保留规则时请先查清归属，不要清空系统防火墙。没有修改系统转发开关、SELinux、共享加速设置或全局 OUTPUT 链。

**断网保护的范围有限。** 它只在指定网卡的规则已经装好并且流量进入这些规则时生效。开机尚未接管、设备被停用、系统重置规则、硬件加速绕过或用户手动停止时，都可能使用系统原有转发。绝对禁止直连的场景，应先按实际固件独立验收这些情况。普通 DNS 的 TCP 和 UDP 53 端口会交给网关解析。应用自带的加密 DNS 仍按普通连接分流。

支持中心生成的常用 HTTP、SOCKS、Shadowsocks、VMess、VLESS、Trojan、ShadowTLS、AnyTLS、Hysteria、Hysteria2、TUIC 和直连出口，以及 selector 和 urltest 节点组。没有打包外部插件、WireGuard、Tailscale、SSH 和其他独立服务。配置体积上限为 2 MiB。无法支持的新配置会被拒绝，旧配置继续工作。没有指定 `probe_url` 时，常规配置切换检查配置语法、内核启动和控制连接，不保证新的远端节点一定可达。

如果设备使用自建证书，可用 `configure --ca ./ca-bundle.pem` 提供管理程序的完整可信 CA 集合。它会替换管理程序内置的证书集合，影响控制中心、升级下载和探测请求。不要上传私钥。代理内核的远端节点和在线规则下载仍有各自的 TLS 验证。管理中心、升级地址和探测地址均不接受内嵌账号、查询或片段。仅允许显式端口的本机回环地址用于 HTTP 实验。

## 离线与恢复

设备用户私有目录权限必须为 0700。注册凭证在 `device.json`，已确认的配置在 `confirmed.json`，上一份在 `previous.json`。本地校验和可发现意外损坏。管理员可通过 `status` 检查最近的运行摘要，或查看已轮转的 `events.log` 和 `events.previous.log`。两个事件文件合计限制在约 1 MiB。规则缓存、配置、签名升级文件另占空间。不要对外发送整个状态目录。

电脑工具调整一台正在转发的网关时会保存旧设置。新策略有效但启动失败时，例如监听端口已被占用，工具会等约 45 秒，然后恢复旧文件并重新启动。请在操作结束前保持 USB 连接。这个保护以本机服务启动为准，仍需确认热点设备能够正常上网。

遇到无法启动、无法访问节点或调整策略失败时，可按顺序排查。

1. 查看 `status` 和事件摘要。未注册时检查设备时钟、HTTPS 证书、服务器地址和注册码有效期。
2. 检查 `inspect` 输出和热点状态，先切回 `mixed`，确认本机代理可用。
3. 检查管理页的设备回执和默认出口。中心不可达时，不要删除 `device.json` 或缓存。新版本语法检查失败不会替换已确认配置，启动或探测失败会尝试恢复旧配置。同一个失败版本会等待至少一分钟再尝试，修订后的新版本可提前同步。
4. 内核退出时管理程序会尝试重启，中心离线时也会尝试从缓存恢复。配置切换和内核重启会中断已有连接。配置出错时可在中心的配置历史中恢复旧版本。程序升级问题请使用下节的版本回退。

## 签名升级

通过中心只能向设备请求一个发布序号。设备从本地指定的发布源获取清单、签名和文件。默认没有升级源和公钥，因此不会自动下载安装。以下步骤由维护者执行。

在可信电脑生成专用的 ECDSA P-256 签名密钥。私钥由发布者保管，不放进静态站、设备、代码仓库或 ZIP。

```sh
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signing.pem
openssl pkey -in signing.pem -pubout -out update.pem
python3 device.py -s SERIAL configure --update-base https://updates.example.org/lite --public-key ./update.pem
```

把示例地址换成自己的 HTTPS 静态站。设定可选的 `--probe-url` 能明确指定试运行时的测试目标。没有指定时会通过本地代理访问中心的 `/api/health`，因此该地址也要能从相应出口访问。

从源码目录构建新版本后，使用一个递增的整数发布序号。以下以第 17 版 ARM64 文件为例。脚本只在本机生成文件，不会上传。

```sh
python3 lite/build.py android-arm64
python3 lite/release.py android-arm64 17 --key /private/signing.pem --output ./public --component both --days 14
```

将生成的 `public/android-arm64/17/` 目录放到静态站对应的 `/lite/android-arm64/17/`。保持文件名和字节不变。只升级管理进程可选 `--component agent`，只升级内核可选 `--component core`。同时发布多个架构时分别构建、签名和上传。

在设备详情展开「签名升级」，输入发布序号并保存。设备会核验签名、架构、有效期、递增序号、精确长度和 SHA-256。升级文件流式写入私有目录。管理进程上限 6 MiB，代理内核上限 48 MiB。给随包程序、当前版本、上一版和下载临时文件留足空间，完整升级建议额外预留至少 100 MiB。

试运行最长 90 秒。新版本需要加载缓存、通过代理探测和中心状态上报，并再稳定运行至少 5 秒。试运行中断、启动失败或断电后会回退。后续冷启动也会校验已安装的升级文件。已回退的序号不会被重复安装。再次发布需使用更高的序号。手动回退使用以下命令。

```sh
python3 device.py -s SERIAL rollback
```

远程更新只覆盖管理进程或内核。常驻启动程序、网络脚本、信任配置和模块外壳由本地安装流程维护。重新安装模块会保留已生效的远程升级记录。更换更新源或公钥前请确认其可信。具有发布私钥的人可以授权网关执行程序。

## Linux 网关

随包程序面向 x86-64 Linux，要求 glibc 2.38 或更新版本。旧系统可在目标环境自行编译。首次使用时，用专属的普通用户启动本机代理。请在电脑上用管理中心给这台网关单独签发注册文件。

```sh
tar -xzf sb-easy-lite-0.1.0-linux-amd64.tar.gz
STATE="$HOME/.local/state/sb-easy-lite"
install -d -m 0700 "$STATE"
test ! -e "$STATE/device.json" && install -m 0600 ./bootstrap.json "$STATE/bootstrap.json"
./sb-easy-lite/bin/sb-easy-lite run --state "$STATE"
```

另开终端在同一目录查看状态。前台进程也可以用 Ctrl+C 停止。

```sh
STATE="$HOME/.local/state/sb-easy-lite"
./sb-easy-lite/bin/sb-easy-lite status --state "$STATE"
./sb-easy-lite/bin/sb-easy-lite refresh --state "$STATE"
./sb-easy-lite/bin/sb-easy-lite stop --state "$STATE"
```

停止后可以用相同形式运行 `check` 验证策略和缓存，或用 `rollback` 回退已签名的程序升级。可选的 systemd 示例使用普通用户 `sb-easy-lite`、安装目录 `/opt/sb-easy-lite` 和私有目录 `/var/lib/sb-easy-lite`。使用示例时应把注册文件放入对应的私有目录，确保文件归服务用户所有。该示例适用于本机代理。接管网卡需要另行提供网络管理权限、兼容内核和防火墙工具。

## 管理中心

已有部署应先备份数据库、配置和当前程序，使用独立的测试库验证功能。在同一版本中更新后端、网页和迁移目录，保留原有数据库、密钥、管理密码、TLS 入口和反向代理配置。对外 `PUBLIC_SERVER` 要填写设备能访问的实际 HTTPS 地址。旧中心可能缺少 Lite 状态和操作入口。设备可读取携带有效版本标识和完整配置的旧接口响应。

随附的 Linux 中心包提供独立的设备管理服务，所需的共享库包括 glibc 2.38+、OpenSSL 3、SQLite 3、libcurl 和 libyaml。它不含中心本机的内嵌代理引擎。已有部署还承担本机代理时，沿用原部署的构建方式，并加入本次的网页和后端变更。

以下 Bash 示例仅用于在本机空目录体验管理页和本机 Linux 网关。使用临时管理密码，关闭终端后不要复用这套环境。请勿直接把测试服务开放给外网。

```bash
tar -xzf sb-easy-lite-0.1.0-center-linux-amd64.tar.gz
cd sb-easy-center
umask 077
mkdir demo
export DATABASE_URL="sqlite:$PWD/demo/panel.db"
export MIGRATIONS_DIR="$PWD/migrations" STATIC_DIR="$PWD/frontend/dist"
export BIND_ADDR=127.0.0.1:19852 PUBLIC_SERVER=http://127.0.0.1:19852
export SINGBOX_MANAGED=false SUBSCRIPTION_AUTO_REFRESH=false
export JWT_SECRET="$(openssl rand -hex 32)"
read -r -s -p '输入临时管理密码 ' ADMIN_PASSWORD
export ADMIN_PASSWORD
./sb-easy-c-server
```

浏览器访问 `http://127.0.0.1:19852` 后用刚才输入的密码登录。这个地址只适用于同一台电脑。F50 使用这个地址会连接设备自身。

## 从源码构建

在 x86-64 Linux 下解压源码并进入根目录。准备 Python 3.11+、Bash、C11 编译器、binutils、CMake 3.24+、Git、GNU tar、patch、Go 和 OpenSSL。此版本用 Go 1.26.2 和 Android NDK 28.0.13004108 验证。设置 `ANDROID_NDK_HOME` 指向对应 NDK，或按 `config/runtime-versions.json` 安装在 `$ANDROID_HOME/ndk` 下。

完整源码包内置 Lite 网关使用的上游源码、Go 模块、curl、Mbed TLS 和 CA 文件。工具链需自行准备。直接从 Git 仓库构建时会尝试联网获取缺少的依赖。以下为仅构建两个 Android 模块和电脑工具包的步骤。

```sh
python3 lite/build.py android-arm64
python3 lite/build.py android-arm
python3 lite/package.py --no-center --target android-arm64 --target android-arm
```

完整交付还要构建 Linux 网关、管理中心和网页。中心需 OpenSSL、SQLite、curl 和 libyaml 开发包及 pkg-config。准备 Node.js 和 npm，首次拉取中心与网页依赖需要联网。

```sh
python3 lite/build.py linux-amd64
cmake -S c -B build/c-lite-center -DCMAKE_BUILD_TYPE=Release -DSB_EASY_WARNINGS_AS_ERRORS=ON
cmake --build build/c-lite-center --parallel 4
(cd frontend && npm ci && npm run build)
python3 lite/package.py
```

输出在 `dist/sb-easy-lite-0.1.0/`。默认同时生成对应的源码包。转发安装包时请保留对应的源码、授权说明和校验清单。修改源码后需重新编译对应目标，否则打包工具会拒绝使用旧程序。

在本地运行下列检查。网关测试使用隔离的网络命名空间，要求系统支持非特权用户命名空间并备好 iproute2、iptables、ip6tables 和 TUN。离线构建对比要求相同的工具链版本和完整交付目录。测试使用独立数据和回环服务。

```sh
ctest --test-dir build/c-lite-center --output-on-failure
python3 lite/tests/e2e.py
python3 lite/tests/managed.py
python3 lite/tests/failover.py --managed --trigger
python3 lite/tests/gateway.py
python3 lite/tests/module.py
python3 lite/tests/archive.py
python3 lite/tests/offline.py
python3 lite/tests/soak.py --seconds 1800
```

可选测试需要额外的参考程序和本地 SDK 运行库。`protocols.py` 接受完整版 sing-box 可执行文件路径，所有测试节点只在新建的回环网络中运行。`android_gateway.py` 使用 Android x86-64 内核、对应系统镜像中的动态链接器和共享库，配合 Linux 管理程序在隔离网络中验证转发。

```sh
python3 lite/tests/protocols.py /path/to/full/sing-box
python3 lite/build.py android-amd64
python3 lite/tests/android_gateway.py --linker /path/to/linker64 --libs /path/to/android-libs
```
