# 代理节点域名如何解析

连接代理之前，客户端要先查到代理服务器的 IP。某些订阅会给这一步指定专用 DNS。只把它加到网站的 `dns.rules` 里，拨号时仍可能查不到 IP。把所有节点都交给它，又可能使普通节点的查询遭到拒绝。

例如，下面这段 Clash 订阅要求 `a.nodes.example.test` 使用专用 DNS。另一台节点 `b.other.example.test` 仍使用原配置。示例域名只供测试。

```yaml
dns:
  nameserver-policy:
    "+.nodes.example.test": tcp://resolver.example.test:8053
```

生成配置后，节点 A 的 `domain_resolver` 指向新增的 TCP DNS。该 DNS 自己的主机名交给原有的直连 DNS 查询。这一步称为引导解析。节点 B 不增加绑定，网站 DNS 和默认出口也不跟着切换。

## 升级已有配置

1. **受管设备**使用新版中心刷新原订阅。面板在有匹配时显示带专用 DNS 的节点数，对应刷新结果的 `node_dns_count`。旧缓存没有保存的策略无法从节点地址推算。如果只收到分享链接、丢失 DNS 段的转换结果或不含策略的 JSON，请使用提供方包含策略的原始订阅，或在受管模板配置独立直连 DNS 和精确域名或后缀规则。
2. 在设备详情对照基础配置和有效配置，检查命中节点的 `domain_resolver`、对应的 `dns.servers` 及引导解析器。按订阅动态生成节点的模板可自动得到新字段。自行维护整份 `outbounds` 的模板需要保留显式绑定或补充匹配规则。设备补丁会完整替换数组，遇到覆盖提醒请按[同步协议](config-sync.md)核对两份数组。先保留已有临时修复，等继承配置核验通过后再单独决定是否取消覆盖。
3. 先在一台设备同步并核对运行配置。依次选择需要专用 DNS 和普通 DNS 的节点，检查连接日志、代理网站及直连网站。验证切换节点、重连、重新同步后仍然有效。不要在日志、截图或工单里粘贴订阅链接、节点凭据及完整配置。
4. **独立订阅**应升级客户端并刷新原始订阅。Android 旧版粘贴订阅仍保存原文时可点「重新解析」。只留下节点快照的离线订阅需重新提供带策略的原文。Linux 旧缓存首次刷新会请求完整内容。

## 解析顺序与边界

- 已有的节点 `domain_resolver` 优先，可使用字符串或带策略的对象。订阅导入只保存这个节点引用的直连 DNS 及其依赖，生成标准配置时重命名引用以隔离不同订阅。内部缓存字段 `_sb_node_dns` 不下发给 sing-box。无需迁移数据库表。
- Clash 的 `proxy-server-nameserver` 非空时，先匹配 `proxy-server-nameserver-policy`，其余域名节点使用该订阅的节点默认 DNS。没有节点默认 DNS 时，按 `nameserver-policy` 匹配。精确域名优先，其次取最具体的后缀。`+.` 包含根域和子域，前导点只含子域，`*.` 匹配一层。复杂模式会跳过并报告，IP 地址不参与推断。
- 订阅支持单个直连 UDP、TCP、TLS 或 HTTPS（`/dns-query`）解析器，重复的相同地址可以合并。命中多种不同的上游、依赖代理、引用缺失、循环或包含不支持的选项时，拒绝此次导入或刷新，保留上次可用节点。每条显式 DNS 依赖链最多 8 层。只导入可信来源，专用 DNS 能看到交给它的节点域名。
- 没有绑定时，可从受管模板中按顺序匹配仅含 `domain` 或 `domain_suffix` 的普通 DNS 路由。应用条件、反向条件、FakeIP、经代理访问的 DNS 和本地分组的 DNS 不用于推断。未命中时沿用默认解析。添加专用 DNS 前，若原来只有一台隐式默认 DNS，会把原有选择写明。没有 DNS 的独立探测使用系统解析作引导。
- 配置校验检查节点、DNS、代理转发以及选择组各成员的依赖。网络是否可达仍需实际拨号。中心测速、Android 和 Windows 可区分未得到 IP、查询被拒绝和超时。无 IP 时检查订阅内容及地址类型，被拒绝时检查匹配范围，超时时检查引导 DNS 和端口。中心测速只使用节点自身携带的解析信息，不能反映某台设备的补丁和网络环境。使用单独测速进程时应与中心一同升级。

## 本地复现

在仓库根目录运行。需要 C 构建依赖、已准备好 SDK 和 libbox 的 Android 工程、JDK 17，以及可在本机运行的 sing-box。下面以 Linux amd64 为例。下载工具会按仓库清单校验内核。

```bash
export D="$PWD/build/c-node-dns"
cmake -S c -B "$D" -DCMAKE_BUILD_TYPE=Debug -DSB_EASY_WARNINGS_AS_ERRORS=ON
cmake --build "$D" --parallel 4
ctest --test-dir "$D" --output-on-failure --timeout 180 --parallel 3
python3 scripts/runtime-manifest.py download linux-amd64 "$D/sing-box.tar.gz"
tar -xzf "$D/sing-box.tar.gz" -C "$D" --strip-components=1 --wildcards '*/sing-box'
export SB_EASY_SINGBOX="$D/sing-box"
export SB_EASY_ROUTING_FIXTURE_DIR="$D/fixtures"
python3 android/scripts/test-node-dns.py --prepare "$D/fixtures" "$D/sb-easy-c-render"
# 用一次性测试密钥生成 Android 签名互操作用例所需的公开样本。
python3 -B updates/android/tests/test_app_catalog.py
python3 -B extensions/catalog/tests/test_catalog.py
export SB_EASY_APP_CATALOG_FIXTURE="$PWD/build/app-catalog-fixtures"
export SB_EASY_PLUGIN_CATALOG_FIXTURE="$PWD/build/plugin-catalog-fixtures"
(cd android && ./gradlew --max-workers=4 :core:testDebugUnitTest \
  :libbox-bridge:testDebugUnitTest :app:compileDebugKotlin --rerun-tasks)
python3 android/scripts/test-node-dns.py "$SB_EASY_SINGBOX" "$D/sb-easy-c-render" "$D/fixtures"
python3 android/scripts/test-local-routing.py "$SB_EASY_SINGBOX" "$D/fixtures"
python3 android/scripts/test-local-routing-dns.py "$SB_EASY_SINGBOX" "$D/fixtures"
```

节点测试使用回环地址、随机端口和虚构域名。前两项分别复现仅写网站规则时返回 CNAME 和 SOA 却无地址、全局替换时普通节点被拒绝。后四项检查中心生成、Android 独立、Android 受管和中心到 Android 的配置。测试保留节点及 DNS 的引用关系，替换本机监听、路由和网络端点，无需启停现有 VPN。可将第一个参数换为另一版 sing-box 二进制复测。真实设备的 VPN、网络切换和实际网站需另行验收。

面板回归需要已安装前端依赖、Playwright 和 Chromium。脚本使用临时数据库和回环端口。

```bash
(cd frontend && node --test tests/*.test.mjs && ./node_modules/.bin/vue-tsc --noEmit && \
  ./node_modules/.bin/vite build --outDir "$D/panel")
node scripts/test-config-sync-ui.cjs "$D/sb-easy-c-server" "$D/panel"
```
