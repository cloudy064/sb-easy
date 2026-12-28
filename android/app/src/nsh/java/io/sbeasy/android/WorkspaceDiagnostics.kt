package io.sbeasy.android

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.sbeasy.android.core.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun toolsDocument(ids: WorkspaceIds, state: WorkspaceState, vpn: VpnSnapshot): WorkspaceDocument {
    if (state.page.panel == Panel.TEST) return routeTestDocument(ids, state, vpn.phase)
    if (state.page.panel == Panel.ROUTES) {
        val stats by RuntimeObservability.domainRoutes.collectAsStateWithLifecycle()
        val paths = remember(stats) { stats.groupBy { it.domain }.mapValues { (_, rows) ->
            rows.map { it.outbound to it.chain }.distinct().size
        } }
        return WorkspaceDocument(ids, "routes", "路由记录", "来自本机实际连接，点选查看规则与出口").apply {
            stat("目标", paths.size)
            stat("连接", stats.sumOf { it.connectionCount })
            stat("多路径域名", paths.count { it.value > 1 })
            action("全部路由记录") { state.open(Panel.FULL_ROUTES) }
            directory("详情", "连接 VPN 并访问网站后会出现记录")
            stats.take(300).forEach { record ->
                val route = when {
                    record.outboundType == "direct" -> "直连"
                    record.outboundType == "block" -> "阻断"
                    else -> "代理"
                }
                row(listOf(record.domain, record.outbound, record.chain, record.rule).toString(),
                    displayLabel(record.domain), "${record.connectionCount} 次 · ${displayLabel(record.outbound)}", route) {
                    state.message = "${record.domain}\n${record.rule}\n${record.chain.joinToString(" → ")}\n最后访问 ${formatTime(record.lastSeen)}"
                }
            }
        }
    }
    val traffic by RuntimeObservability.traffic.collectAsStateWithLifecycle()
    val capturing by CaptureSession.enabled.collectAsStateWithLifecycle()
    return WorkspaceDocument(ids, "tools", "诊断", if (vpn.phase == VpnPhase.CONNECTED) "VPN 已连接" else "VPN 未连接").apply {
        stat("上传", formatBytes(traffic.uplinkTotal))
        stat("下载", formatBytes(traffic.downlinkTotal))
        stat("内存", formatBytes(traffic.memory))
        section("流量与分流") {
            item("流量统计", "按应用、域名、主机与实际出口查看") { state.open(Panel.TRAFFIC) }
            item("路由测试", "通过 VPN 请求指定网址并匹配实际连接") { state.open(Panel.TEST) }
            item("路由记录", "查看分流结果和多路径域名") { state.open(Panel.ROUTES) }
        }
        section("运行状态") {
            item("运行配置", "查看 DNS、出站和规则") { state.open(Panel.CONFIG) }
            item("日志", "本地诊断与内核事件") { state.open(Panel.LOGS) }
            item("可选采集", "PCAP、HTTP(S) 调试与插件", if (capturing) "本次已授权" else "关闭") { state.open(Panel.CAPTURE) }
        }
    }
}

@Composable
private fun routeTestDocument(ids: WorkspaceIds, state: WorkspaceState, phase: VpnPhase): WorkspaceDocument {
    var editing by remember { mutableStateOf(false) }
    var url by remember { mutableStateOf("https://example.com/") }
    var result by remember { mutableStateOf<RouteTestResult?>(null) }
    val connections by RuntimeObservability.connections.collectAsStateWithLifecycle()
    if (editing) {
        var draft by remember { mutableStateOf(url) }
        AlertDialog(onDismissRequest = { editing = false }, title = { Text("URL 实际路由测试") },
            text = { OutlinedTextField(draft, { draft = it }, singleLine = true, label = { Text("HTTP/HTTPS URL") }) },
            dismissButton = { TextButton(onClick = { editing = false }) { Text("取消") } },
            confirmButton = { TextButton(onClick = { editing = false; result = null; url = draft.trim() }, enabled = draft.isNotBlank()) { Text("确定") } })
    }
    val connected = phase == VpnPhase.CONNECTED
    return WorkspaceDocument(ids, "test", "路由测试", "已捕获 ${connections.size} 条连接").apply {
        blocked = editing
        hero(if (connected) "URL 实际路由测试" else "请先连接 VPN",
            "网址只在 Android 对话框中显示。测试会真实发送请求，域名统计可能同步至中心。",
            if (state.working) "busy" else "neutral", if (state.working) "正在测试…" else "开始测试",
            connected && !state.working) {
            state.confirm("通过 VPN 访问该地址？", url, "开始测试") {
                state.launch { result = testRoute(url) }
            }
        }
        action("编辑测试网址", !state.working) { editing = true }
        result?.let { test ->
            val decision = when (test.decision) {
                RouteDecision.PROXY -> "代理"
                RouteDecision.DIRECT -> "直连"
                RouteDecision.BLOCK -> "阻断"
                RouteDecision.UNKNOWN -> "未知"
            }
            stat("实际出口", decision)
            stat("请求耗时", "${test.latencyMillis} ms")
            stat("HTTP", test.httpStatus ?: "—")
            section("测试结果") {
                item("出站", value = displayLabel(test.outbound))
                item("查看匹配规则与完整路径") {
                    state.message = listOfNotNull(test.url, test.rule, test.chain.joinToString(" → "), test.error).joinToString("\n")
                }
                if (test.error != null) item("请求或匹配异常", danger = true) { state.message = test.error }
            }
        }
    }
}

@Composable
internal fun configDocument(ids: WorkspaceIds, state: WorkspaceState, control: ControlPlaneSnapshot): WorkspaceDocument {
    val config = control.config
    val summary by produceState<ConfigSummary?>(null, config?.content) {
        value = if (config == null) null else withContext(Dispatchers.Default) {
            runCatching { ConfigInspector.inspect(config.content) }.getOrNull()
        }
    }
    val info = summary
    if (config == null || info == null) return WorkspaceDocument(ids, "config", "运行配置").apply {
        hero(if (config == null) "尚未同步运行配置" else "等待配置概览", label = "立即同步",
            enabled = !state.working, click = state::sync)
    }
    if (state.page.panel == Panel.RULES) return WorkspaceDocument(ids, "rules", "路由规则", "按执行顺序 · 详情仅在本机打开").apply {
        directory("详情", "暂无规则")
        info.routeRules.forEachIndexed { index, text ->
            val type = when {
                "域名" in text -> "域名"
                "应用" in text -> "应用"
                "IP 网段" in text || "私有地址" in text -> "IP"
                "规则集" in text -> "规则集"
                else -> "其他"
            }
            row(index.toString(), "规则 ${index + 1}", displayLabel(text.substringAfterLast(" → ", "继续匹配")), type) {
                state.message = text
            }
        }
    }
    return WorkspaceDocument(ids, "config", "运行配置", displayLabel(config.profileName)).apply {
        stat("DNS", info.dnsServers)
        stat("路由规则", info.routeRules.size)
        stat("出站", info.outboundTags.size)
        action("立即同步", enabled = !state.working && control.syncPhase != SyncPhase.SYNCING, click = state::sync)
        section("当前生效") {
            item("最近同步", value = formatTime(config.syncedAtMillis))
            item("来源", value = when (config.ruleSource) {
                "quickjs" -> "QuickJS"
                "local-subscriptions" -> "本机订阅"
                else -> "配置文件"
            })
            item("入站", value = displayLabel(info.inboundTypes.joinToString()))
            item("默认出站", value = displayLabel(info.routeFinal))
            item("路由规则", "含本机服务分组") { state.open(Panel.RULES) }
            item("查看脱敏 JSON", "仅在本机打开") { state.open(Panel.JSON) }
        }
        directory("详情", "暂无出站")
        info.outboundTags.take(500).forEachIndexed { index, tag ->
            row(index.toString(), displayLabel(tag), "出站 ${index + 1}") { state.message = tag }
        }
    }
}

// Classify locally. A log line may still contain an address, query or credential
// even when the core has already applied its own redaction.
internal fun eventCategory(message: String): String = when {
    message.contains("dns", true) -> "域名解析"
    message.contains("timeout", true) -> "连接超时"
    message.contains("network", true) -> "网络变化"
    message.contains("sync", true) -> "配置同步"
    message.contains("vpn", true) -> "VPN 服务"
    message.contains("connection", true) -> "连接事件"
    else -> "运行事件"
}

@Composable
internal fun logDocument(ids: WorkspaceIds, state: WorkspaceState, mode: ClientMode, version: String?): WorkspaceDocument {
    val app by ClientDiagnostics.entries.collectAsStateWithLifecycle()
    val core by RuntimeObservability.logs.collectAsStateWithLifecycle()
    var showCore by remember { mutableStateOf(false) }
    val logs = if (showCore) core else app
    val timeFormat = remember { java.text.DateFormat.getTimeInstance() }
    return WorkspaceDocument(ids, "logs", "日志", "最近 200 条 · 点选在本机查看详情").apply {
        stat("本地诊断", app.size)
        stat("内核", core.size)
        stat("当前错误", logs.count { it.level >= ClientDiagnostics.ERROR })
        action(if (showCore) "本地诊断" else "内核日志") { showCore = !showCore }
        action("完整日志") { state.open(Panel.FULL_LOGS) }
        action("上传诊断", !state.working && mode == ClientMode.MANAGED) {
            state.confirm("上传到管理中心？", "包含 VPN 生命周期、网络变化、设备环境与脱敏日志，可能包含故障相关的目标地址。", "上传") {
                state.launch {
                    uploadDiagnostics(BuildConfig.VERSION_NAME, version.orEmpty())
                    state.message = "诊断报告已上传"
                }
            }
        }
        action("清空", !state.working, danger = true) {
            state.confirm("清空本机日志？", "已保存的诊断与运行日志将被删除。", "清空") {
                state.launch { clearRuntimeLogs() }
            }
        }
        directory("查看", "暂无日志")
        logs.asReversed().take(200).forEachIndexed { index, line ->
            val level = when {
                line.level >= ClientDiagnostics.ERROR -> "错误"
                line.level == ClientDiagnostics.WARN -> "警告"
                else -> "信息"
            }
            val time = if (line.timestampMillis > 0) timeFormat.format(java.util.Date(line.timestampMillis)) else "历史记录"
            row("$showCore:${line.timestampMillis}:$index", eventCategory(line.message), time, level) { state.message = line.message }
        }
    }
}
