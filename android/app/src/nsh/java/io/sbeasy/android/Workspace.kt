package io.sbeasy.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.sbeasy.android.core.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

internal enum class Panel(val title: String) {
    HOME("总览"), PROXIES("代理"), ROUTING("分流"), HEALTH("节点健康"), SUBSCRIPTIONS("订阅"), FEED("订阅详情"),
    TOOLS("诊断"), TRAFFIC("流量统计"), BREAKDOWN("流量明细"), HOST("出口路径"), ROUTES("路由记录"),
    CONFIG("运行配置"), RULES("路由规则"), LOGS("日志"), TEST("路由测试"), CAPTURE("可选采集"),
    SETTINGS("设置"), SYSTEM("后台与系统 VPN"), UPDATES("更新与恢复"), PREFERENCES("加密偏好备份与中心漫游"),
    JSON("配置 JSON"), FULL_LOGS("本地诊断详情"), FULL_TRAFFIC("完整流量统计"), FULL_ROUTES("全部路由记录"),
}

private val Destination.panel get() = when (this) {
    Destination.Home -> Panel.HOME
    Destination.Proxies -> Panel.PROXIES
    Destination.Feeds -> Panel.SUBSCRIPTIONS
    Destination.Tools -> Panel.TOOLS
    Destination.Settings -> Panel.SETTINGS
}

internal data class Page(val panel: Panel, val target: String? = null, val host: String? = null)
internal class Prompt(val title: String, val body: String, val approve: String, val run: () -> Unit)

internal class WorkspaceState(
    val root: Destination,
    private val scope: CoroutineScope,
    val navigate: (Destination) -> Unit,
) {
    private val stack = mutableStateListOf(Page(root.panel))
    val page get() = stack.last()
    val canBack get() = stack.size > 1
    var message by mutableStateOf<String?>(null)
    var prompt by mutableStateOf<Prompt?>(null)
    var working by mutableStateOf(false)
        private set

    fun open(panel: Panel, target: String? = null, host: String? = null) {
        stack.add(Page(panel, target, host))
    }
    fun back() { if (canBack) stack.removeAt(stack.lastIndex) }
    fun homeTab(tab: Destination) {
        while (canBack) back()
        navigate(tab)
    }
    fun confirm(title: String, body: String, approve: String, run: () -> Unit) {
        prompt = Prompt(title, body, approve, run)
    }
    fun launch(task: suspend AgentRepository.() -> Unit) {
        if (working) return
        working = true
        scope.launch {
            try {
                CoreGraph.repository.task()
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                message = error.message ?: "操作失败，请查看本机诊断"
            } finally {
                working = false
            }
        }
    }
    fun sync() = launch { syncConfiguration(force = true) }
    fun changeMode(current: ClientMode) {
        val next = if (current == ClientMode.MANAGED) ClientMode.STANDALONE else ClientMode.MANAGED
        confirm(if (next == ClientMode.STANDALONE) "切换到独立模式？" else "切换到受管模式？",
            "保留两种模式各自的凭据和配置，清除本次的连接统计和会话日志。受管模式会与中心同步。", "切换") {
            launch { switchMode(next) }
        }
    }
}

@Composable
internal fun Workspace(
    control: ControlPlaneSnapshot,
    vpn: VpnSnapshot,
    selected: Destination,
    navigate: (Destination) -> Unit,
    connect: () -> Unit,
    disconnect: () -> Unit,
    fallback: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val state = remember(selected, control.mode, control.enrollment?.hostId) { WorkspaceState(selected, scope, navigate) }
    val page = state.page
    val ids = remember(state, page) { WorkspaceIds() }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    BackHandler(enabled = state.canBack) { state.back() }

    // Passwords, OS installers, raw diagnostics and the full configuration stay
    // in native views. Remove the embedded view entirely on those screens.
    val document = when (page.panel) {
        Panel.HOME -> homeDocument(ids, state, control, vpn, connect, disconnect)
        Panel.PROXIES, Panel.ROUTING, Panel.HEALTH -> proxyDocument(ids, state, control.mode, vpn.phase)
        Panel.SUBSCRIPTIONS, Panel.FEED -> feedDocument(ids, state, control.mode, vpn.phase)
        Panel.TRAFFIC, Panel.BREAKDOWN, Panel.HOST -> trafficDocument(ids, state)
        Panel.CONFIG, Panel.RULES -> configDocument(ids, state, control)
        Panel.LOGS -> logDocument(ids, state, control.mode, vpn.coreVersion)
        Panel.TOOLS, Panel.TEST, Panel.ROUTES -> toolsDocument(ids, state, vpn)
        Panel.SETTINGS, Panel.SYSTEM -> settingsDocument(ids, state, control, vpn, disconnect, fallback)
        Panel.UPDATES -> return AppUpdatesScreen(control.enrollment?.server, state::back, disconnect)
        Panel.PREFERENCES -> return PreferencesScreen(onBack = state::back)
        else -> return NativePanel(page.panel, state::back, control.config, vpn.coreVersion)
    }
    Destination.entries.forEach { tab -> document.tab(tab.label, tab == selected) { state.homeTab(tab) } }
    if (state.canBack) document.back(state::back)
    if (!document.valid) {
        LaunchedEffect(Unit) { fallback() }
        return
    }
    EmbeddedSurface(Modifier.fillMaxSize(), document.snapshot, true, fallback) {
        if (lifecycle.currentState == Lifecycle.State.RESUMED && state.message == null && state.prompt == null) {
            document.select(it)
        }
    }

    state.prompt?.let { prompt ->
        AlertDialog(onDismissRequest = { state.prompt = null },
            title = { Text(prompt.title) }, text = { Text(prompt.body) },
            dismissButton = { TextButton(onClick = { state.prompt = null }) { Text("取消") } },
            confirmButton = { TextButton(onClick = { state.prompt = null; prompt.run() }) { Text(prompt.approve) } })
    }
    state.message?.let { value ->
        AlertDialog(onDismissRequest = { state.message = null }, text = { Text(value) },
            confirmButton = { TextButton(onClick = { state.message = null }) { Text("知道了") } })
    }
}

@Composable
private fun NativePanel(panel: Panel, back: () -> Unit, config: ManagedConfig?, coreVersion: String?) {
    Column(Modifier.fillMaxSize()) {
        TextButton(onClick = back, modifier = Modifier.fillMaxWidth()) { Text("返回 · ${panel.title}") }
        when (panel) {
            Panel.JSON -> ConfigurationScreen(config, 2)
            Panel.FULL_LOGS -> LogsScreen(RuntimeObservability.logs.collectAsStateWithLifecycle().value,
                ClientDiagnostics.entries.collectAsStateWithLifecycle().value, coreVersion)
            Panel.FULL_TRAFFIC -> AppTrafficScreen()
            Panel.FULL_ROUTES -> DomainRouteStatsScreen(RuntimeObservability.domainRoutes.collectAsStateWithLifecycle().value)
            Panel.CAPTURE -> CaptureToolsScreen()
            else -> Unit
        }
    }
}

internal val ClientMode.label get() = if (this == ClientMode.MANAGED) "受管模式" else "独立模式"
internal val VpnPhase.changing get() = this == VpnPhase.STARTING || this == VpnPhase.STOPPING
internal val VpnPhase.offline get() = this == VpnPhase.DISCONNECTED || this == VpnPhase.ERROR

@Composable
private fun homeDocument(
    ids: WorkspaceIds, state: WorkspaceState, control: ControlPlaneSnapshot, vpn: VpnSnapshot,
    connect: () -> Unit, disconnect: () -> Unit,
): WorkspaceDocument {
    val traffic by RuntimeObservability.traffic.collectAsStateWithLifecycle()
    val groups by RuntimeObservability.groups.collectAsStateWithLifecycle()
    val routing by CoreGraph.repository.routing.collectAsStateWithLifecycle()
    val labels = rememberNodeLabels(control.mode == ClientMode.STANDALONE)
    val tag = routing.defaultTag
    val selected = groups.firstOrNull { it.tag == tag }?.selected?.takeIf { it.isNotBlank() } ?: routing.selections[tag]
    val node = when {
        tag in routing.blockedGroups -> "出口不可用，已阻断"
        selected == "direct" -> "直接连接"
        selected.isNullOrBlank() -> "选择节点"
        else -> displayLabel(labels(selected))
    }
    return connectionDocument(ids, control, vpn, traffic, node, RuntimeBridge.control != null, state, connect, disconnect)
}

internal fun connectionDocument(
    ids: WorkspaceIds, control: ControlPlaneSnapshot, vpn: VpnSnapshot, traffic: TrafficSnapshot, node: String,
    running: Boolean, state: WorkspaceState, connect: () -> Unit, disconnect: () -> Unit,
): WorkspaceDocument = WorkspaceDocument(ids, "home", "sb-easy", control.mode.label).apply {
    val connected = vpn.phase == VpnPhase.CONNECTED
    val stop = connected || running
    val needsConfig = !stop && control.config == null
    val addFeed = needsConfig && control.mode == ClientMode.STANDALONE
    val syncing = control.syncPhase == SyncPhase.SYNCING || state.working
    val title = when (vpn.phase) {
        VpnPhase.STARTING -> "正在连接"
        VpnPhase.STOPPING -> "正在断开"
        VpnPhase.CONNECTED -> "已连接"
        VpnPhase.ERROR -> if (running) "正在恢复" else "连接异常"
        VpnPhase.DISCONNECTED -> "未连接"
    }
    val subtitle = when {
        addFeed -> "添加节点后即可连接"
        needsConfig -> "请先同步设备配置"
        connected -> "本次累计 ${formatBytes(traffic.uplinkTotal + traffic.downlinkTotal)}"
        else -> "配置已就绪"
    }
    val op = when {
        stop -> "停止 VPN"
        addFeed -> "添加订阅"
        needsConfig -> "同步配置"
        else -> "启动 VPN"
    }
    val tone = when {
        vpn.phase.changing -> "busy"
        connected -> "good"
        vpn.phase == VpnPhase.ERROR -> "bad"
        else -> "neutral"
    }
    hero(title, subtitle, tone, op, !vpn.phase.changing && !(needsConfig && syncing)) {
        when {
            stop -> disconnect()
            addFeed -> state.navigate(Destination.Feeds)
            needsConfig -> state.sync()
            else -> connect()
        }
    }
    stat("下载", "${formatBytes(traffic.downlink)}/s")
    stat("上传", "${formatBytes(traffic.uplink)}/s")
    stat("活动连接", traffic.connectionsIn + traffic.connectionsOut)
    section("当前线路") {
        if (control.config != null) item("默认代理", node) { state.open(Panel.ROUTING) }
        item("服务分组与节点") { state.navigate(Destination.Proxies) }
        item("流量统计", "按应用与域名查看流量和出口") { state.open(Panel.TRAFFIC) }
    }
    section("运行配置") {
        val config = control.config
        if (config != null) {
            item(displayLabel(config.profileName), formatTime(config.syncedAtMillis), key = "config") { state.open(Panel.CONFIG) }
            item(if (syncing) "正在同步…" else "立即同步", enabled = !syncing) { state.sync() }
        }
        (control.lastError ?: vpn.error)?.let { error ->
            item("查看异常详情", danger = true) { state.message = error }
            if (error.contains("本机待同步修改已保留")) {
                for (keepLocal in listOf(false, true)) {
                    val action = if (keepLocal) "保留本机修改" else "采用服务器配置"
                    item(action, enabled = !syncing) {
                        state.confirm("$action？", "另一端的待同步修改将被替换。", action) {
                            state.launch { resolveConfigurationConflict(keepLocal) }
                        }
                    }
                }
            }
        }
    }
}
