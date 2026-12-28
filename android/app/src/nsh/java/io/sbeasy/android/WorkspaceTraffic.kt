package io.sbeasy.android

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.sbeasy.android.core.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private const val PAGE_SIZE = 300

private fun volume(up: Long, down: Long) = "↓ ${formatBytes(down)} · ↑ ${formatBytes(up)}"

@Composable
internal fun trafficDocument(ids: WorkspaceIds, state: WorkspaceState): WorkspaceDocument {
    val usage by AppTrafficStore.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val packages = remember(usage.apps) { usage.apps.flatMap { it.packages }.distinct().sorted() }
    val labels by produceState<Map<String, String>>(emptyMap(), packages) {
        value = withContext(Dispatchers.IO) {
            packages.associateWith { name ->
                runCatching {
                    context.packageManager.getApplicationLabel(context.packageManager.getApplicationInfo(name, 0)).toString()
                }.getOrDefault(name)
            }
        }
    }
    return usageDocument(ids, state, usage, labels)
}

internal fun usageDocument(
    ids: WorkspaceIds, state: WorkspaceState, usage: TrafficStatisticsSnapshot, labels: Map<String, String>,
): WorkspaceDocument {
    val scope = state.page.target
    if (scope == null) return WorkspaceDocument(ids, "traffic", "流量统计", "本机累计 · 选择应用或域名查看出口").apply {
        stat("下载", formatBytes(usage.apps.sumOf { it.downloaded }))
        stat("上传", formatBytes(usage.apps.sumOf { it.uploaded }))
        stat("域名", usage.domains.size)
        action("完整统计") { state.open(Panel.FULL_TRAFFIC) }
        action("清空统计", !state.working, danger = true) {
            state.confirm("清空全部流量统计？", "将清除应用、域名、主机与出口统计。VPN 保持连接，新的流量重新累计。此操作无法撤销。", "清空") {
                state.launch { withContext(Dispatchers.IO) { AppTrafficStore.clearStatistics() } }
            }
        }
        directory("明细", "连接 VPN 后使用应用即可查看统计")
        usage.apps.take(PAGE_SIZE).forEach { app ->
            val key = "app:${app.key}"
            row(key, displayLabel(trafficAppTitle(app, labels)), volume(app.uploaded, app.downloaded), "应用") {
                state.open(Panel.BREAKDOWN, key)
            }
        }
        usage.domains.take(PAGE_SIZE).forEach { domain ->
            val key = "domain:${domain.domain}"
            row(key, displayLabel(trafficDomainTitle(domain.domain)), volume(domain.uploaded, domain.downloaded), "域名") {
                state.open(Panel.BREAKDOWN, key)
            }
        }
    }
    val key = scope.substringAfter(':')
    val isApp = scope.startsWith("app:")
    val app = usage.apps.firstOrNull { isApp && it.key == key }
    val domain = usage.domains.firstOrNull { !isApp && it.domain == key }
    val title = app?.let { trafficAppTitle(it, labels) } ?: domain?.let { trafficDomainTitle(it.domain) } ?: "统计已更新"
    val hosts = trafficHosts(usage.details.filter { if (isApp) it.key.appKey == key else it.key.domain == key })
    val target = state.page.host
    if (target == null) return WorkspaceDocument(ids, "breakdown", displayLabel(title), "主机与实际出口").apply {
        stat("下载", formatBytes(app?.downloaded ?: domain?.downloaded ?: 0))
        stat("上传", formatBytes(app?.uploaded ?: domain?.uploaded ?: 0))
        stat("主机", hosts.size)
        if (app != null) section {
            item("应用信息", "本机查看包名与 UID") {
                state.message = "UID ${app.uid ?: "未知"}\n" + app.packages.joinToString("\n")
            }
        }
        if (hosts.size > PAGE_SIZE) action("完整统计") { state.open(Panel.FULL_TRAFFIC) }
        directory("出口", "暂无该范围的主机明细")
        hosts.take(PAGE_SIZE).forEach { host ->
            row(host.host, displayLabel(trafficHostTitle(host.host)), volume(host.uploaded, host.downloaded),
                "${host.exits.size} 条路径") { state.open(Panel.HOST, scope, host.host) }
        }
    }
    val host = hosts.firstOrNull { it.host == target }
    return WorkspaceDocument(ids, "host", displayLabel(trafficHostTitle(target)), displayLabel(title)).apply {
        stat("上传", formatBytes(host?.uploaded ?: 0))
        stat("下载", formatBytes(host?.downloaded ?: 0))
        directory("路径", "尚未记录出口")
        host?.exits?.take(PAGE_SIZE)?.forEachIndexed { i, exit ->
            row(i.toString(), displayLabel(trafficExitTitle(exit.exit)), volume(exit.uploaded, exit.downloaded)) {
                state.message = trafficExitTitle(exit.exit) + "\n" + exit.exit.chain.joinToString(" → ")
            }
        }
    }
}
