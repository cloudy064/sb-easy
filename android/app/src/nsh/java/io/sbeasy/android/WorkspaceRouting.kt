package io.sbeasy.android

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.sbeasy.android.core.*

@Composable
internal fun proxyDocument(ids: WorkspaceIds, state: WorkspaceState, mode: ClientMode, phase: VpnPhase): WorkspaceDocument {
    val groups by RuntimeObservability.groups.collectAsStateWithLifecycle()
    val routing by CoreGraph.repository.routing.collectAsStateWithLifecycle()
    val controls = ProxiesScreen(groups, routing, phase, mode, renderNative = false)
    val labels = rememberNodeLabels(mode == ClientMode.STANDALONE)
    val policy = routing.policy
    if (controls == null || policy == null) return WorkspaceDocument(ids, "proxies", "代理").apply {
        val local = mode == ClientMode.STANDALONE
        hero("还没有可用配置", "准备好节点后，即可选择默认代理和服务分组。", label = if (local) "添加订阅" else "同步配置",
            enabled = !state.working) { if (local) state.navigate(Destination.Feeds) else state.sync() }
    }
    val runtime = groups.associateBy { it.tag }
    fun name(tag: String) = when (tag) {
        "direct" -> "直接连接"
        LocalRouting.AUTOMATIC -> "自动选择"
        "" -> "尚未选择"
        else -> displayLabel(labels(tag))
    }
    fun current(tag: String) = runtime[tag]?.selected?.takeIf { it.isNotBlank() } ?: routing.selections[tag].orEmpty()
    fun selection(tag: String, outbound: String) = when {
        tag in routing.blockedGroups -> "出口不可用，已阻断"
        outbound == LocalRouting.AUTOMATIC -> "自动 · ${name(current(tag))}"
        else -> name(current(tag))
    }
    val canEdit = controls.editable
    val connected = phase == VpnPhase.CONNECTED
    val canTest = canEdit && connected && !controls.testing && !controls.health.checking
    val default = routing.defaultTag
    val doc = when (state.page.panel) {
        Panel.HEALTH -> healthDocument(ids, policy, controls, ::name, connected)
        Panel.ROUTING -> {
            val target = state.page.target
            val group = policy.groups.firstOrNull { it.id == target }
            val tag = if (target == null) default else routing.groupTags[target]
            if (tag == null || (target != null && group == null)) {
                return WorkspaceDocument(ids, "routing", "分组已移除").apply { action("返回代理") { state.back() } }
            }
            val title = group?.name?.let { displayLabel(it) } ?: "默认代理"
            val outbound = group?.outbound ?: policy.defaultOutbound
            val auto = outbound == LocalRouting.AUTOMATIC
            val selected = if (auto) LocalRouting.AUTOMATIC else current(tag)
            val blocked = tag in routing.blockedGroups
            val health = controls.health
            val measurements = if (group?.probeUrl == null) health.byGroup[controls.latencyGroup].orEmpty() else emptyList()
            val results = (measurements + health.byGroup[tag].orEmpty()).associateBy { it.tag }
            WorkspaceDocument(ids, "routing", title, selection(tag, outbound)).apply {
                if (group != null) {
                    stat("域名", group.domains.size)
                    stat("应用", LocalRouting.effectivePackages(group).size)
                    action("编辑规则", canEdit, true) { controls.edit(group) }
                    action("删除分组", canEdit, danger = true) { controls.delete(group) }
                }
                action(if (controls.testing) "测速中…" else "本组测速", canTest && !blocked && runtime[tag] != null) {
                    controls.test(tag, title)
                }
                section {
                    item("按网站选节点", enabled = canEdit && connected && !blocked && runtime[tag] != null) { controls.compare(tag) }
                    if (auto) {
                        val candidates = group?.automaticCandidates ?: policy.defaultAutomaticCandidates
                        item("编辑候选池", value = "${candidates.size} 个", enabled = canEdit) { controls.pool(group?.id) }
                        if (group == null) item("Wi-Fi 和移动网络偏好", checked = policy.networkPreferences.enabled,
                            enabled = canEdit, click = controls.network)
                    }
                }
                directory("选择", "没有匹配的节点")
                routing.availableNodes.distinctBy { it.tag }.forEach { node ->
                    val probe = results[node.tag]
                    val detail = when {
                        node.tag == LocalRouting.AUTOMATIC -> "仅使用候选池内的节点"
                        node.tag == "direct" -> "不使用代理"
                        probe == null -> "未检测"
                        !probe.healthy -> "不可用"
                        else -> probe.quality?.let { "${it.score} 分 · ${it.successes}/${it.samples} 次响应" } ?: "可用"
                    }
                    row(node.tag, name(node.tag), detail, displayLabel(node.type), probe?.takeIf { it.healthy }?.latencyMillis,
                        selected = !blocked && selected == node.tag, enabled = canEdit) {
                        controls.select(tag, title, node.tag, group)
                    }
                }
            }
        }
        else -> WorkspaceDocument(ids, "proxies", "代理", if (connected) "规则实时生效" else "连接 VPN 后生效").apply {
            hero("默认代理", selection(default, policy.defaultOutbound),
                if (default in routing.blockedGroups) "bad" else "neutral", "选择节点", canEdit) { state.open(Panel.ROUTING) }
            stat("节点", routing.availableNodes.count { it.type !in setOf("automatic", "direct") })
            stat("服务分组", policy.groups.size)
            stat("已阻断", routing.blockedGroups.size)
            action("创建分组", canEdit && policy.groups.size < 32, true) { controls.edit(null) }
            action(if (controls.testing) "测速中…" else "节点测速", canTest && controls.latencyGroup != null) {
                controls.latencyGroup?.let { controls.test(it, "默认测速") }
            }
            section {
                item("节点健康", if (policy.health.enabled) "每 ${policy.health.intervalSeconds} 秒" else "后台探测已关闭",
                    if (controls.health.checking) "检测中" else "查看") { state.open(Panel.HEALTH) }
                if (routing.warnings.isNotEmpty()) item("分流提醒", value = "${routing.warnings.size} 项", danger = true) {
                    state.message = routing.warnings.joinToString("\n")
                }
            }
            section("服务分组") {
                policy.groups.forEach { group ->
                    val tag = routing.groupTags[group.id] ?: return@forEach
                    item(displayLabel(group.name), selection(tag, group.outbound),
                        "${group.domains.size} 域名 · ${LocalRouting.effectivePackages(group).size} 应用",
                        key = "group:${group.id}", danger = tag in routing.blockedGroups) { state.open(Panel.ROUTING, group.id) }
                }
            }
        }
    }
    doc.blocked = controls.editing
    doc.section {
        controls.failure?.let { item("操作失败，查看详情", danger = true) { state.message = it } }
        controls.message?.let { item("操作完成", displayLabel(it, "已应用")) }
    }
    return doc
}

private fun healthDocument(
    ids: WorkspaceIds, policy: LocalRoutingPolicy, controls: ProxyControls, name: (String) -> String, connected: Boolean,
) = WorkspaceDocument(ids, "health", "节点健康").apply {
    val health = controls.health
    val measurements = health.byGroup.values.flatten()
    val last = measurements.maxOfOrNull { it.checkedAtMillis } ?: health.checkedAtMillis
    hero(if (health.checking) "正在检测" else "${measurements.count { it.healthy }}/${measurements.size} 项可用",
        if (last > 0) "上次检测 ${formatTime(last)}" else "尚未检测", if (health.checking) "busy" else "neutral",
        "立即检测", controls.editable && connected && !health.checking && !controls.testing, controls.probe)
    section("探测策略") {
        item("后台探测与自动切换", "间隔 ${policy.health.intervalSeconds} 秒 · 超时 ${policy.health.timeoutMillis} ms",
            checked = policy.health.enabled, enabled = controls.editable, click = controls.healthSettings)
        item("自动选择", value = if (policy.health.selection == AutomaticSelection.FASTEST) "低延迟优先" else "故障转移")
        item("延迟容差", value = "${policy.health.toleranceMillis} ms")
    }
    section("切换历史") {
        if (health.switches.isEmpty()) item("暂无切换记录")
        health.switches.take(10).forEach {
            item("${name(it.from)} → ${name(it.to)}", formatTime(it.timestamp),
                if (it.outcome == SwitchOutcome.VERIFIED) "已验证" else "${it.outcome}")
        }
    }
    directory("详情", "连接 VPN 后检测节点")
    measurements.take(300).forEachIndexed { index, result ->
        row(index.toString(), name(result.tag), formatTime(result.checkedAtMillis),
            if (result.healthy) "可用" else "不可用", result.latencyMillis)
    }
}

@Composable
internal fun feedDocument(ids: WorkspaceIds, state: WorkspaceState, mode: ClientMode, phase: VpnPhase): WorkspaceDocument {
    val controls = requireNotNull(SubscriptionsScreen(mode, phase, renderNative = false))
    return subscriptionsDocument(ids, state, mode, phase, controls)
}

internal fun subscriptionsDocument(
    ids: WorkspaceIds, state: WorkspaceState, mode: ClientMode, phase: VpnPhase, controls: SubscriptionControls,
): WorkspaceDocument {
    val records = controls.subscriptions
    val canEdit = !controls.busy
    val local = mode == ClientMode.STANDALONE
    val doc = if (state.page.panel == Panel.FEED) {
        val record = records.firstOrNull { it.id == state.page.target }
        if (record == null) return WorkspaceDocument(ids, "feed", "订阅已删除").apply { action("返回订阅") { state.back() } }
        WorkspaceDocument(ids, "feed", displayLabel(record.name), if (record.remote) "远程订阅" else "本机粘贴").apply {
            hero("${record.nodes.size} 个节点", "最近成功 · ${formatTime(record.lastSuccess)}",
                if (record.error != null) "bad" else "neutral", if (record.remote) "刷新" else "重新解析", canEdit) {
                controls.refresh(record)
            }
            action("编辑", canEdit) { controls.edit(record) }
            action("删除", canEdit, danger = true) { controls.delete(record) }
            section("订阅状态") {
                item("格式", value = displayLabel(record.format))
                if (record.remote) item("自动更新", value = if (record.intervalMinutes > 0) "每 ${record.intervalMinutes} 分钟" else "关闭")
                record.quota.remaining?.let { item("剩余", value = "${subscriptionBytes(it)} / ${subscriptionBytes(record.quota.total ?: 0)}") }
                record.quota.expire?.let { item("到期", value = formatTime(it * 1000), danger = record.quota.expired(System.currentTimeMillis())) }
                record.error?.let { item("刷新异常", danger = true) { state.message = it } }
                if (record.issues.isNotEmpty()) item("跳过 ${record.issues.size} 项", value = "详情") {
                    state.message = record.issues.joinToString("\n") { if (it.index == 0) it.reason else "第 ${it.index} 项 · ${it.reason}" }
                }
            }
        }
    } else WorkspaceDocument(ids, "subscriptions", "本机订阅", mode.label).apply {
        hero("${records.size} 个来源 · ${records.sumOf { it.nodes.size }} 个节点",
            if (local) "保存后可离线启动" else "当前使用中心配置，切换至独立模式后生效",
            if (canEdit) "neutral" else "busy", "添加订阅或粘贴节点", canEdit) { controls.edit(null) }
        if (local) action("刷新远程订阅", canEdit && !state.working && records.any { it.remote }) { state.sync() }
        else action("切换到独立模式", canEdit && phase.offline && !state.working) { state.changeMode(mode) }
        section {
            item("支持的格式与更新方式", "订阅 URL、分享链接、Clash YAML、sing-box JSON、Base64") {
                state.message = "导入节点及专用直连 DNS。网站 DNS 和路由由本机管理。\n自动更新最短 15 分钟，失败时保留原配置。允许通知后会在到期前 3 天或余量不超过 10% 时提醒。"
            }
        }
        directory("管理", "尚未添加本机订阅")
        records.forEach { record ->
            val status = when {
                record.error != null -> "刷新异常"
                record.quota.remaining != null -> "剩余 ${subscriptionBytes(record.quota.remaining!!)}"
                else -> formatTime(record.lastSuccess)
            }
            row(record.id, displayLabel(record.name), "${record.nodes.size} 个节点 · $status",
                if (record.remote) "远程订阅" else "本机粘贴", enabled = canEdit) { state.open(Panel.FEED, record.id) }
        }
    }
    doc.blocked = controls.editing
    return doc
}
