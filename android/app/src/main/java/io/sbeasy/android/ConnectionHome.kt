package io.sbeasy.android

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.sbeasy.android.core.ClientMode
import io.sbeasy.android.core.ControlPlaneSnapshot
import io.sbeasy.android.core.CoreGraph
import io.sbeasy.android.core.LocalRouting
import io.sbeasy.android.core.RuntimeBridge
import io.sbeasy.android.core.RuntimeObservability
import io.sbeasy.android.core.SyncPhase
import io.sbeasy.android.core.VpnPhase
import io.sbeasy.android.core.VpnSnapshot
import kotlinx.coroutines.launch

@Composable
internal fun ConnectionHome(
    control: ControlPlaneSnapshot,
    vpn: VpnSnapshot,
    navigate: (Destination) -> Unit,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val standalone = control.mode == ClientMode.STANDALONE
    val syncing = control.syncPhase == SyncPhase.SYNCING
    val needsNodes = standalone && control.config == null
    val sync: () -> Unit = {
        scope.launch { runCatching { CoreGraph.repository.syncConfiguration(force = true) } }
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 18.dp, end = 18.dp, top = 6.dp, bottom = 22.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            ConnectionPanel(vpn, control.config != null, needsNodes, syncing, onConnect, onDisconnect) {
                if (needsNodes) navigate(Destination.Feeds) else sync()
            }
            vpn.error?.let { ErrorText(it) }
        }
        item {
            if (needsNodes) {
                Shortcut("本机订阅", "导入订阅地址或粘贴节点", Glyph.Feeds) { navigate(Destination.Feeds) }
            } else {
                CurrentRoute(standalone) { navigate(Destination.Proxies) }
            }
        }
        item { TrafficPanel { navigate(Destination.Tools) } }
        item {
            AppCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("运行配置", color = Ink, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                        Text(control.config?.profileName ?: "尚未同步", color = Muted, fontSize = 13.sp,
                            maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                    TextButton(onClick = sync, enabled = !syncing) {
                        Symbol(Glyph.Refresh, if (syncing) Muted else Accent, 17.dp)
                        Spacer(Modifier.width(6.dp))
                        Text(if (syncing) "同步中" else "立即同步")
                    }
                }
                HorizontalDivider(Modifier.padding(vertical = 12.dp), color = Line)
                InfoRow("配置版本", shortEtag(control.config?.etag))
                InfoRow("规则来源", if (control.config == null) "—" else if (control.config?.ruleSource == "quickjs") "QuickJS 生成" else "配置文件")
                InfoRow("最后同步", formatTime(control.config?.syncedAtMillis))
                control.lastError?.let { ErrorText(it) }
                if (control.lastError?.contains("本机待同步修改已保留") == true) {
                    Row {
                        TextButton(onClick = { scope.launch { runCatching { CoreGraph.repository.resolveConfigurationConflict(false) } } }) { Text("采用服务器配置") }
                        TextButton(onClick = { scope.launch { runCatching { CoreGraph.repository.resolveConfigurationConflict(true) } } }) { Text("保留本机修改") }
                    }
                }
            }
        }
    }
}

@Composable
private fun ConnectionPanel(
    vpn: VpnSnapshot,
    configured: Boolean,
    needsNodes: Boolean,
    syncing: Boolean,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onPrepare: () -> Unit,
) {
    val connected = vpn.phase == VpnPhase.CONNECTED
    val running = connected || RuntimeBridge.control != null
    val needsSetup = !running && !configured
    val busy = vpn.phase == VpnPhase.STARTING || vpn.phase == VpnPhase.STOPPING || (needsSetup && syncing)
    val title = when (vpn.phase) {
        VpnPhase.STARTING -> "正在连接"
        VpnPhase.STOPPING -> "正在断开"
        VpnPhase.CONNECTED -> "已连接"
        VpnPhase.ERROR -> if (running) "正在恢复" else "连接异常"
        VpnPhase.DISCONNECTED -> "未连接"
    }
    val action = when {
        busy -> "正在处理…"
        running -> "停止 VPN"
        needsSetup -> if (needsNodes) "添加订阅" else "同步配置"
        else -> "启动 VPN"
    }
    val status = when {
        needsSetup -> if (needsNodes) "添加节点后即可连接" else "请先同步设备配置"
        connected -> vpn.profileName ?: "VPN 正在运行"
        vpn.phase == VpnPhase.DISCONNECTED && vpn.detail == "等待连接" -> "配置已就绪"
        else -> vpn.detail
    }
    Box(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(23.dp))
            .background(Brush.linearGradient(listOf(Color(0xFF183CB9), Color(0xFF365CF5), Color(0xFF476FFE)))),
    ) {
        // Static contour lines convey the route motif without simulating live activity.
        Canvas(Modifier.matchParentSize()) {
            val w = size.width
            val h = size.height
            repeat(12) { i ->
                val shift = i * .044f
                val path = Path().apply {
                    moveTo(w * .04f, h * (1.10f + shift))
                    cubicTo(w * .53f, h * (1.30f + shift), w * .64f, h * (-.08f + shift), w * 1.08f, h * (-.11f + shift))
                }
                drawPath(path, Color.White.copy(alpha = .15f), style = Stroke(1.dp.toPx()))
            }
        }
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 25.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                    Box(Modifier.size(8.dp).background(if (connected) Color(0xFF76F6C1) else Color(0xFFCDD9FF), CircleShape))
                    Text("VPN 状态", fontSize = 13.sp, color = Color.White, fontWeight = FontWeight.Medium)
                }
                Text(title, fontSize = 29.sp, lineHeight = 36.sp, fontWeight = FontWeight.Bold, color = Color.White)
                Text(status, fontSize = 13.sp, lineHeight = 19.sp, maxLines = 3, overflow = TextOverflow.Ellipsis, color = Color(0xFFE8EDFF))
            }
            Column(
                Modifier.clip(RoundedCornerShape(20.dp))
                    .clickable(enabled = !busy, role = Role.Button,
                        onClick = if (running) onDisconnect else if (needsSetup) onPrepare else onConnect)
                    .padding(horizontal = 5.dp, vertical = 4.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(7.dp),
            ) {
                Box(Modifier.size(76.dp).background(Color.White.copy(alpha = .18f), CircleShape)
                    .padding(6.dp).background(Color.White, CircleShape), contentAlignment = Alignment.Center) {
                    if (busy) CircularProgressIndicator(Modifier.size(28.dp), strokeWidth = 3.dp, color = Color(0xFF244BE0))
                    else Symbol(if (needsSetup) Glyph.Feeds else Glyph.Power, Color(0xFF244BE0), 31.dp)
                }
                Text(action, color = Color.White, fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun CurrentRoute(standalone: Boolean, onClick: () -> Unit) {
    val nodeLabel = rememberNodeLabels(standalone)
    val groups by RuntimeObservability.groups.collectAsStateWithLifecycle()
    val routing by CoreGraph.repository.routing.collectAsStateWithLifecycle()
    val default = routing.defaultTag
    val selected = groups.firstOrNull { it.tag == default && it.selected.isNotBlank() }?.selected
        ?: routing.selections[default] ?: routing.policy?.defaultOutbound
    val label = when {
        default in routing.blockedGroups -> "出口不可用 · 已阻断"
        selected.isNullOrBlank() -> "选择节点"
        selected == "direct" -> "直接连接"
        selected == LocalRouting.AUTOMATIC -> "自动选择"
        else -> nodeLabel(selected)
    }
    Shortcut("默认代理", label, Glyph.Route, onClick)
}

@Composable
private fun Shortcut(title: String, label: String, glyph: Glyph, onClick: () -> Unit) {
    AppCard(Modifier.clip(RoundedCornerShape(18.dp)).clickable(role = Role.Button, onClick = onClick)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Box(Modifier.size(42.dp).background(AccentSoft, RoundedCornerShape(13.dp)), contentAlignment = Alignment.Center) {
                Symbol(glyph)
            }
            Column(Modifier.weight(1f)) {
                Text(title, color = Muted, style = MaterialTheme.typography.labelMedium)
                Text(label, color = Ink, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
            Symbol(Glyph.Arrow, Muted, 18.dp)
        }
    }
}

@Composable
private fun TrafficPanel(onClick: () -> Unit) {
    AppCard(Modifier.clip(RoundedCornerShape(18.dp)).clickable(role = Role.Button, onClick = onClick)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text("实时流量", color = Ink, fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("流量统计", color = AccentDark, fontSize = 13.sp)
                Symbol(Glyph.Arrow, AccentDark, 16.dp)
            }
        }
        // Keep the high-frequency collector inside the visible stats card.
        TrafficReadings()
    }
}

@Composable
private fun TrafficReadings() {
    val traffic by RuntimeObservability.traffic.collectAsStateWithLifecycle()
    Row(Modifier.fillMaxWidth().padding(top = 14.dp), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        Speed(Glyph.Download, "下载", traffic.downlink, Modifier.weight(1f))
        Speed(Glyph.Upload, "上传", traffic.uplink, Modifier.weight(1f))
    }
    HorizontalDivider(Modifier.padding(vertical = 13.dp), color = Line)
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("活动连接  " + (traffic.connectionsIn + traffic.connectionsOut), color = Muted, fontSize = 13.sp, modifier = Modifier.weight(1f))
        Text("累计  " + formatBytes(traffic.uplinkTotal + traffic.downlinkTotal), color = Muted, fontSize = 13.sp, modifier = Modifier.weight(1f))
    }
}

@Composable
private fun Speed(icon: Glyph, label: String, rate: Long, modifier: Modifier) {
    Column(modifier) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            Symbol(icon, Accent, 17.dp)
            Text(label, color = Muted, fontSize = 13.sp)
        }
        Text(formatBytes(rate) + "/s", color = Ink, fontSize = 19.sp, lineHeight = 25.sp, fontWeight = FontWeight.SemiBold)
    }
}
