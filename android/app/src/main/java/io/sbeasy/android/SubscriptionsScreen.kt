package io.sbeasy.android

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.Alignment
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.sbeasy.android.core.ClientMode
import io.sbeasy.android.core.CoreGraph
import io.sbeasy.android.core.LocalSubscription
import io.sbeasy.android.core.VpnPhase
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

internal class SubscriptionControls(
    val subscriptions: List<LocalSubscription>,
    val busy: Boolean,
    val editing: Boolean,
    val edit: (LocalSubscription?) -> Unit,
    val refresh: (LocalSubscription) -> Unit,
    val delete: (LocalSubscription) -> Unit,
)

@Composable
internal fun SubscriptionsScreen(mode: ClientMode, phase: VpnPhase, renderNative: Boolean = true): SubscriptionControls? {
    val subscriptions by CoreGraph.repository.subscriptions.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var editing by remember { mutableStateOf<LocalSubscription?>(null) }
    var showEditor by remember { mutableStateOf(false) }
    var showDirectory by remember { mutableStateOf(false) }
    var pendingDelete by remember { mutableStateOf<LocalSubscription?>(null) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var showHelp by rememberSaveable { mutableStateOf(false) }
    val disconnected = phase == VpnPhase.DISCONNECTED || phase == VpnPhase.ERROR
    val embedded = embeddedPicker != null && !LocalNativeUi.current
    val total = remember(subscriptions) { subscriptions.sumOf { it.nodes.size } }
    fun refresh(record: LocalSubscription) {
        if (busy) return
        busy = true; message = null
        scope.launch {
            runCatching { CoreGraph.repository.refreshSubscriptions(force = true, onlyId = record.id) }
                .onFailure { message = "刷新失败，已保留原配置" }
            busy = false
        }
    }
    if (renderNative) LazyColumn(contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item {
            AppCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Symbol(Glyph.Feeds)
                    Text("本机订阅", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    Text("${subscriptions.size} 个来源 · $total 个节点", color = Muted, style = MaterialTheme.typography.labelLarge)
                }
                Text(if (mode == ClientMode.STANDALONE) "导入节点后即可连接，已保存的配置可离线启动。"
                    else "目前使用管理中心的配置。切换到独立模式后，本机订阅才会生效。",
                    color = Muted, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(vertical = 14.dp))
                Button(onClick = { editing = null; showEditor = true }, enabled = !busy,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp), shape = RoundedCornerShape(14.dp)) {
                    Text("添加订阅或粘贴节点")
                }
                if (embedded && subscriptions.size > 1) {
                    OutlinedButton(onClick = { showDirectory = true }, enabled = !busy,
                        modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("搜索并编辑订阅") }
                }
                if (mode == ClientMode.MANAGED) OutlinedButton(onClick = {
                    scope.launch { runCatching { CoreGraph.repository.switchMode(ClientMode.STANDALONE) }.onFailure { message = it.message } }
                }, enabled = disconnected && !busy, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) {
                    Text(if (disconnected) "切换到独立模式" else "先断开 VPN 再切换模式")
                }
                TextButton(onClick = { showHelp = !showHelp }) { Text(if (showHelp) "收起说明" else "支持的格式与更新方式") }
                if (showHelp) {
                    Text("支持订阅 URL、分享链接、Clash YAML、sing-box JSON 和 Base64。导入节点和连接节点所需的直连 DNS。网站 DNS、分组和路由仍由本机管理。独立模式默认代理公网流量，私网直连。可前往代理页编辑分组。", style = MaterialTheme.typography.bodySmall, color = Muted)
                    Text("允许通知后，订阅将在到期前 3 天或剩余流量不超过 10% 时提醒。后台检查每天最多通知一次，可在系统通知设置中关闭订阅提醒。",
                        style = MaterialTheme.typography.bodySmall, color = Muted, modifier = Modifier.padding(top = 8.dp))
                    Text("自动更新最短间隔为 15 分钟，系统省电可能延迟更新。失败时保留原节点，已选出口与分组保存在本机。", style = MaterialTheme.typography.bodySmall, color = Muted, modifier = Modifier.padding(top = 8.dp))
                }
                message?.let { Text(it, color = MaterialTheme.colorScheme.primary) }
            }
        }
        items(subscriptions, key = { it.id }) { record ->
            AppCard {
                Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                    Text(record.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text("${record.nodes.size} 个节点 · ${record.format} · ${if (record.remote) if (record.intervalMinutes > 0) "每 ${record.intervalMinutes} 分钟更新" else "手动更新" else "本机粘贴"}")
                    Text("最近成功：${if (record.lastSuccess > 0) DateFormat.getDateTimeInstance().format(Date(record.lastSuccess)) else "尚未更新"}", style = MaterialTheme.typography.bodySmall)
                    record.quota.remaining?.let { remaining ->
                        Text("套餐剩余 ${subscriptionBytes(remaining)} / ${subscriptionBytes(record.quota.total ?: 0)}")
                    }
                    record.quota.expire?.let { expire ->
                        Text("${if (record.quota.expired(System.currentTimeMillis())) "已到期" else "到期"}：${DateFormat.getDateTimeInstance().format(Date(expire * 1000))}", color = if (record.quota.expired(System.currentTimeMillis())) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                    }
                    if (record.remote && record.quota.total == null && record.quota.expire == null) Text("提供方未返回套餐余量或到期信息", style = MaterialTheme.typography.bodySmall, color = Muted)
                    record.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                    if (record.issues.isNotEmpty()) {
                        Text("跳过 ${record.issues.size} 项", color = MaterialTheme.colorScheme.error)
                        record.issues.forEach { Text(if (it.index == 0) it.reason else "第 ${it.index} 项：${it.reason}", style = MaterialTheme.typography.bodySmall) }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        TextButton(onClick = { refresh(record) }, enabled = !busy) { Text(if (record.remote) "刷新" else "重新解析") }
                        TextButton(onClick = { editing = record; showEditor = true }, enabled = !busy) { Text("编辑") }
                        TextButton(onClick = { pendingDelete = record }, enabled = !busy) { Text("删除", color = Danger) }
                    }
                }
            }
        }
    }
    if (showDirectory) {
        val close = { showDirectory = false }
        val snapshot = remember(subscriptions, busy) { subscriptionDirectory(subscriptions, busy) }
        DirectorySheet(snapshot, close, close) { id ->
            if (!busy) subscriptions.firstOrNull { it.id == id }?.let {
                close()
                editing = it
                showEditor = true
            }
        }
    }
    if (showEditor) SubscriptionEditor(editing, onDismiss = { showEditor = false }, onSaved = { report ->
        showEditor = false; message = report
    })
    pendingDelete?.let { record ->
        AlertDialog(onDismissRequest = { pendingDelete = null }, title = { Text("删除 ${record.name}？") },
            text = { Text("将删除本机保存的订阅地址和节点。请先为正在使用此订阅的分组选好其他出口。") },
            confirmButton = { TextButton(onClick = {
                pendingDelete = null; busy = true
                scope.launch { runCatching { CoreGraph.repository.removeSubscription(record.id) }.onFailure { message = it.message }; busy = false }
            }) { Text("删除") } }, dismissButton = { TextButton(onClick = { pendingDelete = null }) { Text("取消") } })
    }
    if (renderNative) return null
    if (message != null) AlertDialog(onDismissRequest = { message = null },
        title = { Text("订阅更新") }, text = { Text(message.orEmpty()) },
        confirmButton = { TextButton(onClick = { message = null }) { Text("知道了") } })
    return SubscriptionControls(subscriptions, busy, showEditor || pendingDelete != null || message != null,
        { editing = it; showEditor = true }, ::refresh, { pendingDelete = it })
}

// Editing still takes place in the native dialog. Never send URLs, credentials,
// raw nodes or provider responses to the embedded directory.
internal fun subscriptionDirectory(subscriptions: List<LocalSubscription>, busy: Boolean) = mapOf(
    "title" to "本机订阅", "action" to "编辑",
    "rows" to subscriptions.map {
        mapOf("id" to it.id, "name" to it.name, "group" to if (it.remote) "远程订阅" else "本机粘贴",
            "detail" to "${it.nodes.size} 个节点", "disabled" to busy)
    },
)

@Composable
private fun SubscriptionEditor(record: LocalSubscription?, onDismiss: () -> Unit, onSaved: (String) -> Unit) {
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf(record?.name.orEmpty()) }
    var source by remember { mutableStateOf(record?.source.orEmpty()) }
    var remote by remember { mutableStateOf(record?.remote ?: true) }
    var interval by remember { mutableStateOf((record?.intervalMinutes ?: 360).toString()) }
    var allowInsecure by remember { mutableStateOf(record?.allowInsecure ?: false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(onDismissRequest = { if (!busy) onDismiss() }, title = { Text(if (record == null) "添加本机订阅" else "编辑订阅") }, text = {
        LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item { OutlinedTextField(name, { name = it }, label = { Text("名称") }, modifier = Modifier.fillMaxWidth(), singleLine = true) }
            item { Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) { TextButton(onClick = { remote = true }, enabled = !busy) { Text(if (remote) "● 订阅 URL" else "订阅 URL") }; TextButton(onClick = { remote = false }, enabled = !busy) { Text(if (!remote) "● 粘贴内容" else "粘贴内容") } } }
            item { OutlinedTextField(source, { source = it }, label = { Text(if (remote) "HTTPS 订阅地址" else "分享链接 / YAML / JSON / Base64") }, modifier = Modifier.fillMaxWidth(), minLines = 3, maxLines = 8) }
            if (remote) {
                item { OutlinedTextField(interval, { interval = it }, label = { Text("更新间隔（分钟，0 关闭）") }, singleLine = true, modifier = Modifier.fillMaxWidth()) }
                item { Row { Column(Modifier.weight(1f)) { Text("允许局域网 HTTP"); Text("HTTP 会明文传输订阅凭据", style = MaterialTheme.typography.bodySmall) }; Switch(allowInsecure, { allowInsecure = it }) } }
            }
            item { Text("订阅原文和地址使用 Android Keystore 加密保存；运行配置保存在应用私有目录，不会发送到中心或第三方转换服务。", style = MaterialTheme.typography.bodySmall) }
            error?.let { item { Text(it, color = MaterialTheme.colorScheme.error) } }
        }
    }, confirmButton = {
        TextButton(onClick = {
            busy = true; error = null
            scope.launch {
                runCatching { CoreGraph.repository.saveSubscription(record?.id, name, source, remote, if (remote) interval.toIntOrNull() ?: -1 else 0, allowInsecure) }
                    .onSuccess { onSaved(it.summary) }
                    .onFailure { error = it.message ?: "订阅导入失败，原配置保持可用" }
                busy = false
            }
        }, enabled = !busy && name.isNotBlank() && source.isNotBlank()) { Text(if (busy) "校验与保存中…" else "导入并保存") }
    }, dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text("取消") } })
}

internal fun subscriptionBytes(value: Long): String = when {
    value >= 1024L * 1024 * 1024 -> "%.2f GB".format(value / (1024.0 * 1024 * 1024))
    value >= 1024L * 1024 -> "%.1f MB".format(value / (1024.0 * 1024))
    else -> "$value B"
}
