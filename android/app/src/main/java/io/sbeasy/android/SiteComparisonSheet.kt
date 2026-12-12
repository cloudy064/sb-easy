package io.sbeasy.android

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.sbeasy.android.core.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SiteComparisonSheet(
    tag: String,
    name: String,
    nodes: List<String>,
    selected: String,
    automatic: Boolean,
    label: NodeLabels,
    onDismiss: () -> Unit,
    onSelected: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var address by remember { mutableStateOf("") }
    var chosen by remember(nodes) { mutableStateOf(
        if (nodes.size <= 32) nodes.toSet() else nodes.filter { it == selected }.toSet(),
    ) }
    var choosing by remember { mutableStateOf(nodes.size > 32) }
    var query by remember { mutableStateOf("") }
    var testing by remember { mutableStateOf(false) }
    var selecting by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf<String?>(null) }
    var problem by remember { mutableStateOf<String?>(null) }
    var comparison by remember(nodes) { mutableStateOf<SiteComparison?>(null) }
    val result = comparison
    val rows = result?.results.orEmpty()
    val suggested = rows.firstOrNull()?.takeIf { it.healthy }?.tag
    val busy = testing || selecting

    fun test() {
        testing = true
        problem = null
        scope.launch {
            try {
                comparison = CoreGraph.repository.compareSite(tag, address, chosen.toList(), result)
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (error: Exception) {
                comparison = null
                problem = error.message
            } finally { testing = false }
        }
    }

    ModalBottomSheet(
        onDismissRequest = { if (!selecting) onDismiss() }, containerColor = SurfaceColor,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true, confirmValueChange = { !selecting }),
    ) {
        Column(Modifier.padding(horizontal = 18.dp).fillMaxWidth().imePadding()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(name, fontWeight = FontWeight.Bold, color = Ink, fontSize = 18.sp, modifier = Modifier.weight(1f))
                TextButton(onClick = onDismiss, enabled = !selecting) { Text(if (testing) "停止并关闭" else "关闭") }
            }
            LazyColumn(Modifier.weight(1f, fill = false), contentPadding = PaddingValues(bottom = 22.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)) {
                item {
                    OutlinedTextField(
                        address, { address = it; problem = null; comparison = null },
                        label = { Text("要比较的 HTTPS 网址") }, placeholder = { Text("https://example.com") },
                        singleLine = true, enabled = !busy, modifier = Modifier.fillMaxWidth(),
                    )
                }
                item {
                    Text("每个勾选的节点都会访问该网址。仅输入公开地址，测试会移除查询参数和片段，不改变当前出口。",
                        style = MaterialTheme.typography.bodySmall, color = Muted)
                }
                item {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        TextButton(onClick = { choosing = !choosing }, enabled = !busy, modifier = Modifier.weight(1f)) {
                            Text(if (choosing) "收起 · 已选 ${chosen.size}" else "选节点 · ${chosen.size}/${nodes.size}")
                        }
                        Button(onClick = { choosing = false; test() }, enabled = !busy && chosen.isNotEmpty() && address.isNotBlank()) {
                            Text(when { testing -> "正在测试…"; result != null -> "再测一次"; else -> "开始比较" })
                        }
                    }
                    if (testing) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    problem?.let { ErrorText(it) }
                }
                if (choosing) {
                    item {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(query, { query = it }, label = { Text("搜索节点，最多选 32 个") },
                                singleLine = true, modifier = Modifier.weight(1f))
                            TextButton(onClick = { chosen = emptySet(); comparison = null }) { Text("清空") }
                        }
                    }
                    items(nodes.filter { label(it).contains(query.trim(), ignoreCase = true) }, key = { it }) { node ->
                        val checked = node in chosen
                        val enabled = checked || chosen.size < 32
                        Row(Modifier.fillMaxWidth().toggleable(checked, enabled, role = Role.Checkbox) {
                            chosen = if (it) chosen + node else chosen - node
                            comparison = null
                        }.heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked, onCheckedChange = null, enabled = enabled)
                            Text(label(node), modifier = Modifier.padding(start = 10.dp), color = if (enabled) Ink else Muted)
                        }
                    }
                } else if (result != null) {
                    item {
                        Text(if (suggested != null) "建议先试 ${label(suggested)}" else "本次没有返回 2xx 的节点，请核对下面的状态",
                            color = if (suggested == null) Warn else AccentDark, fontWeight = FontWeight.SemiBold)
                        Text("按本次是否成功及质量分排序。只发送 HEAD，不登录或跟随跳转。403 表示网站限制访问，不能据此判定节点掉线。", color = Muted,
                            style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 5.dp))
                    }
                    items(rows, key = { it.tag }) { row ->
                        Row(Modifier.fillMaxWidth().background(if (row.tag == suggested) AccentSoft else MaterialTheme.colorScheme.surface,
                            RoundedCornerShape(14.dp)).padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(label(row.tag), fontWeight = FontWeight.SemiBold, color = Ink)
                                Text(row.summary(), color = if (row.healthy) Muted else Warn, style = MaterialTheme.typography.bodySmall)
                            }
                            if (row.tag == selected) Text("当前", color = Muted, fontSize = 12.sp)
                            else if (row.healthy) TextButton(onClick = { confirm = row.tag }, enabled = !busy) { Text("选用") }
                        }
                    }
                    item { Text("分数综合最近 10 次的成功率、速度和稳定性，仅供参考。重复测试可增加样本，关闭后清空本次比较。",
                        style = MaterialTheme.typography.bodySmall, color = Muted) }
                }
            }
        }
    }
    val node = confirm
    if (node != null && result != null) {
        AlertDialog(onDismissRequest = { confirm = null }, title = { Text("切换到 ${label(node)}？") },
            text = { Text(if (automatic) "本组将从自动选择变为固定节点，自动切换将暂停。" else "本组将固定使用这个节点。") },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("取消") } },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    selecting = true
                    scope.launch {
                        try {
                            CoreGraph.repository.selectOutbound(tag, node, result)
                            onSelected(node)
                        } catch (cancelled: CancellationException) { throw cancelled }
                        catch (_: Exception) { problem = "切换未完成，请核对当前配置和网络后重新比较。" }
                        finally { selecting = false }
                    }
                }) { Text("确认切换") }
            })
    }
}

internal fun NodeHealthResult.summary(): String {
    val response = when (httpStatus) {
        null -> if (healthy) "$latencyMillis ms" else "未收到响应"
        in 200..299 -> "HTTP $httpStatus · $latencyMillis ms"
        in 300..399 -> "HTTP $httpStatus · 网站要求跳转"
        401, 403 -> "HTTP $httpStatus · 访问受限"
        405, 501 -> "HTTP $httpStatus · 不支持此测试"
        429 -> "HTTP 429 · 请求过于频繁"
        in 500..599 -> "HTTP $httpStatus · 网站服务异常"
        else -> "HTTP $httpStatus · 请核对网址"
    }
    return quality?.let { "$response · ${it.score} 分 · ${it.successes}/${it.samples} 次成功" } ?: response
}

@Composable
internal fun SwitchHistory(events: List<AutoSwitch>, label: NodeLabels) {
    var open by remember { mutableStateOf(false) }
    TextButton(onClick = { open = true }) { Text("自动切换记录（${events.size}）") }
    if (!open) return
    AlertDialog(onDismissRequest = { open = false }, title = { Text("自动切换记录") },
        text = {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                item {
                    Text("只在本机内存保留最近 20 次切换尝试。更改分流策略或重启应用后清空。", style = MaterialTheme.typography.bodySmall, color = Muted)
                }
                if (events.isEmpty()) item { Text("还没有自动切换记录") }
                items(events) { event ->
                    val transport = when (event.transport) {
                        AccessTransport.WIFI -> "Wi-Fi"
                        AccessTransport.CELLULAR -> "移动网络"
                        AccessTransport.OTHER -> "其他网络"
                    }
                    val reason = when (event.reason) {
                        SwitchReason.NETWORK_PREFERENCE -> "网络首选"
                        SwitchReason.FASTER -> "延迟改善"
                        SwitchReason.UNREACHABLE -> "原节点探测失败"
                    }
                    val status = when (event.outcome) {
                        SwitchOutcome.VERIFIED -> "复测通过"
                        SwitchOutcome.SWITCH_FAILED -> "切换失败"
                        SwitchOutcome.RESTORED -> "复测失败，已恢复原出口"
                        SwitchOutcome.RESTORE_FAILED -> "复测失败，未能恢复原出口"
                    }
                    val time = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(event.timestamp))
                    Text("$time · $transport", color = Muted, style = MaterialTheme.typography.bodySmall)
                    Text("${event.group} · $reason", fontWeight = FontWeight.SemiBold)
                    Text("${label(event.from)} → ${label(event.to)}")
                    Text(status, color = if (event.outcome == SwitchOutcome.VERIFIED) AccentDark else Warn)
                }
            }
        },
        confirmButton = { TextButton(onClick = { open = false }) { Text("关闭") } })
}
