package io.sbeasy.android

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.sbeasy.android.core.CoreGraph
import io.sbeasy.android.core.LocalRouting
import io.sbeasy.android.core.LocalSubscription
import io.sbeasy.android.core.NodeHealthResult
import io.sbeasy.android.core.ProxyItemSnapshot

// The engine and persisted selections always use the original tag. Only translate
// prefixes belonging to known local subscriptions, never managed node names.
internal class NodeLabels(subscriptions: List<LocalSubscription>) {
    private val sources = subscriptions.associate { it.nodeTagPrefix to it.name }
    operator fun invoke(tag: String): String {
        val source = sources.entries.firstOrNull { tag.startsWith(it.key) } ?: return tag
        return "${tag.removePrefix(source.key)} · ${source.value}"
    }
}

@Composable
internal fun rememberNodeLabels(standalone: Boolean): NodeLabels {
    if (!standalone) return remember { NodeLabels(emptyList()) }
    val subscriptions by CoreGraph.repository.subscriptions.collectAsStateWithLifecycle()
    return remember(subscriptions) { NodeLabels(subscriptions) }
}

internal typealias PickerRenderer = @Composable (
    snapshot: Map<String, Any>,
    select: (String) -> Unit,
    fallback: () -> Unit,
) -> Unit

// Keep the bridge limited to the same display fields as the Compose rows.
internal fun pickerSnapshot(
    title: String,
    nodes: List<ProxyItemSnapshot>,
    selectedTag: String?,
    label: NodeLabels,
    measurements: List<NodeHealthResult>,
    enabled: Boolean,
): Map<String, Any> {
    val health = measurements.associateBy { it.tag }
    val rows = nodes.map { node ->
        val automatic = node.tag == LocalRouting.AUTOMATIC
        val direct = node.tag == "direct"
        val result = if (automatic || direct) null else health[node.tag]
        val detail = when {
            automatic -> "仅使用候选池内的节点"
            direct -> "不使用代理"
            else -> listOfNotNull(
                result?.takeUnless { it.healthy }?.let { "不可用" },
                result?.quality?.let { "${it.score} 分 · ${it.successes}/${it.samples} 次响应" },
            ).joinToString(" · ")
        }
        buildMap<String, Any> {
            put("id", node.tag)
            put("name", if (automatic) "自动选择" else if (direct) "直接连接" else label(node.tag))
            put("group", node.type)
            put("detail", detail)
            put("disabled", !enabled)
            result?.takeIf { it.healthy }?.latencyMillis?.let { put("latency", it) }
        }
    }
    return buildMap {
        put("title", title)
        put("rows", rows)
        selectedTag?.let { put("selected", it) }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun DirectorySheet(
    snapshot: Map<String, Any>,
    onDismiss: () -> Unit,
    onFallback: () -> Unit,
    error: String? = null,
    onChoose: (String) -> Unit,
) {
    val renderer = embeddedPicker ?: return
    ModalBottomSheet(
        onDismissRequest = onDismiss, containerColor = SurfaceColor,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = onFallback) { Text("使用原生列表") }
            Spacer(Modifier.weight(1f))
            TextButton(onClick = onDismiss) { Text("取消") }
        }
        error?.let { ErrorText(it) }
        renderer(snapshot, onChoose, onFallback)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun NodePicker(
    title: String,
    nodes: List<ProxyItemSnapshot>,
    selectedTag: String?,
    label: NodeLabels,
    measurements: List<NodeHealthResult>,
    enabled: Boolean,
    error: String?,
    onDismiss: () -> Unit,
    onChoose: (String) -> Unit,
) {
    var fallback by remember { mutableStateOf(false) }
    if (embeddedPicker != null && !LocalNativeUi.current && !fallback) {
        val snapshot = remember(title, nodes, selectedTag, label, measurements, enabled) {
            pickerSnapshot(title, nodes, selectedTag, label, measurements, enabled)
        }
        DirectorySheet(snapshot, onDismiss, { fallback = true }, error) { id ->
            if (enabled && nodes.any { it.tag == id }) onChoose(id)
        }
        return
    }
    var query by remember { mutableStateOf("") }
    val rows = remember(nodes, query, label) {
        val q = query.trim()
        if (q.isEmpty()) nodes else nodes.filter {
            it.tag.contains(q, ignoreCase = true) || it.type.contains(q, ignoreCase = true) ||
                label(it.tag).contains(q, ignoreCase = true) ||
                (it.type == "automatic" && "自动".contains(q)) || (it.tag == "direct" && "直连".contains(q))
        }
    }
    val health = remember(measurements) { measurements.associateBy { it.tag } }
    val scroll = rememberLazyListState()
    LaunchedEffect(query) { scroll.scrollToItem(0) }
    ModalBottomSheet(
        onDismissRequest = onDismiss, containerColor = SurfaceColor,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    ) {
        Column(Modifier.padding(horizontal = 18.dp).fillMaxWidth().imePadding()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, fontWeight = FontWeight.Bold, fontSize = 19.sp, color = Ink, modifier = Modifier.weight(1f))
                TextButton(onClick = onDismiss) { Text("取消") }
            }
            OutlinedTextField(
                value = query, onValueChange = { query = it }, label = { Text("搜索节点或协议") },
                singleLine = true, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
            )
            error?.let { ErrorText(it) }
            if (rows.isEmpty()) Text("没有匹配的节点", color = Muted, modifier = Modifier.padding(vertical = 36.dp))
            LazyColumn(
                state = scroll, modifier = Modifier.fillMaxWidth().heightIn(max = 480.dp).selectableGroup(),
                contentPadding = PaddingValues(bottom = 18.dp), verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                items(rows, key = { it.tag }) { node ->
                    val chosen = selectedTag == node.tag
                    val automatic = node.tag == LocalRouting.AUTOMATIC
                    val direct = node.tag == "direct"
                    Row(
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp))
                            .background(if (chosen) AccentSoft else Color.Transparent)
                            .selectable(chosen, enabled = enabled, role = Role.RadioButton) { onChoose(node.tag) }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        RadioButton(selected = chosen, onClick = null, enabled = enabled)
                        Column(Modifier.weight(1f)) {
                            Text(if (automatic) "自动选择" else if (direct) "直接连接" else label(node.tag),
                                color = if (chosen) AccentDark else Ink, fontWeight = FontWeight.SemiBold, fontSize = 15.sp,
                                maxLines = 2, overflow = TextOverflow.Ellipsis)
                            Text(if (automatic) "仅使用候选池内的节点" else if (direct) "不使用代理" else node.type,
                                style = MaterialTheme.typography.bodySmall, color = Muted)
                            if (!direct && !automatic) health[node.tag]?.quality?.let { quality ->
                                Text("${quality.score} 分 · ${quality.successes}/${quality.samples} 次响应",
                                    color = Muted, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        if (!direct && !automatic) {
                            val result = health[node.tag]
                            val delay = result?.latencyMillis ?: 0
                            if (result != null && !result.healthy) Text("不可用", color = Danger, fontSize = 12.sp)
                            else DelayBadge(delay)
                        }
                    }
                }
            }
        }
    }
}
