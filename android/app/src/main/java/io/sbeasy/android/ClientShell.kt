package io.sbeasy.android

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.sbeasy.android.core.ClientMode
import io.sbeasy.android.core.ControlPlaneSnapshot
import io.sbeasy.android.core.VpnPhase
import io.sbeasy.android.core.VpnSnapshot

internal val LocalNativeUi = androidx.compose.runtime.staticCompositionLocalOf { false }

internal typealias WorkspaceRenderer = @Composable (
    control: ControlPlaneSnapshot,
    vpn: VpnSnapshot,
    selected: Destination,
    navigate: (Destination) -> Unit,
    connect: () -> Unit,
    disconnect: () -> Unit,
    fallback: () -> Unit,
) -> Unit

internal enum class Destination(val label: String, val icon: Glyph) {
    Home("总览", Glyph.Home),
    Proxies("代理", Glyph.Route),
    Feeds("订阅", Glyph.Feeds),
    Tools("诊断", Glyph.Pulse),
    Settings("设置", Glyph.Settings),
}

@Composable
internal fun AppShell(
    selected: Destination,
    onSelect: (Destination) -> Unit,
    control: ControlPlaneSnapshot,
    phase: VpnPhase,
    content: @Composable () -> Unit,
) {
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val wide = maxWidth >= 720.dp
        Row(Modifier.fillMaxSize()) {
            if (wide) {
                Column(
                    Modifier.width(180.dp).fillMaxHeight().background(SurfaceColor)
                        .verticalScroll(rememberScrollState()).padding(14.dp).selectableGroup(),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Wordmark()
                    Spacer(Modifier.height(12.dp))
                    Destination.entries.forEach { tab ->
                        val chosen = selected == tab
                        val tint = if (chosen) AccentDark else Muted
                        Row(
                            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).clip(RoundedCornerShape(14.dp))
                                .background(if (chosen) AccentSoft else Color.Transparent)
                                .selectable(chosen, role = Role.Tab) { onSelect(tab) }.padding(horizontal = 16.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Symbol(tab.icon, tint)
                            Text(tab.label, color = tint, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
            Column(Modifier.weight(1f).fillMaxHeight(), horizontalAlignment = Alignment.CenterHorizontally) {
                Row(
                    Modifier.widthIn(max = 900.dp).fillMaxWidth().padding(horizontal = 20.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (wide || selected != Destination.Home) {
                        Text(selected.label, color = Ink, fontSize = 23.sp, fontWeight = FontWeight.Bold)
                    } else Wordmark()
                    Spacer(Modifier.weight(1f))
                    val standalone = control.mode == ClientMode.STANDALONE
                    val label = if (standalone) "独立模式" else control.enrollment?.hostName?.ifBlank { null } ?: "受管模式"
                    val online = phase == VpnPhase.CONNECTED
                    Row(
                        Modifier.padding(start = 12.dp).widthIn(max = 148.dp)
                            .background(if (online) MaterialTheme.colorScheme.tertiaryContainer else SurfaceRaised, CircleShape)
                            .padding(horizontal = 12.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        val tint = if (online) MaterialTheme.colorScheme.tertiary else Muted
                        Box(Modifier.size(7.dp).background(tint, CircleShape))
                        Text(label, color = tint, maxLines = 1, overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(start = 7.dp), style = MaterialTheme.typography.labelMedium)
                    }
                }
                Box(Modifier.weight(1f).widthIn(max = 900.dp).fillMaxWidth()) { content() }
                if (!wide) {
                    HorizontalDivider(color = Line)
                    NavigationBar(containerColor = SurfaceColor, tonalElevation = 0.dp, windowInsets = WindowInsets(0, 0, 0, 0)) {
                        Destination.entries.forEach { tab ->
                            val active = selected == tab
                            NavigationBarItem(
                                selected = active, onClick = { onSelect(tab) },
                                icon = { Symbol(tab.icon, if (active) Accent else Muted, 23.dp) },
                                label = { Text(tab.label, fontSize = 12.sp, fontWeight = if (active) FontWeight.Bold else FontWeight.Normal) },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedTextColor = AccentDark, indicatorColor = AccentSoft, unselectedTextColor = Muted,
                                ),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
internal fun Wordmark() {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        BrandMark()
        Text("sb-easy", fontSize = 21.sp, color = Ink, fontWeight = FontWeight.Bold, letterSpacing = (-0.6).sp)
    }
}
