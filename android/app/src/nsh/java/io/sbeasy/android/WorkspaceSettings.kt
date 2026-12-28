package io.sbeasy.android

import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.sbeasy.android.core.*
import io.sbeasy.android.libbox.AndroidVpnProtection

@Composable
internal fun settingsDocument(
    ids: WorkspaceIds, state: WorkspaceState, control: ControlPlaneSnapshot, vpn: VpnSnapshot,
    disconnect: () -> Unit, fallback: () -> Unit,
): WorkspaceDocument {
    val context = LocalContext.current
    val stopped = vpn.phase.offline && RuntimeBridge.control == null
    val idle = !state.working && control.syncPhase != SyncPhase.SYNCING
    if (state.page.panel == Panel.SYSTEM) {
        val protection by AndroidVpnProtection.state.collectAsStateWithLifecycle()
        var exempt by remember { mutableStateOf(false) }
        LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
            AndroidVpnProtection.refresh()
            exempt = context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName)
        }
        fun launch(intent: Intent) {
            runCatching { context.startActivity(intent) }.onFailure { state.message = "请从系统设置打开此选项。" }
        }
        fun status(flag: Boolean?) = when (flag) {
            true -> "已启用"
            false -> "未启用"
            null -> "未知"
        }
        return WorkspaceDocument(ids, "system", "后台与系统 VPN").apply {
            section("后台恢复") {
                item("电池优化设置", if (exempt) "已豁免" else "休眠时后台检测可能暂停") {
                    launch(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                }
                item("应用后台与省电设置", "小米或 HyperOS 可选择不限制，并允许后台运行") {
                    launch(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, "package:${context.packageName}".toUri()))
                }
            }
            section("系统 VPN") {
                item("始终开启", "系统自动启动 VPN", status(protection.alwaysOn))
                item("断线阻断", "阻止未通过 VPN 的连接，可能影响局域网", status(protection.lockdown))
                item("打开系统 VPN 设置", "Android 10 及以上可在 VPN 运行时读取状态") {
                    launch(Intent(Settings.ACTION_VPN_SETTINGS))
                }
            }
            if (!stopped) action("断开 VPN", !vpn.phase.changing, danger = true, click = disconnect)
        }
    }
    return WorkspaceDocument(ids, "settings", "设置", control.mode.label).apply {
        section("设备与中心") {
            item("应用", value = BuildConfig.VERSION_NAME)
            item("sing-box", value = vpn.coreVersion?.let { displayLabel(it) } ?: "尚未启动")
            control.enrollment?.let { enrollment ->
                item("设备", value = displayLabel(enrollment.hostName))
                item("配置", value = displayLabel(control.config?.profileName ?: enrollment.profileName))
                item("中心地址", "仅在本机查看或复制", if (enrollment.server.startsWith("https:", true)) "HTTPS" else "HTTP") {
                    state.confirm("中心地址", enrollment.server, "复制") {
                        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("中心地址", enrollment.server))
                    }
                }
                if (ManagedTransportPolicy.canAllowLocalHttp(enrollment.server)) {
                    val allow = !enrollment.allowInsecureLocalHttp
                    item("允许此 HTTP 中心", if (stopped) "HTTP 会明文传输设备令牌与配置" else "断开 VPN 后可更改",
                        checked = !allow, enabled = stopped && idle) {
                        state.confirm(if (allow) "允许此 HTTP 中心？" else "关闭 HTTP 授权？",
                            "${enrollment.server}\nHTTP 会明文传输设备令牌与配置。仅在可信网络中授权。", if (allow) "允许" else "关闭") {
                            state.launch { allowManagedLocalHttp(allow) }
                        }
                    }
                }
            }
        }
        section("配置与恢复") {
            item(if (idle) "立即同步配置" else "正在处理…", enabled = idle, click = state::sync)
            item("检查更新与旧版恢复") { state.open(Panel.UPDATES) }
            item("加密偏好备份与中心漫游") { state.open(Panel.PREFERENCES) }
            item("后台与系统 VPN", "电池优化、始终开启和断线阻断") { state.open(Panel.SYSTEM) }
            item("使用原生界面", "可在设置中切回 NSH", click = fallback)
        }
        section("客户端模式") {
            val managed = control.mode == ClientMode.MANAGED
            item(if (managed) "切换到独立模式" else "切换到受管模式",
                if (stopped) "两种模式的配置分别保存" else "请先断开 VPN", enabled = stopped && idle) {
                state.changeMode(control.mode)
            }
            if (managed) item("清除本机并重新注册", enabled = stopped && idle, danger = true) {
                state.confirm("清除本机并重新注册？", "将清除本机凭据、配置和服务分组设置。中心端设备不会被删除。", "清除本机") {
                    state.launch { forgetDevice() }
                }
            }
        }
    }
}
