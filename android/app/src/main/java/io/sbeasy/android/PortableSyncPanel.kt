package io.sbeasy.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import io.sbeasy.android.core.CoreGraph
import io.sbeasy.android.core.PortableSyncSession
import io.sbeasy.android.core.PortableSyncSession.Direction
import io.sbeasy.android.core.PreferencesSyncClient
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay

@Composable
internal fun PortableSyncPanel(
    client: PreferencesSyncClient,
    enabled: Boolean,
    onActiveChange: (Boolean) -> Unit,
    onExpired: () -> Unit,
) {
    val context = LocalContext.current
    var direction by remember { mutableStateOf<Direction?>(null) }
    var includeRoutes by remember { mutableStateOf(false) }
    var autoAdd by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    var prompt by remember { mutableStateOf(false) }
    var session by remember { mutableStateOf<PortableSyncSession?>(null) }
    var review by remember { mutableStateOf<String?>(null) }
    var message by remember { mutableStateOf("") }
    var confirming by remember { mutableIntStateOf(0) }

    fun stop(reason: String) {
        session?.close()
        session = null
        password = ""
        prompt = false
        review = null
        autoAdd = false
        includeRoutes = false
        confirming = 0
        message = reason
        onActiveChange(false)
    }

    DisposableEffect(session) {
        val current = session
        onDispose { current?.close() }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) {
        password = ""
        prompt = false
        if (session != null) stop("页面已离开前台，跨端同步已停止")
    }
    LaunchedEffect(session, confirming) {
        val current = session ?: return@LaunchedEffect
        var confirm = confirming > 0
        try {
            while (session === current) {
                val result = current.checkNow(confirm)
                if (session !== current) return@LaunchedEffect
                if (result.imported) SubscriptionRefreshService.schedule(context)
                if (result.needsConfirmation) {
                    review = result.message
                    message = "等待确认，自动检查已暂停"
                    return@LaunchedEffect
                }
                message = result.message
                confirm = false
                delay(30_000)
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            if (session !== current) return@LaunchedEffect
            if (!client.authenticated) {
                stop("")
                onExpired()
            } else {
                val reason = when (failure) {
                    is IOException -> "网络中断或写入结果不确定，请重新读取中心并核对"
                    is IllegalArgumentException, is IllegalStateException -> failure.message
                    else -> null
                }
                stop("已停止同步。" + (reason ?: "请检查云端格式、订阅和本机配置"))
            }
        }
    }

    Text("Windows 与 Android 自动同步", style = MaterialTheme.typography.titleMedium)
    Text("仅在独立模式、本页前台每 30 秒检查一次。使用独立槽位 ${PortableSyncSession.SLOT}。停止或切到后台会清除同步口令。", style = MaterialTheme.typography.bodySmall)
    if (session == null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            RadioButton(direction == Direction.SEND, { direction = Direction.SEND }, enabled = enabled)
            Text("发送")
            RadioButton(direction == Direction.RECEIVE, { direction = Direction.RECEIVE }, enabled = enabled)
            Text("接收")
        }
        when (direction) {
            Direction.SEND -> {
                Text("发送本机 HTTPS 和离线订阅及缓存节点。云端有不同内容时先确认替换。")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(includeRoutes, { includeRoutes = it }, enabled = enabled)
                    Text("包含固定域名组和首次导入的默认节点")
                }
            }
            Direction.RECEIVE -> {
                Text("请先断开 VPN。首次新增和新增域名组都需要预览确认。同一记录有差异时停止，保留本机设置。")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(autoAdd, { autoAdd = it }, enabled = enabled)
                    Text("首次确认后，允许自动追加新订阅")
                }
            }
            null -> Text("默认关闭。请在两台设备上分别选择发送和接收。")
        }
        if (direction != null) {
            OutlinedTextField(password, { password = it }, enabled = enabled, singleLine = true,
                label = { Text("两端相同的同步口令") },
                supportingText = { Text(PortableSyncSession.PASSWORD_RULE) },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password), modifier = Modifier.fillMaxWidth())
            Button(onClick = { prompt = true }, enabled = enabled && PortableSyncSession.validPassword(password)) { Text("开启跨端同步") }
        }
    } else {
        Text(if (direction == Direction.SEND) "本机正在发送" else "本机正在接收")
        OutlinedButton(onClick = { stop("已停止跨端同步") }) { Text("停止并清除同步口令") }
    }
    if (message.isNotEmpty()) Text(message)
    HorizontalDivider()

    val candidate = review
    if (prompt || candidate != null) {
        val sending = direction == Direction.SEND
        val action = when {
            candidate != null -> candidate
            sending -> "确定向中心发送加密订阅吗？" +
                (if (includeRoutes) "包含固定域名组和首次导入的默认节点。" else "仅发送订阅和缓存节点。") +
                "本次会话内源内容变化后会自动更新，其他设备改写或删除后将停止。"
            autoAdd -> "确定接收并解密云端新版本吗？首次预览确认后，其他新订阅可自动追加，包括它们的定期刷新设置。新增规则仍会询问。"
            else -> "确定接收并解密云端新版本吗？每次新增内容都需确认。"
        }
        AlertDialog(
            onDismissRequest = { stop("已取消同步") },
            title = { Text(if (candidate == null) "确认开启跨端同步" else if (sending) "确认替换云端内容" else "确认合并到本机") },
            text = { Text(action, Modifier.verticalScroll(rememberScrollState())) },
            dismissButton = { TextButton(onClick = { stop("已取消同步") }) { Text("取消") } },
            confirmButton = {
                TextButton(onClick = {
                    if (candidate == null) {
                        session = PortableSyncSession(client, CoreGraph.repository, requireNotNull(direction), password.toCharArray(), includeRoutes, autoAdd)
                        password = ""
                        prompt = false
                        onActiveChange(true)
                    } else {
                        review = null
                        confirming++
                    }
                    message = "正在核对本机与云端内容…"
                }) { Text(if (candidate == null) "确认开启" else if (sending) "确认替换" else "确认新增") }
            },
        )
    }
}
