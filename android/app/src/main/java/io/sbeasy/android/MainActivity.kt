package io.sbeasy.android

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.core.net.toUri
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import io.sbeasy.android.core.ClientMode
import io.sbeasy.android.core.ConfigInspector
import io.sbeasy.android.core.ClientDiagnostics
import io.sbeasy.android.core.ControlPlaneSnapshot
import io.sbeasy.android.core.CoreGraph
import io.sbeasy.android.core.AppTrafficLedger
import io.sbeasy.android.core.DomainTrafficStat
import io.sbeasy.android.core.TrafficDetailStat
import io.sbeasy.android.core.HostTrafficStat
import io.sbeasy.android.core.TrafficExit
import io.sbeasy.android.core.TrafficRoute
import io.sbeasy.android.core.trafficHosts
import io.sbeasy.android.core.AppTrafficStore
import io.sbeasy.android.core.AppTrafficStat
import io.sbeasy.android.core.DomainRouteStat
import io.sbeasy.android.core.EnrollmentUriParser
import io.sbeasy.android.core.ManagedConfig
import io.sbeasy.android.core.ManagedTransportPolicy
import io.sbeasy.android.core.LocalRouting
import io.sbeasy.android.core.AccessTransport
import io.sbeasy.android.core.LocalRoutingGroup
import io.sbeasy.android.core.LocalRoutingPolicy
import io.sbeasy.android.core.LocalRoutingSnapshot
import io.sbeasy.android.core.siteCandidates
import io.sbeasy.android.core.ProxyGroupSnapshot
import io.sbeasy.android.core.RouteDecision
import io.sbeasy.android.core.RouteTestResult
import io.sbeasy.android.core.RuntimeLog
import io.sbeasy.android.core.RuntimeObservability
import io.sbeasy.android.core.SyncPhase
import io.sbeasy.android.core.VpnPhase
import io.sbeasy.android.core.VpnRuntimeState
import io.sbeasy.android.libbox.SbEasyVpnService
import io.sbeasy.android.libbox.AndroidVpnProtection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private val incomingDestination = mutableStateOf<Destination?>(null)
    private val incomingEnrollment = mutableStateOf<String?>(null)
    private var pendingScanResult: ((String) -> Unit)? = null
    private var pendingScanError: ((String) -> Unit)? = null

    private val cameraScanner = registerForActivityResult(ScanContract()) { result ->
        val value = result.contents
        if (!value.isNullOrBlank()) deliverScannedEnrollment(value)
        clearScanCallbacks()
    }

    private val imagePicker = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) {
            clearScanCallbacks()
            return@registerForActivityResult
        }
        decodeEnrollmentImage(uri)
    }

    private val vpnPermission = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result -> if (result.resultCode == Activity.RESULT_OK) startVpnService() }

    private val notificationPermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ClientDiagnostics.info("MainActivity", "activity created app=${BuildConfig.VERSION_NAME}")
        enableEdgeToEdge()
        acceptLaunchIntent(intent, navigate = savedInstanceState == null)
        setContent {
            SbEasyApp(
                initialDestination = incomingDestination.value,
                onDestinationConsumed = { incomingDestination.value = null },
                initialEnrollmentUri = incomingEnrollment.value,
                onEnrollmentConsumed = { incomingEnrollment.value = null },
                onScan = ::scanEnrollment,
                onPickImage = ::pickEnrollmentImage,
                onConnect = ::requestVpn,
                onDisconnect = ::stopVpnService,
            )
        }
    }

    override fun onResume() {
        super.onResume()
        val power = getSystemService(android.os.PowerManager::class.java)
        ClientDiagnostics.info("MainActivity", "activity resumed interactive=${power.isInteractive} idle=${power.isDeviceIdleMode} batteryExempt=${power.isIgnoringBatteryOptimizations(packageName)}")
    }

    override fun onPause() {
        ClientDiagnostics.info("MainActivity", "activity paused")
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        acceptLaunchIntent(intent)
    }

    private fun acceptLaunchIntent(intent: Intent?, navigate: Boolean = true) {
        if (navigate) incomingDestination.value = when (intent?.action) {
            SbEasyVpnService.ACTION_OPEN_PROXIES -> Destination.Proxies
            SubscriptionNotifications.OPEN_FEEDS -> Destination.Feeds
            else -> null
        }
        intent?.data?.toString()?.takeIf { it.startsWith("sbeasy://enroll") }?.let {
            incomingEnrollment.value = it
        }
    }

    private fun scanEnrollment(onResult: (String) -> Unit, onError: (String) -> Unit) {
        pendingScanResult = onResult
        pendingScanError = onError
        cameraScanner.launch(
            ScanOptions()
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt("将 sb-easy 注册二维码放入取景框")
                .setBeepEnabled(false)
                .setOrientationLocked(false),
        )
    }

    private fun pickEnrollmentImage(onResult: (String) -> Unit, onError: (String) -> Unit) {
        pendingScanResult = onResult
        pendingScanError = onError
        imagePicker.launch("image/*")
    }

    private fun decodeEnrollmentImage(uri: Uri) {
        lifecycleScope.launch(Dispatchers.Default) {
            val decoded = runCatching { decodeQrCode(uri) }
            withContext(Dispatchers.Main) {
                decoded.onSuccess(::deliverScannedEnrollment).onFailure {
                    pendingScanError?.invoke(
                        it.message ?: "图片中未识别到注册二维码，请选择清晰的原图或截图",
                    )
                }
                clearScanCallbacks()
            }
        }
    }

    private fun deliverScannedEnrollment(value: String) {
        runCatching { EnrollmentUriParser.inspect(value) }
            .onSuccess { pendingScanResult?.invoke(value.trim()) }
            .onFailure {
                pendingScanError?.invoke(it.message ?: "二维码不是有效的 sb-easy 注册链接")
            }
    }

    private fun clearScanCallbacks() {
        pendingScanResult = null
        pendingScanError = null
    }

    private fun decodeQrCode(uri: Uri): String {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        val boundsStream = contentResolver.openInputStream(uri)
            ?: error("无法读取所选图片")
        boundsStream.use { BitmapFactory.decodeStream(it, null, bounds) }
        require(bounds.outWidth > 0 && bounds.outHeight > 0) { "所选文件不是有效图片" }

        var sampleSize = 1
        while (maxOf(bounds.outWidth, bounds.outHeight) / sampleSize > 2_048) {
            sampleSize *= 2
        }
        val options = BitmapFactory.Options().apply {
            inSampleSize = sampleSize
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val bitmap = contentResolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, options)
        } ?: error("无法解码所选图片")
        return try {
            decodeQrCode(bitmap)
        } finally {
            bitmap.recycle()
        }
    }

    private fun decodeQrCode(bitmap: Bitmap): String {
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        return QrCodeDecoder.decode(bitmap.width, bitmap.height, pixels)
    }

    private fun requestVpn() {
        ClientDiagnostics.info("MainActivity", "VPN permission/start requested")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)

        val intent = VpnService.prepare(this)
        if (intent == null) startVpnService() else vpnPermission.launch(intent)
    }

    private fun startVpnService() {
        ClientDiagnostics.info("MainActivity", "starting foreground VPN service")
        ContextCompat.startForegroundService(
            this,
            Intent(this, SbEasyVpnService::class.java).setAction(SbEasyVpnService.ACTION_START),
        )
    }

    private fun stopVpnService() {
        ClientDiagnostics.info("MainActivity", "stopping VPN service")
        startService(Intent(this, SbEasyVpnService::class.java).setAction(SbEasyVpnService.ACTION_STOP))
    }
}

@Composable
private fun SbEasyApp(
    initialDestination: Destination?,
    onDestinationConsumed: () -> Unit,
    initialEnrollmentUri: String?,
    onEnrollmentConsumed: () -> Unit,
    onScan: ((String) -> Unit, (String) -> Unit) -> Unit,
    onPickImage: ((String) -> Unit, (String) -> Unit) -> Unit,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
) {
    val control by CoreGraph.repository.state.collectAsStateWithLifecycle()
    val vpn by VpnRuntimeState.state.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var selectedTab by rememberSaveable { mutableStateOf(Destination.Home) }
    var actionError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(control.mode) {
        if (control.mode == ClientMode.STANDALONE && control.config == null) selectedTab = Destination.Feeds
    }
    LaunchedEffect(initialDestination) {
        if (initialDestination != null) {
            selectedTab = initialDestination
            onDestinationConsumed()
        }
    }
    LaunchedEffect(control.enrollment?.hostId) {
        if (control.enrollment != null && vpn.phase != VpnPhase.CONNECTED) {
            runCatching { CoreGraph.repository.syncConfiguration() }
        }
    }

    ClientTheme {
        Surface(
            color = Background,
            modifier = Modifier.fillMaxSize().background(Background).windowInsetsPadding(WindowInsets.safeDrawing).imePadding(),
        ) {
            if (control.mode == ClientMode.MANAGED && control.enrollment == null) {
                EnrollmentScreen(
                    initialUri = initialEnrollmentUri,
                    coreVersion = vpn.coreVersion.orEmpty(),
                    onConsumed = onEnrollmentConsumed,
                    onScan = onScan,
                    onPickImage = onPickImage,
                    onEnroll = { uri, allowLocalHttp ->
                        scope.launch {
                            actionError = null
                            runCatching {
                                CoreGraph.repository.enroll(uri, BuildConfig.VERSION_NAME, vpn.coreVersion.orEmpty(), allowLocalHttp)
                            }.onFailure { actionError = it.message ?: "注册失败" }
                        }
                    },
                    onStandalone = { scope.launch {
                        runCatching { CoreGraph.repository.switchMode(ClientMode.STANDALONE) }.onFailure { actionError = it.message }
                    } },
                    syncing = control.syncPhase == SyncPhase.SYNCING,
                    error = actionError ?: control.lastError,
                )
                return@Surface
            }

            val navigate: (Destination) -> Unit = { selectedTab = it }
            val preferences = androidx.compose.ui.platform.LocalContext.current.getSharedPreferences("sb_easy_local", 0)
            var nativeUi by remember { mutableStateOf(preferences.getBoolean("native_ui", false)) }
            fun useNative(value: Boolean) {
                nativeUi = value
                preferences.edit { putBoolean("native_ui", value) }
            }
            val workspace = embeddedWorkspace
            if (workspace != null && !nativeUi) {
                workspace(control, vpn, selectedTab, navigate, onConnect, onDisconnect) { useNative(true) }
                return@Surface
            }
            CompositionLocalProvider(LocalNativeUi provides nativeUi) {
                AppShell(selectedTab, navigate, control, vpn.phase) {
                    when (selectedTab) {
                        Destination.Home -> ConnectionHome(control, vpn, navigate, onConnect, onDisconnect)
                        Destination.Proxies -> {
                            val groups by RuntimeObservability.groups.collectAsStateWithLifecycle()
                            val routing by CoreGraph.repository.routing.collectAsStateWithLifecycle()
                            ProxiesScreen(groups, routing, vpn.phase, control.mode)
                        }
                        Destination.Feeds -> SubscriptionsScreen(control.mode, vpn.phase)
                        Destination.Tools -> ToolsScreen(control.config, vpn.phase, vpn.coreVersion)
                        Destination.Settings -> SettingsScreen(control, vpn.coreVersion, vpn.phase, onDisconnect) { useNative(false) }
                    }
                }
            }
        }
    }
}

@Composable
private fun EnrollmentScreen(
    initialUri: String?,
    coreVersion: String,
    onConsumed: () -> Unit,
    onScan: ((String) -> Unit, (String) -> Unit) -> Unit,
    onPickImage: ((String) -> Unit, (String) -> Unit) -> Unit,
    onEnroll: (String, Boolean) -> Unit,
    onStandalone: () -> Unit,
    syncing: Boolean,
    error: String?,
) {
    var value by remember { mutableStateOf("") }
    val httpServer = remember(value) { runCatching { EnrollmentUriParser.inspect(value).first }.getOrNull()?.takeIf { it.startsWith("http://") } }
    var scanError by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(initialUri) {
        if (!initialUri.isNullOrBlank()) {
            value = initialUri
            onConsumed()
        }
    }
    val accept: (String) -> Unit = { value = it; scanError = null }
    val report: (String) -> Unit = { scanError = it }
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        Column(
            modifier = Modifier.widthIn(max = 540.dp).fillMaxSize().verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Wordmark()
            Column(Modifier.padding(top = 12.dp)) {
                Text("添加这台设备", color = Ink, fontSize = 28.sp, lineHeight = 36.sp, fontWeight = FontWeight.Bold)
                Text("扫描管理中心的一次性二维码，或导入自己的订阅。", color = Muted,
                    fontSize = 14.sp, lineHeight = 22.sp, modifier = Modifier.padding(top = 6.dp))
            }
            AppCard {
                Text("连接管理中心", color = Ink, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                Row(Modifier.fillMaxWidth().padding(top = 16.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(
                        onClick = { onScan(accept, report) }, enabled = !syncing,
                        modifier = Modifier.weight(1f).heightIn(min = 52.dp),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 10.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Symbol(Glyph.Scan, MaterialTheme.colorScheme.onPrimary, 19.dp)
                        Spacer(Modifier.width(7.dp))
                        Text("相机扫码")
                    }
                    OutlinedButton(
                        onClick = { onPickImage(accept, report) }, enabled = !syncing,
                        modifier = Modifier.weight(1f).heightIn(min = 52.dp),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 10.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Symbol(Glyph.Picture, Accent, 19.dp)
                        Spacer(Modifier.width(7.dp))
                        Text("从相册选择")
                    }
                }
                Row(Modifier.fillMaxWidth().padding(vertical = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                    HorizontalDivider(Modifier.weight(1f), color = Line)
                    Text("或粘贴注册链接", color = Muted, fontSize = 12.sp, modifier = Modifier.padding(horizontal = 12.dp))
                    HorizontalDivider(Modifier.weight(1f), color = Line)
                }
                OutlinedTextField(
                    value = value, enabled = !syncing, onValueChange = accept,
                    modifier = Modifier.fillMaxWidth(), placeholder = { Text("sbeasy://…") },
                    minLines = 2, maxLines = 4, shape = RoundedCornerShape(14.dp),
                )
                if (httpServer != null) {
                    Text("中心地址  $httpServer\nHTTP 会明文传输注册码、设备令牌和配置。仅在可信网络上继续。",
                        color = Warn, fontSize = 13.sp, lineHeight = 19.sp, modifier = Modifier.padding(top = 10.dp))
                }
                Button(
                    onClick = { onEnroll(value, httpServer != null) },
                    enabled = value.isNotBlank() && !syncing,
                    modifier = Modifier.fillMaxWidth().padding(top = 14.dp).heightIn(min = 48.dp),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    if (syncing) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = Muted)
                    else Text(if (httpServer != null) "使用 HTTP 注册并同步" else "注册并同步配置")
                }
                (scanError ?: error)?.let { ErrorText(it) }
            }
            AppCard(Modifier.clip(RoundedCornerShape(18.dp)).clickable(enabled = !syncing, role = Role.Button, onClick = onStandalone)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Box(Modifier.size(40.dp).background(AccentSoft, RoundedCornerShape(12.dp)), contentAlignment = Alignment.Center) {
                        Symbol(Glyph.Feeds)
                    }
                    Column(Modifier.weight(1f)) {
                        Text("使用本机订阅", color = Ink, fontWeight = FontWeight.SemiBold)
                        Text("无需管理中心，独立导入节点", color = Muted, fontSize = 12.sp)
                    }
                    Symbol(Glyph.Arrow, Muted, 18.dp)
                }
            }
            Text("凭据由 Android Keystore 加密  ·  sing-box $coreVersion", color = Muted,
                fontSize = 11.sp, modifier = Modifier.align(Alignment.CenterHorizontally))
        }
    }
}

// Both interfaces share policy updates, native editors and destructive confirmations.
// Never let an embedded view supply a tag, a URL, or an edited policy.
internal class ProxyControls(
    val editable: Boolean,
    val testing: Boolean,
    val health: io.sbeasy.android.core.HealthSnapshot,
    val latencyGroup: String?,
    val failure: String?,
    val message: String?,
    val editing: Boolean,
    val test: (String, String) -> Unit,
    val select: (String, String, String, LocalRoutingGroup?) -> Unit,
    val compare: (String) -> Unit,
    val pool: (String?) -> Unit,
    val network: () -> Unit,
    val healthSettings: () -> Unit,
    val probe: () -> Unit,
    val edit: (LocalRoutingGroup?) -> Unit,
    val delete: (LocalRoutingGroup) -> Unit,
)

@Composable
internal fun ProxiesScreen(
    groups: List<ProxyGroupSnapshot>,
    routing: LocalRoutingSnapshot,
    phase: VpnPhase,
    mode: ClientMode,
    renderNative: Boolean = true,
): ProxyControls? {
    val nodeLabel = rememberNodeLabels(mode == ClientMode.STANDALONE)
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var testing by remember { mutableStateOf(false) }
    var expandedTag by remember { mutableStateOf<String?>(null) }
    var editor by remember { mutableStateOf<LocalRoutingGroup?>(null) }
    var deleting by remember { mutableStateOf<LocalRoutingGroup?>(null) }
    var showHealth by remember { mutableStateOf(false) }
    var comparingTag by remember(mode) { mutableStateOf<String?>(null) }
    var editingNetwork by remember { mutableStateOf(false) }
    var editingPool by remember { mutableStateOf<String?>(null) }
    val health by CoreGraph.repository.health.collectAsStateWithLifecycle()
    var error by remember { mutableStateOf<String?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    val policy = routing.policy
    if (policy == null) {
        if (renderNative) EmptyPanel("先同步配置或导入本机订阅，即可设置默认代理和服务分组")
        return null
    }
    val changingVpn = phase == VpnPhase.STARTING || phase == VpnPhase.STOPPING
    val canEdit = !busy && !changingVpn
    val latencyGroup = groups.firstOrNull { it.type.equals("urltest", ignoreCase = true) } ?: groups.firstOrNull { it.tag == routing.defaultTag }
    fun testNodes(tag: String, title: String) {
        scope.launch {
            testing = true
            error = null
            message = null
            runCatching { CoreGraph.repository.testGroup(tag) }
                .onSuccess { message = "$title · ${it.tested}/${it.total} 个节点返回结果" }
                .onFailure { error = it.message }
            testing = false
        }
    }
    fun select(tag: String, name: String, node: String, group: LocalRoutingGroup?) {
        if (!canEdit || busy || routing.availableNodes.none { it.tag == node }) return
        error = null
        if (node == LocalRouting.AUTOMATIC) {
            editingPool = group?.id ?: "default"
            expandedTag = null
        } else scope.launch {
            busy = true
            message = null
            runCatching { CoreGraph.repository.selectOutbound(tag, node) }
                .onSuccess { message = "$name 已使用 ${nodeLabel(node)}"; expandedTag = null }
                .onFailure { error = it.message }
            busy = false
        }
    }
    fun editGroup(group: LocalRoutingGroup?) {
        error = null
        editor = group ?: LocalRoutingGroup(java.util.UUID.randomUUID().toString(), "", emptyList(),
            routing.selections[routing.defaultTag] ?: policy.defaultOutbound)
    }
    fun probe() {
        scope.launch { runCatching { CoreGraph.repository.runHealthCycle(force = true) }.onFailure { error = it.message } }
    }
    val runtimeGroups = remember(groups) { groups.associateBy { it.tag } }
    val rows = listOf(Triple(routing.defaultTag, "默认代理", null)) + policy.groups.map {
        Triple(routing.groupTags.getValue(it.id), it.name, it)
    }
    if (renderNative) LazyColumn(contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item {
            AppCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Symbol(Glyph.Route)
                    Text("服务分组", color = Ink, fontSize = 18.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    Text("${routing.availableNodes.count { it.type != "automatic" && it.type != "direct" }} 个节点",
                        color = AccentDark, style = MaterialTheme.typography.labelLarge)
                }
                Text("每组可固定节点或设置自动候选池。选择会保存在本机。", color = Muted,
                    fontSize = 13.sp, lineHeight = 19.sp, modifier = Modifier.padding(top = 8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) {
                    Button(onClick = { editGroup(null) }, modifier = Modifier.weight(1f), enabled = canEdit && policy.groups.size < 32) { Text("创建分组") }
                    OutlinedButton(onClick = {
                        latencyGroup?.let { testNodes(it.tag, "默认测速") }
                    }, modifier = Modifier.weight(1f), enabled = canEdit && !testing && !health.checking && phase == VpnPhase.CONNECTED && latencyGroup != null) {
                        Text(if (testing) "测速中…" else "节点测速")
                    }
                }
                if (phase != VpnPhase.CONNECTED) {
                    Text("可在未连接时设置，启动 VPN 后生效。", color = AccentDark, fontSize = 12.sp,
                        modifier = Modifier.padding(top = 9.dp))
                }
                if (busy) Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 9.dp)) {
                    CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp, color = Accent)
                    Text("正在应用设置…", color = Muted, fontSize = 12.sp, modifier = Modifier.padding(start = 8.dp))
                }
                routing.warnings.forEach { Text(it, color = Warn, fontSize = 12.sp, modifier = Modifier.padding(top = 9.dp)) }
                message?.let { Text(it, color = AccentDark, fontSize = 12.sp, modifier = Modifier.padding(top = 9.dp)) }
                error?.let { ErrorText(it) }
            }
        }
        items(rows, key = { it.first }) { (tag, name, group) ->
            val selected = runtimeGroups[tag]?.selected?.takeIf { it.isNotBlank() } ?: routing.selections[tag].orEmpty()
            val automatic = (group?.outbound ?: policy.defaultOutbound) == LocalRouting.AUTOMATIC
            val blocked = tag in routing.blockedGroups
            val label = when {
                blocked -> "出口不可用 · 已阻断"
                automatic -> "自动 · ${nodeLabel(selected).ifBlank { "等待检测" }}"
                selected == "direct" -> "直接连接"
                else -> nodeLabel(selected).ifBlank { "尚未选择" }
            }
            val expanded = expandedTag == tag
            AppCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(name, color = Ink, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                        Text(label, color = if (blocked) Warn else AccentDark, fontSize = 13.sp,
                            modifier = Modifier.padding(top = 5.dp))
                    }
                    TextButton(onClick = { expandedTag = tag; error = null }, enabled = canEdit) {
                        Text("选择节点")
                    }
                }
                if (!blocked && selected != "direct") {
                    val latest = health.byGroup[tag]?.find { it.tag == selected }
                    val target = group?.probeUrl?.toUri()?.host ?: "默认网址"
                    val status = latest?.summary() ?: "未检测"
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("$target · $status", color = if (latest?.healthy == false) Warn else Muted,
                            fontSize = 12.sp, modifier = Modifier.weight(1f))
                        TextButton(onClick = { testNodes(tag, name) },
                            enabled = canEdit && !testing && !health.checking && phase == VpnPhase.CONNECTED && runtimeGroups[tag] != null) {
                            Text("本组测速")
                        }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (!blocked) TextButton(onClick = { comparingTag = tag; error = null },
                        enabled = canEdit && phase == VpnPhase.CONNECTED && runtimeGroups[tag] != null) {
                        Text("按网站选节点")
                    }
                    if (automatic) TextButton(onClick = { editingPool = group?.id ?: "default"; error = null }, enabled = canEdit) {
                        Text("编辑候选池（${(group?.automaticCandidates ?: policy.defaultAutomaticCandidates).size} 个节点）")
                    }
                }
                if (group == null) {
                    if (automatic) {
                        TextButton(onClick = { editingNetwork = true; error = null }, enabled = canEdit) {
                            Text(if (policy.networkPreferences.enabled) "网络偏好 · 已启用" else "按 Wi-Fi 和移动网络选择节点")
                        }
                        if (policy.networkPreferences.enabled) {
                            val wifi = policy.networkPreferences.wifi?.let { nodeLabel(it) } ?: "自动"
                            val mobile = policy.networkPreferences.cellular?.let { nodeLabel(it) } ?: "自动"
                            val current = when (health.transport) {
                                AccessTransport.WIFI -> "上次检测使用 Wi-Fi"
                                AccessTransport.CELLULAR -> "上次检测使用移动网络"
                                else -> "其他网络沿用自动策略"
                            }
                            Text("Wi-Fi 首选 $wifi\n移动网络首选 $mobile\n$current", color = Muted, fontSize = 12.sp)
                        }
                    } else {
                        Text("选择自动模式后可设置 Wi-Fi 和移动网络偏好。固定出口始终优先。", color = Muted, fontSize = 12.sp)
                    }
                    Text("未命中服务分组且需要代理的流量", color = Muted, fontSize = 12.sp,
                        modifier = Modifier.padding(top = 8.dp))
                } else {
                    LocalRouting.officialAppName(group.id)?.let { appName ->
                        Text("Android $appName App 全流量：${if (group.includeOfficialApp) "已启用" else "已关闭"}",
                            color = if (group.includeOfficialApp) AccentDark else Muted, fontSize = 12.sp,
                            modifier = Modifier.padding(top = 8.dp))
                    }
                    Text("匹配 ${group.domains.size} 个域名及其子域名 · ${LocalRouting.effectivePackages(group).size} 个应用", color = Muted, fontSize = 12.sp,
                        modifier = Modifier.padding(top = 5.dp))
                    Text(group.domains.take(3).joinToString(" · ") + if (group.domains.size > 3) " …" else "",
                        color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 5.dp))
                    Row {
                        TextButton(onClick = { editGroup(group) }, enabled = canEdit) { Text("编辑规则") }
                        TextButton(onClick = { deleting = group }, enabled = canEdit) { Text("删除分组", color = Danger) }
                    }
                }
            }
            if (expanded) {
                val choice = if (automatic) LocalRouting.AUTOMATIC else selected.takeUnless { blocked }
                val globalResults = if (group?.probeUrl == null) health.byGroup[latencyGroup?.tag].orEmpty() else emptyList()
                NodePicker(name, routing.availableNodes, choice, nodeLabel, globalResults + health.byGroup[tag].orEmpty(),
                    canEdit, error, onDismiss = { expandedTag = null }) { node ->
                    select(tag, name, node, group)
                }
            }
        }
        item {
            AppCard {
                Text("节点健康", color = Ink, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                val measurements = health.byGroup.values.flatten()
                val mostRecent = measurements.maxOfOrNull { it.checkedAtMillis } ?: health.checkedAtMillis
                Text(if (health.checking) "正在探测已用节点和自动候选池…" else if (mostRecent > 0)
                    "最近检测 ${java.text.DateFormat.getTimeInstance().format(java.util.Date(mostRecent))} · ${measurements.count { it.healthy }}/${measurements.size} 项可用"
                    else "尚未检测", color = Muted, fontSize = 12.sp)
                Text(if (policy.health.enabled) "每 ${policy.health.intervalSeconds} 秒检测 · 超时 ${policy.health.timeoutMillis} ms" else "后台探测已关闭",
                    color = Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 5.dp))
                TextButton(onClick = { showHealth = true; error = null }, enabled = canEdit) { Text("健康探测与自动切换设置") }
                SwitchHistory(health.switches, nodeLabel)
                health.warnings.forEach { Text(it, color = Warn, fontSize = 12.sp, modifier = Modifier.padding(top = 5.dp)) }
                TextButton(onClick = ::probe,
                    enabled = phase == VpnPhase.CONNECTED && !health.checking && canEdit) { Text("立即检测已用节点 / 候选池") }
            }
        }
        item {
            AppCard {
                Text("直连", color = Ink, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                Text("优先匹配中心地址和已配置的 Tailscale 内网，其余流量依次匹配应用、私网和域名规则。", color = Muted, fontSize = 12.sp,
                    modifier = Modifier.padding(top = 7.dp))
                Text("每个应用只能属于一个分组。应用与域名为“或”匹配；应用命中时其 DNS 和数据连接使用相同出口。",
                    color = Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 7.dp))
            }
        }
    }
    rows.find { it.first == comparingTag }?.let { (tag, name, group) ->
        val runtime = runtimeGroups[tag]
        SiteComparisonSheet(tag, name, routing.siteCandidates(tag, runtime),
            runtime?.selected ?: routing.selections[tag].orEmpty(),
            (group?.outbound ?: policy.defaultOutbound) == LocalRouting.AUTOMATIC,
            nodeLabel, onDismiss = { comparingTag = null }) { node ->
            message = "$name 已使用 ${nodeLabel(node)}"
            comparingTag = null
        }
    }
    if (showHealth) HealthPolicyEditor(policy.health, busy, error, onDismiss = { if (!busy) showHealth = false }) { updated ->
        scope.launch {
            busy = true; error = null
            runCatching { CoreGraph.repository.updateLocalRouting((CoreGraph.repository.routing.value.policy ?: policy).copy(health = updated)) }
                .onSuccess { showHealth = false; message = "健康探测设置已保存" }.onFailure { error = it.message }
            busy = false
        }
    }
    if (editingNetwork && policy.defaultOutbound == LocalRouting.AUTOMATIC) {
        NetworkPreferenceEditor(policy.networkPreferences, routing.automaticGroups[routing.defaultTag].orEmpty(),
            nodeLabel, busy, error, onDismiss = { if (!busy) editingNetwork = false }) { choices ->
            scope.launch {
                busy = true; error = null
                runCatching {
                    val current = CoreGraph.repository.routing.value.policy
                    check(current != null && current.defaultOutbound == LocalRouting.AUTOMATIC) { "默认代理已变化，请重新设置" }
                    CoreGraph.repository.updateLocalRouting(current.copy(networkPreferences = choices))
                }.onSuccess {
                    editingNetwork = false
                    message = if (choices.enabled) "已保存网络偏好，检测通过后使用首选节点" else "已恢复自动选择"
                }.onFailure { error = it.message }
                busy = false
            }
        }
    }
    editingPool?.let { id ->
        val target = policy.groups.firstOrNull { it.id == id }
        val currentFixed = target?.outbound ?: policy.defaultOutbound
        val initialCandidates = (target?.automaticCandidates ?: policy.defaultAutomaticCandidates).ifEmpty {
            listOf(currentFixed).filter { tag -> routing.availableNodes.any { it.tag == tag && it.type !in setOf("direct", "automatic") } }
        }
        AutomaticPoolEditor(target?.name ?: "默认代理", initialCandidates,
            routing.availableNodes, nodeLabel, busy, error, onDismiss = { if (!busy) editingPool = null }) { candidates ->
            scope.launch {
                busy = true; error = null
                val fresh = CoreGraph.repository.routing.value.policy ?: policy
                val next = if (id == "default") fresh.withDefaultCandidates(candidates) else fresh.copy(groups = fresh.groups.map {
                    if (it.id == id) it.copy(outbound = LocalRouting.AUTOMATIC, automaticCandidates = candidates) else it
                })
                runCatching { CoreGraph.repository.updateLocalRouting(next.copy(health = next.health.copy(enabled = true))) }.onSuccess { editingPool = null; message = "自动候选池已保存" }.onFailure { error = it.message }
                busy = false
            }
        }
    }
    editor?.let { original ->
        RoutingGroupEditor(original, policy, busy, error, onDismiss = { if (!busy) editor = null }) { updated ->
            scope.launch {
                busy = true
                error = null
                message = null
                val fresh = CoreGraph.repository.routing.value.policy ?: policy
                val next = fresh.copy(groups = if (fresh.groups.any { it.id == updated.id }) {
                    fresh.groups.map { if (it.id == updated.id) updated else it }
                } else fresh.groups + updated)
                runCatching { CoreGraph.repository.updateLocalRouting(next) }
                    .onSuccess { message = "${updated.name} 分组已保存"; editor = null }
                    .onFailure { error = it.message }
                busy = false
            }
        }
    }
    deleting?.let { group ->
        AlertDialog(onDismissRequest = { if (!busy) deleting = null },
            title = { Text("删除 ${group.name} 分组？") },
            text = { Text("该组域名将重新按直连规则或默认代理处理。") },
            dismissButton = { TextButton(onClick = { deleting = null }, enabled = !busy) { Text("取消") } },
            confirmButton = {
                TextButton(onClick = {
                    scope.launch {
                        busy = true
                        error = null
                        val fresh = CoreGraph.repository.routing.value.policy ?: policy
                        runCatching { CoreGraph.repository.updateLocalRouting(fresh.copy(groups = fresh.groups.filterNot { it.id == group.id })) }
                            .onSuccess { message = "${group.name} 分组已删除"; deleting = null }
                            .onFailure { error = it.message }
                        busy = false
                    }
                }, enabled = !busy) { Text("删除", color = Danger) }
            })
    }
    if (renderNative) return null
    return ProxyControls(
        canEdit, testing, health, latencyGroup?.tag, error, message,
        editor != null || deleting != null || comparingTag != null || editingPool != null || editingNetwork || showHealth,
        ::testNodes, ::select, { comparingTag = it; error = null },
        { editingPool = it ?: "default"; error = null }, { editingNetwork = true; error = null },
        { showHealth = true; error = null }, ::probe, ::editGroup, { deleting = it },
    )
}

@Composable
private fun RoutingGroupEditor(
    original: LocalRoutingGroup,
    policy: LocalRoutingPolicy,
    busy: Boolean,
    saveError: String?,
    onDismiss: () -> Unit,
    onSave: (LocalRoutingGroup) -> Unit,
) {
    var name by remember(original.id) { mutableStateOf(original.name) }
    var probeUrl by remember(original.id) { mutableStateOf(original.probeUrl.orEmpty()) }
    var domains by remember(original.id) { mutableStateOf(original.domains.joinToString("\n")) }
    var includeApp by remember(original.id) { mutableStateOf(original.includeOfficialApp) }
    var packages by remember(original.id) { mutableStateOf(original.packages.joinToString("\n")) }
    var showApplications by remember(original.id) { mutableStateOf(false) }
    var error by remember(original.id) { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (original.name.isBlank()) "创建服务分组" else "编辑 ${original.name}") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(name, { name = it }, label = { Text("分组名称") }, singleLine = true,
                    enabled = !busy, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(domains, { domains = it }, label = { Text("域名，每行一个") }, minLines = 5, maxLines = 10,
                    enabled = !busy, modifier = Modifier.fillMaxWidth().padding(top = 12.dp))
                Text("例如 anthropic.com，会同时匹配其子域名。域名和应用任一命中即跟随本组出口；两者至少填写一个。",
                    color = Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 8.dp))
                OutlinedTextField(probeUrl, { probeUrl = it }, label = { Text("本组 HTTPS 探测网址（可选）") },
                    singleLine = true, enabled = !busy, modifier = Modifier.fillMaxWidth().padding(top = 12.dp))
                Text("留空沿用默认网址。请使用无需登录的公开地址，避免填写密钥。测速仅检查连接，不代表账号服务可用。",
                    color = Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 8.dp))
                OutlinedTextField(packages, { packages = it }, label = { Text("应用包名，每行一个（可选）") }, minLines = 2, maxLines = 5,
                    enabled = !busy, modifier = Modifier.fillMaxWidth().padding(top = 12.dp))
                OutlinedButton(onClick = { showApplications = true }, enabled = !busy) { Text("搜索已安装应用") }
                LocalRouting.officialAppName(original.id)?.let { appName ->
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 8.dp)) {
                        Text("代理官方 $appName Android App 的全部流量", color = Ink, fontSize = 12.sp, modifier = Modifier.weight(1f))
                        Switch(checked = includeApp, onCheckedChange = { includeApp = it }, enabled = !busy)
                    }
                    Text("启用后，App 的连接和 DNS 都使用本组规则。中心地址和已配置的 Tailscale 内网保持优先。外部浏览器仍按域名匹配。",
                        color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 5.dp))
                }
                (error ?: saveError)?.let { ErrorText(it) }
            }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text("取消") } },
        confirmButton = {
            TextButton(onClick = {
                runCatching {
                    val updated = original.copy(name = name.trim(), domains = if (domains.isBlank()) emptyList() else LocalRouting.normalizeDomains(domains),
                        includeOfficialApp = includeApp, packages = LocalRouting.normalizePackages(packages), probeUrl = probeUrl.trim().ifEmpty { null })
                    LocalRouting.validate(policy.copy(groups = policy.groups.filterNot { it.id == updated.id } + updated))
                    updated
                }.onSuccess(onSave).onFailure { error = it.message }
            }, enabled = !busy) { Text(if (busy) "保存中…" else "保存") }
        },
    )
    if (showApplications) ApplicationPicker(packages.split(Regex("[\\s,，;；]+" )).filter(String::isNotBlank),
        onDismiss = { showApplications = false }, onSelect = { selected -> packages = selected.joinToString("\n"); showApplications = false })
}

@Composable
private fun ToolsScreen(
    config: ManagedConfig?,
    phase: VpnPhase,
    coreVersion: String?,
) {
    var section by remember { mutableIntStateOf(0) }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp)) {
            listOf("流量统计", "路由测试", "路由记录", "运行配置", "日志", "可选采集").forEachIndexed { index, label ->
                TextButton(onClick = { section = index }) {
                    Text(label, color = if (section == index) AccentDark else Muted)
                }
            }
        }
        when (section) {
            0 -> AppTrafficScreen()
            1 -> RouteTestScreen(RuntimeObservability.connections.collectAsStateWithLifecycle().value.size, phase)
            2 -> DomainRouteStatsScreen(RuntimeObservability.domainRoutes.collectAsStateWithLifecycle().value)
            3 -> ConfigurationScreen(config)
            4 -> LogsScreen(
                RuntimeObservability.logs.collectAsStateWithLifecycle().value,
                ClientDiagnostics.entries.collectAsStateWithLifecycle().value,
                coreVersion,
            )
            5 -> CaptureToolsScreen()
        }
    }
}

@Composable
internal fun AppTrafficScreen() {
    val state by AppTrafficStore.state.collectAsStateWithLifecycle()
    val context = androidx.compose.ui.platform.LocalContext.current
    val packages = state.apps.flatMap { it.packages }.distinct().sorted()
    val labels by androidx.compose.runtime.produceState<Map<String, String>>(emptyMap(), packages) {
        value = withContext(Dispatchers.IO) {
            packages.associateWith { name ->
                runCatching {
                    context.packageManager.getApplicationLabel(context.packageManager.getApplicationInfo(name, 0)).toString()
                }.getOrDefault(name)
            }
        }
    }
    TrafficStatisticsContent(state.apps, state.domains, labels, state.details,
        onClearStatistics = { withContext(Dispatchers.IO) { AppTrafficStore.clearStatistics() } })
}

@Composable
internal fun TrafficStatisticsContent(
    stats: List<AppTrafficStat>,
    domains: List<DomainTrafficStat>,
    labels: Map<String, String>,
    details: List<TrafficDetailStat> = emptyList(),
    onClearStatistics: suspend () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    var confirmClear by remember { mutableStateOf(false) }
    var clearing by remember { mutableStateOf(false) }
    var clearError by remember { mutableStateOf<String?>(null) }
    var dimension by remember { mutableIntStateOf(0) }
    var query by remember(dimension) { mutableStateOf("") }
    var selectedApp by remember { mutableStateOf<String?>(null) }
    var selectedDomain by remember { mutableStateOf<String?>(null) }
    val listState = androidx.compose.foundation.lazy.rememberLazyListState()
    val app = stats.find { it.key == selectedApp }
    val domain = domains.find { it.domain == selectedDomain }
    val scopeDetails = remember(details, selectedApp, selectedDomain) {
        when {
            selectedApp != null -> details.filter { it.key.appKey == selectedApp }
            selectedDomain != null -> details.filter { it.key.domain == selectedDomain }
            else -> emptyList()
        }
    }
    if (selectedApp != null || selectedDomain != null) {
        androidx.compose.runtime.key(selectedApp, selectedDomain) {
            TrafficBreakdownScreen(
                title = app?.let { trafficAppTitle(it, labels) } ?: trafficDomainTitle(selectedDomain.orEmpty()),
                subtitle = if (selectedApp != null) "应用访问的 host 与实际出口" else "Domain 下的 host 与实际出口",
                uploaded = app?.uploaded ?: domain?.uploaded ?: 0,
                downloaded = app?.downloaded ?: domain?.downloaded ?: 0,
                details = scopeDetails, app = app, labels = labels,
                onBack = { selectedApp = null; selectedDomain = null },
            )
        }
        return
    }
    if (confirmClear) {
        AlertDialog(onDismissRequest = { if (!clearing) confirmClear = false }, containerColor = SurfaceColor,
            title = { Text("清空全部流量统计？") },
            text = { Column {
                Text("将删除所有应用、Domain、host 和出口路径的累计记录。VPN 保持连接，之后从新的流量重新累计。此操作无法撤销。")
                clearError?.let { Text(it, color = Warn, modifier = Modifier.padding(top = 8.dp)) }
            } },
            confirmButton = { TextButton(enabled = !clearing, onClick = {
                scope.launch {
                    clearing = true
                    clearError = null
                    try {
                        onClearStatistics()
                        query = ""
                        confirmClear = false
                    } catch (error: Exception) {
                        if (error is kotlinx.coroutines.CancellationException) throw error
                        clearError = "清空失败：${error.message ?: error.javaClass.simpleName}"
                    } finally { clearing = false }
                }
            }) { Text(if (clearing) "正在清空…" else "确认清空", color = Warn) } },
            dismissButton = { TextButton(enabled = !clearing, onClick = { confirmClear = false }) { Text("取消") } })
    }
    val wanted = query.trim()
    val visibleApps = stats.filter { stat ->
        wanted.isEmpty() || trafficAppTitle(stat, labels).contains(wanted, true) ||
            stat.packages.any { it.contains(wanted, true) || labels[it].orEmpty().contains(wanted, true) } ||
            stat.uid?.toString() == wanted
    }
    val visibleDomains = domains.filter { wanted.isEmpty() || trafficDomainTitle(it.domain).contains(wanted, true) }
    val hostCounts = remember(details) { details.groupBy { it.key.domain }.mapValues { (_, rows) -> rows.map { it.key.host }.distinct().size } }
    val up = if (dimension == 0) stats.sumOf { it.uploaded } else domains.sumOf { it.uploaded }
    val down = if (dimension == 0) stats.sumOf { it.downloaded } else domains.sumOf { it.downloaded }
    val total = up + down
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 18.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            TrafficTotals(up, down)
            Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(SurfaceRaised).padding(4.dp)) {
                listOf("按应用", "按域名").forEachIndexed { index, title ->
                    TextButton(onClick = { dimension = index },
                        modifier = Modifier.weight(1f).clip(RoundedCornerShape(9.dp))
                            .background(if (dimension == index) AccentSoft else Color.Transparent)) {
                        Text(title, color = if (dimension == index) AccentDark else Muted,
                            fontWeight = if (dimension == index) FontWeight.Bold else FontWeight.Normal)
                    }
                }
            }
            OutlinedTextField(value = query, onValueChange = { query = it },
                placeholder = { Text(if (dimension == 0) "搜索应用、包名或 UID" else "搜索主域名，例如 example.com") },
                singleLine = true, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth())
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(if (dimension == 0) "${visibleApps.size} 个应用 / 分组 · 按流量排序" else "${visibleDomains.size} 个 Domain / 分组 · 按流量排序", color = Muted, fontSize = 11.sp)
                TextButton(onClick = { clearError = null; confirmClear = true }, enabled = !clearing) {
                    Text("清空统计", color = Muted, fontSize = 11.sp)
                }
            }
            Text(if (dimension == 0) "点击应用，查看访问的 host、直连和代理节点"
                else "按可注册主域名聚合 · 点击查看各 host 与出口",
                color = Muted, fontSize = 10.sp)
        }
        androidx.compose.runtime.key(dimension) {
            LazyColumn(state = listState, modifier = Modifier.weight(1f), contentPadding = PaddingValues(start = 18.dp, end = 18.dp, bottom = 18.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (dimension == 0) {
                    items(visibleApps, key = { it.key }) { stat ->
                        TrafficUsageRow(trafficAppTitle(stat, labels),
                            if (stat.packages.size > 1) "共享 UID · ${stat.packages.size} 个组件 · 查看明细 ›"
                            else "${stat.packages.firstOrNull() ?: stat.uid?.let { "UID $it" } ?: "未知应用"} · 查看明细 ›",
                            stat.uploaded, stat.downloaded, total, "APP", onClick = { selectedApp = stat.key })
                    }
                } else {
                    items(visibleDomains, key = { it.domain }) { stat ->
                        TrafficUsageRow(trafficDomainTitle(stat.domain),
                            "${hostCounts[stat.domain] ?: 0} 个 host · 查看流量与出口 ›",
                            stat.uploaded, stat.downloaded, total, "域名", onClick = { selectedDomain = stat.domain })
                    }
                }
                if ((dimension == 0 && visibleApps.isEmpty()) || (dimension == 1 && visibleDomains.isEmpty())) item {
                    EmptyPanel(if (wanted.isNotEmpty()) "没有匹配的记录" else "暂无流量，连接 VPN 并使用应用后显示")
                }
            }
        }
    }
}

@Composable
private fun TrafficBreakdownScreen(
    title: String, subtitle: String, uploaded: Long, downloaded: Long,
    details: List<TrafficDetailStat>, app: AppTrafficStat?, labels: Map<String, String>, onBack: () -> Unit,
) {
    var selectedHost by remember { mutableStateOf<String?>(null) }
    var showPackages by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    val listState = androidx.compose.foundation.lazy.rememberLazyListState()
    val hosts = remember(details) { trafficHosts(details) }
    val host = hosts.find { it.host == selectedHost }
    androidx.activity.compose.BackHandler { if (selectedHost != null) selectedHost = null else onBack() }
    if (host != null) {
        TrafficHostScreen(title, host, onBack = { selectedHost = null })
        return
    }
    val knownUp = details.sumOf { it.uploaded }
    val knownDown = details.sumOf { it.downloaded }
    val missingUp = (uploaded - knownUp).coerceAtLeast(0)
    val missingDown = (downloaded - knownDown).coerceAtLeast(0)
    val wanted = query.trim()
    val visible = hosts.filter { row ->
        wanted.isEmpty() || trafficHostTitle(row.host).contains(wanted, true) ||
            row.exits.any { trafficExitTitle(it.exit).contains(wanted, true) || it.exit.chain.any { tag -> tag.contains(wanted, true) } }
    }
    Column(Modifier.fillMaxSize()) {
        TrafficDetailHeader(title, subtitle, onBack)
        LazyColumn(state = listState, modifier = Modifier.weight(1f), contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item { TrafficTotals(uploaded, downloaded) }
            if (app != null) item {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("UID ${app.uid ?: "未知"}" + if (app.packages.size > 1) " · ${app.packages.size} 个组件共享流量" else "",
                        color = Muted, fontSize = 11.sp, modifier = Modifier.weight(1f))
                    TextButton(onClick = { showPackages = true }) { Text("应用信息") }
                }
            }
            if (missingUp > 0 || missingDown > 0) item {
                Text("未记录 host 明细：↑ ${formatBytes(missingUp)} · ↓ ${formatBytes(missingDown)}。来自旧版历史或超出保存上限的记录，无法反推访问目标和出口。",
                    color = Warn, fontSize = 11.sp)
            }
            item {
                OutlinedTextField(value = query, onValueChange = { query = it }, placeholder = { Text("搜索 host 或代理节点") },
                    singleLine = true, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth())
            }
            item { Text("${visible.size} 个 host · 按总流量排序 · 点击查看全部路径", color = Muted, fontSize = 11.sp) }
            items(visible, key = { it.host }) { row ->
                AppCard(Modifier.clickable { selectedHost = row.host }) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(trafficHostTitle(row.host), color = Ink, fontWeight = FontWeight.SemiBold, fontSize = 14.sp,
                            maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        Text(formatBytes(row.uploaded + row.downloaded), color = Ink, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    }
                    TrafficBytes(row.uploaded, row.downloaded)
                    HorizontalDivider(Modifier.padding(vertical = 9.dp), color = Line)
                    row.exits.take(2).forEach { exit ->
                        Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text(trafficExitTitle(exit.exit), color = trafficExitColor(exit.exit), fontSize = 12.sp,
                                maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                            Text(formatBytes(exit.uploaded + exit.downloaded), color = Muted, fontSize = 12.sp)
                        }
                    }
                    Text(if (row.exits.size > 2) "全部 ${row.exits.size} 条路径 ›" else "查看路径上传 / 下载明细 ›",
                        color = AccentDark, fontSize = 10.sp, modifier = Modifier.padding(top = 6.dp))
                }
            }
            if (visible.isEmpty()) item { EmptyPanel(if (wanted.isEmpty()) "暂无可关联的 host 明细，新连接会自动记录" else "没有匹配的 host 或出口") }
        }
    }
    if (showPackages && app != null) {
        AlertDialog(onDismissRequest = { showPackages = false }, containerColor = SurfaceColor,
            title = { Text(trafficAppTitle(app, labels), maxLines = 2, overflow = TextOverflow.Ellipsis) },
            text = {
                Column {
                    Text(if (app.packages.size > 1) "这些组件共享 UID，流量无法进一步拆分到单个组件。" else "UID ${app.uid ?: "未知"}",
                        color = Muted, fontSize = 12.sp, modifier = Modifier.padding(bottom = 8.dp))
                    LazyColumn(Modifier.height(300.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        items(app.packages, key = { it }) { name ->
                            Column {
                                Text(labels[name] ?: name, color = Ink, fontSize = 13.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                Text(name, color = Muted, fontSize = 11.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                }
            }, confirmButton = { TextButton(onClick = { showPackages = false }) { Text("关闭") } })
    }
}

@Composable
private fun TrafficHostScreen(scope: String, host: HostTrafficStat, onBack: () -> Unit) {
    Column(Modifier.fillMaxSize()) {
        TrafficDetailHeader(trafficHostTitle(host.host), scope, onBack)
        LazyColumn(contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item { TrafficTotals(host.uploaded, host.downloaded) }
            item { Text("${host.exits.size} 条实际路径 · 分别累计，不随当前节点选择变化", color = Muted, fontSize = 11.sp) }
            items(host.exits) { stat ->
                AppCard {
                    Text(trafficExitTitle(stat.exit), color = trafficExitColor(stat.exit), fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                    TrafficBytes(stat.uploaded, stat.downloaded)
                    if (stat.exit.legacy) {
                        Text("旧版只保存了 host 总量，未记录所属应用与出口。", color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 8.dp))
                    } else {
                        if (stat.exit.type.isNotBlank()) Text("出口类型：${stat.exit.type}", color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 8.dp))
                        if (stat.exit.chain.isNotEmpty()) {
                            Text("选择路径", color = Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 8.dp))
                            SelectionContainer { Text(stat.exit.chain.asReversed().joinToString(" → "), color = Ink, fontSize = 12.sp) }
                        }
                        if (stat.exit.route == TrafficRoute.UNKNOWN) Text("连接未提供可确认的最终出口信息。", color = Muted, fontSize = 11.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun TrafficDetailHeader(title: String, subtitle: String, onBack: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        TextButton(onClick = onBack) { Text("‹ 返回", color = AccentDark) }
        Column(Modifier.weight(1f).padding(end = 10.dp)) {
            Text(title, color = Ink, fontWeight = FontWeight.Bold, fontSize = 16.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(subtitle, color = Muted, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
private fun TrafficTotals(up: Long, down: Long) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        StatCard("↑ 累计上传", formatBytes(up), Modifier.weight(1f))
        StatCard("↓ 累计下载", formatBytes(down), Modifier.weight(1f))
    }
}

@Composable
private fun TrafficBytes(up: Long, down: Long) {
    Row(Modifier.fillMaxWidth().padding(top = 9.dp), horizontalArrangement = Arrangement.spacedBy(18.dp)) {
        Text("↑ ${formatBytes(up)}", color = AccentDark, fontSize = 12.sp)
        Text("↓ ${formatBytes(down)}", color = Ink, fontSize = 12.sp)
    }
}

internal fun trafficAppTitle(stat: AppTrafficStat, labels: Map<String, String>): String = when {
    stat.uid?.rem(100_000) == 1000 -> "Android 系统"
    stat.packages.size > 1 -> "共享应用（${stat.packages.size} 个）"
    stat.packages.size == 1 -> labels[stat.packages.single()] ?: stat.packages.single()
    stat.uid == null -> "未知应用"
    else -> "系统 / 未识别应用"
}

internal fun trafficDomainTitle(domain: String): String = when (domain) {
    AppTrafficLedger.UNKNOWN_DOMAIN -> "未知域名"
    AppTrafficLedger.IP_DOMAIN -> "IP 连接"
    AppTrafficLedger.OTHER_DOMAINS -> "其他域名（超出保存上限）"
    else -> domain
}

internal fun trafficHostTitle(host: String): String = when (host) {
    AppTrafficLedger.UNKNOWN_HOST -> "未知 host"
    AppTrafficLedger.OTHER_HOST -> "未保留的 host 明细"
    else -> host
}

internal fun trafficExitTitle(exit: TrafficExit): String = when {
    exit.legacy -> "历史流量 · 出口未记录"
    exit.route == TrafficRoute.DIRECT -> "直连" + if (exit.outbound.isNotBlank() && exit.outbound != "direct") " · ${exit.outbound}" else ""
    exit.route == TrafficRoute.PROXY -> "代理 · ${exit.outbound.ifBlank { "节点未知" }}"
    exit.route == TrafficRoute.BLOCK -> "拦截 · ${exit.outbound}"
    else -> "出口未知" + if (exit.outbound.isNotBlank()) " · ${exit.outbound}" else ""
}

@Composable
private fun trafficExitColor(exit: TrafficExit): Color = when (exit.route) {
    TrafficRoute.DIRECT -> AccentDark
    TrafficRoute.PROXY -> MaterialTheme.colorScheme.secondary
    else -> Muted
}

@Composable
private fun TrafficUsageRow(title: String, subtitle: String, up: Long, down: Long, total: Long, badge: String, onClick: (() -> Unit)? = null) {
    val bytes = up + down
    val fraction = if (total > 0) (bytes.toDouble() / total).toFloat().coerceIn(0f, 1f) else 0f
    AppCard(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Box(Modifier.size(38.dp).clip(RoundedCornerShape(11.dp)).background(AccentSoft), contentAlignment = Alignment.Center) {
                Text(badge, color = AccentDark, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
            Column(Modifier.weight(1f)) {
                Text(title, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(subtitle, color = Muted, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Text(formatBytes(bytes), color = Ink, fontSize = 13.sp, fontWeight = FontWeight.Bold)
        }
        Row(Modifier.fillMaxWidth().padding(top = 10.dp), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("↑ ${formatBytes(up)}", color = AccentDark, fontSize = 12.sp)
            Text("↓ ${formatBytes(down)}", color = Ink, fontSize = 12.sp)
            Text("${(fraction * 100).toInt()}%", color = Muted, fontSize = 11.sp)
        }
        Box(Modifier.padding(top = 8.dp).fillMaxWidth().height(3.dp).clip(RoundedCornerShape(2.dp)).background(Line)) {
            Box(Modifier.fillMaxWidth(fraction).fillMaxHeight().background(AccentDark))
        }
    }
}

@Composable
internal fun DomainRouteStatsScreen(stats: List<DomainRouteStat>) {
    var query by remember { mutableStateOf("") }
    val routeCounts = remember(stats) {
        stats.groupBy { it.domain }.mapValues { (_, values) ->
            values.map { "${it.outbound}\u0000${it.chain.joinToString("\u0000")}" }.toSet().size
        }
    }
    val visible = remember(stats, query) {
        val wanted = query.trim()
        stats.filter { stat ->
            wanted.isEmpty() || listOf(stat.domain, stat.outbound, stat.rule)
                .plus(stat.chain)
                .any { it.contains(wanted, ignoreCase = true) }
        }
    }
    val totalConnections = stats.sumOf(DomainRouteStat::connectionCount)
    val mixedDomains = routeCounts.count { it.value > 1 }

    LazyColumn(
        contentPadding = PaddingValues(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            AppCard {
                Text("本地域名路由记录", color = Ink, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                Text(
                    "保存在 App 私有目录，只读展示 sing-box 实际连接；HTTPS 内部的单次 HTTP 请求无法读取。",
                    color = Muted,
                    fontSize = 12.sp,
                    lineHeight = 18.sp,
                    modifier = Modifier.padding(top = 5.dp),
                )
                HorizontalDivider(Modifier.padding(vertical = 13.dp), color = Line)
                InfoRow("域名 / 目标", routeCounts.size.toString())
                InfoRow("累计连接", totalConnections.toString())
                InfoRow("多路径域名", mixedDomains.toString())
            }
        }
        item {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("搜索域名、节点或规则") },
                shape = RoundedCornerShape(14.dp),
            )
        }
        if (stats.isEmpty()) {
            item { EmptyPanel("还没有路由记录，连接 VPN 并访问一些网站后会自动出现") }
        } else if (visible.isEmpty()) {
            item { EmptyPanel("没有符合搜索条件的路由记录") }
        } else {
            items(
                items = visible,
                key = { stat ->
                    "${stat.domain}\u0000${stat.outbound}\u0000${stat.chain.joinToString("\u0000")}\u0000${stat.rule}"
                },
            ) { stat ->
                AppCard {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            stat.domain,
                            color = Ink,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        if ((routeCounts[stat.domain] ?: 0) > 1) {
                            Text(
                                "多路径",
                                color = Warn,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(end = 7.dp),
                            )
                        }
                        DomainRouteBadge(stat)
                    }
                    Text(
                        stat.chain.filter(String::isNotBlank).joinToString(" → ")
                            .ifBlank { stat.outbound.ifBlank { "未知路径" } },
                        color = AccentDark,
                        fontSize = 12.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(top = 7.dp),
                    )
                    HorizontalDivider(Modifier.padding(vertical = 11.dp), color = Line)
                    InfoRow("连接次数", stat.connectionCount.toString())
                    InfoRow("下行 / 上行", "${formatBytes(stat.downlinkTotal)} / ${formatBytes(stat.uplinkTotal)}")
                    InfoRow("命中规则", stat.rule.ifBlank { "默认规则" })
                    InfoRow("最后出现", formatTime(stat.lastSeen))
                }
            }
        }
    }
}

@Composable
private fun DomainRouteBadge(stat: DomainRouteStat) {
    val route = listOf(stat.outbound, stat.outboundType).plus(stat.chain)
        .joinToString(" ").lowercase()
    val (label, foreground, background) = when {
        "direct" in route -> Triple("直连", MaterialTheme.colorScheme.secondary, MaterialTheme.colorScheme.secondaryContainer)
        "block" in route || "reject" in route -> Triple("阻止", Danger, MaterialTheme.colorScheme.errorContainer)
        route.isNotBlank() -> Triple("代理", AccentDark, AccentSoft)
        else -> Triple("未知", Warn, Warn.copy(alpha = .1f))
    }
    Text(
        label,
        color = foreground,
        fontSize = 10.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.clip(RoundedCornerShape(999.dp)).background(background)
            .padding(horizontal = 9.dp, vertical = 5.dp),
    )
}

@Composable
private fun RouteTestScreen(connectionCount: Int, phase: VpnPhase) {
    val scope = rememberCoroutineScope()
    var url by remember { mutableStateOf("https://example.com/") }
    var testing by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<RouteTestResult?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp)) {
        AppCard {
            Text("URL 实际路由测试", color = Ink, fontWeight = FontWeight.Bold, fontSize = 18.sp)
            Text("请求会真实进入当前 VPN，并由 libbox 连接事件确认最终规则和出站。", color = Muted, fontSize = 12.sp, lineHeight = 18.sp, modifier = Modifier.padding(top = 5.dp))
            OutlinedTextField(value = url, onValueChange = { url = it }, label = { Text("HTTP/HTTPS URL") }, singleLine = true, modifier = Modifier.fillMaxWidth().padding(top = 14.dp))
            Button(
                onClick = {
                    scope.launch {
                        testing = true; error = null; result = null
                        runCatching { CoreGraph.repository.testRoute(url) }
                            .onSuccess { result = it }
                            .onFailure { error = it.message }
                        testing = false
                    }
                },
                enabled = phase == VpnPhase.CONNECTED && !testing,
                modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                shape = RoundedCornerShape(13.dp),
            ) { Text(if (testing) "正在发起请求并匹配连接…" else "开始测试") }
            if (phase != VpnPhase.CONNECTED) Text("请先连接 VPN", color = Warn, fontSize = 12.sp, modifier = Modifier.padding(top = 8.dp))
            error?.let { ErrorText(it) }
        }
        result?.let { RouteResultCard(it) }
        AppCard(Modifier.padding(top = 14.dp)) {
            InfoRow("当前捕获的连接", "$connectionCount 条")
            Text("测试不会保存 URL 查询参数；域名路由会在本机聚合保存，并同步到管理端用于核对分流。", color = Muted, fontSize = 11.sp, lineHeight = 17.sp, modifier = Modifier.padding(top = 10.dp))
        }
    }
}

@Composable
private fun RouteResultCard(result: RouteTestResult) {
    val color = when (result.decision) {
        RouteDecision.PROXY -> AccentDark
        RouteDecision.DIRECT -> MaterialTheme.colorScheme.secondary
        RouteDecision.BLOCK -> Danger
        RouteDecision.UNKNOWN -> Warn
    }
    AppCard(Modifier.padding(top = 14.dp)) {
        Text(
            when (result.decision) {
                RouteDecision.PROXY -> "经代理访问"
                RouteDecision.DIRECT -> "直接连接"
                RouteDecision.BLOCK -> "已阻止"
                RouteDecision.UNKNOWN -> "未确认路由"
            },
            color = color,
            fontWeight = FontWeight.Bold,
            fontSize = 20.sp,
        )
        Text(result.url, color = Muted, fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 4.dp))
        HorizontalDivider(Modifier.padding(vertical = 13.dp), color = Line)
        InfoRow("最终出站", result.outbound.ifBlank { "未捕获" })
        InfoRow("命中规则", result.rule.ifBlank { "未报告" })
        InfoRow("代理链", result.chain.ifEmpty { listOf("—") }.joinToString(" → "))
        InfoRow("耗时 / HTTP", "${result.latencyMillis} ms · ${result.httpStatus ?: "—"}")
        result.error?.let { ErrorText(it) }
    }
}

@Composable
internal fun ConfigurationScreen(config: ManagedConfig?, initialTab: Int = 0) {
    if (config == null) {
        EmptyPanel("尚未同步运行配置")
        return
    }
    val summary = remember(config.content) { runCatching { ConfigInspector.inspect(config.content) }.getOrNull() }
    var tab by remember { mutableIntStateOf(initialTab) }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            SourceBadge(config.ruleSource)
            Text(config.profileName, color = Muted, fontSize = 12.sp, modifier = Modifier.padding(start = 8.dp))
            Spacer(Modifier.weight(1f))
            Text(shortEtag(config.etag), color = Muted, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
        }
        SegmentTabs(listOf("概览", "路由", "JSON"), tab) { tab = it }
        if (summary == null) {
            EmptyPanel("配置解析失败")
        } else when (tab) {
            0 -> LazyColumn(contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                item { AppCard { InfoRow("入口", summary.inboundTypes.joinToString().ifBlank { "无" }); InfoRow("DNS 服务器", summary.dnsServers.toString()); InfoRow("路由规则", summary.routeRules.size.toString()); InfoRow("默认出站", summary.routeFinal); InfoRow("出站节点", summary.outboundTags.size.toString()) } }
                item {
                    AppCard {
                        Text("服务器配置 + 本机服务分组", color = Ink, fontWeight = FontWeight.Bold)
                        Text("下面展示合并后的实际运行规则。Claude、GPT、自定义分组和默认代理使用手机保存的设置，配置版本标识服务器同步版本。",
                            color = Muted, fontSize = 12.sp, lineHeight = 18.sp, modifier = Modifier.padding(top = 6.dp))
                    }
                }
            }
            1 -> LazyColumn(contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(summary.routeRules) { rule -> AppCard { Text(rule, color = Ink, fontSize = 13.sp, lineHeight = 19.sp) } }
            }
            else -> SelectionContainer {
                Text(
                    summary.sanitizedJson,
                    color = Color(0xFFD8E4EE),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    lineHeight = 17.sp,
                    modifier = Modifier.fillMaxSize().background(CodeBackground).verticalScroll(rememberScrollState()).horizontalScroll(rememberScrollState()).padding(16.dp),
                )
            }
        }
    }
}

@Composable
internal fun LogsScreen(logs: List<RuntimeLog>, diagnosticLogs: List<RuntimeLog>, coreVersion: String?) {
    val scope = rememberCoroutineScope()
    val control by CoreGraph.repository.state.collectAsStateWithLifecycle()
    var uploading by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("本地诊断 · ${diagnosticLogs.size}", color = Ink, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text("libbox ${logs.size} 行 · App 私有目录持久保存", color = Muted, fontSize = 10.sp)
            }
            TextButton(
                onClick = {
                    scope.launch {
                        uploading = true
                        message = null
                        runCatching {
                            CoreGraph.repository.uploadDiagnostics(BuildConfig.VERSION_NAME, coreVersion.orEmpty())
                        }.onSuccess { reportId ->
                            message = "上传成功 · 报告 ${reportId.take(8)}"
                        }.onFailure { error ->
                            message = "上传失败：${error.message ?: error.javaClass.simpleName}"
                        }
                        uploading = false
                    }
                },
                enabled = !uploading && control.mode == ClientMode.MANAGED,
            ) { Text(if (uploading) "上传中…" else "上传诊断") }
            TextButton(onClick = { scope.launch { CoreGraph.repository.clearRuntimeLogs() } }) { Text("清空") }
        }
        Text(
            "上传内容包含网络切换、VPN 生命周期、脱敏后的 libbox 日志和设备环境；不会上传注册令牌或节点密码，日志可能包含故障相关的目标地址。",
            color = Muted,
            fontSize = 10.sp,
            lineHeight = 15.sp,
            modifier = Modifier.padding(horizontal = 18.dp, vertical = 4.dp),
        )
        message?.let {
            Text(it, color = if (it.startsWith("上传成功")) AccentDark else Warn, fontSize = 11.sp, modifier = Modifier.padding(horizontal = 18.dp, vertical = 4.dp))
        }
        if (diagnosticLogs.isEmpty()) EmptyPanel("本地诊断尚无记录")
        else LazyColumn(Modifier.fillMaxSize().background(CodeBackground), contentPadding = PaddingValues(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            items(diagnosticLogs.asReversed().take(800)) { line ->
                Text(line.message, color = logColor(line.level), fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 15.sp)
            }
        }
    }
}

@Composable
private fun SettingsScreen(control: ControlPlaneSnapshot, coreVersion: String?, phase: VpnPhase, onDisconnect: () -> Unit, onWorkspace: () -> Unit) {
    var updates by remember { mutableStateOf(false) }
    if (updates) { AppUpdatesScreen(control.enrollment?.server, onBack = { updates = false }, onDisconnect = onDisconnect); return }
    var preferences by remember { mutableStateOf(false) }
    if (preferences) { PreferencesScreen(onBack = { preferences = false }); return }
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val vpnProtection by AndroidVpnProtection.state.collectAsStateWithLifecycle()
    var batteryExempt by remember { mutableStateOf(false) }
    androidx.lifecycle.compose.LifecycleEventEffect(androidx.lifecycle.Lifecycle.Event.ON_RESUME) {
        AndroidVpnProtection.refresh()
        batteryExempt = context.getSystemService(android.os.PowerManager::class.java)
            .isIgnoringBatteryOptimizations(context.packageName)
    }
    var message by remember { mutableStateOf<String?>(null) }
    LazyColumn(contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item {
            AppCard {
                Text(if (control.mode == ClientMode.STANDALONE) "独立客户端" else "设备与中心", color = Ink, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                Spacer(Modifier.height(10.dp))
                InfoRow("模式", if (control.mode == ClientMode.STANDALONE) "独立模式，不向中心发送状态或诊断" else "受管模式")
                InfoRow("设备", control.enrollment?.hostName ?: "本机")
                InfoRow("服务器", control.enrollment?.server.orEmpty())
                InfoRow("Profile", control.config?.profileName ?: control.enrollment?.profileName.orEmpty())
                InfoRow("App / Core", "${BuildConfig.VERSION_NAME} / ${coreVersion.orEmpty()}")
                control.enrollment?.takeIf { it.server.startsWith("http://", ignoreCase = true) }?.let { enrollment ->
                    val eligible = ManagedTransportPolicy.canAllowLocalHttp(enrollment.server)
                    Text(if (eligible) "HTTP 会明文传输设备令牌与配置。旧注册不会自动授权；正式使用请迁移至 HTTPS。"
                        else "此中心地址无效，请重新生成注册链接。", color = Warn, fontSize = 12.sp, lineHeight = 18.sp, modifier = Modifier.padding(top = 10.dp))
                    if (eligible) Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("允许此 HTTP 中心", color = Warn, fontSize = 12.sp, modifier = Modifier.weight(1f))
                        Switch(checked = enrollment.allowInsecureLocalHttp, onCheckedChange = { allowed -> scope.launch {
                            runCatching { CoreGraph.repository.allowManagedLocalHttp(allowed) }.onFailure { message = it.message }
                        } }, enabled = io.sbeasy.android.core.RuntimeBridge.control == null && phase in setOf(VpnPhase.DISCONNECTED, VpnPhase.ERROR))
                    }
                    if (eligible && phase !in setOf(VpnPhase.DISCONNECTED, VpnPhase.ERROR)) Text("断开 VPN 后可更改此授权。", color = Muted, fontSize = 11.sp)
                }
            }
        }
        item {
            AppCard {
                if (embeddedWorkspace != null) {
                    OutlinedButton(onClick = onWorkspace, modifier = Modifier.fillMaxWidth()) { Text("使用 NSH 界面") }
                    Spacer(Modifier.height(12.dp))
                }
                Text("配置与恢复", color = Ink, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                OutlinedButton(onClick = { updates = true }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("检查更新与旧版恢复") }
                OutlinedButton(onClick = { preferences = true }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("加密偏好备份与中心漫游") }
                Text("新配置会先校验，再热更新；失败时保留上一份可用配置。控制面请求始终绕过 VPN 走底层网络。", color = Muted, fontSize = 12.sp, lineHeight = 18.sp, modifier = Modifier.padding(top = 7.dp))
                OutlinedButton(onClick = { scope.launch { runCatching { CoreGraph.repository.syncConfiguration(force = true) }.onFailure { message = it.message } } }, modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) { Text("立即同步配置") }
                if (control.mode == ClientMode.MANAGED) OutlinedButton(onClick = { clipboard.setText(AnnotatedString(control.enrollment?.server.orEmpty())); message = "服务器地址已复制" }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("复制服务器地址") }
                message?.let { Text(it, color = Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 8.dp)) }
            }
        }
        item {
            AppCard {
                Text("后台恢复", color = Ink, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                Text(if (batteryExempt) "系统电池优化：已豁免" else "系统电池优化：尚未豁免，休眠时可能暂停网络", color = if (batteryExempt) AccentDark else Warn, fontSize = 12.sp)
                Text("VPN 服务会在后台定期检测连接并自动恢复。小米/HyperOS 请将本应用的省电策略设为“不限制”，并允许后台运行；系统强制暂停应用时，检测也会暂停。", color = Muted, fontSize = 12.sp, lineHeight = 18.sp, modifier = Modifier.padding(top = 7.dp))
                OutlinedButton(onClick = {
                    runCatching { context.startActivity(Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
                        .onFailure { message = "无法打开电池设置，请从系统设置中操作" }
                }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("电池优化设置") }
                OutlinedButton(onClick = {
                    runCatching { context.startActivity(Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}"))) }
                        .onFailure { message = "无法打开应用设置" }
                }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("应用后台与省电设置") }
                Spacer(Modifier.height(12.dp))
                Text("系统 VPN", color = Ink, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                Text("Always-on（始终开启）负责自动启动 VPN；“阻止未通过 VPN 的连接”负责 VPN 断开时阻断联网，两项需要在系统中分别启用。应用只能读取状态，不能替你打开系统阻断。", color = Muted, fontSize = 12.sp, lineHeight = 18.sp, modifier = Modifier.padding(top = 7.dp))
                InfoRow("系统 Always-on", vpnProtection.alwaysOn?.let { if (it) "已启用" else "未启用" } ?: "未知，以系统设置为准")
                InfoRow("系统断线阻断", vpnProtection.lockdown?.let { if (it) "已启用" else "未启用" } ?: "未知，以系统设置为准")
                if (vpnProtection.alwaysOn == null || vpnProtection.lockdown == null) Text(if (Build.VERSION.SDK_INT < 29)
                    "当前 Android 版本没有向应用提供这两项状态查询接口，请在系统 VPN 设置中确认。"
                    else "启动 VPN 后可读取实时系统状态；停止时不沿用旧状态。", color = Muted, fontSize = 11.sp)
                OutlinedButton(onClick = {
                    runCatching { context.startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS)) }
                        .onFailure { message = "无法直接打开 VPN 设置，请到系统设置 → VPN 选择 sb-easy。" }
                }, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)) { Text("打开系统 VPN 设置") }
                Text("阻断启用后，VPN 停止时部分系统及局域网访问也可能被阻止。实际 DNS、IPv6、UDP 与切网行为仍应在设备上验证。", color = Muted, fontSize = 11.sp, lineHeight = 16.sp)
                if (phase == VpnPhase.CONNECTED || io.sbeasy.android.core.RuntimeBridge.control != null) OutlinedButton(onClick = onDisconnect, modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) { Text("断开 VPN", color = Danger) }
            }
        }
        item {
            AppCard {
                Text("客户端模式", color = Ink, fontWeight = FontWeight.Bold)
                Text("切换模式保留各自的配置、分组和凭据，并清除会话日志和连接统计。独立模式不使用中心凭据，不上报状态、日志或测速结果。", color = Muted, fontSize = 12.sp)
                OutlinedButton(onClick = { scope.launch {
                    runCatching { CoreGraph.repository.switchMode(if (control.mode == ClientMode.STANDALONE) ClientMode.MANAGED else ClientMode.STANDALONE) }.onFailure { message = it.message }
                } }, enabled = phase in setOf(VpnPhase.DISCONNECTED, VpnPhase.ERROR) && io.sbeasy.android.core.RuntimeBridge.control == null, modifier = Modifier.fillMaxWidth().padding(top = 10.dp)) {
                    Text(if (control.mode == ClientMode.STANDALONE) "切换到受管模式" else "切换到独立模式")
                }
                if (control.mode == ClientMode.MANAGED) {
                Text("重新注册", color = Danger, fontWeight = FontWeight.Bold)
                Text("会清除本机凭据、配置和服务分组设置。中心端设备不会被删除。", color = Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 5.dp))
                OutlinedButton(
                    onClick = { scope.launch { runCatching { CoreGraph.repository.forgetDevice() }.onFailure { message = it.message } } },
                    enabled = io.sbeasy.android.core.RuntimeBridge.control == null && (phase == VpnPhase.DISCONNECTED || phase == VpnPhase.ERROR) && control.syncPhase != SyncPhase.SYNCING,
                    modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
                ) { Text("清除本机并重新注册", color = Danger) }
                }
            }
        }
    }
}

@Composable
private fun SegmentTabs(labels: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    Row(Modifier.fillMaxWidth().background(SurfaceColor).padding(horizontal = 18.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
        labels.forEachIndexed { index, label ->
            TextButton(
                onClick = { onSelect(index) },
                modifier = Modifier.weight(1f).clip(RoundedCornerShape(10.dp)).background(if (selected == index) AccentSoft else Color.Transparent),
            ) { Text(label, color = if (selected == index) AccentDark else Muted, fontWeight = if (selected == index) FontWeight.Bold else FontWeight.Normal) }
        }
    }
}

@Composable
internal fun AppCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = SurfaceColor),
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(1.dp, Line),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(17.dp), content = content)
    }
}

@Composable
private fun StatCard(label: String, value: String, modifier: Modifier = Modifier) {
    Card(colors = CardDefaults.cardColors(containerColor = SurfaceColor), shape = RoundedCornerShape(16.dp), border = BorderStroke(1.dp, Line), modifier = modifier) {
        Column(Modifier.padding(15.dp)) {
            Text(label, color = Muted, fontSize = 11.sp)
            Text(value, color = Ink, fontSize = 17.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 3.dp))
        }
    }
}

@Composable
internal fun InfoRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.Top) {
        Text(label, color = Muted, fontSize = 12.sp, modifier = Modifier.width(92.dp))
        Text(value, color = Ink, fontSize = 12.sp, modifier = Modifier.weight(1f), textAlign = androidx.compose.ui.text.style.TextAlign.End)
    }
}

@Composable
private fun SourceBadge(source: String?) {
    val quickJs = source == "quickjs"
    Text(
        if (quickJs) "QuickJS 生成" else "Profile",
        color = if (quickJs) Color(0xFFC7A6FF) else AccentDark,
        fontSize = 11.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.clip(RoundedCornerShape(999.dp)).background(if (quickJs) Color(0xFF302440) else AccentSoft).padding(horizontal = 9.dp, vertical = 5.dp),
    )
}

@Composable
internal fun DelayBadge(delay: Int) {
    val color = when {
        delay <= 0 -> Muted
        delay < 200 -> AccentDark
        delay < 500 -> Warn
        else -> Danger
    }
    Text(if (delay > 0) "$delay ms" else "未测试", color = color, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
}

@Composable
internal fun ErrorText(message: String) {
    Text(message, color = Danger, fontSize = 12.sp, lineHeight = 18.sp, modifier = Modifier.fillMaxWidth().padding(top = 10.dp).clip(RoundedCornerShape(10.dp)).background(MaterialTheme.colorScheme.errorContainer).padding(10.dp))
}

@Composable
private fun EmptyPanel(message: String) {
    Box(Modifier.fillMaxSize().padding(28.dp), contentAlignment = Alignment.Center) { Text(message, color = Muted, fontSize = 14.sp) }
}

internal fun shortEtag(etag: String?): String = etag?.trim('"')?.take(12)?.ifBlank { "—" } ?: "—"
internal fun formatTime(value: Long?): String = value?.takeIf { it > 0 }?.let { java.text.DateFormat.getDateTimeInstance().format(java.util.Date(it)) } ?: "尚未同步"
internal fun formatBytes(value: Long): String = when {
    value < 1_024 -> "$value B"
    value < 1_048_576 -> "%.1f KB".format(value / 1_024.0)
    value < 1_073_741_824 -> "%.1f MB".format(value / 1_048_576.0)
    else -> "%.2f GB".format(value / 1_073_741_824.0)
}
private fun logColor(level: Int): Color = when {
    level >= 5 -> Color(0xFFFF8E8E)
    level == 4 -> Color(0xFFFFCD82)
    else -> Color(0xFFD8E4EE)
}
