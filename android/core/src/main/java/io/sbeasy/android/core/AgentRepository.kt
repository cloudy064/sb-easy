package io.sbeasy.android.core

import android.os.Build
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

class AgentRepository internal constructor(
    private val secureStore: EnrollmentStorage,
    private val managedConfigStore: ConfigurationStorage,
    private val client: AgentControlPlane,
    private val installId: String,
    private val managedRoutingStore: RoutingStorage,
    private val standaloneConfigStore: ConfigurationStorage,
    private val standaloneRoutingStore: RoutingStorage,
    private val subscriptionStore: SubscriptionStorage,
    private val subscriptionFetcher: SubscriptionSource = SubscriptionFetcher(),
    syncStorage: ConfigSyncStorage? = null,
    private val platformStorage: PlatformConfigurationStorage? = null,
) {
    private val managedSync = syncStorage?.let { ManagedConfigSync(it, client) }
    private val syncMutex = Mutex()
    private val healthMutex = Mutex()
    private val mutableHealth = MutableStateFlow(HealthSnapshot())
    val health: StateFlow<HealthSnapshot> = mutableHealth.asStateFlow()
    @Volatile private var lastHealthPolicy: LocalRoutingPolicy? = null
    @Volatile private var lastHealthGeneration = -1L
    @Volatile private var lastHealthNetwork: HealthNetwork? = null
    private var mode = subscriptionStore.mode()
    private val configStore get() = if (mode == ClientMode.STANDALONE) standaloneConfigStore else managedConfigStore
    private val routingStore get() = if (mode == ClientMode.STANDALONE) standaloneRoutingStore else managedRoutingStore
    private val initialEnrollment = if (mode == ClientMode.MANAGED) secureStore.load() else null
    private var managedSelections = platformStorage?.selectors() ?: JSONObject()
    private val mutableSubscriptions = MutableStateFlow(subscriptionStore.load())
    val subscriptions: StateFlow<List<LocalSubscription>> = mutableSubscriptions.asStateFlow()
    private val storedPolicy = routingStore.load()
    private var localPolicy = configStore.active()?.let { base ->
        LocalRouting.migrateProvisionedDefaults(base.content, storedPolicy ?: LocalRouting.defaults(base.content))
    } ?: storedPolicy
    private var policyPersisted = storedPolicy != null && storedPolicy == localPolicy
    private val mutableRouting = MutableStateFlow(LocalRoutingSnapshot())
    val routing: StateFlow<LocalRoutingSnapshot> = mutableRouting.asStateFlow()
    private val mutableState = MutableStateFlow(ControlPlaneSnapshot(mode = mode, enrollment = initialEnrollment))

    init {
        // A stale device patch must not prevent the app from opening to resync a corrected config.
        configStore.active()?.let { base ->
            try {
                val rendered = LocalRouting.render(base.content, requireNotNull(localPolicy), initialEnrollment?.server.orEmpty(), mode == ClientMode.MANAGED)
                val content = if (mode == ClientMode.MANAGED) applyManagedSelections(rendered.content, managedSelections) else rendered.content
                mutableRouting.value = rendered.snapshot
                mutableState.value = mutableState.value.copy(config = base.copy(content = content))
            } catch (error: NodeDnsError) {
                mutableState.value = mutableState.value.copy(syncPhase = SyncPhase.ERROR, lastError = error.message)
            }
        }
    }

    val state: StateFlow<ControlPlaneSnapshot> = mutableState.asStateFlow()
    private val routeTester = RouteTester()

    suspend fun enroll(rawUri: String, appVersion: String, coreVersion: String, allowInsecureLocalHttp: Boolean = false) = withContext(Dispatchers.IO) {
        check(mode == ClientMode.MANAGED) { "请先切换到受管模式" }
        mutableState.value = mutableState.value.copy(syncPhase = SyncPhase.SYNCING, lastError = null)
        try {
            val enrollment = client.enroll(
                rawUri,
                JSONObject()
                    .put("platform", "android")
                    .put("app_version", appVersion)
                    .put("core_version", coreVersion)
                    .put("install_id", installId)
                    .put("model", "${Build.MANUFACTURER} ${Build.MODEL}".trim()),
                allowInsecureLocalHttp,
            )
            secureStore.save(enrollment)
            mutableState.value = mutableState.value.copy(enrollment = enrollment)
            syncConfiguration(force = true)
        } catch (error: Throwable) {
            mutableState.value = mutableState.value.copy(
                syncPhase = SyncPhase.ERROR,
                lastError = friendly(error),
            )
            throw error
        }
    }

    suspend fun allowManagedLocalHttp(allowed: Boolean) = syncMutex.withLock {
        check(mode == ClientMode.MANAGED) { "仅受管模式可以设置中心连接授权" }
        check(RuntimeBridge.control == null && VpnRuntimeState.state.value.phase in setOf(VpnPhase.DISCONNECTED, VpnPhase.ERROR)) { "请先停止 VPN 再更改中心连接授权" }
        val current = requireNotNull(mutableState.value.enrollment) { "设备尚未注册" }
        if (allowed) require(ManagedTransportPolicy.canAllowLocalHttp(current.server)) { "中心地址不是有效的 HTTP 地址" }
        val next = current.copy(allowInsecureLocalHttp = allowed)
        withContext(Dispatchers.IO) { secureStore.save(next) }
        mutableState.value = mutableState.value.copy(enrollment = next, lastError = null)
    }

    suspend fun syncConfiguration(force: Boolean = false): Boolean {
        if (mode == ClientMode.STANDALONE) return refreshSubscriptions(force = force)
        return syncMutex.withLock {
            check(mode == ClientMode.MANAGED) { "客户端模式已变化，请重试" }
            val enrollment = requireNotNull(mutableState.value.enrollment) { "设备尚未注册" }
            mutableState.value = mutableState.value.copy(syncPhase = SyncPhase.SYNCING, lastError = null)
            var restoreCapture: JSONObject? = null
            try {
                val active = configStore.active()?.takeIf { mutableState.value.config != null }
                val serverState = withContext(Dispatchers.IO) { managedSync?.synchronize(enrollment, localPolicy, legacyPlatformSettings()) }
                val serverPolicy = serverState?.let { managedSync!!.policy(it) }
                val serverSettings = serverState?.getJSONObject("agent_settings")
                val selectors = if (serverSettings == null) managedSelections else
                    if (serverSettings.has("android_selectors")) serverSettings.getJSONObject("android_selectors") else JSONObject()
                val previousCapture = platformStorage?.captureTemplate()
                val desiredCapture = if (serverSettings != null && previousCapture != null) {
                    val values = ConfigMergePatch.apply(captureTemplate(CaptureConfig()),
                        if (serverSettings.has("android_capture")) serverSettings.getJSONObject("android_capture") else JSONObject())
                    // Unknown future fields stay in the server snapshot; runtime comparison uses understood fields.
                    captureTemplate(CaptureConfig.parse(values.put("enabled", false).put("auto_upload", false).toString()))
                } else previousCapture
                val captureChanged = !ConfigMergePatch.equal(previousCapture, desiredCapture)
                when (val result = withContext(Dispatchers.IO) {
                    if (serverState == null) client.fetchConfig(enrollment, active?.etag, force)
                    else ConfigFetchResult.Updated(ManagedConfig(
                        content = serverState.getJSONObject("config").toString(),
                        etag = serverState.getString("etag"),
                        ruleSource = serverState.optString("rule_source", "profile"),
                        profileId = serverState.optString("profile_id", "default"),
                        profileName = serverState.optString("profile_name", "Default"),
                        syncedAtMillis = System.currentTimeMillis(),
                    ))
                }) {
                    ConfigFetchResult.NotModified -> {
                        if (active != null) {
                            val previous = localPolicy ?: LocalRouting.defaults(active.content)
                            val policy = LocalRouting.migrateProvisionedDefaults(active.content, previous)
                            if (policy != previous) updateLocalRoutingLocked(policy)
                            if (!policyPersisted) {
                                withContext(Dispatchers.IO) { routingStore.save(policy) }
                                policyPersisted = true
                            }
                            localPolicy = policy
                            publishRouting(active, policy)
                        }
                        mutableState.value = mutableState.value.copy(
                            config = active?.let { effectiveConfig(it) },
                            syncPhase = SyncPhase.CURRENT,
                        )
                        false
                    }
                    is ConfigFetchResult.Updated -> {
                        require(result.config.etag.isNotBlank()) { "服务器配置缺少 ETag" }
                        val previousPolicy = localPolicy
                        val policy = serverPolicy ?: LocalRouting.migrateProvisionedDefaults(
                            result.config.content, previousPolicy ?: LocalRouting.defaults(result.config.content),
                        )
                        if (!force && active?.etag == result.config.etag && policy == previousPolicy &&
                            ConfigMergePatch.equal(selectors, managedSelections) && !captureChanged) {
                            mutableState.value = mutableState.value.copy(syncPhase = SyncPhase.CURRENT)
                            return@withLock false
                        }
                        configStore.saveCandidate(result.config)
                        val effective = effectiveConfig(result.config, policy, selectors)
                        val control = RuntimeBridge.control
                        if (captureChanged && desiredCapture != null) {
                            restoreCapture = previousCapture
                            withContext(Dispatchers.IO) { platformStorage?.saveCaptureTemplate(desiredCapture) }
                        }
                        if (control != null) {
                            control.applyConfiguration(effective)
                        } else {
                            requireNotNull(RuntimeBridge.validator) { "sing-box 核心尚未初始化" }
                                .validate(effective.content)
                        }
                        val promoted = try {
                            if (!policyPersisted || policy != previousPolicy) {
                                withContext(Dispatchers.IO) { routingStore.save(policy) }
                            }
                            withContext(Dispatchers.IO) {
                                if (serverState != null) platformStorage?.saveSelectors(selectors)
                                configStore.promoteCandidate()
                            }
                        } catch (error: Throwable) {
                            withContext(Dispatchers.IO) {
                                runCatching { if (previousPolicy == null) routingStore.clear() else routingStore.save(previousPolicy) }
                                runCatching { platformStorage?.saveSelectors(managedSelections) }
                            }
                            active?.let { previous ->
                                if (control != null) runCatching { control.applyConfiguration(effectiveConfig(previous)) }
                            }
                            throw error
                        }
                        policyPersisted = true
                        localPolicy = policy
                        managedSelections = JSONObject(selectors.toString())
                        restoreCapture = null
                        publishRouting(promoted, policy)
                        // Route observations describe one concrete generated config.
                        // Do not mix historical decisions from an older rule set with
                        // the newly applied policy.
                        RuntimeObservability.resetDomainRouteStats()
                        mutableState.value = mutableState.value.copy(
                            config = effectiveConfig(promoted, policy),
                            syncPhase = SyncPhase.CURRENT,
                            lastError = null,
                        )
                        VpnRuntimeState.configurationChanged(effective)
                        true
                    }
                }
            } catch (error: Throwable) {
                restoreCapture?.let { previous ->
                    withContext(NonCancellable + Dispatchers.IO) { runCatching { platformStorage?.saveCaptureTemplate(previous) } }
                    configStore.active()?.let { active -> runCatching { RuntimeBridge.control?.applyConfiguration(effectiveConfig(active)) } }
                }
                mutableState.value = mutableState.value.copy(
                    syncPhase = SyncPhase.ERROR,
                    lastError = friendly(error),
                )
                throw error
            }
        }
    }

    suspend fun runControlCycle(appVersion: String, coreVersion: String) {
        if (mode == ClientMode.STANDALONE) { refreshSubscriptions(); return }
        val enrollment = mutableState.value.enrollment ?: return
        runCatching { syncConfiguration() }
        runCatching {
            withContext(Dispatchers.IO) {
                client.reportStatus(
                    enrollment,
                    JSONObject()
                        .put("app_version", appVersion)
                        .put("singbox_version", coreVersion)
                        .put("singbox_running", VpnRuntimeState.state.value.phase == VpnPhase.CONNECTED)
                        .put("config_etag", configStore.active()?.etag ?: JSONObject.NULL)
                        .put("last_error", VpnRuntimeState.state.value.error ?: JSONObject.NULL),
                )
            }
        }
        val commands = runCatching { withContext(Dispatchers.IO) { client.commands(enrollment) } }
            .getOrDefault(emptyList())
        for (command in commands) {
            val result = runCatching {
                when (command.command) {
                    "reload" -> syncConfiguration(force = true)
                    "restart" -> requireNotNull(RuntimeBridge.control) { "VPN 未运行" }.restart()
                    else -> error("未知命令 ${command.command}")
                }
                "${command.command} completed"
            }
            withContext(Dispatchers.IO) {
                runCatching {
                    client.acknowledge(
                        enrollment,
                        command,
                        result.isSuccess,
                        result.getOrElse(::friendly),
                    )
                }
            }
        }
    }

    suspend fun reportTelemetry() {
        val enrollment = mutableState.value.enrollment ?: return
        val traffic = RuntimeObservability.traffic.value
        val logs = JSONArray()
        RuntimeObservability.logs.value.takeLast(200).forEach { logs.put(it.message.take(2_000)) }
        val domainStats = JSONArray()
        RuntimeObservability.domainRouteStats().forEach { stat ->
            val chain = JSONArray()
            stat.chain.forEach(chain::put)
            domainStats.put(
                JSONObject()
                    .put("domain", stat.domain)
                    .put("outbound", stat.outbound)
                    .put("outbound_type", stat.outboundType)
                    .put("rule", stat.rule)
                    .put("chain", chain)
                    .put("connection_count", stat.connectionCount)
                    .put("uplink_total", stat.uplinkTotal)
                    .put("downlink_total", stat.downlinkTotal)
                    .put("first_seen", stat.firstSeen)
                    .put("last_seen", stat.lastSeen),
            )
        }
        val body = JSONObject()
            .put("up", traffic.uplink)
            .put("down", traffic.downlink)
            .put("up_total", traffic.uplinkTotal)
            .put("down_total", traffic.downlinkTotal)
            .put("conn_count", traffic.connectionsIn + traffic.connectionsOut)
            .put("connections", JSONArray())
            .put("domain_stats", domainStats)
            .put("logs", logs)
        RuntimeObservability.persistDomainRouteStats()
        withContext(Dispatchers.IO) { client.reportTelemetry(enrollment, body) }
    }

    suspend fun uploadDiagnostics(appVersion: String, coreVersion: String): String {
        val enrollment = requireNotNull(mutableState.value.enrollment) { "设备尚未注册" }
        ClientDiagnostics.info("diagnostics", "manual diagnostic upload requested")
        val vpn = VpnRuntimeState.state.value
        val config = mutableState.value.config
        val logs = JSONArray()
        ClientDiagnostics.snapshotLines().forEach { line -> logs.put(line.take(4_000)) }
        val body = JSONObject()
            .put("reason", "manual")
            .put("app_version", appVersion)
            .put("core_version", coreVersion)
            .put(
                "device",
                JSONObject()
                    .put("manufacturer", Build.MANUFACTURER)
                    .put("model", Build.MODEL)
                    .put("sdk", Build.VERSION.SDK_INT)
                    .put("release", Build.VERSION.RELEASE),
            )
            .put(
                "vpn",
                JSONObject()
                    .put("phase", vpn.phase.name)
                    .put("detail", vpn.detail)
                    .put("started_at_ms", vpn.startedAtMillis ?: JSONObject.NULL)
                    .put("error", vpn.error ?: JSONObject.NULL),
            )
            .put("network", client.networkSnapshot())
            .put(
                "config",
                JSONObject()
                    .put("profile_id", config?.profileId ?: JSONObject.NULL)
                    .put("profile_name", config?.profileName ?: JSONObject.NULL)
                    .put("etag", config?.etag?.take(80) ?: JSONObject.NULL)
                    .put("rule_source", config?.ruleSource ?: JSONObject.NULL),
            )
            .put("runtime_log_count", RuntimeObservability.logs.value.size)
            .put("connection_count", RuntimeObservability.connections.value.size)
            .put("logs", logs)
        return try {
            val reportId = withContext(Dispatchers.IO) { client.uploadDiagnostics(enrollment, body) }
            ClientDiagnostics.info("diagnostics", "diagnostic upload completed report=$reportId")
            reportId
        } catch (error: Throwable) {
            ClientDiagnostics.error("diagnostics", "diagnostic upload failed", error)
            throw error
        }
    }

    suspend fun selectOutbound(groupTag: String, outboundTag: String, comparison: SiteComparison? = null) = syncMutex.withLock {
        val snapshot = mutableRouting.value
        if (comparison != null) {
            val runtimeGroup = RuntimeObservability.groups.value.find { it.tag == groupTag }
            check(comparison.group == groupTag && comparison.matches(snapshot) &&
                comparison.results.any { it.tag == outboundTag && it.healthy } &&
                outboundTag in snapshot.siteCandidates(groupTag, runtimeGroup)) { "测试结果已失效，请重新测试" }
        }
        val policy = snapshot.policy
        val id = snapshot.groupTags.entries.firstOrNull { it.value == groupTag }?.key
        if (policy != null && (id != null || groupTag == snapshot.defaultTag)) {
            require(snapshot.availableNodes.any { it.tag == outboundTag }) { "节点已失效，请重新选择" }
            val available = snapshot.availableNodes.filter { it.type != "automatic" && it.tag != "direct" }.map { it.tag }
            fun candidates(previous: List<String>, fixed: String) = previous.filter { it in available }.ifEmpty {
                if (fixed in available) listOf(fixed) else available.take(1)
            }
            val updated = if (id == null) {
                if (outboundTag == LocalRouting.AUTOMATIC) policy.withDefaultCandidates(candidates(policy.defaultAutomaticCandidates, policy.defaultOutbound))
                else policy.copy(defaultOutbound = outboundTag)
            } else policy.copy(
                groups = policy.groups.map { if (it.id == id) it.copy(outbound = outboundTag,
                    automaticCandidates = if (outboundTag == LocalRouting.AUTOMATIC) candidates(it.automaticCandidates, it.outbound) else it.automaticCandidates) else it },
            )
            updateLocalRoutingLocked(updated.copy(presetRevision = maxOf(1, updated.presetRevision),
                health = if (outboundTag == LocalRouting.AUTOMATIC) updated.health.copy(enabled = true) else updated.health))
        } else if (managedConfigurationIsServerOwned()) {
            val base = requireNotNull(configStore.active()) { "请先同步配置" }
            val enrollment = requireNotNull(mutableState.value.enrollment)
            require(groupTag in managedSelectorDefaults(effectiveConfig(base).content)) { "代理组已失效，请重新同步" }
            val previous = JSONObject(managedSelections.toString())
            val choices = JSONObject(previous.toString()).put(groupTag, outboundTag)
            val rendered = effectiveConfig(base, localPolicy, choices)
            withContext(Dispatchers.IO) { requireNotNull(RuntimeBridge.validator) { "sing-box 核心尚未初始化" }.validate(rendered.content) }
            val oldSelection = RuntimeObservability.groups.value.firstOrNull { it.tag == groupTag }?.selected ?:
                managedSelectorDefaults(effectiveConfig(base).content)[groupTag]
            val runtime = RuntimeBridge.control
            try {
                runtime?.selectOutbound(groupTag, outboundTag)
                withContext(Dispatchers.IO) {
                    managedSync?.queueSettings(enrollment, JSONObject().put("android_selectors", choices))
                    platformStorage?.saveSelectors(choices)
                }
            } catch (error: Throwable) {
                withContext(NonCancellable + Dispatchers.IO) {
                    runCatching { managedSync?.queueSettings(enrollment, JSONObject().put("android_selectors", if (previous.length() == 0) JSONObject.NULL else previous)) }
                    runCatching { platformStorage?.saveSelectors(previous) }
                }
                oldSelection?.let { runCatching { runtime?.selectOutbound(groupTag, it) } }
                throw error
            }
            managedSelections = choices
            mutableState.value = mutableState.value.copy(config = rendered, lastError = null)
            RuntimeObservability.markSelection(groupTag, outboundTag)
            VpnRuntimeState.configurationChanged(rendered)
        } else {
            requireNotNull(RuntimeBridge.control) { "VPN 未运行" }.selectOutbound(groupTag, outboundTag)
            RuntimeObservability.markSelection(groupTag, outboundTag)
        }
    }

    suspend fun resolveConfigurationConflict(keepLocal: Boolean) {
        syncMutex.withLock {
            managedSync?.resolve(requireNotNull(mutableState.value.enrollment), keepLocal)
        }
        syncConfiguration(force = true)
    }

    suspend fun updateLocalRouting(policy: LocalRoutingPolicy) = syncMutex.withLock {
        updateLocalRoutingLocked(policy.copy(presetRevision = maxOf(1, policy.presetRevision)))
    }

    private suspend fun updateLocalRoutingLocked(policy: LocalRoutingPolicy) {
        LocalRouting.validate(policy)
        val base = requireNotNull(configStore.active()) { "请先同步配置或导入订阅" }
        val previous = effectiveConfig(base)
        val rendered = effectiveConfig(base, policy)
        val control = RuntimeBridge.control
        withContext(Dispatchers.IO) {
            requireNotNull(RuntimeBridge.validator) { "sing-box 核心尚未初始化" }.validate(rendered.content)
        }
        val previousSnapshot = mutableRouting.value
        val selectionOnly = previousSnapshot.policy?.let { old ->
            old.groups.map { it.copy(outbound = "", probeUrl = null) } == policy.groups.map { it.copy(outbound = "", probeUrl = null) }
        } == true && LocalRouting.sameDnsConfiguration(previous.content, rendered.content) &&
            LocalRouting.sameSelectorCandidates(previous.content, rendered.content)
        val nextSnapshot = LocalRouting.render(base.content, policy, mutableState.value.enrollment?.server.orEmpty(), mode == ClientMode.MANAGED).snapshot
        val changedSelections = nextSnapshot.selections.filter { (tag, selection) ->
            previousSnapshot.selections[tag] != selection
        }
        try {
            if (control != null) {
                if (selectionOnly) changedSelections.forEach { (tag, selection) -> control.selectOutbound(tag, selection) }
                else control.applyConfiguration(rendered)
            }
            withContext(Dispatchers.IO) {
                routingStore.save(policy)
                if (mode == ClientMode.MANAGED) mutableState.value.enrollment?.let { managedSync?.queue(it, policy, base.content) }
            }
        } catch (error: Throwable) {
            withContext(NonCancellable + Dispatchers.IO) {
                runCatching { localPolicy?.let { routingStore.save(it) } ?: routingStore.clear() }
            }
            if (control != null) {
                if (selectionOnly) changedSelections.keys.forEach { tag ->
                    previousSnapshot.selections[tag]?.let { selection -> runCatching { control.selectOutbound(tag, selection) } }
                } else runCatching { control.applyConfiguration(previous) }
            }
            throw error
        }
        policyPersisted = true
        localPolicy = policy
        publishRouting(base, policy)
        mutableState.value = mutableState.value.copy(config = rendered, lastError = null)
        if (selectionOnly) changedSelections.forEach { (tag, selection) -> RuntimeObservability.markSelection(tag, selection) }
        RuntimeObservability.resetDomainRouteStats()
        VpnRuntimeState.configurationChanged(rendered)
    }


    fun invalidateHealth() { lastHealthGeneration = -1L }

    suspend fun runHealthCycle(force: Boolean = false): Boolean = healthMutex.withLock {
        val runtime = RuntimeBridge.control ?: return@withLock false
        if (VpnRuntimeState.state.value.phase != VpnPhase.CONNECTED) return@withLock false
        val snapshot = mutableRouting.value
        val policy = snapshot.policy ?: return@withLock false
        val now = System.currentTimeMillis()
        val generation = runtime.configurationGeneration
        val network = runtime.healthNetwork ?: return@withLock false
        val previousCheck = mutableHealth.value.checkedAtMillis
        if (!force && (!policy.health.enabled || (policy == lastHealthPolicy && generation == lastHealthGeneration && network == lastHealthNetwork &&
                now >= previousCheck && now - previousCheck < policy.health.intervalSeconds * 1000L))) return@withLock false
        val configContent = mutableState.value.config?.content ?: return@withLock false
        fun stillCurrent() = runtime.healthNetwork == network && mutableState.value.config?.content == configContent && mutableRouting.value == snapshot &&
            RuntimeBridge.control === runtime && runtime.configurationGeneration == generation && VpnRuntimeState.state.value.phase == VpnPhase.CONNECTED
        val active = snapshot.selections.filter { (group, node) -> group !in snapshot.blockedGroups && node != "direct" }
        val targets = active.mapValues { (group, node) -> snapshot.automaticGroups[group] ?: listOf(node) }
        val observed = RuntimeObservability.groups.value.associate { it.tag to it.selected }
        val current = active.mapValues { (group, node) ->
            if (group in snapshot.automaticGroups) observed[group]?.takeIf { it in targets.getValue(group) }
                ?: mutableHealth.value.selected[group]?.takeIf { it in targets.getValue(group) } ?: node
            else node
        }
        mutableHealth.value = mutableHealth.value.copy(checking = true)
        try {
            val measured = runtime.measureGroups(snapshot, targets, current).toMutableMap()
            val selected = linkedMapOf<String, String>()
            val changed = linkedMapOf<String, AutoSwitch>()
            val events = mutableListOf<AutoSwitch>()
            val warnings = mutableListOf<String>()
            suspend fun switch(group: String, node: String) {
                runtime.selectOutbound(group, node)
                RuntimeObservability.markSelection(group, node)
                selected[group] = node
            }
            syncMutex.withLock {
                for ((group, results) in measured) {
                    if (!stillCurrent()) break
                    val name = groupName(snapshot, group)
                    val candidates = snapshot.automaticGroups[group]
                    if (candidates == null) {
                        if (results.none { it.healthy }) warnings += "$name：固定节点探测失败，保持原出口"
                        continue
                    }
                    val previous = current.getValue(group)
                    val preference = if (group == snapshot.defaultTag) policy.networkPreferences.preferred(network.transport) else null
                    val chosen = HealthSelection.choose(previous, candidates, results, policy.health, preference)
                    if (preference != null && chosen != null && preference != chosen)
                        warnings += "当前网络的首选节点不可用，已采用默认候选池策略"
                    if (chosen == null) {
                        selected[group] = previous
                        warnings += "$name：全部候选节点探测失败，保留当前出口，不回退直连"
                        continue
                    }
                    val attempt = if (previous == chosen) null else AutoSwitch(
                        System.currentTimeMillis(), name, network.transport, previous, chosen,
                        when {
                            chosen == preference -> SwitchReason.NETWORK_PREFERENCE
                            results.none { it.tag == previous && it.healthy } -> SwitchReason.UNREACHABLE
                            else -> SwitchReason.FASTER
                        },
                        SwitchOutcome.SWITCH_FAILED,
                    )
                    // A restarted core can reset its selector before the first observation arrives.
                    try {
                        switch(group, chosen)
                        if (attempt != null) changed[group] = attempt
                    } catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) {
                        if (attempt != null) events += attempt
                        warnings += "$name：切换失败，保留当前出口"
                    }
                }
            }
            if (!stillCurrent()) return@withLock false
            // Test through the selector after switching. Never wait for network I/O under syncMutex.
            val verified = runtime.measureGroups(snapshot, changed.keys.associateWith { listOf(it) })
            syncMutex.withLock applyHealth@ {
                if (!stillCurrent()) return@applyHealth false
                for ((group, attempt) in changed) {
                    if (!stillCurrent()) return@applyHealth false
                    val chosen = selected.getValue(group)
                    val check = verified.getValue(group).single().copy(tag = chosen)
                    measured[group] = measured.getValue(group).map { if (it.tag == chosen) check else it }
                    if (check.healthy) {
                        events += attempt.copy(outcome = SwitchOutcome.VERIFIED)
                        continue
                    }
                    val name = groupName(snapshot, group)
                    try {
                        // Only roll back to a member of this group's explicit candidate pool.
                        switch(group, attempt.from)
                        events += attempt.copy(outcome = SwitchOutcome.RESTORED)
                        warnings += "$name：切换后复测失败，已恢复原出口"
                    } catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) {
                        events += attempt.copy(outcome = SwitchOutcome.RESTORE_FAILED)
                        warnings += "$name：切换后复测失败，恢复原出口失败"
                    }
                }
                RuntimeObservability.recordHealthResults(measured)
                mutableHealth.value = mutableHealth.value.withMeasurements(measured, network, generation, replace = true, events = events)
                    .copy(checkedAtMillis = System.currentTimeMillis(), selected = selected, warnings = warnings + snapshot.warnings,
                        transport = network.transport)
                lastHealthNetwork = network
                lastHealthPolicy = policy
                lastHealthGeneration = generation
                true
            }
        } finally {
            if (mutableHealth.value.checking) mutableHealth.value = mutableHealth.value.copy(checking = false)
        }
    }

    private fun groupName(snapshot: LocalRoutingSnapshot, tag: String): String =
        if (tag == snapshot.defaultTag) "默认代理" else snapshot.policy?.groups?.firstOrNull { snapshot.groupTags[it.id] == tag }?.name ?: "自动分组"

    suspend fun testGroup(groupTag: String): GroupTestResult = healthMutex.withLock {
        val before = RuntimeObservability.groups.value.find { it.tag == groupTag }
            ?: error("测速组尚未就绪")
        val runtime = requireNotNull(RuntimeBridge.control) { "VPN 未运行" }
        val generation = runtime.configurationGeneration
        val network = requireNotNull(runtime.healthNetwork) { "网络正在切换或尚未就绪，请稍后测速" }
        val routing = mutableRouting.value
        val targets = before.items.filter { it.type.lowercase() !in setOf("direct", "block", "dns", "selector", "urltest") }.map { it.tag }.distinct()
        require(targets.size <= 512) { "此组超过 512 个节点，请缩小自动候选池后测速" }
        val startedAt = System.currentTimeMillis()
        mutableHealth.value = mutableHealth.value.copy(checking = true)
        try {
            val measured = runtime.measureGroups(routing, mapOf(groupTag to targets))
            val results = measured.getValue(groupTag)
            check(RuntimeBridge.control === runtime && runtime.configurationGeneration == generation && routing == mutableRouting.value && network == runtime.healthNetwork) {
                "测速期间配置已变化，请重试"
            }
            RuntimeObservability.recordHealthResults(measured)
            mutableHealth.value = mutableHealth.value.withMeasurements(measured, network, generation)
            if (routing.probeUrl(groupTag) == routing.probeUrl(routing.defaultTag)) mutableState.value.enrollment?.let { enrollment ->
                withContext(Dispatchers.IO) { runCatching { client.reportLatencies(enrollment, results.associate { it.tag to it.latencyMillis }) } }
            }
            GroupTestResult(groupTag, results.count { it.healthy }, results.size, System.currentTimeMillis() - startedAt)
        } finally {
            if (mutableHealth.value.checking) mutableHealth.value = mutableHealth.value.copy(checking = false)
        }
    }

    suspend fun updateRuntimeOverlay(requireRunning: Boolean = false, update: () -> Unit, rollback: () -> Unit) = syncMutex.withLock {
        val runtime = RuntimeBridge.control
        val config = mutableState.value.config
        if (requireRunning) check(runtime != null && config != null && VpnRuntimeState.state.value.phase == VpnPhase.CONNECTED) { "VPN 未运行" }
        update()
        if (runtime != null && config != null) {
            try { runtime.applyConfiguration(config) }
            catch (failure: Throwable) {
                if (RuntimeBridge.control === runtime && VpnRuntimeState.state.value.phase == VpnPhase.CONNECTED) {
                    rollback()
                    runCatching { runtime.applyConfiguration(config) }
                }
                throw failure
            }
        }
    }

    suspend fun saveCaptureConfiguration(config: CaptureConfig) = syncMutex.withLock {
        CaptureSession.requireEnabled()
        val next = config.validated()
        require(mode == ClientMode.MANAGED || !next.autoUpload) { "独立模式只保留本机文件，不支持上传中心" }
        withContext(Dispatchers.IO) { PacketCapture.validateFilter(next.bpf) }
        val previous = PacketCapture.config()
        withContext(Dispatchers.IO) { PacketCapture.save(next) }
        try {
            RuntimeBridge.control?.restart()
            if (mode == ClientMode.MANAGED) mutableState.value.enrollment?.let { enrollment ->
                withContext(Dispatchers.IO) {
                    val shape = captureTemplate(CaptureConfig())
                    val delta = ConfigMergePatch.diff(shape, captureTemplate(next))
                    val old = managedSync?.settings(enrollment)?.optJSONObject("android_capture") ?: JSONObject()
                    val retained = ConfigMergePatch.replaceKnown(old, shape, delta)
                    managedSync?.queueSettings(enrollment, JSONObject().put("android_capture", if (retained.length() == 0) JSONObject.NULL else retained))
                }
            }
        }
        catch (error: Throwable) {
            withContext(Dispatchers.IO) { PacketCapture.save(previous) }
            runCatching { RuntimeBridge.control?.restart() }
            throw error
        }
    }

    suspend fun uploadCaptures(manual: Boolean = true) {
        val snapshot = mutableState.value
        if (snapshot.mode != ClientMode.MANAGED) {
            check(!manual) { "独立模式不会上传采集内容" }
            return
        }
        val enrollment = snapshot.enrollment ?: return
        PacketCapture.upload(enrollment, client, manual)
    }

    suspend fun testRoute(url: String): RouteTestResult = routeTester.test(url)

    suspend fun clearRuntimeLogs() {
        RuntimeBridge.control?.clearLogs()
        RuntimeObservability.clearLogs()
        ClientDiagnostics.clear()
    }

    suspend fun forgetDevice() = syncMutex.withLock {
        check(mode == ClientMode.MANAGED) { "请在订阅页删除本机订阅" }
        check(RuntimeBridge.control == null && VpnRuntimeState.state.value.phase in setOf(VpnPhase.DISCONNECTED, VpnPhase.ERROR)) { "请先停止 VPN" }
        PacketCapture.endSession()
        HttpDebug.release()
        secureStore.clear()
        managedSync?.clear()
        managedSelections = JSONObject()
        platformStorage?.saveSelectors(managedSelections)
        configStore.clear()
        routingStore.clear()
        localPolicy = null
        policyPersisted = false
        mutableRouting.value = LocalRoutingSnapshot()
        AppTrafficStore.clear()
        RuntimeObservability.resetDomainRouteStats()
        mutableState.value = ControlPlaneSnapshot()
    }


    suspend fun switchMode(next: ClientMode) = syncMutex.withLock {
        if (next == mode) return@withLock
        check(RuntimeBridge.control == null && VpnRuntimeState.state.value.phase in setOf(VpnPhase.DISCONNECTED, VpnPhase.ERROR)) { "请先停止 VPN 再切换模式" }
        val enrollment = if (next == ClientMode.MANAGED) secureStore.load() else null
        val targetStore = if (next == ClientMode.STANDALONE) standaloneConfigStore else managedConfigStore
        val targetRouting = if (next == ClientMode.STANDALONE) standaloneRoutingStore else managedRoutingStore
        val base = targetStore.active()
        val persisted = targetRouting.load()
        val policy = persisted ?: base?.let { LocalRouting.defaults(it.content) }
        val rendered = base?.let { LocalRouting.render(it.content, requireNotNull(policy), enrollment?.server.orEmpty(), next == ClientMode.MANAGED) }
        withContext(Dispatchers.IO) { subscriptionStore.setMode(next) }
        PacketCapture.endSession()
        HttpDebug.release()
        mode = next
        localPolicy = policy
        policyPersisted = persisted != null
        mutableState.value = ControlPlaneSnapshot(mode = next, enrollment = enrollment, config = base?.copy(content = requireNotNull(rendered).content))
        mutableRouting.value = rendered?.snapshot ?: LocalRoutingSnapshot()
        // Prevent standalone connection metadata from being uploaded after returning to a center.
        mutableHealth.value = HealthSnapshot()
        lastHealthPolicy = null
        RuntimeObservability.resetRuntime()
        RuntimeObservability.clearLogs()
        ClientDiagnostics.clear(includeAdditionalLogs = true)
        RuntimeObservability.resetDomainRouteStats()
    }

    suspend fun saveSubscription(id: String?, name: String, source: String, remote: Boolean, intervalMinutes: Int, allowInsecure: Boolean): SubscriptionImport = syncMutex.withLock {
        require(name.isNotBlank() && name.length <= 80) { "订阅名称须为 1–80 个字符" }
        require(intervalMinutes == 0 || intervalMinutes in 15..10080) { "更新间隔须为 15–10080 分钟，0 表示关闭" }
        val previous = mutableSubscriptions.value
        require(id == null || previous.any { it.id == id }) { "订阅已被删除" }
        require(id != null || previous.size < 16) { "最多保存 16 个订阅" }
        val canonical = if (remote) SubscriptionParser.subscriptionUrl(source, allowInsecure) else source.trim()
        val download = withContext(Dispatchers.IO) {
            if (remote) safeDownload(canonical, allowInsecure) else SubscriptionFetcher.Download(canonical, SubscriptionQuota())
        }
        val imported = withContext(Dispatchers.Default) { SubscriptionParser.parse(download.content) }
        val now = System.currentTimeMillis()
        val record = LocalSubscription(id ?: java.util.UUID.randomUUID().toString(), name.trim(), canonical, remote,
            allowInsecure, if (remote) intervalMinutes else 0, imported.nodes.map { it.toString() }, download.quota,
            imported.issues, imported.format, now, now)
        val updated = if (id == null) previous + record else previous.map { if (it.id == id) record else it }
        applySubscriptions(updated)
        imported
    }

    suspend fun removeSubscription(id: String) = syncMutex.withLock {
        val next = mutableSubscriptions.value.filterNot { it.id == id }
        if (next.size == mutableSubscriptions.value.size) return@withLock
        if (next.isEmpty() && mode == ClientMode.STANDALONE) {
            check(VpnRuntimeState.state.value.phase in setOf(VpnPhase.DISCONNECTED, VpnPhase.ERROR)) { "请先断开 VPN 再删除最后一个订阅" }
        }
        applySubscriptions(next)
    }

    suspend fun refreshSubscriptions(force: Boolean = false, onlyId: String? = null): Boolean = syncMutex.withLock {
        val now = System.currentTimeMillis()
        val previous = mutableSubscriptions.value
        // Reparse a pasted source only on explicit request. Older caches keep nodes but no DNS metadata.
        val eligible = previous.filter {
            if (it.remote) (onlyId == null || it.id == onlyId) && (force || it.due(now))
            else force && onlyId == it.id
        }
        if (eligible.isEmpty()) return@withLock false
        if (mode == ClientMode.STANDALONE) mutableState.value = mutableState.value.copy(syncPhase = SyncPhase.SYNCING, lastError = null)
        var updated = previous
        for (record in eligible) {
            val result = runCatching {
                val download = if (record.remote) withContext(Dispatchers.IO) { safeDownload(record.source, record.allowInsecure) }
                    else SubscriptionFetcher.Download(record.source, record.quota)
                val parsed = withContext(Dispatchers.Default) { SubscriptionParser.parse(download.content) }
                record.copy(nodes = parsed.nodes.map { it.toString() }, quota = download.quota, issues = parsed.issues,
                    format = parsed.format, lastSuccess = now, lastAttempt = now, error = null)
            }.getOrElse {
                if (it is CancellationException) throw it
                record.copy(lastAttempt = now, error = friendly(it))
            }
            updated = updated.map { if (it.id == result.id) result else it }
        }
        try {
            applySubscriptions(updated)
        } catch (error: Throwable) {
            // Invalid downloaded configs never replace last-good nodes, metadata or runtime.
            val failed = previous.map { if (it in eligible) it.copy(lastAttempt = now, error = if (error is IllegalArgumentException) friendly(error) else "订阅配置校验或应用失败，已保留原节点") else it }
            withContext(Dispatchers.IO) { subscriptionStore.save(failed) }
            mutableSubscriptions.value = failed
            if (mode == ClientMode.STANDALONE) mutableState.value = mutableState.value.copy(syncPhase = SyncPhase.ERROR, lastError = "订阅更新失败，已保留可用配置")
            throw error
        }
        val failure = updated.firstOrNull { it.error != null }?.error
        if (mode == ClientMode.STANDALONE) mutableState.value = mutableState.value.copy(syncPhase = if (failure == null) SyncPhase.CURRENT else SyncPhase.ERROR, lastError = failure)
        updated != previous
    }

    private fun safeDownload(source: String, allowInsecure: Boolean): SubscriptionFetcher.Download = try {
        subscriptionFetcher.fetch(source, allowInsecure)
    } catch (error: IllegalArgumentException) { throw error }
      catch (error: CancellationException) { throw error }
      catch (_: Exception) { throw IllegalStateException("订阅下载失败，请检查网络和订阅地址；原配置保持可用") }

    private suspend fun applySubscriptions(next: List<LocalSubscription>) = withContext(NonCancellable) {
        val previous = mutableSubscriptions.value
        val oldBase = standaloneConfigStore.active()
        val oldPolicy = standaloneRoutingStore.load()
        val nextBase = next.takeIf { it.isNotEmpty() }?.let(SubscriptionParser::baseConfig)
        val policy = oldPolicy ?: nextBase?.let { LocalRouting.defaults(it.content) }
        if (oldPolicy != null && nextBase != null) {
            val tags = LocalRouting.availableNodes(nextBase.content).map { it.tag }.toSet() + "direct"
            val pinned = (listOf(oldPolicy.defaultOutbound) + oldPolicy.groups.map { it.outbound }).filter { it != LocalRouting.AUTOMATIC }
            require(pinned.all { it in tags }) { "订阅已移除正在使用的固定出口；已保留原节点，请先在代理页改选出口后再更新或删除订阅" }
        }
        val effective = nextBase?.let { it.copy(content = LocalRouting.render(it.content, requireNotNull(policy), includeGeoRules = false).content) }
        val oldEffective = if (mode == ClientMode.STANDALONE) mutableState.value.config else null
        val runtime = if (mode == ClientMode.STANDALONE) RuntimeBridge.control else null
        try {
            if (effective != null && oldBase?.etag != nextBase.etag) {
                withContext(Dispatchers.IO) { requireNotNull(RuntimeBridge.validator) { "sing-box 核心尚未初始化" }.validate(effective.content) }
                runtime?.applyConfiguration(effective)
            }
            withContext(Dispatchers.IO) {
                subscriptionStore.save(next)
                if (nextBase != null) {
                    standaloneConfigStore.saveCandidate(nextBase)
                    standaloneConfigStore.promoteCandidate()
                    standaloneRoutingStore.save(requireNotNull(policy))
                } else {
                    standaloneConfigStore.clear()
                    standaloneRoutingStore.clear()
                }
            }
        } catch (error: Throwable) {
            withContext(Dispatchers.IO) {
                runCatching { subscriptionStore.save(previous) }
                runCatching {
                    if (oldBase == null) standaloneConfigStore.clear()
                    else { standaloneConfigStore.saveCandidate(oldBase); standaloneConfigStore.promoteCandidate() }
                    if (oldPolicy == null) standaloneRoutingStore.clear() else standaloneRoutingStore.save(oldPolicy)
                }
            }
            if (runtime != null && oldEffective != null) runCatching { runtime.applyConfiguration(oldEffective) }
            throw error
        }
        mutableSubscriptions.value = next
        if (mode == ClientMode.STANDALONE) {
            localPolicy = policy
            policyPersisted = policy != null
            mutableRouting.value = if (nextBase != null) LocalRouting.render(nextBase.content, requireNotNull(policy), includeGeoRules = false).snapshot else LocalRoutingSnapshot()
            mutableState.value = mutableState.value.copy(config = effective, syncPhase = SyncPhase.CURRENT, lastError = null)
            if (effective != null) VpnRuntimeState.configurationChanged(effective)
            if (oldBase?.etag != nextBase?.etag) RuntimeObservability.resetDomainRouteStats()
        }
    }

    suspend fun exportPreferences(): String = syncMutex.withLock {
        PreferencesPayload.encode(PortablePreferences(mutableSubscriptions.value,
            standaloneRoutingStore.load(), managedRoutingStore.load()))
    }

    suspend fun exportCrossPlatformPreferences(includeRoutes: Boolean): String = syncMutex.withLock {
        withContext(Dispatchers.Default) {
            CrossPlatformPreferences.encode(mutableSubscriptions.value, standaloneRoutingStore.load(), includeRoutes)
        }
    }

    internal suspend fun previewPortableSync(payload: String): PreferencesPreview? = syncMutex.withLock {
        requirePreferencesStopped()
        portablePreview(CrossPlatformPreferences.decode(payload), incremental = true)
    }

    private suspend fun portablePreview(snapshot: PortablePreferences, incremental: Boolean): PreferencesPreview? {
        require(mode == ClientMode.STANDALONE) { "跨端偏好只导入独立模式，请先切换模式" }
        val current = PortablePreferences(mutableSubscriptions.value, standaloneRoutingStore.load(), managedRoutingStore.load())
        val imported = if (incremental) {
            CrossPlatformPreferences.additions(snapshot, current) ?: return null
        } else snapshot
        val combined = CrossPlatformPreferences.merge(imported, current)
        validatePreferences(combined)
        val routes = requireNotNull(imported.standaloneRouting)
        return PreferencesPreview(combined, preferencesBaseline(), buildString {
            append("仅向独立模式新增 ${imported.subscriptions.size} 个订阅，含 ${imported.subscriptions.sumOf { it.nodes.size }} 个节点。")
            imported.subscriptions.forEach { sub ->
                val refresh = if (sub.remote && sub.intervalMinutes > 0) "，每 ${sub.intervalMinutes} 分钟刷新" else ""
                append("\n${sub.name}（${if (sub.remote) "HTTPS" else "离线"}，${sub.nodes.size} 个节点$refresh）")
            }
            routes.groups.forEach { group ->
                val sub = combined.subscriptions.first { group.outbound.startsWith(it.nodeTagPrefix) }
                append("\n新增域名组 ${group.name}（${group.domains.size} 个域名）→ ${sub.name} / ${group.outbound.removePrefix(sub.nodeTagPrefix)}")
            }
            if (current.subscriptions.isEmpty() && current.standaloneRouting == null) {
                val sub = imported.subscriptions.first { routes.defaultOutbound.startsWith(it.nodeTagPrefix) }
                append("\n首次导入的默认出口：" + routes.defaultOutbound.removePrefix(sub.nodeTagPrefix))
            }
            append("\n保留本机已有规则、设备身份和受管设置。请只导入可信来源。")
        }, canAutoAdd = current.subscriptions.isNotEmpty() && current.standaloneRouting == combined.standaloneRouting)
    }

    suspend fun previewPreferences(payload: String): PreferencesPreview = syncMutex.withLock {
        requirePreferencesStopped()
        val imported = withContext(Dispatchers.Default) { PreferencesPayload.decode(payload) }
        if (imported.crossPlatform) return@withLock requireNotNull(portablePreview(imported, incremental = false))
        val merged = imported.copy(
            standaloneRouting = PreferencesPayload.retainDeviceRules(imported.standaloneRouting, standaloneRoutingStore.load()),
            managedRouting = PreferencesPayload.retainDeviceRules(imported.managedRouting, managedRoutingStore.load()),
        )
        validatePreferences(merged)
        PreferencesPreview(merged, preferencesBaseline(), buildString {
            append("将以 ${merged.subscriptions.size} 个订阅、${merged.subscriptions.sumOf { it.nodes.size }} 个缓存节点替换本机订阅。")
            append("\n独立模式 ${merged.standaloneRouting?.groups?.size ?: 0} 个分组；受管模式 ${merged.managedRouting?.groups?.size ?: 0} 个分组。")
            append("\n导入一般域名、出口及健康偏好，保留本机应用规则。当前模式与中心注册不变。")
            append("\n中心令牌、内网身份密钥、设备绑定、采集授权与 CA 不在文件中。")
        })
    }

    suspend fun importPreferences(preview: PreferencesPreview) = importPreferences(preview) {}

    internal suspend fun importPreferences(preview: PreferencesPreview, beforeCommit: () -> Unit) = syncMutex.withLock {
        withContext(NonCancellable) {
        requirePreferencesStopped()
        check(preview.baseline == preferencesBaseline()) { "预览后本机配置已变化，请重新预览；尚未覆盖任何内容" }
        validatePreferences(preview.preferences)
        val next = preview.preferences
        val oldSubscriptions = mutableSubscriptions.value
        val oldStandalone = standaloneRoutingStore.load()
        val oldManaged = managedRoutingStore.load()
        val oldBase = standaloneConfigStore.active()
        val nextBase = next.subscriptions.takeIf { it.isNotEmpty() }?.let(SubscriptionParser::baseConfig)
        val nextStandalone = next.standaloneRouting ?: nextBase?.let { LocalRouting.defaults(it.content).let { policy ->
            policy.copy(groups = policy.groups.map { it.copy(includeOfficialApp = false) })
        } }
        withContext(NonCancellable + Dispatchers.IO) {
            beforeCommit()
            try {
                subscriptionStore.save(next.subscriptions)
                if (nextStandalone == null) standaloneRoutingStore.clear() else standaloneRoutingStore.save(nextStandalone)
                if (!next.crossPlatform) {
                    if (next.managedRouting == null) managedRoutingStore.clear() else managedRoutingStore.save(next.managedRouting)
                }
                if (nextBase == null) standaloneConfigStore.clear()
                else { standaloneConfigStore.saveCandidate(nextBase); standaloneConfigStore.promoteCandidate() }
                val managedBase = managedConfigStore.active()
                val enrolled = secureStore.load()
                if (!next.crossPlatform && managedBase != null && enrolled != null) managedSync?.queue(enrolled,
                    next.managedRouting ?: LocalRouting.defaults(managedBase.content), managedBase.content)
            } catch (failure: Throwable) {
                runCatching { subscriptionStore.save(oldSubscriptions) }
                runCatching { if (oldStandalone == null) standaloneRoutingStore.clear() else standaloneRoutingStore.save(oldStandalone) }
                if (!next.crossPlatform) runCatching { if (oldManaged == null) managedRoutingStore.clear() else managedRoutingStore.save(oldManaged) }
                runCatching {
                    if (oldBase == null) standaloneConfigStore.clear()
                    else { standaloneConfigStore.saveCandidate(oldBase); standaloneConfigStore.promoteCandidate() }
                }
                throw failure
            }
        }
        mutableSubscriptions.value = next.subscriptions
        localPolicy = if (mode == ClientMode.STANDALONE) nextStandalone else next.managedRouting
        policyPersisted = localPolicy != null
        val base = configStore.active()
        if (base != null) {
            val policy = localPolicy ?: LocalRouting.defaults(base.content)
            localPolicy = policy
            publishRouting(base, policy)
            mutableState.value = mutableState.value.copy(config = effectiveConfig(base, policy), syncPhase = SyncPhase.CURRENT, lastError = null)
        } else {
            mutableRouting.value = LocalRoutingSnapshot(policy = localPolicy)
            mutableState.value = mutableState.value.copy(config = null, syncPhase = SyncPhase.IDLE, lastError = null)
        }
        mutableHealth.value = HealthSnapshot()
        lastHealthPolicy = null
        RuntimeObservability.resetDomainRouteStats()
        }
    }

    private fun requirePreferencesStopped() {
        check(RuntimeBridge.control == null && VpnRuntimeState.state.value.phase in setOf(VpnPhase.DISCONNECTED, VpnPhase.ERROR)) {
            "请先停止 VPN 再预览或导入偏好"
        }
    }

    private fun preferencesBaseline(): String = JSONObject().put("mode", mode.name)
        .put("subscriptions", JSONArray().also { rows -> mutableSubscriptions.value.forEach { rows.put(it.json()) } })
        .put("standalone", standaloneRoutingStore.load()?.let(LocalRouting::encode))
        .put("managed", managedRoutingStore.load()?.let(LocalRouting::encode)).toString()

    private suspend fun validatePreferences(value: PortablePreferences) {
        suspend fun validate(base: ManagedConfig, policy: LocalRoutingPolicy, managed: Boolean) {
            LocalRouting.validate(policy)
            val available = LocalRouting.availableNodes(base.content).map { it.tag }.toSet() + "direct"
            val fixed = (listOf(policy.defaultOutbound) + policy.groups.map { it.outbound }).filter { it != LocalRouting.AUTOMATIC }
            require(fixed.all { it in available }) { "偏好中的固定出口与目标设备节点冲突，请先调整分组或订阅" }
            val candidates = (if (policy.defaultOutbound == LocalRouting.AUTOMATIC) policy.defaultAutomaticCandidates else emptyList()) +
                policy.groups.filter { it.outbound == LocalRouting.AUTOMATIC }.flatMap { it.automaticCandidates }
            require(candidates.all { it in available && it != "direct" }) { "自动分组候选节点与目标设备冲突" }
            val config = LocalRouting.render(base.content, policy, if (managed) secureStore.load()?.server.orEmpty() else "", managed)
            withContext(Dispatchers.IO) { requireNotNull(RuntimeBridge.validator) { "sing-box 核心尚未初始化" }.validate(config.content) }
        }
        if (value.subscriptions.isNotEmpty()) {
            val base = SubscriptionParser.baseConfig(value.subscriptions)
            validate(base, value.standaloneRouting ?: LocalRouting.defaults(base.content), false)
        }
        if (!value.crossPlatform) value.managedRouting?.let { policy -> managedConfigStore.active()?.let { validate(it, policy, true) } }
    }

    fun activeConfig(): ManagedConfig? = mutableState.value.config

    fun managedConfigurationIsServerOwned(): Boolean = mode == ClientMode.MANAGED &&
        mutableState.value.enrollment?.let { managedSync?.settings(it) != null } == true

    private fun legacyPlatformSettings(): JSONObject = JSONObject().also { settings ->
        platformStorage?.let { platform ->
            val selections = platform.legacySelectors()
            if (selections.length() != 0) settings.put("android_selectors", selections)
            val capture = ConfigMergePatch.diff(captureTemplate(CaptureConfig()), platform.captureTemplate())
            if (capture.length() != 0) settings.put("android_capture", capture)
        }
    }

    private fun effectiveConfig(base: ManagedConfig, policy: LocalRoutingPolicy? = localPolicy,
                                selections: JSONObject = managedSelections): ManagedConfig {
        val content = LocalRouting.render(base.content, policy ?: LocalRouting.defaults(base.content),
            mutableState.value.enrollment?.server.orEmpty(), mode == ClientMode.MANAGED).content
        return base.copy(content = if (mode == ClientMode.MANAGED) applyManagedSelections(content, selections) else content)
    }

    private fun publishRouting(base: ManagedConfig, policy: LocalRoutingPolicy) {
        if (mutableRouting.value.policy != policy) mutableHealth.value = HealthSnapshot()
        mutableRouting.value = LocalRouting.render(base.content, policy, mutableState.value.enrollment?.server.orEmpty(), mode == ClientMode.MANAGED).snapshot
    }

    private fun friendly(error: Throwable): String =
        error.message?.takeIf { it.isNotBlank() } ?: error.javaClass.simpleName
}
