package io.sbeasy.android.core

import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class StandaloneRepositoryTest {
    private val enrollment = Enrollment("https://center.example", "host", "phone", "agent-secret", "profile", "managed")
    private val first = "trojan://secret@one.example:443#Stable"
    private val second = "trojan://newsecret@two.example:443#Stable"
    private val credentialStore = MemoryEnrollment(enrollment)
    private val managed = MemoryConfig()
    private val local = MemoryConfig()
    private val managedRouting = MemoryRouting()
    private val localRouting = MemoryRouting()
    private val records = MemorySubscriptions()
    private var download = first
    private var downloads = 0
    private var centerCalls = 0
    private val forbiddenCenter = object : AgentControlPlane {
        private fun unexpected(): Nothing { centerCalls++; error("Standalone mode must not contact the center") }
        override fun enroll(rawUri: String, device: JSONObject, allowInsecureLocalHttp: Boolean): Enrollment = unexpected()
        override fun fetchConfig(enrollment: Enrollment, etag: String?, force: Boolean): ConfigFetchResult = unexpected()
        override fun reportStatus(enrollment: Enrollment, body: JSONObject) = unexpected()
        override fun commands(enrollment: Enrollment): List<AgentCommand> = unexpected()
        override fun acknowledge(enrollment: Enrollment, command: AgentCommand, success: Boolean, result: String) = unexpected()
        override fun reportTelemetry(enrollment: Enrollment, body: JSONObject) = unexpected()
        override fun networkSnapshot(): JSONObject = unexpected()
        override fun uploadDiagnostics(enrollment: Enrollment, body: JSONObject): String = unexpected()
        override fun uploadCapture(enrollment: Enrollment, digest: String, data: ByteArray, wifiOnly: Boolean) = unexpected()
        override fun reportLatencies(enrollment: Enrollment, values: Map<String, Int?>) = unexpected()
    }
    private fun repository() = AgentRepository(credentialStore, managed, forbiddenCenter, "install", managedRouting, local, localRouting, records,
        SubscriptionSource { _, _ -> downloads++; SubscriptionFetcher.Download(download, SubscriptionQuota(total = 1000)) })

    @Before fun prepare() {
        VpnRuntimeState.disconnected()
        RuntimeObservability.resetRuntime()
        RuntimeObservability.clearLogs()
        RuntimeBridge.validator = object : ConfigValidator { override fun validate(content: String) { JSONObject(content) } }
    }
    @After fun cleanup() { RuntimeBridge.validator = null; RuntimeBridge.control = null; VpnRuntimeState.disconnected() }

    @Test fun managedHttpAuthorizationIsExplicitAndStoredOnlyWithEnrollment() = runBlocking {
        credentialStore.value = enrollment.copy(server = "http://192.168.20.1:51821")
        val repo = repository()
        assertFalse(repo.state.value.enrollment!!.allowInsecureLocalHttp)
        repo.allowManagedLocalHttp(true)
        assertTrue(credentialStore.value!!.allowInsecureLocalHttp)
        repo.allowManagedLocalHttp(false)
        assertFalse(credentialStore.value!!.allowInsecureLocalHttp)
        credentialStore.value = enrollment.copy(server = "http://public.example")
        repository().allowManagedLocalHttp(true)
        assertTrue(credentialStore.value!!.allowInsecureLocalHttp)
        credentialStore.value = enrollment.copy(server = "http://192.168.20.1:51821")
        val independent = repository(); independent.switchMode(ClientMode.STANDALONE)
        assertTrue(runCatching { independent.allowManagedLocalHttp(true) }.isFailure)
        assertEquals(0, centerCalls)
    }

    @Test fun freshStandaloneImportStartsFromLocalCacheAndNeverUsesEnrollment() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first, false, 0, false)
        assertNotNull(repo.activeConfig())
        assertNull(repo.state.value.enrollment)
        assertEquals(enrollment, credentialStore.value)
        val restarted = repository()
        assertEquals(repo.activeConfig()?.etag, restarted.activeConfig()?.etag)
        restarted.runControlCycle("1", "1")
        restarted.reportTelemetry()
        restarted.uploadCaptures(manual = false)
        assertTrue(runCatching { restarted.uploadCaptures() }.isFailure)
        assertEquals(0, downloads)
        assertEquals(0, centerCalls)
        assertEquals("local-subscriptions", restarted.activeConfig()?.ruleSource)
        assertNull(managed.active())
    }

    @Test fun modeSwitchPreservesBothPoliciesAndRejectsSwitchWhileRunning() = runBlocking {
        val managedBase = SubscriptionParser.baseConfig(listOf(LocalSubscription("center", "center", first, false, nodes = SubscriptionParser.parse(first).nodes.map { it.toString() })))
        managed.value = managedBase.copy(ruleSource = "profile")
        val policy = LocalRouting.defaults(managedBase.content).copy(defaultOutbound = "direct")
        managedRouting.value = policy
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "local", first, false, 0, false)
        val localPolicy = repo.routing.value.policy
        RuntimeObservability.appendLogs(listOf(RuntimeLog(1, "standalone-secret-metadata")))
        VpnRuntimeState.connected(repo.activeConfig())
        assertTrue(runCatching { repo.switchMode(ClientMode.MANAGED) }.isFailure)
        VpnRuntimeState.failed("Recovery still owns the VPN service")
        RuntimeBridge.control = HealthRuntime()
        assertTrue(runCatching { repo.switchMode(ClientMode.MANAGED) }.isFailure)
        RuntimeBridge.control = null
        VpnRuntimeState.disconnected()
        repo.switchMode(ClientMode.MANAGED)
        assertEquals(enrollment, repo.state.value.enrollment)
        assertTrue(RuntimeObservability.logs.value.isEmpty())
        assertEquals(policy, repo.routing.value.policy)
        repo.switchMode(ClientMode.STANDALONE)
        assertEquals(localPolicy, repo.routing.value.policy)
        assertNull(repo.state.value.enrollment)
    }

    private val nodeDnsSource = """
        dns:
          nameserver-policy:
            "+.nodes.example.test": tcp://resolver.example.test:8053
        proxies:
          - { name: Stable, type: socks5, server: a.nodes.example.test, port: 1080 }
    """.trimIndent()

    @Test fun dnsOnlyRefreshPersistsAcrossRestartAndRejectsUnsafeReplacement() = runBlocking {
        download = nodeDnsSource
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Remote", "https://example.test/sub", true, 15, false)
        val old = repo.activeConfig()!!
        val selected = repo.routing.value.policy!!.defaultOutbound
        download = nodeDnsSource.replace("resolver.example.test", "new.example.test")
        repo.refreshSubscriptions(force = true)
        val updated = repo.activeConfig()!!
        assertNotEquals(old.etag, updated.etag)
        assertTrue(updated.content.contains("new.example.test"))
        assertFalse(updated.content.contains("resolver.example.test"))
        assertEquals(updated.content, repository().activeConfig()!!.content)
        assertEquals(selected, repo.routing.value.policy!!.defaultOutbound)
        download = nodeDnsSource.replace("resolver.example.test", "127.0.0.1")
        repo.refreshSubscriptions(force = true)
        assertEquals(updated.content, repo.activeConfig()!!.content)
        assertTrue(records.value.single().error.orEmpty().contains("DNS"))
        assertFalse(records.value.single().error.orEmpty().contains("127.0.0.1"))
    }

    @Test fun offlineLegacyCacheCanReparseOriginalWithoutNetworkOrChangingSelection() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Pasted", nodeDnsSource.substringAfter("8053").trim(), false, 0, false)
        records.value = listOf(records.value.single().copy(source = nodeDnsSource))
        val restored = repository()
        val before = restored.activeConfig()!!
        assertFalse(before.content.contains("resolver.example.test"))
        assertFalse(restored.refreshSubscriptions(force = true))
        assertTrue(restored.refreshSubscriptions(force = true, onlyId = records.value.single().id))
        assertTrue(restored.activeConfig()!!.content.contains("resolver.example.test"))
        assertEquals(repo.routing.value.policy, restored.routing.value.policy)
        assertEquals(0, downloads)
        assertEquals(0, centerCalls)
    }

    @Test fun invalidCachedDnsShowsActionableErrorInsteadOfPreventingStartup() {
        val source = """{"outbounds":[{"tag":"Node","type":"socks","server":"node.example.test","server_port":1080,"domain_resolver":"missing"}]}"""
        managed.value = ManagedConfig(source, "old", "profile", "managed", "Managed", 1)
        val repo = repository()
        assertNull(repo.activeConfig())
        assertEquals(SyncPhase.ERROR, repo.state.value.syncPhase)
        assertTrue(repo.state.value.lastError.orEmpty().contains("DNS"))
        assertEquals(source, managed.value!!.content)
    }

    @Test fun invalidRefreshRetainsNodesConfigAndReportsFailure() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Remote", "https://example/sub", true, 15, false)
        val before = repo.activeConfig()
        val nodes = repo.subscriptions.value.single().nodes
        download = "ssr://unsupported"
        repo.refreshSubscriptions(force = true)
        assertEquals(before?.etag, repo.activeConfig()?.etag)
        assertEquals(nodes, repo.subscriptions.value.single().nodes)
        assertNotNull(repo.subscriptions.value.single().error)
        assertEquals(SyncPhase.ERROR, repo.state.value.syncPhase)
    }

    @Test fun missingFixedExitRejectsRefreshInsteadOfSelectingAnotherNode() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Remote", "https://example/sub", true, 15, false)
        val before = repo.activeConfig()
        download = "trojan://secret@other.example:443#Different"
        assertTrue(runCatching { repo.refreshSubscriptions(force = true) }.isFailure)
        assertEquals(before?.etag, repo.activeConfig()?.etag)
        assertTrue(repo.subscriptions.value.single().error.orEmpty().contains("固定出口"))
    }

    @Test fun diskFailureRollsBackRunningCoreAndSubscriptionStore() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Remote", "https://example/sub", true, 15, false)
        val before = repo.activeConfig()!!
        val beforeNodes = records.value.single().nodes
        val applied = mutableListOf<ManagedConfig>()
        RuntimeBridge.control = object : RuntimeControl {
            override suspend fun applyConfiguration(config: ManagedConfig) { applied += config }
            override suspend fun restart() = Unit
            override suspend fun selectOutbound(groupTag: String, outboundTag: String) = Unit
            override suspend fun urlTest(groupTag: String) = Unit
            override suspend fun clearLogs() = Unit
        }
        local.failNextPromotion = true
        download = second
        assertTrue(runCatching { repo.refreshSubscriptions(force = true) }.isFailure)
        assertEquals(before.etag, repo.activeConfig()?.etag)
        assertEquals(beforeNodes, records.value.single().nodes)
        assertEquals(before.content, applied.last().content)
        assertEquals(2, applied.size)
    }

    @Test fun validRefreshKeepsGroupsAndAutomaticCadence() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Remote", "https://example/sub", true, 360, false)
        val oldPolicy = repo.routing.value.policy!!
        repo.updateLocalRouting(oldPolicy.copy(groups = oldPolicy.groups + LocalRoutingGroup("custom", "Custom", listOf("custom.example"), oldPolicy.defaultOutbound, false)))
        repo.refreshSubscriptions()
        assertEquals(1, downloads)
        download = second
        repo.refreshSubscriptions(force = true)
        assertEquals(2, downloads)
        assertEquals("custom", repo.routing.value.policy!!.groups.last().id)
        assertTrue(repo.activeConfig()!!.content.contains("two.example"))
    }

    @Test fun removingLastSubscriptionRequiresStoppedVpnAndClearsStaleConfig() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first, false, 0, false)
        val id = repo.subscriptions.value.single().id
        VpnRuntimeState.connected(repo.activeConfig())
        assertTrue(runCatching { repo.removeSubscription(id) }.isFailure)
        VpnRuntimeState.disconnected()
        repo.removeSubscription(id)
        assertNull(repo.activeConfig())
        assertNull(local.active())
        assertTrue(records.value.isEmpty())
        assertNull(localRouting.value)
    }


    @Test fun healthCycleSwitchesOnlyExplicitAutomaticGroupsAndHonorsCadence() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first + "\n" + second.replace("#Stable", "#Other"), false, 0, false)
        val initial = repo.routing.value
        val nodes = initial.availableNodes.filter { it.type !in setOf("direct", "automatic") }.map { it.tag }
        repo.updateLocalRouting(initial.policy!!.copy(defaultAutomaticCandidates = nodes))
        repo.selectOutbound(initial.defaultTag, LocalRouting.AUTOMATIC)
        val snapshot = repo.routing.value
        val fixedChoices = snapshot.policy!!.groups.map { it.outbound }
        val runtime = HealthRuntime().apply { results = mapOf(nodes[0] to null, nodes[1] to 70) }
        RuntimeBridge.control = runtime
        VpnRuntimeState.connected(repo.activeConfig())
        assertTrue(repo.runHealthCycle())
        assertEquals(listOf(snapshot.defaultTag to nodes[1]), runtime.selections)
        assertEquals(fixedChoices, repo.routing.value.policy!!.groups.map { it.outbound })
        assertTrue(repo.health.value.warnings.any { it.contains("固定节点") })
        assertEquals(SwitchOutcome.VERIFIED, repo.health.value.switches.single().outcome)
        assertEquals(SwitchReason.UNREACHABLE, repo.health.value.switches.single().reason)
        assertFalse(repo.runHealthCycle())
        // Initial A/B, one retry for failed A (shared with the fixed groups), and a selector-level verification.
        assertEquals(4, runtime.probes.size)
        assertEquals(snapshot.defaultTag, runtime.probes.last().first)
        repo.invalidateHealth()
        assertTrue(repo.runHealthCycle())
        assertEquals(2, runtime.selections.size)
        runtime.results = emptyMap()
        assertTrue(repo.runHealthCycle(force = true))
        assertEquals(2, runtime.selections.size)
        assertTrue(repo.health.value.warnings.any { it.contains("全部候选") })
        assertEquals(0, centerCalls)
    }

    @Test fun differentTargetsForSameNodesAreIsolatedAndManualRetestsStayInGroup() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first + "\n" + second.replace("#Stable", "#Other"), false, 0, false)
        val initial = repo.routing.value
        val nodes = initial.availableNodes.filter { it.type !in setOf("direct", "automatic") }.map { it.tag }
        val url = "https://target.example/probe"
        val policy = initial.policy!!.copy(defaultOutbound = nodes.first(), groups = listOf(
            LocalRoutingGroup("service", "Service", listOf("target.example"), LocalRouting.AUTOMATIC, automaticCandidates = nodes, probeUrl = url),
            LocalRoutingGroup("fixed", "Fixed", listOf("fixed.example"), nodes.first(), probeUrl = url),
        ))
        repo.updateLocalRouting(policy)
        val routing = repo.routing.value
        val service = routing.groupTags.getValue("service")
        val fixed = routing.groupTags.getValue("fixed")
        val runtime = HealthRuntime().apply {
            probe = { tag, target -> if (target == url && tag == nodes.first()) null else 56 }
        }
        RuntimeBridge.control = runtime
        VpnRuntimeState.connected(repo.activeConfig())
        RuntimeObservability.updateGroups(routing.selections.map { (group, node) ->
            ProxyGroupSnapshot(group, "selector", true, node, nodes.map { ProxyItemSnapshot(it, "trojan", 0, 0) })
        })
        assertTrue(repo.runHealthCycle())
        assertEquals(listOf(service to nodes.last()), runtime.selections)
        assertEquals(2, runtime.probes.count { it.first == nodes.first() && it.second == url })
        assertEquals(1, runtime.probes.count { it.first == nodes.first() && it.second == policy.health.probeUrl })
        assertEquals(1, runtime.probes.count { it.first == service && it.second == url })
        assertFalse(repo.health.value.byGroup.getValue(fixed).single().healthy)
        assertTrue(repo.health.value.byGroup.getValue(routing.defaultTag).single().healthy)
        val groups = RuntimeObservability.groups.value.associateBy { it.tag }
        assertEquals(56, groups.getValue(routing.defaultTag).items.first().urlTestDelay)
        assertEquals(0, groups.getValue(fixed).items.first().urlTestDelay)
        assertTrue(repo.health.value.warnings.any { it.contains("Fixed") })
        runtime.probes.clear()
        assertEquals(1, repo.testGroup(service).tested)
        assertTrue(runtime.probes.all { it.second == url })
        assertTrue(repo.health.value.byGroup.getValue(routing.defaultTag).single().healthy)
        assertEquals(policy.groups, repository().routing.value.policy!!.groups)
    }

    @Test fun independentSiteComparisonRanksOnlyAllowedCandidatesAndRejectsStaleChoices() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first + "\n" + second.replace("#Stable", "#Other"), false, 0, false)
        val initial = repo.routing.value
        val nodes = initial.availableNodes.filter { it.type == "trojan" }.map { it.tag }
        val policy = initial.policy!!.withDefaultCandidates(nodes)
        repo.updateLocalRouting(policy)
        val group = initial.defaultTag
        val appliedPolicy = repo.routing.value.policy
        val runtime = HealthRuntime()
        runtime.probe = { tag, _ -> if (tag == nodes.first()) 5 else 97 }
        runtime.siteStatus = { tag -> if (tag == nodes.first()) 403 else 204 }
        RuntimeBridge.control = runtime
        VpnRuntimeState.connected(repo.activeConfig())
        val liveGroup = ProxyGroupSnapshot(group, "selector", true, nodes.first(),
            (nodes + listOf("direct", "extra")).map { ProxyItemSnapshot(it, "trojan", 0, 0) })
        RuntimeObservability.updateGroups(listOf(liveGroup))
        val start = repo.health.value
        val target = "https://test.example/path"
        for (invalid in listOf("extra", "direct", LocalRouting.AUTOMATIC)) {
            assertTrue(runCatching { repo.compareSite(group, target, nodes + invalid) }.isFailure)
        }
        assertTrue(runtime.probes.isEmpty())
        val firstRun = repo.compareSite(group, "$target?token=secret#private", nodes)
        assertEquals(nodes.last(), firstRun.results.first().tag)
        assertEquals(403, firstRun.results.last().httpStatus)
        assertEquals(0, firstRun.results.last().quality!!.score)
        assertTrue(runtime.probes.all { it.second == target })
        val secondRun = repo.compareSite(group, target, nodes, firstRun)
        assertEquals(2, secondRun.results.first().quality!!.samples)
        val other = repo.compareSite(group, "https://other.example", nodes, secondRun)
        assertEquals(1, other.results.first().quality!!.samples)
        assertEquals(6, runtime.siteCalls)
        assertEquals(start, repo.health.value)
        assertEquals(listOf(liveGroup), RuntimeObservability.groups.value)
        assertEquals(appliedPolicy, repo.routing.value.policy)
        assertTrue(runCatching { repo.selectOutbound(group, nodes.first(), secondRun) }.isFailure)
        runtime.healthNetwork = HealthNetwork(AccessTransport.WIFI, 2)
        assertTrue(runCatching { repo.selectOutbound(group, nodes.last(), secondRun) }.isFailure)
        runtime.incrementGeneration = true
        assertTrue(runCatching { repo.compareSite(group, target, nodes) }.isFailure)
        assertTrue(runtime.selections.isEmpty())
        runtime.incrementGeneration = false
        val fresh = repo.compareSite(group, target, nodes, secondRun)
        assertEquals(1, fresh.results.first().quality!!.samples)
        repo.selectOutbound(group, nodes.last(), fresh)
        assertEquals(nodes.last(), repo.routing.value.policy!!.defaultOutbound)
        assertEquals(0, centerCalls)
    }

    @Test fun transientFailureIsRetriedAndFailedVerificationRestoresThePreviousCandidate() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first + "\n" + second.replace("#Stable", "#Other"), false, 0, false)
        val initial = repo.routing.value
        val nodes = initial.availableNodes.filter { it.type !in setOf("direct", "automatic") }.map { it.tag }
        repo.updateLocalRouting(initial.policy!!.copy(groups = emptyList(), defaultOutbound = LocalRouting.AUTOMATIC,
            defaultAutomaticCandidates = nodes))
        val group = repo.routing.value.defaultTag
        var firstTry = true
        val runtime = HealthRuntime().apply {
            probe = { tag, _ -> if (firstTry && tag == nodes.first()) { firstTry = false; null } else 91 }
        }
        RuntimeBridge.control = runtime
        VpnRuntimeState.connected(repo.activeConfig())
        assertTrue(repo.runHealthCycle())
        assertEquals(listOf(group to nodes.first()), runtime.selections)
        assertEquals(2, runtime.probes.count { it.first == nodes.first() })
        runtime.selections.clear()
        runtime.probe = { tag, _ -> if (tag == nodes.last()) 55 else null }
        assertTrue(repo.runHealthCycle(force = true))
        assertEquals(listOf(group to nodes.last(), group to nodes.first()), runtime.selections)
        assertTrue(repo.health.value.warnings.any { it.contains("已恢复原出口") })
        assertEquals(SwitchOutcome.RESTORED, repo.health.value.switches.single().outcome)
        assertEquals(nodes.last(), repo.health.value.switches.single().to)
        assertEquals(nodes.first(), repo.health.value.selected[group])
    }

    @Test fun transportChangesRetestAndChooseOnlyHealthyDefaultCandidatesWithoutMovingFixedGroups() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first + "\n" + second.replace("#Stable", "#Other"), false, 0, false)
        val initial = repo.routing.value
        val nodes = initial.availableNodes.filter { it.type !in setOf("direct", "automatic") }.map { it.tag }
        val preference = NetworkPreferences(nodes.last(), nodes.first())
        val policy = initial.policy!!.withDefaultCandidates(nodes).copy(networkPreferences = preference)
        repo.updateLocalRouting(policy)
        val runtime = HealthRuntime().apply {
            results = mapOf(nodes.first() to 50, nodes.last() to 70)
            healthNetwork = HealthNetwork(AccessTransport.WIFI, 1)
        }
        RuntimeBridge.control = runtime
        VpnRuntimeState.connected(repo.activeConfig())
        assertTrue(repo.runHealthCycle())
        assertEquals(listOf(initial.defaultTag to nodes.last()), runtime.selections)
        assertEquals(SwitchReason.NETWORK_PREFERENCE, repo.health.value.switches.single().reason)
        assertFalse(repo.runHealthCycle())
        runtime.healthNetwork = null
        assertFalse(repo.runHealthCycle(force = true))
        assertEquals(1, runtime.selections.size)
        runtime.healthNetwork = HealthNetwork(AccessTransport.CELLULAR, 2)
        assertTrue(repo.runHealthCycle())
        assertEquals(initial.defaultTag to nodes.first(), runtime.selections.last())
        assertEquals(AccessTransport.CELLULAR, repo.health.value.transport)
        runtime.healthNetwork = HealthNetwork(AccessTransport.WIFI, 3)
        runtime.results = mapOf(nodes.first() to 60)
        assertTrue(repo.runHealthCycle())
        assertEquals(initial.defaultTag to nodes.first(), runtime.selections.last())
        assertTrue(repo.health.value.warnings.any { it.contains("首选节点不可用") })
        runtime.results = mapOf(nodes.first() to 60, nodes.last() to 45)
        runtime.healthNetwork = HealthNetwork(AccessTransport.WIFI, 4)
        assertTrue(repo.runHealthCycle())
        assertEquals(initial.defaultTag to nodes.last(), runtime.selections.last())
        assertTrue(runtime.selections.all { it.first == initial.defaultTag && it.second in nodes })
        repo.selectOutbound(initial.defaultTag, nodes.first())
        runtime.selections.clear()
        assertTrue(repo.runHealthCycle(force = true))
        assertTrue(runtime.selections.isEmpty())
        assertEquals(0, centerCalls)
    }

    @Test fun handoverDuringProbeNeverPublishesOrSwitchesOnStaleResults() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first + "\n" + second.replace("#Stable", "#Other"), false, 0, false)
        val initial = repo.routing.value
        val nodes = initial.availableNodes.filter { it.type !in setOf("direct", "automatic") }.map { it.tag }
        repo.updateLocalRouting(initial.policy!!.withDefaultCandidates(nodes)
            .copy(networkPreferences = NetworkPreferences(wifi = nodes.last())))
        val runtime = HealthRuntime()
        runtime.healthNetwork = HealthNetwork(AccessTransport.WIFI, 1)
        runtime.probe = { _, _ -> runtime.healthNetwork = HealthNetwork(AccessTransport.CELLULAR, 2); 42 }
        RuntimeBridge.control = runtime
        VpnRuntimeState.connected(repo.activeConfig())
        assertFalse(repo.runHealthCycle())
        assertTrue(runtime.selections.isEmpty())
        assertTrue(repo.health.value.byGroup.isEmpty())
    }

    @Test fun healthCycleUsesConfiguredDeadlineAndDiscardsOldRuntimeResults() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first + "\n" + second.replace("#Stable", "#Other"), false, 0, false)
        repo.selectOutbound(repo.routing.value.defaultTag, LocalRouting.AUTOMATIC)
        repo.updateLocalRouting(repo.routing.value.policy!!.copy(health = HealthPolicy(probeUrl = "https://probe.example/check", timeoutMillis = 900, intervalSeconds = 60)))
        val runtime = HealthRuntime().apply { incrementGeneration = true }
        RuntimeBridge.control = runtime
        VpnRuntimeState.connected(repo.activeConfig())
        assertFalse(repo.runHealthCycle(force = true))
        assertTrue(runtime.probes.all { it.second == "https://probe.example/check" && it.third == 900 })
        assertTrue(runtime.selections.isEmpty())
        assertFalse(repo.health.value.checking)
        assertEquals(0L, repo.health.value.checkedAtMillis)
    }

    @Test fun healthSettingsPersistAndFixedPolicyCanDisablePeriodicChecks() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first, false, 0, false)
        val requested = HealthPolicy(enabled = false, intervalSeconds = 70, timeoutMillis = 800, toleranceMillis = 15)
        repo.updateLocalRouting(repo.routing.value.policy!!.copy(health = requested))
        assertEquals(requested, repository().routing.value.policy!!.health)
        val runtime = HealthRuntime()
        RuntimeBridge.control = runtime
        VpnRuntimeState.connected(repo.activeConfig())
        assertFalse(repo.runHealthCycle())
        assertTrue(runtime.probes.isEmpty())
        assertTrue(repo.runHealthCycle(force = true))
        assertTrue(runtime.selections.isEmpty())
    }

    @Test fun runtimeOverlayFailureRollsBackWithoutChangingSavedConfiguration() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "local", first, false, 0, false)
        val config = repo.activeConfig()
        val runtime = HealthRuntime().apply { failNextApply = true }
        RuntimeBridge.control = runtime
        VpnRuntimeState.connected(config)
        var attached = false
        assertTrue(runCatching { repo.updateRuntimeOverlay(true, { attached = true }, { attached = false }) }.isFailure)
        assertFalse(attached)
        assertEquals(2, runtime.applyCount)
        assertEquals(config, repo.activeConfig())
        RuntimeBridge.control = null
        assertTrue(runCatching { repo.updateRuntimeOverlay(true, { attached = true }, { attached = false }) }.isFailure)
        assertFalse(attached)
    }

    @Test fun preferencesRoundTripKeepsEnrollmentAndDeviceAppsWhileReplacingPortableRules() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first, false, 0, false)
        val policy = repo.routing.value.policy!!
        repo.updateLocalRouting(policy.copy(groups = policy.groups + LocalRoutingGroup("app-only", "Local app", emptyList(), policy.defaultOutbound, false, listOf("com.example.local"))))
        val exported = repo.exportPreferences()
        assertFalse(exported.contains("agent-secret")); assertFalse(exported.contains("com.example.local")); assertFalse(exported.contains("include_official_app"))
        val preview = repo.previewPreferences(exported)
        val before = repo.routing.value.policy
        repo.importPreferences(preview)
        assertEquals(before, repo.routing.value.policy)
        assertEquals(enrollment, credentialStore.value)
        assertEquals(ClientMode.STANDALONE, repo.state.value.mode)
        assertEquals(0, centerCalls)
    }

    @Test fun stalePreviewAndRunningVpnRejectWithoutOverwritingPreferences() = runBlocking {
        val repo = repository(); repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first, false, 0, false)
        val payload = repo.exportPreferences(); val preview = repo.previewPreferences(payload)
        repo.updateLocalRouting(repo.routing.value.policy!!.copy(defaultOutbound = "direct"))
        assertTrue(runCatching { repo.importPreferences(preview) }.exceptionOrNull()?.message.orEmpty().contains("已变化"))
        assertEquals("direct", repo.routing.value.policy!!.defaultOutbound)
        VpnRuntimeState.connected(repo.activeConfig())
        assertTrue(runCatching { repo.previewPreferences(payload) }.isFailure)
        assertTrue(runCatching { repo.importPreferences(preview) }.isFailure)
    }

    @Test fun failedPreferenceDiskCommitRollsBackAllStores() = runBlocking {
        val repo = repository(); repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first, false, 0, false)
        val oldRecords = records.value; val oldPolicy = localRouting.value; val oldConfig = local.value
        val payload = PreferencesPayload.decode(repo.exportPreferences())
        val replacement = payload.copy(subscriptions = payload.subscriptions.map { it.copy(name = "Imported") },
            standaloneRouting = payload.standaloneRouting!!.copy(defaultOutbound = "direct"))
        val preview = repo.previewPreferences(PreferencesPayload.encode(replacement))
        local.failNextPromotion = true
        assertTrue(runCatching { repo.importPreferences(preview) }.isFailure)
        assertEquals(oldRecords, records.value); assertEquals(oldPolicy, localRouting.value); assertEquals(oldConfig, local.value)
        assertEquals(oldRecords, repo.subscriptions.value); assertEquals(oldPolicy, repo.routing.value.policy)
    }

    @Test fun portableSyncPasswordHasCrossPlatformByteLimitsAndNoNul() {
        for (value in listOf("a".repeat(12), "a".repeat(1024), "中".repeat(4), "🙂".repeat(256))) {
            assertTrue(PortableSyncSession.validPassword(value))
        }
        val repo = repository()
        val client = PreferencesSyncClient("https://center.example")
        for (value in listOf("a".repeat(11), "a".repeat(1025), "中".repeat(3), "🙂".repeat(256) + "a",
            "abc\u0000defghijkl", "a".repeat(12) + "\uD800")) {
            assertFalse(PortableSyncSession.validPassword(value))
            val secret = value.toCharArray()
            assertThrows(IllegalArgumentException::class.java) {
                PortableSyncSession(client, repo, PortableSyncSession.Direction.RECEIVE, secret)
            }
            assertTrue(secret.all { it == '\u0000' })
        }
        client.close()
        // The platform-only backup retains the wider legacy limit.
        val legacy = "a".repeat(1025).toCharArray()
        val encrypted = PreferencesEnvelope.encrypt("{}", legacy)
        assertEquals("{}", PreferencesEnvelope.decrypt(encrypted, legacy))
    }

    @Test fun portableSenderSkipsUnchangedPlaintextAndStopsOnCasFailure() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "One", first, false, 0, false)
        PortableSyncCenter().use { center ->
            val secret = center.password
            val session = PortableSyncSession(center.client, repo, PortableSyncSession.Direction.SEND, secret)
            assertFalse(session.checkNow().needsConfirmation)
            assertEquals(1, center.revision)
            assertEquals(repo.exportCrossPlatformPreferences(false), PreferencesEnvelope.decrypt(center.envelope!!, center.password))
            assertFalse(center.envelope!!.contains("agent-secret"))
            session.checkNow()
            assertEquals(1, center.writes)
            repo.saveSubscription(null, "Two", second, false, 0, false)
            session.checkNow()
            assertEquals(2, center.revision)
            session.close()
            assertTrue(secret.all { it == '\u0000' })
            assertTrue(runCatching { session.checkNow() }.isFailure)
            val restarted = PortableSyncSession(center.client, repo, PortableSyncSession.Direction.SEND, center.password)
            assertFalse(restarted.checkNow().needsConfirmation)
            assertEquals(2, center.writes)
            repo.saveSubscription(null, "Three", first, false, 0, false)
            center.conflict = true
            assertTrue(runCatching { restarted.checkNow() }.isFailure)
            center.conflict = false
            assertTrue(runCatching { restarted.checkNow() }.isFailure)
            assertEquals(2, center.revision)
            assertEquals(3, center.writes)
        }
    }

    @Test fun portableSenderRequiresFreshReviewForReplacementAndDeletedVersions() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        repo.saveSubscription(null, "Local", first, false, 0, false)
        PortableSyncCenter().use { center ->
            center.publishFixture()
            fun sender() = PortableSyncSession(center.client, repo, PortableSyncSession.Direction.SEND, center.password)
            val firstSession = sender()
            assertTrue(firstSession.checkNow().needsConfirmation)
            center.publish(null)
            assertTrue(runCatching { firstSession.checkNow(confirm = true) }.isFailure)
            val secondSession = sender()
            assertTrue(secondSession.checkNow().needsConfirmation)
            repo.saveSubscription(null, "New", second, false, 0, false)
            assertTrue(runCatching { secondSession.checkNow(confirm = true) }.isFailure)
            assertEquals(0, center.writes)
            val thirdSession = sender()
            assertTrue(thirdSession.checkNow().needsConfirmation)
            thirdSession.checkNow(confirm = true)
            center.publish(null)
            assertTrue(runCatching { thirdSession.checkNow() }.isFailure)
            assertEquals(1, center.writes)
            assertNull(center.envelope)
        }
    }

    @Test fun portableReceiverPreviewsThenOnlyAutoAddsNewSubscriptions() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        PortableSyncCenter().use { center ->
            val session = PortableSyncSession(center.client, repo, PortableSyncSession.Direction.RECEIVE, center.password, autoAdd = true)
            assertFalse(session.checkNow().imported)
            center.publishFixture()
            assertTrue(session.checkNow().needsConfirmation)
            assertTrue(repo.subscriptions.value.isEmpty())
            assertTrue(session.checkNow(confirm = true).imported)
            val original = repo.subscriptions.value.single()
            val policy = repo.routing.value.policy!!
            val custom = policy.copy(defaultOutbound = "direct", presetRevision = 1, groups = policy.groups.map { it.copy(packages = listOf("app.keep")) })
            repo.updateLocalRouting(custom)
            center.publish(center.payload)
            assertFalse(session.checkNow().imported)
            assertTrue(runCatching { repo.previewPreferences(center.payload.toString()) }.isFailure)
            val next = center.payload
            val body = next.getJSONObject("preferences")
            val rows = body.getJSONArray("local_subscriptions")
            rows.put(JSONObject(rows.getJSONObject(0).toString()).put("id", "22222222-2222-2222-2222-222222222222")
                .put("name", "Additional").put("url", "https://sub.test/new"))
            center.publish(next)
            assertTrue(session.checkNow().imported)
            assertFalse(session.checkNow().imported)
            assertEquals(2, repo.subscriptions.value.size)
            assertEquals(original, repo.subscriptions.value.first())
            assertEquals(custom, repo.routing.value.policy)
            val groups = body.getJSONArray("groups")
            groups.put(JSONObject(groups.getJSONObject(0).toString()).put("id", "custom-new")
                .put("label", "Another").put("domains", org.json.JSONArray().put("example.net")))
            center.publish(next)
            assertTrue(session.checkNow().needsConfirmation)
            assertEquals(custom, repo.routing.value.policy)
            assertTrue(session.checkNow(confirm = true).imported)
            assertEquals(2, repo.routing.value.policy!!.groups.size)
            rows.getJSONObject(0).put("name", "Changed")
            center.publish(next)
            assertTrue(runCatching { session.checkNow() }.isFailure)
            assertEquals(original, repo.subscriptions.value.first())
            assertEquals(enrollment, credentialStore.value)
            assertEquals(0, center.writes)
            assertEquals(0, centerCalls)
        }
    }

    @Test fun portableReceiverDefaultsToReviewAndRespectsShutdownDuringValidation() = runBlocking {
        val repo = repository()
        PortableSyncCenter().use { center ->
            fun receiver() = PortableSyncSession(center.client, repo, PortableSyncSession.Direction.RECEIVE, center.password)
            center.publishFixture()
            assertTrue(runCatching { receiver().checkNow() }.isFailure)
            repo.switchMode(ClientMode.STANDALONE)
            val session = receiver()
            assertTrue(session.checkNow().needsConfirmation)
            assertTrue(session.checkNow(confirm = true).imported)
            val next = center.payload
            val rows = next.getJSONObject("preferences").getJSONArray("local_subscriptions")
            rows.put(JSONObject(rows.getJSONObject(0).toString()).put("id", "33333333-3333-3333-3333-333333333333")
                .put("name", "New").put("url", "https://sub.test/another"))
            center.publish(next)
            assertTrue(session.checkNow().needsConfirmation)
            RuntimeBridge.validator = object : ConfigValidator {
                override fun validate(content: String) { session.close() }
            }
            assertTrue(runCatching { session.checkNow(confirm = true) }.isFailure)
            assertEquals(1, repo.subscriptions.value.size)
            assertEquals(1, records.value.size)
            assertEquals(0, center.writes)
        }
    }

    @Test fun portableReceiverRejectsStaleReviewsWrongPasswordsAndOtherFormats() = runBlocking {
        val repo = repository()
        repo.switchMode(ClientMode.STANDALONE)
        PortableSyncCenter().use { center ->
            fun receiver() = PortableSyncSession(center.client, repo, PortableSyncSession.Direction.RECEIVE, center.password)
            center.publishFixture()
            val wrong = "wrong-password".toCharArray()
            val locked = PortableSyncSession(center.client, repo, PortableSyncSession.Direction.RECEIVE, wrong)
            assertTrue(runCatching { locked.checkNow() }.isFailure)
            assertTrue(wrong.all { it == '\u0000' })
            val receiver = receiver()
            center.offline = true
            assertTrue(receiver.checkNow().message.contains("再试"))
            center.offline = false
            assertTrue(receiver.checkNow().needsConfirmation)
            center.publish(null)
            assertTrue(runCatching { receiver.checkNow(confirm = true) }.isFailure)
            assertTrue(runCatching { receiver().checkNow() }.isFailure)
            center.publish(JSONObject(repo.exportPreferences()))
            assertTrue(runCatching { receiver().checkNow() }.isFailure)
            center.expired = true
            assertTrue(runCatching { receiver().checkNow() }.isFailure)
            assertFalse(center.client.authenticated)
            assertTrue(repo.subscriptions.value.isEmpty())
            assertEquals(0, center.writes)
        }
    }

    private class HealthRuntime : RuntimeControl {
        var results = emptyMap<String, Int?>()
        var probe: ((String, String) -> Int?)? = null
        var incrementGeneration = false
        var siteStatus: (String) -> Int = { 204 }
        var siteCalls = 0
        override suspend fun probeSite(group: String, tag: String, url: String, timeoutMillis: Int): NodeHealthResult {
            siteCalls++
            return probeOutbound(tag, url, timeoutMillis).copy(httpStatus = siteStatus(tag))
        }
        var generation = 0L
        var failNextApply = false
        var applyCount = 0
        override val configurationGeneration get() = generation
        override var healthNetwork: HealthNetwork? = HealthNetwork()
        val selections = java.util.Collections.synchronizedList(mutableListOf<Pair<String, String>>())
        val probes = java.util.Collections.synchronizedList(mutableListOf<Triple<String, String, Int>>())
        override suspend fun probeOutbound(tag: String, url: String, timeoutMillis: Int): NodeHealthResult {
            probes += Triple(tag, url, timeoutMillis)
            if (incrementGeneration) generation++
            val selected = selections.lastOrNull { it.first == tag }?.second ?: tag
            val delay = if (probe != null) probe!!.invoke(tag, url) else results[selected]
            return NodeHealthResult(tag, delay, if (delay == null) "failed" else null)
        }
        override suspend fun applyConfiguration(config: ManagedConfig) {
            applyCount++
            if (failNextApply) { failNextApply = false; error("Core rejected overlay") }
        }
        override suspend fun restart() = Unit
        override suspend fun selectOutbound(groupTag: String, outboundTag: String) { selections += groupTag to outboundTag }
        override suspend fun urlTest(groupTag: String) = Unit
        override suspend fun clearLogs() = Unit
    }

    private class MemoryEnrollment(var value: Enrollment?) : EnrollmentStorage {
        override fun load() = value
        override fun save(enrollment: Enrollment) { value = enrollment }
        override fun clear() { value = null }
    }
    private class MemoryConfig : ConfigurationStorage {
        var value: ManagedConfig? = null
        var next: ManagedConfig? = null
        var previous: ManagedConfig? = null
        var failNextPromotion = false
        override fun active() = value
        override fun candidate() = next
        override fun saveCandidate(config: ManagedConfig) { next = config }
        override fun promoteCandidate(): ManagedConfig {
            if (failNextPromotion) { failNextPromotion = false; error("Disk full") }
            previous = value; value = next; next = null; return requireNotNull(value)
        }
        override fun rollback(): ManagedConfig? { value = previous; return value }
        override fun clear() { value = null; next = null; previous = null }
    }
    private class MemoryRouting : RoutingStorage {
        var value: LocalRoutingPolicy? = null
        override fun load() = value
        override fun save(policy: LocalRoutingPolicy) { value = policy }
        override fun clear() { value = null }
    }
    private class MemorySubscriptions : SubscriptionStorage {
        var value = emptyList<LocalSubscription>()
        var selectedMode = ClientMode.MANAGED
        override fun mode() = selectedMode
        override fun setMode(mode: ClientMode) { selectedMode = mode }
        override fun load() = value
        override fun save(subscriptions: List<LocalSubscription>) { value = subscriptions }
    }
}
