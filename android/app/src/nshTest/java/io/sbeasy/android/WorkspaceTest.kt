package io.sbeasy.android

import io.sbeasy.android.core.*
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.*
import org.junit.Test

class WorkspaceTest {
    private val scope = CoroutineScope(Dispatchers.Unconfined)
    private val state = WorkspaceState(Destination.Home, scope) {}
    private val ids = WorkspaceIds()

    private fun WorkspaceDocument.pick(label: String): Boolean {
        fun find(value: Any?): String? = when (value) {
            is Map<*, *> -> if (value["label"] == label || value["name"] == label) value["id"] as? String
                else value.values.firstNotNullOfOrNull { find(it) }
            is List<*> -> value.firstNotNullOfOrNull { find(it) }
            else -> null
        }
        return select(mapOf("id" to requireNotNull(find(snapshot)) { "Missing $label" }))
    }

    @Test fun handshakeAndActionsRejectUnknownStaleDisabledOrExtraFields() {
        assertTrue(isWorkspaceReady(mapOf("version" to 1.0)))
        assertFalse(isWorkspaceReady(mapOf("version" to "1")))
        assertFalse(isWorkspaceReady(mapOf("version" to 2)))
        assertFalse(isWorkspaceReady(mapOf("version" to 1, "id" to "x")))
        var count = 0
        fun page(ids: WorkspaceIds, key: String, enabled: Boolean) = WorkspaceDocument(ids, "routing", "分流").apply {
            row(key, "Example", enabled = enabled) { count++ }
        }
        val doc = page(ids, "hidden-record", true)
        fun id(document: WorkspaceDocument) = ((document.snapshot["rows"] as List<*>).first() as Map<*, *>)["id"]
        assertEquals(id(doc), id(page(ids, "hidden-record", true)))
        val event = mapOf("id" to id(doc))
        assertFalse(doc.select(event + ("url" to "extra")))
        assertFalse(doc.select(mapOf("id" to "hidden-record")))
        assertFalse(doc.select("invalid"))
        assertFalse(page(ids, "hidden-record", false).select(event))
        assertFalse(page(ids, "replacement", true).select(event))
        assertFalse(page(WorkspaceIds(), "hidden-record", true).select(event))
        assertTrue(doc.select(event))
        doc.blocked = true
        assertFalse(doc.select(event))
        assertEquals(1, count)
        assertFalse(doc.snapshot.toString().contains("hidden-record"))
    }

    @Test fun duplicateOrRetiredHandlesNeverDispatch() {
        val key = "same"
        fun page(record: String) = WorkspaceDocument(ids, "routing", "分流").apply {
            row(record, "Item") { fail("stale selection") }
        }
        val stale = ((page(key).snapshot["rows"] as List<*>).first() as Map<*, *>)["id"]
        page("other").snapshot
        val restored = page(key)
        restored.snapshot
        assertFalse(restored.select(mapOf("id" to stale)))
        restored.row(key, "Duplicate") { fail("ambiguous selection") }
        assertFalse(restored.valid)
        assertFalse(restored.pick("Duplicate"))
    }

    @Test fun homeUsesNativeVpnActionsAndHidesPrivateData() {
        var started = 0
        var stopped = 0
        val control = ControlPlaneSnapshot(
            enrollment = Enrollment("private-server", "device-id", "private-device", "private-A", "config-id", "private-profile"),
            config = ManagedConfig("private-B", "private-etag", "profile", "private-id", "https://example.invalid/private", 0),
            lastError = "private-C",
        )
        fun page(phase: VpnPhase) = connectionDocument(ids, control, VpnSnapshot(phase, error = "private-D"),
            TrafficSnapshot(downlink = 42), "Example", false, state, { started++ }, { stopped++ })
        val off = page(VpnPhase.DISCONNECTED)
        assertFalse(off.snapshot.toString().contains("private"))
        assertTrue(off.snapshot.toString().contains("42 B/s"))
        assertTrue(off.pick("启动 VPN"))
        assertFalse(page(VpnPhase.STARTING).pick("启动 VPN"))
        assertTrue(page(VpnPhase.CONNECTED).pick("停止 VPN"))
        assertEquals(1, started)
        assertEquals(1, stopped)
        assertTrue(off.pick("默认代理"))
        assertEquals(Panel.ROUTING, state.page.panel)
        state.back()
        assertTrue(off.pick("查看异常详情"))
        assertEquals("private-C", state.message)
    }

    @Test fun offlineSetupNavigatesToSubscriptionsInsteadOfStartingVpn() {
        var target: Destination? = null
        val nav = WorkspaceState(Destination.Home, scope) { target = it }
        val doc = connectionDocument(ids, ControlPlaneSnapshot(mode = ClientMode.STANDALONE), VpnSnapshot(),
            TrafficSnapshot(), "", false, nav, { fail("unexpected connection") }, { fail("unexpected disconnect") })
        assertTrue(doc.pick("添加订阅"))
        assertEquals(Destination.Feeds, target)
    }

    @Test fun onlyTheSelectedLocalFeedCanBeRefreshed() {
        val record = LocalSubscription("private-id", "Example", "private-source", false,
            nodes = listOf("private-node"), error = "private-message")
        var refreshed: LocalSubscription? = null
        val controls = SubscriptionControls(listOf(record), false, false, {}, { refreshed = it }, {})
        fun page() = subscriptionsDocument(WorkspaceIds(), state, ClientMode.STANDALONE, VpnPhase.DISCONNECTED, controls)
        assertFalse(page().snapshot.toString().contains("private"))
        assertTrue(page().pick("Example"))
        assertEquals(Panel.FEED, state.page.panel)
        val detail = page()
        assertFalse(detail.snapshot.toString().contains("private"))
        assertTrue(detail.pick("重新解析"))
        assertSame(record, refreshed)
    }

    @Test fun trafficDrillDownUsesOnlyTheChosenScopeAndClearingRequiresConfirmation() {
        val record = TrafficDetailStat(TrafficDetailKey("private-key", "example.test", "app.example.test",
            TrafficRoute.PROXY, "Node", "socks"), 6, 7)
        val usage = TrafficStatisticsSnapshot(
            listOf(AppTrafficStat("private-key", 10321, listOf("test.package"), 6, 7)),
            listOf(DomainTrafficStat("example.test", 6, 7)), listOf(record),
        )
        fun page() = usageDocument(WorkspaceIds(), state, usage, mapOf("test.package" to "Example"))
        assertFalse(page().snapshot.toString().contains("private-key"))
        assertTrue(page().pick("Example"))
        assertEquals(Panel.BREAKDOWN, state.page.panel)
        assertTrue(page().pick("app.example.test"))
        assertTrue(page().snapshot.toString().contains("代理 · Node"))
        state.back()
        state.back()
        assertTrue(page().pick("清空统计"))
        assertNotNull(state.prompt)
        assertFalse(state.working)
    }

    @Test fun presentationDoesNotForwardUntrustedUrlsOrRawDiagnostics() {
        listOf("https://example.test/a", "value?key=1", "first\nsecond", "bearer abc",
            "name@example.test", "a".repeat(64)).forEach { assertEquals("已隐藏", displayLabel(it)) }
        assertEquals("日本节点", displayLabel("日本节点"))
        assertEquals("域名解析", eventCategory("dns: lookup failed for private.example.test"))
    }
}
