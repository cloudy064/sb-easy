package io.sbeasy.android

import io.sbeasy.android.core.LocalSubscription
import io.sbeasy.android.core.NodeHealthResult
import io.sbeasy.android.core.ProxyItemSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class NodeLabelsTest {
    @Test
    fun subscriptionDirectoryOmitsSensitiveFields() {
        val record = LocalSubscription("test", "工作", "private-url", true,
            nodes = listOf("private-node"), error = "private-provider-message")
        val snapshot = subscriptionDirectory(listOf(record), false)
        assertFalse(snapshot.toString().contains("private"))
        val row = (snapshot["rows"] as List<*>).single() as Map<*, *>
        assertEquals("test", row["id"])
        assertEquals("1 个节点", row["detail"])
        assertEquals("远程订阅", row["group"])
    }

    @Test
    fun pickerExposesOnlyDisplayFieldsAndUsesTheLatestGroupResult() {
        val source = LocalSubscription("abcd", "工作", "never-send-this-url", false)
        val tag = source.nodeTagPrefix + "Tokyo"
        val snapshot = pickerSnapshot("测试", listOf(ProxyItemSnapshot(tag, "socks", 0, 0)), tag,
            NodeLabels(listOf(source)), listOf(NodeHealthResult(tag, 55), NodeHealthResult(tag, null, "private-error")), false)
        assertEquals(tag, snapshot["selected"])
        val row = (snapshot["rows"] as List<*>).single() as Map<*, *>
        assertEquals(tag, row["id"])
        assertEquals("Tokyo · 工作", row["name"])
        assertEquals("不可用", row["detail"])
        assertEquals(true, row["disabled"])
        assertFalse(row.containsKey("latency"))
        assertFalse(snapshot.toString().contains("private-error"))
        assertFalse(snapshot.toString().contains(source.source))
    }

    @Test
    fun onlyKnownStandaloneNodesGetReadableLabels() {
        val source = LocalSubscription("11111111-2222-3333-4444-555555555555", "工作", "", false)
        val secondary = source.copy(id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", name = "备用")
        val label = NodeLabels(listOf(source, secondary))
        val tag = "sub-11111111-222-东京"
        assertEquals("东京 · 工作", label(tag))
        assertEquals("东京 · 备用", label("sub-aaaaaaaa-bbb-东京"))
        assertEquals("sub-unknown-东京", label("sub-unknown-东京"))
        assertEquals(tag, NodeLabels(emptyList())(tag))
    }
}
