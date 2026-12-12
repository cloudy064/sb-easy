package io.sbeasy.android

import io.sbeasy.android.core.LocalSubscription
import org.junit.Assert.assertEquals
import org.junit.Test

class NodeLabelsTest {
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
