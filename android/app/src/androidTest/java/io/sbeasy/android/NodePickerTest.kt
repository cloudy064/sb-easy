package io.sbeasy.android

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import io.sbeasy.android.core.LocalSubscription
import io.sbeasy.android.core.ProxyItemSnapshot
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class NodePickerTest {
    @get:Rule val compose = createComposeRule()

    @Test fun searchShowsMatchingSubscriptionAndReturnsTheOriginalTag() {
        val labels = NodeLabels(listOf(LocalSubscription("source", "测试订阅", "", false)))
        val nodes = (1..200).map { ProxyItemSnapshot("sub-source-节点 $it", "trojan", 0, 0) }
        var chosen: String? = null
        compose.setContent {
            ClientTheme {
                NodePicker("默认代理", nodes, nodes.first().tag, labels, measurements = emptyList(),
                    enabled = true, error = null, onDismiss = {}, onChoose = { chosen = it })
            }
        }
        compose.onNodeWithText("节点 1 · 测试订阅").assertIsSelected()
        compose.onNodeWithText("搜索节点或协议").performTextInput("200")
        compose.onNodeWithText("节点 1 · 测试订阅").assertDoesNotExist()
        compose.onNodeWithText("节点 200 · 测试订阅").assertIsDisplayed().performClick()
        compose.runOnIdle { assertEquals(nodes.last().tag, chosen) }
    }
}
