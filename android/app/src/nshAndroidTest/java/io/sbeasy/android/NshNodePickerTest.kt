package io.sbeasy.android

import android.graphics.Rect
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.Modifier
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.platform.app.InstrumentationRegistry
import io.sbeasy.android.core.LocalSubscription
import io.sbeasy.android.core.ProxyItemSnapshot
import java.util.concurrent.atomic.AtomicReference
import org.junit.Rule
import org.junit.Test

class NshNodePickerTest {
    @get:Rule val compose = createComposeRule()

    // NSH draws Android views inside Compose. Read their platform accessibility
    // tree and send an actual tap rather than invoking the callback in the test.
    private fun row(name: String): AccessibilityNodeInfo? =
        InstrumentationRegistry.getInstrumentation().uiAutomation.rootInActiveWindow
            ?.findAccessibilityNodeInfosByText(name)?.firstOrNull { it.isVisibleToUser }

    @Test fun rendersUpdatesAndReturnsTheOriginalTag() {
        val selected = AtomicReference<String>()
        val tag = mutableStateOf("Alpha")
        compose.setContent {
            MaterialTheme {
                NodePicker(
                    title = "测试分组", nodes = listOf(ProxyItemSnapshot(tag.value, "socks", 0, 0)),
                    selectedTag = null, label = NodeLabels(emptyList()), measurements = emptyList(),
                    enabled = true, error = null, onDismiss = {}, onChoose = { selected.set(it) },
                )
            }
        }
        compose.waitUntil(20_000) { row("Alpha") != null }
        compose.runOnIdle { tag.value = "Beta" }
        compose.waitUntil(20_000) { row("Beta") != null && row("Alpha") == null }
        tap("Beta")
        compose.waitUntil(10_000) { selected.get() == "Beta" }
        compose.onNodeWithText("使用原生列表").performClick()
        compose.onNodeWithText("Beta").assertExists()
    }

    @Test fun subscriptionsReturnIdsAndKeepSourcesPrivate() {
        val selected = AtomicReference<String>()
        val snapshot = subscriptionDirectory(listOf(
            LocalSubscription("id-1", "MainFeed", "private-source", true),
            LocalSubscription("id-2", "OtherFeed", "private-nodes", false),
        ), false)
        compose.setContent {
            MaterialTheme {
                DirectorySheet(snapshot, {}, {}) { selected.set(it) }
            }
        }
        compose.waitUntil(20_000) { row("OtherFeed") != null }
        check(row("private-source") == null && row("private-nodes") == null)
        tap("OtherFeed")
        compose.waitUntil(10_000) { selected.get() == "id-2" }
    }

    @Test fun workspaceReadinessTabsAndUpdatedActions() {
        val tab = mutableStateOf(false)
        val selected = AtomicReference<String>()
        val ids = WorkspaceIds()
        compose.setContent {
            val document = WorkspaceDocument(ids, if (tab.value) "subscriptions" else "home", "Main").apply {
                tab("Feeds", tab.value) { tab.value = true }
                if (tab.value) {
                    directory("View", "Empty")
                    row("hidden-id", "ExampleFeed") { selected.set("Chosen") }
                    repeat(511) { index ->
                        row("row-$index", "Example $index", "Node", "socks") { selected.set("Other") }
                    }
                } else hero("HomeOverview", label = "Start") { selected.set("Start") }
            }
            EmbeddedSurface(Modifier.fillMaxSize(), document.snapshot, true, { selected.set("Fallback") }) { document.select(it) }
        }
        compose.waitUntil(20_000) { row("Start") != null && row("Feeds") != null }
        tap("Feeds")
        compose.waitUntil(10_000) { row("ExampleFeed") != null }
        check(row("hidden-id") == null)
        tap("ExampleFeed")
        compose.waitUntil(10_000) { selected.get() == "Chosen" }
    }

    @Test fun directoryWithoutWorkspaceHandshakeFallsBackAndRejectsActions() {
        val clicked = AtomicReference<String>()
        val fallback = java.util.concurrent.atomic.AtomicBoolean(false)
        compose.setContent {
            val old = mapOf("title" to "Legacy", "rows" to listOf(mapOf("id" to "ignored", "name" to "Unverified")))
            EmbeddedSurface(Modifier.fillMaxSize(), old, true, { fallback.set(true) }) { clicked.set("unexpected") }
        }
        compose.waitUntil(20_000) { row("Unverified") != null }
        tap("Unverified")
        compose.mainClock.advanceTimeBy(5_100)
        compose.waitUntil(5_000) { fallback.get() }
        check(clicked.get() == null)
    }

    private fun tap(label: String) {
        val bounds = Rect()
        requireNotNull(row(label)).getBoundsInScreen(bounds)
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        val down = SystemClock.uptimeMillis()
        for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
            val event = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action, bounds.exactCenterX(), bounds.exactCenterY(), 0)
            event.source = InputDevice.SOURCE_TOUCHSCREEN
            try {
                check(automation.injectInputEvent(event, true))
            } finally {
                event.recycle()
            }
        }
    }
}
