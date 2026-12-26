package io.sbeasy.android

import android.graphics.Rect
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.material3.MaterialTheme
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
