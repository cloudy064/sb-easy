package io.sbeasy.android

import android.widget.FrameLayout
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.AndroidView
import com.longbridge.nsh.NshView
import kotlinx.coroutines.delay

internal val embeddedPicker: PickerRenderer? = { snapshot, select, fallback ->
    EmbeddedSurface(Modifier.fillMaxWidth().fillMaxHeight(0.8f).imePadding(), snapshot, false, fallback) { data ->
        if (data is Map<*, *> && data.size == 1) (data["id"] as? String)?.let(select)
    }
}

internal val embeddedWorkspace: WorkspaceRenderer? = { control, vpn, selected, navigate, connect, disconnect, fallback ->
    Workspace(control, vpn, selected, navigate, connect, disconnect, fallback)
}

private inline fun <T> tryRuntime(block: () -> T): T? = try {
    block()
} catch (_: LinkageError) {
    null
} catch (_: RuntimeException) {
    null
}

@Composable
internal fun EmbeddedSurface(
    modifier: Modifier,
    snapshot: Fields,
    workspace: Boolean,
    fallback: () -> Unit,
    select: (Any?) -> Unit,
) {
    val onSelect by rememberUpdatedState(select)
    val onFallback by rememberUpdatedState(fallback)
    var ready by remember { mutableStateOf(!workspace) }
    LaunchedEffect(ready) {
        if (!ready) {
            delay(5_000)
            if (!ready) onFallback()
        }
    }
    AndroidView<FrameLayout>(
        modifier = modifier,
        factory = { context ->
            val view = tryRuntime { NshView(context) }
                ?: return@AndroidView FrameLayout(context).apply { post { onFallback() } }
            fun fail() { view.post { if (view.tag != null) onFallback() } }
            view.tag = snapshot
            val loaded = tryRuntime {
                view.setErrorListener { fail() }
                if (workspace) view.handle("ready") { data, _ ->
                    view.post {
                        if (view.tag != null) {
                            if (isWorkspaceReady(data)) ready = true else onFallback()
                        }
                    }
                }
                view.handle("select") { data, _ ->
                    // Dispatch only while this view is alive, visible and owns focus.
                    // A platform permission dialog or native editor suspends all actions.
                    view.post {
                        if (ready && view.tag != null && view.isAttachedToWindow && view.hasWindowFocus()) onSelect(data)
                    }
                }
                val grant = if (workspace) """{"host":["select","ready"]}""" else """{"host":["select"]}"""
                view.setGrantedCapabilities(grant) && view.setParams(snapshot) && view.loadAssetBundle("nsh")
            }
            if (loaded != true) fail()
            view
        },
        update = { view ->
            if (ready && view is NshView && view.tag != snapshot) {
                view.tag = snapshot
                if (tryRuntime { view.send("snapshot", snapshot) } != true) {
                    view.post { if (view.tag != null) onFallback() }
                }
            }
        },
        onRelease = { view ->
            if (view is NshView) {
                view.tag = null
                tryRuntime {
                    view.handle("select", null)
                    if (workspace) view.handle("ready", null)
                    view.setErrorListener(null)
                }
                tryRuntime { view.destroy() }
            }
        },
    )
}
