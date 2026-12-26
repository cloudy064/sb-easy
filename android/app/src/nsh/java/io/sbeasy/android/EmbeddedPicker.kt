package io.sbeasy.android

import android.widget.FrameLayout
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.AndroidView
import com.longbridge.nsh.NshView

internal val embeddedPicker: PickerRenderer? = { snapshot, select, fallback ->
    val onSelect by rememberUpdatedState(select)
    val onFallback by rememberUpdatedState(fallback)
    AndroidView<FrameLayout>(
        modifier = Modifier.fillMaxWidth().fillMaxHeight(0.8f).imePadding(),
        factory = { context ->
            // A missing native runtime must not prevent access to node switching.
            val view = try {
                NshView(context)
            } catch (_: LinkageError) {
                null
            }
            if (view == null) {
                FrameLayout(context).apply { post { onFallback() } }
            } else {
                view.setErrorListener { onFallback() }
                view.handle("select") { data, _ ->
                    ((data as? Map<*, *>)?.get("id") as? String)?.let(onSelect)
                }
                view.tag = snapshot
                if (!view.setGrantedCapabilities("""{"host":["select"]}""") ||
                    !view.setParams(snapshot) || !view.loadAssetBundle("nsh")) {
                    view.post { onFallback() }
                }
                view
            }
        },
        update = { view ->
            if (view is NshView && view.tag !== snapshot) {
                view.tag = snapshot
                if (!view.send("snapshot", snapshot)) onFallback()
            }
        },
        onRelease = { view ->
            if (view is NshView) {
                view.handle("select", null)
                view.setErrorListener(null)
                view.destroy()
            }
        },
    )
}
