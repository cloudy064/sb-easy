package io.sbeasy.android

import java.util.concurrent.atomic.AtomicLong

// Keep the mappings local. A stable key (possibly a private node tag or record ID)
// never crosses the bridge. Navigating away retires every handle for that page.
internal class WorkspaceIds {
    private val prefix = next.incrementAndGet().toString(36)
    private val ids = mutableMapOf<String, String>()
    private var sequence = 0L
    fun id(key: String): String = ids.getOrPut(key) { "w$prefix-${sequence++}" }

    // Long-lived traffic and log pages churn through many more records than
    // they display. Expire removed handles without ever recycling a number.
    fun retain(visible: Set<String>) { ids.entries.removeAll { it.value !in visible } }

    private companion object { val next = AtomicLong() }
}

private val sensitive = Regex(
    """(?i)://|[?&=]|\b(?:bearer|authorization|cookie|token|password|secret|private[_-]?key)\b|[a-z\d._%+\-]+@|[a-z\d_+\-]{32,}|[\p{Cc}\p{Cf}]""",
)

// For short display labels only. Raw errors, URLs, config, log lines, enrollment
// and subscription content are never candidates, even after masking.
internal fun displayLabel(text: String, fallback: String = "已隐藏"): String =
    if (text.length > 160 || sensitive.containsMatchIn(text)) fallback else text

internal fun isWorkspaceReady(data: Any?): Boolean =
    data is Map<*, *> && data.size == 1 && (data["version"] as? Number)?.toDouble() == 1.0

internal typealias Fields = Map<String, Any>

internal class WorkspaceDocument(
    private val ids: WorkspaceIds,
    screen: String,
    title: String,
    subtitle: String = "",
) {
    private val events = mutableMapOf<String, () -> Unit>()
    private val used = mutableSetOf<String>()
    private val tabs = mutableListOf<Fields>()
    private val actions = mutableListOf<Fields>()
    private val stats = mutableListOf<Fields>()
    private val sections = mutableListOf<Fields>()
    private val rows = mutableListOf<Fields>()
    private val fields = mutableMapOf<String, Any>(
        "mode" to "workspace", "screen" to screen, "title" to title, "subtitle" to subtitle,
        "locale" to "zh", "tabs" to tabs, "actions" to actions, "stats" to stats,
        "sections" to sections, "rows" to rows,
    )
    val snapshot: Fields get() {
        ids.retain(used)
        return fields
    }
    var blocked = false
    var valid = true
        private set

    fun select(data: Any?): Boolean {
        if (!valid || blocked || data !is Map<*, *> || data.size != 1) return false
        val id = data["id"] as? String ?: return false
        val callback = events[id] ?: return false
        callback()
        return true
    }

    private fun bind(key: String, enabled: Boolean, click: () -> Unit): String {
        val id = ids.id(key)
        if (!used.add(id)) valid = false
        if (enabled) events[id] = click
        return id
    }

    private fun button(key: String, label: String, enabled: Boolean, primary: Boolean, danger: Boolean, click: () -> Unit) =
        mapOf("id" to bind(key, enabled, click), "label" to label, "disabled" to !enabled,
            "primary" to primary, "danger" to danger)

    fun tab(label: String, active: Boolean, click: () -> Unit) {
        val tab = button("tab:$label", label, true, false, false, click)
        tabs += tab
        if (active) fields["active"] = tab.getValue("id")
    }

    fun back(click: () -> Unit) {
        fields["back"] = button("back", "返回", true, false, false, click)
    }

    fun hero(title: String, detail: String = "", tone: String = "neutral", label: String = "",
             enabled: Boolean = true, click: (() -> Unit)? = null) {
        fields["hero"] = buildMap {
            put("title", title)
            put("detail", detail)
            put("tone", tone)
            if (click != null) put("action", button("hero:$label", label, enabled, true, false, click))
        }
    }

    fun action(label: String, enabled: Boolean = true, primary: Boolean = false, danger: Boolean = false, click: () -> Unit) {
        actions += button("action:$label", label, enabled, primary, danger, click)
    }

    fun stat(label: String, value: Any) {
        stats += mapOf("label" to label, "value" to value.toString())
    }

    inner class Section {
        internal val items = mutableListOf<Fields>()

        fun item(label: String, detail: String = "", value: String = "", checked: Boolean? = null,
                 enabled: Boolean = true, danger: Boolean = false, key: String = label, click: (() -> Unit)? = null) {
            items += buildMap {
                put("label", label)
                put("detail", detail)
                put("value", value)
                if (checked != null) put("checked", checked)
                if (click != null) put("id", bind("item:$key", enabled, click))
                if (!enabled) put("disabled", true)
                if (danger) put("danger", true)
            }
        }
    }

    fun section(title: String = "", build: Section.() -> Unit) {
        val content = Section().apply(build)
        if (content.items.isNotEmpty()) sections += mapOf("title" to title, "items" to content.items)
    }

    fun directory(action: String, empty: String, searchable: Boolean = true) {
        fields["action"] = action
        fields["searchable"] = searchable
        fields["empty"] = empty
    }

    fun row(key: String, name: String, detail: String = "", group: String = "", latency: Int? = null,
            selected: Boolean = false, enabled: Boolean = true, click: (() -> Unit)? = null) {
        val id = bind("row:$key", enabled && click != null, click ?: {})
        if (selected) fields["selected"] = id
        rows += buildMap {
            put("id", id)
            put("name", name)
            put("group", group)
            put("detail", detail)
            put("disabled", !enabled || click == null)
            if (latency != null) put("latency", latency)
        }
    }
}
