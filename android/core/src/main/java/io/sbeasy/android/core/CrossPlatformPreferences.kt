package io.sbeasy.android.core

import org.json.JSONArray
import org.json.JSONObject

/** Explicit, additive transfer. Only a subscription in this archive can supply an exit. */
internal object CrossPlatformPreferences {
    private val idPattern = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    private val groupPattern = Regex("custom-[a-z0-9-]{1,41}")
    private const val MAX_BYTES = 640 * 1024
    private const val INVALID = "跨端文件无效或含设备专属字段"

    // Use full IDs on the wire, even though Android shortens subscription IDs locally.
    private fun tags(subscriptions: List<LocalSubscription>): Map<String, String> = buildMap {
        for (sub in subscriptions) for (entry in sub.nodes) {
            val tag = JSONObject(entry).getString("tag")
            require(tag.toByteArray().size <= 80) { "跨端节点名称过长，请在源设备缩短名称" }
            put("local-${sub.id}/$tag", sub.nodeTagPrefix + tag)
        }
    }

    fun encode(subscriptions: List<LocalSubscription>, policy: LocalRoutingPolicy?, includeRoutes: Boolean): String {
        require(subscriptions.isNotEmpty()) { "没有可迁移的本机订阅" }
        val rows = JSONArray()
        for (sub in subscriptions) {
            val url = if (sub.remote) sub.source else ""
            require(url.isEmpty() || url.startsWith("https://")) { "跨端迁移仅支持 HTTPS 和本地订阅" }
            require(idPattern.matches(sub.id) && sub.nodes.size in 1..256 && sub.name.toByteArray().size <= 100) {
                "订阅不符合跨端限制，请检查订阅标识、名称及节点数（每个订阅最多 256 个）"
            }
            rows.put(JSONObject().put("id", sub.id).put("name", sub.name).put("url", url)
                .put("refresh_interval_minutes", if (sub.remote) sub.intervalMinutes else 0)
                .put("nodes", JSONArray().also { nodes -> sub.nodes.forEach { nodes.put(JSONObject(it)) } }))
        }
        val wire = tags(subscriptions).entries.associate { it.value to it.key }
        val groups = JSONArray()
        if (includeRoutes) for (group in policy?.groups.orEmpty()) {
            val node = wire[group.outbound] ?: continue
            if (group.domains.isEmpty()) continue
            val id = if (group.id.startsWith("custom-")) group.id else "custom-" + group.id
            require(groupPattern.matches(id)) { "分组标识无法转换，请改选仅迁移订阅" }
            groups.put(JSONObject().put("id", id).put("label", group.name)
                .put("domains", JSONArray(group.domains)).put("node", node))
        }
        val body = JSONObject().put("local_subscriptions", rows).put("groups", groups)
            .put("default_node", if (includeRoutes) wire[policy?.defaultOutbound].orEmpty() else "")
        return JSONObject().put("format", "sb-easy.preferences.payload").put("version", 1)
            .put("platform", "portable").put("preferences", body).toString().also {
                require(it.toByteArray().size <= MAX_BYTES) { "跨端文件过大，加密前上限为 640 KiB" }
            }
    }

    fun decode(payload: String): PortablePreferences {
        require(payload.toByteArray().size <= MAX_BYTES) { INVALID }
        val root = StrictJson.objectValue(payload)
        require(root.length() == 4 && root.opt("version") == 1L && root.opt("platform") == "portable" &&
            root.opt("format") == "sb-easy.preferences.payload") { INVALID }
        val body = root.getJSONObject("preferences")
        val rows = body.getJSONArray("local_subscriptions")
        require(body.length() == 3 && rows.length() in 1..16 && body.opt("default_node") is String) { INVALID }
        val android = JSONArray()
        for (i in 0 until rows.length()) {
            val row = rows.getJSONObject(i)
            require(row.length() == 5 && row.opt("id") is String && idPattern.matches(row.getString("id")) &&
                row.opt("name") is String && row.opt("url") is String && row.opt("refresh_interval_minutes") is Long) { INVALID }
            val url = row.getString("url")
            val nodes = row.getJSONArray("nodes")
            val interval = row.getLong("refresh_interval_minutes")
            require(nodes.length() in 1..256 && interval in 0L..10080L && (url.isEmpty() || url.startsWith("https://"))) { INVALID }
            android.put(JSONObject().put("id", row.getString("id")).put("name", row.getString("name"))
                .put("source", url.ifEmpty { JSONObject().put("outbounds", nodes).toString() })
                .put("remote", url.isNotEmpty()).put("allow_insecure", false)
                .put("nodes", nodes).put("interval_minutes", interval))
        }
        val subscriptions = PreferencesPayload.readSubscriptions(android)
        val tags = tags(subscriptions)
        val default = body.getString("default_node")
        val selected = if (default.isEmpty()) tags.values.first() else requireNotNull(tags[default]) { INVALID }
        val groups = body.getJSONArray("groups")
        require(groups.length() <= 32) { INVALID }
        val routes = (0 until groups.length()).map { index ->
            val group = groups.getJSONObject(index)
            val domains = group.getJSONArray("domains")
            require(group.length() == 4 && group.opt("label") is String && group.opt("node") is String &&
                groupPattern.matches(group.getString("id")) && domains.length() in 1..256) { INVALID }
            LocalRoutingGroup(group.getString("id"), group.getString("label"),
                (0 until domains.length()).map { domains.get(it) as? String ?: error(INVALID) },
                requireNotNull(tags[group.getString("node")]) { INVALID }, includeOfficialApp = false)
        }
        return PortablePreferences(subscriptions, LocalRoutingPolicy(selected, routes).also(LocalRouting::validate),
            null, crossPlatform = true)
    }

    // A later snapshot includes records already received. Compare only wire fields,
    // retaining local quota, refresh history, app bindings and probe settings.
    fun additions(incoming: PortablePreferences, local: PortablePreferences): PortablePreferences? {
        require(incoming.crossPlatform)
        val subscriptions = incoming.subscriptions.filter { next ->
            val old = local.subscriptions.find { it.id == next.id } ?: return@filter true
            require(old.name == next.name && old.remote == next.remote &&
                (!old.remote || old.source == next.source && old.intervalMinutes == next.intervalMinutes) &&
                old.nodes.size == next.nodes.size && old.nodes.indices.all {
                    ConfigMergePatch.equal(JSONObject(old.nodes[it]), JSONObject(next.nodes[it]))
                }) { "同一订阅在两端的内容不同，请手动核对。未修改本机内容" }
            false
        }
        val routes = requireNotNull(incoming.standaloneRouting)
        val groups = routes.groups.filter { next ->
            val matches = local.standaloneRouting?.groups.orEmpty().filter {
                it.id == next.id || "custom-" + it.id == next.id
            }
            if (matches.isEmpty()) return@filter true
            val old = matches.singleOrNull()
            require(old != null && old.name == next.name && old.domains == next.domains && old.outbound == next.outbound) {
                "同一域名组在两端的内容不同，请手动核对。未修改本机内容"
            }
            false
        }
        if (subscriptions.isEmpty() && groups.isEmpty()) return null
        return incoming.copy(subscriptions = subscriptions, standaloneRouting = routes.copy(groups = groups))
    }

    fun merge(incoming: PortablePreferences, local: PortablePreferences): PortablePreferences {
        require(incoming.crossPlatform)
        val all = local.subscriptions + incoming.subscriptions
        require(all.size <= 16 && all.map { it.id.take(12) }.distinct().size == all.size &&
            all.filter { it.remote }.map { it.source }.distinct().size == all.count { it.remote }) {
            "订阅已存在、标识冲突或总数超过 16 个，未修改本机内容"
        }
        val imported = requireNotNull(incoming.standaloneRouting)
        val current = local.standaloneRouting ?: local.subscriptions.takeIf { it.isNotEmpty() }
            ?.let { LocalRouting.defaults(SubscriptionParser.baseConfig(it).content) }
        val policy = current?.copy(groups = current.groups + imported.groups) ?: imported
        require(runCatching { LocalRouting.validate(policy) }.isSuccess) {
            "域名或分组与本机冲突，未修改本机内容。可改选仅迁移订阅"
        }
        return incoming.copy(subscriptions = all, standaloneRouting = policy, managedRouting = local.managedRouting)
    }
}
