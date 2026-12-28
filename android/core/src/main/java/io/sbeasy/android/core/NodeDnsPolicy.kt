package io.sbeasy.android.core

import org.json.JSONArray
import org.json.JSONObject

private fun strings(value: Any?): List<String> = when (value) {
    is String -> listOf(value)
    is JSONArray -> (0 until value.length()).mapNotNull { value.opt(it) as? String }
    else -> emptyList()
}

private fun JSONArray.objects() = (0 until length()).mapNotNull { optJSONObject(it) }

/** Preserve dialer DNS before local website rules replace the managed DNS routing table. */
internal class NodeDnsPolicy(outbounds: JSONArray, servers: JSONArray) {
    private val nodes = outbounds.objects().associateBy { it.optString("tag") }
    private val resolvers = servers.objects().groupBy { it.optString("tag") }
    private val directTypes = setOf("udp", "tcp", "tls", "https", "quic", "h3")
    private val simpleFields = setOf("action", "type", "server", "domain", "domain_suffix")

    private fun direct(reference: Any?, bootstrap: Any? = null): Boolean {
        var tag = dnsTag(reference)
        repeat(8) {
            val server = resolvers[tag ?: return false]?.singleOrNull() ?: return false
            if (server.has("detour")) return false
            if (server.opt("type") == "local") return true
            if (server.opt("type") !in directTypes) return false
            val host = server.optString("server")
            if (nodeDomain(host) == null) return host.isNotEmpty()
            if (bootstrap != null && !server.has("domain_resolver")) {
                // The fallback has already been checked without inferring any dependencies.
                server.put("domain_resolver", bootstrap)
                return true
            }
            tag = dnsTag(server.opt("domain_resolver"))
        }
        return false
    }

    private fun matches(rule: JSONObject, host: String): Boolean {
        if (rule.optString("action", "route") != "route" || rule.optString("type", "default") != "default" ||
            rule.opt("server") !is String || !rule.keys().asSequence().all { it in simpleFields }) return false
        return strings(rule.opt("domain")).any { '.' in it.removeSuffix(".") && host == nodeDomain(it) } ||
            strings(rule.opt("domain_suffix")).any { raw ->
                val suffix = raw.removePrefix(".").removeSuffix(".").lowercase()
                '.' in suffix && (host.endsWith(".$suffix") || !raw.startsWith('.') && host == suffix)
            }
    }

    fun apply(route: JSONObject, rules: JSONArray?, directDns: String, managed: Boolean, warnings: MutableList<String>) {
        val key = "default_domain_resolver"
        val original = route.opt(key)
        if (!managed || original == null || !direct(original)) {
            if (managed && original != null)
                warnings.add("默认节点 DNS 缺失或不能独立直连，已使用本机直连 DNS，请检查引导解析器是否循环依赖代理")
            route.put(key, JSONObject().put("server", directDns).put("strategy", "prefer_ipv4"))
        }
        val fallback = route.get(key)
        val source = rules?.objects().orEmpty()
        for (node in nodes.values) {
            if (node.has("domain_resolver") || node.has("detour")) continue
            val host = nodeDomain(node.optString("server")) ?: continue
            val tag = source.firstOrNull { matches(it, host) }?.optString("server") ?: continue
            if (direct(tag, fallback)) node.put("domain_resolver", tag)
        }
        validate(fallback)
    }

    // Every selector member is reachable after a switch. Check both DNS -> outbound detours and
    // outbound -> DNS dependencies. Endpoint detours need not be present in the outbound array.
    private fun validate(fallback: Any) {
        val visited = mutableSetOf<JSONObject>()
        val active = mutableSetOf<JSONObject>()
        fun visit(item: JSONObject, dns: Boolean) {
            if (item in visited) return
            if (active.size >= 64 || !active.add(item))
                throw NodeDnsError("节点与 DNS 存在循环依赖或引用过深，请改用不经过代理的引导 DNS")
            val detour = item.optString("detour")
            val needsLookup = detour.isEmpty() && nodeDomain(item.optString("server")) != null
            if (dns && needsLookup && item.opt("type") in directTypes && !item.has("domain_resolver"))
                item.put("domain_resolver", fallback)
            val ref = item.opt("domain_resolver") ?: if (!dns && needsLookup) fallback else null
            if (ref != null) {
                val tag = dnsTag(ref)
                val server = tag?.takeIf { it.isNotBlank() }?.let { resolvers[it]?.singleOrNull() }
                    ?: throw NodeDnsError("节点 DNS 引用缺失或重名，请检查 DNS 服务器定义或刷新订阅")
                if (server.opt("type") == "fakeip")
                    throw NodeDnsError("节点 DNS 不能使用虚拟地址，请指定直连引导 DNS")
                visit(server, true)
            }
            if (detour.isNotBlank()) nodes[detour]?.let { visit(it, false) }
            if (!dns) strings(item.opt("outbounds")).forEach { tag -> nodes[tag]?.let { visit(it, false) } }
            active.remove(item)
            visited.add(item)
        }
        nodes.values.filter { it.has("domain_resolver") || nodeDomain(it.optString("server")) != null }
            .forEach { visit(it, false) }
    }
}

/** Classify failures from the running core. A system DNS lookup would test the wrong resolver.
 * Do not echo the original error, node label, hostname, endpoint or a provider-chosen tag. */
class NodeDnsDiagnostics(content: String) {
    private val nodes = mutableSetOf<String>()
    private val bootstrap = mutableSetOf<String>()

    init {
        val config = JSONObject(content)
        config.optJSONArray("outbounds")?.objects()?.forEach { node ->
            nodeDomain(node.optString("server"))?.let(nodes::add)
        }
        val servers = config.optJSONObject("dns")?.optJSONArray("servers")?.objects().orEmpty()
        servers.filterNot { it.has("detour") }.forEach { server ->
            nodeDomain(server.optString("server"))?.let(bootstrap::add)
        }
    }

    fun describe(message: String): String {
        val marker = "lookup failed for "
        val start = message.indexOf(marker)
        if (start < 0) return message
        val error = message.substring(start + marker.length)
        val host = nodeDomain(error.substringBefore(':').trim()) ?: return message
        val target = when (host) {
            in nodes -> "代理节点"
            in bootstrap -> "直连解析器"
            else -> return message
        }
        val detail = error.substringAfter(':', "").lowercase()
        return target + when {
            "empty result" in detail -> "域名未获得可用 IP，请检查订阅专用 DNS 或地址类型"
            "connection refused" in detail -> "无法连接 DNS 服务器，请检查地址和端口"
            "refused" in detail -> "域名查询被 DNS 拒绝，请检查节点所用解析器"
            "timeout" in detail || "deadline" in detail -> "域名解析超时，请检查直连 DNS 的可达性"
            "no such host" in detail || "nxdomain" in detail -> "域名不存在，请检查解析器或更新订阅"
            "cancel" in detail -> "域名查询已取消"
            else -> "域名解析失败，请检查节点 DNS 和直连引导 DNS"
        }
    }
}
