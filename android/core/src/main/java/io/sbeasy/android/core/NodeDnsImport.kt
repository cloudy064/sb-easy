package io.sbeasy.android.core

import java.net.InetAddress
import java.net.URI
import org.json.JSONArray
import org.json.JSONObject

// This metadata travels with accepted nodes (also in portable preferences). Never pass it to libbox.
internal const val NODE_DNS = "_sb_node_dns"
internal class NodeDnsError(reason: String) : IllegalArgumentException(reason)

internal fun dnsTag(reference: Any?): String? =
    (if (reference is JSONObject) reference.opt("server") else reference) as? String

internal fun nodeDomain(host: String): String? {
    val domain = host.removeSuffix(".").lowercase()
    if (domain.length !in 1..253 || ':' in domain || domain.all { it in '0'..'9' || it == '.' }) return null
    return domain
}

private fun validDomain(domain: String) = domain.length <= 253 && '.' in domain &&
    domain.substringAfterLast('.').any { it in 'a'..'z' } &&
    domain.split('.').all { label ->
        label.length in 1..63 && label.first() != '-' && label.last() != '-' &&
            label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }
    }

private fun publicServer(value: Any?): Boolean {
    if (value !is String || value.length !in 1..253) return false
    val domain = nodeDomain(value)
    if (domain != null) return validDomain(domain) &&
        listOf("local", "localhost", "lan", "internal", "arpa").none { domain == it || domain.endsWith(".$it") }
    // Never ask the system resolver to validate a hostname. Only parse numeric literals.
    if (':' in value) {
        if (value.any { it != ':' && it != '.' && it.digitToIntOrNull(16) == null }) return false
    } else if (value.split('.').let { parts ->
        parts.size != 4 || parts.any { it.toIntOrNull() !in 0..255 || it.length > 1 && it.startsWith('0') }
    }) return false
    val address = runCatching { InetAddress.getByName(value) }.getOrNull() ?: return false
    if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
        address.isSiteLocalAddress || address.isMulticastAddress) return false
    val bytes = address.address
    val first = bytes[0].toInt() and 255
    val second = bytes[1].toInt() and 255
    if (':' in value) return bytes.size == 16 && first in 0x20..0x3f && !(first == 0x20 && second == 2)
    return first in 1..223 && !(first == 100 && second in 64..127) && !(first == 198 && second in 18..19)
}

private const val UNSAFE = "节点 DNS 配置不安全或暂不支持，请使用可直连的公共 DNS 和单个解析器"
private const val MISSING = "节点 DNS 引用缺失，请在订阅中提供对应的 DNS 服务器"
private fun checkDns(condition: Boolean, message: String = UNSAFE) {
    if (!condition) throw NodeDnsError(message)
}

private fun JSONObject.only(vararg keys: String) = keys().asSequence().all { it in keys }

private val timeout = Regex("[0-9]+(?:ms|s|m|h)")
private fun checkedTag(reference: Any?): String {
    val tag = dnsTag(reference) ?: throw NodeDnsError(MISSING)
    checkDns(tag.isNotBlank() && tag.toByteArray().size <= 128 && tag.none(Char::isISOControl))
    if (reference is JSONObject) {
        checkDns(reference.only("server", "strategy", "disable_cache", "disable_optimistic_cache", "rewrite_ttl", "timeout"))
        if (reference.has("strategy")) checkDns(reference.opt("strategy") in
            setOf("prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only", "as_is"))
        for (key in listOf("disable_cache", "disable_optimistic_cache"))
            if (reference.has(key)) checkDns(reference.opt(key) is Boolean)
        if (reference.has("rewrite_ttl")) {
            val ttl = reference.opt("rewrite_ttl")
            checkDns((ttl is Int || ttl is Long) && (ttl as Number).toLong() in 0L..4294967295L)
        }
        if (reference.has("timeout")) {
            val text = reference.opt("timeout")
            checkDns(text is String && text.length <= 16 && timeout.matches(text))
        }
    }
    return tag
}

private fun validateServer(server: JSONObject) {
    val type = server.opt("type")
    checkDns(type in setOf("udp", "tcp", "tls", "https") && publicServer(server.opt("server")) &&
        server.only("type", "tag", "server", "server_port", "domain_resolver", "path", "tls"))
    if (server.has("server_port")) {
        val port = server.opt("server_port")
        checkDns((port is Int || port is Long) && (port as Number).toLong() in 1L..65535L)
    }
    if (server.has("path")) checkDns(type == "https" && server.opt("path") == "/dns-query")
    if (server.has("tls")) {
        val tls = server.optJSONObject("tls") ?: throw NodeDnsError(UNSAFE)
        checkDns(type in setOf("tls", "https") && tls.only("enabled", "server_name", "insecure") &&
            (!tls.has("enabled") || tls.opt("enabled") == true) && (!tls.has("insecure") || tls.opt("insecure") == false) &&
            (!tls.has("server_name") || publicServer(tls.opt("server_name"))))
    }
}

/** Copy the dependency chain only. Never import a subscription's global DNS, routes, files or detours. */
private fun binding(resolver: Any?, source: JSONArray?, metadata: Boolean): JSONObject {
    val servers = source ?: throw NodeDnsError(MISSING)
    checkDns(servers.length() in 1..256, MISSING)
    val used = mutableSetOf<String>()
    val selected = JSONArray()
    var next = checkedTag(resolver)
    while (true) {
        checkDns(used.add(next), "节点 DNS 存在循环引用，请改用独立的直连引导 DNS")
        checkDns(used.size <= 8)
        val server = (0 until servers.length()).mapNotNull { servers.optJSONObject(it) }.singleOrNull { it.opt("tag") == next }
            ?: throw NodeDnsError(MISSING)
        if (metadata) checkDns(servers.opt(selected.length()) === server)
        validateServer(server)
        selected.put(server)
        if (!server.has("domain_resolver")) break
        next = checkedTag(server.opt("domain_resolver"))
    }
    if (metadata) checkDns(servers.length() == selected.length())
    return JSONObject().put("resolver", resolver).put("servers", selected)
}

private fun checkedMetadata(value: Any?): JSONObject {
    if (value !is JSONObject || !value.only("resolver", "servers")) throw NodeDnsError(UNSAFE)
    return binding(value.opt("resolver"), value.optJSONArray("servers"), true)
}

private data class Policy(val name: String, val prefix: String, val target: Any?) {
    fun matches(host: String): Boolean = when (prefix) {
        "+." -> host == name || host.endsWith(".$name")
        "*." -> host.substringAfter('.', "") == name
        "." -> host.endsWith(".$name")
        else -> host == name
    }
}

private fun clashBinding(value: Any?): JSONObject {
    val text = when (value) {
        is String -> value
        is List<*> -> (value.firstOrNull() as? String)?.takeIf { first -> value.all { it is String && it == first } }
        else -> null
    } ?: throw NodeDnsError(UNSAFE)
    checkDns(text.length <= 512)
    val endpoint = text.trim()
    val uri = runCatching { URI(if ("://" in endpoint) endpoint else "udp://$endpoint") }.getOrNull() ?: throw NodeDnsError(UNSAFE)
    val type = uri.scheme.lowercase()
    val host = uri.host?.removeSurrounding("[", "]")?.lowercase() ?: throw NodeDnsError(UNSAFE)
    checkDns(uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null &&
        !uri.rawAuthority.endsWith(':') && (uri.rawPath.isNullOrEmpty() || type == "https" && uri.rawPath == "/dns-query"))
    val port = if (uri.port != -1) uri.port else when (type) { "https" -> 443; "tls" -> 853; else -> 53 }
    val server = JSONObject().put("tag", "source").put("type", type).put("server", host).put("server_port", port)
    if (type == "https") server.put("path", "/dns-query")
    return binding("source", JSONArray().put(server), true)
}

internal class NodeDnsImport(
    private val servers: JSONArray? = null,
    clash: Map<*, *>? = null,
) {
    private val fallback = clash?.get("proxy-server-nameserver")?.takeUnless {
        (it is List<*> && it.isEmpty()) || (it is String && it.isBlank())
    }
    private val policies: List<Policy>
    var skipped = false
        private set

    init {
        val source = clash?.get(if (fallback == null) "nameserver-policy" else "proxy-server-nameserver-policy")
        checkDns(source == null || source is Map<*, *> && source.size <= 256)
        policies = (source as? Map<*, *>)?.entries.orEmpty().mapNotNull { (key, target) ->
            val text = (key as? String)?.trim()?.lowercase()?.removeSuffix(".").orEmpty()
            val prefix = listOf("+.", "*.", ".").firstOrNull { text.startsWith(it) }.orEmpty()
            val domain = text.removePrefix(prefix)
            if (!validDomain(domain)) {
                skipped = true
                null
            } else Policy(domain, prefix, target)
        }.sortedWith(compareByDescending<Policy> { it.name.length }.thenBy { when (it.prefix) { "" -> 0; "*." -> 1; "." -> 2; else -> 3 } })
        checkDns(policies.distinctBy { it.prefix + it.name }.size == policies.size, "节点 DNS 策略存在重复域名")
    }

    fun attach(node: JSONObject) {
        checkDns(!node.has(NODE_DNS) || !node.has("domain_resolver"))
        val value = when {
            node.has(NODE_DNS) -> checkedMetadata(node.opt(NODE_DNS))
            node.has("domain_resolver") -> binding(node.remove("domain_resolver"), servers, false)
            else -> {
                val host = nodeDomain(node.getString("server"))?.takeIf(::validDomain) ?: return
                val rule = policies.firstOrNull { it.matches(host) }
                if (rule != null) clashBinding(rule.target) else clashBinding(fallback ?: return)
            }
        }
        node.put(NODE_DNS, value)
    }
}

/** Scope DNS references to one subscription and deduplicate servers after remapping dependencies. */
internal class SubscriptionDns(private val prefix: String, private val servers: JSONArray) {
    private val registered = mutableListOf<JSONObject>()
    private fun remap(reference: Any?, tag: String): Any =
        if (reference is JSONObject) reference.put("server", tag) else tag

    fun expand(node: JSONObject) {
        if (!node.has(NODE_DNS)) return
        val meta = checkedMetadata(node.remove(NODE_DNS))
        val chain = meta.getJSONArray("servers")
        var next = "bootstrap-dns"
        for (index in chain.length() - 1 downTo 0) {
            val server = chain.getJSONObject(index)
            server.remove("tag")
            if (server.has("domain_resolver") || nodeDomain(server.getString("server")) != null)
                server.put("domain_resolver", remap(server.opt("domain_resolver"), next))
            var id = registered.indexOfFirst { ConfigMergePatch.equal(it, server) }
            if (id < 0) {
                id = registered.size
                checkDns(id < 256)
                registered.add(server)
                servers.put(JSONObject(server.toString()).put("tag", "${prefix}dns-$id"))
            }
            next = "${prefix}dns-$id"
        }
        node.put("domain_resolver", remap(meta.get("resolver"), next))
    }
}
