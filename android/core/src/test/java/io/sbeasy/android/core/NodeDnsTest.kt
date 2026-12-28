package io.sbeasy.android.core

import java.io.File
import okio.ByteString.Companion.encodeUtf8
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NodeDnsTest {
    private val yaml = """
        dns:
          nameserver-policy:
            "+.nodes.example.test": tcp://resolver.example.test:8053
        proxies:
          - { name: Node-A, type: socks5, server: a.nodes.example.test, port: 1080 }
          - { name: Node-B, type: socks5, server: b.other.example.test, port: 1081 }
    """.trimIndent()

    private fun subscription(source: String = yaml, id: String = "11111111-2222-3333-4444-555555555555") =
        LocalSubscription(id, "Test", source, false, intervalMinutes = 0,
            nodes = SubscriptionParser.parse(source).nodes.map { it.toString() })

    private fun render(vararg subscriptions: LocalSubscription): JSONObject {
        val base = SubscriptionParser.baseConfig(subscriptions.toList()).content
        return JSONObject(LocalRouting.render(base, LocalRouting.defaults(base), includeGeoRules = false).content)
    }
    private fun JSONObject.server(tag: String): JSONObject {
        val servers = getJSONObject("dns").getJSONArray("servers")
        return (0 until servers.length()).map { servers.getJSONObject(it) }.single { it.optString("tag") == tag }
    }

    @Test fun clashBindsOnlyMatchedNodesAndPreservesBootstrapAfterLocalRouting() {
        val root = render(subscription())
        val nodes = root.getJSONArray("outbounds")
        val tag = nodes.getJSONObject(0).getString("domain_resolver")
        assertFalse(nodes.getJSONObject(1).has("domain_resolver"))
        val server = root.server(tag)
        assertEquals("tcp", server.getString("type"))
        assertEquals(8053, server.getInt("server_port"))
        assertEquals("resolver.example.test", server.getString("server"))
        assertFalse(server.has("detour"))
        assertEquals("bootstrap-dns", server.getString("domain_resolver"))
        assertFalse(root.server("bootstrap-dns").has("detour"))
        assertNotEquals(tag, dnsTag(root.getJSONObject("route").get("default_domain_resolver")))
        assertNotEquals(tag, root.getJSONObject("dns").getString("final"))
        assertFalse(root.toString().contains(NODE_DNS))
        System.getenv("SB_EASY_ROUTING_FIXTURE_DIR")?.let { folder ->
            File(folder).mkdirs()
            File(folder, "node-dns.json").writeText(root.toString())
        }
    }

    @Test fun suffixBoundariesCaseIpAndExactOverrides() {
        val extra = """
            dns:
              nameserver-policy:
                "+.NODES.EXAMPLE.test.": tcp://resolver.example.test:8053
                a.nodes.example.test: ["tls://exact.example.test"]
                "geosite:unrelated": ignored
            proxies:
              - { name: A, type: socks5, server: A.Nodes.example.test., port: 1080 }
              - { name: B, type: socks5, server: nodes.example.test, port: 1081 }
              - { name: C, type: socks5, server: a.badnodes.example.test, port: 1082 }
              - { name: D, type: socks5, server: 192.0.2.1, port: 1083 }
              - { name: E, type: socks5, server: sub.a.nodes.example.test, port: 1084 }
        """.trimIndent()
        assertTrue(SubscriptionParser.parse(extra).issues.single().reason.contains("DNS"))
        val root = render(subscription(extra))
        val nodes = root.getJSONArray("outbounds")
        val exact = root.server(nodes.getJSONObject(0).getString("domain_resolver"))
        assertEquals("exact.example.test", exact.getString("server"))
        assertEquals(853, exact.getInt("server_port"))
        assertEquals(nodes.getJSONObject(1).getString("domain_resolver"), nodes.getJSONObject(4).getString("domain_resolver"))
        for (index in 2..3) assertFalse(nodes.getJSONObject(index).has("domain_resolver"))
    }

    @Test fun proxyPolicyNeedsProxyNameserverAndNeverAffectsAnotherSubscription() {
        val extra = yaml.replace("dns:", """dns:
  proxy-server-nameserver: ["https://fallback.example.test/dns-query"]
  proxy-server-nameserver-policy:
    "*.nodes.example.test": 192.0.2.9""")
        val root = render(subscription(extra), subscription(yaml, "22222222-2222-3333-4444-555555555555"))
        val nodes = root.getJSONArray("outbounds")
        fun dns(index: Int) = root.server(nodes.getJSONObject(index).getString("domain_resolver"))
        assertEquals("192.0.2.9", dns(0).getString("server"))
        assertFalse(dns(0).has("domain_resolver"))
        assertEquals("fallback.example.test", dns(1).getString("server"))
        assertEquals("/dns-query", dns(1).getString("path"))
        assertEquals("resolver.example.test", dns(2).getString("server"))
        assertFalse(nodes.getJSONObject(3).has("domain_resolver"))
        val noProxyList = extra.replace("  proxy-server-nameserver: [\"https://fallback.example.test/dns-query\"]\n", "")
        assertTrue(ConfigMergePatch.equal(render(subscription(noProxyList)), render(subscription(yaml))))
    }

    private val json = """
        {"dns":{"servers":[
          {"tag":"source","type":"tcp","server":"lookup.example.test","server_port":8053,
           "domain_resolver":{"server":"root","strategy":"ipv4_only"}},
          {"tag":"root","type":"udp","server":"192.0.2.8"},
          {"tag":"unused","type":"https","server":"ignore.example.test","detour":"site"}]},
         "outbounds":[
          {"tag":"Node-A","type":"socks","server":"a.nodes.example.test","server_port":1080,
           "domain_resolver":{"server":"source","strategy":"prefer_ipv4","disable_cache":true}},
          {"tag":"Node-B","type":"http","server":"b.other.example.test","server_port":1081,"domain_resolver":"source"}]}
    """.trimIndent()

    @Test fun base64WrappedFullSubscriptionsRetainTheSameDnsBindings() {
        for (source in listOf(yaml, json)) {
            val encoded = source.encodeUtf8().base64()
            assertTrue(ConfigMergePatch.equal(render(subscription(source)), render(subscription(encoded))))
        }
    }

    @Test fun explicitReferencesRoundTripWithOnlyTheirDependencies() {
        val original = subscription(json)
        val stored = LocalSubscription.fromJson(original.json())
        val preferences = PortablePreferences(listOf(stored), null, null)
        for (encoded in listOf(PreferencesPayload.encode(preferences), CrossPlatformPreferences.encode(listOf(stored), null, false))) {
            assertFalse(encoded.contains("ignore.example.test"))
            val imported = PreferencesPayload.decode(encoded).subscriptions.single()
            val root = render(imported)
            val nodes = root.getJSONArray("outbounds")
            val resolver = nodes.getJSONObject(0).getJSONObject("domain_resolver")
            assertEquals("prefer_ipv4", resolver.getString("strategy"))
            assertTrue(resolver.getBoolean("disable_cache"))
            val tag = nodes.getJSONObject(1).getString("domain_resolver")
            assertEquals(tag, resolver.getString("server"))
            val server = root.server(tag)
            assertEquals("lookup.example.test", server.getString("server"))
            val parent = server.getJSONObject("domain_resolver")
            assertEquals("ipv4_only", parent.getString("strategy"))
            assertEquals("192.0.2.8", root.server(parent.getString("server")).getString("server"))
            assertFalse(root.toString().contains(NODE_DNS))
        }
    }

    @Test fun rejectUnsafeMissingAmbiguousAndCyclicImportsWithoutPrintingInput() {
        for (endpoint in listOf(
            "tcp://127.0.0.1:8053", "tcp://192.168.0.1", "tcp://169.254.169.254",
            "tcp://[::1]", "udp://127.1", "tcp://private.local", "https://dns.example.test/unexpected",
            "tcp://dns.example.test:70000", "https://dns.example.test/dns-query#Proxy",
            "[1.1.1.1, 8.8.8.8]",
        )) {
            val error = assertThrows(NodeDnsError::class.java) { subscription(yaml.replace("tcp://resolver.example.test:8053", endpoint)) }
            assertFalse(error.message.orEmpty().contains(endpoint))
        }
        for (invalid in listOf(
            json.replace("\"tag\":\"root\"", "\"tag\":\"source\""),
            json.replace("\"tag\":\"root\"", "\"tag\":\"missing\""),
            json.replace("\"server\":\"root\"", "\"server\":\"source\""),
            json.replace("\"server_port\":8053", "\"detour\":\"Node-A\""),
            json.replace("\"server_port\":8053", "\"server_port\":42.3"),
            json.replace("\"disable_cache\":true", "\"unexpected\":true"),
        )) assertThrows(NodeDnsError::class.java) { subscription(invalid) }
        val forged = JSONObject(subscription().nodes.first())
        forged.getJSONObject(NODE_DNS).getJSONArray("servers").getJSONObject(0).put("detour", "Node-A")
        assertThrows(NodeDnsError::class.java) { SubscriptionParser.parse(JSONArray().put(forged).toString()) }
        assertThrows(NodeDnsError::class.java) { render(subscription().copy(nodes = listOf(forged.toString()))) }
    }

    private fun managed(): JSONObject = JSONObject("""
        {"dns":{"servers":[
            {"type":"udp","tag":"boot","server":"192.0.2.5"},
            {"type":"tcp","tag":"special","server":"resolver.example.test","server_port":8053,"domain_resolver":"boot"},
            {"type":"https","tag":"web","server":"192.0.2.12","detour":"group"}],
            "rules":[
              {"domain_suffix":["nodes.example.test"],"action":"route","server":"special"},
              {"domain_suffix":["other.example.test"],"server":"web"},
              {"domain_suffix":["third.example.test"],"server":"special","query_type":["A"]}]},
         "outbounds":[
            {"type":"socks","tag":"A","server":"a.nodes.example.test","server_port":1080},
            {"type":"http","tag":"B","server":"b.other.example.test","server_port":1081},
            {"type":"socks","tag":"C","server":"c.third.example.test","server_port":1082},
            {"type":"selector","tag":"group","outbounds":["B","A"]}],
         "route":{"default_domain_resolver":{"server":"boot","strategy":"prefer_ipv6"},"final":"group"}}
    """.trimIndent())

    private fun managedRender(source: JSONObject): JSONObject {
        val content = source.toString()
        return JSONObject(LocalRouting.render(content, LocalRouting.defaults(content)).content)
    }

    private fun checkManagedFixture(source: JSONObject, filename: String) {
        val rendered = managedRender(source)
        val original = source.getJSONArray("outbounds").getJSONObject(0).get("domain_resolver")
        val nodes = rendered.getJSONArray("outbounds")
        assertEquals("a.nodes.example.test", nodes.getJSONObject(0).getString("server"))
        assertEquals("b.other.example.test", nodes.getJSONObject(1).getString("server"))
        assertTrue(ConfigMergePatch.equal(original, nodes.getJSONObject(0).get("domain_resolver")))
        assertFalse(nodes.getJSONObject(1).has("domain_resolver"))
        assertTrue(ConfigMergePatch.equal(source.getJSONObject("route").get("default_domain_resolver"),
            rendered.getJSONObject("route").get("default_domain_resolver")))
        val server = rendered.server(requireNotNull(dnsTag(original)))
        assertEquals("tcp", server.getString("type"))
        assertEquals("resolver.example.test", server.getString("server"))
        assertEquals(8053, server.getInt("server_port"))
        assertFalse(rendered.getJSONObject("dns").getJSONArray("rules").toString().contains("nodes.example.test"))
        System.getenv("SB_EASY_ROUTING_FIXTURE_DIR")?.let { folder ->
            File(folder).mkdirs()
            File(folder, filename).writeText(rendered.toString())
        }
    }

    @Test fun managedExplicitNodeResolverSurvivesRebuiltWebsiteRules() {
        val source = managed()
        val nodes = source.getJSONArray("outbounds")
        nodes.remove(2)
        nodes.getJSONObject(0).put("domain_resolver", JSONObject().put("server", "special").put("strategy", "prefer_ipv4"))
        nodes.getJSONObject(1).put("type", "socks")
        val dns = source.getJSONObject("dns")
        dns.getJSONArray("servers").remove(2)
        dns.put("rules", JSONArray().put(dns.getJSONArray("rules").getJSONObject(0)))
        val route = source.getJSONObject("route")
        route.getJSONObject("default_domain_resolver").put("strategy", "prefer_ipv4")
        route.put("rule_set", JSONArray("""[
            {"type":"inline","tag":"geosite-private","rules":[{"domain_suffix":"lan"}]},
            {"type":"inline","tag":"geosite-cn","rules":[{"domain_suffix":"other.test"}]},
            {"type":"inline","tag":"geoip-cn","rules":[{"ip_cidr":"192.0.2.0/24"}]}
        ]"""))
        checkManagedFixture(source, "managed-node-dns.json")
    }

    @Test fun managedCServerResolverSurvivesAndroidOverlay() {
        val source = System.getenv("SB_EASY_ROUTING_FIXTURE_DIR")?.let { File(it, "c-node-dns.json") }
        org.junit.Assume.assumeTrue("Generate the C renderer fixture to run the cross-platform test", source?.isFile == true)
        checkManagedFixture(JSONObject(requireNotNull(source).readText()), "managed-c-node-dns.json")
    }

    @Test fun managedRulesAreMatchedBeforeGroupRoutingAndNeverCopiedToOrdinaryQueries() {
        val source = managed()
        val rendered = managedRender(source)
        val nodes = rendered.getJSONArray("outbounds")
        assertEquals("special", nodes.getJSONObject(0).getString("domain_resolver"))
        assertFalse(source.getJSONArray("outbounds").getJSONObject(0).has("domain_resolver"))
        assertEquals("boot", rendered.server("special").getString("domain_resolver"))
        for (index in 1..3) assertFalse(nodes.getJSONObject(index).has("domain_resolver"))
        assertFalse(rendered.getJSONObject("dns").getJSONArray("rules").toString().contains("special"))
        assertTrue(ConfigMergePatch.equal(source.getJSONObject("route").get("default_domain_resolver"),
            rendered.getJSONObject("route").get("default_domain_resolver")))
        val explicit = JSONObject().put("server", "boot").put("strategy", "ipv4_only")
        source.getJSONArray("outbounds").getJSONObject(0).put("domain_resolver", explicit)
        assertTrue(ConfigMergePatch.equal(explicit, managedRender(source).getJSONArray("outbounds").getJSONObject(0).get("domain_resolver")))
    }

    @Test fun mixedManagedPoolKeepsDedicatedDnsOffOrdinaryNodesAfterSelectionChange() {
        // Routing takes only a node's tag, type and server. No authentication data is needed.
        val source = managed()
        val nodes = JSONArray()
        fun add(type: String, suffix: String, count: Int) {
            repeat(count) {
                val id = "node-${nodes.length()}"
                nodes.put(JSONObject().put("type", type).put("tag", id).put("server", "$id.$suffix"))
            }
        }
        add("shadowsocks", "nodes.example.test", 34)
        add("vmess", "nodes.example.test", 3)
        add("http", "other.example.test", 39)
        add("shadowsocks", "badnodes.example.test", 1)
        add("vmess", "third.example.test", 1)
        source.put("outbounds", nodes)
        source.getJSONObject("route").put("final", "node-0")
        source.getJSONObject("dns").getJSONArray("servers").remove(2)
        source.getJSONObject("dns").getJSONArray("rules").remove(1)
        val content = source.toString()
        val policy = LocalRouting.defaults(content)
        for (selected in listOf("node-0", "node-34", "node-37")) {
            val rendered = JSONObject(LocalRouting.render(content, policy.copy(defaultOutbound = selected)).content)
            val actual = rendered.getJSONArray("outbounds")
            for (i in 0 until nodes.length()) {
                val node = actual.getJSONObject(i)
                if (i < 37) assertEquals("special", node.getString("domain_resolver"))
                else assertFalse(node.has("domain_resolver"))
            }
            assertEquals("boot", dnsTag(rendered.getJSONObject("route").get("default_domain_resolver")))
        }
    }

    @Test fun missingBootstrapIsFilledOnlyOnTheSelectedDirectTransport() {
        val source = managed()
        source.server("special").remove("domain_resolver")
        source.server("web").put("server", "web.example.test")
        for (explicit in listOf(false, true)) {
            if (explicit) source.getJSONArray("outbounds").getJSONObject(0).put("domain_resolver", "special")
            val rendered = managedRender(source)
            assertEquals("special", rendered.getJSONArray("outbounds").getJSONObject(0).getString("domain_resolver"))
            assertEquals("boot", dnsTag(rendered.server("special").get("domain_resolver")))
            assertFalse(rendered.server("web").has("domain_resolver"))
        }
    }

    @Test fun missingReferencesAndLoopsThroughDnsOrSelectorAreRejected() {
        val source = managed()
        val node = source.getJSONArray("outbounds").getJSONObject(0)
        node.put("domain_resolver", "missing")
        assertTrue(assertThrows(NodeDnsError::class.java) { managedRender(source) }.message.orEmpty().contains("缺失"))
        node.put("domain_resolver", "web")
        assertTrue(assertThrows(NodeDnsError::class.java) { managedRender(source) }.message.orEmpty().contains("循环"))
        node.put("domain_resolver", "special")
        source.server("special").put("domain_resolver", "special")
        assertTrue(assertThrows(NodeDnsError::class.java) { managedRender(source) }.message.orEmpty().contains("循环"))
    }

    @Test fun coreErrorsDistinguishNodeAndBootstrapWithoutDisclosingNames() {
        val diagnostics = NodeDnsDiagnostics(managedRender(managed()).toString())
        for ((reason, expected) in mapOf("empty result" to "可用 IP", "REFUSED" to "拒绝", "i/o timeout" to "超时")) {
            val message = diagnostics.describe("dns: lookup failed for a.nodes.example.test: $reason")
            assertTrue(message.contains("代理节点"))
            assertTrue(message.contains(expected))
            assertFalse(message.contains("example.test"))
        }
        assertTrue(diagnostics.describe("lookup failed for resolver.example.test: empty result").contains("解析器"))
        val ordinary = "lookup failed for website.example.test: empty result"
        assertEquals(ordinary, diagnostics.describe(ordinary))
    }
}
