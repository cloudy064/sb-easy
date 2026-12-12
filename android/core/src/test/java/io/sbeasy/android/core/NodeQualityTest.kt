package io.sbeasy.android.core

import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NodeQualityTest {
    @Test fun scoreIncludesFailuresSpeedAndJitterAndCapsTheWindow() {
        var quality = NodeQuality(emptyList()).next(NodeHealthResult("A", 100))
        assertEquals(99, quality.score)
        quality = quality.next(NodeHealthResult("A", 1100))
        assertEquals(78, quality.score)
        quality = quality.next(NodeHealthResult("A", 75, httpStatus = 403))
        assertEquals(52, quality.score)
        assertEquals(2, quality.successes)
        repeat(9) { quality = quality.next(NodeHealthResult("A", null)) }
        assertEquals(10, quality.samples)
        assertEquals(0, quality.score)
    }

    @Test fun groupsAndNetworksStayIsolatedAndEventsSurviveHandover() {
        val wifi = HealthNetwork(AccessTransport.WIFI, 1)
        val first = mapOf("default" to listOf(NodeHealthResult("A", 40)), "video" to listOf(NodeHealthResult("A", null)))
        val current = HealthSnapshot().withMeasurements(first, wifi, 1)
        val records = List(23) { AutoSwitch(it.toLong(), "video", wifi.transport, "A", "B", SwitchReason.FASTER, SwitchOutcome.VERIFIED) }
        val second = current.withMeasurements(first, wifi, 1, events = records)
        assertEquals(2, second.byGroup.getValue("default").single().quality!!.successes)
        assertEquals(0, second.byGroup.getValue("video").single().quality!!.successes)
        val latest = second.withMeasurements(first, HealthNetwork(AccessTransport.CELLULAR, 2), 1)
        assertEquals(1, latest.byGroup.getValue("video").single().quality!!.samples)
        assertEquals(20, latest.switches.size)
        assertEquals(22L, latest.switches.first().timestamp)
        assertEquals(1, second.withMeasurements(first, wifi, 2).byGroup.getValue("default").single().quality!!.samples)
    }

    @Test fun siteInputsExcludeCredentialsPrivateAddressesAndSecretParameters() {
        assertEquals("https://example.com/help", siteUrl(" example.com/help?token=secret#data "))
        for (value in listOf("https://user@example.org", "https://127.0.0.1", "http://example.org", "https://intra.local",
            "https://[::1]", "https://localhost", "https://example.org:8443", "https://host.home.arpa", "test\n.org")) {
            assertTrue(value, runCatching { siteUrl(value) }.isFailure)
        }
    }

    @Test fun independentApiReturnsActualHttpStatusAndNeverFallsBackToDelay() = runBlocking {
        MockWebServer().use { server ->
            server.start()
            val api = LoopbackHealthApi(server.port, "test-secret-012345678901234567890123")
            for (code in listOf(204, 301, 403, 429, 503)) {
                server.enqueue(MockResponse().setBody(JSONObject().put("status", code).put("delay", 64).toString()))
                val result = api.probe("tag / 东", "https://example.com/help?secret=value", 1900, "local")
                assertEquals(code, result.httpStatus)
                assertEquals(code == 204, result.healthy)
                val call = server.takeRequest()
                assertEquals("POST", call.method)
                assertEquals(listOf("proxies", "tag / 东", "sb-site"), call.requestUrl!!.pathSegments)
                assertEquals("Bearer test-secret-012345678901234567890123", call.getHeader("Authorization"))
                val body = JSONObject(call.body.readUtf8())
                assertEquals("local", body.getString("group"))
                assertEquals("https://example.com/help", body.getString("url"))
            }
            server.enqueue(MockResponse().setBody("{\"delay\":17}"))
            assertFalse(api.probe("node", "https://example.com", 1000, "local").healthy)
            assertEquals(6, server.requestCount)
        }
    }
}
