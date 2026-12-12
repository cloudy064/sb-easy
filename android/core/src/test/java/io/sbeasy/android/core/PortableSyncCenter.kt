package io.sbeasy.android.core

import java.io.Closeable
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONObject

/** Loopback only, with the same opaque envelope and revision rules as the center. */
internal class PortableSyncCenter : Closeable {
    private val fixture = JSONObject(java.io.File(System.getProperty("sb.testdata"), "preferences-portable-v1.json").readText())
    val password get() = fixture.getString("passphrase").toCharArray()
    val payload get() = JSONObject(fixture.getJSONObject("payload").toString())
    private val server = MockWebServer()
    val client: PreferencesSyncClient
    @Volatile var revision = 0
    @Volatile var envelope: String? = null
    @Volatile var conflict = false
    @Volatile var offline = false
    @Volatile var expired = false
    @Volatile var writes = 0

    fun publishFixture() {
        envelope = fixture.getJSONObject("envelope").toString()
        revision++
    }

    fun publish(body: JSONObject?) {
        envelope = body?.let { PreferencesEnvelope.encrypt(it.toString(), password) }
        revision++
    }

    init {
        val certificate = HeldCertificate.Builder().commonName("localhost").addSubjectAlternativeName("localhost").build()
        val serverTls = HandshakeCertificates.Builder().heldCertificate(certificate).build()
        val clientTls = HandshakeCertificates.Builder().addTrustedCertificate(certificate.certificate).build()
        server.useHttps(serverTls.sslSocketFactory(), false)
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val response = MockResponse()
                if (request.path == "/api/auth/login") return response.setBody("""{"token":"test-session"}""")
                if (expired || request.getHeader("Authorization") != "Bearer test-session") return response.setResponseCode(401)
                if (request.path != "/api/auth/preferences/portable-personal-v1") return response.setResponseCode(403)
                if (offline) return response.setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST)
                if (request.method == "PUT") {
                    writes++
                    if (conflict || request.getHeader("If-Match") != "\"$revision\"") return response.setResponseCode(409)
                    envelope = request.body.readUtf8()
                    revision++
                } else if (request.method != "GET") return response.setResponseCode(405)
                if (revision == 0) return response.setResponseCode(404)
                return response.setBody(JSONObject().put("revision", revision)
                    .put("envelope", envelope?.let(::JSONObject) ?: JSONObject.NULL).put("deleted", envelope == null).toString())
            }
        }
        server.start()
        val transport = OkHttpClient.Builder().sslSocketFactory(clientTls.sslSocketFactory(), clientTls.trustManager).build()
        client = PreferencesSyncClient(server.url("/").toString(), transport)
        client.login("test", "fixture-only")
    }

    override fun close() {
        client.close()
        server.shutdown()
    }
}
