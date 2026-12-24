package com.roadshield.core.warp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.time.Instant
import java.util.Base64

class WarpRegistrationTest {
    private val sampleResponse = responseJson()

    private fun responseJson(
        ipv4: String = "172.16.0.2",
        ipv6: String = "2606:4700:110:8a36:df92:102a:9602:fa18",
        peerKey: String = WARP_PEER_KEY,
        clientId: String = "AAAABBBBCCCCDDDD",
    ): String =
        """
        {
          "id": "test-id",
          "client_id": "$clientId",
          "config": {
            "interface": {
              "addresses": {
                "v4": "$ipv4",
                "v6": "$ipv6"
              }
            },
            "peers": [
              {
                "public_key": "$peerKey",
                "endpoint": {"v4": "162.159.192.1:2408"}
              }
            ]
          }
        }
        """.trimIndent()

    private fun base64(bytes: IntArray): String = Base64.getEncoder().encodeToString(ByteArray(bytes.size) { bytes[it].toByte() })

    private inner class ScriptedClient(
        private val handler: (Request, Int) -> Response,
    ) {
        val requests = mutableListOf<Request>()
        val calls: Int get() = requests.size
        val client: OkHttpClient =
            OkHttpClient
                .Builder()
                .addInterceptor(
                    Interceptor { chain ->
                        val request = chain.request()
                        val index = requests.size
                        requests += request
                        handler(request, index)
                    },
                ).build()
    }

    private fun okResponse(
        request: Request,
        body: String = sampleResponse,
    ): Response =
        Response
            .Builder()
            .request(request)
            .protocol(Protocol.HTTP_1_1)
            .code(200)
            .message("OK")
            .body(body.toResponseBody(JSON_MEDIA_TYPE))
            .build()

    private fun errorResponse(
        request: Request,
        code: Int,
        body: String,
    ): Response =
        Response
            .Builder()
            .request(request)
            .protocol(Protocol.HTTP_1_1)
            .code(code)
            .message("Error")
            .body(body.toResponseBody(JSON_MEDIA_TYPE))
            .build()

    private fun registrar(
        scripted: ScriptedClient,
        sleeps: MutableList<Long>,
        clockMs: Long = CLOCK_MS,
    ): CloudflareWarpRegistrar =
        CloudflareWarpRegistrar(
            httpClient = scripted.client,
            clockMs = { clockMs },
            sleepMs = { sleeps += it },
        )

    @Test
    fun `parses registration response and derives reserved bytes`() {
        val registration =
            CloudflareWarpRegistrar.parseRegistrationResponse(
                json = sampleResponse,
                privateKeyBase64 = "test-private-key",
                publicKeyBase64 = "test-public-key",
            )
        assertEquals("test-private-key", registration.privateKeyBase64)
        assertEquals("test-public-key", registration.publicKeyBase64)
        assertEquals("172.16.0.2", registration.ipv4Address)
        assertEquals("2606:4700:110:8a36:df92:102a:9602:fa18", registration.ipv6Address)
        assertEquals(WARP_PEER_KEY, registration.peerPublicKey)
        assertEquals(44, registration.peerPublicKey.length)
        assertEquals("AAAABBBBCCCCDDDD", registration.clientIdBase64)
        // "AAAA" base64 decodes to 0x00 0x00 0x00
        assertEquals(listOf(0, 0, 0), registration.reserved)
    }

    @Test
    fun `reads client_id from config as in Cloudflare API response`() {
        val json =
            """
            {
              "config": {
                "client_id": "AAAABBBBCCCCDDDD",
                "interface": {
                  "addresses": {
                    "v4": "172.16.0.2",
                    "v6": "2606:4700::1"
                  }
                },
                "peers": [
                  {"public_key": "$WARP_PEER_KEY"}
                ]
              }
            }
            """.trimIndent()
        val registration = CloudflareWarpRegistrar.parseRegistrationResponse(json, "a", "b")
        assertEquals("AAAABBBBCCCCDDDD", registration.clientIdBase64)
        assertEquals(listOf(0, 0, 0), registration.reserved)
        assertEquals("2606:4700::1", registration.ipv6Address)
    }

    @Test
    fun `reserved bytes support url safe base64 and unsigned values`() {
        val bytes = intArrayOf(0x00, 0xAB, 0xFF, 0x10)
        val standard = base64(bytes)
        assertEquals(listOf(0, 171, 255), CloudflareWarpRegistrar.reservedFromClientId(standard))
        val urlSafe = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(bytes.size) { bytes[it].toByte() })
        assertEquals(listOf(0, 171, 255), CloudflareWarpRegistrar.reservedFromClientId(urlSafe))
    }

    @Test
    fun `reserved bytes reject empty short invalid and oversized client ids`() {
        listOf("", "   ", "AAA=", "AA==", "AQ==").forEach { clientId ->
            val error = runCatching { CloudflareWarpRegistrar.reservedFromClientId(clientId) }.exceptionOrNull()
            assertTrue("should reject client_id '$clientId'", error is WarpRegistrationException)
        }
        val tooLong = "A".repeat(129)
        val tooLongError = runCatching { CloudflareWarpRegistrar.reservedFromClientId(tooLong) }.exceptionOrNull()
        assertTrue(tooLongError is WarpRegistrationException)
        assertEquals("client_id is too long", tooLongError?.message)
        assertFalse(tooLongError?.message.orEmpty().contains(tooLong))

        val invalidBase64 = "SECRET_MARKER_not_base64@@@"
        val invalidError = runCatching { CloudflareWarpRegistrar.reservedFromClientId(invalidBase64) }.exceptionOrNull()
        assertTrue(invalidError is WarpRegistrationException)
        assertEquals("client_id is not valid base64", invalidError?.message)
        assertFalse(invalidError?.message.orEmpty().contains("SECRET_MARKER"))

        val responseError =
            runCatching {
                CloudflareWarpRegistrar.parseRegistrationResponse(responseJson(clientId = "AAA="), "a", "b")
            }.exceptionOrNull()
        assertTrue(responseError is WarpRegistrationException)
    }

    @Test
    fun `peer public key accepts flexible base64 and normalizes to 32 bytes`() {
        val urlSafe = WARP_PEER_KEY.replace('+', '-').replace('/', '_').trimEnd('=')
        assertFalse(urlSafe.contains('+') || urlSafe.contains('/') || urlSafe.contains('='))
        val registration =
            CloudflareWarpRegistrar.parseRegistrationResponse(
                json = responseJson(peerKey = urlSafe),
                privateKeyBase64 = "a",
                publicKeyBase64 = "b",
            )
        assertEquals(WARP_PEER_KEY, registration.peerPublicKey)
        assertEquals(44, registration.peerPublicKey.length)
    }

    @Test
    fun `rejects invalid or missing peer public key`() {
        val badKeys =
            listOf(
                "",
                "   ",
                "SECRET_MARKER@@@",
                Base64.getEncoder().encodeToString(ByteArray(31)),
                Base64.getEncoder().encodeToString(ByteArray(33)),
                "A".repeat(65),
            )
        badKeys.forEach { key ->
            val error =
                runCatching {
                    CloudflareWarpRegistrar.parseRegistrationResponse(responseJson(peerKey = key), "a", "b")
                }.exceptionOrNull()
            assertTrue("should reject peer key '$key'", error is WarpRegistrationException)
            if (key.isNotBlank()) {
                assertFalse(error?.message.orEmpty().contains(key.trim()))
            }
        }
    }

    @Test
    fun `rejects invalid or missing ip addresses without dns resolution`() {
        val badV4 =
            listOf(
                "",
                "   ",
                "999.1.1.1",
                "172.16.0",
                "172.16.0.2/32",
                "172.16.0.256",
                "example.com",
            )
        badV4.forEach { ipv4 ->
            val error =
                runCatching {
                    CloudflareWarpRegistrar.parseRegistrationResponse(responseJson(ipv4 = ipv4), "a", "b")
                }.exceptionOrNull()
            assertTrue("should reject IPv4 '$ipv4'", error is WarpRegistrationException)
            if (ipv4.isNotBlank()) {
                assertFalse(error?.message.orEmpty().contains(ipv4.trim()))
            }
        }
        val badV6 =
            listOf(
                "",
                "   ",
                "2606:4700:::1",
                "2606:4700:110:8a36:df92:102a:9602:fa18:1",
                "2606:4700:110:8a36:df92:102a:9602",
                "2606:4700:110:8a36:df92:102a:9602:fa18/128",
                "2606:4700:110:8a36:df92:102a:9602:zzzz",
                "example.com",
                "2606:4700::1%eth0",
                "[2606:4700::1]",
                "2606:4700:110:8a36:df92:102a:9602:192.0.2.999",
            )
        badV6.forEach { ipv6 ->
            val error =
                runCatching {
                    CloudflareWarpRegistrar.parseRegistrationResponse(responseJson(ipv6 = ipv6), "a", "b")
                }.exceptionOrNull()
            assertTrue("should reject IPv6 '$ipv6'", error is WarpRegistrationException)
            if (ipv6.isNotBlank()) {
                assertFalse(error?.message.orEmpty().contains(ipv6.trim()))
            }
        }

        val compressed =
            CloudflareWarpRegistrar.parseRegistrationResponse(
                responseJson(ipv6 = "2606:4700::1"),
                "a",
                "b",
            )
        assertEquals("2606:4700::1", compressed.ipv6Address)
        val embedded =
            CloudflareWarpRegistrar.parseRegistrationResponse(
                responseJson(ipv6 = "::ffff:192.0.2.1"),
                "a",
                "b",
            )
        assertEquals("::ffff:192.0.2.1", embedded.ipv6Address)
    }

    @Test
    fun `malformed registration responses are rejected without leaking body`() {
        listOf(
            "",
            "   ",
            "{not json",
            "{}",
            """{"config":[]}""",
            """{"config":{}}""",
            """{"config":{"interface":{}}}""",
            """{"config":{"interface":{"addresses":{}},"peers":[{"public_key":"$WARP_PEER_KEY"}]},"client_id":"AAAABBBBCCCCDDDD"}""",
            """{"config":{"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700::1"}},"peers":[]},"client_id":"AAAABBBBCCCCDDDD"}""",
            """{"config":{"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700::1"}},"peers":[{"public_key":"$WARP_PEER_KEY"}]}}""",
            """{"config":{"interface":{"addresses":{"v4":172,"v6":"2606:4700::1"},"peers":[{"public_key":"$WARP_PEER_KEY"}]}},"client_id":"AAAABBBBCCCCDDDD"}""",
            """{"config":{"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700::1"}},"peers":[]},"client_id":"AAAABBBBCCCCDDDD"}""",
        ).forEach { payload ->
            val result =
                runCatching {
                    CloudflareWarpRegistrar.parseRegistrationResponse(payload, "a", "b")
                }
            assertTrue("should fail: $payload", result.isFailure)
            assertTrue("expected WarpRegistrationException: $payload", result.exceptionOrNull() is WarpRegistrationException)
        }

        val leak =
            runCatching {
                CloudflareWarpRegistrar.parseRegistrationResponse("{broken SECRET_BODY_MARKER_42", "a", "b")
            }.exceptionOrNull()
        assertTrue(leak is WarpRegistrationException)
        assertEquals("WARP response is not valid JSON", leak?.message)
        assertFalse(leak?.message.orEmpty().contains("SECRET_BODY_MARKER_42"))
        assertNull(leak?.cause)
    }

    @Test
    fun `registrar sends updated Cloudflare client API request and builds warp config`() {
        val capturedRequest =
            java.util.concurrent.atomic
                .AtomicReference<Request>()
        val scripted =
            ScriptedClient { request, _ ->
                capturedRequest.set(request)
                okResponse(request)
            }
        val sleeps = mutableListOf<Long>()

        val registration = registrar(scripted, sleeps).register()
        assertEquals(1, scripted.calls)
        assertTrue(sleeps.isEmpty())

        val request = capturedRequest.get()
        assertNotNull(request)
        assertEquals("https://api.cloudflareclient.com/v0a5641/reg", request.url.toString())
        assertEquals(CloudflareWarpRegistrar.REGISTRATION_URL, request.url.toString())
        assertEquals("POST", request.method)
        assertEquals("a-6.38.9-5641", request.header("CF-Client-Version"))
        assertEquals(CloudflareWarpRegistrar.CLIENT_VERSION, request.header("CF-Client-Version"))
        assertEquals("1.1.1.1/6.38.9-5641 (Android 16.0.0)", request.header("User-Agent"))
        assertEquals(CloudflareWarpRegistrar.USER_AGENT, request.header("User-Agent"))
        assertEquals("application/json; charset=utf-8", request.body?.contentType().toString())

        val body = request.body
        assertNotNull(body)
        val buffer = Buffer()
        body!!.writeTo(buffer)
        val payload = Json.parseToJsonElement(buffer.readUtf8()).jsonObject
        val expectedKeys =
            setOf(
                "key",
                "install_id",
                "fcm_token",
                "tos",
                "model",
                "serial_number",
                "locale",
                "os_version",
                "key_type",
                "tunnel_type",
            )
        assertEquals(expectedKeys, payload.keys)
        payload.keys.forEach { key ->
            assertTrue("expected snake_case key: $key", Regex("^[a-z][a-z0-9_]*$").matches(key))
        }
        payload.values.forEach { value ->
            assertTrue("expected string JSON value for $value", (value as JsonPrimitive).isString)
        }
        assertEquals("", payload.getValue("install_id").jsonPrimitive.content)
        assertEquals("", payload.getValue("fcm_token").jsonPrimitive.content)
        assertEquals("Android", payload.getValue("model").jsonPrimitive.content)
        assertEquals("", payload.getValue("serial_number").jsonPrimitive.content)
        assertEquals("en_US", payload.getValue("locale").jsonPrimitive.content)
        assertEquals("16", payload.getValue("os_version").jsonPrimitive.content)
        assertEquals("curve25519", payload.getValue("key_type").jsonPrimitive.content)
        assertEquals("wireguard", payload.getValue("tunnel_type").jsonPrimitive.content)

        val tos = payload.getValue("tos").jsonPrimitive.content
        assertEquals("2023-11-14T22:13:20Z", tos)
        assertEquals(Instant.ofEpochMilli(CLOCK_MS), Instant.parse(tos))

        val keyBase64 = payload.getValue("key").jsonPrimitive.content
        assertEquals(44, keyBase64.length)
        val publicKeyBytes = Base64.getDecoder().decode(keyBase64)
        val privateKeyBytes = Base64.getDecoder().decode(registration.privateKeyBase64)
        assertEquals(32, publicKeyBytes.size)
        assertEquals(32, privateKeyBytes.size)
        assertEquals(registration.publicKeyBase64, keyBase64)
        assertTrue(X25519.publicKey(privateKeyBytes).contentEquals(publicKeyBytes))
        assertEquals(44, registration.privateKeyBase64.length)
        assertEquals(44, registration.publicKeyBase64.length)
        assertEquals(3, registration.reserved.size)

        val warpConfig = registration.toWarpConfig()
        assertEquals(registration.privateKeyBase64, warpConfig.privateKey)
        assertEquals(registration.ipv6Address, warpConfig.ipv6Address)
        assertEquals(registration.peerPublicKey, warpConfig.peerPublicKey)
        assertEquals(listOf(0, 0, 0), warpConfig.reserved)
        assertTrue(warpConfig.validate().isEmpty())
    }

    @Test
    fun `default client restricts protocol to http 1_1 and keeps timeouts`() {
        val client = CloudflareWarpRegistrar.defaultClient()
        assertEquals(listOf(Protocol.HTTP_1_1), client.protocols)
        assertEquals(15_000, client.connectTimeoutMillis)
        assertEquals(20_000, client.readTimeoutMillis)
    }

    @Test
    fun `http 429 is retried twice with backoff then fails without leaking body`() {
        val scripted =
            ScriptedClient { request, _ ->
                errorResponse(request, 429, """{"error":"SECRET_BODY_MARKER"}""")
            }
        val sleeps = mutableListOf<Long>()
        val error = runCatching { registrar(scripted, sleeps).register() }.exceptionOrNull()
        assertTrue(error is WarpRegistrationException)
        assertEquals(3, scripted.calls)
        assertEquals(listOf(1_000L, 2_000L), sleeps)
        assertEquals("WARP registration failed: HTTP 429", error?.message)
        assertFalse(error?.message.orEmpty().contains("SECRET_BODY_MARKER"))
        assertNull(error?.cause)
    }

    @Test
    fun `http 429 and 500 are retried and recover`() {
        val scripted =
            ScriptedClient { request, index ->
                when (index) {
                    0 -> errorResponse(request, 429, "{}")
                    1 -> errorResponse(request, 500, "{}")
                    else -> okResponse(request)
                }
            }
        val sleeps = mutableListOf<Long>()
        val registration = registrar(scripted, sleeps).register()
        assertEquals(3, scripted.calls)
        assertEquals(listOf(1_000L, 2_000L), sleeps)
        assertEquals("172.16.0.2", registration.ipv4Address)
    }

    @Test
    fun `http 500 is retried and bounded without leaking body`() {
        val scripted =
            ScriptedClient { request, _ ->
                errorResponse(request, 500, """{"error":"SECRET_BODY_MARKER"}""")
            }
        val sleeps = mutableListOf<Long>()
        val error = runCatching { registrar(scripted, sleeps).register() }.exceptionOrNull()
        assertTrue(error is WarpRegistrationException)
        assertEquals(3, scripted.calls)
        assertEquals(listOf(1_000L, 2_000L), sleeps)
        assertEquals("WARP registration failed: HTTP 500", error?.message)
        assertFalse(error?.message.orEmpty().contains("SECRET_BODY_MARKER"))
    }

    @Test
    fun `http client errors are not retried`() {
        val scripted =
            ScriptedClient { request, _ ->
                errorResponse(request, 400, """{"error":"SECRET_BODY_MARKER"}""")
            }
        val sleeps = mutableListOf<Long>()
        val error = runCatching { registrar(scripted, sleeps).register() }.exceptionOrNull()
        assertTrue(error is WarpRegistrationException)
        assertEquals(1, scripted.calls)
        assertTrue(sleeps.isEmpty())
        assertEquals("WARP registration failed: HTTP 400", error?.message)
        assertFalse(error?.message.orEmpty().contains("SECRET_BODY_MARKER"))
    }

    @Test
    fun `network errors are retried and recover`() {
        val scripted =
            ScriptedClient { request, index ->
                if (index < 2) throw IOException("connection reset SECRET_MARKER")
                okResponse(request)
            }
        val sleeps = mutableListOf<Long>()
        val registration = registrar(scripted, sleeps).register()
        assertEquals(3, scripted.calls)
        assertEquals(listOf(1_000L, 2_000L), sleeps)
        assertEquals("172.16.0.2", registration.ipv4Address)
    }

    @Test
    fun `network errors exhaust retries with generic error`() {
        val scripted = ScriptedClient { _, _ -> throw IOException("connection reset SECRET_MARKER") }
        val sleeps = mutableListOf<Long>()
        val error = runCatching { registrar(scripted, sleeps).register() }.exceptionOrNull()
        assertTrue(error is WarpRegistrationException)
        assertEquals(3, scripted.calls)
        assertEquals(listOf(1_000L, 2_000L), sleeps)
        assertEquals("WARP registration failed: network error", error?.message)
        assertFalse(error?.message.orEmpty().contains("SECRET_MARKER"))
    }

    @Test
    fun `generated amnezia presets stay within WARP ranges`() {
        val presets = (1..100).map { AmneziaPresetGenerator.generate() }
        presets.forEach { preset ->
            assertTrue(preset.jc in 3..6)
            assertTrue(preset.jmin in 40..60)
            assertTrue(preset.jmax in 80..120)
            assertTrue(preset.jmin < preset.jmax)
            assertEquals(0, preset.s1)
            assertEquals(0, preset.s2)
            assertEquals(listOf(1, 2, 3, 4), listOf(preset.h1, preset.h2, preset.h3, preset.h4))
            assertTrue(preset.validate().isEmpty())
        }
        assertTrue(presets.map { it.jc }.distinct().size > 1)
    }

    companion object {
        private const val WARP_PEER_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
        private const val CLOCK_MS = 1_700_000_000_000L
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
    }
}
