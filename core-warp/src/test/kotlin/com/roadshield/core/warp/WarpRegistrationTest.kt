package com.roadshield.core.warp

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference

class WarpRegistrationTest {
    private val sampleResponse =
        """
        {
          "id": "test-id",
          "client_id": "AAAABBBBCCCCDDDD",
          "config": {
            "interface": {
              "addresses": {
                "v4": "172.16.0.2",
                "v6": "2606:4700:110:8a36:df92:102a:9602:fa18"
              }
            },
            "peers": [
              {
                "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "endpoint": {"v4": "162.159.192.1:2408"}
              }
            ]
          }
        }
        """.trimIndent()

    private fun base64(bytes: IntArray): String = Base64.getEncoder().encodeToString(ByteArray(bytes.size) { bytes[it].toByte() })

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
        assertEquals("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", registration.peerPublicKey)
        assertEquals("AAAABBBBCCCCDDDD", registration.clientIdBase64)
        // "AAAA" base64 decodes to 0x00 0x00 0x00
        assertEquals(listOf(0, 0, 0), registration.reserved)
    }

    @Test
    fun `reserved bytes support url safe base64 and unsigned values`() {
        val bytes = intArrayOf(0x00, 0xAB.toByte().toInt() and 0xFF, 0xFF, 0x10)
        val standard = base64(bytes)
        assertEquals(listOf(0, 171, 255), CloudflareWarpRegistrar.reservedFromClientId(standard))
        val urlSafe = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(bytes.size) { bytes[it].toByte() })
        assertEquals(listOf(0, 171, 255), CloudflareWarpRegistrar.reservedFromClientId(urlSafe))
    }

    @Test
    fun `malformed registration responses are rejected`() {
        listOf(
            "{not json",
            "{}",
            """{"config":{}}""",
            """{"config":{"interface":{"addresses":{"v4":"1.1.1.1","v6":"::1"}},"peers":[]}}""",
        ).forEach { payload ->
            val result =
                runCatching {
                    CloudflareWarpRegistrar.parseRegistrationResponse(payload, "a", "b")
                }
            assertTrue("should fail: $payload", result.isFailure)
        }
    }

    @Test
    fun `registrar sends Cloudflare client API request and builds warp config`() {
        val capturedRequest = AtomicReference<okhttp3.Request>()
        val client =
            OkHttpClient
                .Builder()
                .addInterceptor { chain ->
                    val request = chain.request()
                    capturedRequest.set(request)
                    Response
                        .Builder()
                        .request(request)
                        .protocol(Protocol.HTTP_1_1)
                        .code(200)
                        .message("OK")
                        .body(sampleResponse.toResponseBody("application/json".toMediaType()))
                        .build()
                }.build()

        val registrar = CloudflareWarpRegistrar(client, clockMs = { 1_700_000_000_000L })
        val registration = registrar.register()
        val request = capturedRequest.get()
        assertNotNull(request)
        assertEquals("https://api.cloudflareclient.com/v0a2158/reg", request.url.toString())
        assertEquals("POST", request.method)
        assertTrue(request.header("CF-Client-Version")!!.startsWith("a-6.30"))
        val bodyText = request.body.toString()
        assertNotNull(bodyText)
        assertEquals(44, registration.publicKeyBase64.length)
        assertEquals(44, registration.privateKeyBase64.length)
        assertEquals(3, registration.reserved.size)
        assertEquals(
            172,
            registration.ipv4Address
                .split(".")
                .first()
                .toInt(),
        )

        val warpConfig = registration.toWarpConfig()
        assertEquals(registration.privateKeyBase64, warpConfig.privateKey)
        assertEquals(registration.ipv6Address, warpConfig.ipv6Address)
        assertEquals(registration.peerPublicKey, warpConfig.peerPublicKey)
        assertEquals(listOf(0, 0, 0), warpConfig.reserved)
        assertFalse(warpConfig.validate().isNotEmpty())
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
}
