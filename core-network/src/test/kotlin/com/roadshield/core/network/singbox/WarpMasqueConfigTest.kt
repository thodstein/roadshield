package com.roadshield.core.network.singbox

import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.ServerProtocol
import com.roadshield.core.network.model.WarpConfig
import com.roadshield.core.network.model.WarpMasqueConfig
import com.roadshield.core.network.model.WorkerConfig
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** P0.2: Cloudflare WARP MASQUE sidecar (`usque`) outbound and routing invariants. */
class WarpMasqueConfigTest {
    private val generator = SingboxConfigGenerator()
    private val testUuid = listOf("11111111", "2222", "4333", "8444", "555555555555").joinToString("-")

    private fun baseProfile(
        masque: WarpMasqueConfig = WarpMasqueConfig(enabled = true, socksPort = 18123),
        cloudflareFree: Boolean = false,
        withCustom: Boolean = false,
        withWarp: Boolean = true,
    ): RoadShieldProfile =
        RoadShieldProfile(
            routingMode = RoutingMode.SMART,
            warp =
                WarpConfig(
                    privateKey = if (withWarp) "A".repeat(43) + "=" else "",
                    ipv6Address = if (withWarp) "2606:4700:110:8a36:df92:102a:9602:fa18" else "",
                    reserved = listOf(1, 2, 3),
                    preset = AmneziaPreset(jc = 4, jmin = 40, jmax = 80),
                ),
            worker = WorkerConfig(),
            clashApiSecret = "masque-test-secret",
            hotspot = HotspotConfig(password = "masque-hotspot-pass"),
            warpMasque = masque,
            cloudflareFreeMode = cloudflareFree,
            customServers =
                if (withCustom) {
                    listOf(
                        CustomServerNode(
                            id = "de-1",
                            name = "DE one",
                            protocol = ServerProtocol.VLESS_REALITY,
                            server = "5.6.7.8",
                            port = 443,
                            countryCode = "DE",
                            uuidOrPassword = testUuid,
                            sni = "www.example.com",
                            publicKey = "A".repeat(43),
                            shortId = "01ab",
                            verifiedClaude = true,
                        ),
                    )
                } else {
                    emptyList()
                },
        )

    private fun outbounds(root: JsonObject): List<JsonObject> = root["outbounds"]!!.jsonArray.map { it.jsonObject }

    private fun outbound(
        root: JsonObject,
        tag: String,
    ): JsonObject? = outbounds(root).firstOrNull { it["tag"]?.jsonPrimitive?.content == tag }

    private fun outboundRefs(
        root: JsonObject,
        tag: String,
    ): List<String> = outbound(root, tag)!!["outbounds"]!!.jsonArray.map { it.jsonPrimitive.content }

    @Test
    fun `runtime config adds socks masque outbound and includes it in proxy pools`() {
        val root = Json.parseToJsonElement(generator.generateRuntime(baseProfile())).jsonObject
        val outbound = outbound(root, "warp-masque-out")
        assertNotNull("warp-masque-out outbound must exist", outbound)
        assertEquals("socks", outbound!!["type"]!!.jsonPrimitive.content)
        assertEquals("127.0.0.1", outbound["server"]!!.jsonPrimitive.content)
        assertEquals(18123, outbound["server_port"]!!.jsonPrimitive.intOrNull)
        assertEquals("5", outbound["version"]!!.jsonPrimitive.content)

        val primary = outboundRefs(root, "primary-auto-out")
        assertTrue("masque must be part of primary-auto-out: $primary", "warp-masque-out" in primary)
        assertTrue("WARP must still be in primary-auto-out", "warp-amnezia-out" in primary)

        val nonWorker = outboundRefs(root, "non-worker-auto-out")
        assertTrue("masque must be part of non-worker-auto-out: $nonWorker", "warp-masque-out" in nonWorker)
        assertFalse("Worker must never be in non-worker pool", nonWorker.any { it.startsWith("cf-worker-") })

        assertTrue("masque must be available to YouTube", "warp-masque-out" in outboundRefs(root, "youtube-out"))
        assertTrue("masque must be available to Claude", "warp-masque-out" in outboundRefs(root, "claude-out"))
        assertTrue("Claude AI Guard block must stay", "ai-leak-guard-block" in outboundRefs(root, "claude-out"))
        assertTrue("YouTube must never contain Worker", outboundRefs(root, "youtube-out").none { it.startsWith("cf-worker-") })
    }

    @Test
    fun `masque is omitted when disabled or port is not assigned`() {
        val disabled =
            Json
                .parseToJsonElement(
                    generator.generateRuntime(baseProfile(WarpMasqueConfig(enabled = false, socksPort = 18123))),
                ).jsonObject
        assertNull(outbound(disabled, "warp-masque-out"))
        assertFalse("warp-masque-out" in outboundRefs(disabled, "primary-auto-out"))

        val noPort =
            Json
                .parseToJsonElement(
                    generator.generateRuntime(baseProfile(WarpMasqueConfig(enabled = true, socksPort = 0))),
                ).jsonObject
        assertNull(outbound(noPort, "warp-masque-out"))
        assertFalse("warp-masque-out" in outboundRefs(noPort, "primary-auto-out"))
    }

    @Test
    fun `cloudflare free mode excludes masque from auto pools while keeping manual outbound`() {
        val profile = baseProfile(WarpMasqueConfig(enabled = true, socksPort = 18123), cloudflareFree = true, withCustom = true)
        val root = Json.parseToJsonElement(generator.generateRuntime(profile)).jsonObject
        // Parity with WARP: the outbound stays manually selectable but never enters auto pools.
        assertNotNull(outbound(root, "warp-masque-out"))
        val primary = outboundRefs(root, "primary-auto-out")
        assertFalse("warp-masque-out" in primary)
        assertFalse("warp-amnezia-out" in primary)
        assertTrue("custom node must be present", hasCustom(primary))
        outbound(root, "non-worker-auto-out")?.let { nw ->
            val nwRefs = nw["outbounds"]!!.jsonArray.map { it.jsonPrimitive.content }
            assertFalse("warp-masque-out" in nwRefs)
        }
        assertTrue("YouTube must not use MASQUE in cloudflare-free mode", "warp-masque-out" !in outboundRefs(root, "youtube-out"))
    }

    private fun hasCustom(tags: List<String>): Boolean = tags.any { it.startsWith("custom-") }

    @Test
    fun `masque only profile is accepted as a runtime channel`() {
        val profile = baseProfile(WarpMasqueConfig(enabled = true, socksPort = 18123), withWarp = false)
        val problems = profile.validateForRuntime()
        assertFalse(
            "MASQUE must count as a channel: $problems",
            problems.any { it.contains("хотя бы один канал") },
        )
        val root = Json.parseToJsonElement(generator.generateRuntime(profile)).jsonObject
        assertNotNull(outbound(root, "warp-masque-out"))
        assertEquals(
            listOf("warp-masque-out"),
            outboundRefs(root, "primary-auto-out"),
        )

        val withoutMasque = baseProfile(WarpMasqueConfig(enabled = false, socksPort = 0), withWarp = false)
        assertTrue(
            "profile without any channel must still be rejected",
            withoutMasque.validateForRuntime().any { it.contains("хотя бы один канал") },
        )
    }

    @Test
    fun `masque config validation checks transport and port range`() {
        assertTrue(WarpMasqueConfig().validate().isEmpty())
        assertTrue(WarpMasqueConfig(enabled = true, socksPort = 18123, transport = "quic").validate().isEmpty())
        assertTrue(WarpMasqueConfig(enabled = true, socksPort = 18123, transport = "udp").validate().isNotEmpty())
        assertTrue(WarpMasqueConfig(enabled = true, socksPort = 80).validate().isNotEmpty())
        assertFalse(WarpMasqueConfig(enabled = true, socksPort = 18123).isActive.not())
        assertFalse(WarpMasqueConfig(enabled = false, socksPort = 18123).isActive)
        // Boolean accessor sanity: isActive is a val, not a function call.
        assertTrue(WarpMasqueConfig(enabled = true, socksPort = 18123).isActive)
    }
}
