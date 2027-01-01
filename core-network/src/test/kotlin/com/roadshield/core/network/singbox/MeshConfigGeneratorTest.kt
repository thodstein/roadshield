package com.roadshield.core.network.singbox

import com.roadshield.core.network.mesh.MeshSettings
import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.ServerProtocol
import com.roadshield.core.network.model.WarpConfig
import com.roadshield.core.network.model.WorkerConfig
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MeshConfigGeneratorTest {
    private val generator = SingboxConfigGenerator()
    private val testUuid =
        listOf("11111111", "2222", "4333", "8444", "555555555555").joinToString("-")

    private fun realityNode(
        id: String,
        name: String,
        cc: String,
        server: String,
        latency: Long,
    ) = CustomServerNode(
        id = id,
        name = name,
        protocol = ServerProtocol.VLESS_REALITY,
        server = server,
        port = 443,
        countryCode = cc,
        uuidOrPassword = testUuid,
        sni = "www.example.com",
        publicKey = "A".repeat(43),
        shortId = "01ab",
        qualityScore = 78,
        lastLatencyMs = latency,
        verifiedClaude = true,
    )

    private fun trojanNode(
        id: String,
        name: String,
        cc: String,
        server: String,
        latency: Long,
    ) = CustomServerNode(
        id = id,
        name = name,
        protocol = ServerProtocol.TROJAN,
        server = server,
        port = 443,
        countryCode = cc,
        uuidOrPassword = "trojan-password",
        sni = "lv.example.com",
        qualityScore = 70,
        lastLatencyMs = latency,
        verifiedClaude = true,
    )

    private fun profile(meshEnabled: Boolean): RoadShieldProfile =
        RoadShieldProfile(
            warp =
                WarpConfig(
                    privateKey = "A".repeat(43) + "=",
                    ipv6Address = "2606:4700:110:8a36:df92:102a:9602:fa18",
                    reserved = listOf(1, 2, 3),
                    preset = AmneziaPreset(jc = 4, jmin = 40, jmax = 80),
                ),
            worker =
                WorkerConfig(
                    server = "103.31.4.1",
                    domain = "worker.example.com",
                    uuid = testUuid,
                    proxyIp = "139.100.227.28",
                ),
            clashApiSecret = "mesh-test-secret",
            hotspot = HotspotConfig(password = "mesh-hotspot-pass"),
            customServers =
                listOf(
                    realityNode("de-fast", "🇩🇪 Germany Fast", "DE", "5.6.7.8", 120),
                    realityNode("de-two", "Germany Berlin", "DE", "5.6.9.10", 260),
                    trojanNode("lv-one", "🇱🇻 Latvia Riga", "LV", "31.58.46.233", 300),
                ),
            mesh = MeshSettings(enabled = meshEnabled, maxPathsPerCountry = 3, maxEntries = 3),
        )

    @Test
    fun `mesh enabled emits chained outbounds country groups geo rules and mesh final`() {
        val root =
            Json
                .parseToJsonElement(generator.generateRuntime(profile(meshEnabled = true)))
                .jsonObject

        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
        val tags = outbounds.map { it["tag"]!!.jsonPrimitive.content }.toSet()

        assertTrue("mesh-auto-out missing: $tags", tags.contains(MeshSettings.MESH_AUTO_TAG))
        assertTrue(tags.contains(MeshSettings.countryGroupTag("DE")))
        assertTrue(tags.contains(MeshSettings.countryGroupTag("LV")))

        val chain = outbounds.firstOrNull { it["tag"]!!.jsonPrimitive.content.startsWith(MeshSettings.CHAIN_TAG_PREFIX) }
        assertNotNull("expected at least one chained outbound", chain)
        val detour = chain!!["detour"]!!.jsonPrimitive.content
        assertTrue("detour target must be an existing outbound", tags.contains(detour))

        val meshAuto = outbounds.first { it["tag"]!!.jsonPrimitive.content == MeshSettings.MESH_AUTO_TAG }
        assertEquals("urltest", meshAuto["type"]!!.jsonPrimitive.content)
        assertTrue(meshAuto["outbounds"]!!.jsonArray.isNotEmpty())

        val route = root["route"]!!.jsonObject
        // Smart mode still changes the public IP: unmatched traffic uses the verified proxy
        // pool, while mesh geoip rules route matched destinations via country exits and
        // RU/local destinations keep their direct bypass rules.
        assertEquals("primary-auto-out", route["final"]!!.jsonPrimitive.content)
        val fullRoot =
            Json
                .parseToJsonElement(
                    generator.generateRuntime(
                        profile(meshEnabled = true).copy(
                            routingMode = com.roadshield.core.network.model.RoutingMode.FULL_TUNNEL,
                        ),
                    ),
                ).jsonObject
        assertEquals(
            MeshSettings.MESH_AUTO_TAG,
            fullRoot["route"]!!.jsonObject["final"]!!.jsonPrimitive.content,
        )

        val rules = route["rules"]!!.jsonArray.map { it.jsonObject }
        val geoRule =
            rules.firstOrNull { r ->
                r["rule_set"]?.jsonArray?.any { it.jsonPrimitive.content == "rs-geoip-de" } == true
            }
        assertNotNull("geoip-de rule missing", geoRule)
        assertEquals(MeshSettings.countryGroupTag("DE"), geoRule!!["outbound"]!!.jsonPrimitive.content)

        val ruleSets = route["rule_set"]!!.jsonArray.map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertTrue(ruleSets.contains("rs-geoip-de"))
        assertTrue(ruleSets.contains("rs-geoip-lv"))
    }

    @Test
    fun `mesh disabled smart mode still uses the verified pool final and emits no mesh tags`() {
        val root =
            Json
                .parseToJsonElement(generator.generateRuntime(profile(meshEnabled = false)))
                .jsonObject
        val tags =
            root["outbounds"]!!
                .jsonArray
                .map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertTrue(tags.none { it.startsWith("mesh-") })
        assertEquals("primary-auto-out", root["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
    }
}
