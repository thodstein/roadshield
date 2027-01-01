package com.roadshield.core.network.singbox

import com.roadshield.core.network.mesh.MeshSettings
import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.ServerProtocol
import com.roadshield.core.network.model.ServiceDomains
import com.roadshield.core.network.model.WarpConfig
import com.roadshield.core.network.model.WorkerConfig
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression test for the live bug where google.com / aistudio.google.com stalled while MeshVPN
 * was enabled: mesh geoip rules captured every Google IP and public geo exits were blocked by
 * Google. Base Google domains must be routed by an explicit rule placed before mesh geoip.
 */
class GoogleMeshRoutingTest {
    private val generator = SingboxConfigGenerator()
    private val testUuid =
        listOf("11111111", "2222", "4333", "8444", "555555555555").joinToString("-")

    private fun node(
        id: String,
        cc: String,
        server: String,
        latency: Long,
    ) = CustomServerNode(
        id = id,
        name = "$cc node $id",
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

    private fun profile(
        meshEnabled: Boolean,
        mode: RoutingMode,
    ): RoadShieldProfile =
        RoadShieldProfile(
            routingMode = mode,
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
                    node("de-fast", "DE", "5.6.7.8", 120),
                    node("de-two", "DE", "5.6.9.10", 260),
                    node("lv-one", "LV", "31.58.46.233", 300),
                ),
            mesh = MeshSettings(enabled = meshEnabled, maxPathsPerCountry = 3, maxEntries = 3),
        )

    private fun rules(root: JsonObject): List<JsonObject> = root["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun ruleIndexForDomain(
        rules: List<JsonObject>,
        domain: String,
    ): Int =
        rules.indexOfFirst { rule ->
            rule["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == domain } == true
        }

    private fun ruleOutboundForDomain(
        rules: List<JsonObject>,
        domain: String,
    ): String? =
        rules
            .firstOrNull { rule ->
                rule["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == domain } == true
            }?.get("outbound")
            ?.jsonPrimitive
            ?.content

    @Test
    fun `full tunnel with mesh routes base google via primary pool before mesh geoip`() {
        val root =
            Json
                .parseToJsonElement(generator.generateRuntime(profile(true, RoutingMode.FULL_TUNNEL)))
                .jsonObject
        val list = rules(root)

        assertEquals("primary-auto-out", ruleOutboundForDomain(list, "google.com"))
        assertEquals("primary-auto-out", ruleOutboundForDomain(list, "googleapis.com"))
        assertEquals("primary-auto-out", ruleOutboundForDomain(list, "gstatic.com"))

        val googleIdx = ruleIndexForDomain(list, "google.com")
        val meshGeoIdx = list.indexOfFirst { r -> r["rule_set"]?.jsonArray?.any { it.jsonPrimitive.content == "rs-geoip-de" } == true }
        assertTrue("google base rule missing", googleIdx >= 0)
        assertTrue("mesh geoip rule missing", meshGeoIdx >= 0)
        assertTrue("Google rule must be placed before mesh geoip", googleIdx < meshGeoIdx)

        // More specific service rules keep priority over the base Google rule.
        val aiIdx = list.indexOfFirst { r -> r["outbound"]?.jsonPrimitive?.content == "ai-general-out" }
        val claudeIdx = list.indexOfFirst { r -> r["outbound"]?.jsonPrimitive?.content == "claude-out" }
        val youtubeIdx = list.indexOfFirst { r -> r["outbound"]?.jsonPrimitive?.content == "youtube-out" }
        assertTrue("AI rule must stay before Google base", aiIdx in 0 until googleIdx)
        assertTrue("Claude rule must stay before Google base", claudeIdx in 0 until googleIdx)
        assertTrue("YouTube rule must stay before Google base", youtubeIdx in 0 until googleIdx)

        // The base rule must actually cover the domains that stalled live.
        assertTrue(ServiceDomains.GOOGLE_BASE.contains("google.com"))
        assertTrue(ServiceDomains.GOOGLE_AI.contains("aistudio.google.com"))
        assertTrue(ServiceDomains.GOOGLE_AI.contains("generativelanguage.googleapis.com"))
    }

    @Test
    fun `smart mode with mesh routes base google via primary pool before mesh geoip`() {
        val root =
            Json
                .parseToJsonElement(generator.generateRuntime(profile(true, RoutingMode.SMART)))
                .jsonObject
        val list = rules(root)

        // Smart mode changes the public IP too: unmatched traffic uses the verified pool.
        assertEquals("primary-auto-out", root["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
        assertEquals("primary-auto-out", ruleOutboundForDomain(list, "google.com"))
        val googleIdx = ruleIndexForDomain(list, "google.com")
        val meshGeoIdx = list.indexOfFirst { r -> r["rule_set"]?.jsonArray?.any { it.jsonPrimitive.content == "rs-geoip-de" } == true }
        assertTrue("Google base rule must be placed before mesh geoip", googleIdx in 0 until meshGeoIdx)
    }

    @Test
    fun `mesh disabled smart profile routes base google via primary pool`() {
        val root =
            Json
                .parseToJsonElement(generator.generateRuntime(profile(false, RoutingMode.SMART)))
                .jsonObject
        val list = rules(root)
        assertEquals("primary-auto-out", root["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
        assertEquals("primary-auto-out", ruleOutboundForDomain(list, "google.com"))
    }

    @Test
    fun `full tunnel tunnels russian domains and ru geoip while smart keeps them direct`() {
        val smart = rules(Json.parseToJsonElement(generator.generateRuntime(profile(false, RoutingMode.SMART))).jsonObject)
        val full = rules(Json.parseToJsonElement(generator.generateRuntime(profile(false, RoutingMode.FULL_TUNNEL))).jsonObject)

        val smartRuDirect =
            smart.any { r ->
                r["outbound"]?.jsonPrimitive?.content == "direct-out" &&
                    r["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == ".ru" } == true
            }
        val fullRuDirect =
            full.any { r ->
                r["outbound"]?.jsonPrimitive?.content == "direct-out" &&
                    r["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == ".ru" } == true
            }
        assertTrue("smart mode must keep .ru direct", smartRuDirect)
        assertTrue("full tunnel must not bypass .ru to direct", !fullRuDirect)

        val smartGeoRu =
            smart.any { r ->
                r["rule_set"]?.jsonArray?.any { it.jsonPrimitive.content == "rs-geoip-ru" } == true &&
                    r["outbound"]?.jsonPrimitive?.content == "direct-out"
            }
        val fullGeoRu =
            full.any { r ->
                r["rule_set"]?.jsonArray?.any { it.jsonPrimitive.content == "rs-geoip-ru" } == true &&
                    r["outbound"]?.jsonPrimitive?.content == "direct-out"
            }
        assertTrue("smart mode must keep geoip RU direct", smartGeoRu)
        assertTrue("full tunnel must not bypass RU IPs to direct", !fullGeoRu)
    }
}
