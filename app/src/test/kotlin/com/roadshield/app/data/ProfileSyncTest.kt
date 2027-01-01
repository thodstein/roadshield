package com.roadshield.app.data

import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.CustomDomainRule
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.SmartDnsConfig
import com.roadshield.core.network.model.WarpConfig
import com.roadshield.core.network.model.WorkerConfig
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProfileSyncTest {
    private fun profile(): RoadShieldProfile =
        RoadShieldProfile(
            warp =
                WarpConfig(
                    privateKey = "A".repeat(43) + "=",
                    ipv6Address = "2606:4700:110:8a36:df92:102a:9602:fa18",
                    reserved = listOf(1, 2, 3),
                    preset = AmneziaPreset(jc = 5, jmin = 45, jmax = 90),
                ),
            worker =
                WorkerConfig(
                    server = "worker.example.com",
                    uuid = "11111111-2222-3333-4444-555555555555",
                    domain = "worker.example.com",
                    proxyIp = "203.0.113.10",
                ),
            smartDns = SmartDnsConfig(dohHost = "dns.google"),
            hotspot = HotspotConfig(username = "rsuser", password = "test-hotspot-password"),
            clashApiSecret = "test-clash-secret",
            routingMode = RoutingMode.FULL_TUNNEL,
            youtubeEnabled = false,
            dataSaverEnabled = false,
            aiGuardOpenAi = false,
            aiGuardGemini = true,
            telegramChannel = OutboundChannel.WARP,
            claudeChannel = OutboundChannel.WORKER,
            aiGeneralChannel = OutboundChannel.PRIMARY_AUTO,
            youtubeChannel = OutboundChannel.DIRECT,
            customDomains =
                listOf(
                    CustomDomainRule("claude.ai", DomainRoute.PROXY),
                    CustomDomainRule("api.example.org", DomainRoute.PROXY),
                ),
            excludedPackages = listOf("com.android.settings"),
        )

    @Test
    fun `encode and apply roundtrip preserves profile fields and wire field names`() {
        val source = profile()
        val values = ProfileSyncCodec.encodeRecords(source, """{"records":[]}""")
        assertEquals(setOf("warp", "worker", "smart_dns", "hotspot", "domains", "routing", "network_profiles"), values.keys)
        val warp = values.getValue("warp").jsonObject
        assertEquals("A".repeat(43) + "=", warp.getValue("private_key").jsonPrimitive.content)
        assertEquals(
            2408,
            warp
                .getValue("server_port")
                .jsonPrimitive.content
                .toInt(),
        )
        val worker = values.getValue("worker").jsonObject
        assertEquals("203.0.113.10", worker.getValue("proxy_ip").jsonPrimitive.content)
        val routing = values.getValue("routing").jsonObject
        assertEquals("FULL_TUNNEL", routing.getValue("routing_mode").jsonPrimitive.content)
        assertEquals("direct-out", routing.getValue("youtube_channel").jsonPrimitive.content)

        val empty =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker = WorkerConfig(),
                hotspot = HotspotConfig(password = "local-password"),
                clashApiSecret = "local-secret",
            )
        val applied = ProfileSyncCodec.applyRecords(empty, values)
        assertTrue(applied.appliedKeys.containsAll(setOf("warp", "worker", "smart_dns", "hotspot", "domains", "routing")))
        val result = applied.profile
        assertEquals("A".repeat(43) + "=", result.warp.privateKey)
        assertEquals(5, result.warp.preset.jc)
        assertEquals(listOf(1, 2, 3), result.warp.reserved)
        assertEquals("worker.example.com", result.worker.server)
        assertEquals("11111111-2222-3333-4444-555555555555", result.worker.uuid)
        assertEquals("dns.google", result.smartDns.dohHost)
        assertEquals("test-hotspot-password", result.hotspot.password)
        assertEquals(listOf("claude.ai", "api.example.org"), result.customDomains.map { it.domain })
        assertEquals(RoutingMode.FULL_TUNNEL, result.routingMode)
        assertFalse(result.dataSaverEnabled)
        assertFalse(result.aiGuardOpenAi)
        assertEquals(OutboundChannel.DIRECT, result.youtubeChannel)
        assertEquals(listOf("com.android.settings"), result.excludedPackages)
        assertNotNull(applied.networkProfilesJson)
    }

    @Test
    fun `desktop style partial routing updates only provided fields and invalid records are ignored`() {
        val base = profile()
        val partialRouting =
            buildJsonObject {
                put("routing_mode", "SMART")
                put("data_saver_enabled", true)
                put("ai_guard_openai", true)
                put("ai_guard_gemini", true)
                put("youtube_enabled", true)
                put("youtube_channel", "warp-amnezia-out")
            }
        val invalidWarp = JsonObject(mapOf("private_key" to JsonPrimitive(""), "server" to JsonPrimitive("")))
        val applied =
            ProfileSyncCodec.applyRecords(
                base,
                mapOf("routing" to partialRouting, "warp" to invalidWarp),
            )
        assertTrue(applied.appliedKeys.contains("routing"))
        assertFalse(applied.appliedKeys.contains("warp"))
        assertEquals(RoutingMode.SMART, applied.profile.routingMode)
        assertTrue(applied.profile.dataSaverEnabled)
        assertEquals(OutboundChannel.WARP, applied.profile.youtubeChannel)
        // Channels omitted by the Desktop record stay untouched.
        assertEquals(OutboundChannel.WORKER, applied.profile.claudeChannel)
        assertEquals("A".repeat(43) + "=", applied.profile.warp.privateKey)
    }

    @Test
    fun `domains accept desktop string array and routing rejects worker youtube`() {
        val base = profile()
        val applied =
            ProfileSyncCodec.applyRecords(
                base,
                mapOf(
                    "domains" to kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive("Claude.ai"))),
                    "routing" to JsonObject(mapOf("youtube_channel" to JsonPrimitive("cf-worker-vless-out"))),
                ),
            )
        assertTrue(applied.appliedKeys.contains("domains"))
        assertFalse(applied.appliedKeys.contains("routing"))
        assertEquals(
            "claude.ai",
            applied.profile.customDomains
                .single()
                .domain,
        )
        assertEquals(
            DomainRoute.PROXY,
            applied.profile.customDomains
                .single()
                .route,
        )
        assertEquals(OutboundChannel.DIRECT, applied.profile.youtubeChannel)
    }

    @Test
    fun `clearing custom domains propagates as empty domains record and direct rules survive`() {
        val source = profile().copy(customDomains = emptyList())
        val values = ProfileSyncCodec.encodeRecords(source, null)
        assertTrue((values.getValue("domains") as kotlinx.serialization.json.JsonArray).isEmpty())
        val withDomains =
            profile().copy(
                customDomains =
                    listOf(
                        CustomDomainRule("claude.ai", DomainRoute.PROXY),
                        CustomDomainRule("direct.example.org", DomainRoute.DIRECT),
                    ),
            )
        val roundtrip = ProfileSyncCodec.applyRecords(withDomains, values)
        assertTrue(roundtrip.appliedKeys.contains("domains"))
        assertTrue(roundtrip.profile.customDomains.isEmpty())
        val encoded = ProfileSyncCodec.encodeRecords(withDomains, null)
        val decoded = ProfileSyncCodec.applyRecords(source, encoded)
        assertEquals(
            listOf("claude.ai" to DomainRoute.PROXY, "direct.example.org" to DomainRoute.DIRECT),
            decoded.profile.customDomains.map { it.domain to it.route },
        )
    }

    @Test
    fun `fresh client skips empty domains until meta exists then sends tombstone on clear`() {
        val emptyDomains = JsonArray(emptyList())
        assertTrue(ProfileSyncCodec.shouldSkipUninitializedEmptyDomains("domains", emptyDomains, hasMetaHistory = false))
        assertFalse(ProfileSyncCodec.shouldSkipUninitializedEmptyDomains("domains", emptyDomains, hasMetaHistory = true))
        val nonEmpty =
            buildJsonArray {
                add(
                    buildJsonObject {
                        put("domain", "claude.ai")
                        put("route", "PROXY")
                    },
                )
            }
        assertFalse(ProfileSyncCodec.shouldSkipUninitializedEmptyDomains("domains", nonEmpty, hasMetaHistory = false))
        assertFalse(ProfileSyncCodec.shouldSkipUninitializedEmptyDomains("routing", emptyDomains, hasMetaHistory = false))
    }

    @Test
    fun `autoConnectOnBoot roundtrips through routing sync record`() {
        val source = profile().copy(autoConnectOnBoot = true)
        val encoded = ProfileSyncCodec.encodeRecords(source, null)
        assertEquals(
            "true",
            encoded
                .getValue("routing")
                .jsonObject
                .getValue("auto_connect_on_boot")
                .jsonPrimitive.content,
        )
        val base = profile().copy(autoConnectOnBoot = false)
        val applied = ProfileSyncCodec.applyRecords(base, mapOf("routing" to encoded.getValue("routing")))
        assertTrue(applied.appliedKeys.contains("routing"))
        assertTrue(applied.profile.autoConnectOnBoot)
    }

    @Test
    fun `subscriptionUrls roundtrip through servers sync record`() {
        val source = profile().copy(subscriptionUrls = listOf("https://example.com/sub1.txt"))
        val encoded = ProfileSyncCodec.encodeRecords(source, null)
        val base = profile().copy(subscriptionUrls = emptyList())
        val applied = ProfileSyncCodec.applyRecords(base, mapOf("servers" to encoded.getValue("servers")))
        assertTrue(applied.appliedKeys.contains("servers"))
        assertEquals(listOf("https://example.com/sub1.txt"), applied.profile.subscriptionUrls)
    }

    @Test
    fun `mesh settings roundtrip through nested snake_case routing mesh object`() {
        val source =
            profile().copy(
                mesh =
                    com.roadshield.core.network.mesh.MeshSettings(
                        enabled = true,
                        smartExit = false,
                        multiHop = false,
                        maxCountryGroups = 7,
                        maxPathsPerCountry = 4,
                        maxEntries = 6,
                        maxGlobalPaths = 12,
                        autoRefresh = false,
                    ),
            )
        val encoded = ProfileSyncCodec.encodeRecords(source, null)
        val meshObj =
            encoded
                .getValue("routing")
                .jsonObject
                .getValue("mesh")
                .jsonObject
        assertEquals("true", meshObj.getValue("enabled").jsonPrimitive.content)
        assertEquals("false", meshObj.getValue("smart_exit").jsonPrimitive.content)
        assertEquals("7", meshObj.getValue("max_country_groups").jsonPrimitive.content)
        assertEquals("4", meshObj.getValue("max_paths_per_country").jsonPrimitive.content)
        // CamelCase keys must NOT leak into the cross-platform wire object.
        assertFalse(meshObj.containsKey("smartExit"))
        assertFalse(meshObj.containsKey("maxCountryGroups"))

        val applied =
            ProfileSyncCodec.applyRecords(
                profile(),
                mapOf("routing" to encoded.getValue("routing")),
            )
        assertTrue(applied.appliedKeys.contains("routing"))
        val mesh = applied.profile.mesh
        assertTrue(mesh.enabled)
        assertFalse(mesh.smartExit)
        assertFalse(mesh.multiHop)
        assertEquals(7, mesh.maxCountryGroups)
        assertEquals(4, mesh.maxPathsPerCountry)
        assertEquals(6, mesh.maxEntries)
        assertEquals(12, mesh.maxGlobalPaths)
        assertFalse(mesh.autoRefresh)
    }

    @Test
    fun `warp masque enabled flag roundtrips through routing sync without runtime port`() {
        val source =
            profile().copy(
                warpMasque =
                    com.roadshield.core.network.model
                        .WarpMasqueConfig(enabled = true, socksPort = 18123),
            )
        val encoded = ProfileSyncCodec.encodeRecords(source, null)
        val routing = encoded.getValue("routing").jsonObject
        assertEquals("true", routing.getValue("warp_masque_enabled").jsonPrimitive.content)
        val applied =
            ProfileSyncCodec.applyRecords(
                profile(),
                mapOf("routing" to encoded.getValue("routing")),
            )
        assertTrue(applied.appliedKeys.contains("routing"))
        assertTrue(applied.profile.warpMasque.enabled)
        assertEquals(0, applied.profile.warpMasque.socksPort)
    }
}
