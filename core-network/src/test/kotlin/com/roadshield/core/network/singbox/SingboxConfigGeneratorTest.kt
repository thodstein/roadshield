package com.roadshield.core.network.singbox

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
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SingboxConfigGeneratorTest {
    private val generator = SingboxConfigGenerator()

    private val placeholderValues =
        mapOf(
            "<LOCAL_CLASH_API_SECRET>" to "test-clash-secret",
            "<WARP_IPV6_ADDRESS>" to "2606:4700:110:8a36:df92:102a:9602:fa18",
            "<WARP_PRIVATE_KEY_X25519>" to "test-warp-private-key",
            "<CLEAN_CLOUDFLARE_IP_OR_WORKER_HOST>" to "worker.example.com",
            "<WORKER_UUID>" to "test-worker-uuid",
            "<WORKER_DOMAIN>" to "worker.example.com",
            "<CLEAN_PROXY_IP>" to "203.0.113.10",
            "<SMART_DNS_DOH_HOST>" to "dns.example.com",
            "<HOTSPOT_PROXY_USER>" to "rsuser",
            "<HOTSPOT_PROXY_PASSWORD>" to "test-hotspot-password",
        )

    private fun referenceProfile(): RoadShieldProfile =
        RoadShieldProfile(
            warp =
                WarpConfig(
                    privateKey = "test-warp-private-key",
                    ipv6Address = "2606:4700:110:8a36:df92:102a:9602:fa18",
                    preset = AmneziaPreset(jc = 4, jmin = 40, jmax = 80, s1 = 0, s2 = 0, h1 = 1, h2 = 2, h3 = 3, h4 = 4),
                ),
            worker =
                WorkerConfig(
                    server = "worker.example.com",
                    uuid = "test-worker-uuid",
                    domain = "worker.example.com",
                    proxyIp = "203.0.113.10",
                ),
            smartDns = SmartDnsConfig(dohHost = "dns.example.com"),
            hotspot =
                HotspotConfig(
                    phoneIp = "192.168.43.1",
                    username = "rsuser",
                    password = "test-hotspot-password",
                ),
            clashApiSecret = "test-clash-secret",
        )

    private fun substitute(node: JsonElement): JsonElement =
        when (node) {
            is JsonObject -> JsonObject(node.mapValues { (_, v) -> substitute(v) })
            is JsonArray -> JsonArray(node.map { substitute(it) })
            is JsonPrimitive -> {
                if (node.isString) {
                    var value = node.content
                    placeholderValues.forEach { (placeholder, replacement) -> value = value.replace(placeholder, replacement) }
                    JsonPrimitive(value)
                } else {
                    node
                }
            }
        }

    private fun loadReference(): JsonObject {
        val stream =
            javaClass.getResourceAsStream("/reference/roadshield-v1.2.1-reference.json")
                ?: error("reference fixture missing")
        val text = stream.use { it.readBytes().toString(Charsets.UTF_8) }
        return Json.parseToJsonElement(text).jsonObject
    }

    @Test
    fun `default profile reproduces reference config semantically`() {
        val generated = Json.parseToJsonElement(generator.generate(referenceProfile()))
        val expected = substitute(loadReference())
        assertEquals(expected, generated)
    }

    @Test
    fun `generated config passes core invariants`() {
        val config = Json.parseToJsonElement(generator.generate(referenceProfile())).jsonObject
        val outbounds = config["outbounds"]!!.jsonArray.associateBy { it.jsonObject["tag"]!!.jsonPrimitive.content }

        val youtube = outbounds["youtube-out"]!!.jsonObject["outbounds"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(youtube.containsAll(listOf("warp-amnezia-out", "direct-out")))
        assertFalse(youtube.any { it.contains("worker") })

        val claude = outbounds["claude-out"]!!.jsonObject["outbounds"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(claude.contains("ai-leak-guard-block"))
        assertFalse(claude.contains("direct-out"))

        val warp = outbounds["warp-amnezia-out"]!!.jsonObject
        assertEquals("0", warp["s1"]!!.jsonPrimitive.content)
        assertEquals("0", warp["s2"]!!.jsonPrimitive.content)
        assertEquals("1", warp["h1"]!!.jsonPrimitive.content)
        assertEquals("4", warp["h4"]!!.jsonPrimitive.content)

        val rules = config["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertTrue(rules.any { it["protocol"]?.jsonPrimitive?.content == "dns" && it["action"]?.jsonPrimitive?.content == "hijack-dns" })
        val logicalRules = rules.filter { it["type"]?.jsonPrimitive?.content == "logical" }
        assertTrue(logicalRules.isNotEmpty())
        logicalRules.forEach { rule ->
            assertEquals("or", rule["mode"]!!.jsonPrimitive.content)
            rule["rules"]!!.jsonArray.forEach { part ->
                val keys = part.jsonObject.keys
                assertTrue("nested rule mixes families: $keys", keys.size == 1)
            }
        }
    }

    @Test
    fun `youtube disabled routes youtube selector default to direct`() {
        val config =
            Json
                .parseToJsonElement(
                    generator.generate(referenceProfile().copy(youtubeEnabled = false)),
                ).jsonObject
        val youtube =
            config["outbounds"]!!
                .jsonArray
                .map { it.jsonObject }
                .first { it["tag"]!!.jsonPrimitive.content == "youtube-out" }
        assertEquals("direct-out", youtube["default"]!!.jsonPrimitive.content)
        val members = youtube["outbounds"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(listOf("warp-amnezia-out", "direct-out"), members)
    }

    @Test
    fun `full tunnel mode switches final outbound while preserving direct bypass rules`() {
        val config =
            Json
                .parseToJsonElement(
                    generator.generate(referenceProfile().copy(routingMode = RoutingMode.FULL_TUNNEL)),
                ).jsonObject
        val route = config["route"]!!.jsonObject
        assertEquals("primary-auto-out", route["final"]!!.jsonPrimitive.content)
        val rules = route["rules"]!!.jsonArray.map { it.jsonObject }
        assertTrue(
            rules.any {
                it["ip_is_private"]?.jsonPrimitive?.content == "true" &&
                    it["outbound"]?.jsonPrimitive?.content == "direct-out"
            },
        )
        assertTrue(
            rules.any { rule ->
                rule["outbound"]?.jsonPrimitive?.content == "direct-out" &&
                    rule["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == ".ru" } == true
            },
        )
    }

    @Test
    fun `custom proxy and direct domains are routed accordingly`() {
        val profile =
            referenceProfile().copy(
                customDomains =
                    listOf(
                        CustomDomainRule("api.flow-custom.example", DomainRoute.PROXY),
                        CustomDomainRule("gosuslugi.example", DomainRoute.DIRECT),
                    ),
            )
        val config = Json.parseToJsonElement(generator.generate(profile)).jsonObject
        val rules = config["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val proxyRule =
            rules.first {
                it["domain_suffix"]?.jsonArray?.any { d -> d.jsonPrimitive.content == "api.flow-custom.example" } ==
                    true
            }
        assertEquals("primary-auto-out", proxyRule["outbound"]!!.jsonPrimitive.content)
        val directRule = rules.first { it["domain_suffix"]?.jsonArray?.any { d -> d.jsonPrimitive.content == "gosuslugi.example" } == true }
        assertEquals("direct-out", directRule["outbound"]!!.jsonPrimitive.content)
    }

    @Test
    fun `per service outbound selection changes selector defaults`() {
        val profile =
            referenceProfile().copy(
                telegramChannel = OutboundChannel.WORKER,
                claudeChannel = OutboundChannel.WARP,
                aiGeneralChannel = OutboundChannel.WORKER,
                youtubeChannel = OutboundChannel.DIRECT,
            )
        val config = Json.parseToJsonElement(generator.generate(profile)).jsonObject
        val selectors =
            config["outbounds"]!!
                .jsonArray
                .map { it.jsonObject }
                .filter { it["type"]!!.jsonPrimitive.content == "selector" }
                .associate { it["tag"]!!.jsonPrimitive.content to it["default"]!!.jsonPrimitive.content }
        assertEquals("cf-worker-vless-out", selectors["telegram-out"])
        assertEquals("warp-amnezia-out", selectors["claude-out"])
        assertEquals("cf-worker-vless-out", selectors["ai-general-out"])
        assertEquals("direct-out", selectors["youtube-out"])
    }

    @Test
    fun `data saver disabled drops ads blocking rules and rule set`() {
        val config =
            Json
                .parseToJsonElement(
                    generator.generate(referenceProfile().copy(dataSaverEnabled = false)),
                ).jsonObject
        val routeRuleSets =
            config["route"]!!
                .jsonObject["rule_set"]!!
                .jsonArray
                .map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertFalse(routeRuleSets.contains("rs-ads-block"))
        val dnsRules = config["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertFalse(dnsRules.any { it["server"]?.jsonPrimitive?.content == "dns-block" })
        // Bootstrap DNS rule must stay first.
        assertEquals("dns-bootstrap", dnsRules.first()["server"]!!.jsonPrimitive.content)
    }

    @Test
    fun `hotspot disabled removes mixed inbound`() {
        val config =
            Json
                .parseToJsonElement(
                    generator.generate(referenceProfile().copy(hotspotEnabled = false)),
                ).jsonObject
        val inboundTypes = config["inbounds"]!!.jsonArray.map { it.jsonObject["type"]!!.jsonPrimitive.content }
        assertEquals(listOf("tun"), inboundTypes)
    }

    @Test
    fun `worker websocket path carries early data and proxy ip`() {
        val profile =
            referenceProfile().copy(
                worker =
                    WorkerConfig(
                        server = "104.16.1.1",
                        uuid = "test-worker-uuid",
                        domain = "worker.example.com",
                        proxyIp = "203.0.113.55",
                    ),
            )
        val config = Json.parseToJsonElement(generator.generate(profile)).jsonObject
        val vless =
            config["outbounds"]!!
                .jsonArray
                .map { it.jsonObject }
                .first { it["tag"]!!.jsonPrimitive.content == "cf-worker-vless-out" }
        val transport = vless["transport"]!!.jsonObject
        assertEquals("/?ed=2048&proxyip=203.0.113.55:443", transport["path"]!!.jsonPrimitive.content)
        assertEquals("Sec-WebSocket-Protocol", transport["early_data_header_name"]!!.jsonPrimitive.content)
        assertEquals("2048", transport["max_early_data"]!!.jsonPrimitive.content)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `youtube through worker is rejected by validation`() {
        generator.generate(referenceProfile().copy(youtubeChannel = OutboundChannel.WORKER))
    }

    @Test(expected = IllegalArgumentException::class)
    fun `invalid amnezia parameters are rejected`() {
        generator.generate(
            referenceProfile().copy(
                warp =
                    WarpConfig(
                        privateKey = "k",
                        ipv6Address = "2606:4700::1",
                        preset = AmneziaPreset(s1 = 1),
                    ),
            ),
        )
    }
}
