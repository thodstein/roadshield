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
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SingboxConfigMigratorTest {
    private val generator = SingboxConfigGenerator()

    private fun baseProfile(): RoadShieldProfile =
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

    private fun customProfile(): RoadShieldProfile {
        val base = baseProfile()
        return base.copy(
            warp =
                base.warp.copy(
                    privateKey = "custom-warp-private-key",
                    ipv6Address = "2606:4700:110:8a36:df92:102a:9602:fa19",
                    peerPublicKey = "custom-peer-public-key",
                    server = "162.159.193.10",
                    serverPort = 4500,
                    reserved = listOf(1, 2, 3),
                    localIpv4 = "172.16.0.3/32",
                    preset = AmneziaPreset(jc = 5, jmin = 50, jmax = 100, s1 = 0, s2 = 0, h1 = 1, h2 = 2, h3 = 3, h4 = 4),
                ),
            worker =
                base.worker.copy(
                    server = "worker2.example.net",
                    uuid = "custom-worker-uuid",
                    domain = "worker2.example.net",
                    proxyIp = "203.0.113.77",
                ),
            smartDns = SmartDnsConfig(dohHost = "smartdns.example.net"),
            hotspot =
                base.hotspot.copy(
                    phoneIp = "192.168.43.2",
                    proxyPort = 11080,
                    pacPort = 11081,
                    username = "customuser",
                    password = "custom-hotspot-password",
                ),
            clashApiSecret = "custom-clash-secret",
            routingMode = RoutingMode.FULL_TUNNEL,
            telegramChannel = OutboundChannel.WORKER,
            claudeChannel = OutboundChannel.WARP,
            aiGeneralChannel = OutboundChannel.WORKER,
            youtubeChannel = OutboundChannel.DIRECT,
            customDomains =
                listOf(
                    CustomDomainRule("api.flow-custom.example", DomainRoute.PROXY),
                    CustomDomainRule("gosuslugi.example", DomainRoute.DIRECT),
                ),
        )
    }

    private fun generatedObject(profile: RoadShieldProfile): JsonObject = Json.parseToJsonElement(generator.generate(profile)).jsonObject

    private fun JsonObject.obj(key: String): JsonObject = this[key]?.jsonObject ?: error("missing object: $key")

    private fun JsonObject.arr(key: String): JsonArray = this[key]?.jsonArray ?: error("missing array: $key")

    private fun JsonObject.str(key: String): String = this[key]?.jsonPrimitive?.content ?: error("missing primitive: $key")

    private fun assertMigrated(profile: RoadShieldProfile) {
        val raw = generatedObject(profile)
        val rawDns = raw.obj("dns")
        val rawRoute = raw.obj("route")
        val rawOutbounds = raw.arr("outbounds")

        val migrated = SingboxConfigMigrator.migrateToCurrentSchema(raw)

        // The input object must remain untouched.
        assertTrue(rawDns.arr("servers").any { it.jsonObject.containsKey("address") })
        assertTrue(raw.obj("route").let { !it.containsKey("default_domain_resolver") })

        // Unrelated sections are preserved verbatim; tun inbound stack migrates mixed/gvisor -> system.
        assertEquals(raw["log"], migrated["log"])
        assertEquals(raw["experimental"], migrated["experimental"])
        val expectedInbounds =
            JsonArray(
                raw.arr("inbounds").map { element ->
                    val obj = element.jsonObject
                    if (obj.str("type") == "tun") {
                        JsonObject(obj + ("stack" to JsonPrimitive("system")))
                    } else {
                        element
                    }
                },
            )
        assertEquals(expectedInbounds, migrated["inbounds"])
        val tunInbound = migrated.arr("inbounds").map { it.jsonObject }.first { it.str("type") == "tun" }
        assertEquals("system", tunInbound.str("stack"))
        assertEquals(rawRoute["rules"], migrated.obj("route")["rules"])
        assertEquals(rawRoute["rule_set"], migrated.obj("route")["rule_set"])
        assertEquals(rawRoute["auto_detect_interface"], migrated.obj("route")["auto_detect_interface"])
        assertEquals(rawRoute["final"], migrated.obj("route")["final"])
        assertEquals("dns-bootstrap", migrated.obj("route").str("default_domain_resolver"))

        // DNS servers use the new format.
        val dns = migrated.obj("dns")
        assertFalse(dns.containsKey("independent_cache"))
        assertEquals(rawDns["final"], dns["final"])
        assertEquals(rawDns["strategy"], dns["strategy"])
        val dnsServers = dns.arr("servers").map { it.jsonObject }
        assertTrue(dnsServers.none { it.containsKey("address") })
        assertTrue(
            dnsServers.none {
                it.containsKey("strategy") ||
                    it.containsKey("address_resolver") ||
                    it.containsKey("address_strategy")
            },
        )
        assertTrue(dnsServers.all { it.containsKey("type") && it.containsKey("tag") })
        assertFalse(dnsServers.any { it.str("tag") == "dns-block" })
        val serversByTag = dnsServers.associateBy { it.str("tag") }

        val dnsProxy = serversByTag.getValue("dns-proxy")
        assertEquals("https", dnsProxy.str("type"))
        assertEquals("1.1.1.1", dnsProxy.str("server"))
        assertEquals("/dns-query", dnsProxy.str("path"))
        assertEquals("dns-bootstrap", dnsProxy.str("domain_resolver"))
        assertEquals("primary-auto-out", dnsProxy.str("detour"))
        assertFalse(dnsProxy.containsKey("server_port"))

        assertTrue(dnsServers.none { (it["detour"] as? JsonPrimitive)?.content == "direct-out" })

        val dnsDirect = serversByTag.getValue("dns-direct")
        assertEquals("udp", dnsDirect.str("type"))
        assertEquals("77.88.8.8", dnsDirect.str("server"))
        assertFalse(dnsDirect.containsKey("path"))
        assertFalse(dnsDirect.containsKey("domain_resolver"))
        assertFalse(dnsDirect.containsKey("detour"))

        val smartAi = serversByTag.getValue("dns-smart-ai")
        assertEquals("https", smartAi.str("type"))
        assertEquals(profile.smartDns.dohHost, smartAi.str("server"))
        assertEquals("/dns-query", smartAi.str("path"))
        assertEquals("dns-bootstrap", smartAi.str("domain_resolver"))
        assertFalse(smartAi.containsKey("detour"))

        val bootstrap = serversByTag.getValue("dns-bootstrap")
        assertEquals("udp", bootstrap.str("type"))
        assertEquals("77.88.8.8", bootstrap.str("server"))
        assertFalse(bootstrap.containsKey("detour"))

        // Legacy outbound:any rule is replaced by route.default_domain_resolver.
        val dnsRules = dns.arr("rules").map { it.jsonObject }
        assertTrue(dnsRules.none { it.containsKey("outbound") })

        val adsRule =
            dnsRules.first { rule ->
                rule["rule_set"]?.jsonArray?.any { it.jsonPrimitive.content == "rs-ads-block" } == true
            }
        assertEquals("predefined", adsRule.str("action"))
        assertEquals("NOERROR", adsRule.str("rcode"))
        assertFalse(adsRule.containsKey("server"))
        assertFalse(adsRule.containsKey("disable_cache"))

        val routedRules = dnsRules.filter { it.containsKey("server") }
        assertEquals(2, routedRules.size)
        routedRules.forEach { rule -> assertEquals("route", rule.str("action")) }
        assertTrue(
            routedRules.any { rule ->
                rule.str("server") == "dns-direct" &&
                    rule["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == ".ru" } == true
            },
        )
        assertTrue(
            routedRules.any { rule ->
                rule.str("server") == "dns-proxy" &&
                    rule["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == "claude.ai" } == true
            },
        )

        // WireGuard outbound is moved to endpoints, selectors/urltest are unchanged.
        val migratedOutbounds = migrated.arr("outbounds")
        assertEquals(rawOutbounds.size - 1, migratedOutbounds.size)
        val expectedOutbounds =
            rawOutbounds
                .filter { (it as JsonObject).str("type") != "wireguard" }
                .map { element ->
                    val obj = element.jsonObject
                    if (obj.str("type") == "urltest" && obj.str("url") == "https://www.gstatic.com/generate_204") {
                        JsonObject(obj + ("url" to JsonPrimitive("https://detectportal.firefox.com/canonical.html")))
                    } else {
                        element
                    }
                }
        assertEquals(expectedOutbounds, migratedOutbounds)
        assertTrue(
            migratedOutbounds.none { (it as JsonObject).str("tag") == "warp-amnezia-out" },
        )
        val selectorTags =
            migratedOutbounds
                .map { it.jsonObject }
                .filter { it.str("type") == "selector" }
                .map { it.str("tag") }
                .toSet()
        assertEquals(setOf("telegram-out", "claude-out", "ai-general-out", "youtube-out"), selectorTags)
        assertTrue(
            migratedOutbounds.map { it.jsonObject }.any {
                it.str("type") == "urltest" && it.str("tag") == "primary-auto-out"
            },
        )

        val endpoints = migrated.arr("endpoints").map { it.jsonObject }
        assertEquals(1, endpoints.size)
        val endpoint = endpoints.first()
        assertEquals("wireguard", endpoint.str("type"))
        assertEquals("warp-amnezia-out", endpoint.str("tag"))
        assertEquals("1280", endpoint.str("mtu"))
        assertEquals(profile.warp.localIpv4, endpoint.arr("address")[0].jsonPrimitive.content)
        assertEquals("${profile.warp.ipv6Address}/128", endpoint.arr("address")[1].jsonPrimitive.content)
        assertEquals(profile.warp.privateKey, endpoint.str("private_key"))
        assertFalse(endpoint.containsKey("local_address"))
        assertFalse(endpoint.containsKey("server"))
        assertFalse(endpoint.containsKey("server_port"))
        assertFalse(endpoint.containsKey("peer_public_key"))
        assertFalse(endpoint.containsKey("reserved"))
        assertEquals(
            profile.warp.preset.jc
                .toString(),
            endpoint.str("jc"),
        )
        assertEquals(
            profile.warp.preset.jmin
                .toString(),
            endpoint.str("jmin"),
        )
        assertEquals(
            profile.warp.preset.jmax
                .toString(),
            endpoint.str("jmax"),
        )
        assertEquals(
            profile.warp.preset.s1
                .toString(),
            endpoint.str("s1"),
        )
        assertEquals(
            profile.warp.preset.s2
                .toString(),
            endpoint.str("s2"),
        )
        assertEquals(
            profile.warp.preset.h1
                .toString(),
            endpoint.str("h1"),
        )
        assertEquals(
            profile.warp.preset.h2
                .toString(),
            endpoint.str("h2"),
        )
        assertEquals(
            profile.warp.preset.h3
                .toString(),
            endpoint.str("h3"),
        )
        assertEquals(
            profile.warp.preset.h4
                .toString(),
            endpoint.str("h4"),
        )

        val peers = endpoint.arr("peers").map { it.jsonObject }
        assertEquals(1, peers.size)
        val peer = peers.first()
        assertEquals(profile.warp.server, peer.str("address"))
        assertEquals(profile.warp.serverPort.toString(), peer.str("port"))
        assertEquals(profile.warp.peerPublicKey, peer.str("public_key"))
        assertEquals(
            listOf("0.0.0.0/0", "::/0"),
            peer.arr("allowed_ips").map { it.jsonPrimitive.content },
        )
        assertEquals(
            profile.warp.reserved.map { it.toString() },
            peer.arr("reserved").map { it.jsonPrimitive.content },
        )

        // Idempotency, including raw JSON structure.
        val second = SingboxConfigMigrator.migrateToCurrentSchema(migrated)
        assertEquals(migrated, second)
        assertEquals(migrated.toString(), second.toString())

        // String convenience path used by runtime consumers.
        val migratedFromString =
            migrateToCurrentSchema(generator.generate(profile)).let {
                Json.parseToJsonElement(it).jsonObject
            }
        assertEquals(migrated, migratedFromString)
    }

    @Test
    fun `default profile migrates to current sing-box schema and stays idempotent`() {
        assertMigrated(baseProfile())
    }

    @Test
    fun `custom profile migrates and preserves selectors inbounds and custom rules`() {
        assertMigrated(customProfile())
    }

    @Test
    fun `migrates all legacy dns transports and keeps already migrated entries`() {
        val newFormatServer =
            Json
                .parseToJsonElement(
                    """{"type":"https","tag":"new-format","server":"1.1.1.1","path":"/dns-query","domain_resolver":"boot"}""",
                ).jsonObject
        val newFormatRule =
            Json
                .parseToJsonElement(
                    """{"domain_suffix":["new.example"],"action":"route","server":"new-format"}""",
                ).jsonObject
        val legacyConfig =
            Json
                .parseToJsonElement(
                    """
                    {
                      "log": {"level": "info"},
                      "dns": {
                        "servers": [
                          {"tag":"https-port","address":"https://dns.example.com:8443/custom-dns","address_resolver":"boot","address_strategy":"prefer_ipv6","strategy":"prefer_ipv4","detour":"direct-out"},
                          {"tag":"https-ipv6","address":"https://[2606:4700:4700::1111]:8443/dns-query"},
                          {"tag":"tls","address":"tls://1.1.1.1:853","address_resolver":"boot"},
                          {"tag":"quic","address":"quic://1.1.1.1"},
                          {"tag":"tcp","address":"tcp://9.9.9.9:5353"},
                          {"tag":"plain","address":"77.88.8.8","detour":"direct-out"},
                          {"tag":"udp","address":"udp://8.8.8.8"},
                          {"tag":"h3","address":"h3://dns.google/dns-query"},
                          {"tag":"block","address":"rcode://success"},
                          {"type":"https","tag":"new-format","server":"1.1.1.1","path":"/dns-query","domain_resolver":"boot","detour":"direct-out"}
                        ],
                        "rules": [
                          {"outbound":"any","server":"boot"},
                          {"rule_set":["ads"],"server":"block","disable_cache":true},
                          {"domain_suffix":[".ru"],"server":"plain","disable_cache":true},
                          {"domain_suffix":["new.example"],"action":"route","server":"new-format"}
                        ],
                        "final": "plain",
                        "strategy": "prefer_ipv4",
                        "independent_cache": false
                      },
                      "inbounds": [],
                      "outbounds": [{"type":"direct","tag":"direct-out"}],
                      "route": {"final":"direct-out"}
                    }
                    """.trimIndent(),
                ).jsonObject

        val migrated = migrateToCurrentSchema(legacyConfig)
        val dns = migrated.obj("dns")
        assertFalse(dns.containsKey("independent_cache"))
        assertEquals("plain", dns.str("final"))
        assertEquals("prefer_ipv4", dns.str("strategy"))

        val servers = dns.arr("servers").map { it.jsonObject }
        assertEquals(9, servers.size)
        assertTrue(servers.none { it.containsKey("address") })
        assertTrue(servers.any { it == newFormatServer })
        assertFalse(servers.any { it.str("tag") == "block" })
        val byTag = servers.associateBy { it.str("tag") }

        val httpsPort = byTag.getValue("https-port")
        assertEquals("https", httpsPort.str("type"))
        assertEquals("dns.example.com", httpsPort.str("server"))
        assertEquals("8443", httpsPort.str("server_port"))
        assertEquals("/custom-dns", httpsPort.str("path"))
        assertEquals("boot", httpsPort.str("domain_resolver"))
        assertEquals("prefer_ipv6", httpsPort.str("domain_strategy"))
        assertFalse(httpsPort.containsKey("detour"))
        assertFalse(httpsPort.containsKey("address_resolver"))
        assertFalse(httpsPort.containsKey("address_strategy"))
        assertFalse(httpsPort.containsKey("strategy"))

        val httpsIpv6 = byTag.getValue("https-ipv6")
        assertEquals("https", httpsIpv6.str("type"))
        assertEquals("2606:4700:4700::1111", httpsIpv6.str("server"))
        assertEquals("8443", httpsIpv6.str("server_port"))
        assertEquals("/dns-query", httpsIpv6.str("path"))

        val tls = byTag.getValue("tls")
        assertEquals("tls", tls.str("type"))
        assertEquals("1.1.1.1", tls.str("server"))
        assertEquals("853", tls.str("server_port"))
        assertEquals("boot", tls.str("domain_resolver"))

        val quic = byTag.getValue("quic")
        assertEquals("quic", quic.str("type"))
        assertEquals("1.1.1.1", quic.str("server"))
        assertFalse(quic.containsKey("server_port"))

        val tcp = byTag.getValue("tcp")
        assertEquals("tcp", tcp.str("type"))
        assertEquals("9.9.9.9", tcp.str("server"))
        assertEquals("5353", tcp.str("server_port"))

        val udp = byTag.getValue("udp")
        assertEquals("udp", udp.str("type"))
        assertEquals("8.8.8.8", udp.str("server"))

        val plain = byTag.getValue("plain")
        assertEquals("udp", plain.str("type"))
        assertEquals("77.88.8.8", plain.str("server"))
        assertFalse(plain.containsKey("detour"))

        val h3 = byTag.getValue("h3")
        assertEquals("h3", h3.str("type"))
        assertEquals("dns.google", h3.str("server"))
        assertEquals("/dns-query", h3.str("path"))

        val rules = dns.arr("rules").map { it.jsonObject }
        assertEquals(3, rules.size)
        assertTrue(rules.none { it.containsKey("outbound") })
        val adsRule = rules.first { it["rule_set"]?.jsonArray?.any { tag -> tag.jsonPrimitive.content == "ads" } == true }
        assertEquals("predefined", adsRule.str("action"))
        assertEquals("NOERROR", adsRule.str("rcode"))
        assertFalse(adsRule.containsKey("server"))
        assertFalse(adsRule.containsKey("disable_cache"))
        val ruRule = rules.first { rule -> rule["domain_suffix"]?.jsonArray?.any { it.jsonPrimitive.content == ".ru" } == true }
        assertEquals("route", ruRule.str("action"))
        assertEquals("plain", ruRule.str("server"))
        assertEquals("true", ruRule.str("disable_cache"))
        assertTrue(rules.any { it == newFormatRule })

        assertEquals("boot", migrated.obj("route").str("default_domain_resolver"))
        assertEquals("direct-out", migrated.obj("route").str("final"))

        val second = migrateToCurrentSchema(migrated)
        assertEquals(migrated, second)
        assertEquals(migrated.toString(), second.toString())
    }
}
