package com.roadshield.core.network.singbox

import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.DnsRoutingMode
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.ServiceDomains
import com.roadshield.core.network.model.TlsFragmentPreset
import com.roadshield.core.network.model.TransportProfileSettings
import com.roadshield.core.network.model.WarpConfig
import com.roadshield.core.network.model.WorkerConfig
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TransportProfileAndAntigravityTest {
    private val generator = SingboxConfigGenerator()

    private fun baseProfile(): RoadShieldProfile =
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
                    uuid = "11111111-2222-3333-4444-555555555555",
                    proxyIp = "139.100.227.28",
                ),
            clashApiSecret = "test-secret",
            hotspot = HotspotConfig(password = "test-hotspot-pass"),
        )

    @Test
    fun `wifi and mobile transport profiles apply distinct mtu strictRoute and urltest`() {
        val profile = baseProfile()
        val wifiRoot = Json.parseToJsonElement(generator.generateRuntime(profile, isMobileNetwork = false)).jsonObject
        val mobileRoot = Json.parseToJsonElement(generator.generateRuntime(profile, isMobileNetwork = true)).jsonObject

        val wifiTun = wifiRoot["inbounds"]!!.jsonArray.first { it.jsonObject["type"]?.jsonPrimitive?.content == "tun" }.jsonObject
        val mobileTun = mobileRoot["inbounds"]!!.jsonArray.first { it.jsonObject["type"]?.jsonPrimitive?.content == "tun" }.jsonObject

        assertEquals("1400", wifiTun["mtu"]!!.jsonPrimitive.content)
        assertEquals("true", wifiTun["strict_route"]!!.jsonPrimitive.content)
        assertEquals(listOf("172.19.0.1/30"), wifiTun["address"]!!.jsonArray.map { it.jsonPrimitive.content })

        assertEquals("1280", mobileTun["mtu"]!!.jsonPrimitive.content)
        assertEquals("false", mobileTun["strict_route"]!!.jsonPrimitive.content)

        val mobileUrltest = mobileRoot["outbounds"]!!.jsonArray.first { it.jsonObject["tag"]?.jsonPrimitive?.content == "primary-auto-out" }.jsonObject
        assertEquals("60s", mobileUrltest["interval"]!!.jsonPrimitive.content)
    }

    @Test
    fun `quic reject, smart direct dot, fakeip and antigravity domains are emitted in runtime config`() {
        val profile =
            baseProfile().copy(
                bypassGoogleAuth = true,
                wifiProfile =
                    TransportProfileSettings.defaultWifi().copy(
                        blockQuic = true,
                        ipv4OnlyMode = true,
                        fakeIpEnabled = true,
                        dnsRoutingMode = DnsRoutingMode.SMART_DIRECT_DOT,
                        tlsFragmentPreset = TlsFragmentPreset.STRONG,
                    ),
            )
        val root = Json.parseToJsonElement(generator.generateRuntime(profile, isMobileNetwork = false)).jsonObject
        val dns = root["dns"]!!.jsonObject
        assertEquals("ipv4_only", dns["strategy"]!!.jsonPrimitive.content)
        val dnsServers = dns["servers"]!!.jsonArray.map { it.jsonObject }
        val dnsProxy = dnsServers.first { it["tag"]?.jsonPrimitive?.content == "dns-proxy" }
        assertNull(dnsProxy["detour"])
        assertNotNull(dnsServers.firstOrNull { it["type"]?.jsonPrimitive?.content == "fakeip" })

        val rules = root["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertTrue(rules.any { it["protocol"]?.jsonPrimitive?.content == "quic" && it["action"]?.jsonPrimitive?.content == "reject" })
        val aiRulesText = rules.filter { it["outbound"]?.jsonPrimitive?.content == "ai-general-out" }.toString()
        ServiceDomains.ANTIGRAVITY_API_DOMAINS.forEach { d -> assertTrue("missing $d", aiRulesText.contains(d)) }
        ServiceDomains.GOOGLE_AUTH_MEDIA_DOMAINS.forEach { d -> assertTrue("missing $d", aiRulesText.contains(d)) }

        val withoutAuth =
            Json.parseToJsonElement(generator.generateRuntime(profile.copy(bypassGoogleAuth = false), isMobileNetwork = false)).jsonObject
        val aiRulesNoAuth =
            withoutAuth["route"]!!.jsonObject["rules"]!!.jsonArray
                .map { it.jsonObject }
                .filter { it["outbound"]?.jsonPrimitive?.content == "ai-general-out" }
                .toString()
        assertFalse(aiRulesNoAuth.contains("accounts.google.com"))
        assertTrue(aiRulesNoAuth.contains("cloudcode-pa.googleapis.com"))

        val worker = root["outbounds"]!!.jsonArray.first { it.jsonObject["tag"]?.jsonPrimitive?.content == "cf-worker-vless-out" }.jsonObject
        val tls = worker["tls"]!!.jsonObject
        assertEquals("true", tls["fragment"]?.jsonPrimitive?.content)
        assertEquals("true", tls["record_fragment"]?.jsonPrimitive?.content)
    }
}
