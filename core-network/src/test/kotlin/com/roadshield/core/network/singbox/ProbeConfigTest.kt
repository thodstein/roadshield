package com.roadshield.core.network.singbox

import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.ServerProtocol
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProbeConfigTest {
    private val uuid = listOf("00112233", "4455", "6677", "8899", "aabbccddeeff").joinToString("-")
    private val publicKey = "A".repeat(43)

    private fun realityNode(id: String = "probe-reality") =
        CustomServerNode(
            id = id,
            name = "Probe Reality",
            protocol = ServerProtocol.VLESS_REALITY,
            server = "203.0.113.10",
            port = 443,
            uuidOrPassword = uuid,
            sni = "example.com",
            flow = "xtls-rprx-vision",
            publicKey = publicKey,
            shortId = "0a0b",
            fingerprint = "chrome",
        )

    private fun wsNode(id: String = "probe-ws") =
        CustomServerNode(
            id = id,
            name = "Probe WS",
            protocol = ServerProtocol.VLESS_WS,
            server = "203.0.113.11",
            port = 443,
            uuidOrPassword = uuid,
            sni = "example.com",
            wsPath = "/ws",
            wsHost = "example.com",
            fingerprint = "edge",
        )

    @Test
    fun `probe config contains loopback clash api mixed inbound and safe outbounds`() {
        val apiToken = listOf("probe", "token", "12345").joinToString("-")
        val raw =
            SingboxConfigGenerator(Json).buildProbeConfig(
                nodes =
                    listOf(
                        realityNode(),
                        wsNode(),
                        realityNode().copy(id = "bad-key", publicKey = "short"),
                        CustomServerNode(
                            id = "probe-wg",
                            name = "WG",
                            protocol = ServerProtocol.WIREGUARD,
                            server = "203.0.113.12",
                            port = 51820,
                            wgPrivateKey = publicKey,
                            wgPeerPublicKey = publicKey,
                            wgAddressV4 = "172.16.0.2/32",
                        ),
                        realityNode().copy(name = "Probe Reality duplicate"),
                    ),
                clashPort = 29100,
                mixedPort = 28100,
                apiSecret = apiToken,
            )
        val root = Json.parseToJsonElement(raw).jsonObject
        assertEquals("error", root["log"]!!.jsonObject["level"]!!.jsonPrimitive.content)
        val clash = root["experimental"]!!.jsonObject["clash_api"]!!.jsonObject
        assertEquals("127.0.0.1:29100", clash["external_controller"]!!.jsonPrimitive.content)
        assertEquals(apiToken, clash["secret"]!!.jsonPrimitive.content)
        val cacheFile = root["experimental"]!!.jsonObject["cache_file"]!!.jsonObject
        assertEquals("true", cacheFile["enabled"]!!.jsonPrimitive.content)
        assertEquals("probe-cache.db", cacheFile["path"]!!.jsonPrimitive.content)
        val dns = root["dns"]!!.jsonObject
        val dnsServer = dns["servers"]!!.jsonArray.single().jsonObject
        assertEquals("udp", dnsServer["type"]!!.jsonPrimitive.content)
        assertEquals("dns-boot", dnsServer["tag"]!!.jsonPrimitive.content)
        assertEquals("77.88.8.8", dnsServer["server"]!!.jsonPrimitive.content)
        assertEquals("dns-boot", dns["final"]!!.jsonPrimitive.content)
        val inbound = root["inbounds"]!!.jsonArray.single().jsonObject
        assertEquals("mixed", inbound["type"]!!.jsonPrimitive.content)
        assertEquals("127.0.0.1", inbound["listen"]!!.jsonPrimitive.content)
        assertEquals("28100", inbound["listen_port"]!!.jsonPrimitive.content)
        assertFalse(inbound["set_system_proxy"]!!.jsonPrimitive.content.toBoolean())
        val outboundTags =
            root["outbounds"]!!.jsonArray.map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertEquals(listOf("custom-probe-reality", "custom-probe-ws", "direct-out"), outboundTags)
        val route = root["route"]!!.jsonObject
        assertEquals("dns-boot", route["default_domain_resolver"]!!.jsonPrimitive.content)
        assertEquals("direct-out", route["final"]!!.jsonPrimitive.content)
        assertTrue(root["inbounds"]!!.jsonArray.none { it.jsonObject["type"]!!.jsonPrimitive.content == "tun" })
    }

    @Test
    fun `probe config requires distinct ports and safe nodes`() {
        val samePorts =
            runCatching {
                SingboxConfigGenerator(Json).buildProbeConfig(listOf(realityNode()), 29100, 29100, "probe-api")
            }.exceptionOrNull()
        assertTrue(samePorts is IllegalArgumentException)
        val unsafeOnly =
            runCatching {
                SingboxConfigGenerator(Json).buildProbeConfig(
                    listOf(realityNode().copy(id = "bad", publicKey = "short")),
                    29100,
                    28100,
                    "probe-api",
                )
            }.exceptionOrNull()
        assertTrue(unsafeOnly is IllegalArgumentException)
    }
}
