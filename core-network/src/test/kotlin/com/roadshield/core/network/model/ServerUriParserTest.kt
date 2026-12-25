package com.roadshield.core.network.model

import com.roadshield.core.network.singbox.SingboxConfigGenerator
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ServerUriParserTest {
    @Test
    fun `parses vless reality uri`() {
        val uri =
            "vless://00112233-4455-6677-8899-aabbccddeeff@example.com:443" +
                "?security=reality&sni=www.microsoft.com&fp=chrome&pbk=TESTPUBKEY123&sid=abcd&flow=xtls-rprx-vision#NL%20Fast"
        val node = ServerUriParser.parse(uri).getOrThrow()
        assertEquals(ServerProtocol.VLESS_REALITY, node.protocol)
        assertEquals("NL Fast", node.name)
        assertEquals("example.com", node.server)
        assertEquals(443, node.port)
        assertEquals("www.microsoft.com", node.sni)
        assertEquals("TESTPUBKEY123", node.publicKey)
        assertEquals("abcd", node.shortId)
        assertEquals("xtls-rprx-vision", node.flow)
        assertTrue(node.validate().isEmpty())
    }

    @Test
    fun `parses hysteria2 trojan shadowsocks and wireguard uris`() {
        val hy2 =
            ServerUriParser
                .parse("hy2://secret-pass@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=op#DE%20HY2")
                .getOrThrow()
        assertEquals(ServerProtocol.HYSTERIA2, hy2.protocol)
        assertEquals("salamander", hy2.obfsType)
        assertTrue(hy2.validate().isEmpty())

        val trojan =
            ServerUriParser
                .parse("trojan://tr-pass@tr.example.com:443?sni=cdn.example.com&type=ws&path=%2Fws#FI%20Trojan")
                .getOrThrow()
        assertEquals(ServerProtocol.TROJAN, trojan.protocol)
        assertEquals("/ws", trojan.wsPath)
        assertTrue(trojan.validate().isEmpty())

        val ssCreds = Base64.getEncoder().encodeToString("aes-256-gcm:ss-pass".toByteArray())
        val ss = ServerUriParser.parse("ss://$ssCreds@ss.example.com:8388#SG%20SS").getOrThrow()
        assertEquals(ServerProtocol.SHADOWSOCKS, ss.protocol)
        assertEquals("aes-256-gcm", ss.ssMethod)
        assertEquals("ss-pass", ss.uuidOrPassword)
        assertTrue(ss.validate().isEmpty())

        val wg =
            ServerUriParser
                .parse(
                    "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@198.51.100.5:51820" +
                        "?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&address=10.0.0.2/32&reserved=1,2,3&jc=4&jmin=40&jmax=80#WG%20EU",
                ).getOrThrow()
        assertEquals(ServerProtocol.WIREGUARD, wg.protocol)
        assertEquals(listOf(1, 2, 3), wg.wgReserved)
        assertEquals(4, wg.wgPreset?.jc)
        assertTrue(wg.validate().isEmpty())
    }

    @Test
    fun `parses base64 bulk subscription and reports invalid lines`() {
        val raw =
            """
            hy2://pass1@one.example.com:443#One
            invalid://foo
            trojan://pass2@two.example.com:443#Two
            """.trimIndent()
        val encoded = Base64.getEncoder().encodeToString(raw.toByteArray())
        val (nodes, errors) = ServerUriParser.parseBulk(encoded)
        assertEquals(2, nodes.size)
        assertEquals(1, errors.size)
    }

    @Test
    fun `generateRuntime allows worker-only profile with regional relays and custom servers`() {
        val reality =
            ServerUriParser
                .parse(
                    "vless://00112233-4455-6677-8899-aabbccddeeff@rel.example.com:443" +
                        "?security=reality&sni=www.microsoft.com&pbk=TESTPUBKEY123&sid=aa#EU%20Reality",
                ).getOrThrow()
        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker =
                    WorkerConfig(
                        server = "103.31.4.1",
                        uuid = "00112233-4455-6677-8899-aabbccddeeff",
                        domain = "worker.example.com",
                        proxyIp = "139.100.227.28",
                    ),
                clashApiSecret = "test-clash-secret",
                hotspot = HotspotConfig(password = "test-hotspot-pass"),
                extraWorkerRelays = listOf("nl", "de"),
                customServers = listOf(reality),
            )
        assertTrue(profile.validateForRuntime().isEmpty())
        val jsonText = SingboxConfigGenerator().generateRuntime(profile)
        val root = Json.parseToJsonElement(jsonText).jsonObject
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject }
        val byTag = outbounds.associateBy { it["tag"]!!.jsonPrimitive.content }

        assertFalse(root.containsKey("endpoints"))
        assertTrue(byTag.containsKey("cf-worker-vless-out"))
        assertTrue(byTag.containsKey("cf-worker-nl-out"))
        assertTrue(byTag.containsKey("cf-worker-de-out"))
        assertTrue(byTag.containsKey(reality.outboundTag))

        // YouTube invariant: never routes through Worker outbounds.
        val ytOutbounds =
            byTag
                .getValue("youtube-out")["outbounds"]!!
                .jsonArray
                .map { it.jsonPrimitive.content }
        assertTrue(ytOutbounds.none { it.startsWith("cf-worker-") })
        assertTrue(ytOutbounds.contains(reality.outboundTag))
        assertTrue(ytOutbounds.contains("direct-out"))

        // Claude invariant: always contains ai-leak-guard-block and never direct-out.
        val claudeOutbounds =
            byTag
                .getValue("claude-out")["outbounds"]!!
                .jsonArray
                .map { it.jsonPrimitive.content }
        assertTrue(claudeOutbounds.contains("ai-leak-guard-block"))
        assertFalse(claudeOutbounds.contains("direct-out"))

        // dns-direct uses UDP 77.88.8.8 (no broken DoH on raw IP).
        val dnsServers = root["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
        val dnsDirect = dnsServers.first { it["tag"]!!.jsonPrimitive.content == "dns-direct" }
        assertEquals("udp", dnsDirect["type"]!!.jsonPrimitive.content)
        assertEquals("77.88.8.8", dnsDirect["server"]!!.jsonPrimitive.content)
    }
}
