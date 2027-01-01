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
    private val validPbk = "A".repeat(43)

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
                        "?security=reality&sni=www.microsoft.com&pbk=$validPbk&sid=aa#EU%20Reality",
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

        // Hugging Face routing & DNS proxy rule exist in runtime config.
        assertTrue(byTag.containsKey("huggingface-out"))
        val routeRules = root["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val hfRule = routeRules.firstOrNull { it["outbound"]?.jsonPrimitive?.content == "huggingface-out" }
        assertTrue(hfRule != null)
        val hfSuffixes = hfRule!!["domain_suffix"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(hfSuffixes.contains("huggingface.co"))
        assertTrue(hfSuffixes.contains("hf.co"))
        val dnsRules = root["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val dnsProxyRule = dnsRules.first { it["server"]?.jsonPrimitive?.content == "dns-proxy" }
        val dnsProxySuffixes = dnsProxyRule["domain_suffix"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(dnsProxySuffixes.contains("huggingface.co"))
        assertTrue(dnsProxySuffixes.contains("hf.space"))
    }

    @Test
    fun `quality scorer loopback filter and dedup work properly`() {
        val id = listOf("00112233", "4455", "6677", "8899", "aabbccddeeff").joinToString("-")
        val bulk =
            """
            vless://$id@127.0.0.1:443?security=reality&sni=www.microsoft.com&pbk=KEY1#Loopback
            vless://$id@198.51.100.10:443?security=reality&sni=www.microsoft.com&pbk=KEY2&flow=xtls-rprx-vision#DE%20One
            vless://$id@198.51.100.10:443?security=reality&sni=www.microsoft.com&pbk=KEY3#DE%20Dup
            hy2://pass@198.51.100.20:443?sni=example.com#NL%20Hy2
            """.trimIndent()
        val (nodes, _) = ServerUriParser.parseBulk(bulk)
        assertEquals(2, nodes.size)
        val realityNode = nodes.first { it.protocol == ServerProtocol.VLESS_REALITY }
        assertEquals("DE", realityNode.region)
        assertTrue(ServerQualityScorer.isDpiResistant(ServerProtocol.VLESS_REALITY))
        assertFalse(ServerQualityScorer.isDpiResistant(ServerProtocol.SHADOWSOCKS))
        val realityScore = ServerQualityScorer.score(realityNode, 60)
        assertEquals("S", ServerQualityScorer.tier(realityScore))
        val ssNode =
            CustomServerNode(
                id = "ss-1",
                name = "SS",
                protocol = ServerProtocol.SHADOWSOCKS,
                server = "198.51.100.30",
                port = 8388,
                ssMethod = "aes-256-gcm",
                uuidOrPassword = "p",
            )
        assertTrue(realityScore > ServerQualityScorer.score(ssNode, 60))
    }

    @Test
    fun `pac fromProfile includes huggingface while default matches reference`() {
        val gen =
            com.roadshield.core.network.pac
                .PacGenerator()
        val refPac =
            gen.generate(
                com.roadshield.core.network.pac
                    .PacConfig(),
            )
        assertFalse(refPac.contains("huggingface.co"))
        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker = WorkerConfig(),
                clashApiSecret = "secret",
            )
        val fromProf =
            com.roadshield.core.network.pac.PacGenerator
                .fromProfile(profile)
        assertTrue(fromProf.customProxyDomains.contains("huggingface.co"))
        assertTrue(fromProf.customProxyDomains.contains("hf.co"))
    }

    @Test
    fun `sanitizes utls fingerprint and parses grpc reality and tuic with non-worker urltest`() {
        assertEquals("chrome", sanitizeUtlsFingerprint("qq"))
        assertEquals("chrome", sanitizeUtlsFingerprint("firefox"))
        assertEquals("chrome", sanitizeUtlsFingerprint("random"))
        assertEquals("safari", sanitizeUtlsFingerprint("safari"))

        val id = listOf("00112233", "4455", "6677", "8899", "aabbccddeeff").joinToString("-")
        val grpc =
            ServerUriParser
                .parse(
                    "vless://$id@198.51.100.30:443?security=reality&type=grpc&serviceName=tun&sni=www.cloudflare.com&pbk=$validPbk&fp=qq&flow=xtls-rprx-vision#DE%20gRPC",
                ).getOrThrow()
        assertEquals("tun", grpc.grpcServiceName)
        assertEquals("chrome", grpc.fingerprint)
        assertEquals("", grpc.flow)

        val tuic =
            ServerUriParser
                .parse("tuic://$id:pw123@198.51.100.40:443?sni=tuic.example.com&congestion_control=bbr#NL%20TUIC")
                .getOrThrow()
        assertEquals(ServerProtocol.TUIC, tuic.protocol)
        assertEquals("NL", tuic.region)
        assertTrue(ServerQualityScorer.isDpiResistant(ServerProtocol.TUIC))

        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker = WorkerConfig(),
                clashApiSecret = "test-secret",
                hotspot = HotspotConfig(password = "test-hotspot-pass"),
                customServers = listOf(grpc.copy(fingerprint = "firefox"), tuic),
                preferredServerTag = "auto",
            )
        val root = Json.parseToJsonElement(SingboxConfigGenerator().generateRuntime(profile)).jsonObject
        val byTag = root["outbounds"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }

        val grpcOb = byTag.getValue(grpc.outboundTag)
        assertEquals(
            "chrome",
            grpcOb["tls"]!!
                .jsonObject["utls"]!!
                .jsonObject["fingerprint"]!!
                .jsonPrimitive.content,
        )
        assertEquals("grpc", grpcOb["transport"]!!.jsonObject["type"]!!.jsonPrimitive.content)
        assertFalse(grpcOb.containsKey("flow"))

        val tuicOb = byTag.getValue(tuic.outboundTag)
        assertEquals("tuic", tuicOb["type"]!!.jsonPrimitive.content)

        val nwAuto = byTag.getValue("non-worker-auto-out")
        assertEquals("urltest", nwAuto["type"]!!.jsonPrimitive.content)
        assertEquals("non-worker-auto-out", byTag.getValue("youtube-out")["default"]!!.jsonPrimitive.content)
        assertEquals("non-worker-auto-out", byTag.getValue("huggingface-out")["default"]!!.jsonPrimitive.content)
    }

    @Test
    fun `parses socks5 http ssh httpupgrade and enforces transit cloudflare-free and extended packs`() {
        val id = listOf("00112233", "4455", "6677", "8899", "aabbccddeeff").joinToString("-")
        val socks = ServerUriParser.parse("socks5://alice:s3cr3t@198.51.100.51:1080#FI%20SOCKS").getOrThrow()
        assertEquals(ServerProtocol.SOCKS5, socks.protocol)
        assertEquals("FI", socks.region)

        val httpsProxy = ServerUriParser.parse("https-proxy://bob:pass1@198.51.100.52:443#NL%20HTTPS").getOrThrow()
        assertEquals(ServerProtocol.HTTP_PROXY, httpsProxy.protocol)
        assertEquals("198.51.100.52", httpsProxy.sni)
        assertTrue(ServerUriParser.parse("https://example.com/page").isFailure)

        val ssh = ServerUriParser.parse("ssh://tunnel:pw99@198.51.100.53:22#DE%20SSH").getOrThrow()
        assertEquals(ServerProtocol.SSH, ssh.protocol)
        assertTrue(ServerQualityScorer.isDpiResistant(ServerProtocol.SSH))

        val hu =
            ServerUriParser
                .parse("vless://$id@198.51.100.54:443?security=tls&type=httpupgrade&path=/up&host=cdn.example.com&sni=cdn.example.com#HU")
                .getOrThrow()
        assertEquals(ServerProtocol.VLESS_WS, hu.protocol)
        assertTrue(hu.httpUpgrade)

        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "${"A".repeat(43)}=", ipv6Address = "2606:4700:110:8a36:df92:102a:9602:fa18"),
                worker =
                    WorkerConfig(
                        server = "103.31.4.1",
                        uuid = id,
                        domain = "worker.example.com",
                        proxyIp = "203.0.113.10",
                    ),
                clashApiSecret = "test-secret",
                hotspot = HotspotConfig(password = "test-hotspot-pass"),
                customServers = listOf(socks, httpsProxy, ssh, hu),
                transitMode = true,
                cloudflareFreeMode = true,
            )
        val root = Json.parseToJsonElement(SingboxConfigGenerator().generateRuntime(profile)).jsonObject
        val byTag = root["outbounds"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }

        val primary = byTag.getValue("primary-auto-out")
        assertEquals("45s", primary["interval"]!!.jsonPrimitive.content)
        val primaryMembers = primary["outbounds"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(primaryMembers.none { it == "warp-amnezia-out" || it.startsWith("cf-worker-") })

        val huOb = byTag.getValue(hu.outboundTag)
        assertEquals("httpupgrade", huOb["transport"]!!.jsonObject["type"]!!.jsonPrimitive.content)
        assertEquals("socks", byTag.getValue(socks.outboundTag)["type"]!!.jsonPrimitive.content)
        assertEquals("http", byTag.getValue(httpsProxy.outboundTag)["type"]!!.jsonPrimitive.content)
        assertEquals("ssh", byTag.getValue(ssh.outboundTag)["type"]!!.jsonPrimitive.content)

        // media-travel-out invariant: never uses Cloudflare Worker or primary-auto-out.
        val mediaMembers = byTag.getValue("media-travel-out")["outbounds"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(mediaMembers.none { it.startsWith("cf-worker-") || it == "primary-auto-out" })

        val rules = root["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertTrue(rules.any { it["outbound"]?.jsonPrimitive?.content == "dev-cloud-out" })
        assertTrue(rules.any { it["outbound"]?.jsonPrimitive?.content == "media-travel-out" })
        assertTrue(
            rules.any {
                it["domain_suffix"]?.jsonArray?.any { d -> d.jsonPrimitive.content == "perplexity.ai" } == true &&
                    it["outbound"]?.jsonPrimitive?.content == "ai-general-out"
            },
        )
        // Base Google services always use the verified primary pool (never direct or mesh).
        assertTrue(
            rules.any {
                it["domain_suffix"]?.jsonArray?.any { d -> d.jsonPrimitive.content == "google.com" } == true &&
                    it["outbound"]?.jsonPrimitive?.content == "primary-auto-out"
            },
        )
        assertTrue(CleanServerCatalog.SUBSCRIPTION_SOURCES.any { it.id == "igareck-white-cidr" })
        assertTrue(CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.any { it.host == "dns.comss.one" })
    }

    @Test
    fun `v142 decodes html-encoded amp, wires chosen DoH to dns-proxy, adds compact feeds and RU direct services`() {
        val id = listOf("00112233", "4455", "6677", "8899", "aabbccddeeff").joinToString("-")
        val ampUri =
            "vless://$id@198.51.100.77:443?security=reality&amp;type=tcp&amp;sni=www.microsoft.com&amp;pbk=$validPbk&amp;flow=xtls-rprx-vision#LT%20Amp"
        val parsed = ServerUriParser.parse(ampUri).getOrThrow()
        assertEquals(ServerProtocol.VLESS_REALITY, parsed.protocol)
        assertEquals(validPbk, parsed.publicKey)
        assertEquals("www.microsoft.com", parsed.sni)

        val compactNode = parsed.copy(sourceFeed = "slxkware-white")
        val noisyNode = parsed.copy(port = 80, sourceFeed = "kort0881-vless")
        assertTrue(ServerQualityScorer.score(compactNode, 100) > ServerQualityScorer.score(noisyNode, 100))

        assertTrue(CleanServerCatalog.SUBSCRIPTION_SOURCES.any { it.id == "slxkware-white" })
        assertTrue(CleanServerCatalog.SUBSCRIPTION_SOURCES.any { it.id == "zieng-vless" })
        assertTrue(CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.any { it.host == "freedns.controld.com" })
        assertTrue(CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.any { it.host == "anycast.uncensoreddns.org" })

        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker = WorkerConfig(),
                smartDns = SmartDnsConfig(dohHost = "dns.comss.one"),
                clashApiSecret = "test-secret",
                hotspot = HotspotConfig(password = "test-hotspot-pass"),
                customServers = listOf(compactNode),
            )
        val root = Json.parseToJsonElement(SingboxConfigGenerator().generateRuntime(profile)).jsonObject
        val dnsServers = root["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
        val dnsProxy = dnsServers.first { it["tag"]!!.jsonPrimitive.content == "dns-proxy" }
        assertEquals("dns.comss.one", dnsProxy["server"]!!.jsonPrimitive.content)

        val rules = root["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertTrue(
            rules.any {
                it["outbound"]?.jsonPrimitive?.content == "direct-out" &&
                    it["domain_suffix"]?.jsonArray?.any { d -> d.jsonPrimitive.content == "yandex.net" } == true
            },
        )
    }

    @Test
    fun `v150 supports DoT DoQ fallback DNS, tls fragment on WS-Trojan-Worker only, and pinned priority`() {
        val id = listOf("00112233", "4455", "6677", "8899", "aabbccddeeff").joinToString("-")
        val ws =
            ServerUriParser
                .parse("vless://$id@198.51.100.81:443?security=tls&type=ws&path=/ws&host=ws.example.com&sni=ws.example.com#WS")
                .getOrThrow()
        val pinnedReality =
            ServerUriParser
                .parse(
                    "vless://$id@198.51.100.82:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=$validPbk&flow=xtls-rprx-vision#Pinned",
                ).getOrThrow()
                .copy(pinned = true)

        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker =
                    WorkerConfig(
                        server = "103.31.4.1",
                        uuid = id,
                        domain = "worker.example.com",
                        proxyIp = "203.0.113.10",
                    ),
                smartDns = SmartDnsConfig(dohHost = "tls://dns.quad9.net:853"),
                fallbackDnsHost = "quic://unfiltered.adguard-dns.com:853",
                tlsFragmentEnabled = true,
                clashApiSecret = "test-secret",
                hotspot = HotspotConfig(password = "test-hotspot-pass"),
                customServers = listOf(ws, pinnedReality),
            )
        val root = Json.parseToJsonElement(SingboxConfigGenerator().generateRuntime(profile)).jsonObject
        val dnsServers = root["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
        val dnsProxy = dnsServers.first { it["tag"]!!.jsonPrimitive.content == "dns-proxy" }
        assertEquals("tls", dnsProxy["type"]!!.jsonPrimitive.content)
        assertEquals("dns.quad9.net", dnsProxy["server"]!!.jsonPrimitive.content)
        assertEquals("853", dnsProxy["server_port"]!!.jsonPrimitive.content)
        val dnsFb = dnsServers.first { it["tag"]!!.jsonPrimitive.content == "dns-proxy-fallback" }
        assertEquals("quic", dnsFb["type"]!!.jsonPrimitive.content)
        assertEquals("unfiltered.adguard-dns.com", dnsFb["server"]!!.jsonPrimitive.content)

        val byTag = root["outbounds"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }
        assertEquals(
            "true",
            byTag
                .getValue(ws.outboundTag)["tls"]!!
                .jsonObject["fragment"]!!
                .jsonPrimitive.content,
        )
        assertEquals(
            "true",
            byTag
                .getValue("cf-worker-vless-out")["tls"]!!
                .jsonObject["fragment"]!!
                .jsonPrimitive.content,
        )
        assertFalse(byTag.getValue(pinnedReality.outboundTag)["tls"]!!.jsonObject.containsKey("fragment"))
        assertEquals(
            pinnedReality.outboundTag,
            byTag
                .getValue("primary-auto-out")["outbounds"]!!
                .jsonArray[0]
                .jsonPrimitive.content,
        )
    }

    @Test
    fun `v160 geoip-ru direct and per-service node binding invariants`() {
        val id = listOf("00112233", "4455", "6677", "8899", "aabbccddeeff").joinToString("-")
        val deNode =
            ServerUriParser
                .parse("vless://$id@198.51.100.70:443?security=reality&sni=www.microsoft.com&pbk=$validPbk&fp=chrome#DE%20Fast")
                .getOrThrow()
        val nlNode =
            ServerUriParser
                .parse("vless://$id@198.51.100.71:443?security=reality&sni=www.microsoft.com&pbk=$validPbk&fp=chrome#NL%20AI")
                .getOrThrow()

        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker =
                    WorkerConfig(
                        server = "103.31.4.1",
                        uuid = id,
                        domain = "worker.example.com",
                        proxyIp = "203.0.113.10",
                    ),
                clashApiSecret = "test-secret",
                hotspot = HotspotConfig(password = "test-hotspot-pass"),
                customServers = listOf(deNode, nlNode),
                geoipRuDirect = true,
                serviceNodeBindings =
                    mapOf(
                        "claude" to nlNode.outboundTag,
                        "youtube" to "cf-worker-vless-out", // MUST be ignored!
                    ),
            )
        val root = Json.parseToJsonElement(SingboxConfigGenerator().generateRuntime(profile)).jsonObject
        val ruleSets = root["route"]!!.jsonObject["rule_set"]!!.jsonArray.map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertTrue(ruleSets.contains("rs-geoip-ru"))
        assertTrue(
            root["route"]!!.jsonObject["rules"]!!.jsonArray.any {
                it.jsonObject["outbound"]?.jsonPrimitive?.content == "direct-out" &&
                    it.jsonObject["rule_set"]?.jsonArray?.any { t -> t.jsonPrimitive.content == "rs-geoip-ru" } == true
            },
        )
        val byTag = root["outbounds"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }
        assertEquals(nlNode.outboundTag, byTag.getValue("claude-out")["default"]!!.jsonPrimitive.content)
        assertTrue(byTag.getValue("claude-out")["outbounds"]!!.jsonArray.any { it.jsonPrimitive.content == "ai-leak-guard-block" })
        assertTrue(byTag.getValue("youtube-out")["default"]!!.jsonPrimitive.content != "cf-worker-vless-out")
        assertTrue(byTag.getValue("youtube-out")["outbounds"]!!.jsonArray.none { it.jsonPrimitive.content.startsWith("cf-worker-") })

        // Full tunnel mode omits rs-geoip-ru direct routing.
        val fullRoot =
            Json
                .parseToJsonElement(SingboxConfigGenerator().generateRuntime(profile.copy(routingMode = RoutingMode.FULL_TUNNEL)))
                .jsonObject
        assertFalse(
            fullRoot["route"]!!.jsonObject["rule_set"]!!.jsonArray.any {
                it.jsonObject["tag"]!!.jsonPrimitive.content == "rs-geoip-ru"
            },
        )
    }

    @Test
    fun `toShareUri roundtrips reality hy2 tuic trojan and ssh nodes`() {
        val synId = listOf("11223344", "5566", "7788", "99aa", "bbccddeeff00").joinToString("-")
        val uris =
            listOf(
                "vless://$synId@example.com:443?security=reality&sni=www.microsoft.com&pbk=KEYPUB123&sid=01ab&fp=chrome&flow=xtls-rprx-vision#DE%20Reality",
                "hy2://pass123@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=obfs#NL%20Hy2",
                "tuic://$synId:pass456@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr#FI%20TUIC",
                "trojan://trpass@tr.example.com:443?sni=tr.example.com#SE%20Trojan",
                "ssh://root:pw123@ssh.example.com:22#My%20SSH",
            )
        uris.forEach { raw ->
            val parsed = ServerUriParser.parse(raw).getOrThrow()
            val reencoded = ServerUriParser.toShareUri(parsed)
            val reparsed = ServerUriParser.parse(reencoded).getOrThrow()
            assertEquals(parsed.protocol, reparsed.protocol)
            assertEquals(parsed.server, reparsed.server)
            assertEquals(parsed.port, reparsed.port)
            assertEquals(parsed.uuidOrPassword, reparsed.uuidOrPassword)
        }
    }

    @Test
    fun `catalog contains expanded live feeds and dns presets`() {
        assertTrue(CleanServerCatalog.SUBSCRIPTION_SOURCES.size >= 19)
        assertTrue(CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.size >= 18)
        assertTrue(CleanServerCatalog.findSubscription("flarefeed-ru") != null)
        assertTrue(CleanServerCatalog.findSubscription("subzio-hy2") != null)
        assertTrue(CleanServerCatalog.findSubscription("aviamasters-ru") != null)
    }

    @Test
    fun `dns only mode generates lightweight tun without vpn servers`() {
        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker = WorkerConfig(),
                smartDns = SmartDnsConfig(dohHost = "dns.comss.one"),
                hotspot = HotspotConfig(password = "test-hotspot-pass"),
                clashApiSecret = "test-secret",
                routingMode = com.roadshield.core.network.model.RoutingMode.DNS_ONLY,
            )
        assertTrue(profile.validateForRuntime().isEmpty())
        val root = Json.parseToJsonElement(SingboxConfigGenerator().generateRuntime(profile)).jsonObject
        val tun = root["inbounds"]!!.jsonArray.single().jsonObject
        assertEquals("gvisor", tun["stack"]!!.jsonPrimitive.content)
        assertEquals(listOf("172.19.0.2/32"), tun["route_address"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("dns-proxy", root["dns"]!!.jsonObject["final"]!!.jsonPrimitive.content)
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject["tag"]!!.jsonPrimitive.content }
        assertEquals(listOf("direct-out"), outbounds)
    }

    @Test
    fun `singbox safe guard rejects poison nodes and activeCustomServers skips them`() {
        val id = listOf("00112233", "4455", "6677", "8899", "aabbccddeeff").joinToString("-")
        val good =
            ServerUriParser
                .parse(
                    "vless://$id@198.51.100.10:443?security=reality&sni=www.microsoft.com&pbk=$validPbk&sid=aa&flow=xtls-rprx-vision#Good",
                ).getOrThrow()
        assertTrue(good.isSingboxSafe())
        assertTrue(isValidRealityPublicKey("$validPbk="))
        assertTrue(isValidServerUuid(id))
        assertTrue(isValidServerUuid(id.replace("-", "")))
        assertFalse(isValidRealityPublicKey("short"))
        assertFalse(isValidServerUuid("not-a-uuid"))
        assertTrue(isValidWsPath("/ws?ed=2048"))
        assertFalse(isValidWsPath("/ws%zz"))
        assertFalse(isValidWsPath("/ws path"))

        val emptyKey = good.copy(publicKey = "")
        assertFalse(emptyKey.isSingboxSafe())
        val oddSid = good.copy(shortId = "abc")
        assertFalse(oddSid.isSingboxSafe())
        val badPath = good.copy(protocol = ServerProtocol.VLESS_WS, uuidOrPassword = id, wsPath = "/ws%..")
        assertFalse(badPath.isSingboxSafe())

        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker = WorkerConfig(),
                clashApiSecret = "test-secret",
                hotspot = HotspotConfig(password = "test-hotspot-pass"),
                customServers = listOf(good, emptyKey, oddSid, badPath),
            )
        assertEquals(listOf(good.id), profile.activeCustomServers().map { it.id })
    }

    @Test
    fun `parses anytls uri roundtrips share uri and emits native sing-box anytls outbound`() {
        val parsed =
            ServerUriParser
                .parse("anytls://any-pass-123@198.51.100.88:443?sni=any.example.com&fp=firefox#NL%20AnyTLS")
                .getOrThrow()
        assertEquals(ServerProtocol.ANYTLS, parsed.protocol)
        assertEquals("any-pass-123", parsed.uuidOrPassword)
        assertEquals("any.example.com", parsed.sni)
        assertEquals("chrome", parsed.fingerprint)
        assertEquals("NL", parsed.region)
        assertTrue(parsed.validate().isEmpty())
        assertTrue(parsed.isSingboxSafe())
        assertTrue(ServerQualityScorer.isDpiResistant(ServerProtocol.ANYTLS))
        assertTrue(parsed.outboundTag.startsWith("custom-"))

        val share = ServerUriParser.toShareUri(parsed)
        assertTrue(share.startsWith("anytls://"))
        val reparsed = ServerUriParser.parse(share).getOrThrow()
        assertEquals(ServerProtocol.ANYTLS, reparsed.protocol)
        assertEquals(parsed.server, reparsed.server)
        assertEquals(parsed.port, reparsed.port)
        assertEquals(parsed.uuidOrPassword, reparsed.uuidOrPassword)
        assertEquals("any.example.com", reparsed.sni)

        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "", ipv6Address = ""),
                worker = WorkerConfig(),
                clashApiSecret = "test-secret",
                hotspot = HotspotConfig(password = "test-hotspot-pass"),
                customServers = listOf(parsed),
            )
        val root = Json.parseToJsonElement(SingboxConfigGenerator().generateRuntime(profile)).jsonObject
        val byTag = root["outbounds"]!!.jsonArray.map { it.jsonObject }.associateBy { it["tag"]!!.jsonPrimitive.content }
        val any = byTag.getValue(parsed.outboundTag)
        assertEquals("anytls", any["type"]!!.jsonPrimitive.content)
        assertEquals("198.51.100.88", any["server"]!!.jsonPrimitive.content)
        assertEquals(443, any["server_port"]!!.jsonPrimitive.content.toInt())
        assertEquals("any-pass-123", any["password"]!!.jsonPrimitive.content)
        val tls = any["tls"]!!.jsonObject
        assertEquals("any.example.com", tls["server_name"]!!.jsonPrimitive.content)
        assertEquals("chrome", tls["utls"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content)
    }
}
