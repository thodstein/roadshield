package com.roadshield.core.network.pac

import com.roadshield.core.network.model.CustomDomainRule
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.SmartDnsConfig
import com.roadshield.core.network.model.WarpConfig
import com.roadshield.core.network.model.WorkerConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PacGeneratorTest {
    private val generator = PacGenerator()

    private fun referencePac(): String {
        val stream =
            javaClass.getResourceAsStream("/reference/roadshield-v1.2.1-proxy.pac")
                ?: error("PAC fixture missing")
        return stream.use { it.readBytes().toString(Charsets.UTF_8) }
    }

    private fun normalize(text: String): String = text.replace("\r\n", "\n").trimEnd()

    @Test
    fun `default config reproduces reference PAC`() {
        val generated = generator.generate(PacConfig())
        assertEquals(normalize(referencePac()), normalize(generated))
    }

    @Test
    fun `generated PAC never calls dnsResolve`() {
        val generated =
            generator.generate(
                PacConfig(
                    phoneIp = "192.168.43.1",
                    fullTunnelMode = true,
                    customProxyDomains = listOf("api.example.org"),
                ),
            )
        val codeWithoutComments = generated.lines().filterNot { it.trimStart().startsWith("//") }.joinToString("\n")
        assertFalse(Regex("\\bdnsResolve\\s*\\(").containsMatchIn(codeWithoutComments))
    }

    @Test
    fun `custom config substitutes phone ip port and flags`() {
        val generated =
            generator.generate(
                PacConfig(
                    phoneIp = "10.20.30.40",
                    proxyPort = 12080,
                    fullTunnelMode = true,
                    aiGeoLeakGuard = true,
                    youtubeProxyEnabled = false,
                    customProxyDomains = listOf("api.example.org", "api.example.org", "cdn.example.net"),
                ),
            )
        assertTrue(generated.contains("var PHONE_IP = \"10.20.30.40\";"))
        assertTrue(generated.contains("var PROXY_PORT = 12080;"))
        assertTrue(generated.contains("var FULL_TUNNEL_MODE = true;"))
        assertTrue(generated.contains("var AI_GEO_LEAK_GUARD = true;"))
        assertTrue(generated.contains("var YOUTUBE_PROXY_ENABLED = false;"))
        assertTrue(generated.contains("var CUSTOM_PROXY_DOMAINS = [\"api.example.org\", \"cdn.example.net\"];"))
        assertFalse(generated.contains("{{PHONE_IP}};"))
        // Fail-closed guard branch must remain intact.
        assertTrue(generated.contains("return AI_GEO_LEAK_GUARD ? HTTP_AND_SOCKS_STRICT : HTTP_AND_SOCKS_FALLBACK;"))
    }

    @Test
    fun `custom domains are validated and cannot inject code`() {
        val invalid = listOf("evil.com\"; return \"DIRECT\"; //", "bad_domain", "", "a..b.com")
        invalid.forEach { domain ->
            val result =
                runCatching {
                    generator.generate(PacConfig(customProxyDomains = listOf(domain)))
                }
            assertTrue("domain should be rejected: $domain", result.isFailure)
        }
    }

    @Test
    fun `invalid phone ip and port are rejected`() {
        assertTrue(runCatching { generator.generate(PacConfig(phoneIp = "999.1.1.1")) }.isFailure)
        assertTrue(runCatching { generator.generate(PacConfig(proxyPort = 0)) }.isFailure)
        assertTrue(runCatching { generator.generate(PacConfig(proxyPort = 70000)) }.isFailure)
    }

    @Test
    fun `pac config is derived from profile`() {
        val profile =
            RoadShieldProfile(
                warp = WarpConfig(privateKey = "k", ipv6Address = "2606:4700::1"),
                worker =
                    WorkerConfig(
                        server = "worker.example.com",
                        uuid = "u",
                        domain = "worker.example.com",
                        proxyIp = "203.0.113.10",
                    ),
                smartDns = SmartDnsConfig("dns.example.com"),
                hotspot = HotspotConfig(phoneIp = "192.168.43.1", proxyPort = 10808, username = "u", password = "p"),
                clashApiSecret = "s",
                routingMode = RoutingMode.FULL_TUNNEL,
                youtubeEnabled = false,
                customDomains =
                    listOf(
                        CustomDomainRule("proxy.example.org", DomainRoute.PROXY),
                        CustomDomainRule("direct.example.org", DomainRoute.DIRECT),
                    ),
            )
        val pacConfig = PacGenerator.fromProfile(profile)
        assertEquals("192.168.43.1", pacConfig.phoneIp)
        assertTrue(pacConfig.fullTunnelMode)
        assertTrue(pacConfig.aiGeoLeakGuard)
        assertFalse(pacConfig.youtubeProxyEnabled)
        assertTrue(pacConfig.customProxyDomains.contains("proxy.example.org"))
        assertTrue(pacConfig.customProxyDomains.containsAll(listOf("huggingface.co", "hf.co", "hf.space", "huggingface.cloud")))
        assertTrue(pacConfig.customProxyDomains.contains("perplexity.ai"))
        assertTrue(pacConfig.customProxyDomains.contains("github.com"))
        assertTrue(pacConfig.customProxyDomains.contains("notion.so"))
        assertTrue(pacConfig.customProxyDomains.contains("discord.com"))
        assertTrue(pacConfig.customProxyDomains.contains("spotify.com"))

        val minimal =
            PacGenerator.fromProfile(
                profile.copy(
                    bypassAiExtended = false,
                    bypassDevCloud = false,
                    bypassProductivity = false,
                    bypassSocialComm = false,
                    bypassMediaTravel = false,
                ),
            )
        assertEquals(
            listOf("proxy.example.org", "huggingface.co", "hf.co", "hf.space", "huggingface.cloud"),
            minimal.customProxyDomains,
        )
    }

    @Test
    fun `windows command matches script parameters and escapes single quotes`() {
        val config =
            HotspotConfig(
                phoneIp = "192.168.43.1",
                proxyPort = 10808,
                pacPort = 10809,
                username = "rsuser",
                password = "p'ass word",
            )
        val command = WindowsProxyCommand.build(config, mode = "Pac")
        assertTrue(command.startsWith("powershell -NoProfile -ExecutionPolicy Bypass -File .\\roadshield-windows-proxy.ps1"))
        assertTrue(command.contains("-PhoneIp 192.168.43.1"))
        assertTrue(command.contains("-ProxyPort 10808"))
        assertTrue(command.contains("-PacPort 10809"))
        assertTrue(command.contains("-User 'rsuser'"))
        assertTrue(command.contains("-Pass 'p''ass word'"))
        assertTrue(command.endsWith("-Mode Pac"))
        assertFalse(command.contains("\n"))

        assertTrue(WindowsProxyCommand.build(config, mode = "Full", persistEnv = true).endsWith("-Mode Full -PersistEnv"))
        assertTrue(runCatching { WindowsProxyCommand.build(config, mode = "Bogus") }.isFailure)
    }
}
