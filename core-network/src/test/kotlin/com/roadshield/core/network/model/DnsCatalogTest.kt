package com.roadshield.core.network.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsCatalogTest {
    @Test
    fun `catalog has at least 24 endpoints with unique ids and host-protocol pairs`() {
        assertTrue(RoadShieldDnsCatalog.endpoints.size >= 24)
        val ids = RoadShieldDnsCatalog.endpoints.map { it.id }
        assertEquals("endpoint ids must be unique", ids.size, ids.toSet().size)
        val hostProtocol = RoadShieldDnsCatalog.endpoints.map { it.host.lowercase() to it.protocol }
        assertEquals("host+protocol pairs must be unique", hostProtocol.size, hostProtocol.toSet().size)
    }

    @Test
    fun `encrypted endpoints have valid hosts ports and paths`() {
        RoadShieldDnsCatalog.endpoints.forEach { endpoint ->
            assertTrue("blank host for ${endpoint.id}", endpoint.host.isNotBlank())
            assertFalse("whitespace in host ${endpoint.id}", endpoint.host.any { it.isWhitespace() })
            assertFalse(
                "host must not embed scheme/path for ${endpoint.id}: ${endpoint.host}",
                endpoint.host.contains("://") || endpoint.host.contains('/'),
            )
            endpoint.port?.let { port ->
                assertTrue("port out of range for ${endpoint.id}: $port", port in 1..65535)
            }
            endpoint.path?.let { path ->
                assertTrue("path must start with '/' for ${endpoint.id}: $path", path.startsWith("/"))
                assertFalse("whitespace in path ${endpoint.id}", path.any { it.isWhitespace() })
            }
            when (endpoint.protocol) {
                DnsProtocol.DOT -> assertEquals("DoT must use 853 for ${endpoint.id}", 853, endpoint.port)
                DnsProtocol.DOQ -> assertEquals("DoQ must use 853 for ${endpoint.id}", 853, endpoint.port)
                DnsProtocol.UDP -> assertNotNull("UDP endpoint must declare a port for ${endpoint.id}", endpoint.port)
                DnsProtocol.DOH -> Unit
            }
        }
    }

    @Test
    fun `first 27 legacy strings exactly reproduce clean smart dns presets`() {
        val legacyHosts = CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.map { it.host }
        val rendered = RoadShieldDnsCatalog.toLegacyPresetStrings()
        assertEquals(27, legacyHosts.size)
        assertEquals(
            "typed catalog must reproduce every legacy preset string in order",
            legacyHosts,
            rendered.take(RoadShieldDnsCatalog.LEGACY_PRESET_COUNT),
        )
        assertEquals(RoadShieldDnsCatalog.LEGACY_PRESET_COUNT, legacyHosts.size)
    }

    @Test
    fun `legacy strings contain required live hosts including opendns`() {
        val rendered = RoadShieldDnsCatalog.toLegacyPresetStrings()
        listOf(
            "dns.malw.link",
            "dns.comss.one",
            "freedns.controld.com",
            "dns.quad9.net",
            "doh.opendns.com",
        ).forEach { key ->
            assertTrue("legacy strings must contain $key", rendered.any { it.contains(key) })
        }
    }

    @Test
    fun `malw dot is present as tls url and marked ai unblock anti dpi`() {
        val malwDot = RoadShieldDnsCatalog.endpoints.single { it.id == "malw-dot" }
        assertEquals(DnsProtocol.DOT, malwDot.protocol)
        assertEquals("dns.malw.link", malwDot.host)
        assertEquals(853, malwDot.port)
        assertEquals(DnsPrivacy.AI_UNBLOCK, malwDot.privacy)
        assertTrue(malwDot.antiDpi)
        assertEquals("tls://dns.malw.link:853", RoadShieldDnsCatalog.toLegacyPresetString(malwDot))
        assertTrue(RoadShieldDnsCatalog.toLegacyPresetStrings().contains("tls://dns.malw.link:853"))
    }

    @Test
    fun `recommended pair uses different operators and primary is anti dpi`() {
        val (primary, backup) = RoadShieldDnsCatalog.recommendedPair()
        assertTrue("primary should be an anti-DPI resolver", primary.antiDpi)
        assertEquals(DnsPrivacy.AI_UNBLOCK, primary.privacy)
        assertNotEquals("recommended pair must use different hosts", primary.host, backup.host)
        assertNotEquals(
            "recommended pair must use different operators",
            RoadShieldDnsCatalog.operatorOf(primary.host),
            RoadShieldDnsCatalog.operatorOf(backup.host),
        )
    }

    @Test
    fun `protocol filters and anti dpi list are populated`() {
        assertTrue(RoadShieldDnsCatalog.antiDpiEndpoints().isNotEmpty())
        assertTrue(RoadShieldDnsCatalog.byProtocol(DnsProtocol.DOT).size >= 5)
        assertTrue(RoadShieldDnsCatalog.byProtocol(DnsProtocol.DOQ).isNotEmpty())
        assertTrue(RoadShieldDnsCatalog.byProtocol(DnsProtocol.UDP).isNotEmpty())
        assertTrue(RoadShieldDnsCatalog.byProtocol(DnsProtocol.DOH).size >= 15)
    }

    @Test
    fun `isKnownHost accepts legacy urls ips and rejects dead or unknown hosts`() {
        assertTrue(RoadShieldDnsCatalog.isKnownHost("dns.comss.one"))
        assertTrue(RoadShieldDnsCatalog.isKnownHost("tls://dns.malw.link:853"))
        assertTrue(RoadShieldDnsCatalog.isKnownHost("https://doh.opendns.com/dns-query"))
        assertTrue(RoadShieldDnsCatalog.isKnownHost("9.9.9.9"))
        assertTrue(RoadShieldDnsCatalog.isKnownHost("77.88.8.8"))
        // dns.mullvad.net is dead (timeouts) and must not be added to the catalog.
        assertFalse(RoadShieldDnsCatalog.isKnownHost("dns.mullvad.net"))
        assertFalse(RoadShieldDnsCatalog.isKnownHost(null))
        assertFalse(RoadShieldDnsCatalog.isKnownHost("   "))
    }

    @Test
    fun `dead mullvad resolver is absent and yandex udp endpoint exists`() {
        assertTrue(RoadShieldDnsCatalog.endpoints.none { it.host.contains("mullvad", ignoreCase = true) })
        val yandex = RoadShieldDnsCatalog.endpoints.single { it.id == "yandex-udp" }
        assertEquals(DnsProtocol.UDP, yandex.protocol)
        assertEquals("77.88.8.8", yandex.host)
        assertEquals(53, yandex.port)
    }

    @Test
    fun `operator grouping keeps same registrable domain together`() {
        assertEquals("adguard-dns.com", RoadShieldDnsCatalog.operatorOf("unfiltered.adguard-dns.com"))
        assertEquals("adguard-dns.com", RoadShieldDnsCatalog.operatorOf("dns.adguard-dns.com"))
        assertEquals("malw.link", RoadShieldDnsCatalog.operatorOf("dns.malw.link"))
        assertEquals("1.1.1.1", RoadShieldDnsCatalog.operatorOf("1.1.1.1"))
    }

    @Test
    fun `all returns every endpoint and legacyPresetStrings covers required hosts`() {
        assertEquals(RoadShieldDnsCatalog.endpoints, RoadShieldDnsCatalog.all())
        val strings = RoadShieldDnsCatalog.legacyPresetStrings()
        assertEquals(RoadShieldDnsCatalog.endpoints.size, strings.size)

        // Exact legacy-format elements required by the catalog contract.
        listOf(
            "tls://dns.malw.link:853",
            "dns.comss.one",
            "freedns.controld.com",
            "dns.quad9.net",
            "doh.opendns.com",
        ).forEach { expected ->
            assertTrue("legacyPresetStrings must contain exact element $expected", strings.contains(expected))
        }

        // Format spot-checks for every supported scheme and custom path.
        assertTrue(strings.contains("quic://unfiltered.adguard-dns.com:853"))
        assertTrue(strings.contains("tls://dns.switch.ch:853"))
        assertTrue(strings.contains("doh.libredns.gr/noads"))
        assertTrue(strings.contains("77.88.8.8"))

        // The canonical name and the backward-compatible alias render identically.
        assertEquals(strings, RoadShieldDnsCatalog.toLegacyPresetStrings())
    }
}
