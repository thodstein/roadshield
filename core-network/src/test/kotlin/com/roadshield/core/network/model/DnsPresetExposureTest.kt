package com.roadshield.core.network.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsPresetExposureTest {
    @Test
    fun `ui presets start with legacy list and add catalog extensions`() {
        val legacy = CleanServerCatalog.CLEAN_SMART_DNS_PRESETS
        val all = RoadShieldDnsCatalog.allSmartDnsPresets()
        assertEquals(legacy.size, RoadShieldDnsCatalog.LEGACY_PRESET_COUNT)
        assertEquals(legacy.map { it.host }, all.take(legacy.size).map { it.host })
        assertTrue("catalog must expose more resolvers than legacy 27", all.size > legacy.size)
        val hosts = all.map { it.host.trim().lowercase() }
        assertEquals("UI preset hosts must be unique", hosts.size, hosts.toSet().size)
    }

    @Test
    fun `ui presets expose new private anti-dpi endpoints`() {
        val hosts = RoadShieldDnsCatalog.allSmartDnsPresets().map { it.host }
        assertTrue(hosts.any { it.contains("doh.opendns.com") })
        assertTrue(hosts.any { it == "tls://dns.google:853" || it == "tls://dns.google" })
        assertTrue(hosts.any { it.startsWith("tls://dns.adguard-dns.com") })
        assertTrue(hosts.any { it.startsWith("tls://dns.nextdns.io") })
        assertTrue(hosts.contains("tls://dns.malw.link:853"))
    }

    @Test
    fun `every exposed preset has a title and description`() {
        RoadShieldDnsCatalog.allSmartDnsPresets().forEach { preset ->
            assertTrue("empty title for ${preset.host}", preset.title.isNotBlank())
            assertTrue("empty description for ${preset.host}", preset.description.isNotBlank())
        }
    }
}
