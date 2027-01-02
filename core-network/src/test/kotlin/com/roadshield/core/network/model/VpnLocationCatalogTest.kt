package com.roadshield.core.network.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnLocationCatalogTest {
    private val testUuid = listOf("11111111", "2222", "4333", "8444", "555555555555").joinToString("-")

    private fun node(
        id: String,
        cc: String,
        name: String,
        latency: Long,
        score: Int = 70,
        verified: Boolean = true,
    ) = CustomServerNode(
        id = id,
        name = name,
        protocol = ServerProtocol.VLESS_REALITY,
        server = "$id.example.com",
        port = 443,
        countryCode = cc,
        uuidOrPassword = testUuid,
        sni = "www.example.com",
        publicKey = "A".repeat(43),
        shortId = "01ab",
        qualityScore = score,
        lastLatencyMs = latency,
        verifiedHf = verified,
        verifiedClaude = verified,
        verifiedTelegram = verified,
        verifiedYoutube = verified,
    )

    @Test
    fun `catalog contains exactly 20 unique permanent locations`() {
        assertEquals(20, VpnLocationCatalog.LOCATIONS.size)
        assertEquals(
            20,
            VpnLocationCatalog.LOCATIONS
                .map { it.id }
                .distinct()
                .size,
        )
        assertTrue(VpnLocationCatalog.LOCATIONS.all { it.city.isNotBlank() && it.countryCode.length == 2 })
        // The requested key regions are represented.
        listOf("NL", "DE", "FI", "EE", "LV", "LT", "PL", "SE", "NO", "DK", "GB", "FR", "CH", "AT", "ES", "IT", "TR", "SG", "JP", "US")
            .forEach { code -> assertTrue("missing $code", VpnLocationCatalog.LOCATIONS.any { it.countryCode == code }) }
    }

    @Test
    fun `resolve binds exact country nodes and sorts fastest verified first`() {
        val slow = node("nl-slow", "NL", "Amsterdam NL", 900, score = 50, verified = false)
        val fast = node("nl-fast", "NL", "Amsterdam NL", 120, score = 90)
        val statuses = VpnLocationCatalog.resolve(listOf(slow, fast))
        val ams = statuses.first { it.location.id == "amsterdam" }
        assertTrue(ams.available)
        assertTrue(ams.exactMatch)
        assertEquals("nl-fast", ams.node?.id)
        assertEquals(120, ams.latencyMs)
    }

    @Test
    fun `keyword matching finds city names without country code`() {
        val paris = node("paris", "", "Paris · France · Reality", 200)
        val statuses = VpnLocationCatalog.resolve(listOf(paris))
        val parisLoc = statuses.first { it.location.id == "paris" }
        assertTrue(parisLoc.exactMatch)
        assertEquals("paris", parisLoc.node?.id)
    }

    @Test
    fun `regional fallback used when exact country absent`() {
        val german = node("de1", "DE", "Frankfurt DE", 180)
        val statuses = VpnLocationCatalog.resolve(listOf(german))
        val ams = statuses.first { it.location.id == "amsterdam" }
        assertFalse(ams.exactMatch)
        assertNotNull(ams.node)
        assertEquals("de1", ams.node?.id)
    }

    @Test
    fun `locations without any node stay unavailable instead of fabricating servers`() {
        val statuses = VpnLocationCatalog.resolve(emptyList())
        assertEquals(20, statuses.size)
        assertTrue(statuses.none { it.available })
        assertNull(statuses.first { it.location.id == "tokyo" }.node)
        assertEquals(-1L, statuses.first { it.location.id == "tokyo" }.latencyMs)
    }

    @Test
    fun `unsafe and disabled nodes are ignored`() {
        val bad = node("bad", "JP", "Tokyo JP", 50).copy(publicKey = "short")
        val disabled = node("off", "JP", "Tokyo JP", 60).copy(enabled = false)
        val statuses = VpnLocationCatalog.resolve(listOf(bad, disabled))
        assertFalse(statuses.first { it.location.id == "tokyo" }.available)
    }
}
