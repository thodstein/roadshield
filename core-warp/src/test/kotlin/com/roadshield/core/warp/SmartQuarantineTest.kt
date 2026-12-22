package com.roadshield.core.warp

import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.OutboundChannel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SmartQuarantineTest {
    private val hour = 60L * 60L * 1000L

    @Test
    fun `quarantine lasts 24 hours and expires afterwards`() {
        val quarantine = SmartQuarantine()
        val now = 1_000_000L
        quarantine.quarantine("162.159.192.5:2408", QuarantineReason.HTTP_403, now)
        assertTrue(quarantine.isQuarantined("162.159.192.5:2408", now + hour))
        assertTrue(quarantine.isQuarantined("162.159.192.5:2408", now + 24 * hour - 1))
        assertFalse(quarantine.isQuarantined("162.159.192.5:2408", now + 24 * hour))
        assertTrue(quarantine.active(now + 24 * hour).isEmpty())
    }

    @Test
    fun `all trigger reasons are recorded and case normalized`() {
        val quarantine = SmartQuarantine()
        val now = 500L
        quarantine.quarantine("Worker.Example.COM:443", QuarantineReason.HTTP_451, now)
        quarantine.quarantine("162.159.193.7", QuarantineReason.CLOUDFLARE_CHALLENGE, now + 1)
        val active = quarantine.active(now + 2)
        assertEquals(2, active.size)
        assertEquals(setOf("worker.example.com:443", "162.159.193.7"), active.map { it.address }.toSet())
        assertTrue(active.any { it.reason == QuarantineReason.HTTP_451 })
        assertTrue(active.any { it.reason == QuarantineReason.CLOUDFLARE_CHALLENGE })
        assertFalse(quarantine.isQuarantined("162.159.192.1", now + 2))
    }

    @Test
    fun `manual clear removes single entry or all entries`() {
        val quarantine = SmartQuarantine()
        quarantine.quarantine("a.example:443", QuarantineReason.HTTP_403, 1000)
        quarantine.quarantine("b.example:443", QuarantineReason.CLOUDFLARE_CHALLENGE, 1000)
        quarantine.clear("A.EXAMPLE:443", 1001)
        assertFalse(quarantine.isQuarantined("a.example:443", 1002))
        assertTrue(quarantine.isQuarantined("b.example:443", 1002))
        quarantine.clearAll()
        assertTrue(quarantine.active(1003).isEmpty())
    }

    @Test
    fun `json export import preserves entries`() {
        val quarantine = SmartQuarantine()
        quarantine.quarantine("162.159.192.1:2408", QuarantineReason.HTTP_403, 1000)
        val payload = quarantine.exportJson()
        val restored = SmartQuarantine()
        restored.importJson(payload, 2000)
        assertTrue(restored.isQuarantined("162.159.192.1:2408", 2000))
        // Corrupted payload is ignored safely and keeps existing entries.
        restored.importJson("{broken", 2000)
        assertTrue(restored.isQuarantined("162.159.192.1:2408", 2000))
        assertFalse(restored.isQuarantined("162.159.192.1:2408", 1000 + SmartQuarantine.TTL_MS))
    }

    @Test
    fun `network aware profiles remember channel per wifi and operator`() {
        val profiles = NetworkAwareProfiles()
        val preset = AmneziaPreset(jc = 4, jmin = 45, jmax = 90)
        profiles.recordWifi(
            ssid = "Hotel-Guest",
            channel = OutboundChannel.WORKER,
            endpoint = "worker.example.com",
            endpointPort = 443,
            preset = preset,
            udpBlocked = true,
            nowMs = 100,
        )
        profiles.recordMobile(
            mccMnc = "250-01",
            channel = OutboundChannel.WARP,
            endpoint = "162.159.192.7",
            endpointPort = 2408,
            preset = preset,
            udpBlocked = false,
            nowMs = 200,
        )

        val wifi = profiles.findWifi("Hotel-Guest")
        assertNotNull(wifi)
        assertEquals("cf-worker-vless-out", wifi!!.bestChannel)
        assertEquals(45, wifi.preset!!.jmin)
        assertTrue(wifi.udpBlocked)
        assertTrue(profiles.shouldStartWithWorker(NetworkAwareProfiles.wifiKey("Hotel-Guest")))

        val mobile = profiles.findMobile("250-01")
        assertNotNull(mobile)
        assertEquals("warp-amnezia-out", mobile!!.bestChannel)
        assertFalse(profiles.shouldStartWithWorker(NetworkAwareProfiles.mobileKey("250-01")))
        assertFalse(profiles.shouldSuggestFullTunnelForNewWifi("Hotel-Guest"))
        assertTrue(profiles.shouldSuggestFullTunnelForNewWifi("Airport-Free-WiFi"))
        assertNull(profiles.findWifi("Unknown"))
    }

    @Test
    fun `network profiles json roundtrip`() {
        val profiles = NetworkAwareProfiles()
        profiles.recordWifi("Home", OutboundChannel.WARP, "162.159.192.1", 2408, AmneziaPreset(), false, 10)
        val restored = NetworkAwareProfiles()
        restored.importJson(profiles.exportJson())
        assertEquals(1, restored.activeRecords().size)
        assertEquals("warp-amnezia-out", restored.findWifi("Home")!!.bestChannel)
        restored.clear(NetworkAwareProfiles.wifiKey("Home"))
        assertNull(restored.findWifi("Home"))
    }
}
