package com.roadshield.core.warp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EndpointScannerTest {
    @Test
    fun `selects top five reachable endpoints sorted by rtt and skips slow ones`() {
        val candidates = (1..12).map { WarpEndpoint("162.159.192.$it", 2408) }
        val rtts =
            mapOf(
                "162.159.192.1" to 250L,
                "162.159.192.2" to 40L,
                "162.159.192.3" to 120L,
                "162.159.192.4" to 400L,
                "162.159.192.5" to 80L,
                "162.159.192.6" to 60L,
                "162.159.192.7" to 95L,
                "162.159.192.8" to 20L,
            )
        val prober =
            EndpointProber { host, _, _ ->
                val rtt = rtts[host]
                if (rtt == null) {
                    EndpointProbeOutcome(false, Long.MAX_VALUE, 100)
                } else {
                    EndpointProbeOutcome(true, rtt, 0)
                }
            }
        val result = EndpointScanner(prober, parallelism = 8).scan(candidates, topN = 5)
        assertEquals(5, result.endpoints.size)
        assertEquals(
            listOf("162.159.192.8", "162.159.192.2", "162.159.192.6", "162.159.192.5", "162.159.192.7"),
            result.endpoints.map { it.host },
        )
        assertTrue(result.endpoints.all { it.rttMs <= 300 })
        assertTrue(result.endpoints.none { it.host == "162.159.192.4" })
        assertEquals(12, result.probedCount)
    }

    @Test
    fun `quarantined endpoints are skipped`() {
        val candidates = (1..4).map { WarpEndpoint("162.159.193.$it", 2408) }
        val probed = java.util.Collections.synchronizedList(mutableListOf<String>())
        val prober =
            EndpointProber { host, _, _ ->
                probed += host
                EndpointProbeOutcome(true, 50, 0)
            }
        val result =
            EndpointScanner(prober, parallelism = 4).scan(
                candidates,
                quarantined = setOf("162.159.193.1", "162.159.193.2:2408"),
            )
        assertEquals(2, result.skippedQuarantined)
        assertEquals(listOf("162.159.193.3", "162.159.193.4"), result.endpoints.map { it.host }.sorted())
        assertFalse(probed.contains("162.159.193.1"))
        assertFalse(probed.contains("162.159.193.2"))
    }

    @Test
    fun `non zero packet loss is rejected`() {
        val prober =
            EndpointProber { host, _, _ ->
                EndpointProbeOutcome(true, 50, if (host.endsWith(".1")) 25 else 0)
            }
        val result =
            EndpointScanner(prober, parallelism = 2).scan(
                listOf(WarpEndpoint("162.159.195.1", 2408), WarpEndpoint("162.159.195.2", 2408)),
            )
        assertEquals(listOf("162.159.195.2"), result.endpoints.map { it.host })
    }

    @Test
    fun `scan respects time budget and cancels slow probes`() {
        val candidates = (1..10).map { WarpEndpoint("188.114.96.$it", 2408) }
        val prober =
            EndpointProber { _, _, timeoutMs ->
                Thread.sleep(timeoutMs.toLong())
                EndpointProbeOutcome(false, Long.MAX_VALUE, 100)
            }
        val started = System.nanoTime()
        val result = EndpointScanner(prober, parallelism = 2, perProbeTimeoutMs = 100).scan(candidates, budgetMs = 250)
        val elapsed = (System.nanoTime() - started) / 1_000_000
        assertTrue("scan took ${elapsed}ms", elapsed < 1500)
        assertTrue(result.endpoints.isEmpty())
        assertTrue(result.durationMs <= 1000)
    }

    @Test
    fun `expands all WARP subnets and ports`() {
        val candidates = EndpointScanner.expandCandidates()
        assertEquals(7 * 254 * 7, candidates.size)
        assertTrue(candidates.contains(WarpEndpoint("162.159.192.1", 2408)))
        assertTrue(candidates.contains(WarpEndpoint("188.114.99.254", 894)))
        assertEquals(7, EndpointScanner.WARP_SUBNETS.size)
        assertEquals(listOf(2408, 1701, 500, 4500, 854, 859, 894), EndpointScanner.WARP_PORTS)
        assertEquals(5, EndpointScanner.DEFAULT_TOP_N)
        assertEquals(300L, EndpointScanner.DEFAULT_MAX_RTT_MS)
        assertEquals(4000L, EndpointScanner.DEFAULT_BUDGET_MS)
    }
}
