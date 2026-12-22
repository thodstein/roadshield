package com.roadshield.core.network.failover

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicLong

class FailoverEngineTest {
    private class FakeClock(
        start: Long = 0,
    ) : FailoverClock {
        val now = AtomicLong(start)

        override fun nowMs(): Long = now.get()

        fun advance(ms: Long) {
            now.addAndGet(ms)
        }
    }

    private data class Script(
        val success: Boolean,
        val latencyMs: Long = 0,
        val advanceMs: Long = 0,
        val detail: String = "timeout",
    )

    private class ScriptedProbe(
        private val clock: FakeClock,
        private val scripts: Map<String, Script>,
    ) : ChannelProbe {
        val calls = java.util.Collections.synchronizedList(mutableListOf<Pair<String, Long>>())

        override fun probe(
            endpoint: ChannelEndpoint,
            timeoutMs: Long,
        ): ChannelProbeResult {
            calls += endpoint.id to timeoutMs
            val script = scripts[endpoint.id] ?: Script(false)
            if (script.advanceMs > 0) clock.advance(script.advanceMs)
            return ChannelProbeResult(script.success, script.latencyMs, script.detail)
        }
    }

    private val primary = ChannelEndpoint(ChannelKind.WARP, "warp-primary", "162.159.192.1", 2408)
    private val backup1 = ChannelEndpoint(ChannelKind.WARP, "warp-b1", "162.159.192.2", 2408)
    private val backup2 = ChannelEndpoint(ChannelKind.WARP, "warp-b2", "162.159.193.1", 2408)
    private val backup3 = ChannelEndpoint(ChannelKind.WARP, "warp-b3", "188.114.96.1", 2408)
    private val backup4 = ChannelEndpoint(ChannelKind.WARP, "warp-b4", "188.114.97.1", 2408)
    private val worker = ChannelEndpoint(ChannelKind.WORKER, "worker", "worker.example.com", 443)
    private val smartDns = ChannelEndpoint(ChannelKind.SMART_DNS, "smart-dns", "dns.example.com", 443)
    private val manual = ChannelEndpoint(ChannelKind.MANUAL, "manual", "node.example.com", 443)

    private fun input(
        primaryWarp: ChannelEndpoint? = primary,
        backups: List<ChannelEndpoint> = listOf(backup1, backup2, backup3, backup4),
        preferWorker: Boolean = false,
        quarantined: Set<String> = emptySet(),
        withManual: Boolean = false,
    ) = FailoverInput(
        primaryWarp = primaryWarp,
        backupWarps = backups,
        worker = worker,
        smartDns = smartDns,
        manual = if (withManual) manual else null,
        preferWorkerImmediately = preferWorker,
        quarantined = quarantined,
    )

    @Test
    fun `primary warp success selects primary and uses 4 second timeout`() {
        val clock = FakeClock()
        val probe = ScriptedProbe(clock, mapOf("warp-primary" to Script(true, 48)))
        val result = FailoverEngine(probe, clock).failover(input())

        assertEquals("warp-primary", result.selected?.id)
        assertEquals(ChannelKind.WARP, result.selectedKind)
        assertEquals(listOf("warp-primary" to 4000L), probe.calls)
        assertTrue(result.message.contains("WARP"))
        assertTrue(result.message.contains("48 мс"))
    }

    @Test
    fun `backup warp endpoints are probed in parallel and best rtt wins`() {
        val clock = FakeClock()
        val probe =
            ScriptedProbe(
                clock,
                mapOf(
                    "warp-primary" to Script(false, advanceMs = 4000),
                    "warp-b1" to Script(false),
                    "warp-b2" to Script(true, 120),
                    "warp-b3" to Script(true, 60),
                ),
            )
        val result = FailoverEngine(probe, clock).failover(input())

        assertEquals("warp-b3", result.selected?.id)
        // Only 3 backup endpoints are probed; the 4th is ignored.
        assertFalse(probe.calls.any { it.first == "warp-b4" })
        val backupCalls = probe.calls.filter { it.first.startsWith("warp-b") }
        assertEquals(3, backupCalls.size)
        backupCalls.forEach { assertEquals(2000L, it.second) }
        assertEquals(4000L, result.totalElapsedMs)
    }

    @Test
    fun `quarantined endpoints are skipped`() {
        val clock = FakeClock()
        val probe =
            ScriptedProbe(
                clock,
                mapOf(
                    "warp-b2" to Script(true, 70),
                    "worker" to Script(true, 90),
                ),
            )
        val result =
            FailoverEngine(probe, clock).failover(
                input(quarantined = setOf("warp-primary", "warp-b1", "warp-b3")),
            )

        assertEquals("warp-b2", result.selected?.id)
        assertFalse(probe.calls.any { it.first == "warp-primary" || it.first == "warp-b1" || it.first == "warp-b3" })
        assertTrue(result.steps.any { it.endpointId == "warp-primary" && it.outcome == "skipped_quarantined" })
    }

    @Test
    fun `worker takes over when udp is blocked`() {
        val clock = FakeClock()
        val probe =
            ScriptedProbe(
                clock,
                mapOf(
                    "warp-primary" to Script(false, advanceMs = 4000),
                    "warp-b1" to Script(false),
                    "warp-b2" to Script(false),
                    "warp-b3" to Script(false),
                    "worker" to Script(true, 180),
                ),
            )
        val result = FailoverEngine(probe, clock).failover(input())

        assertEquals("worker", result.selected?.id)
        assertEquals(ChannelKind.WORKER, result.selectedKind)
        assertTrue(result.message.contains("Cloudflare Worker"))
        assertTrue(probe.calls.any { it.first == "worker" && it.second == 4000L })
        assertNotNull(result.steps.firstOrNull { it.channel == ChannelKind.WORKER && it.outcome == "ok" })
    }

    @Test
    fun `network aware profile hint starts directly with worker`() {
        val clock = FakeClock()
        val probe = ScriptedProbe(clock, mapOf("worker" to Script(true, 110)))
        val result = FailoverEngine(probe, clock).failover(input(preferWorker = true))

        assertEquals("worker", result.selected?.id)
        assertEquals(listOf("worker" to 4000L), probe.calls)
    }

    @Test
    fun `falls back to smart dns then manual node`() {
        val clock = FakeClock()
        val probe =
            ScriptedProbe(
                clock,
                mapOf(
                    "warp-primary" to Script(false),
                    "warp-b1" to Script(false),
                    "warp-b2" to Script(false),
                    "warp-b3" to Script(false),
                    "worker" to Script(false),
                    "smart-dns" to Script(false),
                    "manual" to Script(true, 95),
                ),
            )
        val result = FailoverEngine(probe, clock).failover(input(withManual = true))

        assertEquals("manual", result.selected?.id)
        assertEquals(ChannelKind.MANUAL, result.selectedKind)
        val order = result.steps.map { it.endpointId }
        assertTrue(order.indexOf("worker") < order.indexOf("smart-dns"))
        assertTrue(order.indexOf("smart-dns") < order.indexOf("manual"))
    }

    @Test
    fun `smart dns is used when worker is quarantined`() {
        val clock = FakeClock()
        val probe = ScriptedProbe(clock, mapOf("smart-dns" to Script(true, 80)))
        val result =
            FailoverEngine(probe, clock).failover(
                input(primaryWarp = null, backups = emptyList(), quarantined = setOf("worker")),
            )

        assertEquals("smart-dns", result.selected?.id)
        assertTrue(result.steps.any { it.endpointId == "worker" && it.outcome == "skipped_quarantined" })
    }

    @Test
    fun `reports failure when budget is exhausted`() {
        val clock = FakeClock()
        val probe = ScriptedProbe(clock, mapOf("worker" to Script(true, 50)))
        val result =
            FailoverEngine(probe, clock).failover(
                input(primaryWarp = null, backups = emptyList()),
            )
        // Sanity: with available budget the worker succeeds.
        assertEquals("worker", result.selected?.id)

        val clock2 = FakeClock()
        val probe2 =
            object : ChannelProbe {
                override fun probe(
                    endpoint: ChannelEndpoint,
                    timeoutMs: Long,
                ): ChannelProbeResult {
                    clock2.advance(9000)
                    return ChannelProbeResult(false)
                }
            }
        val exhausted = FailoverEngine(probe2, clock2).failover(input())
        assertNull(exhausted.selected)
        assertTrue(exhausted.steps.any { it.outcome == "skipped_budget_exhausted" })
        assertTrue(exhausted.message.contains("8000"))
        assertTrue(exhausted.totalElapsedMs >= 9000)
    }

    @Test
    fun `manual node can serve as primary warp replacement`() {
        val clock = FakeClock()
        val probe = ScriptedProbe(clock, mapOf("manual" to Script(true, 30)))
        val result =
            FailoverEngine(probe, clock).failover(
                input(primaryWarp = null, backups = emptyList(), withManual = true),
            )
        assertEquals("manual", result.selected?.id)
    }
}
