package com.roadshield.app.data

import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.ServerProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PoolPolicyTest {
    private fun node(
        id: String,
        verifiedHf: Boolean = false,
        verifiedClaude: Boolean = false,
        verifiedTelegram: Boolean = false,
        pinned: Boolean = false,
    ) = CustomServerNode(
        id = id,
        name = id,
        protocol = ServerProtocol.VLESS_REALITY,
        server = "203.0.113.10",
        port = 443,
        verifiedHf = verifiedHf,
        verifiedClaude = verifiedClaude,
        verifiedTelegram = verifiedTelegram,
        pinned = pinned,
    )

    @Test
    fun `real scan drops stale old nodes but keeps pinned separately`() {
        val old = listOf(node("old-verified", verifiedHf = true), node("old-dead"), node("pinned", pinned = true))
        val kept = PoolPolicy.keepOldNonPinned(old, realScanUsed = true, newCount = 2)
        assertTrue(kept.isEmpty())
    }

    @Test
    fun `fallback prefilter keeps only verified old nodes when fresh pool is large`() {
        val old = listOf(node("old-verified", verifiedTelegram = true), node("old-dead"), node("pinned", pinned = true))
        val kept = PoolPolicy.keepOldNonPinned(old, realScanUsed = false, newCount = 5)
        assertEquals(listOf("old-verified"), kept.map { it.id })
    }

    @Test
    fun `fallback prefilter keeps non-pinned old nodes for small fresh pool`() {
        val old = listOf(node("old-verified", verifiedHf = true), node("old-dead"), node("pinned", pinned = true))
        val kept = PoolPolicy.keepOldNonPinned(old, realScanUsed = false, newCount = 2)
        assertEquals(listOf("old-verified", "old-dead"), kept.map { it.id })
    }

    @Test
    fun `stale custom preference resets to auto while working preference is preserved`() {
        assertEquals("auto", PoolPolicy.nextPreferredTag("custom-dead", setOf("custom-live")))
        assertEquals("custom-live", PoolPolicy.nextPreferredTag("custom-live", setOf("custom-live")))
        assertEquals("auto", PoolPolicy.nextPreferredTag("", setOf("custom-live")))
        assertEquals("cf-worker-vless-out", PoolPolicy.nextPreferredTag("cf-worker-vless-out", emptySet()))
    }

    @Test
    fun `unhealthy health score triggers pool recovery`() {
        assertTrue(PoolPolicy.shouldRecoverPool(greenCount = 0, totalCount = 8))
        assertTrue(PoolPolicy.shouldRecoverPool(greenCount = 1, totalCount = 8))
        assertTrue(PoolPolicy.shouldRecoverPool(greenCount = 3, totalCount = 8))
        assertFalse(PoolPolicy.shouldRecoverPool(greenCount = 4, totalCount = 8))
        assertFalse(PoolPolicy.shouldRecoverPool(greenCount = 7, totalCount = 8))
        assertFalse(PoolPolicy.shouldRecoverPool(greenCount = 0, totalCount = 0))
    }

    @Test
    fun `recovery respects cooldown`() {
        assertFalse(PoolPolicy.canAttemptRecovery(nowMs = 30_000L, lastAttemptMs = 0L))
        assertTrue(PoolPolicy.canAttemptRecovery(nowMs = 61_000L, lastAttemptMs = 0L))
        assertFalse(PoolPolicy.canAttemptRecovery(nowMs = 90_000L, lastAttemptMs = 60_000L))
        assertTrue(PoolPolicy.canAttemptRecovery(nowMs = 120_000L, lastAttemptMs = 60_000L))
    }
}
