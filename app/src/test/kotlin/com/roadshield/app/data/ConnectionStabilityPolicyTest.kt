package com.roadshield.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionStabilityPolicyTest {
    @Test
    fun classifyDelayMapsNullAndZeroToDead() {
        assertEquals(ConnectionStabilityPolicy.Probe.DEAD, ConnectionStabilityPolicy.classifyDelay(null))
        assertEquals(ConnectionStabilityPolicy.Probe.DEAD, ConnectionStabilityPolicy.classifyDelay(0))
        assertEquals(ConnectionStabilityPolicy.Probe.DEAD, ConnectionStabilityPolicy.classifyDelay(-5))
    }

    @Test
    fun classifyDelayMapsSlowAndHealthy() {
        assertEquals(ConnectionStabilityPolicy.Probe.HEALTHY, ConnectionStabilityPolicy.classifyDelay(120))
        assertEquals(ConnectionStabilityPolicy.Probe.HEALTHY, ConnectionStabilityPolicy.classifyDelay(2200))
        assertEquals(ConnectionStabilityPolicy.Probe.SLOW, ConnectionStabilityPolicy.classifyDelay(2201))
        assertEquals(ConnectionStabilityPolicy.Probe.SLOW, ConnectionStabilityPolicy.classifyDelay(5000))
    }

    @Test
    fun escalationThresholds() {
        assertFalse(ConnectionStabilityPolicy.shouldRetestGroups(0))
        assertTrue(ConnectionStabilityPolicy.shouldRetestGroups(1))
        assertFalse(ConnectionStabilityPolicy.shouldEscalate(1))
        assertTrue(ConnectionStabilityPolicy.shouldEscalate(2))
        assertTrue(ConnectionStabilityPolicy.shouldEscalate(4))
    }

    @Test
    fun intervalRespectsDataSaver() {
        assertEquals(ConnectionStabilityPolicy.PROBE_INTERVAL_MS, ConnectionStabilityPolicy.intervalMs(false))
        assertEquals(ConnectionStabilityPolicy.PROBE_INTERVAL_SAVER_MS, ConnectionStabilityPolicy.intervalMs(true))
    }

    @Test
    fun chooseLiveSwitchKeepsPinnedSelection() {
        val delays = mapOf("a" to 100, "b" to 900)
        assertNull(ConnectionStabilityPolicy.chooseLiveSwitch("b", delays, userPinned = true))
    }

    @Test
    fun chooseLiveSwitchMovesWhenCurrentDead() {
        val delays = mapOf("a" to 120, "b" to 0)
        assertEquals("a", ConnectionStabilityPolicy.chooseLiveSwitch("b", delays, userPinned = false))
    }

    @Test
    fun chooseLiveSwitchMovesOnlyWhenBestIsMuchFaster() {
        // Current 100 ms, best 90 ms: keep current (avoid flapping).
        assertNull(ConnectionStabilityPolicy.chooseLiveSwitch("cur", mapOf("cur" to 100, "best" to 90), false))
        // Current 1000 ms, best 300 ms: switch.
        assertEquals("best", ConnectionStabilityPolicy.chooseLiveSwitch("cur", mapOf("cur" to 1000, "best" to 300), false))
    }

    @Test
    fun chooseLiveSwitchReturnsNullWithoutValidDelays() {
        assertNull(ConnectionStabilityPolicy.chooseLiveSwitch("cur", emptyMap(), false))
        assertNull(ConnectionStabilityPolicy.chooseLiveSwitch("cur", mapOf("x" to -1), false))
    }

    @Test
    fun recoveryFromHealthTreatsYellowAsUsable() {
        // 1 green + 4 yellow of 8 -> usable 5/8, do not reconnect (slow but working).
        assertFalse(ConnectionStabilityPolicy.shouldRecoverFromHealth(green = 1, yellow = 4, total = 8))
        // 0 green + 2 yellow of 8 -> still mostly dead -> recover.
        assertTrue(ConnectionStabilityPolicy.shouldRecoverFromHealth(green = 0, yellow = 2, total = 8))
        // 1 green + 0 yellow of 8 -> recover.
        assertTrue(ConnectionStabilityPolicy.shouldRecoverFromHealth(green = 1, yellow = 0, total = 8))
        // 2 green + 1 yellow of 8 -> usable 3 < 4 -> recover.
        assertTrue(ConnectionStabilityPolicy.shouldRecoverFromHealth(green = 2, yellow = 1, total = 8))
        // 3 green + 3 yellow = 6/8 -> keep.
        assertFalse(ConnectionStabilityPolicy.shouldRecoverFromHealth(green = 3, yellow = 3, total = 8))
        // Unknown total -> never recover.
        assertFalse(ConnectionStabilityPolicy.shouldRecoverFromHealth(0, 0, 0))
    }

    @Test
    fun networkChangeDebounceRequiresConnectedState() {
        assertFalse(
            ConnectionStabilityPolicy.shouldHandleNetworkChange(
                nowMs = 10_000,
                lastHandledMs = 0,
                connected = true,
                stateConnected = false,
            ),
        )
        assertFalse(
            ConnectionStabilityPolicy.shouldHandleNetworkChange(
                nowMs = 1_000,
                lastHandledMs = 0,
                connected = true,
                stateConnected = true,
            ),
        )
        assertTrue(
            ConnectionStabilityPolicy.shouldHandleNetworkChange(
                nowMs = 10_000,
                lastHandledMs = 0,
                connected = true,
                stateConnected = true,
            ),
        )
    }
}
