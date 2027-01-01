package com.roadshield.app.data

/**
 * Pure decision rules for the connection-stability loop (watchdog, post-connect checks and
 * network-change handling). Kept Android-free so every threshold and switching rule is covered
 * by JVM unit tests.
 *
 * The stability model is deliberately layered to avoid visible drops:
 *  1. a failed probe first triggers an in-kernel urltest re-measure (seamless node switch,
 *     no TUN restart);
 *  2. repeated failure triggers the heal use case;
 *  3. only a genuinely unhealthy service set triggers a full pool refresh + clean reconnect.
 */
object ConnectionStabilityPolicy {
    /** Normal watchdog interval. */
    const val PROBE_INTERVAL_MS = 18_000L

    /** Slower interval in Data Saver mode. */
    const val PROBE_INTERVAL_SAVER_MS = 45_000L

    /** A measured delay above this is considered degraded (slow node). */
    const val SLOW_DELAY_MS = 2_200

    /** Consecutive failed probes before forcing urltest re-measure. */
    const val RETEST_FAILURES = 1

    /** Consecutive failed probes before escalating to heal/recovery. */
    const val ESCALATE_FAILURES = 2

    /** Wait for urltest group measurements before re-probing. */
    const val GROUP_SETTLE_MS = 3_500L

    /** Minimum time between full heal attempts from the watchdog. */
    const val FULL_HEAL_COOLDOWN_MS = 120_000L

    /** Minimum time between network-change triggered re-measures. */
    const val NETWORK_CHANGE_DEBOUNCE_MS = 4_000L

    enum class Probe { HEALTHY, SLOW, DEAD }

    fun classifyDelay(delayMs: Int?): Probe =
        when {
            delayMs == null || delayMs <= 0 -> Probe.DEAD
            delayMs > SLOW_DELAY_MS -> Probe.SLOW
            else -> Probe.HEALTHY
        }

    fun shouldRetestGroups(consecutiveFailures: Int): Boolean = consecutiveFailures >= RETEST_FAILURES

    fun shouldEscalate(consecutiveFailures: Int): Boolean = consecutiveFailures >= ESCALATE_FAILURES

    fun intervalMs(dataSaver: Boolean): Long = if (dataSaver) PROBE_INTERVAL_SAVER_MS else PROBE_INTERVAL_MS

    /**
     * Chooses a live selector switch from a Clash group delay map.
     *
     * @param currentTag the group's current `now` selection (may be null/unknown)
     * @param delays tag -> measured delay ms (only positive values are valid)
     * @param userPinned when true the user explicitly chose this node — never override it live
     * @return the tag to PUT on the selector, or null when the current node should be kept
     */
    fun chooseLiveSwitch(
        currentTag: String?,
        delays: Map<String, Int>,
        userPinned: Boolean,
    ): String? {
        if (userPinned) return null
        val valid = delays.filterValues { it > 0 }
        if (valid.isEmpty()) return null
        val best = valid.minByOrNull { it.value } ?: return null
        val currentDelay = currentTag?.let { valid[it] }
        if (currentDelay == null) return best.key
        if (best.key != currentTag && best.value * 1.6 < currentDelay) return best.key
        return null
    }

    /**
     * Health-based recovery decision that treats YELLOW services as usable-but-slow.
     * A tunnel is considered broken only when almost nothing answers or fewer than half of the
     * services are usable. This prevents reconnect loops on slow-but-working mobile networks.
     */
    fun shouldRecoverFromHealth(
        green: Int,
        yellow: Int,
        total: Int,
    ): Boolean {
        if (total <= 0) return false
        val usable = green + yellow
        return when {
            green == 0 && yellow <= 1 -> true
            usable * 2 < total -> true
            else -> false
        }
    }

    /**
     * Debounces network-change callbacks: a burst of Wi-Fi/cellular callbacks within
     * [NETWORK_CHANGE_DEBOUNCE_MS] collapses into one re-measure.
     */
    fun shouldHandleNetworkChange(
        nowMs: Long,
        lastHandledMs: Long,
        connected: Boolean,
        stateConnected: Boolean,
    ): Boolean =
        connected &&
            stateConnected &&
            nowMs - lastHandledMs >= NETWORK_CHANGE_DEBOUNCE_MS
}
