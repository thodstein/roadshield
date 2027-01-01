package com.roadshield.app.data

import com.roadshield.core.network.model.CustomServerNode

/**
 * Pure selection/recovery rules for the public server pool. Kept outside [RoadShieldRepository]
 * so the merge and cooldown behaviour is covered by JVM unit tests.
 */
object PoolPolicy {
    const val RECOVERY_COOLDOWN_MS = 60_000L

    /**
     * Old nodes kept after a discovery run. After a real-protocol scan the fresh result is
     * authoritative and stale nodes (which silently die over hours) are dropped; only pinned
     * nodes survive because they are added separately by the repository.
     */
    fun keepOldNonPinned(
        previous: List<CustomServerNode>,
        realScanUsed: Boolean,
        newCount: Int,
    ): List<CustomServerNode> =
        when {
            realScanUsed -> emptyList()
            newCount >= 4 ->
                previous.filter {
                    !it.pinned && (it.verifiedHf || it.verifiedClaude || it.verifiedTelegram)
                }
            else -> previous.filter { !it.pinned }
        }

    /** Drops a stale custom-node preference so urltest selects a freshly verified node. */
    fun nextPreferredTag(
        current: String,
        verifiedNewTags: Set<String>,
    ): String =
        if (current.startsWith("custom-") && current !in verifiedNewTags) {
            "auto"
        } else {
            current.ifBlank { "auto" }
        }

    fun canAttemptRecovery(
        nowMs: Long,
        lastAttemptMs: Long,
    ): Boolean = nowMs - lastAttemptMs >= RECOVERY_COOLDOWN_MS

    /**
     * A tunnel is considered unusable when at most one service is green or fewer than half
     * of the services respond; in that case the pool is refreshed and the tunnel reconnected.
     */
    fun shouldRecoverPool(
        greenCount: Int,
        totalCount: Int,
    ): Boolean {
        if (totalCount <= 0) return false
        return greenCount <= 1 || greenCount * 2 < totalCount
    }
}
