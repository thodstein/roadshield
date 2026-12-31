package com.roadshield.core.network.mesh

import kotlinx.serialization.Serializable

/**
 * MeshVPN (SmartRoute) settings.
 *
 * The mesh turns the aggregated pool of native proxy tunnels into a self-organising
 * network: the fastest tunnel near the user acts as the entry, a tunnel in (or near)
 * the destination country acts as the exit, and sing-box chains them with outbound
 * `detour`. Every setting is additive with safe defaults so legacy profiles decode unchanged.
 */
@Serializable
data class MeshSettings(
    /** Master switch for the MeshVPN one-button mode. */
    val enabled: Boolean = false,
    /** Per-destination-country exit selection via bundled geoip rule-sets (SmartRoute). */
    val smartExit: Boolean = true,
    /** Allow entry -> exit two-hop chains. When false only direct single-hop paths are used. */
    val multiHop: Boolean = true,
    /** Maximum number of country exit groups materialised in the sing-box config. */
    val maxCountryGroups: Int = 14,
    /** Maximum path outbounds (direct + chained) per country group. */
    val maxPathsPerCountry: Int = 3,
    /** Number of fastest chain-entry candidates. */
    val maxEntries: Int = 5,
    /** Global fallback pool size (fastest paths outside country groups). */
    val maxGlobalPaths: Int = 8,
    /** Prefer nodes with verified service reachability when ranking exits. */
    val preferVerified: Boolean = true,
    /** Re-probe the pool and rebuild the mesh automatically after feed refresh. */
    val autoRefresh: Boolean = true,
) {
    fun normalized(): MeshSettings =
        copy(
            maxCountryGroups = maxCountryGroups.coerceIn(1, 40),
            maxPathsPerCountry = maxPathsPerCountry.coerceIn(1, 6),
            maxEntries = maxEntries.coerceIn(1, 10),
            maxGlobalPaths = maxGlobalPaths.coerceIn(1, 24),
        )

    companion object {
        const val MESH_AUTO_TAG = "mesh-auto-out"
        const val COUNTRY_GROUP_PREFIX = "mesh-"
        const val COUNTRY_GROUP_SUFFIX = "-auto"
        const val CHAIN_TAG_PREFIX = "mesh-chain-"
        const val GEO_RULESET_PREFIX = "rs-geoip-"

        fun countryGroupTag(countryCode: String): String = "$COUNTRY_GROUP_PREFIX${countryCode.lowercase()}$COUNTRY_GROUP_SUFFIX"

        fun geoRuleSetTag(countryCode: String): String = "$GEO_RULESET_PREFIX${countryCode.lowercase()}"
    }
}

/** A single materialised mesh path: either a direct node or an entry -> exit chain. */
@Serializable
data class MeshPath(
    /** Stable config outbound tag (the chain clone tag for chains, the node tag for direct). */
    val outboundTag: String,
    /** "direct" or "chain". */
    val kind: String,
    /** Underlying exit node outbound tag (the node whose protocol reaches the destination). */
    val exitTag: String,
    /** Entry node outbound tag for chains; null for direct paths. */
    val entryTag: String? = null,
    /** ISO-3166 alpha-2 country of the exit (upper case), or empty when unknown. */
    val countryCode: String = "",
    /** Planner score (higher is better). */
    val score: Int = 0,
    /** Estimated round-trip latency in milliseconds (-1 when unknown). */
    val estimatedRttMs: Long = -1L,
) {
    val isChain: Boolean get() = kind == KIND_CHAIN

    companion object {
        const val KIND_DIRECT = "direct"
        const val KIND_CHAIN = "chain"
    }
}

/** A country exit cluster: an urltest group plus the geoip rule-set that feeds it. */
@Serializable
data class MeshCountryGroup(
    val countryCode: String,
    val countryName: String,
    val groupTag: String,
    val ruleSetTag: String,
    /** Outbound tags of the path members (direct nodes and/or chain clones). */
    val pathTags: List<String>,
    /** Number of distinct exit nodes represented. */
    val exitCount: Int,
)

/** Deterministic result of [MeshPlanner.plan]; consumed by config generators and UI status. */
@Serializable
data class MeshPlan(
    val enabled: Boolean,
    val generatedAtMs: Long,
    val totalCandidates: Int,
    val usableNodes: Int,
    /** Ranked entry node outbound tags (fast, chainable). */
    val entryTags: List<String>,
    val paths: List<MeshPath>,
    val countryGroups: List<MeshCountryGroup>,
    /** Members of the global mesh-auto-out urltest group. */
    val globalGroupTags: List<String>,
    /** Rule-set tags that must be declared (rs-geoip-xx). */
    val geoRuleSetTags: List<String>,
    /** Non-fatal planning notes (empty pool, missing geo data, ...). */
    val warnings: List<String>,
) {
    val isEmpty: Boolean get() = paths.isEmpty()

    /** All extra outbound tags the generator must add (chain clones + groups + global). */
    val extraGroupTags: List<String>
        get() = countryGroups.map { it.groupTag } + MeshSettings.MESH_AUTO_TAG
}

/** Runtime mesh status surfaced to the UI (and mirrored on Desktop). */
@Serializable
data class MeshStatus(
    val active: Boolean = false,
    /** idle | discovering | probing | building | connected | degraded | error */
    val phase: String = PHASE_IDLE,
    val totalTunnels: Int = 0,
    val liveTunnels: Int = 0,
    val chainPaths: Int = 0,
    val countries: Int = 0,
    val activeCountryCode: String = "",
    val activeCountryName: String = "",
    val entryName: String = "",
    val exitName: String = "",
    val entryCountryCode: String = "",
    val exitCountryCode: String = "",
    val entryLatencyMs: Long = -1L,
    val exitLatencyMs: Long = -1L,
    /** "direct" | "chain" | "". */
    val activePathKind: String = "",
    val message: String = "",
    val lastUpdatedMs: Long = 0L,
) {
    companion object {
        const val PHASE_IDLE = "idle"
        const val PHASE_DISCOVERING = "discovering"
        const val PHASE_PROBING = "probing"
        const val PHASE_BUILDING = "building"
        const val PHASE_CONNECTED = "connected"
        const val PHASE_DEGRADED = "degraded"
        const val PHASE_ERROR = "error"
    }
}
