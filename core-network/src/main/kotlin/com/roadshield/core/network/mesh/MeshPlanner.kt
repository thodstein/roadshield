package com.roadshield.core.network.mesh

import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.ServerQualityScorer

/**
 * Deterministic MeshVPN path planner (the RoadShield equivalent of PsyMesh SmartRoute).
 *
 * The planner turns a large, heterogeneous node pool into a small set of high-quality
 * **paths** and **country exit groups**:
 *
 * - **Entry** — a fast, chainable tunnel close to the user (low measured RTT);
 * - **Exit** — a tunnel in (or near) the destination country, chosen by quality and
 *   verified reachability;
 * - **Path** — either a single hop (`direct`) or an `entry -> exit` chain materialised in
 *   sing-box as an exit outbound with `detour = entry`;
 * - **Country group** — an `urltest` cluster of that country's paths, fed by a geoip
 *   rule-set so traffic to a country exits inside it ("выход рядом с сайтом").
 *
 * The planner is pure: no I/O, no clock reads beyond the supplied `nowMs`, identical
 * output for identical input. The Rust port in `desktop/src-tauri/src/mesh.rs` must keep
 * the same ordering, caps and tag format.
 */
object MeshPlanner {
    /**
     * Countries for which RoadShield ships a verified `rs-geoip-<cc>.srs` rule-set.
     * The list covers the countries most often present in the aggregated anti-DPI feeds.
     */
    val BUNDLED_GEO_COUNTRIES: List<String> =
        listOf(
            "us",
            "de",
            "nl",
            "gb",
            "fr",
            "ca",
            "jp",
            "sg",
            "il",
            "ee",
            "lv",
            "lt",
            "pl",
            "fi",
            "se",
            "no",
            "dk",
            "tr",
            "ae",
            "in",
            "au",
            "kr",
            "hk",
            "br",
            "ch",
            "at",
            "es",
            "it",
            "be",
            "ua",
            "cz",
            "ro",
        )

    fun plan(
        nodes: List<CustomServerNode>,
        settings: MeshSettings,
        availableGeoCountries: Set<String> = BUNDLED_GEO_COUNTRIES.toSet(),
        nowMs: Long = 0L,
    ): MeshPlan {
        val cfg = settings.normalized()
        val warnings = mutableListOf<String>()
        val candidates = nodes.filter { it.server.isNotBlank() && it.port in 1..65535 }
        if (candidates.isEmpty()) {
            warnings += "mesh-no-servers"
            return MeshPlan(
                enabled = cfg.enabled,
                generatedAtMs = nowMs,
                totalCandidates = nodes.size,
                usableNodes = 0,
                entryTags = emptyList(),
                paths = emptyList(),
                countryGroups = emptyList(),
                globalGroupTags = emptyList(),
                geoRuleSetTags = emptyList(),
                warnings = warnings,
            )
        }

        data class Ranked(
            val node: CustomServerNode,
            val cc: String,
            val prefix: String,
            val score: Int,
        )

        val ranked =
            candidates.map { n ->
                Ranked(
                    node = n,
                    cc = MeshGeo.countryOf(n),
                    prefix = MeshGeo.networkPrefix(n),
                    score = ServerQualityScorer.score(n, n.lastLatencyMs),
                )
            }

        // ---- Entries: fastest chainable tunnels, one per network prefix ----
        val entries =
            ranked
                .filter { MeshGeo.isChainable(it.node.protocol) }
                .sortedWith(
                    compareBy<Ranked> { latencyKey(it.node) }
                        .thenByDescending { it.score }
                        .thenBy { it.node.id },
                ).distinctBy { it.prefix }
                .take(cfg.maxEntries)
        val entryTags = entries.map { it.node.outboundTag }
        if (cfg.multiHop && entries.isEmpty()) warnings += "mesh-no-chain-entries"

        // ---- Country exits ----
        val byCountry =
            ranked
                .filter { it.cc.length == 2 }
                .groupBy { it.cc.uppercase() }

        data class CountryBuild(
            val cc: String,
            val paths: List<MeshPath>,
            val exitCount: Int,
            val rankScore: Int,
            val bestVerified: Int,
            val hasPinned: Boolean,
        )

        val countryBuilds = mutableListOf<CountryBuild>()
        var chainIndex = 0
        val allPaths = mutableListOf<MeshPath>()

        for ((cc, inCountry) in byCountry) {
            if (cc.lowercase() !in availableGeoCountries.map { it.lowercase() }.toSet()) continue

            val exitsSorted =
                inCountry.sortedWith(
                    compareByDescending<Ranked> { it.node.pinned }
                        .thenByDescending { verifiedCount(it.node) }
                        .thenByDescending { it.score }
                        .thenBy { latencyKey(it.node) }
                        .thenBy { it.node.id },
                )

            val directSlots = if (cfg.multiHop) 1 else cfg.maxPathsPerCountry
            val chainSlots =
                if (cfg.multiHop) {
                    (cfg.maxPathsPerCountry - directSlots).coerceAtLeast(0)
                } else {
                    0
                }

            val paths = mutableListOf<MeshPath>()
            val usedExitTags = mutableSetOf<String>()

            // Always keep at least one direct path per country (chaining may be blocked).
            exitsSorted.take(directSlots).forEach { r ->
                if (usedExitTags.add(r.node.outboundTag)) {
                    paths +=
                        MeshPath(
                            outboundTag = r.node.outboundTag,
                            kind = MeshPath.KIND_DIRECT,
                            exitTag = r.node.outboundTag,
                            entryTag = null,
                            countryCode = cc,
                            score = r.score,
                            estimatedRttMs = r.node.lastLatencyMs.takeIf { it > 0 } ?: -1L,
                        )
                }
            }

            // Chained paths: best chainable exits via diverse fast entries.
            if (chainSlots > 0) {
                val chainableExits =
                    exitsSorted.filter {
                        MeshGeo.isChainable(it.node.protocol) && it.node.outboundTag !in usedExitTags
                    }
                val usedEntries = mutableSetOf<String>()
                for (exit in chainableExits) {
                    if (paths.size >= cfg.maxPathsPerCountry) break
                    val entry =
                        entries.firstOrNull { e ->
                            e.node.outboundTag !in usedEntries &&
                                e.node.outboundTag != exit.node.outboundTag &&
                                e.prefix != exit.prefix &&
                                e.node.server != exit.node.server
                        } ?: continue
                    usedEntries += entry.node.outboundTag
                    usedExitTags += exit.node.outboundTag
                    val chainTag = "${MeshSettings.CHAIN_TAG_PREFIX}${chainIndex++}"
                    val rtt = estimateChainRtt(entry.node, exit.node)
                    val score =
                        (exit.score * 0.6 + entry.score * 0.4).toInt()
                    paths +=
                        MeshPath(
                            outboundTag = chainTag,
                            kind = MeshPath.KIND_CHAIN,
                            exitTag = exit.node.outboundTag,
                            entryTag = entry.node.outboundTag,
                            countryCode = cc,
                            score = score,
                            estimatedRttMs = rtt,
                        )
                }
            }

            if (paths.isNotEmpty()) {
                allPaths += paths
                val rankScore = exitsSorted.maxOfOrNull { it.score } ?: 0
                countryBuilds +=
                    CountryBuild(
                        cc = cc,
                        paths = paths,
                        exitCount = exitsSorted.size,
                        rankScore = rankScore,
                        bestVerified = exitsSorted.maxOfOrNull { verifiedCount(it.node) } ?: 0,
                        hasPinned = exitsSorted.any { it.node.pinned },
                    )
            }
        }

        // ---- Select the strongest country groups, capped ----
        // Groups with pinned/freshly verified exits come first so the mesh urltest starts on a
        // node that was actually reachable during discovery instead of a stale dead group.
        val selectedCountries =
            countryBuilds
                .sortedWith(
                    compareByDescending<CountryBuild> { it.hasPinned }
                        .thenByDescending { it.bestVerified }
                        .thenByDescending { it.exitCount }
                        .thenByDescending { it.rankScore }
                        .thenBy { it.cc },
                ).take(cfg.maxCountryGroups)

        val groups =
            selectedCountries.map { b ->
                MeshCountryGroup(
                    countryCode = b.cc,
                    countryName = MeshGeo.countryNameRu(b.cc),
                    groupTag = MeshSettings.countryGroupTag(b.cc),
                    ruleSetTag = MeshSettings.geoRuleSetTag(b.cc),
                    pathTags = b.paths.map { it.outboundTag },
                    exitCount = b.exitCount,
                )
            }
        val groupCountrySet = groups.map { it.countryCode }.toSet()

        // ---- Global fallback paths: best direct nodes outside/inside any group ----
        val groupPathTags = groups.flatMap { it.pathTags }.toSet()
        val sortedGlobal =
            ranked
                .filter { it.node.outboundTag !in groupPathTags }
                .sortedWith(
                    compareByDescending<Ranked> { it.node.pinned }
                        .thenByDescending { verifiedCount(it.node) }
                        .thenByDescending { it.score }
                        .thenBy { latencyKey(it.node) },
                )
        // Every pinned/verified node must be reachable through mesh-auto-out even when the soft
        // maxGlobalPaths cap is small; the hard ceiling keeps the outbound count bounded.
        val trustedGlobal = sortedGlobal.count { it.node.pinned || verifiedCount(it.node) > 0 }
        val globalLimit = maxOf(cfg.maxGlobalPaths, trustedGlobal).coerceIn(1, 24)
        val globalSeenPrefixes = mutableSetOf<String>()
        val globalDirect = mutableListOf<MeshPath>()
        for (r in sortedGlobal) {
            val trusted = r.node.pinned || verifiedCount(r.node) > 0
            if (!trusted && !globalSeenPrefixes.add(r.prefix)) continue
            globalSeenPrefixes.add(r.prefix)
            globalDirect +=
                MeshPath(
                    outboundTag = r.node.outboundTag,
                    kind = MeshPath.KIND_DIRECT,
                    exitTag = r.node.outboundTag,
                    countryCode = r.cc,
                    score = r.score,
                    estimatedRttMs = r.node.lastLatencyMs.takeIf { it > 0 } ?: -1L,
                )
            if (globalDirect.size >= globalLimit) break
        }
        allPaths += globalDirect

        val globalMembers =
            buildList {
                addAll(groups.map { it.groupTag })
                addAll(globalDirect.map { it.outboundTag })
            }.distinct()

        if (groups.isEmpty()) warnings += "mesh-no-geo-groups"
        if (globalMembers.isEmpty()) warnings += "mesh-empty"

        return MeshPlan(
            enabled = cfg.enabled,
            generatedAtMs = nowMs,
            totalCandidates = nodes.size,
            usableNodes = candidates.size,
            entryTags = entryTags,
            paths = allPaths.distinctBy { it.outboundTag },
            countryGroups = groups,
            globalGroupTags = globalMembers,
            geoRuleSetTags = groups.map { it.ruleSetTag }.distinct().sorted(),
            warnings = warnings.distinct(),
        )
    }

    private fun latencyKey(node: CustomServerNode): Long =
        if (node.lastLatencyMs in 1..MAX_REASONABLE_LATENCY_MS) node.lastLatencyMs else Long.MAX_VALUE

    private fun verifiedCount(node: CustomServerNode): Int =
        listOf(
            node.verifiedHf,
            node.verifiedClaude,
            node.verifiedTelegram,
            node.verifiedYoutube,
        ).count { it }

    private fun estimateChainRtt(
        entry: CustomServerNode,
        exit: CustomServerNode,
    ): Long {
        val a = entry.lastLatencyMs.takeIf { it in 1..MAX_REASONABLE_LATENCY_MS }
        val b = exit.lastLatencyMs.takeIf { it in 1..MAX_REASONABLE_LATENCY_MS }
        return when {
            a != null && b != null -> a + b
            a != null -> a
            b != null -> b
            else -> -1L
        }
    }

    private const val MAX_REASONABLE_LATENCY_MS = 15_000L
}
