package com.roadshield.core.health

import com.roadshield.core.network.model.CustomDomainRule
import com.roadshield.core.network.model.DomainRoute
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

enum class SniffedRoute {
    DIRECT,
    PROXY,
    BLOCKED,
}

data class SniffedDomain(
    val host: String,
    val route: SniffedRoute,
    val lastSeenMs: Long,
)

/**
 * Live Domain Sniffer ("Что не открылось?"): circular buffer of the latest 20-30 hosts
 * observed in the sing-box connection log with their current route.
 */
class LiveDomainSniffer(
    private val capacity: Int = DEFAULT_CAPACITY,
) {
    private val entries = LinkedHashMap<String, SniffedDomain>()

    init {
        require(capacity > 0) { "capacity must be positive" }
    }

    @Synchronized
    fun record(
        host: String,
        route: SniffedRoute,
        nowMs: Long,
    ): SniffedDomain? {
        val normalized = normalizeHost(host) ?: return null
        entries.remove(normalized)
        val entry = SniffedDomain(normalized, route, nowMs)
        entries[normalized] = entry
        while (entries.size > capacity) {
            val oldestKey = entries.keys.first()
            entries.remove(oldestKey)
        }
        return entry
    }

    /** Returns the last N entries, newest first. */
    @Synchronized
    fun snapshot(): List<SniffedDomain> = entries.values.reversed()

    @Synchronized
    fun clear() {
        entries.clear()
    }

    @Synchronized
    fun size(): Int = entries.size

    /** Parses Clash API `/connections` payload (sing-box Clash API) and records every host. */
    fun recordClashConnections(
        payload: String,
        nowMs: Long,
    ): Int {
        val parsed = parseClashConnections(payload)
        parsed.forEach { (host, route) -> record(host, route, nowMs) }
        return parsed.size
    }

    /** Adds the host as a user proxy domain unless it is already present (proxy or direct). */
    fun addToTunnel(
        host: String,
        current: List<CustomDomainRule>,
    ): List<CustomDomainRule> {
        val normalized = normalizeHost(host) ?: throw IllegalArgumentException("Invalid host: $host")
        val filtered = current.filterNot { it.domain.equals(normalized, ignoreCase = true) }
        return filtered + CustomDomainRule(normalized, DomainRoute.PROXY)
    }

    private fun normalizeHost(raw: String): String? {
        val host = raw.trim().lowercase().trimEnd('.')
        if (host.isEmpty() || host.length > 253) return null
        if (host.startsWith("-") || host.endsWith("-") || host.contains("..")) return null
        if (!HOST_REGEX.matches(host)) return null
        return host
    }

    companion object {
        const val DEFAULT_CAPACITY: Int = 30
        private val HOST_REGEX = Regex("^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")
        private val json = Json { ignoreUnknownKeys = true }

        /** Extracts (host, route) pairs from a sing-box Clash API /connections JSON document. */
        fun parseClashConnections(payload: String): List<Pair<String, SniffedRoute>> {
            val root = runCatching { json.parseToJsonElement(payload).jsonObject }.getOrNull() ?: return emptyList()
            val connections = root["connections"] as? kotlinx.serialization.json.JsonArray ?: return emptyList()
            val result = mutableListOf<Pair<String, SniffedRoute>>()
            for (connection in connections) {
                val obj = connection as? JsonObject ?: continue
                val metadata = obj["metadata"] as? JsonObject ?: continue
                val host =
                    metadata["host"]
                        ?.jsonPrimitive
                        ?.contentOrNull
                        ?.trim()
                        ?.lowercase()
                        .orEmpty()
                if (host.isEmpty()) continue
                val chains =
                    (obj["chains"] as? kotlinx.serialization.json.JsonArray)
                        ?.mapNotNull { runCatching { it.jsonPrimitive.contentOrNull }.getOrNull() }
                        .orEmpty()
                result += host to routeFromChains(chains)
            }
            return result
        }

        fun routeFromChains(chains: List<String>): SniffedRoute =
            when {
                chains.any { it == "ai-leak-guard-block" || it == "reject" || it == "block" } -> SniffedRoute.BLOCKED
                chains.isEmpty() -> SniffedRoute.DIRECT
                chains.any { it == "direct-out" } -> SniffedRoute.DIRECT
                chains.any {
                    it == "primary-auto-out" ||
                        it == "warp-amnezia-out" ||
                        it == "cf-worker-vless-out" ||
                        it == "telegram-out" ||
                        it == "claude-out" ||
                        it == "ai-general-out" ||
                        it == "youtube-out"
                } -> SniffedRoute.PROXY
                else -> SniffedRoute.PROXY
            }
    }
}
