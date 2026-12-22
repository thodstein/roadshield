package com.roadshield.core.warp

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

enum class QuarantineReason(
    val code: String,
) {
    HTTP_403("403"),
    HTTP_451("451"),
    CLOUDFLARE_CHALLENGE("challenge"),
}

@Serializable
data class QuarantineEntry(
    val address: String,
    val reason: QuarantineReason,
    val quarantinedAtMs: Long,
    val expiresAtMs: Long,
)

/**
 * Smart Quarantine (ТЗ §3.3): an endpoint/ProxyIP that returned HTTP 403/451 or a Cloudflare
 * Challenge on Claude/ChatGPT checks is quarantined for 24 hours; scanner and "Fix connection"
 * skip it. Can be cleared manually from settings.
 */
class SmartQuarantine(
    initial: List<QuarantineEntry> = emptyList(),
    private val ttlMs: Long = TTL_MS,
    private val json: Json = Json { ignoreUnknownKeys = true },
) {
    private val entries = LinkedHashMap<String, QuarantineEntry>()

    init {
        initial.forEach { entries[normalize(it.address)] = it }
    }

    @Synchronized
    fun quarantine(
        address: String,
        reason: QuarantineReason,
        nowMs: Long,
    ): QuarantineEntry {
        val key = normalize(address)
        require(key.isNotEmpty()) { "Quarantine address must not be empty" }
        val entry =
            QuarantineEntry(
                address = key,
                reason = reason,
                quarantinedAtMs = nowMs,
                expiresAtMs = nowMs + ttlMs,
            )
        entries[key] = entry
        return entry
    }

    @Synchronized
    fun isQuarantined(
        address: String,
        nowMs: Long,
    ): Boolean {
        prune(nowMs)
        return entries.containsKey(normalize(address))
    }

    @Synchronized
    fun active(nowMs: Long): List<QuarantineEntry> {
        prune(nowMs)
        return entries.values.sortedBy { it.expiresAtMs }
    }

    @Synchronized
    fun activeAddresses(nowMs: Long): Set<String> = active(nowMs).map { it.address }.toSet()

    @Synchronized
    fun clear(
        address: String,
        nowMs: Long,
    ) {
        prune(nowMs)
        entries.remove(normalize(address))
    }

    @Synchronized
    fun clearAll() {
        entries.clear()
    }

    @Synchronized
    fun exportJson(): String = json.encodeToString(QuarantineSnapshot(entries.values.toList()))

    @Synchronized
    fun importJson(
        payload: String,
        nowMs: Long,
    ) {
        val snapshot = runCatching { json.decodeFromString<QuarantineSnapshot>(payload) }.getOrNull() ?: return
        entries.clear()
        snapshot.entries.forEach { entries[normalize(it.address)] = it }
        prune(nowMs)
    }

    private fun prune(nowMs: Long) {
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            if (iterator.next().value.expiresAtMs <= nowMs) iterator.remove()
        }
    }

    private fun normalize(address: String): String = address.trim().lowercase()

    @Serializable
    private data class QuarantineSnapshot(
        val entries: List<QuarantineEntry>,
    )

    companion object {
        const val TTL_MS: Long = 24L * 60L * 60L * 1000L
    }
}
