package com.roadshield.core.storage

/**
 * Masks secrets (private keys, UUIDs, passwords, tokens, proxy credentials, PEM blocks)
 * before a log line enters the in-memory ring buffer or is copied/exported.
 */
object LogMasker {
    private val PEM_BLOCK =
        Regex(
            "-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----",
        )
    private val UUID =
        Regex(
            "(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        )
    private val KEY_VALUE =
        Regex(
            "(?i)(private_key|password|passwd|secret|token|api_key|apikey|uuid|authorization|proxy-authorization|clash_secret)([\"']?\\s*[:=]\\s*[\"']?)([^\\s\"',;}]+)",
        )
    private val PROXY_URL_CREDENTIALS = Regex("(?i)([a-z][a-z0-9+.-]*://)([^:/@\\s]+):([^@\\s]+)@")
    private val PROXY_WORD_CREDENTIALS = Regex("(?i)\\bProxy\\s+(?![a-z][a-z0-9+.-]*://)[^\\s@]+@")
    private val AUTH_SCHEME = Regex("(?i)\\b(Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]+")
    private val WIREGUARD_KEY = Regex("(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")

    fun mask(line: String): String {
        var result = line
        result = PEM_BLOCK.replace(result, "[REDACTED_PEM]")
        result =
            PROXY_URL_CREDENTIALS.replace(result) { match ->
                "${match.groupValues[1]}***:***@"
            }
        result = PROXY_WORD_CREDENTIALS.replace(result, "Proxy ***:***@")
        result =
            AUTH_SCHEME.replace(result) { match ->
                "${match.groupValues[1]} [REDACTED]"
            }
        result = UUID.replace(result, "[REDACTED_UUID]")
        result = WIREGUARD_KEY.replace(result, "[REDACTED_KEY]")
        result =
            KEY_VALUE.replace(result) { match ->
                val separator = match.groupValues[2]
                val value = match.groupValues[3]
                if (value.startsWith("[REDACTED") ||
                    value.equals("Bearer", ignoreCase = true) ||
                    value.equals("Basic", ignoreCase = true)
                ) {
                    match.value
                } else {
                    "${match.groupValues[1]}$separator[REDACTED]"
                }
            }
        return result
    }

    fun maskAll(lines: List<String>): List<String> = lines.map(::mask)
}

/** In-memory ring buffer, masked, at most maxLines (500 per ТЗ §7). */
class RingLogBuffer(
    private val maxLines: Int = MAX_LINES,
) {
    private val lines = ArrayDeque<String>()

    init {
        require(maxLines > 0) { "maxLines must be positive" }
    }

    @Synchronized
    fun append(line: String) {
        lines.addLast(LogMasker.mask(line))
        while (lines.size > maxLines) {
            lines.removeFirst()
        }
    }

    @Synchronized
    fun snapshot(): List<String> = lines.toList()

    @Synchronized
    fun exportText(): String = lines.joinToString("\n")

    @Synchronized
    fun clear() {
        lines.clear()
    }

    @Synchronized
    fun size(): Int = lines.size

    companion object {
        const val MAX_LINES: Int = 500
    }
}
