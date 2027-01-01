package com.roadshield.core.network.model

/**
 * Helpers for the private-panel wizard (3x-ui / Marzban / S-UI).
 *
 * All three panels expose subscription links of the shape
 * `https://panel.example.com:2053/sub/<token>` (S-UI and Marzban may add a trailing slash).
 * The wizard lets the user paste either a full subscription URL or a panel base URL + token;
 * this object validates and normalizes both without touching the network.
 */
object PanelSubscription {
    enum class PanelKind(
        val title: String,
    ) {
        MARZBAN("Marzban"),
        THREE_X_UI("3x-ui"),
        S_UI("S-UI"),
        UNKNOWN("Панель"),
    }

    private val TOKEN_RE = Regex("^[A-Za-z0-9._~-]{4,128}$")

    /** Best-effort panel kind guess from the URL path or fragment markers. */
    fun kindOf(url: String): PanelKind {
        val lower = url.lowercase()
        return when {
            lower.contains("marzban") -> PanelKind.MARZBAN
            lower.contains("3x-ui") || lower.contains("x-ui") -> PanelKind.THREE_X_UI
            lower.contains("s-ui") || lower.contains("sui") -> PanelKind.S_UI
            else -> PanelKind.UNKNOWN
        }
    }

    /**
     * Normalizes a pasted subscription URL. Returns null when the input is not a safe HTTPS
     * absolute URL with a non-empty path (credentials, query/fragment and whitespace are rejected
     * because subscription tokens must never be embedded in query strings or logs).
     */
    fun normalizeInput(raw: String): String? {
        val value = raw.trim()
        if (value.isEmpty() || value.any { it.isWhitespace() }) return null
        if (!value.startsWith("https://", ignoreCase = true)) return null
        val rest = value.substring("https://".length)
        if (rest.isEmpty()) return null
        val hostPort = rest.substringBefore('/')
        if (hostPort.isEmpty() || hostPort.contains('@')) return null
        val host = hostPort.substringBefore(':')
        if (host.isEmpty() || !host.all { it.isLetterOrDigit() || it == '.' || it == '-' }) return null
        val portPart = hostPort.substringAfter(':', "")
        if (portPart.isNotEmpty() && (portPart.toIntOrNull() ?: 0) !in 1..65535) return null
        val path = rest.substringAfter('/', "")
        if (path.isEmpty()) return null
        if (path.contains('?') || path.contains('#') || path.contains('@')) return null
        val segments = path.trimEnd('/').split('/').filter { it.isNotEmpty() }
        if (segments.isEmpty() || segments.any { !TOKEN_RE.matches(it) }) return null
        return "https://$hostPort/${segments.joinToString("/")}"
    }

    /** True when [url] looks like a panel subscription link (normalizes and contains `/sub/`). */
    fun isSubscriptionUrl(url: String): Boolean {
        val normalized = normalizeInput(url) ?: return false
        return normalized.contains("/sub/")
    }

    /**
     * Builds `https://host[:port]/sub/<token>` from a panel base URL and subscription token.
     * Returns null for invalid inputs (non-HTTPS base, bad token, base already containing a path
     * other than `/`).
     */
    fun buildFromPanel(
        baseUrl: String,
        token: String,
    ): String? {
        val base = baseUrl.trim().trimEnd('/')
        val cleanToken = token.trim()
        if (base.isEmpty() || !base.startsWith("https://", ignoreCase = true)) return null
        if (cleanToken.isEmpty() || !TOKEN_RE.matches(cleanToken)) return null
        val rest = base.substring("https://".length)
        val hostPort = rest.substringBefore('/')
        if (hostPort.isEmpty() || hostPort.contains('@')) return null
        if (rest.contains('/')) return null
        return normalizeInput("https://$hostPort/sub/$cleanToken")
    }
}
