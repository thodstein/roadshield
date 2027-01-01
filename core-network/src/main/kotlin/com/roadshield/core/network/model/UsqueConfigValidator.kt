package com.roadshield.core.network.model

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive

/**
 * Validates the JSON config produced by `usque register` (Cloudflare WARP MASQUE sidecar).
 * Rejects placeholders, whitespace, malformed IPs and missing credentials before the config is
 * stored in Android Keystore / Windows DPAPI or written to a runtime file.
 */
object UsqueConfigValidator {
    private val json = Json { ignoreUnknownKeys = true }
    private val ipv4 =
        Regex("^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$")

    fun validate(raw: String): List<String> {
        val problems = mutableListOf<String>()
        if (raw.isBlank() || raw.length > 8192) {
            problems += "usque config is empty or too large"
            return problems
        }
        val obj = runCatching { json.parseToJsonElement(raw) as? JsonObject }.getOrNull()
        if (obj == null) {
            problems += "usque config is not a JSON object"
            return problems
        }

        fun field(name: String): String =
            obj[name]
                ?.jsonPrimitive
                ?.contentOrNull
                .orEmpty()
                .trim()

        val secret = field("private_key")
        if (!safeToken(secret, minLength = 32)) problems += "invalid private_key"
        val endpoint = field("endpoint_v4")
        if (!ipv4.matches(endpoint)) problems += "invalid endpoint_v4"
        val h2Endpoint = field("endpoint_h2_v4")
        if (h2Endpoint.isNotEmpty() && !ipv4.matches(h2Endpoint)) problems += "invalid endpoint_h2_v4"
        val endpointKey = field("endpoint_pub_key")
        if (!endpointKey.contains("BEGIN PUBLIC KEY") || endpointKey.contains('<') || endpointKey.contains('>')) {
            problems += "invalid endpoint_pub_key"
        }
        if (!safeToken(field("id"), minLength = 8)) problems += "invalid device id"
        if (!safeToken(field("access_token"), minLength = 8)) problems += "invalid access_token"
        if (!ipv4.matches(field("ipv4"))) problems += "invalid tunnel ipv4"
        val ipv6 = field("ipv6")
        if (ipv6.isEmpty() || !ipv6.contains(':') || ipv6.any { it.isWhitespace() || it == '<' || it == '>' }) {
            problems += "invalid tunnel ipv6"
        }
        return problems
    }

    fun isValid(raw: String): Boolean = validate(raw).isEmpty()

    private fun safeToken(
        value: String,
        minLength: Int,
    ): Boolean =
        value.length >= minLength &&
            value.length <= 4096 &&
            value.none { it.isWhitespace() || it == '<' || it == '>' || it == '/' || it == '?' || it == '#' }
}
