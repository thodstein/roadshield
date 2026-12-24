package com.roadshield.core.warp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.security.SecureRandom
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.concurrent.TimeUnit

data class WarpRegistration(
    val privateKeyBase64: String,
    val publicKeyBase64: String,
    val peerPublicKey: String,
    val ipv4Address: String,
    val ipv6Address: String,
    val clientIdBase64: String,
    val reserved: List<Int>,
)

interface WarpRegistrar {
    fun register(): WarpRegistration
}

/**
 * Registers an anonymous free WARP account via the Cloudflare Client API.
 * Keys are generated locally (X25519); client_id is converted to the 3-byte `reserved` array.
 */
class CloudflareWarpRegistrar(
    private val httpClient: OkHttpClient = defaultClient(),
    private val random: SecureRandom = SecureRandom(),
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val sleepMs: (Long) -> Unit = { ms -> Thread.sleep(ms) },
) : WarpRegistrar {
    override fun register(): WarpRegistration {
        val privateKey = X25519.generatePrivateKey(random)
        val publicKey = X25519.publicKey(privateKey)
        val privateKeyBase64 = Base64.getEncoder().encodeToString(privateKey)
        val publicKeyBase64 = Base64.getEncoder().encodeToString(publicKey)
        val request = buildRegistrationRequest(publicKey, clockMs())
        var retry = 0
        while (true) {
            try {
                httpClient.newCall(request).execute().use { response ->
                    if (response.isSuccessful) {
                        val text = response.body?.string().orEmpty()
                        return parseRegistrationResponse(
                            json = text,
                            privateKeyBase64 = privateKeyBase64,
                            publicKeyBase64 = publicKeyBase64,
                        )
                    }
                    val code = response.code
                    val retryable = code == HTTP_TOO_MANY_REQUESTS || code in HTTP_SERVER_ERROR_RANGE
                    if (!retryable || retry >= MAX_RETRIES) {
                        throw WarpRegistrationException("WARP registration failed: HTTP $code")
                    }
                }
            } catch (err: WarpRegistrationException) {
                throw err
            } catch (err: IOException) {
                if (retry >= MAX_RETRIES) {
                    throw WarpRegistrationException("WARP registration failed: network error", err)
                }
            }
            sleepBeforeRetry(retry)
            retry++
        }
    }

    private fun buildRegistrationRequest(
        publicKey: ByteArray,
        nowMs: Long,
    ): Request {
        val body =
            buildJsonObject {
                put("key", Base64.getEncoder().encodeToString(publicKey))
                put("install_id", "")
                put("fcm_token", "")
                put("tos", DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(nowMs)))
                put("model", "Android")
                put("serial_number", "")
                put("locale", "en_US")
                put("os_version", ANDROID_OS_VERSION)
                put("key_type", "curve25519")
                put("tunnel_type", "wireguard")
            }.toString()
        return Request
            .Builder()
            .url(REGISTRATION_URL)
            .header("CF-Client-Version", CLIENT_VERSION)
            .header("User-Agent", USER_AGENT)
            .post(body.toRequestBody(JSON_MEDIA_TYPE))
            .build()
    }

    private fun sleepBeforeRetry(retry: Int) {
        try {
            sleepMs(RETRY_DELAYS_MS[retry])
        } catch (err: InterruptedException) {
            Thread.currentThread().interrupt()
            throw WarpRegistrationException("WARP registration interrupted", err)
        }
    }

    companion object {
        const val REGISTRATION_URL = "https://api.cloudflareclient.com/v0a5641/reg"
        const val CLIENT_VERSION = "a-6.38.9-5641"
        const val USER_AGENT = "1.1.1.1/6.38.9-5641 (Android 16.0.0)"
        const val ANDROID_OS_VERSION = "16"
        const val MAX_RETRIES = 2

        private const val HTTP_TOO_MANY_REQUESTS = 429
        private val HTTP_SERVER_ERROR_RANGE = 500..599
        private val RETRY_DELAYS_MS = longArrayOf(1_000L, 2_000L)
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        private const val MAX_RESPONSE_CHARS = 64 * 1024
        private const val MAX_CLIENT_ID_BASE64_LENGTH = 128
        private const val MAX_PEER_KEY_BASE64_LENGTH = 64
        private const val MAX_IPV4_LENGTH = 15
        private const val MAX_IPV6_LENGTH = 45
        private const val KEY_SIZE_BYTES = 32
        private const val RESERVED_BYTES = 3

        private val IPV4_REGEX =
            Regex("^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$")

        fun defaultClient(): OkHttpClient =
            OkHttpClient
                .Builder()
                .protocols(listOf(Protocol.HTTP_1_1))
                .retryOnConnectionFailure(false)
                .connectTimeout(15, TimeUnit.SECONDS)
                .readTimeout(20, TimeUnit.SECONDS)
                .build()

        fun parseRegistrationResponse(
            json: String,
            privateKeyBase64: String,
            publicKeyBase64: String,
        ): WarpRegistration {
            if (json.isBlank()) {
                throw WarpRegistrationException("WARP response is not valid JSON")
            }
            if (json.length > MAX_RESPONSE_CHARS) {
                throw WarpRegistrationException("WARP response is too large")
            }
            val root =
                try {
                    Json.parseToJsonElement(json) as? JsonObject
                } catch (_: Exception) {
                    null
                } ?: throw WarpRegistrationException("WARP response is not valid JSON")
            val config =
                root["config"] as? JsonObject
                    ?: throw WarpRegistrationException("WARP response has no config")
            val interfaceNode =
                config["interface"] as? JsonObject
                    ?: throw WarpRegistrationException("WARP response has no config.interface")
            val addresses =
                interfaceNode["addresses"] as? JsonObject
                    ?: throw WarpRegistrationException("WARP response has no config.interface.addresses")
            val ipv4 =
                stringField(addresses, "v4")?.trim()
                    ?: throw WarpRegistrationException("WARP response has no IPv4 address")
            if (ipv4.isEmpty()) {
                throw WarpRegistrationException("WARP response has no IPv4 address")
            }
            if (!isValidIpv4(ipv4)) {
                throw WarpRegistrationException("WARP response has invalid IPv4 address")
            }
            val ipv6 =
                stringField(addresses, "v6")?.trim()
                    ?: throw WarpRegistrationException("WARP response has no IPv6 address")
            if (ipv6.isEmpty()) {
                throw WarpRegistrationException("WARP response has no IPv6 address")
            }
            if (!isValidIpv6(ipv6)) {
                throw WarpRegistrationException("WARP response has invalid IPv6 address")
            }
            val peers =
                config["peers"] as? JsonArray
                    ?: throw WarpRegistrationException("WARP response has no config.peers")
            if (peers.isEmpty()) {
                throw WarpRegistrationException("WARP response has empty config.peers")
            }
            val peer =
                peers[0] as? JsonObject
                    ?: throw WarpRegistrationException("WARP response has invalid peer")
            val peerPublicKeyRaw =
                stringField(peer, "public_key")?.trim()
                    ?: throw WarpRegistrationException("WARP response has no peer public_key")
            if (peerPublicKeyRaw.isEmpty()) {
                throw WarpRegistrationException("WARP response has no peer public_key")
            }
            val peerPublicKey = normalizePeerPublicKey(peerPublicKeyRaw)
            val clientId =
                stringField(config, "client_id")?.trim()?.takeIf { it.isNotEmpty() }
                    ?: stringField(root, "client_id")?.trim()?.takeIf { it.isNotEmpty() }
                    ?: throw WarpRegistrationException("WARP response has no client_id")
            return WarpRegistration(
                privateKeyBase64 = privateKeyBase64,
                publicKeyBase64 = publicKeyBase64,
                peerPublicKey = peerPublicKey,
                ipv4Address = ipv4,
                ipv6Address = ipv6,
                clientIdBase64 = clientId,
                reserved = reservedFromClientId(clientId),
            )
        }

        /** Decodes base64 client_id and returns the first 3 bytes as unsigned ints. */
        fun reservedFromClientId(clientIdBase64: String): List<Int> {
            val trimmed = clientIdBase64.trim()
            if (trimmed.isEmpty()) {
                throw WarpRegistrationException("client_id is empty")
            }
            if (trimmed.length > MAX_CLIENT_ID_BASE64_LENGTH) {
                throw WarpRegistrationException("client_id is too long")
            }
            val bytes = decodeBase64Flexible(trimmed, "client_id")
            if (bytes.size < RESERVED_BYTES) {
                throw WarpRegistrationException("client_id is too short to derive reserved bytes")
            }
            return listOf(
                bytes[0].toInt() and 0xFF,
                bytes[1].toInt() and 0xFF,
                bytes[2].toInt() and 0xFF,
            )
        }

        private fun stringField(
            obj: JsonObject,
            name: String,
        ): String? = (obj[name] as? JsonPrimitive)?.takeIf { it.isString }?.content

        private fun normalizePeerPublicKey(raw: String): String {
            if (raw.length > MAX_PEER_KEY_BASE64_LENGTH) {
                throw WarpRegistrationException("WARP peer public_key is too long")
            }
            val bytes = decodeBase64Flexible(raw, "peer public_key")
            if (bytes.size != KEY_SIZE_BYTES) {
                throw WarpRegistrationException("WARP peer public_key must be 32 bytes")
            }
            return Base64.getEncoder().encodeToString(bytes)
        }

        private fun decodeBase64Flexible(
            value: String,
            fieldName: String,
        ): ByteArray {
            val normalized = value.trim().replace('-', '+').replace('_', '/')
            val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
            return try {
                Base64.getDecoder().decode(padded)
            } catch (_: IllegalArgumentException) {
                throw WarpRegistrationException("$fieldName is not valid base64")
            }
        }

        private fun isValidIpv4(value: String): Boolean = value.length <= MAX_IPV4_LENGTH && IPV4_REGEX.matches(value)

        private fun isValidIpv6(value: String): Boolean {
            if (value.isEmpty() || value.length > MAX_IPV6_LENGTH) return false
            if (value.any { it.isWhitespace() || it == '%' || it == '/' || it == '[' || it == ']' }) return false
            val compressionIndex = value.indexOf("::")
            val hasCompression = compressionIndex >= 0
            if (hasCompression && value.indexOf("::", compressionIndex + 1) >= 0) return false
            if (hasCompression) {
                val left = value.substring(0, compressionIndex)
                val right = value.substring(compressionIndex + 2)
                val leftParts = if (left.isEmpty()) emptyList() else left.split(':')
                val rightParts = if (right.isEmpty()) emptyList() else right.split(':')
                var count = 0
                for (part in leftParts) {
                    count += ipv6PartUnits(part, allowIpv4 = false) ?: return false
                }
                for ((index, part) in rightParts.withIndex()) {
                    val allowIpv4 = index == rightParts.lastIndex
                    count += ipv6PartUnits(part, allowIpv4 = allowIpv4) ?: return false
                }
                if (count >= 8) return false
            } else {
                val parts = value.split(':')
                var count = 0
                for ((index, part) in parts.withIndex()) {
                    val allowIpv4 = index == parts.lastIndex
                    count += ipv6PartUnits(part, allowIpv4 = allowIpv4) ?: return false
                }
                if (count != 8) return false
            }
            return true
        }

        private fun ipv6PartUnits(
            part: String,
            allowIpv4: Boolean,
        ): Int? {
            if (part.isEmpty()) return null
            if (part.contains('.')) {
                if (!allowIpv4) return null
                return if (isValidIpv4(part)) 2 else null
            }
            if (part.length > 4) return null
            if (!part.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
            return 1
        }
    }
}

class WarpRegistrationException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/** Generates a WARP-compatible AmneziaWG obfuscation preset (ТЗ §3.1). */
object AmneziaPresetGenerator {
    fun generate(random: SecureRandom = SecureRandom()): com.roadshield.core.network.model.AmneziaPreset {
        val jc = 3 + random.nextInt(4)
        val jmin = 40 + random.nextInt(21)
        val jmax = 80 + random.nextInt(41)
        return com.roadshield.core.network.model
            .AmneziaPreset(
                jc = jc,
                jmin = jmin,
                jmax = jmax,
                s1 = 0,
                s2 = 0,
                h1 = 1,
                h2 = 2,
                h3 = 3,
                h4 = 4,
            ).requireValid()
    }
}

/** Converts a parsed registration into the WARP block of a RoadShield profile. */
fun WarpRegistration.toWarpConfig(
    preset: com.roadshield.core.network.model.AmneziaPreset =
        com.roadshield.core.network.model
            .AmneziaPreset(),
    server: String = com.roadshield.core.network.model.WARP_DEFAULT_ENDPOINT_HOST,
    serverPort: Int = com.roadshield.core.network.model.WARP_DEFAULT_ENDPOINT_PORT,
): com.roadshield.core.network.model.WarpConfig =
    com.roadshield.core.network.model.WarpConfig(
        privateKey = privateKeyBase64,
        ipv6Address = ipv6Address,
        peerPublicKey = peerPublicKey,
        server = server,
        serverPort = serverPort,
        reserved = reserved,
        preset = preset,
    )
