package com.roadshield.core.warp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.security.SecureRandom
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
) : WarpRegistrar {
    override fun register(): WarpRegistration {
        val privateKey = X25519.generatePrivateKey(random)
        val publicKey = X25519.publicKey(privateKey)
        val body =
            buildJsonObject {
                put("key", Base64.getEncoder().encodeToString(publicKey))
                put("install_id", "")
                put("fcm_token", "")
                put("tos", clockMs() / 1000)
                put("model", "Android")
                put("serial_number", "")
                put("locale", "en_US")
            }.toString()
        val request =
            Request
                .Builder()
                .url(REGISTRATION_URL)
                .header("CF-Client-Version", CLIENT_VERSION)
                .header("User-Agent", "okhttp/4.12.0")
                .post(body.toRequestBody(JSON_MEDIA_TYPE))
                .build()
        httpClient.newCall(request).execute().use { response ->
            val text = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                throw WarpRegistrationException("WARP registration failed: HTTP ${response.code}")
            }
            return parseRegistrationResponse(
                json = text,
                privateKeyBase64 = Base64.getEncoder().encodeToString(privateKey),
                publicKeyBase64 = Base64.getEncoder().encodeToString(publicKey),
            )
        }
    }

    companion object {
        const val REGISTRATION_URL = "https://api.cloudflareclient.com/v0a2158/reg"
        const val CLIENT_VERSION = "a-6.30-2158"
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        fun defaultClient(): OkHttpClient =
            OkHttpClient
                .Builder()
                .connectTimeout(15, TimeUnit.SECONDS)
                .readTimeout(20, TimeUnit.SECONDS)
                .build()

        fun parseRegistrationResponse(
            json: String,
            privateKeyBase64: String,
            publicKeyBase64: String,
        ): WarpRegistration {
            val root =
                try {
                    Json.parseToJsonElement(json).jsonObject
                } catch (err: Exception) {
                    throw WarpRegistrationException("WARP response is not valid JSON", err)
                }
            val config =
                root["config"]?.jsonObject
                    ?: throw WarpRegistrationException("WARP response has no config")
            val interfaceNode =
                config["interface"]?.jsonObject
                    ?: throw WarpRegistrationException("WARP response has no config.interface")
            val addresses =
                interfaceNode["addresses"]?.jsonObject
                    ?: throw WarpRegistrationException("WARP response has no config.interface.addresses")
            val ipv4 =
                addresses["v4"]?.jsonPrimitive?.contentOrNull
                    ?: throw WarpRegistrationException("WARP response has no IPv4 address")
            val ipv6 =
                addresses["v6"]?.jsonPrimitive?.contentOrNull
                    ?: throw WarpRegistrationException("WARP response has no IPv6 address")
            val peers =
                config["peers"]?.jsonArray
                    ?: throw WarpRegistrationException("WARP response has no config.peers")
            val peer =
                peers.firstOrNull()?.jsonObject
                    ?: throw WarpRegistrationException("WARP response has empty config.peers")
            val peerPublicKey =
                peer["public_key"]?.jsonPrimitive?.contentOrNull
                    ?: throw WarpRegistrationException("WARP response has no peer public_key")
            val clientId =
                root["client_id"]?.jsonPrimitive?.contentOrNull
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
            val bytes = decodeBase64Flexible(clientIdBase64)
            if (bytes.size < 3) {
                throw WarpRegistrationException("client_id is too short to derive reserved bytes")
            }
            return listOf(
                bytes[0].toInt() and 0xFF,
                bytes[1].toInt() and 0xFF,
                bytes[2].toInt() and 0xFF,
            )
        }

        private fun decodeBase64Flexible(value: String): ByteArray {
            val trimmed = value.trim()
            val normalized = trimmed.replace('-', '+').replace('_', '/')
            val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
            return try {
                Base64.getDecoder().decode(padded)
            } catch (err: IllegalArgumentException) {
                throw WarpRegistrationException("client_id is not valid base64", err)
            }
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
