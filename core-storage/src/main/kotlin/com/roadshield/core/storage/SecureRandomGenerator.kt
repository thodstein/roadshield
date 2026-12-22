package com.roadshield.core.storage

import java.security.SecureRandom
import java.util.Base64

/** Cryptographically secure generators for hotspot credentials, Clash API secrets and WARP client ids. */
object SecureRandomGenerator {
    private const val PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    private const val HEX = "0123456789abcdef"

    fun randomPassword(
        length: Int = 20,
        random: SecureRandom = SecureRandom(),
    ): String {
        require(length >= 12) { "Hotspot password must be at least 12 characters" }
        val builder = StringBuilder(length)
        repeat(length) {
            builder.append(PASSWORD_ALPHABET[random.nextInt(PASSWORD_ALPHABET.length)])
        }
        return builder.toString()
    }

    fun randomUsername(
        length: Int = 8,
        random: SecureRandom = SecureRandom(),
    ): String {
        require(length in 4..32) { "Username length must be 4..32" }
        val builder = StringBuilder("rs")
        repeat(length - 2) {
            builder.append(HEX[random.nextInt(HEX.length)])
        }
        return builder.toString()
    }

    fun randomSecret(
        bytes: Int = 24,
        random: SecureRandom = SecureRandom(),
    ): String {
        require(bytes in 16..64) { "Secret must be 16..64 random bytes" }
        val data = ByteArray(bytes).also(random::nextBytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data)
    }

    /** 32 random bytes, base64 (used as WARP-like client id / X25519 private key material). */
    fun randomKeyMaterial(random: SecureRandom = SecureRandom()): ByteArray = ByteArray(32).also(random::nextBytes)
}
