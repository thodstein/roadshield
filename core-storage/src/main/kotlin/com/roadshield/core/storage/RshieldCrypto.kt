package com.roadshield.core.storage

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

class RshieldFormatException(
    message: String,
) : Exception(message)

class RshieldDecryptionException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * Cross-platform .rshield container (Android <-> Windows Desktop):
 *   MAGIC "RSHIELD1" (8 bytes) | version (1 byte = 1) | iterations (4 bytes BE) |
 *   salt (16 bytes) | nonce (12 bytes) | AES-256-GCM ciphertext + 128-bit tag.
 * Key derivation: PBKDF2-HMAC-SHA256, 256-bit key.
 */
object RshieldCrypto {
    const val VERSION: Int = 1
    const val DEFAULT_ITERATIONS: Int = 600_000
    const val MIN_ITERATIONS: Int = 10_000
    const val SALT_BYTES: Int = 16
    const val NONCE_BYTES: Int = 12
    const val TAG_BITS: Int = 128
    const val KEY_BITS: Int = 256

    private val MAGIC = "RSHIELD1".toByteArray(StandardCharsets.US_ASCII)
    private const val HEADER_SIZE = 8 + 1 + 4 + SALT_BYTES + NONCE_BYTES

    fun encrypt(
        plaintext: ByteArray,
        password: CharArray,
        iterations: Int = DEFAULT_ITERATIONS,
        random: SecureRandom = SecureRandom(),
    ): ByteArray {
        require(password.isNotEmpty()) { "Backup password must not be empty" }
        require(iterations >= MIN_ITERATIONS) { "PBKDF2 iterations must be >= $MIN_ITERATIONS" }
        val salt = ByteArray(SALT_BYTES).also(random::nextBytes)
        val nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
        val key = deriveKey(password, salt, iterations)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad(iterations, salt))
        val ciphertext = cipher.doFinal(plaintext)
        val buffer = ByteBuffer.allocate(HEADER_SIZE + ciphertext.size)
        buffer.put(MAGIC)
        buffer.put(VERSION.toByte())
        buffer.putInt(iterations)
        buffer.put(salt)
        buffer.put(nonce)
        buffer.put(ciphertext)
        return buffer.array()
    }

    fun decrypt(
        envelope: ByteArray,
        password: CharArray,
    ): ByteArray {
        require(password.isNotEmpty()) { "Backup password must not be empty" }
        if (envelope.size < HEADER_SIZE + TAG_BITS / 8) {
            throw RshieldFormatException("Backup container is too short")
        }
        val buffer = ByteBuffer.wrap(envelope)
        val magic = ByteArray(MAGIC.size).also { buffer.get(it) }
        if (!magic.contentEquals(MAGIC)) {
            throw RshieldFormatException("Not a RoadShield .rshield container")
        }
        val version = buffer.get().toInt() and 0xFF
        if (version != VERSION) {
            throw RshieldFormatException("Unsupported .rshield version: $version")
        }
        val iterations = buffer.int
        if (iterations < MIN_ITERATIONS || iterations > 5_000_000) {
            throw RshieldFormatException("Invalid PBKDF2 iteration count: $iterations")
        }
        val salt = ByteArray(SALT_BYTES).also { buffer.get(it) }
        val nonce = ByteArray(NONCE_BYTES).also { buffer.get(it) }
        val ciphertext = ByteArray(buffer.remaining()).also { buffer.get(it) }
        val key = deriveKey(password, salt, iterations)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
            cipher.updateAAD(aad(iterations, salt))
            cipher.doFinal(ciphertext)
        } catch (err: AEADBadTagException) {
            throw RshieldDecryptionException("Invalid password or corrupted .rshield backup", err)
        } catch (err: GeneralSecurityException) {
            throw RshieldDecryptionException("Unable to decrypt .rshield backup", err)
        }
    }

    fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
    ): SecretKeySpec {
        val spec = PBEKeySpec(password, salt, iterations, KEY_BITS)
        try {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            val encoded = factory.generateSecret(spec).encoded
            return SecretKeySpec(encoded, "AES")
        } finally {
            spec.clearPassword()
        }
    }

    private fun aad(
        iterations: Int,
        salt: ByteArray,
    ): ByteArray {
        val buffer = ByteBuffer.allocate(MAGIC.size + 1 + 4 + SALT_BYTES)
        buffer.put(MAGIC)
        buffer.put(VERSION.toByte())
        buffer.putInt(iterations)
        buffer.put(salt)
        return buffer.array()
    }
}

/** High-level .rshield backup export/import. */
object RshieldBackupService {
    const val FILE_EXTENSION: String = "rshield"

    fun export(
        configJson: String,
        password: CharArray,
        iterations: Int = RshieldCrypto.DEFAULT_ITERATIONS,
    ): ByteArray = RshieldCrypto.encrypt(configJson.toByteArray(StandardCharsets.UTF_8), password, iterations)

    fun import(
        container: ByteArray,
        password: CharArray,
    ): String = String(RshieldCrypto.decrypt(container, password), StandardCharsets.UTF_8)
}
