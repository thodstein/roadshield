package com.roadshield.core.storage

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

class RshieldCryptoTest {
    private val password = "correct horse battery staple".toCharArray()

    @Test
    fun `roundtrip export import preserves payload`() {
        val json = """{"warp":{"privateKey":"secret"},"domains":["claude.ai"]}"""
        val container = RshieldBackupService.export(json, password, iterations = 12_000)
        val restored = RshieldBackupService.import(container, password)
        assertEquals(json, restored)
        assertTrue(String(container, 0, 8, StandardCharsets.US_ASCII) == "RSHIELD1")
        assertTrue(RshieldCrypto.DEFAULT_ITERATIONS >= 600_000)
    }

    @Test
    fun `random salt and nonce make ciphertexts unique`() {
        val a = RshieldCrypto.encrypt("same".toByteArray(), password, iterations = 12_000)
        val b = RshieldCrypto.encrypt("same".toByteArray(), password, iterations = 12_000)
        assertFalse(a.contentEquals(b))
        assertArrayEquals("same".toByteArray(), RshieldCrypto.decrypt(a, password))
        assertArrayEquals("same".toByteArray(), RshieldCrypto.decrypt(b, password))
    }

    @Test
    fun `wrong password fails with decryption error`() {
        val container = RshieldCrypto.encrypt("payload".toByteArray(), password, iterations = 12_000)
        assertThrows(RshieldDecryptionException::class.java) {
            RshieldCrypto.decrypt(container, "wrong password".toCharArray())
        }
    }

    @Test
    fun `tampered ciphertext tag or header is rejected`() {
        val container = RshieldCrypto.encrypt("payload".toByteArray(), password, iterations = 12_000)
        val tampered = container.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()
        assertThrows(RshieldDecryptionException::class.java) { RshieldCrypto.decrypt(tampered, password) }

        val badHeader = container.copyOf()
        badHeader[5] = 'X'.code.toByte()
        assertThrows(RshieldFormatException::class.java) { RshieldCrypto.decrypt(badHeader, password) }

        val badIterations = container.copyOf()
        for (i in 9..12) badIterations[i] = 0
        assertThrows(RshieldFormatException::class.java) { RshieldCrypto.decrypt(badIterations, password) }
    }

    @Test
    fun `truncated container and weak parameters are rejected`() {
        assertThrows(RshieldFormatException::class.java) { RshieldCrypto.decrypt(ByteArray(10), password) }
        assertThrows(IllegalArgumentException::class.java) {
            RshieldCrypto.encrypt("x".toByteArray(), password, iterations = 100)
        }
        assertThrows(IllegalArgumentException::class.java) {
            RshieldCrypto.encrypt("x".toByteArray(), CharArray(0))
        }
    }

    @Test
    fun `merge picks newest record per key and keeps local on ties`() {
        val local =
            listOf(
                SyncRecord("warp", kotlinx.serialization.json.JsonPrimitive("old-warp"), 100),
                SyncRecord("domains", kotlinx.serialization.json.JsonPrimitive("local-domains"), 200),
            )
        val remote =
            listOf(
                SyncRecord("warp", kotlinx.serialization.json.JsonPrimitive("new-warp"), 150),
                SyncRecord("domains", kotlinx.serialization.json.JsonPrimitive("remote-domains"), 200),
                SyncRecord("worker", kotlinx.serialization.json.JsonPrimitive("remote-worker"), 120),
            )
        val merged = RshieldMerge.merge(local, remote).associateBy { it.key }
        assertEquals(
            "new-warp",
            merged
                .getValue("warp")
                .value
                .toString()
                .trim('"'),
        )
        assertEquals(
            "local-domains",
            merged
                .getValue("domains")
                .value
                .toString()
                .trim('"'),
        )
        assertEquals(
            "remote-worker",
            merged
                .getValue("worker")
                .value
                .toString()
                .trim('"'),
        )

        val encoded = RshieldMerge.encode(merged.values.toList())
        val decoded = RshieldMerge.decode(encoded).associateBy { it.key }
        assertEquals(merged.keys, decoded.keys)
        assertEquals(merged.getValue("warp").updatedAt, decoded.getValue("warp").updatedAt)
        assertNotEquals(null, decoded.getValue("domains").value)
    }
}
