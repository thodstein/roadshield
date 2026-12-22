package com.roadshield.core.warp

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class X25519Test {
    private fun hex(value: String): ByteArray = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun `matches RFC 7748 section 6_1 test vector`() {
        val alicePrivate = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val alicePublic = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        val bobPrivate = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        val shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

        assertEquals(toHex(alicePublic), toHex(X25519.publicKey(alicePrivate)))
        assertEquals(toHex(bobPublic), toHex(X25519.publicKey(bobPrivate)))
        assertArrayEquals(shared, X25519.sharedSecret(alicePrivate, bobPublic))
        assertArrayEquals(shared, X25519.sharedSecret(bobPrivate, alicePublic))
    }

    @Test
    fun `generated key pairs agree on shared secret and are clamped`() {
        val alicePrivate = X25519.generatePrivateKey()
        val bobPrivate = X25519.generatePrivateKey()
        val alicePublic = X25519.publicKey(alicePrivate)
        val bobPublic = X25519.publicKey(bobPrivate)

        assertEquals(32, alicePrivate.size)
        assertEquals(0, alicePrivate[0].toInt() and 7)
        assertEquals(64, alicePrivate[31].toInt() and 64)
        assertEquals(0, alicePrivate[31].toInt() and 128)
        assertFalse(alicePublic.contentEquals(ByteArray(32)))

        assertArrayEquals(
            X25519.sharedSecret(alicePrivate, bobPublic),
            X25519.sharedSecret(bobPrivate, alicePublic),
        )
    }

    @Test
    fun `different key pairs produce different public keys`() {
        val first = X25519.publicKey(X25519.generatePrivateKey())
        val second = X25519.publicKey(X25519.generatePrivateKey())
        assertFalse(first.contentEquals(second))
    }

    @Test(expected = IllegalArgumentException::class)
    fun `invalid key length is rejected`() {
        X25519.publicKey(ByteArray(16))
    }
}
