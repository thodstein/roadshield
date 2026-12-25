package com.roadshield.core.warp

import java.math.BigInteger
import java.security.SecureRandom

/**
 * RFC 7748 X25519 (Curve25519 Diffie-Hellman) implemented with BigInteger arithmetic.
 * Used for local WARP key generation without any hardware/API level dependency.
 */
object X25519 {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)

    // BigInteger.TWO exists only on Android 13+ (API 33); minSdk is 29, so use valueOf(2).
    private val EXPONENT: BigInteger = P.subtract(BigInteger.valueOf(2))
    private const val KEY_SIZE = 32

    fun generatePrivateKey(random: SecureRandom = SecureRandom()): ByteArray {
        val key = ByteArray(KEY_SIZE)
        random.nextBytes(key)
        return clamp(key)
    }

    fun clamp(privateKey: ByteArray): ByteArray {
        require(privateKey.size == KEY_SIZE) { "X25519 private key must be 32 bytes" }
        val clamped = privateKey.copyOf()
        clamped[0] = (clamped[0].toInt() and 248).toByte()
        clamped[31] = ((clamped[31].toInt() and 127) or 64).toByte()
        return clamped
    }

    /** Derives the public key for a 32-byte private key (scalar multiplication with base point 9). */
    fun publicKey(privateKey: ByteArray): ByteArray {
        val base = ByteArray(KEY_SIZE)
        base[0] = 9
        return scalarMult(privateKey, base)
    }

    /** Computes the shared secret with a peer public key. */
    fun sharedSecret(
        privateKey: ByteArray,
        peerPublicKey: ByteArray,
    ): ByteArray = scalarMult(privateKey, peerPublicKey)

    fun scalarMult(
        scalar: ByteArray,
        uCoordinate: ByteArray,
    ): ByteArray {
        require(scalar.size == KEY_SIZE) { "X25519 scalar must be 32 bytes" }
        require(uCoordinate.size == KEY_SIZE) { "X25519 u-coordinate must be 32 bytes" }
        val k = clamp(scalar)
        val x1 = decodeU(uCoordinate)

        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = (k[t ushr 3].toInt() ushr (t and 7)) and 1
            swap = swap xor kt
            if (swap == 1) {
                val tmpX = x2
                x2 = x3
                x3 = tmpX
                val tmpZ = z2
                z2 = z3
                z3 = tmpZ
            }
            swap = kt

            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            val daMinusCb = da.subtract(cb).mod(P)
            val daPlusCb = da.add(cb).mod(P)
            x3 = daPlusCb.multiply(daPlusCb).mod(P)
            z3 = x1.multiply(daMinusCb).multiply(daMinusCb).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e))).mod(P)
        }

        if (swap == 1) {
            val tmpX = x2
            x2 = x3
            x3 = tmpX
            val tmpZ = z2
            z2 = z3
            z3 = tmpZ
        }

        val result = x2.multiply(z2.modPow(EXPONENT, P)).mod(P)
        return encodeU(result)
    }

    private fun decodeU(bytes: ByteArray): BigInteger {
        val copy = bytes.copyOf()
        copy[31] = (copy[31].toInt() and 127).toByte()
        val littleEndian = copy.reversedArray()
        return BigInteger(1, littleEndian).mod(P)
    }

    private fun encodeU(value: BigInteger): ByteArray {
        val bigEndian = value.mod(P).toByteArray()
        val result = ByteArray(KEY_SIZE)
        val copyLength = minOf(bigEndian.size, KEY_SIZE)
        for (i in 0 until copyLength) {
            result[i] = bigEndian[bigEndian.size - 1 - i]
        }
        return result
    }
}
