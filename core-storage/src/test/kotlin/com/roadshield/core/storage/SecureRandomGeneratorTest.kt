package com.roadshield.core.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class SecureRandomGeneratorTest {
    @Test
    fun `password has requested length and allowed alphabet`() {
        val password = SecureRandomGenerator.randomPassword(24)
        assertEquals(24, password.length)
        assertTrue(password.all { it.isLetterOrDigit() })
        assertNotEquals(password, SecureRandomGenerator.randomPassword(24))
    }

    @Test
    fun `username starts with rs and uses expected length`() {
        val username = SecureRandomGenerator.randomUsername(8)
        assertEquals(8, username.length)
        assertTrue(username.startsWith("rs"))
        assertTrue(username.drop(2).all { it in "0123456789abcdef" })
    }

    @Test
    fun `secrets and key material have expected entropy size`() {
        val secret = SecureRandomGenerator.randomSecret(24)
        assertTrue(secret.length >= 30)
        assertTrue(secret.all { it.isLetterOrDigit() || it == '-' || it == '_' })
        assertEquals(32, SecureRandomGenerator.randomKeyMaterial(SecureRandom()).size)
    }

    @Test
    fun `weak parameters are rejected`() {
        assertThrows(IllegalArgumentException::class.java) { SecureRandomGenerator.randomPassword(4) }
        assertThrows(IllegalArgumentException::class.java) { SecureRandomGenerator.randomUsername(2) }
        assertThrows(IllegalArgumentException::class.java) { SecureRandomGenerator.randomSecret(4) }
    }
}
