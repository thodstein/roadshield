package com.roadshield.app.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncPinPolicyTest {
    @Test
    fun `server attempt generates fresh pin after completion`() {
        val next = nextSyncPinAfterAttempt(SyncAttemptKind.SERVER, usedPin = "123456") { "654321" }
        assertEquals("654321", next)
    }

    @Test
    fun `server attempt retries once if generated pin repeats used pin`() {
        val generated = ArrayDeque(listOf("123456", "777888"))
        val next = nextSyncPinAfterAttempt(SyncAttemptKind.SERVER, usedPin = "123456") { generated.removeFirst() }
        assertEquals("777888", next)
        assertTrue(generated.isEmpty())
    }

    @Test
    fun `client attempt clears pin without generating a new one`() {
        var generatorCalls = 0
        val next =
            nextSyncPinAfterAttempt(SyncAttemptKind.CLIENT, usedPin = "123456") {
                generatorCalls++
                "654321"
            }
        assertEquals("", next)
        assertEquals(0, generatorCalls)
    }

    @Test
    fun `pin validation requires exactly six digits`() {
        assertTrue(isValidSyncPin("000000"))
        assertTrue(isValidSyncPin("123456"))
        assertFalse(isValidSyncPin(""))
        assertFalse(isValidSyncPin("12345"))
        assertFalse(isValidSyncPin("1234567"))
        assertFalse(isValidSyncPin("12a456"))
        assertFalse(isValidSyncPin(" 12345"))
    }
}
