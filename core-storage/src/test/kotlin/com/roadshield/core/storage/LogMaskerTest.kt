package com.roadshield.core.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LogMaskerTest {
    @Test
    fun `masks uuid passwords private keys and proxy credentials`() {
        val raw =
            "connect uuid=11111111-2222-3333-4444-555555555555 password=hunter2 " +
                "private_key=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG= " +
                "proxy http://rsuser:superSecret@192.168.43.1:10808/ token=abc123"
        val masked = LogMasker.mask(raw)
        assertFalse(masked.contains("11111111-2222-3333-4444-555555555555"))
        assertFalse(masked.contains("hunter2"))
        assertFalse(masked.contains("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="))
        assertFalse(masked.contains("superSecret"))
        assertFalse(masked.contains("abc123"))
        assertTrue(masked.contains("[REDACTED_UUID]"))
        assertTrue(masked.contains("[REDACTED_KEY]"))
        assertTrue(masked.contains("http://***:***@192.168.43.1:10808/"))
    }

    @Test
    fun `masks bearer basic auth tokens and proxy word credentials`() {
        val bearer = LogMasker.mask("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")
        assertFalse(bearer.contains("eyJhbGciOiJIUzI1NiJ9"))
        assertTrue(bearer.contains("Bearer [REDACTED]"))
        val basic = LogMasker.mask("Proxy-Authorization: Basic dXNlcjpwYXNz")
        assertFalse(basic.contains("dXNlcjpwYXNz"))
        assertTrue(basic.contains("Basic [REDACTED]"))
        val proxyWord = LogMasker.mask("route via Proxy rsuser:topSecret@192.168.43.1")
        assertFalse(proxyWord.contains("topSecret"))
        assertTrue(proxyWord.contains("Proxy ***:***@192.168.43.1"))
        val socks = LogMasker.mask("ALL_PROXY=socks5h://rsuser:topSecret@192.168.43.1:10808")
        assertFalse(socks.contains("topSecret"))
    }

    @Test
    fun `masks pem private key blocks and json secrets`() {
        val pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----"
        assertEquals("[REDACTED_PEM]", LogMasker.mask(pem))
        val json = """{"uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","secret":"s3cr3t","server_port":443}"""
        val masked = LogMasker.mask(json)
        assertFalse(masked.contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
        assertFalse(masked.contains("s3cr3t"))
        assertTrue(masked.contains("443"))
    }

    @Test
    fun `plain diagnostics stay readable`() {
        val line = "route claude.ai -> cf-worker-vless-out (412 ms) status=ok"
        assertEquals(line, LogMasker.mask(line))
    }

    @Test
    fun `ring buffer keeps at most 500 masked lines and evicts oldest`() {
        val buffer = RingLogBuffer()
        repeat(650) { index ->
            buffer.append("line $index password=secret$index")
        }
        assertEquals(500, buffer.size())
        val snapshot = buffer.snapshot()
        assertEquals(500, snapshot.size)
        assertTrue(snapshot.first().contains("line 150 "))
        assertTrue(snapshot.last().contains("line 649 "))
        assertTrue(snapshot.none { it.contains("secret649") })
        assertTrue(snapshot.all { it.contains("password=[REDACTED]") })
        val exported = buffer.exportText()
        assertEquals(500, exported.lines().size)
        buffer.clear()
        assertEquals(0, buffer.size())
    }

    @Test
    fun `in memory secret store contract`() {
        val store = InMemorySecretStore()
        store.put(SecretKeys.WORKER_UUID, "test-value")
        assertEquals("test-value", store.get(SecretKeys.WORKER_UUID))
        assertTrue(store.contains(SecretKeys.WORKER_UUID))
        store.remove(SecretKeys.WORKER_UUID)
        assertEquals(null, store.get(SecretKeys.WORKER_UUID))
    }
}
