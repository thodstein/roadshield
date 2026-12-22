package com.roadshield.core.health

import com.roadshield.core.network.model.CustomDomainRule
import com.roadshield.core.network.model.DomainRoute
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.Socket
import java.nio.file.Files

class IpDnsAuditTest {
    @Test
    fun `collects direct ip exit ip and dns resolver`() {
        val calls = java.util.Collections.synchronizedList(mutableListOf<Pair<String, Boolean>>())
        val client =
            AuditHttpClient { url, viaTunnel ->
                calls += url to viaTunnel
                when {
                    url.contains("ipify") -> """{"ip":"203.0.113.9"}"""
                    url.contains("ipinfo") -> """{"ip":"198.51.100.7","country":"US","org":"AS13335 Cloudflare, Inc."}"""
                    url.contains("edns") -> """{"dns":{"ip":"1.1.1.1","geo":"Cloudflare"}}"""
                    else -> null
                }
            }
        val result = IpDnsAudit(client).run()
        assertNull(result.error)
        assertEquals("203.0.113.9", result.directIp)
        assertEquals("198.51.100.7", result.exitIp?.ip)
        assertEquals("US", result.exitIp?.country)
        assertEquals("AS13335 Cloudflare, Inc.", result.exitIp?.org)
        assertEquals("1.1.1.1 (Cloudflare)", result.dnsResolver)
        assertEquals(3, calls.size)
        assertTrue(calls.any { it.first.contains("ipify") && !it.second })
        assertTrue(calls.any { it.first.contains("ipinfo") && it.second })
        assertTrue(calls.any { it.first.contains("edns") && it.second })
    }

    @Test
    fun `malformed and missing responses degrade gracefully`() {
        val audit = IpDnsAudit(AuditHttpClient { _, _ -> "{broken" })
        val result = audit.run()
        assertNull(result.directIp)
        assertNull(result.exitIp)
        assertNull(result.dnsResolver)
        assertNotNull(result.error)
        assertEquals("9.9.9.9", audit.parseDnsResolver("""{"dns":{"ip":"9.9.9.9"}}"""))
        assertNull(audit.parseExitIp(null))
    }

    @Test
    fun `throwing client is contained`() {
        val audit = IpDnsAudit(AuditHttpClient { _, _ -> throw RuntimeException("boom") })
        val result = audit.run()
        assertNull(result.exitIp)
        assertNotNull(result.error)
    }
}

class LiveDomainSnifferTest {
    @Test
    fun `ring buffer keeps latest thirty hosts newest first`() {
        val sniffer = LiveDomainSniffer(30)
        repeat(40) { i ->
            sniffer.record("sub$i.example.org", if (i % 2 == 0) SniffedRoute.PROXY else SniffedRoute.DIRECT, i.toLong())
        }
        assertEquals(30, sniffer.size())
        val snapshot = sniffer.snapshot()
        assertEquals(30, snapshot.size)
        assertEquals("sub39.example.org", snapshot.first().host)
        assertEquals("sub10.example.org", snapshot.last().host)
        assertTrue(sniffer.snapshot().none { it.host == "sub9.example.org" })

        // Refreshing an existing host moves it to the front and updates route.
        sniffer.record("SUB10.example.org.", SniffedRoute.BLOCKED, 1000)
        assertEquals("sub10.example.org", sniffer.snapshot().first().host)
        assertEquals(SniffedRoute.BLOCKED, sniffer.snapshot().first().route)
    }

    @Test
    fun `invalid hosts are ignored`() {
        val sniffer = LiveDomainSniffer()
        assertNull(sniffer.record("", SniffedRoute.PROXY, 1))
        assertNull(sniffer.record("bad host", SniffedRoute.PROXY, 1))
        assertNull(sniffer.record("a..b.com", SniffedRoute.PROXY, 1))
        assertNotNull(sniffer.record("claude.ai", SniffedRoute.PROXY, 2))
        assertEquals(1, sniffer.size())
    }

    @Test
    fun `parses clash api connections into routes`() {
        val payload =
            """
            {
              "connections": [
                {"metadata": {"host": "api.anthropic.com"}, "chains": ["warp-amnezia-out", "claude-out"]},
                {"metadata": {"host": "yandex.ru"}, "chains": ["direct-out"]},
                {"metadata": {"host": "tracker.example"}, "chains": ["ai-leak-guard-block", "claude-out"]},
                {"metadata": {"host": ""}, "chains": ["direct-out"]}
              ]
            }
            """.trimIndent()
        val parsed = LiveDomainSniffer.parseClashConnections(payload)
        assertEquals(3, parsed.size)
        assertEquals(SniffedRoute.PROXY, parsed[0].second)
        assertEquals(SniffedRoute.DIRECT, parsed[1].second)
        assertEquals(SniffedRoute.BLOCKED, parsed[2].second)

        val sniffer = LiveDomainSniffer()
        assertEquals(3, sniffer.recordClashConnections(payload, 500))
        assertEquals(3, sniffer.size())
        assertEquals(0, sniffer.recordClashConnections("not json", 600))
    }

    @Test
    fun `add to tunnel adds proxy rule and overrides existing rule for host`() {
        val sniffer = LiveDomainSniffer()
        val existing =
            listOf(
                CustomDomainRule("gosuslugi.example", DomainRoute.DIRECT),
                CustomDomainRule("claude.ai", DomainRoute.PROXY),
            )
        val updated = sniffer.addToTunnel("Gosuslugi.Example.", existing)
        assertEquals(2, updated.size)
        assertTrue(updated.any { it.domain == "gosuslugi.example" && it.route == DomainRoute.PROXY })
        assertFalse(updated.any { it.domain == "gosuslugi.example" && it.route == DomainRoute.DIRECT })
        assertTrue(runCatching { sniffer.addToTunnel("bad host!", existing) }.isFailure)
    }
}

class SrsUpdaterTest {
    private val shaA = Sha256.hex("artefact-A".toByteArray())
    private val shaB = Sha256.hex("artefact-B".toByteArray())

    @Test
    fun `updates verified artifacts atomically and persists timestamp`() {
        val dir = Files.createTempDirectory("rs-srs-test").toFile()
        try {
            val old = File(dir, "rs-telegram.srs").apply { writeText("old") }
            val requests = mutableListOf<String>()
            val fetcher =
                SrsFetcher { url ->
                    requests += url
                    when {
                        url.endsWith("a1") -> "wrong-data".toByteArray()
                        url.endsWith("a2") -> "artefact-A".toByteArray()
                        url.endsWith("b1") -> "artefact-B".toByteArray()
                        else -> "unexpected".toByteArray()
                    }
                }
            val updater = SrsUpdater(dir, fetcher) { 1_700_000_000_000L }
            val result =
                updater.update(
                    listOf(
                        SrsArtifact(
                            "rs-anthropic",
                            "rs-anthropic.srs",
                            listOf("https://rules.example/a1", "https://rules.example/a2"),
                            shaA,
                        ),
                        SrsArtifact("rs-openai", "rs-openai.srs", listOf("https://rules.example/b1"), shaB),
                    ),
                )
            assertEquals(listOf("rs-anthropic", "rs-openai"), result.updatedTags)
            assertTrue(result.failedTags.isEmpty())
            assertEquals(1_700_000_000_000L, result.lastUpdatedEpochMs)
            assertEquals("artefact-A", File(dir, "rs-anthropic.srs").readText())
            assertEquals("artefact-B", File(dir, "rs-openai.srs").readText())
            assertEquals("old", old.readText())
            assertEquals(shaA, Sha256.file(File(dir, "rs-anthropic.srs")))
            assertFalse(File(dir, ".rs-anthropic.srs.tmp").exists())
            // First URL had wrong sha -> second URL was used.
            assertTrue(requests.size >= 3)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `checksum mismatch keeps previous file and marks failed`() {
        val dir = Files.createTempDirectory("rs-srs-test").toFile()
        try {
            val target = File(dir, "rs-youtube.srs").apply { writeText("previous-valid") }
            val fetcher = SrsFetcher { "tampered".toByteArray() }
            val result =
                SrsUpdater(dir, fetcher) { 123L }.update(
                    listOf(SrsArtifact("rs-youtube", "rs-youtube.srs", listOf("https://rules.example/y"), shaA)),
                )
            assertTrue(result.updatedTags.isEmpty())
            assertEquals(listOf("rs-youtube"), result.failedTags)
            assertEquals(0L, result.lastUpdatedEpochMs)
            assertEquals("previous-valid", target.readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `fetcher exception keeps previous file and rejects unsafe file names`() {
        val dir = Files.createTempDirectory("rs-srs-test").toFile()
        try {
            val target = File(dir, "rs-ads-block.srs").apply { writeText("ads-v1") }
            val fetcher = SrsFetcher { throw java.io.IOException("tunnel down") }
            val result =
                SrsUpdater(dir, fetcher) { 999L }.update(
                    listOf(
                        SrsArtifact("rs-ads-block", "rs-ads-block.srs", listOf("https://rules.example/ads"), shaA),
                        SrsArtifact("evil", "../evil.srs", listOf("https://rules.example/evil"), shaA),
                        SrsArtifact("empty", "rs-empty.srs", emptyList(), shaA),
                    ),
                )
            assertTrue(result.updatedTags.isEmpty())
            assertEquals(setOf("rs-ads-block", "evil", "empty"), result.failedTags.toSet())
            assertEquals("ads-v1", target.readText())
            assertFalse(File(dir.parentFile, "evil.srs").exists())
            assertFalse(SrsUpdater.isSafeFileName("../evil.srs"))
            assertFalse(SrsUpdater.isSafeFileName("nested/file.srs"))
            assertTrue(SrsUpdater.isSafeFileName("rs-telegram.srs"))
        } finally {
            dir.deleteRecursively()
        }
    }
}

class PacServerTest {
    private fun httpRequest(
        port: Int,
        request: String,
    ): String {
        Socket("127.0.0.1", port).use { socket ->
            socket.soTimeout = 3000
            socket.getOutputStream().write(request.toByteArray(Charsets.US_ASCII))
            socket.getOutputStream().flush()
            return socket.getInputStream().readBytes().toString(Charsets.UTF_8)
        }
    }

    @Test
    fun `serves dynamic proxy pac with correct headers and rejects other paths and methods`() {
        val pacBody = "var PHONE_IP = \"192.168.43.1\"; function FindProxyForURL(url, host) { return \"DIRECT\"; }"
        val server = PacServer(port = 0, bindHost = "127.0.0.1", pacProvider = { pacBody })
        server.start()
        try {
            val port = server.boundPort
            assertTrue(port > 0)
            assertTrue(server.isRunning)

            val ok = httpRequest(port, "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            assertTrue(ok.startsWith("HTTP/1.1 200 OK\r\n"))
            assertTrue(ok.contains("Content-Type: ${PacServer.PAC_CONTENT_TYPE}\r\n"))
            assertTrue(ok.contains("Content-Length: ${pacBody.toByteArray().size}\r\n"))
            assertTrue(ok.contains("Cache-Control: no-store\r\n"))
            assertTrue(ok.endsWith("\r\n\r\n$pacBody"))

            val head = httpRequest(port, "HEAD /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            assertTrue(head.startsWith("HTTP/1.1 200 OK\r\n"))
            assertTrue(head.contains("Content-Length: ${pacBody.toByteArray().size}\r\n"))
            assertTrue(head.endsWith("\r\n\r\n"))

            val query = httpRequest(port, "GET /proxy.pac?ts=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            assertTrue(query.startsWith("HTTP/1.1 200 OK\r\n"))

            val notFound = httpRequest(port, "GET /secret.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            assertTrue(notFound.startsWith("HTTP/1.1 404 Not Found\r\n"))

            val traversal = httpRequest(port, "GET /../proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            assertTrue(traversal.startsWith("HTTP/1.1 404 Not Found\r\n"))

            val post = httpRequest(port, "POST /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            assertTrue(post.startsWith("HTTP/1.1 405 Method Not Allowed\r\n"))
            assertTrue(post.contains("Allow: GET, HEAD\r\n"))
        } finally {
            server.stop()
        }
        assertFalse(server.isRunning)
        val failed = runCatching { Socket("127.0.0.1", server.boundPort).close() }
        assertTrue(failed.isFailure)
    }

    @Test
    fun `provider failure returns 500 and stop closes the port`() {
        val server = PacServer(port = 0, bindHost = "127.0.0.1", pacProvider = { error("generator failed") })
        server.start()
        val port = server.boundPort
        try {
            val response = httpRequest(port, "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            assertTrue(response.startsWith("HTTP/1.1 500 Internal Server Error\r\n"))
        } finally {
            server.close()
        }
        assertFalse(server.isRunning)
    }
}
