package com.roadshield.core.health

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ServiceHealthCheckerTest {
    private fun response(
        status: Int,
        latency: Long = 100,
        cfMitigated: String? = null,
        body: String = "",
    ) = ProbeResult.Response(status, latency, cfMitigated, body)

    @Test
    fun `green statuses classify as green`() {
        val checker = ServiceHealthChecker { _, _, _ -> response(200, 120) }
        listOf(200, 301, 302, 401).forEach { code ->
            val result = checker.check(TargetService.CHATGPT)
            assertEquals(HealthStatus.GREEN, result.status)
            assertEquals(120, result.latencyMs)
        }
        val result = ServiceHealthChecker { _, _, _ -> response(200, 120) }.check(TargetService.CLAUDE)
        assertEquals(HealthStatus.GREEN, result.status)
    }

    @Test
    fun `latency above 1500 ms is yellow`() {
        val result = ServiceHealthChecker { _, _, _ -> response(200, 1501) }.check(TargetService.GEMINI)
        assertEquals(HealthStatus.YELLOW, result.status)
        assertTrue(result.detail.contains("1501"))
        assertEquals(HealthStatus.GREEN, ServiceHealthChecker { _, _, _ -> response(200, 1500) }.check(TargetService.GEMINI).status)
    }

    @Test
    fun `cloudflare challenge is yellow and 403 or 451 are red`() {
        val challenge =
            ServiceHealthChecker { _, _, _ ->
                response(503, 200, cfMitigated = "challenge", body = "<title>Just a moment...</title>")
            }.check(TargetService.CLAUDE)
        assertEquals(HealthStatus.YELLOW, challenge.status)
        assertTrue(challenge.detail.contains("Challenge"))

        val bodyChallenge =
            ServiceHealthChecker { _, _, _ ->
                response(200, 100, body = "Checking your browser before accessing")
            }.check(TargetService.CLAUDE)
        assertEquals(HealthStatus.YELLOW, bodyChallenge.status)

        listOf(403, 451).forEach { code ->
            val blocked = ServiceHealthChecker { _, _, _ -> response(code, 80) }.check(TargetService.CLAUDE)
            assertEquals(HealthStatus.RED, blocked.status)
            assertEquals(code, blocked.httpStatus)
        }
    }

    @Test
    fun `network errors are red and suspicious statuses are yellow`() {
        val timeout =
            ServiceHealthChecker { _, _, _ -> ProbeResult.NetworkError("SocketTimeoutException") }
                .check(TargetService.TELEGRAM)
        assertEquals(HealthStatus.RED, timeout.status)
        assertEquals(-1, timeout.latencyMs)

        val suspicious = ServiceHealthChecker { _, _, _ -> response(503, 200) }.check(TargetService.CHATGPT)
        assertEquals(HealthStatus.YELLOW, suspicious.status)
    }

    @Test
    fun `checkAll checks all six services in parallel`() {
        val requested = java.util.Collections.synchronizedList(mutableListOf<String>())
        val checker =
            ServiceHealthChecker { url, method, timeout ->
                requested += url
                assertEquals("GET", method)
                assertTrue(timeout > 0)
                response(200, 90)
            }
        val results = checker.checkAll()
        assertEquals(8, results.size)
        assertEquals(TargetService.entries.toSet(), results.map { it.service }.toSet())
        assertEquals(9, requested.size)
        assertTrue(requested.contains(ServiceHealthChecker.ANTIGRAVITY_API_URL))
        assertTrue(results.all { it.status == HealthStatus.GREEN })
    }

    @Test
    fun `antigravity flags yellow when landing ok but api unreachable`() {
        val partial =
            ServiceHealthChecker { url, _, _ ->
                if (url == ServiceHealthChecker.ANTIGRAVITY_API_URL) {
                    ProbeResult.NetworkError("timeout")
                } else {
                    response(200, 100)
                }
            }.check(TargetService.ANTIGRAVITY)
        assertEquals(HealthStatus.YELLOW, partial.status)
        assertTrue(partial.detail.contains("API Antigravity"))

        val full =
            ServiceHealthChecker { _, _, _ -> response(200, 100) }.check(TargetService.ANTIGRAVITY)
        assertEquals(HealthStatus.GREEN, full.status)
        assertTrue(full.detail.contains("Веб + API OK"))
    }

    @Test
    fun `claude safety flags 403 451 challenge and network errors`() {
        // Both Claude endpoints answer normally (API returns 401 without auth -> green).
        val healthy =
            ServiceHealthChecker { url, _, _ ->
                if (url.contains("api.anthropic.com")) response(401, 90) else response(200, 100)
            }.checkClaudeSafety()
        assertTrue(healthy.safe)
        assertEquals(HealthStatus.GREEN, healthy.indicator)
        assertNull(healthy.warning)

        val blocked =
            ServiceHealthChecker { url, _, _ ->
                if (url.contains("api.anthropic.com")) response(403, 80) else response(200, 100)
            }.checkClaudeSafety()
        assertFalse(blocked.safe)
        assertEquals(HealthStatus.RED, blocked.indicator)
        assertEquals(ClaudeSafetyResult.WARNING_TEXT, blocked.warning)
        assertNotNull(blocked.warning)
        assertTrue(blocked.warning!!.contains("Высокий риск для аккаунта Claude"))

        val challenge =
            ServiceHealthChecker { url, _, _ ->
                if (url.contains("api.anthropic.com")) response(200, 90) else response(200, 100, cfMitigated = "challenge")
            }.checkClaudeSafety()
        assertFalse(challenge.safe)
        assertEquals(HealthStatus.RED, challenge.indicator)

        val down = ServiceHealthChecker { _, _, _ -> ProbeResult.NetworkError("timeout") }.checkClaudeSafety()
        assertFalse(down.safe)
        assertEquals(HealthStatus.RED, down.indicator)
    }

    @Test
    fun `claude safety yellow when slow but not risky`() {
        val slow =
            ServiceHealthChecker { url, _, _ ->
                if (url.contains("api.anthropic.com")) response(401, 90) else response(200, 2500)
            }.checkClaudeSafety()
        assertTrue(slow.safe)
        assertEquals(HealthStatus.YELLOW, slow.indicator)
        assertNull(slow.warning)
    }
}
