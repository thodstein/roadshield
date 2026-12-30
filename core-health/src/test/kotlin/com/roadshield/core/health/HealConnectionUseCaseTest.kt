package com.roadshield.core.health

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class HealConnectionUseCaseTest {
    private class FakeHealer(
        var warpResult: Boolean,
        var workerResult: Boolean,
    ) : ChannelHealer {
        var rescanCalls = 0
        var workerCalls = 0

        override fun rescanWarp(): Boolean {
            rescanCalls++
            return warpResult
        }

        override fun switchToWorker(): Boolean {
            workerCalls++
            return workerResult
        }
    }

    private fun checkerWith(
        healthyCount: Int,
        calls: MutableList<String>,
    ): ServiceHealthChecker {
        val index = AtomicInteger(0)
        return ServiceHealthChecker { url, _, _ ->
            synchronized(calls) { calls += url }
            if (url == ServiceHealthChecker.ANTIGRAVITY_API_URL) {
                ProbeResult.Response(200, 80)
            } else {
                val code = if (index.getAndIncrement() < healthyCount) 200 else 403
                ProbeResult.Response(code, 100)
            }
        }
    }

    @Test
    fun `rescan warp first and report summary when warp recovers`() {
        val healer = FakeHealer(warpResult = true, workerResult = false)
        val calls = mutableListOf<String>()
        val result = HealConnectionUseCase(healer, checkerWith(4, calls)).run()

        assertTrue(result.success)
        assertFalse(result.usedWorker)
        assertEquals(1, healer.rescanCalls)
        assertEquals(0, healer.workerCalls)
        assertEquals(8, result.health.size)
        assertTrue(result.message.contains("WARP"))
        assertTrue(result.message.contains("4/8"))
    }

    @Test
    fun `falls back to worker when warp cannot be restored`() {
        val healer = FakeHealer(warpResult = false, workerResult = true)
        val calls = mutableListOf<String>()
        val result = HealConnectionUseCase(healer, checkerWith(5, calls)).run()

        assertTrue(result.success)
        assertTrue(result.usedWorker)
        assertEquals(1, healer.rescanCalls)
        assertEquals(1, healer.workerCalls)
        assertTrue(result.message.contains("Cloudflare Worker"))
        assertTrue(result.message.contains("5/8"))
    }

    @Test
    fun `reports failure when neither channel recovers`() {
        val healer = FakeHealer(warpResult = false, workerResult = false)
        val calls = mutableListOf<String>()
        val result = HealConnectionUseCase(healer, checkerWith(1, calls)).run()

        assertFalse(result.success)
        assertFalse(result.usedWorker)
        assertTrue(result.message.contains("Не удалось"))
        assertTrue(result.message.contains("1/8"))
    }

    @Test
    fun `exceptions from healer are contained`() {
        val healer =
            object : ChannelHealer {
                override fun rescanWarp(): Boolean = throw IllegalStateException("scanner failed")

                override fun switchToWorker(): Boolean = true
            }
        val result = HealConnectionUseCase(healer, checkerWith(3, mutableListOf())).run()
        assertTrue(result.success)
        assertTrue(result.usedWorker)
    }
}
