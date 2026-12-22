package com.roadshield.core.warp

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.SecureRandom
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit

data class WarpEndpoint(
    val host: String,
    val port: Int,
) {
    val address: String get() = "$host:$port"
}

data class EndpointProbeOutcome(
    val success: Boolean,
    val rttMs: Long,
    val lossPercent: Int = if (success) 0 else 100,
)

fun interface EndpointProber {
    fun probe(
        host: String,
        port: Int,
        timeoutMs: Int,
    ): EndpointProbeOutcome
}

/**
 * Real UDP probe: sends a handshake-sized datagram and waits for a reply within the timeout.
 * Success requires at least one reply (0% loss) and an RTT within the configured threshold.
 */
class UdpEndpointProber : EndpointProber {
    private val random = SecureRandom()

    override fun probe(
        host: String,
        port: Int,
        timeoutMs: Int,
    ): EndpointProbeOutcome {
        val socket = DatagramSocket()
        return try {
            socket.connect(InetAddress.getByName(host), port)
            socket.soTimeout = timeoutMs.coerceAtLeast(50)
            val payload = ByteArray(PROBE_BYTES)
            random.nextBytes(payload)
            // WireGuard handshake initiation message type (1) in little-endian.
            payload[0] = 0x01
            payload[1] = 0x00
            payload[2] = 0x00
            payload[3] = 0x00
            val request = DatagramPacket(payload, payload.size)
            val startedAt = System.nanoTime()
            socket.send(request)
            val responseBuffer = ByteArray(2048)
            val response = DatagramPacket(responseBuffer, responseBuffer.size)
            socket.receive(response)
            val rttMs = (System.nanoTime() - startedAt) / 1_000_000
            EndpointProbeOutcome(success = true, rttMs = rttMs, lossPercent = 0)
        } catch (_: Exception) {
            EndpointProbeOutcome(success = false, rttMs = Long.MAX_VALUE, lossPercent = 100)
        } finally {
            runCatching { socket.close() }
        }
    }

    companion object {
        private const val PROBE_BYTES = 148
    }
}

data class ScannedEndpoint(
    val host: String,
    val port: Int,
    val rttMs: Long,
) {
    val address: String get() = "$host:$port"
}

data class ScanResult(
    val endpoints: List<ScannedEndpoint>,
    val durationMs: Long,
    val probedCount: Int,
    val skippedQuarantined: Int,
)

/**
 * Multi-threaded UDP endpoint scanner (ТЗ §3.1):
 * known Cloudflare WARP subnets/ports, top-5 lowest RTT (<= 300 ms) with 0% loss within 4 seconds,
 * skipping Smart Quarantine addresses.
 */
class EndpointScanner(
    private val prober: EndpointProber = UdpEndpointProber(),
    private val parallelism: Int = 64,
    private val perProbeTimeoutMs: Int = 1000,
) {
    fun scan(
        candidates: List<WarpEndpoint>,
        quarantined: Set<String> = emptySet(),
        budgetMs: Long = DEFAULT_BUDGET_MS,
        maxRttMs: Long = DEFAULT_MAX_RTT_MS,
        topN: Int = DEFAULT_TOP_N,
    ): ScanResult {
        val startedAt = System.nanoTime()
        val deadline = startedAt + budgetMs * 1_000_000
        val normalizedQuarantine = quarantined.map { it.lowercase() }.toSet()
        val eligible = mutableListOf<WarpEndpoint>()
        var skipped = 0
        for (endpoint in candidates.distinct()) {
            val hostKey = endpoint.host.lowercase()
            if (hostKey in normalizedQuarantine || endpoint.address.lowercase() in normalizedQuarantine) {
                skipped++
            } else {
                eligible += endpoint
            }
        }
        if (eligible.isEmpty()) {
            return ScanResult(emptyList(), (System.nanoTime() - startedAt) / 1_000_000, 0, skipped)
        }

        val poolSize = parallelism.coerceAtLeast(1).coerceAtMost(eligible.size)
        val executor = Executors.newFixedThreadPool(poolSize)
        val successes = mutableListOf<ScannedEndpoint>()
        var probed = 0
        try {
            val futures: List<Pair<WarpEndpoint, Future<EndpointProbeOutcome>>> =
                eligible.map { endpoint ->
                    endpoint to
                        executor.submit(
                            Callable {
                                val remainingMs = ((deadline - System.nanoTime()) / 1_000_000).coerceAtLeast(1)
                                val timeout = minOf(perProbeTimeoutMs.toLong(), remainingMs).toInt().coerceAtLeast(50)
                                prober.probe(endpoint.host, endpoint.port, timeout)
                            },
                        )
                }
            for ((endpoint, future) in futures) {
                val remainingMs = (deadline - System.nanoTime()) / 1_000_000
                if (remainingMs <= 0) break
                val outcome =
                    try {
                        future.get(remainingMs, TimeUnit.MILLISECONDS)
                    } catch (_: Exception) {
                        future.cancel(true)
                        null
                    }
                if (outcome == null) continue
                probed++
                if (outcome.success && outcome.lossPercent == 0 && outcome.rttMs in 0..maxRttMs) {
                    successes += ScannedEndpoint(endpoint.host, endpoint.port, outcome.rttMs)
                }
            }
        } finally {
            executor.shutdownNow()
        }
        val top = successes.sortedWith(compareBy<ScannedEndpoint> { it.rttMs }.thenBy { it.host }.thenBy { it.port }).take(topN)
        return ScanResult(
            endpoints = top,
            durationMs = (System.nanoTime() - startedAt) / 1_000_000,
            probedCount = probed,
            skippedQuarantined = skipped,
        )
    }

    companion object {
        const val DEFAULT_BUDGET_MS: Long = 4000
        const val DEFAULT_MAX_RTT_MS: Long = 300
        const val DEFAULT_TOP_N: Int = 5
        const val MAX_LOSS_PERCENT: Int = 0

        val WARP_SUBNETS: List<String> =
            listOf(
                "162.159.192.0/24",
                "162.159.193.0/24",
                "162.159.195.0/24",
                "188.114.96.0/24",
                "188.114.97.0/24",
                "188.114.98.0/24",
                "188.114.99.0/24",
            )

        val WARP_PORTS: List<Int> = listOf(2408, 1701, 500, 4500, 854, 859, 894)

        fun expandCandidates(
            subnets: List<String> = WARP_SUBNETS,
            ports: List<Int> = WARP_PORTS,
        ): List<WarpEndpoint> {
            val result = mutableListOf<WarpEndpoint>()
            for (cidr in subnets) {
                val prefix = cidr.substringBefore('/')
                val octets = prefix.split('.')
                require(octets.size == 4) { "Only IPv4 /24 subnets are supported: $cidr" }
                val base = octets.take(3).joinToString(".")
                for (host in 1..254) {
                    val ip = "$base.$host"
                    for (port in ports) {
                        result += WarpEndpoint(ip, port)
                    }
                }
            }
            return result
        }
    }
}
