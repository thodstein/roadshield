package com.roadshield.core.network.failover

import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

enum class ChannelKind {
    WARP,
    WORKER,
    SMART_DNS,
    MANUAL,
}

data class ChannelEndpoint(
    val kind: ChannelKind,
    val id: String,
    val host: String,
    val port: Int,
) {
    val address: String get() = "$host:$port"
}

data class ChannelProbeResult(
    val success: Boolean,
    val latencyMs: Long = 0,
    val detail: String = "",
)

fun interface ChannelProbe {
    fun probe(
        endpoint: ChannelEndpoint,
        timeoutMs: Long,
    ): ChannelProbeResult
}

fun interface FailoverClock {
    fun nowMs(): Long
}

object MonotonicClock : FailoverClock {
    override fun nowMs(): Long = System.nanoTime() / 1_000_000
}

data class FailoverConfig(
    val totalBudgetMs: Long = 8000,
    val primaryWarpTimeoutMs: Long = 4000,
    val backupWarpTimeoutMs: Long = 2000,
    val maxBackupEndpoints: Int = 3,
    val workerTimeoutMs: Long = 4000,
) {
    init {
        require(totalBudgetMs > 0)
        require(primaryWarpTimeoutMs > 0)
        require(backupWarpTimeoutMs > 0)
        require(maxBackupEndpoints > 0)
    }
}

data class FailoverInput(
    val primaryWarp: ChannelEndpoint?,
    val backupWarps: List<ChannelEndpoint> = emptyList(),
    val worker: ChannelEndpoint,
    val smartDns: ChannelEndpoint,
    val manual: ChannelEndpoint? = null,
    val preferWorkerImmediately: Boolean = false,
    val quarantined: Set<String> = emptySet(),
)

data class FailoverStep(
    val channel: ChannelKind,
    val endpointId: String,
    val endpoint: String,
    val outcome: String,
    val elapsedMs: Long,
    val latencyMs: Long? = null,
)

data class FailoverResult(
    val selected: ChannelEndpoint?,
    val selectedKind: ChannelKind?,
    val steps: List<FailoverStep>,
    val totalElapsedMs: Long,
    val message: String,
)

/**
 * Auto-Failover state machine (ТЗ §3.3):
 *   1) WARP + AmneziaWG primary (handshake + HTTPS test <= 4 s);
 *   2) up to 3 saved backup WARP endpoints probed in parallel (timeout 2 s);
 *   3) Cloudflare Worker (TCP/443);
 *   4) Smart DNS (DoH);
 *   5) optional manual node.
 * The whole cycle is bounded by totalBudgetMs (default 8000 ms). Quarantined endpoints are skipped;
 * Network-Aware Profiles can request starting directly with Worker when UDP is blocked by the carrier.
 */
class FailoverEngine(
    private val probe: ChannelProbe,
    private val clock: FailoverClock = MonotonicClock,
    private val config: FailoverConfig = FailoverConfig(),
) {
    fun failover(input: FailoverInput): FailoverResult {
        val start = clock.nowMs()
        val deadline = start + config.totalBudgetMs
        val steps = mutableListOf<FailoverStep>()

        fun elapsed(): Long = (clock.nowMs() - start).coerceAtLeast(0)

        fun remaining(): Long = deadline - clock.nowMs()

        fun isQuarantined(endpoint: ChannelEndpoint): Boolean = endpoint.id in input.quarantined || endpoint.address in input.quarantined

        fun success(
            endpoint: ChannelEndpoint,
            stepsSoFar: List<FailoverStep>,
            message: String,
        ): FailoverResult =
            FailoverResult(
                selected = endpoint,
                selectedKind = endpoint.kind,
                steps = stepsSoFar.toList(),
                totalElapsedMs = elapsed(),
                message = message,
            )

        // 1. Primary WARP (unless UDP is known to be blocked for this network/operator).
        if (!input.preferWorkerImmediately && input.primaryWarp != null) {
            val primary = input.primaryWarp
            if (isQuarantined(primary)) {
                steps += FailoverStep(ChannelKind.WARP, primary.id, primary.address, "skipped_quarantined", elapsed())
            } else {
                val timeout = minOf(config.primaryWarpTimeoutMs, remaining().coerceAtLeast(1))
                val result = safeProbe(primary, timeout)
                steps +=
                    FailoverStep(
                        ChannelKind.WARP,
                        primary.id,
                        primary.address,
                        if (result.success) "ok" else "failed:${result.detail}",
                        elapsed(),
                        if (result.success) result.latencyMs else null,
                    )
                if (result.success) {
                    return success(
                        primary,
                        steps,
                        "Подключено через WARP + AmneziaWG (${primary.host}, ${result.latencyMs} мс)",
                    )
                }
            }
        }

        // 2. Backup WARP endpoints (parallel, timeout per endpoint 2 s, budget-bounded).
        val backups =
            input.backupWarps
                .asSequence()
                .filter { it.kind == ChannelKind.WARP }
                .filter { it.id != input.primaryWarp?.id }
                .take(config.maxBackupEndpoints)
                .toList()

        val backupOutcomes = mutableListOf<Pair<ChannelEndpoint, ChannelProbeResult>>()
        if (!input.preferWorkerImmediately && backups.isNotEmpty()) {
            val budgetLeft = remaining()
            if (budgetLeft <= 0) {
                backups.forEach { steps += FailoverStep(ChannelKind.WARP, it.id, it.address, "skipped_budget_exhausted", elapsed()) }
            } else {
                val timeout = minOf(config.backupWarpTimeoutMs, budgetLeft)
                val eligible =
                    backups.filter { ep ->
                        if (isQuarantined(ep)) {
                            steps += FailoverStep(ChannelKind.WARP, ep.id, ep.address, "skipped_quarantined", elapsed())
                            false
                        } else {
                            true
                        }
                    }
                if (eligible.isNotEmpty()) {
                    val pool = Executors.newFixedThreadPool(eligible.size)
                    try {
                        val futures =
                            eligible.map { endpoint ->
                                endpoint to pool.submit(Callable { safeProbe(endpoint, timeout) })
                            }
                        futures.forEach { (endpoint, future) ->
                            val result =
                                try {
                                    future.get(timeout + 250, TimeUnit.MILLISECONDS)
                                } catch (_: TimeoutException) {
                                    future.cancel(true)
                                    ChannelProbeResult(false, detail = "timeout")
                                } catch (err: Exception) {
                                    ChannelProbeResult(false, detail = err.javaClass.simpleName)
                                }
                            backupOutcomes += endpoint to result
                            steps +=
                                FailoverStep(
                                    ChannelKind.WARP,
                                    endpoint.id,
                                    endpoint.address,
                                    if (result.success) "ok" else "failed:${result.detail}",
                                    elapsed(),
                                    if (result.success) result.latencyMs else null,
                                )
                        }
                    } finally {
                        pool.shutdownNow()
                    }
                    val best =
                        backupOutcomes
                            .filter { it.second.success }
                            .minByOrNull { it.second.latencyMs }
                    if (best != null) {
                        val (endpoint, result) = best
                        return success(
                            endpoint,
                            steps,
                            "Переключено на WARP ${endpoint.host}:${endpoint.port} (${result.latencyMs} мс)",
                        )
                    }
                }
            }
        }

        // 3-5. Worker -> Smart DNS -> manual node within the remaining budget.
        val fallbackChain =
            buildList {
                add(
                    Triple(
                        input.worker,
                        ChannelKind.WORKER,
                        "Переключено на Cloudflare Worker (TCP/443, ${input.worker.host})",
                    ),
                )
                add(Triple(input.smartDns, ChannelKind.SMART_DNS, "Переключено на Smart DNS (${input.smartDns.host})"))
                if (input.manual != null) {
                    add(Triple(input.manual, ChannelKind.MANUAL, "Подключено через ручной узел (${input.manual.host})"))
                }
            }.filter { (endpoint, _, _) -> endpoint.kind != ChannelKind.WARP }

        for ((endpoint, kind, message) in fallbackChain) {
            if (isQuarantined(endpoint)) {
                steps += FailoverStep(kind, endpoint.id, endpoint.address, "skipped_quarantined", elapsed())
                continue
            }
            val budgetLeft = remaining()
            if (budgetLeft <= 0) {
                steps += FailoverStep(kind, endpoint.id, endpoint.address, "skipped_budget_exhausted", elapsed())
                continue
            }
            val timeout = if (kind == ChannelKind.WORKER) minOf(config.workerTimeoutMs, budgetLeft) else budgetLeft
            val result = safeProbe(endpoint, timeout)
            steps +=
                FailoverStep(
                    kind,
                    endpoint.id,
                    endpoint.address,
                    if (result.success) "ok" else "failed:${result.detail}",
                    elapsed(),
                    if (result.success) result.latencyMs else null,
                )
            if (result.success) {
                return success(endpoint, steps, message)
            }
        }

        return FailoverResult(
            selected = null,
            selectedKind = null,
            steps = steps.toList(),
            totalElapsedMs = elapsed(),
            message = "Не удалось поднять канал в пределах ${config.totalBudgetMs} мс",
        )
    }

    private fun safeProbe(
        endpoint: ChannelEndpoint,
        timeoutMs: Long,
    ): ChannelProbeResult =
        try {
            probe.probe(endpoint, timeoutMs)
        } catch (err: Exception) {
            ChannelProbeResult(false, detail = err.javaClass.simpleName)
        }
}
