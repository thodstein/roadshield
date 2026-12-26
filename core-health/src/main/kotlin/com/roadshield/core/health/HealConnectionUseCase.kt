package com.roadshield.core.health

/** Channel actions required by the one-tap "Починить связь" scenario. */
interface ChannelHealer {
    /** Re-scans WARP UDP endpoints and/or rotates the AmneziaWG preset. */
    fun rescanWarp(): Boolean

    /** Switches the active channel to Cloudflare Worker (TCP/443). */
    fun switchToWorker(): Boolean
}

data class HealResult(
    val success: Boolean,
    val usedWorker: Boolean,
    val message: String,
    val health: List<ServiceCheckResult>,
)

/**
 * One-tap self-healing (ТЗ §5):
 * diagnose -> rescan WARP / rotate preset -> fallback to Worker -> re-run Traffic Light -> summary.
 */
class HealConnectionUseCase(
    private val healer: ChannelHealer,
    private val healthChecker: ServiceHealthChecker,
) {
    fun run(): HealResult {
        val warpRecovered = runCatching { healer.rescanWarp() }.getOrDefault(false)
        val usedWorker: Boolean
        val active: Boolean
        if (warpRecovered) {
            usedWorker = false
            active = true
        } else {
            usedWorker = runCatching { healer.switchToWorker() }.getOrDefault(false)
            active = usedWorker
        }
        val health = healthChecker.checkAll()
        val available = health.count { it.status == HealthStatus.GREEN }
        val message =
            when {
                active && !usedWorker -> "Переключено на WARP + AmneziaWG, $available/${health.size} сервисов доступны"
                active -> "Переключено на Cloudflare Worker (TCP/443), $available/${health.size} сервисов доступны"
                else -> "Не удалось восстановить соединение, $available/${health.size} сервисов доступны"
            }
        return HealResult(success = active, usedWorker = usedWorker, message = message, health = health)
    }
}
