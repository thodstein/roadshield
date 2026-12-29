package com.roadshield.core.health

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import okhttp3.Credentials
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit

enum class HealthStatus {
    GREEN,
    YELLOW,
    RED,
}

enum class TargetService(
    val key: String,
    val title: String,
    val url: String,
    val group: String,
) {
    TELEGRAM("telegram", "Telegram", "https://telegram.org/", "telegram"),
    GEMINI("gemini", "Gemini", "https://gemini.google.com/", "google-ai"),
    ANTIGRAVITY("antigravity", "Antigravity", "https://antigravity.google/", "google-ai"),
    CHATGPT("chatgpt", "ChatGPT", "https://chatgpt.com/", "openai"),
    CLAUDE("claude", "Claude", "https://claude.ai/", "anthropic"),
    HUGGINGFACE("huggingface", "Hugging Face", "https://huggingface.co/", "huggingface"),
    PERPLEXITY("perplexity", "Perplexity", "https://www.perplexity.ai/", "ai-extended"),
    DISCORD("discord", "Discord", "https://discord.com/", "social"),
}

data class ServiceCheckResult(
    val service: TargetService,
    val status: HealthStatus,
    val latencyMs: Long,
    val httpStatus: Int? = null,
    val detail: String,
)

data class ClaudeSafetyResult(
    val safe: Boolean,
    val indicator: HealthStatus,
    val warning: String?,
    val claude: ServiceCheckResult,
    val api: ServiceCheckResult,
) {
    companion object {
        const val WARNING_TEXT = "Высокий риск для аккаунта Claude — смените узел перед входом"
    }
}

sealed class ProbeResult {
    data class Response(
        val statusCode: Int,
        val latencyMs: Long,
        val cfMitigated: String? = null,
        val bodySample: String = "",
        val locationHeader: String? = null,
    ) : ProbeResult()

    data class NetworkError(
        val message: String,
    ) : ProbeResult()
}

fun interface HttpProbe {
    fun execute(
        url: String,
        method: String,
        timeoutMs: Long,
    ): ProbeResult
}

/**
 * OkHttp probe used for the "Светофор сервисов". All requests go through the local sing-box
 * mixed port (127.0.0.1:10808) with the hotspot share credentials.
 */
class OkHttpHttpProbe(
    proxyHost: String = "127.0.0.1",
    proxyPort: Int = 10808,
    proxyUser: String? = null,
    proxyPassword: String? = null,
    direct: Boolean = false,
) : HttpProbe {
    private val baseClient: OkHttpClient =
        OkHttpClient
            .Builder()
            .apply {
                if (!direct) {
                    proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress(proxyHost, proxyPort)))
                    proxyAuthenticator { _, response ->
                        if (proxyUser != null && proxyPassword != null) {
                            response.request
                                .newBuilder()
                                .header("Proxy-Authorization", Credentials.basic(proxyUser, proxyPassword))
                                .build()
                        } else {
                            null
                        }
                    }
                }
            }.connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(6, TimeUnit.SECONDS)
            .followRedirects(false)
            .retryOnConnectionFailure(false)
            .build()

    override fun execute(
        url: String,
        method: String,
        timeoutMs: Long,
    ): ProbeResult {
        val client =
            baseClient
                .newBuilder()
                .callTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .build()
        val request =
            Request
                .Builder()
                .url(url)
                .header("User-Agent", "RoadShield/2.3.0 (health check)")
                .header("Accept", "text/html,application/json")
                .method(method, null)
                .build()
        val startedAt = System.nanoTime()
        return try {
            client.newCall(request).execute().use { response ->
                val latency = (System.nanoTime() - startedAt) / 1_000_000
                val sample =
                    if (method == "GET") {
                        val body = response.body ?: return@use ProbeResult.Response(response.code, latency)
                        val source = body.source()
                        source.request(4096)
                        source.buffer.snapshot().utf8()
                    } else {
                        ""
                    }
                ProbeResult.Response(
                    statusCode = response.code,
                    latencyMs = latency,
                    cfMitigated = response.header("cf-mitigated"),
                    bodySample = sample,
                    locationHeader = response.header("Location"),
                )
            }
        } catch (err: IOException) {
            ProbeResult.NetworkError(err.javaClass.simpleName + ": " + (err.message ?: "network error"))
        } catch (err: Exception) {
            ProbeResult.NetworkError(err.javaClass.simpleName)
        }
    }
}

/** Parallel health checks of the 5 target services + Claude Safety Indicator (ТЗ §5). */
class ServiceHealthChecker(
    private val timeoutMs: Long = DEFAULT_TIMEOUT_MS,
    private val probe: HttpProbe,
) {
    fun check(service: TargetService): ServiceCheckResult = classify(service, probe.execute(service.url, "GET", timeoutMs))

    fun checkAll(): List<ServiceCheckResult> =
        runBlocking {
            TargetService.entries
                .map { service ->
                    async(Dispatchers.IO) { check(service) }
                }.awaitAll()
        }

    /** Parallel health check that emits partial ordered snapshots as each service completes. */
    fun checkAllStreaming(onSnapshot: (List<ServiceCheckResult>) -> Unit): List<ServiceCheckResult> =
        runBlocking {
            val lock = Any()
            val results = java.util.concurrent.ConcurrentHashMap<TargetService, ServiceCheckResult>()
            val order = TargetService.entries
            order
                .map { service ->
                    async(Dispatchers.IO) {
                        val res = check(service)
                        results[service] = res
                        val snapshot = synchronized(lock) { order.mapNotNull { results[it] } }
                        onSnapshot(snapshot)
                        res
                    }
                }.awaitAll()
            order.mapNotNull { results[it] }
        }

    /** Extended Claude check: claude.ai + api.anthropic.com, fail-closed on 403/451/challenge. */
    fun checkClaudeSafety(): ClaudeSafetyResult {
        val claudeProbe = probe.execute(TargetService.CLAUDE.url, "GET", timeoutMs)
        val claude = classify(TargetService.CLAUDE, claudeProbe)
        val apiProbe = probe.execute(CLAUDE_API_URL, "GET", timeoutMs)
        val api = classify(TargetService.CLAUDE, apiProbe, customUrl = CLAUDE_API_URL)
        val claudeChallenge = (claudeProbe as? ProbeResult.Response)?.let(::isCloudflareChallenge) == true
        val apiChallenge = (apiProbe as? ProbeResult.Response)?.let(::isCloudflareChallenge) == true
        // Challenge or 403/451 on either endpoint is a risk for the account even if the other answered 200.
        val risky =
            claude.status == HealthStatus.RED ||
                api.status == HealthStatus.RED ||
                claudeChallenge ||
                apiChallenge
        val indicator =
            when {
                risky -> HealthStatus.RED
                claude.status == HealthStatus.YELLOW || api.status == HealthStatus.YELLOW -> HealthStatus.YELLOW
                else -> HealthStatus.GREEN
            }
        return ClaudeSafetyResult(
            safe = !risky,
            indicator = indicator,
            warning = if (risky) ClaudeSafetyResult.WARNING_TEXT else null,
            claude = claude,
            api = api,
        )
    }

    fun classify(
        service: TargetService,
        result: ProbeResult,
        customUrl: String? = null,
    ): ServiceCheckResult {
        val label = if (customUrl != null) "${service.title} ($customUrl)" else service.title
        return when (result) {
            is ProbeResult.NetworkError ->
                ServiceCheckResult(
                    service = service,
                    status = HealthStatus.RED,
                    latencyMs = -1,
                    httpStatus = null,
                    detail = "ошибка сети: ${result.message} ($label)",
                )
            is ProbeResult.Response -> {
                val status = result.statusCode
                val challenge = isCloudflareChallenge(result)
                when {
                    status == 403 || status == 451 ->
                        ServiceCheckResult(
                            service = service,
                            status = HealthStatus.RED,
                            latencyMs = result.latencyMs,
                            httpStatus = status,
                            detail = "HTTP $status (геоблок/бан IP) ($label)",
                        )
                    result.latencyMs > SLOW_LATENCY_MS ->
                        ServiceCheckResult(
                            service = service,
                            status = HealthStatus.YELLOW,
                            latencyMs = result.latencyMs,
                            httpStatus = status,
                            detail = "высокая задержка ${result.latencyMs} мс ($label)",
                        )
                    challenge ->
                        ServiceCheckResult(
                            service = service,
                            status = HealthStatus.YELLOW,
                            latencyMs = result.latencyMs,
                            httpStatus = status,
                            detail = "Cloudflare Challenge ($label)",
                        )
                    status == 200 || status == 301 || status == 302 || status == 401 ->
                        ServiceCheckResult(
                            service = service,
                            status = HealthStatus.GREEN,
                            latencyMs = result.latencyMs,
                            httpStatus = status,
                            detail = "HTTP $status, ${result.latencyMs} мс ($label)",
                        )
                    else ->
                        ServiceCheckResult(
                            service = service,
                            status = HealthStatus.YELLOW,
                            latencyMs = result.latencyMs,
                            httpStatus = status,
                            detail = "подозрительный статус HTTP $status ($label)",
                        )
                }
            }
        }
    }

    companion object {
        const val DEFAULT_TIMEOUT_MS: Long = 8_000
        const val SLOW_LATENCY_MS: Long = 1_500
        const val CLAUDE_API_URL: String = "https://api.anthropic.com/v1/models"

        fun isCloudflareChallenge(response: ProbeResult.Response): Boolean {
            if (response.cfMitigated?.equals("challenge", ignoreCase = true) == true) return true
            val body = response.bodySample.lowercase()
            return body.contains("just a moment") ||
                body.contains("cf-chl") ||
                body.contains("attention required! | cloudflare") ||
                body.contains("checking your browser")
        }
    }
}
