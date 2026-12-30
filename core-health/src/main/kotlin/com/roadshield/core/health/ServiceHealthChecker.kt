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

data class SiteTroubleshootResult(
    val domain: String,
    val directStatus: Int? = null,
    val directLatencyMs: Long = -1,
    val directError: String? = null,
    val proxyStatus: Int? = null,
    val proxyLatencyMs: Long = -1,
    val proxyError: String? = null,
    val routedOutbound: String = "unknown",
    val verdict: String,
    val suggestion: String,
)

/** Parallel health checks of the target services + Claude Safety + Antigravity API depth (ТЗ §5). */
class ServiceHealthChecker(
    private val timeoutMs: Long = DEFAULT_TIMEOUT_MS,
    private val probe: HttpProbe,
) {
    fun check(service: TargetService): ServiceCheckResult {
        val primary = classify(service, probe.execute(service.url, "GET", timeoutMs))
        if (service == TargetService.ANTIGRAVITY && primary.status == HealthStatus.GREEN) {
            val apiProbe = probe.execute(ANTIGRAVITY_API_URL, "GET", timeoutMs)
            val apiRes = classify(service, apiProbe, customUrl = ANTIGRAVITY_API_URL)
            if (apiRes.status != HealthStatus.GREEN) {
                return primary.copy(
                    status = HealthStatus.YELLOW,
                    detail = "Лендинг OK (${primary.latencyMs} мс), API Antigravity недоступен — включите Google Auth / проверьте маршрут",
                )
            }
            return primary.copy(detail = "Веб + API OK, ${primary.latencyMs} мс")
        }
        return primary
    }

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
        const val ANTIGRAVITY_API_URL: String = "https://antigravity-unleash.goog/"

        /** Diagnoses why a specific domain may fail or hang by comparing direct vs tunneled HTTP probes. */
        fun diagnoseSite(
            rawDomain: String,
            routedOutbound: String,
            directProbe: HttpProbe,
            proxyProbe: HttpProbe?,
            timeoutMs: Long = 6_000,
        ): SiteTroubleshootResult {
            val domain =
                rawDomain
                    .trim()
                    .lowercase()
                    .removePrefix("https://")
                    .removePrefix("http://")
                    .substringBefore('/')
                    .substringBefore(':')
            val url = "https://$domain/"
            val d = directProbe.execute(url, "GET", timeoutMs)
            val p = proxyProbe?.execute(url, "GET", timeoutMs)
            val dCode = (d as? ProbeResult.Response)?.statusCode
            val dLat = (d as? ProbeResult.Response)?.latencyMs ?: -1L
            val dErr = (d as? ProbeResult.NetworkError)?.message
            val pCode = (p as? ProbeResult.Response)?.statusCode
            val pLat = (p as? ProbeResult.Response)?.latencyMs ?: -1L
            val pErr = (p as? ProbeResult.NetworkError)?.message
            val isDirectOk = dCode != null && dCode in listOf(200, 301, 302, 401, 404)
            val isProxyOk = pCode != null && pCode in listOf(200, 301, 302, 401, 404)
            val (verdict, suggestion) =
                when {
                    proxyProbe == null && !isDirectOk ->
                        "Сайт не открывается напрямую" to "Подключите VPN и добавьте $domain в прокси"
                    isProxyOk && !isDirectOk && routedOutbound == "direct-out" ->
                        "Заблокирован напрямую, через VPN работает (HTTP $pCode)" to "Добавьте $domain в туннель (+ В туннель)"
                    !isProxyOk && isDirectOk && routedOutbound != "direct-out" ->
                        "Напрямую OK (HTTP $dCode), через VPN ошибка" to "Добавьте $domain в Direct или смените узел"
                    !isProxyOk && !isDirectOk && proxyProbe != null ->
                        "Не отвечает ни напрямую, ни через VPN" to "Смените узел, попробуйте MTU 1280, IPv4-only и блок QUIC"
                    isProxyOk && pLat > 1800 ->
                        "Медленно через VPN (${pLat} мс)" to "Попробуйте «Быстрый узел», блок QUIC или DNS Smart DoT"
                    isProxyOk ->
                        "Через VPN открывается (HTTP $pCode, ${pLat} мс)" to "Если сайт висит в браузере — включите блок QUIC и MTU 1280"
                    else ->
                        "Напрямую открывается (HTTP $dCode, ${dLat} мс)" to "Проблема может быть в QUIC/IPv6 или поддоменах API — проверьте сниффер"
                }
            return SiteTroubleshootResult(
                domain = domain,
                directStatus = dCode,
                directLatencyMs = dLat,
                directError = dErr,
                proxyStatus = pCode,
                proxyLatencyMs = pLat,
                proxyError = pErr,
                routedOutbound = routedOutbound,
                verdict = verdict,
                suggestion = suggestion,
            )
        }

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
