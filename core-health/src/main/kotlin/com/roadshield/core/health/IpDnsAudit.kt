package com.roadshield.core.health

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Credentials
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit

data class ExitIpInfo(
    val ip: String,
    val country: String? = null,
    val org: String? = null,
)

data class IpDnsAuditResult(
    val directIp: String?,
    val exitIp: ExitIpInfo?,
    val dnsResolver: String?,
    val error: String? = null,
) {
    val leakStatus: String
        get() {
            if (directIp.isNullOrBlank() && exitIp == null && dnsResolver.isNullOrBlank()) {
                return "WARNING"
            }
            if (!directIp.isNullOrBlank() && exitIp != null && directIp.trim() == exitIp.ip.trim()) {
                return "LEAK"
            }
            val dnsLower = dnsResolver?.lowercase().orEmpty()
            if (dnsLower.isNotBlank()) {
                val matchesDirect = !directIp.isNullOrBlank() && dnsLower.startsWith(directIp.trim().lowercase())
                if (matchesDirect || dnsLower.contains("russia") || dnsLower.contains("(ru)") || dnsLower.contains(" ru)")) {
                    return "LEAK"
                }
            }
            if (exitIp?.country?.equals("RU", ignoreCase = true) == true) {
                return "WARNING"
            }
            if (exitIp != null && !dnsResolver.isNullOrBlank()) {
                return "PROTECTED"
            }
            return "WARNING"
        }

    val leakSummary: String
        get() =
            when {
                directIp.isNullOrBlank() && exitIp == null && dnsResolver.isNullOrBlank() ->
                    "Нет ответа от диагностических сервисов"
                !directIp.isNullOrBlank() && exitIp != null && directIp.trim() == exitIp.ip.trim() ->
                    "IP выхода совпадает с реальным IP — трафик идёт напрямую"
                leakStatus == "LEAK" ->
                    "Обнаружена утечка DNS через локальный/RU-резолвер"
                exitIp?.country?.equals("RU", ignoreCase = true) == true ->
                    "IP выхода определяется как RU — смените узел перед AI"
                leakStatus == "PROTECTED" ->
                    "IP и DNS защищены туннелем"
                exitIp != null ->
                    "IP скрыт, но DNS-резолвер не ответил"
                else ->
                    "Проверка неполная — повторите при активном туннеле"
            }
}

fun interface AuditHttpClient {
    fun get(
        url: String,
        viaTunnel: Boolean,
    ): String?
}

class OkHttpAuditHttpClient(
    proxyHost: String = "127.0.0.1",
    proxyPort: Int = 10808,
    proxyUser: String? = null,
    proxyPassword: String? = null,
) : AuditHttpClient {
    private val directClient: OkHttpClient =
        OkHttpClient
            .Builder()
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .callTimeout(5, TimeUnit.SECONDS)
            .build()

    private val tunnelClient: OkHttpClient =
        OkHttpClient
            .Builder()
            .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress(proxyHost, proxyPort)))
            .proxyAuthenticator { _, response ->
                if (proxyUser != null && proxyPassword != null) {
                    response.request
                        .newBuilder()
                        .header("Proxy-Authorization", Credentials.basic(proxyUser, proxyPassword))
                        .build()
                } else {
                    null
                }
            }.connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .callTimeout(5, TimeUnit.SECONDS)
            .build()

    override fun get(
        url: String,
        viaTunnel: Boolean,
    ): String? {
        val client = if (viaTunnel) tunnelClient else directClient
        val request =
            Request
                .Builder()
                .url(url)
                .header("User-Agent", "RoadShield/2.0.0 (ip-dns-audit)")
                .build()
        return try {
            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return null
                val body = response.body ?: return null
                val source = body.source()
                source.request(MAX_BODY_BYTES)
                source.buffer.snapshot().utf8()
            }
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        private const val MAX_BODY_BYTES = 64 * 1024L
    }
}

/**
 * Express IP & DNS Audit (ТЗ §5): in parallel determines the real device IP (Direct),
 * the tunnel exit IP (country/ASN) and the actually used DNS resolver.
 */
class IpDnsAudit(
    private val client: AuditHttpClient,
    private val json: Json = Json { ignoreUnknownKeys = true },
) {
    fun run(): IpDnsAuditResult =
        runBlocking {
            val direct = async(Dispatchers.IO) { safeGet(DIRECT_IP_URL, viaTunnel = false) }
            val exit = async(Dispatchers.IO) { safeGet(EXIT_IP_URL, viaTunnel = true) }
            val dns = async(Dispatchers.IO) { safeGet(DNS_CHECK_URL, viaTunnel = true) }
            val directBody = direct.await()
            val exitBody = exit.await()
            val dnsBody = dns.await()

            val directIp = parseDirectIp(directBody)
            val exitIp = parseExitIp(exitBody)
            val dnsResolver = parseDnsResolver(dnsBody)
            val error =
                if (directIp == null && exitIp == null && dnsResolver == null) {
                    "IP & DNS Audit недоступен: нет ответа от диагностических сервисов"
                } else {
                    null
                }
            IpDnsAuditResult(directIp = directIp, exitIp = exitIp, dnsResolver = dnsResolver, error = error)
        }

    private fun safeGet(
        url: String,
        viaTunnel: Boolean,
    ): String? = runCatching { client.get(url, viaTunnel) }.getOrNull()

    fun parseDirectIp(body: String?): String? {
        val root = parseObject(body) ?: return null
        return root["ip"]?.jsonStringOrNull()?.takeIf { it.isNotBlank() }
    }

    fun parseExitIp(body: String?): ExitIpInfo? {
        val root = parseObject(body) ?: return null
        val ip = root["ip"]?.jsonStringOrNull()?.takeIf { it.isNotBlank() } ?: return null
        return ExitIpInfo(
            ip = ip,
            country = root["country"]?.jsonStringOrNull(),
            org = (root["org"] ?: root["asn"])?.jsonStringOrNull(),
        )
    }

    fun parseDnsResolver(body: String?): String? {
        val root = parseObject(body) ?: return null
        val dns = root["dns"]
        if (dns is JsonObject) {
            val ip = dns["ip"]?.jsonStringOrNull()
            val geo = dns["geo"]?.jsonStringOrNull()
            return when {
                ip != null && geo != null -> "$ip ($geo)"
                ip != null -> ip
                else -> null
            }
        }
        return root["dns_ip"]?.jsonStringOrNull() ?: root["resolver"]?.jsonStringOrNull()
    }

    private fun parseObject(body: String?): JsonObject? {
        if (body.isNullOrBlank()) return null
        return runCatching { json.parseToJsonElement(body).jsonObject }.getOrNull()
    }

    private fun JsonElement.jsonStringOrNull(): String? = runCatching { this.jsonPrimitive.contentOrNull }.getOrNull()

    companion object {
        const val DIRECT_IP_URL = "https://api.ipify.org?format=json"
        const val EXIT_IP_URL = "https://ipinfo.io/json"
        const val DNS_CHECK_URL = "https://edns.ip-api.com/json"
    }
}
