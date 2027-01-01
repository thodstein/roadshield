package com.roadshield.core.network.model

import com.roadshield.core.network.mesh.MeshSettings
import kotlinx.serialization.Serializable

const val WARP_PEER_PUBLIC_KEY: String = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
const val WARP_DEFAULT_ENDPOINT_HOST: String = "162.159.192.1"
const val WARP_DEFAULT_ENDPOINT_PORT: Int = 2408
const val CLASH_API_CONTROLLER: String = "127.0.0.1:9090"
const val MIXED_INBOUND_PORT: Int = 10808
const val PAC_SERVER_PORT: Int = 10809
const val WARP_MASQUE_TAG: String = "warp-masque-out"
const val WARP_MASQUE_HTTP2_SNI: String = "consumer-masque.cloudflareclient.com"

enum class RoutingMode {
    /** "Только DNS (без VPN-туннеля)": hijacks DNS over DoH/DoT while keeping all traffic direct. */
    DNS_ONLY,

    /** "Умный режим (Поездка)": only targeted domains/apps go through the tunnel. */
    SMART,

    /** "Весь трафик (Отель Wi-Fi)": all traffic goes through the tunnel except private/excluded. */
    FULL_TUNNEL,
}

enum class ServiceGroup(
    val selectorTag: String,
    val title: String,
) {
    TELEGRAM("telegram-out", "Telegram"),
    CLAUDE("claude-out", "Claude"),
    AI_GENERAL("ai-general-out", "ChatGPT / Google AI"),
    HUGGINGFACE("huggingface-out", "Hugging Face"),
    YOUTUBE("youtube-out", "YouTube"),
}

enum class OutboundChannel(
    val outboundTag: String,
    val title: String,
) {
    WARP("warp-amnezia-out", "WARP + AmneziaWG"),
    WORKER("cf-worker-vless-out", "Cloudflare Worker"),
    PRIMARY_AUTO("primary-auto-out", "Авто (WARP → Worker)"),
    DIRECT("direct-out", "Напрямую"),
    AI_GUARD_BLOCK("ai-leak-guard-block", "AI Guard (блок)"),
}

enum class DomainRoute {
    PROXY,
    DIRECT,
}

@Serializable
data class AmneziaPreset(
    val jc: Int = 4,
    val jmin: Int = 40,
    val jmax: Int = 80,
    val s1: Int = 0,
    val s2: Int = 0,
    val h1: Int = 1,
    val h2: Int = 2,
    val h3: Int = 3,
    val h4: Int = 4,
) {
    fun validate(): List<String> {
        val problems = mutableListOf<String>()
        if (jc !in 3..6) problems += "jc must be in 3..6"
        if (jmin !in 40..60) problems += "jmin must be in 40..60"
        if (jmax !in 80..120) problems += "jmax must be in 80..120"
        if (jmin >= jmax) problems += "jmin must be less than jmax"
        if (s1 != 0) problems += "s1 must be 0 for WARP compatibility"
        if (s2 != 0) problems += "s2 must be 0 for WARP compatibility"
        if (h1 != 1 || h2 != 2 || h3 != 3 || h4 != 4) {
            problems += "h1..h4 must be 1,2,3,4 for WARP compatibility"
        }
        return problems
    }

    fun requireValid(): AmneziaPreset {
        val problems = validate()
        require(problems.isEmpty()) { "Invalid AmneziaWG preset: ${problems.joinToString("; ")}" }
        return this
    }
}

@Serializable
data class WarpConfig(
    val privateKey: String,
    val ipv6Address: String,
    val peerPublicKey: String = WARP_PEER_PUBLIC_KEY,
    val server: String = WARP_DEFAULT_ENDPOINT_HOST,
    val serverPort: Int = WARP_DEFAULT_ENDPOINT_PORT,
    val reserved: List<Int> = listOf(0, 0, 0),
    val localIpv4: String = "172.16.0.2/32",
    val preset: AmneziaPreset = AmneziaPreset(),
) {
    fun validate(): List<String> {
        val problems = mutableListOf<String>()
        if (privateKey.isBlank()) problems += "WARP private key is empty"
        if (ipv6Address.isBlank()) problems += "WARP IPv6 address is empty"
        if (peerPublicKey.isBlank()) problems += "WARP peer public key is empty"
        if (server.isBlank()) problems += "WARP server is empty"
        if (serverPort !in 1..65535) problems += "WARP server port is invalid"
        if (reserved.size != 3 || reserved.any { it !in 0..255 }) problems += "reserved must be 3 bytes"
        problems += preset.validate()
        return problems
    }
}

/**
 * Cloudflare WARP over MASQUE via the bundled `usque` sidecar (SOCKS5 on loopback).
 *
 * [socksPort] is a runtime value chosen by the sidecar on every connect; 0 means the sidecar
 * is not running and the `warp-masque-out` outbound is omitted from the sing-box config.
 */
@Serializable
data class WarpMasqueConfig(
    val enabled: Boolean = false,
    val socksPort: Int = 0,
    /** "http2" uses MASQUE over TCP/443 (works when UDP 2408/443 are blocked), "quic" uses HTTP/3. */
    val transport: String = "http2",
) {
    val isActive: Boolean
        get() = enabled && socksPort in 1024..65535

    fun validate(): List<String> {
        val problems = mutableListOf<String>()
        if (transport != "http2" && transport != "quic") problems += "MASQUE transport must be http2 or quic"
        if (socksPort != 0 && socksPort !in 1024..65535) problems += "MASQUE SOCKS port is invalid"
        return problems
    }
}

@Serializable
data class WorkerConfig(
    val server: String = "",
    val serverPort: Int = 443,
    val uuid: String = "",
    val domain: String = "",
    val proxyIp: String = "",
    val backupProxyIps: List<String> = emptyList(),
) {
    val webSocketPath: String
        get() {
            val all =
                buildList {
                    if (proxyIp.isNotBlank()) add(formatProxyTarget(proxyIp))
                    backupProxyIps.forEach { ip ->
                        if (ip.isNotBlank()) add(formatProxyTarget(ip))
                    }
                }.distinct().take(5)
            val query = all.joinToString(",")
            return "/?ed=2048&proxyip=$query"
        }

    fun withProxyOverride(
        primaryProxyIp: String,
        fallbacks: List<String> = emptyList(),
    ): WorkerConfig = copy(proxyIp = primaryProxyIp, backupProxyIps = fallbacks.filterNot { it.equals(primaryProxyIp, true) })

    private fun formatProxyTarget(raw: String): String {
        val trimmed = raw.trim()
        return if (trimmed.contains(':') && !trimmed.startsWith('[')) {
            trimmed
        } else if (trimmed.endsWith("]")) {
            "$trimmed:443"
        } else if (trimmed.contains(':')) {
            trimmed
        } else {
            "$trimmed:443"
        }
    }

    fun validate(): List<String> {
        val problems = mutableListOf<String>()
        if (server.isBlank()) problems += "Worker server is empty"
        if (serverPort != 443) problems += "Worker must use TCP/443"
        if (uuid.isBlank()) problems += "Worker UUID is empty"
        if (uuid.any { it.isWhitespace() }) problems += "Worker UUID must not contain whitespace"
        if (domain.isBlank()) problems += "Worker domain is empty"
        if (proxyIp.isBlank()) problems += "Worker ProxyIP is empty"
        if (server.any { it.isWhitespace() || it in "/?#" }) problems += "Worker server must be a hostname or IP without path/query"
        if (domain.any { it.isWhitespace() || it in "/?#" }) problems += "Worker domain must be a hostname without path/query"
        if (proxyIp.any { it.isWhitespace() || it in "/?#&" }) problems += "Worker ProxyIP must be host[:port] without query characters"
        backupProxyIps.forEach { ip ->
            if (ip.any { it.isWhitespace() || it in "/?#&," }) problems += "Worker backup ProxyIP is invalid: $ip"
        }
        return problems
    }
}

@Serializable
data class SmartDnsConfig(
    val dohHost: String = "",
) {
    val dohUrl: String
        get() {
            val clean = dohHost.trim()
            return when {
                clean.startsWith("https://", ignoreCase = true) ||
                    clean.startsWith("tls://", ignoreCase = true) ||
                    clean.startsWith("quic://", ignoreCase = true) -> clean
                clean.contains('/') -> "https://$clean"
                else -> "https://$clean/dns-query"
            }
        }

    fun validate(): List<String> {
        val problems = mutableListOf<String>()
        val clean = dohHost.trim()
        if (clean.isBlank()) problems += "Smart DNS host is empty"
        if (clean.any { it.isWhitespace() || it in "?#&" } || clean.startsWith('/')) {
            problems += "Smart DNS host must be a hostname or https:// / tls:// / quic:// URL without query"
        }
        return problems
    }
}

@Serializable
data class HotspotConfig(
    val phoneIp: String = "192.168.43.1",
    val proxyPort: Int = MIXED_INBOUND_PORT,
    val pacPort: Int = PAC_SERVER_PORT,
    val username: String = "rsuser",
    val password: String = "",
) {
    fun validate(): List<String> {
        val problems = mutableListOf<String>()
        if (!IPV4_REGEX.matches(phoneIp)) problems += "phoneIp must be an IPv4 address"
        if (proxyPort !in 1..65535) problems += "proxyPort is invalid"
        if (pacPort !in 1..65535) problems += "pacPort is invalid"
        if (username.isBlank()) problems += "hotspot username is empty"
        if (password.isBlank()) problems += "hotspot password is empty"
        return problems
    }

    companion object {
        private val IPV4_REGEX = Regex("^(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$")
    }
}

@Serializable
data class CustomDomainRule(
    val domain: String,
    val route: DomainRoute,
)

@Serializable
enum class DnsRoutingMode {
    /** Direct encrypted DoT/DoH (e.g. tls://dns.malw.link:853) with tunneled fallback so DNS never stalls on a slow node. */
    SMART_DIRECT_DOT,

    /** All non-direct DNS goes through primary-auto-out tunnel for maximum privacy. */
    TUNNELED,
}

@Serializable
enum class TlsFragmentPreset {
    /** No TLS fragmentation — fastest TTFB and throughput on unthrottled links. */
    CLEAN,

    /** Single ClientHello fragment (200ms fallback) — balanced anti-DPI. */
    BALANCED,

    /** ClientHello + record_fragment (500ms fallback) — aggressive anti-TSPU. */
    STRONG,
}

/**
 * Per-network transport tuning (separate profiles for Wi-Fi vs Mobile 4G/5G/LTE).
 */
@Serializable
data class TransportProfileSettings(
    val tunMtu: Int = 1400,
    val blockQuic: Boolean = true,
    val ipv4OnlyMode: Boolean = true,
    val fakeIpEnabled: Boolean = false,
    val dnsRoutingMode: DnsRoutingMode = DnsRoutingMode.SMART_DIRECT_DOT,
    val tlsFragmentPreset: TlsFragmentPreset = TlsFragmentPreset.BALANCED,
    val strictRoute: Boolean = true,
    val urltestIntervalSec: Int = 180,
    val urltestToleranceMs: Int = 150,
) {
    fun normalized(): TransportProfileSettings =
        copy(
            tunMtu = tunMtu.coerceIn(1280, 1400),
            urltestIntervalSec = urltestIntervalSec.coerceIn(30, 600),
            urltestToleranceMs = urltestToleranceMs.coerceIn(50, 500),
        )

    companion object {
        fun defaultWifi(): TransportProfileSettings =
            TransportProfileSettings(
                tunMtu = 1400,
                blockQuic = true,
                ipv4OnlyMode = true,
                fakeIpEnabled = false,
                dnsRoutingMode = DnsRoutingMode.SMART_DIRECT_DOT,
                tlsFragmentPreset = TlsFragmentPreset.BALANCED,
                strictRoute = true,
                urltestIntervalSec = 180,
                urltestToleranceMs = 150,
            )

        fun defaultMobile(): TransportProfileSettings =
            TransportProfileSettings(
                tunMtu = 1280,
                blockQuic = true,
                ipv4OnlyMode = true,
                fakeIpEnabled = false,
                dnsRoutingMode = DnsRoutingMode.SMART_DIRECT_DOT,
                tlsFragmentPreset = TlsFragmentPreset.BALANCED,
                strictRoute = false,
                urltestIntervalSec = 60,
                urltestToleranceMs = 120,
            )
    }
}

@Serializable
data class RoadShieldProfile(
    val warp: WarpConfig,
    val worker: WorkerConfig,
    val smartDns: SmartDnsConfig = SmartDnsConfig(),
    val hotspot: HotspotConfig = HotspotConfig(),
    val clashApiSecret: String,
    val routingMode: RoutingMode = RoutingMode.SMART,
    val youtubeEnabled: Boolean = true,
    val dataSaverEnabled: Boolean = true,
    val aiGuardOpenAi: Boolean = true,
    val aiGuardGemini: Boolean = true,
    val hotspotEnabled: Boolean = true,
    val telegramChannel: OutboundChannel = OutboundChannel.WARP,
    val claudeChannel: OutboundChannel = OutboundChannel.WORKER,
    val aiGeneralChannel: OutboundChannel = OutboundChannel.PRIMARY_AUTO,
    val huggingfaceChannel: OutboundChannel = OutboundChannel.PRIMARY_AUTO,
    val youtubeChannel: OutboundChannel = OutboundChannel.WARP,
    val customDomains: List<CustomDomainRule> = emptyList(),
    /** Android packages excluded from the VPN (Per-App Split Tunneling, VpnService.addDisallowedApplication). */
    val excludedPackages: List<String> = emptyList(),
    /** Selected regional ProxyIP relay preset IDs from [CleanServerCatalog.WORKER_RELAYS]. */
    val extraWorkerRelays: List<String> = emptyList(),
    /** User-imported external servers (VLESS Reality, Hysteria2, Trojan, SS, WireGuard/AWG). */
    val customServers: List<CustomServerNode> = emptyList(),
    /** Optional custom HTTPS subscription URLs added by the user. */
    val subscriptionUrls: List<String> = emptyList(),
    /** Empty string means automatic urltest (`primary-auto-out`); otherwise preferred outbound tag. */
    val preferredServerTag: String = "",
    /** Faster urltest interval (1m / tolerance 120ms) for trains and unstable mobile networks. */
    val transitMode: Boolean = false,
    /** When true and custom servers exist, keep WARP/Worker out of automatic urltest pools. */
    val cloudflareFreeMode: Boolean = false,
    /** Extended runtime bypass packs (never alter legacy generate()). */
    val bypassAiExtended: Boolean = true,
    val bypassDevCloud: Boolean = true,
    val bypassProductivity: Boolean = true,
    val bypassSocialComm: Boolean = true,
    val bypassMediaTravel: Boolean = true,
    /** Optional fallback DNS host/URL for resilience when primary DNS times out. */
    val fallbackDnsHost: String = "freedns.controld.com",
    /** Enables TLS ClientHello fragmentation on WS/Worker/Trojan outbounds (anti-TSPU). */
    val tlsFragmentEnabled: Boolean = false,
    /** Enables background watchdog autopilot to switch degraded nodes seamlessly. */
    val watchdogEnabled: Boolean = true,
    /** Auto-refresh interval in hours for curated/custom subscriptions (0 = off). */
    val autoRefreshHours: Int = 12,
    /** Route Russian IP ranges directly in Smart mode via bundled rs-geoip-ru.srs. */
    val geoipRuDirect: Boolean = true,
    /** Last applied 1-click scenario id ("train", "ai_pro", "hotel", "home", or ""). */
    val activeScenario: String = "",
    /** Optional per-service pinned outbound tag overrides ("telegram", "claude", "ai_general", "huggingface", "youtube"). */
    val serviceNodeBindings: Map<String, String> = emptyMap(),
    /** Accent theme id ("sky", "emerald", "violet", "amber"). */
    val accentColor: String = "sky",
    /** UI language code: "ru" (default) or "en" (P1.7 localization). */
    val language: String = "ru",
    /** UI theme preference (dark mode by default per TZ §8). */
    val darkTheme: Boolean = true,
    /** Auto-connect VPN on device boot if VPN consent was already granted. */
    val autoConnectOnBoot: Boolean = false,
    /** Route Google OAuth & media domains (accounts/oauth2/sts/storage/lh3) through proxy in Smart mode (ON by default, toggleable). */
    val bypassGoogleAuth: Boolean = true,
    /** Active transport override: "auto", "wifi", or "mobile". */
    val transportOverride: String = "auto",
    /** Separate transport tuning for Wi-Fi networks (default MTU 1400). */
    val wifiProfile: TransportProfileSettings = TransportProfileSettings.defaultWifi(),
    /** Separate transport tuning for Mobile 4G/5G/LTE networks (default MTU 1280). */
    val mobileProfile: TransportProfileSettings = TransportProfileSettings.defaultMobile(),
    /** MeshVPN SmartRoute settings (country exit groups + entry->exit chained paths). */
    val mesh: MeshSettings = MeshSettings(),
    /** Cloudflare WARP MASQUE sidecar (usque) over TCP/443; runtime port is filled on connect. */
    val warpMasque: WarpMasqueConfig = WarpMasqueConfig(),
) {
    fun effectiveTransportProfile(isMobileNetwork: Boolean): TransportProfileSettings {
        val useMobile =
            when (transportOverride.lowercase()) {
                "mobile" -> true
                "wifi" -> false
                else -> isMobileNetwork
            }
        val base = if (useMobile) mobileProfile else wifiProfile
        return base.normalized()
    }

    fun hasValidWarp(): Boolean = warp.validate().isEmpty()

    fun hasValidWorker(): Boolean = worker.validate().isEmpty()

    fun activeCustomServers(): List<CustomServerNode> = customServers.filter { it.enabled && it.isSingboxSafe() }

    /**
     * Relaxed validation for runtime connection: at least one proxy channel (WARP, Worker, or an
     * enabled custom server) must be valid so the user can connect even if WARP registration or
     * Worker setup is unavailable in the current network.
     */
    fun validateForRuntime(): List<String> {
        val problems = mutableListOf<String>()
        if (clashApiSecret.isBlank()) problems += "Clash API secret is empty"
        if (hotspotEnabled) problems += hotspot.validate()
        if (smartDns.dohHost.isNotBlank()) problems += smartDns.validate()
        problems += warpMasque.validate()
        if (
            routingMode != RoutingMode.DNS_ONLY &&
            !hasValidWarp() &&
            !hasValidWorker() &&
            !warpMasque.enabled &&
            activeCustomServers().isEmpty()
        ) {
            problems += "Настройте хотя бы один канал (WARP, Cloudflare Worker, WARP MASQUE или пользовательский сервер)"
        }
        if (youtubeChannel != OutboundChannel.WARP && youtubeChannel != OutboundChannel.DIRECT) {
            problems += "youtube-out must be WARP or DIRECT (never Cloudflare Worker)"
        }
        customDomains.forEach { rule ->
            if (!DOMAIN_REGEX.matches(rule.domain)) problems += "invalid custom domain: ${rule.domain}"
        }
        return problems
    }

    fun validate(): List<String> {
        val problems = mutableListOf<String>()
        if (clashApiSecret.isBlank()) problems += "Clash API secret is empty"
        problems += warp.validate()
        problems += worker.validate()
        problems += hotspot.validate()
        problems += smartDns.validate()
        problems += warpMasque.validate()
        if (routingMode == RoutingMode.FULL_TUNNEL) {
            // FULL_TUNNEL routes everything not private via primary-auto-out; no extra constraint.
        }
        if (telegramChannel !in listOf(OutboundChannel.WARP, OutboundChannel.WORKER, OutboundChannel.PRIMARY_AUTO)) {
            problems += "telegram-out only supports WARP, Worker or primary-auto"
        }
        if (claudeChannel !in listOf(OutboundChannel.WORKER, OutboundChannel.WARP)) {
            problems += "claude-out must use a proxy channel (Worker or WARP) or AI Guard block"
        }
        if (aiGeneralChannel !in listOf(OutboundChannel.PRIMARY_AUTO, OutboundChannel.WARP, OutboundChannel.WORKER)) {
            problems += "ai-general-out only supports primary-auto, WARP or Worker"
        }
        if (youtubeChannel != OutboundChannel.WARP && youtubeChannel != OutboundChannel.DIRECT) {
            problems += "youtube-out must be WARP or DIRECT (never Cloudflare Worker)"
        }
        customDomains.forEach { rule ->
            if (!DOMAIN_REGEX.matches(rule.domain)) problems += "invalid custom domain: ${rule.domain}"
        }
        return problems
    }

    fun withClaudeChannel(channel: OutboundChannel): RoadShieldProfile {
        require(channel == OutboundChannel.WORKER || channel == OutboundChannel.WARP) {
            "Claude route can only be switched between Worker and WARP proxy channels"
        }
        return copy(claudeChannel = channel)
    }

    companion object {
        val DOMAIN_REGEX = Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
    }
}
