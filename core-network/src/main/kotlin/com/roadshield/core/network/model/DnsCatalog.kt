package com.roadshield.core.network.model

import kotlinx.serialization.Serializable

/**
 * Transport protocol of a typed DNS endpoint.
 *
 * [DOH] is RFC 8484 (HTTPS), [DOT] is RFC 7858 (TLS), [DOQ] is DNS-over-QUIC (RFC 9250),
 * [UDP] is classic port-53 DNS (kept for bootstrap/regional resolvers such as 77.88.8.8).
 */
@Serializable
enum class DnsProtocol {
    DOH,
    DOT,
    DOQ,
    UDP,
}

/**
 * Honest privacy/blocking posture of a resolver. The catalog never claims "no logs" unless the
 * operator documents such a policy or the project memory recorded it; cloud/regional resolvers
 * with unknown or operator-specific logging are marked [REGIONAL] or [FILTERED] instead.
 */
@Serializable
enum class DnsPrivacy {
    /** Operator documents a no-logging / minimal-retention policy. */
    NO_LOGGING,

    /** Resolver filters ads, malware, phishing or other categories. */
    FILTERED,

    /** Resolver does not censor/rewrite answers (may still be operated by a commercial provider). */
    UNCENSORED,

    /** Resolver returns proxy/SNI addresses that unblock AI services without a VPN tunnel. */
    AI_UNBLOCK,

    /** Regional/ISP/general resolver without a verified no-logging claim. */
    REGIONAL,
}

/**
 * Typed DNS endpoint used by the extended RoadShield DNS catalog.
 *
 * The legacy [CleanServerCatalog.CLEAN_SMART_DNS_PRESETS] string list remains the source of truth
 * for existing settings; [RoadShieldDnsCatalog.toLegacyPresetStrings] renders every typed endpoint
 * back into the same `host`/`scheme://host:port` string format so both catalogs stay compatible.
 */
@Serializable
data class DnsEndpoint(
    val id: String,
    val label: String,
    val protocol: DnsProtocol,
    val host: String,
    val port: Int? = null,
    val path: String? = null,
    /** Optional bootstrap/connection IP (avoids a circular DNS lookup for the resolver host). */
    val serverIp: String? = null,
    /** TLS SNI / certificate name when it differs from [host] or an IP is used. */
    val sni: String? = null,
    val privacy: DnsPrivacy,
    /**
     * True when the endpoint provides blocking circumvention beyond encrypted transport itself
     * (e.g. an SNI/proxy resolver that returns reachable addresses for blocked AI services).
     */
    val antiDpi: Boolean = false,
    val notesRu: String = "",
)

/**
 * Extended catalog of privacy-respecting, regional and anti-blocking DNS endpoints.
 *
 * The first [LEGACY_PRESET_COUNT] entries reproduce the 27 legacy
 * [CleanServerCatalog.CLEAN_SMART_DNS_PRESETS] strings exactly (same order and semantics);
 * additional entries extend the catalog without modifying the legacy object.
 *
 * Live facts recorded in `docs/AGENTS-MEMORY.md` (2026-12-26/30):
 * - `tls://dns.malw.link:853` really unblocks ChatGPT/Claude/Gemini/Notion/Spotify without a VPN
 *   (SNI proxy `48.102.233.174`);
 * - `dns.comss.one`, `freedns.controld.com`, `dns.quad9.net`, `anycast.uncensoreddns.org`,
 *   `dns.switch.ch`, `dnsforge.de`, `dns.nextdns.io`, `dns.google`, `doh.opendns.com` answered
 *   HTTP/2 probes;
 * - `dns.mullvad.net` times out and is intentionally absent;
 * - `77.88.8.8` works over UDP/53 only (DoH on the bare IP returns an empty answer).
 */
object RoadShieldDnsCatalog {
    const val DEFAULT_DOH_PATH: String = "/dns-query"
    const val DEFAULT_DOT_PORT: Int = 853
    const val DEFAULT_DOQ_PORT: Int = 853
    const val DEFAULT_UDP_PORT: Int = 53

    /** Number of leading entries that mirror [CleanServerCatalog.CLEAN_SMART_DNS_PRESETS]. */
    const val LEGACY_PRESET_COUNT: Int = 27

    private val legacyEndpoints: List<DnsEndpoint> =
        listOf(
            DnsEndpoint(
                id = "malw-dot",
                label = "Malw.link AI+SNI (DoT:853)",
                protocol = DnsProtocol.DOT,
                host = "dns.malw.link",
                port = 853,
                serverIp = "48.102.233.174",
                sni = "dns.malw.link",
                privacy = DnsPrivacy.AI_UNBLOCK,
                antiDpi = true,
                notesRu = "Проксирует ChatGPT/Claude/Gemini/Notion/Spotify без VPN (live-проверка 2026-12-30: 200/302); SNI-прокси 48.102.233.174.",
            ),
            DnsEndpoint(
                id = "comss-doh",
                label = "Comss AI Unblock",
                protocol = DnsProtocol.DOH,
                host = "dns.comss.one",
                privacy = DnsPrivacy.REGIONAL,
                notesRu = "Быстрый DoH без Cloudflare (HTTP/2 200). По проверке 2026-12-30 AI-домены больше не проксирует (отдаёт RU-адреса), но как обычный зашифрованный резолвер жив.",
            ),
            DnsEndpoint(
                id = "comss-dot",
                label = "Comss.one DoT (TLS:853)",
                protocol = DnsProtocol.DOT,
                host = "dns.comss.one",
                port = 853,
                privacy = DnsPrivacy.REGIONAL,
                notesRu = "Зашифрованный DoT Comss (~380 мс из РФ, проверено 2026-12-30).",
            ),
            DnsEndpoint(
                id = "xbox-doh",
                label = "Xbox DNS (Gemini/Xbox)",
                protocol = DnsProtocol.DOH,
                host = "xbox-dns.ru",
                privacy = DnsPrivacy.AI_UNBLOCK,
                antiDpi = true,
                notesRu = "Проксирует Gemini и Xbox Live (внимание: claude.ai → 0.0.0.0).",
            ),
            DnsEndpoint(
                id = "xbox-dot",
                label = "Xbox DNS DoT (TLS:853)",
                protocol = DnsProtocol.DOT,
                host = "xbox-dns.ru",
                port = 853,
                privacy = DnsPrivacy.AI_UNBLOCK,
                antiDpi = true,
                notesRu = "DoT для Xbox Live и Gemini (без Claude).",
            ),
            DnsEndpoint(
                id = "libredns-noads",
                label = "LibreDNS AdBlock (EU)",
                protocol = DnsProtocol.DOH,
                host = "doh.libredns.gr",
                path = "/noads",
                privacy = DnsPrivacy.FILTERED,
                notesRu = "Сверхбыстрый европейский DoH без рекламы (~194 мс); путь /noads.",
            ),
            DnsEndpoint(
                id = "malw-doh",
                label = "Malw.link AI+SNI (DoH)",
                protocol = DnsProtocol.DOH,
                host = "dns.malw.link",
                privacy = DnsPrivacy.AI_UNBLOCK,
                antiDpi = true,
                notesRu = "HTTP/2 DoH + SNI-прокси для AI, Notion и Spotify.",
            ),
            DnsEndpoint(
                id = "controld-doh",
                label = "Control D (Чистый)",
                protocol = DnsProtocol.DOH,
                host = "freedns.controld.com",
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Независимый канадский DoH; политика no-logs Control D (live-проверка 2026-12-26: HTTP/2 200).",
            ),
            DnsEndpoint(
                id = "rethink-doh",
                label = "RethinkDNS",
                protocol = DnsProtocol.DOH,
                host = "sky.rethinkdns.com",
                privacy = DnsPrivacy.FILTERED,
                notesRu = "Открытый DoH с DNS-файрволом и блокировкой, низкая задержка (HTTP 200).",
            ),
            DnsEndpoint(
                id = "quad9-doh",
                label = "Quad9 (Швейцария)",
                protocol = DnsProtocol.DOH,
                host = "dns.quad9.net",
                serverIp = "9.9.9.9",
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Швейцарский некоммерческий DNS без логов с блокировкой угроз (live-проверка 2026-12-26: HTTP/2 200).",
            ),
            DnsEndpoint(
                id = "uncensoreddns-doh",
                label = "UncensoredDNS",
                protocol = DnsProtocol.DOH,
                host = "anycast.uncensoreddns.org",
                privacy = DnsPrivacy.UNCENSORED,
                notesRu = "Независимый датский anycast DoH без цензуры и логов (live-проверка 2026-12-26: HTTP/2 200).",
            ),
            DnsEndpoint(
                id = "switch-doh",
                label = "SWITCH (Швейцария)",
                protocol = DnsProtocol.DOH,
                host = "dns.switch.ch",
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Швейцарский академический DoH без логов (live-проверка 2026-12-26: HTTP/2 200).",
            ),
            DnsEndpoint(
                id = "dnsforge-doh",
                label = "DNSForge (Германия)",
                protocol = DnsProtocol.DOH,
                host = "dnsforge.de",
                privacy = DnsPrivacy.FILTERED,
                notesRu = "Немецкий независимый DoH с блокировкой рекламы (live-проверка 2026-12-26: HTTP/2 200).",
            ),
            DnsEndpoint(
                id = "adguard-unfiltered-doh",
                label = "AdGuard Чистый",
                protocol = DnsProtocol.DOH,
                host = "unfiltered.adguard-dns.com",
                privacy = DnsPrivacy.UNCENSORED,
                notesRu = "Независимый DoH без фильтрации (проверен HTTP/2 200).",
            ),
            DnsEndpoint(
                id = "adguard-doh",
                label = "AdGuard AdBlock",
                protocol = DnsProtocol.DOH,
                host = "dns.adguard-dns.com",
                privacy = DnsPrivacy.FILTERED,
                notesRu = "Блокировка рекламы и трекеров (в том числе через туннель).",
            ),
            DnsEndpoint(
                id = "dnssb-doh",
                label = "DNS.SB (Европа)",
                protocol = DnsProtocol.DOH,
                host = "doh.dns.sb",
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Независимый европейский zero-log DoH (в том числе через туннель).",
            ),
            DnsEndpoint(
                id = "dnssb-dot",
                label = "DNS.SB DoT (TLS:853)",
                protocol = DnsProtocol.DOT,
                host = "dns.sb",
                port = 853,
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Зашифрованный европейский DoT без логов.",
            ),
            DnsEndpoint(
                id = "brahma-doh",
                label = "Brahma World DoH",
                protocol = DnsProtocol.DOH,
                host = "dns.brahma.world",
                privacy = DnsPrivacy.REGIONAL,
                notesRu = "Независимый публичный DoH (HTTP 200); политика логирования оператора не проверялась.",
            ),
            DnsEndpoint(
                id = "google-doh",
                label = "Google DoH",
                protocol = DnsProtocol.DOH,
                host = "dns.google",
                serverIp = "8.8.8.8",
                privacy = DnsPrivacy.REGIONAL,
                notesRu = "Стабильный глобальный резерв Google; применяется политика конфиденциальности Google (live-проверка 2026-12-26: HTTP/2 200).",
            ),
            DnsEndpoint(
                id = "nextdns-doh",
                label = "NextDNS",
                protocol = DnsProtocol.DOH,
                host = "dns.nextdns.io",
                privacy = DnsPrivacy.FILTERED,
                notesRu = "Облачный DoH с низкой задержкой (live-проверка 2026-12-26: HTTP/2 200); фильтрация, аналитика и хранение логов зависят от настроек профиля NextDNS.",
            ),
            DnsEndpoint(
                id = "cloudflare-one-doh",
                label = "Cloudflare (резерв)",
                protocol = DnsProtocol.DOH,
                host = "1.1.1.1",
                serverIp = "1.1.1.1",
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Резервный anycast DNS Cloudflare с задокументированной политикой минимального логирования.",
            ),
            DnsEndpoint(
                id = "quad9-dot",
                label = "Quad9 DoT (TLS:853)",
                protocol = DnsProtocol.DOT,
                host = "dns.quad9.net",
                port = 853,
                serverIp = "9.9.9.9",
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Зашифрованный DNS-over-TLS через порт 853 (Швейцария).",
            ),
            DnsEndpoint(
                id = "adguard-unfiltered-doq",
                label = "AdGuard DoQ (QUIC:853)",
                protocol = DnsProtocol.DOQ,
                host = "unfiltered.adguard-dns.com",
                port = 853,
                privacy = DnsPrivacy.UNCENSORED,
                notesRu = "Быстрый DNS-over-QUIC без фильтрации (в том числе через туннель).",
            ),
            DnsEndpoint(
                id = "ffmuc-doh",
                label = "FFMUC (Германия)",
                protocol = DnsProtocol.DOH,
                host = "doh.ffmuc.net",
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Немецкий некоммерческий zero-log DoH (проверен HTTP/2 200).",
            ),
            DnsEndpoint(
                id = "digitale-gesellschaft-doh",
                label = "Digitale Ges. (CH)",
                protocol = DnsProtocol.DOH,
                host = "dns.digitale-gesellschaft.ch",
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Швейцарский некоммерческий DoH без логов.",
            ),
            DnsEndpoint(
                id = "digitale-gesellschaft-dot",
                label = "Digitale Ges. DoT (853)",
                protocol = DnsProtocol.DOT,
                host = "dns.digitale-gesellschaft.ch",
                port = 853,
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Швейцарский zero-log DNS-over-TLS.",
            ),
            DnsEndpoint(
                id = "switch-dot",
                label = "SWITCH DoT (TLS:853)",
                protocol = DnsProtocol.DOT,
                host = "dns.switch.ch",
                port = 853,
                privacy = DnsPrivacy.NO_LOGGING,
                notesRu = "Швейцарский академический DNS-over-TLS.",
            ),
        )

    private val extraEndpoints: List<DnsEndpoint> =
        listOf(
            DnsEndpoint(
                id = "opendns-doh",
                label = "OpenDNS (Cisco) DoH",
                protocol = DnsProtocol.DOH,
                host = "doh.opendns.com",
                path = DEFAULT_DOH_PATH,
                serverIp = "208.67.222.222",
                privacy = DnsPrivacy.FILTERED,
                notesRu = "Cisco OpenDNS: стандартный DoH с защитой от фишинга и угроз; не является no-logs по политике Cisco (live-проверка 2026-12-26: HTTP/2 200).",
            ),
            DnsEndpoint(
                id = "yandex-udp",
                label = "Яндекс DNS (UDP:53)",
                protocol = DnsProtocol.UDP,
                host = "77.88.8.8",
                port = 53,
                serverIp = "77.88.8.8",
                privacy = DnsPrivacy.REGIONAL,
                notesRu = "Региональный резолвер только по UDP/53; DoH по голому IP (https://77.88.8.8/dns-query) возвращает пустой ответ.",
            ),
            DnsEndpoint(
                id = "google-dot",
                label = "Google DoT (TLS:853)",
                protocol = DnsProtocol.DOT,
                host = "dns.google",
                port = 853,
                serverIp = "8.8.8.8",
                privacy = DnsPrivacy.REGIONAL,
                notesRu = "Зашифрованный DNS-over-TLS Google; политика логирования Google.",
            ),
            DnsEndpoint(
                id = "google-doq",
                label = "Google DoQ (QUIC:853)",
                protocol = DnsProtocol.DOQ,
                host = "dns.google",
                port = 853,
                serverIp = "8.8.8.8",
                privacy = DnsPrivacy.REGIONAL,
                notesRu = "DNS-over-QUIC Google (порт 853); политика логирования Google.",
            ),
            DnsEndpoint(
                id = "adguard-dot",
                label = "AdGuard AdBlock DoT (853)",
                protocol = DnsProtocol.DOT,
                host = "dns.adguard-dns.com",
                port = 853,
                privacy = DnsPrivacy.FILTERED,
                notesRu = "DoT с блокировкой рекламы и трекеров.",
            ),
            DnsEndpoint(
                id = "adguard-unfiltered-dot",
                label = "AdGuard Чистый DoT (853)",
                protocol = DnsProtocol.DOT,
                host = "unfiltered.adguard-dns.com",
                port = 853,
                privacy = DnsPrivacy.UNCENSORED,
                notesRu = "DoT без фильтрации.",
            ),
            DnsEndpoint(
                id = "nextdns-dot",
                label = "NextDNS DoT (853)",
                protocol = DnsProtocol.DOT,
                host = "dns.nextdns.io",
                port = 853,
                privacy = DnsPrivacy.FILTERED,
                notesRu = "DoT NextDNS; фильтрация и логи зависят от настроек профиля.",
            ),
        )

    val endpoints: List<DnsEndpoint> = legacyEndpoints + extraEndpoints

    /** All typed endpoints in catalog order (the 27 legacy-compatible entries come first). */
    fun all(): List<DnsEndpoint> = endpoints

    fun byProtocol(protocol: DnsProtocol): List<DnsEndpoint> = endpoints.filter { it.protocol == protocol }

    fun antiDpiEndpoints(): List<DnsEndpoint> = endpoints.filter { it.antiDpi }

    fun findById(id: String): DnsEndpoint? = endpoints.firstOrNull { it.id == id }

    /**
     * Primary anti-blocking resolver plus a backup from a different operator.
     * Malw.link DoT is the verified AI-unblock path; Comss DoH is the independent RU-reachable backup.
     */
    fun recommendedPair(): Pair<DnsEndpoint, DnsEndpoint> {
        val primary = requireNotNull(findById("malw-dot")) { "malw-dot endpoint is required" }
        val backup = requireNotNull(findById("comss-doh")) { "comss-doh endpoint is required" }
        require(operatorOf(primary.host) != operatorOf(backup.host)) {
            "recommended DNS pair must use different operators"
        }
        return primary to backup
    }

    /**
     * True when [host] (optionally as a legacy `tls://host:853` / `https://host/path` string)
     * matches a catalog endpoint host or its pinned [DnsEndpoint.serverIp].
     */
    fun isKnownHost(host: String?): Boolean {
        val normalized = normalizeHost(host) ?: return false
        return endpoints.any { endpoint ->
            endpoint.host.equals(normalized, ignoreCase = true) ||
                endpoint.serverIp?.equals(normalized, ignoreCase = true) == true
        }
    }

    /**
     * Renders an endpoint into the legacy [SmartDnsConfig.dohHost] string format consumed by
     * sing-box config generators:
     * - DoT/DoQ: `tls://host:853` / `quic://host:853`;
     * - DoH with the default `/dns-query` path: bare `host`;
     * - DoH with a custom path (e.g. `/noads`): `host/path`;
     * - UDP: bare `host` (or `host:port` for a non-default port).
     */
    fun toLegacyPresetString(endpoint: DnsEndpoint): String =
        when (endpoint.protocol) {
            DnsProtocol.DOT -> "tls://${endpoint.host}:${endpoint.port ?: DEFAULT_DOT_PORT}"
            DnsProtocol.DOQ -> "quic://${endpoint.host}:${endpoint.port ?: DEFAULT_DOQ_PORT}"
            DnsProtocol.UDP ->
                if (endpoint.port != null && endpoint.port != DEFAULT_UDP_PORT) {
                    "${endpoint.host}:${endpoint.port}"
                } else {
                    endpoint.host
                }
            DnsProtocol.DOH -> {
                val path = endpoint.path
                when {
                    path.isNullOrBlank() || path == DEFAULT_DOH_PATH -> endpoint.host
                    path.startsWith("/") -> "${endpoint.host}$path"
                    else -> "${endpoint.host}/$path"
                }
            }
        }

    /**
     * Every catalog endpoint rendered into the exact legacy [SmartDnsConfig.dohHost] string
     * format. The first [LEGACY_PRESET_COUNT] elements are byte-identical to the historical
     * [CleanServerCatalog.CLEAN_SMART_DNS_PRESETS] strings (same order); the remaining elements
     * are catalog extensions rendered with the same rules.
     */
    fun legacyPresetStrings(): List<String> = endpoints.map(::toLegacyPresetString)

    /** Backward-compatible alias for [legacyPresetStrings]. */
    fun toLegacyPresetStrings(): List<String> = legacyPresetStrings()

    /**
     * Presets exposed by the Android/Desktop DNS pickers: the 27 historical
     * [CleanServerCatalog.CLEAN_SMART_DNS_PRESETS] followed by the catalog extensions
     * (DoT/DoQ/DoH variants, OpenDNS, regional UDP) rendered as regular [SmartDnsPreset] rows.
     * Every returned host can be stored in [SmartDnsConfig.dohHost] directly.
     */
    fun allSmartDnsPresets(): List<SmartDnsPreset> {
        val legacy = CleanServerCatalog.CLEAN_SMART_DNS_PRESETS
        val legacyHosts = legacy.map { it.host.trim().lowercase() }.toSet()
        val extras =
            endpoints
                .map { endpoint -> endpoint to toLegacyPresetString(endpoint) }
                .filter { (_, host) -> host.trim().lowercase() !in legacyHosts }
                .map { (endpoint, host) ->
                    val protocol =
                        when (endpoint.protocol) {
                            DnsProtocol.DOH -> "DoH"
                            DnsProtocol.DOT -> "DoT"
                            DnsProtocol.DOQ -> "DoQ"
                            DnsProtocol.UDP -> "UDP"
                        }
                    val privacy =
                        when (endpoint.privacy) {
                            DnsPrivacy.NO_LOGGING -> "без логов"
                            DnsPrivacy.FILTERED -> "фильтрация"
                            DnsPrivacy.UNCENSORED -> "без цензуры"
                            DnsPrivacy.AI_UNBLOCK -> "AI-разблокировка"
                            DnsPrivacy.REGIONAL -> "региональный"
                        }
                    val parts =
                        buildList {
                            endpoint.notesRu.takeIf { it.isNotBlank() }?.let { add(it) }
                            add("$protocol · $privacy" + if (endpoint.antiDpi) " · anti-DPI" else "")
                        }
                    SmartDnsPreset(
                        host = host,
                        title = endpoint.label,
                        description = parts.joinToString(" · "),
                    )
                }
        return legacy + extras
    }

    /**
     * Coarse operator key used for diversity checks: last two DNS labels for domains, the literal
     * address for IPs. E.g. `dns.google` (two labels) maps to itself, while `dns.malw.link`
     * (three labels) groups under `malw.link`.
     */
    fun operatorOf(host: String): String {
        val normalized = normalizeHost(host) ?: host.trim().lowercase()
        if (normalized.isEmpty()) return normalized
        val labels = normalized.split('.').filter { it.isNotEmpty() }
        val isIpv4 = labels.size == 4 && labels.all { part -> part.toIntOrNull()?.let { it in 0..255 } == true }
        if (isIpv4 || normalized.contains(':')) return normalized
        return if (labels.size <= 2) normalized else labels.takeLast(2).joinToString(".")
    }

    /** Strips scheme, path/query and port from a resolver string; returns a lowercase host/IP. */
    fun normalizeHost(raw: String?): String? {
        if (raw == null) return null
        var value = raw.trim()
        if (value.isEmpty()) return null
        val schemeIndex = value.indexOf("://")
        if (schemeIndex >= 0) value = value.substring(schemeIndex + 3)
        val slashIndex = value.indexOf('/')
        if (slashIndex >= 0) value = value.substring(0, slashIndex)
        value =
            if (value.startsWith("[")) {
                val closing = value.indexOf(']')
                if (closing > 0) value.substring(1, closing) else value.trimStart('[')
            } else {
                val colonIndex = value.indexOf(':')
                if (colonIndex >= 0) value.substring(0, colonIndex) else value
            }
        return value.trim().lowercase().takeIf { it.isNotEmpty() }
    }
}
