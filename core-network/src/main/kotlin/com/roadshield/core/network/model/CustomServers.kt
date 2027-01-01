package com.roadshield.core.network.model

import kotlinx.serialization.Serializable

@Serializable
enum class ServerProtocol(
    val title: String,
    val badge: String,
) {
    VLESS_REALITY("VLESS Reality", "REALITY"),
    VLESS_WS("VLESS WS+TLS", "WS+TLS"),
    HYSTERIA2("Hysteria2", "HY2"),
    TUIC("TUIC v5", "TUIC"),
    TROJAN("Trojan", "TROJAN"),
    SHADOWSOCKS("Shadowsocks", "SS"),
    WIREGUARD("WireGuard / AWG", "WG"),
    SOCKS5("SOCKS5 Proxy", "SOCKS5"),
    HTTP_PROXY("HTTPS / HTTP Proxy", "HTTP"),
    SSH("SSH Tunnel", "SSH"),
    ANYTLS("AnyTLS", "ANYTLS"),
}

/**
 * Trust/anti-publicity tier of a server node.
 *
 * The product requirement is to prefer private/relay and user-pinned nodes over mass-scraped
 * public feeds (which are more likely to be overloaded, blocked or to trigger AI-service bans).
 * The tier is derived deterministically from [CustomServerNode.sourceFeed] and
 * [CustomServerNode.pinned] via [ServerQualityScorer.trustTierFor]; the persisted
 * [CustomServerNode.trustTier] field allows import flows to store an explicit classification
 * while old profiles without the field deserialize to [UNKNOWN] and are derived on demand.
 */
@Serializable
enum class NodeTrustTier {
    /** User-pinned node: always preferred, regardless of its original feed. */
    PINNED,

    /** Manually imported, self-hosted relay or private subscription (custom/manual/relay/empty). */
    PRIVATE_RELAY,

    /** Node coming from a curated, compact anti-DPI feed. */
    CURATED_FEED,

    /** Node coming from a huge mass-scraped public feed (higher ban/overload risk). */
    PUBLIC_MASS_FEED,

    /** No explicit classification; scoring derives the tier from feed metadata. */
    UNKNOWN,
}

/**
 * Normalizes uTLS client fingerprints to the safe subset accepted by sing-box 1.15.
 * Prevents `nil ecdheKey` errors triggered by exotic feed values such as `qq` or `firefox`.
 */
fun sanitizeUtlsFingerprint(raw: String): String {
    val clean = raw.trim().lowercase()
    return if (clean in SAFE_UTLS_FINGERPRINTS) clean else "chrome"
}

private val SAFE_UTLS_FINGERPRINTS: Set<String> = setOf("chrome", "safari", "edge", "ios", "android")

/** Normalizes a Reality public key to sing-box's base64url (RawURL, no padding). */
fun normalizeRealityPublicKey(raw: String): String =
    raw
        .trim()
        .trimEnd('=')
        .replace('+', '-')
        .replace('/', '_')

/** True when the key decodes as base64url to exactly 32 bytes (X25519 public key). */
fun isValidRealityPublicKey(raw: String): Boolean {
    val norm = normalizeRealityPublicKey(raw)
    if (norm.length != 43 || !norm.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) {
        return false
    }
    return runCatching {
        java.util.Base64
            .getUrlDecoder()
            .decode("$norm=")
            .size == 32
    }.getOrDefault(false)
}

/** True for UUID strings accepted by sing-box (36-char hyphenated or 32 hex chars). */
fun isValidServerUuid(raw: String): Boolean {
    val s = raw.trim()
    if (s.length == 36) {
        val parts = s.split('-')
        return parts.map { it.length } == listOf(8, 4, 4, 4, 12) &&
            s.all { it in '0'..'9' || it.lowercaseChar() in 'a'..'f' || it == '-' }
    }
    return s.length == 32 && s.all { it in '0'..'9' || it.lowercaseChar() in 'a'..'f' }
}

private fun isHexChar(ch: Char): Boolean = ch in '0'..'9' || ch.lowercaseChar() in 'a'..'f'

/** True when `path` has no malformed percent escapes or whitespace/control bytes. */
fun isValidWsPath(path: String): Boolean {
    if (path.any { it.code <= 0x20 || it.code == 0x7f }) return false
    var i = 0
    while (i < path.length) {
        if (path[i] == '%') {
            if (i + 2 >= path.length || !isHexChar(path[i + 1]) || !isHexChar(path[i + 2])) return false
            i += 3
        } else {
            i++
        }
    }
    return true
}

@Serializable
data class CustomServerNode(
    val id: String,
    val name: String,
    val protocol: ServerProtocol,
    val server: String,
    val port: Int,
    val enabled: Boolean = true,
    val region: String = "",
    /** ISO-3166 alpha-2 exit country enriched from flags/names or live egress geo ("" = unknown). */
    val countryCode: String = "",
    val uuidOrPassword: String = "",
    val sni: String = "",
    val flow: String = "",
    val publicKey: String = "",
    val shortId: String = "",
    val fingerprint: String = "chrome",
    val wsPath: String = "/",
    val wsHost: String = "",
    val obfsType: String = "",
    val obfsPassword: String = "",
    val grpcServiceName: String = "",
    val httpUpgrade: Boolean = false,
    val congestionControl: String = "bbr",
    val ssMethod: String = "",
    val wgPrivateKey: String = "",
    val wgPeerPublicKey: String = "",
    val wgAddressV4: String = "",
    val wgAddressV6: String = "",
    val wgReserved: List<Int> = emptyList(),
    val wgPreset: AmneziaPreset? = null,
    val qualityScore: Int = 0,
    val verifiedHf: Boolean = false,
    val verifiedClaude: Boolean = false,
    val verifiedTelegram: Boolean = false,
    val verifiedYoutube: Boolean = false,
    val lastLatencyMs: Long = -1L,
    val sourceFeed: String = "",
    val pinned: Boolean = false,
    val lastVerifiedMs: Long = 0L,
    /**
     * Optional persisted trust/anti-publicity classification. Defaults to [NodeTrustTier.UNKNOWN]
     * so profiles serialized before this field existed decode successfully; scoring derives the
     * effective tier from [sourceFeed]/[pinned] via [ServerQualityScorer.trustTierFor].
     */
    val trustTier: NodeTrustTier = NodeTrustTier.UNKNOWN,
) {
    val outboundTag: String
        get() = "custom-${sanitizeId(id)}"

    fun sanitizedForStorage(): CustomServerNode =
        copy(
            uuidOrPassword = "",
            wgPrivateKey = "",
            obfsPassword = "",
        )

    fun withSecrets(source: CustomServerNode?): CustomServerNode {
        if (source == null) return this
        return copy(
            uuidOrPassword = uuidOrPassword.ifBlank { source.uuidOrPassword },
            wgPrivateKey = wgPrivateKey.ifBlank { source.wgPrivateKey },
            obfsPassword = obfsPassword.ifBlank { source.obfsPassword },
        )
    }

    fun validate(): List<String> {
        val problems = mutableListOf<String>()
        if (id.isBlank() || !ID_REGEX.matches(sanitizeId(id))) {
            problems += "server id is invalid"
        }
        if (name.isBlank()) problems += "server name is empty"
        if (server.isBlank() || server.any { it.isWhitespace() || it in "/?#" }) {
            problems += "server host is invalid"
        }
        if (port !in 1..65535) problems += "server port is invalid"
        when (protocol) {
            ServerProtocol.VLESS_REALITY -> {
                if (uuidOrPassword.isBlank()) problems += "VLESS Reality UUID is empty"
                if (publicKey.isBlank()) problems += "VLESS Reality public key is empty"
                if (sni.isBlank()) problems += "VLESS Reality SNI is empty"
            }
            ServerProtocol.VLESS_WS -> {
                if (uuidOrPassword.isBlank()) problems += "VLESS WS UUID is empty"
                if (sni.isBlank() && wsHost.isBlank()) problems += "VLESS WS host/SNI is empty"
            }
            ServerProtocol.HYSTERIA2 -> {
                if (uuidOrPassword.isBlank()) problems += "Hysteria2 password is empty"
            }
            ServerProtocol.TUIC -> {
                val parts = uuidOrPassword.split(":", limit = 2)
                if (parts.size != 2 || parts[0].isBlank() || parts[1].isBlank()) {
                    problems += "TUIC credentials must be uuid:password"
                }
            }
            ServerProtocol.TROJAN -> {
                if (uuidOrPassword.isBlank()) problems += "Trojan password is empty"
            }
            ServerProtocol.SHADOWSOCKS -> {
                if (ssMethod.isBlank()) problems += "Shadowsocks method is empty"
                if (uuidOrPassword.isBlank()) problems += "Shadowsocks password is empty"
            }
            ServerProtocol.WIREGUARD -> {
                if (wgPrivateKey.isBlank()) problems += "WireGuard private key is empty"
                if (wgPeerPublicKey.isBlank()) problems += "WireGuard peer public key is empty"
                if (wgAddressV4.isBlank() && wgAddressV6.isBlank()) {
                    problems += "WireGuard local address is empty"
                }
                wgPreset?.let { problems += it.validate() }
            }
            ServerProtocol.SOCKS5, ServerProtocol.HTTP_PROXY -> {
                if (uuidOrPassword.isNotBlank() && !uuidOrPassword.contains(':')) {
                    problems += "${protocol.badge} credentials must be user:password or empty"
                }
            }
            ServerProtocol.SSH -> {
                val parts = uuidOrPassword.split(":", limit = 2)
                if (parts.size != 2 || parts[0].isBlank() || parts[1].isBlank()) {
                    problems += "SSH credentials must be user:password"
                }
            }
            ServerProtocol.ANYTLS -> {
                if (uuidOrPassword.isBlank()) problems += "AnyTLS password is empty"
            }
        }
        return problems
    }

    /**
     * Stricter guard for nodes that are fed into sing-box runtime configs: one malformed node
     * (bad Reality pubkey, broken ws path, odd short_id) would fail the whole config start.
     */
    fun isSingboxSafe(): Boolean {
        if (validate().isNotEmpty()) return false
        return when (protocol) {
            ServerProtocol.VLESS_REALITY ->
                isValidServerUuid(uuidOrPassword) &&
                    isValidRealityPublicKey(publicKey) &&
                    (flow.isEmpty() || flow == "xtls-rprx-vision") &&
                    shortId.length <= 16 &&
                    shortId.length % 2 == 0 &&
                    shortId.all { isHexChar(it) } &&
                    sni.isNotBlank() &&
                    sni.none { it.isWhitespace() } &&
                    isValidWsPath(wsPath)
            ServerProtocol.VLESS_WS ->
                isValidServerUuid(uuidOrPassword) &&
                    isValidWsPath(wsPath) &&
                    sni.none { it.isWhitespace() } &&
                    wsHost.none { it.isWhitespace() }
            ServerProtocol.TROJAN ->
                isValidWsPath(wsPath) &&
                    sni.none { it.isWhitespace() } &&
                    wsHost.none { it.isWhitespace() }
            ServerProtocol.ANYTLS ->
                uuidOrPassword.none { it.isWhitespace() || it.code < 0x20 } &&
                    sni.none { it.isWhitespace() } &&
                    fingerprint.none { it.isWhitespace() }
            else -> true
        }
    }

    companion object {
        private val ID_REGEX = Regex("^[a-z0-9][a-z0-9-]{0,48}$")

        fun sanitizeId(raw: String): String =
            raw
                .lowercase()
                .replace(Regex("[^a-z0-9-]+"), "-")
                .trim('-')
                .take(40)
                .ifBlank { "node" }
    }
}

data class CleanRelayPreset(
    val id: String,
    val name: String,
    val region: String,
    val proxyIp: String,
    val description: String,
) {
    val outboundTag: String get() = "cf-worker-$id-out"
}

data class SmartDnsPreset(
    val host: String,
    val title: String,
    val description: String,
)

data class SubscriptionSourcePreset(
    val id: String,
    val name: String,
    val region: String,
    val url: String,
    val description: String,
    val protocols: String,
)

/**
 * Canonical trust/anti-publicity policy for server nodes.
 *
 * The product requirement is to prefer user-pinned and private/relay nodes over huge
 * mass-scraped public feeds, which are more likely to be overloaded, blocked or to trigger
 * AI-service bans. The classification is deterministic from [CustomServerNode.sourceFeed] and
 * [CustomServerNode.pinned]; an explicitly persisted [CustomServerNode.trustTier] is honored by
 * scoring/UI on top of this policy while the pin invariant always wins.
 *
 * Feed id facts (see `RoadShieldRepository.discoverQualityServersSyncLocked`):
 * - built-in catalog feeds use their [CleanServerCatalog.SUBSCRIPTION_SOURCES] ids;
 * - a single user-supplied subscription URL is stored under feed id `custom`;
 * - the user's saved subscription list entries are stored as `sub-<index>`;
 * - no built-in feed id starts with `sub-`/`sub:` (`subzio-*` starts with `subz`).
 */
object ServerTrustPolicy {
    /**
     * Feed ids of huge mass-scraped public pools. Matching is exact or prefix-based so
     * versioned ids such as `kort0881-vless` still map to the `kort0881` mass pool.
     */
    val MASS_FEED_IDS: Set<String> =
        setOf(
            "aneek0-goida",
            "igareck-black",
            "igareck-black-mobile",
            "whoahaow-bypass",
            "kort0881",
            "igareck-multi-all",
        )

    /** Prefixes that identify manually imported / self-hosted / user-subscription feeds. */
    private val PRIVATE_FEED_PREFIXES: List<String> =
        listOf("custom", "manual", "relay", "sub:", "sub-")

    /**
     * Resolves the effective trust tier for feed metadata.
     *
     * Resolution order:
     * 1. a user-pinned node is always [NodeTrustTier.PINNED] (even from a mass feed);
     * 2. known mass-scraped pools are [NodeTrustTier.PUBLIC_MASS_FEED];
     * 3. exact built-in catalog feeds are [NodeTrustTier.CURATED_FEED] (guards against future
     *    catalog ids that might look like private prefixes);
     * 4. blank/null, `custom*`, `manual*`, `relay*`, `sub*` user subscriptions are
     *    [NodeTrustTier.PRIVATE_RELAY];
     * 5. every other feed is [NodeTrustTier.CURATED_FEED].
     */
    fun tierFor(
        sourceFeed: String?,
        pinned: Boolean,
    ): NodeTrustTier {
        if (pinned) return NodeTrustTier.PINNED
        val feed = sourceFeed?.trim().orEmpty()
        if (feed.isEmpty()) return NodeTrustTier.PRIVATE_RELAY
        if (isMassFeed(feed)) return NodeTrustTier.PUBLIC_MASS_FEED
        if (CleanServerCatalog.SUBSCRIPTION_SOURCES.any { it.id == feed }) {
            return NodeTrustTier.CURATED_FEED
        }
        if (isPrivateFeed(feed)) return NodeTrustTier.PRIVATE_RELAY
        return NodeTrustTier.CURATED_FEED
    }

    /** Exact or versioned-prefix match against [MASS_FEED_IDS] (`id`, `id-*`, `id_*`). */
    fun isMassFeed(feedId: String): Boolean {
        val feed = feedId.trim()
        return MASS_FEED_IDS.any { id ->
            feed == id || feed.startsWith("$id-") || feed.startsWith("${id}_")
        }
    }

    /** True for blank feeds and user-owned imports/subscriptions (`custom*`, `sub-0`, ...). */
    fun isPrivateFeed(feedId: String?): Boolean {
        val feed = feedId?.trim().orEmpty().lowercase()
        if (feed.isEmpty() || feed == "sub") return true
        return PRIVATE_FEED_PREFIXES.any { prefix -> feed.startsWith(prefix) }
    }
}

/**
 * Scores VPN nodes by anti-DPI resilience, transport features, and measured latency.
 */
object ServerQualityScorer {
    fun isDpiResistant(protocol: ServerProtocol): Boolean =
        protocol in
            setOf(
                ServerProtocol.VLESS_REALITY,
                ServerProtocol.HYSTERIA2,
                ServerProtocol.TUIC,
                ServerProtocol.WIREGUARD,
                ServerProtocol.TROJAN,
                ServerProtocol.SSH,
                ServerProtocol.ANYTLS,
            )

    fun score(
        node: CustomServerNode,
        rttMs: Long,
    ): Int {
        var points =
            when (node.protocol) {
                ServerProtocol.VLESS_REALITY -> 46
                ServerProtocol.HYSTERIA2 -> 42
                ServerProtocol.TUIC -> 42
                ServerProtocol.WIREGUARD -> 40
                ServerProtocol.SSH -> 38
                ServerProtocol.ANYTLS -> 44
                ServerProtocol.TROJAN -> 34
                ServerProtocol.HTTP_PROXY -> 28
                ServerProtocol.VLESS_WS -> 26
                ServerProtocol.SOCKS5 -> 24
                ServerProtocol.SHADOWSOCKS -> 18
            }
        if (node.protocol == ServerProtocol.VLESS_REALITY && node.flow.contains("vision", ignoreCase = true)) {
            points += 8
        }
        if (node.sni.isNotBlank() && !node.sni.contains("fuck", ignoreCase = true)) {
            points += 4
        }
        if (node.wgPreset != null) {
            points += 6
        }
        if (rttMs >= 0) {
            points +=
                when {
                    rttMs < 80 -> 26
                    rttMs < 150 -> 20
                    rttMs < 250 -> 14
                    rttMs < 400 -> 8
                    else -> 2
                }
        }
        if (node.verifiedHf) points += 5
        if (node.verifiedClaude) points += 6
        if (node.verifiedTelegram) points += 3
        if (node.verifiedYoutube) points += 2
        val derivedTier = trustTierFor(node.sourceFeed, node.pinned)
        val scoreTier =
            when {
                // An explicit user pin always wins, even over a persisted feed classification.
                node.pinned -> NodeTrustTier.PINNED
                node.trustTier != NodeTrustTier.UNKNOWN -> node.trustTier
                else -> derivedTier
            }
        when (scoreTier) {
            NodeTrustTier.PINNED -> points += PINNED_BONUS
            NodeTrustTier.PRIVATE_RELAY -> points += PRIVATE_RELAY_BONUS
            NodeTrustTier.PUBLIC_MASS_FEED -> points += PUBLIC_MASS_PENALTY
            NodeTrustTier.CURATED_FEED, NodeTrustTier.UNKNOWN -> Unit
        }
        if (node.sourceFeed in COMPACT_FEED_IDS) points += 5
        if (node.port in WEAK_NON_TLS_PORTS) points -= 8
        return points.coerceIn(0, 100)
    }

    /**
     * Backward-compatible scoring/UI entry point. The canonical deterministic policy
     * (including the public [ServerTrustPolicy.MASS_FEED_IDS] set) lives in
     * [ServerTrustPolicy.tierFor].
     */
    fun trustTierFor(
        sourceFeed: String?,
        pinned: Boolean,
    ): NodeTrustTier = ServerTrustPolicy.tierFor(sourceFeed, pinned)

    /**
     * Effective tier for UI badges/persistence: an explicit user pin wins, then a persisted
     * [CustomServerNode.trustTier], then the tier derived from feed/pin metadata.
     */
    fun effectiveTrustTier(node: CustomServerNode): NodeTrustTier =
        when {
            node.pinned -> NodeTrustTier.PINNED
            node.trustTier != NodeTrustTier.UNKNOWN -> node.trustTier
            else -> trustTierFor(node.sourceFeed, node.pinned)
        }

    private const val PINNED_BONUS = 12
    private const val PRIVATE_RELAY_BONUS = 8
    private const val PUBLIC_MASS_PENALTY = -6

    private val COMPACT_FEED_IDS =
        setOf(
            "custom",
            "manual",
            "slxkware-white",
            "zieng-vless",
            "igareck-mobile",
            "igareck-white-cidr",
            "igareck-white-all",
            "igareck-black-mobile",
            "flarefeed-ru",
            "flarefeed-hy2",
            "subzio-hy2",
            "subzio-trojan",
            "aviamasters-ru",
            "aviamasters-verified",
            "flarefeed-trojan",
            "flarefeed-top500",
        )
    private val WEAK_NON_TLS_PORTS = setOf(80, 8080, 2052, 2082, 2086, 2095)

    fun tier(score: Int): String =
        when {
            score >= 80 -> "S"
            score >= 62 -> "A"
            score >= 45 -> "B"
            else -> "C"
        }
}

/**
 * Curated catalog of clean regional ProxyIP relays (for the user's own Cloudflare Worker),
 * Cloudflare edge IP addresses, and DoH Smart DNS presets. Contains no secrets or credentials.
 */
object CleanServerCatalog {
    val WORKER_RELAYS: List<CleanRelayPreset> =
        listOf(
            CleanRelayPreset("nl", "Нидерланды", "NL", "ProxyIP.NL.CMLiussss.net", "Низкий пинг в Европе, чистый пул"),
            CleanRelayPreset("de", "Германия", "DE", "ProxyIP.DE.CMLiussss.net", "Стабильный маршрут для AI и Telegram"),
            CleanRelayPreset("us", "США", "US", "ProxyIP.US.CMLiussss.net", "Надёжен для OpenAI и Claude"),
            CleanRelayPreset("sg", "Сингапур", "SG", "ProxyIP.SG.CMLiussss.net", "Азиатский резерв для поездок"),
            CleanRelayPreset("eu-oracle", "Европа Oracle", "EU", "proxyip.oracle.fxxk.dedyn.io", "Облачный пул Oracle"),
            CleanRelayPreset("eu-fast", "Европа Fast", "EU", "proxyip.fxxk.dedyn.io", "Быстрый европейский релей"),
            CleanRelayPreset("eu-direct", "Европа Clean", "EU", "139.100.227.28", "Прямой чистый IPv4"),
            CleanRelayPreset("eu-bpb", "Европа Alt", "EU", "bpb.yousef.isegaro.com", "Независимый резервный пул"),
        )

    val CLEAN_CLOUDFLARE_EDGE_IPS: List<String> =
        listOf(
            "173.245.49.10",
            "104.18.32.7",
            "188.114.96.3",
            "162.159.135.42",
            "104.16.132.229",
            "198.41.200.13",
            "172.64.155.209",
            "103.31.4.1",
        )

    val CLEAN_SMART_DNS_PRESETS: List<SmartDnsPreset> =
        listOf(
            SmartDnsPreset(
                "tls://dns.malw.link:853",
                "Malw.link AI+SNI (DoT:853)",
                "Проксирует ChatGPT/Claude/Gemini/Notion/Spotify без VPN (проверено 200/302)",
            ),
            SmartDnsPreset("dns.comss.one", "Comss AI Unblock", "Быстрый DoH без Cloudflare (HTTP/2 200)"),
            SmartDnsPreset("tls://dns.comss.one:853", "Comss.one DoT (TLS:853)", "Зашифрованный DoT Comss (~380 мс из РФ)"),
            SmartDnsPreset("xbox-dns.ru", "Xbox DNS (Gemini/Xbox)", "Проксирует Gemini и Xbox Live (внимание: claude.ai → 0.0.0.0)"),
            SmartDnsPreset("tls://xbox-dns.ru:853", "Xbox DNS DoT (TLS:853)", "DoT для Xbox Live и Gemini (без Claude)"),
            SmartDnsPreset("doh.libredns.gr/noads", "LibreDNS AdBlock (EU)", "Сверхбыстрый европейский DoH без рекламы (~194 мс)"),
            SmartDnsPreset("dns.malw.link", "Malw.link AI+SNI (DoH)", "HTTP/2 DoH + SNI-прокси для AI, Notion и Spotify"),
            SmartDnsPreset("freedns.controld.com", "Control D (Чистый)", "Независимый канадский DoH без логов (HTTP/2 200)"),
            SmartDnsPreset("sky.rethinkdns.com", "RethinkDNS", "Открытый DoH с низкой задержкой (HTTP 200)"),
            SmartDnsPreset("dns.quad9.net", "Quad9 (Швейцария)", "Швейцарский некоммерческий DNS с защитой от угроз"),
            SmartDnsPreset("anycast.uncensoreddns.org", "UncensoredDNS", "Независимый датский DoH без цензуры и логов"),
            SmartDnsPreset("dns.switch.ch", "SWITCH (Швейцария)", "Швейцарский академический DoH без логов"),
            SmartDnsPreset("dnsforge.de", "DNSForge (Германия)", "Немецкий независимый DoH с блокировкой рекламы"),
            SmartDnsPreset("unfiltered.adguard-dns.com", "AdGuard Чистый", "Независимый DoH без фильтрации (проверен HTTP/2 200)"),
            SmartDnsPreset("dns.adguard-dns.com", "AdGuard AdBlock", "Блокировка рекламы и трекеров (через туннель)"),
            SmartDnsPreset("doh.dns.sb", "DNS.SB (Европа)", "Независимый европейский zero-log DoH (через туннель)"),
            SmartDnsPreset("tls://dns.sb:853", "DNS.SB DoT (TLS:853)", "Зашифрованный европейский DoT без логов"),
            SmartDnsPreset("dns.brahma.world", "Brahma World DoH", "Независимый публичный DoH (HTTP 200)"),
            SmartDnsPreset("dns.google", "Google DoH", "Стабильный глобальный резерв"),
            SmartDnsPreset("dns.nextdns.io", "NextDNS", "Облачный DoH с низкой задержкой"),
            SmartDnsPreset("1.1.1.1", "Cloudflare (резерв)", "Резервный anycast DNS"),
            SmartDnsPreset("tls://dns.quad9.net:853", "Quad9 DoT (TLS:853)", "Зашифрованный DNS-over-TLS через порт 853 (Швейцария)"),
            SmartDnsPreset(
                "quic://unfiltered.adguard-dns.com:853",
                "AdGuard DoQ (QUIC:853)",
                "Быстрый DNS-over-QUIC без фильтрации (через туннель)",
            ),
            SmartDnsPreset("doh.ffmuc.net", "FFMUC (Германия)", "Немецкий некоммерческий zero-log DoH (проверен HTTP/2 200)"),
            SmartDnsPreset("dns.digitale-gesellschaft.ch", "Digitale Ges. (CH)", "Швейцарский некоммерческий DoH без логов"),
            SmartDnsPreset("tls://dns.digitale-gesellschaft.ch:853", "Digitale Ges. DoT (853)", "Швейцарский zero-log DNS-over-TLS"),
            SmartDnsPreset("tls://dns.switch.ch:853", "SWITCH DoT (TLS:853)", "Швейцарский академический DNS-over-TLS"),
        )

    /** Curated anti-DPI subscription feeds (public HTTPS URLs only, zero hardcoded secrets). */
    val SUBSCRIPTION_SOURCES: List<SubscriptionSourcePreset> =
        listOf(
            SubscriptionSourcePreset(
                id = "subzio-trojan",
                name = "Subzio Trojan (без РФ)",
                region = "EU/GLOBAL",
                url = "https://raw.githubusercontent.com/Subzio/subzio/main/TROJAN.txt",
                description = "47 свежих Trojan TLS узлов без российских выходов",
                protocols = "TROJAN",
            ),
            SubscriptionSourcePreset(
                id = "flarefeed-trojan",
                name = "FlareFeed Trojan (40)",
                region = "GLOBAL",
                url = "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/trojan.txt",
                description = "Компактный свежий пул из 40 Trojan TLS узлов",
                protocols = "TROJAN",
            ),
            SubscriptionSourcePreset(
                id = "flarefeed-ru",
                name = "FlareFeed RU (топ компакт)",
                region = "RU-CHK",
                url = "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/ru1.txt",
                description = "Компактный проверенный из РФ пул VLESS Reality и Trojan",
                protocols = "REALITY / TROJAN",
            ),
            SubscriptionSourcePreset(
                id = "flarefeed-fastest",
                name = "FlareFeed Fastest Top-100",
                region = "MULTI",
                url = "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/fastest.txt",
                description = "Отсортированный по задержке топ-100 (Reality / Hy2 / Trojan)",
                protocols = "REALITY / HY2 / TROJAN",
            ),
            SubscriptionSourcePreset(
                id = "flarefeed-top500",
                name = "FlareFeed Top-500 (Reality)",
                region = "MULTI",
                url = "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/Top500.txt",
                description = "248 проверенных узлов (221 Reality, 4 Hy2, 7 Trojan)",
                protocols = "REALITY / HY2 / TROJAN",
            ),
            SubscriptionSourcePreset(
                id = "aviamasters-verified",
                name = "AviaMasters Verified (438)",
                region = "RU-2H",
                url = "https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/verified_configs.txt",
                description = "438 проверенных из РФ узлов (112 Reality, 14 Trojan, 2 Hy2)",
                protocols = "REALITY / TROJAN / HY2",
            ),
            SubscriptionSourcePreset(
                id = "zieng-lite",
                name = "Lite Reality (TCP+gRPC)",
                region = "MULTI",
                url = "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt",
                description = "Компактный пул Reality TCP/gRPC (проверен HTTP 200)",
                protocols = "REALITY / GRPC",
            ),
            SubscriptionSourcePreset(
                id = "zieng-vless",
                name = "Curated Reality (топ)",
                region = "EU/WL",
                url = "https://raw.githubusercontent.com/zieng2/wl/main/vless.txt",
                description = "Минимальный отборный пул Reality без наплыва",
                protocols = "REALITY",
            ),
            SubscriptionSourcePreset(
                id = "slxkware-white",
                name = "White Reality RU (компактный)",
                region = "RU-WL",
                url = "https://raw.githubusercontent.com/slxkware/Vless-list/main/White%20Vless.txt",
                description = "Компактный не перегруженный список VLESS Reality для белых списков",
                protocols = "REALITY",
            ),
            SubscriptionSourcePreset(
                id = "aviamasters-ru",
                name = "AviaMasters RU (2ч check)",
                region = "RU-2H",
                url = "https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/ru_configs.txt",
                description = "50 проверенных из РФ VLESS-конфигов (обновление каждые 2 часа)",
                protocols = "REALITY",
            ),
            SubscriptionSourcePreset(
                id = "igareck-white-cidr",
                name = "Белые списки RU (Поезда/Моб.)",
                region = "RU-TRAIN",
                url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt",
                description = "Проверенные узлы под белые списки мобильных сетей и поездов",
                protocols = "REALITY / WHITE-LIST",
            ),
            SubscriptionSourcePreset(
                id = "subzio-hy2",
                name = "Subzio Hysteria2 (без РФ)",
                region = "EU/GLOBAL",
                url = "https://raw.githubusercontent.com/Subzio/subzio/main/HYSTERIA2.txt",
                description = "50 свежих Hysteria2 узлов без российских выходов (72 ч)",
                protocols = "HY2",
            ),
            SubscriptionSourcePreset(
                id = "flarefeed-hy2",
                name = "FlareFeed Hysteria2",
                region = "GLOBAL",
                url = "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/hysteria2.txt",
                description = "Выделенный компактный пул из 50 Hysteria2 узлов",
                protocols = "HY2",
            ),
            SubscriptionSourcePreset(
                id = "whoahaow-bypass",
                name = "Bypass-All Reality (1651)",
                region = "EU/RU-BP",
                url = "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt",
                description = "Большой пул обхода (936 Reality, 16 Hy2, 5 Trojan)",
                protocols = "REALITY / HY2 / TROJAN",
            ),
            SubscriptionSourcePreset(
                id = "igareck-mobile",
                name = "Mobile White-List",
                region = "RU-MOB",
                url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
                description = "Мобильный обход белых списков (Reality + Hysteria2)",
                protocols = "REALITY / HY2",
            ),
            SubscriptionSourcePreset(
                id = "igareck-white-all",
                name = "White CIDR RU (расшир.)",
                region = "RU-TRAIN",
                url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-all.txt",
                description = "Расширенный пул под белые списки поездов и мобильных сетей",
                protocols = "REALITY / WHITE-LIST",
            ),
            SubscriptionSourcePreset(
                id = "igareck-black-mobile",
                name = "Mobile Anti-DPI Reality",
                region = "RU-MOB",
                url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt",
                description = "99 проверенных узлов Reality под мобильных операторов РФ",
                protocols = "REALITY",
            ),
            SubscriptionSourcePreset(
                id = "barry-far-sub1",
                name = "Multi-Protocol Reality+Hy2",
                region = "GLOBAL",
                url = "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
                description = "Сборник VLESS Reality (TCP/gRPC) и Hysteria2",
                protocols = "REALITY / HY2",
            ),
            SubscriptionSourcePreset(
                id = "barry-far-trojan",
                name = "Trojan TLS (без Cloudflare)",
                region = "GLOBAL",
                url = "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
                description = "Большой пул Trojan TLS напрямую без Workers",
                protocols = "TROJAN TLS",
            ),
            SubscriptionSourcePreset(
                id = "igareck-multi-all",
                name = "Мульти-протокол Anti-DPI",
                region = "EU/GLOBAL",
                url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS+All_RUS.txt",
                description = "Резервный микс Reality, Hysteria2 и Trojan без Cloudflare",
                protocols = "REALITY / HY2 / TROJAN",
            ),
            SubscriptionSourcePreset(
                id = "zieng-universal",
                name = "Universal Reality Pool",
                region = "MULTI",
                url = "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
                description = "Широкий пул VLESS Reality для автоматического отбора",
                protocols = "REALITY",
            ),
            SubscriptionSourcePreset(
                id = "kort0881-vless",
                name = "RU Daily Reality Pool",
                region = "RU/GLOBAL",
                url = "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/output/vless.txt",
                description = "Ежедневная проверка из РФ (опциональный большой пул)",
                protocols = "REALITY",
            ),
            SubscriptionSourcePreset(
                id = "igareck-black",
                name = "Anti-DPI Reality (RU)",
                region = "EU/GLOBAL",
                url = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt",
                description = "Большой пул VLESS Reality для сетей с DPI/ТСПУ",
                protocols = "REALITY",
            ),
            SubscriptionSourcePreset(
                id = "aneek0-goida",
                name = "Goida Mirror Reality (резерв)",
                region = "GLOBAL",
                url = "https://raw.githubusercontent.com/aneek0/goida-vpn-configs/main/githubmirror/26.txt",
                description = "Огромный резервный пул VLESS Reality (3688+ узлов)",
                protocols = "REALITY",
            ),
        )

    /** Official Cloudflare WARP UDP ports for extended endpoint scanning. */
    val WARP_EXTENDED_PORTS: List<Int> =
        listOf(
            2408,
            1701,
            500,
            4500,
            854,
            859,
            864,
            878,
            880,
            890,
            891,
            894,
            903,
            928,
            934,
            939,
            1074,
            1387,
            2371,
            2506,
            3581,
            4198,
            7156,
            8854,
        )

    fun findRelay(id: String): CleanRelayPreset? = WORKER_RELAYS.firstOrNull { it.id == id }

    fun findSubscription(id: String): SubscriptionSourcePreset? = SUBSCRIPTION_SOURCES.firstOrNull { it.id == id }
}
