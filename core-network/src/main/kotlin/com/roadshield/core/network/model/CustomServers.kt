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
    TROJAN("Trojan", "TROJAN"),
    SHADOWSOCKS("Shadowsocks", "SS"),
    WIREGUARD("WireGuard / AWG", "WG"),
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
    val ssMethod: String = "",
    val wgPrivateKey: String = "",
    val wgPeerPublicKey: String = "",
    val wgAddressV4: String = "",
    val wgAddressV6: String = "",
    val wgReserved: List<Int> = emptyList(),
    val wgPreset: AmneziaPreset? = null,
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
        }
        return problems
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
            SmartDnsPreset("dns.google", "Google DoH", "Стабильный глобальный DoH"),
            SmartDnsPreset("1.1.1.1", "Cloudflare DoH", "Быстрый anycast DNS"),
            SmartDnsPreset("dns.quad9.net", "Quad9 DoH", "Фильтрация вредоносных доменов"),
            SmartDnsPreset("dns.adguard-dns.com", "AdGuard DoH", "Блокировка рекламы и трекеров"),
            SmartDnsPreset("freedns.controld.com", "ControlD DoH", "Чистый резервный резолвер"),
        )

    fun findRelay(id: String): CleanRelayPreset? = WORKER_RELAYS.firstOrNull { it.id == id }
}
