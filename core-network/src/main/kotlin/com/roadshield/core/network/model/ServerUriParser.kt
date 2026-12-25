package com.roadshield.core.network.model

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

/**
 * Parses standard proxy share URIs into [CustomServerNode] instances:
 * `vless://` (Reality & WS+TLS), `hysteria2://` / `hy2://`, `trojan://`, `ss://` (SIP002 & legacy),
 * and `wireguard://` (including optional AmneziaWG jc/jmin/jmax query parameters).
 */
object ServerUriParser {
    fun parse(rawUri: String): Result<CustomServerNode> =
        runCatching {
            val trimmed = rawUri.trim()
            require(trimmed.isNotEmpty()) { "Empty server URI" }
            val scheme = trimmed.substringBefore("://", missingDelimiterValue = "").lowercase()
            when (scheme) {
                "vless" -> parseVless(trimmed)
                "hysteria2", "hy2" -> parseHysteria2(trimmed)
                "trojan" -> parseTrojan(trimmed)
                "ss" -> parseShadowsocks(trimmed)
                "wireguard", "wg" -> parseWireGuard(trimmed)
                else -> throw IllegalArgumentException("Unsupported URI scheme: ${scheme.ifBlank { "unknown" }}")
            }
        }

    /**
     * Parses newline-separated URIs or a base64-encoded subscription containing URI lines.
     */
    fun parseBulk(rawText: String): Pair<List<CustomServerNode>, List<String>> {
        val text = rawText.trim()
        if (text.isEmpty()) return emptyList<CustomServerNode>() to listOf("Empty input")
        val expanded =
            if (!text.contains("://") && text.length >= 16) {
                decodeBase64Flexible(text)
                    ?.takeIf { it.contains("://") }
                    ?: text
            } else {
                text
            }
        val nodes = mutableListOf<CustomServerNode>()
        val errors = mutableListOf<String>()
        expanded
            .lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .forEachIndexed { index, line ->
                parse(line)
                    .onSuccess { nodes += it }
                    .onFailure { err -> errors += "Line ${index + 1}: ${err.message ?: "invalid URI"}" }
            }
        return nodes to errors
    }

    private fun parseVless(raw: String): CustomServerNode {
        val uri = parseGenericUri(raw)
        val uuid = decode(uri.rawUserInfo.orEmpty()).trim()
        require(uuid.isNotEmpty()) { "VLESS UUID is missing" }
        val host = stripBrackets(requireHost(uri))
        val port = if (uri.port > 0) uri.port else 443
        val params = parseQuery(uri.rawQuery)
        val name = fragmentName(uri, "VLESS $host")
        val security = params["security"].orEmpty().lowercase()
        val transportType = params["type"].orEmpty().lowercase()
        val sni = params["sni"].orEmpty().ifBlank { params["host"].orEmpty() }.ifBlank { host }
        val fp = params["fp"].orEmpty().ifBlank { "chrome" }
        val id = stableId("vless", "$host:$port:$name:${params["pbk"].orEmpty()}:${params["path"].orEmpty()}")

        return if (security == "reality" || !params["pbk"].isNullOrBlank()) {
            val publicKey = params["pbk"].orEmpty().trim()
            require(publicKey.isNotEmpty()) { "VLESS Reality public key (pbk) is missing" }
            CustomServerNode(
                id = id,
                name = name,
                protocol = ServerProtocol.VLESS_REALITY,
                server = host,
                port = port,
                uuidOrPassword = uuid,
                sni = sni,
                flow = params["flow"].orEmpty(),
                publicKey = publicKey,
                shortId = params["sid"].orEmpty(),
                fingerprint = fp,
            )
        } else {
            require(transportType.isEmpty() || transportType == "ws" || transportType == "tcp") {
                "Unsupported VLESS transport: $transportType"
            }
            val wsHost = params["host"].orEmpty().ifBlank { sni }
            val wsPath = params["path"].orEmpty().ifBlank { "/" }
            CustomServerNode(
                id = id,
                name = name,
                protocol = ServerProtocol.VLESS_WS,
                server = host,
                port = port,
                uuidOrPassword = uuid,
                sni = sni,
                fingerprint = fp,
                wsPath = if (wsPath.startsWith("/")) wsPath else "/$wsPath",
                wsHost = wsHost,
            )
        }
    }

    private fun parseHysteria2(raw: String): CustomServerNode {
        val uri = parseGenericUri(raw)
        val password = decode(uri.rawUserInfo.orEmpty()).trim()
        require(password.isNotEmpty()) { "Hysteria2 password is missing" }
        val host = stripBrackets(requireHost(uri))
        val port = if (uri.port > 0) uri.port else 443
        val params = parseQuery(uri.rawQuery)
        val sni = params["sni"].orEmpty().ifBlank { host }
        val obfs = params["obfs"].orEmpty()
        val obfsPassword = params["obfs-password"].orEmpty()
        val name = fragmentName(uri, "Hysteria2 $host")
        val id = stableId("hy2", "$host:$port:$name")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.HYSTERIA2,
            server = host,
            port = port,
            uuidOrPassword = password,
            sni = sni,
            obfsType = obfs,
            obfsPassword = obfsPassword,
        )
    }

    private fun parseTrojan(raw: String): CustomServerNode {
        val uri = parseGenericUri(raw)
        val password = decode(uri.rawUserInfo.orEmpty()).trim()
        require(password.isNotEmpty()) { "Trojan password is missing" }
        val host = stripBrackets(requireHost(uri))
        val port = if (uri.port > 0) uri.port else 443
        val params = parseQuery(uri.rawQuery)
        val sni = params["sni"].orEmpty().ifBlank { params["peer"].orEmpty() }.ifBlank { host }
        val wsPath = if (params["type"].equals("ws", ignoreCase = true)) params["path"].orEmpty().ifBlank { "/" } else ""
        val wsHost = params["host"].orEmpty()
        val name = fragmentName(uri, "Trojan $host")
        val id = stableId("trojan", "$host:$port:$name:$wsPath")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.TROJAN,
            server = host,
            port = port,
            uuidOrPassword = password,
            sni = sni,
            fingerprint = params["fp"].orEmpty().ifBlank { "chrome" },
            wsPath = wsPath,
            wsHost = wsHost,
        )
    }

    private fun parseShadowsocks(raw: String): CustomServerNode {
        val body = raw.substringAfter("://")
        val fragment = body.substringAfter('#', missingDelimiterValue = "")
        val withoutFragment = body.substringBefore('#')
        val withoutQuery = withoutFragment.substringBefore('?')
        val (method, password, host, port) =
            if (withoutQuery.contains('@')) {
                val userPart = withoutQuery.substringBefore('@')
                val hostPart = withoutQuery.substringAfter('@')
                val decodedUser =
                    if (userPart.contains(':')) {
                        decode(userPart)
                    } else {
                        decodeBase64Flexible(decode(userPart))
                            ?: throw IllegalArgumentException("Invalid Shadowsocks userinfo encoding")
                    }
                val sep = decodedUser.indexOf(':')
                require(sep > 0) { "Shadowsocks method:password is invalid" }
                val (h, p) = splitHostPort(hostPart)
                SsParts(decodedUser.substring(0, sep), decodedUser.substring(sep + 1), h, p)
            } else {
                val decoded =
                    decodeBase64Flexible(withoutQuery)
                        ?: throw IllegalArgumentException("Invalid legacy Shadowsocks URI")
                val at = decoded.lastIndexOf('@')
                require(at > 0) { "Invalid legacy Shadowsocks URI" }
                val creds = decoded.substring(0, at)
                val hostPart = decoded.substring(at + 1)
                val sep = creds.indexOf(':')
                require(sep > 0) { "Shadowsocks method:password is invalid" }
                val (h, p) = splitHostPort(hostPart)
                SsParts(creds.substring(0, sep), creds.substring(sep + 1), h, p)
            }
        require(method.isNotBlank() && password.isNotBlank()) { "Shadowsocks credentials are missing" }
        require(host.isNotBlank() && port in 1..65535) { "Shadowsocks host/port is invalid" }
        val name = if (fragment.isNotBlank()) decode(fragment).trim() else "SS $host"
        val id = stableId("ss", "$host:$port:$method:$name")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.SHADOWSOCKS,
            server = host,
            port = port,
            uuidOrPassword = password,
            ssMethod = method,
        )
    }

    private fun parseWireGuard(raw: String): CustomServerNode {
        val uri = parseGenericUri(raw)
        val privateKey = decode(uri.rawUserInfo.orEmpty()).trim()
        require(privateKey.isNotEmpty()) { "WireGuard private key is missing" }
        val host = stripBrackets(requireHost(uri))
        val port = if (uri.port > 0) uri.port else 51820
        val params = parseQuery(uri.rawQuery)
        val peerPublicKey = params["publickey"].orEmpty().trim()
        require(peerPublicKey.isNotEmpty()) { "WireGuard peer publickey is missing" }
        val addresses =
            params["address"]
                .orEmpty()
                .split(',')
                .map { it.trim() }
                .filter { it.isNotEmpty() }
        val v4 = addresses.firstOrNull { !it.contains(':') }.orEmpty()
        val v6 = addresses.firstOrNull { it.contains(':') }.orEmpty()
        require(v4.isNotEmpty() || v6.isNotEmpty()) { "WireGuard address parameter is missing" }
        val reserved =
            params["reserved"]
                .orEmpty()
                .split(',')
                .mapNotNull { it.trim().toIntOrNull() }
                .filter { it in 0..255 }
                .take(3)
        val jc = params["jc"]?.toIntOrNull()
        val jmin = params["jmin"]?.toIntOrNull()
        val jmax = params["jmax"]?.toIntOrNull()
        val preset =
            if (jc != null && jmin != null && jmax != null) {
                AmneziaPreset(
                    jc = jc.coerceIn(3, 6),
                    jmin = jmin.coerceIn(40, 60),
                    jmax = jmax.coerceIn(80, 120),
                    s1 = params["s1"]?.toIntOrNull() ?: 0,
                    s2 = params["s2"]?.toIntOrNull() ?: 0,
                    h1 = params["h1"]?.toIntOrNull() ?: 1,
                    h2 = params["h2"]?.toIntOrNull() ?: 2,
                    h3 = params["h3"]?.toIntOrNull() ?: 3,
                    h4 = params["h4"]?.toIntOrNull() ?: 4,
                ).takeIf { it.validate().isEmpty() }
            } else {
                null
            }
        val name = fragmentName(uri, "WG $host")
        val id = stableId("wg", "$host:$port:$name")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.WIREGUARD,
            server = host,
            port = port,
            wgPrivateKey = privateKey,
            wgPeerPublicKey = peerPublicKey,
            wgAddressV4 = v4,
            wgAddressV6 = v6,
            wgReserved = if (reserved.size == 3) reserved else emptyList(),
            wgPreset = preset,
        )
    }

    private data class SsParts(
        val method: String,
        val password: String,
        val host: String,
        val port: Int,
    )

    private fun parseGenericUri(raw: String): URI =
        try {
            URI(raw)
        } catch (err: Exception) {
            throw IllegalArgumentException("Malformed URI: ${err.message}", err)
        }

    private fun requireHost(uri: URI): String {
        val host = uri.host
        require(!host.isNullOrBlank()) { "Server host is missing" }
        return host
    }

    private fun stripBrackets(host: String): String = host.removePrefix("[").removeSuffix("]")

    private fun fragmentName(
        uri: URI,
        fallback: String,
    ): String {
        val raw = uri.rawFragment?.takeIf { it.isNotBlank() } ?: return fallback
        return decode(raw).trim().ifBlank { fallback }
    }

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val map = linkedMapOf<String, String>()
        rawQuery.split('&').forEach { pair ->
            if (pair.isBlank()) return@forEach
            val sep = pair.indexOf('=')
            val key = if (sep >= 0) decode(pair.substring(0, sep)) else decode(pair)
            val value = if (sep >= 0) decode(pair.substring(sep + 1)) else ""
            if (key.isNotBlank()) map[key.lowercase()] = value
        }
        return map
    }

    private fun splitHostPort(hostPort: String): Pair<String, Int> {
        val trimmed = hostPort.trim()
        if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            require(close > 1) { "Invalid IPv6 host" }
            val host = trimmed.substring(1, close)
            val rest = trimmed.substring(close + 1)
            require(rest.startsWith(":")) { "Port is missing" }
            val port = rest.substring(1).toIntOrNull() ?: throw IllegalArgumentException("Invalid port")
            return host to port
        }
        val sep = trimmed.lastIndexOf(':')
        require(sep > 0) { "Port is missing" }
        val host = trimmed.substring(0, sep)
        val port = trimmed.substring(sep + 1).toIntOrNull() ?: throw IllegalArgumentException("Invalid port")
        return host to port
    }

    private fun decode(value: String): String =
        runCatching {
            URLDecoder.decode(value, StandardCharsets.UTF_8.name())
        }.getOrDefault(value)

    private fun decodeBase64Flexible(raw: String): String? {
        val normalized = raw.trim().replace("\n", "").replace("\r", "").replace('-', '+').replace('_', '/')
        if (normalized.isEmpty()) return null
        val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
        return runCatching {
            String(Base64.getDecoder().decode(padded), StandardCharsets.UTF_8)
        }.getOrNull()
    }

    private fun stableId(
        prefix: String,
        seed: String,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(seed.toByteArray(StandardCharsets.UTF_8))
        val shortHex = digest.take(4).joinToString("") { "%02x".format(it) }
        return "$prefix-$shortHex"
    }
}
