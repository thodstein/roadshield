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
                "tuic" -> parseTuic(trimmed)
                "trojan" -> parseTrojan(trimmed)
                "anytls" -> parseAnyTls(trimmed)
                "ss" -> parseShadowsocks(trimmed)
                "wireguard", "wg" -> parseWireGuard(trimmed)
                "socks5", "socks" -> parseSocks5(trimmed)
                "http-proxy", "https-proxy", "http", "https" -> parseHttpProxy(trimmed, scheme)
                "ssh" -> parseSsh(trimmed)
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
        val seenHostPorts = mutableSetOf<String>()
        expanded
            .lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .forEachIndexed { index, line ->
                parse(line)
                    .onSuccess { node ->
                        val key = "${node.server.lowercase()}:${node.port}"
                        if (!isPrivateOrLoopbackHost(node.server) && seenHostPorts.add(key)) {
                            nodes += node
                        }
                    }.onFailure { err -> errors += "Line ${index + 1}: ${err.message ?: "invalid URI"}" }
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
        val fp = sanitizeUtlsFingerprint(params["fp"].orEmpty().ifBlank { "chrome" })
        val region = inferRegion("$name $sni $host")
        val id = stableId("vless", "$host:$port:$name:${params["pbk"].orEmpty()}:${params["path"].orEmpty()}")

        return if (security == "reality" || !params["pbk"].isNullOrBlank()) {
            val isGrpc = transportType == "grpc"
            require(transportType.isEmpty() || transportType == "tcp" || transportType == "raw" || isGrpc) {
                "Unsupported VLESS Reality transport: $transportType"
            }
            val publicKey = normalizeRealityPublicKey(params["pbk"].orEmpty())
            require(publicKey.isNotEmpty()) { "VLESS Reality public key (pbk) is missing" }
            val grpcService =
                if (isGrpc) {
                    params["servicename"].orEmpty().ifBlank { params["service_name"].orEmpty() }.ifBlank { "grpc" }
                } else {
                    ""
                }
            val flow = if (isGrpc) "" else params["flow"].orEmpty().takeIf { it == "xtls-rprx-vision" }.orEmpty()
            CustomServerNode(
                id = id,
                name = name,
                protocol = ServerProtocol.VLESS_REALITY,
                server = host,
                port = port,
                region = region,
                uuidOrPassword = uuid,
                sni = sni,
                flow = flow,
                publicKey = publicKey,
                shortId = params["sid"].orEmpty(),
                fingerprint = fp,
                grpcServiceName = grpcService,
            )
        } else {
            val isHttpUpgrade = transportType == "httpupgrade"
            require(transportType.isEmpty() || transportType == "ws" || transportType == "tcp" || isHttpUpgrade) {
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
                region = region,
                uuidOrPassword = uuid,
                sni = sni,
                fingerprint = fp,
                wsPath = sanitizeWsPath(wsPath),
                wsHost = wsHost,
                httpUpgrade = isHttpUpgrade,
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
            region = inferRegion("$name $sni $host"),
            uuidOrPassword = password,
            sni = sni,
            obfsType = obfs,
            obfsPassword = obfsPassword,
        )
    }

    private fun parseTuic(raw: String): CustomServerNode {
        val uri = parseGenericUri(raw)
        val creds = decode(uri.rawUserInfo.orEmpty()).trim()
        val sep = creds.indexOf(':')
        require(sep > 0 && sep < creds.length - 1) { "TUIC credentials must be uuid:password" }
        val host = stripBrackets(requireHost(uri))
        val port = if (uri.port > 0) uri.port else 443
        val params = parseQuery(uri.rawQuery)
        val sni = params["sni"].orEmpty().ifBlank { host }
        val cc =
            params["congestion_control"]
                .orEmpty()
                .ifBlank { params["congestion-control"].orEmpty() }
                .lowercase()
                .takeIf { it in setOf("bbr", "cubic", "new_reno") }
                ?: "bbr"
        val name = fragmentName(uri, "TUIC $host")
        val id = stableId("tuic", "$host:$port:$name")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.TUIC,
            server = host,
            port = port,
            region = inferRegion("$name $sni $host"),
            uuidOrPassword = creds,
            sni = sni,
            congestionControl = cc,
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
        val wsPath =
            if (params["type"].equals("ws", ignoreCase = true)) {
                sanitizeWsPath(params["path"].orEmpty().ifBlank { "/" })
            } else {
                ""
            }
        val wsHost = params["host"].orEmpty()
        val name = fragmentName(uri, "Trojan $host")
        val id = stableId("trojan", "$host:$port:$name:$wsPath")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.TROJAN,
            server = host,
            port = port,
            region = inferRegion("$name $sni $host"),
            uuidOrPassword = password,
            sni = sni,
            fingerprint = sanitizeUtlsFingerprint(params["fp"].orEmpty().ifBlank { "chrome" }),
            wsPath = wsPath,
            wsHost = wsHost,
        )
    }

    private fun parseAnyTls(raw: String): CustomServerNode {
        val uri = parseGenericUri(raw)
        val password = decode(uri.rawUserInfo.orEmpty()).trim()
        require(password.isNotEmpty()) { "AnyTLS password is missing" }
        val host = stripBrackets(requireHost(uri))
        val port = if (uri.port > 0) uri.port else 443
        val params = parseQuery(uri.rawQuery)
        val sni = params["sni"].orEmpty().ifBlank { params["peer"].orEmpty() }.ifBlank { host }
        val name = fragmentName(uri, "AnyTLS $host")
        val id = stableId("anytls", "$host:$port:$name")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.ANYTLS,
            server = host,
            port = port,
            region = inferRegion("$name $sni $host"),
            uuidOrPassword = password,
            sni = sni,
            fingerprint = sanitizeUtlsFingerprint(params["fp"].orEmpty().ifBlank { "chrome" }),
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

    private fun parseSocks5(raw: String): CustomServerNode {
        val uri = parseGenericUri(raw)
        val host = stripBrackets(requireHost(uri))
        val port = if (uri.port > 0) uri.port else 1080
        val rawUser = uri.rawUserInfo.orEmpty()
        val creds =
            if (rawUser.isBlank()) {
                ""
            } else {
                val decoded = decode(rawUser).trim()
                if (decoded.contains(':')) {
                    decoded
                } else {
                    decodeBase64Flexible(decoded)?.takeIf { it.contains(':') } ?: decoded
                }
            }
        val name = fragmentName(uri, "SOCKS5 $host")
        val id = stableId("socks", "$host:$port:$name")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.SOCKS5,
            server = host,
            port = port,
            region = inferRegion("$name $host"),
            uuidOrPassword = creds,
        )
    }

    private fun parseHttpProxy(
        raw: String,
        scheme: String,
    ): CustomServerNode {
        val uri = parseGenericUri(raw)
        val isExplicitProxy = scheme == "http-proxy" || scheme == "https-proxy"
        val isTls = scheme == "https" || scheme == "https-proxy"
        val rawUser = uri.rawUserInfo.orEmpty()
        if (!isExplicitProxy && rawUser.isBlank()) {
            throw IllegalArgumentException("Plain web URL rejected; use http-proxy://, https-proxy:// or include user:pass@")
        }
        val host = stripBrackets(requireHost(uri))
        val port =
            if (uri.port > 0) {
                uri.port
            } else if (isTls) {
                443
            } else {
                8080
            }
        val creds = if (rawUser.isBlank()) "" else decode(rawUser).trim()
        val name = fragmentName(uri, "${if (isTls) "HTTPS" else "HTTP"} $host")
        val id = stableId("http", "$host:$port:$name")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.HTTP_PROXY,
            server = host,
            port = port,
            region = inferRegion("$name $host"),
            uuidOrPassword = creds,
            sni = if (isTls) host else "",
        )
    }

    private fun parseSsh(raw: String): CustomServerNode {
        val uri = parseGenericUri(raw)
        val creds = decode(uri.rawUserInfo.orEmpty()).trim()
        val sep = creds.indexOf(':')
        require(sep > 0 && sep < creds.length - 1) { "SSH credentials must be user:password" }
        val host = stripBrackets(requireHost(uri))
        val port = if (uri.port > 0) uri.port else 22
        val name = fragmentName(uri, "SSH $host")
        val id = stableId("ssh", "$host:$port:$name")
        return CustomServerNode(
            id = id,
            name = name,
            protocol = ServerProtocol.SSH,
            server = host,
            port = port,
            region = inferRegion("$name $host"),
            uuidOrPassword = creds,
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
        rawQuery.replace("&amp;", "&").split('&').forEach { pair ->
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
        val normalized =
            raw
                .trim()
                .replace("\n", "")
                .replace("\r", "")
                .replace('-', '+')
                .replace('_', '/')
        if (normalized.isEmpty()) return null
        val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
        return runCatching {
            String(Base64.getDecoder().decode(padded), StandardCharsets.UTF_8)
        }.getOrNull()
    }

    fun isPrivateOrLoopbackHost(rawHost: String): Boolean {
        val h =
            rawHost
                .trim()
                .lowercase()
                .removePrefix("[")
                .removeSuffix("]")
        if (h.isEmpty() || h == "localhost" || h.endsWith(".local")) return true
        if (h == "::1" || h == "::") return true
        val parts = h.split('.')
        if (parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }) {
            val a = parts[0].toInt()
            val b = parts[1].toInt()
            if (a == 0 || a == 10 || a == 127) return true
            if (a == 169 && b == 254) return true
            if (a == 172 && b in 16..31) return true
            if (a == 192 && b == 168) return true
            if (a == 100 && b in 64..127) return true
        }
        return false
    }

    private val REGION_HINTS: List<Pair<Regex, String>> =
        listOf(
            Regex("\\b(nl|netherlands|amsterdam)\\b", RegexOption.IGNORE_CASE) to "NL",
            Regex("\\b(de|germany|frankfurt|berlin)\\b", RegexOption.IGNORE_CASE) to "DE",
            Regex("\\b(fi|finland|helsinki)\\b", RegexOption.IGNORE_CASE) to "FI",
            Regex("\\b(se|sweden|stockholm)\\b", RegexOption.IGNORE_CASE) to "SE",
            Regex("\\b(us|usa|america|dallas|new york)\\b", RegexOption.IGNORE_CASE) to "US",
            Regex("\\b(uk|gb|london|britain)\\b", RegexOption.IGNORE_CASE) to "UK",
            Regex("\\b(fr|france|paris)\\b", RegexOption.IGNORE_CASE) to "FR",
            Regex("\\b(lt|lithuania|vilnius)\\b", RegexOption.IGNORE_CASE) to "LT",
            Regex("\\b(pl|poland|warsaw)\\b", RegexOption.IGNORE_CASE) to "PL",
            Regex("\\b(kz|kazakhstan|almaty)\\b", RegexOption.IGNORE_CASE) to "KZ",
            Regex("\\b(sg|singapore)\\b", RegexOption.IGNORE_CASE) to "SG",
            Regex("\\b(ch|switzerland|zurich)\\b", RegexOption.IGNORE_CASE) to "CH",
            Regex("\\b(jp|japan|tokyo)\\b", RegexOption.IGNORE_CASE) to "JP",
            Regex("\\b(ee|estonia|tallinn)\\b", RegexOption.IGNORE_CASE) to "EE",
            Regex("\\b(lv|latvia|riga)\\b", RegexOption.IGNORE_CASE) to "LV",
        )

    private fun inferRegion(text: String): String = REGION_HINTS.firstOrNull { (re, _) -> re.containsMatchIn(text) }?.second ?: ""

    private fun stableId(
        prefix: String,
        seed: String,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(seed.toByteArray(StandardCharsets.UTF_8))
        val shortHex = digest.take(4).joinToString("") { "%02x".format(it) }
        return "$prefix-$shortHex"
    }

    /** Formats a [CustomServerNode] back into a standard share URI compatible with QR import. */
    fun toShareUri(node: CustomServerNode): String {
        val enc = { s: String -> java.net.URLEncoder.encode(s, StandardCharsets.UTF_8.name()) }
        val frag = enc(node.name)
        val host = if (node.server.contains(':') && !node.server.startsWith('[')) "[${node.server}]" else node.server
        return when (node.protocol) {
            ServerProtocol.VLESS_REALITY -> {
                val params =
                    buildList {
                        add("security=reality")
                        add("sni=${enc(node.sni)}")
                        add("pbk=${enc(node.publicKey)}")
                        add("fp=${enc(sanitizeUtlsFingerprint(node.fingerprint))}")
                        if (node.shortId.isNotBlank()) add("sid=${enc(node.shortId)}")
                        if (node.grpcServiceName.isNotBlank()) {
                            add("type=grpc")
                            add("serviceName=${enc(node.grpcServiceName)}")
                        } else {
                            add("type=tcp")
                            if (node.flow.isNotBlank()) add("flow=${enc(node.flow)}")
                        }
                    }.joinToString("&")
                "vless://${enc(node.uuidOrPassword)}@$host:${node.port}?$params#$frag"
            }
            ServerProtocol.VLESS_WS -> {
                val sni = node.sni.ifBlank { node.wsHost.ifBlank { node.server } }
                val type = if (node.httpUpgrade) "httpupgrade" else "ws"
                val params =
                    listOf(
                        "security=tls",
                        "sni=${enc(sni)}",
                        "type=$type",
                        "host=${enc(node.wsHost.ifBlank { sni })}",
                        "path=${enc(node.wsPath.ifBlank { "/" })}",
                        "fp=${enc(sanitizeUtlsFingerprint(node.fingerprint))}",
                    ).joinToString("&")
                "vless://${enc(node.uuidOrPassword)}@$host:${node.port}?$params#$frag"
            }
            ServerProtocol.HYSTERIA2 -> {
                val params =
                    buildList {
                        add("sni=${enc(node.sni.ifBlank { node.server })}")
                        if (node.obfsType.isNotBlank() && node.obfsPassword.isNotBlank()) {
                            add("obfs=${enc(node.obfsType)}")
                            add("obfs-password=${enc(node.obfsPassword)}")
                        }
                    }.joinToString("&")
                "hy2://${enc(node.uuidOrPassword)}@$host:${node.port}?$params#$frag"
            }
            ServerProtocol.TUIC -> {
                val params =
                    listOf(
                        "sni=${enc(node.sni.ifBlank { node.server })}",
                        "congestion_control=${enc(node.congestionControl.ifBlank { "bbr" })}",
                    ).joinToString("&")
                "tuic://${node.uuidOrPassword}@$host:${node.port}?$params#$frag"
            }
            ServerProtocol.TROJAN -> {
                val params =
                    buildList {
                        add("sni=${enc(node.sni.ifBlank { node.server })}")
                        if (node.wsPath.isNotBlank() && node.wsPath != "/") {
                            add("type=ws")
                            add("path=${enc(node.wsPath)}")
                        }
                    }.joinToString("&")
                "trojan://${enc(node.uuidOrPassword)}@$host:${node.port}?$params#$frag"
            }
            ServerProtocol.ANYTLS -> {
                val params =
                    listOf(
                        "sni=${enc(node.sni.ifBlank { node.server })}",
                        "fp=${enc(sanitizeUtlsFingerprint(node.fingerprint))}",
                    ).joinToString("&")
                "anytls://${enc(node.uuidOrPassword)}@$host:${node.port}?$params#$frag"
            }
            ServerProtocol.SHADOWSOCKS -> {
                val creds =
                    Base64.getEncoder().encodeToString("${node.ssMethod}:${node.uuidOrPassword}".toByteArray(StandardCharsets.UTF_8))
                "ss://$creds@$host:${node.port}#$frag"
            }
            ServerProtocol.SOCKS5 -> {
                val auth = if (node.uuidOrPassword.isNotBlank()) "${node.uuidOrPassword}@" else ""
                "socks5://$auth$host:${node.port}#$frag"
            }
            ServerProtocol.HTTP_PROXY -> {
                val scheme = if (node.sni.isNotBlank()) "https-proxy" else "http-proxy"
                val auth = if (node.uuidOrPassword.isNotBlank()) "${node.uuidOrPassword}@" else ""
                "$scheme://$auth$host:${node.port}#$frag"
            }
            ServerProtocol.SSH -> "ssh://${node.uuidOrPassword}@$host:${node.port}#$frag"
            ServerProtocol.WIREGUARD -> "${node.server}:${node.port}"
        }
    }

    /** sing-box rejects WS paths with malformed percent escapes/whitespace; fall back to "/". */
    private fun sanitizeWsPath(raw: String): String {
        if (raw.isBlank()) return "/"
        val path = if (raw.startsWith("/")) raw else "/$raw"
        return if (isValidWsPath(path)) path else "/"
    }
}
