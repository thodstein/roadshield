package com.roadshield.core.network.singbox

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Migrates the RoadShield sing-box configuration from the legacy schema emitted by
 * [SingboxConfigGenerator] (and kept in the v1.2.1 reference fixture) to the current schema
 * accepted by sing-box 1.14+ / 1.15 (libbox.aar and the Desktop sidecar).
 *
 * The transformation is pure (the input JSON object is never mutated) and idempotent: running it
 * on an already migrated configuration returns an equivalent configuration without duplicating
 * endpoints or rewriting rules.
 */
@OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
object SingboxConfigMigrator {
    private val prettyJson =
        Json {
            prettyPrint = true
            prettyPrintIndent = "  "
        }

    private val wireGuardPeerFields =
        setOf(
            "server",
            "server_port",
            "peer_public_key",
            "pre_shared_key",
            "reserved",
            "allowed_ips",
            "peers",
        )

    private const val DIRECT_OUTBOUND_TAG = "direct-out"
    private const val LEGACY_URLTEST_URL = "https://www.gstatic.com/generate_204"
    private const val RUNTIME_URLTEST_URL = "https://detectportal.firefox.com/canonical.html"
    private const val YANDEX_DNS_IP = "77.88.8.8"

    private val defaultAllowedIps =
        JsonArray(
            listOf(
                JsonPrimitive("0.0.0.0/0"),
                JsonPrimitive("::/0"),
            ),
        )

    /**
     * Migrates a parsed sing-box configuration object to the current schema.
     */
    fun migrateToCurrentSchema(config: JsonObject): JsonObject = migrate(config)

    /**
     * Parses [configJson], migrates it to the current schema and returns pretty-printed JSON.
     */
    fun migrateToCurrentSchema(configJson: String): String {
        val root =
            Json.parseToJsonElement(configJson) as? JsonObject
                ?: throw IllegalArgumentException("sing-box configuration must be a JSON object")
        return prettyJson.encodeToString(JsonObject.serializer(), migrate(root))
    }

    private fun migrate(config: JsonObject): JsonObject {
        val dnsMigration = (config["dns"] as? JsonObject)?.let { migrateDns(it) }
        val migratedDns = dnsMigration?.dns

        val outboundsElement = config["outbounds"]
        val migratedEndpoints = mutableListOf<JsonElement>()
        val migratedOutbounds: JsonArray? =
            if (outboundsElement is JsonArray) {
                val kept = ArrayList<JsonElement>(outboundsElement.size)
                for (element in outboundsElement) {
                    val outbound = element as? JsonObject
                    if (outbound != null && outbound.stringOrNull("type") == "wireguard") {
                        migratedEndpoints += migrateWireguardOutbound(outbound)
                    } else if (outbound != null && outbound.stringOrNull("type") == "urltest") {
                        kept += migrateUrltestOutbound(outbound)
                    } else {
                        kept += element
                    }
                }
                JsonArray(kept)
            } else {
                null
            }

        val existingEndpoints = (config["endpoints"] as? JsonArray)?.toMutableList()
        val existingEndpointTags =
            existingEndpoints
                ?.mapNotNull { (it as? JsonObject)?.stringOrNull("tag") }
                ?.toSet()
                .orEmpty()
        val endpointsToAdd =
            migratedEndpoints.filter { endpoint ->
                val tag = (endpoint as? JsonObject)?.stringOrNull("tag")
                tag == null || tag !in existingEndpointTags
            }
        val mergedEndpoints: JsonArray? =
            when {
                existingEndpoints != null -> JsonArray(existingEndpoints + endpointsToAdd)
                endpointsToAdd.isNotEmpty() -> JsonArray(endpointsToAdd)
                else -> null
            }

        val defaultResolverTag = dnsMigration?.defaultResolverTag
        val routeElement = config["route"]
        val routeObject = routeElement as? JsonObject
        val migratedRoute: JsonElement? =
            when {
                routeObject != null && defaultResolverTag != null && !routeObject.hasDefaultDomainResolver() -> {
                    val route = LinkedHashMap<String, JsonElement>(routeObject)
                    route["default_domain_resolver"] = JsonPrimitive(defaultResolverTag)
                    JsonObject(route)
                }
                routeObject == null && defaultResolverTag != null -> {
                    JsonObject(linkedMapOf("default_domain_resolver" to JsonPrimitive(defaultResolverTag)))
                }
                else -> routeElement
            }

        val migratedInbounds: JsonElement? =
            (config["inbounds"] as? JsonArray)?.let { migrateInbounds(it) } ?: config["inbounds"]

        val result = LinkedHashMap<String, JsonElement>()
        var endpointsEmitted = false
        var routeEmitted = false
        for ((key, value) in config) {
            when (key) {
                "dns" -> {
                    result[key] = migratedDns ?: value
                }
                "inbounds" -> {
                    result[key] = migratedInbounds ?: value
                }
                "outbounds" -> {
                    result[key] = migratedOutbounds ?: value
                    if (!config.containsKey("endpoints") && mergedEndpoints != null && !endpointsEmitted) {
                        result["endpoints"] = mergedEndpoints
                        endpointsEmitted = true
                    }
                }
                "endpoints" -> {
                    result[key] = mergedEndpoints ?: value
                    endpointsEmitted = true
                }
                "route" -> {
                    result[key] = migratedRoute ?: value
                    routeEmitted = true
                }
                else -> result[key] = value
            }
        }
        if (!endpointsEmitted && mergedEndpoints != null) {
            result["endpoints"] = mergedEndpoints
        }
        if (!routeEmitted && migratedRoute != null) {
            result["route"] = migratedRoute
        }
        return JsonObject(result)
    }

    private data class DnsMigration(
        val dns: JsonObject,
        val defaultResolverTag: String?,
    )

    private sealed interface ConvertedAddress {
        data class Server(
            val type: String,
            val server: String?,
            val port: Int?,
            val path: String?,
        ) : ConvertedAddress

        data class Rcode(
            val rcode: String,
        ) : ConvertedAddress
    }

    private fun migrateDns(dns: JsonObject): DnsMigration {
        val rcodeServers = LinkedHashMap<String, String>()
        val migratedServers: JsonArray? =
            (dns["servers"] as? JsonArray)?.let { servers ->
                val converted = ArrayList<JsonElement>(servers.size)
                for (element in servers) {
                    val server = element as? JsonObject
                    if (server == null) {
                        converted += element
                        continue
                    }
                    if (server.containsKey("type")) {
                        converted += fixYandexDohServer(stripDirectDetour(server))
                        continue
                    }
                    val address =
                        server.stringOrNull("address") ?: run {
                            converted += server
                            continue
                        }
                    when (val parsed = convertLegacyAddress(address)) {
                        is ConvertedAddress.Rcode -> {
                            server.stringOrNull("tag")?.let { tag -> rcodeServers[tag] = parsed.rcode }
                        }
                        is ConvertedAddress.Server -> {
                            converted += fixYandexDohServer(buildMigratedDnsServer(server, parsed))
                        }
                    }
                }
                JsonArray(converted)
            }

        var defaultResolverTag: String? = null
        val migratedRules: JsonArray? =
            (dns["rules"] as? JsonArray)?.let { rules ->
                val converted = ArrayList<JsonElement>(rules.size)
                for (element in rules) {
                    val rule = element as? JsonObject
                    if (rule == null) {
                        converted += element
                        continue
                    }
                    val server = rule.stringOrNull("server")
                    val outbound = rule.stringOrNull("outbound")
                    if (outbound != null && outbound.equals("any", ignoreCase = true)) {
                        if (defaultResolverTag == null && !server.isNullOrBlank() && server !in rcodeServers) {
                            defaultResolverTag = server
                        }
                        continue
                    }
                    if (server != null) {
                        val rcode = rcodeServers[server]
                        if (rcode != null) {
                            converted += convertRcodeRule(rule, rcode)
                        } else {
                            converted += ensureRouteAction(rule)
                        }
                    } else {
                        converted += rule
                    }
                }
                JsonArray(converted)
            }

        val result = LinkedHashMap<String, JsonElement>()
        for ((key, value) in dns) {
            when (key) {
                "servers" -> result[key] = migratedServers ?: value
                "rules" -> result[key] = migratedRules ?: value
                "independent_cache" -> Unit
                else -> result[key] = value
            }
        }
        return DnsMigration(JsonObject(result), defaultResolverTag)
    }

    private fun buildMigratedDnsServer(
        server: JsonObject,
        converted: ConvertedAddress.Server,
    ): JsonObject {
        val result = LinkedHashMap<String, JsonElement>()
        result["type"] = JsonPrimitive(converted.type)
        server["tag"]?.let { result["tag"] = it }
        converted.server?.let { result["server"] = JsonPrimitive(it) }
        converted.port?.let { result["server_port"] = JsonPrimitive(it) }
        converted.path?.let { result["path"] = JsonPrimitive(it) }

        val hasDomainResolver = server.containsKey("domain_resolver")
        val hasDomainStrategy = server.containsKey("domain_strategy")
        for ((key, value) in server) {
            when (key) {
                "type", "tag", "address", "server", "server_port", "path" -> Unit
                "address_resolver" -> {
                    if (!hasDomainResolver && !result.containsKey("domain_resolver") && value !is JsonNull) {
                        result["domain_resolver"] = value
                    }
                }
                "address_strategy" -> {
                    if (!hasDomainStrategy && !result.containsKey("domain_strategy") && value !is JsonNull) {
                        result["domain_strategy"] = value
                    }
                }
                // Query strategy is no longer a per-server field; dns.strategy / DNS rule strategy applies.
                "strategy" -> Unit
                "domain_resolver" -> {
                    if (!result.containsKey("domain_resolver") && value !is JsonNull) {
                        result["domain_resolver"] = value
                    }
                }
                "detour" -> {
                    val detour = (value as? JsonPrimitive)?.takeIf { it.isString }?.content
                    // sing-box 1.15 rejects detour to an empty direct outbound ("direct-out is empty");
                    // omitting detour keeps the default direct behavior. See stripDirectDetour.
                    if (detour != DIRECT_OUTBOUND_TAG && value !is JsonNull) {
                        result["detour"] = value
                    }
                }
                "domain_strategy" -> {
                    if (!result.containsKey("domain_strategy") && value !is JsonNull) {
                        result["domain_strategy"] = value
                    }
                }
                else -> result[key] = value
            }
        }
        return JsonObject(result)
    }

    private fun stripDirectDetour(server: JsonObject): JsonObject {
        val detour = (server["detour"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (detour != DIRECT_OUTBOUND_TAG) return server
        return JsonObject(server.filterKeys { it != "detour" })
    }

    /**
     * Yandex 77.88.8.8 does not serve DoH over raw IP (closes TLS with empty reply); use UDP 53
     * so `dns-direct` resolves domestic/bypassed domains reliably inside sing-box 1.15.
     */
    private fun fixYandexDohServer(server: JsonObject): JsonObject {
        val type = server.stringOrNull("type")
        val host = server.stringOrNull("server")
        if (type == "https" && host == YANDEX_DNS_IP) {
            val result = LinkedHashMap<String, JsonElement>()
            result["type"] = JsonPrimitive("udp")
            server["tag"]?.let { result["tag"] = it }
            result["server"] = JsonPrimitive(YANDEX_DNS_IP)
            return JsonObject(result)
        }
        return server
    }

    private fun migrateInbounds(inbounds: JsonArray): JsonArray =
        JsonArray(
            inbounds.map { element ->
                val inbound = element as? JsonObject ?: return@map element
                if (inbound.stringOrNull("type") != "tun") return@map element
                val stack = inbound.stringOrNull("stack")?.lowercase()
                // Bundled libbox.aar is built with `-tags with_gvisor`; the pure gVisor stack is
                // the supported data plane on Android VpnService (it does not depend on kernel
                // routing of a local TCP listener, so the app can stay excluded from its own VPN).
                if (stack != "gvisor") {
                    val updated = LinkedHashMap<String, JsonElement>(inbound)
                    updated["stack"] = JsonPrimitive("gvisor")
                    JsonObject(updated)
                } else {
                    element
                }
            },
        )

    private fun migrateUrltestOutbound(outbound: JsonObject): JsonObject {
        if (outbound.stringOrNull("url") != LEGACY_URLTEST_URL) return outbound
        val updated = LinkedHashMap<String, JsonElement>(outbound)
        updated["url"] = JsonPrimitive(RUNTIME_URLTEST_URL)
        return JsonObject(updated)
    }

    private fun ensureRouteAction(rule: JsonObject): JsonObject {
        if (rule.containsKey("action")) return rule
        val result = LinkedHashMap<String, JsonElement>()
        var actionInserted = false
        for ((key, value) in rule) {
            if (key == "server" && !actionInserted) {
                result["action"] = JsonPrimitive("route")
                actionInserted = true
            }
            result[key] = value
        }
        if (!actionInserted) result["action"] = JsonPrimitive("route")
        return JsonObject(result)
    }

    private fun convertRcodeRule(
        rule: JsonObject,
        rcode: String,
    ): JsonObject {
        val result = LinkedHashMap<String, JsonElement>()
        for ((key, value) in rule) {
            when (key) {
                // `disable_cache` is only valid for route rules in the new DNS rule schema.
                "server", "disable_cache", "action", "outbound" -> Unit
                else -> result[key] = value
            }
        }
        result["action"] = JsonPrimitive("predefined")
        result["rcode"] = JsonPrimitive(rcode)
        return JsonObject(result)
    }

    private fun migrateWireguardOutbound(outbound: JsonObject): JsonObject {
        val peer = LinkedHashMap<String, JsonElement>()
        outbound.nonNull("server")?.let { peer["address"] = it }
        outbound.nonNull("server_port")?.let { peer["port"] = it }
        outbound.nonNull("peer_public_key")?.let { peer["public_key"] = it }
        outbound.nonNull("pre_shared_key")?.let { peer["pre_shared_key"] = it }
        peer["allowed_ips"] = defaultAllowedIps
        outbound.nonNull("reserved")?.let { peer["reserved"] = it }

        val result = LinkedHashMap<String, JsonElement>()
        result["type"] = JsonPrimitive("wireguard")
        outbound.nonNull("tag")?.let { result["tag"] = it }
        for ((key, value) in outbound) {
            when (key) {
                "type", "tag" -> Unit
                in wireGuardPeerFields -> Unit
                "local_address" -> {
                    if (value !is JsonNull) result["address"] = value
                }
                else -> result[key] = value
            }
        }
        result["peers"] = JsonArray(listOf(JsonObject(peer)))
        return JsonObject(result)
    }

    private fun convertLegacyAddress(raw: String): ConvertedAddress {
        val address = raw.trim()
        val schemeIndex = address.indexOf("://")
        if (schemeIndex <= 0) {
            if (address.equals("local", ignoreCase = true)) {
                return ConvertedAddress.Server(type = "local", server = null, port = null, path = null)
            }
            val (host, port) = parseHostPort(address)
            return ConvertedAddress.Server(type = "udp", server = host, port = port, path = null)
        }

        val scheme = address.substring(0, schemeIndex).lowercase()
        val rest = address.substring(schemeIndex + 3)
        return when (scheme) {
            "rcode" -> ConvertedAddress.Rcode(mapRcode(rest.trim().trim('/')))
            "https", "h3" -> {
                val (authority, path) = splitAuthorityAndPath(rest)
                val (host, port) = parseHostPort(authority)
                ConvertedAddress.Server(type = scheme, server = host, port = port, path = path)
            }
            "tls", "quic", "tcp", "udp" -> {
                val (authority, _) = splitAuthorityAndPath(rest)
                val (host, port) = parseHostPort(authority)
                ConvertedAddress.Server(type = scheme, server = host, port = port, path = null)
            }
            "local" -> ConvertedAddress.Server(type = "local", server = null, port = null, path = null)
            else -> {
                // Unknown legacy scheme: preserve raw target as a UDP server target rather than
                // dropping the server, and let sing-box validation surface the invalid host.
                ConvertedAddress.Server(type = "udp", server = address, port = null, path = null)
            }
        }
    }

    private fun splitAuthorityAndPath(value: String): Pair<String, String?> {
        val slash = value.indexOf('/')
        val query = value.indexOf('?')
        val authorityEnd =
            listOf(slash, query)
                .filter { it >= 0 }
                .minOrNull()
                ?: value.length
        val authority = value.substring(0, authorityEnd)
        val path =
            when {
                slash >= 0 -> value.substring(slash)
                query >= 0 -> "/" + value.substring(query)
                else -> null
            }
        return authority to path
    }

    private fun parseHostPort(authority: String): Pair<String, Int?> {
        val value = authority.trim().substringAfterLast('@')
        if (value.startsWith("[")) {
            val close = value.indexOf(']')
            if (close > 0) {
                val host = value.substring(1, close)
                val rest = value.substring(close + 1)
                val port =
                    if (rest.startsWith(":")) {
                        rest.substring(1).toIntOrNull()?.takeIf { it in 1..65535 }
                    } else {
                        null
                    }
                return host to port
            }
        }
        val firstColon = value.indexOf(':')
        val lastColon = value.lastIndexOf(':')
        if (firstColon > 0 && firstColon == lastColon) {
            val port = value.substring(firstColon + 1).toIntOrNull()?.takeIf { it in 1..65535 }
            if (port != null) return value.substring(0, firstColon) to port
        }
        return value to null
    }

    private fun mapRcode(value: String): String {
        val normalized = value.trim().lowercase()
        return when (normalized) {
            "", "success", "noerror", "no_error" -> "NOERROR"
            "formerr", "format_error" -> "FORMERR"
            "servfail", "server_failure" -> "SERVFAIL"
            "nxdomain", "name_error", "nameerror" -> "NXDOMAIN"
            "notimp", "not_implemented", "notimplemented" -> "NOTIMP"
            "refused" -> "REFUSED"
            else -> normalized.uppercase()
        }
    }

    private fun JsonObject.stringOrNull(key: String): String? {
        val value = this[key] ?: return null
        if (value !is JsonPrimitive || !value.isString) return null
        return value.content
    }

    private fun JsonObject.nonNull(key: String): JsonElement? = this[key]?.takeUnless { it is JsonNull }

    private fun JsonObject.hasDefaultDomainResolver(): Boolean {
        val value = this["default_domain_resolver"] ?: return false
        if (value is JsonNull) return false
        if (value is JsonPrimitive && value.isString && value.content.isBlank()) return false
        return true
    }
}

fun migrateToCurrentSchema(config: JsonObject): JsonObject = SingboxConfigMigrator.migrateToCurrentSchema(config)

fun migrateToCurrentSchema(configJson: String): String = SingboxConfigMigrator.migrateToCurrentSchema(configJson)
