package com.roadshield.core.network.singbox

import com.roadshield.core.network.mesh.MeshPlan
import com.roadshield.core.network.mesh.MeshPlanner
import com.roadshield.core.network.mesh.MeshSettings
import com.roadshield.core.network.model.CLASH_API_CONTROLLER
import com.roadshield.core.network.model.CleanServerCatalog
import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.DnsRoutingMode
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.ServerProtocol
import com.roadshield.core.network.model.ServiceDomains
import com.roadshield.core.network.model.SmartDnsConfig
import com.roadshield.core.network.model.TlsFragmentPreset
import com.roadshield.core.network.model.TransportProfileSettings
import com.roadshield.core.network.model.WARP_MASQUE_TAG
import com.roadshield.core.network.model.WarpMasqueConfig
import com.roadshield.core.network.model.WorkerConfig
import com.roadshield.core.network.model.sanitizeUtlsFingerprint
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * Deterministic RoadShield v1.2.1 sing-box configuration generator.
 *
 * For the default profile (Smart mode, Data Saver on, YouTube on, all AI guard groups on,
 * hotspot share on, default channels) the produced JSON is semantically identical to
 * docs/reference/roadshield-v1.2.1-reference.json after placeholder substitution.
 */
@OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
class SingboxConfigGenerator(
    private val prettyJson: Json =
        Json {
            prettyPrint = true
            prettyPrintIndent = "  "
        },
) {
    fun generate(profile: RoadShieldProfile): String {
        val problems = profile.validate()
        require(problems.isEmpty()) { "Invalid RoadShield profile: ${problems.joinToString("; ")}" }
        return prettyJson.encodeToString(JsonObject.serializer(), buildConfig(profile))
    }

    /**
     * Generates a runtime sing-box 1.15 configuration supporting partial profiles (at least one
     * working channel), curated regional ProxyIP relays over the user's Worker, and custom
     * VLESS Reality / VLESS WS / Hysteria2 / Trojan / Shadowsocks / WireGuard servers.
     *
     * Preserves all RoadShield invariants:
     * - `youtube-out` NEVER uses Cloudflare Worker outbounds;
     * - `claude-out` always includes `ai-leak-guard-block` and never `direct-out`;
     * - `dns-direct` uses UDP `77.88.8.8` (no broken DoH on IP).
     */
    fun generateRuntime(
        profile: RoadShieldProfile,
        isMobileNetwork: Boolean = false,
    ): String {
        val problems = profile.validateForRuntime()
        require(problems.isEmpty()) { "Invalid RoadShield runtime profile: ${problems.joinToString("; ")}" }
        val cleanedDns =
            profile.smartDns.dohHost
                .trim()
                .lowercase()
        val effectiveProfile =
            if (cleanedDns.isBlank() || cleanedDns.contains("dns.mullvad.net")) {
                profile.copy(smartDns = SmartDnsConfig(dohHost = "dns.comss.one"))
            } else {
                profile
            }
        val tp = effectiveProfile.effectiveTransportProfile(isMobileNetwork)
        if (effectiveProfile.routingMode == RoutingMode.DNS_ONLY) {
            return prettyJson.encodeToString(JsonObject.serializer(), buildDnsOnlyConfig(effectiveProfile, tp))
        }
        val legacyJson = buildRuntimeConfig(effectiveProfile, tp)
        return SingboxConfigMigrator.migrateToCurrentSchema(
            prettyJson.encodeToString(JsonObject.serializer(), legacyJson),
        )
    }

    /**
     * Builds an ephemeral non-TUN sing-box configuration used to validate candidate nodes with
     * real protocol handshakes through the local Clash API (`/proxies/<tag>/delay`).
     *
     * The config exposes only loopback listeners (mixed inbound + Clash API), so it can run
     * headless in libbox without `VpnService` and without touching the system network.
     * Unsafe nodes and WireGuard endpoints (which require a top-level endpoint object) are skipped.
     */
    fun buildProbeConfig(
        nodes: List<CustomServerNode>,
        clashPort: Int,
        mixedPort: Int,
        apiSecret: String,
    ): String {
        require(clashPort in 1..65535 && mixedPort in 1..65535 && clashPort != mixedPort) {
            "Probe ports must be valid and distinct"
        }
        require(apiSecret.isNotBlank()) { "Probe API secret must not be blank" }
        val unique = LinkedHashMap<String, CustomServerNode>()
        for (node in nodes) {
            if (node.protocol == ServerProtocol.WIREGUARD) continue
            if (!node.isSingboxSafe()) continue
            unique.putIfAbsent(node.outboundTag, node)
        }
        require(unique.isNotEmpty()) { "No probe-safe nodes" }
        val root =
            buildJsonObject {
                putJsonObject("log") { put("level", "error") }
                putJsonObject("experimental") {
                    putJsonObject("clash_api") {
                        put("external_controller", "127.0.0.1:$clashPort")
                        put("secret", apiSecret)
                    }
                    // libbox always enables cache-file because PlatformLogWriter is set; a dedicated
                    // file avoids the BoltDB lock timeout when probing while the VPN box is active.
                    putJsonObject("cache_file") {
                        put("enabled", true)
                        put("path", "probe-cache.db")
                    }
                }
                putJsonObject("dns") {
                    putJsonArray("servers") {
                        add(
                            buildJsonObject {
                                put("type", "udp")
                                put("tag", "dns-boot")
                                put("server", "77.88.8.8")
                            },
                        )
                    }
                    put("final", "dns-boot")
                    put("strategy", "prefer_ipv4")
                }
                putJsonArray("inbounds") {
                    add(
                        buildJsonObject {
                            put("type", "mixed")
                            put("tag", "mixed-probe-in")
                            put("listen", "127.0.0.1")
                            put("listen_port", mixedPort)
                            put("set_system_proxy", false)
                        },
                    )
                }
                putJsonArray("outbounds") {
                    unique.values.forEach { add(buildCustomOutbound(it)) }
                    add(
                        buildJsonObject {
                            put("type", "direct")
                            put("tag", "direct-out")
                        },
                    )
                }
                putJsonObject("route") {
                    put("default_domain_resolver", "dns-boot")
                    put("final", "direct-out")
                }
            }
        return prettyJson.encodeToString(JsonObject.serializer(), root)
    }

    /**
     * Builds a lightweight sing-box 1.15 configuration that hijacks DNS only (`172.19.0.2/32`)
     * over the user's selected DoH/DoT/DoQ resolver while leaving all traffic direct.
     */
    private fun buildDnsOnlyConfig(
        profile: RoadShieldProfile,
        tp: TransportProfileSettings = TransportProfileSettings.defaultWifi(),
    ): JsonObject {
        val rawDns = profile.smartDns.dohUrl
        val dnsUrl =
            if (rawDns.isBlank() || rawDns.contains("dns.mullvad.net", ignoreCase = true)) {
                "https://dns.comss.one/dns-query"
            } else {
                rawDns
            }
        val primaryDns =
            buildJsonObject {
                put("tag", "dns-proxy")
                when {
                    dnsUrl.startsWith("tls://", ignoreCase = true) -> {
                        val rest = dnsUrl.removePrefix("tls://").substringBefore('/')
                        val host = rest.substringBefore(':')
                        val port = rest.substringAfter(':', "853").toIntOrNull() ?: 853
                        put("type", "tls")
                        put("server", host)
                        put("server_port", port)
                    }
                    dnsUrl.startsWith("quic://", ignoreCase = true) -> {
                        val rest = dnsUrl.removePrefix("quic://").substringBefore('/')
                        val host = rest.substringBefore(':')
                        val port = rest.substringAfter(':', "853").toIntOrNull() ?: 853
                        put("type", "quic")
                        put("server", host)
                        put("server_port", port)
                    }
                    else -> {
                        val rest = dnsUrl.removePrefix("https://").removePrefix("http://")
                        val slash = rest.indexOf('/')
                        val authority = if (slash >= 0) rest.substring(0, slash) else rest
                        val path = if (slash >= 0) rest.substring(slash) else "/dns-query"
                        val host = authority.substringBefore(':')
                        val port = authority.substringAfter(':', "").toIntOrNull()
                        put("type", "https")
                        put("server", host)
                        if (port != null && port in 1..65535) put("server_port", port)
                        put("path", path.ifBlank { "/dns-query" })
                    }
                }
                put("domain_resolver", "dns-bootstrap")
            }
        val fallbackHost =
            if (dnsUrl.contains("malw.link", ignoreCase = true)) {
                "tls://dns.comss.one:853"
            } else {
                "tls://dns.malw.link:853"
            }
        val fallbackDns =
            buildJsonObject {
                put("tag", "dns-proxy-fallback")
                put("type", "tls")
                put("server", fallbackHost.removePrefix("tls://").substringBefore(':'))
                put("server_port", 853)
                put("domain_resolver", "dns-bootstrap")
            }
        return buildJsonObject {
            putJsonObject("log") {
                put("level", "info")
                put("timestamp", true)
            }
            putJsonObject("experimental") {
                putJsonObject("clash_api") {
                    put("external_controller", CLASH_API_CONTROLLER)
                    put("secret", profile.clashApiSecret)
                }
            }
            putJsonObject("dns") {
                putJsonArray("servers") {
                    add(primaryDns)
                    add(fallbackDns)
                    add(
                        buildJsonObject {
                            put("type", "udp")
                            put("tag", "dns-direct")
                            put("server", "77.88.8.8")
                        },
                    )
                    add(
                        buildJsonObject {
                            put("type", "udp")
                            put("tag", "dns-bootstrap")
                            put("server", "77.88.8.8")
                        },
                    )
                }
                putJsonArray("rules") {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") {
                                (ServiceDomains.DIRECT_TLDS + ServiceDomains.DIRECT_RU_SERVICES).forEach { add(it) }
                            }
                            put("action", "route")
                            put("server", "dns-direct")
                        },
                    )
                }
                put("final", "dns-proxy")
                put("strategy", if (tp.ipv4OnlyMode) "ipv4_only" else "prefer_ipv4")
            }
            putJsonArray("inbounds") {
                add(
                    buildJsonObject {
                        put("type", "tun")
                        put("tag", "tun-in")
                        put("interface_name", "RoadShield-TUN")
                        putJsonArray("address") { add("172.19.0.1/30") }
                        putJsonArray("route_address") { add("172.19.0.2/32") }
                        put("mtu", tp.tunMtu)
                        put("auto_route", true)
                        put("strict_route", false)
                        put("stack", "gvisor")
                    },
                )
            }
            putJsonArray("outbounds") {
                add(
                    buildJsonObject {
                        put("type", "direct")
                        put("tag", "direct-out")
                    },
                )
            }
            putJsonObject("route") {
                put("auto_detect_interface", true)
                put("default_domain_resolver", "dns-bootstrap")
                put("final", "direct-out")
                putJsonArray("rules") {
                    add(
                        buildJsonObject {
                            put("action", "sniff")
                            put("timeout", "100ms")
                        },
                    )
                    add(
                        buildJsonObject {
                            put("protocol", "dns")
                            put("action", "hijack-dns")
                        },
                    )
                }
            }
        }
    }

    private fun buildRuntimeConfig(
        profile: RoadShieldProfile,
        tp: TransportProfileSettings,
    ): JsonObject {
        val meshPlan =
            if (profile.mesh.enabled && profile.routingMode != RoutingMode.DNS_ONLY) {
                MeshPlanner.plan(
                    nodes = profile.activeCustomServers(),
                    settings = profile.mesh,
                    availableGeoCountries = MeshPlanner.BUNDLED_GEO_COUNTRIES.toSet(),
                    nowMs = System.currentTimeMillis(),
                )
            } else {
                null
            }
        return buildJsonObject {
            putJsonObject("log") {
                put("level", "info")
                put("timestamp", true)
            }
            putJsonObject("experimental") {
                putJsonObject("cache_file") {
                    put("enabled", true)
                    put("path", "cache.db")
                    put("store_fakeip", tp.fakeIpEnabled)
                }
                putJsonObject("clash_api") {
                    put("external_controller", CLASH_API_CONTROLLER)
                    put("secret", profile.clashApiSecret)
                }
            }
            put("dns", buildRuntimeDns(profile, tp))
            put("inbounds", buildRuntimeInbounds(profile, tp))
            put("outbounds", buildRuntimeOutbounds(profile, tp, meshPlan))
            put("route", buildRuntimeRoute(profile, tp, meshPlan))
        }
    }

    private fun buildRuntimeDns(
        profile: RoadShieldProfile,
        tp: TransportProfileSettings,
    ): JsonObject =
        buildJsonObject {
            val dnsStrategy = if (tp.ipv4OnlyMode) "ipv4_only" else "prefer_ipv4"
            val proxyDnsUrl =
                if (profile.smartDns.dohHost.isBlank()) {
                    "https://freedns.controld.com/dns-query"
                } else {
                    profile.smartDns.dohUrl
                }
            putJsonArray("servers") {
                add(
                    buildJsonObject {
                        put("tag", "dns-proxy")
                        put("address", proxyDnsUrl)
                        put("address_resolver", "dns-bootstrap")
                        put("strategy", dnsStrategy)
                        if (tp.dnsRoutingMode == DnsRoutingMode.TUNNELED) {
                            put("detour", "primary-auto-out")
                        }
                    },
                )
                add(
                    buildJsonObject {
                        put("tag", "dns-direct")
                        put("address", "https://77.88.8.8/dns-query")
                        put("address_resolver", "dns-bootstrap")
                        put("strategy", "prefer_ipv4")
                        put("detour", "direct-out")
                    },
                )
                add(
                    buildJsonObject {
                        put("tag", "dns-smart-ai")
                        put("address", proxyDnsUrl)
                        put("address_resolver", "dns-bootstrap")
                        put("strategy", "prefer_ipv4")
                        put("detour", "direct-out")
                    },
                )
                val fbHost = profile.fallbackDnsHost.trim()
                if (fbHost.isNotEmpty() && !fbHost.equals(profile.smartDns.dohHost.trim(), ignoreCase = true)) {
                    val fbUrl = SmartDnsConfig(fbHost).dohUrl
                    if (fbUrl != proxyDnsUrl) {
                        add(
                            buildJsonObject {
                                put("tag", "dns-proxy-fallback")
                                put("address", fbUrl)
                                put("address_resolver", "dns-bootstrap")
                                put("strategy", "prefer_ipv4")
                                put("detour", "primary-auto-out")
                            },
                        )
                    }
                }
                add(
                    buildJsonObject {
                        put("tag", "dns-bootstrap")
                        put("address", "77.88.8.8")
                        put("detour", "direct-out")
                    },
                )
                add(
                    buildJsonObject {
                        put("tag", "dns-block")
                        put("address", "rcode://success")
                    },
                )
                if (tp.fakeIpEnabled) {
                    add(
                        buildJsonObject {
                            put("type", "fakeip")
                            put("tag", "dns-fakeip")
                            put("inet4_range", "198.18.0.0/15")
                        },
                    )
                }
            }
            putJsonArray("rules") {
                add(
                    buildJsonObject {
                        put("outbound", "any")
                        put("server", "dns-bootstrap")
                    },
                )
                if (profile.dataSaverEnabled) {
                    add(
                        buildJsonObject {
                            putJsonArray("rule_set") { add("rs-ads-block") }
                            put("server", "dns-block")
                            put("disable_cache", true)
                        },
                    )
                }
                add(
                    buildJsonObject {
                        putJsonArray("domain_suffix") {
                            (ServiceDomains.DIRECT_TLDS + ServiceDomains.DIRECT_RU_SERVICES).forEach { add(it) }
                        }
                        put("server", "dns-direct")
                    },
                )
                if (tp.fakeIpEnabled) {
                    add(
                        buildJsonObject {
                            putJsonArray("query_type") {
                                add("A")
                                add("AAAA")
                            }
                            put("server", "dns-fakeip")
                        },
                    )
                }
                add(
                    buildJsonObject {
                        putJsonArray("domain_suffix") {
                            buildList {
                                addAll(ServiceDomains.DNS_PROXY_DOMAINS)
                                addAll(ServiceDomains.ANTIGRAVITY_API_DOMAINS)
                                if (profile.bypassGoogleAuth) addAll(ServiceDomains.GOOGLE_AUTH_MEDIA_DOMAINS)
                                addAll(ServiceDomains.HUGGINGFACE_DOMAINS)
                                addAll(ServiceDomains.AUDIT_DOMAINS)
                                if (profile.bypassAiExtended) addAll(ServiceDomains.AI_EXTENDED_DOMAINS)
                                if (profile.bypassDevCloud) addAll(ServiceDomains.DEV_CLOUD_DOMAINS)
                                if (profile.bypassProductivity) addAll(ServiceDomains.PRODUCTIVITY_DOMAINS)
                                if (profile.bypassSocialComm) addAll(ServiceDomains.SOCIAL_COMM_DOMAINS)
                                if (profile.bypassMediaTravel) addAll(ServiceDomains.MEDIA_TRAVEL_DOMAINS)
                            }.distinct().forEach { add(it) }
                        }
                        put("server", "dns-proxy")
                    },
                )
            }
            put("final", "dns-direct")
            put("strategy", dnsStrategy)
            put("independent_cache", true)
        }

    private fun buildRuntimeRoute(
        profile: RoadShieldProfile,
        tp: TransportProfileSettings,
        meshPlan: MeshPlan? = null,
    ): JsonObject =
        buildJsonObject {
            put("auto_detect_interface", true)
            val meshActive = meshPlan != null && meshPlan.globalGroupTags.isNotEmpty()
            put(
                "final",
                when {
                    // Full tunnel with MeshVPN SmartRoute: destination-country geo exits pick the route.
                    profile.routingMode == RoutingMode.FULL_TUNNEL && meshActive -> MeshSettings.MESH_AUTO_TAG
                    // Both VPN modes carry unmatched traffic through the verified proxy pool so the
                    // public IP always changes; Smart mode only adds direct bypasses below for
                    // Russian/Belarusian domains and geoip RU.
                    else -> OutboundChannel.PRIMARY_AUTO.outboundTag
                },
            )
            putJsonArray("rules") {
                add(
                    buildJsonObject {
                        put("action", "sniff")
                        put("timeout", "100ms")
                    },
                )
                add(
                    buildJsonObject {
                        put("protocol", "dns")
                        put("action", "hijack-dns")
                    },
                )
                add(
                    buildJsonObject {
                        put("ip_is_private", true)
                        put("outbound", "direct-out")
                    },
                )
                if (tp.blockQuic) {
                    add(
                        buildJsonObject {
                            put("protocol", "quic")
                            put("port", 443)
                            put("network", "udp")
                            put("action", "reject")
                        },
                    )
                }
                if (profile.dataSaverEnabled) {
                    add(
                        buildJsonObject {
                            putJsonArray("rule_set") { add("rs-ads-block") }
                            put("action", "reject")
                        },
                    )
                }
                // Smart mode keeps Russian/Belarusian domains and local services direct; full
                // tunnel routes them through the VPN as well so the exit IP changes everywhere.
                if (profile.routingMode == RoutingMode.SMART) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") {
                                (ServiceDomains.DIRECT_TLDS + ServiceDomains.DIRECT_RU_SERVICES).forEach { add(it) }
                            }
                            put("outbound", "direct-out")
                        },
                    )
                }
                add(
                    logicalRule(
                        outbound = "claude-out",
                        parts =
                            listOf(
                                domainPart(ServiceDomains.CLAUDE),
                                ruleSetPart(listOf("rs-anthropic")),
                            ),
                    ),
                )
                add(
                    logicalRule(
                        outbound = "telegram-out",
                        parts =
                            listOf(
                                domainPart(ServiceDomains.TELEGRAM),
                                cidrPart(ServiceDomains.TELEGRAM_CIDRS),
                                ruleSetPart(listOf("rs-telegram")),
                            ),
                    ),
                )
                add(
                    logicalRule(
                        outbound = "ai-general-out",
                        parts =
                            listOf(
                                domainPart(ServiceDomains.OPENAI),
                                ruleSetPart(listOf("rs-openai")),
                            ),
                    ),
                )
                add(
                    logicalRule(
                        outbound = "ai-general-out",
                        parts =
                            listOf(
                                domainPart(
                                    ServiceDomains.GOOGLE_AI +
                                        ServiceDomains.ANTIGRAVITY_API_DOMAINS +
                                        if (profile.bypassGoogleAuth) ServiceDomains.GOOGLE_AUTH_MEDIA_DOMAINS else emptyList(),
                                ),
                                ruleSetPart(listOf("rs-google-ai")),
                            ),
                    ),
                )
                add(
                    buildJsonObject {
                        putJsonArray("domain_suffix") { ServiceDomains.HUGGINGFACE_DOMAINS.forEach { add(it) } }
                        put("outbound", "huggingface-out")
                    },
                )
                add(
                    buildJsonObject {
                        putJsonArray("domain_suffix") { ServiceDomains.AUDIT_DOMAINS.forEach { add(it) } }
                        put("outbound", "primary-auto-out")
                    },
                )
                add(
                    logicalRule(
                        outbound = "youtube-out",
                        parts =
                            listOf(
                                domainPart(ServiceDomains.YOUTUBE),
                                ruleSetPart(listOf("rs-youtube")),
                            ),
                    ),
                )
                val hasNonWorkerAutoForRoute =
                    run {
                        val customCount = profile.activeCustomServers().size
                        val nonWorkerCount =
                            if (profile.cloudflareFreeMode && customCount > 0) {
                                customCount
                            } else {
                                customCount + if (profile.hasValidWarp()) 1 else 0
                            }
                        nonWorkerCount >= 2
                    }
                val nonWorkerPreferredTag = if (hasNonWorkerAutoForRoute) "non-worker-auto-out" else "primary-auto-out"
                if (profile.bypassAiExtended) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") { ServiceDomains.AI_EXTENDED_DOMAINS.forEach { add(it) } }
                            put("outbound", "ai-general-out")
                        },
                    )
                }
                if (profile.bypassDevCloud) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") { ServiceDomains.DEV_CLOUD_DOMAINS.forEach { add(it) } }
                            put("outbound", "dev-cloud-out")
                        },
                    )
                }
                if (profile.bypassProductivity) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") { ServiceDomains.PRODUCTIVITY_DOMAINS.forEach { add(it) } }
                            put("outbound", "primary-auto-out")
                        },
                    )
                }
                if (profile.bypassSocialComm) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") { ServiceDomains.SOCIAL_COMM_DOMAINS.forEach { add(it) } }
                            put("outbound", nonWorkerPreferredTag)
                        },
                    )
                }
                if (profile.bypassMediaTravel) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") { ServiceDomains.MEDIA_TRAVEL_DOMAINS.forEach { add(it) } }
                            put("outbound", "media-travel-out")
                        },
                    )
                }

                val customProxy = profile.customDomains.filter { it.route == DomainRoute.PROXY }.map { it.domain }
                if (customProxy.isNotEmpty()) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") { customProxy.forEach { add(it) } }
                            put("outbound", "primary-auto-out")
                        },
                    )
                }
                val customDirect = profile.customDomains.filter { it.route == DomainRoute.DIRECT }.map { it.domain }
                if (customDirect.isNotEmpty()) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") { customDirect.forEach { add(it) } }
                            put("outbound", "direct-out")
                        },
                    )
                }
                val ruDirectEnabled =
                    profile.geoipRuDirect && profile.routingMode == RoutingMode.SMART
                if (ruDirectEnabled) {
                    add(
                        buildJsonObject {
                            putJsonArray("rule_set") { add("rs-geoip-ru") }
                            put("outbound", "direct-out")
                        },
                    )
                }
                // Base Google services (Search, accounts, Play, static/API assets) always use
                // the verified primary pool: public mesh geo exits are often blocked by Google
                // and direct access is throttled in restricted regions. Specific rules above
                // (Google AI, Auth, YouTube, HF, custom domains) still win over this rule.
                add(
                    buildJsonObject {
                        putJsonArray("domain_suffix") { ServiceDomains.GOOGLE_BASE.forEach { add(it) } }
                        put("outbound", OutboundChannel.PRIMARY_AUTO.outboundTag)
                    },
                )
                // MeshVPN SmartRoute: destination-country geoip -> that country's path group.
                if (meshActive) {
                    meshPlan!!.countryGroups.forEach { group ->
                        add(
                            buildJsonObject {
                                putJsonArray("rule_set") { add(group.ruleSetTag) }
                                put("outbound", group.groupTag)
                            },
                        )
                    }
                }
            }
            putJsonArray("rule_set") {
                add(localRuleSet("rs-telegram"))
                add(localRuleSet("rs-anthropic"))
                add(localRuleSet("rs-openai"))
                add(localRuleSet("rs-google-ai"))
                add(localRuleSet("rs-youtube"))
                if (profile.dataSaverEnabled) {
                    add(localRuleSet("rs-ads-block"))
                }
                val ruRuleSetEnabled =
                    profile.geoipRuDirect && profile.routingMode == RoutingMode.SMART
                if (ruRuleSetEnabled) {
                    add(localRuleSet("rs-geoip-ru"))
                }
                if (meshActive) {
                    meshPlan!!.geoRuleSetTags.forEach { tag ->
                        add(localRuleSet(tag))
                    }
                }
            }
        }

    private fun buildRuntimeOutbounds(
        profile: RoadShieldProfile,
        tp: TransportProfileSettings,
        meshPlan: MeshPlan? = null,
    ): JsonArray =
        buildJsonArray {
            val warpTag = OutboundChannel.WARP.outboundTag
            val workerTag = OutboundChannel.WORKER.outboundTag
            val primaryTag = OutboundChannel.PRIMARY_AUTO.outboundTag
            val directTag = OutboundChannel.DIRECT.outboundTag
            val blockTag = OutboundChannel.AI_GUARD_BLOCK.outboundTag

            val hasWarp = profile.hasValidWarp()
            val hasWorker = profile.hasValidWorker()
            val customServers =
                profile.activeCustomServers().sortedWith(
                    compareByDescending<CustomServerNode> { it.pinned }
                        .thenByDescending {
                            listOf(it.verifiedHf, it.verifiedClaude, it.verifiedTelegram, it.verifiedYoutube).count { v -> v }
                        }.thenByDescending { it.qualityScore }
                        .thenBy { if (it.lastLatencyMs > 0) it.lastLatencyMs else Long.MAX_VALUE },
                )
            val relayPresets =
                if (hasWorker) {
                    profile.extraWorkerRelays.distinct().mapNotNull { CleanServerCatalog.findRelay(it) }
                } else {
                    emptyList()
                }
            val workerTags =
                buildList {
                    if (hasWorker) add(workerTag)
                    relayPresets.forEach { add(it.outboundTag) }
                }
            val customNonWgTags = customServers.map { it.outboundTag }
            val cfFreeActive = profile.cloudflareFreeMode && customNonWgTags.isNotEmpty()
            val masqueTag = WARP_MASQUE_TAG
            val hasMasque = profile.warpMasque.isActive
            val allProxyTags =
                buildList {
                    addAll(customNonWgTags)
                    if (hasMasque) add(masqueTag)
                    if (hasWarp) add(warpTag)
                    addAll(workerTags)
                }
            val urltestBaseTags = if (cfFreeActive) customNonWgTags else allProxyTags
            val nonWorkerTags =
                buildList {
                    addAll(customNonWgTags)
                    if (!cfFreeActive && hasMasque) add(masqueTag)
                    if (!cfFreeActive && hasWarp) add(warpTag)
                }

            val urltestInterval =
                if (profile.transitMode) "45s" else "${tp.urltestIntervalSec}s"
            val urltestTolerance =
                if (profile.transitMode) 100 else tp.urltestToleranceMs
            val effectiveTlsPreset =
                when {
                    tp.tlsFragmentPreset == TlsFragmentPreset.STRONG -> TlsFragmentPreset.STRONG
                    profile.tlsFragmentEnabled -> TlsFragmentPreset.BALANCED
                    else -> tp.tlsFragmentPreset
                }

            val preferredTag =
                profile.preferredServerTag
                    .takeIf { it.isNotBlank() && it != "auto" && it in allProxyTags }
            val autoDefaultTag = preferredTag ?: primaryTag

            val urltestCandidates =
                if (preferredTag != null && preferredTag in urltestBaseTags) {
                    listOf(preferredTag) + urltestBaseTags.filterNot { it == preferredTag }
                } else {
                    urltestBaseTags
                }

            add(
                buildJsonObject {
                    put("type", "urltest")
                    put("tag", primaryTag)
                    putJsonArray("outbounds") { urltestCandidates.forEach { add(it) } }
                    put("url", "https://detectportal.firefox.com/canonical.html")
                    put("interval", urltestInterval)
                    put("tolerance", urltestTolerance)
                    put("idle_timeout", "30m")
                    put("interrupt_exist_connections", false)
                },
            )

            val telegramChoices = (listOf(primaryTag) + allProxyTags).distinct()
            val tgBound = profile.serviceNodeBindings["telegram"]?.takeIf { it in telegramChoices }
            val telegramDefault =
                when {
                    tgBound != null -> tgBound
                    preferredTag != null && preferredTag in telegramChoices -> preferredTag
                    profile.telegramChannel.outboundTag in telegramChoices && profile.telegramChannel != OutboundChannel.WARP ->
                        profile.telegramChannel.outboundTag
                    else -> autoDefaultTag
                }
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "telegram-out")
                    putJsonArray("outbounds") { telegramChoices.forEach { add(it) } }
                    put("default", telegramDefault)
                    put("interrupt_exist_connections", true)
                },
            )

            val claudeChoices = (listOf(primaryTag) + allProxyTags + blockTag).distinct()
            val claudeBound =
                profile.serviceNodeBindings["claude"]?.takeIf {
                    it in allProxyTags && it != directTag && it != blockTag
                }
            val claudeDefault =
                when {
                    claudeBound != null -> claudeBound
                    preferredTag != null && preferredTag in allProxyTags -> preferredTag
                    cfFreeActive -> primaryTag
                    profile.claudeChannel != OutboundChannel.WORKER && profile.claudeChannel.outboundTag in allProxyTags ->
                        profile.claudeChannel.outboundTag
                    customServers.isNotEmpty() || allProxyTags.size >= 2 -> primaryTag
                    hasWorker -> workerTag
                    relayPresets.isNotEmpty() -> relayPresets.first().outboundTag
                    else -> allProxyTags.first()
                }
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "claude-out")
                    putJsonArray("outbounds") { claudeChoices.forEach { add(it) } }
                    put("default", claudeDefault)
                    put("interrupt_exist_connections", true)
                },
            )

            val aiChoices =
                buildList {
                    add(primaryTag)
                    addAll(allProxyTags)
                    if (profile.aiGuardOpenAi || profile.aiGuardGemini) add(blockTag)
                }.distinct()
            val aiBound =
                profile.serviceNodeBindings["ai_general"]?.takeIf {
                    it in aiChoices && it != blockTag
                }
            val aiDefault =
                when {
                    aiBound != null -> aiBound
                    preferredTag != null && preferredTag in aiChoices -> preferredTag
                    profile.aiGeneralChannel.outboundTag in aiChoices -> profile.aiGeneralChannel.outboundTag
                    else -> primaryTag
                }
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "ai-general-out")
                    putJsonArray("outbounds") { aiChoices.forEach { add(it) } }
                    put("default", aiDefault)
                    put("interrupt_exist_connections", true)
                },
            )

            val nonWorkerAutoTag = "non-worker-auto-out"
            val hasNonWorkerAuto = nonWorkerTags.size >= 2
            if (hasNonWorkerAuto) {
                add(
                    buildJsonObject {
                        put("type", "urltest")
                        put("tag", nonWorkerAutoTag)
                        putJsonArray("outbounds") { nonWorkerTags.forEach { add(it) } }
                        put("url", "https://detectportal.firefox.com/canonical.html")
                        put("interval", urltestInterval)
                        put("tolerance", urltestTolerance)
                        put("idle_timeout", "30m")
                        put("interrupt_exist_connections", false)
                    },
                )
            }

            // Hugging Face route selector: prefer non-Worker fast nodes (Reality/Hy2/TUIC/WARP) to avoid
            // saturating Worker daily request limits on large model/dataset transfers.
            val hfChoices =
                buildList {
                    if (hasNonWorkerAuto) add(nonWorkerAutoTag)
                    add(primaryTag)
                    addAll(nonWorkerTags)
                    addAll(workerTags)
                    add(directTag)
                }.distinct()
            val hfBound = profile.serviceNodeBindings["huggingface"]?.takeIf { it in hfChoices }
            val hfDefault =
                when {
                    hfBound != null -> hfBound
                    profile.huggingfaceChannel == OutboundChannel.DIRECT -> directTag
                    preferredTag != null && preferredTag in hfChoices -> preferredTag
                    hasNonWorkerAuto && profile.huggingfaceChannel == OutboundChannel.PRIMARY_AUTO -> nonWorkerAutoTag
                    profile.huggingfaceChannel.outboundTag in hfChoices -> profile.huggingfaceChannel.outboundTag
                    else -> primaryTag
                }
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "huggingface-out")
                    putJsonArray("outbounds") { hfChoices.forEach { add(it) } }
                    put("default", hfDefault)
                    put("interrupt_exist_connections", false)
                },
            )

            // YouTube invariant: NEVER route video streams through Cloudflare Worker or primary-auto-out.
            val youtubeChoices =
                buildList {
                    if (hasNonWorkerAuto) add(nonWorkerAutoTag)
                    addAll(nonWorkerTags)
                    add(directTag)
                }.distinct()
            val ytBound =
                profile.serviceNodeBindings["youtube"]?.takeIf {
                    it in youtubeChoices && !it.startsWith("cf-worker-") && it != primaryTag
                }
            val youtubeDefault =
                when {
                    !profile.youtubeEnabled -> directTag
                    ytBound != null -> ytBound
                    profile.youtubeChannel == OutboundChannel.DIRECT -> directTag
                    preferredTag != null && preferredTag in nonWorkerTags -> preferredTag
                    hasNonWorkerAuto -> nonWorkerAutoTag
                    hasWarp -> warpTag
                    hasMasque -> masqueTag
                    customNonWgTags.isNotEmpty() -> customNonWgTags.first()
                    else -> directTag
                }
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "youtube-out")
                    putJsonArray("outbounds") { youtubeChoices.forEach { add(it) } }
                    put("default", youtubeDefault)
                    put("interrupt_exist_connections", true)
                },
            )

            // Dev/Cloud selector: prefer non-Worker nodes for large git/docker/IDE downloads.
            val devChoices =
                buildList {
                    if (hasNonWorkerAuto) add(nonWorkerAutoTag)
                    add(primaryTag)
                    addAll(nonWorkerTags)
                    addAll(workerTags)
                    add(directTag)
                }.distinct()
            val devDefault = if (hasNonWorkerAuto) nonWorkerAutoTag else primaryTag
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "dev-cloud-out")
                    putJsonArray("outbounds") { devChoices.forEach { add(it) } }
                    put("default", devDefault)
                    put("interrupt_exist_connections", false)
                },
            )

            // Media/Travel invariant: NEVER route streaming/travel/gaming through Cloudflare Worker.
            val mediaChoices =
                buildList {
                    if (hasNonWorkerAuto) add(nonWorkerAutoTag)
                    addAll(nonWorkerTags)
                    add(directTag)
                }.distinct()
            val mediaDefault =
                when {
                    hasNonWorkerAuto -> nonWorkerAutoTag
                    nonWorkerTags.isNotEmpty() -> nonWorkerTags.first()
                    else -> directTag
                }
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "media-travel-out")
                    putJsonArray("outbounds") { mediaChoices.forEach { add(it) } }
                    put("default", mediaDefault)
                    put("interrupt_exist_connections", false)
                },
            )

            if (hasWarp) {
                add(buildWarpOutbound(warpTag, profile))
            }
            if (hasMasque) {
                add(buildMasqueOutbound(masqueTag, profile.warpMasque))
            }
            if (hasWorker) {
                val backupList =
                    (
                        profile.worker.backupProxyIps +
                            relayPresets.map { it.proxyIp }
                    ).distinct().filterNot { it.equals(profile.worker.proxyIp, true) }
                add(
                    buildWorkerOutbound(
                        workerTag,
                        profile.worker.copy(backupProxyIps = backupList),
                        effectiveTlsPreset != TlsFragmentPreset.CLEAN,
                        effectiveTlsPreset == TlsFragmentPreset.STRONG,
                    ),
                )
                relayPresets.forEach { relay ->
                    val fallbacks =
                        (
                            listOf(profile.worker.proxyIp) +
                                relayPresets.map { it.proxyIp } +
                                profile.worker.backupProxyIps
                        ).distinct().filterNot { it.equals(relay.proxyIp, true) }
                    add(
                        buildWorkerOutbound(
                            relay.outboundTag,
                            profile.worker.withProxyOverride(relay.proxyIp, fallbacks),
                            effectiveTlsPreset != TlsFragmentPreset.CLEAN,
                            effectiveTlsPreset == TlsFragmentPreset.STRONG,
                        ),
                    )
                }
            }
            val fragmentEnabled = effectiveTlsPreset != TlsFragmentPreset.CLEAN
            val fragmentRecord = effectiveTlsPreset == TlsFragmentPreset.STRONG
            customServers.forEach { node ->
                add(buildCustomOutbound(node, fragmentEnabled, fragmentRecord))
            }

            // ---- MeshVPN: entry -> exit chained clones, country groups, global mesh group ----
            if (meshPlan != null && meshPlan.paths.isNotEmpty()) {
                val nodeByTag = customServers.associateBy { it.outboundTag }
                meshPlan.paths.filter { it.isChain }.forEach { path ->
                    val entryTag = path.entryTag ?: return@forEach
                    val exitNode = nodeByTag[path.exitTag] ?: return@forEach
                    val exitOutbound = buildCustomOutbound(exitNode, fragmentEnabled, fragmentRecord)
                    val chained = exitOutbound.toMutableMap()
                    chained["tag"] = JsonPrimitive(path.outboundTag)
                    chained["detour"] = JsonPrimitive(entryTag)
                    add(JsonObject(chained))
                }
                val meshInterval = if (profile.transitMode) "45s" else "${tp.urltestIntervalSec}s"
                val meshTolerance = if (profile.transitMode) 100 else tp.urltestToleranceMs
                meshPlan.countryGroups.forEach { group ->
                    add(
                        buildJsonObject {
                            put("type", "urltest")
                            put("tag", group.groupTag)
                            putJsonArray("outbounds") { group.pathTags.forEach { add(it) } }
                            put("url", "https://detectportal.firefox.com/canonical.html")
                            put("interval", meshInterval)
                            put("tolerance", meshTolerance)
                            put("idle_timeout", "30m")
                            put("interrupt_exist_connections", false)
                        },
                    )
                }
                if (meshPlan.globalGroupTags.isNotEmpty()) {
                    add(
                        buildJsonObject {
                            put("type", "urltest")
                            put("tag", MeshSettings.MESH_AUTO_TAG)
                            putJsonArray("outbounds") { meshPlan.globalGroupTags.forEach { add(it) } }
                            put("url", "https://detectportal.firefox.com/canonical.html")
                            put("interval", meshInterval)
                            put("tolerance", meshTolerance)
                            put("idle_timeout", "30m")
                            put("interrupt_exist_connections", false)
                        },
                    )
                }
            }

            add(
                buildJsonObject {
                    put("type", "direct")
                    put("tag", directTag)
                },
            )
            add(
                buildJsonObject {
                    put("type", "block")
                    put("tag", blockTag)
                },
            )
        }

    private fun buildWarpOutbound(
        tag: String,
        profile: RoadShieldProfile,
    ): JsonObject {
        val warp = profile.warp
        return buildJsonObject {
            put("type", "wireguard")
            put("tag", tag)
            put("server", warp.server)
            put("server_port", warp.serverPort)
            putJsonArray("local_address") {
                add(warp.localIpv4)
                add("${warp.ipv6Address}/128")
            }
            put("private_key", warp.privateKey)
            put("peer_public_key", warp.peerPublicKey)
            putJsonArray("reserved") { warp.reserved.forEach { add(it) } }
            put("mtu", 1280)
            put("jc", warp.preset.jc)
            put("jmin", warp.preset.jmin)
            put("jmax", warp.preset.jmax)
            put("s1", warp.preset.s1)
            put("s2", warp.preset.s2)
            put("h1", warp.preset.h1)
            put("h2", warp.preset.h2)
            put("h3", warp.preset.h3)
            put("h4", warp.preset.h4)
        }
    }

    private fun buildMasqueOutbound(
        tag: String,
        masque: WarpMasqueConfig,
    ): JsonObject =
        buildJsonObject {
            put("type", "socks")
            put("tag", tag)
            put("server", "127.0.0.1")
            put("server_port", masque.socksPort)
            put("version", "5")
        }

    private fun buildWorkerOutbound(
        tag: String,
        worker: WorkerConfig,
        tlsFragment: Boolean = false,
        recordFragment: Boolean = false,
    ): JsonObject =
        buildJsonObject {
            put("type", "vless")
            put("tag", tag)
            put("server", worker.server)
            put("server_port", worker.serverPort)
            put("uuid", worker.uuid)
            putJsonObject("tls") {
                put("enabled", true)
                put("server_name", worker.domain)
                if (tlsFragment) {
                    put("fragment", true)
                    put("fragment_fallback_delay", if (recordFragment) "500ms" else "200ms")
                    if (recordFragment) put("record_fragment", true)
                }
                putJsonObject("utls") {
                    put("enabled", true)
                    put("fingerprint", "chrome")
                }
            }
            putJsonObject("transport") {
                put("type", "ws")
                put("path", worker.webSocketPath)
                putJsonObject("headers") {
                    put("Host", worker.domain)
                }
                put("max_early_data", 2048)
                put("early_data_header_name", "Sec-WebSocket-Protocol")
            }
        }

    private fun buildCustomOutbound(
        node: CustomServerNode,
        tlsFragment: Boolean = false,
        recordFragment: Boolean = false,
    ): JsonObject =
        when (node.protocol) {
            ServerProtocol.VLESS_REALITY ->
                buildJsonObject {
                    put("type", "vless")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    put("uuid", node.uuidOrPassword)
                    if (node.grpcServiceName.isNotBlank()) {
                        putJsonObject("transport") {
                            put("type", "grpc")
                            put("service_name", node.grpcServiceName)
                        }
                    } else if (node.flow.isNotBlank()) {
                        put("flow", node.flow)
                    }
                    putJsonObject("tls") {
                        put("enabled", true)
                        put("server_name", node.sni)
                        putJsonObject("utls") {
                            put("enabled", true)
                            put("fingerprint", sanitizeUtlsFingerprint(node.fingerprint))
                        }
                        putJsonObject("reality") {
                            put("enabled", true)
                            put("public_key", node.publicKey)
                            if (node.shortId.isNotBlank()) put("short_id", node.shortId)
                        }
                    }
                }
            ServerProtocol.VLESS_WS ->
                buildJsonObject {
                    put("type", "vless")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    put("uuid", node.uuidOrPassword)
                    val sniHost = node.sni.ifBlank { node.wsHost }
                    putJsonObject("tls") {
                        put("enabled", true)
                        put("server_name", sniHost)
                        if (tlsFragment) {
                            put("fragment", true)
                            put("fragment_fallback_delay", if (recordFragment) "500ms" else "200ms")
                            if (recordFragment) put("record_fragment", true)
                        }
                        putJsonObject("utls") {
                            put("enabled", true)
                            put("fingerprint", sanitizeUtlsFingerprint(node.fingerprint))
                        }
                    }
                    if (node.httpUpgrade) {
                        putJsonObject("transport") {
                            put("type", "httpupgrade")
                            put("path", node.wsPath.ifBlank { "/" })
                            put("host", node.wsHost.ifBlank { sniHost })
                        }
                    } else {
                        putJsonObject("transport") {
                            put("type", "ws")
                            put("path", node.wsPath.ifBlank { "/" })
                            putJsonObject("headers") {
                                put("Host", node.wsHost.ifBlank { sniHost })
                            }
                        }
                    }
                }
            ServerProtocol.HYSTERIA2 ->
                buildJsonObject {
                    put("type", "hysteria2")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    put("password", node.uuidOrPassword)
                    if (node.obfsType.isNotBlank() && node.obfsPassword.isNotBlank()) {
                        putJsonObject("obfs") {
                            put("type", node.obfsType)
                            put("password", node.obfsPassword)
                        }
                    }
                    putJsonObject("tls") {
                        put("enabled", true)
                        put("server_name", node.sni.ifBlank { node.server })
                    }
                }
            ServerProtocol.TUIC -> {
                val parts = node.uuidOrPassword.split(":", limit = 2)
                buildJsonObject {
                    put("type", "tuic")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    put("uuid", parts.getOrNull(0).orEmpty().trim())
                    put("password", parts.getOrNull(1).orEmpty().trim())
                    put("congestion_control", node.congestionControl.ifBlank { "bbr" })
                    putJsonObject("tls") {
                        put("enabled", true)
                        put("server_name", node.sni.ifBlank { node.server })
                        putJsonArray("alpn") { add("h3") }
                    }
                }
            }
            ServerProtocol.TROJAN ->
                buildJsonObject {
                    put("type", "trojan")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    put("password", node.uuidOrPassword)
                    putJsonObject("tls") {
                        put("enabled", true)
                        put("server_name", node.sni.ifBlank { node.server })
                        if (tlsFragment) {
                            put("fragment", true)
                            put("fragment_fallback_delay", if (recordFragment) "500ms" else "200ms")
                            if (recordFragment) put("record_fragment", true)
                        }
                        putJsonObject("utls") {
                            put("enabled", true)
                            put("fingerprint", sanitizeUtlsFingerprint(node.fingerprint))
                        }
                    }
                    if (node.wsPath.isNotBlank()) {
                        putJsonObject("transport") {
                            put("type", "ws")
                            put("path", node.wsPath)
                            if (node.wsHost.isNotBlank()) {
                                putJsonObject("headers") {
                                    put("Host", node.wsHost)
                                }
                            }
                        }
                    }
                }
            ServerProtocol.ANYTLS ->
                buildJsonObject {
                    put("type", "anytls")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    put("password", node.uuidOrPassword)
                    put("idle_session_check_interval", "30s")
                    put("idle_session_timeout", "30s")
                    put("min_idle_session", 0)
                    putJsonObject("tls") {
                        put("enabled", true)
                        put("server_name", node.sni.ifBlank { node.server })
                        if (tlsFragment) {
                            put("fragment", true)
                            put("fragment_fallback_delay", if (recordFragment) "500ms" else "200ms")
                            if (recordFragment) put("record_fragment", true)
                        }
                        putJsonObject("utls") {
                            put("enabled", true)
                            put("fingerprint", sanitizeUtlsFingerprint(node.fingerprint))
                        }
                    }
                }
            ServerProtocol.SHADOWSOCKS ->
                buildJsonObject {
                    put("type", "shadowsocks")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    put("method", node.ssMethod)
                    put("password", node.uuidOrPassword)
                }
            ServerProtocol.WIREGUARD ->
                buildJsonObject {
                    put("type", "wireguard")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    putJsonArray("local_address") {
                        if (node.wgAddressV4.isNotBlank()) add(node.wgAddressV4)
                        if (node.wgAddressV6.isNotBlank()) add(node.wgAddressV6)
                    }
                    put("private_key", node.wgPrivateKey)
                    put("peer_public_key", node.wgPeerPublicKey)
                    if (node.wgReserved.size == 3) {
                        putJsonArray("reserved") { node.wgReserved.forEach { add(it) } }
                    }
                    put("mtu", 1280)
                    node.wgPreset?.let { preset ->
                        put("jc", preset.jc)
                        put("jmin", preset.jmin)
                        put("jmax", preset.jmax)
                        put("s1", preset.s1)
                        put("s2", preset.s2)
                        put("h1", preset.h1)
                        put("h2", preset.h2)
                        put("h3", preset.h3)
                        put("h4", preset.h4)
                    }
                }
            ServerProtocol.SOCKS5 -> {
                val parts = node.uuidOrPassword.split(":", limit = 2)
                buildJsonObject {
                    put("type", "socks")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    put("version", "5")
                    if (parts.size == 2 && parts[0].isNotBlank()) {
                        put("username", parts[0].trim())
                        put("password", parts[1])
                    }
                }
            }
            ServerProtocol.HTTP_PROXY -> {
                val parts = node.uuidOrPassword.split(":", limit = 2)
                buildJsonObject {
                    put("type", "http")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    if (parts.size == 2 && parts[0].isNotBlank()) {
                        put("username", parts[0].trim())
                        put("password", parts[1])
                    }
                    if (node.sni.isNotBlank()) {
                        putJsonObject("tls") {
                            put("enabled", true)
                            put("server_name", node.sni)
                        }
                    }
                }
            }
            ServerProtocol.SSH -> {
                val parts = node.uuidOrPassword.split(":", limit = 2)
                buildJsonObject {
                    put("type", "ssh")
                    put("tag", node.outboundTag)
                    put("server", node.server)
                    put("server_port", node.port)
                    put("user", parts.getOrNull(0).orEmpty().trim())
                    put("password", parts.getOrNull(1).orEmpty().trim())
                }
            }
        }

    private fun buildConfig(profile: RoadShieldProfile): JsonObject =
        buildJsonObject {
            putJsonObject("log") {
                put("level", "info")
                put("timestamp", true)
            }
            putJsonObject("experimental") {
                putJsonObject("cache_file") {
                    put("enabled", true)
                    put("path", "cache.db")
                    put("store_fakeip", false)
                }
                putJsonObject("clash_api") {
                    put("external_controller", CLASH_API_CONTROLLER)
                    put("secret", profile.clashApiSecret)
                }
            }
            put("dns", buildDns(profile))
            put("inbounds", buildInbounds(profile))
            put("outbounds", buildOutbounds(profile))
            put("route", buildRoute(profile))
        }

    private fun buildDns(profile: RoadShieldProfile): JsonObject =
        buildJsonObject {
            putJsonArray("servers") {
                add(
                    buildJsonObject {
                        put("tag", "dns-proxy")
                        put("address", "https://1.1.1.1/dns-query")
                        put("address_resolver", "dns-bootstrap")
                        put("strategy", "prefer_ipv4")
                        put("detour", "primary-auto-out")
                    },
                )
                add(
                    buildJsonObject {
                        put("tag", "dns-direct")
                        put("address", "https://77.88.8.8/dns-query")
                        put("address_resolver", "dns-bootstrap")
                        put("strategy", "prefer_ipv4")
                        put("detour", "direct-out")
                    },
                )
                add(
                    buildJsonObject {
                        put("tag", "dns-smart-ai")
                        put("address", profile.smartDns.dohUrl)
                        put("address_resolver", "dns-bootstrap")
                        put("strategy", "prefer_ipv4")
                        put("detour", "direct-out")
                    },
                )
                add(
                    buildJsonObject {
                        put("tag", "dns-bootstrap")
                        put("address", "77.88.8.8")
                        put("detour", "direct-out")
                    },
                )
                add(
                    buildJsonObject {
                        put("tag", "dns-block")
                        put("address", "rcode://success")
                    },
                )
            }
            putJsonArray("rules") {
                add(
                    buildJsonObject {
                        put("outbound", "any")
                        put("server", "dns-bootstrap")
                    },
                )
                if (profile.dataSaverEnabled) {
                    add(
                        buildJsonObject {
                            putJsonArray("rule_set") { add("rs-ads-block") }
                            put("server", "dns-block")
                            put("disable_cache", true)
                        },
                    )
                }
                add(
                    buildJsonObject {
                        putJsonArray("domain_suffix") { ServiceDomains.DIRECT_TLDS.forEach { add(it) } }
                        put("server", "dns-direct")
                    },
                )
                add(
                    buildJsonObject {
                        putJsonArray("domain_suffix") { ServiceDomains.DNS_PROXY_DOMAINS.forEach { add(it) } }
                        put("server", "dns-proxy")
                    },
                )
            }
            put("final", "dns-direct")
            put("strategy", "prefer_ipv4")
            put("independent_cache", true)
        }

    /**
     * Runtime inbounds always expose a local authenticated mixed proxy so the in-app Traffic Light,
     * IP/DNS Audit, Speedtest, and quick tunnel probe work even when LAN hotspot sharing is off.
     */
    private fun buildRuntimeInbounds(
        profile: RoadShieldProfile,
        tp: TransportProfileSettings,
    ): JsonArray =
        buildJsonArray {
            add(
                buildJsonObject {
                    put("type", "tun")
                    put("tag", "tun-in")
                    put("interface_name", "RoadShield-TUN")
                    putJsonArray("address") {
                        add("172.19.0.1/30")
                        if (!tp.ipv4OnlyMode) {
                            add("fdfe:dcba:9876::1/126")
                        }
                    }
                    put("mtu", tp.tunMtu)
                    put("auto_route", true)
                    put("strict_route", tp.strictRoute)
                    put("stack", "gvisor")
                },
            )
            add(
                buildJsonObject {
                    put("type", "mixed")
                    put("tag", "mixed-lan-in")
                    put("listen", if (profile.hotspotEnabled) "0.0.0.0" else "127.0.0.1")
                    put("listen_port", profile.hotspot.proxyPort)
                    putJsonArray("users") {
                        add(
                            buildJsonObject {
                                put("username", profile.hotspot.username)
                                put("password", profile.hotspot.password)
                            },
                        )
                    }
                    put("set_system_proxy", false)
                },
            )
        }

    private fun buildInbounds(profile: RoadShieldProfile): JsonArray =
        buildJsonArray {
            add(
                buildJsonObject {
                    put("type", "tun")
                    put("tag", "tun-in")
                    put("interface_name", "RoadShield-TUN")
                    putJsonArray("address") {
                        add("172.19.0.1/30")
                        add("fdfe:dcba:9876::1/126")
                    }
                    put("mtu", 1280)
                    put("auto_route", true)
                    put("strict_route", true)
                    put("stack", "mixed")
                },
            )
            if (profile.hotspotEnabled) {
                add(
                    buildJsonObject {
                        put("type", "mixed")
                        put("tag", "mixed-lan-in")
                        put("listen", "0.0.0.0")
                        put("listen_port", profile.hotspot.proxyPort)
                        putJsonArray("users") {
                            add(
                                buildJsonObject {
                                    put("username", profile.hotspot.username)
                                    put("password", profile.hotspot.password)
                                },
                            )
                        }
                        put("set_system_proxy", false)
                    },
                )
            }
        }

    private fun buildOutbounds(profile: RoadShieldProfile): JsonArray =
        buildJsonArray {
            val warpTag = OutboundChannel.WARP.outboundTag
            val workerTag = OutboundChannel.WORKER.outboundTag
            val primaryTag = OutboundChannel.PRIMARY_AUTO.outboundTag
            val directTag = OutboundChannel.DIRECT.outboundTag
            val blockTag = OutboundChannel.AI_GUARD_BLOCK.outboundTag

            add(
                buildJsonObject {
                    put("type", "urltest")
                    put("tag", primaryTag)
                    putJsonArray("outbounds") {
                        add(warpTag)
                        add(workerTag)
                    }
                    put("url", "https://www.gstatic.com/generate_204")
                    put("interval", "3m")
                    put("tolerance", 150)
                    put("interrupt_exist_connections", false)
                },
            )
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "telegram-out")
                    putJsonArray("outbounds") {
                        add(warpTag)
                        add(workerTag)
                        add(primaryTag)
                    }
                    put("default", profile.telegramChannel.outboundTag)
                    put("interrupt_exist_connections", true)
                },
            )
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "claude-out")
                    putJsonArray("outbounds") {
                        add(workerTag)
                        add(warpTag)
                        add(blockTag)
                    }
                    put("default", profile.claudeChannel.outboundTag)
                    put("interrupt_exist_connections", true)
                },
            )
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "ai-general-out")
                    putJsonArray("outbounds") {
                        add(primaryTag)
                        add(warpTag)
                        add(workerTag)
                        if (profile.aiGuardOpenAi || profile.aiGuardGemini) add(blockTag)
                    }
                    put("default", profile.aiGeneralChannel.outboundTag)
                    put("interrupt_exist_connections", true)
                },
            )
            add(
                buildJsonObject {
                    put("type", "selector")
                    put("tag", "youtube-out")
                    putJsonArray("outbounds") {
                        add(warpTag)
                        add(directTag)
                    }
                    val youtubeDefault =
                        if (!profile.youtubeEnabled) {
                            directTag
                        } else {
                            profile.youtubeChannel.outboundTag
                        }
                    put("default", youtubeDefault)
                    put("interrupt_exist_connections", true)
                },
            )

            val warp = profile.warp
            add(
                buildJsonObject {
                    put("type", "wireguard")
                    put("tag", warpTag)
                    put("server", warp.server)
                    put("server_port", warp.serverPort)
                    putJsonArray("local_address") {
                        add(warp.localIpv4)
                        add("${warp.ipv6Address}/128")
                    }
                    put("private_key", warp.privateKey)
                    put("peer_public_key", warp.peerPublicKey)
                    putJsonArray("reserved") { warp.reserved.forEach { add(it) } }
                    put("mtu", 1280)
                    put("jc", warp.preset.jc)
                    put("jmin", warp.preset.jmin)
                    put("jmax", warp.preset.jmax)
                    put("s1", warp.preset.s1)
                    put("s2", warp.preset.s2)
                    put("h1", warp.preset.h1)
                    put("h2", warp.preset.h2)
                    put("h3", warp.preset.h3)
                    put("h4", warp.preset.h4)
                },
            )

            val worker = profile.worker
            add(
                buildJsonObject {
                    put("type", "vless")
                    put("tag", workerTag)
                    put("server", worker.server)
                    put("server_port", worker.serverPort)
                    put("uuid", worker.uuid)
                    putJsonObject("tls") {
                        put("enabled", true)
                        put("server_name", worker.domain)
                        putJsonObject("utls") {
                            put("enabled", true)
                            put("fingerprint", "chrome")
                        }
                    }
                    putJsonObject("transport") {
                        put("type", "ws")
                        put("path", worker.webSocketPath)
                        putJsonObject("headers") {
                            put("Host", worker.domain)
                        }
                        put("max_early_data", 2048)
                        put("early_data_header_name", "Sec-WebSocket-Protocol")
                    }
                },
            )

            add(
                buildJsonObject {
                    put("type", "direct")
                    put("tag", directTag)
                },
            )
            add(
                buildJsonObject {
                    put("type", "block")
                    put("tag", blockTag)
                },
            )
        }

    private fun buildRoute(profile: RoadShieldProfile): JsonObject =
        buildJsonObject {
            put("auto_detect_interface", true)
            put(
                "final",
                if (profile.routingMode == RoutingMode.FULL_TUNNEL) {
                    OutboundChannel.PRIMARY_AUTO.outboundTag
                } else {
                    OutboundChannel.DIRECT.outboundTag
                },
            )
            putJsonArray("rules") {
                add(buildJsonObject { put("action", "sniff") })
                add(
                    buildJsonObject {
                        put("protocol", "dns")
                        put("action", "hijack-dns")
                    },
                )
                add(
                    buildJsonObject {
                        put("ip_is_private", true)
                        put("outbound", "direct-out")
                    },
                )
                if (profile.dataSaverEnabled) {
                    add(
                        buildJsonObject {
                            putJsonArray("rule_set") { add("rs-ads-block") }
                            put("action", "reject")
                        },
                    )
                }
                add(
                    buildJsonObject {
                        putJsonArray("domain_suffix") { ServiceDomains.DIRECT_TLDS.forEach { add(it) } }
                        put("outbound", "direct-out")
                    },
                )
                add(
                    logicalRule(
                        outbound = "claude-out",
                        parts =
                            listOf(
                                domainPart(ServiceDomains.CLAUDE),
                                ruleSetPart(listOf("rs-anthropic")),
                            ),
                    ),
                )
                add(
                    logicalRule(
                        outbound = "telegram-out",
                        parts =
                            listOf(
                                domainPart(ServiceDomains.TELEGRAM),
                                cidrPart(ServiceDomains.TELEGRAM_CIDRS),
                                ruleSetPart(listOf("rs-telegram")),
                            ),
                    ),
                )
                add(
                    logicalRule(
                        outbound = "ai-general-out",
                        parts =
                            listOf(
                                domainPart(ServiceDomains.OPENAI),
                                ruleSetPart(listOf("rs-openai")),
                            ),
                    ),
                )
                add(
                    logicalRule(
                        outbound = "ai-general-out",
                        parts =
                            listOf(
                                domainPart(ServiceDomains.GOOGLE_AI),
                                ruleSetPart(listOf("rs-google-ai")),
                            ),
                    ),
                )
                add(
                    logicalRule(
                        outbound = "youtube-out",
                        parts =
                            listOf(
                                domainPart(ServiceDomains.YOUTUBE),
                                ruleSetPart(listOf("rs-youtube")),
                            ),
                    ),
                )

                val customProxy = profile.customDomains.filter { it.route == DomainRoute.PROXY }.map { it.domain }
                if (customProxy.isNotEmpty()) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") { customProxy.forEach { add(it) } }
                            put("outbound", "primary-auto-out")
                        },
                    )
                }
                val customDirect = profile.customDomains.filter { it.route == DomainRoute.DIRECT }.map { it.domain }
                if (customDirect.isNotEmpty()) {
                    add(
                        buildJsonObject {
                            putJsonArray("domain_suffix") { customDirect.forEach { add(it) } }
                            put("outbound", "direct-out")
                        },
                    )
                }
            }
            putJsonArray("rule_set") {
                add(localRuleSet("rs-telegram"))
                add(localRuleSet("rs-anthropic"))
                add(localRuleSet("rs-openai"))
                add(localRuleSet("rs-google-ai"))
                add(localRuleSet("rs-youtube"))
                if (profile.dataSaverEnabled) {
                    add(localRuleSet("rs-ads-block"))
                }
            }
        }

    private fun domainPart(domains: List<String>): JsonObject =
        buildJsonObject {
            putJsonArray("domain_suffix") { domains.forEach { add(it) } }
        }

    private fun cidrPart(cidrs: List<String>): JsonObject =
        buildJsonObject {
            putJsonArray("ip_cidr") { cidrs.forEach { add(it) } }
        }

    private fun ruleSetPart(tags: List<String>): JsonObject =
        buildJsonObject {
            putJsonArray("rule_set") { tags.forEach { add(it) } }
        }

    private fun logicalRule(
        outbound: String,
        parts: List<JsonObject>,
    ): JsonObject =
        buildJsonObject {
            put("type", "logical")
            put("mode", "or")
            putJsonArray("rules") { parts.forEach { add(it) } }
            put("outbound", outbound)
        }

    private fun localRuleSet(tag: String): JsonObject =
        buildJsonObject {
            put("tag", tag)
            put("type", "local")
            put("format", "binary")
            put("path", "./rules/$tag.srs")
        }
}
