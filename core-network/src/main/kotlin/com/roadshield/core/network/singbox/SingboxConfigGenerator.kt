package com.roadshield.core.network.singbox

import com.roadshield.core.network.model.CLASH_API_CONTROLLER
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.ServiceDomains
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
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
