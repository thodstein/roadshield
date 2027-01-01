package com.roadshield.app.data

import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.CustomDomainRule
import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.SmartDnsConfig
import com.roadshield.core.network.model.WARP_PEER_PUBLIC_KEY
import com.roadshield.core.network.model.WarpConfig
import com.roadshield.core.network.model.WorkerConfig
import com.roadshield.core.warp.NetworkProfileRecord
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

@Serializable
data class SyncRoutingSettings(
    val routing_mode: String? = null,
    val youtube_enabled: Boolean? = null,
    val data_saver_enabled: Boolean? = null,
    val ai_guard_openai: Boolean? = null,
    val ai_guard_gemini: Boolean? = null,
    val hotspot_enabled: Boolean? = null,
    val telegram_channel: String? = null,
    val claude_channel: String? = null,
    val ai_general_channel: String? = null,
    val huggingface_channel: String? = null,
    val youtube_channel: String? = null,
    val excluded_packages: List<String>? = null,
    val transit_mode: Boolean? = null,
    val cloudflare_free_mode: Boolean? = null,
    val warp_masque_enabled: Boolean? = null,
    val bypass_ai_extended: Boolean? = null,
    val bypass_dev_cloud: Boolean? = null,
    val bypass_productivity: Boolean? = null,
    val bypass_social_comm: Boolean? = null,
    val bypass_media_travel: Boolean? = null,
    val tls_fragment_enabled: Boolean? = null,
    val watchdog_enabled: Boolean? = null,
    val auto_refresh_hours: Int? = null,
    val geoip_ru_direct: Boolean? = null,
    val active_scenario: String? = null,
    val service_node_bindings: Map<String, String>? = null,
    val auto_connect_on_boot: Boolean? = null,
    val bypass_google_auth: Boolean? = null,
    val transport_override: String? = null,
    val wifi_profile: com.roadshield.core.network.model.TransportProfileSettings? = null,
    val mobile_profile: com.roadshield.core.network.model.TransportProfileSettings? = null,
    /** Raw snake_case mesh object (parsed manually for Android↔Desktop wire parity). */
    val mesh: JsonObject? = null,
)

@Serializable
data class SyncMetaEntry(
    val hash: String,
    @SerialName("updated_at") val updatedAt: Long,
)

@Serializable
data class SyncMetaFile(
    val records: Map<String, SyncMetaEntry>,
)

@Serializable
private data class NetworkProfilesEnvelope(
    val records: List<NetworkProfileRecord>,
)

data class AppliedSync(
    val profile: RoadShieldProfile,
    val appliedKeys: Set<String>,
    val networkProfilesJson: String?,
)

/**
 * Maps the Android profile to cross-platform sync records (wire names shared with
 * desktop/src-tauri/src/profile_sync.rs). Secrets only travel inside the encrypted
 * `.rshield` sync payload.
 */
object ProfileSyncCodec {
    const val KEY_WARP = "warp"
    const val KEY_WORKER = "worker"
    const val KEY_SMART_DNS = "smart_dns"
    const val KEY_HOTSPOT = "hotspot"
    const val KEY_DOMAINS = "domains"
    const val KEY_ROUTING = "routing"
    const val KEY_NETWORK_PROFILES = "network_profiles"
    const val KEY_SERVERS = "servers"

    private val json =
        Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }

    fun encodeRecords(
        profile: RoadShieldProfile,
        networkProfilesJson: String?,
    ): Map<String, JsonElement> {
        val records = linkedMapOf<String, JsonElement>()
        if (profile.warp.privateKey.isNotBlank() && profile.warp.validate().isEmpty()) {
            records[KEY_WARP] = warpValue(profile.warp)
        }
        if (profile.worker.validate().isEmpty()) {
            records[KEY_WORKER] = workerValue(profile.worker)
        }
        if (profile.smartDns.validate().isEmpty()) {
            records[KEY_SMART_DNS] =
                buildJsonObject {
                    put("doh_host", profile.smartDns.dohHost)
                    put("fallback_dns_host", profile.fallbackDnsHost)
                }
        }
        if (profile.hotspot.validate().isEmpty()) {
            records[KEY_HOTSPOT] =
                buildJsonObject {
                    put("phone_ip", profile.hotspot.phoneIp)
                    put("proxy_port", profile.hotspot.proxyPort)
                    put("pac_port", profile.hotspot.pacPort)
                    put("username", profile.hotspot.username)
                    put("password", profile.hotspot.password)
                }
        }
        records[KEY_DOMAINS] =
            buildJsonArray {
                profile.customDomains.forEach { rule ->
                    add(
                        buildJsonObject {
                            put("domain", rule.domain)
                            put("route", rule.route.name)
                        },
                    )
                }
            }
        records[KEY_ROUTING] =
            buildJsonObject {
                put("routing_mode", profile.routingMode.name)
                put("youtube_enabled", profile.youtubeEnabled)
                put("data_saver_enabled", profile.dataSaverEnabled)
                put("ai_guard_openai", profile.aiGuardOpenAi)
                put("ai_guard_gemini", profile.aiGuardGemini)
                put("hotspot_enabled", profile.hotspotEnabled)
                put("telegram_channel", profile.telegramChannel.outboundTag)
                put("claude_channel", profile.claudeChannel.outboundTag)
                put("ai_general_channel", profile.aiGeneralChannel.outboundTag)
                put("huggingface_channel", profile.huggingfaceChannel.outboundTag)
                put("youtube_channel", profile.youtubeChannel.outboundTag)
                put("excluded_packages", buildJsonArray { profile.excludedPackages.forEach { add(JsonPrimitive(it)) } })
                put("transit_mode", profile.transitMode)
                put("cloudflare_free_mode", profile.cloudflareFreeMode)
                put("warp_masque_enabled", profile.warpMasque.enabled)
                put("bypass_ai_extended", profile.bypassAiExtended)
                put("bypass_dev_cloud", profile.bypassDevCloud)
                put("bypass_productivity", profile.bypassProductivity)
                put("bypass_social_comm", profile.bypassSocialComm)
                put("bypass_media_travel", profile.bypassMediaTravel)
                put("tls_fragment_enabled", profile.tlsFragmentEnabled)
                put("watchdog_enabled", profile.watchdogEnabled)
                put("auto_refresh_hours", profile.autoRefreshHours)
                put("geoip_ru_direct", profile.geoipRuDirect)
                put("active_scenario", profile.activeScenario)
                put("auto_connect_on_boot", profile.autoConnectOnBoot)
                put("bypass_google_auth", profile.bypassGoogleAuth)
                put("transport_override", profile.transportOverride)
                put(
                    "wifi_profile",
                    json.encodeToJsonElement(
                        com.roadshield.core.network.model.TransportProfileSettings
                            .serializer(),
                        profile.wifiProfile.normalized(),
                    ),
                )
                put(
                    "mobile_profile",
                    json.encodeToJsonElement(
                        com.roadshield.core.network.model.TransportProfileSettings
                            .serializer(),
                        profile.mobileProfile.normalized(),
                    ),
                )
                put(
                    "mesh",
                    buildJsonObject {
                        val m = profile.mesh.normalized()
                        put("enabled", m.enabled)
                        put("smart_exit", m.smartExit)
                        put("multi_hop", m.multiHop)
                        put("max_country_groups", m.maxCountryGroups)
                        put("max_paths_per_country", m.maxPathsPerCountry)
                        put("max_entries", m.maxEntries)
                        put("max_global_paths", m.maxGlobalPaths)
                        put("prefer_verified", m.preferVerified)
                        put("auto_refresh", m.autoRefresh)
                    },
                )
                if (profile.serviceNodeBindings.isNotEmpty()) {
                    put(
                        "service_node_bindings",
                        buildJsonObject {
                            profile.serviceNodeBindings.forEach { (k, v) -> put(k, v) }
                        },
                    )
                }
            }
        if (!networkProfilesJson.isNullOrBlank()) {
            records[KEY_NETWORK_PROFILES] = JsonPrimitive(networkProfilesJson)
        }
        if (profile.extraWorkerRelays.isNotEmpty() || profile.customServers.isNotEmpty() || profile.subscriptionUrls.isNotEmpty()) {
            records[KEY_SERVERS] =
                buildJsonObject {
                    put("extra_worker_relays", buildJsonArray { profile.extraWorkerRelays.forEach { add(JsonPrimitive(it)) } })
                    put(
                        "custom_servers",
                        json.encodeToJsonElement(ListSerializer(CustomServerNode.serializer()), profile.customServers),
                    )
                    put(
                        "subscription_urls",
                        buildJsonArray {
                            profile.subscriptionUrls.take(32).forEach { add(JsonPrimitive(it)) }
                        },
                    )
                }
        }
        return records
    }

    /**
     * A fresh client has no history for `domains`; emitting its empty default with a current
     * timestamp would wipe custom domains already stored on the peer. Skip it until the first
     * sync fills the meta, after which clearing domains produces a real tombstone.
     */
    fun shouldSkipUninitializedEmptyDomains(
        key: String,
        value: JsonElement,
        hasMetaHistory: Boolean,
    ): Boolean = key == KEY_DOMAINS && !hasMetaHistory && (value as? JsonArray)?.isEmpty() == true

    fun applyRecords(
        profile: RoadShieldProfile,
        remote: Map<String, JsonElement>,
    ): AppliedSync {
        var updated = profile
        val applied = linkedSetOf<String>()
        remote[KEY_WARP]?.let { value ->
            runCatching {
                val obj = value.jsonObject
                val reserved =
                    obj.getValue("reserved").jsonArray.map {
                        val byte = it.jsonPrimitive.intOrNull ?: error("reserved byte")
                        require(byte in 0..255)
                        byte
                    }
                val peerPublicKey =
                    obj["peer_public_key"]?.jsonPrimitive?.contentOrNull ?: WARP_PEER_PUBLIC_KEY
                require(peerPublicKey == WARP_PEER_PUBLIC_KEY)
                val privateKey = obj.getValue("private_key").jsonPrimitive.content
                val ipv6 = obj.getValue("ipv6_address").jsonPrimitive.content
                val server = obj.getValue("server").jsonPrimitive.content
                require(PRIVATE_KEY_REGEX.matches(privateKey))
                require(
                    ipv6.length in 2..45 &&
                        ipv6.contains(':') &&
                        ipv6.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' },
                )
                require(hostLike(server))
                val warp =
                    WarpConfig(
                        privateKey = privateKey,
                        ipv6Address = ipv6,
                        peerPublicKey = peerPublicKey,
                        server = server,
                        serverPort = obj.getValue("server_port").jsonPrimitive.intOrNull ?: 2408,
                        reserved = reserved,
                        preset =
                            AmneziaPreset(
                                jc = obj.getValue("jc").jsonPrimitive.intOrNull ?: 4,
                                jmin = obj.getValue("jmin").jsonPrimitive.intOrNull ?: 40,
                                jmax = obj.getValue("jmax").jsonPrimitive.intOrNull ?: 80,
                            ),
                    )
                require(warp.validate().isEmpty())
                updated = updated.copy(warp = warp)
                applied += KEY_WARP
            }
        }
        remote[KEY_WORKER]?.let { value ->
            runCatching {
                val obj = value.jsonObject
                val worker =
                    WorkerConfig(
                        server = obj.getValue("server").jsonPrimitive.content,
                        serverPort = obj["port"]?.jsonPrimitive?.intOrNull ?: 443,
                        uuid = obj.getValue("uuid").jsonPrimitive.content,
                        domain = obj.getValue("domain").jsonPrimitive.content,
                        proxyIp = obj.getValue("proxy_ip").jsonPrimitive.content,
                    )
                require(hostLike(worker.server) && hostLike(worker.domain))
                require(worker.proxyIp.length in 1..261 && hostLike(worker.proxyIp.substringBefore(':')))
                require(worker.uuid.length in 16..64 && worker.uuid.none { it.isWhitespace() })
                require(worker.validate().isEmpty())
                updated = updated.copy(worker = worker)
                applied += KEY_WORKER
            }
        }
        remote[KEY_SMART_DNS]?.let { value ->
            runCatching {
                val obj = value.jsonObject
                val dns =
                    SmartDnsConfig(
                        dohHost =
                            obj
                                .getValue("doh_host")
                                .jsonPrimitive.content
                                .trim(),
                    )
                require(dns.validate().isEmpty())
                val fb = obj["fallback_dns_host"]?.jsonPrimitive?.contentOrNull?.trim()
                updated =
                    updated.copy(
                        smartDns = dns,
                        fallbackDnsHost = if (fb != null && fb.none { it.isWhitespace() || it in "?#&" }) fb else updated.fallbackDnsHost,
                    )
                applied += KEY_SMART_DNS
            }
        }
        remote[KEY_HOTSPOT]?.let { value ->
            runCatching {
                val obj = value.jsonObject
                val hotspot =
                    HotspotConfig(
                        phoneIp = obj["phone_ip"]?.jsonPrimitive?.contentOrNull ?: updated.hotspot.phoneIp,
                        proxyPort = obj["proxy_port"]?.jsonPrimitive?.intOrNull ?: updated.hotspot.proxyPort,
                        pacPort = obj["pac_port"]?.jsonPrimitive?.intOrNull ?: updated.hotspot.pacPort,
                        username = obj.getValue("username").jsonPrimitive.content,
                        password = obj.getValue("password").jsonPrimitive.content,
                    )
                require(hotspot.validate().isEmpty())
                require(hotspot.username.length in 1..128 && hotspot.password.length in 1..64)
                require(hotspot.phoneIp != "0.0.0.0" && hotspot.phoneIp.matches(IPV4_REGEX))
                require(hotspot.proxyPort in 1..65535 && hotspot.pacPort in 1..65535)
                updated = updated.copy(hotspot = hotspot)
                applied += KEY_HOTSPOT
            }
        }
        remote[KEY_DOMAINS]?.let { value ->
            runCatching {
                val rules = parseDomainRules(value)
                require(rules.all { domainValid(it.domain) })
                updated = updated.copy(customDomains = rules)
                applied += KEY_DOMAINS
            }
        }
        remote[KEY_ROUTING]?.let { value ->
            runCatching {
                val settings = json.decodeFromJsonElement(SyncRoutingSettings.serializer(), value)
                var candidate = updated
                var provided = 0
                settings.routing_mode?.let { raw ->
                    candidate = candidate.copy(routingMode = RoutingMode.valueOf(raw))
                    provided++
                }
                settings.youtube_enabled?.let {
                    candidate = candidate.copy(youtubeEnabled = it)
                    provided++
                }
                settings.data_saver_enabled?.let {
                    candidate = candidate.copy(dataSaverEnabled = it)
                    provided++
                }
                settings.ai_guard_openai?.let {
                    candidate = candidate.copy(aiGuardOpenAi = it)
                    provided++
                }
                settings.ai_guard_gemini?.let {
                    candidate = candidate.copy(aiGuardGemini = it)
                    provided++
                }
                settings.hotspot_enabled?.let {
                    candidate = candidate.copy(hotspotEnabled = it)
                    provided++
                }
                settings.telegram_channel?.let { tag ->
                    val channel = channel(tag)
                    require(channel in listOf(OutboundChannel.WARP, OutboundChannel.WORKER, OutboundChannel.PRIMARY_AUTO))
                    candidate = candidate.copy(telegramChannel = channel)
                    provided++
                }
                settings.claude_channel?.let { tag ->
                    val channel = channel(tag)
                    require(channel in listOf(OutboundChannel.WORKER, OutboundChannel.WARP))
                    candidate = candidate.copy(claudeChannel = channel)
                    provided++
                }
                settings.ai_general_channel?.let { tag ->
                    val channel = channel(tag)
                    require(channel in listOf(OutboundChannel.PRIMARY_AUTO, OutboundChannel.WARP, OutboundChannel.WORKER))
                    candidate = candidate.copy(aiGeneralChannel = channel)
                    provided++
                }
                settings.huggingface_channel?.let { tag ->
                    val channel = channel(tag)
                    require(
                        channel in
                            listOf(OutboundChannel.PRIMARY_AUTO, OutboundChannel.WARP, OutboundChannel.WORKER, OutboundChannel.DIRECT),
                    )
                    candidate = candidate.copy(huggingfaceChannel = channel)
                    provided++
                }
                settings.youtube_channel?.let { tag ->
                    val channel = channel(tag)
                    require(channel in listOf(OutboundChannel.WARP, OutboundChannel.DIRECT))
                    candidate = candidate.copy(youtubeChannel = channel)
                    provided++
                }
                settings.excluded_packages?.let { packages ->
                    val cleaned =
                        packages
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .onEach { require(it.length <= 255 && PACKAGE_REGEX.matches(it)) }
                    require(cleaned.size <= 256)
                    candidate = candidate.copy(excludedPackages = cleaned)
                    provided++
                }
                settings.transit_mode?.let {
                    candidate = candidate.copy(transitMode = it)
                    provided++
                }
                settings.cloudflare_free_mode?.let {
                    candidate = candidate.copy(cloudflareFreeMode = it)
                    provided++
                }
                settings.warp_masque_enabled?.let {
                    candidate = candidate.copy(warpMasque = candidate.warpMasque.copy(enabled = it))
                    provided++
                }
                settings.bypass_ai_extended?.let {
                    candidate = candidate.copy(bypassAiExtended = it)
                    provided++
                }
                settings.bypass_dev_cloud?.let {
                    candidate = candidate.copy(bypassDevCloud = it)
                    provided++
                }
                settings.bypass_productivity?.let {
                    candidate = candidate.copy(bypassProductivity = it)
                    provided++
                }
                settings.bypass_social_comm?.let {
                    candidate = candidate.copy(bypassSocialComm = it)
                    provided++
                }
                settings.bypass_media_travel?.let {
                    candidate = candidate.copy(bypassMediaTravel = it)
                    provided++
                }
                settings.tls_fragment_enabled?.let {
                    candidate = candidate.copy(tlsFragmentEnabled = it)
                    provided++
                }
                settings.watchdog_enabled?.let {
                    candidate = candidate.copy(watchdogEnabled = it)
                    provided++
                }
                settings.auto_refresh_hours?.let { hours ->
                    require(hours in 0..168)
                    candidate = candidate.copy(autoRefreshHours = hours)
                    provided++
                }
                settings.geoip_ru_direct?.let {
                    candidate = candidate.copy(geoipRuDirect = it)
                    provided++
                }
                settings.active_scenario?.let { scenario ->
                    if (scenario in setOf("", "train", "ai_pro", "hotel", "home")) {
                        candidate = candidate.copy(activeScenario = scenario)
                        provided++
                    }
                }
                settings.service_node_bindings?.let { bindings ->
                    val cleaned =
                        bindings.entries
                            .filter { (k, v) ->
                                k in setOf("telegram", "claude", "ai_general", "huggingface", "youtube") &&
                                    v.isNotBlank() &&
                                    v.length <= 64 &&
                                    !(k == "youtube" && v.startsWith("cf-worker-"))
                            }.associate { it.key to it.value }
                    candidate = candidate.copy(serviceNodeBindings = cleaned)
                    provided++
                }
                settings.auto_connect_on_boot?.let {
                    candidate = candidate.copy(autoConnectOnBoot = it)
                    provided++
                }
                settings.bypass_google_auth?.let {
                    candidate = candidate.copy(bypassGoogleAuth = it)
                    provided++
                }
                settings.transport_override?.let { ov ->
                    if (ov in setOf("auto", "wifi", "mobile")) {
                        candidate = candidate.copy(transportOverride = ov)
                        provided++
                    }
                }
                settings.wifi_profile?.let { wp ->
                    candidate = candidate.copy(wifiProfile = wp.normalized())
                    provided++
                }
                settings.mobile_profile?.let { mp ->
                    candidate = candidate.copy(mobileProfile = mp.normalized())
                    provided++
                }
                settings.mesh?.let { m ->
                    fun bool(key: String): Boolean? = m[key]?.jsonPrimitive?.contentOrNull?.toBooleanStrictOrNull()

                    fun int(key: String): Int? = m[key]?.jsonPrimitive?.contentOrNull?.toIntOrNull()

                    val base = candidate.mesh
                    candidate =
                        candidate.copy(
                            mesh =
                                com.roadshield.core.network.mesh
                                    .MeshSettings(
                                        enabled = bool("enabled") ?: base.enabled,
                                        smartExit = bool("smart_exit") ?: base.smartExit,
                                        multiHop = bool("multi_hop") ?: base.multiHop,
                                        maxCountryGroups = int("max_country_groups") ?: base.maxCountryGroups,
                                        maxPathsPerCountry = int("max_paths_per_country") ?: base.maxPathsPerCountry,
                                        maxEntries = int("max_entries") ?: base.maxEntries,
                                        maxGlobalPaths = int("max_global_paths") ?: base.maxGlobalPaths,
                                        preferVerified = bool("prefer_verified") ?: base.preferVerified,
                                        autoRefresh = bool("auto_refresh") ?: base.autoRefresh,
                                    ).normalized(),
                        )
                    provided++
                }
                require(provided > 0)
                updated = candidate
                applied += KEY_ROUTING
            }
        }
        var networkProfilesJson: String? = null
        remote[KEY_NETWORK_PROFILES]?.let { value ->
            val payload = (value as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (!payload.isNullOrBlank() && payload.length <= 256 * 1024) {
                runCatching {
                    val snapshot =
                        json.decodeFromJsonElement(
                            NetworkProfilesEnvelope.serializer(),
                            Json.parseToJsonElement(payload),
                        )
                    require(snapshot.records.size <= 512)
                    val allowedChannels =
                        OutboundChannel.entries
                            .filter { it != OutboundChannel.AI_GUARD_BLOCK }
                            .map { it.outboundTag }
                            .toSet()
                    snapshot.records.forEach { record ->
                        require(record.key.isNotBlank() && record.key.length <= 200)
                        require(record.kind == "wifi" || record.kind == "mobile")
                        require(record.bestChannel in allowedChannels)
                        record.endpoint?.let { require(hostLike(it)) }
                        record.endpointPort?.let { require(it in 1..65535) }
                        record.preset?.let { require(it.validate().isEmpty()) }
                        require(record.updatedAtMs >= 0)
                    }
                    networkProfilesJson = payload
                    applied += KEY_NETWORK_PROFILES
                }
            }
        }
        remote[KEY_SERVERS]?.let { value ->
            runCatching {
                val obj = value.jsonObject
                val relays =
                    obj["extra_worker_relays"]
                        ?.jsonArray
                        ?.mapNotNull {
                            it.jsonPrimitive.contentOrNull
                                ?.trim()
                                ?.takeIf(String::isNotEmpty)
                        }?.distinct()
                        ?: updated.extraWorkerRelays
                val servers =
                    obj["custom_servers"]?.let { element ->
                        json.decodeFromJsonElement(ListSerializer(CustomServerNode.serializer()), element)
                    } ?: updated.customServers
                val subUrls =
                    obj["subscription_urls"]
                        ?.jsonArray
                        ?.mapNotNull { it.jsonPrimitive.contentOrNull?.trim() }
                        ?.filter { it.startsWith("https://") && it.length <= 512 && it.none(Char::isWhitespace) }
                        ?.distinct()
                        ?.take(32)
                        ?: updated.subscriptionUrls
                require(servers.size <= 64 && servers.all { it.validate().isEmpty() })
                updated = updated.copy(extraWorkerRelays = relays, customServers = servers, subscriptionUrls = subUrls)
                applied += KEY_SERVERS
            }
        }
        return AppliedSync(updated, applied, networkProfilesJson)
    }

    private fun parseDomainRules(value: JsonElement): List<CustomDomainRule> {
        val array = value.jsonArray
        if (array.isEmpty()) return emptyList()
        if (array.first() is JsonPrimitive) {
            return array.map { element ->
                CustomDomainRule(
                    domain =
                        element.jsonPrimitive.content
                            .trim()
                            .lowercase(),
                    route = DomainRoute.PROXY,
                )
            }
        }
        return array.map { element ->
            val obj = element.jsonObject
            CustomDomainRule(
                domain =
                    obj
                        .getValue("domain")
                        .jsonPrimitive.content
                        .trim()
                        .lowercase(),
                route = DomainRoute.valueOf(obj.getValue("route").jsonPrimitive.content),
            )
        }
    }

    private fun channel(tag: String): OutboundChannel =
        OutboundChannel.entries.firstOrNull { it.outboundTag == tag }
            ?: error("Unsupported outbound channel: $tag")

    private val PRIVATE_KEY_REGEX = Regex("^[A-Za-z0-9+/_-]{43}=$")
    private val IPV4_REGEX = Regex("^(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$")
    private val PACKAGE_REGEX = Regex("^[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+$")

    private fun hostLike(value: String): Boolean = value.length in 1..253 && value.none { it.isWhitespace() || it in "/?#&" }

    private fun domainValid(domain: String): Boolean =
        domain.length <= 253 &&
            RoadShieldProfile.DOMAIN_REGEX.matches(domain) &&
            domain.split('.').all { it.length in 1..63 }

    private fun warpValue(warp: WarpConfig): JsonObject =
        buildJsonObject {
            put("private_key", warp.privateKey)
            put("ipv6_address", warp.ipv6Address)
            put("peer_public_key", warp.peerPublicKey)
            put("server", warp.server)
            put("server_port", warp.serverPort)
            put("reserved", buildJsonArray { warp.reserved.forEach { add(JsonPrimitive(it)) } })
            put("jc", warp.preset.jc)
            put("jmin", warp.preset.jmin)
            put("jmax", warp.preset.jmax)
        }

    private fun workerValue(worker: WorkerConfig): JsonObject =
        buildJsonObject {
            put("server", worker.server)
            put("port", worker.serverPort)
            put("uuid", worker.uuid)
            put("domain", worker.domain)
            put("proxy_ip", worker.proxyIp)
        }
}
