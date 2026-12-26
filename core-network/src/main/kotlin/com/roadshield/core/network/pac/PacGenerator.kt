package com.roadshield.core.network.pac

import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode

/**
 * Dynamic proxy.pac configuration (Hotspot Proxy Share, http://<PHONE_IP>:10809/proxy.pac).
 */
data class PacConfig(
    val phoneIp: String = "192.168.43.1",
    val proxyPort: Int = 10808,
    val fullTunnelMode: Boolean = false,
    val aiGeoLeakGuard: Boolean = true,
    val youtubeProxyEnabled: Boolean = true,
    val customProxyDomains: List<String> = emptyList(),
) {
    fun validate(): List<String> {
        val problems = mutableListOf<String>()
        if (!IPV4_REGEX.matches(phoneIp)) problems += "phoneIp must be an IPv4 address"
        if (proxyPort !in 1..65535) problems += "proxyPort is invalid"
        customProxyDomains.forEach { domain ->
            if (!RoadShieldProfile.DOMAIN_REGEX.matches(domain)) {
                problems += "invalid custom proxy domain: $domain"
            }
        }
        return problems
    }

    companion object {
        private val IPV4_REGEX = Regex("^(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$")
    }
}

/**
 * Generates the dynamic PAC script from the bundled reference template.
 * The output never calls dnsResolve and keeps AI/Telegram fail-closed when AI_GEO_LEAK_GUARD=true.
 */
class PacGenerator(
    private val template: String = loadTemplate(),
) {
    fun generate(config: PacConfig): String {
        val problems = config.validate()
        require(problems.isEmpty()) { "Invalid PAC config: ${problems.joinToString("; ")}" }

        val domains =
            config.customProxyDomains
                .map { it.trim().lowercase() }
                .filter { it.isNotEmpty() }
                .distinct()
                .joinToString(", ") { "\"${escapeJsString(it)}\"" }

        var output = template
        output =
            replaceRequired(
                output,
                "var PHONE_IP = \"{{PHONE_IP}}\";",
                "var PHONE_IP = \"${escapeJsString(config.phoneIp)}\";",
            )
        output =
            replaceRequired(
                output,
                "var PROXY_PORT = {{PROXY_PORT}};",
                "var PROXY_PORT = ${config.proxyPort};",
            )
        output =
            replaceRequired(
                output,
                "var FULL_TUNNEL_MODE = {{FULL_TUNNEL_MODE}};",
                "var FULL_TUNNEL_MODE = ${config.fullTunnelMode};",
            )
        output =
            replaceRequired(
                output,
                "var AI_GEO_LEAK_GUARD = {{AI_GEO_LEAK_GUARD}};",
                "var AI_GEO_LEAK_GUARD = ${config.aiGeoLeakGuard};",
            )
        output =
            replaceRequired(
                output,
                "var YOUTUBE_PROXY_ENABLED = {{YOUTUBE_PROXY_ENABLED}};",
                "var YOUTUBE_PROXY_ENABLED = ${config.youtubeProxyEnabled};",
            )
        output =
            replaceRequired(
                output,
                "var CUSTOM_PROXY_DOMAINS = [];",
                "var CUSTOM_PROXY_DOMAINS = [$domains];",
            )
        return output
    }

    private fun replaceRequired(
        source: String,
        target: String,
        replacement: String,
    ): String {
        require(source.contains(target)) { "PAC template is missing marker: $target" }
        return source.replace(target, replacement)
    }

    private fun escapeJsString(value: String): String =
        value
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\r", "")
            .replace("\n", "")

    companion object {
        fun fromProfile(profile: RoadShieldProfile): PacConfig {
            val baseCustom =
                profile.customDomains
                    .filter { it.route == DomainRoute.PROXY }
                    .map { it.domain }
            val merged =
                buildList {
                    addAll(baseCustom)
                    if (profile.huggingfaceChannel != com.roadshield.core.network.model.OutboundChannel.DIRECT) {
                        addAll(com.roadshield.core.network.model.ServiceDomains.HUGGINGFACE_DOMAINS)
                    }
                    if (profile.bypassAiExtended) addAll(com.roadshield.core.network.model.ServiceDomains.AI_EXTENDED_DOMAINS)
                    if (profile.bypassDevCloud) addAll(com.roadshield.core.network.model.ServiceDomains.DEV_CLOUD_DOMAINS)
                    if (profile.bypassProductivity) addAll(com.roadshield.core.network.model.ServiceDomains.PRODUCTIVITY_DOMAINS)
                    if (profile.bypassSocialComm) addAll(com.roadshield.core.network.model.ServiceDomains.SOCIAL_COMM_DOMAINS)
                    if (profile.bypassMediaTravel) addAll(com.roadshield.core.network.model.ServiceDomains.MEDIA_TRAVEL_DOMAINS)
                }.distinct()
            return PacConfig(
                phoneIp = profile.hotspot.phoneIp,
                proxyPort = profile.hotspot.proxyPort,
                fullTunnelMode = profile.routingMode == RoutingMode.FULL_TUNNEL,
                aiGeoLeakGuard = true,
                youtubeProxyEnabled = profile.youtubeEnabled,
                customProxyDomains = merged,
            )
        }

        fun loadTemplate(): String {
            val stream =
                PacGenerator::class.java.getResourceAsStream("/pac-template.pac")
                    ?: error("Missing bundled resource /pac-template.pac")
            return stream.use { it.readBytes().toString(Charsets.UTF_8) }
        }
    }
}

/** Builds the one-line PowerShell command compatible with scripts/roadshield-windows-proxy.ps1. */
object WindowsProxyCommand {
    private val MODES = setOf("Pac", "Full", "EnvOnly")

    fun build(
        config: HotspotConfig,
        mode: String = "Pac",
        persistEnv: Boolean = false,
    ): String {
        require(mode in MODES) { "Unsupported Windows proxy mode: $mode" }
        val parts =
            mutableListOf(
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                ".\\roadshield-windows-proxy.ps1",
                "-PhoneIp",
                config.phoneIp,
                "-ProxyPort",
                config.proxyPort.toString(),
                "-PacPort",
                config.pacPort.toString(),
                "-User",
                quoteArg(config.username),
                "-Pass",
                quoteArg(config.password),
                "-Mode",
                mode,
            )
        if (persistEnv) parts += "-PersistEnv"
        return parts.joinToString(" ")
    }

    private fun quoteArg(value: String): String {
        require(!value.contains('\n') && !value.contains('\r')) { "PowerShell argument must be single-line" }
        return "'" + value.replace("'", "''") + "'"
    }
}
