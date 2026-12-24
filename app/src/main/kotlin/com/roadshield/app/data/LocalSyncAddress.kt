package com.roadshield.app.data

import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * Selects the IPv4 address the local Wi-Fi sync server should bind to.
 * Only private (RFC 1918) addresses on real Wi-Fi/AP/Ethernet interfaces are eligible;
 * tunnel, cellular and virtual interfaces are ignored.
 */
object LocalSyncAddress {
    private val excludedNameTokens =
        listOf("tun", "tap", "wg", "tailscale", "rmnet", "ccmni", "dummy", "p2p", "v4-", "zt")

    fun select(candidates: List<Pair<String, InetAddress>>): Inet4Address? =
        candidates
            .filter { (name, address) -> !isExcludedName(name) && isEligible(address) }
            .sortedWith(
                compareBy<Pair<String, InetAddress>> { interfaceRank(it.first) }
                    .thenBy { it.first.lowercase() }
                    .thenBy { it.second.hostAddress.orEmpty() },
            ).firstOrNull()
            ?.second as? Inet4Address

    fun selectCurrent(): Inet4Address? =
        try {
            val candidates = mutableListOf<Pair<String, InetAddress>>()
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
            while (interfaces.hasMoreElements()) {
                val networkInterface = interfaces.nextElement()
                val usable =
                    runCatching { networkInterface.isUp && !networkInterface.isLoopback }.getOrDefault(false)
                if (!usable) continue
                val addresses = networkInterface.inetAddresses
                while (addresses.hasMoreElements()) {
                    candidates += networkInterface.name to addresses.nextElement()
                }
            }
            select(candidates)
        } catch (_: Exception) {
            null
        }

    private fun isEligible(address: InetAddress): Boolean =
        address is Inet4Address &&
            address.isSiteLocalAddress &&
            !address.isLoopbackAddress &&
            !address.isLinkLocalAddress &&
            !address.isAnyLocalAddress &&
            !address.isMulticastAddress

    private fun isExcludedName(name: String): Boolean {
        val lower = name.lowercase()
        return excludedNameTokens.any { lower.contains(it) }
    }

    private fun interfaceRank(name: String): Int {
        val lower = name.lowercase()
        return when {
            lower.contains("wlan") || lower.contains("swlan") -> 0
            lower.startsWith("ap") || lower.startsWith("eth") || lower.startsWith("en") -> 1
            else -> 2
        }
    }
}
