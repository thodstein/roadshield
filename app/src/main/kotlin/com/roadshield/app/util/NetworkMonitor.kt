package com.roadshield.app.util

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.telephony.TelephonyManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

data class NetworkSnapshot(
    val connected: Boolean = true,
    val captivePortal: Boolean = false,
    val transport: String = "unknown",
    val networkKey: String = "unknown",
    val mccMnc: String? = null,
    val wifiSsid: String? = null,
)

/**
 * Tracks network changes, Captive Portal detection (NET_CAPABILITY_CAPTIVE_PORTAL) and
 * identifies the Wi-Fi SSID / mobile operator (MCC-MNC) for Network-Aware Profiles.
 */
class NetworkMonitor(
    context: Context,
) {
    private val appContext = context.applicationContext
    private val connectivityManager = appContext.getSystemService(ConnectivityManager::class.java)
    private val telephonyManager = appContext.getSystemService(TelephonyManager::class.java)

    private val _snapshot = MutableStateFlow(safeReadCurrent())
    val snapshot: StateFlow<NetworkSnapshot> = _snapshot

    private val callback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                refresh()
            }

            override fun onCapabilitiesChanged(
                network: Network,
                capabilities: NetworkCapabilities,
            ) {
                refresh()
            }

            override fun onLost(network: Network) {
                refresh()
            }
        }

    fun start() {
        val request =
            NetworkRequest
                .Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
        runCatching { connectivityManager.registerNetworkCallback(request, callback) }
        refresh()
    }

    fun stop() {
        runCatching { connectivityManager.unregisterNetworkCallback(callback) }
    }

    fun refresh() {
        _snapshot.value = safeReadCurrent()
    }

    private fun safeReadCurrent(): NetworkSnapshot =
        try {
            readCurrent()
        } catch (_: Throwable) {
            NetworkSnapshot(connected = false)
        }

    private fun readCurrent(): NetworkSnapshot {
        val network = connectivityManager.activeNetwork ?: return NetworkSnapshot(connected = false)
        val capabilities =
            connectivityManager.getNetworkCapabilities(network)
                ?: return NetworkSnapshot(connected = false)
        val isWifi = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val isCellular = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        val captive =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
            } else {
                false
            }
        val mccMnc =
            if (isCellular) {
                runCatching { telephonyManager?.networkOperator?.takeIf { it.isNotBlank() } }.getOrNull()
            } else {
                null
            }
        val transport =
            when {
                isWifi -> "wifi"
                isCellular -> "mobile"
                else -> "other"
            }
        // SSID is returned only when Wi-Fi transportInfo exposes it without extra runtime prompts.
        val ssid: String? =
            if (isWifi && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                runCatching {
                    val info = capabilities.transportInfo as? android.net.wifi.WifiInfo
                    info
                        ?.ssid
                        ?.trim()
                        ?.removePrefix("\"")
                        ?.removeSuffix("\"")
                        ?.takeIf { it.isNotEmpty() && !it.equals("<unknown ssid>", ignoreCase = true) }
                }.getOrNull()
            } else {
                null
            }
        val networkKey =
            when {
                isWifi -> "wifi:${ssid ?: "default"}"
                isCellular && mccMnc != null -> "mobile:$mccMnc"
                else -> transport
            }
        return NetworkSnapshot(
            connected = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            captivePortal = captive,
            transport = transport,
            networkKey = networkKey,
            mccMnc = mccMnc,
            wifiSsid = ssid,
        )
    }
}
