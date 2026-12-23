package com.roadshield.app.data

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Handler
import android.os.Looper
import com.roadshield.core.storage.SyncProtocol
import java.util.Collections

data class SyncPeer(
    val name: String,
    val host: String,
    val port: Int,
)

/** mDNS/DNS-SD discovery and advertisement for local Wi-Fi sync (`_roadshield-sync._tcp.`). */
class SyncNsdManager(
    context: Context,
) {
    private val nsd = context.applicationContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private val discovered = Collections.synchronizedList(mutableListOf<NsdServiceInfo>())

    @Volatile
    private var discoveryListener: NsdManager.DiscoveryListener? = null

    @Volatile
    private var registrationListener: NsdManager.RegistrationListener? = null

    @Synchronized
    fun discover(
        timeoutMs: Long,
        onResult: (List<SyncPeer>) -> Unit,
    ) {
        stopDiscovery()
        discovered.clear()
        val listener =
            object : NsdManager.DiscoveryListener {
                override fun onDiscoveryStarted(regType: String) = Unit

                override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                    discovered.add(serviceInfo)
                }

                override fun onServiceLost(serviceInfo: NsdServiceInfo) = Unit

                override fun onDiscoveryStopped(serviceType: String) = Unit

                override fun onStartDiscoveryFailed(
                    serviceType: String,
                    errorCode: Int,
                ) {
                    stopDiscovery()
                    onResult(emptyList())
                }

                override fun onStopDiscoveryFailed(
                    serviceType: String,
                    errorCode: Int,
                ) = Unit
            }
        discoveryListener = listener
        try {
            nsd.discoverServices(SyncProtocol.SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (_: Exception) {
            discoveryListener = null
            onResult(emptyList())
            return
        }
        mainHandler.postDelayed({
            stopDiscovery()
            val snapshot = synchronized(discovered) { discovered.toList().distinctBy { it.serviceName } }
            mainHandler.postDelayed({
                resolveAll(snapshot, 0, mutableListOf(), onResult)
            }, 150)
        }, timeoutMs)
    }

    private fun resolveAll(
        pending: List<NsdServiceInfo>,
        index: Int,
        peers: MutableList<SyncPeer>,
        onResult: (List<SyncPeer>) -> Unit,
    ) {
        if (index >= pending.size) {
            onResult(peers.toList())
            return
        }
        val info = pending[index]
        val listener =
            object : NsdManager.ResolveListener {
                override fun onResolveFailed(
                    serviceInfo: NsdServiceInfo,
                    errorCode: Int,
                ) {
                    resolveAll(pending, index + 1, peers, onResult)
                }

                override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                    @Suppress("DEPRECATION")
                    val address = serviceInfo.host?.hostAddress
                    if (!address.isNullOrBlank() && serviceInfo.port > 0) {
                        peers.add(SyncPeer(serviceInfo.serviceName, address, serviceInfo.port))
                    }
                    resolveAll(pending, index + 1, peers, onResult)
                }
            }
        try {
            nsd.resolveService(info, listener)
        } catch (_: Exception) {
            resolveAll(pending, index + 1, peers, onResult)
        }
    }

    @Synchronized
    fun stopDiscovery() {
        val listener = discoveryListener ?: return
        discoveryListener = null
        runCatching { nsd.stopServiceDiscovery(listener) }
    }

    @Synchronized
    fun register(
        serviceName: String,
        port: Int,
    ): Boolean {
        unregister()
        val info =
            NsdServiceInfo().apply {
                this.serviceName = serviceName
                serviceType = SyncProtocol.SERVICE_TYPE
                this.port = port
                setAttribute("version", "1.2.1")
            }
        val listener =
            object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(serviceInfo: NsdServiceInfo) = Unit

                override fun onRegistrationFailed(
                    serviceInfo: NsdServiceInfo,
                    errorCode: Int,
                ) = Unit

                override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) = Unit

                override fun onUnregistrationFailed(
                    serviceInfo: NsdServiceInfo,
                    errorCode: Int,
                ) = Unit
            }
        registrationListener = listener
        return try {
            nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
            true
        } catch (_: Exception) {
            registrationListener = null
            false
        }
    }

    @Synchronized
    fun unregister() {
        val listener = registrationListener ?: return
        registrationListener = null
        runCatching { nsd.unregisterService(listener) }
    }
}
