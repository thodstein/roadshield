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

    private var timeoutRunnable: Runnable? = null
    private var generation: Int = 0

    @Synchronized
    fun discover(
        timeoutMs: Long,
        onResult: (List<SyncPeer>) -> Unit,
    ) {
        stopDiscoveryInternal()
        val token = ++generation
        var delivered = false
        val finishOnce = { peers: List<SyncPeer> ->
            synchronized(this) {
                if (!delivered && token == generation) {
                    delivered = true
                    onResult(peers)
                }
            }
        }
        discovered.clear()
        val listener =
            object : NsdManager.DiscoveryListener {
                override fun onDiscoveryStarted(regType: String) = Unit

                override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                    if (token == generation) discovered.add(serviceInfo)
                }

                override fun onServiceLost(serviceInfo: NsdServiceInfo) = Unit

                override fun onDiscoveryStopped(serviceType: String) = Unit

                override fun onStartDiscoveryFailed(
                    serviceType: String,
                    errorCode: Int,
                ) {
                    stopDiscoveryInternal()
                    finishOnce(emptyList())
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
            finishOnce(emptyList())
            return
        }
        val runnable =
            Runnable {
                synchronized(this@SyncNsdManager) {
                    if (token != generation) return@Runnable
                    stopDiscoveryInternal()
                    val snapshot = synchronized(discovered) { discovered.toList().distinctBy { it.serviceName } }
                    mainHandler.postDelayed({
                        if (token == generation) {
                            resolveAll(snapshot, 0, mutableListOf(), token, finishOnce)
                        }
                    }, 150)
                }
            }
        timeoutRunnable = runnable
        mainHandler.postDelayed(runnable, timeoutMs)
    }

    private fun resolveAll(
        pending: List<NsdServiceInfo>,
        index: Int,
        peers: MutableList<SyncPeer>,
        token: Int,
        finishOnce: (List<SyncPeer>) -> Unit,
    ) {
        if (token != generation) return
        if (index >= pending.size) {
            finishOnce(peers.toList())
            return
        }
        val info = pending[index]
        val listener =
            object : NsdManager.ResolveListener {
                override fun onResolveFailed(
                    serviceInfo: NsdServiceInfo,
                    errorCode: Int,
                ) {
                    if (token == generation) resolveAll(pending, index + 1, peers, token, finishOnce)
                }

                override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                    if (token != generation) return
                    @Suppress("DEPRECATION")
                    val address = serviceInfo.host?.hostAddress
                    if (!address.isNullOrBlank() && serviceInfo.port > 0) {
                        peers.add(SyncPeer(serviceInfo.serviceName, address, serviceInfo.port))
                    }
                    resolveAll(pending, index + 1, peers, token, finishOnce)
                }
            }
        try {
            nsd.resolveService(info, listener)
        } catch (_: Exception) {
            resolveAll(pending, index + 1, peers, token, finishOnce)
        }
    }

    @Synchronized
    private fun stopDiscoveryInternal() {
        timeoutRunnable?.let { mainHandler.removeCallbacks(it) }
        timeoutRunnable = null
        val listener = discoveryListener ?: return
        discoveryListener = null
        runCatching { nsd.stopServiceDiscovery(listener) }
    }

    @Synchronized
    fun stopDiscovery() {
        generation++
        stopDiscoveryInternal()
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
