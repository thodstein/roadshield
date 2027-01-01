package com.roadshield.app.data

import android.content.Context
import android.os.Build
import android.system.OsConstants
import com.roadshield.app.BuildConfig
import com.roadshield.app.runtime.VpnRuntime
import com.roadshield.app.vpn.LibboxRuntime
import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.ServerProtocol
import com.roadshield.core.network.singbox.SingboxConfigGenerator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import libbox.AutoRedirectHandler
import libbox.AutoRedirectSession
import libbox.BridgeOptions
import libbox.BridgeSession
import libbox.CommandServerHandler
import libbox.ConnectionOwner
import libbox.ExchangeContext
import libbox.InterfaceUpdateListener
import libbox.Libbox
import libbox.LocalDNSTransport
import libbox.NeighborUpdateListener
import libbox.NetworkInterfaceIterator
import libbox.Notification
import libbox.OverrideOptions
import libbox.PlatformInterface
import libbox.PlatformUser
import libbox.ShellSession
import libbox.StringIterator
import libbox.SystemProxyStatus
import libbox.TunOptions
import libbox.WIFIState
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.ServerSocket
import java.net.URLEncoder
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import libbox.NetworkInterface as LibboxNetworkInterface

/** Result of a real-protocol probe for one candidate outbound tag. */
data class ServerVetOutcome(
    val tag: String,
    /** Real HTTPS latency through the node (detectportal), milliseconds. */
    val delayMs: Long,
    /** Real HTTPS latency for Hugging Face through the node, or 0 when it failed. */
    val hfDelayMs: Long = 0L,
)

/** Raised when the ephemeral libbox probe instance cannot be started or reached. */
class ServerVetUnavailableException(
    message: String,
) : Exception(message)

/**
 * Validates candidate nodes with real sing-box protocol handshakes on-device.
 *
 * Runs an ephemeral headless libbox command server (mixed inbound + Clash API on loopback,
 * no TUN) and queries `/proxies/<tag>/delay` in parallel. This filters out nodes that accept
 * TCP via DPI/middleboxes but cannot complete Reality/TLS handshakes on the mobile network.
 */
class HeadlessServerVetter(
    private val context: Context,
) {
    private val json = Json { ignoreUnknownKeys = true }

    suspend fun vet(
        nodes: List<CustomServerNode>,
        timeoutMs: Long = 2600L,
        targetAlive: Int = 10,
        maxNodes: Int = 420,
        concurrency: Int = 24,
        probeUrl: String = "https://detectportal.firefox.com/canonical.html",
        hfUrl: String = "https://huggingface.co/",
    ): Map<String, ServerVetOutcome> =
        withContext(Dispatchers.IO) {
            val candidates =
                nodes
                    .asSequence()
                    .filter { it.protocol != ServerProtocol.WIREGUARD && it.isSingboxSafe() }
                    .distinctBy { it.outboundTag }
                    .take(maxNodes)
                    .toList()
            if (candidates.isEmpty()) return@withContext emptyMap()
            val mixedPort = pickFreePort()
            var clashPort = pickFreePort()
            if (clashPort == mixedPort) clashPort = pickFreePort()
            val token = UUID.randomUUID().toString().replace("-", "")
            val configJson =
                runCatching {
                    SingboxConfigGenerator(Json).buildProbeConfig(candidates, clashPort, mixedPort, token)
                }.getOrElse { err ->
                    throw ServerVetUnavailableException("probe config: ${err.javaClass.simpleName}")
                }
            runCatching { LibboxRuntime.ensureSetup(context, BuildConfig.VERSION_NAME) }.getOrElse { err ->
                throw ServerVetUnavailableException("setup: ${err.message ?: err.javaClass.simpleName}")
            }
            val platform = HeadlessPlatform()
            val handler =
                object : CommandServerHandler {
                    override fun connectSSHAgent(): Int = 0

                    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()

                    override fun serviceReload() {}

                    override fun serviceStop() {}

                    override fun setSystemProxyEnabled(enabled: Boolean) {}

                    override fun triggerNativeCrash() {}

                    override fun writeDebugMessage(message: String) {}
                }
            val server =
                runCatching { Libbox.newCommandServer(handler, platform) }.getOrElse { err ->
                    throw ServerVetUnavailableException("command server: ${err.message ?: err.javaClass.simpleName}")
                }
            try {
                runCatching {
                    server.startOrReloadService(
                        configJson,
                        OverrideOptions().apply { autoRedirect = false },
                    )
                }.getOrElse { err ->
                    throw ServerVetUnavailableException("start probe: ${err.message ?: err.javaClass.simpleName}")
                }
                val readyClient =
                    OkHttpClient
                        .Builder()
                        .connectTimeout(350, TimeUnit.MILLISECONDS)
                        .readTimeout(500, TimeUnit.MILLISECONDS)
                        .callTimeout(900, TimeUnit.MILLISECONDS)
                        .build()
                val readinessError = waitForClashApi(readyClient, clashPort, token)
                if (readinessError != null) {
                    throw ServerVetUnavailableException("clash api not ready on :$clashPort ($readinessError)")
                }
                val apiClient =
                    OkHttpClient
                        .Builder()
                        .connectTimeout(1000, TimeUnit.MILLISECONDS)
                        .readTimeout(timeoutMs + 2500, TimeUnit.MILLISECONDS)
                        .callTimeout(timeoutMs + 3500, TimeUnit.MILLISECONDS)
                        .build()
                val encodedProbeUrl = URLEncoder.encode(probeUrl, "UTF-8")
                val semaphore = Semaphore(concurrency)
                val alive = ConcurrentHashMap<String, Long>()
                val aliveCounter = AtomicInteger(0)
                coroutineScope {
                    candidates
                        .map { node ->
                            async {
                                if (aliveCounter.get() >= targetAlive) return@async
                                val tag = node.outboundTag
                                val delay =
                                    semaphore.withPermit {
                                        if (aliveCounter.get() >= targetAlive) return@withPermit -1L
                                        queryDelay(apiClient, clashPort, token, tag, timeoutMs, encodedProbeUrl)
                                    }
                                if (delay > 0L) {
                                    alive[tag] = delay
                                    aliveCounter.incrementAndGet()
                                }
                            }
                        }.awaitAll()
                }
                if (alive.isEmpty()) {
                    VpnRuntime.appendLog("vet: real-protocol scan checked ${candidates.size}, alive 0")
                    return@withContext emptyMap()
                }
                val encodedHfUrl = URLEncoder.encode(hfUrl, "UTF-8")
                val hfDelays = ConcurrentHashMap<String, Long>()
                coroutineScope {
                    alive.keys
                        .map { tag ->
                            async {
                                val hf =
                                    semaphore.withPermit {
                                        queryDelay(apiClient, clashPort, token, tag, 4500L, encodedHfUrl)
                                    }
                                if (hf > 0L) hfDelays[tag] = hf
                            }
                        }.awaitAll()
                }
                val result = LinkedHashMap<String, ServerVetOutcome>()
                alive.entries.sortedBy { it.value }.forEach { (tag, delay) ->
                    result[tag] = ServerVetOutcome(tag, delay, hfDelays[tag] ?: 0L)
                }
                VpnRuntime.appendLog(
                    "vet: real-protocol scan checked ${candidates.size}, alive ${alive.size}, hf ${hfDelays.size}",
                )
                result
            } finally {
                runCatching { server.closeService() }
                runCatching { server.close() }
            }
        }

    private fun pickFreePort(): Int {
        ServerSocket(0).use { socket ->
            socket.reuseAddress = true
            return socket.localPort
        }
    }

    private fun waitForClashApi(
        client: OkHttpClient,
        port: Int,
        token: String,
    ): String? {
        var lastError = "timeout"
        repeat(40) {
            val outcome =
                runCatching {
                    val request =
                        Request
                            .Builder()
                            .url("http://127.0.0.1:$port/version")
                            .header("Authorization", "Bearer $token")
                            .build()
                    client.newCall(request).execute().use { resp ->
                        if (resp.code == 200) {
                            null
                        } else {
                            "HTTP ${resp.code}"
                        }
                    }
                }.getOrElse { err ->
                    err.message ?: err.javaClass.simpleName
                }
            if (outcome == null) return null
            lastError = outcome
            Thread.sleep(150)
        }
        return lastError
    }

    private fun queryDelay(
        client: OkHttpClient,
        port: Int,
        token: String,
        tag: String,
        timeoutMs: Long,
        encodedUrl: String,
    ): Long {
        val encodedTag = URLEncoder.encode(tag, "UTF-8")
        val request =
            Request
                .Builder()
                .url("http://127.0.0.1:$port/proxies/$encodedTag/delay?timeout=$timeoutMs&url=$encodedUrl")
                .header("Authorization", "Bearer $token")
                .build()
        return runCatching {
            client.newCall(request).execute().use { resp ->
                if (!resp.isSuccessful) return@use -1L
                val body = resp.body?.string().orEmpty()
                json
                    .parseToJsonElement(body)
                    .jsonObject["delay"]
                    ?.jsonPrimitive
                    ?.content
                    ?.toLongOrNull()
                    ?: -1L
            }
        }.getOrDefault(-1L)
    }

    /** Minimal platform implementation: no TUN, no system UI, loopback-only probe traffic. */
    private class HeadlessPlatform : PlatformInterface {
        override fun autoDetectInterfaceControl(fd: Int) {}

        override fun cancelNotification(
            key: String?,
            userId: Int,
        ) {}

        override fun checkPlatformShell() {}

        override fun clearDNSCache() {}

        override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {}

        override fun closeNeighborMonitor(listener: NeighborUpdateListener?) {}

        override fun createAutoRedirect(
            token: ByteArray?,
            handler: AutoRedirectHandler?,
        ): AutoRedirectSession? = null

        override fun createBridge(options: BridgeOptions?): BridgeSession? = null

        override fun findConnectionOwner(
            ipProtocol: Int,
            sourceAddress: String?,
            sourcePort: Int,
            destinationAddress: String?,
            destinationPort: Int,
        ): ConnectionOwner = ConnectionOwner()

        override fun getInterfaces(): NetworkInterfaceIterator? = EmptyNetworkInterfaceIterator()

        override fun includeAllNetworks(): Boolean = false

        override fun localDNSTransport(): LocalDNSTransport =
            object : LocalDNSTransport {
                override fun raw(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q

                override fun exchange(
                    ctx: ExchangeContext,
                    message: ByteArray,
                ) {
                    runCatching { ctx.errnoCode(OsConstants.ENOSYS) }
                }

                override fun lookup(
                    ctx: ExchangeContext,
                    network: String,
                    domain: String,
                ) {
                    runCatching { ctx.errnoCode(OsConstants.ENOSYS) }
                }
            }

        override fun lookupSFTPServer(): String = ""

        override fun lookupUser(name: String?): PlatformUser =
            PlatformUser().apply {
                username = name.orEmpty()
            }

        override fun openShellSession(
            user: PlatformUser?,
            command: String?,
            args: StringIterator?,
            env: String?,
            rows: Int,
            cols: Int,
        ): ShellSession? = null

        override fun openTun(options: TunOptions): Int = throw IllegalStateException("headless vetter does not create a TUN")

        override fun readSystemSSHHostKey(): String = ""

        override fun readWIFIState(): WIFIState? = null

        override fun registerMyInterface(name: String?) {}

        override fun sendNotification(notification: Notification?) {}

        override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {}

        override fun startNeighborMonitor(listener: NeighborUpdateListener?) {}

        override fun tailscaleHostname(): String = ""

        override fun underNetworkExtension(): Boolean = false

        override fun usePlatformAutoDetectInterfaceControl(): Boolean = false

        override fun usePlatformAutoRedirect(): Boolean = false

        override fun usePlatformBridge(): Boolean = false

        override fun usePlatformShell(): Boolean = false
    }

    private class EmptyNetworkInterfaceIterator : NetworkInterfaceIterator {
        override fun hasNext(): Boolean = false

        override fun next(): LibboxNetworkInterface = LibboxNetworkInterface()
    }
}
