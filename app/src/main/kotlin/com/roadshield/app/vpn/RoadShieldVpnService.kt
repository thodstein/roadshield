package com.roadshield.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import com.roadshield.app.BuildConfig
import com.roadshield.app.MainActivity
import com.roadshield.app.R
import com.roadshield.app.data.RoadShieldRepository
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.runtime.VpnRuntime
import com.roadshield.app.widget.RoadShieldWidgetProvider
import com.roadshield.core.health.PacServer
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.pac.PacGenerator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import libbox.AutoRedirectHandler
import libbox.AutoRedirectSession
import libbox.BridgeOptions
import libbox.BridgeSession
import libbox.CommandServer
import libbox.CommandServerHandler
import libbox.ConnectionOwner
import libbox.ExchangeContext
import libbox.InterfaceUpdateListener
import libbox.Libbox
import libbox.LocalDNSTransport
import libbox.NeighborUpdateListener
import libbox.NetworkInterfaceIterator
import libbox.OverrideOptions
import libbox.PlatformInterface
import libbox.PlatformUser
import libbox.RoutePrefixIterator
import libbox.ShellSession
import libbox.StringIterator
import libbox.SystemProxyStatus
import libbox.TunOptions
import libbox.WIFIState
import org.koin.android.ext.android.inject
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface as JavaNetworkInterface
import libbox.NetworkInterface as LibboxNetworkInterface

/**
 * RoadShield VPN service backed by the real sing-box libbox core (AmneziaWG + VLESS/WS build):
 * owns the TUN interface (created in [openTun] from libbox TunOptions), foreground notification,
 * libbox CommandServer lifecycle, PAC server for Hotspot Proxy Share and traffic stats.
 */
class RoadShieldVpnService :
    VpnService(),
    PlatformInterface {
    private val repository: RoadShieldRepository by inject()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var statsJob: Job? = null
    private var watchdogJob: Job? = null

    /** Set by disconnect/stop/fail; a connect coroutine that acquires the lock afterwards aborts. */
    @Volatile
    private var serviceStopping: Boolean = false

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var pacServer: PacServer? = null

    @Volatile
    private var commandServer: CommandServer? = null

    @Volatile
    private var interfaceListener: InterfaceUpdateListener? = null

    @Volatile
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var excludedPackages: List<String> = emptyList()

    @Volatile
    private var lastConfigJson: String? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        when (intent?.action) {
            ACTION_CONNECT -> handleConnect(intent)
            ACTION_DISCONNECT -> handleDisconnect()
            ACTION_FIX -> handleFix()
            ACTION_RETEST_NODE -> handleRetestNode()
            // Always-on VPN (P3.14): the system starts the service with the platform action
            // (or a null intent after a sticky restart) and expects an active tunnel.
            null, "android.net.VpnService" -> handleAlwaysOnStart()
        }
        return START_STICKY
    }

    /**
     * Always-on VPN / sticky restart (P3.14): Android starts the service without ACTION_CONNECT,
     * so ask the repository to prepare the runtime config and connect using the saved profile.
     */
    private fun handleAlwaysOnStart() {
        if (serviceStopping) return
        if (commandServer != null) return
        if (VpnRuntime.state.value == ConnectionState.CONNECTED || VpnRuntime.state.value == ConnectionState.CONNECTING) return
        scope.launch {
            runCatching {
                VpnRuntime.appendLog("vpn: always-on start requested")
                repository.connect()
            }.onFailure { err ->
                VpnRuntime.appendLog("vpn: always-on start failed (${err.javaClass.simpleName})")
            }
        }
    }

    private fun handleConnect(intent: Intent) {
        startForegroundCompat(buildNotification("Подключение…", "Поиск маршрута"))
        val configPath = intent.getStringExtra(EXTRA_CONFIG_PATH)
        val profileJson = intent.getStringExtra(EXTRA_PROFILE_JSON)
        val requestedChannel = intent.getStringExtra(EXTRA_ACTIVE_CHANNEL).orEmpty().ifBlank { "WARP + AmneziaWG → Cloudflare Worker" }
        val requestedLatency = intent.getLongExtra(EXTRA_ACTIVE_LATENCY_MS, -1L).takeIf { it >= 0L }
        if (configPath == null || profileJson == null) {
            VpnRuntime.setState(ConnectionState.CONNECTING)
            failAndStop("Не передана конфигурация sing-box")
            return
        }
        val profile = runCatching { json.decodeFromString(RoadShieldProfile.serializer(), profileJson) }.getOrNull()
        if (profile == null) {
            VpnRuntime.setState(ConnectionState.CONNECTING)
            failAndStop("Некорректный профиль RoadShield")
            return
        }
        val configFile = java.io.File(configPath)
        val configJson = runCatching { configFile.readText() }.getOrNull()
        // The generated config contains runtime secrets; keep it in memory only, never on disk.
        runCatching { configFile.delete() }
        if (configJson == null) {
            if (commandServer != null) {
                // A duplicate start intent can arrive after the first one consumed its config file.
                VpnRuntime.appendLog("vpn: duplicate connect ignored (config already consumed)")
                if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
                    updateNotification("Подключено", "Активный канал: $requestedChannel")
                }
                return
            }
            VpnRuntime.setState(ConnectionState.CONNECTING)
            failAndStop("Файл конфигурации sing-box не найден")
            return
        }
        if (commandServer != null && configJson == lastConfigJson) {
            VpnRuntime.appendLog("vpn: duplicate connect ignored (same config)")
            if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
                updateNotification("Подключено", "Активный канал: $requestedChannel")
            }
            return
        }
        excludedPackages = profile.excludedPackages
        serviceStopping = false
        VpnRuntime.setState(ConnectionState.CONNECTING)
        VpnRuntime.appendLog(
            "vpn: starting libbox (${configJson.length} bytes, excluded=${profile.excludedPackages.size}, channel=$requestedChannel)",
        )
        scope.launch(Dispatchers.IO) {
            connectMutex.withLock {
                if (serviceStopping) {
                    VpnRuntime.appendLog("vpn: connect aborted, service is stopping")
                    return@withLock
                }
                val previousServer = commandServer
                if (previousServer != null) {
                    commandServer = null
                    runCatching { previousServer.closeService() }
                    runCatching { previousServer.close() }
                }
                try {
                    startLibbox(configJson)
                } catch (err: Throwable) {
                    VpnRuntime.appendLog("vpn: libbox start failed: ${err.javaClass.simpleName}: ${err.message}")
                    failAndStop("Ошибка запуска sing-box: ${err.message ?: err.javaClass.simpleName}")
                    return@withLock
                }
                lastConfigJson = configJson
                VpnRuntime.resetTraffic()
                VpnRuntime.setActiveChannel(requestedChannel, requestedLatency)
                VpnRuntime.setActiveProxyPort(if (profile.routingMode == RoutingMode.DNS_ONLY) null else profile.hotspot.proxyPort)
                VpnRuntime.setState(ConnectionState.CONNECTED)
                VpnRuntime.appendLog(
                    "vpn: libbox started ($requestedChannel, proxyPort=${if (profile.routingMode == RoutingMode.DNS_ONLY) "none" else profile.hotspot.proxyPort})",
                )
                val statusLabel = if (requestedLatency != null) "$requestedChannel • $requestedLatency мс" else requestedChannel
                updateNotification("Подключено", "Активный канал: $statusLabel")
                RoadShieldWidgetProvider.updateAll(this@RoadShieldVpnService)
                startPacServerIfNeeded(profile)
                startStatsLoop(statusLabel)
                startWatchdogLoop(profile)
                if (profile.routingMode != RoutingMode.DNS_ONLY) {
                    scope.launch(Dispatchers.IO) {
                        delay(700L)
                        val secret =
                            repository.profile.value.clashApiSecret
                                .ifBlank { profile.clashApiSecret }
                        if (secret.isBlank()) return@launch
                        runCatching {
                            val clash =
                                com.roadshield.app.data
                                    .ClashApiClient(CLASH_API_PORT, secret)
                            clash.testGroup("primary-auto-out")
                            clash.testGroup("non-worker-auto-out")
                            if (repository.profile.value.mesh.enabled) clash.testGroup("mesh-auto-out")
                            VpnRuntime.appendLog("vpn: initial urltest retest done")
                        }
                    }
                }
            }
        }
    }

    private fun startLibbox(configJson: String) {
        if (LibboxRuntime.ensureSetup(this, BuildConfig.VERSION_NAME)) {
            VpnRuntime.appendLog("vpn: libbox setup ok")
        }
        val handler =
            object : CommandServerHandler {
                override fun connectSSHAgent(): Int = 0

                override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()

                override fun serviceReload() {}

                override fun serviceStop() {}

                override fun setSystemProxyEnabled(enabled: Boolean) {}

                override fun triggerNativeCrash() {}

                override fun writeDebugMessage(message: String) {
                    VpnRuntime.appendLog("libbox: $message")
                }
            }
        val server = Libbox.newCommandServer(handler, this)
        try {
            server.start()
            VpnRuntime.appendLog("vpn: command server started")
            // Never pass null here: libbox v1.15 dereferences OverrideOptions without a nil check.
            val overrideOptions =
                OverrideOptions().apply {
                    autoRedirect = false
                    excludePackage = StringListIterator(excludedPackages)
                }
            server.startOrReloadService(configJson, overrideOptions)
            VpnRuntime.appendLog("vpn: libbox service started")
            commandServer = server
        } catch (err: Throwable) {
            runCatching { server.closeService() }
            runCatching { server.close() }
            throw err
        }
    }

    private fun startPacServerIfNeeded(profile: RoadShieldProfile) {
        if (!profile.hotspotEnabled) return
        if (pacServer != null) return
        val generator = PacGenerator()
        val pacConfig = PacGenerator.fromProfile(profile)
        val server =
            PacServer(
                port = profile.hotspot.pacPort,
                bindHost = "0.0.0.0",
                pacProvider = { generator.generate(pacConfig) },
            )
        val started = runCatching { server.start() }.isSuccess
        if (started) {
            pacServer = server
            VpnRuntime.appendLog("pac: server listening on :${profile.hotspot.pacPort}/proxy.pac")
        } else {
            VpnRuntime.appendLog("pac: failed to bind port ${profile.hotspot.pacPort}")
        }
    }

    private fun startStatsLoop(channelLabel: String) {
        statsJob?.cancel()
        val uid = Process.myUid()
        var lastRx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
        var lastTx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
        statsJob =
            scope.launch {
                while (true) {
                    delay(2_000)
                    val rx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
                    val tx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
                    if (rx >= lastRx && tx >= lastTx) {
                        val txDelta = tx - lastTx
                        val rxDelta = rx - lastRx
                        VpnRuntime.updateTraffic(txDelta, rxDelta, intervalSeconds = 2L)
                        if (txDelta > 0L || rxDelta > 0L) {
                            repository.recordTrafficDelta(txDelta, rxDelta)
                        }
                    }
                    lastRx = rx
                    lastTx = tx
                    if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
                        updateNotification("Подключено", channelLabel)
                    }
                }
            }
    }

    /**
     * Proactive stability loop. The secret and settings are read from the live repository
     * profile (the Intent profile is sanitized and has an empty Clash secret). Escalation
     * ladder: lightweight delay probe -> urltest group re-measure -> live selector repair ->
     * heal use case -> full pool refresh + clean reconnect. DNS-only mode has no proxy groups
     * and is skipped here (its health is checked by the repository's DNS probe).
     */
    private fun startWatchdogLoop(initialProfile: RoadShieldProfile) {
        watchdogJob?.cancel()
        if (!initialProfile.watchdogEnabled) return
        watchdogJob =
            scope.launch(Dispatchers.IO) {
                var failures = 0
                var lastFullFixMs = 0L
                while (true) {
                    val liveProfile = repository.profile.value
                    delay(
                        com.roadshield.app.data.ConnectionStabilityPolicy
                            .intervalMs(liveProfile.dataSaverEnabled),
                    )
                    if (VpnRuntime.state.value != ConnectionState.CONNECTED) continue
                    if (liveProfile.routingMode == RoutingMode.DNS_ONLY) continue
                    val secret = liveProfile.clashApiSecret
                    if (secret.isBlank()) continue
                    val clash =
                        com.roadshield.app.data
                            .ClashApiClient(CLASH_API_PORT, secret)
                    val primaryDelay = clash.probeDelay(GROUP_PRIMARY)
                    if (com.roadshield.app.data.ConnectionStabilityPolicy
                            .classifyDelay(primaryDelay) !=
                        com.roadshield.app.data.ConnectionStabilityPolicy.Probe.DEAD
                    ) {
                        if (failures > 0) {
                            VpnRuntime.appendLog("watchdog: route healthy again (${primaryDelay}ms)")
                        }
                        failures = 0
                        continue
                    }
                    failures++
                    if (!com.roadshield.app.data.ConnectionStabilityPolicy
                            .shouldRetestGroups(failures)
                    ) {
                        continue
                    }
                    VpnRuntime.appendLog("watchdog: degraded route (fail=$failures), re-measuring groups")
                    val groups =
                        buildList {
                            add(GROUP_PRIMARY)
                            add(GROUP_NON_WORKER)
                            if (liveProfile.mesh.enabled) add(GROUP_MESH_AUTO)
                        }
                    groups.forEach { group -> runCatching { clash.testGroup(group) } }
                    delay(com.roadshield.app.data.ConnectionStabilityPolicy.GROUP_SETTLE_MS)
                    val recheck = clash.probeDelay(GROUP_PRIMARY)
                    if (com.roadshield.app.data.ConnectionStabilityPolicy
                            .classifyDelay(recheck) !=
                        com.roadshield.app.data.ConnectionStabilityPolicy.Probe.DEAD
                    ) {
                        failures = 0
                        VpnRuntime.appendLog("watchdog: recovered via seamless urltest switch")
                        continue
                    }
                    // Live repair of service selectors pinned to a dead custom node.
                    runCatching { repairDeadSelectors(clash) }
                    val afterRepair = clash.probeDelay(GROUP_PRIMARY)
                    if (com.roadshield.app.data.ConnectionStabilityPolicy
                            .classifyDelay(afterRepair) !=
                        com.roadshield.app.data.ConnectionStabilityPolicy.Probe.DEAD
                    ) {
                        failures = 0
                        VpnRuntime.appendLog("watchdog: recovered via live selector switch")
                        continue
                    }
                    if (!com.roadshield.app.data.ConnectionStabilityPolicy
                            .shouldEscalate(failures)
                    ) {
                        continue
                    }
                    val now = System.currentTimeMillis()
                    if (now - lastFullFixMs < com.roadshield.app.data.ConnectionStabilityPolicy.FULL_HEAL_COOLDOWN_MS) continue
                    lastFullFixMs = now
                    VpnRuntime.appendLog("watchdog: triggering heal connection")
                    val healed = runCatching { repository.fixConnection() }.getOrNull()
                    val greenCount =
                        healed?.health?.count {
                            it.status == com.roadshield.core.health.HealthStatus.GREEN
                        } ?: 0
                    val yellowCount =
                        healed?.health?.count {
                            it.status == com.roadshield.core.health.HealthStatus.YELLOW
                        } ?: 0
                    val totalCount = healed?.health?.size ?: 0
                    if (healed == null ||
                        com.roadshield.app.data.ConnectionStabilityPolicy
                            .shouldRecoverFromHealth(greenCount, yellowCount, totalCount)
                    ) {
                        VpnRuntime.appendLog("watchdog: heal did not restore traffic, refreshing pool")
                        runCatching { repository.recoverTunnelIfUnhealthy("watchdog: нет рабочего канала") }
                    }
                }
            }
    }

    /**
     * Moves service selectors whose explicit custom-node selection is dead back to their
     * auto group. Selectors already on an auto group are left to urltest. The YouTube/media
     * selectors never accept the Worker/primary group, so their fallback is the non-Worker
     * auto group.
     */
    private fun repairDeadSelectors(clash: com.roadshield.app.data.ClashApiClient) {
        val serviceGroups =
            listOf(
                "telegram-out" to GROUP_PRIMARY,
                "claude-out" to GROUP_PRIMARY,
                "ai-general-out" to GROUP_PRIMARY,
                "huggingface-out" to GROUP_NON_WORKER,
                "youtube-out" to GROUP_NON_WORKER,
                "dev-cloud-out" to GROUP_NON_WORKER,
                "media-travel-out" to GROUP_NON_WORKER,
            )
        serviceGroups.forEach { (group, autoGroup) ->
            val current = clash.currentNode(group) ?: return@forEach
            if (!current.startsWith("custom-")) return@forEach
            val delay = clash.probeDelay(current, timeoutMs = 2_500)
            if (delay != null && delay > 0) return@forEach
            val members = clash.groupMembers(group)
            val target =
                autoGroup.takeIf { it in members }
                    ?: members.firstOrNull { it.endsWith("-auto-out") }
                    ?: return@forEach
            if (clash.selectNode(group, target)) {
                VpnRuntime.appendLog("watchdog: $group moved $current -> $target")
            }
        }
    }

    private fun handleFix() {
        scope.launch {
            val result = repository.fixConnection()
            VpnRuntime.appendLog("fix: ${result.message}")
        }
    }

    private fun handleRetestNode() {
        scope.launch(Dispatchers.IO) {
            val profile = repository.profile.value
            val secret = profile.clashApiSecret
            if (secret.isBlank()) return@launch
            val clash =
                com.roadshield.app.data
                    .ClashApiClient(CLASH_API_PORT, secret)
            buildList {
                add(GROUP_PRIMARY)
                add(GROUP_NON_WORKER)
                if (profile.mesh.enabled) add(GROUP_MESH_AUTO)
            }.forEach { grp -> runCatching { clash.testGroup(grp) } }
            VpnRuntime.appendLog("vpn: node retest triggered from notification")
            if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
                val label = VpnRuntime.activeChannel.value.ifBlank { "Активный туннель" }
                updateNotification("Подключено", label)
            }
        }
    }

    private fun handleDisconnect() {
        serviceStopping = true
        repository.flushTrafficStats()
        statsJob?.cancel()
        statsJob = null
        watchdogJob?.cancel()
        watchdogJob = null
        lastConfigJson = null
        val server = commandServer
        commandServer = null
        if (server != null) {
            runCatching { server.closeService() }
            runCatching { server.close() }
        }
        pacServer?.stop()
        pacServer = null
        repository.stopMasqueSidecar()
        runCatching { tunInterface?.close() }
        tunInterface = null
        VpnRuntime.setActiveChannel("")
        VpnRuntime.setState(ConnectionState.DISCONNECTED)
        RoadShieldWidgetProvider.updateAll(this)
        VpnRuntime.appendLog("vpn: disconnected")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun failAndStop(message: String) {
        serviceStopping = true
        lastConfigJson = null
        repository.stopMasqueSidecar()
        VpnRuntime.appendLog("vpn: $message")
        VpnRuntime.setError(message)
        RoadShieldWidgetProvider.updateAll(this)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        handleDisconnect()
        super.onRevoke()
    }

    override fun onDestroy() {
        repository.flushTrafficStats()
        statsJob?.cancel()
        watchdogJob?.cancel()
        lastConfigJson = null
        val server = commandServer
        commandServer = null
        if (server != null) {
            runCatching { server.closeService() }
            runCatching { server.close() }
        }
        pacServer?.stop()
        pacServer = null
        repository.stopMasqueSidecar()
        runCatching { tunInterface?.close() }
        tunInterface = null
        if (VpnRuntime.state.value != ConnectionState.DISCONNECTED) {
            VpnRuntime.setState(ConnectionState.DISCONNECTED)
        }
        RoadShieldWidgetProvider.updateAll(this)
        scope.cancel()
        super.onDestroy()
    }

    // --- libbox.PlatformInterface: TUN creation and optional platform hooks ---

    override fun openTun(options: TunOptions): Int {
        if (prepare(this) != null) throw IllegalStateException("android: missing vpn permission")
        val mtu = if (options.mtu > 0) options.mtu else 1400
        // Matches SagerNet/sing-box-for-android VPNService.openTun: do not call setBlocking(false).
        val builder =
            Builder()
                .setSession("RoadShield")
                .setMtu(mtu)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { builder.setMetered(false) }
        }
        var hasV4 = false
        var hasV6 = false
        forEachRoute(options.inet4Address) { prefix ->
            if (runCatching { builder.addAddress(prefix.address(), prefix.prefix()) }.isSuccess) {
                hasV4 = true
            }
        }
        forEachRoute(options.inet6Address) { prefix ->
            if (runCatching { builder.addAddress(prefix.address(), prefix.prefix()) }.isSuccess) {
                hasV6 = true
            }
        }
        if (!hasV4) {
            builder.addAddress("172.19.0.1", 30)
            hasV4 = true
        }
        var dnsCount = 0
        forEachString(options.dnsServerAddress) { dns ->
            dnsCount++
            runCatching { builder.addDnsServer(dns) }
        }
        if (dnsCount == 0) {
            builder.addDnsServer("172.19.0.2")
        }
        var hasV4Route = false
        var hasV6Route = false
        if (options.autoRoute) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                hasV4Route = addRoutesApi33(builder, options.inet4RouteAddress)
                if (!hasV4Route && hasV4) {
                    runCatching { builder.addRoute("0.0.0.0", 0) }
                }
                hasV6Route = addRoutesApi33(builder, options.inet6RouteAddress)
                if (!hasV6Route && !hasV4Route && hasV6) {
                    runCatching { builder.addRoute("::", 0) }
                }
                excludeRoutesApi33(builder, options.inet4RouteExcludeAddress)
                excludeRoutesApi33(builder, options.inet6RouteExcludeAddress)
            } else {
                forEachRoute(options.inet4RouteAddress) { prefix ->
                    if (runCatching { builder.addRoute(prefix.address(), prefix.prefix()) }.isSuccess) {
                        hasV4Route = true
                    }
                }
                forEachRoute(options.inet4RouteRange) { prefix ->
                    if (runCatching { builder.addRoute(prefix.address(), prefix.prefix()) }.isSuccess) {
                        hasV4Route = true
                    }
                }
                forEachRoute(options.inet6RouteAddress) { prefix ->
                    if (runCatching { builder.addRoute(prefix.address(), prefix.prefix()) }.isSuccess) {
                        hasV6Route = true
                    }
                }
                forEachRoute(options.inet6RouteRange) { prefix ->
                    if (runCatching { builder.addRoute(prefix.address(), prefix.prefix()) }.isSuccess) {
                        hasV6Route = true
                    }
                }
                if (!hasV4Route && !hasV6Route) {
                    runCatching { builder.addRoute("0.0.0.0", 0) }
                    if (hasV6) runCatching { builder.addRoute("::", 0) }
                }
            }
        }
        var allowedCount = 0
        forEachString(options.includePackage) { pkg ->
            if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) allowedCount++
        }
        if (allowedCount > 0) {
            runCatching { builder.allowBypass() }
        } else {
            val disallowed = LinkedHashSet<String>(excludedPackages)
            forEachString(options.excludePackage) { disallowed += it }
            // Keep our own app outside TUN so direct IP audits, feed discovery and node probes never
            // loop through the proxy. The runtime TUN stack is pure gVisor (userspace), so it does
            // not rely on kernel routing of a local listener from this package.
            disallowed += packageName
            disallowed.forEach { pkg -> runCatching { builder.addDisallowedApplication(pkg) } }
        }
        val pfd = builder.establish() ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
        runCatching { tunInterface?.close() }
        tunInterface = pfd
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val underlying = cm?.let { resolveDefaultNetwork(it) }
        if (underlying != null) {
            runCatching { setUnderlyingNetworks(arrayOf(underlying)) }
        }
        VpnRuntime.appendLog(
            "vpn: tun established fd=${pfd.fd} mtu=$mtu v4=$hasV4 v6=$hasV6 r4=$hasV4Route r6=$hasV6Route dns=$dnsCount underlying=${underlying != null}",
        )
        return pfd.fd
    }

    private fun addRoutesApi33(
        builder: Builder,
        iterator: RoutePrefixIterator?,
    ): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        var added = false
        forEachRoute(iterator) { prefix ->
            val ok =
                runCatching {
                    val inet = InetAddress.getByName(prefix.address())
                    builder.addRoute(IpPrefix(inet, prefix.prefix()))
                }.isSuccess
            if (ok) added = true
        }
        return added
    }

    private fun excludeRoutesApi33(
        builder: Builder,
        iterator: RoutePrefixIterator?,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        forEachRoute(iterator) { prefix ->
            runCatching {
                val inet = InetAddress.getByName(prefix.address())
                builder.excludeRoute(IpPrefix(inet, prefix.prefix()))
            }
        }
    }

    private fun forEachRoute(
        iterator: RoutePrefixIterator?,
        action: (libbox.RoutePrefix) -> Unit,
    ) {
        if (iterator == null) return
        while (iterator.hasNext()) {
            action(iterator.next())
        }
    }

    private fun forEachString(
        iterator: StringIterator?,
        action: (String) -> Unit,
    ) {
        if (iterator == null) return
        while (iterator.hasNext()) {
            iterator.next()?.let(action)
        }
    }

    override fun autoDetectInterfaceControl(fd: Int) {
        runCatching { protect(fd) }
    }

    override fun cancelNotification(
        key: String?,
        userId: Int,
    ) {}

    override fun checkPlatformShell() {}

    override fun clearDNSCache() {}

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        interfaceListener = null
        val callback = defaultNetworkCallback
        defaultNetworkCallback = null
        if (callback != null) {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm != null) runCatching { cm.unregisterNetworkCallback(callback) }
        }
    }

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

    override fun getInterfaces(): NetworkInterfaceIterator? {
        val result = mutableListOf<LibboxNetworkInterface>()
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return LibboxNetworkInterfaceIterator(result)
            val allNetworks = runCatching { cm.allNetworks }.getOrNull().orEmpty()
            val allJavaIfaces = runCatching { JavaNetworkInterface.getNetworkInterfaces()?.toList() }.getOrNull().orEmpty()
            // Matches SagerNet/sing-box-for-android PlatformInterfaceWrapper.getInterfaces:
            // emit only real Android Networks with LinkProperties + NetworkCapabilities and valid OsConstants flags.
            for (network in allNetworks) {
                val lp = runCatching { cm.getLinkProperties(network) }.getOrNull() ?: continue
                val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                val name = lp.interfaceName ?: continue
                if (name.isBlank() || name == "RoadShield-TUN") continue
                val nif = allJavaIfaces.firstOrNull { it.name == name } ?: continue
                val addresses = mutableListOf<String>()
                runCatching {
                    nif.interfaceAddresses.forEach { ifaceAddress ->
                        val addr = ifaceAddress.address ?: return@forEach
                        val host = addr.hostAddress?.substringBefore('%') ?: return@forEach
                        if (host.isBlank()) return@forEach
                        val maxBits = if (addr is Inet6Address) 128 else 32
                        val prefix = ifaceAddress.networkPrefixLength.toInt()
                        if (prefix in 0..maxBits) addresses += "$host/$prefix"
                    }
                }
                if (addresses.isEmpty()) continue
                var flags = 0
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
                }
                if (runCatching { nif.isLoopback }.getOrDefault(false)) flags = flags or OsConstants.IFF_LOOPBACK
                if (runCatching { nif.isPointToPoint }.getOrDefault(false)) flags = flags or OsConstants.IFF_POINTOPOINT
                if (runCatching { nif.supportsMulticast() }.getOrDefault(false)) flags = flags or OsConstants.IFF_MULTICAST
                val entry = LibboxNetworkInterface()
                entry.setIndex(runCatching { nif.index }.getOrDefault(0))
                entry.setMTU(runCatching { nif.mtu }.getOrDefault(1500))
                entry.setName(name)
                entry.setAddresses(StringListIterator(addresses))
                entry.setFlags(flags)
                entry.setType(
                    when {
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                        else -> Libbox.InterfaceTypeOther
                    },
                )
                val dnsServers = lp.dnsServers.mapNotNull { it.hostAddress?.substringBefore('%') }
                entry.setDNSServer(StringListIterator(dnsServers))
                val searchDomains =
                    lp.domains
                        ?.split(Regex("""[,\s]+"""))
                        ?.filter { it.isNotEmpty() }
                        .orEmpty()
                entry.setDNSSearchDomain(StringListIterator(searchDomains))
                val gateways =
                    lp.routes
                        .filter { it.isDefaultRoute }
                        .mapNotNull { it.gateway }
                        .filterNot { it.isAnyLocalAddress }
                        .mapNotNull { it.hostAddress?.substringBefore('%') }
                entry.setGateway(StringListIterator(gateways))
                entry.setMetered(!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED))
                result += entry
            }
        } catch (_: Throwable) {
            // Interface enumeration is best-effort; core falls back to direct dialing.
        }
        return LibboxNetworkInterfaceIterator(result)
    }

    override fun includeAllNetworks(): Boolean = false

    private val dnsExecutor =
        java.util.concurrent.Executors
            .newCachedThreadPool()

    override fun localDNSTransport(): LocalDNSTransport =
        object : LocalDNSTransport {
            override fun raw(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q

            override fun exchange(
                ctx: ExchangeContext,
                message: ByteArray,
            ) {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                    ctx.errnoCode(OsConstants.ENOSYS)
                    return
                }
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                val targetNetwork = cm?.let(::resolveDefaultNetwork)
                val cancelSignal = CancellationSignal()
                runCatching { ctx.onCancel { cancelSignal.cancel() } }
                try {
                    DnsResolver.getInstance().rawQuery(
                        targetNetwork,
                        message,
                        DnsResolver.FLAG_EMPTY,
                        dnsExecutor,
                        cancelSignal,
                        object : DnsResolver.Callback<ByteArray> {
                            override fun onAnswer(
                                answer: ByteArray,
                                rcode: Int,
                            ) {
                                runCatching { ctx.rawSuccess(answer) }
                            }

                            override fun onError(error: DnsResolver.DnsException) {
                                runCatching { ctx.errorCode(OsConstants.EIO) }
                            }
                        },
                    )
                } catch (_: Throwable) {
                    runCatching { ctx.errorCode(OsConstants.EIO) }
                }
            }

            override fun lookup(
                ctx: ExchangeContext,
                network: String,
                domain: String,
            ) {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                    ctx.errnoCode(OsConstants.ENOSYS)
                    return
                }
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                val targetNetwork = cm?.let(::resolveDefaultNetwork)
                val cancelSignal = CancellationSignal()
                runCatching { ctx.onCancel { cancelSignal.cancel() } }
                val type =
                    when (network.lowercase()) {
                        "ip4" -> DnsResolver.TYPE_A
                        "ip6" -> DnsResolver.TYPE_AAAA
                        else -> DnsResolver.TYPE_A
                    }
                try {
                    DnsResolver.getInstance().query(
                        targetNetwork,
                        domain,
                        type,
                        DnsResolver.FLAG_EMPTY,
                        dnsExecutor,
                        cancelSignal,
                        object : DnsResolver.Callback<MutableList<InetAddress>> {
                            override fun onAnswer(
                                answer: MutableList<InetAddress>,
                                rcode: Int,
                            ) {
                                val joined = answer.mapNotNull { it.hostAddress }.joinToString(" ")
                                runCatching {
                                    if (joined.isBlank()) ctx.errorCode(0) else ctx.success(joined)
                                }
                            }

                            override fun onError(error: DnsResolver.DnsException) {
                                runCatching { ctx.errorCode(OsConstants.EIO) }
                            }
                        },
                    )
                } catch (_: Throwable) {
                    runCatching { ctx.errorCode(OsConstants.EIO) }
                }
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

    override fun readSystemSSHHostKey(): String = ""

    override fun readWIFIState(): WIFIState? = null

    override fun registerMyInterface(name: String?) {}

    override fun sendNotification(notification: libbox.Notification?) {}

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        interfaceListener = listener
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm == null) {
            runCatching { listener?.updateDefaultInterface("", -1, false, false) }
            return
        }
        defaultNetworkCallback?.let { previous -> runCatching { cm.unregisterNetworkCallback(previous) } }
        val callback =
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    publishDefaultInterface(cm)
                }

                override fun onCapabilitiesChanged(
                    network: Network,
                    networkCapabilities: NetworkCapabilities,
                ) {
                    publishDefaultInterface(cm)
                }

                override fun onLinkPropertiesChanged(
                    network: Network,
                    linkProperties: LinkProperties,
                ) {
                    publishDefaultInterface(cm)
                }

                override fun onLost(network: Network) {
                    publishDefaultInterface(cm)
                }
            }
        defaultNetworkCallback = callback
        val request =
            NetworkRequest
                .Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
        runCatching { cm.registerNetworkCallback(request, callback) }
        publishDefaultInterface(cm)
    }

    private fun resolveDefaultNetwork(cm: ConnectivityManager): Network? {
        val active = runCatching { cm.activeNetwork }.getOrNull()
        val activeCaps = active?.let { runCatching { cm.getNetworkCapabilities(it) }.getOrNull() }
        if (active != null && activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true) {
            return active
        }
        val candidates = runCatching { cm.allNetworks }.getOrNull().orEmpty()
        var fallback: Network? = null
        for (network in candidates) {
            val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val lp = runCatching { cm.getLinkProperties(network) }.getOrNull()
            val iface = lp?.interfaceName.orEmpty()
            if (iface.isNotBlank() && iface != "RoadShield-TUN" && !iface.startsWith("tun")) {
                return network
            }
            if (fallback == null) fallback = network
        }
        return fallback ?: active
    }

    private fun publishDefaultInterface(cm: ConnectivityManager) {
        try {
            val listener = interfaceListener ?: return
            val network = resolveDefaultNetwork(cm)
            if (network == null) {
                runCatching { setUnderlyingNetworks(null) }
                runCatching { listener.updateDefaultInterface("", -1, false, false) }
                return
            }
            if (tunInterface != null) {
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
            }
            val properties = runCatching { cm.getLinkProperties(network) }.getOrNull()
            val name = properties?.interfaceName.orEmpty()
            val index =
                if (name.isBlank()) {
                    -1
                } else {
                    runCatching { JavaNetworkInterface.getByName(name)?.index }.getOrNull() ?: -1
                }
            val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
            val metered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
            val path =
                when {
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "cellular"
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "ethernet"
                    else -> "other"
                }
            runCatching { listener.updateDefaultInterface(name, index, metered, false) }
            runCatching { listener.updateNetworkPath(path) }
        } catch (_: Throwable) {
            // ConnectivityManager callbacks must never crash the VPN service on OEM quirks.
        }
    }

    private fun classifyInterfaceType(name: String): Int {
        val lower = name.lowercase()
        return when {
            lower.startsWith("wlan") || lower.startsWith("swlan") || lower.contains("wifi") -> Libbox.InterfaceTypeWIFI
            lower.startsWith("rmnet") || lower.startsWith("ccmni") || lower.contains("cellular") -> Libbox.InterfaceTypeCellular
            lower.startsWith("eth") || lower.startsWith("en") -> Libbox.InterfaceTypeEthernet
            else -> Libbox.InterfaceTypeOther
        }
    }

    private class StringListIterator(
        private val values: List<String>,
    ) : StringIterator {
        private var index = 0

        override fun hasNext(): Boolean = index < values.size

        override fun len(): Int = values.size

        override fun next(): String =
            if (index < values.size) {
                values[index++]
            } else {
                ""
            }
    }

    private class LibboxNetworkInterfaceIterator(
        private val values: List<LibboxNetworkInterface>,
    ) : NetworkInterfaceIterator {
        private var index = 0

        override fun hasNext(): Boolean = index < values.size

        override fun next(): LibboxNetworkInterface =
            if (index < values.size) {
                values[index++]
            } else {
                LibboxNetworkInterface()
            }
    }

    override fun startNeighborMonitor(listener: NeighborUpdateListener?) {}

    override fun tailscaleHostname(): String = ""

    override fun underNetworkExtension(): Boolean = false

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun usePlatformAutoRedirect(): Boolean = false

    override fun usePlatformBridge(): Boolean = false

    override fun usePlatformShell(): Boolean = false

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel =
                NotificationChannel(
                    CHANNEL_ID,
                    "RoadShield VPN",
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = "Статус VPN-подключения RoadShield"
                    setShowBadge(false)
                }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(
        title: String,
        text: String,
    ): Notification {
        val openApp =
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        val disconnect =
            PendingIntent.getService(
                this,
                1,
                Intent(this, RoadShieldVpnService::class.java).setAction(ACTION_DISCONNECT),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        val fix =
            PendingIntent.getService(
                this,
                2,
                Intent(this, RoadShieldVpnService::class.java).setAction(ACTION_FIX),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        val retest =
            PendingIntent.getService(
                this,
                3,
                Intent(this, RoadShieldVpnService::class.java).setAction(ACTION_RETEST_NODE),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        val bandwidth = VpnRuntime.downloadBytes.value + VpnRuntime.uploadBytes.value
        val upRate = formatNotificationRate(VpnRuntime.uploadSpeedBps.value)
        val downRate = formatNotificationRate(VpnRuntime.downloadSpeedBps.value)
        val translate: (String) -> String = {
            com.roadshield.app.i18n.UiStrings
                .translate(it)
        }
        val localizedTitle = translate(title)
        val localizedText = translate(text)
        val statsText =
            if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
                val totalLabel =
                    translate(
                        if (bandwidth >= 1024 * 1024) {
                            "%.1f МБ".format(bandwidth / (1024.0 * 1024.0))
                        } else {
                            "${bandwidth / 1024} КБ"
                        },
                    )
                "$localizedText • ↑$upRate ↓$downRate • $totalLabel"
            } else {
                localizedText
            }
        return NotificationCompat
            .Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle("RoadShield • $localizedTitle")
            .setContentText(statsText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openApp)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(0, translate("Сменить узел"), retest)
            .addAction(0, translate("Починить"), fix)
            .addAction(0, translate("Отключить"), disconnect)
            .build()
    }

    private fun formatNotificationRate(bytesPerSec: Long): String =
        com.roadshield.app.i18n.UiStrings.translate(
            when {
                bytesPerSec >= 1024L * 1024L -> "%.1f МБ/с".format(bytesPerSec / (1024.0 * 1024.0))
                bytesPerSec >= 1024L -> "${bytesPerSec / 1024L} КБ/с"
                else -> "$bytesPerSec Б/с"
            },
        )

    private fun updateNotification(
        title: String,
        text: String,
    ) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(title, text))
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    companion object {
        const val ACTION_CONNECT = "com.roadshield.app.action.CONNECT"
        const val ACTION_DISCONNECT = "com.roadshield.app.action.DISCONNECT"
        const val ACTION_FIX = "com.roadshield.app.action.FIX"
        const val ACTION_RETEST_NODE = "com.roadshield.app.action.RETEST_NODE"
        const val EXTRA_CONFIG_PATH = "config_path"
        const val EXTRA_PROFILE_JSON = "profile_json"
        const val EXTRA_ACTIVE_CHANNEL = "active_channel"
        const val EXTRA_ACTIVE_LATENCY_MS = "active_latency_ms"
        const val CHANNEL_ID = "roadshield_vpn"
        const val NOTIFICATION_ID = 1201

        /** Loopback Clash API port of the runtime sing-box config ([CLASH_API_CONTROLLER]). */
        const val CLASH_API_PORT = 9090
        const val GROUP_PRIMARY = "primary-auto-out"
        const val GROUP_NON_WORKER = "non-worker-auto-out"
        const val GROUP_MESH_AUTO = "mesh-auto-out"

        private val connectMutex = Mutex()
        private val json = Json { ignoreUnknownKeys = true }

        fun connectIntent(
            context: Context,
            configPath: String,
            profileJson: String,
            activeChannel: String = "",
            activeLatencyMs: Long? = null,
        ): Intent =
            Intent(context, RoadShieldVpnService::class.java)
                .setAction(ACTION_CONNECT)
                .putExtra(EXTRA_CONFIG_PATH, configPath)
                .putExtra(EXTRA_PROFILE_JSON, profileJson)
                .putExtra(EXTRA_ACTIVE_CHANNEL, activeChannel)
                .putExtra(EXTRA_ACTIVE_LATENCY_MS, activeLatencyMs ?: -1L)

        fun disconnectIntent(context: Context): Intent = Intent(context, RoadShieldVpnService::class.java).setAction(ACTION_DISCONNECT)
    }
}
