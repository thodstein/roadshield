package com.roadshield.app.data

import android.content.Context
import android.net.Uri
import android.os.Build
import androidx.core.content.ContextCompat
import com.roadshield.app.BuildConfig
import com.roadshield.app.i18n.UiStrings
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.runtime.VpnRuntime
import com.roadshield.app.util.NetworkMonitor
import com.roadshield.app.vpn.MasqueStatus
import com.roadshield.app.vpn.RoadShieldVpnService
import com.roadshield.app.vpn.UsqueMasqueSidecar
import com.roadshield.core.health.AuditHttpClient
import com.roadshield.core.health.ChannelHealer
import com.roadshield.core.health.ClaudeSafetyResult
import com.roadshield.core.health.HealConnectionUseCase
import com.roadshield.core.health.HealthStatus
import com.roadshield.core.health.IpDnsAudit
import com.roadshield.core.health.IpDnsAuditResult
import com.roadshield.core.health.LiveDomainSniffer
import com.roadshield.core.health.OkHttpAuditHttpClient
import com.roadshield.core.health.OkHttpHttpProbe
import com.roadshield.core.health.ServiceCheckResult
import com.roadshield.core.health.ServiceHealthChecker
import com.roadshield.core.health.SniffedDomain
import com.roadshield.core.health.SniffedRoute
import com.roadshield.core.network.failover.ChannelEndpoint
import com.roadshield.core.network.failover.ChannelKind
import com.roadshield.core.network.failover.ChannelProbe
import com.roadshield.core.network.failover.ChannelProbeResult
import com.roadshield.core.network.failover.FailoverEngine
import com.roadshield.core.network.failover.FailoverInput
import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.CleanServerCatalog
import com.roadshield.core.network.model.CustomDomainRule
import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.ServerProtocol
import com.roadshield.core.network.model.ServerQualityScorer
import com.roadshield.core.network.model.ServerUriParser
import com.roadshield.core.network.model.ServiceGroup
import com.roadshield.core.network.model.SmartDnsConfig
import com.roadshield.core.network.model.WarpConfig
import com.roadshield.core.network.model.WorkerConfig
import com.roadshield.core.network.pac.WindowsProxyCommand
import com.roadshield.core.network.singbox.SingboxConfigGenerator
import com.roadshield.core.storage.LogMasker
import com.roadshield.core.storage.RingLogBuffer
import com.roadshield.core.storage.SecretKeys
import com.roadshield.core.storage.SecretStore
import com.roadshield.core.storage.SecureRandomGenerator
import com.roadshield.core.storage.SettingsStore
import com.roadshield.core.storage.SyncIdentityStore
import com.roadshield.core.storage.SyncProtocol
import com.roadshield.core.storage.SyncRecord
import com.roadshield.core.warp.AmneziaPresetGenerator
import com.roadshield.core.warp.CloudflareWarpRegistrar
import com.roadshield.core.warp.EndpointScanner
import com.roadshield.core.warp.NetworkAwareProfiles
import com.roadshield.core.warp.NetworkProfileRecord
import com.roadshield.core.warp.QuarantineEntry
import com.roadshield.core.warp.QuarantineReason
import com.roadshield.core.warp.SmartQuarantine
import com.roadshield.core.warp.toWarpConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.File
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.cancellation.CancellationException

@kotlinx.serialization.Serializable
data class SpeedtestResult(
    val ok: Boolean,
    val ttfbMs: Long,
    val downloadMbps: Double,
    val bytesRead: Long,
    val durationMs: Long,
    val endpoint: String,
    val error: String? = null,
)

@kotlinx.serialization.Serializable
data class DailyTrafficStat(
    val date: String,
    val uploadBytes: Long = 0L,
    val downloadBytes: Long = 0L,
)

data class ServerProbeStatus(
    val tag: String,
    val reachable: Boolean,
    val latencyMs: Long = -1L,
    val detail: String = "",
)

/**
 * Accept-all TLS context for reachability probes only: node certificates are not trusted
 * anchors (self-signed, Reality fallback targets), so only a completed handshake is measured.
 * No application data is ever exchanged over this context.
 */
private val probeTlsContext: javax.net.ssl.SSLContext by lazy {
    val trustAll =
        object : javax.net.ssl.X509TrustManager {
            override fun checkClientTrusted(
                chain: Array<out java.security.cert.X509Certificate>?,
                authType: String?,
            ) = Unit

            override fun checkServerTrusted(
                chain: Array<out java.security.cert.X509Certificate>?,
                authType: String?,
            ) = Unit

            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
        }
    javax.net.ssl.SSLContext.getInstance("TLS").apply {
        init(null, arrayOf(trustAll), java.security.SecureRandom())
    }
}

/**
 * Single source of truth for the Android UI. Coordinates the profile, secrets, generators,
 * VpnService, diagnostics (Traffic Light, Claude Safety, IP & DNS Audit, Sniffer) and
 * Smart Quarantine / Network-Aware Profiles.
 */
class RoadShieldRepository(
    private val context: Context,
    private val settingsStore: SettingsStore,
    private val secretStore: SecretStore,
    private val networkMonitor: NetworkMonitor,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val json =
        Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }
    private val generator = SingboxConfigGenerator()
    private val vetter = HeadlessServerVetter(context)
    private val sniffer = LiveDomainSniffer()
    private val quarantine = SmartQuarantine()
    private val networkProfiles = NetworkAwareProfiles()
    private val logBuffer = RingLogBuffer()
    private val masqueSidecar =
        UsqueMasqueSidecar(
            context = context,
            secretStore = secretStore,
            log = { line -> log(line) },
        )
    val masqueStatus: StateFlow<MasqueStatus> = masqueSidecar.status
    private val syncNsd = SyncNsdManager(context)
    private val syncIdentityStore = SyncIdentityStore(secretStore)
    private val updateManager = UpdateManager(context)
    private val updateInProgress =
        java.util.concurrent.atomic
            .AtomicBoolean(false)
    private val discoveryMutex = kotlinx.coroutines.sync.Mutex()
    private val poolRecoveryMutex = kotlinx.coroutines.sync.Mutex()
    private val configReconnectMutex = kotlinx.coroutines.sync.Mutex()
    private var lastPoolRecoveryMs = 0L

    private val _profile = MutableStateFlow(buildDefaultProfile())
    val profile: StateFlow<RoadShieldProfile> = _profile

    private val _syncPeers = MutableStateFlow<List<SyncPeer>>(emptyList())
    val syncPeers: StateFlow<List<SyncPeer>> = _syncPeers

    private val _health = MutableStateFlow<List<ServiceCheckResult>>(emptyList())
    val health: StateFlow<List<ServiceCheckResult>> = _health

    private val _healthChecking = MutableStateFlow(false)
    val healthChecking: StateFlow<Boolean> = _healthChecking

    private val _claudeSafety = MutableStateFlow<ClaudeSafetyResult?>(null)
    val claudeSafety: StateFlow<ClaudeSafetyResult?> = _claudeSafety

    private val _audit = MutableStateFlow<IpDnsAuditResult?>(null)
    val audit: StateFlow<IpDnsAuditResult?> = _audit

    private val _sniffer = MutableStateFlow<List<SniffedDomain>>(emptyList())
    val snifferDomains: StateFlow<List<SniffedDomain>> = _sniffer

    data class LiveConnection(
        val id: String,
        val host: String,
        val network: String,
        val dstPort: String,
        val chains: List<String>,
        val rule: String,
        val uploadBytes: Long,
        val downloadBytes: Long,
    )

    private val _liveConnections = MutableStateFlow<List<LiveConnection>>(emptyList())
    val liveConnections: StateFlow<List<LiveConnection>> = _liveConnections

    private val _quarantineEntries = MutableStateFlow<List<QuarantineEntry>>(emptyList())
    val quarantineEntries: StateFlow<List<QuarantineEntry>> = _quarantineEntries

    private val _networkProfileRecords = MutableStateFlow<List<NetworkProfileRecord>>(emptyList())
    val networkProfileRecords: StateFlow<List<NetworkProfileRecord>> = _networkProfileRecords

    private val _message = MutableStateFlow<String?>(null)
    val message: StateFlow<String?> = _message

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy

    private val _updateState = MutableStateFlow<UpdateState>(UpdateState.Idle)
    val updateState: StateFlow<UpdateState> = _updateState

    private val _lastSrsUpdate = MutableStateFlow(0L)
    val lastSrsUpdate: StateFlow<Long> = _lastSrsUpdate

    private val _biometricLockEnabled = MutableStateFlow(false)
    val biometricLockEnabled: StateFlow<Boolean> = _biometricLockEnabled

    private val _serverPings = MutableStateFlow<Map<String, ServerProbeStatus>>(emptyMap())
    val serverPings: StateFlow<Map<String, ServerProbeStatus>> = _serverPings

    private val _trafficStats = MutableStateFlow<List<DailyTrafficStat>>(emptyList())
    val trafficStats: StateFlow<List<DailyTrafficStat>> = _trafficStats

    private val _speedtest = MutableStateFlow<SpeedtestResult?>(null)
    val speedtest: StateFlow<SpeedtestResult?> = _speedtest

    private val _siteTroubleshoot = MutableStateFlow<com.roadshield.core.health.SiteTroubleshootResult?>(null)
    val siteTroubleshoot: StateFlow<com.roadshield.core.health.SiteTroubleshootResult?> = _siteTroubleshoot

    private val _suggestFullTunnelWifi = MutableStateFlow<String?>(null)
    val suggestFullTunnelWifi: StateFlow<String?> = _suggestFullTunnelWifi

    private val _meshStatus =
        MutableStateFlow(
            com.roadshield.core.network.mesh
                .MeshStatus(),
        )
    val meshStatus: StateFlow<com.roadshield.core.network.mesh.MeshStatus> = _meshStatus

    private val dismissedWifiKeys = mutableSetOf<String>()
    private val subRefreshFile: File
        get() = File(context.filesDir, "sub-refresh.json")

    private val trafficStatsLock = Any()

    @Volatile
    private var lastTrafficPersistMs = 0L

    private val trafficStatsFile: File
        get() = File(context.filesDir, "traffic-stats.json")

    @Volatile
    private var pausedByCaptivePortal = false

    @Volatile
    private var lastObservedNetworkKey: String? = null

    val connectionState: StateFlow<ConnectionState> = VpnRuntime.state
    val activeChannel: StateFlow<String> = VpnRuntime.activeChannel
    val activeLatencyMs: StateFlow<Long?> = VpnRuntime.activeLatencyMs
    val uploadBytes: StateFlow<Long> = VpnRuntime.uploadBytes
    val downloadBytes: StateFlow<Long> = VpnRuntime.downloadBytes
    val uploadSpeedBps: StateFlow<Long> = VpnRuntime.uploadSpeedBps
    val downloadSpeedBps: StateFlow<Long> = VpnRuntime.downloadSpeedBps
    val lastError: StateFlow<String?> = VpnRuntime.lastError
    val logs: StateFlow<List<String>> = VpnRuntime.logs
    val network = networkMonitor.snapshot

    init {
        scope.launch {
            try {
                hydrate()
            } catch (err: CancellationException) {
                throw err
            } catch (err: Throwable) {
                log("startup hydrate failed (${err.javaClass.simpleName})")
            }
            if (_profile.value.warp.privateKey
                    .isBlank()
            ) {
                registerWarpInternal(silent = true)
            }
            // Respect Data Saver (TZ §4): skip automatic background health check when enabled.
            if (!_profile.value.dataSaverEnabled) {
                try {
                    refreshHealthInternal()
                } catch (err: CancellationException) {
                    throw err
                } catch (err: Throwable) {
                    log("startup health check failed (${err.javaClass.simpleName})")
                }
            }
            // Pool auto-refresh must run regardless of Data Saver: dead public nodes are the
            // main reason a previously working tunnel stops passing traffic after a few hours.
            val refreshHours = _profile.value.autoRefreshHours
            if (refreshHours > 0 &&
                VpnRuntime.state.value != ConnectionState.CONNECTED &&
                (_profile.value.customServers.isNotEmpty() || _profile.value.subscriptionUrls.isNotEmpty())
            ) {
                val lastMs =
                    runCatching {
                        if (subRefreshFile.isFile) {
                            subRefreshFile.readText().trim().toLongOrNull() ?: 0L
                        } else {
                            0L
                        }
                    }.getOrDefault(0L)
                val nowMs = System.currentTimeMillis()
                if (nowMs - lastMs >= refreshHours * 3_600_000L) {
                    try {
                        val found = discoverQualityServersSync(emptyList(), "", true, 12)
                        if (found.isNotEmpty()) {
                            subRefreshFile.writeText(nowMs.toString())
                        } else {
                            log("auto-refresh: no live servers found")
                        }
                    } catch (err: CancellationException) {
                        throw err
                    } catch (err: Throwable) {
                        log("auto-refresh failed (${err.javaClass.simpleName})")
                    }
                }
            }
        }
        scope.launch {
            var previousState = VpnRuntime.state.value
            VpnRuntime.state.collectLatest { st ->
                if (st == ConnectionState.CONNECTED && previousState != ConnectionState.CONNECTED) {
                    VpnRuntime.setTunnelProbeResult(null, null)
                    kotlinx.coroutines.delay(2_200L)
                    if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
                        runCatching { quickProbeTunnelInternal() }
                        if (_profile.value.routingMode != RoutingMode.DNS_ONLY) {
                            runCatching { refreshHealthInternal() }
                            val healthNow = _health.value
                            val greenNow = healthNow.count { it.status == HealthStatus.GREEN }
                            val yellowNow = healthNow.count { it.status == HealthStatus.YELLOW }
                            if (ConnectionStabilityPolicy.shouldRecoverFromHealth(greenNow, yellowNow, healthNow.size)) {
                                scope.launch {
                                    recoverTunnelIfUnhealthy("post-connect: $greenNow зелёных, $yellowNow жёлтых из ${healthNow.size}")
                                }
                            }
                        }
                        if (_profile.value.mesh.enabled) {
                            runCatching {
                                publishMeshStatus(
                                    phase = com.roadshield.core.network.mesh.MeshStatus.PHASE_CONNECTED,
                                    message = "MeshVPN активен: умный выход по странам",
                                )
                                kotlinx.coroutines.delay(1_800L)
                                refreshMeshActivePath()
                            }
                        }
                    }
                }
                previousState = st
            }
        }
        scope.launch {
            networkMonitor.snapshot.collectLatest { snapshot ->
                val previousKey = lastObservedNetworkKey
                lastObservedNetworkKey = snapshot.networkKey
                if (snapshot.transport == "wifi" &&
                    snapshot.connected &&
                    !snapshot.captivePortal &&
                    _profile.value.routingMode == RoutingMode.SMART &&
                    snapshot.networkKey !in dismissedWifiKeys &&
                    !networkProfiles.isKnown(snapshot.networkKey)
                ) {
                    _suggestFullTunnelWifi.value = snapshot.wifiSsid?.takeIf { it.isNotBlank() } ?: "Незнакомый Wi-Fi"
                } else if (snapshot.transport != "wifi" || _profile.value.routingMode == RoutingMode.FULL_TUNNEL) {
                    _suggestFullTunnelWifi.value = null
                }
                if (snapshot.captivePortal && VpnRuntime.state.value == ConnectionState.CONNECTED) {
                    pausedByCaptivePortal = true
                    log("captive portal detected — pausing tunnel until Wi-Fi sign-in")
                    runCatching {
                        ContextCompat.startForegroundService(context, RoadShieldVpnService.disconnectIntent(context))
                    }
                    _message.value = "Captive Portal: войдите в Wi-Fi — туннель включится автоматически"
                } else if (!snapshot.captivePortal && snapshot.connected && pausedByCaptivePortal) {
                    pausedByCaptivePortal = false
                    log("captive portal cleared — resuming in FULL_TUNNEL mode")
                    updateProfile("Wi-Fi авторизован: включаем «Весь трафик»") {
                        it.copy(routingMode = RoutingMode.FULL_TUNNEL)
                    }
                    connect()
                } else if (
                    previousKey != null &&
                    previousKey != snapshot.networkKey &&
                    snapshot.connected &&
                    !snapshot.captivePortal &&
                    VpnRuntime.state.value == ConnectionState.CONNECTED
                ) {
                    // Debounce capability bursts: wait for the network to settle, then prefer a
                    // seamless Clash re-measure + probe. A full clean reconnect happens only when
                    // the tunnel is actually dead, avoiding visible drops on SSID/cell changes.
                    val changedFrom = previousKey
                    kotlinx.coroutines.delay(2_500L)
                    if (VpnRuntime.state.value != ConnectionState.CONNECTED) return@collectLatest
                    if (networkMonitor.snapshot.value.networkKey != snapshot.networkKey) return@collectLatest
                    log("network changed ($changedFrom -> ${snapshot.networkKey}) — rechecking tunnel")
                    runCatching { quickProbeTunnelInternal() }
                    val alive = VpnRuntime.tunnelVerified.value == true
                    if (alive) {
                        runCatching { retestClashGroupsLive() }
                        log("network change: tunnel alive, urltest groups re-measured")
                    } else {
                        log("network change: tunnel dead after switch, clean reconnect")
                        reconnectTunnelCleanly()
                    }
                }
            }
        }
    }

    private fun loadOrCreateSecret(
        key: String,
        generator: () -> String,
    ): String =
        try {
            secretStore.get(key) ?: generator().also { secretStore.put(key, it) }
        } catch (err: Throwable) {
            log("secret store unavailable (${err.javaClass.simpleName})")
            generator()
        }

    private fun readSecretSafe(key: String): String? =
        try {
            secretStore.get(key)
        } catch (err: Throwable) {
            log("secret store read failed (${err.javaClass.simpleName})")
            null
        }

    private fun buildDefaultProfile(): RoadShieldProfile {
        val hotspotPassword = loadOrCreateSecret(SecretKeys.HOTSPOT_PASSWORD) { SecureRandomGenerator.randomPassword() }
        val clashSecret = loadOrCreateSecret(SecretKeys.CLASH_API_SECRET) { SecureRandomGenerator.randomSecret() }
        return RoadShieldProfile(
            warp = WarpConfig(privateKey = "", ipv6Address = ""),
            worker = WorkerConfig(),
            smartDns = SmartDnsConfig(dohHost = "dns.comss.one"),
            hotspot =
                HotspotConfig(
                    phoneIp = "192.168.43.1",
                    username = "rsuser",
                    password = hotspotPassword,
                ),
            clashApiSecret = clashSecret,
            excludedPackages =
                listOf(
                    "com.android.settings",
                    "com.google.android.apps.maps",
                ),
        )
    }

    private suspend fun hydrate() {
        val stored = runCatching { settingsStore.currentProfileJson() }.getOrNull()
        if (stored != null) {
            val decoded = runCatching { json.decodeFromString(RoadShieldProfile.serializer(), stored) }.getOrNull()
            if (decoded != null) {
                val hydrated = injectSecrets(decoded)
                _profile.value = hydrated
            }
        }
        val quarantineJson = runCatching { settingsStore.quarantineJson.first() }.getOrNull()
        if (quarantineJson != null) {
            runCatching { quarantine.importJson(quarantineJson, System.currentTimeMillis()) }
                .onFailure { log("quarantine restore failed (${it.javaClass.simpleName})") }
        }
        _quarantineEntries.value = runCatching { quarantine.active(System.currentTimeMillis()) }.getOrDefault(emptyList())

        val profilesJson = runCatching { settingsStore.networkProfilesJson.first() }.getOrNull()
        if (profilesJson != null) {
            runCatching { networkProfiles.importJson(profilesJson) }
                .onFailure { log("network profiles restore failed (${it.javaClass.simpleName})") }
        }
        _networkProfileRecords.value = runCatching { networkProfiles.activeRecords() }.getOrDefault(emptyList())
        _lastSrsUpdate.value = runCatching { settingsStore.lastSrsUpdateEpochMs.first() }.getOrDefault(0L)
        _biometricLockEnabled.value = runCatching { settingsStore.biometricLockEnabled.first() }.getOrDefault(false)
        UiStrings.apply(_profile.value.language)
        masqueSidecar.refreshRegistered()
        masqueSidecar.setEnabled(_profile.value.warpMasque.enabled)
        _trafficStats.value =
            runCatching {
                if (trafficStatsFile.isFile) {
                    json.decodeFromString(ListSerializer(DailyTrafficStat.serializer()), trafficStatsFile.readText()).takeLast(14)
                } else {
                    emptyList()
                }
            }.getOrDefault(emptyList())
    }

    fun setBiometricLockEnabled(enabled: Boolean) {
        _biometricLockEnabled.value = enabled
        scope.launch { runCatching { settingsStore.saveBiometricLockEnabled(enabled) } }
    }

    private fun injectSecrets(decoded: RoadShieldProfile): RoadShieldProfile {
        val warpPrivateKey = readSecretSafe(SecretKeys.WARP_PRIVATE_KEY).orEmpty()
        val workerUuid = readSecretSafe(SecretKeys.WORKER_UUID).orEmpty()
        val hotspotPassword =
            readSecretSafe(SecretKeys.HOTSPOT_PASSWORD)
                ?: SecureRandomGenerator.randomPassword()
        val storedServersRaw = readSecretSafe(SecretKeys.CUSTOM_SERVERS_JSON)
        val secretServersById =
            if (!storedServersRaw.isNullOrBlank()) {
                runCatching {
                    json
                        .decodeFromString(ListSerializer(CustomServerNode.serializer()), storedServersRaw)
                        .associateBy { it.id }
                }.getOrDefault(emptyMap())
            } else {
                emptyMap()
            }
        val hydratedServers =
            decoded.customServers.map { node ->
                node.withSecrets(secretServersById[node.id])
            }
        return decoded.copy(
            warp =
                decoded.warp.copy(
                    privateKey = warpPrivateKey,
                    peerPublicKey =
                        decoded.warp.peerPublicKey.ifBlank {
                            com.roadshield.core.network.model.WARP_PEER_PUBLIC_KEY
                        },
                ),
            worker = decoded.worker.copy(uuid = workerUuid),
            hotspot = decoded.hotspot.copy(password = hotspotPassword),
            clashApiSecret =
                readSecretSafe(SecretKeys.CLASH_API_SECRET)
                    ?: decoded.clashApiSecret.ifBlank { SecureRandomGenerator.randomSecret() },
            customServers = hydratedServers,
        )
    }

    private fun sanitize(profile: RoadShieldProfile): RoadShieldProfile =
        profile.copy(
            warp = profile.warp.copy(privateKey = ""),
            worker = profile.worker.copy(uuid = ""),
            hotspot = profile.hotspot.copy(password = ""),
            clashApiSecret = "",
            customServers = profile.customServers.map { it.sanitizedForStorage() },
        )

    private suspend fun persist() {
        val current = _profile.value
        var secretFailure: Throwable? = null
        val writeSecret = { key: String, value: String ->
            try {
                secretStore.put(key, value)
            } catch (err: Throwable) {
                secretFailure = err
                log("secret store persist failed (${err.javaClass.simpleName})")
            }
        }
        writeSecret(SecretKeys.WARP_PRIVATE_KEY, current.warp.privateKey)
        writeSecret(SecretKeys.WORKER_UUID, current.worker.uuid)
        writeSecret(SecretKeys.HOTSPOT_PASSWORD, current.hotspot.password)
        writeSecret(SecretKeys.CLASH_API_SECRET, current.clashApiSecret)
        val encodedServers = json.encodeToString(ListSerializer(CustomServerNode.serializer()), current.customServers)
        writeSecret(SecretKeys.CUSTOM_SERVERS_JSON, encodedServers)
        runCatching { settingsStore.saveProfileJson(json.encodeToString(RoadShieldProfile.serializer(), sanitize(current))) }
            .onFailure { log("profile persist failed (${it.javaClass.simpleName})") }
        _profile.value = current
        if (secretFailure != null) {
            _message.value = "Не удалось сохранить секреты в Android Keystore"
        }
    }

    private fun updateProfile(
        message: String? = null,
        transform: (RoadShieldProfile) -> RoadShieldProfile,
    ) {
        val updated = transform(_profile.value)
        _profile.value = updated
        scope.launch { persist() }
        if (message != null) {
            _message.value = message
            log(message)
        }
    }

    private fun log(line: String) {
        logBuffer.append(line)
        VpnRuntime.appendLog(line)
    }

    fun clearMessage() {
        _message.value = null
    }

    fun showMessage(text: String) {
        _message.value = text
    }

    /**
     * P3.14: masked diagnostics export. Contains no secrets (profile is sanitized, logs pass
     * through LogMasker) and can be shared by the user for troubleshooting.
     */
    fun buildDiagnosticsReport(): String {
        val current = _profile.value
        val safe = sanitize(current)
        val masque = masqueSidecar.status.value
        val sb = StringBuilder()
        sb.appendLine("RoadShield diagnostics")
        sb.appendLine("version=${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
        sb.appendLine(
            "device=${Build.MANUFACTURER} ${Build.MODEL}; Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
        )
        sb.appendLine(
            "state=${VpnRuntime.state.value}; channel=${VpnRuntime.activeChannel.value}; proxyPort=${VpnRuntime.activeProxyPort.value}",
        )
        sb.appendLine(
            "routing=${current.routingMode}; preferred=${current.preferredServerTag}; " +
                "servers=${current.customServers.size}; subscriptions=${current.subscriptionUrls.size}; mesh=${current.mesh.enabled}",
        )
        sb.appendLine(
            "warp=${current.hasValidWarp()}; worker=${current.hasValidWorker()}; " +
                "masque=${current.warpMasque.enabled}; masqueRegistered=${masque.registered}; " +
                "masqueRunning=${masque.running}; masquePort=${masque.port}; masqueError=${masque.lastError ?: "-"}",
        )
        sb.appendLine(
            "smartDns=${current.smartDns.dohHost}; fallbackDns=${current.fallbackDnsHost}; " +
                "transit=${current.transitMode}; cloudflareFree=${current.cloudflareFreeMode}",
        )
        sb.appendLine(
            "health=" +
                _health.value.joinToString("; ") {
                    "${it.service.key}:${it.status}:${it.latencyMs}ms:${it.httpStatus ?: "-"}"
                },
        )
        sb.appendLine(
            "claudeSafety=${_claudeSafety.value?.safe}:${_claudeSafety.value?.indicator}:${_claudeSafety.value?.claude?.latencyMs}ms",
        )
        _audit.value?.let { audit ->
            sb.appendLine("audit=${audit.leakStatus}; exitIp=${audit.exitIp?.ip ?: "-"}; dns=${audit.dnsResolver ?: "-"}")
        }
        val meshStatus = _meshStatus.value
        sb.appendLine(
            "meshStatus=${meshStatus.phase}; active=${meshStatus.active}; tunnels=${meshStatus.totalTunnels}; " +
                "live=${meshStatus.liveTunnels}; countries=${meshStatus.countries}; chains=${meshStatus.chainPaths}",
        )
        sb.appendLine("quarantine=${_quarantineEntries.value.size}")
        sb.appendLine("servers:")
        safe.customServers.forEach { node ->
            sb.appendLine(
                "  - ${node.name} ${node.protocol} ${node.server}:${node.port} enabled=${node.enabled} " +
                    "verified=${node.verifiedHf}/${node.verifiedClaude}/${node.verifiedTelegram}/${node.verifiedYoutube} " +
                    "latency=${node.lastLatencyMs}ms",
            )
        }
        sb.appendLine("logs (last ${logBuffer.size()} lines):")
        sb.appendLine(logBuffer.exportText())
        return LogMasker.mask(sb.toString())
    }

    fun testWorker() {
        val worker = _profile.value.worker
        val problems = worker.validate()
        if (problems.isNotEmpty()) {
            _message.value = "Worker: ${problems.first()}"
            return
        }
        scope.launch {
            _busy.value = true
            val result =
                withContext(Dispatchers.IO) {
                    runCatching {
                        val builder =
                            OkHttpClient
                                .Builder()
                                .connectTimeout(5, TimeUnit.SECONDS)
                                .readTimeout(5, TimeUnit.SECONDS)
                        val serverHost = worker.server.trim()
                        if (serverHost.isNotEmpty() && !serverHost.equals(worker.domain, ignoreCase = true)) {
                            val resolved = runCatching { InetAddress.getByName(serverHost) }.getOrNull()
                            if (resolved != null) {
                                val pinnedDns =
                                    object : Dns {
                                        override fun lookup(hostname: String): List<InetAddress> =
                                            if (hostname.equals(worker.domain, ignoreCase = true)) {
                                                listOf(resolved)
                                            } else {
                                                Dns.SYSTEM.lookup(hostname)
                                            }
                                    }
                                builder.dns(pinnedDns)
                            }
                        }
                        val client = builder.build()
                        val request = Request.Builder().url("https://${worker.domain}/").build()
                        client.newCall(request).execute().use { response -> response.code to response.body?.string().orEmpty() }
                    }.getOrNull()
                }
            _busy.value = false
            _message.value =
                when {
                    result == null -> "Worker недоступен: нет соединения"
                    result.first == 200 && result.second.contains("Service status: OK") -> "Worker доступен: Service status: OK"
                    else -> "Worker ответил HTTP ${result.first}"
                }
        }
    }

    // ---------------------------------------------------------------------
    // Connection lifecycle
    // ---------------------------------------------------------------------

    fun connect() {
        var current = _profile.value
        val problems = current.validateForRuntime()
        if (problems.isNotEmpty() && current.activeCustomServers().isEmpty()) {
            _message.value = "Подбираем рабочий маршрут (Auto-Discovery)..."
            VpnRuntime.setState(ConnectionState.SEARCHING)
            scope.launch {
                val found = discoverQualityServersSync(emptyList(), "", true, 8)
                if (found.isEmpty()) {
                    VpnRuntime.setError("Не удалось подобрать рабочий сервер. Добавьте узел на вкладке «Серверы».")
                    _message.value = "Проверьте настройки: ${problems.first()}"
                    return@launch
                }
                connect()
            }
            return
        }
        if (problems.isNotEmpty()) {
            val message = "Проверьте настройки: ${problems.first()}"
            _message.value = message
            log(message)
            return
        }
        VpnRuntime.setState(ConnectionState.SEARCHING)
        scope.launch {
            val snapshot = networkMonitor.snapshot.value
            val preferWorker = networkProfiles.shouldStartWithWorker(snapshot.networkKey)
            val quarantined = quarantine.activeAddresses(System.currentTimeMillis())
            val selected =
                if (current.routingMode == RoutingMode.DNS_ONLY) {
                    val host = current.smartDns.dohHost.ifBlank { "dns.comss.one" }
                    ConnectSelection(
                        label = "Только DNS • $host",
                        channel = OutboundChannel.DIRECT,
                        preferredTag = "",
                        latencyMs = null,
                        udpBlocked = false,
                    )
                } else {
                    withContext(Dispatchers.IO) {
                        runConnectFailover(current, preferWorker, quarantined)
                    }
                }
            val baseProfile =
                when {
                    selected.udpBlocked && current.telegramChannel == OutboundChannel.WARP && current.hasValidWorker() ->
                        current.copy(telegramChannel = OutboundChannel.WORKER)
                    selected.preferredTag.isNotBlank() && current.preferredServerTag.isBlank() ->
                        current.copy(preferredServerTag = selected.preferredTag)
                    else -> current
                }
            var effectiveProfile =
                if (baseProfile.hotspotEnabled) {
                    val freeProxyPort =
                        withContext(Dispatchers.IO) {
                            pickFreeLocalPort(baseProfile.hotspot.proxyPort, 10818..10838)
                        }
                    val freePacPort =
                        withContext(Dispatchers.IO) {
                            pickFreeLocalPort(baseProfile.hotspot.pacPort, 10819..10839)
                        }
                    if (freeProxyPort != baseProfile.hotspot.proxyPort || freePacPort != baseProfile.hotspot.pacPort) {
                        log("hotspot: port busy, switched runtime ports to proxy=$freeProxyPort pac=$freePacPort")
                        baseProfile.copy(hotspot = baseProfile.hotspot.copy(proxyPort = freeProxyPort, pacPort = freePacPort))
                    } else {
                        baseProfile
                    }
                } else {
                    baseProfile
                }
            // Persist dynamically chosen free hotspot ports so the UI, PAC URL and Windows
            // proxy command always refer to the ports the service is actually listening on.
            if (effectiveProfile.hotspot != baseProfile.hotspot) {
                _profile.value = effectiveProfile
                runCatching { persist() }
            }
            // P0.2: Cloudflare WARP MASQUE sidecar (usque) over TCP/443. The runtime SOCKS port
            // is chosen on every connect and exists only in memory (never persisted).
            val masqueWanted =
                effectiveProfile.warpMasque.enabled &&
                    effectiveProfile.routingMode != RoutingMode.DNS_ONLY
            masqueSidecar.setEnabled(masqueWanted)
            val masquePort =
                if (masqueWanted) {
                    val started = masqueSidecar.start()
                    val port = started.getOrNull()
                    if (port == null) {
                        val message = started.exceptionOrNull()?.message ?: "WARP MASQUE не запущен"
                        log("masque: $message")
                        _message.value = message
                    }
                    port ?: 0
                } else {
                    masqueSidecar.stop()
                    0
                }
            effectiveProfile =
                effectiveProfile.copy(
                    warpMasque = effectiveProfile.warpMasque.copy(socksPort = masquePort),
                )
            val isMobileNet = networkMonitor.snapshot.value.transport == "mobile"
            val activeTp = effectiveProfile.effectiveTransportProfile(isMobileNet)
            log(
                "transport profile: ${if (effectiveProfile.transportOverride == "mobile" || (effectiveProfile.transportOverride == "auto" && isMobileNet)) "mobile" else "wifi"} " +
                    "(mtu=${activeTp.tunMtu}, quic=${if (activeTp.blockQuic) "reject" else "allow"}, ipv4Only=${activeTp.ipv4OnlyMode}, fakeIp=${activeTp.fakeIpEnabled}, dns=${activeTp.dnsRoutingMode}, frag=${activeTp.tlsFragmentPreset})",
            )
            val configJson =
                runCatching {
                    generator.generateRuntime(effectiveProfile, isMobileNetwork = isMobileNet)
                }.getOrElse { error ->
                    log("sing-box config generation failed (${error.javaClass.simpleName})")
                    VpnRuntime.setError("Ошибка генерации конфигурации")
                    _message.value = "Ошибка генерации конфигурации"
                    return@launch
                }
            val rulesAvailable = RuleSetAssets.ensureBundledRules(context)
            if (rulesAvailable == 0) {
                log("rules: bundled .srs rule sets are missing")
            }
            val configDir = File(context.filesDir, "singbox").apply { mkdirs() }
            val staleCutoff = System.currentTimeMillis() - 60_000L
            runCatching {
                configDir
                    .listFiles()
                    ?.filter {
                        it.name.startsWith("config") &&
                            it.name.endsWith(".json") &&
                            it.lastModified() < staleCutoff
                    }?.forEach { it.delete() }
            }
            // Unique file per connect: duplicate start intents consume their own copy and never race.
            val configFile = File(configDir, "config-${System.currentTimeMillis()}-${System.nanoTime()}.json")
            val written = runCatching { configFile.writeText(configJson) }.isSuccess
            if (!written) {
                log("sing-box config write failed")
                VpnRuntime.setError("Не удалось подготовить конфигурацию")
                _message.value = "Не удалось подготовить конфигурацию"
                return@launch
            }
            runCatching {
                configFile.setReadable(false, false)
                configFile.setReadable(true, true)
            }
            logBuffer.append("sing-box runtime config generated (${configJson.length} bytes, channel=${selected.label})")
            recordCurrentNetworkProfile(effectiveProfile, selected.channel, selected.udpBlocked)
            VpnRuntime.setActiveProxyPort(
                if (effectiveProfile.routingMode ==
                    RoutingMode.DNS_ONLY
                ) {
                    null
                } else {
                    effectiveProfile.hotspot.proxyPort
                },
            )
            VpnRuntime.setState(ConnectionState.CONNECTING)
            // Only non-secret fields are needed by the service (split tunneling, hotspot/PAC settings).
            val profileJson = json.encodeToString(RoadShieldProfile.serializer(), sanitize(effectiveProfile))
            runCatching {
                ContextCompat.startForegroundService(
                    context,
                    RoadShieldVpnService.connectIntent(
                        context = context,
                        configPath = configFile.absolutePath,
                        profileJson = profileJson,
                        activeChannel = selected.label,
                        activeLatencyMs = selected.latencyMs,
                    ),
                )
            }.onFailure { err ->
                VpnRuntime.setError("Не удалось запустить VPN-сервис: ${err.javaClass.simpleName}")
            }
        }
    }

    private data class ConnectSelection(
        val label: String,
        val channel: OutboundChannel,
        val preferredTag: String,
        val latencyMs: Long?,
        val udpBlocked: Boolean,
    )

    private fun runConnectFailover(
        profile: RoadShieldProfile,
        preferWorkerImmediately: Boolean,
        quarantined: Set<String>,
    ): ConnectSelection {
        // WARP MASQUE only profile: sidecar SOCKS5 is started on connect, no UDP probes needed.
        if (
            profile.warpMasque.enabled &&
            !profile.hasValidWarp() &&
            !profile.hasValidWorker() &&
            profile.activeCustomServers().isEmpty()
        ) {
            return ConnectSelection(
                label =
                    if (profile.warpMasque.transport == "quic") {
                        "WARP MASQUE (QUIC)"
                    } else {
                        "WARP MASQUE (TCP/443)"
                    },
                channel = OutboundChannel.PRIMARY_AUTO,
                preferredTag = "",
                latencyMs = null,
                udpBlocked = false,
            )
        }
        val preferredCustom =
            profile.activeCustomServers().firstOrNull { it.outboundTag == profile.preferredServerTag }
        if (preferredCustom != null) {
            val probe = probeCustomServer(preferredCustom, 2000)
            if (probe.reachable) {
                return ConnectSelection(
                    label = "${preferredCustom.name} (${preferredCustom.protocol.badge})",
                    channel = OutboundChannel.PRIMARY_AUTO,
                    preferredTag = preferredCustom.outboundTag,
                    latencyMs = probe.latencyMs,
                    udpBlocked = false,
                )
            }
        }
        val preferredRelay =
            CleanServerCatalog.WORKER_RELAYS.firstOrNull {
                it.outboundTag == profile.preferredServerTag && it.id in profile.extraWorkerRelays
            }
        if (preferredRelay != null && profile.hasValidWorker()) {
            val probe = probeTcpHost(profile.worker.server, 443, 2000)
            if (probe.reachable) {
                return ConnectSelection(
                    label = "Worker • ${preferredRelay.name}",
                    channel = OutboundChannel.WORKER,
                    preferredTag = preferredRelay.outboundTag,
                    latencyMs = probe.latencyMs,
                    udpBlocked = preferWorkerImmediately,
                )
            }
        }

        // Multi-node auto pool: prefer verified custom nodes (and respect cloudflareFreeMode).
        val activeNodes =
            profile
                .activeCustomServers()
                .filterNot { node -> quarantined.any { it.startsWith(node.server, ignoreCase = true) } }
                .sortedWith(
                    compareByDescending<CustomServerNode> { it.verifiedHf || it.verifiedClaude }
                        .thenByDescending { it.qualityScore }
                        .thenBy { if (it.lastLatencyMs > 0) it.lastLatencyMs else Long.MAX_VALUE },
                )
        val useCustomPool =
            activeNodes.isNotEmpty() &&
                (profile.cloudflareFreeMode || profile.preferredServerTag.isBlank() || profile.preferredServerTag == "auto")
        if (useCustomPool) {
            for (node in activeNodes.take(5)) {
                val st = probeCustomServer(node, 1600)
                if (st.reachable) {
                    val label =
                        if (activeNodes.size > 1) {
                            "Авто (${activeNodes.size} узлов) • ${node.name} (${node.protocol.badge})"
                        } else {
                            "${node.name} (${node.protocol.badge})"
                        }
                    return ConnectSelection(label, OutboundChannel.PRIMARY_AUTO, "", st.latencyMs, false)
                }
            }
            if (profile.cloudflareFreeMode) {
                return ConnectSelection(
                    label = "Без Cloudflare • Авто (${activeNodes.size} узлов)",
                    channel = OutboundChannel.PRIMARY_AUTO,
                    preferredTag = "",
                    latencyMs = null,
                    udpBlocked = false,
                )
            }
        }

        val probe =
            ChannelProbe { endpoint, timeoutMs ->
                val result =
                    when (endpoint.kind) {
                        ChannelKind.WARP -> probeUdpWarp(endpoint.host, endpoint.port, timeoutMs.toInt())
                        ChannelKind.WORKER -> probeTcpHost(endpoint.host, endpoint.port, timeoutMs.toInt())
                        ChannelKind.MANUAL -> {
                            val node = profile.activeCustomServers().firstOrNull { it.outboundTag == endpoint.id }
                            if (node != null) probeCustomServer(node, timeoutMs.toInt()) else ServerProbeStatus(endpoint.id, false)
                        }
                        ChannelKind.SMART_DNS -> probeTcpHost(endpoint.host, 443, timeoutMs.toInt())
                    }
                ChannelProbeResult(result.reachable, result.latencyMs.coerceAtLeast(0L), result.detail)
            }
        val warpEp =
            if (profile.hasValidWarp()) {
                ChannelEndpoint(ChannelKind.WARP, OutboundChannel.WARP.outboundTag, profile.warp.server, profile.warp.serverPort)
            } else {
                null
            }
        val workerEp =
            ChannelEndpoint(
                ChannelKind.WORKER,
                OutboundChannel.WORKER.outboundTag,
                profile.worker.server.ifBlank { "103.31.4.1" },
                443,
            )
        val smartDnsEp =
            ChannelEndpoint(
                ChannelKind.SMART_DNS,
                "dns-smart-ai",
                profile.smartDns.dohHost.ifBlank { "dns.google" },
                443,
            )
        val firstCustom = profile.activeCustomServers().firstOrNull()
        val manualEp =
            firstCustom?.let {
                ChannelEndpoint(ChannelKind.MANUAL, it.outboundTag, it.server, it.port)
            }
        val result =
            FailoverEngine(probe).failover(
                FailoverInput(
                    primaryWarp = warpEp,
                    backupWarps = emptyList(),
                    worker = if (profile.hasValidWorker()) workerEp else manualEp ?: smartDnsEp,
                    smartDns = smartDnsEp,
                    manual = manualEp,
                    preferWorkerImmediately = preferWorkerImmediately || !profile.hasValidWarp(),
                    quarantined = quarantined,
                ),
            )
        val selected = result.selected
        val udpBlocked = profile.hasValidWarp() && result.steps.any { it.channel == ChannelKind.WARP && it.outcome.startsWith("failed:") }
        val latency = result.steps.firstOrNull { it.endpointId == selected?.id && it.outcome == "ok" }?.latencyMs
        return when (selected?.kind) {
            ChannelKind.WARP ->
                ConnectSelection("WARP + AmneziaWG", OutboundChannel.WARP, "", latency, false)
            ChannelKind.WORKER ->
                ConnectSelection("Cloudflare Worker (${profile.worker.proxyIp})", OutboundChannel.WORKER, "", latency, udpBlocked)
            ChannelKind.MANUAL -> {
                val node = profile.activeCustomServers().firstOrNull { it.outboundTag == selected.id }
                ConnectSelection(
                    label = node?.let { "${it.name} (${it.protocol.badge})" } ?: "Ручной сервер",
                    channel = OutboundChannel.PRIMARY_AUTO,
                    preferredTag = selected.id,
                    latencyMs = latency,
                    udpBlocked = udpBlocked,
                )
            }
            else ->
                ConnectSelection(
                    label =
                        if (profile.hasValidWorker()) {
                            "Cloudflare Worker"
                        } else if (profile.hasValidWarp()) {
                            "WARP + AmneziaWG"
                        } else {
                            "Активный сервер"
                        },
                    channel = if (profile.hasValidWorker()) OutboundChannel.WORKER else OutboundChannel.WARP,
                    preferredTag = "",
                    latencyMs = null,
                    udpBlocked = udpBlocked,
                )
        }
    }

    private fun recordCurrentNetworkProfile(
        profile: RoadShieldProfile,
        channel: OutboundChannel = OutboundChannel.WARP,
        udpBlocked: Boolean = false,
    ) {
        val snapshot = networkMonitor.snapshot.value
        val now = System.currentTimeMillis()
        if (snapshot.networkKey.startsWith("wifi:")) {
            networkProfiles.recordWifi(
                ssid = snapshot.networkKey.removePrefix("wifi:"),
                channel = channel,
                endpoint = profile.warp.server,
                endpointPort = profile.warp.serverPort,
                preset = profile.warp.preset,
                udpBlocked = udpBlocked,
                nowMs = now,
            )
        } else if (snapshot.mccMnc != null) {
            networkProfiles.recordMobile(
                mccMnc = snapshot.mccMnc,
                channel = channel,
                endpoint = profile.warp.server,
                endpointPort = profile.warp.serverPort,
                preset = profile.warp.preset,
                udpBlocked = udpBlocked || channel == OutboundChannel.WORKER,
                nowMs = now,
            )
        }
        _networkProfileRecords.value = networkProfiles.activeRecords()
        scope.launch { runCatching { settingsStore.saveNetworkProfilesJson(networkProfiles.exportJson()) } }
    }

    fun disconnect() {
        runCatching { ContextCompat.startForegroundService(context, RoadShieldVpnService.disconnectIntent(context)) }
    }

    // ---------------------------------------------------------------------
    // Diagnostics: Traffic Light, Claude Safety, Heal, IP & DNS Audit, Sniffer
    // ---------------------------------------------------------------------

    private fun activeProxyPort(profile: RoadShieldProfile = _profile.value): Int =
        VpnRuntime.activeProxyPort.value ?: profile.hotspot.proxyPort

    private fun buildHealthChecker(profile: RoadShieldProfile = _profile.value): ServiceHealthChecker {
        val useDirect =
            profile.routingMode == RoutingMode.DNS_ONLY ||
                VpnRuntime.state.value != ConnectionState.CONNECTED
        return ServiceHealthChecker(
            probe =
                OkHttpHttpProbe(
                    proxyPort = activeProxyPort(profile),
                    proxyUser = profile.hotspot.username,
                    proxyPassword = profile.hotspot.password,
                    direct = useDirect,
                ),
        )
    }

    fun refreshHealth() {
        scope.launch {
            _busy.value = true
            try {
                if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
                    launch { runCatching { quickProbeTunnelInternal() } }
                }
                refreshHealthInternal(announce = true)
            } catch (err: CancellationException) {
                throw err
            } catch (err: Throwable) {
                log("health check failed (${err.javaClass.simpleName})")
                _message.value = "Не удалось выполнить проверку сервисов"
            } finally {
                _busy.value = false
            }
        }
    }

    private suspend fun refreshHealthInternal(announce: Boolean = false) {
        _healthChecking.value = true
        try {
            withContext(Dispatchers.IO) {
                val checker = buildHealthChecker()
                val results =
                    checker.checkAllStreaming { partial ->
                        _health.value = partial
                    }
                _health.value = results
                val safety = checker.checkClaudeSafety()
                _claudeSafety.value = safety
                if (announce) {
                    val ok = results.count { it.status == HealthStatus.GREEN }
                    val modeLabel =
                        when {
                            _profile.value.routingMode == RoutingMode.DNS_ONLY -> "напрямую + DNS"
                            VpnRuntime.state.value == ConnectionState.CONNECTED -> "через VPN"
                            else -> "напрямую"
                        }
                    _message.value = "Светофор ($modeLabel): $ok/${results.size} доступно"
                }
                if (!safety.safe &&
                    VpnRuntime.state.value == ConnectionState.CONNECTED &&
                    _profile.value.routingMode != RoutingMode.DNS_ONLY
                ) {
                    val httpStatus = safety.claude.httpStatus ?: safety.api.httpStatus
                    val reason =
                        when {
                            httpStatus == 403 -> QuarantineReason.HTTP_403
                            httpStatus == 451 -> QuarantineReason.HTTP_451
                            safety.claude.detail.contains("Challenge", ignoreCase = true) ||
                                safety.api.detail.contains("Challenge", ignoreCase = true) -> QuarantineReason.CLOUDFLARE_CHALLENGE
                            else -> null
                        }
                    if (reason != null) {
                        val profile = _profile.value
                        val dirtyTarget =
                            if (profile.claudeChannel == OutboundChannel.WARP) {
                                "${profile.warp.server}:${profile.warp.serverPort}"
                            } else {
                                profile.worker.proxyIp
                            }
                        if (dirtyTarget.isNotBlank()) {
                            quarantineAddress(dirtyTarget, reason)
                            log("quarantine: added $dirtyTarget (${reason.code}) for 24h")
                        }
                    }
                }
            }
        } finally {
            _healthChecking.value = false
        }
    }

    suspend fun fixConnection(): com.roadshield.core.health.HealResult {
        _busy.value = true
        return try {
            val checker = buildHealthChecker()
            val healer =
                object : ChannelHealer {
                    override fun rescanWarp(): Boolean = rescanWarpSync()

                    override fun switchToWorker(): Boolean = switchToWorkerSync()
                }
            val result = HealConnectionUseCase(healer, checker).run()
            _health.value = result.health
            _claudeSafety.value = checker.checkClaudeSafety()
            val green = result.health.count { it.status == HealthStatus.GREEN }
            val yellow = result.health.count { it.status == HealthStatus.YELLOW }
            if (ConnectionStabilityPolicy.shouldRecoverFromHealth(green, yellow, result.health.size) &&
                _profile.value.routingMode != RoutingMode.DNS_ONLY
            ) {
                val recovered = recoverTunnelIfUnhealthy("fix: $green зелёных/$yellow жёлтых из ${result.health.size}")
                val message =
                    if (recovered) {
                        "${result.message}; подбираем новые рабочие узлы"
                    } else {
                        result.message
                    }
                _message.value = message
                log("heal: $message")
                result.copy(message = message)
            } else {
                _message.value = result.message
                log("heal: ${result.message}")
                result
            }
        } finally {
            _busy.value = false
        }
    }

    /**
     * Stops the current VpnService instance (releasing the old TUN and platform monitor),
     * waits for the disconnected state, then starts a fresh connection with the new config.
     * In-place TUN replacement on some OEMs (Huawei) breaks the data plane after reload.
     */
    private suspend fun reconnectTunnelCleanly() {
        if (VpnRuntime.state.value != ConnectionState.DISCONNECTED) {
            runCatching { disconnect() }
            var waited = 0
            while (VpnRuntime.state.value != ConnectionState.DISCONNECTED && waited < 50) {
                kotlinx.coroutines.delay(100L)
                waited++
            }
            kotlinx.coroutines.delay(350L)
        }
        connect()
    }

    /**
     * Serialized clean reconnect for configuration changes (hotspot toggle, DNS, mesh, routing
     * mode, node fallback). Tearing the old VpnService down first releases its TUN and local
     * ports (so 10808/10809 are reused instead of drifting to 10818+) and avoids the in-place
     * TUN reload that breaks the data plane on Huawei devices.
     */
    private fun requestCleanReconnect() {
        scope.launch {
            if (!configReconnectMutex.tryLock()) return@launch
            try {
                reconnectTunnelCleanly()
            } finally {
                configReconnectMutex.unlock()
            }
        }
    }

    /**
     * Forces urltest re-measurement of the live auto groups through the loopback Clash API.
     * This is the seamless recovery path after network changes: sing-box re-selects the
     * fastest member without tearing down the TUN or the CommandServer.
     */
    suspend fun retestClashGroupsLive() =
        withContext(Dispatchers.IO) {
            val profile = _profile.value
            if (profile.routingMode == RoutingMode.DNS_ONLY) return@withContext
            val secret = profile.clashApiSecret
            if (secret.isBlank()) return@withContext
            val clashPort =
                com.roadshield.core.network.model.CLASH_API_CONTROLLER
                    .substringAfterLast(':')
                    .toInt()
            val clash = ClashApiClient(clashPort, secret)
            listOf("primary-auto-out", "non-worker-auto-out").forEach { group ->
                runCatching { clash.testGroup(group) }
            }
            if (profile.mesh.enabled) {
                runCatching { clash.testGroup("mesh-auto-out") }
            }
        }

    /**
     * Rebuilds the server pool with real-protocol verification and reconnects the tunnel
     * after the active node(s) stop passing traffic. Cooldown and a mutex prevent loops.
     */
    suspend fun recoverTunnelIfUnhealthy(reason: String): Boolean {
        if (_profile.value.routingMode == RoutingMode.DNS_ONLY) return false
        if (!PoolPolicy.canAttemptRecovery(System.currentTimeMillis(), lastPoolRecoveryMs)) return false
        if (!poolRecoveryMutex.tryLock()) return false
        return try {
            if (!PoolPolicy.canAttemptRecovery(System.currentTimeMillis(), lastPoolRecoveryMs)) {
                false
            } else {
                lastPoolRecoveryMs = System.currentTimeMillis()
                log("auto-recover: $reason; refreshing server pool")
                _message.value = "Подбираем новый рабочий узел…"
                val found =
                    runCatching {
                        discoverQualityServersSync(emptyList(), "", true, 12)
                    }.getOrElse { err ->
                        if (err is CancellationException) throw err
                        log("auto-recover: discovery failed (${err.javaClass.simpleName}: ${err.message ?: ""})")
                        emptyList()
                    }
                if (found.isEmpty()) {
                    log("auto-recover: no live servers found")
                    _message.value = "Рабочие узлы не найдены — проверьте сеть"
                    false
                } else {
                    log("auto-recover: ${found.size} live servers selected, reconnecting")
                    reconnectTunnelCleanly()
                    true
                }
            }
        } finally {
            poolRecoveryMutex.unlock()
        }
    }

    private fun rescanWarpSync(): Boolean {
        val current = _profile.value
        if (current.warp.privateKey.isBlank()) return false
        val scan =
            EndpointScanner().scan(
                candidates = EndpointScanner.expandCandidates(),
                quarantined = quarantine.activeAddresses(System.currentTimeMillis()),
            )
        val best = scan.endpoints.firstOrNull() ?: return false
        updateProfile {
            it.copy(
                warp =
                    it.warp.copy(
                        server = best.host,
                        serverPort = best.port,
                        preset = AmneziaPresetGenerator.generate(),
                    ),
            )
        }
        log("heal: warp endpoint ${best.host}:${best.port} (${best.rttMs} ms)")
        return true
    }

    private fun switchToWorkerSync(): Boolean {
        val current = _profile.value
        if (current.worker.validate().isNotEmpty()) return false
        updateProfile {
            it.copy(
                claudeChannel = OutboundChannel.WORKER,
                aiGeneralChannel = OutboundChannel.PRIMARY_AUTO,
            )
        }
        return true
    }

    fun runAudit() {
        scope.launch {
            _busy.value = true
            try {
                val current = _profile.value
                val client: AuditHttpClient =
                    OkHttpAuditHttpClient(
                        proxyPort = activeProxyPort(current),
                        proxyUser = current.hotspot.username,
                        proxyPassword = current.hotspot.password,
                    )
                _audit.value = IpDnsAudit(client).run()
            } finally {
                _busy.value = false
            }
        }
    }

    fun refreshSniffer() {
        scope.launch {
            val payload =
                withContext(Dispatchers.IO) {
                    runCatching {
                        val client =
                            OkHttpClient
                                .Builder()
                                .connectTimeout(2, TimeUnit.SECONDS)
                                .readTimeout(2, TimeUnit.SECONDS)
                                .build()
                        val request =
                            Request
                                .Builder()
                                .url("http://127.0.0.1:9090/connections")
                                .header("Authorization", "Bearer ${_profile.value.clashApiSecret}")
                                .build()
                        client.newCall(request).execute().use { response ->
                            if (response.isSuccessful) response.body?.string() else null
                        }
                    }.getOrNull()
                }
            if (payload != null) {
                sniffer.recordClashConnections(payload, System.currentTimeMillis())
            } else {
                log("sniffer: Clash API is not reachable")
            }
            _sniffer.value = sniffer.snapshot()
        }
    }

    fun addDomainFromSniffer(host: String) {
        val updated =
            runCatching { sniffer.addToTunnel(host, _profile.value.customDomains) }.getOrElse { err ->
                _message.value = "Некорректный домен: ${err.message}"
                return
            }
        updateProfile("Домен $host добавлен в туннель") { it.copy(customDomains = updated) }
        sniffer.record(host, SniffedRoute.PROXY, System.currentTimeMillis())
        _sniffer.value = sniffer.snapshot()
    }

    // ---------------------------------------------------------------------
    // Profile editing
    // ---------------------------------------------------------------------

    fun setRoutingMode(mode: RoutingMode) {
        val label =
            when (mode) {
                RoutingMode.DNS_ONLY -> "Только DNS (без VPN)"
                RoutingMode.SMART -> "Умный VPN (Поездка)"
                RoutingMode.FULL_TUNNEL -> "Весь трафик (VPN)"
            }
        updateProfile("Режим: $label") { it.copy(routingMode = mode) }
    }

    private val _smartDnsPings = MutableStateFlow<Map<String, ServerProbeStatus>>(emptyMap())
    val smartDnsPings: StateFlow<Map<String, ServerProbeStatus>> = _smartDnsPings

    /** Real RFC 8484 DoH POST + RFC 7858 DoT TLS:853 probe with live AI-unblock detection. */
    fun probeAllSmartDns(autoSelectBest: Boolean = false) {
        scope.launch {
            _busy.value = true
            try {
                val results =
                    withContext(Dispatchers.IO) {
                        val client =
                            OkHttpClient
                                .Builder()
                                .connectTimeout(3, TimeUnit.SECONDS)
                                .readTimeout(4, TimeUnit.SECONDS)
                                .build()
                        val mediaType = "application/dns-message".toMediaType()
                        coroutineScope {
                            CleanServerCatalog.CLEAN_SMART_DNS_PRESETS
                                .map { preset ->
                                    async {
                                        val host = preset.host.trim()
                                        val status =
                                            when {
                                                host.startsWith("tls://", true) -> {
                                                    val rest = host.removePrefix("tls://").substringBefore('/')
                                                    val h = rest.substringBefore(':')
                                                    val p = rest.substringAfter(':', "853").toIntOrNull() ?: 853
                                                    probeDotWithAiCheck(host, h, p)
                                                }
                                                host.startsWith("quic://", true) -> {
                                                    val rest = host.removePrefix("quic://").substringBefore('/')
                                                    val h = rest.substringBefore(':')
                                                    val p = rest.substringAfter(':', "853").toIntOrNull() ?: 853
                                                    probeUdpQuic(h, p, 3000).copy(tag = host)
                                                }
                                                else -> probeDohWithAiCheck(client, mediaType, host)
                                            }
                                        host to status
                                    }
                                }.awaitAll()
                                .toMap()
                        }
                    }
                _smartDnsPings.value = results
                val reachable = results.values.filter { it.reachable }
                val bestAi = reachable.filter { it.detail.contains("AI ✓") }.minByOrNull { it.latencyMs }
                val bestFast = reachable.minByOrNull { it.latencyMs }
                val chosen = bestAi ?: bestFast
                if (autoSelectBest && chosen != null) {
                    updateSmartDns(chosen.tag)
                    val title =
                        CleanServerCatalog.CLEAN_SMART_DNS_PRESETS
                            .firstOrNull { it.host.equals(chosen.tag, true) }
                            ?.title ?: chosen.tag
                    _message.value = "Выбран лучший DNS: $title (${chosen.detail})"
                } else {
                    _message.value =
                        if (chosen != null) {
                            "Проверено ${reachable.size}/${results.size} DNS. Лучший: ${chosen.tag} (${chosen.detail})"
                        } else {
                            "DNS-серверы не ответили (проверьте интернет)"
                        }
                }
            } finally {
                _busy.value = false
            }
        }
    }

    private fun buildDnsAQuery(
        domain: String,
        txId: Int = 0x4242,
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write((txId shr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        domain.split('.').forEach { label ->
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size and 0xFF)
            out.write(b)
        }
        out.write(byteArrayOf(0x00, 0x00, 0x01, 0x00, 0x01))
        return out.toByteArray()
    }

    private fun parseFirstARecord(bytes: ByteArray): String? {
        if (bytes.size < 12) return null
        val ancount = ((bytes[6].toInt() and 0xFF) shl 8) or (bytes[7].toInt() and 0xFF)
        if (ancount <= 0) return null
        var off = 12
        while (off < bytes.size && bytes[off].toInt() != 0) {
            val len = bytes[off].toInt() and 0xFF
            if ((len and 0xC0) == 0xC0) {
                off += 2
                break
            }
            off += 1 + len
        }
        if (off < bytes.size && bytes[off].toInt() == 0) off += 1
        off += 4 // qtype + qclass
        for (i in 0 until ancount) {
            if (off + 10 > bytes.size) break
            val b = bytes[off].toInt() and 0xFF
            if ((b and 0xC0) == 0xC0) {
                off += 2
            } else {
                while (off < bytes.size && bytes[off].toInt() != 0) {
                    off += 1 + (bytes[off].toInt() and 0xFF)
                }
                off += 1
            }
            if (off + 10 > bytes.size) break
            val type = ((bytes[off].toInt() and 0xFF) shl 8) or (bytes[off + 1].toInt() and 0xFF)
            val rdlen = ((bytes[off + 8].toInt() and 0xFF) shl 8) or (bytes[off + 9].toInt() and 0xFF)
            off += 10
            if (type == 1 && rdlen == 4 && off + 4 <= bytes.size) {
                return "${bytes[off].toInt() and 0xFF}.${bytes[off + 1].toInt() and 0xFF}.${bytes[off + 2].toInt() and 0xFF}.${bytes[off + 3].toInt() and 0xFF}"
            }
            off += rdlen
        }
        return null
    }

    private fun isLikelyProxiedAiIp(
        domain: String,
        ip: String?,
    ): Boolean {
        if (ip.isNullOrBlank() || ip == "0.0.0.0") return false
        return when (domain) {
            "claude.ai" -> !ip.startsWith("160.79.104.")
            "gemini.google.com" -> !ip.startsWith("142.251.") && !ip.startsWith("142.250.") && !ip.startsWith("172.217.")
            else ->
                !ip.startsWith("172.64.") &&
                    !ip.startsWith("104.18.") &&
                    !ip.startsWith("8.47.69.") &&
                    !ip.startsWith("8.6.112.")
        }
    }

    private fun formatDnsProbeDetail(
        ms: Long,
        proto: String,
        claudeIp: String?,
        aiProxied: Boolean,
    ): String =
        when {
            claudeIp == "0.0.0.0" -> "$ms мс ($proto) • CL ✗"
            aiProxied -> "$ms мс ($proto) • AI ✓"
            else -> "$ms мс ($proto)"
        }

    private fun probeDotWithAiCheck(
        tag: String,
        host: String,
        port: Int,
    ): ServerProbeStatus =
        runCatching {
            val started = System.nanoTime()
            val factory =
                javax.net.ssl.SSLSocketFactory
                    .getDefault() as javax.net.ssl.SSLSocketFactory
            val raw = java.net.Socket()
            raw.connect(java.net.InetSocketAddress(host, port), 3500)
            raw.soTimeout = 3500
            val ssl = factory.createSocket(raw, host, port, true) as javax.net.ssl.SSLSocket
            ssl.use { sock ->
                sock.startHandshake()
                val out = sock.getOutputStream()
                val inp = sock.getInputStream()

                fun query(
                    domain: String,
                    txId: Int,
                ): Pair<Boolean, String?> {
                    val q = buildDnsAQuery(domain, txId)
                    out.write((q.size shr 8) and 0xFF)
                    out.write(q.size and 0xFF)
                    out.write(q)
                    out.flush()
                    val hi = inp.read()
                    val lo = inp.read()
                    if (hi < 0 || lo < 0) return false to null
                    val len = (hi shl 8) or lo
                    if (len < 12 || len > 4096) return false to null
                    val resp = ByteArray(len)
                    var read = 0
                    while (read < len) {
                        val n = inp.read(resp, read, len - read)
                        if (n <= 0) return false to null
                        read += n
                    }
                    val ok = (resp[3].toInt() and 0x0F) == 0
                    return ok to parseFirstARecord(resp)
                }

                val (cgOk, cgIp) = query("chatgpt.com", 0x4242)
                val ms = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                if (!cgOk) {
                    return@runCatching ServerProbeStatus(tag = tag, reachable = false, latencyMs = -1L, detail = "DoT ошибка")
                }
                val clIp = runCatching { query("claude.ai", 0x4243).second }.getOrNull()
                val gmIp = runCatching { query("gemini.google.com", 0x4244).second }.getOrNull()
                val aiProxied =
                    isLikelyProxiedAiIp("chatgpt.com", cgIp) ||
                        isLikelyProxiedAiIp("claude.ai", clIp) ||
                        isLikelyProxiedAiIp("gemini.google.com", gmIp)
                ServerProbeStatus(
                    tag = tag,
                    reachable = true,
                    latencyMs = ms,
                    detail = formatDnsProbeDetail(ms, "DoT", clIp, aiProxied),
                )
            }
        }.getOrElse {
            probeTcpHost(host, port, 2500).let { tcp ->
                if (tcp.reachable) {
                    tcp.copy(tag = tag, detail = "${tcp.latencyMs} мс (DoT TCP)")
                } else {
                    ServerProbeStatus(tag = tag, reachable = false, latencyMs = -1L, detail = "таймаут")
                }
            }
        }

    private fun probeDohWithAiCheck(
        client: OkHttpClient,
        mediaType: okhttp3.MediaType,
        host: String,
    ): ServerProbeStatus {
        val url =
            com.roadshield.core.network.model
                .SmartDnsConfig(host)
                .dohUrl
        val started = System.nanoTime()

        fun queryDoh(
            domain: String,
            txId: Int,
        ): Pair<Int, String?> {
            val body = buildDnsAQuery(domain, txId).toRequestBody(mediaType)
            val req =
                Request
                    .Builder()
                    .url(url)
                    .header("Accept", "application/dns-message")
                    .post(body)
                    .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return resp.code to null
                val bytes = resp.body?.bytes() ?: ByteArray(0)
                val valid =
                    bytes.size >= 12 &&
                        bytes[0] == ((txId shr 8) and 0xFF).toByte() &&
                        bytes[1] == (txId and 0xFF).toByte() &&
                        (bytes[3].toInt() and 0x0F) == 0
                return if (valid) 200 to parseFirstARecord(bytes) else resp.code to null
            }
        }

        return runCatching {
            val (code, cgIp) = queryDoh("chatgpt.com", 0x4242)
            val ms = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
            if (code == 505) {
                val h =
                    host
                        .removePrefix("https://")
                        .removePrefix("http://")
                        .substringBefore('/')
                        .substringBefore(':')
                return@runCatching probeTcpHost(h, 443, 2500).copy(tag = host, detail = "$ms мс (HTTP/2 DoH)")
            }
            if (code != 200) {
                return@runCatching ServerProbeStatus(tag = host, reachable = false, latencyMs = -1L, detail = "HTTP $code")
            }
            val clIp = runCatching { queryDoh("claude.ai", 0x4243).second }.getOrNull()
            val gmIp = runCatching { queryDoh("gemini.google.com", 0x4244).second }.getOrNull()
            val aiProxied =
                isLikelyProxiedAiIp("chatgpt.com", cgIp) ||
                    isLikelyProxiedAiIp("claude.ai", clIp) ||
                    isLikelyProxiedAiIp("gemini.google.com", gmIp)
            ServerProbeStatus(
                tag = host,
                reachable = true,
                latencyMs = ms,
                detail = formatDnsProbeDetail(ms, "DoH", clIp, aiProxied),
            )
        }.getOrElse {
            ServerProbeStatus(tag = host, reachable = false, latencyMs = -1L, detail = "таймаут")
        }
    }

    fun setDataSaver(enabled: Boolean) {
        updateProfile { it.copy(dataSaverEnabled = enabled) }
    }

    fun setYoutubeEnabled(enabled: Boolean) {
        updateProfile { it.copy(youtubeEnabled = enabled) }
    }

    fun setHotspotEnabled(enabled: Boolean) {
        updateProfile { profile ->
            if (enabled) {
                val detected = detectHotspotIpv4()
                if (detected != null && detected != profile.hotspot.phoneIp) {
                    profile.copy(hotspotEnabled = true, hotspot = profile.hotspot.copy(phoneIp = detected))
                } else {
                    profile.copy(hotspotEnabled = true)
                }
            } else {
                profile.copy(hotspotEnabled = false)
            }
        }
        if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
            requestCleanReconnect()
        }
    }

    fun setAutoConnectOnBoot(enabled: Boolean) {
        updateProfile(
            if (enabled) "Автоподключение при загрузке включено" else "Автоподключение при загрузке выключено",
        ) {
            it.copy(autoConnectOnBoot = enabled)
        }
    }

    fun dismissWifiSuggestion() {
        dismissedWifiKeys += networkMonitor.snapshot.value.networkKey
        _suggestFullTunnelWifi.value = null
    }

    fun acceptWifiFullTunnel() {
        dismissedWifiKeys += networkMonitor.snapshot.value.networkKey
        _suggestFullTunnelWifi.value = null
        updateProfile("Включён режим «Весь трафик» для публичного Wi-Fi") {
            it.copy(routingMode = RoutingMode.FULL_TUNNEL)
        }
        if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
            requestCleanReconnect()
        }
    }

    fun runSpeedtest() {
        if (VpnRuntime.state.value != ConnectionState.CONNECTED) {
            _message.value = "Подключите VPN перед замером скорости"
            return
        }
        scope.launch {
            _busy.value = true
            try {
                val res =
                    withContext(Dispatchers.IO) {
                        val current = _profile.value
                        val proxyClient =
                            OkHttpClient
                                .Builder()
                                .proxy(
                                    java.net.Proxy(
                                        java.net.Proxy.Type.HTTP,
                                        java.net.InetSocketAddress("127.0.0.1", activeProxyPort(current)),
                                    ),
                                ).proxyAuthenticator { _, response ->
                                    response.request
                                        .newBuilder()
                                        .header(
                                            "Proxy-Authorization",
                                            okhttp3.Credentials.basic(current.hotspot.username, current.hotspot.password),
                                        ).build()
                                }.connectTimeout(6, TimeUnit.SECONDS)
                                .readTimeout(12, TimeUnit.SECONDS)
                                .callTimeout(15, TimeUnit.SECONDS)
                                .build()
                        val targets =
                            listOf(
                                "https://speed.cloudflare.com/__down?bytes=3000000" to null,
                                "https://ash-speed.hetzner.com/100MB.bin" to "bytes=0-3145727",
                            )
                        var lastErr = "Speedtest недоступен"
                        var out: SpeedtestResult? = null
                        for ((url, rangeHdr) in targets) {
                            val reqBuilder =
                                Request
                                    .Builder()
                                    .url(url)
                                    .header("User-Agent", "RoadShield/2.1.0")
                            if (rangeHdr != null) reqBuilder.header("Range", rangeHdr)
                            val started = System.nanoTime()
                            val attempt =
                                runCatching {
                                    proxyClient.newCall(reqBuilder.build()).execute().use { resp ->
                                        if (!resp.isSuccessful) error("HTTP ${resp.code}")
                                        val ttfbMs = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                                        val body = resp.body ?: error("empty body")
                                        val buf = ByteArray(16 * 1024)
                                        var total = 0L
                                        val deadline = started + 12_000_000_000L
                                        body.byteStream().use { input ->
                                            while (total < 3_000_000L && System.nanoTime() < deadline) {
                                                val n = input.read(buf)
                                                if (n <= 0) break
                                                total += n
                                            }
                                        }
                                        val elapsedMs = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                                        val mbps = (total * 8.0) / ((elapsedMs / 1000.0) * 1_000_000.0)
                                        val host = Uri.parse(url).host ?: url
                                        SpeedtestResult(
                                            ok = total > 0L,
                                            ttfbMs = ttfbMs,
                                            downloadMbps = Math.round(mbps * 10.0) / 10.0,
                                            bytesRead = total,
                                            durationMs = elapsedMs,
                                            endpoint = host,
                                        )
                                    }
                                }
                            if (attempt.isSuccess) {
                                out = attempt.getOrThrow()
                                break
                            } else {
                                lastErr = attempt.exceptionOrNull()?.message ?: lastErr
                            }
                        }
                        out ?: SpeedtestResult(false, 0L, 0.0, 0L, 0L, "", lastErr)
                    }
                _speedtest.value = res
                _message.value =
                    if (res.ok) {
                        "Скорость: ${res.downloadMbps} Мбит/с • TTFB ${res.ttfbMs} мс (${res.endpoint})"
                    } else {
                        "Speedtest: ${res.error}"
                    }
            } finally {
                _busy.value = false
            }
        }
    }

    suspend fun connectIfAutoBootEnabled() {
        if (_profile.value.warp.privateKey
                .isBlank() &&
            _profile.value.customServers.isEmpty()
        ) {
            hydrate()
        }
        if (!_profile.value.autoConnectOnBoot) return
        if (android.net.VpnService.prepare(context) != null) {
            log("boot: VPN consent not granted, skipping auto-connect")
            return
        }
        log("boot: Always-On auto-connect starting VPN")
        connect()
    }

    fun detectHotspotIpv4(): String? =
        runCatching {
            val interfaces = java.net.NetworkInterface.getNetworkInterfaces() ?: return@runCatching null
            val candidates = mutableListOf<Pair<String, String>>()
            val excluded = listOf("tun", "tap", "wg", "tailscale", "rmnet", "ccmni", "dummy", "p2p", "v4-", "zt")
            while (interfaces.hasMoreElements()) {
                val iface = interfaces.nextElement()
                val usable = runCatching { iface.isUp && !iface.isLoopback }.getOrDefault(false)
                if (!usable) continue
                val name = iface.name.lowercase()
                if (excluded.any { name.contains(it) }) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is java.net.Inet4Address &&
                        addr.isSiteLocalAddress &&
                        !addr.isLoopbackAddress &&
                        !addr.isLinkLocalAddress
                    ) {
                        val ip = addr.hostAddress ?: continue
                        candidates += name to ip
                    }
                }
            }
            candidates.firstOrNull { (n, _) -> n.startsWith("ap") || n.startsWith("swlan") || n.startsWith("rndis") }?.second
                ?: candidates.firstOrNull { (_, ip) -> ip.startsWith("192.168.43.") }?.second
                ?: LocalSyncAddress.selectCurrent()?.hostAddress
        }.getOrNull()

    fun refreshHotspotIp() {
        scope.launch {
            val detected = withContext(Dispatchers.IO) { detectHotspotIpv4() }
            if (detected != null) {
                updateProfile("IP точки доступа: $detected") { p ->
                    p.copy(hotspot = p.hotspot.copy(phoneIp = detected))
                }
            } else {
                _message.value = "Не удалось определить локальный IP (включите точку доступа или Wi-Fi)"
            }
        }
    }

    private fun currentUtcDate(): String {
        val fmt = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US)
        fmt.timeZone = java.util.TimeZone.getTimeZone("UTC")
        return fmt.format(java.util.Date())
    }

    fun recordTrafficDelta(
        uploadDelta: Long,
        downloadDelta: Long,
    ) {
        if (uploadDelta <= 0L && downloadDelta <= 0L) return
        val today = currentUtcDate()
        val updated =
            synchronized(trafficStatsLock) {
                val list = _trafficStats.value.toMutableList()
                val idx = list.indexOfFirst { it.date == today }
                if (idx >= 0) {
                    val cur = list[idx]
                    list[idx] =
                        cur.copy(
                            uploadBytes = cur.uploadBytes + uploadDelta.coerceAtLeast(0L),
                            downloadBytes = cur.downloadBytes + downloadDelta.coerceAtLeast(0L),
                        )
                } else {
                    list +=
                        DailyTrafficStat(
                            date = today,
                            uploadBytes = uploadDelta.coerceAtLeast(0L),
                            downloadBytes = downloadDelta.coerceAtLeast(0L),
                        )
                }
                val trimmed = list.sortedBy { it.date }.takeLast(14)
                _trafficStats.value = trimmed
                trimmed
            }
        val now = System.currentTimeMillis()
        if (now - lastTrafficPersistMs >= 10_000L) {
            lastTrafficPersistMs = now
            scope.launch(Dispatchers.IO) {
                runCatching {
                    trafficStatsFile.writeText(json.encodeToString(ListSerializer(DailyTrafficStat.serializer()), updated))
                }
            }
        }
    }

    fun flushTrafficStats() {
        val snapshot = synchronized(trafficStatsLock) { _trafficStats.value }
        lastTrafficPersistMs = System.currentTimeMillis()
        scope.launch(Dispatchers.IO) {
            runCatching {
                trafficStatsFile.writeText(json.encodeToString(ListSerializer(DailyTrafficStat.serializer()), snapshot))
            }
        }
    }

    fun resetTrafficStats() {
        synchronized(trafficStatsLock) {
            _trafficStats.value = emptyList()
        }
        lastTrafficPersistMs = 0L
        scope.launch(Dispatchers.IO) {
            runCatching {
                if (trafficStatsFile.exists()) trafficStatsFile.delete()
            }
        }
        _message.value = "Статистика трафика сброшена"
    }

    fun setAiGuard(
        openAi: Boolean,
        gemini: Boolean,
    ) {
        updateProfile { it.copy(aiGuardOpenAi = openAi, aiGuardGemini = gemini) }
    }

    fun setDarkTheme(enabled: Boolean) {
        updateProfile { it.copy(darkTheme = enabled) }
    }

    fun setUiLanguage(code: String) {
        val language = UiStrings.normalize(code)
        UiStrings.apply(language.code)
        updateProfile { it.copy(language = language.code) }
        _message.value =
            if (language == UiStrings.Language.EN) {
                "Interface language: English"
            } else {
                "Язык интерфейса: Русский"
            }
    }

    fun setTransitMode(enabled: Boolean) {
        updateProfile { it.copy(transitMode = enabled) }
        _message.value = if (enabled) "Режим поезда включён (переключение 45 с)" else "Режим поезда выключен (3 мин)"
    }

    fun setCloudflareFreeMode(enabled: Boolean) {
        updateProfile { it.copy(cloudflareFreeMode = enabled) }
        _message.value =
            if (enabled) {
                "Режим «Без Cloudflare» включён (только независимые узлы)"
            } else {
                "Cloudflare/WARP возвращены в автопул"
            }
    }

    fun setWarpMasqueEnabled(enabled: Boolean) {
        updateProfile(
            if (enabled) {
                "WARP MASQUE (TCP/443) включён"
            } else {
                "WARP MASQUE выключен"
            },
        ) {
            it.copy(warpMasque = it.warpMasque.copy(enabled = enabled))
        }
        masqueSidecar.setEnabled(enabled)
        if (!enabled) masqueSidecar.stop()
    }

    fun registerWarpMasque() {
        scope.launch {
            _busy.value = true
            try {
                val result = masqueSidecar.register()
                if (result.isSuccess) {
                    _message.value = "WARP MASQUE зарегистрирован (ключ в Android Keystore)"
                    if (_profile.value.warpMasque.enabled && VpnRuntime.state.value == ConnectionState.CONNECTED) {
                        requestCleanReconnect()
                    }
                } else {
                    _message.value = "WARP MASQUE: ${result.exceptionOrNull()?.message ?: "ошибка регистрации"}"
                }
            } finally {
                _busy.value = false
            }
        }
    }

    fun stopMasqueSidecar() {
        masqueSidecar.stopQuietly()
    }

    fun setBypassPack(
        pack: String,
        enabled: Boolean,
    ) {
        updateProfile { p ->
            when (pack) {
                "ai_extended" -> p.copy(bypassAiExtended = enabled)
                "dev_cloud" -> p.copy(bypassDevCloud = enabled)
                "productivity" -> p.copy(bypassProductivity = enabled)
                "social_comm" -> p.copy(bypassSocialComm = enabled)
                "media_travel" -> p.copy(bypassMediaTravel = enabled)
                else -> p
            }
        }
    }

    fun togglePinServer(id: String) {
        val current = _profile.value
        val target = current.customServers.firstOrNull { it.id == id } ?: return
        val nextPinned = !target.pinned
        updateProfile(if (nextPinned) "Закреплён: ${target.name}" else "Откреплён: ${target.name}") { p ->
            val updated =
                p.customServers
                    .map { node -> if (node.id == id) node.copy(pinned = nextPinned) else node }
                    .sortedByDescending { it.pinned }
            p.copy(customServers = updated)
        }
    }

    fun setFallbackDns(hostInput: String) {
        val host = hostInput.trim()
        if (host.isNotEmpty() && (host.any { it.isWhitespace() || it in "?#&" } || host.startsWith('/'))) {
            _message.value = "Некорректный резервный DNS"
            return
        }
        updateProfile(if (host.isEmpty()) "Резервный DNS отключён" else "Резервный DNS: $host") {
            it.copy(fallbackDnsHost = host)
        }
    }

    fun setTlsFragmentEnabled(enabled: Boolean) {
        updateProfile(if (enabled) "Анти-ТСПУ фрагментация TLS включена" else "Фрагментация TLS выключена") {
            it.copy(tlsFragmentEnabled = enabled)
        }
    }

    fun setWatchdogEnabled(enabled: Boolean) {
        updateProfile(if (enabled) "Автопилот (Watchdog) включён" else "Автопилот выключен") {
            it.copy(watchdogEnabled = enabled)
        }
    }

    fun setAutoRefreshHours(hours: Int) {
        val clamped = hours.coerceIn(0, 168)
        updateProfile(if (clamped == 0) "Автообновление подписок выкл." else "Автообновление подписок: каждые $clamped ч") {
            it.copy(autoRefreshHours = clamped)
        }
    }

    fun setGeoipRuDirect(enabled: Boolean) {
        updateProfile(if (enabled) "GeoIP RU напрямую включён" else "GeoIP RU напрямую выключен") {
            it.copy(geoipRuDirect = enabled)
        }
    }

    // ---- MeshVPN (SmartRoute): country exits + entry -> exit chained paths ----

    fun currentMeshPlan(): com.roadshield.core.network.mesh.MeshPlan =
        com.roadshield.core.network.mesh.MeshPlanner.plan(
            nodes = _profile.value.activeCustomServers(),
            settings = _profile.value.mesh,
            availableGeoCountries =
                com.roadshield.core.network.mesh.MeshPlanner.BUNDLED_GEO_COUNTRIES
                    .toSet(),
            nowMs = System.currentTimeMillis(),
        )

    fun setMeshEnabled(enabled: Boolean) {
        updateProfile(if (enabled) "MeshVPN включён: умный выход по странам" else "MeshVPN выключен") {
            it.copy(mesh = it.mesh.copy(enabled = enabled))
        }
        if (!enabled) {
            _meshStatus.value =
                _meshStatus.value.copy(
                    activePathKind = "",
                    entryName = "",
                    exitName = "",
                    activeCountryCode = "",
                    activeCountryName = "",
                    entryCountryCode = "",
                    exitCountryCode = "",
                    entryLatencyMs = -1L,
                    exitLatencyMs = -1L,
                    phase = com.roadshield.core.network.mesh.MeshStatus.PHASE_IDLE,
                )
        }
        publishMeshStatus()
        if (enabled && VpnRuntime.state.value == ConnectionState.CONNECTED) requestCleanReconnect()
    }

    fun updateMeshSettings(transform: (com.roadshield.core.network.mesh.MeshSettings) -> com.roadshield.core.network.mesh.MeshSettings) {
        updateProfile("Настройки MeshVPN обновлены") { p ->
            p.copy(mesh = transform(p.mesh))
        }
        publishMeshStatus()
        if (_profile.value.mesh.enabled && VpnRuntime.state.value == ConnectionState.CONNECTED) requestCleanReconnect()
    }

    fun publishMeshStatus(
        phase: String? = null,
        message: String? = null,
    ) {
        val plan = currentMeshPlan()
        val previous = _meshStatus.value
        val liveCount =
            _profile.value.customServers.count { it.lastLatencyMs in 1..15_000L }
        _meshStatus.value =
            com.roadshield.core.network.mesh.MeshStatus(
                active = _profile.value.mesh.enabled && plan.paths.isNotEmpty(),
                phase = phase ?: previous.phase,
                totalTunnels = plan.totalCandidates,
                liveTunnels = liveCount,
                chainPaths = plan.paths.count { it.isChain },
                countries = plan.countryGroups.size,
                activeCountryCode = previous.activeCountryCode,
                activeCountryName = previous.activeCountryName,
                entryName = previous.entryName,
                exitName = previous.exitName,
                entryCountryCode = previous.entryCountryCode,
                exitCountryCode = previous.exitCountryCode,
                entryLatencyMs = previous.entryLatencyMs,
                exitLatencyMs = previous.exitLatencyMs,
                activePathKind = previous.activePathKind,
                message = message ?: previous.message,
                lastUpdatedMs = System.currentTimeMillis(),
            )
    }

    /**
     * Rebuilds the mesh pool end-to-end: refreshes compact anti-DPI feeds, re-probes nodes
     * through the running sing-box Clash API when connected, re-plans country groups/chains
     * and reloads the tunnel so the new mesh configuration takes effect.
     */
    fun refreshMesh() {
        scope.launch {
            _busy.value = true
            try {
                _meshStatus.value =
                    _meshStatus.value.copy(
                        phase = com.roadshield.core.network.mesh.MeshStatus.PHASE_DISCOVERING,
                        message = "Обновление пула туннелей из живых фидов…",
                    )
                runCatching {
                    discoverQualityServersSync(
                        feedIds = emptyList(),
                        customSubUrl = "",
                        dpiResistantOnly = true,
                        maxKeep = 24,
                    )
                }
                _meshStatus.value =
                    _meshStatus.value.copy(
                        phase = com.roadshield.core.network.mesh.MeshStatus.PHASE_PROBING,
                        message = "Проверка задержек и доступности сервисов…",
                    )
                // Node liveness is already verified by the real-protocol headless scan inside
                // discovery; querying Clash API here would test new tags against the previous config.
                publishMeshStatus(
                    phase = com.roadshield.core.network.mesh.MeshStatus.PHASE_BUILDING,
                    message = "Построение mesh-маршрутов и цепочек…",
                )
                val plan = currentMeshPlan()
                if (_profile.value.mesh.enabled &&
                    VpnRuntime.state.value == ConnectionState.CONNECTED
                ) {
                    requestCleanReconnect()
                    kotlinx.coroutines.delay(3_500L)
                }
                publishMeshStatus(
                    phase =
                        if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
                            com.roadshield.core.network.mesh.MeshStatus.PHASE_CONNECTED
                        } else {
                            com.roadshield.core.network.mesh.MeshStatus.PHASE_IDLE
                        },
                    message =
                        "Туннелей: ${plan.usableNodes}, стран: ${plan.countryGroups.size}, " +
                            "цепочек: ${plan.paths.count { it.isChain }}",
                )
                runCatching { refreshMeshActivePath() }
            } catch (err: CancellationException) {
                throw err
            } catch (err: Throwable) {
                _meshStatus.value =
                    _meshStatus.value.copy(
                        phase = com.roadshield.core.network.mesh.MeshStatus.PHASE_ERROR,
                        message = "Не удалось обновить MeshVPN: ${err.javaClass.simpleName}",
                    )
            } finally {
                _busy.value = false
            }
        }
    }

    /** Best-effort resolution of the currently selected mesh path via the Clash API. */
    private suspend fun refreshMeshActivePath() =
        withContext(Dispatchers.IO) {
            val secret = _profile.value.clashApiSecret
            val base = "http://127.0.0.1:9090"

            fun clashNow(group: String): String? =
                runCatching {
                    val client =
                        okhttp3.OkHttpClient
                            .Builder()
                            .connectTimeout(1, java.util.concurrent.TimeUnit.SECONDS)
                            .readTimeout(2, java.util.concurrent.TimeUnit.SECONDS)
                            .build()
                    val request =
                        okhttp3.Request
                            .Builder()
                            .url("$base/proxies/${java.net.URLEncoder.encode(group, "UTF-8")}")
                            .header("Authorization", "Bearer $secret")
                            .build()
                    client.newCall(request).execute().use { response ->
                        if (!response.isSuccessful) return@use null
                        val body = response.body?.string().orEmpty()
                        org.json
                            .JSONObject(body)
                            .optString("now")
                            .takeIf { it.isNotBlank() }
                    }
                }.getOrNull()

            val rootNow = clashNow(com.roadshield.core.network.mesh.MeshSettings.MESH_AUTO_TAG) ?: return@withContext
            val plan = currentMeshPlan()
            var pathTag = rootNow
            var groupCountry = ""
            if (rootNow.startsWith("mesh-") && rootNow.endsWith("-auto")) {
                groupCountry =
                    plan.countryGroups
                        .firstOrNull { it.groupTag == rootNow }
                        ?.countryCode
                        .orEmpty()
                pathTag = clashNow(rootNow) ?: rootNow
            }
            val byTag = _profile.value.customServers.associateBy { it.outboundTag }
            val path = plan.paths.firstOrNull { it.outboundTag == pathTag }
            val exitTag = path?.exitTag ?: pathTag
            val entryTag = path?.entryTag
            val exitNode = byTag[exitTag]
            val entryNode = entryTag?.let { byTag[it] }
            val exitCountry =
                groupCountry.ifBlank {
                    exitNode
                        ?.let {
                            com.roadshield.core.network.mesh.MeshGeo
                                .countryOf(it)
                        }.orEmpty()
                }
            val entryCountry =
                entryNode
                    ?.let {
                        com.roadshield.core.network.mesh.MeshGeo
                            .countryOf(it)
                    }.orEmpty()
            _meshStatus.value =
                _meshStatus.value.copy(
                    phase = com.roadshield.core.network.mesh.MeshStatus.PHASE_CONNECTED,
                    activeCountryCode = exitCountry,
                    activeCountryName =
                        com.roadshield.core.network.mesh.MeshGeo
                            .countryNameRu(exitCountry),
                    entryName = entryNode?.name.orEmpty(),
                    exitName = exitNode?.name.orEmpty(),
                    entryCountryCode = entryCountry,
                    exitCountryCode = exitCountry,
                    entryLatencyMs = entryNode?.lastLatencyMs ?: -1L,
                    exitLatencyMs = exitNode?.lastLatencyMs ?: -1L,
                    activePathKind = path?.kind ?: com.roadshield.core.network.mesh.MeshPath.KIND_DIRECT,
                    lastUpdatedMs = System.currentTimeMillis(),
                )
        }

    fun setBypassGoogleAuth(enabled: Boolean) {
        updateProfile(
            if (enabled) {
                "Google Auth & Media через VPN (вкл.)"
            } else {
                "Google Auth & Media напрямую (выкл.)"
            },
        ) {
            it.copy(bypassGoogleAuth = enabled)
        }
    }

    fun setTransportOverride(overrideMode: String) {
        val clean = overrideMode.lowercase().takeIf { it in setOf("auto", "wifi", "mobile") } ?: "auto"
        val label =
            when (clean) {
                "wifi" -> "Профиль сети: всегда Wi-Fi"
                "mobile" -> "Профиль сети: всегда Мобильная сеть"
                else -> "Профиль сети: Авто (Wi-Fi / 4G-5G)"
            }
        updateProfile(label) { it.copy(transportOverride = clean) }
    }

    fun updateTransportProfile(
        isMobile: Boolean,
        transform: (
            com.roadshield.core.network.model.TransportProfileSettings,
        ) -> com.roadshield.core.network.model.TransportProfileSettings,
    ) {
        val label = if (isMobile) "Профиль Мобильная сеть обновлён" else "Профиль Wi-Fi обновлён"
        updateProfile(label) { p ->
            if (isMobile) {
                p.copy(mobileProfile = transform(p.mobileProfile).normalized())
            } else {
                p.copy(wifiProfile = transform(p.wifiProfile).normalized())
            }
        }
    }

    fun clearSiteTroubleshoot() {
        _siteTroubleshoot.value = null
    }

    fun diagnoseSite(rawDomain: String) {
        val domain =
            rawDomain
                .trim()
                .lowercase()
                .removePrefix("https://")
                .removePrefix("http://")
                .substringBefore('/')
                .substringBefore(':')
        if (domain.isBlank() || !domain.contains('.')) {
            _message.value = "Введите корректный домен (например, antigravity.google)"
            return
        }
        scope.launch {
            _busy.value = true
            try {
                val p = _profile.value
                val routed = guessOutboundForDomain(p, domain)
                val isConnected = VpnRuntime.state.value == ConnectionState.CONNECTED && p.routingMode != RoutingMode.DNS_ONLY
                val proxyProbe =
                    if (isConnected) {
                        val port = VpnRuntime.activeProxyPort.value ?: p.hotspot.proxyPort
                        OkHttpHttpProbe(
                            proxyHost = "127.0.0.1",
                            proxyPort = port,
                            proxyUser = p.hotspot.username,
                            proxyPassword = p.hotspot.password,
                            direct = false,
                        )
                    } else {
                        null
                    }
                val directProbe = OkHttpHttpProbe(direct = true)
                val res =
                    withContext(Dispatchers.IO) {
                        ServiceHealthChecker.diagnoseSite(domain, routed, directProbe, proxyProbe)
                    }
                _siteTroubleshoot.value = res
                _message.value = "${res.domain}: ${res.verdict}"
            } finally {
                _busy.value = false
            }
        }
    }

    private fun guessOutboundForDomain(
        p: RoadShieldProfile,
        domain: String,
    ): String {
        fun matches(list: List<String>) =
            list.any { raw ->
                val clean = raw.trimStart('.').lowercase()
                domain == clean || domain.endsWith(".$clean")
            }
        return when {
            matches(com.roadshield.core.network.model.ServiceDomains.DIRECT_TLDS) ||
                matches(com.roadshield.core.network.model.ServiceDomains.DIRECT_RU_SERVICES) -> "direct-out"
            matches(com.roadshield.core.network.model.ServiceDomains.CLAUDE) -> "claude-out"
            matches(com.roadshield.core.network.model.ServiceDomains.TELEGRAM) -> "telegram-out"
            matches(com.roadshield.core.network.model.ServiceDomains.OPENAI) ||
                matches(com.roadshield.core.network.model.ServiceDomains.GOOGLE_AI) ||
                matches(com.roadshield.core.network.model.ServiceDomains.ANTIGRAVITY_API_DOMAINS) ||
                (p.bypassGoogleAuth && matches(com.roadshield.core.network.model.ServiceDomains.GOOGLE_AUTH_MEDIA_DOMAINS)) ||
                (p.bypassAiExtended && matches(com.roadshield.core.network.model.ServiceDomains.AI_EXTENDED_DOMAINS)) -> "ai-general-out"
            matches(com.roadshield.core.network.model.ServiceDomains.YOUTUBE) -> "youtube-out"
            matches(com.roadshield.core.network.model.ServiceDomains.HUGGINGFACE_DOMAINS) -> "huggingface-out"
            p.bypassDevCloud && matches(com.roadshield.core.network.model.ServiceDomains.DEV_CLOUD_DOMAINS) -> "dev-cloud-out"
            p.bypassMediaTravel && matches(com.roadshield.core.network.model.ServiceDomains.MEDIA_TRAVEL_DOMAINS) -> "media-travel-out"
            p.bypassProductivity && matches(com.roadshield.core.network.model.ServiceDomains.PRODUCTIVITY_DOMAINS) -> "primary-auto-out"
            p.bypassSocialComm && matches(com.roadshield.core.network.model.ServiceDomains.SOCIAL_COMM_DOMAINS) -> "non-worker-auto-out"
            p.customDomains.any {
                it.route == DomainRoute.PROXY &&
                    (
                        domain == it.domain ||
                            domain.endsWith(
                                ".${it.domain}",
                            )
                    )
            } -> "primary-auto-out"
            p.routingMode == RoutingMode.FULL_TUNNEL -> "primary-auto-out"
            else -> "direct-out"
        }
    }

    fun setAccentColor(accent: String) {
        val valid = accent.lowercase().takeIf { it in setOf("sky", "emerald", "violet", "amber") } ?: "sky"
        updateProfile("Тема акцента обновлена") {
            it.copy(accentColor = valid)
        }
    }

    fun setServiceNodeBinding(
        serviceKey: String,
        outboundTag: String,
    ) {
        if (serviceKey !in setOf("telegram", "claude", "ai_general", "huggingface", "youtube")) return
        if (serviceKey == "youtube" && outboundTag.startsWith("cf-worker-")) {
            _message.value = "YouTube не может использовать Cloudflare Worker"
            return
        }
        val cleanTag = outboundTag.trim()
        updateProfile(
            if (cleanTag.isBlank() ||
                cleanTag == "auto"
            ) {
                "Привязка $serviceKey сброшена на авто"
            } else {
                "Узел для $serviceKey: $cleanTag"
            },
        ) {
            val next = it.serviceNodeBindings.toMutableMap()
            if (cleanTag.isBlank() || cleanTag == "auto") {
                next.remove(serviceKey)
            } else {
                next[serviceKey] = cleanTag
            }
            it.copy(serviceNodeBindings = next)
        }
    }

    fun applyScenario(scenario: String) {
        when (scenario) {
            "train" ->
                updateProfile("Сценарий «Поезд»: 45с urltest, TLS Fragment, Data Saver, GeoIP RU напрямую") {
                    it.copy(
                        routingMode = RoutingMode.SMART,
                        transitMode = true,
                        tlsFragmentEnabled = true,
                        dataSaverEnabled = true,
                        watchdogEnabled = true,
                        geoipRuDirect = true,
                        bypassAiExtended = true,
                        bypassSocialComm = true,
                        bypassMediaTravel = true,
                        activeScenario = "train",
                    )
                }
            "ai_pro" ->
                updateProfile("Сценарий «AI Pro»: Comss DNS, AI Guard, Dev & AI пакеты") {
                    it.copy(
                        routingMode = RoutingMode.SMART,
                        aiGuardOpenAi = true,
                        aiGuardGemini = true,
                        bypassAiExtended = true,
                        bypassDevCloud = true,
                        bypassProductivity = true,
                        watchdogEnabled = true,
                        geoipRuDirect = true,
                        smartDns =
                            com.roadshield.core.network.model
                                .SmartDnsConfig(dohHost = "dns.comss.one"),
                        activeScenario = "ai_pro",
                    )
                }
            "hotel" ->
                updateProfile("Сценарий «Отель / Wi-Fi»: Весь трафик через туннель, TLS Fragment, AI Guard") {
                    it.copy(
                        routingMode = RoutingMode.FULL_TUNNEL,
                        transitMode = false,
                        tlsFragmentEnabled = true,
                        aiGuardOpenAi = true,
                        aiGuardGemini = true,
                        watchdogEnabled = true,
                        activeScenario = "hotel",
                    )
                }
            "home" ->
                updateProfile("Сценарий «Дом»: Умный режим, 3м urltest, GeoIP RU напрямую") {
                    it.copy(
                        routingMode = RoutingMode.SMART,
                        transitMode = false,
                        dataSaverEnabled = false,
                        tlsFragmentEnabled = false,
                        geoipRuDirect = true,
                        watchdogEnabled = true,
                        activeScenario = "home",
                    )
                }
        }
    }

    fun refreshLiveConnections() {
        val secret = _profile.value.clashApiSecret
        if (secret.isBlank() || VpnRuntime.state.value != ConnectionState.CONNECTED) {
            _liveConnections.value = emptyList()
            return
        }
        scope.launch {
            val list =
                withContext(Dispatchers.IO) {
                    runCatching {
                        val client =
                            OkHttpClient
                                .Builder()
                                .connectTimeout(1500, TimeUnit.MILLISECONDS)
                                .readTimeout(2000, TimeUnit.MILLISECONDS)
                                .build()
                        val req =
                            Request
                                .Builder()
                                .url("http://127.0.0.1:9090/connections")
                                .header("Authorization", "Bearer $secret")
                                .build()
                        client.newCall(req).execute().use { resp ->
                            if (!resp.isSuccessful) return@use emptyList()
                            val body = resp.body?.string().orEmpty()
                            val root = json.parseToJsonElement(body) as? kotlinx.serialization.json.JsonObject ?: return@use emptyList()
                            val conns = root["connections"] as? kotlinx.serialization.json.JsonArray ?: return@use emptyList()
                            conns
                                .mapNotNull { el ->
                                    val obj = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
                                    val meta = obj["metadata"] as? kotlinx.serialization.json.JsonObject
                                    val host =
                                        (
                                            meta?.get(
                                                "host",
                                            ) as? kotlinx.serialization.json.JsonPrimitive
                                        )?.content?.takeIf { it.isNotBlank() }
                                            ?: (meta?.get("destinationIP") as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                                    if (host.isBlank()) return@mapNotNull null
                                    val chains =
                                        (obj["chains"] as? kotlinx.serialization.json.JsonArray)
                                            ?.mapNotNull { (it as? kotlinx.serialization.json.JsonPrimitive)?.content }
                                            .orEmpty()
                                    LiveConnection(
                                        id = (obj["id"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty(),
                                        host = host,
                                        network = (meta?.get("network") as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "tcp",
                                        dstPort =
                                            (
                                                meta?.get(
                                                    "destinationPort",
                                                ) as? kotlinx.serialization.json.JsonPrimitive
                                            )?.content.orEmpty(),
                                        chains = chains,
                                        rule = (obj["rule"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty(),
                                        uploadBytes =
                                            (obj["upload"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: 0L,
                                        downloadBytes =
                                            (obj["download"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() ?: 0L,
                                    )
                                }.sortedByDescending { it.uploadBytes + it.downloadBytes }
                                .take(80)
                        }
                    }.getOrDefault(emptyList())
                }
            _liveConnections.value = list
        }
    }

    fun closeLiveConnection(id: String) {
        val secret = _profile.value.clashApiSecret
        if (secret.isBlank() || id.isBlank() || id.contains('/') || id.contains("..")) return
        scope.launch {
            withContext(Dispatchers.IO) {
                runCatching {
                    val req =
                        Request
                            .Builder()
                            .url("http://127.0.0.1:9090/connections/$id")
                            .delete()
                            .header("Authorization", "Bearer $secret")
                            .build()
                    OkHttpClient().newCall(req).execute().close()
                }
            }
            refreshLiveConnections()
        }
    }

    fun closeAllLiveConnections() {
        val secret = _profile.value.clashApiSecret
        if (secret.isBlank()) return
        scope.launch {
            withContext(Dispatchers.IO) {
                runCatching {
                    val req =
                        Request
                            .Builder()
                            .url("http://127.0.0.1:9090/connections")
                            .delete()
                            .header("Authorization", "Bearer $secret")
                            .build()
                    OkHttpClient().newCall(req).execute().close()
                }
            }
            _liveConnections.value = emptyList()
            _message.value = "Все активные соединения сброшены"
        }
    }

    fun applyRecommendedExclusions(packages: List<String>) {
        if (packages.isEmpty()) {
            _message.value = "Рекомендуемые приложения не найдены"
            return
        }
        updateProfile("Добавлено в обход VPN: ${packages.size} приложений") {
            it.copy(excludedPackages = (it.excludedPackages + packages).distinct())
        }
    }

    // ---------------------------------------------------------------------
    // Servers catalog, custom URI nodes, Cloudflare edge scanner, pings
    // ---------------------------------------------------------------------

    fun toggleWorkerRelay(relayId: String) {
        val relay = CleanServerCatalog.findRelay(relayId) ?: return
        val current = _profile.value
        val nextRelays =
            if (relayId in current.extraWorkerRelays) {
                current.extraWorkerRelays - relayId
            } else {
                (current.extraWorkerRelays + relayId).distinct()
            }
        val nextBackups =
            nextRelays
                .mapNotNull { CleanServerCatalog.findRelay(it)?.proxyIp }
                .filterNot { it.equals(current.worker.proxyIp, ignoreCase = true) }
                .distinct()
        val label = if (relayId in nextRelays) "Добавлен сервер: ${relay.name}" else "Отключён сервер: ${relay.name}"
        updateProfile(label) {
            it.copy(
                extraWorkerRelays = nextRelays,
                worker = it.worker.copy(backupProxyIps = nextBackups),
                preferredServerTag =
                    if (it.preferredServerTag == relay.outboundTag &&
                        relayId !in nextRelays
                    ) {
                        ""
                    } else {
                        it.preferredServerTag
                    },
            )
        }
    }

    fun selectPreferredServer(tag: String) {
        val normalized = if (tag.isBlank() || tag.equals("auto", ignoreCase = true)) "auto" else tag.trim()
        val current = _profile.value
        val display =
            when (normalized) {
                "auto" -> "Авто (лучший сервер)"
                OutboundChannel.WARP.outboundTag -> "WARP + AmneziaWG"
                OutboundChannel.WORKER.outboundTag -> "Cloudflare Worker"
                else ->
                    CleanServerCatalog.WORKER_RELAYS.firstOrNull { it.outboundTag == normalized }?.let { "Worker • ${it.name}" }
                        ?: current.customServers.firstOrNull { it.outboundTag == normalized }?.let { "${it.name} (${it.protocol.badge})" }
                        ?: normalized
            }
        updateProfile(null) { it.copy(preferredServerTag = normalized) }
        if (VpnRuntime.state.value != ConnectionState.CONNECTED) {
            _message.value = "Выбран маршрут: $display"
            return
        }
        scope.launch {
            val switchedLive =
                withContext(Dispatchers.IO) {
                    val secret = current.clashApiSecret
                    if (secret.isBlank()) return@withContext false
                    val client =
                        OkHttpClient
                            .Builder()
                            .connectTimeout(1500, TimeUnit.MILLISECONDS)
                            .readTimeout(2000, TimeUnit.MILLISECONDS)
                            .build()
                    val isWorker = normalized.startsWith("cf-worker-")
                    val groups =
                        if (normalized == "auto") {
                            listOf(
                                "telegram-out" to "primary-auto-out",
                                "claude-out" to "primary-auto-out",
                                "ai-general-out" to "primary-auto-out",
                                "huggingface-out" to "non-worker-auto-out",
                                "dev-cloud-out" to "non-worker-auto-out",
                                "youtube-out" to "non-worker-auto-out",
                                "media-travel-out" to "non-worker-auto-out",
                            )
                        } else {
                            buildList {
                                add("telegram-out" to normalized)
                                add("claude-out" to normalized)
                                add("ai-general-out" to normalized)
                                add("huggingface-out" to normalized)
                                add("dev-cloud-out" to normalized)
                                if (!isWorker) {
                                    add("youtube-out" to normalized)
                                    add("media-travel-out" to normalized)
                                }
                            }
                        }
                    var coreOk = 0
                    val mediaType = "application/json".toMediaType()
                    for ((group, dest) in groups) {
                        val body = """{"name":${json.encodeToString(dest)}}""".toRequestBody(mediaType)
                        val req =
                            Request
                                .Builder()
                                .url("http://127.0.0.1:9090/proxies/$group")
                                .header("Authorization", "Bearer $secret")
                                .put(body)
                                .build()
                        val ok = runCatching { client.newCall(req).execute().use { it.isSuccessful } }.getOrDefault(false)
                        if (ok && group in setOf("telegram-out", "claude-out", "ai-general-out")) {
                            coreOk++
                        } else if (!ok && normalized == "auto" && dest == "non-worker-auto-out") {
                            val fb = """{"name":"primary-auto-out"}""".toRequestBody(mediaType)
                            val fbReq =
                                Request
                                    .Builder()
                                    .url("http://127.0.0.1:9090/proxies/$group")
                                    .header("Authorization", "Bearer $secret")
                                    .put(fb)
                                    .build()
                            runCatching { client.newCall(fbReq).execute().use { it.isSuccessful } }
                        }
                    }
                    coreOk >= 2
                }
            if (switchedLive) {
                VpnRuntime.setChannel(display)
                _message.value = "Переключено без обрыва: $display"
            } else {
                _message.value = "Переподключение на: $display"
                requestCleanReconnect()
            }
        }
    }

    fun importServerUris(rawText: String) {
        val (nodes, errors) = ServerUriParser.parseBulk(rawText)
        if (nodes.isEmpty()) {
            _message.value = errors.firstOrNull() ?: "Не удалось распознать URI сервера"
            return
        }
        val current = _profile.value
        val merged = (current.customServers.filterNot { old -> nodes.any { it.id == old.id } } + nodes)
        val suffix = if (errors.isNotEmpty()) " (пропущено строк: ${errors.size})" else ""
        updateProfile("Импортировано серверов: ${nodes.size}$suffix") {
            it.copy(customServers = merged)
        }
    }

    fun removeCustomServer(id: String) {
        val removed = _profile.value.customServers.firstOrNull { it.id == id }
        updateProfile(removed?.let { "Удалён сервер: ${it.name}" }) {
            it.copy(
                customServers = it.customServers.filterNot { node -> node.id == id },
                preferredServerTag = if (it.preferredServerTag == removed?.outboundTag) "" else it.preferredServerTag,
            )
        }
    }

    fun toggleCustomServer(
        id: String,
        enabled: Boolean,
    ) {
        updateProfile {
            it.copy(
                customServers = it.customServers.map { node -> if (node.id == id) node.copy(enabled = enabled) else node },
            )
        }
    }

    fun scanCloudflareEdgeIps() {
        scope.launch {
            _busy.value = true
            try {
                val results =
                    withContext(Dispatchers.IO) {
                        coroutineScope {
                            CleanServerCatalog.CLEAN_CLOUDFLARE_EDGE_IPS
                                .map { ip ->
                                    async {
                                        val status = probeTcpHost(ip, 443, 2000)
                                        ip to status
                                    }
                                }.awaitAll()
                        }
                    }
                val best =
                    results
                        .filter { it.second.reachable }
                        .minByOrNull { it.second.latencyMs }
                if (best != null) {
                    updateProfile("Лучший Cloudflare Edge IP: ${best.first} (${best.second.latencyMs} мс)") {
                        it.copy(worker = it.worker.copy(server = best.first))
                    }
                } else {
                    _message.value = "Не удалось найти доступный Cloudflare Edge IP"
                }
            } finally {
                _busy.value = false
            }
        }
    }

    fun pingAllServers() {
        scope.launch {
            _busy.value = true
            try {
                val current = _profile.value
                val results =
                    withContext(Dispatchers.IO) {
                        coroutineScope {
                            val jobs = mutableListOf<kotlinx.coroutines.Deferred<ServerProbeStatus>>()
                            if (current.warp.server.isNotBlank()) {
                                jobs +=
                                    async {
                                        probeUdpWarp(current.warp.server, current.warp.serverPort, 1800)
                                            .copy(tag = OutboundChannel.WARP.outboundTag)
                                    }
                            }
                            if (current.worker.server.isNotBlank()) {
                                jobs +=
                                    async {
                                        probeTcpHost(current.worker.server, 443, 2000)
                                            .copy(tag = OutboundChannel.WORKER.outboundTag)
                                    }
                            }
                            CleanServerCatalog.WORKER_RELAYS.forEach { relay ->
                                val host = relay.proxyIp.substringBefore(':')
                                val port = relay.proxyIp.substringAfter(':', "443").toIntOrNull() ?: 443
                                jobs += async { probeTcpHost(host, port, 2000).copy(tag = relay.outboundTag) }
                            }
                            current.customServers.forEach { node ->
                                jobs += async { probeCustomServer(node, 2000) }
                            }
                            jobs.awaitAll()
                        }
                    }
                _serverPings.value = results.associateBy { it.tag }
                val alive = results.count { it.reachable }
                _message.value = "Проверено серверов: $alive/${results.size} доступны"
            } finally {
                _busy.value = false
            }
        }
    }

    fun addSubscriptionUrl(rawUrl: String) {
        val url = rawUrl.trim()
        if (!url.startsWith("https://") || url.contains(' ') || url.length > 512) {
            _message.value = "Подписка должна начинаться с https://"
            return
        }
        updateProfile("Добавлена подписка") {
            it.copy(subscriptionUrls = (it.subscriptionUrls + url).distinct())
        }
    }

    fun removeSubscriptionUrl(url: String) {
        updateProfile("Подписка удалена") {
            it.copy(subscriptionUrls = it.subscriptionUrls.filterNot { existing -> existing == url })
        }
    }

    /**
     * Fetches curated anti-DPI subscription feeds (plus optional custom HTTPS feed), filters out
     * quarantined and private/loopback entries, probes TCP/UDP latency in parallel, scores nodes
     * by protocol resilience and RTT, and saves the fastest verified set into the profile/Keystore.
     */
    fun discoverQualityServers(
        feedIds: List<String>,
        customSubUrl: String = "",
        dpiResistantOnly: Boolean = true,
        maxKeep: Int = 16,
    ) {
        scope.launch {
            _busy.value = true
            try {
                discoverQualityServersSync(
                    feedIds,
                    customSubUrl,
                    dpiResistantOnly,
                    maxKeep,
                    reconnectIfConnected = true,
                )
            } finally {
                _busy.value = false
            }
        }
    }

    private suspend fun discoverQualityServersSync(
        feedIds: List<String>,
        customSubUrl: String,
        dpiResistantOnly: Boolean,
        maxKeep: Int,
        reconnectIfConnected: Boolean = false,
    ): List<CustomServerNode> {
        discoveryMutex.lock()
        try {
            return discoverQualityServersSyncLocked(
                feedIds,
                customSubUrl,
                dpiResistantOnly,
                maxKeep,
                reconnectIfConnected,
            )
        } finally {
            discoveryMutex.unlock()
        }
    }

    private suspend fun discoverQualityServersSyncLocked(
        feedIds: List<String>,
        customSubUrl: String,
        dpiResistantOnly: Boolean,
        maxKeep: Int,
        reconnectIfConnected: Boolean,
    ): List<CustomServerNode> {
        val sources =
            buildList {
                feedIds.forEach { id ->
                    CleanServerCatalog.findSubscription(id)?.let { add(it.id to it.url) }
                }
                val custom = customSubUrl.trim()
                if (custom.startsWith("https://") && !custom.contains(' ')) {
                    add("custom" to custom)
                }
                if (isEmpty()) {
                    _profile.value.subscriptionUrls.forEachIndexed { idx, u ->
                        if (u.startsWith("https://") && !u.contains(' ')) add("sub-$idx" to u)
                    }
                    CleanServerCatalog.SUBSCRIPTION_SOURCES.forEach { add(it.id to it.url) }
                }
            }
        val quarantinedHosts =
            quarantine
                .active(System.currentTimeMillis())
                .map { it.address.substringBefore(':').lowercase() }
                .toSet()

        var realScanUsed = false
        val outcome =
            withContext(Dispatchers.IO) {
                val client =
                    okhttp3.OkHttpClient
                        .Builder()
                        .connectTimeout(8, java.util.concurrent.TimeUnit.SECONDS)
                        .readTimeout(12, java.util.concurrent.TimeUnit.SECONDS)
                        .callTimeout(15, java.util.concurrent.TimeUnit.SECONDS)
                        .build()
                val perSourceLists =
                    coroutineScope {
                        val feedSem = kotlinx.coroutines.sync.Semaphore(6)
                        val jobs =
                            sources.map { (feedId, url) ->
                                async<List<CustomServerNode>> {
                                    feedSem.acquire()
                                    try {
                                        val req =
                                            okhttp3.Request
                                                .Builder()
                                                .url(url)
                                                .header("User-Agent", "RoadShield/2.1.0")
                                                .build()
                                        client.newCall(req).execute().use { resp ->
                                            if (!resp.isSuccessful) return@use emptyList()
                                            val body = resp.body ?: return@use emptyList()
                                            val bytes =
                                                body.source().let { src ->
                                                    src.request(2L * 1024 * 1024)
                                                    src.buffer.snapshot().utf8()
                                                }
                                            val (parsed, _) = ServerUriParser.parseBulk(bytes)
                                            parsed.mapNotNull { raw ->
                                                if (dpiResistantOnly && !ServerQualityScorer.isDpiResistant(raw.protocol)) {
                                                    return@mapNotNull null
                                                }
                                                if (raw.server.lowercase() in quarantinedHosts) return@mapNotNull null
                                                val node =
                                                    raw.copy(
                                                        sourceFeed = feedId,
                                                        fingerprint =
                                                            com.roadshield.core.network.model
                                                                .sanitizeUtlsFingerprint(raw.fingerprint),
                                                    )
                                                if (node.isSingboxSafe()) node else null
                                            }
                                        }
                                    } catch (ce: kotlinx.coroutines.CancellationException) {
                                        throw ce
                                    } catch (err: Throwable) {
                                        log("feed fetch failed ($feedId: ${err.javaClass.simpleName})")
                                        emptyList()
                                    } finally {
                                        feedSem.release()
                                    }
                                }
                            }
                        jobs.awaitAll().filter { it.isNotEmpty() }
                    }
                // Round-robin so a single huge feed cannot consume the candidate cap alone.
                val candidates = mutableListOf<CustomServerNode>()
                val seenHostPort = mutableSetOf<String>()
                val candidateLimit = 1200
                var feedIndex = 0
                while (candidates.size < candidateLimit) {
                    var progressed = false
                    for (list in perSourceLists) {
                        val node = list.getOrNull(feedIndex) ?: continue
                        progressed = true
                        if (seenHostPort.add("${node.server.lowercase()}:${node.port}")) {
                            candidates += node
                            if (candidates.size >= candidateLimit) break
                        }
                    }
                    if (!progressed) break
                    feedIndex++
                }
                if (candidates.isEmpty()) return@withContext emptyList<Pair<CustomServerNode, ServerProbeStatus>>()
                val sem = kotlinx.coroutines.sync.Semaphore(40)
                coroutineScope {
                    val cheapAlive =
                        candidates
                            .map { node ->
                                async {
                                    sem.acquire()
                                    try {
                                        val st = probeCustomServer(node, 1100)
                                        if (st.reachable) {
                                            val scored =
                                                node.copy(
                                                    qualityScore = ServerQualityScorer.score(node, st.latencyMs),
                                                    lastLatencyMs = st.latencyMs,
                                                )
                                            scored to st
                                        } else {
                                            null
                                        }
                                    } finally {
                                        sem.release()
                                    }
                                }
                            }.awaitAll()
                            .filterNotNull()
                    if (cheapAlive.isEmpty()) {
                        return@coroutineScope emptyList<Pair<CustomServerNode, ServerProbeStatus>>()
                    }
                    val cheapSorted =
                        cheapAlive.sortedWith(
                            compareByDescending<Pair<CustomServerNode, ServerProbeStatus>> {
                                it.first.qualityScore
                            }.thenBy { it.second.latencyMs },
                        )
                    // Real-protocol validation: on hostile mobile networks TCP connect can succeed
                    // through DPI blackholes while Reality/TLS never completes. Run an ephemeral
                    // headless libbox instance and test candidates with Clash API /delay.
                    val scanPool =
                        buildList {
                            val queues =
                                cheapAlive
                                    .groupBy { it.first.sourceFeed }
                                    .values
                                    .map { list -> list.sortedBy { it.second.latencyMs }.toMutableList() }
                            var progressed = true
                            while (progressed && size < 420) {
                                progressed = false
                                for (queue in queues) {
                                    val next = queue.removeFirstOrNull() ?: continue
                                    add(next.first)
                                    progressed = true
                                    if (size >= 420) break
                                }
                            }
                        }
                    val vetted =
                        runCatching {
                            vetter.vet(
                                nodes = scanPool,
                                timeoutMs = 2600L,
                                targetAlive = maxKeep.coerceAtLeast(8),
                                maxNodes = 420,
                            )
                        }.getOrElse { err ->
                            if (err is CancellationException) throw err
                            val reason = err.message ?: err.javaClass.simpleName
                            log("vet: real-protocol scan unavailable ($reason); using cheap prefilter")
                            null
                        }
                    if (vetted != null) realScanUsed = true
                    val alive =
                        when {
                            vetted == null -> cheapSorted
                            vetted.isEmpty() -> emptyList()
                            else -> {
                                val byTag = cheapAlive.associateBy { it.first.outboundTag }
                                vetted.values
                                    .mapNotNull { outcome ->
                                        val node = byTag[outcome.tag] ?: return@mapNotNull null
                                        val hfOk = outcome.hfDelayMs > 0L
                                        val effectiveDelay = if (hfOk) outcome.hfDelayMs else outcome.delayMs
                                        val updated =
                                            node.first.copy(
                                                lastLatencyMs = outcome.delayMs,
                                                verifiedHf = hfOk,
                                                qualityScore =
                                                    ServerQualityScorer.score(
                                                        node.first.copy(verifiedHf = hfOk),
                                                        effectiveDelay,
                                                    ),
                                            )
                                        updated to
                                            ServerProbeStatus(
                                                tag = outcome.tag,
                                                reachable = true,
                                                latencyMs = outcome.delayMs,
                                                detail = if (hfOk) "HF ${outcome.hfDelayMs} мс" else "${outcome.delayMs} мс",
                                            )
                                    }.sortedWith(
                                        compareByDescending<Pair<CustomServerNode, ServerProbeStatus>> {
                                            it.first.verifiedHf
                                        }.thenByDescending { it.first.qualityScore }
                                            .thenBy { it.second.latencyMs },
                                    )
                            }
                        }
                    if (alive.isEmpty()) {
                        return@coroutineScope emptyList<Pair<CustomServerNode, ServerProbeStatus>>()
                    }
                    val limit = maxKeep.coerceIn(1, 20)
                    val selected = mutableListOf<Pair<CustomServerNode, ServerProbeStatus>>()
                    val bucketCounts = mutableMapOf<String, Int>()
                    val subnetCounts = mutableMapOf<String, Int>()
                    val overflow = mutableListOf<Pair<CustomServerNode, ServerProbeStatus>>()
                    val ipv4Regex = Regex("""^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$""")
                    for (pair in alive) {
                        val key = "${pair.first.sourceFeed}:${pair.first.protocol.badge}"
                        val cnt = bucketCounts.getOrDefault(key, 0)
                        val subnet = ipv4Regex.matchEntire(pair.first.server)?.groupValues?.get(1)
                        val sCnt = subnet?.let { subnetCounts.getOrDefault(it, 0) } ?: 0
                        if (cnt < 2 && sCnt < 2 && selected.size < limit) {
                            bucketCounts[key] = cnt + 1
                            if (subnet != null) subnetCounts[subnet] = sCnt + 1
                            selected += pair
                        } else {
                            overflow += pair
                        }
                    }
                    for (pair in overflow) {
                        if (selected.size >= limit) break
                        selected += pair
                    }
                    selected.sortedWith(
                        compareByDescending<Pair<CustomServerNode, ServerProbeStatus>> {
                            it.first.qualityScore
                        }.thenBy { it.second.latencyMs },
                    )
                }
            }

        if (outcome.isEmpty()) {
            _message.value = "Не найдено доступных DPI-стойких серверов"
            return emptyList()
        }
        val newNodes = outcome.map { it.first.copy(lastVerifiedMs = System.currentTimeMillis()) }
        val newPings = outcome.associate { it.first.outboundTag to it.second }
        _serverPings.value = _serverPings.value + newPings
        val best = outcome.first()
        val verifiedNewTags = newNodes.map { it.outboundTag }.toSet()
        updateProfile(
            "Отобрано серверов: ${newNodes.size} (авто urltest, лучший: ${best.first.name}, ${best.second.latencyMs} мс)",
        ) { prev ->
            val pinned = prev.customServers.filter { it.pinned }
            val merged = mutableListOf<CustomServerNode>()
            merged.addAll(pinned)
            newNodes.forEach { n ->
                if (merged.none { it.server.equals(n.server, true) && it.port == n.port }) merged += n
            }
            // After a real-protocol scan only verified/pinned old nodes are worth keeping; a fallback
            // prefilter (no real handshake) still keeps a wider pool to avoid losing usable nodes.
            // Real scan already validated every candidate; stale old nodes are what made
            // the tunnel silently die hours later. Keep only explicitly pinned nodes.
            val keepOld =
                PoolPolicy.keepOldNonPinned(
                    previous = prev.customServers,
                    realScanUsed = realScanUsed,
                    newCount = newNodes.size,
                )
            keepOld.forEach { old ->
                if (merged.size < 32 && merged.none { it.server.equals(old.server, true) && it.port == old.port }) {
                    merged += old
                }
            }
            val nextPref =
                PoolPolicy.nextPreferredTag(prev.preferredServerTag, verifiedNewTags)
            prev.copy(customServers = merged, preferredServerTag = nextPref)
        }
        if (newNodes.isNotEmpty()) {
            runCatching { subRefreshFile.writeText(System.currentTimeMillis().toString()) }
        }
        if (reconnectIfConnected && newNodes.isNotEmpty() && VpnRuntime.state.value != ConnectionState.DISCONNECTED) {
            log("discovery: reconnecting tunnel with ${newNodes.size} refreshed servers")
            reconnectTunnelCleanly()
        }
        return newNodes
    }

    private suspend fun quickProbeTunnelInternal() {
        val current = _profile.value
        if (current.routingMode == RoutingMode.DNS_ONLY) {
            val host =
                current.smartDns.dohHost
                    .ifBlank { "tls://dns.malw.link:853" }
                    .trim()
            val result =
                withContext(Dispatchers.IO) {
                    val status =
                        when {
                            host.startsWith("tls://", true) -> {
                                val rest = host.removePrefix("tls://").substringBefore('/')
                                val h = rest.substringBefore(':')
                                val p = rest.substringAfter(':', "853").toIntOrNull() ?: 853
                                probeDotWithAiCheck(host, h, p)
                            }
                            host.startsWith("quic://", true) -> {
                                val rest = host.removePrefix("quic://").substringBefore('/')
                                val h = rest.substringBefore(':')
                                val p = rest.substringAfter(':', "853").toIntOrNull() ?: 853
                                probeUdpQuic(h, p, 3000).copy(tag = host)
                            }
                            else -> {
                                val client =
                                    OkHttpClient
                                        .Builder()
                                        .connectTimeout(3, TimeUnit.SECONDS)
                                        .readTimeout(4, TimeUnit.SECONDS)
                                        .build()
                                probeDohWithAiCheck(client, "application/dns-message".toMediaType(), host)
                            }
                        }
                    status.reachable to "DNS: $host"
                }
            VpnRuntime.setTunnelProbeResult(result.first, result.second)
            return
        }
        val result =
            withContext(Dispatchers.IO) {
                runCatching {
                    val proxy = java.net.Proxy(java.net.Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", activeProxyPort(current)))
                    val client =
                        OkHttpClient
                            .Builder()
                            .proxy(proxy)
                            .proxyAuthenticator { _, response ->
                                val cred = okhttp3.Credentials.basic(current.hotspot.username, current.hotspot.password)
                                response.request
                                    .newBuilder()
                                    .header("Proxy-Authorization", cred)
                                    .build()
                            }.connectTimeout(3, TimeUnit.SECONDS)
                            .readTimeout(6, TimeUnit.SECONDS)
                            .build()
                    val req = Request.Builder().url("https://api.ipify.org?format=json").build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) return@use false to null
                        val body = resp.body?.string().orEmpty()
                        val ip =
                            (json.parseToJsonElement(body) as? kotlinx.serialization.json.JsonObject)
                                ?.get("ip")
                                ?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.content }
                        true to ip
                    }
                }.getOrDefault(false to null)
            }
        VpnRuntime.setTunnelProbeResult(result.first, result.second)
    }

    /**
     * Tests real HTTPS latency through each custom server outbound via local Clash API
     * (`/proxies/<tag>/delay`) while the VPN tunnel is active. When [removeDead] is true,
     * unreachable non-pinned nodes are pruned from the profile.
     */
    fun vetServersViaClashApi(removeDead: Boolean = false) {
        val current = _profile.value
        if (current.customServers.isEmpty()) {
            _message.value = "Сначала добавьте или найдите серверы"
            return
        }
        if (VpnRuntime.state.value != ConnectionState.CONNECTED) {
            _message.value = "Сначала подключите VPN для проверки через Clash API"
            return
        }
        scope.launch {
            _busy.value = true
            try {
                val updated =
                    withContext(Dispatchers.IO) {
                        val client =
                            OkHttpClient
                                .Builder()
                                .connectTimeout(3, TimeUnit.SECONDS)
                                .readTimeout(7, TimeUnit.SECONDS)
                                .build()
                        val pingMap = mutableMapOf<String, ServerProbeStatus>()
                        val nodes =
                            current.customServers
                                .map { node ->
                                    val tagEnc = java.net.URLEncoder.encode(node.outboundTag, "UTF-8")
                                    val req =
                                        Request
                                            .Builder()
                                            .url("http://127.0.0.1:9090/proxies/$tagEnc/delay?timeout=5000&url=https://huggingface.co/")
                                            .header("Authorization", "Bearer ${current.clashApiSecret}")
                                            .build()
                                    val delayMs =
                                        runCatching {
                                            client.newCall(req).execute().use { resp ->
                                                if (!resp.isSuccessful) return@use -1L
                                                val body = resp.body?.string().orEmpty()
                                                json.parseToJsonElement(body).let { el ->
                                                    (el as? kotlinx.serialization.json.JsonObject)
                                                        ?.get("delay")
                                                        ?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull() }
                                                        ?: -1L
                                                }
                                            }
                                        }.getOrDefault(-1L)
                                    val ok = delayMs > 0
                                    pingMap[node.outboundTag] =
                                        ServerProbeStatus(
                                            tag = node.outboundTag,
                                            reachable = ok,
                                            latencyMs = delayMs,
                                            detail = if (ok) "HF $delayMs мс" else "недоступен",
                                        )
                                    node.copy(
                                        lastLatencyMs = delayMs,
                                        verifiedHf = ok,
                                        qualityScore = ServerQualityScorer.score(node.copy(verifiedHf = ok), delayMs),
                                    )
                                }.sortedWith(compareByDescending<CustomServerNode> { it.verifiedHf }.thenByDescending { it.qualityScore })
                        nodes to pingMap
                    }
                _serverPings.value = _serverPings.value + updated.second
                val alive = updated.first.count { it.verifiedHf }
                if (removeDead) {
                    val kept = updated.first.filter { it.pinned || it.verifiedHf }
                    val removed = updated.first.size - kept.size
                    val nextPref =
                        if (current.preferredServerTag.startsWith("custom-") &&
                            kept.none { it.outboundTag == current.preferredServerTag }
                        ) {
                            "auto"
                        } else {
                            current.preferredServerTag
                        }
                    updateProfile("Очистка: удалено мёртвых $removed, осталось ${kept.size} (HF: $alive)") {
                        it.copy(customServers = kept, preferredServerTag = nextPref)
                    }
                } else {
                    updateProfile("Clash API: проверено $alive/${updated.first.size} узлов открывают HF") {
                        it.copy(customServers = updated.first)
                    }
                }
            } finally {
                _busy.value = false
            }
        }
    }

    /**
     * Benchmarks real download throughput (512 KB) on up to 4 live nodes via Clash API selector
     * and switches `primary-auto-out` / `preferredServerTag` to the fastest server by Mbps.
     */
    fun autoPickFastestServer() {
        val current = _profile.value
        if (VpnRuntime.state.value != ConnectionState.CONNECTED || current.routingMode == RoutingMode.DNS_ONLY) {
            _message.value = "Сначала подключите VPN, чтобы замерить реальную скорость узлов"
            return
        }
        val secret = current.clashApiSecret
        val nodes = current.activeCustomServers()
        if (nodes.isEmpty()) {
            _message.value = "Сначала найдите серверы на вкладке «Серверы»"
            return
        }
        scope.launch {
            _busy.value = true
            try {
                val winner =
                    withContext(Dispatchers.IO) {
                        val clashClient =
                            OkHttpClient
                                .Builder()
                                .connectTimeout(3, TimeUnit.SECONDS)
                                .readTimeout(5, TimeUnit.SECONDS)
                                .build()
                        val proxyClient =
                            OkHttpClient
                                .Builder()
                                .proxy(
                                    java.net.Proxy(
                                        java.net.Proxy.Type.HTTP,
                                        java.net.InetSocketAddress("127.0.0.1", activeProxyPort(current)),
                                    ),
                                ).proxyAuthenticator { _, response ->
                                    response.request
                                        .newBuilder()
                                        .header(
                                            "Proxy-Authorization",
                                            okhttp3.Credentials.basic(current.hotspot.username, current.hotspot.password),
                                        ).build()
                                }.connectTimeout(4, TimeUnit.SECONDS)
                                .readTimeout(8, TimeUnit.SECONDS)
                                .callTimeout(9, TimeUnit.SECONDS)
                                .build()
                        val probeUrl = java.net.URLEncoder.encode("https://detectportal.firefox.com/canonical.html", "UTF-8")
                        val alive =
                            coroutineScope {
                                nodes
                                    .take(12)
                                    .map { node ->
                                        async {
                                            val encoded = java.net.URLEncoder.encode(node.outboundTag, "UTF-8")
                                            val req =
                                                Request
                                                    .Builder()
                                                    .url("http://127.0.0.1:9090/proxies/$encoded/delay?timeout=3500&url=$probeUrl")
                                                    .header("Authorization", "Bearer $secret")
                                                    .build()
                                            val delayMs =
                                                runCatching {
                                                    clashClient.newCall(req).execute().use { resp ->
                                                        if (!resp.isSuccessful) return@use -1L
                                                        val body = resp.body?.string().orEmpty()
                                                        (json.parseToJsonElement(body) as? kotlinx.serialization.json.JsonObject)
                                                            ?.get("delay")
                                                            ?.let {
                                                                (it as? kotlinx.serialization.json.JsonPrimitive)
                                                                    ?.content
                                                                    ?.toLongOrNull()
                                                            }
                                                            ?: -1L
                                                    }
                                                }.getOrDefault(-1L)
                                            if (delayMs > 0) node to delayMs else null
                                        }
                                    }.awaitAll()
                                    .filterNotNull()
                                    .sortedBy { it.second }
                            }
                        if (alive.isEmpty()) return@withContext null
                        val candidates = alive.take(4)
                        val groupEnc = java.net.URLEncoder.encode("primary-auto-out", "UTF-8")
                        var best: Triple<CustomServerNode, Long, Double>? = null
                        for ((node, delayMs) in candidates) {
                            runCatching {
                                val switchReq =
                                    Request
                                        .Builder()
                                        .url("http://127.0.0.1:9090/proxies/$groupEnc")
                                        .header("Authorization", "Bearer $secret")
                                        .put("""{"name":"${node.outboundTag}"}""".toRequestBody("application/json".toMediaType()))
                                        .build()
                                clashClient.newCall(switchReq).execute().close()
                                val started = System.nanoTime()
                                var bytes = 0L
                                val dlReq =
                                    Request
                                        .Builder()
                                        .url("https://speed.cloudflare.com/__down?bytes=524288")
                                        .build()
                                proxyClient.newCall(dlReq).execute().use { resp ->
                                    if (!resp.isSuccessful) return@runCatching
                                    val src = resp.body?.source() ?: return@runCatching
                                    val buf = ByteArray(16 * 1024)
                                    while (true) {
                                        val n = src.read(buf)
                                        if (n <= 0) break
                                        bytes += n
                                    }
                                }
                                val secs = ((System.nanoTime() - started) / 1_000_000_000.0).coerceAtLeast(0.05)
                                val mbps = (bytes * 8.0) / secs / 1_000_000.0
                                if (bytes >= 64 * 1024 && (best == null || mbps > best.third)) {
                                    best = Triple(node, delayMs, mbps)
                                }
                            }
                        }
                        best ?: Triple(alive.first().first, alive.first().second, 0.0)
                    }
                if (winner == null) {
                    _message.value = "Нет живых узлов для замера — обновите список на «Серверах»"
                } else {
                    val (node, delayMs, mbps) = winner
                    selectPreferredServer(node.outboundTag)
                    val speedText = if (mbps > 0.0) "%.1f Мбит/с".format(mbps) else "$delayMs мс"
                    _message.value = "Выбран самый быстрый узел: ${node.name} ($speedText)"
                }
            } finally {
                _busy.value = false
            }
        }
    }

    private fun probeCustomServer(
        node: CustomServerNode,
        timeoutMs: Int,
    ): ServerProbeStatus =
        when (node.protocol) {
            ServerProtocol.WIREGUARD ->
                probeUdpWarp(node.server, node.port, timeoutMs).copy(tag = node.outboundTag)
            ServerProtocol.HYSTERIA2, ServerProtocol.TUIC ->
                probeUdpQuic(node.server, node.port, timeoutMs).copy(tag = node.outboundTag)
            ServerProtocol.TROJAN, ServerProtocol.VLESS_WS, ServerProtocol.ANYTLS ->
                probeTlsHandshake(
                    host = node.server,
                    port = node.port,
                    sni = node.sni.ifBlank { node.wsHost.ifBlank { node.server } },
                    timeoutMs = timeoutMs,
                ).copy(tag = node.outboundTag)
            // Reality servers only complete authenticated Reality handshakes; an unauthenticated
            // TLS probe is forwarded to the SNI decoy and often times out. TCP accept is the best
            // pre-connect signal; real delay is measured through the running Clash API later.
            ServerProtocol.VLESS_REALITY ->
                probeTcpHost(node.server, node.port, timeoutMs).copy(tag = node.outboundTag)
            else -> probeTcpHost(node.server, node.port, timeoutMs).copy(tag = node.outboundTag)
        }

    /** Real TLS handshake probe with SNI to reject dead nodes behind local proxy/DPI TCP accepts. */
    private fun probeTlsHandshake(
        host: String,
        port: Int,
        sni: String,
        timeoutMs: Int,
    ): ServerProbeStatus {
        val started = System.nanoTime()
        return try {
            val factory = probeTlsContext.socketFactory
            val bound = timeoutMs.coerceIn(500, 3500)
            java.net.Socket().use { raw ->
                raw.connect(java.net.InetSocketAddress(host, port), bound)
                raw.soTimeout = bound
                (factory.createSocket(raw, sni, port, true) as javax.net.ssl.SSLSocket).use { ssl ->
                    val params = ssl.sslParameters
                    runCatching { params.serverNames = listOf(javax.net.ssl.SNIHostName(sni)) }
                    ssl.sslParameters = params
                    ssl.startHandshake()
                    val latency = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                    ServerProbeStatus(tag = "$host:$port", reachable = true, latencyMs = latency, detail = "$latency мс (TLS)")
                }
            }
        } catch (ce: kotlinx.coroutines.CancellationException) {
            throw ce
        } catch (_: Exception) {
            ServerProbeStatus(tag = "$host:$port", reachable = false, latencyMs = -1L, detail = "TLS ошибка")
        }
    }

    private fun probeUdpQuic(
        host: String,
        port: Int,
        timeoutMs: Int,
    ): ServerProbeStatus {
        val started = System.nanoTime()
        return try {
            java.net.DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs.coerceIn(300, 3000)
                val addr = java.net.InetAddress.getByName(host)
                val packet = ByteArray(1200)
                // RFC 9000 §14.1 Long Header with Version 0 to trigger Version Negotiation.
                packet[0] = 0xC0.toByte()
                packet[5] = 8
                byteArrayOf(0x52, 0x53, 0x31, 0x34, 0x01, 0x02, 0x03, 0x04).copyInto(packet, 6)
                packet[14] = 8
                byteArrayOf(0x04, 0x03, 0x02, 0x01, 0x34, 0x31, 0x53, 0x52).copyInto(packet, 15)
                socket.send(java.net.DatagramPacket(packet, packet.size, addr, port))
                val respBuf = ByteArray(2048)
                val resp = java.net.DatagramPacket(respBuf, respBuf.size)
                socket.receive(resp)
                val latency = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                ServerProbeStatus(tag = "$host:$port", reachable = resp.length > 0, latencyMs = latency, detail = "$latency мс (QUIC)")
            }
        } catch (_: Exception) {
            ServerProbeStatus(tag = "$host:$port", reachable = false, latencyMs = -1L, detail = "QUIC/UDP недоступен")
        }
    }

    private fun pickFreeLocalPort(
        preferred: Int,
        fallbackRange: IntRange,
    ): Int {
        fun canBind(port: Int): Boolean =
            runCatching {
                java.net.ServerSocket().use { socket ->
                    socket.reuseAddress = true
                    socket.bind(InetSocketAddress("0.0.0.0", port))
                }
                true
            }.getOrDefault(false)
        if (canBind(preferred)) return preferred
        return fallbackRange.firstOrNull { canBind(it) } ?: preferred
    }

    private fun probeTcpHost(
        host: String,
        port: Int,
        timeoutMs: Int,
    ): ServerProbeStatus {
        val started = System.nanoTime()
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), timeoutMs.coerceIn(300, 4000))
            }
            val rtt = (System.nanoTime() - started) / 1_000_000
            ServerProbeStatus(tag = "$host:$port", reachable = true, latencyMs = rtt, detail = "$rtt мс")
        } catch (err: Exception) {
            ServerProbeStatus(tag = "$host:$port", reachable = false, latencyMs = -1L, detail = err.javaClass.simpleName)
        }
    }

    private fun probeUdpWarp(
        host: String,
        port: Int,
        timeoutMs: Int,
    ): ServerProbeStatus {
        val outcome =
            com.roadshield.core.warp
                .UdpEndpointProber()
                .probe(host, port, timeoutMs.coerceIn(300, 3000))
        return ServerProbeStatus(
            tag = "$host:$port",
            reachable = outcome.success,
            latencyMs = if (outcome.success) outcome.rttMs else -1L,
            detail = if (outcome.success) "${outcome.rttMs} мс" else "UDP недоступен",
        )
    }

    fun setChannel(
        group: ServiceGroup,
        channel: OutboundChannel,
    ) {
        val current = _profile.value
        val allowed =
            when (group) {
                ServiceGroup.TELEGRAM -> setOf(OutboundChannel.WARP, OutboundChannel.WORKER, OutboundChannel.PRIMARY_AUTO)
                ServiceGroup.CLAUDE -> setOf(OutboundChannel.WORKER, OutboundChannel.WARP)
                ServiceGroup.AI_GENERAL -> setOf(OutboundChannel.PRIMARY_AUTO, OutboundChannel.WARP, OutboundChannel.WORKER)
                ServiceGroup.HUGGINGFACE ->
                    setOf(
                        OutboundChannel.PRIMARY_AUTO,
                        OutboundChannel.WARP,
                        OutboundChannel.WORKER,
                        OutboundChannel.DIRECT,
                    )
                ServiceGroup.YOUTUBE -> setOf(OutboundChannel.WARP, OutboundChannel.DIRECT)
            }
        if (channel !in allowed) {
            _message.value = "Канал ${channel.title} недоступен для ${group.title}"
            return
        }
        val updated =
            when (group) {
                ServiceGroup.TELEGRAM -> current.copy(telegramChannel = channel)
                ServiceGroup.CLAUDE -> current.withClaudeChannel(channel)
                ServiceGroup.AI_GENERAL -> current.copy(aiGeneralChannel = channel)
                ServiceGroup.HUGGINGFACE -> current.copy(huggingfaceChannel = channel)
                ServiceGroup.YOUTUBE -> current.copy(youtubeChannel = channel)
            }
        updateProfile("${group.title}: ${channel.title}") { updated }
    }

    fun switchClaudeRoute() {
        val target = if (_profile.value.claudeChannel == OutboundChannel.WORKER) OutboundChannel.WARP else OutboundChannel.WORKER
        updateProfile("Маршрут Claude переключён на ${target.title}") { it.withClaudeChannel(target) }
    }

    fun updateWorkerConfig(
        hostInput: String,
        uuidInput: String,
        proxyIpInput: String,
        serverInput: String = "",
    ) {
        fun normalizeHost(raw: String): String =
            raw
                .trim()
                .removePrefix("https://")
                .removePrefix("http://")
                .trimEnd('/')
        val host = normalizeHost(hostInput)
        val server = normalizeHost(serverInput).ifBlank { host }
        val uuid = uuidInput.trim()
        val proxyIp = proxyIpInput.trim()
        val worker = WorkerConfig(server = server, uuid = uuid, domain = host, proxyIp = proxyIp)
        val problems = worker.validate()
        if (problems.isNotEmpty()) {
            _message.value = "Worker: ${problems.first()}"
            return
        }
        updateProfile("Настройки Cloudflare Worker сохранены") { it.copy(worker = worker) }
    }

    fun updateSmartDns(hostInput: String) {
        val host =
            hostInput
                .trim()
                .removePrefix("https://")
                .removePrefix("http://")
                .trimEnd('/')
        val smart = SmartDnsConfig(dohHost = host)
        val problems = smart.validate()
        if (problems.isNotEmpty()) {
            _message.value = "Smart DNS: ${problems.first()}"
            return
        }
        val title =
            CleanServerCatalog.CLEAN_SMART_DNS_PRESETS
                .firstOrNull { it.host.equals(host, ignoreCase = true) }
                ?.title ?: host
        val connected = VpnRuntime.state.value == ConnectionState.CONNECTED
        updateProfile(if (connected) "DNS переключён на $title — перезапуск туннеля" else "Smart DNS: $title") {
            it.copy(smartDns = smart)
        }
        if (connected) {
            requestCleanReconnect()
        }
    }

    fun setExcludedPackage(
        packageName: String,
        excluded: Boolean,
    ) {
        updateProfile {
            val updated = if (excluded) (it.excludedPackages + packageName).distinct() else it.excludedPackages - packageName
            it.copy(excludedPackages = updated)
        }
    }

    fun addCustomDomain(
        domainInput: String,
        route: DomainRoute,
    ) {
        val domain = domainInput.trim().lowercase().trimEnd('.')
        if (!RoadShieldProfile.DOMAIN_REGEX.matches(domain)) {
            _message.value = "Некорректный домен: $domainInput"
            return
        }
        updateProfile("Домен $domain → ${if (route == DomainRoute.PROXY) "туннель" else "напрямую"}") {
            val filtered = it.customDomains.filterNot { rule -> rule.domain == domain }
            it.copy(customDomains = filtered + CustomDomainRule(domain, route))
        }
    }

    fun removeCustomDomain(domain: String) {
        updateProfile { it.copy(customDomains = it.customDomains.filterNot { rule -> rule.domain == domain }) }
    }

    // ---------------------------------------------------------------------
    // WARP / Scanner / Quarantine
    // ---------------------------------------------------------------------

    fun registerWarp() {
        scope.launch {
            _busy.value = true
            try {
                registerWarpInternal(silent = false)
            } catch (err: CancellationException) {
                throw err
            } catch (err: Throwable) {
                log("warp registration failed (${err.javaClass.simpleName})")
            } finally {
                _busy.value = false
            }
        }
    }

    private suspend fun registerWarpInternal(silent: Boolean) {
        try {
            val registration = withContext(Dispatchers.IO) { CloudflareWarpRegistrar().register() }
            val preset = AmneziaPresetGenerator.generate()
            val warpConfig = registration.toWarpConfig(preset = preset)
            secretStore.put(SecretKeys.WARP_PUBLIC_KEY, registration.publicKeyBase64)
            secretStore.put(SecretKeys.WARP_CLIENT_ID, registration.clientIdBase64)
            updateProfile(if (silent) null else "WARP-аккаунт зарегистрирован: ${warpConfig.server}:${warpConfig.serverPort}") {
                it.copy(warp = warpConfig)
            }
            persist()
        } catch (err: CancellationException) {
            throw err
        } catch (err: Throwable) {
            val message = "Не удалось зарегистрировать WARP: ${err.message ?: err.javaClass.simpleName}"
            if (!silent) _message.value = message
            log(message)
        }
    }

    fun regeneratePreset() {
        val preset: AmneziaPreset = AmneziaPresetGenerator.generate()
        updateProfile("Пресет AmneziaWG перегенерирован (jc=${preset.jc}, jmin=${preset.jmin}, jmax=${preset.jmax})") {
            it.copy(warp = it.warp.copy(preset = preset))
        }
    }

    fun scanEndpoints() {
        scope.launch {
            _busy.value = true
            try {
                val result =
                    withContext(Dispatchers.IO) {
                        EndpointScanner().scan(
                            candidates = EndpointScanner.expandCandidates(),
                            quarantined = quarantine.activeAddresses(System.currentTimeMillis()),
                        )
                    }
                val best = result.endpoints.firstOrNull()
                if (best != null) {
                    updateProfile("Лучший эндпоинт: ${best.host}:${best.port} (${best.rttMs} мс)") {
                        it.copy(warp = it.warp.copy(server = best.host, serverPort = best.port))
                    }
                } else {
                    _message.value = "Живые эндпоинты WARP не найдены за ${result.durationMs} мс"
                }
            } finally {
                _busy.value = false
            }
        }
    }

    fun clearQuarantine() {
        quarantine.clearAll()
        _quarantineEntries.value = emptyList()
        scope.launch { runCatching { settingsStore.saveQuarantineJson(quarantine.exportJson()) } }
        _message.value = "Карантин очищен"
    }

    fun quarantineAddress(
        address: String,
        reason: QuarantineReason,
    ) {
        quarantine.quarantine(address, reason, System.currentTimeMillis())
        _quarantineEntries.value = quarantine.active(System.currentTimeMillis())
        scope.launch { runCatching { settingsStore.saveQuarantineJson(quarantine.exportJson()) } }
    }

    // ---------------------------------------------------------------------
    // Backup, logs, SRS
    // ---------------------------------------------------------------------

    fun exportBackup(
        uri: Uri,
        password: String,
    ) {
        if (password.length < 8) {
            _message.value = "Пароль бэкапа должен быть не короче 8 символов"
            return
        }
        val passwordChars = password.toCharArray()
        scope.launch {
            try {
                runCatching {
                    val payload = json.encodeToString(RoadShieldProfile.serializer(), _profile.value)
                    val container =
                        com.roadshield.core.storage.RshieldBackupService
                            .export(payload, passwordChars)
                    withContext(Dispatchers.IO) {
                        context.contentResolver.openOutputStream(uri)?.use { it.write(container) }
                            ?: error("Не удалось открыть файл для записи")
                    }
                }.onSuccess {
                    _message.value = "Бэкап .rshield экспортирован"
                    log("backup: exported .rshield")
                }.onFailure {
                    _message.value = "Ошибка экспорта: ${it.message}"
                }
            } finally {
                passwordChars.fill('\u0000')
            }
        }
    }

    fun importBackup(
        uri: Uri,
        password: String,
    ) {
        if (password.isEmpty()) {
            _message.value = "Введите пароль бэкапа"
            return
        }
        val passwordChars = password.toCharArray()
        scope.launch {
            _busy.value = true
            try {
                runCatching {
                    val bytes =
                        withContext(Dispatchers.IO) {
                            context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                                ?: error("Не удалось открыть файл")
                        }
                    val payload =
                        com.roadshield.core.storage.RshieldBackupService
                            .import(bytes, passwordChars)
                    val imported = json.decodeFromString(RoadShieldProfile.serializer(), payload)
                    val problems = imported.validate()
                    if (problems.isNotEmpty()) {
                        error("Некорректный профиль: ${problems.first()}")
                    }
                    _profile.value = imported
                    persist()
                }.onSuccess {
                    _message.value = "Бэкап .rshield импортирован"
                    log("backup: imported .rshield")
                }.onFailure {
                    _message.value = "Не удалось импортировать бэкап: ${it.message ?: "неверный пароль или повреждённый файл"}"
                }
            } finally {
                passwordChars.fill('\u0000')
                _busy.value = false
            }
        }
    }

    fun updateSrs() {
        if (VpnRuntime.state.value != ConnectionState.CONNECTED) {
            _message.value = "Обновление баз .srs доступно только через активный туннель"
            return
        }
        val artifacts = RuleSetAssets.artifacts(context)
        if (artifacts.isEmpty()) {
            _message.value = "Манифест баз .srs отсутствует в сборке"
            return
        }
        scope.launch {
            _busy.value = true
            try {
                val current = _profile.value
                val tunnelClient =
                    OkHttpClient
                        .Builder()
                        .proxy(java.net.Proxy(java.net.Proxy.Type.HTTP, java.net.InetSocketAddress("127.0.0.1", activeProxyPort(current))))
                        .proxyAuthenticator { _, response ->
                            response.request
                                .newBuilder()
                                .header(
                                    "Proxy-Authorization",
                                    okhttp3.Credentials.basic(current.hotspot.username, current.hotspot.password),
                                ).build()
                        }.connectTimeout(10, TimeUnit.SECONDS)
                        .readTimeout(15, TimeUnit.SECONDS)
                        .build()
                val fetcher =
                    com.roadshield.core.health.SrsFetcher { url ->
                        val request = Request.Builder().url(url).build()
                        tunnelClient.newCall(request).execute().use { response ->
                            if (!response.isSuccessful) error("HTTP ${response.code}")
                            response.body?.bytes() ?: error("empty response")
                        }
                    }
                val targetDir = File(context.filesDir, "rules").apply { mkdirs() }
                val result =
                    withContext(Dispatchers.IO) {
                        com.roadshield.core.health
                            .SrsUpdater(targetDir, fetcher)
                            .update(artifacts)
                    }
                if (result.updatedTags.isNotEmpty()) {
                    _lastSrsUpdate.value = result.lastUpdatedEpochMs
                    runCatching { settingsStore.saveLastSrsUpdate(result.lastUpdatedEpochMs) }
                    log("srs: updated ${result.updatedTags.joinToString()}")
                }
                _message.value =
                    if (result.failedTags.isEmpty()) {
                        "Базы правил обновлены: ${result.updatedTags.size}/${artifacts.size}"
                    } else {
                        "Обновлено ${result.updatedTags.size}/${artifacts.size}; не удалось: ${result.failedTags.joinToString()}"
                    }
            } catch (err: Exception) {
                _message.value = "Ошибка обновления .srs: ${err.message ?: err.javaClass.simpleName}"
            } finally {
                _busy.value = false
            }
        }
    }

    // ---------------------------------------------------------------------
    // Local Wi-Fi sync (Windows companion <-> Android)
    // ---------------------------------------------------------------------

    fun generateSyncPin(): String = SyncProtocol.generatePin()

    fun discoverSyncPeers(timeoutMs: Long = 5000) {
        if (_busy.value) return
        _busy.value = true
        _message.value = "Поиск устройств RoadShield в сети…"
        syncNsd.discover(timeoutMs) { peers ->
            _syncPeers.value = peers
            _busy.value = false
            _message.value =
                if (peers.isEmpty()) {
                    "Устройства RoadShield в сети не найдены"
                } else {
                    "Найдено устройств: ${peers.size}"
                }
        }
    }

    fun startSyncServer(pin: String) {
        if (!SyncProtocol.validatePin(pin)) {
            _message.value = "PIN должен состоять из 6 цифр"
            return
        }
        if (_busy.value) return
        _busy.value = true
        _message.value = "Подготовка сервера синхронизации…"
        scope.launch {
            val registered =
                java.util.concurrent.atomic
                    .AtomicBoolean(false)
            try {
                val bindAddress = LocalSyncAddress.selectCurrent()
                if (bindAddress == null) {
                    _message.value =
                        "Не найден локальный Wi-Fi адрес. Подключите Wi-Fi или включите точку доступа и повторите."
                    log("sync: no local Wi-Fi address available for server")
                    return@launch
                }
                val device = syncIdentityStore.ensureIdentity()
                val local = buildLocalSyncRecords()
                _message.value = "Ожидание второго устройства (60 с): ${bindAddress.hostAddress}:${SyncProtocol.PORT}"
                log("sync server listening on ${bindAddress.hostAddress}:${SyncProtocol.PORT}")
                val outcome =
                    withContext(Dispatchers.IO) {
                        SyncProtocol.server(
                            SyncProtocol.PORT,
                            local,
                            pin,
                            device = device,
                            bindAddress = bindAddress,
                            timeoutMs = 60_000,
                            onBound = {
                                if (syncNsd.register("RoadShield-Android", SyncProtocol.PORT)) {
                                    registered.set(true)
                                }
                            },
                        )
                    }
                val count = applySyncResult(outcome.records)
                syncIdentityStore.rememberPeer(outcome.peerPublicKey, outcome.peerTlsCertSha256)
                _message.value = "Синхронизация завершена: записей $count"
                log("sync: completed $count records (server)")
            } catch (error: Exception) {
                _message.value = "Синхронизация не удалась: ${syncErrorText(error)}"
            } finally {
                if (registered.get()) syncNsd.unregister()
                _busy.value = false
            }
        }
    }

    fun syncWithPeer(
        host: String,
        port: Int,
        pin: String,
    ) {
        if (!SyncProtocol.validatePin(pin)) {
            _message.value = "PIN должен состоять из 6 цифр"
            return
        }
        val targetHost = host.trim()
        if (targetHost.isEmpty()) {
            _message.value = "Укажите IP или имя второго устройства"
            return
        }
        if (port !in 1..65535) {
            _message.value = "Некорректный порт синхронизации"
            return
        }
        if (_busy.value) return
        _busy.value = true
        _message.value = "Синхронизация с $targetHost:$port…"
        scope.launch {
            try {
                val device = syncIdentityStore.ensureIdentity()
                val local = buildLocalSyncRecords()
                val outcome =
                    withContext(Dispatchers.IO) {
                        SyncProtocol.client(
                            targetHost,
                            port,
                            local,
                            pin,
                            device = device,
                            timeoutMs = 20_000,
                        )
                    }
                val count = applySyncResult(outcome.records)
                syncIdentityStore.rememberPeer(outcome.peerPublicKey, outcome.peerTlsCertSha256)
                _message.value = "Синхронизация завершена: записей $count"
                log("sync: completed $count records (client)")
            } catch (error: Exception) {
                _message.value = "Синхронизация не удалась: ${syncErrorText(error)}"
            } finally {
                _busy.value = false
            }
        }
    }

    fun forgetSyncPeer() {
        if (_busy.value) return
        _busy.value = true
        scope.launch {
            try {
                syncIdentityStore.forgetPeer()
                _message.value = "Доверенное устройство забыто; потребуется новое сопряжение"
                log("sync: trusted peer forgotten, local identity rotated")
            } catch (error: Exception) {
                _message.value = "Не удалось забыть доверенное устройство: ${syncErrorText(error)}"
            } finally {
                _busy.value = false
            }
        }
    }

    private fun syncErrorText(error: Exception): String {
        val chain = mutableListOf<Throwable>()
        var current: Throwable? = error
        while (current != null && chain.size < 8) {
            chain += current
            current = current.cause
        }
        val messages = chain.mapNotNull { it.message }.joinToString(" ").lowercase()
        return when {
            messages.contains("pinned peer certificate mismatch") ||
                messages.contains("pairing peer is not trusted") ->
                "доверенное устройство не совпадает по сертификату/ключу — нажмите «Забыть доверенное устройство» и сопрягите заново"
            messages.contains("corrupted") || messages.contains("sync identity") ->
                "идентичность синхронизации повреждена или недоступна"
            messages.contains("pairing pin") ->
                "PIN отклонён — проверьте PIN на обоих устройствах"
            messages.contains("sync timeout") || chain.any { it is SocketTimeoutException } ->
                "таймаут: второе устройство не ответило"
            messages.contains("private/local network") ->
                "второе устройство должно находиться в локальной сети"
            chain.any { it is UnknownHostException } ->
                "не найден адрес второго устройства"
            chain.any { it is ConnectException } ->
                "не удалось подключиться ко второму устройству"
            messages.contains("address already in use") ->
                "порт ${SyncProtocol.PORT} уже занят"
            messages.contains("cannot assign requested address") ->
                "выбранный локальный адрес больше недоступен"
            messages.contains("handshake verification failed") ->
                "не удалось проверить подпись второго устройства"
            else -> error.message ?: error.javaClass.simpleName
        }
    }

    private suspend fun buildLocalSyncRecords(): List<SyncRecord> {
        val networkJson = networkProfiles.exportJson().takeIf { networkProfiles.activeRecords().isNotEmpty() }
        val values = ProfileSyncCodec.encodeRecords(_profile.value, networkJson)
        val meta = loadSyncMeta()
        val now = System.currentTimeMillis() / 1000
        return values.mapNotNull { (key, value) ->
            if (ProfileSyncCodec.shouldSkipUninitializedEmptyDomains(key, value, meta.containsKey(key))) {
                return@mapNotNull null
            }
            val hash = sha256Hex(value.toString())
            val existing = meta[key]
            val updatedAt = if (existing != null && existing.hash == hash) existing.updatedAt else now
            SyncRecord(key, value, updatedAt)
        }
    }

    private suspend fun applySyncResult(records: List<SyncRecord>): Int {
        val previousMeta = loadSyncMeta()
        val remote = records.associate { it.key to it.value }
        val applied: AppliedSync = ProfileSyncCodec.applyRecords(_profile.value, remote)
        if (applied.appliedKeys.isNotEmpty()) {
            _profile.value = applied.profile
            persist()
        }
        applied.networkProfilesJson?.let { payload ->
            networkProfiles.importJson(payload)
            _networkProfileRecords.value = networkProfiles.activeRecords()
            runCatching { settingsStore.saveNetworkProfilesJson(payload) }
        }
        val finalNetworkJson = networkProfiles.exportJson().takeIf { networkProfiles.activeRecords().isNotEmpty() }
        val finalValues = ProfileSyncCodec.encodeRecords(_profile.value, finalNetworkJson)
        val mergedByKey = records.associateBy { it.key }
        val now = System.currentTimeMillis() / 1000
        val meta =
            finalValues.mapValues { (key, value) ->
                val hash = sha256Hex(value.toString())
                val updatedAt =
                    if (key in applied.appliedKeys) {
                        mergedByKey[key]?.updatedAt?.takeIf { it <= now + 86_400 } ?: now
                    } else {
                        previousMeta[key]?.takeIf { it.hash == hash }?.updatedAt ?: now
                    }
                SyncMetaEntry(hash, updatedAt)
            }
        saveSyncMeta(meta)
        return records.size
    }

    private suspend fun loadSyncMeta(): Map<String, SyncMetaEntry> {
        val raw = runCatching { settingsStore.syncMetaJson.first() }.getOrNull() ?: return emptyMap()
        return runCatching { json.decodeFromString(SyncMetaFile.serializer(), raw).records }.getOrDefault(emptyMap())
    }

    private suspend fun saveSyncMeta(meta: Map<String, SyncMetaEntry>) {
        runCatching {
            settingsStore.saveSyncMetaJson(json.encodeToString(SyncMetaFile(meta)))
        }
    }

    private fun sha256Hex(text: String): String =
        java.security.MessageDigest
            .getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    fun checkAutoUpdate() {
        if (!updateInProgress.compareAndSet(false, true)) return
        _updateState.value = UpdateState.Checking
        _message.value = "Проверка обновлений…"
        scope.launch {
            try {
                val finalState =
                    updateManager.checkAndDownload { state ->
                        _updateState.value = state
                    }
                _updateState.value = finalState
                when (finalState) {
                    is UpdateState.UpToDate -> {
                        _message.value = "Установлена последняя версия ${finalState.versionName}"
                        log("update: up to date (version ${finalState.versionName})")
                    }
                    is UpdateState.Available -> {
                        _message.value = "Доступно обновление ${finalState.versionName}"
                        log("update: available version ${finalState.versionName}")
                    }
                    is UpdateState.Ready -> {
                        _message.value = "Обновление скачано: нажмите «Установить обновление»"
                        log("update: downloaded version ${finalState.versionName}")
                    }
                    is UpdateState.Error -> {
                        _message.value = "Ошибка обновления: ${finalState.message}"
                        log("update: failed")
                    }
                    UpdateState.Idle, UpdateState.Checking, is UpdateState.Downloading -> Unit
                }
            } catch (_: Exception) {
                val failed = UpdateState.Error("Не удалось проверить обновление")
                _updateState.value = failed
                _message.value = "Ошибка обновления: ${failed.message}"
                log("update: unexpected failure")
            } finally {
                updateInProgress.set(false)
            }
        }
    }

    fun clearLogs() {
        logBuffer.clear()
        VpnRuntime.clearLogs()
    }

    fun clearAllLocalData() {
        quarantine.clearAll()
        networkProfiles.clearAll()
        _quarantineEntries.value = emptyList()
        _networkProfileRecords.value = emptyList()
        scope.launch {
            runCatching {
                settingsStore.saveQuarantineJson(quarantine.exportJson())
                settingsStore.saveNetworkProfilesJson(networkProfiles.exportJson())
            }
        }
    }

    fun copyHotspotInfo(): HotspotConfig = _profile.value.hotspot

    fun windowsProxyCommand(): String = WindowsProxyCommand.build(_profile.value.hotspot, mode = "Pac")

    fun pacUrl(): String {
        val hotspot = _profile.value.hotspot
        return "http://${hotspot.phoneIp}:${hotspot.pacPort}/proxy.pac"
    }

    fun healthScore(): Int = _health.value.count { it.status == HealthStatus.GREEN }
}
