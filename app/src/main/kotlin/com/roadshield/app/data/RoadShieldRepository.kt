package com.roadshield.app.data

import android.content.Context
import android.net.Uri
import androidx.core.content.ContextCompat
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.runtime.VpnRuntime
import com.roadshield.app.util.NetworkMonitor
import com.roadshield.app.vpn.RoadShieldVpnService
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
import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.CustomDomainRule
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.ServiceGroup
import com.roadshield.core.network.model.SmartDnsConfig
import com.roadshield.core.network.model.WarpConfig
import com.roadshield.core.network.model.WorkerConfig
import com.roadshield.core.network.pac.WindowsProxyCommand
import com.roadshield.core.network.singbox.SingboxConfigGenerator
import com.roadshield.core.network.singbox.SingboxConfigMigrator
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
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.net.ConnectException
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.cancellation.CancellationException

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
    private val sniffer = LiveDomainSniffer()
    private val quarantine = SmartQuarantine()
    private val networkProfiles = NetworkAwareProfiles()
    private val logBuffer = RingLogBuffer()
    private val syncNsd = SyncNsdManager(context)
    private val syncIdentityStore = SyncIdentityStore(secretStore)
    private val updateManager = UpdateManager(context)
    private val updateInProgress =
        java.util.concurrent.atomic
            .AtomicBoolean(false)

    private val _profile = MutableStateFlow(buildDefaultProfile())
    val profile: StateFlow<RoadShieldProfile> = _profile

    private val _syncPeers = MutableStateFlow<List<SyncPeer>>(emptyList())
    val syncPeers: StateFlow<List<SyncPeer>> = _syncPeers

    private val _health = MutableStateFlow<List<ServiceCheckResult>>(emptyList())
    val health: StateFlow<List<ServiceCheckResult>> = _health

    private val _claudeSafety = MutableStateFlow<ClaudeSafetyResult?>(null)
    val claudeSafety: StateFlow<ClaudeSafetyResult?> = _claudeSafety

    private val _audit = MutableStateFlow<IpDnsAuditResult?>(null)
    val audit: StateFlow<IpDnsAuditResult?> = _audit

    private val _sniffer = MutableStateFlow<List<SniffedDomain>>(emptyList())
    val snifferDomains: StateFlow<List<SniffedDomain>> = _sniffer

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

    val connectionState: StateFlow<ConnectionState> = VpnRuntime.state
    val activeChannel: StateFlow<String> = VpnRuntime.activeChannel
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
            try {
                refreshHealthInternal()
            } catch (err: CancellationException) {
                throw err
            } catch (err: Throwable) {
                log("startup health check failed (${err.javaClass.simpleName})")
            }
        }
        scope.launch {
            networkMonitor.snapshot.collectLatest { snapshot ->
                if (snapshot.captivePortal && VpnRuntime.state.value == ConnectionState.CONNECTED) {
                    log("captive portal detected — pausing tunnel until Wi-Fi sign-in")
                    runCatching {
                        ContextCompat.startForegroundService(context, RoadShieldVpnService.disconnectIntent(context))
                    }
                    _message.value = "Captive Portal: войдите в Wi-Fi и включите «Весь трафик»"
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
            smartDns = SmartDnsConfig(dohHost = "dns.google"),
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
        )
    }

    private fun sanitize(profile: RoadShieldProfile): RoadShieldProfile =
        profile.copy(
            warp = profile.warp.copy(privateKey = ""),
            worker = profile.worker.copy(uuid = ""),
            hotspot = profile.hotspot.copy(password = ""),
            clashApiSecret = "",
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
        val current = _profile.value
        val problems = current.validate()
        if (problems.isNotEmpty()) {
            val message = "Проверьте настройки: ${problems.first()}"
            _message.value = message
            log(message)
            return
        }
        val configJson =
            runCatching {
                SingboxConfigMigrator.migrateToCurrentSchema(generator.generate(current))
            }.getOrElse { error ->
                log("sing-box config generation failed (${error.javaClass.simpleName})")
                _message.value = "Ошибка генерации конфигурации"
                return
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
            _message.value = "Не удалось подготовить конфигурацию"
            return
        }
        runCatching {
            configFile.setReadable(false, false)
            configFile.setReadable(true, true)
        }
        logBuffer.append("sing-box config generated (${configJson.length} bytes)")
        recordCurrentNetworkProfile(current)
        VpnRuntime.setState(ConnectionState.CONNECTING)
        // Only non-secret fields are needed by the service (split tunneling, hotspot/PAC settings).
        val profileJson = json.encodeToString(RoadShieldProfile.serializer(), sanitize(current))
        runCatching {
            ContextCompat.startForegroundService(
                context,
                RoadShieldVpnService.connectIntent(context, configFile.absolutePath, profileJson),
            )
        }.onFailure { err ->
            VpnRuntime.setError("Не удалось запустить VPN-сервис: ${err.javaClass.simpleName}")
        }
    }

    private fun recordCurrentNetworkProfile(profile: RoadShieldProfile) {
        val snapshot = networkMonitor.snapshot.value
        val now = System.currentTimeMillis()
        val channel = if (snapshot.networkKey.startsWith("mobile:")) OutboundChannel.WORKER else OutboundChannel.WARP
        if (snapshot.networkKey.startsWith("wifi:")) {
            networkProfiles.recordWifi(
                ssid = snapshot.networkKey.removePrefix("wifi:"),
                channel = channel,
                endpoint = profile.warp.server,
                endpointPort = profile.warp.serverPort,
                preset = profile.warp.preset,
                udpBlocked = false,
                nowMs = now,
            )
        } else if (snapshot.mccMnc != null) {
            networkProfiles.recordMobile(
                mccMnc = snapshot.mccMnc,
                channel = channel,
                endpoint = profile.warp.server,
                endpointPort = profile.warp.serverPort,
                preset = profile.warp.preset,
                udpBlocked = channel == OutboundChannel.WORKER,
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

    private fun buildHealthChecker(profile: RoadShieldProfile = _profile.value): ServiceHealthChecker =
        ServiceHealthChecker(
            probe =
                OkHttpHttpProbe(
                    proxyUser = profile.hotspot.username,
                    proxyPassword = profile.hotspot.password,
                ),
        )

    fun refreshHealth() {
        scope.launch {
            _busy.value = true
            try {
                refreshHealthInternal()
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

    private suspend fun refreshHealthInternal() {
        withContext(Dispatchers.IO) {
            val checker = buildHealthChecker()
            _health.value = checker.checkAll()
            _claudeSafety.value = checker.checkClaudeSafety()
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
            _message.value = result.message
            log("heal: ${result.message}")
            result
        } finally {
            _busy.value = false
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
        updateProfile("Режим: ${if (mode == RoutingMode.SMART) "Умный (Поездка)" else "Весь трафик"}") { it.copy(routingMode = mode) }
    }

    fun setDataSaver(enabled: Boolean) {
        updateProfile { it.copy(dataSaverEnabled = enabled) }
    }

    fun setYoutubeEnabled(enabled: Boolean) {
        updateProfile { it.copy(youtubeEnabled = enabled) }
    }

    fun setHotspotEnabled(enabled: Boolean) {
        updateProfile { it.copy(hotspotEnabled = enabled) }
        if (VpnRuntime.state.value == ConnectionState.CONNECTED) {
            connect()
        }
    }

    fun setAiGuard(
        openAi: Boolean,
        gemini: Boolean,
    ) {
        updateProfile { it.copy(aiGuardOpenAi = openAi, aiGuardGemini = gemini) }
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
        if (host.isBlank()) {
            _message.value = "Укажите DoH-хост Smart DNS"
            return
        }
        updateProfile("Smart DNS: $host") { it.copy(smartDns = SmartDnsConfig(dohHost = host)) }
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
                        .proxy(java.net.Proxy(java.net.Proxy.Type.HTTP, java.net.InetSocketAddress("127.0.0.1", current.hotspot.proxyPort)))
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
