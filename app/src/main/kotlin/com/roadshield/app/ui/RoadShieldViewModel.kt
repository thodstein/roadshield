package com.roadshield.app.ui

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.roadshield.app.data.RoadShieldRepository
import com.roadshield.app.data.SyncPeer
import com.roadshield.app.util.AppEntry
import com.roadshield.app.util.InstalledApps
import com.roadshield.core.health.HealResult
import com.roadshield.core.network.mesh.MeshPlan
import com.roadshield.core.network.mesh.MeshPlanner
import com.roadshield.core.network.mesh.MeshSettings
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.ServiceGroup
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class RoadShieldViewModel(
    private val repository: RoadShieldRepository,
    private val appContext: Context,
) : ViewModel() {
    val profile = repository.profile
    val connectionState = repository.connectionState
    val activeChannel = repository.activeChannel
    val activeLatencyMs = repository.activeLatencyMs
    val tunnelVerified = com.roadshield.app.runtime.VpnRuntime.tunnelVerified
    val tunnelExitIp = com.roadshield.app.runtime.VpnRuntime.tunnelExitIp
    val uploadBytes = repository.uploadBytes
    val downloadBytes = repository.downloadBytes
    val uploadSpeedBps = repository.uploadSpeedBps
    val downloadSpeedBps = repository.downloadSpeedBps
    val serverPings = repository.serverPings
    val smartDnsPings = repository.smartDnsPings
    val lastError = repository.lastError
    val logs = repository.logs
    val health = repository.health
    val healthChecking = repository.healthChecking
    val claudeSafety = repository.claudeSafety
    val audit = repository.audit
    val snifferDomains = repository.snifferDomains
    val liveConnections = repository.liveConnections
    val quarantineEntries = repository.quarantineEntries
    val networkProfileRecords = repository.networkProfileRecords
    val message = repository.message
    val busy = repository.busy
    val updateState = repository.updateState
    val network = repository.network
    val lastSrsUpdate = repository.lastSrsUpdate
    val trafficStats = repository.trafficStats
    val speedtest = repository.speedtest
    val siteTroubleshoot = repository.siteTroubleshoot
    val suggestFullTunnelWifi = repository.suggestFullTunnelWifi
    val syncPeers: StateFlow<List<SyncPeer>> = repository.syncPeers
    val meshStatus = repository.meshStatus
    val masqueStatus = repository.masqueStatus

    val meshPlan: StateFlow<MeshPlan> =
        repository.profile
            .map { p ->
                MeshPlanner.plan(
                    nodes = p.activeCustomServers(),
                    settings = p.mesh,
                    availableGeoCountries = MeshPlanner.BUNDLED_GEO_COUNTRIES.toSet(),
                    nowMs = System.currentTimeMillis(),
                )
            }.stateIn(
                scope = viewModelScope,
                started = SharingStarted.WhileSubscribed(5_000),
                initialValue =
                    MeshPlanner.plan(
                        nodes = repository.profile.value.activeCustomServers(),
                        settings = repository.profile.value.mesh,
                        availableGeoCountries = MeshPlanner.BUNDLED_GEO_COUNTRIES.toSet(),
                    ),
            )

    private val _apps = MutableStateFlow<List<AppEntry>>(emptyList())
    val apps: StateFlow<List<AppEntry>> = _apps

    val biometricLockEnabled: StateFlow<Boolean> = repository.biometricLockEnabled

    private val _settingsUnlocked = MutableStateFlow(!repository.biometricLockEnabled.value)
    val settingsUnlocked: StateFlow<Boolean> = _settingsUnlocked

    private val _lastHealResult = MutableStateFlow<HealResult?>(null)
    val lastHealResult: StateFlow<HealResult?> = _lastHealResult

    data class PendingPairing(
        val host: String,
        val port: Int,
        val pin: String,
    )

    private val _pendingPairing = MutableStateFlow<PendingPairing?>(null)
    val pendingPairing: StateFlow<PendingPairing?> = _pendingPairing

    fun handleSyncPairingUri(rawUri: String) {
        val parsed = runCatching { android.net.Uri.parse(rawUri) }.getOrNull() ?: return
        val ip = parsed.getQueryParameter("ip").orEmpty().trim()
        val pin =
            parsed
                .getQueryParameter("pin")
                .orEmpty()
                .filter(Char::isDigit)
                .take(6)
        val port = parsed.getQueryParameter("port")?.toIntOrNull()?.takeIf { it in 1..65535 } ?: 45873
        if (ip.isEmpty() || pin.length != 6) return
        _pendingPairing.value = PendingPairing(ip, port, pin)
        repository.showMessage("QR-сопряжение готово: $ip:$port — откройте «Настройки» → «Синхронизация»")
    }

    fun consumePendingPairing() {
        _pendingPairing.value = null
    }

    init {
        viewModelScope.launch {
            repository.biometricLockEnabled.collect { enabled ->
                if (enabled) _settingsUnlocked.value = false
            }
        }
    }

    fun connect() = repository.connect()

    fun disconnect() = repository.disconnect()

    fun setMeshEnabled(enabled: Boolean) = repository.setMeshEnabled(enabled)

    fun updateMeshSettings(transform: (MeshSettings) -> MeshSettings) = repository.updateMeshSettings(transform)

    fun refreshMesh() = repository.refreshMesh()

    fun fixConnection() {
        viewModelScope.launch {
            _lastHealResult.value = repository.fixConnection()
        }
    }

    fun refreshHealth() = repository.refreshHealth()

    fun runAudit() = repository.runAudit()

    fun refreshSniffer() = repository.refreshSniffer()

    fun addDomainFromSniffer(host: String) = repository.addDomainFromSniffer(host)

    fun setRoutingMode(mode: RoutingMode) = repository.setRoutingMode(mode)

    fun setDataSaver(enabled: Boolean) = repository.setDataSaver(enabled)

    fun setYoutubeEnabled(enabled: Boolean) = repository.setYoutubeEnabled(enabled)

    fun setHotspotEnabled(enabled: Boolean) = repository.setHotspotEnabled(enabled)

    fun setAutoConnectOnBoot(enabled: Boolean) = repository.setAutoConnectOnBoot(enabled)

    fun resetTrafficStats() = repository.resetTrafficStats()

    fun refreshHotspotIp() = repository.refreshHotspotIp()

    fun runSpeedtest() = repository.runSpeedtest()

    fun dismissWifiSuggestion() = repository.dismissWifiSuggestion()

    fun acceptWifiFullTunnel() = repository.acceptWifiFullTunnel()

    fun setAiGuard(
        openAi: Boolean,
        gemini: Boolean,
    ) = repository.setAiGuard(openAi, gemini)

    fun setDarkTheme(enabled: Boolean) = repository.setDarkTheme(enabled)

    fun setUiLanguage(code: String) = repository.setUiLanguage(code)

    fun setTransitMode(enabled: Boolean) = repository.setTransitMode(enabled)

    fun setCloudflareFreeMode(enabled: Boolean) = repository.setCloudflareFreeMode(enabled)

    fun setWarpMasqueEnabled(enabled: Boolean) = repository.setWarpMasqueEnabled(enabled)

    fun registerWarpMasque() = repository.registerWarpMasque()

    fun buildDiagnosticsReport(): String = repository.buildDiagnosticsReport()

    fun setBypassPack(
        pack: String,
        enabled: Boolean,
    ) = repository.setBypassPack(pack, enabled)

    fun applyRecommendedExclusions(packages: List<String>) = repository.applyRecommendedExclusions(packages)

    fun toggleWorkerRelay(relayId: String) = repository.toggleWorkerRelay(relayId)

    fun selectPreferredServer(tag: String) = repository.selectPreferredServer(tag)

    fun importServerUris(rawText: String) = repository.importServerUris(rawText)

    fun removeCustomServer(id: String) = repository.removeCustomServer(id)

    fun toggleCustomServer(
        id: String,
        enabled: Boolean,
    ) = repository.toggleCustomServer(id, enabled)

    fun togglePinServer(id: String) = repository.togglePinServer(id)

    fun setFallbackDns(host: String) = repository.setFallbackDns(host)

    fun setTlsFragmentEnabled(enabled: Boolean) = repository.setTlsFragmentEnabled(enabled)

    fun setWatchdogEnabled(enabled: Boolean) = repository.setWatchdogEnabled(enabled)

    fun setAutoRefreshHours(hours: Int) = repository.setAutoRefreshHours(hours)

    fun setGeoipRuDirect(enabled: Boolean) = repository.setGeoipRuDirect(enabled)

    fun setBypassGoogleAuth(enabled: Boolean) = repository.setBypassGoogleAuth(enabled)

    fun setTransportOverride(overrideMode: String) = repository.setTransportOverride(overrideMode)

    fun updateTransportProfile(
        isMobile: Boolean,
        transform: (
            com.roadshield.core.network.model.TransportProfileSettings,
        ) -> com.roadshield.core.network.model.TransportProfileSettings,
    ) = repository.updateTransportProfile(isMobile, transform)

    fun diagnoseSite(domain: String) = repository.diagnoseSite(domain)

    fun clearSiteTroubleshoot() = repository.clearSiteTroubleshoot()

    fun setAccentColor(accent: String) = repository.setAccentColor(accent)

    fun setServiceNodeBinding(
        serviceKey: String,
        outboundTag: String,
    ) = repository.setServiceNodeBinding(serviceKey, outboundTag)

    fun applyScenario(scenario: String) = repository.applyScenario(scenario)

    fun refreshLiveConnections() = repository.refreshLiveConnections()

    fun closeLiveConnection(id: String) = repository.closeLiveConnection(id)

    fun closeAllLiveConnections() = repository.closeAllLiveConnections()

    fun scanCloudflareEdgeIps() = repository.scanCloudflareEdgeIps()

    fun pingAllServers() = repository.pingAllServers()

    fun discoverQualityServers(
        feedIds: List<String>,
        customSubUrl: String = "",
        dpiResistantOnly: Boolean = true,
        maxKeep: Int = 10,
    ) = repository.discoverQualityServers(feedIds, customSubUrl, dpiResistantOnly, maxKeep)

    fun vetServersViaClashApi(removeDead: Boolean = false) = repository.vetServersViaClashApi(removeDead)

    fun cleanDeadServers() = repository.vetServersViaClashApi(removeDead = true)

    fun autoPickFastestServer() = repository.autoPickFastestServer()

    fun addSubscriptionUrl(url: String) = repository.addSubscriptionUrl(url)

    fun removeSubscriptionUrl(url: String) = repository.removeSubscriptionUrl(url)

    fun setChannel(
        group: ServiceGroup,
        channel: OutboundChannel,
    ) = repository.setChannel(group, channel)

    fun switchClaudeRoute() = repository.switchClaudeRoute()

    fun updateWorkerConfig(
        host: String,
        uuid: String,
        proxyIp: String,
        server: String = "",
    ) = repository.updateWorkerConfig(host, uuid, proxyIp, server)

    fun updateSmartDns(host: String) = repository.updateSmartDns(host)

    fun probeAllSmartDns() = repository.probeAllSmartDns(autoSelectBest = false)

    fun selectBestSmartDns() = repository.probeAllSmartDns(autoSelectBest = true)

    fun registerWarp() = repository.registerWarp()

    fun regeneratePreset() = repository.regeneratePreset()

    fun scanEndpoints() = repository.scanEndpoints()

    fun clearQuarantine() = repository.clearQuarantine()

    fun exportBackup(
        uri: android.net.Uri,
        password: String,
    ) = repository.exportBackup(uri, password)

    fun importBackup(
        uri: android.net.Uri,
        password: String,
    ) = repository.importBackup(uri, password)

    fun updateSrs() = repository.updateSrs()

    fun generateSyncPin(): String = repository.generateSyncPin()

    fun discoverSyncPeers() = repository.discoverSyncPeers()

    fun startSyncServer(pin: String) = repository.startSyncServer(pin)

    fun syncWithPeer(
        host: String,
        port: Int,
        pin: String,
    ) = repository.syncWithPeer(host, port, pin)

    fun forgetSyncPeer() = repository.forgetSyncPeer()

    fun checkAutoUpdate() = repository.checkAutoUpdate()

    fun clearLogs() = repository.clearLogs()

    fun clearAllLocalData() = repository.clearAllLocalData()

    fun testWorker() = repository.testWorker()

    fun pacUrl(): String = repository.pacUrl()

    fun windowsProxyCommand(): String = repository.windowsProxyCommand()

    fun showMessage(text: String) = repository.showMessage(text)

    fun clearMessage() = repository.clearMessage()

    fun refreshApps() {
        viewModelScope.launch {
            val excluded = profile.value.excludedPackages.toSet()
            _apps.value = withContext(Dispatchers.IO) { InstalledApps.load(appContext, excluded) }
        }
    }

    fun setExcludedPackage(
        packageName: String,
        excluded: Boolean,
    ) {
        repository.setExcludedPackage(packageName, excluded)
        _apps.value =
            _apps.value.map { entry ->
                if (entry.packageName == packageName) entry.copy(excluded = excluded) else entry
            }
    }

    fun addCustomDomain(
        domain: String,
        route: DomainRoute,
    ) = repository.addCustomDomain(domain, route)

    fun removeCustomDomain(domain: String) = repository.removeCustomDomain(domain)

    fun setBiometricLockEnabled(enabled: Boolean) {
        repository.setBiometricLockEnabled(enabled)
        _settingsUnlocked.value = !enabled
    }

    fun unlockSettings() {
        _settingsUnlocked.value = true
    }
}
