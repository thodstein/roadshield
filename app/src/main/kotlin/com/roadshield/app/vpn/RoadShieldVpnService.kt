package com.roadshield.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.roadshield.app.MainActivity
import com.roadshield.app.R
import com.roadshield.app.data.RoadShieldRepository
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.runtime.VpnRuntime
import com.roadshield.core.health.PacServer
import com.roadshield.core.network.libbox.LibboxSingBoxCore
import com.roadshield.core.network.libbox.SingBoxCore
import com.roadshield.core.network.libbox.SingBoxCoreUnavailableException
import com.roadshield.core.network.model.RoadShieldProfile
import com.roadshield.core.network.pac.PacGenerator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import org.koin.android.ext.android.inject

/**
 * RoadShield VPN service: owns the TUN interface, foreground notification, sing-box core
 * lifecycle and the local PAC server for Hotspot Proxy Share (ТЗ §2, §6).
 */
class RoadShieldVpnService : VpnService() {
    private val repository: RoadShieldRepository by inject()
    private val core: SingBoxCore = LibboxSingBoxCore()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var statsJob: Job? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var pacServer: PacServer? = null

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
        }
        return START_STICKY
    }

    private fun handleConnect(intent: Intent) {
        startForegroundCompat(buildNotification("Подключение…", "Поиск маршрута"))
        VpnRuntime.setState(ConnectionState.CONNECTING)
        val configPath = intent.getStringExtra(EXTRA_CONFIG_PATH)
        val profileJson = intent.getStringExtra(EXTRA_PROFILE_JSON)
        if (configPath == null || profileJson == null) {
            failAndStop("Не передана конфигурация sing-box")
            return
        }
        val profile = runCatching { json.decodeFromString(RoadShieldProfile.serializer(), profileJson) }.getOrNull()
        if (profile == null) {
            failAndStop("Некорректный профиль RoadShield")
            return
        }
        val configFile = java.io.File(configPath)
        val configJson = runCatching { configFile.readText() }.getOrNull()
        // The generated config contains runtime secrets; keep it in memory only, never on disk.
        runCatching { configFile.delete() }
        if (configJson == null) {
            failAndStop("Файл конфигурации sing-box не найден")
            return
        }

        val builder =
            Builder()
                .setSession("RoadShield")
                .setMtu(1280)
                .addAddress("172.19.0.1", 30)
                .addAddress("fdfe:dcba:9876::1", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("77.88.8.8")
                .setBlocking(false)
        profile.excludedPackages.forEach { pkg ->
            runCatching { builder.addDisallowedApplication(pkg) }
        }
        val pfd = runCatching { builder.establish() }.getOrNull()
        if (pfd == null) {
            failAndStop("Не удалось создать TUN-интерфейс (нет разрешения VPN?)")
            return
        }
        tunInterface = pfd
        try {
            core.start(configJson, filesDir.absolutePath, platform = null)
        } catch (err: SingBoxCoreUnavailableException) {
            VpnRuntime.appendLog("vpn: ${err.message}")
            runCatching { pfd.close() }
            tunInterface = null
            failAndStop(err.message ?: "Ядро sing-box недоступно")
            return
        } catch (err: Exception) {
            VpnRuntime.appendLog("vpn: core start failed: ${err.javaClass.simpleName}")
            runCatching { pfd.close() }
            tunInterface = null
            failAndStop("Ошибка запуска ядра sing-box")
            return
        }

        VpnRuntime.setActiveChannel("WARP + AmneziaWG → Cloudflare Worker")
        VpnRuntime.setState(ConnectionState.CONNECTED)
        VpnRuntime.appendLog("vpn: sing-box started")
        updateNotification("Подключено", "Активный канал: WARP + AmneziaWG")
        startPacServerIfNeeded(profile)
        startStatsLoop()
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

    private fun startStatsLoop() {
        statsJob?.cancel()
        statsJob =
            scope.launch {
                while (true) {
                    val stats = core.trafficStats()
                    VpnRuntime.updateTraffic(stats.uploadBytes, stats.downloadBytes)
                    delay(2_000)
                }
            }
    }

    private fun handleFix() {
        scope.launch {
            val result = repository.fixConnection()
            VpnRuntime.appendLog("fix: ${result.message}")
        }
    }

    private fun handleDisconnect() {
        statsJob?.cancel()
        statsJob = null
        runCatching { core.stop() }
        pacServer?.stop()
        pacServer = null
        runCatching { tunInterface?.close() }
        tunInterface = null
        VpnRuntime.setActiveChannel("")
        VpnRuntime.setState(ConnectionState.DISCONNECTED)
        VpnRuntime.appendLog("vpn: disconnected")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun failAndStop(message: String) {
        VpnRuntime.appendLog("vpn: $message")
        VpnRuntime.setError(message)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        handleDisconnect()
        super.onRevoke()
    }

    override fun onDestroy() {
        statsJob?.cancel()
        runCatching { core.stop() }
        pacServer?.stop()
        pacServer = null
        runCatching { tunInterface?.close() }
        tunInterface = null
        if (VpnRuntime.state.value != ConnectionState.DISCONNECTED) {
            VpnRuntime.setState(ConnectionState.DISCONNECTED)
        }
        scope.cancel()
        super.onDestroy()
    }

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
        val bandwidth = VpnRuntime.downloadBytes.value + VpnRuntime.uploadBytes.value
        val statsText = if (bandwidth > 0) "$text • ${bandwidth / 1024} КБ" else text
        return NotificationCompat
            .Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle("RoadShield • $title")
            .setContentText(statsText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openApp)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(0, "Починить", fix)
            .addAction(0, "Отключить", disconnect)
            .build()
    }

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
        const val EXTRA_CONFIG_PATH = "config_path"
        const val EXTRA_PROFILE_JSON = "profile_json"
        const val CHANNEL_ID = "roadshield_vpn"
        const val NOTIFICATION_ID = 1201

        private val json = Json { ignoreUnknownKeys = true }

        fun connectIntent(
            context: Context,
            configPath: String,
            profileJson: String,
        ): Intent =
            Intent(context, RoadShieldVpnService::class.java)
                .setAction(ACTION_CONNECT)
                .putExtra(EXTRA_CONFIG_PATH, configPath)
                .putExtra(EXTRA_PROFILE_JSON, profileJson)

        fun disconnectIntent(context: Context): Intent = Intent(context, RoadShieldVpnService::class.java).setAction(ACTION_DISCONNECT)
    }
}
