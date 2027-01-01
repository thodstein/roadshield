package com.roadshield.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.BuildConfig
import com.roadshield.app.data.DailyTrafficStat
import com.roadshield.app.data.UpdateInstaller
import com.roadshield.app.data.UpdateState
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.components.QrCodeCard
import com.roadshield.app.ui.components.RsBadge
import com.roadshield.app.ui.components.RsField
import com.roadshield.app.ui.components.RsGhostButton
import com.roadshield.app.ui.components.RsMetricTile
import com.roadshield.app.ui.components.RsMono
import com.roadshield.app.ui.components.RsNavRow
import com.roadshield.app.ui.components.RsPrimaryButton
import com.roadshield.app.ui.components.RsSecondaryButton
import com.roadshield.app.ui.components.RsSection
import com.roadshield.app.ui.components.RsToggleRow
import com.roadshield.app.ui.components.RsTone
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.app.ui.theme.RsTokens
import com.roadshield.core.network.model.HotspotConfig
import com.roadshield.core.network.model.RoadShieldDnsCatalog
import kotlinx.coroutines.flow.first
import com.roadshield.app.i18n.AppText as Text

@Composable
fun SettingsScreen(
    vm: RoadShieldViewModel,
    onRequestBiometric: () -> Unit,
) {
    // ----- State collection (always unconditional) -------------------------
    val profile by vm.profile.collectAsState()
    val busy by vm.busy.collectAsState()
    val logs by vm.logs.collectAsState()
    val quarantine by vm.quarantineEntries.collectAsState()
    val networkProfiles by vm.networkProfileRecords.collectAsState()
    val syncPeers by vm.syncPeers.collectAsState()
    val lockEnabled by vm.biometricLockEnabled.collectAsState()
    val unlocked by vm.settingsUnlocked.collectAsState()
    val message by vm.message.collectAsState()
    val updateState by vm.updateState.collectAsState()
    val trafficStats by vm.trafficStats.collectAsState()
    val pendingPairing by vm.pendingPairing.collectAsState()
    val masque by vm.masqueStatus.collectAsState()
    val context = LocalContext.current

    // ----- UI-only state (declared before any conditional return) ----------
    var host by remember(profile.worker.domain) { mutableStateOf(profile.worker.domain) }
    var workerServer by remember(profile.worker.server) { mutableStateOf(profile.worker.server) }
    var uuid by remember(profile.worker.uuid) { mutableStateOf(profile.worker.uuid) }
    var proxyIp by remember(profile.worker.proxyIp) { mutableStateOf(profile.worker.proxyIp) }
    var smartDnsHost by remember(profile.smartDns.dohHost) { mutableStateOf(profile.smartDns.dohHost) }
    var backupPassword by remember { mutableStateOf("") }
    var backupPasswordVisible by remember { mutableStateOf(false) }
    var hotspotPasswordVisible by remember { mutableStateOf(false) }
    var syncPin by remember { mutableStateOf("") }
    var pinVisible by remember { mutableStateOf(false) }
    var showForgetDialog by remember { mutableStateOf(false) }
    var pendingSync by remember { mutableStateOf<PendingSyncAttempt?>(null) }
    var syncHost by remember { mutableStateOf("") }
    var syncPort by remember { mutableStateOf("45873") }
    var showLogs by remember { mutableStateOf(false) }
    var installMessage by remember { mutableStateOf<String?>(null) }
    var showSyncQr by remember { mutableStateOf(false) }

    // Scroll states are also hoisted so every remember is registered before
    // the biometric lock-gate early return.
    val screenScrollState = rememberScrollState()
    val accentChipsScrollState = rememberScrollState()
    val dnsPresetChipsScrollState = rememberScrollState()
    val fallbackChipsScrollState = rememberScrollState()

    // ----- Activity launchers (must be registered unconditionally) ----------
    val exportLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri != null) vm.exportBackup(uri, backupPassword)
        }
    val importLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) vm.importBackup(uri, backupPassword)
        }

    // ----- Effects ----------------------------------------------------------
    LaunchedEffect(pendingPairing) {
        val pair = pendingPairing ?: return@LaunchedEffect
        syncHost = pair.host
        syncPort = pair.port.toString()
        syncPin = pair.pin
        pinVisible = false
        vm.consumePendingPairing()
    }

    LaunchedEffect(pendingSync) {
        val attempt = pendingSync ?: return@LaunchedEffect
        vm.busy.first { !it }
        syncPin =
            nextSyncPinAfterAttempt(
                kind = attempt.kind,
                usedPin = attempt.usedPin,
                generatePin = { vm.generateSyncPin() },
            )
        pinVisible = false
        pendingSync = null
    }

    // ----- Shared helpers ---------------------------------------------------
    val copyToClipboard: (String, String) -> Unit = { label, text ->
        copyPlainText(context, label, text)
        vm.showMessage("«$label» скопировано")
    }

    val openBatterySettings: () -> Unit = {
        val intent = android.content.Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        runCatching { context.startActivity(intent) }
            .onFailure { vm.showMessage("Откройте настройки батареи вручную") }
    }

    // ----- Biometric lock gate (all hooks above are already registered) -----
    if (lockEnabled && !unlocked) {
        SettingsLockGate(onRequestBiometric = onRequestBiometric)
        return
    }

    val syncBusy = busy || pendingSync != null
    val updateBusy = updateState == UpdateState.Checking || updateState is UpdateState.Downloading
    val readyUpdate = updateState as? UpdateState.Ready

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .verticalScroll(screenScrollState)
                .padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        message?.let { text ->
            SettingsMessageBanner(text = text, onDismiss = { vm.clearMessage() })
        }

        // ===================================================================
        // 1. ВНЕШНИЙ ВИД
        // ===================================================================
        SettingsSection(title = "Внешний вид", icon = Icons.Filled.Settings) {
            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Тема и акцент",
                        subtitle = "Оформление в стиле RoadShield Signal",
                    )
                    InsetGroup {
                        RsToggleRow(
                            title = "Тёмная тема",
                            subtitle = "Тёмная тема включена по умолчанию, светлая полностью поддерживается",
                            checked = profile.darkTheme,
                            onCheckedChange = { vm.setDarkTheme(it) },
                        )
                    }
                    Text(
                        "Акцентный цвет",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(accentChipsScrollState),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        listOf(
                            "sky" to "Небо",
                            "emerald" to "Изумруд",
                            "violet" to "Фиолет",
                            "amber" to "Янтарь",
                        ).forEach { (id, label) ->
                            FilterChip(
                                selected = profile.accentColor == id,
                                onClick = { vm.setAccentColor(id) },
                                label = { Text(label, fontSize = 11.sp) },
                            )
                        }
                    }
                    Text(
                        "Язык интерфейса",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        listOf("ru" to "RU · Русский", "en" to "EN · English").forEach { (code, label) ->
                            FilterChip(
                                selected = profile.language.equals(code, ignoreCase = true),
                                onClick = { vm.setUiLanguage(code) },
                                label = { Text(label, fontSize = 11.sp) },
                            )
                        }
                    }
                }
            }

            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Запуск и фон",
                        subtitle = "Стабильная работа туннеля после перезагрузки и в фоне",
                    )
                    InsetGroup {
                        RsToggleRow(
                            icon = Icons.Filled.PlayArrow,
                            title = "Автоподключение при загрузке",
                            subtitle = "Поднимать туннель после перезагрузки, если VPN разрешён системой (Always-On)",
                            checked = profile.autoConnectOnBoot,
                            onCheckedChange = { vm.setAutoConnectOnBoot(it) },
                        )
                        RsDividerInset()
                        RsNavRow(
                            icon = Icons.Filled.Settings,
                            title = "Оптимизация батареи (Doze)",
                            subtitle = "Исключить RoadShield из энергосбережения для стабильного фона",
                            onClick = openBatterySettings,
                        )
                    }
                }
            }
        }

        // ===================================================================
        // 2. СТАТИСТИКА ТРАФИКА
        // ===================================================================
        SettingsSection(title = "Трафик и статистика") {
            TrafficStatsCard(stats = trafficStats, onReset = { vm.resetTrafficStats() })
        }

        // ===================================================================
        // 3. СОЕДИНЕНИЕ И СЕТЬ (Hotspot Proxy Share + каналы)
        // ===================================================================
        SettingsSection(title = "Соединение и сеть", icon = Icons.Filled.PlayArrow) {
            HotspotShareCard(
                enabled = profile.hotspotEnabled,
                hotspot = profile.hotspot,
                passwordVisible = hotspotPasswordVisible,
                onTogglePasswordVisible = { hotspotPasswordVisible = !hotspotPasswordVisible },
                onToggle = { vm.setHotspotEnabled(it) },
                onRefreshIp = { vm.refreshHotspotIp() },
                pacUrl = vm.pacUrl(),
                windowsCommand = vm.windowsProxyCommand(),
                onCopy = copyToClipboard,
            )

            val warp = profile.warp
            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "WARP + AmneziaWG",
                        subtitle = "Обфусцированный WireGuard-канал Cloudflare",
                        trailing = {
                            RsBadge(
                                text = if (warp.privateKey.isBlank()) "Нет ключа" else "Ключ в Keystore",
                                tone = if (warp.privateKey.isBlank()) RsTone.Warning else RsTone.Success,
                            )
                        },
                    )
                    InsetGroup {
                        InfoRow(label = "Эндпоинт", value = "${warp.server}:${warp.serverPort}")
                        RsDividerInset()
                        InfoRow(
                            label = "Пресет AmneziaWG",
                            value =
                                "jc=${warp.preset.jc}, jmin=${warp.preset.jmin}, jmax=${warp.preset.jmax}, " +
                                    "h1..h4=${warp.preset.h1},${warp.preset.h2},${warp.preset.h3},${warp.preset.h4}",
                        )
                        RsDividerInset()
                        InfoRow(label = "reserved (3 байта из client_id)", value = warp.reserved.joinToString(","))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        RsSecondaryButton(
                            text = "Регистрация",
                            onClick = { vm.registerWarp() },
                            modifier = Modifier.weight(1f),
                            enabled = !busy,
                        )
                        RsSecondaryButton(
                            text = "Пресет",
                            onClick = { vm.regeneratePreset() },
                            modifier = Modifier.weight(1f),
                            enabled = !busy,
                        )
                    }
                    RsSecondaryButton(
                        text = "Запустить сканер эндпоинтов",
                        onClick = { vm.scanEndpoints() },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                        icon = Icons.Filled.Refresh,
                    )
                    Text(
                        "AmneziaWG: jc 3–6, jmin 40–60, jmax 80–120, h1–h4 1–4, s1=s2=0. " +
                            "Если сеть блокирует UDP 2408, используйте Worker или собственные узлы на вкладке «Серверы».",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Cloudflare Worker",
                        subtitle = "VLESS over WebSocket + TLS, резервный канал TCP/443",
                    )
                    RsField(
                        value = host,
                        onValueChange = { host = it },
                        label = "Host / Domain (например roadshield-relay.workers.dev)",
                    )
                    RsField(
                        value = workerServer,
                        onValueChange = { workerServer = it },
                        label = "IP / edge сервер (необязательно, если DNS не работает)",
                    )
                    RsField(
                        value = uuid,
                        onValueChange = { uuid = it },
                        label = "UUID (хранится в Android Keystore)",
                    )
                    RsField(
                        value = proxyIp,
                        onValueChange = { proxyIp = it },
                        label = "ProxyIP (host или IP для сайтов за Cloudflare)",
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        RsPrimaryButton(
                            text = "Сохранить",
                            onClick = { vm.updateWorkerConfig(host, uuid, proxyIp, workerServer) },
                            modifier = Modifier.weight(1f),
                        )
                        RsSecondaryButton(
                            text = "Тест связи",
                            onClick = { vm.testWorker() },
                            modifier = Modifier.weight(1f),
                            enabled = !busy,
                        )
                    }
                    Text(
                        "Памятка: деплой worker/ через npx wrangler login и npx wrangler secret put UUID; " +
                            "в приложение вводятся только адрес воркера и UUID — без токенов Cloudflare.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        // ===================================================================
        // 4. DNS И ТРАНСПОРТ
        // ===================================================================
        SettingsSection(title = "DNS и транспорт", icon = Icons.Filled.Build) {
            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Smart DNS",
                        subtitle = "Зашифрованные резолверы DoH / DoT / DoQ",
                    )
                    Text(
                        "Пресеты",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(dnsPresetChipsScrollState),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        RoadShieldDnsCatalog.allSmartDnsPresets().forEach { preset ->
                            FilterChip(
                                selected = smartDnsHost.equals(preset.host, ignoreCase = true),
                                onClick = {
                                    smartDnsHost = preset.host
                                    vm.updateSmartDns(preset.host)
                                },
                                label = { Text(preset.title, fontSize = 10.sp) },
                            )
                        }
                    }
                    RoadShieldDnsCatalog
                        .allSmartDnsPresets()
                        .firstOrNull { it.host.equals(smartDnsHost, ignoreCase = true) }
                        ?.let { preset ->
                            Text(
                                preset.description,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    RsField(
                        value = smartDnsHost,
                        onValueChange = { smartDnsHost = it },
                        label = "DoH / DoT / DoQ (https://, tls://, quic://)",
                    )
                    RsPrimaryButton(
                        text = "Сохранить Smart DNS",
                        onClick = { vm.updateSmartDns(smartDnsHost) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text(
                        "Резервный DNS (Fallback)",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(fallbackChipsScrollState),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        RoadShieldDnsCatalog.allSmartDnsPresets().take(8).forEach { preset ->
                            FilterChip(
                                selected = profile.fallbackDnsHost.equals(preset.host, ignoreCase = true),
                                onClick = { vm.setFallbackDns(preset.host) },
                                label = { Text(preset.title.substringBefore(" "), fontSize = 10.sp) },
                            )
                        }
                    }
                }
            }

            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Автопилот и обфускация",
                        subtitle = "Автоматическое восстановление и анти-ДПИ",
                    )
                    InsetGroup {
                        RsToggleRow(
                            title = "Watchdog (автопереключение)",
                            subtitle = "Автоматически меняет деградировавший узел и запускает восстановление пула",
                            checked = profile.watchdogEnabled,
                            onCheckedChange = { vm.setWatchdogEnabled(it) },
                        )
                        RsDividerInset()
                        RsToggleRow(
                            title = "TLS Fragment (анти-ТСПУ)",
                            subtitle = "Фрагментация ClientHello для VLESS WS / Worker / Trojan",
                            checked = profile.tlsFragmentEnabled,
                            onCheckedChange = { vm.setTlsFragmentEnabled(it) },
                        )
                    }
                    Text(
                        "Автообновление подписок",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(0 to "Выкл", 6 to "6 ч", 12 to "12 ч", 24 to "24 ч").forEach { (hours, label) ->
                            FilterChip(
                                selected = profile.autoRefreshHours == hours,
                                onClick = { vm.setAutoRefreshHours(hours) },
                                label = { Text(label, fontSize = 11.sp) },
                            )
                        }
                    }
                }
            }

            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "WARP MASQUE (TCP/443)",
                        subtitle = "Cloudflare WARP через TCP 443, когда UDP 2408/443 заблокированы (usque)",
                    )
                    InsetGroup {
                        RsToggleRow(
                            title = "Использовать WARP MASQUE",
                            subtitle = "Локальный SOCKS5-сайдкар usque → outbound warp-masque-out в общем автопуле",
                            checked = profile.warpMasque.enabled,
                            onCheckedChange = { vm.setWarpMasqueEnabled(it) },
                        )
                    }
                    Text(
                        when {
                            masque.running ->
                                "Сайдкар запущен на 127.0.0.1:${masque.port} (HTTP/2 поверх TCP 443)."
                            masque.registered ->
                                "Ключ MASQUE зарегистрирован и хранится в Android Keystore. Запустится при подключении."
                            else ->
                                "Регистрация не выполнена: нужна сеть с доступом к api.cloudflareclient.com."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    masque.lastError?.let { error ->
                        Text(
                            error,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        RsSecondaryButton(
                            text = if (masque.registered) "Перерегистрировать" else "Зарегистрировать",
                            onClick = { vm.registerWarpMasque() },
                            enabled = !busy,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Text(
                        "usque v5.0.0 (MIT). Ключ ECDSA P-256 и токен доступа хранятся только в Keystore; открытый конфиг создаётся лишь на время работы сайдкара.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        // ===================================================================
        // 5. БЕЗОПАСНОСТЬ И БЭКАП
        // ===================================================================
        SettingsSection(title = "Безопасность и бэкап", icon = Icons.Filled.Lock) {
            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Защита доступа",
                        subtitle = "Биометрия и Android Keystore",
                    )
                    InsetGroup {
                        RsToggleRow(
                            icon = Icons.Filled.Lock,
                            title = "Защитить настройки биометрией",
                            subtitle = "Требовать биометрию или PIN устройства при открытии раздела настроек",
                            checked = lockEnabled,
                            onCheckedChange = { enabled -> vm.setBiometricLockEnabled(enabled) },
                        )
                    }
                    Text(
                        "Ключи, UUID и пароли хранятся в Android Keystore (AES-256-GCM) и не покидают устройство.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Бэкап и перенос",
                        subtitle = "Зашифрованный файл .rshield",
                    )
                    RsField(
                        value = backupPassword,
                        onValueChange = { backupPassword = it },
                        label = "Пароль бэкапа .rshield (PBKDF2 + AES-256-GCM)",
                        visualTransformation =
                            if (backupPasswordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            TextButton(
                                onClick = { backupPasswordVisible = !backupPasswordVisible },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                            ) {
                                Text(if (backupPasswordVisible) "Скрыть" else "Показать", fontSize = 11.sp)
                            }
                        },
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        RsPrimaryButton(
                            text = "Экспорт",
                            onClick = { exportLauncher.launch("roadshield-backup.rshield") },
                            modifier = Modifier.weight(1f),
                            icon = Icons.Filled.Share,
                        )
                        RsSecondaryButton(
                            text = "Импорт",
                            onClick = { importLauncher.launch(arrayOf("application/octet-stream", "*/*")) },
                            modifier = Modifier.weight(1f),
                            icon = Icons.Filled.Add,
                        )
                    }
                    Text(
                        "Пароль бэкапа не сохраняется и не восстанавливается. Минимальная длина для новых файлов — 10 символов.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        // ===================================================================
        // 6. СИНХРОНИЗАЦИЯ
        // ===================================================================
        SettingsSection(title = "Синхронизация", icon = Icons.Filled.Refresh) {
            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Синхронизация с Windows по Wi-Fi",
                        subtitle = "Локальный обмен профилями и серверами",
                        trailing = { RsBadge(text = "TLS 1.3 + TOFU", tone = RsTone.Primary) },
                    )

                    RsField(
                        value = syncPin,
                        onValueChange = { value -> syncPin = value.filter(Char::isDigit).take(6) },
                        label = "Одноразовый PIN",
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        visualTransformation =
                            if (pinVisible) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            TextButton(
                                onClick = { pinVisible = !pinVisible },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                            ) {
                                Text(if (pinVisible) "Скрыть" else "Показать", fontSize = 11.sp)
                            }
                        },
                    )
                    RsSecondaryButton(
                        text = "Сгенерировать PIN",
                        onClick = {
                            if (!vm.busy.value && pendingSync == null) {
                                syncPin = vm.generateSyncPin()
                                pinVisible = false
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !syncBusy,
                        icon = Icons.Filled.Refresh,
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        RsField(
                            value = syncHost,
                            onValueChange = { syncHost = it },
                            label = "IP / имя второго устройства",
                            modifier = Modifier.weight(1f),
                        )
                        RsField(
                            value = syncPort,
                            onValueChange = { value -> syncPort = value.filter(Char::isDigit).take(5) },
                            label = "Порт",
                            modifier = Modifier.width(108.dp),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        RsSecondaryButton(
                            text = "Найти mDNS",
                            onClick = {
                                if (!vm.busy.value && pendingSync == null) vm.discoverSyncPeers()
                            },
                            modifier = Modifier.weight(1f),
                            enabled = !syncBusy,
                        )
                        RsPrimaryButton(
                            text = "Ждать ПК",
                            onClick = {
                                if (!vm.busy.value && pendingSync == null) {
                                    val pin = syncPin
                                    if (isValidSyncPin(pin)) {
                                        pendingSync = PendingSyncAttempt(SyncAttemptKind.SERVER, pin)
                                    }
                                    vm.startSyncServer(pin)
                                }
                            },
                            modifier = Modifier.weight(1f),
                            enabled = !syncBusy,
                        )
                    }

                    RsPrimaryButton(
                        text = "Синхронизировать с ПК",
                        onClick = {
                            if (!vm.busy.value && pendingSync == null) {
                                val port = syncPort.toIntOrNull() ?: 45873
                                val pin = syncPin
                                val host = syncHost
                                if (isValidSyncPin(pin) && host.trim().isNotEmpty() && port in 1..65535) {
                                    pendingSync = PendingSyncAttempt(SyncAttemptKind.CLIENT, pin)
                                }
                                vm.syncWithPeer(host, port, pin)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !syncBusy,
                    )

                    if (isValidSyncPin(syncPin)) {
                        RsSecondaryButton(
                            text = if (showSyncQr) "Скрыть QR сопряжения" else "Показать QR сопряжения",
                            onClick = { showSyncQr = !showSyncQr },
                            modifier = Modifier.fillMaxWidth(),
                            icon = Icons.Filled.Share,
                        )
                        if (showSyncQr) {
                            Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                                val qrUri =
                                    "roadshield-sync://pair?ip=${profile.hotspot.phoneIp}&port=45873&pin=$syncPin"
                                QrCodeCard(payload = qrUri)
                            }
                        }
                    }

                    if (syncPeers.isNotEmpty()) {
                        Text(
                            "Найденные устройства",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        syncPeers.forEach { peer ->
                            RsNavRow(
                                title = peer.name,
                                subtitle = "${peer.host}:${peer.port}",
                                onClick = {
                                    syncHost = peer.host
                                    syncPort = peer.port.toString()
                                },
                            )
                        }
                    }

                    RsGhostButton(
                        text = "Забыть доверенное устройство",
                        onClick = { showForgetDialog = true },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !syncBusy,
                        danger = true,
                        icon = Icons.Filled.Delete,
                    )

                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(RsTokens.radiusInner),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                    ) {
                        Text(
                            "PIN одноразовый и скрыт по умолчанию — нажмите «Показать», чтобы увидеть его и ввести на ПК. " +
                                "После завершения попытки (успех, ошибка или таймаут) при ожидании ПК создаётся новый PIN, " +
                                "а после синхронизации с ПК поле очищается. mDNS-анонс _roadshield-sync._tcp работает только " +
                                "во время ожидания (60 с). Канал TLS 1.3 + Ed25519, записи передаются в .rshield " +
                                "(PBKDF2 + AES-256-GCM) с merge по timestamp; после первого сопряжения сертификат и ключ " +
                                "доверенного устройства закрепляются (TOFU-пиннинг). «Забыть доверенное устройство» сбрасывает " +
                                "доверие на Android — на ПК также нужно забыть/сбросить сопряжение и подключиться заново с новым PIN.",
                            modifier = Modifier.padding(12.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        // ===================================================================
        // 7. ОБНОВЛЕНИЯ
        // ===================================================================
        SettingsSection(title = "Обновления", icon = Icons.Filled.CheckCircle) {
            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Автообновление",
                        subtitle = "Проверка зеркала и установка APK",
                        trailing = { RsBadge(text = "v${BuildConfig.VERSION_NAME}", tone = RsTone.Primary) },
                    )
                    Text(
                        "Установлен код версии: ${BuildConfig.VERSION_CODE}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    RsPrimaryButton(
                        text = "Проверить обновления",
                        onClick = {
                            installMessage = null
                            vm.checkAutoUpdate()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !updateBusy,
                        loading = updateBusy,
                        icon = Icons.Filled.Refresh,
                    )

                    val updateStatus =
                        when (val state = updateState) {
                            UpdateState.Idle -> "Нажмите «Проверить обновления» для проверки зеркала"
                            UpdateState.Checking -> "Проверка обновлений…"
                            is UpdateState.UpToDate -> "Установлена последняя версия ${state.versionName}"
                            is UpdateState.Available ->
                                "Доступно обновление ${state.versionName}" +
                                    if (state.notes.isNotBlank()) ": ${state.notes}" else ""
                            is UpdateState.Downloading -> "Загрузка ${state.versionName}: ${state.percent}%"
                            is UpdateState.Ready -> "Обновление скачано: ${state.versionName}"
                            is UpdateState.Error -> "Ошибка обновления: ${state.message}"
                        }
                    val statusTone =
                        when (updateState) {
                            is UpdateState.Error -> RsTone.Danger
                            is UpdateState.Ready, is UpdateState.UpToDate -> RsTone.Success
                            is UpdateState.Available, UpdateState.Checking, is UpdateState.Downloading -> RsTone.Primary
                            UpdateState.Idle -> RsTone.Neutral
                        }
                    InsetGroup {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            StatusDot(tone = statusTone)
                            Text(
                                updateStatus,
                                style = MaterialTheme.typography.bodySmall,
                                color =
                                    if (updateState is UpdateState.Error) {
                                        MaterialTheme.colorScheme.error
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                            )
                        }
                    }

                    if (readyUpdate != null) {
                        RsPrimaryButton(
                            text = "Установить обновление",
                            onClick = {
                                val started = UpdateInstaller.install(context, readyUpdate.filePath)
                                installMessage =
                                    if (started) {
                                        "Запущено окно установки обновления"
                                    } else {
                                        "Разрешите установку из неизвестных источников для RoadShield и нажмите ещё раз"
                                    }
                            },
                            modifier = Modifier.fillMaxWidth(),
                            icon = Icons.Filled.CheckCircle,
                        )
                    }
                    installMessage?.let { text ->
                        Text(
                            text,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        // ===================================================================
        // 8. ДИАГНОСТИКА
        // ===================================================================
        SettingsSection(title = "Диагностика", icon = Icons.Filled.Info) {
            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Логи ядра",
                        subtitle = "Маскированные, кольцевой буфер до 500 строк",
                        trailing = {
                            RsBadge(
                                text = "${logs.size}/500",
                                tone = if (logs.size >= 450) RsTone.Warning else RsTone.Neutral,
                            )
                        },
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        RsSecondaryButton(
                            text = if (showLogs) "Скрыть" else "Показать",
                            onClick = { showLogs = !showLogs },
                            modifier = Modifier.weight(1f),
                        )
                        RsSecondaryButton(
                            text = "Копировать",
                            onClick = {
                                copyPlainText(context, "RoadShield logs", logs.joinToString("\n"))
                                vm.showMessage("Маскированные логи скопированы")
                            },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    RsSecondaryButton(
                        text = "Экспорт диагностики (без секретов)",
                        onClick = {
                            val report = vm.buildDiagnosticsReport()
                            val send =
                                android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(android.content.Intent.EXTRA_SUBJECT, "RoadShield diagnostics")
                                    putExtra(android.content.Intent.EXTRA_TEXT, report)
                                }
                            runCatching {
                                context.startActivity(
                                    android.content.Intent.createChooser(send, "Экспорт диагностики RoadShield"),
                                )
                            }.onFailure { vm.showMessage("Нет приложения для отправки диагностики") }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    RsGhostButton(
                        text = "Очистить логи",
                        onClick = { vm.clearLogs() },
                        modifier = Modifier.fillMaxWidth(),
                        danger = true,
                        icon = Icons.Filled.Delete,
                    )
                    if (showLogs) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(RsTokens.radiusInner),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                        ) {
                            Text(
                                logs.takeLast(80).joinToString("\n").ifBlank { "Логов пока нет" },
                                modifier = Modifier.fillMaxWidth().padding(12.dp),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                lineHeight = 14.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }

            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingsCardHeader(
                        title = "Сеть и карантин",
                        subtitle = "Network-Aware Profiles и Smart Quarantine",
                    )

                    Text(
                        "Память сетей",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    if (networkProfiles.isEmpty()) {
                        InlineHint(
                            icon = Icons.Filled.Info,
                            text = "Профили Wi-Fi и операторов появятся после подключений",
                        )
                    } else {
                        networkProfiles.forEach { record ->
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(RsTokens.radiusInner),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                            ) {
                                Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        RsMono(
                                            text = record.key,
                                            modifier = Modifier.weight(1f),
                                            style = MaterialTheme.typography.bodyMedium,
                                        )
                                        RsBadge(text = record.bestChannel, tone = RsTone.Primary)
                                        if (record.udpBlocked) {
                                            Spacer(Modifier.width(6.dp))
                                            RsBadge(text = "UDP режется", tone = RsTone.Warning)
                                        }
                                    }
                                    record.endpoint?.takeIf { it.isNotBlank() }?.let { endpoint ->
                                        RsMono(
                                            text = endpoint,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                            }
                        }
                    }

                    RsDividerInset()

                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "Карантин IP / эндпоинтов (24 ч)",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f),
                        )
                        RsBadge(
                            text = quarantine.size.toString(),
                            tone = if (quarantine.isEmpty()) RsTone.Neutral else RsTone.Warning,
                        )
                    }
                    if (quarantine.isEmpty()) {
                        InlineHint(icon = Icons.Filled.CheckCircle, text = "Карантин пуст — все проверенные эндпоинты доступны")
                    } else {
                        quarantine.forEach { entry ->
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(RsTokens.radiusInner),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                            ) {
                                Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                    RsMono(text = entry.address, style = MaterialTheme.typography.bodyMedium)
                                    Text(
                                        "${entry.reason.code} • до ${java.util.Date(entry.expiresAtMs)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        RsSecondaryButton(
                            text = "Сбросить карантин",
                            onClick = { vm.clearQuarantine() },
                            modifier = Modifier.fillMaxWidth(),
                            icon = Icons.Filled.Refresh,
                        )
                        RsSecondaryButton(
                            text = "Очистить память сетей",
                            onClick = { vm.clearAllLocalData() },
                            modifier = Modifier.fillMaxWidth(),
                            icon = Icons.Filled.Delete,
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(4.dp))
    }

    if (showForgetDialog) {
        AlertDialog(
            onDismissRequest = { showForgetDialog = false },
            title = { Text("Забыть доверенное устройство?") },
            text = {
                Text(
                    "Доверие к ПК будет удалено, локальная идентичность синхронизации Android будет пересоздана. " +
                        "На Windows также сбросьте/забудьте сопряжение и подключите устройства заново с новым PIN.",
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showForgetDialog = false
                        syncPin = ""
                        pinVisible = false
                        vm.forgetSyncPeer()
                    },
                ) { Text("Забыть") }
            },
            dismissButton = {
                TextButton(onClick = { showForgetDialog = false }) { Text("Отмена") }
            },
        )
    }
}

// ===========================================================================
// Private building blocks (Settings screen only)
// ===========================================================================

@Composable
private fun SettingsLockGate(onRequestBiometric: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            modifier =
                Modifier
                    .size(84.dp)
                    .clip(RoundedCornerShape(26.dp))
                    .background(MaterialTheme.colorScheme.primaryContainer),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                Icons.Filled.Lock,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                modifier = Modifier.size(40.dp),
            )
        }
        Spacer(Modifier.height(22.dp))
        Text(
            "Настройки защищены",
            style = MaterialTheme.typography.headlineMedium,
            color = MaterialTheme.colorScheme.onBackground,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            "Ключи, пароли, бэкапы и параметры подключения доступны после подтверждения личности. " +
                "Используйте биометрию или PIN/пароль устройства.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(26.dp))
        RsPrimaryButton(
            text = "Разблокировать настройки",
            onClick = onRequestBiometric,
            modifier = Modifier.fillMaxWidth(),
            icon = Icons.Filled.Lock,
        )
        Spacer(Modifier.height(14.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(7.dp),
        ) {
            Icon(
                Icons.Filled.Info,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(14.dp),
            )
            Text(
                "Данные хранятся в Android Keystore и не отправляются на сервер",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun SettingsMessageBanner(
    text: String,
    onDismiss: () -> Unit,
) {
    RsCard(
        modifier = Modifier.fillMaxWidth(),
        containerColor = MaterialTheme.colorScheme.surfaceVariant,
        borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.45f),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(start = 14.dp, end = 6.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                Icons.Filled.Info,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(18.dp),
            )
            Spacer(Modifier.width(10.dp))
            Text(
                text,
                modifier = Modifier.weight(1f),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            TextButton(onClick = onDismiss) { Text("OK") }
        }
    }
}

@Composable
private fun SettingsSection(
    title: String,
    icon: ImageVector? = null,
    content: @Composable () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        RsSection(title = title, icon = icon)
        content()
    }
}

@Composable
private fun SettingsCardHeader(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    icon: ImageVector? = null,
    trailing: @Composable (() -> Unit)? = null,
) {
    Row(modifier = modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        if (icon != null) {
            Box(
                modifier =
                    Modifier
                        .size(32.dp)
                        .clip(RoundedCornerShape(9.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(17.dp),
                )
            }
            Spacer(Modifier.width(10.dp))
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            if (subtitle != null) {
                Text(
                    subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            trailing()
        }
    }
}

@Composable
private fun InsetGroup(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    Column(
        modifier =
            modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(RsTokens.radiusInner))
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
                .padding(vertical = 4.dp),
    ) {
        content()
    }
}

@Composable
private fun RsDividerInset() {
    androidx.compose.material3.HorizontalDivider(
        modifier = Modifier.padding(horizontal = 12.dp),
        color = MaterialTheme.colorScheme.outlineVariant,
        thickness = 1.dp,
    )
}

@Composable
private fun InfoRow(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    valueColor: Color = Color.Unspecified,
    copyLabel: String? = null,
    onCopy: (() -> Unit)? = null,
    trailing: @Composable (() -> Unit)? = null,
) {
    Column(
        modifier =
            modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(RsTokens.radiusInner))
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(3.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            RsMono(
                text = value,
                modifier = Modifier.weight(1f),
                color = valueColor,
            )
            if (trailing != null) trailing()
            if (copyLabel != null && onCopy != null) {
                TextButton(
                    onClick = onCopy,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                ) {
                    Text(
                        copyLabel,
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }
    }
}

@Composable
private fun InlineHint(
    icon: ImageVector,
    text: String,
) {
    Row(
        modifier =
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(RsTokens.radiusInner))
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f))
                .padding(horizontal = 12.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(
            icon,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(16.dp),
        )
        Text(
            text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun StatusDot(tone: RsTone) {
    val color =
        when (tone) {
            RsTone.Success -> MaterialTheme.colorScheme.tertiary
            RsTone.Warning ->
                if (MaterialTheme.colorScheme.background.luminance() < 0.5f) {
                    com.roadshield.app.ui.theme.RsTokens.warning
                } else {
                    com.roadshield.app.ui.theme.RsTokens.warningLight
                }
            RsTone.Danger -> MaterialTheme.colorScheme.error
            RsTone.Primary, RsTone.Info -> MaterialTheme.colorScheme.primary
            RsTone.Neutral -> MaterialTheme.colorScheme.onSurfaceVariant
        }
    Box(
        modifier =
            Modifier
                .size(9.dp)
                .clip(RoundedCornerShape(50))
                .background(color),
    )
}

private fun Color.luminance(): Float = 0.2126f * red + 0.7152f * green + 0.0722f * blue

@Composable
private fun TrafficStatsCard(
    stats: List<DailyTrafficStat>,
    onReset: () -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SettingsCardHeader(
                title = "Статистика трафика",
                subtitle = "Последние 7 дней",
                trailing = {
                    RsGhostButton(text = "Сбросить", onClick = onReset, icon = Icons.Filled.Delete)
                },
            )
            val recent = stats.takeLast(7)
            val totalUp = recent.sumOf { it.uploadBytes }
            val totalDown = recent.sumOf { it.downloadBytes }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                RsMetricTile(
                    label = "Загрузка",
                    value = formatTrafficBytes(totalDown),
                    modifier = Modifier.weight(1f),
                    tone = RsTone.Primary,
                )
                RsMetricTile(
                    label = "Отдача",
                    value = formatTrafficBytes(totalUp),
                    modifier = Modifier.weight(1f),
                    tone = RsTone.Success,
                )
            }

            val downColor = MaterialTheme.colorScheme.primary
            val upColor = MaterialTheme.colorScheme.tertiary
            val trackColor = MaterialTheme.colorScheme.surfaceVariant
            val maxVal =
                recent.maxOfOrNull { (it.uploadBytes + it.downloadBytes).coerceAtLeast(1L) } ?: 1L
            Canvas(modifier = Modifier.fillMaxWidth().height(78.dp)) {
                val slotCount = 7
                val gap = 8.dp.toPx()
                val barW = ((size.width - gap * (slotCount - 1)) / slotCount).coerceAtLeast(6f)
                val offset = (slotCount - recent.size).coerceAtLeast(0)
                for (i in 0 until slotCount) {
                    val x = i * (barW + gap)
                    drawRoundRect(
                        color = trackColor,
                        topLeft = Offset(x, 0f),
                        size = Size(barW, size.height),
                        cornerRadius = CornerRadius(6f, 6f),
                    )
                    val statIdx = i - offset
                    if (statIdx >= 0 && statIdx < recent.size) {
                        val item = recent[statIdx]
                        val total = item.uploadBytes + item.downloadBytes
                        if (total > 0L) {
                            val totalH = (total.toFloat() / maxVal.toFloat()) * size.height
                            val downH = (item.downloadBytes.toFloat() / total.toFloat()) * totalH
                            val upH = totalH - downH
                            drawRoundRect(
                                color = downColor,
                                topLeft = Offset(x, size.height - downH),
                                size = Size(barW, downH),
                                cornerRadius = CornerRadius(4f, 4f),
                            )
                            if (upH > 1f) {
                                drawRoundRect(
                                    color = upColor,
                                    topLeft = Offset(x, size.height - downH - upH),
                                    size = Size(barW, upH),
                                    cornerRadius = CornerRadius(4f, 4f),
                                )
                            }
                        }
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(0.dp)) {
                val offset = (7 - recent.size).coerceAtLeast(0)
                for (i in 0 until 7) {
                    val statIdx = i - offset
                    val label = if (statIdx >= 0 && statIdx < recent.size) recent[statIdx].date.takeLast(5) else ""
                    Text(
                        text = label,
                        modifier = Modifier.weight(1f),
                        fontSize = 9.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontFamily = FontFamily.Monospace,
                        textAlign = TextAlign.Center,
                    )
                }
            }
            if (recent.isEmpty()) {
                Text(
                    "Данные появятся после подключения",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun HotspotShareCard(
    enabled: Boolean,
    hotspot: HotspotConfig,
    passwordVisible: Boolean,
    onTogglePasswordVisible: () -> Unit,
    onToggle: (Boolean) -> Unit,
    onRefreshIp: () -> Unit,
    pacUrl: String,
    windowsCommand: String,
    onCopy: (label: String, text: String) -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            RsToggleRow(
                icon = Icons.Filled.Share,
                title = "Раздача прокси (HTTP+SOCKS) для ноутбука",
                subtitle = "Смешанный inbound с логином и паролем плюс PAC-автоконфигурация для Windows",
                checked = enabled,
                onCheckedChange = onToggle,
            )

            if (enabled) {
                val endpoint = "${hotspot.phoneIp}:${hotspot.proxyPort}"
                val pac =
                    pacUrl.ifBlank { "http://${hotspot.phoneIp}:${hotspot.pacPort}/proxy.pac" }
                val passwordDisplay =
                    when {
                        hotspot.password.isBlank() -> "не задан"
                        passwordVisible -> hotspot.password
                        else -> "•".repeat(hotspot.password.length.coerceAtLeast(8))
                    }

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    RsMetricTile(
                        label = "Прокси-порт",
                        value = hotspot.proxyPort.toString(),
                        modifier = Modifier.weight(1f),
                        tone = RsTone.Primary,
                    )
                    RsMetricTile(
                        label = "PAC-порт",
                        value = hotspot.pacPort.toString(),
                        modifier = Modifier.weight(1f),
                        tone = RsTone.Info,
                    )
                }

                InfoRow(
                    label = "Адрес прокси (HTTP и SOCKS5)",
                    value = endpoint,
                    copyLabel = "Коп.",
                    onCopy = { onCopy("Адрес прокси", endpoint) },
                )
                InfoRow(
                    label = "PAC URL",
                    value = pac,
                    copyLabel = "Коп.",
                    onCopy = { onCopy("PAC URL", pac) },
                )
                InfoRow(
                    label = "Имя пользователя",
                    value = hotspot.username.ifBlank { "rsuser" },
                    copyLabel = "Коп.",
                    onCopy = { onCopy("Имя пользователя", hotspot.username.ifBlank { "rsuser" }) },
                )
                InfoRow(
                    label = "Пароль",
                    value = passwordDisplay,
                    valueColor =
                        if (hotspot.password.isBlank()) {
                            MaterialTheme.colorScheme.error
                        } else {
                            Color.Unspecified
                        },
                    trailing = {
                        TextButton(
                            onClick = onTogglePasswordVisible,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                        ) {
                            Text(if (passwordVisible) "Скрыть" else "Показать", fontSize = 11.sp)
                        }
                    },
                    copyLabel = "Коп.",
                    onCopy = { onCopy("Пароль", hotspot.password) },
                )

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    RsSecondaryButton(
                        text = "Обновить IP",
                        onClick = onRefreshIp,
                        modifier = Modifier.weight(1f),
                    )
                    RsSecondaryButton(
                        text = "Коп. PAC",
                        onClick = { onCopy("PAC URL", pac) },
                        modifier = Modifier.weight(1f),
                    )
                }

                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "Команда для Windows (пароль скрыт на экране)",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(
                            onClick = { onCopy("Команда Windows", windowsCommand) },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                        ) {
                            Text(
                                "Коп. команду",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(RsTokens.radiusInner),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                    ) {
                        RsMono(
                            text = maskWindowsCommand(windowsCommand, hotspot.password),
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }

                Text(
                    "Подключите ноутбук к точке доступа телефона, нажмите «Обновить IP» при необходимости, " +
                        "затем запустите скопированную команду в PowerShell или укажите PAC URL в настройках " +
                        "прокси Windows. Прокси требует имя пользователя и пароль.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

// ===========================================================================
// Sync PIN policy (covered by SyncPinPolicyTest)
// ===========================================================================

internal enum class SyncAttemptKind { SERVER, CLIENT }

private data class PendingSyncAttempt(
    val kind: SyncAttemptKind,
    val usedPin: String,
)

internal fun isValidSyncPin(pin: String): Boolean = pin.length == 6 && pin.all { it in '0'..'9' }

internal fun nextSyncPinAfterAttempt(
    kind: SyncAttemptKind,
    usedPin: String,
    generatePin: () -> String,
): String =
    when (kind) {
        SyncAttemptKind.SERVER -> {
            val generated = generatePin()
            if (generated == usedPin) generatePin() else generated
        }
        SyncAttemptKind.CLIENT -> ""
    }

private fun formatTrafficBytes(bytes: Long): String =
    when {
        bytes >= 1024L * 1024L * 1024L -> "%.2f ГБ".format(bytes / (1024.0 * 1024.0 * 1024.0))
        bytes >= 1024L * 1024L -> "%.1f МБ".format(bytes / (1024.0 * 1024.0))
        bytes >= 1024L -> "${bytes / 1024L} КБ"
        else -> "$bytes Б"
    }

private fun copyPlainText(
    context: Context,
    label: String,
    text: String,
) {
    val manager = context.getSystemService(ClipboardManager::class.java)
    manager?.setPrimaryClip(ClipData.newPlainText(label, text))
}

/**
 * Masks the `-Pass '<password>'` argument in the on-screen preview only. The copied command keeps
 * the real credential so the Windows setup works; the password field has its own reveal toggle.
 */
private fun maskWindowsCommand(
    command: String,
    password: String,
): String {
    if (password.isEmpty()) return command
    val quotedPassword = "'" + password.replace("'", "''") + "'"
    return command.replace(quotedPassword, "'••••••••'")
}
