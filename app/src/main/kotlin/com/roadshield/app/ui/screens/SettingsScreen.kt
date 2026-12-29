package com.roadshield.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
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
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.BuildConfig
import com.roadshield.app.data.UpdateInstaller
import com.roadshield.app.data.UpdateState
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldGreen
import com.roadshield.app.ui.theme.RoadShieldMuted
import com.roadshield.app.ui.theme.RoadShieldRed
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.core.network.model.CleanServerCatalog
import kotlinx.coroutines.flow.first

@Composable
fun SettingsScreen(
    vm: RoadShieldViewModel,
    onRequestBiometric: () -> Unit,
) {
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
    val context = LocalContext.current

    if (lockEnabled && !unlocked) {
        Column(
            Modifier.fillMaxSize().padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("Настройки и ключи защищены", fontWeight = FontWeight.Bold, fontSize = 18.sp)
            Spacer(Modifier.height(8.dp))
            Text("Подтвердите личность биометрией или PIN устройства", color = RoadShieldMuted, fontSize = 13.sp)
            Spacer(Modifier.height(16.dp))
            Button(onClick = onRequestBiometric) { Text("Разблокировать настройки") }
        }
        return
    }

    var host by remember(profile.worker.domain) { mutableStateOf(profile.worker.domain) }
    var workerServer by remember(profile.worker.server) { mutableStateOf(profile.worker.server) }
    var uuid by remember(profile.worker.uuid) { mutableStateOf(profile.worker.uuid) }
    var proxyIp by remember(profile.worker.proxyIp) { mutableStateOf(profile.worker.proxyIp) }
    var smartDnsHost by remember(profile.smartDns.dohHost) { mutableStateOf(profile.smartDns.dohHost) }
    var backupPassword by remember { mutableStateOf("") }
    var syncPin by remember { mutableStateOf("") }
    var pinVisible by remember { mutableStateOf(false) }
    var showForgetDialog by remember { mutableStateOf(false) }
    var pendingSync by remember { mutableStateOf<PendingSyncAttempt?>(null) }
    var syncHost by remember { mutableStateOf("") }
    var syncPort by remember { mutableStateOf("45873") }
    var showLogs by remember { mutableStateOf(false) }
    var installMessage by remember { mutableStateOf<String?>(null) }

    val exportLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri != null) vm.exportBackup(uri, backupPassword)
        }
    val importLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) vm.importBackup(uri, backupPassword)
        }

    val pendingPairing by vm.pendingPairing.collectAsState()
    var showSyncQr by remember { mutableStateOf(false) }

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

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        message?.let { text ->
            RsCard(modifier = Modifier.fillMaxWidth()) {
                Row(Modifier.fillMaxWidth().padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(text, modifier = Modifier.weight(1f), fontSize = 12.sp)
                    TextButton(onClick = { vm.clearMessage() }) { Text("OK") }
                }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Оформление и система", fontWeight = FontWeight.Bold)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Тёмная тема", modifier = Modifier.weight(1f), fontSize = 13.sp)
                    Switch(checked = profile.darkTheme, onCheckedChange = { vm.setDarkTheme(it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Автоподключение при загрузке (Always-On)", fontSize = 13.sp)
                        Text("Поднимать туннель после перезагрузки, если VPN разрешён", fontSize = 10.sp, color = RoadShieldMuted)
                    }
                    Switch(checked = profile.autoConnectOnBoot, onCheckedChange = { vm.setAutoConnectOnBoot(it) })
                }
                Text("Акцентный цвет (Obsidian Telemetry 2.0)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("sky" to "Sky", "emerald" to "Emerald", "violet" to "Violet", "amber" to "Amber").forEach { (id, label) ->
                        FilterChip(
                            selected = profile.accentColor == id,
                            onClick = { vm.setAccentColor(id) },
                            label = { Text(label, fontSize = 10.sp) },
                        )
                    }
                }
                OutlinedButton(
                    onClick = {
                        val intent = android.content.Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                        runCatching { context.startActivity(intent) }
                            .onFailure { vm.showMessage("Откройте настройки батареи вручную") }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Исключение из оптимизации батареи (Doze)", fontSize = 12.sp)
                }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            val recent = trafficStats.takeLast(7)
            val totalUp = recent.sumOf { it.uploadBytes }
            val totalDown = recent.sumOf { it.downloadBytes }
            val downColor = MaterialTheme.colorScheme.primary
            val trackColor = MaterialTheme.colorScheme.surfaceVariant
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Статистика трафика (7 дней)", fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    TextButton(onClick = { vm.resetTrafficStats() }) { Text("Сбросить", fontSize = 11.sp) }
                }
                Text(
                    "Всего: ↓ ${formatTrafficBytes(totalDown)} • ↑ ${formatTrafficBytes(totalUp)}",
                    fontSize = 12.sp,
                    color = RoadShieldMuted,
                    fontFamily = FontFamily.Monospace,
                )
                val maxVal = recent.maxOfOrNull { (it.uploadBytes + it.downloadBytes).coerceAtLeast(1L) } ?: 1L
                Canvas(modifier = Modifier.fillMaxWidth().height(72.dp)) {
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
                                        color = RoadShieldGreen,
                                        topLeft = Offset(x, size.height - downH - upH),
                                        size = Size(barW, upH),
                                        cornerRadius = CornerRadius(4f, 4f),
                                    )
                                }
                            }
                        }
                    }
                }
                if (recent.isNotEmpty()) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        recent.forEach { stat ->
                            Text(
                                stat.date.takeLast(5),
                                fontSize = 9.sp,
                                color = RoadShieldMuted,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }
                } else {
                    Text("Данные появятся после подключения", fontSize = 11.sp, color = RoadShieldMuted)
                }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("WARP + AmneziaWG", fontWeight = FontWeight.Bold)
                val warp = profile.warp
                Text(
                    "Ключи: ${if (warp.privateKey.isBlank()) "не зарегистрированы" else "сохранены в Keystore"}",
                    fontSize = 13.sp,
                )
                Text("Эндпоинт: ${warp.server}:${warp.serverPort}", fontSize = 13.sp)
                Text(
                    "Пресет: jc=${warp.preset.jc}, jmin=${warp.preset.jmin}, jmax=${warp.preset.jmax}, h1..h4=${warp.preset.h1},${warp.preset.h2},${warp.preset.h3},${warp.preset.h4}",
                    fontSize = 12.sp,
                    color = RoadShieldMuted,
                )
                Text("reserved: ${warp.reserved.joinToString(",")}", fontSize = 12.sp, color = RoadShieldMuted)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.registerWarp() }, enabled = !busy) { Text("Новый аккаунт WARP") }
                    OutlinedButton(onClick = { vm.regeneratePreset() }, enabled = !busy) { Text("Пресет") }
                }
                OutlinedButton(onClick = { vm.scanEndpoints() }, enabled = !busy) { Text("Запустить сканер эндпоинтов") }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Cloudflare Worker", fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it },
                    label = { Text("Host / Domain (например roadshield-relay.workers.dev)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = workerServer,
                    onValueChange = { workerServer = it },
                    label = { Text("IP / edge сервер (необязательно, если DNS не работает)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = uuid,
                    onValueChange = { uuid = it },
                    label = { Text("UUID (хранится в Android Keystore)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = proxyIp,
                    onValueChange = { proxyIp = it },
                    label = { Text("ProxyIP (host или IP для сайтов за Cloudflare)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { vm.updateWorkerConfig(host, uuid, proxyIp, workerServer) }) { Text("Сохранить") }
                    OutlinedButton(onClick = { vm.testWorker() }, enabled = !busy) { Text("Проверить связь") }
                }
                Text(
                    "Памятка: деплой worker/ через `npx wrangler login` и `npx wrangler secret put UUID`; в приложение вводится только URL воркера и UUID (без токенов Cloudflare).",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Smart DNS (DoH)", fontWeight = FontWeight.Bold)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.forEach { preset ->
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
                CleanServerCatalog.CLEAN_SMART_DNS_PRESETS
                    .firstOrNull { it.host.equals(smartDnsHost, ignoreCase = true) }
                    ?.let { preset ->
                        Text(preset.description, fontSize = 11.sp, color = RoadShieldMuted)
                    }
                OutlinedTextField(
                    value = smartDnsHost,
                    onValueChange = { smartDnsHost = it },
                    label = { Text("DoH / DoT / DoQ (https://, tls://, quic://)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedButton(onClick = { vm.updateSmartDns(smartDnsHost) }) { Text("Сохранить Smart DNS") }
                Text("Резервный DNS (Fallback)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.take(8).forEach { preset ->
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
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Автопилот и обфускация", fontWeight = FontWeight.Bold)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Watchdog (автопереключение)", fontSize = 13.sp)
                        Text("Автоматически меняет деградировавший узел", fontSize = 10.sp, color = RoadShieldMuted)
                    }
                    Switch(checked = profile.watchdogEnabled, onCheckedChange = { vm.setWatchdogEnabled(it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("TLS Fragment (анти-ТСПУ)", fontSize = 13.sp)
                        Text("Для VLESS WS / Worker / Trojan", fontSize = 10.sp, color = RoadShieldMuted)
                    }
                    Switch(checked = profile.tlsFragmentEnabled, onCheckedChange = { vm.setTlsFragmentEnabled(it) })
                }
                Text("Автообновление подписок", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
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
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Безопасность и бэкап", fontWeight = FontWeight.Bold)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Защитить настройки биометрией", modifier = Modifier.weight(1f), fontSize = 13.sp)
                    Switch(
                        checked = lockEnabled,
                        onCheckedChange = { enabled ->
                            if (enabled) {
                                vm.setBiometricLockEnabled(true)
                            } else {
                                vm.setBiometricLockEnabled(false)
                            }
                        },
                    )
                }
                OutlinedTextField(
                    value = backupPassword,
                    onValueChange = { backupPassword = it },
                    label = { Text("Пароль бэкапа .rshield (PBKDF2 + AES-256-GCM)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { exportLauncher.launch("roadshield-backup.rshield") }) { Text("Экспорт .rshield") }
                    OutlinedButton(
                        onClick = { importLauncher.launch(arrayOf("application/octet-stream", "*/*")) },
                    ) { Text("Импорт .rshield") }
                }
            }
        }

        val updateBusy = updateState == UpdateState.Checking || updateState is UpdateState.Downloading
        val readyUpdate = updateState as? UpdateState.Ready
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Автообновление", fontWeight = FontWeight.Bold)
                Text(
                    "Текущая версия: ${BuildConfig.VERSION_NAME} (код ${BuildConfig.VERSION_CODE})",
                    fontSize = 13.sp,
                )
                Button(
                    onClick = {
                        installMessage = null
                        vm.checkAutoUpdate()
                    },
                    enabled = !updateBusy,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Автообновление") }
                Text(
                    "Проверить зеркало и скачать обновление",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
                val updateStatus =
                    when (val state = updateState) {
                        UpdateState.Idle -> "Нажмите «Автообновление» для проверки зеркала"
                        UpdateState.Checking -> "Проверка обновлений…"
                        is UpdateState.UpToDate -> "Установлена последняя версия ${state.versionName}"
                        is UpdateState.Available ->
                            "Доступно обновление ${state.versionName}" +
                                if (state.notes.isNotBlank()) ": ${state.notes}" else ""
                        is UpdateState.Downloading -> "Загрузка ${state.versionName}: ${state.percent}%"
                        is UpdateState.Ready -> "Обновление скачано: ${state.versionName}"
                        is UpdateState.Error -> "Ошибка обновления: ${state.message}"
                    }
                Text(
                    updateStatus,
                    fontSize = 12.sp,
                    color = if (updateState is UpdateState.Error) RoadShieldRed else RoadShieldMuted,
                )
                if (readyUpdate != null) {
                    Button(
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
                    ) { Text("Установить обновление") }
                }
                installMessage?.let { text ->
                    Text(text, fontSize = 11.sp, color = RoadShieldMuted)
                }
            }
        }

        val syncBusy = busy || pendingSync != null
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Синхронизация с Windows по Wi-Fi", fontWeight = FontWeight.Bold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = syncPin,
                        onValueChange = { value -> syncPin = value.filter(Char::isDigit).take(6) },
                        label = { Text("Одноразовый PIN") },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        visualTransformation =
                            if (pinVisible) {
                                VisualTransformation.None
                            } else {
                                PasswordVisualTransformation()
                            },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        trailingIcon = {
                            TextButton(onClick = { pinVisible = !pinVisible }) {
                                Text(if (pinVisible) "Скрыть" else "Показать", fontSize = 10.sp)
                            }
                        },
                    )
                    OutlinedButton(
                        onClick = {
                            if (!vm.busy.value && pendingSync == null) {
                                syncPin = vm.generateSyncPin()
                                pinVisible = false
                            }
                        },
                        enabled = !syncBusy,
                    ) { Text("PIN") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = syncHost,
                        onValueChange = { syncHost = it },
                        label = { Text("IP/имя второго устройства") },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = syncPort,
                        onValueChange = { value -> syncPort = value.filter(Char::isDigit).take(5) },
                        label = { Text("Порт") },
                        modifier = Modifier.width(90.dp),
                        singleLine = true,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            if (!vm.busy.value && pendingSync == null) vm.discoverSyncPeers()
                        },
                        enabled = !syncBusy,
                    ) { Text("Найти (mDNS)") }
                    Button(
                        onClick = {
                            if (!vm.busy.value && pendingSync == null) {
                                val pin = syncPin
                                if (isValidSyncPin(pin)) {
                                    pendingSync = PendingSyncAttempt(SyncAttemptKind.SERVER, pin)
                                }
                                vm.startSyncServer(pin)
                            }
                        },
                        enabled = !syncBusy,
                    ) { Text("Ждать Windows (60 с)") }
                }
                OutlinedButton(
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
                    enabled = !syncBusy,
                ) { Text("Синхронизировать с ПК") }
                OutlinedButton(
                    onClick = { showForgetDialog = true },
                    enabled = !syncBusy,
                ) { Text("Забыть доверенное устройство") }
                if (isValidSyncPin(syncPin)) {
                    OutlinedButton(onClick = { showSyncQr = !showSyncQr }) {
                        Text(if (showSyncQr) "Скрыть QR" else "Показать QR сопряжения")
                    }
                    if (showSyncQr) {
                        val qrUri = "roadshield-sync://pair?ip=${profile.hotspot.phoneIp}&port=45873&pin=$syncPin"
                        com.roadshield.app.ui.components.QrCodeCard(payload = qrUri)
                    }
                }
                syncPeers.forEach { peer ->
                    OutlinedButton(
                        onClick = {
                            syncHost = peer.host
                            syncPort = peer.port.toString()
                        },
                    ) {
                        Text("${peer.name} — ${peer.host}:${peer.port}", fontSize = 12.sp)
                    }
                }
                Text(
                    "PIN одноразовый и скрыт по умолчанию — нажмите «Показать», чтобы увидеть его и ввести на ПК. После завершения попытки (успех, ошибка или таймаут) при ожидании ПК создаётся новый PIN, а после синхронизации с ПК поле очищается. mDNS-анонс _roadshield-sync._tcp работает только во время ожидания (60 с). Канал TLS 1.3 + Ed25519, записи передаются в .rshield (PBKDF2 + AES-256-GCM) с merge по timestamp; после первого сопряжения сертификат и ключ доверенного устройства закрепляются (TOFU-пиннинг). «Забыть доверенное устройство» сбрасывает доверие на Android — на ПК также нужно забыть/сбросить сопряжение и подключиться заново с новым PIN.",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Логи ядра (маскированные, ${logs.size}/500)",
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f),
                        fontSize = 14.sp,
                    )
                    TextButton(onClick = { showLogs = !showLogs }) { Text(if (showLogs) "Скрыть" else "Показать") }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { vm.clearLogs() }) { Text("Очистить логи") }
                    TextButton(
                        onClick = {
                            val manager = context.getSystemService(android.content.ClipboardManager::class.java)
                            manager?.setPrimaryClip(android.content.ClipData.newPlainText("RoadShield logs", logs.joinToString("\n")))
                            vm.showMessage("Маскированные логи скопированы")
                        },
                    ) { Text("Копировать") }
                }
                if (showLogs) {
                    Text(
                        logs.takeLast(80).joinToString("\n").ifBlank { "Логов пока нет" },
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        color = RoadShieldMuted,
                    )
                }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Память сетей (Network-Aware Profiles)", fontWeight = FontWeight.Bold)
                if (networkProfiles.isEmpty()) {
                    Text("Профили появятся после подключений", fontSize = 12.sp, color = RoadShieldMuted)
                }
                networkProfiles.forEach { record ->
                    Text(
                        "${record.key} → ${record.bestChannel}${if (record.udpBlocked) " (UDP режется)" else ""} ${record.endpoint ?: ""}",
                        fontSize = 12.sp,
                    )
                }
                Text("Карантин IP / эндпоинтов (24 ч): ${quarantine.size}", fontWeight = FontWeight.Bold)
                quarantine.forEach { entry ->
                    Text(
                        "${entry.address} — ${entry.reason.code} — до ${java.util.Date(entry.expiresAtMs)}",
                        fontSize = 11.sp,
                        color = RoadShieldMuted,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.clearQuarantine() }) { Text("Сбросить карантин") }
                    OutlinedButton(onClick = { vm.clearAllLocalData() }) { Text("Очистить память сетей") }
                }
            }
        }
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
