package com.roadshield.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldMuted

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

    var host by remember(profile.worker.server) { mutableStateOf(profile.worker.server) }
    var uuid by remember(profile.worker.uuid) { mutableStateOf(profile.worker.uuid) }
    var proxyIp by remember(profile.worker.proxyIp) { mutableStateOf(profile.worker.proxyIp) }
    var smartDnsHost by remember(profile.smartDns.dohHost) { mutableStateOf(profile.smartDns.dohHost) }
    var backupPassword by remember { mutableStateOf("") }
    var syncPin by remember { mutableStateOf("") }
    var syncHost by remember { mutableStateOf("") }
    var syncPort by remember { mutableStateOf("45873") }
    var showLogs by remember { mutableStateOf(false) }

    val exportLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
            if (uri != null) vm.exportBackup(uri, backupPassword)
        }
    val importLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) vm.importBackup(uri, backupPassword)
        }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        message?.let { text ->
            Card {
                Row(Modifier.fillMaxWidth().padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(text, modifier = Modifier.weight(1f), fontSize = 12.sp)
                    TextButton(onClick = { vm.clearMessage() }) { Text("OK") }
                }
            }
        }

        Card {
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

        Card {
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
                    Button(onClick = { vm.updateWorkerConfig(host, uuid, proxyIp) }) { Text("Сохранить") }
                    OutlinedButton(onClick = { vm.testWorker() }, enabled = !busy) { Text("Проверить связь") }
                }
                Text(
                    "Памятка: деплой worker/ через `npx wrangler login` и `npx wrangler secret put UUID`; в приложение вводится только URL воркера и UUID (без токенов Cloudflare).",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
            }
        }

        Card {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Smart DNS (DoH)", fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = smartDnsHost,
                    onValueChange = { smartDnsHost = it },
                    label = { Text("DoH-хост (например dns.google)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedButton(onClick = { vm.updateSmartDns(smartDnsHost) }) { Text("Сохранить Smart DNS") }
            }
        }

        Card {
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

        Card {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Синхронизация с Windows по Wi-Fi", fontWeight = FontWeight.Bold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = syncPin,
                        onValueChange = { value -> syncPin = value.filter(Char::isDigit).take(6) },
                        label = { Text("Одноразовый PIN (6 цифр)") },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedButton(
                        onClick = { syncPin = vm.generateSyncPin() },
                        enabled = !busy,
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
                    OutlinedButton(onClick = { vm.discoverSyncPeers() }, enabled = !busy) { Text("Найти (mDNS)") }
                    Button(onClick = { vm.startSyncServer(syncPin) }, enabled = !busy) { Text("Ждать Windows (60 с)") }
                }
                OutlinedButton(
                    onClick = {
                        val port = syncPort.toIntOrNull() ?: 45873
                        val pin = syncPin
                        syncPin = ""
                        vm.syncWithPeer(syncHost, port, pin)
                    },
                    enabled = !busy,
                ) { Text("Синхронизировать с ПК") }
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
                    "Одноразовый PIN вводится на обоих устройствах; канал TLS 1.3 + Ed25519, записи передаются в .rshield (PBKDF2 + AES-256-GCM) с merge по timestamp. Поиск — mDNS _roadshield-sync._tcp.",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
            }
        }

        Card {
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

        Card {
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
}
