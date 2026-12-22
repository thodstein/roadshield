package com.roadshield.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldGreen
import com.roadshield.app.ui.theme.RoadShieldMuted
import com.roadshield.app.ui.theme.RoadShieldRed
import com.roadshield.app.ui.theme.RoadShieldYellow
import com.roadshield.core.health.HealthStatus
import com.roadshield.core.network.model.RoutingMode
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    vm: RoadShieldViewModel,
    onConnectRequested: () -> Unit,
    onOpenWifi: () -> Unit,
) {
    val profile by vm.profile.collectAsState()
    val state by vm.connectionState.collectAsState()
    val channel by vm.activeChannel.collectAsState()
    val health by vm.health.collectAsState()
    val claudeSafety by vm.claudeSafety.collectAsState()
    val audit by vm.audit.collectAsState()
    val message by vm.message.collectAsState()
    val network by vm.network.collectAsState()
    val lastError by vm.lastError.collectAsState()
    val busy by vm.busy.collectAsState()
    val lastHeal by vm.lastHealResult.collectAsState()
    val context = LocalContext.current
    val copyToClipboard: (String) -> Unit = { text ->
        val manager = context.getSystemService(android.content.ClipboardManager::class.java)
        manager?.setPrimaryClip(android.content.ClipData.newPlainText("RoadShield", text))
    }

    var elapsedSeconds by remember { mutableLongStateOf(0L) }
    LaunchedEffect(state) {
        if (state == ConnectionState.CONNECTED) {
            val started = System.currentTimeMillis()
            while (true) {
                elapsedSeconds = (System.currentTimeMillis() - started) / 1000
                delay(1000)
            }
        } else {
            elapsedSeconds = 0L
        }
    }

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        message?.let { text ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(text, modifier = Modifier.weight(1f), fontSize = 13.sp)
                    TextButton(onClick = { vm.clearMessage() }) { Text("OK") }
                }
            }
        }

        if (network.captivePortal) {
            Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF7C2D12))) {
                Column(Modifier.fillMaxWidth().padding(12.dp)) {
                    Text("Обнаружен Captive Portal (вход в Wi-Fi)", fontWeight = FontWeight.Bold)
                    Text("Туннель приостановлен. Войдите в сеть, затем включите режим «Весь трафик».", fontSize = 13.sp)
                    Spacer(Modifier.height(8.dp))
                    Button(onClick = onOpenWifi) { Text("Войти в Wi-Fi") }
                }
            }
        }

        Card {
            Column(
                modifier = Modifier.fillMaxWidth().padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val label =
                    when (state) {
                        ConnectionState.DISCONNECTED -> "Отключено"
                        ConnectionState.CONNECTING -> "Подключение…"
                        ConnectionState.CONNECTED -> "Подключено"
                        ConnectionState.SEARCHING -> "Поиск маршрута…"
                    }
                Button(
                    onClick = {
                        when (state) {
                            ConnectionState.CONNECTED, ConnectionState.CONNECTING -> vm.disconnect()
                            else -> onConnectRequested()
                        }
                    },
                    modifier = Modifier.fillMaxWidth().height(64.dp),
                ) {
                    Text(
                        if (state == ConnectionState.DISCONNECTED) "Подключить" else label,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
                if (state == ConnectionState.CONNECTING || busy) {
                    CircularProgressIndicator(modifier = Modifier.size(22.dp))
                }
                if (state == ConnectionState.CONNECTED) {
                    Text(channel.ifBlank { "Активный канал" }, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Сессия: %02d:%02d".format(elapsedSeconds / 60, elapsedSeconds % 60),
                        color = RoadShieldMuted,
                        fontSize = 13.sp,
                    )
                } else {
                    Text(label, color = RoadShieldMuted)
                }
                lastError?.let { error ->
                    Text(error, color = RoadShieldRed, fontSize = 12.sp)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.fixConnection() }, enabled = !busy) { Text("Починить связь") }
                    OutlinedButton(onClick = { vm.refreshHealth() }, enabled = !busy) { Text("Обновить") }
                }
                lastHeal?.let { heal ->
                    Text(heal.message, fontSize = 12.sp, color = if (heal.success) RoadShieldGreen else RoadShieldRed)
                }
            }
        }

        Card {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Светофор сервисов", fontWeight = FontWeight.Bold)
                if (health.isEmpty()) {
                    Text("Проверки ещё не выполнялись", color = RoadShieldMuted, fontSize = 13.sp)
                }
                health.forEach { result ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            Modifier
                                .size(12.dp)
                                .clip(CircleShape)
                                .background(
                                    when (result.status) {
                                        HealthStatus.GREEN -> RoadShieldGreen
                                        HealthStatus.YELLOW -> RoadShieldYellow
                                        HealthStatus.RED -> RoadShieldRed
                                    },
                                ),
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(result.service.title, fontWeight = FontWeight.Medium)
                            Text(result.detail, fontSize = 11.sp, color = RoadShieldMuted)
                        }
                        Text(
                            if (result.latencyMs >= 0) "${result.latencyMs} мс" else "—",
                            fontSize = 12.sp,
                        )
                    }
                }
                claudeSafety?.let { safety ->
                    val text =
                        if (safety.safe) {
                            "Claude Safety: риск не обнаружен"
                        } else {
                            safety.warning ?: "Высокий риск для аккаунта Claude"
                        }
                    Text(
                        text,
                        color = if (safety.safe) RoadShieldGreen else RoadShieldRed,
                        fontSize = 12.sp,
                        fontWeight = if (safety.safe) FontWeight.Normal else FontWeight.Bold,
                    )
                    if (!safety.safe) {
                        OutlinedButton(onClick = { vm.switchClaudeRoute() }) { Text("Сменить маршрут для Claude") }
                    }
                }
            }
        }

        Card {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Режим и раздача", fontWeight = FontWeight.Bold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = profile.routingMode == RoutingMode.SMART,
                        onClick = { vm.setRoutingMode(RoutingMode.SMART) },
                        label = { Text("Умный (Поездка)") },
                    )
                    FilterChip(
                        selected = profile.routingMode == RoutingMode.FULL_TUNNEL,
                        onClick = { vm.setRoutingMode(RoutingMode.FULL_TUNNEL) },
                        label = { Text("Весь трафик") },
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Роуминг / Экономия (Data Saver)", modifier = Modifier.weight(1f))
                    Switch(
                        checked = profile.dataSaverEnabled,
                        onCheckedChange = { vm.setDataSaver(it) },
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Прокси для ноутбука (Hotspot Share)", modifier = Modifier.weight(1f))
                    Switch(
                        checked = profile.hotspotEnabled,
                        onCheckedChange = { vm.setHotspotEnabled(it) },
                    )
                }
                if (profile.hotspotEnabled) {
                    val hotspot = profile.hotspot
                    val pacUrl = vm.pacUrl()
                    Text(
                        "IP:Port: ${hotspot.phoneIp}:${hotspot.proxyPort}",
                        fontSize = 13.sp,
                    )
                    Text(
                        "Логин: ${hotspot.username}  •  Пароль: ${hotspot.password}",
                        fontSize = 13.sp,
                    )
                    Text("PAC: $pacUrl", fontSize = 12.sp, color = RoadShieldMuted)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        AssistChip(
                            onClick = {
                                copyToClipboard(pacUrl)
                                vm.showMessage("PAC URL скопирован")
                            },
                            label = { Text("Копировать PAC URL") },
                        )
                        AssistChip(
                            onClick = {
                                copyToClipboard(vm.windowsProxyCommand())
                                vm.showMessage("Команда для Windows скопирована")
                            },
                            label = { Text("Команда для Windows") },
                        )
                    }
                    Text(
                        "В Windows: Параметры → Сеть → Прокси → Сценарий настройки прокси → $pacUrl",
                        fontSize = 11.sp,
                        color = RoadShieldMuted,
                    )
                }
            }
        }

        Card {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("IP & DNS Audit", fontWeight = FontWeight.Bold)
                OutlinedButton(onClick = { vm.runAudit() }, enabled = !busy) { Text("Проверить IP и DNS") }
                audit?.let { result ->
                    Text("Реальный IP: ${result.directIp ?: "—"}", fontSize = 13.sp)
                    Text(
                        "Выход туннеля: ${result.exitIp?.let { "${it.ip} (${it.country ?: "?"}, ${it.org ?: "?"})" } ?: "—"}",
                        fontSize = 13.sp,
                    )
                    Text("DNS-резолвер: ${result.dnsResolver ?: "—"}", fontSize = 13.sp)
                    result.error?.let { Text(it, color = RoadShieldYellow, fontSize = 12.sp) }
                }
            }
        }
    }
}
