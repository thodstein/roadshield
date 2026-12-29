package com.roadshield.app.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldGreen
import com.roadshield.app.ui.theme.RoadShieldMuted
import com.roadshield.app.ui.theme.RoadShieldRed
import com.roadshield.app.ui.theme.RoadShieldYellow
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.core.health.HealthStatus
import com.roadshield.core.network.model.CleanServerCatalog
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.RoutingMode
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    vm: RoadShieldViewModel,
    onConnectRequested: () -> Unit,
    onOpenWifi: () -> Unit,
    onOpenServers: () -> Unit = {},
) {
    val profile by vm.profile.collectAsState()
    val state by vm.connectionState.collectAsState()
    val channel by vm.activeChannel.collectAsState()
    val activeLatency by vm.activeLatencyMs.collectAsState()
    val tunnelVerified by vm.tunnelVerified.collectAsState()
    val tunnelExitIp by vm.tunnelExitIp.collectAsState()
    val uploadSpeed by vm.uploadSpeedBps.collectAsState()
    val downloadSpeed by vm.downloadSpeedBps.collectAsState()
    val health by vm.health.collectAsState()
    val claudeSafety by vm.claudeSafety.collectAsState()
    val audit by vm.audit.collectAsState()
    val message by vm.message.collectAsState()
    val network by vm.network.collectAsState()
    val lastError by vm.lastError.collectAsState()
    val busy by vm.busy.collectAsState()
    val lastHeal by vm.lastHealResult.collectAsState()
    val speedtest by vm.speedtest.collectAsState()
    val suggestWifi by vm.suggestFullTunnelWifi.collectAsState()
    var showHotspotPassword by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val copyToClipboard: (String) -> Unit = { text ->
        val manager = context.getSystemService(android.content.ClipboardManager::class.java)
        manager?.setPrimaryClip(android.content.ClipData.newPlainText("RoadShield", text))
    }

    var elapsedSeconds by remember { mutableLongStateOf(0L) }
    var speedHistory by remember { mutableStateOf(listOf<Pair<Long, Long>>()) }
    LaunchedEffect(state) {
        if (state == ConnectionState.CONNECTED) {
            val started = System.currentTimeMillis()
            while (true) {
                elapsedSeconds = (System.currentTimeMillis() - started) / 1000
                speedHistory = (speedHistory + (uploadSpeed to downloadSpeed)).takeLast(24)
                delay(1000)
            }
        } else {
            elapsedSeconds = 0L
            speedHistory = emptyList()
        }
    }

    val ringColor by animateColorAsState(
        targetValue =
            when (state) {
                ConnectionState.CONNECTED ->
                    when (tunnelVerified) {
                        true -> RoadShieldGreen
                        false -> RoadShieldRed
                        null -> RoadShieldYellow
                    }
                ConnectionState.CONNECTING, ConnectionState.SEARCHING -> RoadShieldYellow
                ConnectionState.DISCONNECTED -> MaterialTheme.colorScheme.primary
            },
        label = "ringColor",
    )
    val pulseTransition = rememberInfiniteTransition(label = "pulse")
    val pulseScale by pulseTransition.animateFloat(
        initialValue = 1f,
        targetValue = 1.07f,
        animationSpec = infiniteRepeatable(animation = tween(900), repeatMode = RepeatMode.Reverse),
        label = "pulseScale",
    )

    val selectedServerTitle =
        when {
            profile.preferredServerTag.isBlank() -> "Авто (лучший маршрут)"
            profile.preferredServerTag == OutboundChannel.WARP.outboundTag -> "WARP + AmneziaWG"
            profile.preferredServerTag == OutboundChannel.WORKER.outboundTag -> "Cloudflare Worker"
            else ->
                CleanServerCatalog.WORKER_RELAYS.firstOrNull { it.outboundTag == profile.preferredServerTag }?.let {
                    "Worker • ${it.name}"
                }
                    ?: profile.customServers.firstOrNull { it.outboundTag == profile.preferredServerTag }?.name
                    ?: profile.preferredServerTag
        }

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        message?.let { text ->
            RsCard(
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.45f),
            ) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(text, modifier = Modifier.weight(1f), fontSize = 12.sp)
                    TextButton(onClick = { vm.clearMessage() }) { Text("OK") }
                }
            }
        }

        if (network.captivePortal) {
            RsCard(
                containerColor = Color(0xFF431407),
                borderColor = RoadShieldYellow,
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Warning, contentDescription = null, tint = RoadShieldYellow, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Требуется вход в Wi-Fi (Captive Portal)", fontWeight = FontWeight.Bold, color = Color.White, fontSize = 13.sp)
                    }
                    Text(
                        "Туннель приостановлен. После авторизации автоматически включится режим «Весь трафик».",
                        fontSize = 12.sp,
                        color = Color(0xFFFED7AA),
                    )
                    Button(onClick = onOpenWifi) { Text("Войти в Wi-Fi") }
                }
            }
        }

        suggestWifi?.let { wifiName ->
            RsCard(
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.55f),
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Незнакомый Wi-Fi: $wifiName", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                    Text(
                        "Для защиты в публичной сети рекомендуется режим «Весь трафик».",
                        fontSize = 11.sp,
                        color = RoadShieldMuted,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { vm.acceptWifiFullTunnel() }, modifier = Modifier.weight(1f)) {
                            Text("Весь трафик", fontSize = 11.sp)
                        }
                        OutlinedButton(onClick = { vm.dismissWifiSuggestion() }) {
                            Text("Скрыть", fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        // Hero Power Card
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(vertical = 20.dp, horizontal = 16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                val statusText =
                    when (state) {
                        ConnectionState.DISCONNECTED -> "Отключено"
                        ConnectionState.CONNECTING -> "Подключение…"
                        ConnectionState.CONNECTED ->
                            when (tunnelVerified) {
                                true -> "Подключено и работает"
                                false -> "Нет выхода через туннель"
                                null -> "Проверка связи…"
                            }
                        ConnectionState.SEARCHING -> "Поиск маршрута…"
                    }
                Box(contentAlignment = Alignment.Center) {
                    Box(
                        modifier =
                            Modifier
                                .size(144.dp)
                                .scale(if (state == ConnectionState.CONNECTING || state == ConnectionState.SEARCHING) pulseScale else 1f)
                                .clip(CircleShape)
                                .background(ringColor.copy(alpha = if (state == ConnectionState.CONNECTED) 0.16f else 0.10f)),
                    )
                    Surface(
                        modifier =
                            Modifier
                                .size(116.dp)
                                .clip(CircleShape)
                                .clickable {
                                    when (state) {
                                        ConnectionState.CONNECTED, ConnectionState.CONNECTING, ConnectionState.SEARCHING -> vm.disconnect()
                                        ConnectionState.DISCONNECTED -> onConnectRequested()
                                    }
                                },
                        shape = CircleShape,
                        color = ringColor.copy(alpha = 0.22f),
                        border = BorderStroke(3.dp, ringColor),
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.Center,
                        ) {
                            Icon(
                                imageVector = if (state == ConnectionState.CONNECTED) Icons.Default.Check else Icons.Default.PlayArrow,
                                contentDescription = statusText,
                                tint = ringColor,
                                modifier = Modifier.size(34.dp),
                            )
                            Text(
                                text = if (state == ConnectionState.CONNECTED) "СТОП" else "СТАРТ",
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                color = ringColor,
                            )
                        }
                    }
                }
                Text(statusText, fontSize = 17.sp, fontWeight = FontWeight.Bold, color = ringColor)
                if (state == ConnectionState.CONNECTED && !tunnelExitIp.isNullOrBlank()) {
                    Text(
                        "Выход IP: $tunnelExitIp",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = RoadShieldGreen,
                    )
                }
                if (state == ConnectionState.CONNECTED) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(999.dp),
                    ) {
                        Text(
                            text = channel.ifBlank { selectedServerTitle } + (activeLatency?.let { " • $it мс" } ?: ""),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                        horizontalArrangement = Arrangement.SpaceEvenly,
                    ) {
                        TelemetryCell("Сессия", "%02d:%02d".format(elapsedSeconds / 60, elapsedSeconds % 60))
                        TelemetryCell("Загрузка ↑", formatSpeed(uploadSpeed))
                        TelemetryCell("Приём ↓", formatSpeed(downloadSpeed))
                    }
                    if (speedHistory.size >= 2) {
                        val accentColor = MaterialTheme.colorScheme.primary
                        Canvas(
                            modifier =
                                Modifier
                                    .fillMaxWidth()
                                    .height(34.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)),
                        ) {
                            val maxVal = speedHistory.maxOf { maxOf(it.first, it.second) }.coerceAtLeast(1024L).toFloat()
                            val stepX = size.width / (speedHistory.size - 1).coerceAtLeast(1)
                            val downPath = Path()
                            val upPath = Path()
                            speedHistory.forEachIndexed { idx, (up, down) ->
                                val x = idx * stepX
                                val dy = size.height - 4f - (down / maxVal) * (size.height - 8f)
                                val uy = size.height - 4f - (up / maxVal) * (size.height - 8f)
                                if (idx == 0) {
                                    downPath.moveTo(x, dy)
                                    upPath.moveTo(x, uy)
                                } else {
                                    downPath.lineTo(x, dy)
                                    upPath.lineTo(x, uy)
                                }
                            }
                            drawPath(downPath, color = accentColor, style = Stroke(width = 3f))
                            drawPath(upPath, color = RoadShieldGreen.copy(alpha = 0.85f), style = Stroke(width = 2f))
                            drawLine(
                                color = accentColor.copy(alpha = 0.15f),
                                start = Offset(0f, size.height - 1f),
                                end = Offset(size.width, size.height - 1f),
                                strokeWidth = 1f,
                            )
                        }
                    }
                } else {
                    Text(
                        "Узел: $selectedServerTitle",
                        color = RoadShieldMuted,
                        fontSize = 12.sp,
                    )
                }
                lastError?.let { error ->
                    Surface(
                        color = RoadShieldRed.copy(alpha = 0.12f),
                        shape = RoundedCornerShape(10.dp),
                        modifier =
                            Modifier.fillMaxWidth().clickable {
                                copyToClipboard(error)
                                vm.showMessage("Ошибка скопирована в буфер")
                            },
                    ) {
                        Column(Modifier.padding(horizontal = 10.dp, vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                error,
                                color = RoadShieldRed,
                                fontSize = 12.sp,
                            )
                            Text(
                                "Нажмите, чтобы скопировать",
                                color = RoadShieldRed.copy(alpha = 0.72f),
                                fontSize = 10.sp,
                            )
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { vm.fixConnection() },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Build, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Починить", fontSize = 11.sp)
                    }
                    OutlinedButton(
                        onClick = { vm.refreshHealth() },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Светофор", fontSize = 11.sp)
                    }
                    OutlinedButton(
                        onClick = onOpenServers,
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Серверы", fontSize = 11.sp)
                    }
                }
                if (state == ConnectionState.CONNECTED) {
                    OutlinedButton(
                        onClick = { vm.runSpeedtest() },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Замер скорости (Speedtest)", fontSize = 11.sp)
                    }
                }
                speedtest?.let { st ->
                    Surface(
                        color = (if (st.ok) RoadShieldGreen else RoadShieldYellow).copy(alpha = 0.14f),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (st.ok) {
                                "↓ ${st.downloadMbps} Мбит/с • TTFB ${st.ttfbMs} мс • ${st.endpoint}"
                            } else {
                                "Speedtest: ${st.error ?: "ошибка"}"
                            },
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            color = if (st.ok) RoadShieldGreen else RoadShieldYellow,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = profile.transitMode,
                        onClick = { vm.setTransitMode(!profile.transitMode) },
                        label = { Text("Поезд (45с)", fontSize = 11.sp) },
                        modifier = Modifier.weight(1f),
                    )
                    FilterChip(
                        selected = profile.cloudflareFreeMode,
                        onClick = { vm.setCloudflareFreeMode(!profile.cloudflareFreeMode) },
                        label = { Text("Без Cloudflare", fontSize = 11.sp) },
                        modifier = Modifier.weight(1f),
                    )
                }
                lastHeal?.let { heal ->
                    Text(
                        heal.message,
                        fontSize = 11.sp,
                        color = if (heal.success) RoadShieldGreen else RoadShieldRed,
                    )
                }
            }
        }

        // 1-Click Scenarios
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Сценарии в 1 клик", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        "train" to "🚆 Поезд",
                        "ai_pro" to "🤖 AI Pro",
                        "hotel" to "🏨 Отель",
                        "home" to "🏠 Дом",
                    ).forEach { (id, label) ->
                        FilterChip(
                            selected = profile.activeScenario == id,
                            onClick = { vm.applyScenario(id) },
                            label = { Text(label, fontSize = 11.sp) },
                        )
                    }
                }
            }
        }

        // Quick server & non-Cloudflare DNS selector cards
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(
                Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    Modifier.fillMaxWidth().clickable { onOpenServers() },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Выбор сервера", fontSize = 11.sp, color = RoadShieldMuted)
                        Text(selectedServerTitle, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            "Чистых релеев: ${profile.extraWorkerRelays.size} • Узлов: ${profile.customServers.count { it.enabled }}/${profile.customServers.size}",
                            fontSize = 11.sp,
                            color = RoadShieldMuted,
                        )
                    }
                    Text("Все →", fontSize = 12.sp, color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold)
                }
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    FilterChip(
                        selected = profile.preferredServerTag.isBlank() || profile.preferredServerTag == "auto",
                        onClick = { vm.selectPreferredServer("auto") },
                        label = { Text("Авто", fontSize = 11.sp) },
                    )
                    profile.customServers
                        .filter { it.enabled }
                        .take(6)
                        .forEach { node ->
                            val label =
                                buildString {
                                    if (node.region.isNotBlank()) append("${node.region} ")
                                    append(node.name.take(14))
                                    if (node.lastLatencyMs > 0) append(" ${node.lastLatencyMs}мс")
                                }
                            FilterChip(
                                selected = profile.preferredServerTag == node.outboundTag,
                                onClick = { vm.selectPreferredServer(node.outboundTag) },
                                label = { Text(label, fontSize = 11.sp, maxLines = 1) },
                            )
                        }
                    if (profile.hasValidWarp()) {
                        FilterChip(
                            selected = profile.preferredServerTag == OutboundChannel.WARP.outboundTag,
                            onClick = { vm.selectPreferredServer(OutboundChannel.WARP.outboundTag) },
                            label = { Text("WARP", fontSize = 11.sp) },
                        )
                    }
                    if (profile.hasValidWorker()) {
                        FilterChip(
                            selected = profile.preferredServerTag == OutboundChannel.WORKER.outboundTag,
                            onClick = { vm.selectPreferredServer(OutboundChannel.WORKER.outboundTag) },
                            label = { Text("Worker", fontSize = 11.sp) },
                        )
                    }
                }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(
                Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                val activePreset =
                    CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.firstOrNull {
                        it.host.equals(profile.smartDns.dohHost, ignoreCase = true)
                    }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("DNS (без Cloudflare)", fontSize = 12.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    Text(
                        activePreset?.title ?: profile.smartDns.dohHost.ifBlank { "не задан" },
                        fontSize = 10.sp,
                        color = RoadShieldMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.forEach { preset ->
                        FilterChip(
                            selected = profile.smartDns.dohHost.equals(preset.host, ignoreCase = true),
                            onClick = { vm.updateSmartDns(preset.host) },
                            label = { Text(preset.title.substringBefore(" "), fontSize = 10.sp) },
                        )
                    }
                }
            }
        }

        // Traffic Light
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Светофор сервисов", fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    val greenCount = health.count { it.status == HealthStatus.GREEN }
                    if (health.isNotEmpty()) {
                        Surface(
                            color = (if (greenCount >= 4) RoadShieldGreen else RoadShieldYellow).copy(alpha = 0.16f),
                            shape = RoundedCornerShape(999.dp),
                        ) {
                            Text(
                                "$greenCount/${health.size}",
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                color = if (greenCount >= 4) RoadShieldGreen else RoadShieldYellow,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                    }
                }
                if (health.isEmpty()) {
                    Text("Нажмите «Светофор» для проверки Telegram, Claude, ChatGPT, Gemini, Antigravity и Hugging Face", color = RoadShieldMuted, fontSize = 12.sp)
                }
                health.chunked(2).forEach { pair ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        pair.forEach { result ->
                            val dot =
                                when (result.status) {
                                    HealthStatus.GREEN -> RoadShieldGreen
                                    HealthStatus.YELLOW -> RoadShieldYellow
                                    HealthStatus.RED -> RoadShieldRed
                                }
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, dot.copy(alpha = 0.25f)),
                                modifier = Modifier.weight(1f),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Box(Modifier.size(8.dp).clip(CircleShape).background(dot))
                                    Spacer(Modifier.width(7.dp))
                                    Column(Modifier.weight(1f)) {
                                        Text(result.service.title, fontWeight = FontWeight.SemiBold, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        Text(
                                            if (result.latencyMs >= 0) "${result.latencyMs} мс" else "недост.",
                                            fontSize = 10.sp,
                                            color = dot,
                                            fontFamily = FontFamily.Monospace,
                                        )
                                    }
                                }
                            }
                        }
                        if (pair.size == 1) Spacer(Modifier.weight(1f))
                    }
                }
                claudeSafety?.let { safety ->
                    val bg = if (safety.safe) RoadShieldGreen.copy(alpha = 0.12f) else RoadShieldRed.copy(alpha = 0.14f)
                    val fg = if (safety.safe) RoadShieldGreen else RoadShieldRed
                    Surface(color = bg, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                if (safety.safe) "Claude Safety: узел безопасен" else (safety.warning ?: "Высокий риск для аккаунта Claude"),
                                color = fg,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                            if (!safety.safe) {
                                OutlinedButton(onClick = { vm.switchClaudeRoute() }) { Text("Сменить маршрут для Claude") }
                            }
                        }
                    }
                }
            }
        }

        // Mode & Hotspot Share
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Режим и раздача", fontWeight = FontWeight.Bold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    FilterChip(
                        selected = profile.routingMode == RoutingMode.SMART,
                        onClick = { vm.setRoutingMode(RoutingMode.SMART) },
                        label = { Text("Умный (Поездка)", fontSize = 12.sp) },
                        modifier = Modifier.weight(1f),
                    )
                    FilterChip(
                        selected = profile.routingMode == RoutingMode.FULL_TUNNEL,
                        onClick = { vm.setRoutingMode(RoutingMode.FULL_TUNNEL) },
                        label = { Text("Весь трафик", fontSize = 12.sp) },
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Роуминг / Экономия (Data Saver)", fontSize = 13.sp)
                        Text("Блокировка рекламы DNS, без фоновых проверок", fontSize = 10.sp, color = RoadShieldMuted)
                    }
                    Switch(checked = profile.dataSaverEnabled, onCheckedChange = { vm.setDataSaver(it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Прокси для ноутбука (Hotspot)", fontSize = 13.sp)
                        Text("HTTP/SOCKS5 :${profile.hotspot.proxyPort} + proxy.pac", fontSize = 10.sp, color = RoadShieldMuted)
                    }
                    Switch(checked = profile.hotspotEnabled, onCheckedChange = { vm.setHotspotEnabled(it) })
                }
                if (profile.hotspotEnabled) {
                    val hotspot = profile.hotspot
                    val pacUrl = vm.pacUrl()
                    Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Адрес: ${hotspot.phoneIp}:${hotspot.proxyPort}", fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                val shownPass = if (showHotspotPassword) hotspot.password else "••••••••"
                                Text(
                                    "${hotspot.username} : $shownPass",
                                    fontSize = 12.sp,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = { showHotspotPassword = !showHotspotPassword }) {
                                    Text(if (showHotspotPassword) "Скрыть" else "Показать", fontSize = 11.sp)
                                }
                            }
                            Text("PAC: $pacUrl", fontSize = 11.sp, color = RoadShieldMuted, fontFamily = FontFamily.Monospace)
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                AssistChip(
                                    onClick = {
                                        copyToClipboard(pacUrl)
                                        vm.showMessage("PAC URL скопирован")
                                    },
                                    label = { Text("PAC URL", fontSize = 11.sp) },
                                    leadingIcon = { Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(14.dp)) },
                                )
                                AssistChip(
                                    onClick = {
                                        copyToClipboard(vm.windowsProxyCommand())
                                        vm.showMessage("Команда PowerShell скопирована")
                                    },
                                    label = { Text("Команда Windows", fontSize = 11.sp) },
                                )
                                AssistChip(
                                    onClick = { vm.refreshHotspotIp() },
                                    label = { Text("Обновить IP", fontSize = 11.sp) },
                                    leadingIcon = { Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(14.dp)) },
                                )
                            }
                        }
                    }
                }
            }
        }

        // IP & DNS Audit
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("IP & DNS Audit", fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    OutlinedButton(onClick = { vm.runAudit() }, enabled = !busy) { Text("Запустить", fontSize = 12.sp) }
                }
                audit?.let { result ->
                    val statusColor =
                        when (result.leakStatus) {
                            "PROTECTED" -> RoadShieldGreen
                            "LEAK" -> RoadShieldRed
                            else -> RoadShieldYellow
                        }
                    val statusLabel =
                        when (result.leakStatus) {
                            "PROTECTED" -> "ЗАЩИЩЕНО"
                            "LEAK" -> "УТЕЧКА"
                            else -> "ВНИМАНИЕ"
                        }
                    Surface(
                        color = statusColor.copy(alpha = 0.14f),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            "$statusLabel • ${result.leakSummary}",
                            color = statusColor,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        )
                    }
                    AuditRow("Реальный IP (Direct)", result.directIp ?: "—")
                    AuditRow(
                        "Выход туннеля",
                        result.exitIp?.let { "${it.ip} (${it.country ?: "?"}, ${it.org ?: "?"})" } ?: "—",
                    )
                    AuditRow("DNS-резолвер", result.dnsResolver ?: "—")
                    result.error?.let { Text(it, color = RoadShieldYellow, fontSize = 11.sp) }
                }
            }
        }
    }
}

@Composable
private fun TelemetryCell(
    label: String,
    value: String,
) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(label, fontSize = 10.sp, color = RoadShieldMuted)
        Text(value, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun AuditRow(
    label: String,
    value: String,
) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, fontSize = 12.sp, color = RoadShieldMuted, modifier = Modifier.width(132.dp))
        Text(value, fontSize = 12.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
    }
}

private fun formatSpeed(bytesPerSec: Long): String =
    when {
        bytesPerSec >= 1024 * 1024 -> "%.1f МБ/с".format(bytesPerSec / (1024.0 * 1024.0))
        bytesPerSec >= 1024 -> "${bytesPerSec / 1024} КБ/с"
        else -> "$bytesPerSec Б/с"
    }
