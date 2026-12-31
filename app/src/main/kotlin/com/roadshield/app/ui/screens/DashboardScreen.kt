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
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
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
    onOpenDns: () -> Unit = {},
    onOpenMesh: () -> Unit = {},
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
    val healthChecking by vm.healthChecking.collectAsState()
    val claudeSafety by vm.claudeSafety.collectAsState()
    val audit by vm.audit.collectAsState()
    val message by vm.message.collectAsState()
    val network by vm.network.collectAsState()
    val lastError by vm.lastError.collectAsState()
    val busy by vm.busy.collectAsState()
    val speedtest by vm.speedtest.collectAsState()
    val suggestWifi by vm.suggestFullTunnelWifi.collectAsState()
    val meshPlan by vm.meshPlan.collectAsState()
    val meshStatus by vm.meshStatus.collectAsState()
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

    val isDnsOnly = profile.routingMode == RoutingMode.DNS_ONLY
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

    val activeDnsHost = profile.smartDns.dohHost.ifBlank { "dns.comss.one" }
    val activeDnsTitle =
        CleanServerCatalog.CLEAN_SMART_DNS_PRESETS
            .firstOrNull { it.host.equals(activeDnsHost, true) }
            ?.title ?: activeDnsHost

    val selectedServerTitle =
        when {
            isDnsOnly -> "DNS: $activeDnsTitle"
            profile.preferredServerTag.isBlank() || profile.preferredServerTag == "auto" ->
                "Авто (${profile.customServers.count { it.enabled }} узлов)"
            profile.preferredServerTag == OutboundChannel.WARP.outboundTag -> "WARP + AmneziaWG"
            profile.preferredServerTag == OutboundChannel.WORKER.outboundTag -> "Cloudflare Worker"
            else ->
                CleanServerCatalog.WORKER_RELAYS.firstOrNull { it.outboundTag == profile.preferredServerTag }?.let {
                    "Worker • ${it.name}"
                }
                    ?: profile.customServers.firstOrNull { it.outboundTag == profile.preferredServerTag }?.name
                    ?: profile.preferredServerTag
        }

    val statusText =
        when (state) {
            ConnectionState.DISCONNECTED -> "Отключено"
            ConnectionState.CONNECTING -> "Подключение…"
            ConnectionState.SEARCHING -> "Поиск маршрута…"
            ConnectionState.CONNECTED ->
                when (tunnelVerified) {
                    true -> if (isDnsOnly) "Только DNS активен" else "VPN работает"
                    false -> if (isDnsOnly) "DNS не отвечает" else "Нет выхода через туннель"
                    null -> "Проверка связи…"
                }
        }

    val meshActive =
        state == ConnectionState.CONNECTED &&
            !isDnsOnly &&
            profile.mesh.enabled &&
            meshStatus.exitName.isNotBlank()
    val modeSummary =
        when {
            state != ConnectionState.CONNECTED -> "Туннель не запущен · нажмите СТАРТ"
            isDnsOnly -> "Только DNS (VPN-туннель выключен)"
            meshActive ->
                "MeshVPN активен · ${meshStatus.entryName.ifBlank { "—" }} → ${meshStatus.exitName}" +
                    (if (meshStatus.activeCountryName.isNotBlank()) " (${meshStatus.activeCountryName})" else "")
            profile.mesh.enabled -> "Mesh включён, но туннель запущен без mesh-маршрута — переподключите"
            else -> "VPN (обычный режим) · ${channel.ifBlank { selectedServerTitle }}"
        }
    val modeColor =
        when {
            state != ConnectionState.CONNECTED -> RoadShieldMuted
            meshActive -> RoadShieldGreen
            profile.mesh.enabled && !isDnsOnly -> RoadShieldYellow
            else -> MaterialTheme.colorScheme.primary
        }
    val healthOkCount = health.count { it.status == HealthStatus.GREEN }

    val modeHint =
        when (profile.routingMode) {
            RoutingMode.DNS_ONLY -> "Без VPN-туннеля: шифруется только DNS напрямую ($activeDnsTitle)."
            RoutingMode.SMART -> "Умный VPN: AI, Telegram, Dev и YouTube через VPN; .ru и банки напрямую."
            RoutingMode.FULL_TUNNEL -> "Полный VPN: весь трафик через туннель (отели, кафе, публичный Wi-Fi)."
        }

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        message?.let { text ->
            RsCard(
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.45f),
            ) {
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(text, modifier = Modifier.weight(1f), fontSize = 12.sp)
                    TextButton(onClick = { vm.clearMessage() }) { Text("OK", fontSize = 12.sp) }
                }
            }
        }

        if (network.captivePortal) {
            RsCard(containerColor = Color(0xFF431407), borderColor = RoadShieldYellow) {
                Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Warning, contentDescription = null, tint = RoadShieldYellow, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Нужен вход в Wi-Fi", fontWeight = FontWeight.Bold, color = Color.White, fontSize = 13.sp)
                    }
                    Button(onClick = onOpenWifi) { Text("Войти в Wi-Fi") }
                }
            }
        }

        suggestWifi?.let { wifiName ->
            RsCard(
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.55f),
            ) {
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Новый Wi-Fi: $wifiName", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        Text("Рекомендуем «Весь трафик»", fontSize = 11.sp, color = RoadShieldMuted)
                    }
                    Button(onClick = { vm.acceptWifiFullTunnel() }) { Text("Вкл.", fontSize = 11.sp) }
                    TextButton(onClick = { vm.dismissWifiSuggestion() }) { Text("×", fontSize = 14.sp) }
                }
            }
        }

        // Clear 3-mode segmented switcher right at the top!
        Surface(
            color = MaterialTheme.colorScheme.surface,
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.7f)),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf(
                        RoutingMode.DNS_ONLY to "Только DNS",
                        RoutingMode.SMART to "Умный VPN",
                        RoutingMode.FULL_TUNNEL to "Весь трафик",
                    ).forEach { (mode, title) ->
                        val active = profile.routingMode == mode
                        Surface(
                            modifier =
                                Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { vm.setRoutingMode(mode) },
                            color =
                                if (active) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
                                },
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Box(
                                contentAlignment = Alignment.Center,
                                modifier = Modifier.padding(vertical = 10.dp, horizontal = 4.dp),
                            ) {
                                Text(
                                    title,
                                    fontSize = 11.sp,
                                    fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                    color = if (active) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1,
                                )
                            }
                        }
                    }
                }
                Text(
                    modeHint,
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                )
            }
        }

        // Hero Power Card
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(vertical = 22.dp, horizontal = 16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Box(
                        modifier =
                            Modifier
                                .size(152.dp)
                                .scale(if (state == ConnectionState.CONNECTING || state == ConnectionState.SEARCHING) pulseScale else 1f)
                                .clip(CircleShape)
                                .background(ringColor.copy(alpha = if (state == ConnectionState.CONNECTED) 0.16f else 0.10f)),
                    )
                    Surface(
                        modifier =
                            Modifier
                                .size(120.dp)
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
                                modifier = Modifier.size(38.dp),
                            )
                            Text(
                                text = if (state == ConnectionState.CONNECTED) "СТОП" else "СТАРТ",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                color = ringColor,
                            )
                        }
                    }
                }
                Text(statusText, fontSize = 18.sp, fontWeight = FontWeight.Bold, color = ringColor)

                // Active endpoint/DNS pill
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    shape = RoundedCornerShape(999.dp),
                    modifier =
                        Modifier.clickable {
                            if (isDnsOnly) onOpenDns() else onOpenServers()
                        },
                ) {
                    Text(
                        text =
                            if (state == ConnectionState.CONNECTED) {
                                channel.ifBlank { selectedServerTitle } + (activeLatency?.let { " • $it мс" } ?: "")
                            } else {
                                selectedServerTitle
                            },
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                Surface(
                    color = modeColor.copy(alpha = 0.12f),
                    shape = RoundedCornerShape(999.dp),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Box(Modifier.size(7.dp).clip(CircleShape).background(modeColor))
                        Text(
                            text = modeSummary,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = modeColor,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                    shape = RoundedCornerShape(999.dp),
                    modifier = Modifier.clickable { vm.refreshHealth() },
                ) {
                    Text(
                        text =
                            when {
                                healthChecking -> "Светофор: проверка…"
                                health.isNotEmpty() -> "Светофор: $healthOkCount/${health.size} сервисов · обновить"
                                else -> "Светофор: нажмите, чтобы проверить сервисы"
                            },
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium,
                        color =
                            when {
                                health.isEmpty() || healthChecking -> RoadShieldMuted
                                healthOkCount >= 5 -> RoadShieldGreen
                                healthOkCount > 0 -> RoadShieldYellow
                                else -> RoadShieldRed
                            },
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                    )
                }

                if (state == ConnectionState.CONNECTED && !tunnelExitIp.isNullOrBlank()) {
                    Text(
                        tunnelExitIp!!,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = if (tunnelVerified == true) RoadShieldGreen else RoadShieldYellow,
                    )
                }

                if (state == ConnectionState.CONNECTED && !isDnsOnly) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                        horizontalArrangement = Arrangement.SpaceEvenly,
                    ) {
                        TelemetryCell("Время", "%02d:%02d".format(elapsedSeconds / 60, elapsedSeconds % 60))
                        TelemetryCell("Отдача ↑", formatSpeed(uploadSpeed))
                        TelemetryCell("Приём ↓", formatSpeed(downloadSpeed))
                    }
                    if (speedHistory.size >= 2) {
                        val accentColor = MaterialTheme.colorScheme.primary
                        Canvas(
                            modifier =
                                Modifier
                                    .fillMaxWidth()
                                    .height(30.dp)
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
                }

                lastError?.let { error ->
                    Surface(
                        color = RoadShieldRed.copy(alpha = 0.12f),
                        shape = RoundedCornerShape(10.dp),
                        modifier =
                            Modifier.fillMaxWidth().clickable {
                                copyToClipboard(error)
                                vm.showMessage("Ошибка скопирована")
                            },
                    ) {
                        Text(
                            error,
                            color = RoadShieldRed,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { vm.fixConnection() },
                        enabled = !busy,
                        modifier = Modifier.weight(1f).height(42.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.Default.Build, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Починить", fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = {
                            if (isDnsOnly) {
                                vm.probeAllSmartDns()
                                vm.refreshHealth()
                            } else {
                                vm.refreshHealth()
                                vm.runAudit()
                            }
                        },
                        enabled = !busy && !healthChecking,
                        modifier = Modifier.weight(1f).height(42.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(
                            when {
                                healthChecking -> "Проверка…"
                                isDnsOnly -> "Проверить DNS"
                                else -> "Проверить"
                            },
                            fontSize = 12.sp,
                        )
                    }
                }

                if (state == ConnectionState.CONNECTED && !isDnsOnly) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceEvenly,
                    ) {
                        TextButton(onClick = { vm.autoPickFastestServer() }, enabled = !busy) {
                            Text("Быстрый узел", fontSize = 11.sp)
                        }
                        TextButton(onClick = { vm.runSpeedtest() }, enabled = !busy) {
                            Text("Скорость", fontSize = 11.sp)
                        }
                        TextButton(onClick = onOpenDns) {
                            Text("DNS", fontSize = 11.sp)
                        }
                    }
                }

                speedtest?.let { st ->
                    Text(
                        text =
                            if (st.ok) {
                                "↓ %.1f Мбит/с • TTFB %d мс".format(st.downloadMbps, st.ttfbMs)
                            } else {
                                "Speedtest: ${st.error ?: "ошибка"}"
                            },
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = if (st.ok) RoadShieldGreen else RoadShieldYellow,
                    )
                }
            }
        }

        // MeshVPN SmartRoute hero entry
        RsCard(
            modifier =
                Modifier
                    .fillMaxWidth()
                    .clickable { onOpenMesh() },
        ) {
            Row(
                Modifier.padding(14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                MeshGlyph(modifier = Modifier.size(38.dp), tint = MaterialTheme.colorScheme.primary)
                Column(Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("MeshVPN", fontSize = 15.sp, fontWeight = FontWeight.ExtraBold)
                        if (profile.mesh.enabled) {
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = RoadShieldGreen.copy(alpha = 0.16f),
                            ) {
                                Text(
                                    "ВКЛ",
                                    fontSize = 9.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = RoadShieldGreen,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                )
                            }
                        }
                    }
                    val meshSubtitle =
                        when {
                            profile.mesh.enabled && meshPlan.countryGroups.isNotEmpty() ->
                                "${meshPlan.countryGroups.size} стран · " +
                                    "${meshPlan.paths.count { it.isChain }} цепочек · " +
                                    "${meshPlan.usableNodes} туннелей"
                            profile.mesh.enabled -> "Построение mesh-маршрутов…"
                            else -> "Тысячи туннелей в одной кнопке: вход рядом, выход рядом с сайтом"
                        }
                    Text(
                        meshSubtitle,
                        fontSize = 11.sp,
                        color = RoadShieldMuted,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                androidx.compose.material3.Switch(
                    checked = profile.mesh.enabled,
                    onCheckedChange = { vm.setMeshEnabled(it) },
                )
            }
        }

        // Quick shortcuts: DNS presets or scenarios
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Сценарии в 1 тап", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    Text("Автонастройка", fontSize = 10.sp, color = RoadShieldMuted)
                }
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    listOf(
                        "train" to "🚆 Поезд",
                        "ai_pro" to "🤖 AI Pro",
                        "hotel" to "🏨 Отель",
                        "home" to "🏠 Дом",
                    ).forEach { (id, label) ->
                        val active = profile.activeScenario == id
                        Surface(
                            modifier =
                                Modifier
                                    .clip(RoundedCornerShape(10.dp))
                                    .clickable { vm.applyScenario(id) },
                            color =
                                if (active) {
                                    MaterialTheme.colorScheme.primary.copy(alpha = 0.22f)
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant
                                },
                            border =
                                BorderStroke(
                                    1.dp,
                                    if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline.copy(alpha = 0.4f),
                                ),
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Text(
                                label,
                                fontSize = 12.sp,
                                fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            )
                        }
                    }
                }
            }
        }

        // Compact 2x3 Service Health Grid (always visible; updates progressively)
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        if (healthChecking) "Доступность сервисов • проверка…" else "Доступность сервисов",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (health.isNotEmpty()) {
                            val ok = health.count { it.status == HealthStatus.GREEN }
                            Text(
                                "$ok/${health.size}",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                color =
                                    if (ok >= 5) {
                                        RoadShieldGreen
                                    } else if (ok > 0) {
                                        RoadShieldYellow
                                    } else {
                                        RoadShieldRed
                                    },
                            )
                        }
                        TextButton(
                            onClick = { vm.refreshHealth() },
                            enabled = !busy && !healthChecking,
                        ) {
                            Text(if (healthChecking) "…" else "Обновить", fontSize = 11.sp)
                        }
                    }
                }
                if (health.isEmpty()) {
                    Text(
                        if (healthChecking) {
                            "Проверяем Telegram, Claude, ChatGPT, Gemini, HF и YouTube…"
                        } else {
                            "Нажмите «Обновить» или «Проверить», чтобы увидеть реальную задержку сервисов."
                        },
                        fontSize = 11.sp,
                        color = RoadShieldMuted,
                    )
                } else {
                    health.chunked(2).forEach { pair ->
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            pair.forEach { item ->
                                val dot =
                                    when (item.status) {
                                        HealthStatus.GREEN -> RoadShieldGreen
                                        HealthStatus.YELLOW -> RoadShieldYellow
                                        HealthStatus.RED -> RoadShieldRed
                                    }
                                Surface(
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                                    shape = RoundedCornerShape(10.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Box(Modifier.size(8.dp).clip(CircleShape).background(dot))
                                        Column(Modifier.weight(1f)) {
                                            Text(
                                                item.service.title,
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Text(
                                                if (item.latencyMs >= 0) "${item.latencyMs} мс" else "недост.",
                                                fontSize = 10.sp,
                                                fontFamily = FontFamily.Monospace,
                                                color = RoadShieldMuted,
                                            )
                                        }
                                    }
                                }
                            }
                            if (pair.size == 1) Spacer(Modifier.weight(1f))
                        }
                    }
                }
                claudeSafety?.let { safety ->
                    if (!safety.safe) {
                        Surface(
                            color = RoadShieldRed.copy(alpha = 0.14f),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    safety.warning ?: "Риск IP для Claude",
                                    color = RoadShieldRed,
                                    fontSize = 11.sp,
                                    modifier = Modifier.weight(1f),
                                )
                                Button(onClick = { vm.switchClaudeRoute() }) {
                                    Text("Сменить", fontSize = 10.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Audit card when available
        audit?.let { res ->
            RsCard(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("IP и DNS аудит", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text(
                            res.leakStatus,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color =
                                when (res.leakStatus) {
                                    "PROTECTED" -> RoadShieldGreen
                                    "LEAK" -> RoadShieldRed
                                    else -> RoadShieldYellow
                                },
                        )
                    }
                    if (res.leakSummary.isNotBlank()) {
                        Text(res.leakSummary, fontSize = 11.sp, color = RoadShieldMuted)
                    }
                    Text("Прямой IP: ${res.directIp ?: "—"}", fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    Text(
                        "Выход: ${res.exitIp?.let { "${it.ip} (${it.country ?: "?"})" } ?: "—"}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                    Text("DNS: ${res.dnsResolver ?: "—"}", fontSize = 11.sp, fontFamily = FontFamily.Monospace)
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
        Text(value, fontSize = 13.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
        Text(label, fontSize = 10.sp, color = RoadShieldMuted)
    }
}

private fun formatSpeed(bytesPerSec: Long): String =
    when {
        bytesPerSec >= 1024L * 1024L -> "%.1f МБ/с".format(bytesPerSec / (1024.0 * 1024.0))
        bytesPerSec >= 1024L -> "${bytesPerSec / 1024L} КБ/с"
        else -> "$bytesPerSec Б/с"
    }
