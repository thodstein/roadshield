package com.roadshield.app.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Place
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import com.roadshield.app.i18n.AppText as Text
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
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.components.RsBadge
import com.roadshield.app.ui.components.RsEmptyState
import com.roadshield.app.ui.components.RsScreen
import com.roadshield.app.ui.components.RsSecondaryButton
import com.roadshield.app.ui.components.RsSegmented
import com.roadshield.app.ui.components.RsStatusPill
import com.roadshield.app.ui.components.RsTone
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.app.ui.theme.RsTokens
import com.roadshield.core.health.HealthStatus
import com.roadshield.core.health.IpDnsAuditResult
import com.roadshield.core.health.ServiceCheckResult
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
    val isConnecting = state == ConnectionState.CONNECTING || state == ConnectionState.SEARCHING
    val isConnected = state == ConnectionState.CONNECTED

    val heroTone =
        when (state) {
            ConnectionState.CONNECTED ->
                when (tunnelVerified) {
                    true -> RsTone.Success
                    false -> RsTone.Danger
                    null -> RsTone.Warning
                }
            ConnectionState.CONNECTING, ConnectionState.SEARCHING -> RsTone.Warning
            ConnectionState.DISCONNECTED -> RsTone.Neutral
        }
    val heroColor = signalColor(heroTone)

    val pulseTransition = rememberInfiniteTransition(label = "hero-pulse")
    val pulseScale by pulseTransition.animateFloat(
        initialValue = 1f,
        targetValue = 1.06f,
        animationSpec = infiniteRepeatable(animation = tween(950), repeatMode = RepeatMode.Reverse),
        label = "hero-pulse-scale",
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

    val pillText =
        when (state) {
            ConnectionState.DISCONNECTED -> "Отключено"
            ConnectionState.CONNECTING -> "Подключение…"
            ConnectionState.SEARCHING -> "Поиск маршрута…"
            ConnectionState.CONNECTED ->
                when (tunnelVerified) {
                    true -> if (isDnsOnly) "DNS защищён" else "Защищено"
                    false -> "Нет выхода"
                    null -> "Проверка…"
                }
        }

    val heroHeadline =
        when (state) {
            ConnectionState.DISCONNECTED -> "Защита выключена"
            ConnectionState.CONNECTING -> "Устанавливаем соединение"
            ConnectionState.SEARCHING -> "Подбираем маршрут"
            ConnectionState.CONNECTED ->
                when (tunnelVerified) {
                    true -> if (isDnsOnly) "DNS-защита активна" else "Соединение защищено"
                    false -> "Туннель без выхода в сеть"
                    null -> "Проверяем канал…"
                }
        }

    val heroSupport =
        when (state) {
            ConnectionState.DISCONNECTED -> "Выберите режим ниже и нажмите кнопку питания"
            ConnectionState.CONNECTING -> "Обычно это занимает несколько секунд"
            ConnectionState.SEARCHING -> "Перебираем каналы и проверяем доступность"
            ConnectionState.CONNECTED ->
                when (tunnelVerified) {
                    true ->
                        if (isDnsOnly) {
                            "DNS-запросы шифруются и уходят через выбранный резолвер"
                        } else {
                            "Трафик зашифрован и проходит через выбранный канал"
                        }
                    false -> "Туннель поднят, но сайты не отвечают. Поможет «Починить связь»"
                    null -> "Подтверждаем выход в интернет через туннель"
                }
        }

    val meshActive =
        isConnected &&
            !isDnsOnly &&
            profile.mesh.enabled &&
            meshStatus.exitName.isNotBlank()
    val modeSummary =
        when {
            !isConnected -> "Туннель не запущен · нажмите кнопку питания"
            isDnsOnly -> "Только DNS: VPN-туннель выключен"
            meshActive ->
                "MeshVPN активен · ${meshStatus.entryName.ifBlank { "—" }} → ${meshStatus.exitName}" +
                    (if (meshStatus.activeCountryName.isNotBlank()) " (${meshStatus.activeCountryName})" else "")
            profile.mesh.enabled -> "Mesh включён, но туннель идёт без mesh-маршрута — переподключите"
            else -> "VPN (обычный режим) · ${channel.ifBlank { selectedServerTitle }}"
        }
    val modeColor =
        when {
            !isConnected -> signalColor(RsTone.Neutral)
            meshActive -> signalColor(RsTone.Success)
            profile.mesh.enabled && !isDnsOnly -> signalColor(RsTone.Warning)
            else -> MaterialTheme.colorScheme.primary
        }
    val healthOkCount = health.count { it.status == HealthStatus.GREEN }

    val modeHint =
        when (profile.routingMode) {
            RoutingMode.DNS_ONLY -> "Без VPN-туннеля: шифруется только DNS напрямую ($activeDnsTitle)."
            RoutingMode.SMART -> "Умный VPN: AI, Telegram, Dev и YouTube через VPN; .ru и банки напрямую."
            RoutingMode.FULL_TUNNEL -> "Полный VPN: весь трафик через туннель (отели, кафе, публичный Wi-Fi)."
        }

    val modeOptions =
        listOf(
            RoutingMode.DNS_ONLY to "Только DNS",
            RoutingMode.SMART to "Умный VPN",
            RoutingMode.FULL_TUNNEL to "Весь трафик",
        )
    val selectedModeIndex = modeOptions.indexOfFirst { it.first == profile.routingMode }.coerceAtLeast(0)

    // На системном шрифте ×1.3+ самые длинные метки сегмента могут обрезаться: для крупного
    // шрифта показываем короткие метки, а полные названия режима всегда есть в подписи ниже.
    val modeSegmentLabels =
        if (LocalDensity.current.fontScale >= 1.15f) {
            listOf("DNS", "Умный", "Весь")
        } else {
            modeOptions.map { it.second }
        }

    val runChecks: () -> Unit = {
        if (isDnsOnly) {
            vm.probeAllSmartDns()
            vm.refreshHealth()
        } else {
            vm.refreshHealth()
            vm.runAudit()
        }
    }

    val auditReport: (IpDnsAuditResult) -> String = { res ->
        buildString {
            appendLine("RoadShield — IP & DNS аудит")
            appendLine("Статус: ${res.leakStatus}")
            if (res.leakSummary.isNotBlank()) appendLine(res.leakSummary)
            appendLine("Прямой IP: ${res.directIp ?: "—"}")
            appendLine("Выход: ${res.exitIp?.let { "${it.ip} (${it.country ?: "?"})" } ?: "—"}")
            appendLine("DNS: ${res.dnsResolver ?: "—"}")
            res.error?.takeIf { it.isNotBlank() }?.let { appendLine("Ошибка: $it") }
        }
    }

    RsScreen {
        message?.let { text ->
            RsCard(
                containerColor = MaterialTheme.colorScheme.primaryContainer,
                borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.45f),
            ) {
                Row(
                    Modifier.fillMaxWidth().padding(start = 12.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        Icons.Default.Info,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(9.dp))
                    Text(
                        text,
                        modifier = Modifier.weight(1f),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                    TextButton(onClick = { vm.clearMessage() }) {
                        Text("OK", fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        if (network.captivePortal) {
            val warningColor = signalColor(RsTone.Warning)
            RsCard(
                containerColor = warningColor.copy(alpha = 0.12f),
                borderColor = warningColor.copy(alpha = 0.55f),
            ) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                        Icon(Icons.Default.Warning, contentDescription = null, tint = warningColor, modifier = Modifier.size(20.dp))
                        Text(
                            "Требуется вход в Wi-Fi",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                    Text(
                        "Сеть открыла страницу авторизации. Войдите в неё, затем вернитесь в RoadShield и нажмите «Подключить».",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    RsSecondaryButton(
                        text = "Открыть страницу входа",
                        onClick = onOpenWifi,
                        modifier = Modifier.fillMaxWidth(),
                        icon = Icons.Default.Place,
                    )
                }
            }
        }

        suggestWifi?.let { wifiName ->
            RsCard(
                containerColor = MaterialTheme.colorScheme.primaryContainer,
                borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.5f),
            ) {
                Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            Modifier
                                .size(36.dp)
                                .clip(RoundedCornerShape(11.dp))
                                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.Default.Info, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(19.dp))
                        }
                        Spacer(Modifier.width(11.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                "Новая сеть: $wifiName",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                "Незнакомая Wi-Fi-сеть — рекомендуем режим «Весь трафик».",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.85f),
                            )
                        }
                        Box(
                            Modifier
                                .size(48.dp)
                                .clip(CircleShape)
                                .clickable { vm.dismissWifiSuggestion() }
                                .semantics { contentDescription = "Скрыть предложение" },
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                    RsSecondaryButton(
                        text = "Включить «Весь трафик»",
                        onClick = { vm.acceptWifiFullTunnel() },
                        modifier = Modifier.fillMaxWidth(),
                        icon = Icons.Default.Check,
                    )
                }
            }
        }

        // Переключатель трёх режимов: максимальная ширина для подписей при крупном шрифте.
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            RsSegmented(
                labels = modeSegmentLabels,
                selectedIndex = selectedModeIndex,
                onSelect = { index -> vm.setRoutingMode(modeOptions[index].first) },
            )
            Text(
                modeHint,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
        }

        val heroBorder by animateColorAsState(
            targetValue = heroColor.copy(alpha = if (isConnected) 0.55f else 0.30f),
            label = "hero-border",
        )
        RsCard(modifier = Modifier.fillMaxWidth(), borderColor = heroBorder) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    RsStatusPill(text = pillText, tone = heroTone, pulsing = isConnecting)
                    Spacer(Modifier.weight(1f))
                    if (isConnected) {
                        val (verifyText, verifyTone) =
                            when (tunnelVerified) {
                                true -> "Проверено" to RsTone.Success
                                false -> "Нет выхода" to RsTone.Danger
                                null -> "Проверка…" to RsTone.Warning
                            }
                        RsBadge(text = verifyText, tone = verifyTone)
                    }
                }

                Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(vertical = 4.dp)) {
                    HeroRing(
                        color = heroColor,
                        active = isConnected,
                        connecting = isConnecting,
                        haloScale = pulseScale,
                    )
                    HeroPowerButton(
                        state = state,
                        color = heroColor,
                        onClick = {
                            when (state) {
                                ConnectionState.CONNECTED, ConnectionState.CONNECTING, ConnectionState.SEARCHING -> vm.disconnect()
                                ConnectionState.DISCONNECTED -> onConnectRequested()
                            }
                        },
                    )
                }

                Text(
                    heroHeadline,
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onBackground,
                    textAlign = TextAlign.Center,
                )
                Text(
                    heroSupport,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )

                // Активный канал / DNS-резолвер — переход к соответствующему табу.
                Row(
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .heightIn(min = 52.dp)
                            .clip(RoundedCornerShape(RsTokens.radiusInner))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f))
                            .clickable { if (isDnsOnly) onOpenDns() else onOpenServers() }
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        if (isDnsOnly) Icons.Default.Lock else Icons.Default.Place,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            if (isDnsOnly) "DNS-РЕЗОЛВЕР" else "АКТИВНЫЙ КАНАЛ",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            if (isConnected) channel.ifBlank { selectedServerTitle } else selectedServerTitle,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    if (activeLatency != null) {
                        Spacer(Modifier.width(8.dp))
                        RsBadge(
                            text = "$activeLatency мс",
                            tone =
                                when (tunnelVerified) {
                                    true -> RsTone.Success
                                    false -> RsTone.Danger
                                    null -> RsTone.Warning
                                },
                        )
                    }
                    Spacer(Modifier.width(4.dp))
                    Icon(
                        Icons.Default.KeyboardArrowRight,
                        contentDescription = if (isDnsOnly) "Открыть настройки DNS" else "Открыть список серверов",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp),
                    )
                }

                // Режим / mesh-сводка.
                Row(
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(RsTokens.radiusInner))
                            .background(modeColor.copy(alpha = 0.10f))
                            .padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Box(Modifier.size(8.dp).clip(CircleShape).background(modeColor))
                    Text(
                        modeSummary,
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = modeColor,
                    )
                }

                val exitIpValue = tunnelExitIp.orEmpty()
                if (isConnected && exitIpValue.isNotBlank()) {
                    val ipColor =
                        when (tunnelVerified) {
                            true -> signalColor(RsTone.Success)
                            false -> signalColor(RsTone.Danger)
                            null -> signalColor(RsTone.Warning)
                        }
                    Column(
                        modifier =
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(RsTokens.radiusInner))
                                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                                .clickable {
                                    copyToClipboard(exitIpValue)
                                    vm.showMessage("IP-адрес скопирован")
                                }.padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Place, contentDescription = null, tint = ipColor, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(
                                "ВЫХОДНОЙ IP",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.weight(1f))
                            Box(
                                Modifier
                                    .heightIn(min = 40.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable {
                                        copyToClipboard(exitIpValue)
                                        vm.showMessage("IP-адрес скопирован")
                                    }.padding(horizontal = 8.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    "Копировать",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                        }
                        RsMonoText(
                            text = exitIpValue,
                            color = ipColor,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }

                if (isConnected && !isDnsOnly) {
                    TelemetryStrip(
                        elapsedSeconds = elapsedSeconds,
                        uploadBps = uploadSpeed,
                        downloadBps = downloadSpeed,
                    )
                    if (speedHistory.size >= 2) {
                        SpeedSparkline(history = speedHistory, modifier = Modifier.fillMaxWidth())
                    }
                }

                speedtest?.let { st ->
                    val speedColor = if (st.ok) signalColor(RsTone.Success) else signalColor(RsTone.Warning)
                    Row(
                        modifier =
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(RsTokens.radiusInner))
                                .background(speedColor.copy(alpha = 0.12f))
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(9.dp),
                    ) {
                        Icon(
                            if (st.ok) Icons.Default.CheckCircle else Icons.Default.Warning,
                            contentDescription = null,
                            tint = speedColor,
                            modifier = Modifier.size(18.dp),
                        )
                        RsMonoText(
                            text =
                                if (st.ok) {
                                    "↓ %.1f Мбит/с · TTFB %d мс".format(st.downloadMbps, st.ttfbMs)
                                } else {
                                    "Тест скорости: ${st.error ?: "ошибка"}"
                                },
                            color = speedColor,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                lastError?.let { error ->
                    Column(
                        modifier =
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(RsTokens.radiusInner))
                                .background(MaterialTheme.colorScheme.errorContainer)
                                .clickable {
                                    copyToClipboard(error)
                                    vm.showMessage("Ошибка скопирована")
                                }.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                            Icon(
                                Icons.Default.Warning,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(20.dp),
                            )
                            Text(
                                "Ошибка подключения",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                "Копировать",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        Text(
                            error,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }

                RsSecondaryButton(
                    text = "Починить связь",
                    onClick = { vm.fixConnection() },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                    icon = Icons.Default.Build,
                )
                RsSecondaryButton(
                    text =
                        when {
                            healthChecking -> "Проверка сервисов…"
                            isDnsOnly -> "Проверить DNS"
                            else -> "Проверить сервисы и аудит"
                        },
                    onClick = runChecks,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy && !healthChecking,
                    icon = Icons.Default.Refresh,
                )

                if (isConnected && !isDnsOnly) {
                    Row(
                        modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Max),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        QuickActionTile(
                            label = "Быстрый узел",
                            icon = Icons.Default.Star,
                            enabled = !busy,
                            onClick = { vm.autoPickFastestServer() },
                            modifier = Modifier.weight(1f),
                        )
                        QuickActionTile(
                            label = "Тест скорости",
                            icon = Icons.Default.PlayArrow,
                            enabled = !busy,
                            onClick = { vm.runSpeedtest() },
                            modifier = Modifier.weight(1f),
                        )
                        QuickActionTile(
                            label = "DNS",
                            icon = Icons.Default.Lock,
                            enabled = true,
                            onClick = onOpenDns,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }

        // MeshVPN SmartRoute — вход в меш с быстрым переключателем.
        val meshSubtitle =
            when {
                profile.mesh.enabled && meshPlan.countryGroups.isNotEmpty() ->
                    "${meshPlan.countryGroups.size} стран · " +
                        "${meshPlan.paths.count { it.isChain }} цепочек · " +
                        "${meshPlan.usableNodes} туннелей"
                profile.mesh.enabled -> "Построение mesh-маршрутов…"
                else -> "Тысячи туннелей в одной кнопке: вход рядом, выход рядом с сайтом"
            }
        MeshEntryCard(
            enabled = profile.mesh.enabled,
            subtitle = meshSubtitle,
            onOpen = onOpenMesh,
            onToggle = { vm.setMeshEnabled(it) },
        )

        ScenariosCard(activeScenario = profile.activeScenario, onSelect = { vm.applyScenario(it) })

        // Светофор сервисов (список приходят из core-health, сейчас это 8 сервисов).
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Светофор сервисов",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    if (health.isNotEmpty()) {
                        val countTone =
                            when {
                                healthOkCount >= 5 -> RsTone.Success
                                healthOkCount > 0 -> RsTone.Warning
                                else -> RsTone.Danger
                            }
                        RsBadge(text = "$healthOkCount/${health.size}", tone = countTone)
                        Spacer(Modifier.width(6.dp))
                    }
                    if (healthChecking) {
                        Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.2.dp)
                        }
                    } else {
                        Box(
                            Modifier
                                .size(48.dp)
                                .clip(CircleShape)
                                .clickable(enabled = !busy) { vm.refreshHealth() }
                                .semantics { contentDescription = "Обновить проверку сервисов" },
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                Icons.Default.Refresh,
                                contentDescription = null,
                                tint =
                                    if (busy) {
                                        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.4f)
                                    } else {
                                        MaterialTheme.colorScheme.primary
                                    },
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                }

                when {
                    health.isEmpty() && healthChecking -> HealthSkeleton()
                    health.isEmpty() ->
                        RsEmptyState(
                            icon = Icons.Default.Info,
                            title = "Сервисы ещё не проверены",
                            body =
                                if (isDnsOnly) {
                                    "Запустите проверку DNS-резолверов, чтобы увидеть реальную доступность сервисов."
                                } else {
                                    "Запустите проверку, чтобы увидеть реальную доступность и задержку сервисов через туннель."
                                },
                            actionText = if (isDnsOnly) "Проверить DNS" else "Проверить сервисы",
                            onAction = runChecks,
                        )
                    else -> {
                        health.chunked(2).forEach { pair ->
                            Row(
                                Modifier.fillMaxWidth().height(IntrinsicSize.Max),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                pair.forEach { item ->
                                    HealthServiceTile(item = item, modifier = Modifier.weight(1f))
                                }
                                if (pair.size == 1) Spacer(Modifier.weight(1f))
                            }
                        }
                    }
                }

                claudeSafety?.let { safety ->
                    if (!safety.safe) {
                        Column(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(RsTokens.radiusInner))
                                .background(MaterialTheme.colorScheme.errorContainer)
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                                Icon(
                                    Icons.Default.Warning,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.size(19.dp),
                                )
                                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(
                                        "Риск для аккаунта Claude",
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.onErrorContainer,
                                    )
                                    Text(
                                        safety.warning ?: "Риск IP для Claude — смените узел перед входом",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onErrorContainer,
                                    )
                                }
                            }
                            RsSecondaryButton(
                                text = "Сменить маршрут Claude",
                                onClick = { vm.switchClaudeRoute() },
                                modifier = Modifier.fillMaxWidth(),
                                icon = Icons.Default.Refresh,
                            )
                        }
                    }
                }
            }
        }

        // IP & DNS аудит: карточка-действие до первого запуска и полный отчёт после.
        val auditResult = audit
        if (auditResult == null) {
            AuditPromptCard(enabled = !busy, onRun = { vm.runAudit() })
        } else {
            AuditCard(
                result = auditResult,
                onRun = { vm.runAudit() },
                onCopy = {
                    copyToClipboard(auditReport(auditResult))
                    vm.showMessage("Отчёт аудита скопирован")
                },
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Герой: кольцо прогресса и кнопка питания
// ---------------------------------------------------------------------------

@Composable
private fun HeroRing(
    color: Color,
    active: Boolean,
    connecting: Boolean,
    haloScale: Float,
    modifier: Modifier = Modifier,
) {
    val transition = rememberInfiniteTransition(label = "hero-ring-arc")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(animation = tween(1300, easing = LinearEasing), repeatMode = RepeatMode.Restart),
        label = "hero-ring-angle",
    )
    Box(modifier = modifier.size(200.dp), contentAlignment = Alignment.Center) {
        Box(
            Modifier
                .size(176.dp)
                .scale(if (connecting) haloScale else 1f)
                .clip(CircleShape)
                .background(color.copy(alpha = if (connecting) 0.12f else 0.07f)),
        )
        Canvas(Modifier.size(196.dp)) {
            val strokeWidth = 6.dp.toPx()
            val radius = (size.minDimension - strokeWidth) / 2f
            drawCircle(
                color = color.copy(alpha = 0.16f),
                radius = radius,
                style = Stroke(width = strokeWidth),
            )
            when {
                connecting -> {
                    val arcDiameter = radius * 2f
                    drawArc(
                        color = color,
                        startAngle = angle - 90f,
                        sweepAngle = 110f,
                        useCenter = false,
                        topLeft = Offset((size.width - arcDiameter) / 2f, (size.height - arcDiameter) / 2f),
                        size = Size(arcDiameter, arcDiameter),
                        style = Stroke(width = strokeWidth, cap = StrokeCap.Round),
                    )
                }
                else ->
                    drawCircle(
                        color = color.copy(alpha = if (active) 0.9f else 0.30f),
                        radius = radius,
                        style = Stroke(width = strokeWidth),
                    )
            }
        }
    }
}

@Composable
private fun HeroPowerButton(
    state: ConnectionState,
    color: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val connecting = state == ConnectionState.CONNECTING || state == ConnectionState.SEARCHING
    val actionLabel =
        when (state) {
            ConnectionState.DISCONNECTED -> "Подключить"
            ConnectionState.CONNECTED -> "Отключить"
            ConnectionState.CONNECTING, ConnectionState.SEARCHING -> "Отменить подключение"
        }
    val buttonLabel =
        when {
            connecting -> "ОТМЕНА"
            state == ConnectionState.CONNECTED -> "СТОП"
            else -> "СТАРТ"
        }
    Surface(
        modifier =
            modifier
                .size(132.dp)
                .semantics {
                    role = Role.Button
                    contentDescription = actionLabel
                }.clip(CircleShape)
                .clickable(onClick = onClick),
        shape = CircleShape,
        color = color.copy(alpha = 0.16f),
        border = BorderStroke(2.dp, color),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            when {
                connecting ->
                    CircularProgressIndicator(
                        modifier = Modifier.size(34.dp),
                        color = color,
                        strokeWidth = 2.6.dp,
                    )
                state == ConnectionState.CONNECTED ->
                    Icon(Icons.Default.Check, contentDescription = null, tint = color, modifier = Modifier.size(38.dp))
                else ->
                    Icon(Icons.Default.PlayArrow, contentDescription = null, tint = color, modifier = Modifier.size(38.dp))
            }
            Spacer(Modifier.height(3.dp))
            Text(
                buttonLabel,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = color,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Телеметрия и спарклайн
// ---------------------------------------------------------------------------

@Composable
private fun TelemetryStrip(
    elapsedSeconds: Long,
    uploadBps: Long,
    downloadBps: Long,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier =
            modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(RsTokens.radiusInner))
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                .padding(vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        TelemetryCell(
            label = "ВРЕМЯ",
            value = "%02d:%02d".format(elapsedSeconds / 60, elapsedSeconds % 60),
            modifier = Modifier.weight(1f),
        )
        TelemetryDivider()
        TelemetryCell(label = "ОТДАЧА ↑", value = formatSpeed(uploadBps), modifier = Modifier.weight(1f))
        TelemetryDivider()
        TelemetryCell(label = "ПРИЁМ ↓", value = formatSpeed(downloadBps), modifier = Modifier.weight(1f))
    }
}

@Composable
private fun TelemetryDivider() {
    Box(
        Modifier
            .width(1.dp)
            .height(30.dp)
            .background(MaterialTheme.colorScheme.outlineVariant),
    )
}

@Composable
private fun TelemetryCell(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        RsMonoText(
            text = value,
            style = MaterialTheme.typography.titleSmall.copy(fontSize = 13.sp),
            color = MaterialTheme.colorScheme.onSurface,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
        )
    }
}

@Composable
private fun SpeedSparkline(
    history: List<Pair<Long, Long>>,
    modifier: Modifier = Modifier,
) {
    val downloadColor = MaterialTheme.colorScheme.primary
    val uploadColor = signalColor(RsTone.Success)
    val gridColor = MaterialTheme.colorScheme.outlineVariant
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(
                "СКОРОСТЬ КАНАЛА",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.weight(1f),
            )
            SparkLegendDot(color = downloadColor, label = "приём")
            Spacer(Modifier.width(10.dp))
            SparkLegendDot(color = uploadColor, label = "отдача")
        }
        Canvas(
            modifier =
                Modifier
                    .fillMaxWidth()
                    .height(46.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)),
        ) {
            val maxVal = history.maxOf { maxOf(it.first, it.second) }.coerceAtLeast(1024L).toFloat()
            val stepX = size.width / (history.size - 1).coerceAtLeast(1)
            val downPath = Path()
            val upPath = Path()
            val fillPath = Path()
            history.forEachIndexed { idx, (up, down) ->
                val x = idx * stepX
                val dy = size.height - 4f - (down / maxVal) * (size.height - 8f)
                val uy = size.height - 4f - (up / maxVal) * (size.height - 8f)
                if (idx == 0) {
                    downPath.moveTo(x, dy)
                    upPath.moveTo(x, uy)
                    fillPath.moveTo(x, dy)
                } else {
                    downPath.lineTo(x, dy)
                    upPath.lineTo(x, uy)
                    fillPath.lineTo(x, dy)
                }
            }
            val lastX = (history.size - 1) * stepX
            fillPath.lineTo(lastX, size.height)
            fillPath.lineTo(0f, size.height)
            fillPath.close()
            drawPath(fillPath, color = downloadColor.copy(alpha = 0.10f))
            drawPath(downPath, color = downloadColor, style = Stroke(width = 3f, cap = StrokeCap.Round))
            drawPath(upPath, color = uploadColor.copy(alpha = 0.9f), style = Stroke(width = 2f, cap = StrokeCap.Round))
            drawLine(
                color = gridColor,
                start = Offset(0f, size.height - 1f),
                end = Offset(size.width, size.height - 1f),
                strokeWidth = 1f,
            )
        }
    }
}

@Composable
private fun SparkLegendDot(
    color: Color,
    label: String,
) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
        Box(Modifier.size(7.dp).clip(CircleShape).background(color))
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun QuickActionTile(
    label: String,
    icon: ImageVector,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier =
            modifier
                .fillMaxHeight()
                .heightIn(min = 64.dp)
                .clip(RoundedCornerShape(RsTokens.radiusInner))
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = if (enabled) 0.7f else 0.4f))
                .clickable(enabled = enabled, onClick = onClick)
                .padding(vertical = 8.dp, horizontal = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(
            icon,
            contentDescription = null,
            tint = if (enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f),
            modifier = Modifier.size(19.dp),
        )
        Spacer(Modifier.height(4.dp))
        Text(
            label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color =
                if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
                },
            maxLines = 2,
            textAlign = TextAlign.Center,
        )
    }
}

// ---------------------------------------------------------------------------
// Mesh и сценарии
// ---------------------------------------------------------------------------

@Composable
private fun MeshEntryCard(
    enabled: Boolean,
    subtitle: String,
    onOpen: () -> Unit,
    onToggle: (Boolean) -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth().clickable(onClick = onOpen)) {
        Row(
            Modifier.fillMaxWidth().padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Box(
                Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(13.dp))
                    .background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center,
            ) {
                MeshGlyph(modifier = Modifier.size(26.dp), tint = MaterialTheme.colorScheme.primary)
            }
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "MeshVPN",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    RsBadge(
                        text = if (enabled) "ВКЛ" else "ВЫКЛ",
                        tone = if (enabled) RsTone.Success else RsTone.Neutral,
                    )
                }
                Spacer(Modifier.height(3.dp))
                Text(
                    subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(
                checked = enabled,
                onCheckedChange = onToggle,
                modifier =
                    Modifier.semantics {
                        contentDescription = if (enabled) "Выключить MeshVPN" else "Включить MeshVPN"
                    },
            )
        }
    }
}

private data class ScenarioChip(
    val id: String,
    val label: String,
)

private val dashboardScenarios =
    listOf(
        ScenarioChip("train", "🚆 Поезд"),
        ScenarioChip("ai_pro", "🤖 AI Pro"),
        ScenarioChip("hotel", "🏨 Отель"),
        ScenarioChip("home", "🏠 Дом"),
    )

@Composable
private fun ScenariosCard(
    activeScenario: String,
    onSelect: (String) -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        "Сценарии",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        "Автонастройка в один тап",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                RsBadge(text = "4 режима", tone = RsTone.Primary)
            }
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                dashboardScenarios.forEach { scenario ->
                    val active = activeScenario == scenario.id
                    val borderColor =
                        if (active) {
                            MaterialTheme.colorScheme.primary.copy(alpha = 0.65f)
                        } else {
                            MaterialTheme.colorScheme.outline.copy(alpha = 0.6f)
                        }
                    Box(
                        modifier =
                            Modifier
                                .heightIn(min = 48.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(
                                    if (active) {
                                        MaterialTheme.colorScheme.primaryContainer
                                    } else {
                                        MaterialTheme.colorScheme.surfaceVariant
                                    },
                                ).border(1.dp, borderColor, RoundedCornerShape(12.dp))
                                .clickable { onSelect(scenario.id) }
                                .padding(horizontal = 15.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            scenario.label,
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                            color =
                                if (active) {
                                    MaterialTheme.colorScheme.onPrimaryContainer
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                            maxLines = 1,
                        )
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Светофор сервисов
// ---------------------------------------------------------------------------

@Composable
private fun HealthServiceTile(
    item: ServiceCheckResult,
    modifier: Modifier = Modifier,
) {
    val color = healthSignalColor(item.status)
    Column(
        modifier =
            modifier
                .fillMaxHeight()
                .heightIn(min = 72.dp)
                .clip(RoundedCornerShape(RsTokens.radiusInner))
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f))
                .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier.size(26.dp).clip(CircleShape).background(color.copy(alpha = 0.15f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    when (item.status) {
                        HealthStatus.GREEN -> Icons.Default.CheckCircle
                        HealthStatus.YELLOW -> Icons.Default.Info
                        HealthStatus.RED -> Icons.Default.Warning
                    },
                    contentDescription =
                        when (item.status) {
                            HealthStatus.GREEN -> "Сервис доступен"
                            HealthStatus.YELLOW -> "Сервис отвечает медленно"
                            HealthStatus.RED -> "Сервис недоступен"
                        },
                    tint = color,
                    modifier = Modifier.size(15.dp),
                )
            }
            Spacer(Modifier.weight(1f))
            RsMonoText(
                text = if (item.latencyMs >= 0) "${item.latencyMs} мс" else "недоступно",
                style = MaterialTheme.typography.labelSmall,
                color = if (item.latencyMs >= 0) MaterialTheme.colorScheme.onSurfaceVariant else color,
            )
        }
        Text(
            item.service.title,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun HealthSkeleton(modifier: Modifier = Modifier) {
    val transition = rememberInfiniteTransition(label = "health-skeleton")
    val alpha by transition.animateFloat(
        initialValue = 0.45f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(animation = tween(720), repeatMode = RepeatMode.Reverse),
        label = "health-skeleton-alpha",
    )
    Column(modifier = modifier.alpha(alpha), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        repeat(4) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                repeat(2) {
                    Box(
                        Modifier
                            .weight(1f)
                            .height(72.dp)
                            .clip(RoundedCornerShape(RsTokens.radiusInner))
                            .background(MaterialTheme.colorScheme.surfaceVariant),
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// IP & DNS аудит
// ---------------------------------------------------------------------------

@Composable
private fun AuditPromptCard(
    enabled: Boolean,
    onRun: () -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                Icon(
                    Icons.Default.Search,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(19.dp),
                )
                Text(
                    "IP & DNS аудит",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
            }
            Text(
                "Проверьте реальный выходной IP, страну и DNS-резолвер, чтобы убедиться в отсутствии утечки.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            RsSecondaryButton(
                text = "Запустить аудит",
                onClick = onRun,
                modifier = Modifier.fillMaxWidth(),
                enabled = enabled,
                icon = Icons.Default.Search,
            )
        }
    }
}

@Composable
private fun AuditCard(
    result: IpDnsAuditResult,
    onRun: () -> Unit,
    onCopy: () -> Unit,
) {
    val (statusText, statusTone) =
        when (result.leakStatus) {
            "PROTECTED" -> "Защищено" to RsTone.Success
            "LEAK" -> "Утечка" to RsTone.Danger
            else -> "Проверка" to RsTone.Warning
        }
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                Icon(
                    Icons.Default.Search,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(19.dp),
                )
                Text(
                    "IP & DNS аудит",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                RsBadge(text = statusText, tone = statusTone)
            }
            if (result.leakSummary.isNotBlank()) {
                Text(
                    result.leakSummary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            AuditRow(label = "ПРЯМОЙ IP", value = result.directIp ?: "—")
            AuditRow(
                label = "ВЫХОДНОЙ IP",
                value = result.exitIp?.let { "${it.ip} (${it.country ?: "?"})" } ?: "—",
            )
            AuditRow(label = "DNS-СЕРВЕР", value = result.dnsResolver ?: "—")
            result.error?.takeIf { it.isNotBlank() }?.let {
                Text(
                    "Ошибка проверки: $it",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            RsSecondaryButton(
                text = "Обновить аудит",
                onClick = onRun,
                modifier = Modifier.fillMaxWidth(),
                icon = Icons.Default.Refresh,
            )
            RsSecondaryButton(
                text = "Копировать отчёт",
                onClick = onCopy,
                modifier = Modifier.fillMaxWidth(),
                icon = Icons.Default.Check,
            )
        }
    }
}

@Composable
private fun AuditRow(
    label: String,
    value: String,
) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        RsMonoText(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

// ---------------------------------------------------------------------------
// Общие локальные утилиты
// ---------------------------------------------------------------------------

@Composable
private fun RsMonoText(
    text: String,
    modifier: Modifier = Modifier,
    style: androidx.compose.ui.text.TextStyle = MaterialTheme.typography.bodyMedium,
    color: Color = Color.Unspecified,
) {
    Text(
        text = text,
        modifier = modifier,
        style = style.copy(fontFamily = RsTokens.monoFont, fontFeatureSettings = "tnum"),
        color = color,
    )
}

private fun Color.isDarkColor(): Boolean = 0.2126f * red + 0.7152f * green + 0.0722f * blue < 0.5f

@Composable
private fun signalColor(tone: RsTone): Color {
    val dark = MaterialTheme.colorScheme.background.isDarkColor()
    return when (tone) {
        RsTone.Success -> if (dark) RsTokens.success else RsTokens.successLight
        RsTone.Warning -> if (dark) RsTokens.warning else RsTokens.warningLight
        RsTone.Danger -> MaterialTheme.colorScheme.error
        RsTone.Info -> if (dark) RsTokens.info else RsTokens.infoLight
        RsTone.Primary -> MaterialTheme.colorScheme.primary
        RsTone.Neutral -> MaterialTheme.colorScheme.onSurfaceVariant
    }
}

@Composable
private fun healthSignalColor(status: HealthStatus): Color =
    when (status) {
        HealthStatus.GREEN -> signalColor(RsTone.Success)
        HealthStatus.YELLOW -> signalColor(RsTone.Warning)
        HealthStatus.RED -> signalColor(RsTone.Danger)
    }

private fun formatSpeed(bytesPerSec: Long): String =
    when {
        bytesPerSec >= 1024L * 1024L -> "%.1f МБ/с".format(bytesPerSec / (1024.0 * 1024.0))
        bytesPerSec >= 1024L -> "${bytesPerSec / 1024L} КБ/с"
        else -> "$bytesPerSec Б/с"
    }
