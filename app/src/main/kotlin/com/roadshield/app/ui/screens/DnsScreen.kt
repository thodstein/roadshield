package com.roadshield.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import com.roadshield.app.i18n.AppText as Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.components.RsBadge
import com.roadshield.app.ui.components.RsDivider
import com.roadshield.app.ui.components.RsField
import com.roadshield.app.ui.components.RsPrimaryButton
import com.roadshield.app.ui.components.RsSecondaryButton
import com.roadshield.app.ui.components.RsSection
import com.roadshield.app.ui.components.RsSegmented
import com.roadshield.app.ui.components.RsStatusPill
import com.roadshield.app.ui.components.RsToggleRow
import com.roadshield.app.ui.components.RsTone
import com.roadshield.app.ui.components.foreground
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.app.ui.theme.RsTokens
import com.roadshield.core.network.model.RoadShieldDnsCatalog
import com.roadshield.core.network.model.DnsRoutingMode
import com.roadshield.core.network.model.RoutingMode
import com.roadshield.core.network.model.SmartDnsPreset
import com.roadshield.core.network.model.TlsFragmentPreset

private val DNS_MTU_OPTIONS = listOf(1280, 1360, 1400)
private val DNS_FRAGMENT_OPTIONS =
    listOf(
        TlsFragmentPreset.CLEAN,
        TlsFragmentPreset.BALANCED,
        TlsFragmentPreset.STRONG,
    )

private fun dnsProtocolBadge(host: String): String =
    when {
        host.startsWith("tls://", ignoreCase = true) -> "DoT"
        host.startsWith("quic://", ignoreCase = true) -> "DoQ"
        else -> "DoH"
    }

@Composable
fun DnsScreen(
    vm: RoadShieldViewModel,
    onConnectRequested: () -> Unit,
) {
    val profile by vm.profile.collectAsState()
    val state by vm.connectionState.collectAsState()
    val dnsPings by vm.smartDnsPings.collectAsState()
    val busy by vm.busy.collectAsState()
    val tunnelVerified by vm.tunnelVerified.collectAsState()
    val message by vm.message.collectAsState()

    var customDns by remember(profile.smartDns.dohHost) {
        mutableStateOf(profile.smartDns.dohHost)
    }
    var fallbackDns by remember(profile.fallbackDnsHost) {
        mutableStateOf(profile.fallbackDnsHost)
    }

    val isDnsOnlyMode = profile.routingMode == RoutingMode.DNS_ONLY
    val isDnsRunning = isDnsOnlyMode && state == ConnectionState.CONNECTED
    val isConnecting = state == ConnectionState.CONNECTING || state == ConnectionState.SEARCHING

    val activeHost = profile.smartDns.dohHost.ifBlank { "dns.comss.one" }
    val activeTitle =
        RoadShieldDnsCatalog.allSmartDnsPresets()
            .firstOrNull { it.host.equals(activeHost, ignoreCase = true) }
            ?.title ?: activeHost

    val sortedPresets =
        remember(dnsPings) {
            RoadShieldDnsCatalog.allSmartDnsPresets().sortedWith(
                compareByDescending<SmartDnsPreset> {
                    dnsPings[it.host]?.reachable == true
                }.thenBy {
                    val ms = dnsPings[it.host]?.latencyMs ?: Long.MAX_VALUE
                    if (ms > 0) ms else Long.MAX_VALUE
                },
            )
        }

    val allProbesFailed =
        dnsPings.isNotEmpty() && dnsPings.values.none { it.reachable }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 10.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        message?.let { text ->
            item(key = "dns-message") {
                DnsMessageBanner(text = text, onDismiss = { vm.clearMessage() })
            }
        }

        item(key = "dns-hero") {
            DnsHeroCard(
                running = isDnsRunning,
                connecting = isConnecting,
                busy = busy,
                verified = tunnelVerified,
                activeTitle = activeTitle,
                activeHost = activeHost,
                onToggle = {
                    if (isDnsRunning) {
                        vm.disconnect()
                    } else {
                        vm.setRoutingMode(RoutingMode.DNS_ONLY)
                        onConnectRequested()
                    }
                },
                onProbe = { vm.probeAllSmartDns() },
                onAutoSelect = { vm.selectBestSmartDns() },
            )
        }

        item(key = "dns-resolver-header") {
            ResolverListHeader(
                count = sortedPresets.size,
                busy = busy,
                onProbe = { vm.probeAllSmartDns() },
            )
        }

        if (allProbesFailed) {
            item(key = "dns-all-failed") {
                DnsProbeFailedCard(onRetry = { vm.probeAllSmartDns() })
            }
        }

        items(items = sortedPresets, key = { it.host }) { preset ->
            DnsResolverCard(
                preset = preset,
                selected = activeHost.equals(preset.host, ignoreCase = true),
                ping = dnsPings[preset.host],
                onSelect = { vm.updateSmartDns(preset.host) },
            )
        }

        item(key = "dns-private") {
            PrivateDnsCard(
                customDns = customDns,
                onCustomDnsChange = { customDns = it },
                fallbackDns = fallbackDns,
                onFallbackDnsChange = { fallbackDns = it },
                busy = busy,
                onSave = {
                    if (customDns.isNotBlank()) vm.updateSmartDns(customDns.trim())
                    vm.setFallbackDns(fallbackDns.trim())
                },
            )
        }

        item(key = "dns-transport") {
            TransportProfilesCard(vm = vm, profile = profile)
        }
    }
}

// ---------------------------------------------------------------------------
// Баннер сообщения
// ---------------------------------------------------------------------------

@Composable
private fun DnsMessageBanner(
    text: String,
    onDismiss: () -> Unit,
) {
    RsCard(
        modifier = Modifier.fillMaxWidth(),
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
            TextButton(onClick = onDismiss) {
                Text("OK", fontWeight = FontWeight.Bold)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Герой DNS-only
// ---------------------------------------------------------------------------

@Composable
private fun DnsHeroCard(
    running: Boolean,
    connecting: Boolean,
    busy: Boolean,
    verified: Boolean?,
    activeTitle: String,
    activeHost: String,
    onToggle: () -> Unit,
    onProbe: () -> Unit,
    onAutoSelect: () -> Unit,
) {
    val statusText: String
    val statusTone: RsTone
    val pulsing: Boolean
    when {
        running && verified == true -> {
            statusText = "DNS активен"
            statusTone = RsTone.Success
            pulsing = false
        }
        running && verified == false -> {
            statusText = "Нет DNS-ответа"
            statusTone = RsTone.Danger
            pulsing = false
        }
        running -> {
            statusText = "Проверка…"
            statusTone = RsTone.Warning
            pulsing = true
        }
        connecting -> {
            statusText = "Запуск DNS…"
            statusTone = RsTone.Warning
            pulsing = true
        }
        else -> {
            statusText = "Выключен"
            statusTone = RsTone.Neutral
            pulsing = false
        }
    }
    val heroColor = statusTone.foreground()

    RsCard(
        modifier = Modifier.fillMaxWidth(),
        borderColor = heroColor.copy(alpha = if (running) 0.6f else 0.35f),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                RsStatusPill(text = statusText, tone = statusTone, pulsing = pulsing)
                Spacer(Modifier.weight(1f))
                RsBadge(text = "DoH · DoT · DoQ", tone = RsTone.Primary)
            }

            Text(
                "Режим «Только DNS»",
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                "Шифрует только DNS-запросы напрямую через выбранный резолвер. Весь остальной " +
                    "интернет идёт на полной скорости оператора — без VPN-серверов и лишнего расхода батареи.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            Surface(
                color = MaterialTheme.colorScheme.surfaceVariant,
                shape = RoundedCornerShape(RsTokens.radiusInner),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier =
                            Modifier
                                .size(38.dp)
                                .clip(RoundedCornerShape(11.dp))
                                .background(MaterialTheme.colorScheme.primaryContainer),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            Icons.Default.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(19.dp),
                        )
                    }
                    Spacer(Modifier.width(11.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            "Активный резолвер",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            activeTitle,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            activeHost,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = RsTokens.monoFont,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    if (running && verified == true) {
                        Icon(
                            Icons.Default.CheckCircle,
                            contentDescription = "Резолвер проверен",
                            tint = RsTone.Success.foreground(),
                            modifier = Modifier.size(22.dp),
                        )
                    }
                }
            }

            DnsHeroButton(
                running = running,
                loading = busy || connecting,
                onClick = onToggle,
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                RsSecondaryButton(
                    text = "Проверить все",
                    onClick = onProbe,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                    icon = Icons.Default.Refresh,
                )
                RsSecondaryButton(
                    text = "Автовыбор",
                    onClick = onAutoSelect,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                    icon = Icons.Default.CheckCircle,
                )
            }
            Text(
                "Автовыбор ставит быстрый доступный резолвер с отметкой AI ✓ — он проксирует " +
                    "ChatGPT, Claude и Gemini без VPN.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun DnsHeroButton(
    running: Boolean,
    loading: Boolean,
    onClick: () -> Unit,
) {
    val container =
        if (running) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
    val content =
        if (running) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onPrimary
    Button(
        onClick = onClick,
        enabled = !loading,
        modifier = Modifier.fillMaxWidth().height(52.dp),
        shape = RoundedCornerShape(14.dp),
        colors =
            ButtonDefaults.buttonColors(
                containerColor = container,
                contentColor = content,
            ),
    ) {
        if (loading) {
            CircularProgressIndicator(
                modifier = Modifier.size(20.dp),
                strokeWidth = 2.dp,
                color = content,
            )
        } else {
            Icon(
                imageVector = if (running) Icons.Default.Close else Icons.Default.PlayArrow,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
            )
        }
        Spacer(Modifier.width(10.dp))
        Text(
            if (running) "Остановить DNS" else "Включить «Только DNS»",
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
        )
    }
}

// ---------------------------------------------------------------------------
// Список резолверов
// ---------------------------------------------------------------------------

@Composable
private fun ResolverListHeader(
    count: Int,
    busy: Boolean,
    onProbe: () -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(top = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            "Проверенные резолверы",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onBackground,
            modifier = Modifier.weight(1f),
        )
        RsBadge(text = "$count", tone = RsTone.Neutral)
        if (busy) {
            Spacer(Modifier.width(8.dp))
            CircularProgressIndicator(
                modifier = Modifier.size(16.dp),
                strokeWidth = 2.dp,
            )
        }
        Spacer(Modifier.width(4.dp))
        TextButton(onClick = onProbe, enabled = !busy) {
            Text("Тест всех", fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun DnsProbeFailedCard(onRetry: () -> Unit) {
    RsCard(
        modifier = Modifier.fillMaxWidth(),
        borderColor = MaterialTheme.colorScheme.error.copy(alpha = 0.45f),
    ) {
        Column(
            Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    Icons.Default.Warning,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(9.dp))
                Text(
                    "Резолверы не ответили",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            Text(
                "Ни один из проверенных DNS не ответил на тестовый запрос. Проверьте подключение " +
                    "к сети и повторите проверку — либо сохраните свой резолвер ниже.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            RsSecondaryButton(
                text = "Повторить проверку",
                onClick = onRetry,
                icon = Icons.Default.Refresh,
            )
        }
    }
}

@Composable
private fun DnsResolverCard(
    preset: SmartDnsPreset,
    selected: Boolean,
    ping: com.roadshield.app.data.ServerProbeStatus?,
    onSelect: () -> Unit,
) {
    val proto = dnsProtocolBadge(preset.host)
    RsCard(
        modifier =
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(RsTokens.radiusCard))
                .clickable(onClick = onSelect),
        containerColor =
            if (selected) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.28f)
            } else {
                MaterialTheme.colorScheme.surface
            },
        borderColor =
            if (selected) {
                MaterialTheme.colorScheme.primary.copy(alpha = 0.7f)
            } else {
                MaterialTheme.colorScheme.outline
            },
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            ProtocolTile(proto = proto)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    preset.title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    preset.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    preset.host,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = RsTokens.monoFont,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                ResolverPing(ping = ping)
                when {
                    ping?.detail?.contains("AI ✓") == true -> RsBadge("AI ✓", RsTone.Success)
                    ping?.detail?.contains("CL ✗") == true -> RsBadge("CL ✗", RsTone.Warning)
                }
                if (selected) {
                    Icon(
                        Icons.Default.Check,
                        contentDescription = "Выбранный резолвер",
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun ProtocolTile(proto: String) {
    val tone: RsTone =
        when (proto) {
            "DoT" -> RsTone.Primary
            "DoQ" -> RsTone.Info
            else -> RsTone.Neutral
        }
    val color = tone.foreground()
    Box(
        modifier =
            Modifier
                .width(48.dp)
                .heightIn(min = 40.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(color.copy(alpha = 0.14f)),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            proto,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.ExtraBold,
            color = color,
            maxLines = 1,
        )
    }
}

@Composable
private fun ResolverPing(ping: com.roadshield.app.data.ServerProbeStatus?) {
    when {
        ping == null ->
            Text(
                "—",
                style = MaterialTheme.typography.labelLarge,
                fontFamily = RsTokens.monoFont,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        ping.reachable -> {
            val tone =
                when {
                    ping.latencyMs < 600 -> RsTone.Success
                    ping.latencyMs < 1300 -> RsTone.Warning
                    else -> RsTone.Danger
                }
            Text(
                "${ping.latencyMs} мс",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                fontFamily = RsTokens.monoFont,
                color = tone.foreground(),
                maxLines = 1,
            )
        }
        else ->
            Text(
                "сбой",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.error,
            )
    }
}

// ---------------------------------------------------------------------------
// Свой DNS
// ---------------------------------------------------------------------------

@Composable
private fun PrivateDnsCard(
    customDns: String,
    onCustomDnsChange: (String) -> Unit,
    fallbackDns: String,
    onFallbackDnsChange: (String) -> Unit,
    busy: Boolean,
    onSave: () -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp)) {
            RsSection(title = "Приватный DNS")
            Text(
                "Свой резолвер поверх каталога. Допустимы хост, а также адреса https://, tls:// и quic://.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.size(10.dp))
            RsField(
                value = customDns,
                onValueChange = onCustomDnsChange,
                label = "Основной DNS",
                placeholder = "dns.example.com или tls://dns.example.com:853",
            )
            Spacer(Modifier.size(10.dp))
            RsField(
                value = fallbackDns,
                onValueChange = onFallbackDnsChange,
                label = "Резервный Fallback DNS",
                placeholder = "freedns.controld.com",
            )
            Spacer(Modifier.size(12.dp))
            RsPrimaryButton(
                text = "Сохранить DNS",
                onClick = onSave,
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
                icon = Icons.Default.Check,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Транспортные профили Wi-Fi / Мобильная сеть
// ---------------------------------------------------------------------------

@Composable
private fun TransportProfilesCard(
    vm: RoadShieldViewModel,
    profile: com.roadshield.core.network.model.RoadShieldProfile,
) {
    var editingMobile by remember { mutableStateOf(false) }
    val activeTp = if (editingMobile) profile.mobileProfile else profile.wifiProfile

    val overrideIndex =
        when (profile.transportOverride.lowercase()) {
            "wifi" -> 1
            "mobile" -> 2
            else -> 0
        }
    val mtuIndex = DNS_MTU_OPTIONS.indexOf(activeTp.tunMtu).let { if (it < 0) 1 else it }
    val fragmentIndex = DNS_FRAGMENT_OPTIONS.indexOf(activeTp.tlsFragmentPreset).coerceAtLeast(0)

    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp)) {
            RsSection(title = "Транспорт и анти-DPI")
            Text(
                "Разные MTU, QUIC, IPv4 и фрагментация для Wi-Fi и мобильных сетей. " +
                    "В режиме «Авто» профиль выбирается по типу сети.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.size(10.dp))

            Text(
                "Применение профиля",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.size(6.dp))
            RsSegmented(
                labels = listOf("Авто", "Wi-Fi", "Мобильная"),
                selectedIndex = overrideIndex,
                onSelect = { index ->
                    vm.setTransportOverride(
                        when (index) {
                            1 -> "wifi"
                            2 -> "mobile"
                            else -> "auto"
                        },
                    )
                },
            )

            Spacer(Modifier.size(12.dp))
            RsSegmented(
                labels = listOf("Настроить Wi-Fi", "Настроить 4G/5G"),
                selectedIndex = if (editingMobile) 1 else 0,
                onSelect = { index -> editingMobile = index == 1 },
            )

            Spacer(Modifier.size(14.dp))
            Text(
                "MTU туннеля: ${activeTp.tunMtu}",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.size(6.dp))
            RsSegmented(
                labels = DNS_MTU_OPTIONS.map { "$it" },
                selectedIndex = mtuIndex,
                onSelect = { index ->
                    val mtu = DNS_MTU_OPTIONS[index]
                    vm.updateTransportProfile(editingMobile) { it.copy(tunMtu = mtu) }
                },
            )

            Spacer(Modifier.size(14.dp))
            Surface(
                shape = RoundedCornerShape(RsTokens.radiusInner),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
            ) {
                Column {
                    RsToggleRow(
                        title = "Блокировать QUIC",
                        subtitle = "UDP/443 блокируется, чтобы сайты не зависали на QUIC через туннель; браузер перейдёт на TCP.",
                        checked = activeTp.blockQuic,
                        onCheckedChange = { value ->
                            vm.updateTransportProfile(editingMobile) {
                                it.copy(blockQuic = value)
                            }
                        },
                    )
                    RsDivider(modifier = Modifier.padding(horizontal = 12.dp))
                    RsToggleRow(
                        title = "IPv4-only",
                        subtitle = "Убирает IPv6 blackhole в сетях мобильных операторов.",
                        checked = activeTp.ipv4OnlyMode,
                        onCheckedChange = { value ->
                            vm.updateTransportProfile(editingMobile) {
                                it.copy(ipv4OnlyMode = value)
                            }
                        },
                    )
                    RsDivider(modifier = Modifier.padding(horizontal = 12.dp))
                    RsToggleRow(
                        title = "FakeIP",
                        subtitle = "Быстрый локальный DNS с диапазоном 198.18.0.0/15; может конфликтовать с частью сетевых приложений.",
                        checked = activeTp.fakeIpEnabled,
                        onCheckedChange = { value ->
                            vm.updateTransportProfile(editingMobile) {
                                it.copy(fakeIpEnabled = value)
                            }
                        },
                    )
                    RsDivider(modifier = Modifier.padding(horizontal = 12.dp))
                    RsToggleRow(
                        title = "Smart Direct DoT",
                        subtitle = "DNS резолвится напрямую через DoT и не виснет на медленном узле; при выключении — через туннель.",
                        checked = activeTp.dnsRoutingMode == DnsRoutingMode.SMART_DIRECT_DOT,
                        onCheckedChange = { value ->
                            vm.updateTransportProfile(editingMobile) { profile ->
                                profile.copy(
                                    dnsRoutingMode =
                                        if (value) {
                                            DnsRoutingMode.SMART_DIRECT_DOT
                                        } else {
                                            DnsRoutingMode.TUNNELED
                                        },
                                )
                            }
                        },
                    )
                    RsDivider(modifier = Modifier.padding(horizontal = 12.dp))
                    RsToggleRow(
                        title = "Strict Route",
                        subtitle = "Жёсткие правила маршрутизации; на Huawei при сбоях туннеля рекомендуется выключить.",
                        checked = activeTp.strictRoute,
                        onCheckedChange = { value ->
                            vm.updateTransportProfile(editingMobile) {
                                it.copy(strictRoute = value)
                            }
                        },
                    )
                }
            }

            Spacer(Modifier.size(14.dp))
            Text(
                "Фрагментация TLS (анти-DPI)",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.size(6.dp))
            RsSegmented(
                labels = listOf("Чистый", "Баланс", "Жёсткий"),
                selectedIndex = fragmentIndex,
                onSelect = { index ->
                    val preset = DNS_FRAGMENT_OPTIONS[index]
                    vm.updateTransportProfile(editingMobile) {
                        it.copy(tlsFragmentPreset = preset)
                    }
                },
            )
            Spacer(Modifier.size(6.dp))
            Text(
                when (activeTp.tlsFragmentPreset) {
                    TlsFragmentPreset.CLEAN ->
                        "Без фрагментации: минимальная задержка на свободных сетях."
                    TlsFragmentPreset.BALANCED ->
                        "Один фрагмент ClientHello с отложенным повтором 200 мс — баланс скорости и обхода."
                    TlsFragmentPreset.STRONG ->
                        "ClientHello и record_fragment с повтором 500 мс — максимальная стойкость к ТСПУ."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
