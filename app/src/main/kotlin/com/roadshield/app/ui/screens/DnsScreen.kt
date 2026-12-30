package com.roadshield.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import com.roadshield.core.network.model.CleanServerCatalog
import com.roadshield.core.network.model.RoutingMode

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

    var customDns by remember(profile.smartDns.dohHost) { mutableStateOf(profile.smartDns.dohHost) }
    var fallbackDns by remember(profile.fallbackDnsHost) { mutableStateOf(profile.fallbackDnsHost) }

    val isDnsOnlyMode = profile.routingMode == RoutingMode.DNS_ONLY
    val isDnsRunning = isDnsOnlyMode && state == ConnectionState.CONNECTED
    val activeHost = profile.smartDns.dohHost.ifBlank { "dns.comss.one" }
    val activeTitle =
        CleanServerCatalog.CLEAN_SMART_DNS_PRESETS
            .firstOrNull { it.host.equals(activeHost, ignoreCase = true) }
            ?.title ?: activeHost

    val sortedPresets =
        remember(dnsPings) {
            CleanServerCatalog.CLEAN_SMART_DNS_PRESETS.sortedWith(
                compareByDescending<com.roadshield.core.network.model.SmartDnsPreset> { dnsPings[it.host]?.reachable == true }
                    .thenBy {
                        val ms = dnsPings[it.host]?.latencyMs ?: Long.MAX_VALUE
                        if (ms > 0) ms else Long.MAX_VALUE
                    },
            )
        }

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Hero DNS-Only Card
        RsCard(
            modifier = Modifier.fillMaxWidth(),
            borderColor =
                when {
                    isDnsRunning && tunnelVerified == true -> RoadShieldGreen.copy(alpha = 0.7f)
                    isDnsRunning -> MaterialTheme.colorScheme.primary.copy(alpha = 0.7f)
                    else -> MaterialTheme.colorScheme.outline.copy(alpha = 0.7f)
                },
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            "Только DNS (без VPN-туннеля)",
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            "Шифрует только DNS-запросы напрямую через DoH/DoT. Весь интернет идёт на полной скорости оператора — без VPN-серверов и расхода батареи.",
                            fontSize = 12.sp,
                            color = RoadShieldMuted,
                            lineHeight = 16.sp,
                        )
                    }
                }
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Выбранный резолвер", fontSize = 10.sp, color = RoadShieldMuted)
                            Text(activeTitle, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        Surface(
                            color =
                                when {
                                    isDnsRunning && tunnelVerified == true -> RoadShieldGreen.copy(alpha = 0.18f)
                                    isDnsRunning -> RoadShieldYellow.copy(alpha = 0.18f)
                                    else -> MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
                                },
                            shape = RoundedCornerShape(999.dp),
                        ) {
                            Text(
                                text =
                                    when {
                                        isDnsRunning && tunnelVerified == true -> "Активен"
                                        isDnsRunning -> "Проверка…"
                                        isDnsOnlyMode -> "Выбран"
                                        else -> "Выкл"
                                    },
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                color =
                                    when {
                                        isDnsRunning && tunnelVerified == true -> RoadShieldGreen
                                        isDnsRunning -> RoadShieldYellow
                                        else -> RoadShieldMuted
                                    },
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                            )
                        }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            if (isDnsRunning) {
                                vm.disconnect()
                            } else {
                                vm.setRoutingMode(RoutingMode.DNS_ONLY)
                                onConnectRequested()
                            }
                        },
                        enabled = !busy,
                        colors =
                            if (isDnsRunning) {
                                ButtonDefaults.buttonColors(containerColor = RoadShieldRed)
                            } else {
                                ButtonDefaults.buttonColors()
                            },
                        modifier = Modifier.weight(1f).height(44.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(
                            imageVector = if (isDnsRunning) Icons.Default.Check else Icons.Default.PlayArrow,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(if (isDnsRunning) "Остановить DNS" else "Включить Только DNS", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                    OutlinedButton(
                        onClick = { vm.probeAllSmartDns() },
                        enabled = !busy,
                        modifier = Modifier.height(44.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Тест", fontSize = 12.sp)
                    }
                }
                OutlinedButton(
                    onClick = { vm.selectBestSmartDns() },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth().height(38.dp),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text("Автовыбор лучшего DNS (приоритет AI ✓)", fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // Curated DNS list
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("Проверенные DNS (${sortedPresets.size})", fontSize = 14.sp, fontWeight = FontWeight.Bold)
            Text("Нажмите для выбора", fontSize = 11.sp, color = RoadShieldMuted)
        }

        sortedPresets.forEach { preset ->
            val selected = activeHost.equals(preset.host, ignoreCase = true)
            val ping = dnsPings[preset.host]
            val protoBadge =
                when {
                    preset.host.startsWith("tls://", true) -> "DoT"
                    preset.host.startsWith("quic://", true) -> "DoQ"
                    else -> "DoH"
                }
            Surface(
                modifier =
                    Modifier
                        .fillMaxWidth()
                        .clickable {
                            vm.updateSmartDns(preset.host)
                        },
                shape = RoundedCornerShape(14.dp),
                color =
                    if (selected) {
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                    } else {
                        MaterialTheme.colorScheme.surface
                    },
                border =
                    BorderStroke(
                        width = if (selected) 1.5.dp else 1.dp,
                        color =
                            if (selected) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.outline.copy(alpha = 0.6f)
                            },
                    ),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(8.dp),
                    ) {
                        Text(
                            protoBadge,
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp),
                        )
                    }
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(preset.title, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(preset.description, fontSize = 11.sp, color = RoadShieldMuted, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                    Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        if (ping != null) {
                            Text(
                                text = if (ping.reachable) "${ping.latencyMs} мс" else "×",
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color =
                                    when {
                                        !ping.reachable -> RoadShieldRed
                                        ping.latencyMs < 600 -> RoadShieldGreen
                                        ping.latencyMs < 1300 -> RoadShieldYellow
                                        else -> RoadShieldRed
                                    },
                            )
                            if (ping.detail.contains("AI ✓")) {
                                Surface(
                                    color = RoadShieldGreen.copy(alpha = 0.18f),
                                    shape = RoundedCornerShape(6.dp),
                                ) {
                                    Text(
                                        "AI ✓",
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = RoadShieldGreen,
                                        modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                    )
                                }
                            } else if (ping.detail.contains("CL ✗")) {
                                Surface(
                                    color = RoadShieldYellow.copy(alpha = 0.2f),
                                    shape = RoundedCornerShape(6.dp),
                                ) {
                                    Text(
                                        "CL ✗",
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = RoadShieldYellow,
                                        modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                    )
                                }
                            }
                        }
                        if (selected) {
                            Icon(
                                Icons.Default.Check,
                                contentDescription = "Выбрано",
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(16.dp),
                            )
                        }
                    }
                }
            }
        }

        // Transport Profiles: Wi-Fi vs Mobile (4G/5G/LTE)
        var editingMobile by remember { mutableStateOf(false) }
        val activeTp = if (editingMobile) profile.mobileProfile else profile.wifiProfile
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Профили сети: Wi-Fi и Мобильная", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Text(
                    "Разные настройки MTU, QUIC, IPv4-only и обхода DPI автоматически применяются при смене сети.",
                    fontSize = 10.sp,
                    color = RoadShieldMuted,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                    listOf("auto" to "Авто", "wifi" to "Только Wi-Fi", "mobile" to "Только 4G/5G").forEach { (id, label) ->
                        val active = profile.transportOverride.equals(id, ignoreCase = true)
                        OutlinedButton(
                            onClick = { vm.setTransportOverride(id) },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            border =
                                BorderStroke(
                                    1.dp,
                                    if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                                ),
                        ) {
                            Text(
                                label,
                                fontSize = 10.sp,
                                maxLines = 1,
                                color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                    listOf(false to "Настроить Wi-Fi", true to "Настроить 4G/5G").forEach { (mob, label) ->
                        val sel = editingMobile == mob
                        Button(
                            onClick = { editingMobile = mob },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            colors =
                                ButtonDefaults.buttonColors(
                                    containerColor = if (sel) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceVariant,
                                    contentColor = if (sel) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                                ),
                        ) {
                            Text(label, fontSize = 11.sp, maxLines = 1)
                        }
                    }
                }
                Text("MTU (${activeTp.tunMtu})", fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                    listOf(1280 to "1280 (Безоп.)", 1360 to "1360 (Баланс)", 1400 to "1400 (Макс.)").forEach { (mtu, label) ->
                        val active = activeTp.tunMtu == mtu
                        OutlinedButton(
                            onClick = { vm.updateTransportProfile(editingMobile) { it.copy(tunMtu = mtu) } },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(8.dp),
                            border =
                                BorderStroke(
                                    1.dp,
                                    if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                                ),
                        ) {
                            Text(
                                label,
                                fontSize = 9.sp,
                                maxLines = 1,
                                color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text("Блокировать QUIC (UDP/443 — от зависаний)", modifier = Modifier.weight(1f), fontSize = 11.sp)
                    androidx.compose.material3.Switch(
                        checked = activeTp.blockQuic,
                        onCheckedChange = { v -> vm.updateTransportProfile(editingMobile) { it.copy(blockQuic = v) } },
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text("IPv4-only (убирает IPv6 blackhole)", modifier = Modifier.weight(1f), fontSize = 11.sp)
                    androidx.compose.material3.Switch(
                        checked = activeTp.ipv4OnlyMode,
                        onCheckedChange = { v -> vm.updateTransportProfile(editingMobile) { it.copy(ipv4OnlyMode = v) } },
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text("FakeIP (быстрый DNS 198.18.0.0/15)", modifier = Modifier.weight(1f), fontSize = 11.sp)
                    androidx.compose.material3.Switch(
                        checked = activeTp.fakeIpEnabled,
                        onCheckedChange = { v -> vm.updateTransportProfile(editingMobile) { it.copy(fakeIpEnabled = v) } },
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text("Smart Direct DoT (DNS не виснет на узле)", modifier = Modifier.weight(1f), fontSize = 11.sp)
                    androidx.compose.material3.Switch(
                        checked = activeTp.dnsRoutingMode == com.roadshield.core.network.model.DnsRoutingMode.SMART_DIRECT_DOT,
                        onCheckedChange = { v ->
                            vm.updateTransportProfile(editingMobile) {
                                it.copy(
                                    dnsRoutingMode =
                                        if (v) {
                                            com.roadshield.core.network.model.DnsRoutingMode.SMART_DIRECT_DOT
                                        } else {
                                            com.roadshield.core.network.model.DnsRoutingMode.TUNNELED
                                        },
                                )
                            }
                        },
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text("Strict Route (Huawei — выкл. при сбоях)", modifier = Modifier.weight(1f), fontSize = 11.sp)
                    androidx.compose.material3.Switch(
                        checked = activeTp.strictRoute,
                        onCheckedChange = { v -> vm.updateTransportProfile(editingMobile) { it.copy(strictRoute = v) } },
                    )
                }
                Text("Анти-DPI (TLS Fragment)", fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                    listOf(
                        com.roadshield.core.network.model.TlsFragmentPreset.CLEAN to "Чистый",
                        com.roadshield.core.network.model.TlsFragmentPreset.BALANCED to "Баланс",
                        com.roadshield.core.network.model.TlsFragmentPreset.STRONG to "Жёсткий",
                    ).forEach { (preset, label) ->
                        val active = activeTp.tlsFragmentPreset == preset
                        OutlinedButton(
                            onClick = { vm.updateTransportProfile(editingMobile) { it.copy(tlsFragmentPreset = preset) } },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(8.dp),
                            border =
                                BorderStroke(
                                    1.dp,
                                    if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                                ),
                        ) {
                            Text(
                                label,
                                fontSize = 10.sp,
                                maxLines = 1,
                                color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }
                }
            }
        }

        // Custom DNS & Fallback
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Свой DNS-сервер", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = customDns,
                    onValueChange = { customDns = it },
                    label = { Text("Основной (host, https://, tls://, quic://)", fontSize = 11.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = fallbackDns,
                    onValueChange = { fallbackDns = it },
                    label = { Text("Резервный Fallback DNS", fontSize = 11.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            if (customDns.isNotBlank()) vm.updateSmartDns(customDns.trim())
                            vm.setFallbackDns(fallbackDns.trim())
                        },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text("Сохранить DNS", fontSize = 12.sp)
                    }
                }
            }
        }
    }
}
