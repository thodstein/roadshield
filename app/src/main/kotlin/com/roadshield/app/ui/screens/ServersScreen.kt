package com.roadshield.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldGreen
import com.roadshield.app.ui.theme.RoadShieldMuted
import com.roadshield.app.ui.theme.RoadShieldRed
import com.roadshield.app.ui.theme.RoadShieldYellow
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.core.network.model.CleanServerCatalog
import com.roadshield.core.network.model.OutboundChannel

@Composable
fun ServersScreen(vm: RoadShieldViewModel) {
    val profile by vm.profile.collectAsState()
    val pings by vm.serverPings.collectAsState()
    val busy by vm.busy.collectAsState()
    val message by vm.message.collectAsState()
    var uriInput by remember { mutableStateOf("") }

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

        // Default selection & quick actions
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Активный узел", fontWeight = FontWeight.Bold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { vm.pingAllServers() },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Пинг всех", fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = { vm.scanCloudflareEdgeIps() },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Лучший Edge IP", fontSize = 12.sp)
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(
                        selected = profile.preferredServerTag.isBlank(),
                        onClick = { vm.selectPreferredServer("") },
                        label = { Text("Авто", fontSize = 11.sp) },
                    )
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

        // Clean regional relays over personal Cloudflare Worker
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Чистые региональные серверы (Worker)", fontWeight = FontWeight.Bold)
                Text(
                    "Маршрутизируются через ваш личный Cloudflare Worker с автоматическим каскадом ProxyIP при сбое. Без общего наплыва.",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
                CleanServerCatalog.WORKER_RELAYS.forEach { relay ->
                    val enabled = relay.id in profile.extraWorkerRelays
                    val isSelected = profile.preferredServerTag == relay.outboundTag
                    val ping = pings[relay.outboundTag]
                    Surface(
                        color = if (isSelected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.4f) else MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Surface(
                                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.16f),
                                shape = RoundedCornerShape(8.dp),
                            ) {
                                Text(
                                    relay.region,
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp),
                                )
                            }
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(relay.name, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                Text(relay.description, fontSize = 10.sp, color = RoadShieldMuted)
                            }
                            ping?.let { status ->
                                val color = if (status.reachable) (if (status.latencyMs < 220) RoadShieldGreen else RoadShieldYellow) else RoadShieldRed
                                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(end = 6.dp)) {
                                    Box(Modifier.size(7.dp).clip(CircleShape).background(color))
                                    Spacer(Modifier.width(4.dp))
                                    Text(if (status.reachable) "${status.latencyMs}мс" else "—", fontSize = 11.sp, color = color, fontFamily = FontFamily.Monospace)
                                }
                            }
                            if (enabled) {
                                IconButton(onClick = { vm.selectPreferredServer(relay.outboundTag) }, modifier = Modifier.size(30.dp)) {
                                    Icon(
                                        Icons.Default.Check,
                                        contentDescription = "Выбрать",
                                        tint = if (isSelected) RoadShieldGreen else RoadShieldMuted,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                            }
                            Switch(checked = enabled, onCheckedChange = { vm.toggleWorkerRelay(relay.id) })
                        }
                    }
                }
            }
        }

        // Custom external servers (VLESS Reality, Hysteria2, Trojan, SS, WireGuard)
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Свои серверы (URI / подписка)", fontWeight = FontWeight.Bold)
                Text(
                    "Поддерживаются vless:// (Reality / WS+TLS), hysteria2://, hy2://, trojan://, ss://, wireguard:// (или base64-список).",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
                OutlinedTextField(
                    value = uriInput,
                    onValueChange = { uriInput = it },
                    label = { Text("Вставьте URI или список серверов") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 4,
                )
                Button(
                    onClick = {
                        vm.importServerUris(uriInput)
                        uriInput = ""
                    },
                    enabled = uriInput.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Импортировать")
                }
                if (profile.customServers.isEmpty()) {
                    Text("Пользовательских серверов пока нет.", fontSize = 12.sp, color = RoadShieldMuted)
                }
                profile.customServers.forEach { node ->
                    val ping = pings[node.outboundTag]
                    val isSelected = profile.preferredServerTag == node.outboundTag
                    Surface(
                        color = if (isSelected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.4f) else MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Surface(
                                color = MaterialTheme.colorScheme.secondary.copy(alpha = 0.16f),
                                shape = RoundedCornerShape(6.dp),
                            ) {
                                Text(
                                    node.protocol.badge,
                                    fontSize = 9.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.secondary,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp),
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            Column(Modifier.weight(1f)) {
                                Text(node.name, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                Text("${node.server}:${node.port}", fontSize = 10.sp, color = RoadShieldMuted, fontFamily = FontFamily.Monospace)
                            }
                            ping?.let { status ->
                                val color = if (status.reachable) RoadShieldGreen else RoadShieldRed
                                Text(
                                    if (status.reachable) "${status.latencyMs}мс" else "—",
                                    fontSize = 11.sp,
                                    color = color,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.padding(end = 4.dp),
                                )
                            }
                            IconButton(onClick = { vm.selectPreferredServer(node.outboundTag) }, modifier = Modifier.size(30.dp)) {
                                Icon(
                                    Icons.Default.Check,
                                    contentDescription = "Выбрать",
                                    tint = if (isSelected) RoadShieldGreen else RoadShieldMuted,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                            Switch(checked = node.enabled, onCheckedChange = { vm.toggleCustomServer(node.id, it) })
                            IconButton(onClick = { vm.removeCustomServer(node.id) }, modifier = Modifier.size(30.dp)) {
                                Icon(Icons.Default.Delete, contentDescription = "Удалить", tint = RoadShieldRed, modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                }
            }
        }

        // WARP section
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("WARP + AmneziaWG (UDP)", fontWeight = FontWeight.Bold)
                val warp = profile.warp
                val warpPing = pings[OutboundChannel.WARP.outboundTag]
                Text(
                    "Статус: ${if (warp.privateKey.isBlank()) "не зарегистрирован" else "ключи в Keystore"} • ${warp.server}:${warp.serverPort}" +
                        (warpPing?.let { if (it.reachable) " • ${it.latencyMs} мс" else " • UDP недоступен" } ?: ""),
                    fontSize = 12.sp,
                    color = RoadShieldMuted,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.registerWarp() }, enabled = !busy, modifier = Modifier.weight(1f)) {
                        Text("Новый WARP", fontSize = 11.sp)
                    }
                    OutlinedButton(onClick = { vm.scanEndpoints() }, enabled = !busy, modifier = Modifier.weight(1f)) {
                        Text("Сканер UDP", fontSize = 11.sp)
                    }
                    OutlinedButton(onClick = { vm.regeneratePreset() }, enabled = !busy, modifier = Modifier.weight(1f)) {
                        Text("Пресет", fontSize = 11.sp)
                    }
                }
            }
        }
    }
}
