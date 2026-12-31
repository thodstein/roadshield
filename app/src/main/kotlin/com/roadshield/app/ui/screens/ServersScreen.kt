package com.roadshield.app.ui.screens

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
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldAccent
import com.roadshield.app.ui.theme.RoadShieldGreen
import com.roadshield.app.ui.theme.RoadShieldMuted
import com.roadshield.app.ui.theme.RoadShieldRed
import com.roadshield.app.ui.theme.RoadShieldYellow
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.core.network.model.CleanServerCatalog
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.ServerProtocol
import com.roadshield.core.network.model.ServerQualityScorer
import com.roadshield.core.network.model.ServerUriParser

private fun regionFlag(code: String): String {
    val clean = code.trim().uppercase()
    if (clean.length != 2 || clean.any { it !in 'A'..'Z' }) return "🌐"
    val first = Character.toChars(127397 + clean[0].code)
    val second = Character.toChars(127397 + clean[1].code)
    return String(first) + String(second)
}

@Composable
fun ServersScreen(vm: RoadShieldViewModel) {
    val profile by vm.profile.collectAsState()
    val pings by vm.serverPings.collectAsState()
    val busy by vm.busy.collectAsState()
    val message by vm.message.collectAsState()
    val context = LocalContext.current
    var uriInput by remember { mutableStateOf("") }
    var customSubUrl by remember { mutableStateOf("") }
    var dpiResistantOnly by remember { mutableStateOf(true) }
    var selectedFeeds by remember {
        mutableStateOf(CleanServerCatalog.SUBSCRIPTION_SOURCES.map { it.id }.toSet())
    }
    var showWorkerRelays by remember { mutableStateOf(false) }
    var showFeedPicker by remember { mutableStateOf(false) }
    var qrNode by remember { mutableStateOf<com.roadshield.core.network.model.CustomServerNode?>(null) }
    var showRelayWizard by remember { mutableStateOf(false) }
    var relayMode by remember { mutableStateOf("deno") }
    var relayUuid by remember {
        mutableStateOf(
            java.util.UUID
                .randomUUID()
                .toString(),
        )
    }
    var relayHost by remember { mutableStateOf("") }
    var relayUser by remember { mutableStateOf("root") }
    var relayPass by remember { mutableStateOf("") }
    var relayPort by remember { mutableStateOf("22") }
    var serverSearch by remember { mutableStateOf("") }
    var protoFilter by remember { mutableStateOf("all") }
    var sortMode by remember { mutableStateOf("pinned") }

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
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(text, modifier = Modifier.weight(1f), fontSize = 12.sp)
                    TextButton(onClick = { vm.clearMessage() }) { Text("OK") }
                }
            }
        }

        // Hero: Smart Quality Discovery
        RsCard(
            modifier = Modifier.fillMaxWidth(),
            borderColor = RoadShieldAccent.copy(alpha = 0.45f),
        ) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.Star, contentDescription = null, tint = RoadShieldAccent, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Умный подбор серверов", fontWeight = FontWeight.Bold, fontSize = 15.sp)
                }
                Text(
                    "Автоматический отбор живых VLESS Reality / Hysteria2 / Trojan узлов с оценкой качества (S/A/B) и защитой от перегруженных или карантинных IP.",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Только DPI-стойкие", modifier = Modifier.weight(1f), fontSize = 11.sp)
                    Switch(checked = dpiResistantOnly, onCheckedChange = { dpiResistantOnly = it })
                    TextButton(onClick = { showFeedPicker = !showFeedPicker }) {
                        Text(
                            "Источники (${selectedFeeds.size}) ${if (showFeedPicker) "▴" else "▾"}",
                            fontSize = 11.sp,
                        )
                    }
                }
                if (showFeedPicker) {
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        CleanServerCatalog.SUBSCRIPTION_SOURCES.forEach { src ->
                            val active = src.id in selectedFeeds
                            FilterChip(
                                selected = active,
                                onClick = {
                                    selectedFeeds = if (active) selectedFeeds - src.id else selectedFeeds + src.id
                                },
                                label = { Text(src.name, fontSize = 10.sp) },
                            )
                        }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            vm.discoverQualityServers(
                                feedIds = selectedFeeds.toList(),
                                customSubUrl = customSubUrl,
                                dpiResistantOnly = dpiResistantOnly,
                            )
                        },
                        enabled = !busy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Найти рабочие", fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = { vm.pingAllServers() },
                        enabled = !busy,
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Пинг", fontSize = 12.sp)
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(
                        selected = profile.preferredServerTag.isBlank() || profile.preferredServerTag == "auto",
                        onClick = { vm.selectPreferredServer("auto") },
                        label = { Text("Авто (urltest)", fontSize = 11.sp) },
                    )
                    OutlinedButton(
                        onClick = { vm.vetServersViaClashApi() },
                        enabled = !busy,
                    ) {
                        Text("Тест HF", fontSize = 11.sp)
                    }
                    OutlinedButton(
                        onClick = { vm.cleanDeadServers() },
                        enabled = !busy,
                    ) {
                        Text("Очистить", fontSize = 11.sp)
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

        // Custom verified servers list
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val filteredNodes =
                    profile.customServers
                        .filter { node ->
                            val q = serverSearch.trim()
                            val matchesText =
                                q.isEmpty() ||
                                    node.name.contains(q, true) ||
                                    node.server.contains(q, true) ||
                                    node.region.contains(q, true)
                            val matchesProto =
                                when (protoFilter) {
                                    "reality" -> node.protocol == ServerProtocol.VLESS_REALITY
                                    "hy2" -> node.protocol == ServerProtocol.HYSTERIA2 || node.protocol == ServerProtocol.TUIC
                                    "ws" -> node.protocol == ServerProtocol.VLESS_WS
                                    "trojan" -> node.protocol == ServerProtocol.TROJAN
                                    else -> true
                                }
                            matchesText && matchesProto
                        }.let { list ->
                            when (sortMode) {
                                "ping" ->
                                    list.sortedBy { n ->
                                        val p = pings[n.outboundTag]?.takeIf { it.reachable }?.latencyMs ?: n.lastLatencyMs
                                        if (p > 0) p else Long.MAX_VALUE
                                    }
                                "score" -> list.sortedByDescending { it.qualityScore }
                                else ->
                                    list.sortedWith(
                                        compareByDescending<com.roadshield.core.network.model.CustomServerNode> {
                                            it.pinned
                                        }.thenByDescending { it.qualityScore },
                                    )
                            }
                        }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Проверенные и свои серверы", fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    Text("${filteredNodes.size}/${profile.customServers.size}", fontSize = 11.sp, color = RoadShieldMuted)
                }
                OutlinedTextField(
                    value = serverSearch,
                    onValueChange = { serverSearch = it },
                    label = { Text("Поиск (имя, IP, DE/NL/FI)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    listOf("all" to "Все", "reality" to "REALITY", "hy2" to "HY2/TUIC", "ws" to "WS+TLS", "trojan" to "Trojan").forEach { (id, lbl) ->
                        FilterChip(selected = protoFilter == id, onClick = { protoFilter = id }, label = { Text(lbl, fontSize = 10.sp) })
                    }
                    listOf("pinned" to "★", "score" to "Рейтинг", "ping" to "Пинг").forEach { (id, lbl) ->
                        FilterChip(selected = sortMode == id, onClick = { sortMode = id }, label = { Text(lbl, fontSize = 10.sp) })
                    }
                }
                if (filteredNodes.isEmpty()) {
                    Text(
                        if (profile.customServers.isEmpty()) {
                            "Нажмите «Найти лучшие» выше или вставьте свой vless:// / hysteria2:// / trojan:// / wireguard:// ниже."
                        } else {
                            "По текущему фильтру серверы не найдены."
                        },
                        fontSize = 12.sp,
                        color = RoadShieldMuted,
                    )
                }
                filteredNodes.forEach { node ->
                    val ping = pings[node.outboundTag]
                    val latency = ping?.takeIf { it.reachable }?.latencyMs ?: node.lastLatencyMs
                    val score = if (node.qualityScore > 0) node.qualityScore else ServerQualityScorer.score(node, latency)
                    val tier = ServerQualityScorer.tier(score)
                    val tierColor =
                        when (tier) {
                            "S" -> RoadShieldGreen
                            "A" -> RoadShieldAccent
                            "B" -> RoadShieldYellow
                            else -> RoadShieldMuted
                        }
                    val isSelected = profile.preferredServerTag == node.outboundTag
                    Surface(
                        color =
                            if (isSelected) {
                                MaterialTheme.colorScheme.primaryContainer.copy(
                                    alpha = 0.42f,
                                )
                            } else {
                                MaterialTheme.colorScheme.surfaceVariant
                            },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth().clickable { vm.selectPreferredServer(node.outboundTag) },
                    ) {
                        Column(
                            Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Surface(color = tierColor.copy(alpha = 0.2f), shape = RoundedCornerShape(6.dp)) {
                                    Text(
                                        tier,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = tierColor,
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                    )
                                }
                                Spacer(Modifier.width(6.dp))
                                Surface(color = MaterialTheme.colorScheme.secondary.copy(alpha = 0.16f), shape = RoundedCornerShape(6.dp)) {
                                    Text(
                                        when {
                                            node.grpcServiceName.isNotBlank() -> "REALITY gRPC"
                                            node.httpUpgrade -> "HTTPUPGRADE"
                                            else -> node.protocol.badge
                                        },
                                        fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.secondary,
                                        modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp),
                                    )
                                }
                                if (node.region.isNotBlank()) {
                                    Spacer(Modifier.width(4.dp))
                                    Text(
                                        "${regionFlag(node.region)} ${node.region}",
                                        fontSize = 10.sp,
                                        color = RoadShieldMuted,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                }
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    node.name,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                if (latency >= 0) {
                                    val lColor =
                                        if (latency <
                                            150
                                        ) {
                                            RoadShieldGreen
                                        } else if (latency < 300) {
                                            RoadShieldYellow
                                        } else {
                                            RoadShieldRed
                                        }
                                    Text(
                                        "${latency}мс",
                                        fontSize = 10.sp,
                                        color = lColor,
                                        fontFamily = FontFamily.Monospace,
                                    )
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    "${node.server}:${node.port}",
                                    fontSize = 10.sp,
                                    color = RoadShieldMuted,
                                    fontFamily = FontFamily.Monospace,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                if (node.verifiedHf) MiniBadge("HF")
                                if (node.verifiedClaude) MiniBadge("Claude")
                                if (node.verifiedTelegram) MiniBadge("TG")
                                if (node.verifiedYoutube) MiniBadge("YT")
                                TextButton(
                                    onClick = { qrNode = node },
                                    modifier = Modifier.padding(end = 2.dp),
                                ) {
                                    Text("QR", fontSize = 10.sp)
                                }
                                IconButton(onClick = { vm.togglePinServer(node.id) }, modifier = Modifier.size(28.dp)) {
                                    Icon(
                                        Icons.Default.Star,
                                        contentDescription = if (node.pinned) "Открепить" else "Закрепить",
                                        tint = if (node.pinned) RoadShieldYellow else RoadShieldMuted,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                                if (isSelected) {
                                    Surface(
                                        color = RoadShieldGreen.copy(alpha = 0.22f),
                                        shape = RoundedCornerShape(6.dp),
                                        modifier = Modifier.padding(end = 4.dp),
                                    ) {
                                        Text(
                                            "Активен",
                                            fontSize = 9.sp,
                                            fontWeight = FontWeight.Bold,
                                            color = RoadShieldGreen,
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                        )
                                    }
                                } else {
                                    IconButton(onClick = { vm.selectPreferredServer(node.outboundTag) }, modifier = Modifier.size(28.dp)) {
                                        Icon(
                                            Icons.Default.Check,
                                            contentDescription = "Выбрать",
                                            tint = RoadShieldMuted,
                                            modifier = Modifier.size(16.dp),
                                        )
                                    }
                                }
                                Switch(checked = node.enabled, onCheckedChange = { vm.toggleCustomServer(node.id, it) })
                                IconButton(onClick = { vm.removeCustomServer(node.id) }, modifier = Modifier.size(28.dp)) {
                                    Icon(
                                        Icons.Default.Delete,
                                        contentDescription = "Удалить",
                                        tint = RoadShieldRed,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // Import URI / Custom Subscription
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Импорт URI или своей подписки", fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = uriInput,
                    onValueChange = { uriInput = it },
                    label = { Text("vless://, hy2://, tuic://, trojan://, ss://, wg://, socks5://, ssh://") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 4,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = {
                            val cm = context.getSystemService(android.content.ClipboardManager::class.java)
                            val pasted =
                                cm
                                    ?.primaryClip
                                    ?.getItemAt(0)
                                    ?.coerceToText(context)
                                    ?.toString()
                                    .orEmpty()
                                    .trim()
                            if (pasted.isNotEmpty()) {
                                uriInput = pasted
                                vm.importServerUris(pasted)
                            } else {
                                vm.showMessage("Буфер обмена пуст")
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Вставить из буфера", fontSize = 11.sp)
                    }
                    Button(
                        onClick = {
                            vm.importServerUris(uriInput)
                            uriInput = ""
                        },
                        enabled = uriInput.isNotBlank(),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Импорт", fontSize = 11.sp)
                    }
                }
                OutlinedTextField(
                    value = customSubUrl,
                    onValueChange = { customSubUrl = it },
                    label = { Text("URL подписки https:// (опционально)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                if (customSubUrl.isNotBlank()) {
                    OutlinedButton(
                        onClick = {
                            vm.addSubscriptionUrl(customSubUrl)
                            vm.discoverQualityServers(emptyList(), customSubUrl = customSubUrl, dpiResistantOnly = dpiResistantOnly)
                            customSubUrl = ""
                        },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Сохранить и загрузить подписку", fontSize = 12.sp)
                    }
                }
                if (profile.subscriptionUrls.isNotEmpty()) {
                    Text("Сохранённые подписки (${profile.subscriptionUrls.size})", fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    profile.subscriptionUrls.forEach { savedUrl ->
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                            Text(
                                savedUrl,
                                fontSize = 10.sp,
                                color = RoadShieldMuted,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            TextButton(
                                onClick = {
                                    vm.discoverQualityServers(
                                        emptyList(),
                                        customSubUrl = savedUrl,
                                        dpiResistantOnly = dpiResistantOnly,
                                    )
                                },
                            ) {
                                Text("↻", fontSize = 12.sp)
                            }
                            TextButton(onClick = { vm.removeSubscriptionUrl(savedUrl) }) {
                                Text("✕", fontSize = 12.sp, color = RoadShieldRed)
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

        // Collapsible Private Relay Wizard (without Cloudflare)
        RsCard(modifier = Modifier.fillMaxWidth(), borderColor = RoadShieldAccent.copy(alpha = 0.35f)) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Мастер личного релея (без Cloudflare)",
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { showRelayWizard = !showRelayWizard }) {
                        Text(if (showRelayWizard) "Скрыть" else "Открыть", fontSize = 11.sp)
                    }
                }
                if (showRelayWizard) {
                    val copyText: (String, String) -> Unit = { value, label ->
                        val cm = context.getSystemService(android.content.ClipboardManager::class.java)
                        cm?.setPrimaryClip(android.content.ClipData.newPlainText(label, value))
                        vm.showMessage("$label скопирован")
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                        listOf("deno" to "Deno Deploy", "vps" to "VPS Reality", "ssh" to "SSH").forEach { (id, lbl) ->
                            FilterChip(
                                selected = relayMode == id,
                                onClick = { relayMode = id },
                                label = { Text(lbl, fontSize = 10.sp) },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                    when (relayMode) {
                        "deno" -> {
                            val cleanHost = relayHost.trim().ifBlank { "<PROJECT>.deno.dev" }
                            val denoUri = "vless://$relayUuid@$cleanHost:443?encryption=none&security=tls&sni=$cleanHost&type=ws&host=$cleanHost&path=/&fp=chrome#Deno-Relay"
                            Text(
                                "1. Создайте проект на dash.deno.com и вставьте scripts/deploy-independent-relay/deno-vless.ts.",
                                fontSize = 11.sp,
                                color = RoadShieldMuted,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(
                                    value = relayUuid,
                                    onValueChange = {},
                                    readOnly = true,
                                    label = { Text("UUID") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                                OutlinedButton(onClick = {
                                    relayUuid =
                                        java.util.UUID
                                            .randomUUID()
                                            .toString()
                                }) {
                                    Text("Новый", fontSize = 10.sp)
                                }
                            }
                            OutlinedTextField(
                                value = relayHost,
                                onValueChange = { relayHost = it },
                                label = { Text("Домен (например my-relay.deno.dev)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Text(denoUri, fontSize = 9.sp, fontFamily = FontFamily.Monospace, color = RoadShieldMuted)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                OutlinedButton(onClick = { copyText(denoUri, "VLESS URI") }, modifier = Modifier.weight(1f)) {
                                    Text("Копировать URI", fontSize = 11.sp)
                                }
                                Button(
                                    onClick = {
                                        vm.importServerUris(denoUri)
                                        showRelayWizard = false
                                    },
                                    enabled = relayHost.isNotBlank(),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("Импортировать", fontSize = 11.sp)
                                }
                            }
                        }
                        "vps" -> {
                            val vpsCmd = "sudo bash vps-reality-setup.sh www.microsoft.com 443 RoadShield-VPS"
                            Text(
                                "Самый устойчивый к ТСПУ вариант на любом Ubuntu/Debian VPS. Скопируйте scripts/deploy-independent-relay/vps-reality-setup.sh и выполните:",
                                fontSize = 11.sp,
                                color = RoadShieldMuted,
                            )
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                shape = RoundedCornerShape(8.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(vpsCmd, fontSize = 10.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(10.dp))
                            }
                            Button(onClick = { copyText(vpsCmd, "Команда VPS") }, modifier = Modifier.fillMaxWidth()) {
                                Text("Копировать команду", fontSize = 11.sp)
                            }
                        }
                        "ssh" -> {
                            val cleanHost = relayHost.trim().ifBlank { "<SERVER_IP>" }
                            val encodedUser = java.net.URLEncoder.encode(relayUser, "UTF-8")
                            val encodedPass = java.net.URLEncoder.encode(relayPass, "UTF-8")
                            val sshUri = "ssh://$encodedUser:$encodedPass@$cleanHost:${relayPort.ifBlank { "22" }}#My-SSH-Tunnel"
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedTextField(
                                    value = relayHost,
                                    onValueChange = { relayHost = it },
                                    label = { Text("IP / хост") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                                OutlinedTextField(
                                    value = relayPort,
                                    onValueChange = { v -> relayPort = v.filter(Char::isDigit).take(5) },
                                    label = { Text("Порт") },
                                    singleLine = true,
                                    modifier = Modifier.width(84.dp),
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedTextField(
                                    value = relayUser,
                                    onValueChange = { relayUser = it },
                                    label = { Text("Логин") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                                OutlinedTextField(
                                    value = relayPass,
                                    onValueChange = { relayPass = it },
                                    label = { Text("Пароль") },
                                    singleLine = true,
                                    visualTransformation =
                                        androidx.compose.ui.text.input
                                            .PasswordVisualTransformation(),
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                OutlinedButton(onClick = { copyText(sshUri, "SSH URI") }, modifier = Modifier.weight(1f)) {
                                    Text("Копировать URI", fontSize = 11.sp)
                                }
                                Button(
                                    onClick = {
                                        vm.importServerUris(sshUri)
                                        showRelayWizard = false
                                    },
                                    enabled = relayHost.isNotBlank() && relayUser.isNotBlank() && relayPass.isNotEmpty(),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text("Импортировать", fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Collapsible Cloudflare Worker Relays & Edge IP section
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Cloudflare Worker релеи (резерв)", fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    TextButton(onClick = { showWorkerRelays = !showWorkerRelays }) {
                        Text(if (showWorkerRelays) "Скрыть" else "Показать", fontSize = 11.sp)
                    }
                }
                if (showWorkerRelays) {
                    OutlinedButton(
                        onClick = { vm.scanCloudflareEdgeIps() },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Найти лучший Cloudflare Edge IP", fontSize = 12.sp)
                    }
                    CleanServerCatalog.WORKER_RELAYS.forEach { relay ->
                        val enabled = relay.id in profile.extraWorkerRelays
                        val isSelected = profile.preferredServerTag == relay.outboundTag
                        val ping = pings[relay.outboundTag]
                        Surface(
                            color =
                                if (isSelected) {
                                    MaterialTheme.colorScheme.primaryContainer.copy(
                                        alpha = 0.4f,
                                    )
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant
                                },
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(relay.region, fontSize = 10.sp, fontWeight = FontWeight.Bold, color = RoadShieldAccent)
                                Spacer(Modifier.width(8.dp))
                                Column(Modifier.weight(1f)) {
                                    Text(relay.name, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                    Text(relay.description, fontSize = 10.sp, color = RoadShieldMuted)
                                }
                                ping?.let { status ->
                                    val color = if (status.reachable) RoadShieldGreen else RoadShieldRed
                                    Box(Modifier.size(7.dp).clip(CircleShape).background(color))
                                    Spacer(Modifier.width(4.dp))
                                }
                                Switch(checked = enabled, onCheckedChange = { vm.toggleWorkerRelay(relay.id) })
                            }
                        }
                    }
                }
            }
        }
    }

    qrNode?.let { node ->
        val shareUri = remember(node) { ServerUriParser.toShareUri(node) }
        AlertDialog(
            onDismissRequest = { qrNode = null },
            title = { Text(node.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    com.roadshield.app.ui.components
                        .QrCodeCard(payload = shareUri)
                    Text("${node.server}:${node.port}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = RoadShieldMuted)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val cm = context.getSystemService(android.content.ClipboardManager::class.java)
                    cm?.setPrimaryClip(android.content.ClipData.newPlainText("RoadShield URI", shareUri))
                    vm.showMessage("URI скопирован: ${node.name}")
                }) {
                    Text("Копировать URI")
                }
            },
            dismissButton = {
                TextButton(onClick = { qrNode = null }) { Text("Закрыть") }
            },
        )
    }
}

@Composable
private fun MiniBadge(label: String) {
    Surface(
        color = RoadShieldGreen.copy(alpha = 0.16f),
        shape = RoundedCornerShape(5.dp),
        modifier = Modifier.padding(end = 3.dp),
    ) {
        Text(
            label,
            fontSize = 8.sp,
            fontWeight = FontWeight.Bold,
            color = RoadShieldGreen,
            modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
        )
    }
}
