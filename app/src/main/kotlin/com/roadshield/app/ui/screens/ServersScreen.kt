package com.roadshield.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.components.LocationsCard
import com.roadshield.app.ui.components.QrCodeCard
import com.roadshield.app.ui.components.RsBadge
import com.roadshield.app.ui.components.RsDivider
import com.roadshield.app.ui.components.RsEmptyState
import com.roadshield.app.ui.components.RsField
import com.roadshield.app.ui.components.RsMetricTile
import com.roadshield.app.ui.components.RsPrimaryButton
import com.roadshield.app.ui.components.RsSection
import com.roadshield.app.ui.components.RsSegmented
import com.roadshield.app.ui.components.RsToggleRow
import com.roadshield.app.ui.components.RsTone
import com.roadshield.app.ui.components.foreground
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.app.ui.theme.RsTokens
import com.roadshield.core.network.model.CleanServerCatalog
import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.ServerProtocol
import com.roadshield.core.network.model.ServerQualityScorer
import com.roadshield.core.network.model.ServerUriParser
import com.roadshield.core.network.model.VpnLocationCatalog
import com.roadshield.app.i18n.AppText as Text

// ---------------------------------------------------------------------------
// Локальные утилиты отображения
// ---------------------------------------------------------------------------

private fun regionFlag(code: String): String {
    val clean = code.trim().uppercase()
    if (clean.length != 2 || clean.any { it !in 'A'..'Z' }) return "🌐"
    val first = Character.toChars(127397 + clean[0].code)
    val second = Character.toChars(127397 + clean[1].code)
    return String(first) + String(second)
}

@Composable
private fun tierTone(tier: String): RsTone =
    when (tier) {
        "S" -> RsTone.Success
        "A" -> RsTone.Primary
        "B" -> RsTone.Warning
        else -> RsTone.Neutral
    }

@Composable
private fun latencyTone(latency: Long): RsTone =
    when {
        latency < 0 -> RsTone.Neutral
        latency < 150 -> RsTone.Success
        latency < 300 -> RsTone.Warning
        else -> RsTone.Danger
    }

private fun protocolBadge(node: CustomServerNode): String =
    when {
        node.grpcServiceName.isNotBlank() -> "REALITY gRPC"
        node.httpUpgrade -> "HTTPUPGRADE"
        node.protocol == ServerProtocol.WIREGUARD && node.wgPreset != null -> "AWG"
        else -> node.protocol.badge
    }

// ---------------------------------------------------------------------------
// Экран «Серверы»
// ---------------------------------------------------------------------------

@Composable
fun ServersScreen(vm: RoadShieldViewModel) {
    val profile by vm.profile.collectAsState()
    val pings by vm.serverPings.collectAsState()
    val busy by vm.busy.collectAsState()
    val message by vm.message.collectAsState()
    val context = LocalContext.current

    var uriInput by remember { mutableStateOf("") }
    var customSubUrl by remember { mutableStateOf("") }
    var panelBaseUrl by remember { mutableStateOf("") }
    var panelToken by remember { mutableStateOf("") }
    val panelBuiltUrl =
        remember(panelBaseUrl, panelToken) {
            val input = panelBaseUrl.trim()
            if (input.isEmpty()) {
                null
            } else if (panelToken.isBlank()) {
                com.roadshield.core.network.model.PanelSubscription
                    .normalizeInput(input)
                    ?.takeIf {
                        com.roadshield.core.network.model.PanelSubscription
                            .isSubscriptionUrl(it)
                    }
            } else {
                com.roadshield.core.network.model.PanelSubscription
                    .buildFromPanel(input, panelToken)
            }
        }
    var dpiResistantOnly by remember { mutableStateOf(true) }
    var selectedFeeds by remember {
        mutableStateOf(CleanServerCatalog.SUBSCRIPTION_SOURCES.map { it.id }.toSet())
    }
    var qrNode by remember { mutableStateOf<CustomServerNode?>(null) }
    var serverSearch by remember { mutableStateOf("") }
    var protoFilter by remember { mutableStateOf("all") }
    var sortMode by remember { mutableStateOf("pinned") }

    val allFeeds = CleanServerCatalog.SUBSCRIPTION_SOURCES

    val filteredNodes =
        profile.customServers
            .filter { node ->
                val q = serverSearch.trim()
                val matchesText =
                    q.isEmpty() ||
                        node.name.contains(q, true) ||
                        node.server.contains(q, true) ||
                        node.region.contains(q, true) ||
                        node.countryCode.contains(q, true)
                val matchesProto =
                    when (protoFilter) {
                        "reality" -> node.protocol == ServerProtocol.VLESS_REALITY
                        "hy2" ->
                            node.protocol == ServerProtocol.HYSTERIA2 ||
                                node.protocol == ServerProtocol.TUIC
                        "ws" -> node.protocol == ServerProtocol.VLESS_WS
                        "trojan" -> node.protocol == ServerProtocol.TROJAN
                        else -> true
                    }
                matchesText && matchesProto
            }.let { list ->
                when (sortMode) {
                    "ping" ->
                        list.sortedBy { n ->
                            val p =
                                pings[n.outboundTag]?.takeIf { it.reachable }?.latencyMs
                                    ?: n.lastLatencyMs
                            if (p > 0) p else Long.MAX_VALUE
                        }
                    "score" -> list.sortedByDescending { it.qualityScore }
                    else ->
                        list.sortedWith(
                            compareByDescending<CustomServerNode> { it.pinned }
                                .thenByDescending { it.qualityScore },
                        )
                }
            }

    val reachableNodes =
        profile.customServers.count { pings[it.outboundTag]?.reachable == true }

    val locationStatuses =
        remember(profile.customServers, pings) {
            VpnLocationCatalog.resolve(profile.customServers) { node ->
                pings[node.outboundTag]
                    ?.latencyMs
                    ?.takeIf { it >= 0 }
                    ?: node.lastLatencyMs.takeIf { it > 0 }
            }
        }

    val copyToClipboard: (String, String) -> Unit = { value, label ->
        val cm = context.getSystemService(android.content.ClipboardManager::class.java)
        cm?.setPrimaryClip(android.content.ClipData.newPlainText(label, value))
        vm.showMessage("$label скопирован")
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 10.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        message?.let { text ->
            item(key = "servers-message") {
                ServerMessageBanner(text = text, onDismiss = { vm.clearMessage() })
            }
        }

        item(key = "servers-hero") {
            ServersHeroCard(
                busy = busy,
                dpiOnly = dpiResistantOnly,
                onDpiChange = { dpiResistantOnly = it },
                nodeCount = profile.customServers.size,
                reachableCount = reachableNodes,
                feedsSelected = selectedFeeds.size,
                feedsTotal = allFeeds.size,
                onDiscover = {
                    vm.discoverQualityServers(
                        feedIds = selectedFeeds.toList(),
                        customSubUrl = customSubUrl,
                        dpiResistantOnly = dpiResistantOnly,
                    )
                },
                onPingAll = { vm.pingAllServers() },
                onVet = { vm.vetServersViaClashApi() },
                onClean = { vm.cleanDeadServers() },
                onAutoPick = { vm.autoPickFastestServer() },
            )
        }

        item(key = "servers-feeds") {
            FeedSourcesCard(
                selected = selectedFeeds,
                onToggle = { id ->
                    selectedFeeds =
                        if (id in selectedFeeds) selectedFeeds - id else selectedFeeds + id
                },
                onSelectAll = { selectedFeeds = allFeeds.map { it.id }.toSet() },
                onClear = { selectedFeeds = emptySet() },
            )
        }

        item(key = "servers-channel") {
            DefaultChannelCard(
                preferredTag = profile.preferredServerTag,
                hasWarp = profile.hasValidWarp(),
                hasWorker = profile.hasValidWorker(),
                onSelect = { vm.selectPreferredServer(it) },
            )
        }

        item(key = "servers-filters") {
            ServerFilterCard(
                query = serverSearch,
                onQueryChange = { serverSearch = it },
                protoFilter = protoFilter,
                onProtoChange = { protoFilter = it },
                sortMode = sortMode,
                onSortChange = { sortMode = it },
            )
        }

        item(key = "servers-locations") {
            LocationsCard(
                locations = locationStatuses,
                selectedTag = profile.preferredServerTag,
                busy = busy,
                onSelect = { vm.selectPreferredServer(it) },
                onRefresh = {
                    vm.discoverQualityServers(
                        feedIds = selectedFeeds.toList(),
                        customSubUrl = customSubUrl,
                        dpiResistantOnly = dpiResistantOnly,
                        maxKeep = 20,
                    )
                },
            )
        }

        item(key = "servers-list-header") {
            Row(
                modifier = Modifier.fillMaxWidth().padding(top = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Мои серверы",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.weight(1f),
                )
                RsBadge(
                    text = "${filteredNodes.size} / ${profile.customServers.size}",
                    tone = RsTone.Neutral,
                )
            }
        }

        if (profile.customServers.isEmpty()) {
            item(key = "servers-empty") {
                RsCard(modifier = Modifier.fillMaxWidth()) {
                    RsEmptyState(
                        icon = Icons.Default.Star,
                        title = "Серверов пока нет",
                        body =
                            "Запустите умный подбор — приложение проверит публичные фиды и оставит живые узлы с оценкой качества. " +
                                "Или вставьте свой vless://, hysteria2://, tuic://, trojan://, ss://, wg://, socks5:// либо ssh:// ниже.",
                        actionText = if (busy) "Подбор идёт…" else "Подобрать автоматически",
                        onAction =
                            if (busy) {
                                null
                            } else {
                                {
                                    vm.discoverQualityServers(
                                        feedIds = selectedFeeds.toList(),
                                        customSubUrl = customSubUrl,
                                        dpiResistantOnly = dpiResistantOnly,
                                    )
                                }
                            },
                    )
                }
            }
        } else if (filteredNodes.isEmpty()) {
            item(key = "servers-filtered-empty") {
                RsCard(modifier = Modifier.fillMaxWidth()) {
                    RsEmptyState(
                        icon = Icons.Default.Search,
                        title = "По фильтру ничего не найдено",
                        body = "Измените поисковый запрос, протокол или сбросьте сортировку и фильтры.",
                        actionText = "Сбросить фильтры",
                        onAction = {
                            serverSearch = ""
                            protoFilter = "all"
                            sortMode = "pinned"
                        },
                    )
                }
            }
        } else {
            items(items = filteredNodes, key = { it.id }) { node ->
                val ping = pings[node.outboundTag]
                val latency =
                    ping?.takeIf { it.reachable }?.latencyMs ?: node.lastLatencyMs
                val score =
                    if (node.qualityScore > 0) {
                        node.qualityScore
                    } else {
                        ServerQualityScorer.score(node, latency)
                    }
                val tier = ServerQualityScorer.tier(score)
                ServerNodeCard(
                    node = node,
                    latency = latency,
                    score = score,
                    tier = tier,
                    selected = profile.preferredServerTag == node.outboundTag,
                    onSelect = { vm.selectPreferredServer(node.outboundTag) },
                    onPin = { vm.togglePinServer(node.id) },
                    onToggleEnabled = { vm.toggleCustomServer(node.id, it) },
                    onDelete = { vm.removeCustomServer(node.id) },
                    onQr = { qrNode = node },
                )
            }
        }

        item(key = "servers-import") {
            ImportServersCard(
                uriInput = uriInput,
                onUriChange = { uriInput = it },
                customSubUrl = customSubUrl,
                onCustomSubUrlChange = { customSubUrl = it },
                busy = busy,
                subscriptionUrls = profile.subscriptionUrls,
                dpiOnly = dpiResistantOnly,
                onPaste = { pasted ->
                    if (pasted.isNotEmpty()) {
                        uriInput = pasted
                        vm.importServerUris(pasted)
                    } else {
                        vm.showMessage("Буфер обмена пуст")
                    }
                },
                onImport = {
                    vm.importServerUris(uriInput)
                    uriInput = ""
                },
                onSaveSubscription = {
                    vm.addSubscriptionUrl(customSubUrl)
                    vm.discoverQualityServers(
                        emptyList(),
                        customSubUrl = customSubUrl,
                        dpiResistantOnly = dpiResistantOnly,
                    )
                    customSubUrl = ""
                },
                onRefreshSubscription = { url ->
                    vm.discoverQualityServers(
                        emptyList(),
                        customSubUrl = url,
                        dpiResistantOnly = dpiResistantOnly,
                    )
                },
                onRemoveSubscription = { vm.removeSubscriptionUrl(it) },
                panelBaseUrl = panelBaseUrl,
                onPanelBaseUrlChange = { panelBaseUrl = it },
                panelToken = panelToken,
                onPanelTokenChange = { panelToken = it },
                panelBuiltUrl = panelBuiltUrl,
                onLoadPanelSubscription = {
                    panelBuiltUrl?.let { url ->
                        vm.addSubscriptionUrl(url)
                        vm.discoverQualityServers(
                            emptyList(),
                            customSubUrl = url,
                            dpiResistantOnly = dpiResistantOnly,
                        )
                        panelBaseUrl = ""
                        panelToken = ""
                    }
                },
            )
        }

        item(key = "servers-warp") {
            WarpChannelCard(
                warp = profile.warp,
                warpPing = pings[OutboundChannel.WARP.outboundTag],
                busy = busy,
                onRegister = { vm.registerWarp() },
                onScan = { vm.scanEndpoints() },
                onRegenerate = { vm.regeneratePreset() },
            )
        }

        item(key = "servers-relay-wizard") {
            RelayWizardCard(vm = vm, onCopy = copyToClipboard)
        }

        item(key = "servers-worker") {
            WorkerRelaysCard(
                relays = CleanServerCatalog.WORKER_RELAYS,
                enabledRelayIds = profile.extraWorkerRelays,
                preferredTag = profile.preferredServerTag,
                pings = pings,
                busy = busy,
                onToggleRelay = { vm.toggleWorkerRelay(it) },
                onSelectRelay = { vm.selectPreferredServer(it) },
                onScanEdge = { vm.scanCloudflareEdgeIps() },
            )
        }
    }

    qrNode?.let { node ->
        val shareUri = remember(node) { ServerUriParser.toShareUri(node) }
        AlertDialog(
            onDismissRequest = { qrNode = null },
            title = {
                Text(node.name, maxLines = 1, overflow = TextOverflow.Ellipsis)
            },
            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    QrCodeCard(payload = shareUri)
                    Text(
                        "${node.server}:${node.port}",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = RsTokens.monoFont,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    copyToClipboard(shareUri, "RoadShield URI")
                }) {
                    Text("Копировать URI")
                }
            },
            dismissButton = {
                TextButton(onClick = { qrNode = null }) {
                    Text("Закрыть")
                }
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Баннер сообщения
// ---------------------------------------------------------------------------

@Composable
private fun ServerMessageBanner(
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
// Герой «Умный подбор»
// ---------------------------------------------------------------------------

@Composable
private fun ServersHeroCard(
    busy: Boolean,
    dpiOnly: Boolean,
    onDpiChange: (Boolean) -> Unit,
    nodeCount: Int,
    reachableCount: Int,
    feedsSelected: Int,
    feedsTotal: Int,
    onDiscover: () -> Unit,
    onPingAll: () -> Unit,
    onVet: () -> Unit,
    onClean: () -> Unit,
    onAutoPick: () -> Unit,
) {
    RsCard(
        modifier = Modifier.fillMaxWidth(),
        borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.45f),
    ) {
        Column(
            Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier =
                        Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(MaterialTheme.colorScheme.primaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        Icons.Default.Star,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(23.dp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        "Умный подбор",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        "Живые узлы с оценкой S/A/B/C и проверкой HF, Claude, Telegram и YouTube",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                RsMetricTile(
                    label = "Узлов",
                    value = "$nodeCount",
                    modifier = Modifier.weight(1f),
                )
                RsMetricTile(
                    label = "На связи",
                    value = if (reachableCount > 0) "$reachableCount" else "—",
                    modifier = Modifier.weight(1f),
                    tone = if (reachableCount > 0) RsTone.Success else RsTone.Neutral,
                )
                RsMetricTile(
                    label = "Фиды",
                    value = "$feedsSelected/$feedsTotal",
                    modifier = Modifier.weight(1f),
                )
            }

            Surface(
                shape = RoundedCornerShape(RsTokens.radiusInner),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
            ) {
                RsToggleRow(
                    title = "Только DPI-стойкие",
                    subtitle = "Reality, HY2, TUIC, Trojan, SSH и AWG — фильтр слабых открытых прокси",
                    checked = dpiOnly,
                    onCheckedChange = onDpiChange,
                )
            }

            RsPrimaryButton(
                text = if (busy) "Подбор и проверка…" else "Найти рабочие серверы",
                onClick = onDiscover,
                modifier = Modifier.fillMaxWidth(),
                loading = busy,
                icon = Icons.Default.Search,
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SignalTonalButton(
                    text = "Пинг всех",
                    onClick = onPingAll,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                    icon = Icons.Default.Refresh,
                )
                SignalTonalButton(
                    text = "Тест HF/Claude",
                    onClick = onVet,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                    icon = Icons.Default.CheckCircle,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SignalTonalButton(
                    text = "Быстрый узел",
                    onClick = onAutoPick,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                    icon = Icons.Default.Star,
                    tone = RsTone.Primary,
                )
                SignalTonalButton(
                    text = "Очистить мёртвые",
                    onClick = onClean,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                    icon = Icons.Default.Delete,
                    tone = RsTone.Danger,
                )
            }

            Text(
                "Оценка учитывает протокол, задержку, проверки сервисов, пин и репутацию фида. " +
                    "Публичные узлы не гарантируют доступ к Claude/ChatGPT.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Источники фидов
// ---------------------------------------------------------------------------

@Composable
private fun FeedSourcesCard(
    selected: Set<String>,
    onToggle: (String) -> Unit,
    onSelectAll: () -> Unit,
    onClear: () -> Unit,
) {
    val all = CleanServerCatalog.SUBSCRIPTION_SOURCES
    val allSelected = selected.size == all.size
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(start = 14.dp, end = 14.dp, bottom = 12.dp)) {
            RsSection(
                title = "Источники фидов",
                actionText = if (allSelected) "Сбросить" else "Все",
                onAction = if (allSelected) onClear else onSelectAll,
            )
            Text(
                "Выбрано ${selected.size} из ${all.size}. Только публичные HTTPS-списки без секретов.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.size(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                all.forEach { source ->
                    SignalChip(
                        text = source.name,
                        selected = source.id in selected,
                        onClick = { onToggle(source.id) },
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Канал по умолчанию (Авто / WARP / Worker)
// ---------------------------------------------------------------------------

@Composable
private fun DefaultChannelCard(
    preferredTag: String,
    hasWarp: Boolean,
    hasWorker: Boolean,
    onSelect: (String) -> Unit,
) {
    val autoSelected = preferredTag.isBlank() || preferredTag == "auto"
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(start = 14.dp, end = 14.dp, bottom = 12.dp)) {
            RsSection(title = "Канал подключения")
            Text(
                "Что использовать при нажатии «Подключить». Авто-группа сама выбирает быстрый живой узел.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.size(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                SignalChip(
                    text = "Авто · urltest",
                    selected = autoSelected,
                    onClick = { onSelect("auto") },
                    leading = Icons.Default.CheckCircle,
                )
                if (hasWarp) {
                    SignalChip(
                        text = "WARP + AWG",
                        selected = preferredTag == OutboundChannel.WARP.outboundTag,
                        onClick = { onSelect(OutboundChannel.WARP.outboundTag) },
                    )
                }
                if (hasWorker) {
                    SignalChip(
                        text = "Cloudflare Worker",
                        selected = preferredTag == OutboundChannel.WORKER.outboundTag,
                        onClick = { onSelect(OutboundChannel.WORKER.outboundTag) },
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Поиск, протокол и сортировка
// ---------------------------------------------------------------------------

@Composable
private fun ServerFilterCard(
    query: String,
    onQueryChange: (String) -> Unit,
    protoFilter: String,
    onProtoChange: (String) -> Unit,
    sortMode: String,
    onSortChange: (String) -> Unit,
) {
    val protoOptions =
        listOf(
            "all" to "Все",
            "reality" to "REALITY",
            "hy2" to "HY2/TUIC",
            "ws" to "WS+TLS",
            "trojan" to "Trojan",
        )
    val sortIndex =
        when (sortMode) {
            "score" -> 1
            "ping" -> 2
            else -> 0
        }
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            RsField(
                value = query,
                onValueChange = onQueryChange,
                label = "Поиск: имя, IP, страна",
                leadingIcon = Icons.Default.Search,
            )
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                protoOptions.forEach { (id, label) ->
                    SignalChip(
                        text = label,
                        selected = protoFilter == id,
                        onClick = { onProtoChange(id) },
                    )
                }
            }
            RsSegmented(
                labels = listOf("Закреплённые", "Рейтинг S/A/B/C", "Пинг"),
                selectedIndex = sortIndex,
                onSelect = { index ->
                    onSortChange(
                        when (index) {
                            1 -> "score"
                            2 -> "ping"
                            else -> "pinned"
                        },
                    )
                },
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Карточка узла
// ---------------------------------------------------------------------------

@Composable
private fun ServerNodeCard(
    node: CustomServerNode,
    latency: Long,
    score: Int,
    tier: String,
    selected: Boolean,
    onSelect: () -> Unit,
    onPin: () -> Unit,
    onToggleEnabled: (Boolean) -> Unit,
    onDelete: () -> Unit,
    onQr: () -> Unit,
) {
    val border =
        if (selected) {
            MaterialTheme.colorScheme.primary.copy(alpha = 0.75f)
        } else {
            MaterialTheme.colorScheme.outline
        }
    val container =
        if (selected) {
            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.30f)
        } else {
            MaterialTheme.colorScheme.surface
        }
    val flagCode = node.countryCode.ifBlank { node.region }
    RsCard(
        modifier =
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(RsTokens.radiusCard))
                .clickable(role = Role.Button, onClick = onSelect),
        containerColor = container,
        borderColor = border,
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                NodeFlagTile(flag = regionFlag(flagCode))
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        node.name,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(Modifier.size(3.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        ProtocolBadge(text = protocolBadge(node))
                        val regionLabel = node.region.ifBlank { node.countryCode }
                        if (regionLabel.isNotBlank()) {
                            Text(
                                regionLabel,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
                Spacer(Modifier.width(8.dp))
                Column(
                    horizontalAlignment = Alignment.End,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    TierBadge(tier = tier, tone = tierTone(tier))
                    LatencyValue(latency = latency)
                }
            }

            Text(
                "${node.server}:${node.port}",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = RsTokens.monoFont,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )

            if (node.verifiedHf || node.verifiedClaude || node.verifiedTelegram || node.verifiedYoutube) {
                Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    if (node.verifiedHf) RsBadge("HF", RsTone.Success)
                    if (node.verifiedClaude) RsBadge("Claude", RsTone.Success)
                    if (node.verifiedTelegram) RsBadge("TG", RsTone.Success)
                    if (node.verifiedYoutube) RsBadge("YT", RsTone.Success)
                }
            }

            RsDivider()

            Row(verticalAlignment = Alignment.CenterVertically) {
                if (selected) {
                    Row(
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            Icons.Default.CheckCircle,
                            contentDescription = null,
                            tint = RsTone.Success.foreground(),
                            modifier = Modifier.size(20.dp),
                        )
                        Text(
                            "Выбран для подключения",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold,
                            color = RsTone.Success.foreground(),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                } else {
                    SignalTonalButton(
                        text = "Выбрать",
                        onClick = onSelect,
                        modifier = Modifier.weight(1f),
                        icon = Icons.Default.Check,
                        tone = RsTone.Primary,
                    )
                }
                NodeIconAction(
                    description = "Показать QR-код сервера",
                    onClick = onQr,
                ) {
                    Text(
                        "QR",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.ExtraBold,
                        fontFamily = RsTokens.monoFont,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                NodeIconAction(
                    description = if (node.pinned) "Открепить сервер" else "Закрепить сервер",
                    onClick = onPin,
                ) {
                    Icon(
                        Icons.Default.Star,
                        contentDescription = null,
                        tint =
                            if (node.pinned) {
                                RsTone.Warning.foreground()
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        modifier = Modifier.size(21.dp),
                    )
                }
                NodeIconAction(
                    description = "Удалить сервер",
                    onClick = onDelete,
                ) {
                    Icon(
                        Icons.Default.Delete,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(21.dp),
                    )
                }
            }

            Row(
                modifier =
                    Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(RsTokens.radiusInner))
                        .clickable { onToggleEnabled(!node.enabled) }
                        .padding(horizontal = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        if (node.enabled) "Узел включён в пул" else "Узел выключен",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color =
                            if (node.enabled) {
                                MaterialTheme.colorScheme.onSurface
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                    )
                    Text(
                        "Выключенные узлы не участвуют в подключении и проверках",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                    )
                }
                Switch(checked = node.enabled, onCheckedChange = onToggleEnabled)
            }
        }
    }
}

@Composable
private fun NodeFlagTile(flag: String) {
    Box(
        modifier =
            Modifier
                .size(42.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.surfaceVariant),
        contentAlignment = Alignment.Center,
    ) {
        Text(flag, fontSize = 20.sp)
    }
}

@Composable
private fun ProtocolBadge(text: String) {
    Surface(
        color = MaterialTheme.colorScheme.secondaryContainer,
        shape = RoundedCornerShape(7.dp),
    ) {
        Text(
            text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onSecondaryContainer,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
        )
    }
}

@Composable
private fun TierBadge(
    tier: String,
    tone: RsTone,
) {
    val color = tone.foreground()
    Surface(
        color = color.copy(alpha = 0.16f),
        shape = RoundedCornerShape(7.dp),
    ) {
        Text(
            tier,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.ExtraBold,
            color = color,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
        )
    }
}

@Composable
private fun LatencyValue(latency: Long) {
    if (latency < 0) {
        Text(
            "—",
            style = MaterialTheme.typography.labelLarge,
            fontFamily = RsTokens.monoFont,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    } else {
        val tone = latencyTone(latency)
        Text(
            "$latency мс",
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold,
            fontFamily = RsTokens.monoFont,
            color = tone.foreground(),
            maxLines = 1,
        )
    }
}

@Composable
private fun NodeIconAction(
    description: String,
    onClick: () -> Unit,
    content: @Composable () -> Unit,
) {
    Box(
        modifier =
            Modifier
                .size(48.dp)
                .clip(CircleShape)
                .clickable(role = Role.Button, onClick = onClick)
                .semantics { contentDescription = description },
        contentAlignment = Alignment.Center,
    ) {
        content()
    }
}

// ---------------------------------------------------------------------------
// Импорт URI и подписок
// ---------------------------------------------------------------------------

@Composable
private fun ImportServersCard(
    uriInput: String,
    onUriChange: (String) -> Unit,
    customSubUrl: String,
    onCustomSubUrlChange: (String) -> Unit,
    busy: Boolean,
    subscriptionUrls: List<String>,
    dpiOnly: Boolean,
    onPaste: (String) -> Unit,
    onImport: () -> Unit,
    onSaveSubscription: () -> Unit,
    onRefreshSubscription: (String) -> Unit,
    onRemoveSubscription: (String) -> Unit,
    panelBaseUrl: String,
    onPanelBaseUrlChange: (String) -> Unit,
    panelToken: String,
    onPanelTokenChange: (String) -> Unit,
    panelBuiltUrl: String?,
    onLoadPanelSubscription: () -> Unit,
) {
    val context = LocalContext.current
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp)) {
            RsSection(title = "Импорт серверов и подписок")
            Text(
                "VLESS (Reality / WS / gRPC / HTTPUpgrade), Hysteria2, TUIC, Trojan, AnyTLS, Shadowsocks, " +
                    "WireGuard/AWG, SOCKS5, HTTP и SSH — по одной URI на строку.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.size(10.dp))
            RsField(
                value = uriInput,
                onValueChange = onUriChange,
                label = "URI или несколько строк",
                placeholder = "vless://…  hysteria2://…  trojan://…",
                singleLine = false,
                minLines = 3,
            )
            Spacer(Modifier.size(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SignalTonalButton(
                    text = "Вставить из буфера",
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
                        onPaste(pasted)
                    },
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                )
                RsPrimaryButton(
                    text = "Импорт",
                    onClick = onImport,
                    modifier = Modifier.weight(1f),
                    enabled = uriInput.isNotBlank() && !busy,
                    icon = Icons.Default.Add,
                )
            }
            Spacer(Modifier.size(12.dp))
            RsField(
                value = customSubUrl,
                onValueChange = onCustomSubUrlChange,
                label = "URL своей подписки (необязательно)",
                placeholder = "https://example.com/sub.txt",
            )
            if (customSubUrl.isNotBlank()) {
                Spacer(Modifier.size(8.dp))
                RsPrimaryButton(
                    text = "Сохранить и загрузить подписку",
                    onClick = onSaveSubscription,
                    modifier = Modifier.fillMaxWidth(),
                    loading = busy,
                )
            }
            Spacer(Modifier.size(12.dp))
            RsDivider()
            Spacer(Modifier.size(8.dp))
            Text(
                "Мастер панели 3x-ui / Marzban / S-UI",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                "Укажите адрес панели (https://host:port) и токен подписки из панели — RoadShield " +
                    "соберёт ссылку /sub/<token>, сохранит её в подписках и сразу запустит поиск серверов. " +
                    "Можно вставить и готовую ссылку подписки без токена.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.size(8.dp))
            RsField(
                value = panelBaseUrl,
                onValueChange = onPanelBaseUrlChange,
                label = "Адрес панели или ссылка подписки",
                placeholder = "https://panel.example.com:2053",
            )
            RsField(
                value = panelToken,
                onValueChange = onPanelTokenChange,
                label = "Токен подписки (если известен)",
                placeholder = "AbCd1234…",
            )
            if (panelBuiltUrl != null) {
                val panelKind =
                    com.roadshield.core.network.model.PanelSubscription
                        .kindOf(panelBuiltUrl)
                        .title
                Text(
                    "Панель: $panelKind",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                )
                Text(
                    panelBuiltUrl,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = RsTokens.monoFont,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.size(8.dp))
                RsPrimaryButton(
                    text = "Сохранить и загрузить подписку",
                    onClick = onLoadPanelSubscription,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                    loading = busy,
                )
            } else if (panelBaseUrl.isNotBlank()) {
                Text(
                    "Нужен корректный https:// адрес панели и токен (4–128 символов) либо полная https-ссылка /sub/<token>.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            if (subscriptionUrls.isNotEmpty()) {
                Spacer(Modifier.size(12.dp))
                RsDivider()
                Spacer(Modifier.size(8.dp))
                Text(
                    "Сохранённые подписки (${subscriptionUrls.size})",
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                subscriptionUrls.forEach { savedUrl ->
                    Row(
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            savedUrl,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = RsTokens.monoFont,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        NodeIconAction(
                            description = "Обновить эту подписку",
                            onClick = { onRefreshSubscription(savedUrl) },
                        ) {
                            Icon(
                                Icons.Default.Refresh,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(19.dp),
                            )
                        }
                        NodeIconAction(
                            description = "Удалить подписку",
                            onClick = { onRemoveSubscription(savedUrl) },
                        ) {
                            Icon(
                                Icons.Default.Delete,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(19.dp),
                            )
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// WARP + AmneziaWG
// ---------------------------------------------------------------------------

@Composable
private fun WarpChannelCard(
    warp: com.roadshield.core.network.model.WarpConfig,
    warpPing: com.roadshield.app.data.ServerProbeStatus?,
    busy: Boolean,
    onRegister: () -> Unit,
    onScan: () -> Unit,
    onRegenerate: () -> Unit,
) {
    val configured = warp.privateKey.isNotBlank()
    val statusLine =
        buildString {
            append(if (configured) "Ключи в Keystore" else "Не зарегистрирован")
            append(" • ${warp.server}:${warp.serverPort}")
            when {
                warpPing == null -> Unit
                warpPing.reachable -> append(" • ${warpPing.latencyMs} мс")
                else -> append(" • UDP недоступен")
            }
        }
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp)) {
            RsSection(title = "WARP + AmneziaWG (UDP)")
            Row(verticalAlignment = Alignment.CenterVertically) {
                RsBadge(
                    text = if (configured) "Настроен" else "Требуется регистрация",
                    tone = if (configured) RsTone.Success else RsTone.Warning,
                )
            }
            Spacer(Modifier.size(8.dp))
            Text(
                statusLine,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.size(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SignalTonalButton(
                    text = "Новый WARP",
                    onClick = onRegister,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                )
                SignalTonalButton(
                    text = "UDP-сканер",
                    onClick = onScan,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                )
            }
            Spacer(Modifier.size(8.dp))
            SignalTonalButton(
                text = "Пересоздать пресет обфускации",
                onClick = onRegenerate,
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Мастер личного релея (Deno / VPS / SSH)
// ---------------------------------------------------------------------------

@Composable
private fun RelayWizardCard(
    vm: RoadShieldViewModel,
    onCopy: (String, String) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    RsCard(
        modifier = Modifier.fillMaxWidth(),
        borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.35f),
    ) {
        Column(Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp)) {
            RsSection(
                title = "Мастер личного релея",
                actionText = if (expanded) "Скрыть" else "Открыть",
                onAction = { expanded = !expanded },
            )
            if (!expanded) {
                Text(
                    "Deno Deploy, собственный VPS с VLESS Reality или SSH-туннель — " +
                        "полностью независимо от Cloudflare.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                RelayWizardBody(vm = vm, onCopy = onCopy)
            }
        }
    }
}

@Composable
private fun RelayWizardBody(
    vm: RoadShieldViewModel,
    onCopy: (String, String) -> Unit,
) {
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

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        RsSegmented(
            labels = listOf("Deno Deploy", "VPS Reality", "SSH"),
            selectedIndex =
                when (relayMode) {
                    "vps" -> 1
                    "ssh" -> 2
                    else -> 0
                },
            onSelect = { index ->
                relayMode =
                    when (index) {
                        1 -> "vps"
                        2 -> "ssh"
                        else -> "deno"
                    }
            },
        )

        when (relayMode) {
            "deno" -> {
                val cleanHost = relayHost.trim().ifBlank { "<PROJECT>.deno.dev" }
                val denoUri =
                    "vless://$relayUuid@$cleanHost:443?encryption=none&security=tls&sni=$cleanHost" +
                        "&type=ws&host=$cleanHost&path=/&fp=chrome#Deno-Relay"
                Text(
                    "1. Создайте проект на dash.deno.com и вставьте скрипт " +
                        "scripts/deploy-independent-relay/deno-vless.ts.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                RsField(
                    value = relayUuid,
                    onValueChange = {},
                    label = "UUID релея",
                    trailingIcon = {
                        IconButton(onClick = {
                            relayUuid =
                                java.util.UUID
                                    .randomUUID()
                                    .toString()
                        }) {
                            Icon(
                                Icons.Default.Refresh,
                                contentDescription = "Сгенерировать новый UUID",
                                modifier = Modifier.size(19.dp),
                            )
                        }
                    },
                )
                RsField(
                    value = relayHost,
                    onValueChange = { relayHost = it },
                    label = "Домен проекта",
                    placeholder = "my-relay.deno.dev",
                )
                MonoPreview(text = denoUri)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SignalTonalButton(
                        text = "Копировать URI",
                        onClick = { onCopy(denoUri, "VLESS URI") },
                        modifier = Modifier.weight(1f),
                    )
                    RsPrimaryButton(
                        text = "Импорт",
                        onClick = {
                            vm.importServerUris(denoUri)
                        },
                        modifier = Modifier.weight(1f),
                        enabled = relayHost.isNotBlank(),
                    )
                }
            }

            "vps" -> {
                val vpsCmd = "sudo bash vps-reality-setup.sh www.microsoft.com 443 RoadShield-VPS"
                Text(
                    "Самый устойчивый к ТСПУ вариант на любом Ubuntu/Debian VPS. Скопируйте " +
                        "scripts/deploy-independent-relay/vps-reality-setup.sh на сервер и выполните команду:",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                MonoPreview(text = vpsCmd)
                RsPrimaryButton(
                    text = "Копировать команду",
                    onClick = { onCopy(vpsCmd, "Команда VPS") },
                    modifier = Modifier.fillMaxWidth(),
                    icon = Icons.Default.Check,
                )
            }

            "ssh" -> {
                val cleanHost = relayHost.trim().ifBlank { "<SERVER_IP>" }
                val encodedUser = java.net.URLEncoder.encode(relayUser, "UTF-8")
                val encodedPass = java.net.URLEncoder.encode(relayPass, "UTF-8")
                val sshUri =
                    "ssh://$encodedUser:$encodedPass@$cleanHost:${relayPort.ifBlank { "22" }}#My-SSH-Tunnel"
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    RsField(
                        value = relayHost,
                        onValueChange = { relayHost = it },
                        label = "IP / хост",
                        modifier = Modifier.weight(1f),
                    )
                    RsField(
                        value = relayPort,
                        onValueChange = { v -> relayPort = v.filter(Char::isDigit).take(5) },
                        label = "Порт",
                        modifier = Modifier.width(96.dp),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    RsField(
                        value = relayUser,
                        onValueChange = { relayUser = it },
                        label = "Логин",
                        modifier = Modifier.weight(1f),
                    )
                    RsField(
                        value = relayPass,
                        onValueChange = { relayPass = it },
                        label = "Пароль",
                        modifier = Modifier.weight(1f),
                        visualTransformation = PasswordVisualTransformation(),
                    )
                }
                MonoPreview(text = sshUri)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SignalTonalButton(
                        text = "Копировать URI",
                        onClick = { onCopy(sshUri, "SSH URI") },
                        modifier = Modifier.weight(1f),
                    )
                    RsPrimaryButton(
                        text = "Импорт",
                        onClick = { vm.importServerUris(sshUri) },
                        modifier = Modifier.weight(1f),
                        enabled =
                            relayHost.isNotBlank() &&
                                relayUser.isNotBlank() &&
                                relayPass.isNotEmpty(),
                    )
                }
            }
        }
    }
}

@Composable
private fun MonoPreview(text: String) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceVariant,
        shape = RoundedCornerShape(RsTokens.radiusInner),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text,
            style = MaterialTheme.typography.labelSmall,
            fontFamily = RsTokens.monoFont,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(10.dp),
        )
    }
}

// ---------------------------------------------------------------------------
// Cloudflare Worker релеи и Edge IP
// ---------------------------------------------------------------------------

@Composable
private fun WorkerRelaysCard(
    relays: List<com.roadshield.core.network.model.CleanRelayPreset>,
    enabledRelayIds: List<String>,
    preferredTag: String,
    pings: Map<String, com.roadshield.app.data.ServerProbeStatus>,
    busy: Boolean,
    onToggleRelay: (String) -> Unit,
    onSelectRelay: (String) -> Unit,
    onScanEdge: () -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp)) {
            RsSection(
                title = "Cloudflare Worker релеи",
                actionText = if (expanded) "Скрыть" else "Показать",
                onAction = { expanded = !expanded },
            )
            if (!expanded) {
                Text(
                    "Региональные ProxyIP-релеи для личного Worker и подбор чистого Edge IP.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                RsPrimaryButton(
                    text = "Найти лучший Cloudflare Edge IP",
                    onClick = onScanEdge,
                    modifier = Modifier.fillMaxWidth(),
                    loading = busy,
                    icon = Icons.Default.Refresh,
                )
                Spacer(Modifier.size(10.dp))
                relays.forEach { relay ->
                    WorkerRelayRow(
                        relay = relay,
                        enabled = relay.id in enabledRelayIds,
                        selected = preferredTag == relay.outboundTag,
                        probe = pings[relay.outboundTag],
                        onToggle = { onToggleRelay(relay.id) },
                        onSelect = { onSelectRelay(relay.outboundTag) },
                    )
                    Spacer(Modifier.size(8.dp))
                }
            }
        }
    }
}

@Composable
private fun WorkerRelayRow(
    relay: com.roadshield.core.network.model.CleanRelayPreset,
    enabled: Boolean,
    selected: Boolean,
    probe: com.roadshield.app.data.ServerProbeStatus?,
    onToggle: () -> Unit,
    onSelect: () -> Unit,
) {
    Surface(
        color =
            if (selected) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.35f)
            } else {
                MaterialTheme.colorScheme.surfaceVariant
            },
        shape = RoundedCornerShape(RsTokens.radiusInner),
        border =
            BorderStroke(
                1.dp,
                if (selected) {
                    MaterialTheme.colorScheme.primary.copy(alpha = 0.65f)
                } else {
                    MaterialTheme.colorScheme.outlineVariant
                },
            ),
        modifier =
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(RsTokens.radiusInner))
                .clickable(role = Role.Button, onClick = onSelect),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(start = 10.dp, end = 6.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            NodeFlagTile(flag = regionFlag(relay.region))
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    relay.name,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    relay.description,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    relay.proxyIp,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = RsTokens.monoFont,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(6.dp))
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                if (probe != null) {
                    Text(
                        if (probe.reachable) "${probe.latencyMs} мс" else "×",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        fontFamily = RsTokens.monoFont,
                        color =
                            if (probe.reachable) {
                                RsTone.Success.foreground()
                            } else {
                                MaterialTheme.colorScheme.error
                            },
                    )
                }
                Switch(checked = enabled, onCheckedChange = { onToggle() })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Общие чипы и компактные кнопки экрана
// ---------------------------------------------------------------------------

@Composable
private fun SignalChip(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    leading: ImageVector? = null,
) {
    val background =
        if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceVariant
    val content =
        if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant
    Row(
        modifier =
            modifier
                .heightIn(min = 40.dp)
                .clip(CircleShape)
                .background(background)
                .clickable(role = Role.Button, onClick = onClick)
                .padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (leading != null) {
            Icon(leading, contentDescription = null, tint = content, modifier = Modifier.size(15.dp))
        }
        Text(
            text,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            color = content,
            maxLines = 1,
        )
    }
}

@Composable
private fun SignalTonalButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    tone: RsTone = RsTone.Neutral,
) {
    val container =
        when (tone) {
            RsTone.Primary -> MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
            RsTone.Danger -> MaterialTheme.colorScheme.error.copy(alpha = 0.12f)
            RsTone.Success -> RsTone.Success.foreground().copy(alpha = 0.14f)
            RsTone.Warning -> RsTone.Warning.foreground().copy(alpha = 0.16f)
            else -> MaterialTheme.colorScheme.surfaceVariant
        }
    val content =
        when (tone) {
            RsTone.Primary -> MaterialTheme.colorScheme.primary
            RsTone.Danger -> MaterialTheme.colorScheme.error
            RsTone.Success -> RsTone.Success.foreground()
            RsTone.Warning -> RsTone.Warning.foreground()
            else -> MaterialTheme.colorScheme.onSurface
        }
    Row(
        modifier =
            modifier
                .heightIn(min = 48.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(container)
                .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
                .padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        if (icon != null) {
            Icon(
                icon,
                contentDescription = null,
                tint = if (enabled) content else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp),
            )
            Spacer(Modifier.width(7.dp))
        }
        Text(
            text,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = if (enabled) content else MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
