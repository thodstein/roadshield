package com.roadshield.app.ui.screens

import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldGreen
import com.roadshield.app.ui.theme.RoadShieldMuted
import com.roadshield.app.ui.theme.RoadShieldYellow
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.core.health.HealthStatus
import com.roadshield.core.health.ServiceCheckResult
import com.roadshield.core.network.mesh.MeshGeo
import com.roadshield.core.network.mesh.MeshPlan
import com.roadshield.core.network.mesh.MeshSettings
import com.roadshield.core.network.mesh.MeshStatus
import com.roadshield.core.network.model.CustomServerNode

@Composable
fun MeshScreen(
    vm: RoadShieldViewModel,
    onOpenServers: () -> Unit = {},
) {
    val profile by vm.profile.collectAsState()
    val plan by vm.meshPlan.collectAsState()
    val status by vm.meshStatus.collectAsState()
    val busy by vm.busy.collectAsState()
    val conn by vm.connectionState.collectAsState()
    val health by vm.health.collectAsState()
    val healthChecking by vm.healthChecking.collectAsState()

    val mesh = profile.mesh
    val nodeByTag = profile.customServers.associateBy { it.outboundTag }
    val connected = conn == ConnectionState.CONNECTED
    val meshActive =
        connected && mesh.enabled && status.activePathKind.isNotBlank() && status.exitName.isNotBlank()
    val working =
        busy ||
            status.phase == MeshStatus.PHASE_DISCOVERING ||
            status.phase == MeshStatus.PHASE_PROBING ||
            status.phase == MeshStatus.PHASE_BUILDING

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        MeshHeroCard(
            enabled = mesh.enabled,
            working = working,
            status = status,
            connected = connected,
            meshActive = meshActive,
            onToggle = vm::setMeshEnabled,
            onRefresh = vm::refreshMesh,
            onConnect = vm::connect,
            onDisconnect = vm::disconnect,
        )

        MeshHealthCard(
            health = health,
            checking = healthChecking,
            onRefresh = vm::refreshHealth,
        )

        MeshTopologyCard(
            plan = plan,
            status = status,
            nodeByTag = nodeByTag,
            connected = connected,
            enabled = mesh.enabled,
            meshActive = meshActive,
        )

        MeshStatsRow(plan = plan, status = status)

        if (plan.countryGroups.isNotEmpty()) {
            CountryGroupsCard(plan = plan)
        }

        if (plan.entryTags.isNotEmpty()) {
            EntriesCard(plan = plan, nodeByTag = nodeByTag)
        }

        MeshSettingsCard(
            settings = mesh,
            onChange = vm::updateMeshSettings,
        )

        if (plan.usableNodes == 0) {
            EmptyMeshCard(working = working, onRefresh = vm::refreshMesh, onOpenServers = onOpenServers)
        }

        MeshInfoCard()

        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun MeshHeroCard(
    enabled: Boolean,
    working: Boolean,
    status: MeshStatus,
    connected: Boolean,
    meshActive: Boolean,
    onToggle: (Boolean) -> Unit,
    onRefresh: () -> Unit,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                MeshGlyph(modifier = Modifier.size(42.dp), tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        "MeshVPN",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.ExtraBold,
                    )
                    Text(
                        "Вход рядом с вами · выход рядом с сайтом",
                        fontSize = 12.sp,
                        color = RoadShieldMuted,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Switch(checked = enabled, onCheckedChange = onToggle)
            }

            val phaseLabel =
                when {
                    status.phase == MeshStatus.PHASE_DISCOVERING -> "Загрузка живых фидов…"
                    status.phase == MeshStatus.PHASE_PROBING -> "Проверка туннелей…"
                    status.phase == MeshStatus.PHASE_BUILDING -> "Построение маршрутов…"
                    status.phase == MeshStatus.PHASE_ERROR -> "Ошибка обновления"
                    !connected ->
                        if (enabled) {
                            "Туннель не запущен · показан план меша"
                        } else {
                            "Mesh выключен · туннель не запущен"
                        }
                    meshActive -> "MeshVPN активен"
                    enabled -> "Туннель запущен без mesh-маршрута — переподключите"
                    else -> "VPN-режим (Mesh выключен)"
                }
            val phaseColor =
                when {
                    working -> MaterialTheme.colorScheme.primary
                    status.phase == MeshStatus.PHASE_ERROR -> MaterialTheme.colorScheme.error
                    connected && meshActive -> RoadShieldGreen
                    connected && enabled -> RoadShieldYellow
                    connected && !enabled -> MaterialTheme.colorScheme.primary
                    else -> RoadShieldMuted
                }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (working) {
                    CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp)
                } else {
                    Canvas(Modifier.size(9.dp)) { drawCircle(phaseColor) }
                }
                Text(phaseLabel, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = phaseColor)
                status.message.takeIf { it.isNotBlank() }?.let {
                    Text(
                        it,
                        fontSize = 11.sp,
                        color = RoadShieldMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedButton(
                    onClick = if (connected) onDisconnect else onConnect,
                    enabled = !working,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(if (connected) "Остановить" else "Подключить", maxLines = 1)
                }
                Button(
                    onClick = onRefresh,
                    enabled = !working,
                    modifier = Modifier.weight(1f),
                ) {
                    if (working) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(15.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                        Spacer(Modifier.width(6.dp))
                        Text("Обновление…", maxLines = 1)
                    } else {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Обновить меш", maxLines = 1)
                    }
                }
            }
        }
    }
}

@Composable
private fun MeshTopologyCard(
    plan: MeshPlan,
    status: MeshStatus,
    nodeByTag: Map<String, CustomServerNode>,
    connected: Boolean,
    enabled: Boolean,
    meshActive: Boolean,
) {
    val firstGroup = plan.countryGroups.firstOrNull()
    val firstPath =
        plan.paths.firstOrNull { p -> firstGroup?.pathTags?.contains(p.outboundTag) == true }
            ?: plan.paths.firstOrNull()

    val plannedEntryTag = firstPath?.entryTag ?: plan.entryTags.firstOrNull()
    val plannedExitTag = firstPath?.exitTag
    val entryNode = plannedEntryTag?.let { nodeByTag[it] }
    val exitNode = plannedExitTag?.let { nodeByTag[it] }

    val entryName = (if (meshActive) status.entryName.takeIf { it.isNotBlank() } else null) ?: entryNode?.name ?: "—"
    val exitName = (if (meshActive) status.exitName.takeIf { it.isNotBlank() } else null) ?: exitNode?.name ?: "—"
    val entryCc = (if (meshActive) status.entryCountryCode else "").ifBlank { entryNode?.let(MeshGeo::countryOf).orEmpty() }
    val exitCc =
        (if (meshActive) status.exitCountryCode else "").ifBlank {
            exitNode?.let(MeshGeo::countryOf) ?: firstPath?.countryCode.orEmpty()
        }
    val chain =
        if (meshActive) {
            status.activePathKind == MeshPathKindChain
        } else {
            firstPath?.isChain == true
        }

    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                if (meshActive) "Активный маршрут MeshVPN" else "План маршрута (не активен)",
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp,
            )
            if (!meshActive) {
                Text(
                    when {
                        !connected -> "Туннель не запущен — это план. Нажмите «Подключить»."
                        !enabled -> "Туннель работает в обычном VPN-режиме. Включите MeshVPN и переподключитесь."
                        else -> "Туннель запущен без mesh-маршрута — остановите и подключите заново."
                    },
                    fontSize = 11.sp,
                    color = if (connected && enabled) RoadShieldYellow else RoadShieldMuted,
                )
            }
            TopologyNode(
                label = "Вход рядом с вами",
                flag = MeshGeo.flagEmoji(entryCc),
                name = entryName,
                cc = entryCc,
                latency = (if (meshActive) status.entryLatencyMs.takeIf { it > 0 } else null) ?: entryNode?.lastLatencyMs,
            )
            TopologyConnector(hint = if (chain) "зашифрованный туннель" else "прямой туннель")
            TopologyHub(plan = plan)
            TopologyConnector(hint = if (chain) "mesh-цепочка вход → выход" else null)
            TopologyNode(
                label = "Выход рядом с сайтом",
                flag = MeshGeo.flagEmoji(exitCc),
                name = exitName,
                cc = exitCc,
                latency = (if (meshActive) status.exitLatencyMs.takeIf { it > 0 } else null) ?: exitNode?.lastLatencyMs,
            )
            TopologyConnector(hint = null)
            TopologyNode(
                label = "Ресурс",
                flag = "🌍",
                name = "Сайт / сервис открывается из своей страны",
                cc = "",
                latency = null,
            )
        }
    }
}

private const val MeshPathKindChain = "chain"

@Composable
private fun TopologyConnector(hint: String?) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(2.dp).height(14.dp).padding(start = 0.dp)) {
            Canvas(Modifier.fillMaxSize()) {
                drawLine(
                    color = RoadShieldMuted.copy(alpha = 0.5f),
                    start = Offset(size.width / 2, 0f),
                    end = Offset(size.width / 2, size.height),
                    strokeWidth = 3f,
                    cap = StrokeCap.Round,
                )
            }
        }
        if (hint != null) {
            Text(
                "  ↕ $hint",
                fontSize = 10.sp,
                color = RoadShieldMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun TopologyHub(plan: MeshPlan) {
    androidx.compose.material3.Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            MeshGlyph(modifier = Modifier.size(26.dp), tint = MaterialTheme.colorScheme.primary)
            Column {
                Text("Mesh-сеть RoadShield", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text(
                    "${plan.usableNodes} туннелей · ${plan.countryGroups.size} стран · " +
                        "${plan.paths.count { it.isChain }} цепочек",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
            }
        }
    }
}

@Composable
private fun TopologyNode(
    label: String,
    flag: String,
    name: String,
    cc: String,
    latency: Long?,
) {
    androidx.compose.material3.Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(flag, fontSize = 22.sp)
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(label, fontSize = 10.sp, color = RoadShieldMuted, fontWeight = FontWeight.SemiBold)
                Text(
                    name,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (cc.isNotBlank()) {
                Text(
                    cc.uppercase(),
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
            if (latency != null && latency > 0) {
                Spacer(Modifier.width(8.dp))
                Text(
                    "${latency}мс",
                    fontSize = 10.sp,
                    color = if (latency < 400) RoadShieldGreen else RoadShieldYellow,
                    fontWeight = FontWeight.Bold,
                )
            }
        }
    }
}

@Composable
private fun MeshHealthCard(
    health: List<ServiceCheckResult>,
    checking: Boolean,
    onRefresh: () -> Unit,
) {
    val ok = health.count { it.status == HealthStatus.GREEN }
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Светофор сервисов",
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                    modifier = Modifier.weight(1f),
                )
                if (health.isNotEmpty()) {
                    Text(
                        "$ok/${health.size}",
                        fontWeight = FontWeight.Bold,
                        fontSize = 12.sp,
                        color =
                            if (ok >= 5) {
                                RoadShieldGreen
                            } else if (ok > 0) {
                                RoadShieldYellow
                            } else {
                                MaterialTheme.colorScheme.error
                            },
                    )
                    Spacer(Modifier.width(8.dp))
                }
                OutlinedButton(onClick = onRefresh, enabled = !checking) {
                    Text(if (checking) "Проверка…" else "Проверить", fontSize = 11.sp)
                }
            }
            if (health.isEmpty()) {
                Text(
                    "Проверьте Telegram, Gemini, Antigravity, ChatGPT, Claude, Hugging Face, Perplexity и Discord. " +
                        "После подключения проверка запускается автоматически.",
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
            } else {
                health.chunked(2).forEach { pair ->
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        pair.forEach { item ->
                            val color =
                                when (item.status) {
                                    HealthStatus.GREEN -> RoadShieldGreen
                                    HealthStatus.YELLOW -> RoadShieldYellow
                                    HealthStatus.RED -> MaterialTheme.colorScheme.error
                                }
                            androidx.compose.material3.Surface(
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.weight(1f),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Canvas(Modifier.size(8.dp)) { drawCircle(color) }
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            item.service.title,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            if (item.latencyMs >= 0) "${item.latencyMs} мс" else "недоступен",
                                            fontSize = 10.sp,
                                            color = RoadShieldMuted,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MeshStatsRow(
    plan: MeshPlan,
    status: MeshStatus,
) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        StatTile("${plan.usableNodes}", "Туннелей", Modifier.weight(1f))
        StatTile("${plan.countryGroups.size}", "Стран", Modifier.weight(1f))
        StatTile("${plan.paths.count { it.isChain }}", "Цепочек", Modifier.weight(1f))
        StatTile("${status.liveTunnels}", "Живых", Modifier.weight(1f))
    }
}

@Composable
private fun StatTile(
    value: String,
    label: String,
    modifier: Modifier = Modifier,
) {
    RsCard(modifier = modifier) {
        Column(
            Modifier.padding(vertical = 12.dp, horizontal = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(value, fontWeight = FontWeight.ExtraBold, fontSize = 18.sp, color = MaterialTheme.colorScheme.primary)
            Text(label, fontSize = 10.sp, color = RoadShieldMuted, maxLines = 1)
        }
    }
}

@Composable
private fun CountryGroupsCard(plan: MeshPlan) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Выходы по странам", fontWeight = FontWeight.Bold, fontSize = 14.sp)
            plan.countryGroups.forEach { group ->
                val chainCount = plan.paths.count { it.countryCode == group.countryCode && it.isChain }
                val directCount = group.pathTags.size - chainCount
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(MeshGeo.flagEmoji(group.countryCode), fontSize = 22.sp)
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            MeshGeo.countryNameRu(group.countryCode),
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                        )
                        Text(
                            "${group.exitCount} выходов · ${group.pathTags.size} маршрутов",
                            fontSize = 11.sp,
                            color = RoadShieldMuted,
                        )
                    }
                    if (chainCount > 0) Badge("⇄ $chainCount", RoadShieldGreen)
                    if (directCount > 0) {
                        Spacer(Modifier.width(6.dp))
                        Badge("1×$directCount", RoadShieldMuted)
                    }
                }
            }
        }
    }
}

@Composable
private fun Badge(
    text: String,
    color: Color,
) {
    androidx.compose.material3.Surface(
        shape = RoundedCornerShape(999.dp),
        color = color.copy(alpha = 0.14f),
    ) {
        Text(
            text,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            color = color,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
        )
    }
}

@Composable
private fun EntriesCard(
    plan: MeshPlan,
    nodeByTag: Map<String, CustomServerNode>,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Быстрые входы (ближе к вам)", fontWeight = FontWeight.Bold, fontSize = 14.sp)
            plan.entryTags.forEach { tag ->
                val node = nodeByTag[tag]
                val cc = node?.let(MeshGeo::countryOf).orEmpty()
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(MeshGeo.flagEmoji(cc), fontSize = 18.sp)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        node?.name ?: tag,
                        fontSize = 12.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    val latency = node?.lastLatencyMs ?: -1L
                    if (latency > 0) {
                        Text(
                            "$latency мс",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            color = if (latency < 400) RoadShieldGreen else RoadShieldYellow,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun MeshSettingsCard(
    settings: MeshSettings,
    onChange: ((MeshSettings) -> MeshSettings) -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Параметры меша", fontWeight = FontWeight.Bold, fontSize = 14.sp)
            SwitchRow(
                title = "SmartRoute по странам",
                subtitle = "Выход в стране сайта через geoip-правила",
                checked = settings.smartExit,
                onChange = { value -> onChange { current -> current.copy(smartExit = value) } },
            )
            SwitchRow(
                title = "Двуххопные цепочки",
                subtitle = "Вход рядом с вами → выход рядом с сайтом",
                checked = settings.multiHop,
                onChange = { value -> onChange { it.copy(multiHop = value) } },
            )
            SwitchRow(
                title = "Автообновление пула",
                subtitle = "Перепроверять фиды и задержки",
                checked = settings.autoRefresh,
                onChange = { value -> onChange { it.copy(autoRefresh = value) } },
            )

            IntSliderRow(
                label = "Страновых групп",
                value = settings.maxCountryGroups,
                range = 1..40,
                onCommit = { v -> onChange { it.copy(maxCountryGroups = v) } },
            )
            IntSliderRow(
                label = "Путей на страну",
                value = settings.maxPathsPerCountry,
                range = 1..6,
                onCommit = { v -> onChange { it.copy(maxPathsPerCountry = v) } },
            )
            IntSliderRow(
                label = "Входов",
                value = settings.maxEntries,
                range = 1..10,
                onCommit = { v -> onChange { it.copy(maxEntries = v) } },
            )
            IntSliderRow(
                label = "Глобальных путей",
                value = settings.maxGlobalPaths,
                range = 1..24,
                onCommit = { v -> onChange { it.copy(maxGlobalPaths = v) } },
            )
        }
    }
}

@Composable
private fun SwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            Text(subtitle, fontSize = 10.sp, color = RoadShieldMuted)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun IntSliderRow(
    label: String,
    value: Int,
    range: IntRange,
    onCommit: (Int) -> Unit,
) {
    var local by remember(value) { mutableFloatStateOf(value.toFloat()) }
    Column {
        Row {
            Text(label, fontSize = 12.sp, modifier = Modifier.weight(1f))
            Text("${local.toInt()}", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
        }
        Slider(
            value = local,
            onValueChange = { local = it },
            onValueChangeFinished = { onCommit(local.toInt().coerceIn(range.first, range.last)) },
            valueRange = range.first.toFloat()..range.last.toFloat(),
        )
    }
}

@Composable
private fun EmptyMeshCard(
    working: Boolean,
    onRefresh: () -> Unit,
    onOpenServers: () -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Пул меша пока пуст", fontWeight = FontWeight.Bold, fontSize = 14.sp)
            Text(
                "Нажмите «Обновить и построить меш»: приложение скачает живые анти-DPI фиды, " +
                    "проверит задержки и доступность сервисов и соберёт цепочки вход→выход. " +
                    "Либо добавьте свои серверы вручную.",
                fontSize = 12.sp,
                color = RoadShieldMuted,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onRefresh, enabled = !working, modifier = Modifier.weight(1f)) {
                    Text(if (working) "Проверка…" else "Найти серверы")
                }
                OutlinedButton(onClick = onOpenServers, modifier = Modifier.weight(1f)) {
                    Text("Мои серверы")
                }
            }
        }
    }
}

@Composable
private fun MeshInfoCard() {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Как это работает", fontWeight = FontWeight.Bold, fontSize = 14.sp)
            Text(
                "• Из тысяч публичных туннелей отбираются быстрые и проверенные.\n" +
                    "• Вход — ближайший к вам по задержке, выход — в стране сайта (geoip).\n" +
                    "• Двуххопная цепочка собирается ядром sing-box через detour.\n" +
                    "• Российские и приватные сети остаются напрямую, YouTube не идёт через Worker, " +
                    "а AI-домены защищены fail-closed Guard.\n" +
                    "• Всё работает локально: без аккаунтов, телеметрии и облачного управления.",
                fontSize = 11.sp,
                color = RoadShieldMuted,
            )
        }
    }
}

@Composable
internal fun MeshGlyph(
    modifier: Modifier = Modifier,
    tint: Color,
) {
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        val points =
            listOf(
                Offset(w * 0.22f, h * 0.30f),
                Offset(w * 0.78f, h * 0.22f),
                Offset(w * 0.42f, h * 0.72f),
                Offset(w * 0.82f, h * 0.74f),
            )
        val links = listOf(0 to 1, 0 to 2, 1 to 3, 2 to 3, 1 to 2)
        links.forEach { (a, b) ->
            drawLine(
                color = tint.copy(alpha = 0.55f),
                start = points[a],
                end = points[b],
                strokeWidth = 3.5f,
                cap = StrokeCap.Round,
            )
        }
        points.forEach { p ->
            drawCircle(color = tint, radius = 7f, center = p)
            drawCircle(color = Color.White.copy(alpha = 0.85f), radius = 2.6f, center = p)
        }
    }
}
