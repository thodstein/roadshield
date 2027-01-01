package com.roadshield.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import com.roadshield.app.i18n.AppText as Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.components.RsBadge
import com.roadshield.app.ui.components.RsErrorState
import com.roadshield.app.ui.components.RsGhostButton
import com.roadshield.app.ui.components.RsLoading
import com.roadshield.app.ui.components.RsMetricTile
import com.roadshield.app.ui.components.RsMono
import com.roadshield.app.ui.components.RsPrimaryButton
import com.roadshield.app.ui.components.RsSecondaryButton
import com.roadshield.app.ui.components.RsToggleRow
import com.roadshield.app.ui.components.RsTone
import com.roadshield.app.ui.components.container
import com.roadshield.app.ui.components.foreground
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
                .padding(start = 16.dp, end = 16.dp, top = 10.dp, bottom = 28.dp),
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

        if (status.phase == MeshStatus.PHASE_ERROR) {
            RsErrorState(
                message = status.message.ifBlank { "Не удалось обновить MeshVPN. Проверьте сеть и повторите." },
                onRetry = vm::refreshMesh,
            )
        }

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
            if (working) {
                MeshBuildingCard()
            } else {
                MeshEmptyCard(
                    onRefresh = vm::refreshMesh,
                    onOpenServers = onOpenServers,
                )
            }
        }

        MeshInfoCard()
    }
}

// ---------------------------------------------------------------------------
// Hero
// ---------------------------------------------------------------------------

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
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier =
                        Modifier
                            .size(46.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(MaterialTheme.colorScheme.primaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    MeshGlyph(modifier = Modifier.size(28.dp), tint = MaterialTheme.colorScheme.primary)
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        "MeshVPN",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.ExtraBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        "Вход рядом с вами · выход в стране сайта",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(
                    checked = enabled,
                    onCheckedChange = onToggle,
                    modifier =
                        Modifier
                            .heightIn(min = 48.dp)
                            .semantics {
                                contentDescription = if (enabled) "Выключить MeshVPN" else "Включить MeshVPN"
                            },
                )
            }

            MeshPhaseBanner(
                working = working,
                status = status,
                connected = connected,
                enabled = enabled,
                meshActive = meshActive,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (connected) {
                    MeshDangerButton(
                        text = "Отключить",
                        onClick = onDisconnect,
                        enabled = !working,
                        modifier = Modifier.weight(1f),
                    )
                } else {
                    RsPrimaryButton(
                        text = "Подключить",
                        onClick = onConnect,
                        enabled = !working,
                        icon = Icons.Filled.PlayArrow,
                        modifier = Modifier.weight(1f),
                    )
                }
                RsSecondaryButton(
                    text = if (working) "Обновление…" else "Обновить меш",
                    onClick = onRefresh,
                    enabled = !working,
                    icon = Icons.Filled.Refresh,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun MeshPhaseBanner(
    working: Boolean,
    status: MeshStatus,
    connected: Boolean,
    enabled: Boolean,
    meshActive: Boolean,
) {
    val phaseLabel =
        when {
            status.phase == MeshStatus.PHASE_DISCOVERING -> "Загрузка живых фидов"
            status.phase == MeshStatus.PHASE_PROBING -> "Проверка туннелей и задержек"
            status.phase == MeshStatus.PHASE_BUILDING -> "Построение маршрутов и цепочек"
            status.phase == MeshStatus.PHASE_ERROR -> "Ошибка обновления"
            !connected ->
                if (enabled) {
                    "Туннель не запущен · показан план меша"
                } else {
                    "Mesh выключен · туннель не запущен"
                }
            meshActive -> "MeshVPN активен · трафик идёт по топологии"
            enabled -> "Туннель запущен без mesh-маршрута — переподключите"
            else -> "Обычный VPN-режим · Mesh выключен"
        }
    val tone =
        when {
            working -> RsTone.Primary
            status.phase == MeshStatus.PHASE_ERROR -> RsTone.Danger
            connected && meshActive -> RsTone.Success
            connected && enabled -> RsTone.Warning
            connected && !enabled -> RsTone.Info
            else -> RsTone.Neutral
        }
    val toneColor = tone.foreground()

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = tone.container(),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (working) {
                CircularProgressIndicator(
                    modifier = Modifier.size(17.dp),
                    strokeWidth = 2.dp,
                    color = toneColor,
                )
            } else {
                Box(
                    modifier =
                        Modifier
                            .size(10.dp)
                            .clip(CircleShape)
                            .background(toneColor),
                )
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    phaseLabel,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.Bold,
                    color = toneColor,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                status.message
                    .takeIf { it.isNotBlank() && it != phaseLabel }
                    ?.let { message ->
                        Text(
                            message,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
            }
        }
    }
}

@Composable
private fun MeshDangerButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(50.dp),
        shape = RoundedCornerShape(13.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.55f)),
        colors =
            ButtonDefaults.outlinedButtonColors(
                contentColor = MaterialTheme.colorScheme.error,
                disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
            ),
    ) {
        Text(text, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold, maxLines = 1)
    }
}

// ---------------------------------------------------------------------------
// Health traffic light
// ---------------------------------------------------------------------------

@Composable
private fun MeshHealthCard(
    health: List<ServiceCheckResult>,
    checking: Boolean,
    onRefresh: () -> Unit,
) {
    val ok = health.count { it.status == HealthStatus.GREEN }
    val tone =
        when {
            health.isEmpty() -> RsTone.Neutral
            ok >= 5 -> RsTone.Success
            ok > 0 -> RsTone.Warning
            else -> RsTone.Danger
        }
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        "Светофор сервисов",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        "Доступность через текущий маршрут",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (health.isNotEmpty()) {
                    RsBadge("$ok/${health.size}", tone = tone)
                    Spacer(Modifier.width(6.dp))
                }
                RsGhostButton(
                    text = if (checking) "Проверка…" else "Проверить",
                    onClick = onRefresh,
                    enabled = !checking,
                    icon = Icons.Filled.Refresh,
                )
            }

            if (health.isEmpty()) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                ) {
                    Text(
                        "Telegram, Gemini, Antigravity, ChatGPT, Claude, Hugging Face, Perplexity и Discord. " +
                            "После подключения проверка запускается автоматически.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            } else {
                health.chunked(2).forEach { pair ->
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        pair.forEach { item ->
                            HealthCell(item = item, modifier = Modifier.weight(1f))
                        }
                        if (pair.size == 1) {
                            Spacer(Modifier.weight(1f))
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HealthCell(
    item: ServiceCheckResult,
    modifier: Modifier = Modifier,
) {
    val tone =
        when (item.status) {
            HealthStatus.GREEN -> RsTone.Success
            HealthStatus.YELLOW -> RsTone.Warning
            HealthStatus.RED -> RsTone.Danger
        }
    val color = tone.foreground()
    val statusWord =
        when (item.status) {
            HealthStatus.GREEN -> "OK"
            HealthStatus.YELLOW -> "Медленно"
            HealthStatus.RED -> "Нет связи"
        }
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 11.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(9.dp),
        ) {
            Box(
                modifier =
                    Modifier
                        .size(9.dp)
                        .clip(CircleShape)
                        .background(color),
            )
            Column(Modifier.weight(1f)) {
                Text(
                    item.service.title,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        statusWord,
                        style = MaterialTheme.typography.labelSmall,
                        color = color,
                        fontWeight = FontWeight.Bold,
                    )
                    if (item.latencyMs >= 0) {
                        RsMono(
                            " · ${item.latencyMs} мс",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Topology
// ---------------------------------------------------------------------------

private const val MeshPathKindChain = "chain"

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
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    if (meshActive) "Активный маршрут" else "План маршрута",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                RsBadge(
                    if (meshActive) "В работе" else "Не активен",
                    tone = if (meshActive) RsTone.Success else RsTone.Neutral,
                )
            }

            if (!meshActive) {
                val mismatch = connected && enabled
                Surface(
                    modifier = Modifier.fillMaxWidth().padding(top = 6.dp, bottom = 4.dp),
                    shape = RoundedCornerShape(10.dp),
                    color =
                        if (mismatch) {
                            RsTone.Warning.container()
                        } else {
                            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
                        },
                ) {
                    Row(
                        Modifier.padding(horizontal = 11.dp, vertical = 9.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            if (mismatch) Icons.Filled.Warning else Icons.Filled.Info,
                            contentDescription = null,
                            tint =
                                if (mismatch) {
                                    RsTone.Warning.foreground()
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                            modifier = Modifier.size(16.dp),
                        )
                        Text(
                            when {
                                !connected -> "Туннель не запущен — это план. Нажмите «Подключить»."
                                !enabled -> "Туннель работает в обычном VPN-режиме. Включите MeshVPN и переподключитесь."
                                else -> "Туннель запущен без mesh-маршрута — остановите и подключите заново."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                }
            }

            Spacer(Modifier.height(6.dp))
            TopologyNode(
                label = "Вход рядом с вами",
                flag = MeshGeo.flagEmoji(entryCc),
                name = entryName,
                cc = entryCc,
                latency = (if (meshActive) status.entryLatencyMs.takeIf { it > 0 } else null) ?: entryNode?.lastLatencyMs,
            )
            TopologyConnector(hint = if (chain) "зашифрованный туннель" else "прямой туннель")
            TopologyHub(plan = plan)
            TopologyConnector(hint = if (chain) "mesh-цепочка: вход → выход" else null)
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
                flag = "",
                name = "Сайт или сервис открывается из своей страны",
                cc = "",
                latency = null,
                globe = true,
            )
        }
    }
}

@Composable
private fun TopologyConnector(hint: String?) {
    val lineColor = MaterialTheme.colorScheme.outline
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(40.dp).height(20.dp), contentAlignment = Alignment.TopCenter) {
            Canvas(Modifier.fillMaxSize()) {
                val cx = size.width / 2f
                val bottom = size.height
                drawLine(
                    color = lineColor,
                    start = Offset(cx, 0f),
                    end = Offset(cx, bottom - 6f),
                    strokeWidth = 3f,
                    cap = StrokeCap.Round,
                )
                val arrow =
                    Path().apply {
                        moveTo(cx - 5f, bottom - 7f)
                        lineTo(cx + 5f, bottom - 7f)
                        lineTo(cx, bottom - 1f)
                        close()
                    }
                drawPath(arrow, color = lineColor)
            }
        }
        if (hint != null) {
            Text(
                hint,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun TopologyHub(plan: MeshPlan) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.padding(horizontal = 12.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(11.dp),
        ) {
            MeshGlyph(modifier = Modifier.size(28.dp), tint = MaterialTheme.colorScheme.primary)
            Column(Modifier.weight(1f)) {
                Text(
                    "Mesh-сеть RoadShield",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    "${plan.usableNodes} туннелей · ${plan.countryGroups.size} стран · " +
                        "${plan.paths.count { it.isChain }} цепочек",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            RsBadge("mesh", tone = RsTone.Primary)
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
    globe: Boolean = false,
) {
    Surface(
        shape = RoundedCornerShape(13.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.padding(horizontal = 11.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier =
                    Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.surface)
                        .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(12.dp)),
                contentAlignment = Alignment.Center,
            ) {
                if (globe) {
                    GlobeGlyph(modifier = Modifier.size(22.dp), tint = MaterialTheme.colorScheme.primary)
                } else {
                    Text(flag, fontSize = 20.sp)
                }
            }
            Spacer(Modifier.width(11.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    label,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
                Text(
                    name,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(8.dp))
            Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (cc.isNotBlank()) {
                    RsBadge(cc.uppercase(), tone = RsTone.Primary)
                }
                LatencyBadge(latency)
            }
        }
    }
}

@Composable
private fun LatencyBadge(ms: Long?) {
    if (ms == null || ms <= 0L) return
    val tone =
        when {
            ms < 400 -> RsTone.Success
            ms < 900 -> RsTone.Warning
            else -> RsTone.Danger
        }
    RsBadge("$ms мс", tone = tone)
}

@Composable
private fun GlobeGlyph(
    modifier: Modifier = Modifier,
    tint: Color,
) {
    Canvas(modifier) {
        val unit = minOf(size.width, size.height)
        val stroke = unit * 0.09f
        val center = Offset(size.width / 2f, size.height / 2f)
        val radius = unit / 2f - stroke
        drawCircle(color = tint, radius = radius, center = center, style = Stroke(width = stroke))
        drawLine(
            color = tint,
            start = Offset(center.x, center.y - radius),
            end = Offset(center.x, center.y + radius),
            strokeWidth = stroke,
            cap = StrokeCap.Round,
        )
        drawOval(
            color = tint,
            topLeft = Offset(center.x - radius * 0.55f, center.y - radius),
            size = Size(radius * 1.1f, radius * 2f),
            style = Stroke(width = stroke),
        )
    }
}

// ---------------------------------------------------------------------------
// Stats
// ---------------------------------------------------------------------------

@Composable
private fun MeshStatsRow(
    plan: MeshPlan,
    status: MeshStatus,
) {
    val chainCount = plan.paths.count { it.isChain }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            RsMetricTile(label = "Туннели", value = "${plan.usableNodes}", modifier = Modifier.weight(1f))
            RsMetricTile(label = "Страны", value = "${plan.countryGroups.size}", modifier = Modifier.weight(1f))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            RsMetricTile(label = "Цепочки", value = "$chainCount", modifier = Modifier.weight(1f))
            RsMetricTile(
                label = "Живые",
                value = "${status.liveTunnels}",
                modifier = Modifier.weight(1f),
                tone = RsTone.Success,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Country groups and entries
// ---------------------------------------------------------------------------

@Composable
private fun CountryGroupsCard(plan: MeshPlan) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Выходы по странам",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                RsBadge("${plan.countryGroups.size}", tone = RsTone.Primary)
            }
            plan.countryGroups.forEach { group ->
                val chainCount = plan.paths.count { it.countryCode == group.countryCode && it.isChain }
                val directCount = group.pathTags.size - chainCount
                Row(
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
                            .padding(horizontal = 10.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    FlagTile(flag = MeshGeo.flagEmoji(group.countryCode))
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            MeshGeo.countryNameRu(group.countryCode),
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            "${group.exitCount} выходов · ${group.pathTags.size} маршрутов",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                        )
                    }
                    if (chainCount > 0) {
                        RsBadge("⇄ $chainCount", tone = RsTone.Success)
                    }
                    if (directCount > 0) {
                        Spacer(Modifier.width(6.dp))
                        RsBadge("×$directCount", tone = RsTone.Neutral)
                    }
                }
            }
        }
    }
}

@Composable
private fun FlagTile(
    flag: String,
    size: Dp = 38.dp,
) {
    Box(
        modifier =
            Modifier
                .size(size)
                .clip(RoundedCornerShape(11.dp))
                .background(MaterialTheme.colorScheme.surface)
                .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(11.dp)),
        contentAlignment = Alignment.Center,
    ) {
        Text(flag, fontSize = (size.value * 0.52f).sp)
    }
}

@Composable
private fun EntriesCard(
    plan: MeshPlan,
    nodeByTag: Map<String, CustomServerNode>,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                "Быстрые входы",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                "Ближайшие к вам по задержке узлы входа в mesh",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            plan.entryTags.forEach { tag ->
                val node = nodeByTag[tag]
                val cc = node?.let(MeshGeo::countryOf).orEmpty()
                val latency = node?.lastLatencyMs ?: -1L
                Row(
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .heightIn(min = 46.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    FlagTile(flag = MeshGeo.flagEmoji(cc), size = 34.dp)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        node?.name ?: tag,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(8.dp))
                    LatencyBadge(latency.takeIf { it > 0 })
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

@Composable
private fun MeshSettingsCard(
    settings: MeshSettings,
    onChange: ((MeshSettings) -> MeshSettings) -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column {
            Row(
                Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    Icons.Filled.Build,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(9.dp))
                Column {
                    Text(
                        "Параметры меша",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        "Маршрутизация, цепочки и размер пула",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            RsToggleRow(
                title = "SmartRoute по странам",
                subtitle = "Выход в стране сайта через geoip-правила",
                checked = settings.smartExit,
                onCheckedChange = { value -> onChange { current -> current.copy(smartExit = value) } },
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            RsToggleRow(
                title = "Двуххопные цепочки",
                subtitle = "Вход рядом с вами → выход рядом с сайтом",
                checked = settings.multiHop,
                onCheckedChange = { value -> onChange { it.copy(multiHop = value) } },
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            RsToggleRow(
                title = "Автообновление пула",
                subtitle = "Перепроверять фиды и задержки серверов",
                checked = settings.autoRefresh,
                onCheckedChange = { value -> onChange { it.copy(autoRefresh = value) } },
                modifier = Modifier.padding(horizontal = 4.dp),
            )

            Box(Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
                androidx.compose.material3.HorizontalDivider(
                    color = MaterialTheme.colorScheme.outlineVariant,
                    thickness = 1.dp,
                )
            }

            Column(
                Modifier.padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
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
}

@Composable
private fun IntSliderRow(
    label: String,
    value: Int,
    range: IntRange,
    onCommit: (Int) -> Unit,
) {
    var local by remember(value) { mutableFloatStateOf(value.toFloat()) }
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                label,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            RsBadge("${local.toInt()}", tone = RsTone.Primary)
        }
        Slider(
            value = local,
            onValueChange = { local = it },
            onValueChangeFinished = { onCommit(local.toInt().coerceIn(range.first, range.last)) },
            valueRange = range.first.toFloat()..range.last.toFloat(),
        )
    }
}

// ---------------------------------------------------------------------------
// Empty / building / info
// ---------------------------------------------------------------------------

@Composable
private fun MeshBuildingCard() {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            RsLoading(text = "Скачиваем фиды, проверяем задержки и строим цепочки…")
            Text(
                "Обычно это занимает от нескольких секунд до пары минут.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun MeshEmptyCard(
    onRefresh: () -> Unit,
    onOpenServers: () -> Unit,
) {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Box(
                modifier =
                    Modifier
                        .size(58.dp)
                        .clip(RoundedCornerShape(18.dp))
                        .background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    Icons.Filled.Refresh,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(28.dp),
                )
            }
            Text(
                "Пул меша пока пуст",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                "Приложение скачает живые анти-DPI фиды, проверит задержки и доступность сервисов " +
                    "и соберёт цепочки вход → выход. Либо добавьте свои серверы вручную.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(2.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                RsPrimaryButton(
                    text = "Найти серверы",
                    onClick = onRefresh,
                    icon = Icons.Filled.Refresh,
                    modifier = Modifier.weight(1f),
                )
                RsSecondaryButton(
                    text = "Мои серверы",
                    onClick = onOpenServers,
                    icon = Icons.Filled.Star,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun MeshInfoCard() {
    RsCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    Icons.Filled.Info,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(9.dp))
                Text(
                    "Как это работает",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            InfoBullet("Из тысяч публичных туннелей отбираются быстрые и проверенные.")
            InfoBullet("Вход — ближайший к вам по задержке, выход — в стране сайта (geoip).")
            InfoBullet("Двуххопная цепочка собирается ядром sing-box через detour.")
            InfoBullet(
                "Российские и приватные сети остаются напрямую, YouTube не идёт через Worker, а AI-домены защищены fail-closed Guard.",
            )
            InfoBullet("Всё работает локально: без аккаунтов, телеметрии и облачного управления.")
        }
    }
}

@Composable
private fun InfoBullet(text: String) {
    Row(Modifier.fillMaxWidth()) {
        Box(
            modifier =
                Modifier
                    .padding(top = 7.dp)
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary),
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

// ---------------------------------------------------------------------------
// Brand glyph (used by the bottom navigation and Dashboard — keep signature)
// ---------------------------------------------------------------------------

@Composable
internal fun MeshGlyph(
    modifier: Modifier = Modifier,
    tint: Color,
) {
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        val unit = minOf(w, h)
        val points =
            listOf(
                Offset(w * 0.22f, h * 0.30f),
                Offset(w * 0.78f, h * 0.22f),
                Offset(w * 0.42f, h * 0.72f),
                Offset(w * 0.82f, h * 0.74f),
            )
        val links = listOf(0 to 1, 0 to 2, 1 to 3, 2 to 3, 1 to 2)
        val linkWidth = unit * 0.085f
        val nodeRadius = unit * 0.16f
        val coreRadius = unit * 0.055f
        links.forEach { (a, b) ->
            drawLine(
                color = tint.copy(alpha = 0.55f),
                start = points[a],
                end = points[b],
                strokeWidth = linkWidth,
                cap = StrokeCap.Round,
            )
        }
        points.forEach { p ->
            drawCircle(color = tint, radius = nodeRadius, center = p)
            drawCircle(color = Color.White.copy(alpha = 0.85f), radius = coreRadius, center = p)
        }
    }
}
