package com.roadshield.app.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import com.roadshield.app.i18n.AppText as Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.BuildConfig
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.ui.components.RsSegmented
import com.roadshield.app.ui.screens.DashboardScreen
import com.roadshield.app.ui.screens.DnsScreen
import com.roadshield.app.ui.screens.MeshGlyph
import com.roadshield.app.ui.screens.MeshScreen
import com.roadshield.app.ui.screens.RoutingScreen
import com.roadshield.app.ui.screens.ServersScreen
import com.roadshield.app.ui.screens.SettingsScreen
import com.roadshield.app.ui.theme.RoadShieldGreen
import com.roadshield.app.ui.theme.RoadShieldMuted
import com.roadshield.app.ui.theme.RoadShieldRed
import com.roadshield.app.ui.theme.RoadShieldYellow

private data class NavDestination(
    val label: String,
    val icon: ImageVector? = null,
    val isMesh: Boolean = false,
    val contentDescription: String,
)

@Composable
fun RoadShieldApp(
    vm: RoadShieldViewModel,
    onConnectRequested: () -> Unit,
    onOpenWifi: () -> Unit,
    onRequestBiometric: () -> Unit,
) {
    var tab by remember { mutableIntStateOf(0) }
    var moreSubTab by remember { mutableIntStateOf(0) }
    val state by vm.connectionState.collectAsState()
    val tunnelVerified by vm.tunnelVerified.collectAsState()

    val destinations =
        listOf(
            NavDestination("Главная", icon = Icons.Default.Home, contentDescription = "Главный экран"),
            NavDestination("DNS", icon = Icons.Default.Lock, contentDescription = "Режим DNS"),
            NavDestination("Серверы", icon = Icons.Default.Star, contentDescription = "Серверы и подписки"),
            NavDestination("Меш", isMesh = true, contentDescription = "MeshVPN"),
            NavDestination("Ещё", icon = Icons.Default.Settings, contentDescription = "Настройки и маршруты"),
        )
    val titles = listOf("Главная", "DNS", "Серверы", "MeshVPN", "Ещё")

    val statusColor =
        when (state) {
            ConnectionState.CONNECTED ->
                when (tunnelVerified) {
                    true -> RoadShieldGreen
                    false -> RoadShieldRed
                    null -> RoadShieldYellow
                }
            ConnectionState.CONNECTING, ConnectionState.SEARCHING -> RoadShieldYellow
            ConnectionState.DISCONNECTED -> RoadShieldMuted
        }
    val statusLabel =
        when (state) {
            ConnectionState.CONNECTED ->
                when (tunnelVerified) {
                    true -> "Защищено"
                    false -> "Нет выхода"
                    null -> "Проверка"
                }
            ConnectionState.CONNECTING -> "Подключение"
            ConnectionState.SEARCHING -> "Подбор узла"
            ConnectionState.DISCONNECTED -> "Отключено"
        }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Row(
                modifier =
                    Modifier
                        .fillMaxWidth()
                        .padding(start = 20.dp, end = 16.dp, top = 14.dp, bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier =
                        Modifier
                            .size(9.dp)
                            .clip(CircleShape)
                            .background(statusColor),
                )
                Spacer(Modifier.width(9.dp))
                Text(
                    titles[tab],
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.weight(1f),
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier =
                        Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                            .padding(horizontal = 10.dp, vertical = 5.dp),
                ) {
                    Box(
                        modifier =
                            Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(statusColor),
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        statusLabel,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    "v${BuildConfig.VERSION_NAME}",
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.75f),
                )
            }
        },
        bottomBar = {
            RoadShieldBottomBar(
                destinations = destinations,
                selected = tab,
                onSelect = { tab = it },
            )
        },
    ) { padding ->
        val contentModifier = Modifier.padding(padding)
        when (tab) {
            0 ->
                Box(contentModifier) {
                    DashboardScreen(
                        vm = vm,
                        onConnectRequested = onConnectRequested,
                        onOpenWifi = onOpenWifi,
                        onOpenServers = { tab = 2 },
                        onOpenDns = { tab = 1 },
                        onOpenMesh = { tab = 3 },
                    )
                }
            1 -> Box(contentModifier) { DnsScreen(vm = vm, onConnectRequested = onConnectRequested) }
            2 -> Box(contentModifier) { ServersScreen(vm = vm) }
            3 -> Box(contentModifier) { MeshScreen(vm = vm, onOpenServers = { tab = 2 }) }
            else ->
                Column(contentModifier) {
                    RsSegmented(
                        labels = listOf("Настройки", "Маршруты"),
                        selectedIndex = moreSubTab,
                        onSelect = { moreSubTab = it },
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    )
                    Box(Modifier.weight(1f)) {
                        if (moreSubTab == 0) {
                            SettingsScreen(vm = vm, onRequestBiometric = onRequestBiometric)
                        } else {
                            RoutingScreen(vm = vm)
                        }
                    }
                }
        }
    }
}

@Composable
private fun RoadShieldBottomBar(
    destinations: List<NavDestination>,
    selected: Int,
    onSelect: (Int) -> Unit,
) {
    Row(
        modifier =
            Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface)
                .navigationBarsPadding()
                .padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        destinations.forEachIndexed { index, destination ->
            val active = index == selected
            val pillAlpha by animateFloatAsState(
                targetValue = if (active) 1f else 0f,
                animationSpec = tween(220),
                label = "nav-pill",
            )
            val iconScale by animateFloatAsState(
                targetValue = if (active) 1.06f else 1f,
                animationSpec = tween(180),
                label = "nav-icon",
            )
            val contentColor by animateColorAsState(
                targetValue =
                    if (active) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                animationSpec = tween(180),
                label = "nav-color",
            )
            Column(
                modifier =
                    Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(16.dp))
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                        ) { onSelect(index) }
                        .padding(vertical = 6.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier =
                        Modifier
                            .height(30.dp)
                            .clip(RoundedCornerShape(999.dp))
                            .background(MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f * pillAlpha))
                            .padding(horizontal = 18.dp),
                ) {
                    Box(modifier = Modifier.scale(iconScale)) {
                        when {
                            destination.isMesh ->
                                MeshGlyph(
                                    modifier = Modifier.size(22.dp),
                                    tint = contentColor,
                                )
                            destination.icon != null ->
                                Icon(
                                    destination.icon,
                                    contentDescription = destination.contentDescription,
                                    tint = contentColor,
                                    modifier = Modifier.size(22.dp),
                                )
                        }
                    }
                }
                Text(
                    destination.label,
                    fontSize = 10.5.sp,
                    fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                    color = contentColor,
                    maxLines = 1,
                )
            }
        }
    }
}
