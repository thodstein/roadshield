package com.roadshield.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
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
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.BuildConfig
import com.roadshield.app.runtime.ConnectionState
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

@OptIn(ExperimentalMaterial3Api::class)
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
    val titles = listOf("RoadShield", "DNS", "Серверы", "MeshVPN", "Ещё")
    val dotColor =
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

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier =
                                Modifier
                                    .size(10.dp)
                                    .clip(CircleShape)
                                    .background(dotColor),
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            titles[tab],
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                },
                actions = {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(999.dp),
                        modifier = Modifier.padding(end = 12.dp),
                    ) {
                        Text(
                            "v${BuildConfig.VERSION_NAME}",
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        )
                    }
                },
                colors =
                    TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.background,
                        titleContentColor = MaterialTheme.colorScheme.onBackground,
                    ),
            )
        },
        bottomBar = {
            NavigationBar(
                containerColor = MaterialTheme.colorScheme.surface,
                tonalElevation = 0.dp,
            ) {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Default.Home, contentDescription = "Главная") },
                    label = { Text("Главная", fontSize = 11.sp) },
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.Default.Lock, contentDescription = "DNS") },
                    label = { Text("DNS", fontSize = 11.sp) },
                )
                NavigationBarItem(
                    selected = tab == 2,
                    onClick = { tab = 2 },
                    icon = { Icon(Icons.Default.Star, contentDescription = "Серверы") },
                    label = { Text("Серверы", fontSize = 11.sp) },
                )
                NavigationBarItem(
                    selected = tab == 3,
                    onClick = { tab = 3 },
                    icon = {
                        MeshGlyph(
                            modifier = Modifier.size(24.dp),
                            tint = LocalContentColor.current,
                        )
                    },
                    label = { Text("Меш", fontSize = 11.sp) },
                )
                NavigationBarItem(
                    selected = tab == 4,
                    onClick = { tab = 4 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = "Ещё") },
                    label = { Text("Ещё", fontSize = 11.sp) },
                )
            }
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
            1 ->
                Box(contentModifier) {
                    DnsScreen(vm = vm, onConnectRequested = onConnectRequested)
                }
            2 ->
                Box(contentModifier) {
                    ServersScreen(vm = vm)
                }
            3 ->
                Box(contentModifier) {
                    MeshScreen(vm = vm, onOpenServers = { tab = 2 })
                }
            else ->
                Column(contentModifier) {
                    Surface(
                        color = MaterialTheme.colorScheme.surface,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                    ) {
                        Row(Modifier.padding(4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            listOf("Настройки", "Маршруты").forEachIndexed { idx, label ->
                                val active = moreSubTab == idx
                                Surface(
                                    modifier =
                                        Modifier
                                            .weight(1f)
                                            .clip(RoundedCornerShape(10.dp))
                                            .clickable { moreSubTab = idx },
                                    color =
                                        if (active) {
                                            MaterialTheme.colorScheme.primary
                                        } else {
                                            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                                        },
                                    shape = RoundedCornerShape(10.dp),
                                ) {
                                    Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(vertical = 8.dp)) {
                                        Text(
                                            label,
                                            fontSize = 12.sp,
                                            fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                                            color = if (active) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                                        )
                                    }
                                }
                            }
                        }
                    }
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
