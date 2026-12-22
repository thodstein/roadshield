package com.roadshield.app.ui

import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import com.roadshield.app.ui.screens.DashboardScreen
import com.roadshield.app.ui.screens.RoutingScreen
import com.roadshield.app.ui.screens.SettingsScreen

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RoadShieldApp(
    vm: RoadShieldViewModel,
    onConnectRequested: () -> Unit,
    onOpenWifi: () -> Unit,
    onRequestBiometric: () -> Unit,
) {
    var tab by remember { mutableIntStateOf(0) }
    val titles = listOf("RoadShield • Главная", "Маршрутизация", "Каналы и настройки")

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(titles[tab], style = MaterialTheme.typography.titleMedium) },
                colors =
                    TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.background,
                        titleContentColor = MaterialTheme.colorScheme.onBackground,
                    ),
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Default.Home, contentDescription = "Главная") },
                    label = { Text("Главная") },
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.AutoMirrored.Filled.List, contentDescription = "Маршрутизация") },
                    label = { Text("Маршруты") },
                )
                NavigationBarItem(
                    selected = tab == 2,
                    onClick = { tab = 2 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = "Настройки") },
                    label = { Text("Настройки") },
                )
            }
        },
    ) { padding ->
        val contentModifier = Modifier.padding(padding)
        when (tab) {
            0 ->
                androidx.compose.foundation.layout.Box(contentModifier) {
                    DashboardScreen(vm = vm, onConnectRequested = onConnectRequested, onOpenWifi = onOpenWifi)
                }
            1 ->
                androidx.compose.foundation.layout.Box(contentModifier) {
                    RoutingScreen(vm = vm)
                }
            else ->
                androidx.compose.foundation.layout.Box(contentModifier) {
                    SettingsScreen(vm = vm, onRequestBiometric = onRequestBiometric)
                }
        }
    }
}
