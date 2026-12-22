package com.roadshield.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldMuted
import com.roadshield.core.health.SniffedRoute
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.ServiceGroup

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RoutingScreen(vm: RoadShieldViewModel) {
    val profile by vm.profile.collectAsState()
    val apps by vm.apps.collectAsState()
    val sniffer by vm.snifferDomains.collectAsState()
    val message by vm.message.collectAsState()
    var selectedTab by remember { mutableIntStateOf(0) }
    var search by remember { mutableStateOf("") }
    var newDomain by remember { mutableStateOf("") }
    var newDomainProxy by remember { mutableStateOf(true) }
    val tabs = listOf("Приложения", "Домены", "Что не открылось?")

    Column(Modifier.fillMaxSize().padding(12.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            tabs.forEachIndexed { index, title ->
                FilterChip(
                    selected = selectedTab == index,
                    onClick = { selectedTab = index },
                    label = { Text(title, fontSize = 12.sp) },
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        message?.let { text ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(text, modifier = Modifier.weight(1f), fontSize = 12.sp, color = MaterialTheme.colorScheme.secondary)
                TextButton(onClick = { vm.clearMessage() }) { Text("OK") }
            }
        }
        when (selectedTab) {
            0 ->
                AppsTab(
                    vm = vm,
                    search = search,
                    onSearchChange = { search = it },
                    apps =
                        apps.filter {
                            it.label.contains(
                                search,
                                ignoreCase = true,
                            ) ||
                                it.packageName.contains(search, ignoreCase = true)
                        },
                    excludedCount = profile.excludedPackages.size,
                )
            1 ->
                DomainsTab(
                    vm = vm,
                    newDomain = newDomain,
                    onNewDomainChange = { newDomain = it },
                    newDomainProxy = newDomainProxy,
                    onRouteChange = { newDomainProxy = it },
                )
            else -> SnifferTab(vm = vm, sniffer = sniffer)
        }
    }
}

@Composable
private fun AppsTab(
    vm: RoadShieldViewModel,
    search: String,
    onSearchChange: (String) -> Unit,
    apps: List<com.roadshield.app.util.AppEntry>,
    excludedCount: Int,
) {
    val profile by vm.profile.collectAsState()
    val excluded = profile.excludedPackages.toSet()
    LaunchedEffect(Unit) { vm.refreshApps() }
    Column(Modifier.fillMaxSize()) {
        OutlinedTextField(
            value = search,
            onValueChange = onSearchChange,
            label = { Text("Поиск приложений") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Text(
            "В обход VPN (банки, Госуслуги, такси, навигаторы): выбрано $excludedCount",
            fontSize = 12.sp,
            color = RoadShieldMuted,
            modifier = Modifier.padding(vertical = 6.dp),
        )
        LazyColumn(Modifier.fillMaxSize()) {
            items(apps, key = { it.packageName }) { app ->
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Checkbox(
                        checked = app.packageName in excluded,
                        onCheckedChange = { vm.setExcludedPackage(app.packageName, it) },
                    )
                    Column(Modifier.weight(1f)) {
                        Text(app.label, fontSize = 14.sp)
                        Text(app.packageName, fontSize = 10.sp, color = RoadShieldMuted)
                    }
                }
            }
        }
    }
}

@Composable
private fun DomainsTab(
    vm: RoadShieldViewModel,
    newDomain: String,
    onNewDomainChange: (String) -> Unit,
    newDomainProxy: Boolean,
    onRouteChange: (Boolean) -> Unit,
) {
    val profile by vm.profile.collectAsState()
    val lastSrs by vm.lastSrsUpdate.collectAsState()
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Card {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Каналы по сервисам (Per-Service Outbound)", fontWeight = FontWeight.Bold)
                ServiceGroup.entries.forEach { group ->
                    val current =
                        when (group) {
                            ServiceGroup.TELEGRAM -> profile.telegramChannel
                            ServiceGroup.CLAUDE -> profile.claudeChannel
                            ServiceGroup.AI_GENERAL -> profile.aiGeneralChannel
                            ServiceGroup.YOUTUBE -> profile.youtubeChannel
                        }
                    val allowed =
                        when (group) {
                            ServiceGroup.TELEGRAM -> listOf(OutboundChannel.WARP, OutboundChannel.WORKER, OutboundChannel.PRIMARY_AUTO)
                            ServiceGroup.CLAUDE -> listOf(OutboundChannel.WORKER, OutboundChannel.WARP)
                            ServiceGroup.AI_GENERAL -> listOf(OutboundChannel.PRIMARY_AUTO, OutboundChannel.WARP, OutboundChannel.WORKER)
                            ServiceGroup.YOUTUBE -> listOf(OutboundChannel.WARP, OutboundChannel.DIRECT)
                        }
                    Text("${group.title}: ${current.title}", fontSize = 13.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        allowed.forEach { channel ->
                            FilterChip(
                                selected = current == channel,
                                onClick = { vm.setChannel(group, channel) },
                                label = { Text(channel.title, fontSize = 10.sp) },
                            )
                        }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("YouTube через WARP (никогда Worker)", modifier = Modifier.weight(1f), fontSize = 13.sp)
                    Switch(checked = profile.youtubeEnabled, onCheckedChange = { vm.setYoutubeEnabled(it) })
                }
            }
        }

        Card {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("AI Geo-Leak Guard", fontWeight = FontWeight.Bold)
                Text("Claude / Anthropic защищается всегда (fail-closed).", fontSize = 12.sp, color = RoadShieldMuted)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Защищать OpenAI / ChatGPT", modifier = Modifier.weight(1f), fontSize = 13.sp)
                    Switch(
                        checked = profile.aiGuardOpenAi,
                        onCheckedChange = { vm.setAiGuard(it, profile.aiGuardGemini) },
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Защищать Google AI / Gemini", modifier = Modifier.weight(1f), fontSize = 13.sp)
                    Switch(
                        checked = profile.aiGuardGemini,
                        onCheckedChange = { vm.setAiGuard(profile.aiGuardOpenAi, it) },
                    )
                }
            }
        }

        Card {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Пользовательские домены", fontWeight = FontWeight.Bold)
                profile.customDomains.forEach { rule ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "${rule.domain} → ${if (rule.route == DomainRoute.PROXY) "туннель" else "напрямую"}",
                            modifier = Modifier.weight(1f),
                            fontSize = 13.sp,
                        )
                        TextButton(onClick = { vm.removeCustomDomain(rule.domain) }) { Text("Удалить") }
                    }
                }
                OutlinedTextField(
                    value = newDomain,
                    onValueChange = onNewDomainChange,
                    label = { Text("Домен (например lh3.googleusercontent.com)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = newDomainProxy, onClick = { onRouteChange(true) }, label = { Text("В туннель") })
                    FilterChip(selected = !newDomainProxy, onClick = { onRouteChange(false) }, label = { Text("Напрямую") })
                    Button(onClick = {
                        vm.addCustomDomain(newDomain, if (newDomainProxy) DomainRoute.PROXY else DomainRoute.DIRECT)
                        onNewDomainChange("")
                    }) { Text("Добавить") }
                }
            }
        }

        Card {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Базы правил (.srs)", fontWeight = FontWeight.Bold)
                Text(
                    if (lastSrs >
                        0
                    ) {
                        "Последнее обновление: ${java.util.Date(lastSrs)}"
                    } else {
                        "Обновление выполняется только через активный туннель с проверкой SHA-256"
                    },
                    fontSize = 12.sp,
                    color = RoadShieldMuted,
                )
                OutlinedButton(onClick = { vm.updateSrs() }) { Text("Обновить базы правил") }
            }
        }
    }
}

@Composable
private fun SnifferTab(
    vm: RoadShieldViewModel,
    sniffer: List<com.roadshield.core.health.SniffedDomain>,
) {
    Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Последние домены из лога sing-box (Clash API)", modifier = Modifier.weight(1f), fontSize = 12.sp, color = RoadShieldMuted)
            OutlinedButton(onClick = { vm.refreshSniffer() }) { Text("Обновить") }
        }
        if (sniffer.isEmpty()) {
            Text("Список пуст. Подключитесь и обновите список.", color = RoadShieldMuted, fontSize = 13.sp)
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(sniffer, key = { it.host }) { entry ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(entry.host, fontSize = 13.sp)
                        Text(
                            when (entry.route) {
                                SniffedRoute.PROXY -> "Proxy"
                                SniffedRoute.DIRECT -> "Direct"
                                SniffedRoute.BLOCKED -> "Blocked"
                            },
                            fontSize = 11.sp,
                            color = RoadShieldMuted,
                        )
                    }
                    TextButton(onClick = { vm.addDomainFromSniffer(entry.host) }) { Text("+ В туннель") }
                }
            }
        }
    }
}
