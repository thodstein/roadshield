package com.roadshield.app.ui.screens

import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldGreen
import com.roadshield.app.ui.theme.RoadShieldMuted
import com.roadshield.app.ui.theme.RoadShieldRed
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.app.util.AppCategory
import com.roadshield.app.util.InstalledApps
import com.roadshield.core.health.SniffedRoute
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.ServiceDomains
import com.roadshield.core.network.model.ServiceGroup

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RoutingScreen(vm: RoadShieldViewModel) {
    val profile by vm.profile.collectAsState()
    val apps by vm.apps.collectAsState()
    val sniffer by vm.snifferDomains.collectAsState()
    val liveConnections by vm.liveConnections.collectAsState()
    val message by vm.message.collectAsState()
    var selectedTab by remember { mutableIntStateOf(0) }
    var search by remember { mutableStateOf("") }
    var appCategory by remember { mutableStateOf(AppCategory.ALL) }
    var newDomain by remember { mutableStateOf("") }
    var newDomainProxy by remember { mutableStateOf(true) }
    val tabs = listOf("Приложения", "Домены", "Соединения")

    Column(Modifier.fillMaxSize().padding(horizontal = 14.dp, vertical = 10.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            tabs.forEachIndexed { index, title ->
                FilterChip(
                    selected = selectedTab == index,
                    onClick = { selectedTab = index },
                    label = { Text(title, fontSize = 12.sp) },
                )
            }
        }
        Spacer(Modifier.height(6.dp))
        message?.let { text ->
            RsCard(
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.45f),
                modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
            ) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(text, modifier = Modifier.weight(1f), fontSize = 12.sp)
                    TextButton(onClick = { vm.clearMessage() }) { Text("OK") }
                }
            }
        }
        when (selectedTab) {
            0 -> {
                val excludedSet = profile.excludedPackages.toSet()
                val filteredApps =
                    apps.filter { entry ->
                        val matchesQuery =
                            entry.label.contains(search, ignoreCase = true) ||
                                entry.packageName.contains(search, ignoreCase = true)
                        val matchesCategory =
                            when (appCategory) {
                                AppCategory.ALL -> true
                                AppCategory.EXCLUDED -> entry.packageName in excludedSet
                                else -> entry.category == appCategory
                            }
                        matchesQuery && matchesCategory
                    }
                AppsTab(
                    vm = vm,
                    search = search,
                    onSearchChange = { search = it },
                    selectedCategory = appCategory,
                    onCategoryChange = { appCategory = it },
                    allApps = apps,
                    apps = filteredApps,
                    excludedCount = profile.excludedPackages.size,
                )
            }
            1 ->
                DomainsTab(
                    vm = vm,
                    newDomain = newDomain,
                    onNewDomainChange = { newDomain = it },
                    newDomainProxy = newDomainProxy,
                    onRouteChange = { newDomainProxy = it },
                )
            else -> SnifferTab(vm = vm, sniffer = sniffer, liveConnections = liveConnections)
        }
    }
}

@Composable
private fun AppsTab(
    vm: RoadShieldViewModel,
    search: String,
    onSearchChange: (String) -> Unit,
    selectedCategory: AppCategory,
    onCategoryChange: (AppCategory) -> Unit,
    allApps: List<com.roadshield.app.util.AppEntry>,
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
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            AppCategory.entries.forEach { cat ->
                FilterChip(
                    selected = selectedCategory == cat,
                    onClick = { onCategoryChange(cat) },
                    label = { Text(cat.title, fontSize = 11.sp) },
                )
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(bottom = 4.dp)) {
            Text(
                "В обход VPN: $excludedCount",
                fontSize = 12.sp,
                color = RoadShieldMuted,
                modifier = Modifier.weight(1f),
            )
            OutlinedButton(
                onClick = {
                    val recommended = allApps.filter { InstalledApps.isRecommendedExclusion(it) }.map { it.packageName }
                    vm.applyRecommendedExclusions(recommended)
                },
            ) {
                Text("Исключить банки/Гос", fontSize = 11.sp)
            }
        }
        LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            items(apps, key = { it.packageName }) { app ->
                Surface(
                    color = MaterialTheme.colorScheme.surface,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(end = 10.dp)) {
                        Checkbox(
                            checked = app.packageName in excluded,
                            onCheckedChange = { vm.setExcludedPackage(app.packageName, it) },
                        )
                        Column(Modifier.weight(1f)) {
                            Text(app.label, fontSize = 13.sp)
                            Text(app.packageName, fontSize = 10.sp, color = RoadShieldMuted, fontFamily = FontFamily.Monospace)
                        }
                        if (app.category != AppCategory.ALL) {
                            Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = RoundedCornerShape(6.dp)) {
                                Text(
                                    app.category.title,
                                    fontSize = 9.sp,
                                    color = RoadShieldMuted,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                )
                            }
                        }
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
    var showPresets by remember { mutableStateOf(false) }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Каналы по сервисам (Per-Service Outbound)", fontWeight = FontWeight.Bold)
                ServiceGroup.entries.forEach { group ->
                    val current =
                        when (group) {
                            ServiceGroup.TELEGRAM -> profile.telegramChannel
                            ServiceGroup.CLAUDE -> profile.claudeChannel
                            ServiceGroup.AI_GENERAL -> profile.aiGeneralChannel
                            ServiceGroup.HUGGINGFACE -> profile.huggingfaceChannel
                            ServiceGroup.YOUTUBE -> profile.youtubeChannel
                        }
                    val allowed =
                        when (group) {
                            ServiceGroup.TELEGRAM -> listOf(OutboundChannel.WARP, OutboundChannel.WORKER, OutboundChannel.PRIMARY_AUTO)
                            ServiceGroup.CLAUDE -> listOf(OutboundChannel.WORKER, OutboundChannel.WARP)
                            ServiceGroup.AI_GENERAL -> listOf(OutboundChannel.PRIMARY_AUTO, OutboundChannel.WARP, OutboundChannel.WORKER)
                            ServiceGroup.HUGGINGFACE -> listOf(OutboundChannel.PRIMARY_AUTO, OutboundChannel.WARP, OutboundChannel.WORKER, OutboundChannel.DIRECT)
                            ServiceGroup.YOUTUBE -> listOf(OutboundChannel.WARP, OutboundChannel.DIRECT)
                        }
                    Text("${group.title}: ${current.title}", fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                    ) {
                        allowed.forEach { channel ->
                            FilterChip(
                                selected = current == channel,
                                onClick = { vm.setChannel(group, channel) },
                                label = { Text(channel.title, fontSize = 10.sp) },
                            )
                        }
                    }
                    val bindingKey =
                        when (group) {
                            ServiceGroup.TELEGRAM -> "telegram"
                            ServiceGroup.CLAUDE -> "claude"
                            ServiceGroup.AI_GENERAL -> "ai_general"
                            ServiceGroup.HUGGINGFACE -> "huggingface"
                            ServiceGroup.YOUTUBE -> "youtube"
                        }
                    val boundTag = profile.serviceNodeBindings[bindingKey].orEmpty()
                    if (profile.customServers.any { it.enabled }) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.horizontalScroll(rememberScrollState()),
                        ) {
                            FilterChip(
                                selected = boundTag.isBlank(),
                                onClick = { vm.setServiceNodeBinding(bindingKey, "auto") },
                                label = { Text("Узел: авто", fontSize = 9.sp) },
                            )
                            profile.customServers.filter { it.enabled }.take(6).forEach { node ->
                                FilterChip(
                                    selected = boundTag == node.outboundTag,
                                    onClick = { vm.setServiceNodeBinding(bindingKey, node.outboundTag) },
                                    label = { Text(node.name.take(12), fontSize = 9.sp) },
                                )
                            }
                        }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("YouTube через WARP (никогда Worker)", modifier = Modifier.weight(1f), fontSize = 13.sp)
                    Switch(checked = profile.youtubeEnabled, onCheckedChange = { vm.setYoutubeEnabled(it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("GeoIP RU напрямую (rs-geoip-ru.srs)", modifier = Modifier.weight(1f), fontSize = 12.sp)
                    Switch(checked = profile.geoipRuDirect, onCheckedChange = { vm.setGeoipRuDirect(it) })
                }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Пакеты сервисов в обход (Максимум)", fontWeight = FontWeight.Bold)
                Text("Базовые Google (Поиск, Gmail, Диск, Карты) и .ru/.рф остаются напрямую.", fontSize = 11.sp, color = RoadShieldMuted)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Google Auth & Media (Antigravity Web, OAuth, Flow)", modifier = Modifier.weight(1f), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    Switch(checked = profile.bypassGoogleAuth, onCheckedChange = { vm.setBypassGoogleAuth(it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("AI-инструменты (Perplexity, Grok, Cursor, DeepSeek)", modifier = Modifier.weight(1f), fontSize = 12.sp)
                    Switch(checked = profile.bypassAiExtended, onCheckedChange = { vm.setBypassPack("ai_extended", it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Разработка и облака (GitHub, JetBrains, Docker)", modifier = Modifier.weight(1f), fontSize = 12.sp)
                    Switch(checked = profile.bypassDevCloud, onCheckedChange = { vm.setBypassPack("dev_cloud", it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Работа и дизайн (Notion, Figma, Slack, Proton)", modifier = Modifier.weight(1f), fontSize = 12.sp)
                    Switch(checked = profile.bypassProductivity, onCheckedChange = { vm.setBypassPack("productivity", it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Соцсети и звонки (Discord, X, Instagram, WhatsApp)", modifier = Modifier.weight(1f), fontSize = 12.sp)
                    Switch(checked = profile.bypassSocialComm, onCheckedChange = { vm.setBypassPack("social_comm", it) })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Медиа и поездки (Spotify, Netflix, без Worker)", modifier = Modifier.weight(1f), fontSize = 12.sp)
                    Switch(checked = profile.bypassMediaTravel, onCheckedChange = { vm.setBypassPack("media_travel", it) })
                }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("AI Geo-Leak Guard", fontWeight = FontWeight.Bold)
                Text("Claude / Anthropic защищается всегда (fail-closed).", fontSize = 11.sp, color = RoadShieldMuted)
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

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Встроенные группы доменов", fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    TextButton(onClick = { showPresets = !showPresets }) {
                        Text(if (showPresets) "Скрыть" else "Показать", fontSize = 11.sp)
                    }
                }
                if (showPresets) {
                    PresetGroup("Telegram", ServiceDomains.TELEGRAM)
                    PresetGroup("Claude / Anthropic", ServiceDomains.CLAUDE)
                    PresetGroup("OpenAI / ChatGPT", ServiceDomains.OPENAI)
                    PresetGroup("Google AI / Flow / Antigravity", ServiceDomains.GOOGLE_AI)
                    PresetGroup("Hugging Face / AI Hub", ServiceDomains.HUGGINGFACE_DOMAINS)
                    PresetGroup("AI Расширенный (Perplexity/Grok/Cursor/...)", ServiceDomains.AI_EXTENDED_DOMAINS)
                    PresetGroup("Разработка и облака", ServiceDomains.DEV_CLOUD_DOMAINS)
                    PresetGroup("Работа и дизайн", ServiceDomains.PRODUCTIVITY_DOMAINS)
                    PresetGroup("Соцсети и звонки", ServiceDomains.SOCIAL_COMM_DOMAINS)
                    PresetGroup("Медиа и поездки (без Worker)", ServiceDomains.MEDIA_TRAVEL_DOMAINS)
                    PresetGroup("YouTube (без Worker)", ServiceDomains.YOUTUBE)
                    PresetGroup("Напрямую (Direct)", ServiceDomains.DIRECT_TLDS)
                }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Пользовательские домены", fontWeight = FontWeight.Bold)
                profile.customDomains.forEach { rule ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "${rule.domain} → ${if (rule.route == DomainRoute.PROXY) "туннель" else "напрямую"}",
                            modifier = Modifier.weight(1f),
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                        TextButton(onClick = { vm.removeCustomDomain(rule.domain) }) { Text("Удалить", fontSize = 11.sp) }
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
                    FilterChip(selected = newDomainProxy, onClick = { onRouteChange(true) }, label = { Text("В туннель", fontSize = 11.sp) })
                    FilterChip(selected = !newDomainProxy, onClick = { onRouteChange(false) }, label = { Text("Напрямую", fontSize = 11.sp) })
                    Button(onClick = {
                        vm.addCustomDomain(newDomain, if (newDomainProxy) DomainRoute.PROXY else DomainRoute.DIRECT)
                        onNewDomainChange("")
                    }) { Text("Добавить", fontSize = 12.sp) }
                }
            }
        }

        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Базы правил (.srs)", fontWeight = FontWeight.Bold)
                Text(
                    if (lastSrs > 0) {
                        "Последнее обновление: ${java.util.Date(lastSrs)}"
                    } else {
                        "Обновление выполняется только через активный туннель с проверкой SHA-256"
                    },
                    fontSize = 11.sp,
                    color = RoadShieldMuted,
                )
                OutlinedButton(onClick = { vm.updateSrs() }) { Text("Обновить базы правил", fontSize = 12.sp) }
            }
        }
    }
}

@Composable
private fun PresetGroup(
    title: String,
    domains: List<String>,
) {
    Column(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
        Text("$title (${domains.size})", fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
        Text(domains.joinToString(", "), fontSize = 10.sp, color = RoadShieldMuted, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun SnifferTab(
    vm: RoadShieldViewModel,
    sniffer: List<com.roadshield.core.health.SniffedDomain>,
    liveConnections: List<com.roadshield.app.data.RoadShieldRepository.LiveConnection>,
) {
    val troubleshoot by vm.siteTroubleshoot.collectAsState()
    var probeDomain by remember { mutableStateOf("antigravity.google") }
    Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Почему сайт не открывается? (Troubleshooter)", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(
                        value = probeDomain,
                        onValueChange = { probeDomain = it },
                        singleLine = true,
                        label = { Text("Домен", fontSize = 10.sp) },
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(onClick = { vm.diagnoseSite(probeDomain) }) {
                        Text("Проверить", fontSize = 11.sp)
                    }
                }
                troubleshoot?.let { res ->
                    Text("${res.domain} → ${res.routedOutbound}: ${res.verdict}", fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Direct: ${res.directStatus ?: "×"} (${res.directLatencyMs} мс) • VPN: ${res.proxyStatus ?: "×"} (${res.proxyLatencyMs} мс)",
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = RoadShieldMuted,
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(res.suggestion, modifier = Modifier.weight(1f), fontSize = 10.sp, color = RoadShieldMuted)
                        TextButton(onClick = { vm.addDomainFromSniffer(res.domain) }) { Text("+VPN", fontSize = 10.sp) }
                    }
                }
            }
        }
        RsCard(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.fillMaxWidth().padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Быстро добавить в туннель (Flow / Antigravity)", fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                androidx.compose.foundation.lazy.LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(ServiceDomains.SNIFFER_QUICK_DOMAINS, key = { it }) { d ->
                        OutlinedButton(onClick = { vm.addDomainFromSniffer(d) }) {
                            Text("+ $d", fontSize = 9.sp, maxLines = 1)
                        }
                    }
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Активные соединения (${liveConnections.size})", modifier = Modifier.weight(1f), fontSize = 12.sp, color = RoadShieldMuted)
            OutlinedButton(onClick = {
                vm.refreshSniffer()
                vm.refreshLiveConnections()
            }) { Text("Обновить", fontSize = 11.sp) }
            if (liveConnections.isNotEmpty()) {
                TextButton(onClick = { vm.closeAllLiveConnections() }) { Text("Сброс", fontSize = 11.sp, color = RoadShieldRed) }
            }
        }
        if (liveConnections.isEmpty() && sniffer.isEmpty()) {
            Text("Список пуст. Подключитесь и нажмите «Обновить».", color = RoadShieldMuted, fontSize = 13.sp)
        }
        LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(liveConnections, key = { "live-${it.id}-${it.host}-${it.dstPort}" }) { conn ->
                val isBlocked = conn.chains.any { it.contains("block") || it == "reject" }
                val isDirect = conn.chains.firstOrNull() == "direct-out"
                val color = if (isBlocked) RoadShieldRed else if (isDirect) RoadShieldMuted else RoadShieldGreen
                Surface(color = MaterialTheme.colorScheme.surface, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                "${conn.host}${if (conn.dstPort.isNotBlank()) ":${conn.dstPort}" else ""}",
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                            )
                            Text(
                                "${conn.chains.joinToString(" → ").ifBlank { "direct" }} • ↑${conn.uploadBytes / 1024}К ↓${conn.downloadBytes / 1024}К",
                                fontSize = 9.sp,
                                color = color,
                            )
                        }
                        TextButton(onClick = { vm.addDomainFromSniffer(conn.host) }) { Text("+VPN", fontSize = 10.sp) }
                        if (conn.id.isNotBlank()) {
                            TextButton(onClick = { vm.closeLiveConnection(conn.id) }) { Text("✕", fontSize = 11.sp, color = RoadShieldRed) }
                        }
                    }
                }
            }
            if (liveConnections.isEmpty()) {
                items(sniffer, key = { it.host }) { entry ->
                    val (label, color) =
                        when (entry.route) {
                            SniffedRoute.PROXY -> "Proxy" to RoadShieldGreen
                            SniffedRoute.DIRECT -> "Direct" to RoadShieldMuted
                            SniffedRoute.BLOCKED -> "Blocked" to RoadShieldRed
                        }
                    Surface(color = MaterialTheme.colorScheme.surface, shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                            Column(Modifier.weight(1f)) {
                                Text(entry.host, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                                Surface(color = color.copy(alpha = 0.14f), shape = RoundedCornerShape(6.dp)) {
                                    Text(label, fontSize = 10.sp, color = color, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
                                }
                            }
                            TextButton(onClick = { vm.addDomainFromSniffer(entry.host) }) { Text("+ В туннель", fontSize = 11.sp) }
                        }
                    }
                }
            }
        }
    }
}
