@file:OptIn(ExperimentalMaterial3Api::class)

package com.roadshield.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import com.roadshield.app.i18n.AppText as Text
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.roadshield.app.data.RoadShieldRepository.LiveConnection
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.components.RsBadge
import com.roadshield.app.ui.components.RsDivider
import com.roadshield.app.ui.components.RsEmptyState
import com.roadshield.app.ui.components.RsField
import com.roadshield.app.ui.components.RsGhostButton
import com.roadshield.app.ui.components.RsLoading
import com.roadshield.app.ui.components.RsMetricTile
import com.roadshield.app.ui.components.RsMono
import com.roadshield.app.ui.components.RsPrimaryButton
import com.roadshield.app.ui.components.RsSecondaryButton
import com.roadshield.app.ui.components.RsSegmented
import com.roadshield.app.ui.components.RsToggleRow
import com.roadshield.app.ui.components.RsTone
import com.roadshield.app.ui.components.foreground
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.app.util.AppCategory
import com.roadshield.app.util.AppEntry
import com.roadshield.app.util.InstalledApps
import com.roadshield.core.health.SniffedDomain
import com.roadshield.core.health.SniffedRoute
import com.roadshield.core.network.model.DomainRoute
import com.roadshield.core.network.model.OutboundChannel
import com.roadshield.core.network.model.ServiceDomains
import com.roadshield.core.network.model.ServiceGroup
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val ROUTING_TABS = listOf("Приложения", "Домены", "Соединения")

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

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .padding(start = 16.dp, end = 16.dp, top = 6.dp),
    ) {
        RsSegmented(
            labels = ROUTING_TABS,
            selectedIndex = selectedTab,
            onSelect = { selectedTab = it },
        )

        message?.let { text ->
            Spacer(Modifier.height(8.dp))
            MessageBanner(text = text, onClose = vm::clearMessage)
        }

        Spacer(Modifier.height(10.dp))

        Box(modifier = Modifier.fillMaxWidth().weight(1f)) {
            when (selectedTab) {
                0 ->
                    AppsTab(
                        vm = vm,
                        search = search,
                        onSearchChange = { search = it },
                        selectedCategory = appCategory,
                        onCategoryChange = { appCategory = it },
                        allApps = apps,
                        apps = filteredApps,
                        excluded = excludedSet,
                    )
                1 ->
                    DomainsTab(
                        vm = vm,
                        newDomain = newDomain,
                        onNewDomainChange = { newDomain = it },
                        newDomainProxy = newDomainProxy,
                        onRouteChange = { newDomainProxy = it },
                    )
                else ->
                    ConnectionsTab(
                        vm = vm,
                        sniffer = sniffer,
                        liveConnections = liveConnections,
                    )
            }
        }
    }
}

@Composable
private fun MessageBanner(
    text: String,
    onClose: () -> Unit,
) {
    RsCard(
        modifier = Modifier.fillMaxWidth(),
        containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.5f),
        borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.45f),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(start = 12.dp, end = 6.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                Icons.Filled.Info,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(18.dp),
            )
            Spacer(Modifier.width(9.dp))
            Text(
                text,
                modifier = Modifier.weight(1f),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            TextButton(
                onClick = onClose,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
            ) {
                Text("OK", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared card scaffold
// ---------------------------------------------------------------------------

@Composable
private fun RoutingCard(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    icon: ImageVector? = null,
    borderColor: Color = MaterialTheme.colorScheme.outline,
    headerAction: (@Composable () -> Unit)? = null,
    padded: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    RsCard(modifier = modifier.fillMaxWidth(), borderColor = borderColor) {
        Column {
            Row(
                modifier =
                    Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 10.dp, top = 15.dp, bottom = if (padded) 2.dp else 9.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (icon != null) {
                    Icon(
                        icon,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(19.dp),
                    )
                    Spacer(Modifier.width(9.dp))
                }
                Column(Modifier.weight(1f)) {
                    Text(
                        title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    if (subtitle != null) {
                        Text(
                            subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                if (headerAction != null) {
                    headerAction()
                }
            }
            if (padded) {
                Column(
                    Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    content = content,
                )
            } else {
                Column(content = content)
            }
        }
    }
}

@Composable
private fun InsetDivider() {
    RsDivider(modifier = Modifier.padding(horizontal = 16.dp))
}

// ---------------------------------------------------------------------------
// Tab 1: Applications
// ---------------------------------------------------------------------------

@Composable
private fun AppsTab(
    vm: RoadShieldViewModel,
    search: String,
    onSearchChange: (String) -> Unit,
    selectedCategory: AppCategory,
    onCategoryChange: (AppCategory) -> Unit,
    allApps: List<AppEntry>,
    apps: List<AppEntry>,
    excluded: Set<String>,
) {
    LaunchedEffect(Unit) { vm.refreshApps() }

    Column(Modifier.fillMaxSize()) {
        RsField(
            value = search,
            onValueChange = onSearchChange,
            label = "Поиск приложений",
            placeholder = "Название или пакет",
            leadingIcon = Icons.Filled.Search,
            trailingIcon = {
                if (search.isNotEmpty()) {
                    Box(
                        modifier =
                            Modifier
                                .size(34.dp)
                                .clip(CircleShape)
                                .clickable { onSearchChange("") }
                                .semantics { contentDescription = "Очистить поиск" },
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            Icons.Filled.Close,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            },
        )

        Spacer(Modifier.height(10.dp))

        Row(
            modifier =
                Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            AppCategory.entries.forEach { category ->
                val selected = selectedCategory == category
                FilterChip(
                    selected = selected,
                    onClick = { onCategoryChange(category) },
                    label = { Text(category.title, style = MaterialTheme.typography.labelLarge) },
                    leadingIcon =
                        if (selected) {
                            {
                                Icon(
                                    Icons.Filled.Check,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                        } else {
                            null
                        },
                )
            }
        }

        Spacer(Modifier.height(10.dp))

        RsSecondaryButton(
            text = "Рекомендуемые исключения",
            onClick = {
                val recommended =
                    allApps
                        .filter { InstalledApps.isRecommendedExclusion(it) }
                        .map { it.packageName }
                vm.applyRecommendedExclusions(recommended)
            },
            icon = Icons.Filled.Star,
            modifier = Modifier.fillMaxWidth(),
        )
        Text(
            "Банки, Госуслуги, транспорт и навигаторы — чтобы приложения работали без сбоев.",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 5.dp, start = 2.dp, end = 2.dp),
        )

        Spacer(Modifier.height(10.dp))

        Row(verticalAlignment = Alignment.CenterVertically) {
            RsBadge("В обходе VPN: ${excluded.size}", tone = RsTone.Primary)
            Spacer(Modifier.weight(1f))
            Text(
                "Показано ${apps.size} из ${allApps.size}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        Spacer(Modifier.height(8.dp))

        if (allApps.isEmpty()) {
            RsLoading(text = "Загрузка установленных приложений…")
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxWidth().weight(1f),
                contentPadding = PaddingValues(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (apps.isEmpty()) {
                    item(key = "apps-empty") {
                        RsEmptyState(
                            icon = Icons.Filled.Search,
                            title = "Ничего не найдено",
                            body = "Измените запрос или сбросьте категорию, чтобы увидеть приложения.",
                            actionText = "Сбросить фильтры",
                            onAction = {
                                onSearchChange("")
                                onCategoryChange(AppCategory.ALL)
                            },
                        )
                    }
                }
                items(apps, key = { it.packageName }) { app ->
                    AppRow(
                        app = app,
                        checked = app.packageName in excluded,
                        onToggle = { vm.setExcludedPackage(app.packageName, it) },
                    )
                }
            }
        }
    }
}

@Composable
private fun AppRow(
    app: AppEntry,
    checked: Boolean,
    onToggle: (Boolean) -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color =
            if (checked) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.42f)
            } else {
                MaterialTheme.colorScheme.surface
            },
        border =
            BorderStroke(
                1.dp,
                if (checked) {
                    MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)
                } else {
                    MaterialTheme.colorScheme.outlineVariant
                },
            ),
    ) {
        Row(
            modifier =
                Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp)
                    .clickable { onToggle(!checked) }
                    .padding(start = 4.dp, end = 12.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Checkbox(checked = checked, onCheckedChange = onToggle)
            Column(Modifier.weight(1f)) {
                Text(
                    app.label,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                RsMono(
                    app.packageName,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (app.category != AppCategory.ALL) {
                Spacer(Modifier.width(8.dp))
                RsBadge(
                    app.category.title,
                    tone =
                        when (app.category) {
                            AppCategory.BANKS, AppCategory.GOSUSLUGI -> RsTone.Primary
                            else -> RsTone.Neutral
                        },
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tab 2: Domains and routing
// ---------------------------------------------------------------------------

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
    val dateFormat = remember { SimpleDateFormat("dd.MM.yyyy HH:mm", Locale("ru")) }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // --- Per-service outbound -----------------------------------------
        RoutingCard(
            title = "Каналы сервисов",
            subtitle = "Per-Service Outbound: свой канал и узел для каждого сервиса",
            icon = Icons.Filled.Star,
            padded = false,
        ) {
            Column(
                Modifier.padding(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 10.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ServiceGroup.entries.forEach { group ->
                    ServiceChannelBlock(vm = vm, group = group)
                }
            }
            InsetDivider()
            RsToggleRow(
                title = "YouTube через WARP",
                subtitle = "YouTube и медиа никогда не идут через Cloudflare Worker.",
                checked = profile.youtubeEnabled,
                onCheckedChange = vm::setYoutubeEnabled,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            InsetDivider()
            RsToggleRow(
                title = "GeoIP RU напрямую",
                subtitle = "Правила rs-geoip-ru.srs: .ru/.рф и российские IP — напрямую.",
                checked = profile.geoipRuDirect,
                onCheckedChange = vm::setGeoipRuDirect,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            Spacer(Modifier.height(6.dp))
        }

        // --- Bypass packs --------------------------------------------------
        RoutingCard(
            title = "Пакеты обхода",
            subtitle = "Расширенные списки сервисов идут через туннель; базовые Google и .ru — напрямую.",
            icon = Icons.Filled.Check,
            padded = false,
        ) {
            RsToggleRow(
                title = "Google Auth & Media",
                subtitle = "Antigravity Web, OAuth, Flow и медиа Google.",
                checked = profile.bypassGoogleAuth,
                onCheckedChange = vm::setBypassGoogleAuth,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            InsetDivider()
            RsToggleRow(
                title = "AI-инструменты",
                subtitle = "Perplexity, Grok, Cursor, DeepSeek и другие.",
                checked = profile.bypassAiExtended,
                onCheckedChange = { vm.setBypassPack("ai_extended", it) },
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            InsetDivider()
            RsToggleRow(
                title = "Разработка и облака",
                subtitle = "GitHub, JetBrains, Docker и облачные консоли.",
                checked = profile.bypassDevCloud,
                onCheckedChange = { vm.setBypassPack("dev_cloud", it) },
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            InsetDivider()
            RsToggleRow(
                title = "Работа и дизайн",
                subtitle = "Notion, Figma, Slack, Proton и сервисы продуктивности.",
                checked = profile.bypassProductivity,
                onCheckedChange = { vm.setBypassPack("productivity", it) },
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            InsetDivider()
            RsToggleRow(
                title = "Соцсети и звонки",
                subtitle = "Discord, X, Instagram, WhatsApp и мессенджеры.",
                checked = profile.bypassSocialComm,
                onCheckedChange = { vm.setBypassPack("social_comm", it) },
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            InsetDivider()
            RsToggleRow(
                title = "Медиа и поездки",
                subtitle = "Spotify, Netflix и тревел-сервисы (без Worker).",
                checked = profile.bypassMediaTravel,
                onCheckedChange = { vm.setBypassPack("media_travel", it) },
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            Spacer(Modifier.height(6.dp))
        }

        // --- AI Geo-Leak Guard --------------------------------------------
        RoutingCard(
            title = "AI Geo-Leak Guard",
            subtitle = "Claude / Anthropic защищается всегда (fail-closed).",
            icon = Icons.Filled.Lock,
            borderColor = MaterialTheme.colorScheme.error.copy(alpha = 0.45f),
            padded = false,
        ) {
            RsToggleRow(
                title = "Защищать OpenAI / ChatGPT",
                subtitle = "Блокировать AI-домены при обрыве или смене маршрута.",
                checked = profile.aiGuardOpenAi,
                onCheckedChange = { vm.setAiGuard(it, profile.aiGuardGemini) },
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            InsetDivider()
            RsToggleRow(
                title = "Защищать Google AI / Gemini",
                subtitle = "Включая Flow и Antigravity.",
                checked = profile.aiGuardGemini,
                onCheckedChange = { vm.setAiGuard(profile.aiGuardOpenAi, it) },
                modifier = Modifier.padding(horizontal = 4.dp),
            )
            Spacer(Modifier.height(6.dp))
        }

        // --- Custom domains ------------------------------------------------
        RoutingCard(
            title = "Пользовательские домены",
            subtitle = "Свой маршрут для любого домена: в туннель или напрямую.",
            icon = Icons.Filled.Add,
        ) {
            if (profile.customDomains.isEmpty()) {
                Text(
                    "Пока нет своих доменов. Добавьте первый — например, lh3.googleusercontent.com.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                profile.customDomains.forEach { rule ->
                    CustomDomainRow(
                        domain = rule.domain,
                        proxy = rule.route == DomainRoute.PROXY,
                        onRemove = { vm.removeCustomDomain(rule.domain) },
                    )
                }
            }

            RsField(
                value = newDomain,
                onValueChange = onNewDomainChange,
                label = "Домен",
                placeholder = "example.com",
                singleLine = true,
            )

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = newDomainProxy,
                    onClick = { onRouteChange(true) },
                    label = { Text("В туннель") },
                    leadingIcon =
                        if (newDomainProxy) {
                            { Icon(Icons.Filled.Check, null, Modifier.size(16.dp)) }
                        } else {
                            null
                        },
                )
                FilterChip(
                    selected = !newDomainProxy,
                    onClick = { onRouteChange(false) },
                    label = { Text("Напрямую") },
                    leadingIcon =
                        if (!newDomainProxy) {
                            { Icon(Icons.Filled.Check, null, Modifier.size(16.dp)) }
                        } else {
                            null
                        },
                )
            }

            RsPrimaryButton(
                text = "Добавить домен",
                onClick = {
                    vm.addCustomDomain(
                        newDomain,
                        if (newDomainProxy) DomainRoute.PROXY else DomainRoute.DIRECT,
                    )
                    onNewDomainChange("")
                },
                icon = Icons.Filled.Add,
                modifier = Modifier.fillMaxWidth(),
            )
        }

        // --- Rule sets -----------------------------------------------------
        RoutingCard(
            title = "Базы правил (.srs)",
            subtitle =
                if (lastSrs > 0) {
                    "Последнее обновление: ${dateFormat.format(Date(lastSrs))}"
                } else {
                    "Обновление выполняется через активный туннель с проверкой SHA-256."
                },
            icon = Icons.Filled.Refresh,
        ) {
            Text(
                "Правила маршрутизации и geoip обновляются атомарно: при несовпадении контрольной суммы " +
                    "сохраняется предыдущая рабочая версия.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            RsSecondaryButton(
                text = "Обновить базы правил",
                onClick = vm::updateSrs,
                icon = Icons.Filled.Refresh,
                modifier = Modifier.fillMaxWidth(),
            )
        }

        // --- Built-in presets ---------------------------------------------
        RoutingCard(
            title = "Встроенные группы доменов",
            subtitle = "Эталонные списки сервисов из конфигурации RoadShield.",
            icon = Icons.Filled.Info,
            headerAction = {
                TextButton(onClick = { showPresets = !showPresets }) {
                    Text(
                        if (showPresets) "Скрыть" else "Показать",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.Bold,
                    )
                }
            },
        ) {
            if (showPresets) {
                PresetGroup("Telegram", ServiceDomains.TELEGRAM)
                PresetGroup("Claude / Anthropic", ServiceDomains.CLAUDE)
                PresetGroup("OpenAI / ChatGPT", ServiceDomains.OPENAI)
                PresetGroup("Google AI / Flow / Antigravity", ServiceDomains.GOOGLE_AI)
                PresetGroup("Hugging Face / AI Hub", ServiceDomains.HUGGINGFACE_DOMAINS)
                PresetGroup("AI Расширенный", ServiceDomains.AI_EXTENDED_DOMAINS)
                PresetGroup("Разработка и облака", ServiceDomains.DEV_CLOUD_DOMAINS)
                PresetGroup("Работа и дизайн", ServiceDomains.PRODUCTIVITY_DOMAINS)
                PresetGroup("Соцсети и звонки", ServiceDomains.SOCIAL_COMM_DOMAINS)
                PresetGroup("Медиа и поездки", ServiceDomains.MEDIA_TRAVEL_DOMAINS)
                PresetGroup("YouTube (без Worker)", ServiceDomains.YOUTUBE)
                PresetGroup("Напрямую (Direct)", ServiceDomains.DIRECT_TLDS)
            } else {
                Text(
                    "12 групп: Telegram, Claude, OpenAI, Google AI, Hugging Face, разработка, " +
                        "продуктивность, соцсети, медиа, YouTube и прямые зоны.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun ServiceChannelBlock(
    vm: RoadShieldViewModel,
    group: ServiceGroup,
) {
    val profile by vm.profile.collectAsState()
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
            ServiceGroup.TELEGRAM ->
                listOf(OutboundChannel.WARP, OutboundChannel.WORKER, OutboundChannel.PRIMARY_AUTO)
            ServiceGroup.CLAUDE -> listOf(OutboundChannel.WORKER, OutboundChannel.WARP)
            ServiceGroup.AI_GENERAL ->
                listOf(OutboundChannel.PRIMARY_AUTO, OutboundChannel.WARP, OutboundChannel.WORKER)
            ServiceGroup.HUGGINGFACE ->
                listOf(
                    OutboundChannel.PRIMARY_AUTO,
                    OutboundChannel.WARP,
                    OutboundChannel.WORKER,
                    OutboundChannel.DIRECT,
                )
            ServiceGroup.YOUTUBE -> listOf(OutboundChannel.WARP, OutboundChannel.DIRECT)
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
    val enabledNodes = profile.customServers.filter { it.enabled }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    group.title,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                RsBadge(current.title, tone = RsTone.Primary)
            }

            ChipRow {
                allowed.forEach { channel ->
                    val selected = current == channel
                    FilterChip(
                        selected = selected,
                        onClick = { vm.setChannel(group, channel) },
                        label = { Text(channel.title, style = MaterialTheme.typography.labelMedium) },
                        leadingIcon =
                            if (selected) {
                                { Icon(Icons.Filled.Check, null, Modifier.size(15.dp)) }
                            } else {
                                null
                            },
                    )
                }
            }

            if (enabledNodes.isNotEmpty()) {
                Text(
                    "Закреплённый узел",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = FontWeight.SemiBold,
                )
                ChipRow {
                    val autoSelected = boundTag.isBlank() || boundTag == "auto"
                    FilterChip(
                        selected = autoSelected,
                        onClick = { vm.setServiceNodeBinding(bindingKey, "auto") },
                        label = { Text("Авто", style = MaterialTheme.typography.labelMedium) },
                        leadingIcon =
                            if (autoSelected) {
                                { Icon(Icons.Filled.Check, null, Modifier.size(15.dp)) }
                            } else {
                                null
                            },
                    )
                    enabledNodes.take(6).forEach { node ->
                        val selected = boundTag == node.outboundTag
                        FilterChip(
                            selected = selected,
                            onClick = { vm.setServiceNodeBinding(bindingKey, node.outboundTag) },
                            label = {
                                Text(
                                    node.name.take(18),
                                    style = MaterialTheme.typography.labelMedium,
                                    maxLines = 1,
                                )
                            },
                            leadingIcon =
                                if (selected) {
                                    { Icon(Icons.Filled.Check, null, Modifier.size(15.dp)) }
                                } else {
                                    null
                                },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ChipRow(content: @Composable () -> Unit) {
    Row(
        modifier =
            Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        content()
    }
}

@Composable
private fun CustomDomainRow(
    domain: String,
    proxy: Boolean,
    onRemove: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(start = 12.dp, end = 6.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            RsMono(
                domain,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            RsBadge(
                if (proxy) "Туннель" else "Напрямую",
                tone = if (proxy) RsTone.Primary else RsTone.Neutral,
            )
            RsGhostButton(text = "Удалить", onClick = onRemove, danger = true)
        }
    }
}

@Composable
private fun PresetGroup(
    title: String,
    domains: List<String>,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(11.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
    ) {
        Column(Modifier.padding(11.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                "$title · ${domains.size}",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                domains.joinToString(", "),
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Tab 3: Live connections + sniffer + troubleshooter
// ---------------------------------------------------------------------------

@Composable
private fun ConnectionsTab(
    vm: RoadShieldViewModel,
    sniffer: List<SniffedDomain>,
    liveConnections: List<LiveConnection>,
) {
    val troubleshoot by vm.siteTroubleshoot.collectAsState()
    var probeDomain by remember { mutableStateOf("antigravity.google") }

    Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        RoutingCard(
            title = "Диагностика сайта",
            subtitle = "Почему сайт не открывается и какой маршрут выбран.",
            icon = Icons.Filled.Search,
        ) {
            RsField(
                value = probeDomain,
                onValueChange = { probeDomain = it },
                label = "Домен",
                placeholder = "example.com",
                singleLine = true,
            )
            RsPrimaryButton(
                text = "Проверить сайт",
                onClick = { vm.diagnoseSite(probeDomain) },
                icon = Icons.Filled.PlayArrow,
                modifier = Modifier.fillMaxWidth(),
            )
            troubleshoot?.let { result ->
                TroubleshootResult(
                    domain = result.domain,
                    routedOutbound = result.routedOutbound,
                    verdict = result.verdict,
                    directStatus = result.directStatus,
                    directLatencyMs = result.directLatencyMs,
                    proxyStatus = result.proxyStatus,
                    proxyLatencyMs = result.proxyLatencyMs,
                    suggestion = result.suggestion,
                    onAddToTunnel = { vm.addDomainFromSniffer(result.domain) },
                )
            }
        }

        RoutingCard(
            title = "Быстро в туннель",
            subtitle = "Частые домены Flow / Antigravity и других сервисов.",
            icon = Icons.Filled.Add,
        ) {
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                items(ServiceDomains.SNIFFER_QUICK_DOMAINS, key = { it }) { domain ->
                    FilterChip(
                        selected = false,
                        onClick = { vm.addDomainFromSniffer(domain) },
                        label = { Text("+ $domain", style = MaterialTheme.typography.labelMedium, maxLines = 1) },
                    )
                }
            }
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                "Активные соединения",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            RsBadge("${liveConnections.size}", tone = RsTone.Primary)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            RsSecondaryButton(
                text = "Обновить",
                onClick = {
                    vm.refreshSniffer()
                    vm.refreshLiveConnections()
                },
                icon = Icons.Filled.Refresh,
                modifier = Modifier.weight(1f),
            )
            if (liveConnections.isNotEmpty()) {
                RsGhostButton(
                    text = "Закрыть все",
                    onClick = vm::closeAllLiveConnections,
                    danger = true,
                    icon = Icons.Filled.Warning,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxWidth().weight(1f),
            contentPadding = PaddingValues(bottom = 24.dp, top = 2.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (liveConnections.isEmpty() && sniffer.isEmpty()) {
                item(key = "connections-empty") {
                    RsEmptyState(
                        icon = Icons.Filled.Refresh,
                        title = "Соединений пока нет",
                        body = "Подключитесь к VPN и нажмите «Обновить», чтобы увидеть живые соединения и домены сниффера.",
                        actionText = "Обновить",
                        onAction = {
                            vm.refreshSniffer()
                            vm.refreshLiveConnections()
                        },
                    )
                }
            }

            items(liveConnections, key = { "live-${it.id}-${it.host}-${it.dstPort}" }) { conn ->
                ConnectionRow(
                    conn = conn,
                    onAddToTunnel = { vm.addDomainFromSniffer(conn.host) },
                    onClose = { if (conn.id.isNotBlank()) vm.closeLiveConnection(conn.id) },
                )
            }

            if (liveConnections.isEmpty()) {
                items(sniffer, key = { "sniff-${it.host}" }) { entry ->
                    SnifferRow(
                        entry = entry,
                        onAddToTunnel = { vm.addDomainFromSniffer(entry.host) },
                    )
                }
            }
        }
    }
}

@Composable
private fun TroubleshootResult(
    domain: String,
    routedOutbound: String,
    verdict: String,
    directStatus: Int?,
    directLatencyMs: Long,
    proxyStatus: Int?,
    proxyLatencyMs: Long,
    suggestion: String,
    onAddToTunnel: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                RsMono(
                    domain,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                RsBadge(routedOutbound, tone = RsTone.Primary)
            }
            Text(
                verdict,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                RsMetricTile(
                    label = "Напрямую",
                    value = directStatus?.toString() ?: "×",
                    sub = "${directLatencyMs.coerceAtLeast(0)} мс",
                    tone = httpTone(directStatus),
                    modifier = Modifier.weight(1f),
                )
                RsMetricTile(
                    label = "Через VPN",
                    value = proxyStatus?.toString() ?: "×",
                    sub = "${proxyLatencyMs.coerceAtLeast(0)} мс",
                    tone = httpTone(proxyStatus),
                    modifier = Modifier.weight(1f),
                )
            }
            Text(
                suggestion,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            RsGhostButton(
                text = "Добавить в туннель",
                onClick = onAddToTunnel,
                icon = Icons.Filled.Add,
            )
        }
    }
}

@Composable
private fun ConnectionRow(
    conn: LiveConnection,
    onAddToTunnel: () -> Unit,
    onClose: () -> Unit,
) {
    val isBlocked = conn.chains.any { it.contains("block") || it == "reject" }
    val isDirect = conn.chains.firstOrNull() == "direct-out"
    val tone =
        if (isBlocked) {
            RsTone.Danger
        } else if (isDirect) {
            RsTone.Neutral
        } else {
            RsTone.Success
        }
    val routeLabel =
        if (isBlocked) {
            "Блок"
        } else if (isDirect) {
            "Напрямую"
        } else {
            "Туннель"
        }
    val chainText = conn.chains.joinToString(" → ").ifBlank { "direct" }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(Modifier.padding(start = 12.dp, end = 12.dp, top = 10.dp, bottom = 6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                RsMono(
                    "${conn.host}${if (conn.dstPort.isNotBlank()) ":${conn.dstPort}" else ""}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                RsBadge(routeLabel, tone = tone)
            }
            Spacer(Modifier.height(3.dp))
            RsMono(
                "$chainText · ↑ ${formatBytes(conn.uploadBytes)} ↓ ${formatBytes(conn.downloadBytes)}",
                style = MaterialTheme.typography.labelSmall,
                color = tone.foreground(),
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RsGhostButton(text = "В туннель", onClick = onAddToTunnel, icon = Icons.Filled.Add)
                if (conn.id.isNotBlank()) {
                    RsGhostButton(text = "Закрыть", onClick = onClose, danger = true, icon = Icons.Filled.Close)
                }
            }
        }
    }
}

@Composable
private fun SnifferRow(
    entry: SniffedDomain,
    onAddToTunnel: () -> Unit,
) {
    val tone =
        when (entry.route) {
            SniffedRoute.PROXY -> RsTone.Success
            SniffedRoute.DIRECT -> RsTone.Neutral
            SniffedRoute.BLOCKED -> RsTone.Danger
        }
    val label =
        when (entry.route) {
            SniffedRoute.PROXY -> "Proxy"
            SniffedRoute.DIRECT -> "Direct"
            SniffedRoute.BLOCKED -> "Blocked"
        }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(start = 12.dp, end = 8.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                RsMono(
                    entry.host,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(4.dp))
                RsBadge(label, tone = tone)
            }
            RsGhostButton(text = "В туннель", onClick = onAddToTunnel, icon = Icons.Filled.Add)
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

private fun httpTone(status: Int?): RsTone =
    when {
        status == null -> RsTone.Neutral
        status != null && status in 200..399 -> RsTone.Success
        else -> RsTone.Danger
    }

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes Б"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.0f КБ", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format(Locale.US, "%.1f МБ", mb)
    return String.format(Locale.US, "%.2f ГБ", mb / 1024.0)
}
