package com.roadshield.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.roadshield.app.ui.theme.RsCard
import com.roadshield.core.network.model.LocationStatus

/**
 * Permanent grid of all 20 VPN locations. A location is tappable only when a real scanned node
 * is bound to it; otherwise it shows "подбор" and the header refresh runs discovery.
 */
@Composable
fun LocationsCard(
    locations: List<LocationStatus>,
    selectedTag: String,
    busy: Boolean,
    onSelect: (String) -> Unit,
    onRefresh: () -> Unit,
    modifier: Modifier = Modifier,
) {
    RsCard(modifier = modifier.fillMaxWidth()) {
        Column(Modifier.padding(start = 14.dp, end = 10.dp, top = 12.dp, bottom = 12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    Icons.Filled.Star,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(8.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        "Локации VPN · 20 городов",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        "Постоянный каталог: выбор быстрейшего проверенного узла страны или региона",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                IconButton(onClick = onRefresh, enabled = !busy) {
                    Icon(Icons.Filled.Refresh, contentDescription = "Обновить локации", modifier = Modifier.size(19.dp))
                }
            }
            Spacer(Modifier.height(10.dp))
            locations.chunked(2).forEach { rowItems ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    rowItems.forEach { status ->
                        LocationTile(
                            status = status,
                            selected = status.node?.outboundTag == selectedTag,
                            onClick = { status.node?.let { onSelect(it.outboundTag) } },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    if (rowItems.size == 1) Spacer(Modifier.weight(1f))
                }
                Spacer(Modifier.height(8.dp))
            }
        }
    }
}

@Composable
private fun LocationTile(
    status: LocationStatus,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val location = status.location
    val container =
        when {
            selected -> MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)
            status.available -> MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
            else -> MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.28f)
        }
    val borderColor =
        if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f)
    Box(
        modifier =
            modifier
                .height(66.dp)
                .background(container, RoundedCornerShape(14.dp))
                .border(1.dp, borderColor, RoundedCornerShape(14.dp))
                .clickable(enabled = status.available, onClick = onClick),
    ) {
        Column(Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(location.flag, fontSize = 16.sp)
                Spacer(Modifier.width(6.dp))
                Text(
                    location.city,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
            }
            Spacer(Modifier.height(3.dp))
            Text(
                when {
                    selected && status.latencyMs > 0 -> "Выбрано · ${status.latencyMs} мс"
                    selected -> "Выбрано"
                    status.available && status.latencyMs > 0 ->
                        (if (status.exactMatch) "" else "рядом · ") + "${status.latencyMs} мс"
                    status.available -> (if (status.exactMatch) "доступно" else "рядом")
                    else -> "подбор узла"
                },
                style = MaterialTheme.typography.labelSmall,
                fontSize = 10.sp,
                color =
                    when {
                        selected -> MaterialTheme.colorScheme.primary
                        status.available -> MaterialTheme.colorScheme.tertiary
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    },
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
