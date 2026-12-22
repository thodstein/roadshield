package com.roadshield.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val RoadShieldBackground = Color(0xFF0B1220)
val RoadShieldSurface = Color(0xFF121C2E)
val RoadShieldAccent = Color(0xFF38BDF8)
val RoadShieldGreen = Color(0xFF22C55E)
val RoadShieldYellow = Color(0xFFEAB308)
val RoadShieldRed = Color(0xFFEF4444)
val RoadShieldMuted = Color(0xFF94A3B8)

private val RoadShieldColors =
    darkColorScheme(
        primary = RoadShieldAccent,
        onPrimary = Color(0xFF04121F),
        secondary = Color(0xFF60A5FA),
        background = RoadShieldBackground,
        onBackground = Color(0xFFE2E8F0),
        surface = RoadShieldSurface,
        onSurface = Color(0xFFE2E8F0),
        surfaceVariant = Color(0xFF1E293B),
        onSurfaceVariant = Color(0xFFCBD5E1),
        error = RoadShieldRed,
        onError = Color.White,
    )

@Composable
fun RoadShieldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = RoadShieldColors,
        content = content,
    )
}
