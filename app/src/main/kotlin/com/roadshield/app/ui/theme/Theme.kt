package com.roadshield.app.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val RoadShieldBackground = Color(0xFF060B14)
val RoadShieldSurface = Color(0xFF0D1526)
val RoadShieldSurfaceElevated = Color(0xFF13203A)
val RoadShieldBorder = Color(0xFF1F3254)
val RoadShieldAccent = Color(0xFF38BDF8)
val RoadShieldAccentSoft = Color(0xFF0C4A6E)
val RoadShieldGreen = Color(0xFF10B981)
val RoadShieldYellow = Color(0xFFF59E0B)
val RoadShieldRed = Color(0xFFF43F5E)
val RoadShieldMuted = Color(0xFF94A3B8)

private val RoadShieldDarkColors =
    darkColorScheme(
        primary = RoadShieldAccent,
        onPrimary = Color(0xFF031525),
        primaryContainer = RoadShieldAccentSoft,
        onPrimaryContainer = Color(0xFFBAE6FD),
        secondary = Color(0xFF60A5FA),
        onSecondary = Color(0xFF041225),
        background = RoadShieldBackground,
        onBackground = Color(0xFFF1F5F9),
        surface = RoadShieldSurface,
        onSurface = Color(0xFFE2E8F0),
        surfaceVariant = RoadShieldSurfaceElevated,
        onSurfaceVariant = Color(0xFFCBD5E1),
        outline = RoadShieldBorder,
        outlineVariant = Color(0xFF162238),
        error = RoadShieldRed,
        onError = Color.White,
    )

private val RoadShieldLightColors =
    lightColorScheme(
        primary = Color(0xFF0284C7),
        onPrimary = Color.White,
        primaryContainer = Color(0xFFE0F2FE),
        onPrimaryContainer = Color(0xFF0C4A6E),
        secondary = Color(0xFF2563EB),
        onSecondary = Color.White,
        background = Color(0xFFF4F7FB),
        onBackground = Color(0xFF0F172A),
        surface = Color.White,
        onSurface = Color(0xFF0F172A),
        surfaceVariant = Color(0xFFEBF1F8),
        onSurfaceVariant = Color(0xFF334155),
        outline = Color(0xFFD5DFEC),
        outlineVariant = Color(0xFFE2E8F0),
        error = Color(0xFFDC2626),
        onError = Color.White,
    )

private val RoadShieldTypography =
    Typography(
        titleLarge = TextStyle(fontSize = 20.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.2).sp),
        titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold),
        titleSmall = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.SemiBold),
        bodyMedium = TextStyle(fontSize = 13.sp, lineHeight = 18.sp),
        bodySmall = TextStyle(fontSize = 11.sp, lineHeight = 15.sp),
        labelMedium = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Medium),
        labelSmall = TextStyle(fontSize = 10.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.2.sp),
    )

private val RoadShieldShapes =
    Shapes(
        small = RoundedCornerShape(10.dp),
        medium = RoundedCornerShape(14.dp),
        large = RoundedCornerShape(18.dp),
    )

@Composable
fun RoadShieldTheme(
    darkTheme: Boolean = true,
    accentColor: String = "sky",
    content: @Composable () -> Unit,
) {
    val accentDark =
        when (accentColor.lowercase()) {
            "emerald" -> Color(0xFF10B981)
            "violet" -> Color(0xFFA78BFA)
            "amber" -> Color(0xFFF59E0B)
            else -> RoadShieldAccent
        }
    val accentLight =
        when (accentColor.lowercase()) {
            "emerald" -> Color(0xFF059669)
            "violet" -> Color(0xFF7C3AED)
            "amber" -> Color(0xFFD97706)
            else -> Color(0xFF0284C7)
        }
    val scheme =
        if (darkTheme) {
            RoadShieldDarkColors.copy(primary = accentDark, primaryContainer = accentDark.copy(alpha = 0.22f))
        } else {
            RoadShieldLightColors.copy(primary = accentLight, primaryContainer = accentLight.copy(alpha = 0.16f))
        }
    MaterialTheme(
        colorScheme = scheme,
        typography = RoadShieldTypography,
        shapes = RoadShieldShapes,
        content = content,
    )
}

@Composable
fun RsCard(
    modifier: Modifier = Modifier,
    containerColor: Color = MaterialTheme.colorScheme.surface,
    borderColor: Color = MaterialTheme.colorScheme.outline.copy(alpha = 0.7f),
    content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit,
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = containerColor),
        border = BorderStroke(1.dp, borderColor),
        content = content,
    )
}
