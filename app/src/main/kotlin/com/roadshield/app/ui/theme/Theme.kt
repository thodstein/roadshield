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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// ---------------------------------------------------------------------------
// RoadShield Signal design tokens (v3.0).
// The legacy top-level vals are kept because existing screens reference them;
// redesigned screens should prefer MaterialTheme.colorScheme + RsTokens.
// ---------------------------------------------------------------------------

val RoadShieldBackground = Color(0xFF070B10)
val RoadShieldSurface = Color(0xFF0D141D)
val RoadShieldSurfaceElevated = Color(0xFF131C28)
val RoadShieldBorder = Color(0xFF1E2B3C)
val RoadShieldAccent = Color(0xFF4DA3FF)
val RoadShieldAccentSoft = Color(0xFF102A43)
val RoadShieldGreen = Color(0xFF34D399)
val RoadShieldYellow = Color(0xFFFBBF24)
val RoadShieldRed = Color(0xFFFB6B81)
val RoadShieldMuted = Color(0xFF9DB0C4)

/** Extended, theme-aware tokens that are not part of Material's ColorScheme. */
object RsTokens {
    val success = Color(0xFF34D399)
    val successLight = Color(0xFF059669)
    val warning = Color(0xFFFBBF24)
    val warningLight = Color(0xFFB45309)
    val danger = Color(0xFFFB6B81)
    val dangerLight = Color(0xFFE11D48)
    val info = Color(0xFF56B6F7)
    val infoLight = Color(0xFF0284C7)

    val darkInk = Color(0xFFEAF2FA)
    val darkDim = Color(0xFF9DB0C4)
    val darkFaint = Color(0xFF64788E)
    val darkLineStrong = Color(0xFF2C3D54)

    val lightInk = Color(0xFF0C1622)
    val lightDim = Color(0xFF46586C)
    val lightFaint = Color(0xFF7A8CA0)
    val lightLineStrong = Color(0xFFC2D0E0)

    val monoFont: FontFamily = FontFamily.Monospace

    val space4 = 4.dp
    val space8 = 8.dp
    val space12 = 12.dp
    val space16 = 16.dp
    val space20 = 20.dp
    val space24 = 24.dp
    val space32 = 32.dp

    val radiusCard = 18.dp
    val radiusInner = 12.dp
    val radiusControl = 11.dp
}

private val RoadShieldDarkColors =
    darkColorScheme(
        primary = RoadShieldAccent,
        onPrimary = Color(0xFF041225),
        primaryContainer = Color(0xFF102A43),
        onPrimaryContainer = Color(0xFFCFE6FF),
        secondary = Color(0xFF7C9CFF),
        onSecondary = Color(0xFF0A1430),
        secondaryContainer = Color(0xFF1B2748),
        onSecondaryContainer = Color(0xFFD7E0FF),
        tertiary = Color(0xFF2DD4A7),
        onTertiary = Color(0xFF03211A),
        background = RoadShieldBackground,
        onBackground = Color(0xFFEAF2FA),
        surface = RoadShieldSurface,
        onSurface = Color(0xFFE6EEF7),
        surfaceVariant = RoadShieldSurfaceElevated,
        onSurfaceVariant = Color(0xFFA9BBCD),
        surfaceTint = Color(0xFF4DA3FF),
        inverseSurface = Color(0xFFE6EEF7),
        inverseOnSurface = Color(0xFF101823),
        outline = RoadShieldBorder,
        outlineVariant = Color(0xFF16202E),
        error = RoadShieldRed,
        onError = Color(0xFF2A0710),
        errorContainer = Color(0xFF3D1622),
        onErrorContainer = Color(0xFFFFD9E0),
    )

private val RoadShieldLightColors =
    lightColorScheme(
        primary = Color(0xFF0B6FD6),
        onPrimary = Color.White,
        primaryContainer = Color(0xFFE3F0FF),
        onPrimaryContainer = Color(0xFF08305C),
        secondary = Color(0xFF3D5AFE),
        onSecondary = Color.White,
        secondaryContainer = Color(0xFFE6EAFF),
        onSecondaryContainer = Color(0xFF101B5C),
        tertiary = Color(0xFF059669),
        onTertiary = Color.White,
        background = Color(0xFFF4F7FB),
        onBackground = Color(0xFF0C1622),
        surface = Color.White,
        onSurface = Color(0xFF0C1622),
        surfaceVariant = Color(0xFFEEF3F9),
        onSurfaceVariant = Color(0xFF46586C),
        surfaceTint = Color(0xFF0B6FD6),
        inverseSurface = Color(0xFF101823),
        inverseOnSurface = Color(0xFFEAF2FA),
        outline = Color(0xFFD9E3EF),
        outlineVariant = Color(0xFFE7EEF6),
        error = Color(0xFFE11D48),
        onError = Color.White,
        errorContainer = Color(0xFFFFE0E7),
        onErrorContainer = Color(0xFF5C0A1E),
    )

private val RoadShieldTypography =
    Typography(
        displaySmall = TextStyle(fontSize = 32.sp, lineHeight = 38.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.6).sp),
        headlineLarge = TextStyle(fontSize = 26.sp, lineHeight = 33.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.4).sp),
        headlineMedium = TextStyle(fontSize = 23.sp, lineHeight = 30.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.3).sp),
        titleLarge = TextStyle(fontSize = 19.sp, lineHeight = 25.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.2).sp),
        titleMedium = TextStyle(fontSize = 16.sp, lineHeight = 22.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.1).sp),
        titleSmall = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold),
        bodyLarge = TextStyle(fontSize = 15.sp, lineHeight = 22.sp),
        bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
        bodySmall = TextStyle(fontSize = 12.5.sp, lineHeight = 18.sp),
        labelLarge = TextStyle(fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.1.sp),
        labelMedium = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.Medium),
        labelSmall = TextStyle(fontSize = 10.5.sp, lineHeight = 14.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.4.sp),
    )

private val RoadShieldShapes =
    Shapes(
        extraSmall = RoundedCornerShape(8.dp),
        small = RoundedCornerShape(11.dp),
        medium = RoundedCornerShape(14.dp),
        large = RoundedCornerShape(18.dp),
        extraLarge = RoundedCornerShape(26.dp),
    )

@Composable
fun RoadShieldTheme(
    darkTheme: Boolean = true,
    accentColor: String = "sky",
    content: @Composable () -> Unit,
) {
    val accentDark =
        when (accentColor.lowercase()) {
            "emerald" -> Color(0xFF2DD4A7)
            "violet" -> Color(0xFFA78BFA)
            "amber" -> Color(0xFFFBBF24)
            else -> RoadShieldAccent
        }
    val accentLight =
        when (accentColor.lowercase()) {
            "emerald" -> Color(0xFF059669)
            "violet" -> Color(0xFF7C3AED)
            "amber" -> Color(0xFFB45309)
            else -> Color(0xFF0B6FD6)
        }
    val base = if (darkTheme) RoadShieldDarkColors else RoadShieldLightColors
    val accent = if (darkTheme) accentDark else accentLight
    val scheme =
        base.copy(
            primary = accent,
            primaryContainer = accent.copy(alpha = if (darkTheme) 0.20f else 0.14f),
        )
    MaterialTheme(
        colorScheme = scheme,
        typography = RoadShieldTypography,
        shapes = RoadShieldShapes,
        content = content,
    )
}

/**
 * Standard RoadShield surface card. Kept in the theme package because every screen already
 * imports it from there.
 */
@Composable
fun RsCard(
    modifier: Modifier = Modifier,
    containerColor: Color = MaterialTheme.colorScheme.surface,
    borderColor: Color = MaterialTheme.colorScheme.outline,
    content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit,
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(RsTokens.radiusCard),
        colors = CardDefaults.cardColors(containerColor = containerColor),
        border = BorderStroke(1.dp, borderColor),
        content = content,
    )
}
