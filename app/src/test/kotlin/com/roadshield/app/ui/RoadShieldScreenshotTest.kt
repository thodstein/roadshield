package com.roadshield.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.github.takahirom.roborazzi.captureRoboImage
import com.roadshield.app.i18n.AppText
import com.roadshield.app.i18n.UiStrings
import com.roadshield.app.ui.components.RsBadge
import com.roadshield.app.ui.components.RsTone
import com.roadshield.app.ui.theme.RoadShieldTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Roborazzi screenshot tests (P1.8) rendered with Robolectric NATIVE graphics.
 * Reference images live in app/src/test/screenshots/ and are verified with
 * `./gradlew verifyRoborazziDebug`.
 */
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w360dp-h640dp-xhdpi", application = android.app.Application::class)
class RoadShieldScreenshotTest {
    @get:Rule
    val composeRule = createComposeRule()

    private fun renderSignalCard(
        dark: Boolean,
        language: String,
    ) {
        UiStrings.apply(language)
        composeRule.setContent {
            RoadShieldTheme(darkTheme = dark) {
                Box(
                    modifier =
                        Modifier
                            .size(320.dp, 180.dp)
                            .background(MaterialTheme.colorScheme.background),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        AppText(
                            text = "RoadShield Signal",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onBackground,
                        )
                        AppText(
                            text = "Умный VPN",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            RsBadge("Подключено", RsTone.Success)
                            RsBadge("WARP MASQUE", RsTone.Primary)
                            RsBadge("ANYTLS", RsTone.Info)
                        }
                        AppText(
                            text = "Весь трафик · 10808",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }

    @Test
    fun signalCardDarkRussian() {
        renderSignalCard(dark = true, language = "ru")
        composeRule.onRoot().captureRoboImage("src/test/screenshots/signal_card_dark_ru.png")
        UiStrings.apply("ru")
    }

    @Test
    fun signalCardLightEnglish() {
        renderSignalCard(dark = false, language = "en")
        composeRule.onRoot().captureRoboImage("src/test/screenshots/signal_card_light_en.png")
        UiStrings.apply("ru")
    }
}
