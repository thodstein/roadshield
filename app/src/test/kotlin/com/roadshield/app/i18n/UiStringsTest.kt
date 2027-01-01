package com.roadshield.app.i18n

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UiStringsTest {
    @Test
    fun `exact russian strings translate to english and stay russian in ru locale`() {
        assertEquals("Full tunnel", UiStrings.translate("Весь трафик", "en"))
        assertEquals("DNS only", UiStrings.translate("Только DNS", "en"))
        assertEquals("Smart VPN", UiStrings.translate("Умный VPN", "en"))
        assertEquals("Весь трафик", UiStrings.translate("Весь трафик", "ru"))
        assertEquals("unknown text", UiStrings.translate("unknown text", "en"))
        assertEquals("", UiStrings.translate("", "en"))
    }

    @Test
    fun `dynamic templates translate interpolated values`() {
        assertEquals("123 мс", UiStrings.translate("123 мс", "ru"))
        assertEquals("123 ms", UiStrings.translate("123 мс", "en"))
        assertEquals("2.5 МБ", UiStrings.translate("2.5 МБ", "ru"))
        assertEquals("2.5 MB", UiStrings.translate("2.5 МБ", "en"))
        assertEquals("↓ 12.5 Мбит/с · TTFB 345 мс", UiStrings.translate("↓ 12.5 Мбит/с · TTFB 345 мс", "ru"))
        assertEquals("↓ 12.5 Mbps · TTFB 345 ms", UiStrings.translate("↓ 12.5 Мбит/с · TTFB 345 мс", "en"))
    }

    @Test
    fun `dictionary covers the full extracted ui corpus`() {
        assertTrue("dictionary must stay comprehensive: ${UiStrings.dictionarySize()}", UiStrings.dictionarySize() >= 790)
    }
}
