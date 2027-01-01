package com.roadshield.core.network.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PanelSubscriptionTest {
    @Test
    fun `accepts valid marzban s-ui and 3x-ui subscription urls`() {
        assertEquals(
            "https://panel.example.com:2053/sub/AbCd1234_x",
            PanelSubscription.normalizeInput("https://panel.example.com:2053/sub/AbCd1234_x"),
        )
        assertEquals(
            "https://vpn.example.org/sub/token-1234",
            PanelSubscription.normalizeInput("  https://vpn.example.org/sub/token-1234/  "),
        )
        assertTrue(PanelSubscription.isSubscriptionUrl("https://host.example/sub/1234abcd"))
        assertTrue(PanelSubscription.kindOf("https://panel.example.com/marzban/sub/1234") == PanelSubscription.PanelKind.MARZBAN)
        assertTrue(PanelSubscription.kindOf("https://panel.example.com/3x-ui/sub/1234") == PanelSubscription.PanelKind.THREE_X_UI)
        assertTrue(PanelSubscription.kindOf("https://panel.example.com/s-ui/sub/1234") == PanelSubscription.PanelKind.S_UI)
    }

    @Test
    fun `rejects plain http credentials query and whitespace`() {
        assertNull(PanelSubscription.normalizeInput("http://panel.example.com/sub/1234"))
        assertNull(PanelSubscription.normalizeInput("https://user:pass@panel.example.com/sub/1234"))
        assertNull(PanelSubscription.normalizeInput("https://panel.example.com/sub/1234?token=secret"))
        assertNull(PanelSubscription.normalizeInput("https://panel.example.com/sub/1234#frag"))
        assertNull(PanelSubscription.normalizeInput("https://panel.example.com/sub/12 34"))
        assertNull(PanelSubscription.normalizeInput("https://panel.example.com/"))
        assertNull(PanelSubscription.normalizeInput(""))
        assertNull(PanelSubscription.normalizeInput("https://panel.example.com:99999/sub/1234"))
    }

    @Test
    fun `builds subscription link from panel base and token`() {
        assertEquals(
            "https://panel.example.com:2053/sub/AbCd1234",
            PanelSubscription.buildFromPanel("https://panel.example.com:2053/", "AbCd1234"),
        )
        assertNull(PanelSubscription.buildFromPanel("http://panel.example.com", "AbCd1234"))
        assertNull(PanelSubscription.buildFromPanel("https://panel.example.com/path", "AbCd1234"))
        assertNull(PanelSubscription.buildFromPanel("https://panel.example.com", "bad token"))
        assertNull(PanelSubscription.buildFromPanel("https://panel.example.com", "ab"))
        assertFalse(PanelSubscription.isSubscriptionUrl("https://panel.example.com/other/1234"))
    }
}
