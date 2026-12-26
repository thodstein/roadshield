package com.roadshield.core.network.model

/**
 * Canonical RoadShield v1.2.1 service domain sets. Single source of truth for the
 * sing-box generator, PAC generator, health checker and tests (see docs/reference).
 */
object ServiceDomains {
    val CLAUDE: List<String> =
        listOf(
            "anthropic.com",
            "claude.ai",
            "claude.com",
            "servd-anthropic-website.b-cdn.net",
        )

    val OPENAI: List<String> =
        listOf(
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "auth0.openai.com",
            "ai.com",
            "sora.com",
        )

    val GOOGLE_AI: List<String> =
        listOf(
            "gemini.google.com",
            "generativelanguage.googleapis.com",
            "aistudio.google.com",
            "makersuite.google.com",
            "alkalimakersuite-pa.clients6.google.com",
            "antigravity.google",
            "labs.google",
            "deepmind.google",
            "proactivebackend-pa.googleapis.com",
            "geller-pa.googleapis.com",
            "flow.google",
            "flow.google.com",
            "flowmusic.google",
            "aisandbox-pa.googleapis.com",
            "notebooklm.google.com",
            "notebooklm.google",
            "jules.google.com",
            "studio.firebase.google.com",
            "ai.google.dev",
        )

    val TELEGRAM: List<String> =
        listOf(
            "telegram.org",
            "t.me",
            "tdesktop.com",
            "telegra.ph",
            "telesco.pe",
            "telegram.me",
            "cdn-telegram.org",
        )

    val TELEGRAM_CIDRS: List<String> =
        listOf(
            "91.108.4.0/22",
            "91.108.8.0/22",
            "91.108.12.0/22",
            "91.108.16.0/22",
            "91.108.20.0/22",
            "91.108.56.0/22",
            "149.154.160.0/20",
            "2001:b28:f23d::/48",
            "2001:b28:f23f::/48",
            "2001:67c:4e8::/48",
        )

    val YOUTUBE: List<String> =
        listOf(
            "youtube.com",
            "youtu.be",
            "googlevideo.com",
            "ytimg.com",
            "ggpht.com",
            "youtubei.googleapis.com",
        )

    val HUGGINGFACE_DOMAINS: List<String> =
        listOf(
            "huggingface.co",
            "hf.co",
            "hf.space",
            "huggingface.cloud",
        )

    val DIRECT_TLDS: List<String> = listOf(".ru", ".xn--p1ai", ".su", ".by")

    val PRIVATE_CIDRS: List<String> =
        listOf(
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "fe80::/10",
        )

    /** Order used by the reference DNS rule dns-proxy. */
    val DNS_PROXY_DOMAINS: List<String> = CLAUDE + OPENAI + GOOGLE_AI + TELEGRAM + YOUTUBE

    /** Domains that must never fall back to DIRECT when AI Geo-Leak Guard is enabled. */
    val GUARDED_DOMAINS: List<String> = CLAUDE + OPENAI + GOOGLE_AI + TELEGRAM

    val RULE_SET_TAGS: List<String> =
        listOf(
            "rs-telegram",
            "rs-anthropic",
            "rs-openai",
            "rs-google-ai",
            "rs-youtube",
            "rs-ads-block",
        )
}
