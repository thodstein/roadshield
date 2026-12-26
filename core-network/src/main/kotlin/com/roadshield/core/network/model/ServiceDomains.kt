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

    /** Extended AI platforms, coding assistants, APIs, and generative media services (runtime only). */
    val AI_EXTENDED_DOMAINS: List<String> =
        listOf(
            "api.anthropic.com",
            "console.anthropic.com",
            "api.openai.com",
            "platform.openai.com",
            "cdn.oaistatic.com",
            "deepmind.com",
            "idx.google.com",
            "firebase.studio",
            "opal.withgoogle.com",
            "stitch.withgoogle.com",
            "mariner.google",
            "whisk.google",
            "imagen.google",
            "perplexity.ai",
            "pplx.ai",
            "x.ai",
            "grok.com",
            "mistral.ai",
            "cohere.com",
            "cohere.ai",
            "groq.com",
            "together.ai",
            "together.xyz",
            "fireworks.ai",
            "openrouter.ai",
            "replicate.com",
            "replicate.delivery",
            "poe.com",
            "character.ai",
            "c.ai",
            "deepseek.com",
            "cerebras.ai",
            "sambanova.ai",
            "deepgram.com",
            "elevenlabs.io",
            "assemblyai.com",
            "deepl.com",
            "meta.ai",
            "copilot.microsoft.com",
            "bing.com",
            "cursor.sh",
            "cursor.com",
            "cursorapi.com",
            "anysphere.co",
            "codeium.com",
            "windsurf.com",
            "codeiumdata.com",
            "githubcopilot.com",
            "copilot-proxy.githubusercontent.com",
            "v0.dev",
            "lovable.dev",
            "bolt.new",
            "stackblitz.com",
            "replit.com",
            "devin.ai",
            "cognition.ai",
            "tabnine.com",
            "augmentcode.com",
            "trae.ai",
            "kilocode.ai",
            "roo.dev",
            "ollama.com",
            "lmstudio.ai",
            "midjourney.com",
            "runwayml.com",
            "pika.art",
            "lumalabs.ai",
            "suno.com",
            "suno.ai",
            "udio.com",
            "ideogram.ai",
            "bfl.ai",
            "stability.ai",
            "civitai.com",
            "fal.ai",
            "fal.run",
            "kaggle.com",
            "wandb.ai",
        )

    /** Developer tools, registries, cloud consoles, and VCS services (runtime only). */
    val DEV_CLOUD_DOMAINS: List<String> =
        listOf(
            "jetbrains.com",
            "jetbrains.net",
            "intellij.net",
            "kotlinlang.org",
            "docker.com",
            "docker.io",
            "hashicorp.com",
            "terraform.io",
            "vagrantup.com",
            "vercel.com",
            "vercel.app",
            "supabase.com",
            "supabase.co",
            "neon.tech",
            "fly.io",
            "fly.dev",
            "render.com",
            "railway.app",
            "deno.com",
            "deno.dev",
            "cloudflare.com",
            "workers.dev",
            "pages.dev",
            "digitalocean.com",
            "hetzner.com",
            "vultr.com",
            "linode.com",
            "oracle.com",
            "aws.amazon.com",
            "azure.com",
            "nvidia.com",
            "postman.com",
            "sentry.io",
            "datadoghq.com",
            "linear.app",
            "atlassian.com",
            "atlassian.net",
            "jira.com",
            "trello.com",
            "bitbucket.org",
            "gitlab.com",
            "github.com",
            "githubusercontent.com",
            "githubassets.com",
            "stackoverflow.com",
            "medium.com",
            "dev.to",
        )

    /** Productivity, collaboration, design, and security tools (runtime only). */
    val PRODUCTIVITY_DOMAINS: List<String> =
        listOf(
            "notion.so",
            "notion.site",
            "notion.com",
            "notion-static.com",
            "figma.com",
            "canva.com",
            "canva.site",
            "miro.com",
            "mirostatic.com",
            "slack.com",
            "slack-edge.com",
            "slack-imgs.com",
            "loom.com",
            "calendly.com",
            "airtable.com",
            "coda.io",
            "clickup.com",
            "asana.com",
            "dropbox.com",
            "grammarly.com",
            "grammarly.io",
            "1password.com",
            "proton.me",
            "protonmail.com",
            "tuta.com",
            "obsidian.md",
            "overleaf.com",
            "adobe.com",
            "autodesk.com",
        )

    /** Social networks, messengers, and voice/community platforms (runtime only). */
    val SOCIAL_COMM_DOMAINS: List<String> =
        listOf(
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discord.media",
            "discordstatus.com",
            "whatsapp.com",
            "whatsapp.net",
            "wa.me",
            "signal.org",
            "viber.com",
            "instagram.com",
            "cdninstagram.com",
            "threads.net",
            "facebook.com",
            "fbcdn.net",
            "messenger.com",
            "meta.com",
            "x.com",
            "twitter.com",
            "twimg.com",
            "t.co",
            "linkedin.com",
            "licdn.com",
            "reddit.com",
            "redd.it",
            "redditstatic.com",
            "redditmedia.com",
            "patreon.com",
            "substack.com",
        )

    /** Streaming media, gaming, travel booking, and payments — routed strictly without Worker (runtime only). */
    val MEDIA_TRAVEL_DOMAINS: List<String> =
        listOf(
            "spotify.com",
            "scdn.co",
            "spotifycdn.com",
            "soundcloud.com",
            "sndcdn.com",
            "tidal.com",
            "netflix.com",
            "nflxvideo.net",
            "twitch.tv",
            "ttvnw.net",
            "jtvnw.net",
            "vimeo.com",
            "crunchyroll.com",
            "steampowered.com",
            "steamcommunity.com",
            "epicgames.com",
            "roblox.com",
            "rbxcdn.com",
            "booking.com",
            "airbnb.com",
            "agoda.com",
            "tripadvisor.com",
            "skyscanner.net",
            "skyscanner.com",
            "expedia.com",
            "uber.com",
            "bolt.eu",
            "grab.com",
            "wise.com",
            "revolut.com",
            "paypal.com",
            "stripe.com",
            "flightradar24.com",
            "rome2rio.com",
            "omio.com",
            "trainline.com",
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
