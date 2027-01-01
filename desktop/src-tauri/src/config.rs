use crate::servers::{self, CustomServerNode, ServerProtocol};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

pub const WARP_PEER_PUBLIC_KEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

pub const CLAUDE_DOMAINS: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "servd-anthropic-website.b-cdn.net",
];
pub const OPENAI_DOMAINS: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "auth0.openai.com",
    "ai.com",
    "sora.com",
];
pub const GOOGLE_AI_DOMAINS: &[&str] = &[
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
];
/// Google Antigravity backend/API/IDE endpoints (runtime only; legacy generate_config untouched).
pub const ANTIGRAVITY_API_DOMAINS: &[&str] = &[
    "antigravity-unleash.goog",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "aiplatform.googleapis.com",
];
/// Google OAuth & media domains for Antigravity Web / Flow / Gemini sign-in (ON by default, toggleable).
pub const GOOGLE_AUTH_MEDIA_DOMAINS: &[&str] = &[
    "accounts.google.com",
    "oauth2.googleapis.com",
    "sts.googleapis.com",
    "auth.cloud.google",
    "storage.googleapis.com",
    "lh3.googleusercontent.com",
];
pub const TELEGRAM_DOMAINS: &[&str] = &[
    "telegram.org",
    "t.me",
    "tdesktop.com",
    "telegra.ph",
    "telesco.pe",
    "telegram.me",
    "cdn-telegram.org",
];
pub const TELEGRAM_CIDRS: &[&str] = &[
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
];
pub const YOUTUBE_DOMAINS: &[&str] = &[
    "youtube.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "youtubei.googleapis.com",
];
pub const HUGGINGFACE_DOMAINS: &[&str] =
    &["huggingface.co", "hf.co", "hf.space", "huggingface.cloud"];
pub const AI_EXTENDED_DOMAINS: &[&str] = &[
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
    "lmarena.ai",
    "lmsys.org",
    "v0.app",
    "zed.dev",
    "cline.bot",
    "manus.im",
    "genspark.ai",
    "you.com",
    "phind.com",
    "kagi.com",
    "qwen.ai",
    "kimi.ai",
    "moonshot.ai",
    "minimax.io",
    "gamma.app",
    "heygen.com",
    "klingai.com",
    "recraft.ai",
    "leonardo.ai",
    "freepik.com",
    "blackforestlabs.ai",
    "elevenlabs.com",
    "cartesia.ai",
    "modal.com",
    "runpod.io",
    "vast.ai",
    "deepinfra.com",
    "novita.ai",
    "chutes.ai",
    "glama.ai",
    "smithery.ai",
    "mcp.so",
    "codex.openai.com",
    "claude.site",
    "lovable.app",
    "ollama.ai",
    "cursor.directory",
    "warp.dev",
    "zed.industries",
];
pub const DEV_CLOUD_DOMAINS: &[&str] = &[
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
    "npmjs.org",
    "npmjs.com",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "pkg.go.dev",
    "proxy.golang.org",
    "ghcr.io",
    "gcr.io",
    "quay.io",
    "k8s.io",
    "gradle.org",
    "maven.org",
    "flutter.dev",
    "pub.dev",
    "dart.dev",
    "rust-lang.org",
    "rustup.rs",
    "nodejs.org",
    "brew.sh",
    "nixos.org",
    "ngrok.com",
    "ngrok.io",
    "tailscale.com",
    "zerotier.com",
    "esm.sh",
    "unpkg.com",
    "jsdelivr.net",
    "cdnjs.cloudflare.com",
    "codepen.io",
    "codesandbox.io",
    "console.cloud.google.com",
    "cloud.google.com",
    "console.firebase.google.com",
    "developer.android.com",
    "bun.sh",
    "astral.sh",
    "uv.astral.sh",
    "jsr.io",
    "turso.tech",
    "upstash.com",
    "convex.dev",
];
pub const PRODUCTIVITY_DOMAINS: &[&str] = &[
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
    "wikipedia.org",
    "wikimedia.org",
    "archive.org",
    "archive.ph",
    "arxiv.org",
    "coursera.org",
    "udemy.com",
    "duolingo.com",
    "raycast.com",
    "arc.net",
    "brave.com",
    "mozilla.org",
    "bitwarden.com",
    "zoom.us",
    "zoom.com",
    "meet.jit.si",
    "webex.com",
    "todoist.com",
    "ticktick.com",
    "evernote.com",
    "craft.do",
    "readwise.io",
    "raindrop.io",
    "feedly.com",
    "inoreader.com",
];
pub const SOCIAL_COMM_DOMAINS: &[&str] = &[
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
    "threads.com",
    "bsky.app",
    "bsky.social",
    "mastodon.social",
    "matrix.org",
    "element.io",
    "pinterest.com",
    "pinimg.com",
    "tumblr.com",
    "quora.com",
    "tiktok.com",
    "tiktokcdn.com",
    "snapchat.com",
    "kick.com",
    "goodreads.com",
    "letterboxd.com",
    "imdb.com",
];
pub const MEDIA_TRAVEL_DOMAINS: &[&str] = &[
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
    "deezer.com",
    "audible.com",
    "disneyplus.com",
    "hulu.com",
    "max.com",
    "primevideo.com",
    "paramountplus.com",
    "gog.com",
    "itch.io",
    "ea.com",
    "ubisoft.com",
    "battle.net",
    "riotgames.com",
    "playstation.com",
    "xbox.com",
    "nintendo.com",
    "nexusmods.com",
    "curseforge.com",
    "modrinth.com",
    "flightaware.com",
    "kayak.com",
    "momondo.com",
    "kiwi.com",
    "hotels.com",
    "hostelworld.com",
    "getyourguide.com",
    "klook.com",
    "viator.com",
    "raileurope.com",
    "eurail.com",
    "seat61.com",
    "organicmaps.app",
    "komoot.com",
    "strava.com",
    "airalo.com",
    "holafly.com",
    "ubigi.com",
];
pub const DIRECT_RU_SERVICES: &[&str] = &[
    "yandex.net",
    "yandex.com",
    "yastatic.net",
    "vk.com",
    "vk.me",
    "userapi.com",
    "vkuservideo.net",
    "ozonusercontent.com",
    "wbstatic.net",
    "sberbank.com",
    "2gis.com",
    "avito.st",
    "rutube.ru",
];
pub const DIRECT_TLDS: &[&str] = &[".ru", ".xn--p1ai", ".su", ".by"];

/// Base Google services (Search, accounts, Play, static/API assets). Mesh geoip must never
/// capture them: public country exits are frequently blocked by Google. Full tunnel routes
/// them via the verified primary pool; smart mode keeps them direct.
pub const GOOGLE_BASE_DOMAINS: &[&str] = &[
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
];
/// IP/DNS audit endpoints must traverse the tunnel in Smart mode so the built-in Audit
/// measures the real VPN exit IP and DNS resolver instead of reporting a false direct leak.
pub const AUDIT_DOMAINS: &[&str] = &[
    "ipinfo.io",
    "api.ipify.org",
    "api6.ipify.org",
    "edns.ip-api.com",
    "icanhazip.com",
    "ifconfig.me",
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransportProfileSettings {
    #[serde(default = "default_wifi_mtu")]
    pub tun_mtu: u16,
    #[serde(default = "default_true")]
    pub block_quic: bool,
    #[serde(default = "default_true")]
    pub ipv4_only_mode: bool,
    #[serde(default)]
    pub fake_ip_enabled: bool,
    #[serde(default = "default_dns_routing_mode")]
    pub dns_routing_mode: String,
    #[serde(default = "default_tls_fragment_preset")]
    pub tls_fragment_preset: String,
    #[serde(default = "default_true")]
    pub strict_route: bool,
    #[serde(default = "default_wifi_urltest_sec")]
    pub urltest_interval_sec: u16,
    #[serde(default = "default_wifi_tolerance_ms")]
    pub urltest_tolerance_ms: u16,
}

fn default_wifi_mtu() -> u16 {
    1400
}
fn default_dns_routing_mode() -> String {
    "smart_direct_dot".into()
}
fn default_tls_fragment_preset() -> String {
    "balanced".into()
}
fn default_wifi_urltest_sec() -> u16 {
    180
}
fn default_wifi_tolerance_ms() -> u16 {
    150
}
fn default_transport_override() -> String {
    "auto".into()
}

impl TransportProfileSettings {
    pub fn default_wifi() -> Self {
        Self {
            tun_mtu: 1400,
            block_quic: true,
            ipv4_only_mode: true,
            fake_ip_enabled: false,
            dns_routing_mode: "smart_direct_dot".into(),
            tls_fragment_preset: "balanced".into(),
            strict_route: true,
            urltest_interval_sec: 180,
            urltest_tolerance_ms: 150,
        }
    }

    pub fn default_mobile() -> Self {
        Self {
            tun_mtu: 1280,
            block_quic: true,
            ipv4_only_mode: true,
            fake_ip_enabled: false,
            dns_routing_mode: "smart_direct_dot".into(),
            tls_fragment_preset: "balanced".into(),
            strict_route: false,
            urltest_interval_sec: 60,
            urltest_tolerance_ms: 120,
        }
    }

    pub fn normalized(&self) -> Self {
        Self {
            tun_mtu: self.tun_mtu.clamp(1280, 1400),
            block_quic: self.block_quic,
            ipv4_only_mode: self.ipv4_only_mode,
            fake_ip_enabled: self.fake_ip_enabled,
            dns_routing_mode: if self.dns_routing_mode == "tunneled" {
                "tunneled".into()
            } else {
                "smart_direct_dot".into()
            },
            tls_fragment_preset: match self.tls_fragment_preset.as_str() {
                "clean" | "strong" => self.tls_fragment_preset.clone(),
                _ => "balanced".into(),
            },
            strict_route: self.strict_route,
            urltest_interval_sec: self.urltest_interval_sec.clamp(30, 600),
            urltest_tolerance_ms: self.urltest_tolerance_ms.clamp(50, 500),
        }
    }
}

/// Desktop profile input (кроссплатформенная модель RoadShield v1.2.1 + process_name Split Tunneling).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileInput {
    pub clash_secret: String,
    pub warp_private_key: String,
    pub warp_ipv6: String,
    pub warp_server: String,
    pub warp_port: u16,
    pub reserved: [u8; 3],
    pub jc: u8,
    pub jmin: u8,
    pub jmax: u8,
    pub worker_server: String,
    pub worker_uuid: String,
    pub worker_domain: String,
    pub proxy_ip: String,
    pub smart_dns_host: String,
    pub hotspot_user: String,
    pub hotspot_password: String,
    pub youtube_channel: String,
    pub process_proxy: Vec<String>,
    pub process_direct: Vec<String>,
    #[serde(default)]
    pub full_tunnel_mode: bool,
    #[serde(default)]
    pub dns_only_mode: bool,
    #[serde(default = "default_true")]
    pub data_saver_enabled: bool,
    #[serde(default = "default_true")]
    pub ai_guard_openai: bool,
    #[serde(default = "default_true")]
    pub ai_guard_gemini: bool,
    #[serde(default)]
    pub custom_proxy_domains: Vec<String>,
    #[serde(default)]
    pub custom_direct_domains: Vec<String>,
    #[serde(default = "default_telegram_channel")]
    pub telegram_channel: String,
    #[serde(default = "default_claude_channel")]
    pub claude_channel: String,
    #[serde(default = "default_ai_general_channel")]
    pub ai_general_channel: String,
    #[serde(default = "default_ai_general_channel")]
    pub huggingface_channel: String,
    #[serde(default)]
    pub extra_worker_relays: Vec<String>,
    #[serde(default)]
    pub backup_proxy_ips: Vec<String>,
    #[serde(default)]
    pub custom_servers: Vec<CustomServerNode>,
    #[serde(default)]
    pub subscription_urls: Vec<String>,
    #[serde(default)]
    pub preferred_server_tag: String,
    #[serde(default = "default_true")]
    pub transit_mode: bool,
    #[serde(default)]
    pub cloudflare_free_mode: bool,
    /// Cloudflare WARP MASQUE sidecar (usque v5.0.0 over TCP/443); additive channel.
    #[serde(default)]
    pub warp_masque_enabled: bool,
    /// Runtime-only usque SOCKS5 port (0 = not running); never persisted as a fixed port.
    #[serde(default)]
    pub warp_masque_port: u16,
    #[serde(default = "default_true")]
    pub bypass_ai_extended: bool,
    #[serde(default = "default_true")]
    pub bypass_dev_cloud: bool,
    #[serde(default = "default_true")]
    pub bypass_productivity: bool,
    #[serde(default = "default_true")]
    pub bypass_social_comm: bool,
    #[serde(default = "default_true")]
    pub bypass_media_travel: bool,
    #[serde(default = "default_fallback_dns")]
    pub fallback_dns_host: String,
    #[serde(default)]
    pub tls_fragment_enabled: bool,
    #[serde(default = "default_true")]
    pub watchdog_enabled: bool,
    #[serde(default = "default_auto_refresh_hours")]
    pub auto_refresh_hours: u16,
    #[serde(default = "default_true")]
    pub geoip_ru_direct: bool,
    #[serde(default)]
    pub active_scenario: String,
    #[serde(default)]
    pub auto_connect_untrusted_wifi: bool,
    #[serde(default)]
    pub trusted_wifi_ssids: Vec<String>,
    #[serde(default)]
    pub kill_switch_enabled: bool,
    #[serde(default = "default_global_hotkey")]
    pub global_hotkey: String,
    #[serde(default = "default_true")]
    pub bypass_google_auth: bool,
    #[serde(default = "default_transport_override")]
    pub transport_override: String,
    #[serde(default = "TransportProfileSettings::default_wifi")]
    pub wifi_profile: TransportProfileSettings,
    #[serde(default = "TransportProfileSettings::default_mobile")]
    pub mobile_profile: TransportProfileSettings,
    /// MeshVPN (SmartRoute) settings; additive with safe defaults for legacy profiles.
    #[serde(default)]
    pub mesh: crate::mesh::MeshSettings,
}

impl ProfileInput {
    pub fn effective_transport_profile(&self, is_mobile: bool) -> TransportProfileSettings {
        let use_mobile = match self.transport_override.to_ascii_lowercase().as_str() {
            "mobile" => true,
            "wifi" => false,
            _ => is_mobile,
        };
        if use_mobile {
            self.mobile_profile.normalized()
        } else {
            self.wifi_profile.normalized()
        }
    }
}

fn default_global_hotkey() -> String {
    "Control+Alt+R".into()
}

fn default_fallback_dns() -> String {
    "freedns.controld.com".into()
}

fn default_auto_refresh_hours() -> u16 {
    12
}

fn default_true() -> bool {
    true
}

fn default_telegram_channel() -> String {
    "warp-amnezia-out".into()
}

fn default_claude_channel() -> String {
    "cf-worker-vless-out".into()
}

fn default_ai_general_channel() -> String {
    "primary-auto-out".into()
}

impl Default for ProfileInput {
    fn default() -> Self {
        Self::preview()
    }
}

impl ProfileInput {
    /// Placeholder preview values only; never used to start the tunnel.
    pub fn preview() -> Self {
        Self {
            clash_secret: "<LOCAL_CLASH_API_SECRET>".into(),
            warp_private_key: "<WARP_PRIVATE_KEY_X25519>".into(),
            warp_ipv6: "<WARP_IPV6_ADDRESS>".into(),
            warp_server: "162.159.192.1".into(),
            warp_port: 2408,
            reserved: [0, 0, 0],
            jc: 4,
            jmin: 40,
            jmax: 80,
            worker_server: "<CLEAN_CLOUDFLARE_IP_OR_WORKER_HOST>".into(),
            worker_uuid: "<WORKER_UUID>".into(),
            worker_domain: "<WORKER_DOMAIN>".into(),
            proxy_ip: "<CLEAN_PROXY_IP>".into(),
            smart_dns_host: "<SMART_DNS_DOH_HOST>".into(),
            hotspot_user: "<HOTSPOT_PROXY_USER>".into(),
            hotspot_password: "<HOTSPOT_PROXY_PASSWORD>".into(),
            youtube_channel: "warp-amnezia-out".into(),
            process_proxy: vec![],
            process_direct: vec![],
            full_tunnel_mode: false,
            dns_only_mode: false,
            data_saver_enabled: true,
            ai_guard_openai: true,
            ai_guard_gemini: true,
            custom_proxy_domains: vec![],
            custom_direct_domains: vec![],
            telegram_channel: default_telegram_channel(),
            claude_channel: default_claude_channel(),
            ai_general_channel: default_ai_general_channel(),
            huggingface_channel: default_ai_general_channel(),
            extra_worker_relays: vec![],
            backup_proxy_ips: vec![],
            custom_servers: vec![],
            subscription_urls: vec![],
            preferred_server_tag: String::new(),
            transit_mode: false,
            cloudflare_free_mode: false,
            warp_masque_enabled: false,
            warp_masque_port: 0,
            bypass_ai_extended: true,
            bypass_dev_cloud: true,
            bypass_productivity: true,
            bypass_social_comm: true,
            bypass_media_travel: true,
            fallback_dns_host: default_fallback_dns(),
            tls_fragment_enabled: false,
            watchdog_enabled: true,
            auto_refresh_hours: default_auto_refresh_hours(),
            geoip_ru_direct: true,
            active_scenario: String::new(),
            auto_connect_untrusted_wifi: false,
            trusted_wifi_ssids: vec![],
            kill_switch_enabled: false,
            global_hotkey: default_global_hotkey(),
            bypass_google_auth: true,
            transport_override: default_transport_override(),
            wifi_profile: TransportProfileSettings::default_wifi(),
            mobile_profile: TransportProfileSettings::default_mobile(),
            mesh: crate::mesh::MeshSettings::default(),
        }
    }

    pub fn has_valid_warp(&self) -> bool {
        let non_placeholder =
            |v: &str| !v.trim().is_empty() && !v.contains('<') && !v.contains('>');
        non_placeholder(&self.warp_private_key)
            && non_placeholder(&self.warp_ipv6)
            && non_placeholder(&self.warp_server)
            && self.warp_port > 0
            && (3..=6).contains(&self.jc)
            && (40..=60).contains(&self.jmin)
            && (80..=120).contains(&self.jmax)
            && self.jmin < self.jmax
    }

    pub fn has_valid_worker(&self) -> bool {
        let clean = |v: &str| {
            !v.trim().is_empty()
                && !v.contains('<')
                && !v.contains('>')
                && !v.chars().any(|c| matches!(c, '?' | '#' | '/' | ' '))
        };
        clean(&self.worker_server)
            && clean(&self.worker_domain)
            && !self.worker_uuid.trim().is_empty()
            && !self.worker_uuid.contains('<')
            && !self.worker_uuid.chars().any(char::is_whitespace)
            && clean(&self.proxy_ip)
            && !self.proxy_ip.contains('&')
    }

    pub fn active_custom_servers(&self) -> Vec<&CustomServerNode> {
        self.custom_servers
            .iter()
            .filter(|node| node.enabled && crate::servers::is_singbox_safe(node))
            .collect()
    }

    pub fn validate_for_runtime(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let yt = self.youtube_channel.as_str();
        let yt_allowed = yt == "warp-amnezia-out"
            || yt == "direct-out"
            || yt == "non-worker-auto-out"
            || yt.starts_with("custom-");
        if !yt_allowed {
            problems.push("youtube-out must be warp-amnezia-out, direct-out, non-worker-auto-out, or a custom node (never Cloudflare Worker)".into());
        }
        if self.clash_secret.trim().is_empty() || self.clash_secret.contains('<') {
            problems.push("clash_secret is required".into());
        }
        if self.hotspot_user.trim().is_empty() || self.hotspot_password.trim().is_empty() {
            problems.push("hotspot credentials are required".into());
        }
        if !self.dns_only_mode
            && !self.has_valid_warp()
            && !self.has_valid_worker()
            && !self.warp_masque_enabled
            && self.active_custom_servers().is_empty()
        {
            problems.push(
                "configure at least one channel (WARP, Cloudflare Worker, or custom server)".into(),
            );
        }
        for domain in self
            .custom_proxy_domains
            .iter()
            .chain(self.custom_direct_domains.iter())
        {
            let ok = !domain.is_empty()
                && domain.len() <= 253
                && domain
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
                && !domain.starts_with('.')
                && !domain.starts_with('-')
                && !domain.ends_with('.')
                && !domain.ends_with('-')
                && !domain.contains("..");
            if !ok {
                problems.push(format!("invalid custom domain: {domain}"));
            }
        }
        problems
    }

    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.youtube_channel != "warp-amnezia-out" && self.youtube_channel != "direct-out" {
            problems.push(
                "youtube-out must be warp-amnezia-out or direct-out (never Cloudflare Worker)"
                    .into(),
            );
        }
        for domain in self
            .custom_proxy_domains
            .iter()
            .chain(self.custom_direct_domains.iter())
        {
            let ok = !domain.is_empty()
                && domain.len() <= 253
                && domain
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
                && !domain.starts_with('.')
                && !domain.starts_with('-')
                && !domain.ends_with('.')
                && !domain.ends_with('-')
                && !domain.contains("..");
            if !ok {
                problems.push(format!("invalid custom proxy domain: {domain}"));
            }
        }
        if !(3..=6).contains(&self.jc) {
            problems.push("jc must be in 3..6".into());
        }
        if !(40..=60).contains(&self.jmin) {
            problems.push("jmin must be in 40..60".into());
        }
        if !(80..=120).contains(&self.jmax) {
            problems.push("jmax must be in 80..120".into());
        }
        if self.jmin >= self.jmax {
            problems.push("jmin must be less than jmax".into());
        }
        if self.warp_port == 0 {
            problems.push("warp_port is invalid".into());
        }
        if self.worker_server.contains(['?', '#', '/', ' '])
            || self.worker_domain.contains(['?', '#', '/', ' '])
        {
            problems.push("worker host/domain must not contain path/query characters".into());
        }
        if self.proxy_ip.contains(['?', '#', '/', '&', ' ']) {
            problems.push("proxy_ip must be host[:port] without query characters".into());
        }
        problems
    }
}

fn domain_part(domains: &[&str]) -> Value {
    json!({ "domain_suffix": domains })
}
fn cidr_part(cidrs: &[&str]) -> Value {
    json!({ "ip_cidr": cidrs })
}
fn rule_set_part(tags: &[&str]) -> Value {
    json!({ "rule_set": tags })
}
fn logical_or(outbound: &str, parts: Vec<Value>) -> Value {
    json!({ "type": "logical", "mode": "or", "rules": parts, "outbound": outbound })
}
fn local_rule_set(tag: &str) -> Value {
    json!({ "tag": tag, "type": "local", "format": "binary", "path": format!("./rules/{tag}.srs") })
}

/// Deterministic sing-box JSON generator for Windows Desktop. Adds process_name Split Tunneling
/// (Telegram.exe, Antigravity processes, user-selected .exe) on top of the v1.2.1 routing model.
pub fn generate_config(p: &ProfileInput) -> Result<String, String> {
    let problems = p.validate();
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let warp_tag = "warp-amnezia-out";
    let worker_tag = "cf-worker-vless-out";
    let primary_tag = "primary-auto-out";
    let direct_tag = "direct-out";
    let block_tag = "ai-leak-guard-block";

    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": direct_tag }),
        json!({ "domain_suffix": DIRECT_TLDS, "outbound": direct_tag }),
        logical_or(
            "claude-out",
            vec![
                domain_part(CLAUDE_DOMAINS),
                rule_set_part(&["rs-anthropic"]),
            ],
        ),
        logical_or(
            "telegram-out",
            vec![
                domain_part(TELEGRAM_DOMAINS),
                cidr_part(TELEGRAM_CIDRS),
                rule_set_part(&["rs-telegram"]),
            ],
        ),
        logical_or(
            "ai-general-out",
            vec![domain_part(OPENAI_DOMAINS), rule_set_part(&["rs-openai"])],
        ),
        logical_or(
            "ai-general-out",
            vec![
                domain_part(GOOGLE_AI_DOMAINS),
                rule_set_part(&["rs-google-ai"]),
            ],
        ),
        logical_or(
            "youtube-out",
            vec![domain_part(YOUTUBE_DOMAINS), rule_set_part(&["rs-youtube"])],
        ),
    ];
    if p.data_saver_enabled {
        route_rules.insert(
            3,
            json!({ "rule_set": ["rs-ads-block"], "action": "reject" }),
        );
    }
    if !p.custom_direct_domains.is_empty() {
        route_rules
            .push(json!({ "domain_suffix": p.custom_direct_domains, "outbound": direct_tag }));
    }
    if !p.custom_proxy_domains.is_empty() {
        route_rules
            .push(json!({ "domain_suffix": p.custom_proxy_domains, "outbound": primary_tag }));
    }

    // Windows process-based Split Tunneling (process_name matchers — single matcher family per rule).
    route_rules.push(json!({
        "process_name": ["Telegram.exe", "Telegram Desktop.exe"],
        "outbound": "telegram-out"
    }));
    route_rules.push(json!({
        "process_name": ["Antigravity.exe", "Google Antigravity.exe"],
        "outbound": "ai-general-out"
    }));
    if !p.process_proxy.is_empty() {
        route_rules.push(json!({ "process_name": p.process_proxy, "outbound": primary_tag }));
    }
    if !p.process_direct.is_empty() {
        route_rules.push(json!({ "process_name": p.process_direct, "outbound": direct_tag }));
    }

    let mut dns_proxy_domains: Vec<&str> = Vec::new();
    dns_proxy_domains.extend_from_slice(CLAUDE_DOMAINS);
    dns_proxy_domains.extend_from_slice(OPENAI_DOMAINS);
    dns_proxy_domains.extend_from_slice(GOOGLE_AI_DOMAINS);
    dns_proxy_domains.extend_from_slice(TELEGRAM_DOMAINS);
    dns_proxy_domains.extend_from_slice(YOUTUBE_DOMAINS);

    let mut dns_rules: Vec<Value> = vec![json!({ "outbound": "any", "server": "dns-bootstrap" })];
    if p.data_saver_enabled {
        dns_rules.push(
            json!({ "rule_set": ["rs-ads-block"], "server": "dns-block", "disable_cache": true }),
        );
    }
    dns_rules.push(json!({ "domain_suffix": DIRECT_TLDS, "server": "dns-direct" }));
    dns_rules.push(json!({ "domain_suffix": dns_proxy_domains, "server": "dns-proxy" }));
    if !p.custom_direct_domains.is_empty() {
        dns_rules.push(json!({ "domain_suffix": p.custom_direct_domains, "server": "dns-direct" }));
    }

    let mut ai_general_outbounds: Vec<Value> =
        vec![json!(primary_tag), json!(warp_tag), json!(worker_tag)];
    if p.ai_guard_openai || p.ai_guard_gemini {
        ai_general_outbounds.push(json!(block_tag));
    }
    let mut route_rule_sets = vec![
        local_rule_set("rs-telegram"),
        local_rule_set("rs-anthropic"),
        local_rule_set("rs-openai"),
        local_rule_set("rs-google-ai"),
        local_rule_set("rs-youtube"),
    ];
    if p.data_saver_enabled {
        route_rule_sets.push(local_rule_set("rs-ads-block"));
    }
    let route_final = if p.full_tunnel_mode {
        primary_tag
    } else {
        direct_tag
    };

    let config = json!({
        "log": { "level": "info", "timestamp": true },
        "experimental": {
            "cache_file": { "enabled": true, "path": "cache.db", "store_fakeip": false },
            "clash_api": { "external_controller": "127.0.0.1:9090", "secret": p.clash_secret }
        },
        "dns": {
            "servers": [
                { "tag": "dns-proxy", "address": "https://1.1.1.1/dns-query", "address_resolver": "dns-bootstrap", "strategy": "prefer_ipv4", "detour": primary_tag },
                { "tag": "dns-direct", "address": "https://77.88.8.8/dns-query", "address_resolver": "dns-bootstrap", "strategy": "prefer_ipv4", "detour": direct_tag },
                { "tag": "dns-smart-ai", "address": format!("https://{}/dns-query", p.smart_dns_host), "address_resolver": "dns-bootstrap", "strategy": "prefer_ipv4", "detour": direct_tag },
                { "tag": "dns-bootstrap", "address": "77.88.8.8", "detour": direct_tag },
                { "tag": "dns-block", "address": "rcode://success" }
            ],
            "rules": dns_rules,
            "final": "dns-direct",
            "strategy": "prefer_ipv4",
            "independent_cache": true
        },
        "inbounds": [
            { "type": "tun", "tag": "tun-in", "interface_name": "RoadShield-TUN", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "mtu": 1280, "auto_route": true, "strict_route": true, "stack": "mixed" },
            { "type": "mixed", "tag": "mixed-lan-in", "listen": "0.0.0.0", "listen_port": 10808, "users": [{ "username": p.hotspot_user, "password": p.hotspot_password }], "set_system_proxy": false }
        ],
        "outbounds": [
            { "type": "urltest", "tag": primary_tag, "outbounds": [warp_tag, worker_tag], "url": "https://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 150, "interrupt_exist_connections": false },
            { "type": "selector", "tag": "telegram-out", "outbounds": [warp_tag, worker_tag, primary_tag], "default": warp_tag, "interrupt_exist_connections": true },
            { "type": "selector", "tag": "claude-out", "outbounds": [worker_tag, warp_tag, block_tag], "default": worker_tag, "interrupt_exist_connections": true },
            { "type": "selector", "tag": "ai-general-out", "outbounds": ai_general_outbounds, "default": primary_tag, "interrupt_exist_connections": true },
            { "type": "selector", "tag": "youtube-out", "outbounds": [warp_tag, direct_tag], "default": p.youtube_channel, "interrupt_exist_connections": true },
            {
                "type": "wireguard", "tag": warp_tag, "server": p.warp_server, "server_port": p.warp_port,
                "local_address": ["172.16.0.2/32", format!("{}/128", p.warp_ipv6)],
                "private_key": p.warp_private_key, "peer_public_key": WARP_PEER_PUBLIC_KEY,
                "reserved": p.reserved, "mtu": 1280, "jc": p.jc, "jmin": p.jmin, "jmax": p.jmax,
                "s1": 0, "s2": 0, "h1": 1, "h2": 2, "h3": 3, "h4": 4
            },
            {
                "type": "vless", "tag": worker_tag, "server": p.worker_server, "server_port": 443, "uuid": p.worker_uuid,
                "tls": { "enabled": true, "server_name": p.worker_domain, "utls": { "enabled": true, "fingerprint": "chrome" } },
                "transport": {
                    "type": "ws",
                    "path": format!("/?ed=2048&proxyip={}:443", p.proxy_ip),
                    "headers": { "Host": p.worker_domain },
                    "max_early_data": 2048,
                    "early_data_header_name": "Sec-WebSocket-Protocol"
                }
            },
            { "type": "direct", "tag": direct_tag },
            { "type": "block", "tag": block_tag }
        ],
        "route": {
            "auto_detect_interface": true,
            "final": route_final,
            "rules": route_rules,
            "rule_set": route_rule_sets
        }
    });
    serde_json::to_string_pretty(&config).map_err(|e| e.to_string())
}

fn map_legacy_dns_rcode(code: &str) -> Result<&'static str, String> {
    match code.to_ascii_lowercase().as_str() {
        "success" => Ok("NOERROR"),
        "format_error" => Ok("FORMERR"),
        "server_failure" => Ok("SERVFAIL"),
        "name_error" => Ok("NXDOMAIN"),
        "not_implemented" => Ok("NOTIMP"),
        "refused" => Ok("REFUSED"),
        _ => Err(format!(
            "unsupported legacy dns rcode server: rcode://{code}"
        )),
    }
}

fn parse_dns_port(port: &str, original: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port in https dns address: {original}"));
    }
    let parsed: u16 = port
        .parse()
        .map_err(|_| format!("invalid port in https dns address: {original}"))?;
    if parsed == 0 {
        return Err(format!("invalid port in https dns address: {original}"));
    }
    Ok(parsed)
}

fn parse_https_dns_address(
    rest: &str,
    original: &str,
) -> Result<(String, Option<u16>, String), String> {
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    let path = if path.is_empty() { "/dns-query" } else { path };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| format!("invalid https dns address: {original}"))?;
        let host = &stripped[..end];
        let after = &stripped[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(port_str) = after.strip_prefix(':') {
            Some(parse_dns_port(port_str, original)?)
        } else {
            return Err(format!("invalid https dns address: {original}"));
        };
        (host, port)
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(format!("invalid https dns address: {original}"));
        }
        (host, Some(parse_dns_port(port_str, original)?))
    } else {
        (authority, None)
    };
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err(format!("invalid https dns address: {original}"));
    }
    Ok((host.to_string(), port, path.to_string()))
}

fn strip_direct_dns_detour(server_value: Value) -> Value {
    let Some(object) = server_value.as_object() else {
        return server_value;
    };
    if object.get("detour").and_then(Value::as_str) != Some("direct-out") {
        return server_value;
    }
    let mut stripped = object.clone();
    stripped.remove("detour");
    Value::Object(stripped)
}

fn migrate_dns_server(
    server_value: Value,
    removed_servers: &mut std::collections::HashMap<String, String>,
) -> Result<Option<Value>, String> {
    if server_value.get("type").and_then(Value::as_str).is_some() {
        return Ok(Some(strip_direct_dns_detour(server_value)));
    }
    let server = server_value
        .as_object()
        .ok_or_else(|| "dns server must be an object".to_string())?;
    let tag = server
        .get("tag")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "legacy dns server requires tag and address".to_string())?;
    let address = server
        .get("address")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "legacy dns server requires tag and address".to_string())?;
    if let Some(code) = address.strip_prefix("rcode://") {
        removed_servers.insert(tag.to_string(), map_legacy_dns_rcode(code)?.to_string());
        return Ok(None);
    }
    if tag == "dns-block" {
        removed_servers.insert(tag.to_string(), "NOERROR".to_string());
        return Ok(None);
    }
    let detour = server
        .get("detour")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && *value != "direct-out");
    let mut migrated = Map::new();
    if let Some(rest) = address.strip_prefix("https://") {
        let (host, port, path) = parse_https_dns_address(rest, address)?;
        // Yandex 77.88.8.8 does not serve DoH over raw IP (closes TLS with empty reply).
        if host == "77.88.8.8" {
            migrated.insert("type".to_string(), Value::String("udp".to_string()));
            migrated.insert("tag".to_string(), Value::String(tag.to_string()));
            migrated.insert("server".to_string(), Value::String(host));
        } else {
            migrated.insert("type".to_string(), Value::String("https".to_string()));
            migrated.insert("tag".to_string(), Value::String(tag.to_string()));
            migrated.insert("server".to_string(), Value::String(host));
            if let Some(port) = port {
                migrated.insert("server_port".to_string(), json!(port));
            }
            migrated.insert("path".to_string(), Value::String(path));
            if let Some(resolver) = server
                .get("address_resolver")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                migrated.insert(
                    "domain_resolver".to_string(),
                    Value::String(resolver.to_string()),
                );
            }
            if let Some(detour) = detour {
                migrated.insert("detour".to_string(), Value::String(detour.to_string()));
            }
        }
    } else if let Some(rest) = address
        .strip_prefix("tls://")
        .or_else(|| address.strip_prefix("quic://"))
    {
        let scheme = if address.starts_with("tls://") {
            "tls"
        } else {
            "quic"
        };
        let (host, port_opt, _) = parse_https_dns_address(rest, address)?;
        migrated.insert("type".to_string(), Value::String(scheme.to_string()));
        migrated.insert("tag".to_string(), Value::String(tag.to_string()));
        migrated.insert("server".to_string(), Value::String(host));
        migrated.insert("server_port".to_string(), json!(port_opt.unwrap_or(853)));
        if let Some(resolver) = server
            .get("address_resolver")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            migrated.insert(
                "domain_resolver".to_string(),
                Value::String(resolver.to_string()),
            );
        }
        if let Some(detour) = detour {
            migrated.insert("detour".to_string(), Value::String(detour.to_string()));
        }
    } else if address.contains("://") {
        return Err(format!("unsupported dns server address scheme: {address}"));
    } else {
        migrated.insert("type".to_string(), Value::String("udp".to_string()));
        migrated.insert("tag".to_string(), Value::String(tag.to_string()));
        migrated.insert("server".to_string(), Value::String(address.to_string()));
        if let Some(detour) = detour {
            migrated.insert("detour".to_string(), Value::String(detour.to_string()));
        }
    }
    Ok(Some(Value::Object(migrated)))
}

fn wireguard_outbound_to_endpoint(outbound: &Value) -> Result<Value, String> {
    let raw = outbound
        .as_object()
        .ok_or_else(|| "wireguard outbound must be an object".to_string())?;
    let required = |key: &str| -> Result<Value, String> {
        raw.get(key)
            .filter(|value| !value.is_null())
            .cloned()
            .ok_or_else(|| format!("legacy wireguard outbound missing {key}"))
    };
    let tag = required("tag")?;
    let address = required("local_address")?;
    let private_key = required("private_key")?;
    let server = required("server")?;
    let server_port = required("server_port")?;
    let peer_public_key = required("peer_public_key")?;

    let mut peer = Map::new();
    peer.insert("address".to_string(), server);
    peer.insert("port".to_string(), server_port);
    peer.insert("public_key".to_string(), peer_public_key);
    peer.insert("allowed_ips".to_string(), json!(["0.0.0.0/0", "::/0"]));
    if let Some(reserved) = raw.get("reserved").filter(|value| !value.is_null()) {
        peer.insert("reserved".to_string(), reserved.clone());
    }

    let mut endpoint = Map::new();
    endpoint.insert("type".to_string(), Value::String("wireguard".to_string()));
    endpoint.insert("tag".to_string(), tag);
    if let Some(mtu) = raw.get("mtu").filter(|value| !value.is_null()) {
        endpoint.insert("mtu".to_string(), mtu.clone());
    }
    endpoint.insert("address".to_string(), address);
    endpoint.insert("private_key".to_string(), private_key);
    endpoint.insert("peers".to_string(), Value::Array(vec![Value::Object(peer)]));
    for key in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"] {
        if let Some(value) = raw.get(key).filter(|value| !value.is_null()) {
            endpoint.insert(key.to_string(), value.clone());
        }
    }
    Ok(Value::Object(endpoint))
}

/// Migrates the legacy v1.2.1 sing-box config schema to the schema accepted by sing-box 1.15:
/// typed DNS servers (`https`/`udp`), removed `rcode://` servers and `dns-block`, DNS rules with
/// explicit `action` (`route`/`predefined`), `route.default_domain_resolver`, deprecation cleanup
/// of `dns.independent_cache`, and WireGuard outbounds moved to top-level `endpoints`.
/// Idempotent: an already migrated config is returned unchanged.
pub fn migrate_config_to_current_schema(mut config: Value) -> Result<Value, String> {
    let root = config
        .as_object_mut()
        .ok_or_else(|| "config root must be an object".to_string())?;

    let mut removed_servers: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut default_domain_resolver: Option<String> = None;

    if let Some(dns_value) = root.get_mut("dns") {
        let dns = dns_value
            .as_object_mut()
            .ok_or_else(|| "dns must be an object".to_string())?;
        if let Some(servers_value) = dns.get_mut("servers") {
            let servers = servers_value
                .as_array_mut()
                .ok_or_else(|| "dns.servers must be an array".to_string())?;
            let mut migrated_servers: Vec<Value> = Vec::with_capacity(servers.len());
            for server_value in servers.drain(..) {
                if let Some(migrated) = migrate_dns_server(server_value, &mut removed_servers)? {
                    migrated_servers.push(migrated);
                }
            }
            *servers = migrated_servers;
        }
        if let Some(rules_value) = dns.get_mut("rules") {
            let rules = rules_value
                .as_array_mut()
                .ok_or_else(|| "dns.rules must be an array".to_string())?;
            let mut migrated_rules: Vec<Value> = Vec::with_capacity(rules.len());
            for mut rule_value in rules.drain(..) {
                let mut skip = false;
                {
                    let rule = rule_value
                        .as_object_mut()
                        .ok_or_else(|| "dns rule must be an object".to_string())?;
                    let server_tag = rule
                        .get("server")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let has_action = rule.contains_key("action");
                    let is_legacy_default_rule = rule.get("outbound").and_then(Value::as_str)
                        == Some("any")
                        && server_tag.is_some();
                    if is_legacy_default_rule {
                        if default_domain_resolver.is_none() {
                            default_domain_resolver = server_tag.clone();
                        }
                        if !has_action {
                            skip = true;
                        }
                    }
                    if !skip {
                        if let Some(server_tag) = server_tag {
                            if let Some(rcode) = removed_servers.get(&server_tag) {
                                rule.remove("server");
                                rule.remove("disable_cache");
                                rule.insert(
                                    "action".to_string(),
                                    Value::String("predefined".to_string()),
                                );
                                rule.insert("rcode".to_string(), Value::String(rcode.clone()));
                            } else if !has_action {
                                rule.insert(
                                    "action".to_string(),
                                    Value::String("route".to_string()),
                                );
                            }
                        }
                    }
                }
                if !skip {
                    migrated_rules.push(rule_value);
                }
            }
            *rules = migrated_rules;
        }
        dns.remove("independent_cache");
    }

    if let Some(route_value) = root.get_mut("route") {
        let route = route_value
            .as_object_mut()
            .ok_or_else(|| "route must be an object".to_string())?;
        if !route.contains_key("default_domain_resolver") {
            if let Some(resolver) = default_domain_resolver {
                route.insert(
                    "default_domain_resolver".to_string(),
                    Value::String(resolver),
                );
            }
        }
    }

    let mut new_endpoints: Vec<Value> = Vec::new();
    if let Some(outbounds_value) = root.get_mut("outbounds") {
        let outbounds = outbounds_value
            .as_array_mut()
            .ok_or_else(|| "outbounds must be an array".to_string())?;
        let mut kept: Vec<Value> = Vec::with_capacity(outbounds.len());
        for outbound in outbounds.drain(..) {
            let is_wireguard = outbound.get("type").and_then(Value::as_str) == Some("wireguard");
            if is_wireguard {
                new_endpoints.push(wireguard_outbound_to_endpoint(&outbound)?);
            } else {
                kept.push(outbound);
            }
        }
        *outbounds = kept;
    }
    if !new_endpoints.is_empty() {
        if let Some(endpoints_value) = root.get_mut("endpoints") {
            let endpoints = endpoints_value
                .as_array_mut()
                .ok_or_else(|| "endpoints must be an array".to_string())?;
            endpoints.append(&mut new_endpoints);
        } else {
            root.insert("endpoints".to_string(), Value::Array(new_endpoints));
        }
    }

    // Our bundled Windows sing-box.exe (with_awg) omits gVisor; switch mixed/gvisor TUN stacks
    // to the native Windows `system` stack at runtime while keeping legacy generate_config() intact.
    if let Some(inbounds) = root.get_mut("inbounds").and_then(Value::as_array_mut) {
        for inbound in inbounds.iter_mut() {
            if let Some(obj) = inbound.as_object_mut() {
                if obj.get("type").and_then(Value::as_str) == Some("tun") {
                    let stack = obj.get("stack").and_then(Value::as_str).unwrap_or("");
                    if matches!(stack, "mixed" | "gvisor") {
                        obj.insert("stack".to_string(), Value::String("system".to_string()));
                    }
                }
            }
        }
    }

    Ok(config)
}

fn build_worker_ws_path(primary_proxy_ip: &str, fallbacks: &[String]) -> String {
    let format_target = |raw: &str| -> String {
        let trimmed = raw.trim();
        if trimmed.contains(':') {
            if trimmed.ends_with(']') {
                format!("{trimmed}:443")
            } else {
                trimmed.to_string()
            }
        } else {
            format!("{trimmed}:443")
        }
    };
    let mut all: Vec<String> = Vec::new();
    let mut push_unique = |raw: &str| {
        if raw.trim().is_empty() {
            return;
        }
        let formatted = format_target(raw);
        if !all
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&formatted))
            && all.len() < 5
        {
            all.push(formatted);
        }
    };
    push_unique(primary_proxy_ip);
    for ip in fallbacks {
        push_unique(ip);
    }
    format!("/?ed=2048&proxyip={}", all.join(","))
}

fn apply_tls_fragment(tls: &mut Map<String, Value>, preset: &str) {
    match preset {
        "strong" => {
            tls.insert("fragment".into(), json!(true));
            tls.insert("record_fragment".into(), json!(true));
            tls.insert("fragment_fallback_delay".into(), json!("500ms"));
        }
        "balanced" => {
            tls.insert("fragment".into(), json!(true));
            tls.insert("fragment_fallback_delay".into(), json!("200ms"));
        }
        _ => {}
    }
}

fn build_worker_outbound(
    tag: &str,
    p: &ProfileInput,
    proxy_ip: &str,
    fallbacks: &[String],
    frag_preset: &str,
) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    tls.insert("server_name".into(), json!(p.worker_domain));
    tls.insert(
        "utls".into(),
        json!({ "enabled": true, "fingerprint": "chrome" }),
    );
    apply_tls_fragment(&mut tls, frag_preset);
    json!({
        "type": "vless",
        "tag": tag,
        "server": p.worker_server,
        "server_port": 443,
        "uuid": p.worker_uuid,
        "tls": Value::Object(tls),
        "transport": {
            "type": "ws",
            "path": build_worker_ws_path(proxy_ip, fallbacks),
            "headers": { "Host": p.worker_domain },
            "max_early_data": 2048,
            "early_data_header_name": "Sec-WebSocket-Protocol"
        }
    })
}

fn build_custom_outbound(node: &CustomServerNode, frag_preset: &str) -> Value {
    let tag = node.outbound_tag();
    let fp = servers::sanitize_utls_fingerprint(&node.fingerprint);
    match node.protocol {
        ServerProtocol::VlessReality => {
            let mut reality = Map::new();
            reality.insert("enabled".into(), json!(true));
            reality.insert("public_key".into(), json!(node.public_key));
            if !node.short_id.is_empty() {
                reality.insert("short_id".into(), json!(node.short_id));
            }
            let mut obj = Map::new();
            obj.insert("type".into(), json!("vless"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("uuid".into(), json!(node.uuid_or_password));
            if !node.grpc_service_name.is_empty() {
                obj.insert(
                    "transport".into(),
                    json!({ "type": "grpc", "service_name": node.grpc_service_name }),
                );
            } else if !node.flow.is_empty() {
                obj.insert("flow".into(), json!(node.flow));
            }
            obj.insert(
                "tls".into(),
                json!({
                    "enabled": true,
                    "server_name": node.sni,
                    "utls": { "enabled": true, "fingerprint": fp },
                    "reality": Value::Object(reality),
                }),
            );
            Value::Object(obj)
        }
        ServerProtocol::VlessWs => {
            let sni = if node.sni.is_empty() {
                node.ws_host.as_str()
            } else {
                node.sni.as_str()
            };
            let ws_host = if node.ws_host.is_empty() {
                sni
            } else {
                node.ws_host.as_str()
            };
            let ws_path = if node.ws_path.is_empty() {
                "/"
            } else {
                node.ws_path.as_str()
            };
            let transport = if node.http_upgrade {
                json!({ "type": "httpupgrade", "path": ws_path, "host": ws_host })
            } else {
                json!({ "type": "ws", "path": ws_path, "headers": { "Host": ws_host } })
            };
            let mut tls = Map::new();
            tls.insert("enabled".into(), json!(true));
            tls.insert("server_name".into(), json!(sni));
            tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
            if frag_preset != "clean" {
                apply_tls_fragment(&mut tls, frag_preset);
            }
            json!({
                "type": "vless",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "uuid": node.uuid_or_password,
                "tls": Value::Object(tls),
                "transport": transport
            })
        }
        ServerProtocol::Hysteria2 => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("hysteria2"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("password".into(), json!(node.uuid_or_password));
            if !node.obfs_type.is_empty() && !node.obfs_password.is_empty() {
                obj.insert(
                    "obfs".into(),
                    json!({ "type": node.obfs_type, "password": node.obfs_password }),
                );
            }
            obj.insert("tls".into(), json!({
                "enabled": true,
                "server_name": if node.sni.is_empty() { node.server.as_str() } else { node.sni.as_str() },
            }));
            Value::Object(obj)
        }
        ServerProtocol::Tuic => {
            let (uuid, password) = node
                .uuid_or_password
                .split_once(':')
                .unwrap_or((&node.uuid_or_password, ""));
            let cc = if node.congestion_control.is_empty() {
                "bbr"
            } else {
                node.congestion_control.as_str()
            };
            json!({
                "type": "tuic",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "uuid": uuid.trim(),
                "password": password.trim(),
                "congestion_control": cc,
                "tls": {
                    "enabled": true,
                    "server_name": if node.sni.is_empty() { node.server.as_str() } else { node.sni.as_str() },
                    "alpn": ["h3"]
                }
            })
        }
        ServerProtocol::Trojan => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("trojan"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("password".into(), json!(node.uuid_or_password));
            let mut tls = Map::new();
            tls.insert("enabled".into(), json!(true));
            tls.insert(
                "server_name".into(),
                json!(if node.sni.is_empty() {
                    node.server.as_str()
                } else {
                    node.sni.as_str()
                }),
            );
            tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
            if frag_preset != "clean" {
                apply_tls_fragment(&mut tls, frag_preset);
            }
            obj.insert("tls".into(), Value::Object(tls));
            if !node.ws_path.is_empty() {
                let mut tr = Map::new();
                tr.insert("type".into(), json!("ws"));
                tr.insert("path".into(), json!(node.ws_path));
                if !node.ws_host.is_empty() {
                    tr.insert("headers".into(), json!({ "Host": node.ws_host }));
                }
                obj.insert("transport".into(), Value::Object(tr));
            }
            Value::Object(obj)
        }
        ServerProtocol::Anytls => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("anytls"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("password".into(), json!(node.uuid_or_password));
            obj.insert("idle_session_check_interval".into(), json!("30s"));
            obj.insert("idle_session_timeout".into(), json!("30s"));
            obj.insert("min_idle_session".into(), json!(0));
            let mut tls = Map::new();
            tls.insert("enabled".into(), json!(true));
            tls.insert(
                "server_name".into(),
                json!(if node.sni.is_empty() {
                    node.server.as_str()
                } else {
                    node.sni.as_str()
                }),
            );
            tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
            if frag_preset != "clean" {
                apply_tls_fragment(&mut tls, frag_preset);
            }
            obj.insert("tls".into(), Value::Object(tls));
            Value::Object(obj)
        }
        ServerProtocol::Shadowsocks => json!({
            "type": "shadowsocks",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "method": node.ss_method,
            "password": node.uuid_or_password,
        }),
        ServerProtocol::Wireguard => {
            let mut addrs: Vec<String> = Vec::new();
            if !node.wg_address_v4.is_empty() {
                addrs.push(node.wg_address_v4.clone());
            }
            if !node.wg_address_v6.is_empty() {
                addrs.push(node.wg_address_v6.clone());
            }
            let mut obj = Map::new();
            obj.insert("type".into(), json!("wireguard"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("local_address".into(), json!(addrs));
            obj.insert("private_key".into(), json!(node.wg_private_key));
            obj.insert("peer_public_key".into(), json!(node.wg_peer_public_key));
            if node.wg_reserved.len() == 3 {
                obj.insert("reserved".into(), json!(node.wg_reserved));
            }
            obj.insert("mtu".into(), json!(1280));
            if let (Some(jc), Some(jmin), Some(jmax)) = (node.jc, node.jmin, node.jmax) {
                obj.insert("jc".into(), json!(jc));
                obj.insert("jmin".into(), json!(jmin));
                obj.insert("jmax".into(), json!(jmax));
                obj.insert("s1".into(), json!(0));
                obj.insert("s2".into(), json!(0));
                obj.insert("h1".into(), json!(1));
                obj.insert("h2".into(), json!(2));
                obj.insert("h3".into(), json!(3));
                obj.insert("h4".into(), json!(4));
            }
            Value::Object(obj)
        }
        ServerProtocol::Socks5 => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("socks"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("version".into(), json!("5"));
            if let Some((user, pass)) = node.uuid_or_password.split_once(':') {
                if !user.is_empty() {
                    obj.insert("username".into(), json!(user));
                    obj.insert("password".into(), json!(pass));
                }
            }
            Value::Object(obj)
        }
        ServerProtocol::HttpProxy => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("http"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            if let Some((user, pass)) = node.uuid_or_password.split_once(':') {
                if !user.is_empty() {
                    obj.insert("username".into(), json!(user));
                    obj.insert("password".into(), json!(pass));
                }
            }
            if !node.sni.is_empty() {
                obj.insert(
                    "tls".into(),
                    json!({ "enabled": true, "server_name": node.sni }),
                );
            }
            Value::Object(obj)
        }
        ServerProtocol::Ssh => {
            let (user, pass) = node
                .uuid_or_password
                .split_once(':')
                .unwrap_or((&node.uuid_or_password, ""));
            json!({
                "type": "ssh",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "user": user.trim(),
                "password": pass.trim(),
            })
        }
    }
}

/// Generates the sing-box config and migrates it to the current sing-box 1.15 schema used at runtime.
/// Supports partial profiles (at least one valid channel), curated regional ProxyIP relays, and
/// custom servers (VLESS Reality/WS, Hysteria2, Trojan, Shadowsocks, WireGuard/AWG).
fn format_dns_address(host: &str) -> String {
    let raw = host.trim();
    if raw.starts_with("https://") || raw.starts_with("tls://") || raw.starts_with("quic://") {
        return raw.to_string();
    }
    let clean = raw.trim_start_matches("http://").trim_end_matches('/');
    if clean.contains('/') {
        format!("https://{clean}")
    } else {
        format!("https://{clean}/dns-query")
    }
}

/// Generates a lightweight sing-box 1.15 config that hijacks DNS only (`172.19.0.2/32`)
/// without routing general internet traffic through any VPN node.
pub fn generate_dns_only_config(p: &ProfileInput) -> Result<String, String> {
    let trimmed_dns = p.smart_dns_host.trim().to_ascii_lowercase();
    let dns_host = if trimmed_dns.is_empty()
        || trimmed_dns.contains('<')
        || trimmed_dns.contains("dns.mullvad.net")
    {
        "dns.comss.one"
    } else {
        p.smart_dns_host.trim()
    };
    let doh_addr = format_dns_address(dns_host);
    let mut removed = std::collections::HashMap::new();
    let primary_dns = migrate_dns_server(
        json!({
            "tag": "dns-proxy",
            "address": doh_addr,
            "address_resolver": "dns-bootstrap"
        }),
        &mut removed,
    )?
    .ok_or_else(|| "invalid dns-only server address".to_string())?;
    let fallback_dns_host = if dns_host.to_ascii_lowercase().contains("malw.link") {
        "tls://dns.comss.one:853"
    } else {
        "tls://dns.malw.link:853"
    };
    let mut dns_servers = vec![primary_dns];
    if let Ok(Some(fb)) = migrate_dns_server(
        json!({
            "tag": "dns-proxy-fallback",
            "address": format_dns_address(fallback_dns_host),
            "address_resolver": "dns-bootstrap"
        }),
        &mut removed,
    ) {
        dns_servers.push(fb);
    }
    dns_servers.push(json!({ "type": "udp", "tag": "dns-direct", "server": "77.88.8.8" }));
    dns_servers.push(json!({ "type": "udp", "tag": "dns-bootstrap", "server": "77.88.8.8" }));

    let mut direct_domains: Vec<&str> = Vec::new();
    direct_domains.extend_from_slice(DIRECT_TLDS);
    direct_domains.extend_from_slice(DIRECT_RU_SERVICES);
    let cfg = json!({
        "log": { "level": "info", "timestamp": true },
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
                "secret": if p.clash_secret.trim().is_empty() || p.clash_secret.contains('<') {
                    "dns-only-local-secret"
                } else {
                    p.clash_secret.as_str()
                }
            }
        },
        "dns": {
            "servers": dns_servers,
            "rules": [
                { "domain_suffix": direct_domains, "action": "route", "server": "dns-direct" }
            ],
            "final": "dns-proxy",
            "strategy": "prefer_ipv4"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "RoadShield-TUN",
                "address": ["172.19.0.1/30"],
                "route_address": ["172.19.0.2/32"],
                "mtu": 1400,
                "auto_route": true,
                "strict_route": false,
                "stack": "system"
            }
        ],
        "outbounds": [
            { "type": "direct", "tag": "direct-out" }
        ],
        "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-bootstrap",
            "final": "direct-out",
            "rules": [
                { "action": "sniff", "timeout": "100ms" },
                { "protocol": "dns", "action": "hijack-dns" }
            ]
        }
    });
    serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())
}

pub fn generate_runtime_config(p: &ProfileInput) -> Result<String, String> {
    generate_runtime_config_for_network(p, false)
}

pub fn generate_runtime_config_for_network(
    p: &ProfileInput,
    is_mobile: bool,
) -> Result<String, String> {
    if p.dns_only_mode {
        return generate_dns_only_config(p);
    }
    let tp = p.effective_transport_profile(is_mobile);
    let mut effective = p.clone();
    let trimmed_dns = effective.smart_dns_host.trim().to_ascii_lowercase();
    if trimmed_dns.is_empty()
        || trimmed_dns.contains('<')
        || trimmed_dns.contains("dns.mullvad.net")
    {
        effective.smart_dns_host = "dns.comss.one".into();
    }
    let warp_ok = effective.has_valid_warp();
    let worker_ok = effective.has_valid_worker();
    let mut custom_nodes: Vec<CustomServerNode> = effective
        .custom_servers
        .iter()
        .filter(|n| n.enabled && crate::servers::is_singbox_safe(n))
        .cloned()
        .collect();
    custom_nodes.sort_by(|a, b| {
        let verified = |n: &CustomServerNode| -> u8 {
            u8::from(n.verified_hf)
                + u8::from(n.verified_claude)
                + u8::from(n.verified_telegram)
                + u8::from(n.verified_youtube)
        };
        b.pinned
            .cmp(&a.pinned)
            .then_with(|| verified(b).cmp(&verified(a)))
            .then_with(|| b.quality_score.cmp(&a.quality_score))
            .then_with(|| {
                let la = if a.last_latency_ms > 0 {
                    a.last_latency_ms
                } else {
                    i64::MAX
                };
                let lb = if b.last_latency_ms > 0 {
                    b.last_latency_ms
                } else {
                    i64::MAX
                };
                la.cmp(&lb)
            })
    });
    let relays: Vec<&servers::CleanRelayPreset> = if worker_ok {
        effective
            .extra_worker_relays
            .iter()
            .filter_map(|id| servers::find_relay(id))
            .collect()
    } else {
        Vec::new()
    };

    let mut proxy_tags: Vec<String> = Vec::new();
    let mut custom_tags: Vec<String> = Vec::new();
    let mut worker_tags: Vec<String> = Vec::new();
    let mut non_worker_tags: Vec<String> = Vec::new();
    for node in &custom_nodes {
        let tag = node.outbound_tag();
        if !proxy_tags.contains(&tag) {
            proxy_tags.push(tag.clone());
            custom_tags.push(tag.clone());
            non_worker_tags.push(tag);
        }
    }
    let cf_free_active = effective.cloudflare_free_mode && !custom_tags.is_empty();
    // WARP MASQUE sidecar (usque socks on 127.0.0.1:<port>); excluded from auto pools in
    // Cloudflare-free mode because MASQUE is a Cloudflare endpoint (kept in proxy_tags like WARP).
    let masque_ok = effective.warp_masque_enabled && effective.warp_masque_port >= 1024;
    if masque_ok {
        proxy_tags.push("warp-masque-out".into());
        if !cf_free_active {
            non_worker_tags.push("warp-masque-out".into());
        }
    }
    if warp_ok {
        proxy_tags.push("warp-amnezia-out".into());
        if !cf_free_active {
            non_worker_tags.push("warp-amnezia-out".into());
        }
    }
    if worker_ok {
        proxy_tags.push("cf-worker-vless-out".into());
        worker_tags.push("cf-worker-vless-out".into());
    }
    for relay in &relays {
        if !worker_tags.iter().any(|t| t == relay.outbound_tag) {
            proxy_tags.push(relay.outbound_tag.into());
            worker_tags.push(relay.outbound_tag.into());
        }
    }
    if proxy_tags.is_empty() {
        return Err(
            "configure at least one channel (WARP, Cloudflare Worker, or custom server)".into(),
        );
    }
    let urltest_base_tags: &[String] = if cf_free_active {
        &custom_tags
    } else {
        &proxy_tags
    };
    let urltest_interval = if effective.transit_mode {
        "45s".to_string()
    } else {
        format!("{}s", tp.urltest_interval_sec)
    };
    let urltest_tolerance = if effective.transit_mode {
        100u16
    } else {
        tp.urltest_tolerance_ms
    };
    let frag_preset = if tp.tls_fragment_preset == "strong" {
        "strong"
    } else if effective.tls_fragment_enabled {
        "balanced"
    } else {
        tp.tls_fragment_preset.as_str()
    };

    // MeshVPN SmartRoute plan (parity with Kotlin buildRuntimeConfig): active valid
    // nodes in profile order, only when mesh is enabled outside DNS-only mode.
    let mesh_plan: Option<crate::mesh::MeshPlan> =
        if effective.mesh.enabled && !effective.dns_only_mode {
            let mesh_nodes: Vec<CustomServerNode> = effective
                .active_custom_servers()
                .into_iter()
                .cloned()
                .collect();
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            Some(crate::mesh::plan(
                &mesh_nodes,
                &effective.mesh,
                &crate::mesh::bundled_geo_set(),
                now_ms,
            ))
        } else {
            None
        };
    let mesh_active = mesh_plan
        .as_ref()
        .is_some_and(|plan| !plan.global_group_tags.is_empty());
    // Kotlin ruDirectEnabled = geoipRuDirect && (routingMode == SMART || meshActive).
    // DNS-only already returned above, so non-full-tunnel is the SMART equivalent.
    let ru_direct_enabled = effective.geoip_ru_direct && !effective.full_tunnel_mode;

    // Build via legacy generator using safe placeholders for disabled channels, then replace outbounds.
    let mut scaffold = effective.clone();
    if effective.youtube_channel.starts_with("cf-worker-")
        || effective.youtube_channel == "primary-auto-out"
    {
        return Err("youtube-out must never use Cloudflare Worker or primary-auto-out".into());
    }
    if scaffold.youtube_channel != "direct-out" {
        scaffold.youtube_channel = "warp-amnezia-out".into();
    }
    if !warp_ok {
        scaffold.warp_private_key = format!("{}=", "A".repeat(43));
        scaffold.warp_ipv6 = "2606:4700:110:8a36:df92:102a:9602:fa18".into();
        scaffold.warp_server = "162.159.192.1".into();
        scaffold.warp_port = 2408;
        scaffold.jc = 4;
        scaffold.jmin = 40;
        scaffold.jmax = 80;
    }
    if !worker_ok {
        scaffold.worker_server = "103.31.4.1".into();
        scaffold.worker_domain = "worker.invalid".into();
        scaffold.worker_uuid = "unused-worker-id".into();
        scaffold.proxy_ip = "139.100.227.28".into();
    }
    let legacy = generate_config(&scaffold)?;
    let mut value: Value = serde_json::from_str(&legacy).map_err(|e| e.to_string())?;
    if let Some(inbounds) = value.get_mut("inbounds").and_then(Value::as_array_mut) {
        for inbound in inbounds.iter_mut() {
            if inbound.get("type").and_then(Value::as_str) == Some("tun") {
                inbound["mtu"] = json!(tp.tun_mtu);
                inbound["strict_route"] = json!(tp.strict_route);
                if tp.ipv4_only_mode {
                    inbound["address"] = json!(["172.19.0.1/30"]);
                }
            }
        }
    }
    if tp.fake_ip_enabled {
        if let Some(cf) = value
            .get_mut("experimental")
            .and_then(|e| e.get_mut("cache_file"))
            .and_then(Value::as_object_mut)
        {
            cf.insert("store_fakeip".into(), json!(true));
        }
    }
    if let Some(rules) = value
        .get_mut("route")
        .and_then(|r| r.get_mut("rules"))
        .and_then(Value::as_array_mut)
    {
        for rule in rules.iter_mut() {
            if rule.get("action").and_then(Value::as_str) == Some("sniff") {
                rule["timeout"] = json!("100ms");
            }
        }
        // The bundled usque MASQUE sidecar runs as a child process and must reach the physical
        // network directly; otherwise its TCP/443 connection to the MASQUE endpoint would be
        // captured by the TUN again and loop back into sing-box.
        let masque_direct = json!({ "process_name": ["usque.exe"], "outbound": "direct-out" });
        if rules.first() != Some(&masque_direct) {
            rules.insert(0, masque_direct);
        }
    }

    let primary_tag = "primary-auto-out";
    let non_worker_auto_tag = "non-worker-auto-out";
    let has_non_worker_auto = non_worker_tags.len() >= 2;
    let direct_tag = "direct-out";
    let block_tag = "ai-leak-guard-block";
    let preferred = if !effective.preferred_server_tag.is_empty()
        && effective.preferred_server_tag != "auto"
        && proxy_tags.contains(&effective.preferred_server_tag)
    {
        Some(effective.preferred_server_tag.clone())
    } else {
        None
    };
    let mut urltest_outbounds = Vec::new();
    if let Some(pref) = &preferred {
        if urltest_base_tags.contains(pref) {
            urltest_outbounds.push(pref.clone());
            for tag in urltest_base_tags {
                if tag != pref {
                    urltest_outbounds.push(tag.clone());
                }
            }
        } else {
            urltest_outbounds = urltest_base_tags.to_vec();
        }
    } else {
        urltest_outbounds = urltest_base_tags.to_vec();
    }
    let auto_default = preferred.as_deref().unwrap_or(primary_tag);

    let mut telegram_choices = vec![primary_tag.to_string()];
    telegram_choices.extend(proxy_tags.clone());
    let telegram_default = if telegram_choices.contains(&effective.telegram_channel)
        && effective.telegram_channel != "warp-amnezia-out"
    {
        effective.telegram_channel.as_str()
    } else if let Some(pref) = &preferred {
        pref.as_str()
    } else {
        auto_default
    };

    let mut claude_choices = vec![primary_tag.to_string()];
    claude_choices.extend(proxy_tags.clone());
    claude_choices.push(block_tag.into());
    let claude_explicit = effective.claude_channel.as_str();
    let claude_default = if claude_explicit != "cf-worker-vless-out"
        && claude_explicit != direct_tag
        && claude_explicit != block_tag
        && proxy_tags.contains(&effective.claude_channel)
    {
        claude_explicit
    } else if let Some(pref) = &preferred {
        pref.as_str()
    } else if cf_free_active {
        primary_tag
    } else if !custom_nodes.is_empty() || proxy_tags.len() >= 2 {
        primary_tag
    } else if let Some(first_worker) = worker_tags.first() {
        first_worker.as_str()
    } else {
        primary_tag
    };

    let mut ai_choices = vec![primary_tag.to_string()];
    ai_choices.extend(proxy_tags.clone());
    if effective.ai_guard_openai || effective.ai_guard_gemini {
        ai_choices.push(block_tag.into());
    }
    let ai_default = if effective.ai_general_channel != primary_tag
        && effective.ai_general_channel != block_tag
        && ai_choices.contains(&effective.ai_general_channel)
    {
        effective.ai_general_channel.as_str()
    } else if let Some(pref) = &preferred {
        pref.as_str()
    } else if ai_choices.contains(&effective.ai_general_channel) {
        effective.ai_general_channel.as_str()
    } else {
        primary_tag
    };

    // YouTube invariant: NEVER route video streams through Cloudflare Worker or primary-auto-out.
    let mut yt_choices: Vec<String> = Vec::new();
    if has_non_worker_auto {
        yt_choices.push(non_worker_auto_tag.into());
    }
    yt_choices.extend(non_worker_tags.clone());
    yt_choices.push(direct_tag.into());
    let yt_default = if effective.youtube_channel == direct_tag {
        direct_tag
    } else if effective.youtube_channel.starts_with("custom-")
        && non_worker_tags.contains(&effective.youtube_channel)
    {
        effective.youtube_channel.as_str()
    } else if effective.youtube_channel == non_worker_auto_tag && has_non_worker_auto {
        non_worker_auto_tag
    } else if let Some(pref) = &preferred {
        if non_worker_tags.contains(pref) {
            pref.as_str()
        } else if has_non_worker_auto {
            non_worker_auto_tag
        } else if warp_ok {
            "warp-amnezia-out"
        } else {
            non_worker_tags
                .first()
                .map(String::as_str)
                .unwrap_or(direct_tag)
        }
    } else if has_non_worker_auto {
        non_worker_auto_tag
    } else if warp_ok {
        "warp-amnezia-out"
    } else {
        non_worker_tags
            .first()
            .map(String::as_str)
            .unwrap_or(direct_tag)
    };

    // Hugging Face selector: prefer fast non-Worker auto pool (Reality/Hy2/TUIC/WARP) to save Worker quota.
    let mut hf_choices: Vec<String> = Vec::new();
    if has_non_worker_auto {
        hf_choices.push(non_worker_auto_tag.into());
    }
    hf_choices.push(primary_tag.to_string());
    hf_choices.extend(non_worker_tags.clone());
    hf_choices.extend(worker_tags.clone());
    hf_choices.push(direct_tag.into());
    let hf_default = if effective.huggingface_channel == direct_tag {
        direct_tag
    } else if effective.huggingface_channel != primary_tag
        && hf_choices.contains(&effective.huggingface_channel)
    {
        effective.huggingface_channel.as_str()
    } else if let Some(pref) = &preferred {
        if hf_choices.contains(pref) {
            pref.as_str()
        } else {
            primary_tag
        }
    } else if has_non_worker_auto && effective.huggingface_channel == primary_tag {
        non_worker_auto_tag
    } else if hf_choices.contains(&effective.huggingface_channel) {
        effective.huggingface_channel.as_str()
    } else {
        primary_tag
    };

    let mut dev_choices: Vec<String> = Vec::new();
    if has_non_worker_auto {
        dev_choices.push(non_worker_auto_tag.into());
    }
    dev_choices.push(primary_tag.to_string());
    dev_choices.extend(non_worker_tags.clone());
    dev_choices.extend(worker_tags.clone());
    dev_choices.push(direct_tag.into());
    let dev_default = if has_non_worker_auto {
        non_worker_auto_tag
    } else {
        primary_tag
    };

    let mut media_choices: Vec<String> = Vec::new();
    if has_non_worker_auto {
        media_choices.push(non_worker_auto_tag.into());
    }
    media_choices.extend(non_worker_tags.clone());
    media_choices.push(direct_tag.into());
    let media_default = if has_non_worker_auto {
        non_worker_auto_tag
    } else {
        non_worker_tags
            .first()
            .map(String::as_str)
            .unwrap_or(direct_tag)
    };

    let mut outbounds: Vec<Value> = vec![json!({
        "type": "urltest",
        "tag": primary_tag,
        "outbounds": urltest_outbounds,
        "url": "https://detectportal.firefox.com/canonical.html",
        "interval": urltest_interval,
        "tolerance": urltest_tolerance,
        "idle_timeout": "30m",
        "interrupt_exist_connections": false
    })];
    if has_non_worker_auto {
        outbounds.push(json!({
            "type": "urltest",
            "tag": non_worker_auto_tag,
            "outbounds": non_worker_tags,
            "url": "https://detectportal.firefox.com/canonical.html",
            "interval": urltest_interval,
            "tolerance": urltest_tolerance,
            "idle_timeout": "30m",
            "interrupt_exist_connections": false
        }));
    }
    outbounds.extend([
        json!({ "type": "selector", "tag": "telegram-out", "outbounds": telegram_choices, "default": telegram_default, "interrupt_exist_connections": true }),
        json!({ "type": "selector", "tag": "claude-out", "outbounds": claude_choices, "default": claude_default, "interrupt_exist_connections": true }),
        json!({ "type": "selector", "tag": "ai-general-out", "outbounds": ai_choices, "default": ai_default, "interrupt_exist_connections": true }),
        json!({ "type": "selector", "tag": "huggingface-out", "outbounds": hf_choices, "default": hf_default, "interrupt_exist_connections": false }),
        json!({ "type": "selector", "tag": "youtube-out", "outbounds": yt_choices, "default": yt_default, "interrupt_exist_connections": true }),
        json!({ "type": "selector", "tag": "dev-cloud-out", "outbounds": dev_choices, "default": dev_default, "interrupt_exist_connections": false }),
        json!({ "type": "selector", "tag": "media-travel-out", "outbounds": media_choices, "default": media_default, "interrupt_exist_connections": false }),
    ]);
    if warp_ok {
        outbounds.push(json!({
            "type": "wireguard", "tag": "warp-amnezia-out", "server": effective.warp_server, "server_port": effective.warp_port,
            "local_address": ["172.16.0.2/32", format!("{}/128", effective.warp_ipv6)],
            "private_key": effective.warp_private_key, "peer_public_key": WARP_PEER_PUBLIC_KEY,
            "reserved": effective.reserved, "mtu": 1280, "jc": effective.jc, "jmin": effective.jmin, "jmax": effective.jmax,
            "s1": 0, "s2": 0, "h1": 1, "h2": 2, "h3": 3, "h4": 4
        }));
    }
    if worker_ok {
        let mut fallbacks: Vec<String> = effective.backup_proxy_ips.clone();
        for relay in &relays {
            if !relay.proxy_ip.eq_ignore_ascii_case(&effective.proxy_ip) {
                fallbacks.push(relay.proxy_ip.to_string());
            }
        }
        outbounds.push(build_worker_outbound(
            "cf-worker-vless-out",
            &effective,
            &effective.proxy_ip,
            &fallbacks,
            frag_preset,
        ));
        for relay in &relays {
            let mut r_fallbacks: Vec<String> = vec![effective.proxy_ip.clone()];
            r_fallbacks.extend(effective.backup_proxy_ips.iter().cloned());
            r_fallbacks.extend(
                relays
                    .iter()
                    .filter(|other| other.id != relay.id)
                    .map(|other| other.proxy_ip.to_string()),
            );
            outbounds.push(build_worker_outbound(
                relay.outbound_tag,
                &effective,
                relay.proxy_ip,
                &r_fallbacks,
                frag_preset,
            ));
        }
    }
    let mut custom_outbound_by_tag: std::collections::HashMap<String, Value> =
        std::collections::HashMap::new();
    for node in &custom_nodes {
        let outbound = build_custom_outbound(node, frag_preset);
        if let Some(tag) = outbound.get("tag").and_then(Value::as_str) {
            custom_outbound_by_tag.insert(tag.to_string(), outbound.clone());
        }
        outbounds.push(outbound);
    }

    if masque_ok {
        outbounds.push(json!({
            "type": "socks",
            "tag": "warp-masque-out",
            "server": "127.0.0.1",
            "server_port": effective.warp_masque_port,
            "version": "5"
        }));
    }

    // ---- MeshVPN: entry -> exit chained clones, country groups, global mesh group ----
    if let Some(plan) = mesh_plan.as_ref() {
        if !plan.paths.is_empty() {
            for path in plan.paths.iter().filter(|p| p.is_chain()) {
                let Some(entry_tag) = path.entry_tag.as_ref() else {
                    continue;
                };
                let Some(exit_outbound) = custom_outbound_by_tag.get(&path.exit_tag) else {
                    continue;
                };
                let mut chained = exit_outbound.clone();
                if let Some(object) = chained.as_object_mut() {
                    object.insert("tag".to_string(), json!(path.outbound_tag));
                    object.insert("detour".to_string(), json!(entry_tag));
                }
                outbounds.push(chained);
            }
            for group in &plan.country_groups {
                outbounds.push(json!({
                    "type": "urltest",
                    "tag": group.group_tag,
                    "outbounds": group.path_tags,
                    "url": "https://detectportal.firefox.com/canonical.html",
                    "interval": urltest_interval,
                    "tolerance": urltest_tolerance,
                    "idle_timeout": "30m",
                    "interrupt_exist_connections": false
                }));
            }
            if !plan.global_group_tags.is_empty() {
                outbounds.push(json!({
                    "type": "urltest",
                    "tag": crate::mesh::MESH_AUTO_TAG,
                    "outbounds": plan.global_group_tags,
                    "url": "https://detectportal.firefox.com/canonical.html",
                    "interval": urltest_interval,
                    "tolerance": urltest_tolerance,
                    "idle_timeout": "30m",
                    "interrupt_exist_connections": false
                }));
            }
        }
    }

    outbounds.push(json!({ "type": "direct", "tag": direct_tag }));
    outbounds.push(json!({ "type": "block", "tag": block_tag }));
    value["outbounds"] = Value::Array(outbounds);

    // Apply user-selected DoH/DoT/DoQ resolver to both dns-proxy (tunneled) and dns-smart-ai (direct)
    // and optionally add dns-proxy-fallback when configured.
    let selected_dns_url = format_dns_address(&effective.smart_dns_host);
    let dns_strategy = if tp.ipv4_only_mode {
        "ipv4_only"
    } else {
        "prefer_ipv4"
    };
    if let Some(dns_obj) = value.get_mut("dns").and_then(Value::as_object_mut) {
        dns_obj.insert("strategy".into(), json!(dns_strategy));
    }
    if let Some(servers) = value
        .get_mut("dns")
        .and_then(|d| d.get_mut("servers"))
        .and_then(Value::as_array_mut)
    {
        for server in servers.iter_mut() {
            let tag = server
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if tag == "dns-proxy" || tag == "dns-smart-ai" {
                server["address"] = json!(selected_dns_url);
                server["strategy"] = json!(dns_strategy);
            }
            if tag == "dns-proxy" && tp.dns_routing_mode != "tunneled" {
                if let Some(obj) = server.as_object_mut() {
                    obj.remove("detour");
                }
            }
        }
        let fb = effective.fallback_dns_host.trim();
        if !fb.is_empty()
            && !fb.contains('<')
            && !fb.eq_ignore_ascii_case(effective.smart_dns_host.trim())
        {
            let fb_addr = format_dns_address(fb);
            if fb_addr != selected_dns_url
                && !servers
                    .iter()
                    .any(|s| s.get("tag").and_then(Value::as_str) == Some("dns-proxy-fallback"))
            {
                servers.push(json!({
                    "tag": "dns-proxy-fallback",
                    "address": fb_addr,
                    "address_resolver": "dns-bootstrap",
                    "strategy": dns_strategy,
                    "detour": primary_tag
                }));
            }
        }
        if tp.fake_ip_enabled
            && !servers
                .iter()
                .any(|s| s.get("tag").and_then(Value::as_str) == Some("dns-fakeip"))
        {
            servers.push(json!({
                "type": "fakeip",
                "tag": "dns-fakeip",
                "inet4_range": "198.18.0.0/15"
            }));
        }
    }

    // Add Antigravity API, optional Google Auth/Media, Hugging Face, and enabled extended bypass packs
    // to runtime DNS proxy rule and route rules (keeping legacy generate_config untouched).
    let mut extra_dns_domains: Vec<&str> = Vec::new();
    extra_dns_domains.extend_from_slice(ANTIGRAVITY_API_DOMAINS);
    if effective.bypass_google_auth {
        extra_dns_domains.extend_from_slice(GOOGLE_AUTH_MEDIA_DOMAINS);
    }
    extra_dns_domains.extend_from_slice(HUGGINGFACE_DOMAINS);
    extra_dns_domains.extend_from_slice(AUDIT_DOMAINS);
    if effective.bypass_ai_extended {
        extra_dns_domains.extend_from_slice(AI_EXTENDED_DOMAINS);
    }
    if effective.bypass_dev_cloud {
        extra_dns_domains.extend_from_slice(DEV_CLOUD_DOMAINS);
    }
    if effective.bypass_productivity {
        extra_dns_domains.extend_from_slice(PRODUCTIVITY_DOMAINS);
    }
    if effective.bypass_social_comm {
        extra_dns_domains.extend_from_slice(SOCIAL_COMM_DOMAINS);
    }
    if effective.bypass_media_travel {
        extra_dns_domains.extend_from_slice(MEDIA_TRAVEL_DOMAINS);
    }
    if let Some(rules) = value
        .get_mut("dns")
        .and_then(|d| d.get_mut("rules"))
        .and_then(Value::as_array_mut)
    {
        if let Some(direct_rule) = rules
            .iter_mut()
            .find(|r| r.get("server").and_then(Value::as_str) == Some("dns-direct"))
        {
            if let Some(list) = direct_rule
                .get_mut("domain_suffix")
                .and_then(Value::as_array_mut)
            {
                for domain in DIRECT_RU_SERVICES {
                    if !list.iter().any(|v| v.as_str() == Some(domain)) {
                        list.push(json!(domain));
                    }
                }
            }
        }
        if let Some(proxy_rule) = rules
            .iter_mut()
            .find(|r| r.get("server").and_then(Value::as_str) == Some("dns-proxy"))
        {
            if let Some(list) = proxy_rule
                .get_mut("domain_suffix")
                .and_then(Value::as_array_mut)
            {
                for domain in extra_dns_domains {
                    if !list.iter().any(|v| v.as_str() == Some(domain)) {
                        list.push(json!(domain));
                    }
                }
            }
        }
        if tp.fake_ip_enabled {
            let after_direct = rules
                .iter()
                .position(|r| r.get("server").and_then(Value::as_str) == Some("dns-direct"))
                .map(|i| i + 1)
                .unwrap_or(rules.len());
            rules.insert(
                after_direct,
                json!({ "query_type": ["A", "AAAA"], "action": "route", "server": "dns-fakeip" }),
            );
        }
    }
    if let Some(rules) = value
        .get_mut("route")
        .and_then(|r| r.get_mut("rules"))
        .and_then(Value::as_array_mut)
    {
        if tp.block_quic {
            let after_private = rules
                .iter()
                .position(|r| r.get("ip_is_private").and_then(Value::as_bool) == Some(true))
                .map(|i| i + 1)
                .unwrap_or(0);
            rules.insert(
                after_private,
                json!({ "protocol": "quic", "port": 443, "network": "udp", "action": "reject" }),
            );
        }
        // Smart mode keeps RU/BY domains and local services direct; full tunnel routes them
        // through the VPN so the exit IP changes everywhere.
        if effective.full_tunnel_mode {
            rules.retain(|r| {
                !(r.get("outbound").and_then(Value::as_str) == Some("direct-out")
                    && r.get("domain_suffix")
                        .and_then(Value::as_array)
                        .map(|d| d.iter().any(|v| v == ".ru"))
                        .unwrap_or(false))
            });
        } else if let Some(direct_rule) = rules.iter_mut().find(|r| {
            r.get("outbound").and_then(Value::as_str) == Some("direct-out")
                && r.get("domain_suffix").is_some()
        }) {
            if let Some(list) = direct_rule
                .get_mut("domain_suffix")
                .and_then(Value::as_array_mut)
            {
                for domain in DIRECT_RU_SERVICES {
                    if !list.iter().any(|v| v.as_str() == Some(domain)) {
                        list.push(json!(domain));
                    }
                }
            }
        }
        let insert_at = rules
            .iter()
            .position(|r| r.get("outbound").and_then(Value::as_str) == Some("youtube-out"))
            .unwrap_or(rules.len());
        rules.insert(
            insert_at,
            json!({ "domain_suffix": ANTIGRAVITY_API_DOMAINS, "outbound": "ai-general-out" }),
        );
        let mut offset = 1;
        if effective.bypass_google_auth {
            rules.insert(
                insert_at + offset,
                json!({ "domain_suffix": GOOGLE_AUTH_MEDIA_DOMAINS, "outbound": "ai-general-out" }),
            );
            offset += 1;
        }
        rules.insert(
            insert_at + offset,
            json!({ "domain_suffix": HUGGINGFACE_DOMAINS, "outbound": "huggingface-out" }),
        );
        rules.insert(
            insert_at + offset + 1,
            json!({ "domain_suffix": AUDIT_DOMAINS, "outbound": primary_tag }),
        );
        let after_yt = rules
            .iter()
            .position(|r| r.get("outbound").and_then(Value::as_str) == Some("youtube-out"))
            .map(|i| i + 1)
            .unwrap_or(rules.len());
        let mut pack_rules: Vec<Value> = Vec::new();
        let social_target = if has_non_worker_auto {
            non_worker_auto_tag
        } else {
            primary_tag
        };
        if effective.bypass_ai_extended {
            pack_rules.push(
                json!({ "domain_suffix": AI_EXTENDED_DOMAINS, "outbound": "ai-general-out" }),
            );
        }
        if effective.bypass_dev_cloud {
            pack_rules
                .push(json!({ "domain_suffix": DEV_CLOUD_DOMAINS, "outbound": "dev-cloud-out" }));
        }
        if effective.bypass_productivity {
            pack_rules
                .push(json!({ "domain_suffix": PRODUCTIVITY_DOMAINS, "outbound": primary_tag }));
        }
        if effective.bypass_social_comm {
            pack_rules
                .push(json!({ "domain_suffix": SOCIAL_COMM_DOMAINS, "outbound": social_target }));
        }
        if effective.bypass_media_travel {
            pack_rules.push(
                json!({ "domain_suffix": MEDIA_TRAVEL_DOMAINS, "outbound": "media-travel-out" }),
            );
        }
        for (offset, rule) in pack_rules.into_iter().enumerate() {
            rules.insert(after_yt + offset, rule);
        }
        if effective.bypass_ai_extended {
            rules.push(json!({
                "process_name": ["Claude.exe", "ChatGPT.exe", "Cursor.exe", "Windsurf.exe", "Ollama.exe", "LM Studio.exe"],
                "outbound": "ai-general-out"
            }));
        }
        if effective.bypass_productivity {
            rules.push(json!({
                "process_name": ["Notion.exe", "Figma.exe", "Slack.exe"],
                "outbound": primary_tag
            }));
        }
        if effective.bypass_social_comm {
            rules.push(json!({
                "process_name": ["Discord.exe"],
                "outbound": social_target
            }));
        }
        if effective.bypass_media_travel {
            rules.push(json!({
                "process_name": ["Spotify.exe"],
                "outbound": "media-travel-out"
            }));
        }
        if ru_direct_enabled {
            rules.push(json!({
                "rule_set": ["rs-geoip-ru"],
                "outbound": "direct-out"
            }));
        }
        // Base Google services always use the verified primary pool: public mesh geo exits
        // are frequently blocked by Google and direct access is throttled in restricted
        // regions. Specific rules above (AI, Auth, YouTube, HF, custom) still win.
        rules.push(json!({ "domain_suffix": GOOGLE_BASE_DOMAINS, "outbound": primary_tag }));
        // MeshVPN SmartRoute: destination-country geoip -> that country's path group.
        if mesh_active {
            if let Some(plan) = mesh_plan.as_ref() {
                for group in &plan.country_groups {
                    rules.push(json!({
                        "rule_set": [group.rule_set_tag],
                        "outbound": group.group_tag
                    }));
                }
            }
        }
    }
    if ru_direct_enabled {
        if let Some(rs_list) = value
            .get_mut("route")
            .and_then(|r| r.get_mut("rule_set"))
            .and_then(Value::as_array_mut)
        {
            if !rs_list
                .iter()
                .any(|item| item.get("tag").and_then(Value::as_str) == Some("rs-geoip-ru"))
            {
                rs_list.push(local_rule_set("rs-geoip-ru"));
            }
        }
    }
    // Both VPN modes carry unmatched traffic through a proxy pool so the public IP always
    // changes: full tunnel + mesh uses the global mesh pool, everything else uses the
    // verified primary pool (smart mode only adds RU/local direct bypass rules).
    if let Some(route) = value.get_mut("route").and_then(|r| r.as_object_mut()) {
        if !effective.full_tunnel_mode {
            route.insert("final".to_string(), json!(primary_tag));
        }
    }
    if mesh_active {
        if let Some(plan) = mesh_plan.as_ref() {
            if let Some(route) = value.get_mut("route").and_then(|r| r.as_object_mut()) {
                // Full tunnel + mesh: destination-country SmartRoute exits with global mesh
                // fallback. Smart mode keeps the verified primary pool as final.
                if effective.full_tunnel_mode {
                    route.insert("final".to_string(), json!(crate::mesh::MESH_AUTO_TAG));
                }
                if let Some(rs_list) = route.get_mut("rule_set").and_then(|v| v.as_array_mut()) {
                    for tag in &plan.geo_rule_set_tags {
                        let exists = rs_list.iter().any(|item| {
                            item.get("tag").and_then(Value::as_str) == Some(tag.as_str())
                        });
                        if !exists {
                            rs_list.push(local_rule_set(tag));
                        }
                    }
                }
            }
        }
    }

    let migrated = migrate_config_to_current_schema(value)?;
    serde_json::to_string_pretty(&migrated).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn test_warp_private_key() -> String {
        format!("{}=", "A".repeat(43))
    }

    fn test_profile() -> ProfileInput {
        ProfileInput {
            clash_secret: "test-clash-secret".into(),
            warp_private_key: test_warp_private_key(),
            warp_ipv6: "2606:4700:110:8a36:df92:102a:9602:fa18".into(),
            warp_server: "162.159.192.1".into(),
            warp_port: 2408,
            reserved: [0, 0, 0],
            jc: 4,
            jmin: 40,
            jmax: 80,
            worker_server: "worker.example.com".into(),
            worker_uuid: "test-worker-uuid".into(),
            worker_domain: "worker.example.com".into(),
            proxy_ip: "203.0.113.10".into(),
            smart_dns_host: "dns.example.com".into(),
            hotspot_user: "rsuser".into(),
            hotspot_password: "test-hotspot-password".into(),
            youtube_channel: "warp-amnezia-out".into(),
            process_proxy: vec!["antigravity-cli.exe".into()],
            process_direct: vec!["bank-client.exe".into()],
            full_tunnel_mode: false,
            dns_only_mode: false,
            data_saver_enabled: true,
            ai_guard_openai: true,
            ai_guard_gemini: true,
            custom_proxy_domains: vec![],
            custom_direct_domains: vec![],
            telegram_channel: default_telegram_channel(),
            claude_channel: default_claude_channel(),
            ai_general_channel: default_ai_general_channel(),
            huggingface_channel: default_ai_general_channel(),
            extra_worker_relays: vec![],
            backup_proxy_ips: vec![],
            custom_servers: vec![],
            subscription_urls: vec![],
            preferred_server_tag: String::new(),
            transit_mode: false,
            cloudflare_free_mode: false,
            warp_masque_enabled: false,
            warp_masque_port: 0,
            bypass_ai_extended: true,
            bypass_dev_cloud: true,
            bypass_productivity: true,
            bypass_social_comm: true,
            bypass_media_travel: true,
            fallback_dns_host: default_fallback_dns(),
            tls_fragment_enabled: false,
            watchdog_enabled: true,
            auto_refresh_hours: default_auto_refresh_hours(),
            geoip_ru_direct: true,
            active_scenario: String::new(),
            auto_connect_untrusted_wifi: false,
            trusted_wifi_ssids: vec![],
            kill_switch_enabled: false,
            global_hotkey: default_global_hotkey(),
            bypass_google_auth: true,
            transport_override: default_transport_override(),
            wifi_profile: TransportProfileSettings::default_wifi(),
            mobile_profile: TransportProfileSettings::default_mobile(),
            mesh: crate::mesh::MeshSettings::default(),
        }
    }

    #[test]
    fn runtime_config_v250_wifi_mobile_profiles_quic_fakeip_antigravity() {
        let mut p = test_profile();
        let wifi_cfg: Value =
            serde_json::from_str(&generate_runtime_config_for_network(&p, false).unwrap()).unwrap();
        let mob_cfg: Value =
            serde_json::from_str(&generate_runtime_config_for_network(&p, true).unwrap()).unwrap();
        let wifi_tun = wifi_cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        let mob_tun = mob_cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert_eq!(wifi_tun["mtu"], json!(1400));
        assert_eq!(wifi_tun["strict_route"], json!(true));
        assert_eq!(wifi_tun["address"], json!(["172.19.0.1/30"]));
        assert_eq!(mob_tun["mtu"], json!(1280));
        assert_eq!(mob_tun["strict_route"], json!(false));

        p.wifi_profile.fake_ip_enabled = true;
        p.wifi_profile.tls_fragment_preset = "strong".into();
        let cfg: Value =
            serde_json::from_str(&generate_runtime_config_for_network(&p, false).unwrap()).unwrap();
        assert_eq!(cfg["dns"]["strategy"], json!("ipv4_only"));
        let dns_servers = cfg["dns"]["servers"].as_array().unwrap();
        assert!(dns_servers.iter().any(|s| s["type"] == "fakeip"));
        let dns_proxy = dns_servers
            .iter()
            .find(|s| s["tag"] == "dns-proxy")
            .unwrap();
        assert!(dns_proxy.get("detour").is_none());
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["protocol"] == "quic" && r["action"] == "reject"));
        let ai_text = serde_json::to_string(
            &rules
                .iter()
                .filter(|r| r["outbound"] == "ai-general-out")
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(ai_text.contains("cloudcode-pa.googleapis.com"));
        assert!(ai_text.contains("antigravity-unleash.goog"));
        assert!(ai_text.contains("accounts.google.com"));

        p.bypass_google_auth = false;
        let cfg_no_auth: Value =
            serde_json::from_str(&generate_runtime_config_for_network(&p, false).unwrap()).unwrap();
        let ai_no_auth = serde_json::to_string(
            &cfg_no_auth["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["outbound"] == "ai-general-out")
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(ai_no_auth.contains("cloudcode-pa.googleapis.com"));
        assert!(!ai_no_auth.contains("accounts.google.com"));
    }

    #[test]
    fn runtime_config_v160_geoip_ru_and_per_service_node_binding() {
        let mut p = test_profile();
        let node = CustomServerNode {
            id: "node-de1".into(),
            name: "DE Reality".into(),
            protocol: ServerProtocol::VlessReality,
            server: "198.51.100.42".into(),
            port: 443,
            enabled: true,
            region: "DE".into(),
            country_code: "DE".into(),
            uuid_or_password: format!("{}-1111-2222-3333-444455556666", "12345678"),
            sni: "www.microsoft.com".into(),
            flow: "xtls-rprx-vision".into(),
            public_key: "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG".into(),
            short_id: "01ab".into(),
            fingerprint: "chrome".into(),
            ws_path: String::new(),
            ws_host: String::new(),
            obfs_type: String::new(),
            obfs_password: String::new(),
            grpc_service_name: String::new(),
            http_upgrade: false,
            congestion_control: String::new(),
            ss_method: String::new(),
            wg_private_key: String::new(),
            wg_peer_public_key: String::new(),
            wg_address_v4: String::new(),
            wg_address_v6: String::new(),
            wg_reserved: Vec::new(),
            jc: None,
            jmin: None,
            jmax: None,
            quality_score: 90,
            verified_hf: true,
            verified_claude: true,
            verified_telegram: true,
            verified_youtube: true,
            last_latency_ms: 42,
            source_feed: String::new(),
            pinned: true,
            last_verified_ms: 1000,
        };
        let node_tag = node.outbound_tag();
        p.custom_servers = vec![node];
        p.geoip_ru_direct = true;
        p.full_tunnel_mode = false;
        p.claude_channel = node_tag.clone();
        p.youtube_channel = node_tag.clone();
        assert!(p.validate_for_runtime().is_empty());

        let json_str = generate_runtime_config(&p).expect("runtime v1.6.0 config");
        let root: Value = serde_json::from_str(&json_str).unwrap();
        let rule_sets = root["route"]["rule_set"].as_array().unwrap();
        assert!(rule_sets.iter().any(|rs| rs["tag"] == "rs-geoip-ru"));
        assert!(root["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["rule_set"] == json!(["rs-geoip-ru"]) && r["outbound"] == "direct-out"));

        let outbounds = root["outbounds"].as_array().unwrap();
        let claude = outbounds.iter().find(|o| o["tag"] == "claude-out").unwrap();
        assert_eq!(claude["default"], json!(node_tag));
        assert!(claude["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "ai-leak-guard-block"));
        assert!(!claude["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "direct-out"));

        let yt = outbounds
            .iter()
            .find(|o| o["tag"] == "youtube-out")
            .unwrap();
        assert_eq!(yt["default"], json!(node_tag));
        assert!(!yt["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").starts_with("cf-worker")));

        // Full tunnel mode omits rs-geoip-ru direct routing.
        p.full_tunnel_mode = true;
        let full_root: Value = serde_json::from_str(&generate_runtime_config(&p).unwrap()).unwrap();
        assert!(!full_root["route"]["rule_set"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rs| rs["tag"] == "rs-geoip-ru"));

        // YouTube MUST reject Cloudflare Worker binding.
        p.youtube_channel = "cf-worker-vless-out".into();
        assert!(!p.validate_for_runtime().is_empty());
    }

    fn mesh_test_node(
        id: &str,
        name: &str,
        cc: &str,
        server: &str,
        latency: i64,
    ) -> CustomServerNode {
        CustomServerNode {
            id: id.into(),
            name: name.into(),
            protocol: ServerProtocol::VlessReality,
            server: server.into(),
            port: 443,
            enabled: true,
            region: cc.into(),
            country_code: cc.into(),
            uuid_or_password: format!("{}-1111-2222-3333-444455556666", "12345678"),
            sni: "www.example.com".into(),
            flow: "xtls-rprx-vision".into(),
            public_key: "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG".into(),
            short_id: "01ab".into(),
            fingerprint: "chrome".into(),
            ws_path: String::new(),
            ws_host: String::new(),
            obfs_type: String::new(),
            obfs_password: String::new(),
            grpc_service_name: String::new(),
            http_upgrade: false,
            congestion_control: String::new(),
            ss_method: String::new(),
            wg_private_key: String::new(),
            wg_peer_public_key: String::new(),
            wg_address_v4: String::new(),
            wg_address_v6: String::new(),
            wg_reserved: Vec::new(),
            jc: None,
            jmin: None,
            jmax: None,
            quality_score: 78,
            verified_hf: false,
            verified_claude: true,
            verified_telegram: false,
            verified_youtube: false,
            last_latency_ms: latency,
            source_feed: "test".into(),
            pinned: false,
            last_verified_ms: 0,
        }
    }

    #[test]
    fn runtime_config_mesh_enabled_emits_chains_groups_geo_rules_and_final() {
        let mut p = test_profile();
        p.custom_servers = vec![
            mesh_test_node("de-fast", "Germany Frankfurt", "DE", "5.6.7.8", 120),
            mesh_test_node("de-two", "Germany Berlin", "DE", "5.6.9.10", 260),
            mesh_test_node("lv-one", "Latvia Riga", "LV", "31.58.46.233", 300),
            mesh_test_node("ee-one", "Estonia Tallinn", "EE", "192.0.2.20", 180),
        ];
        p.mesh.enabled = true;
        p.mesh.max_paths_per_country = 3;
        p.mesh.max_entries = 4;

        let text = generate_runtime_config(&p).expect("mesh runtime config");
        let root: Value = serde_json::from_str(&text).unwrap();

        // The materialised config must also pass the installed core-service whitelist.
        crate::service::validate_config_text(&text).expect("core-service accepts mesh config");

        let outbounds = root["outbounds"].as_array().unwrap();
        let tags: std::collections::HashSet<&str> =
            outbounds.iter().filter_map(|o| o["tag"].as_str()).collect();
        assert!(
            tags.contains(crate::mesh::MESH_AUTO_TAG),
            "mesh-auto-out missing: {tags:?}"
        );
        assert!(tags.contains(crate::mesh::country_group_tag("DE").as_str()));
        assert!(tags.contains(crate::mesh::country_group_tag("LV").as_str()));

        let chain = outbounds
            .iter()
            .find(|o| {
                o["tag"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with(crate::mesh::CHAIN_TAG_PREFIX)
            })
            .expect("expected at least one chained outbound");
        let detour = chain["detour"].as_str().expect("chain detour");
        assert!(
            tags.contains(detour),
            "detour {detour} must reference an existing outbound"
        );

        let mesh_auto = outbounds
            .iter()
            .find(|o| o["tag"] == crate::mesh::MESH_AUTO_TAG)
            .unwrap();
        assert_eq!(mesh_auto["type"], json!("urltest"));
        assert!(!mesh_auto["outbounds"].as_array().unwrap().is_empty());

        // Smart mode still changes the public IP: unmatched traffic uses the verified primary
        // pool, mesh geoip rules route matched destinations via country exits and RU/local
        // destinations keep direct bypass rules.
        assert_eq!(root["route"]["final"], json!("primary-auto-out"));

        let rules = root["route"]["rules"].as_array().unwrap();
        let geo_rule = rules.iter().find(|r| {
            r["rule_set"]
                .as_array()
                .map(|rs| rs.iter().any(|v| v == "rs-geoip-de"))
                .unwrap_or(false)
        });
        let geo_rule = geo_rule.expect("rs-geoip-de route rule missing");
        assert_eq!(
            geo_rule["outbound"],
            json!(crate::mesh::country_group_tag("DE"))
        );

        let rule_sets = root["route"]["rule_set"].as_array().unwrap();
        let rs_tags: Vec<&str> = rule_sets
            .iter()
            .filter_map(|rs| rs["tag"].as_str())
            .collect();
        assert!(rs_tags.contains(&"rs-geoip-de"));
        assert!(rs_tags.contains(&"rs-geoip-lv"));

        // Mesh active keeps the RU direct rule even in full-tunnel mode.
        p.full_tunnel_mode = true;
        let full_text = generate_runtime_config(&p).unwrap();
        let full_root: Value = serde_json::from_str(&full_text).unwrap();
        let full_rules = full_root["route"]["rules"].as_array().unwrap();
        assert!(
            !full_rules
                .iter()
                .any(|r| r["rule_set"] == json!(["rs-geoip-ru"]) && r["outbound"] == "direct-out"),
            "full tunnel + mesh must not bypass RU IPs to direct"
        );
        assert!(
            !full_rules.iter().any(|r| {
                r["outbound"] == "direct-out"
                    && r["domain_suffix"]
                        .as_array()
                        .map(|d| d.iter().any(|v| v == ".ru"))
                        .unwrap_or(false)
            }),
            "full tunnel must not bypass .ru domains to direct"
        );
        assert_eq!(
            full_root["route"]["final"],
            json!(crate::mesh::MESH_AUTO_TAG)
        );
        crate::service::validate_config_text(&full_text)
            .expect("core-service accepts full mesh config");
    }

    #[test]
    fn runtime_config_mesh_disabled_emits_no_mesh_tags_and_uses_primary_final() {
        let mut p = test_profile();
        p.custom_servers = vec![mesh_test_node("de-one", "Germany", "DE", "5.6.7.8", 120)];
        p.mesh.enabled = false;

        let text = generate_runtime_config(&p).unwrap();
        let root: Value = serde_json::from_str(&text).unwrap();
        let tags: Vec<&str> = root["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["tag"].as_str())
            .collect();
        assert!(
            !tags.iter().any(|t| t.starts_with("mesh-")),
            "unexpected mesh tags: {tags:?}"
        );
        assert_eq!(root["route"]["final"], json!("primary-auto-out"));
        crate::service::validate_config_text(&text).expect("core-service accepts legacy config");
    }

    #[test]
    fn runtime_config_google_base_precedes_mesh_geoip_in_full_and_smart() {
        let mut p = test_profile();
        p.custom_servers = vec![
            mesh_test_node("de-fast", "Germany Frankfurt", "DE", "5.6.7.8", 120),
            mesh_test_node("lv-one", "Latvia Riga", "LV", "31.58.46.233", 300),
        ];
        p.mesh.enabled = true;
        p.mesh.max_paths_per_country = 3;
        p.mesh.max_entries = 4;

        // Smart + mesh: base Google stays direct, before the mesh geoip rules.
        let smart_text = generate_runtime_config(&p).expect("smart mesh config");
        let smart_root: Value = serde_json::from_str(&smart_text).unwrap();
        let smart_rules = smart_root["route"]["rules"].as_array().unwrap();
        let smart_google = smart_rules
            .iter()
            .position(|r| {
                r["domain_suffix"]
                    .as_array()
                    .map(|d| d.iter().any(|v| v == "google.com"))
                    .unwrap_or(false)
            })
            .expect("google base rule missing in smart mesh config");
        assert_eq!(
            smart_rules[smart_google]["outbound"],
            json!("primary-auto-out")
        );
        let smart_geo = smart_rules
            .iter()
            .position(|r| {
                r["rule_set"]
                    .as_array()
                    .map(|rs| rs.iter().any(|v| v == "rs-geoip-de"))
                    .unwrap_or(false)
            })
            .expect("mesh geoip rule missing in smart config");
        assert!(
            smart_google < smart_geo,
            "Google rule must precede mesh geoip in smart mode"
        );

        // Full tunnel + mesh: base Google uses the verified primary pool, not a geo exit.
        p.full_tunnel_mode = true;
        let full_text = generate_runtime_config(&p).expect("full mesh config");
        let full_root: Value = serde_json::from_str(&full_text).unwrap();
        let full_rules = full_root["route"]["rules"].as_array().unwrap();
        let full_google = full_rules
            .iter()
            .position(|r| {
                r["domain_suffix"]
                    .as_array()
                    .map(|d| d.iter().any(|v| v == "google.com"))
                    .unwrap_or(false)
            })
            .expect("google base rule missing in full mesh config");
        assert_eq!(
            full_rules[full_google]["outbound"],
            json!("primary-auto-out")
        );
        let full_geo = full_rules
            .iter()
            .position(|r| {
                r["rule_set"]
                    .as_array()
                    .map(|rs| rs.iter().any(|v| v == "rs-geoip-de"))
                    .unwrap_or(false)
            })
            .expect("mesh geoip rule missing in full config");
        assert!(
            full_google < full_geo,
            "Google rule must precede mesh geoip in full tunnel"
        );

        // Priority of specific service rules above the base Google rule is preserved.
        let ai_index = full_rules
            .iter()
            .position(|r| r["outbound"] == "ai-general-out")
            .expect("AI rule missing");
        let claude_index = full_rules
            .iter()
            .position(|r| r["outbound"] == "claude-out")
            .expect("Claude rule missing");
        assert!(ai_index < full_google);
        assert!(claude_index < full_google);
        crate::service::validate_config_text(&full_text)
            .expect("core-service accepts full mesh config with google rule");
    }

    #[test]
    fn generator_applies_mode_guard_and_data_saver_toggles() {
        let mut p = test_profile();
        p.full_tunnel_mode = true;
        p.ai_guard_openai = false;
        p.ai_guard_gemini = false;
        p.data_saver_enabled = false;
        p.custom_proxy_domains = vec!["api.example.org".into()];
        let cfg = parse(&p);
        assert_eq!(cfg["route"]["final"], "primary-auto-out");
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let ai = outbounds
            .iter()
            .find(|o| o["tag"] == "ai-general-out")
            .unwrap();
        assert!(!ai["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "ai-leak-guard-block"));
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(!dns_rules.iter().any(|r| r["server"] == "dns-block"));
        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(!route_rules.iter().any(|r| r["action"] == "reject"));
        assert!(route_rules.iter().any(|r| {
            r["domain_suffix"]
                .as_array()
                .map(|a| a.iter().any(|v| v == "api.example.org"))
                .unwrap_or(false)
                && r["outbound"] == "primary-auto-out"
        }));
        let rule_sets = cfg["route"]["rule_set"].as_array().unwrap();
        assert!(!rule_sets.iter().any(|r| r["tag"] == "rs-ads-block"));
    }

    fn parse(p: &ProfileInput) -> Value {
        serde_json::from_str(&generate_config(p).expect("config")).expect("json")
    }

    #[test]
    fn generator_adds_process_name_split_tunneling() {
        let cfg = parse(&test_profile());
        let rules = cfg["route"]["rules"].as_array().expect("rules");
        let find = |outbound: &str| {
            rules.iter().any(|rule| {
                rule.get("outbound").and_then(Value::as_str) == Some(outbound)
                    && rule
                        .get("process_name")
                        .and_then(Value::as_array)
                        .map(|list| {
                            list.iter()
                                .any(|v| v == "Telegram.exe" || v == "Antigravity.exe")
                        })
                        .unwrap_or(false)
            })
        };
        assert!(find("telegram-out"));
        assert!(find("ai-general-out"));

        let has_proxy_process = rules.iter().any(|rule| {
            rule["process_name"]
                .as_array()
                .map(|l| l.iter().any(|v| v == "antigravity-cli.exe"))
                .unwrap_or(false)
                && rule["outbound"] == "primary-auto-out"
        });
        let has_direct_process = rules.iter().any(|rule| {
            rule["process_name"]
                .as_array()
                .map(|l| l.iter().any(|v| v == "bank-client.exe"))
                .unwrap_or(false)
                && rule["outbound"] == "direct-out"
        });
        assert!(has_proxy_process);
        assert!(has_direct_process);
    }

    #[test]
    fn generator_keeps_core_invariants() {
        let cfg = parse(&test_profile());
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        let by_tag = |tag: &str| {
            outbounds
                .iter()
                .find(|o| o["tag"] == tag)
                .unwrap_or_else(|| panic!("missing {tag}"))
        };
        let youtube: Vec<&str> = by_tag("youtube-out")["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(youtube, vec!["warp-amnezia-out", "direct-out"]);
        let claude: Vec<&str> = by_tag("claude-out")["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(claude.contains(&"ai-leak-guard-block"));
        assert!(!claude.contains(&"direct-out"));

        let warp = by_tag("warp-amnezia-out");
        assert_eq!(warp["s1"], 0);
        assert_eq!(warp["s2"], 0);
        assert_eq!(warp["h1"], 1);
        assert_eq!(warp["h4"], 4);

        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["protocol"] == "dns" && r["action"] == "hijack-dns"));
        for rule in rules.iter().filter(|r| r["type"] == "logical") {
            assert_eq!(rule["mode"], "or");
            for part in rule["rules"].as_array().unwrap() {
                assert_eq!(
                    part.as_object().unwrap().len(),
                    1,
                    "nested rule must contain one matcher family"
                );
            }
        }
        let flat_process_rules_ok = rules
            .iter()
            .filter(|r| r.get("process_name").is_some())
            .all(|r| {
                r.get("domain_suffix").is_none()
                    && r.get("ip_cidr").is_none()
                    && r.get("rule_set").is_none()
            });
        assert!(flat_process_rules_ok);
    }

    #[test]
    fn validation_rejects_worker_youtube_and_bad_amnezia() {
        let mut p = test_profile();
        p.youtube_channel = "cf-worker-vless-out".into();
        assert!(generate_config(&p).is_err());
        let mut p = test_profile();
        p.jc = 9;
        assert!(generate_config(&p).is_err());
        let mut p = test_profile();
        p.proxy_ip = "host?x=1".into();
        assert!(generate_config(&p).is_err());
    }

    #[test]
    fn generated_config_passes_service_validator() {
        let cfg = generate_config(&test_profile()).expect("config");
        crate::service::validate_config_text(&cfg).expect("service must accept generated config");
    }

    #[test]
    fn runtime_config_migrates_to_current_singbox_schema() {
        let mut p = test_profile();
        p.bypass_ai_extended = false;
        p.bypass_dev_cloud = false;
        p.bypass_productivity = false;
        p.bypass_social_comm = false;
        p.bypass_media_travel = false;
        let legacy = parse(&p);
        let runtime_text = generate_runtime_config(&p).expect("runtime config");
        let cfg: Value = serde_json::from_str(&runtime_text).expect("runtime json");

        let endpoints = cfg["endpoints"].as_array().expect("endpoints");
        assert_eq!(endpoints.len(), 1);
        let warp = endpoints
            .iter()
            .find(|e| e["tag"] == "warp-amnezia-out")
            .expect("warp endpoint");
        assert_eq!(warp["type"], "wireguard");
        assert_eq!(warp["mtu"], 1280);
        assert_eq!(
            warp["address"],
            json!([
                "172.16.0.2/32",
                "2606:4700:110:8a36:df92:102a:9602:fa18/128"
            ])
        );
        assert_eq!(warp["private_key"], test_warp_private_key());
        assert_eq!(warp["jc"], 4);
        assert_eq!(warp["jmin"], 40);
        assert_eq!(warp["jmax"], 80);
        assert_eq!(warp["s1"], 0);
        assert_eq!(warp["s2"], 0);
        assert_eq!(warp["h1"], 1);
        assert_eq!(warp["h2"], 2);
        assert_eq!(warp["h3"], 3);
        assert_eq!(warp["h4"], 4);
        let peers = warp["peers"].as_array().expect("peers");
        assert_eq!(peers.len(), 1);
        let peer = &peers[0];
        assert_eq!(peer["address"], "162.159.192.1");
        assert_eq!(peer["port"], 2408);
        assert_eq!(peer["public_key"], WARP_PEER_PUBLIC_KEY);
        assert_eq!(peer["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));
        assert_eq!(peer["reserved"], json!([0, 0, 0]));

        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        assert!(outbounds.iter().all(|o| o["type"] != "wireguard"));
        let by_tag = |tag: &str| {
            outbounds
                .iter()
                .find(|o| o["tag"] == tag)
                .unwrap_or_else(|| panic!("missing {tag}"))
        };
        assert_eq!(
            by_tag("youtube-out")["outbounds"],
            json!(["warp-amnezia-out", "direct-out"])
        );
        assert_eq!(by_tag("claude-out")["default"], "primary-auto-out");
        assert!(by_tag("claude-out")["outbounds"]
            .as_array()
            .expect("claude outbounds")
            .iter()
            .any(|v| v == "ai-leak-guard-block"));
        assert_eq!(
            by_tag("primary-auto-out")["outbounds"],
            json!(["warp-amnezia-out", "cf-worker-vless-out"])
        );
        assert_eq!(cfg["route"]["final"], "primary-auto-out");
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-bootstrap");
        let expected_inbounds = {
            let mut inb = legacy["inbounds"].clone();
            if let Some(arr) = inb.as_array_mut() {
                for item in arr.iter_mut() {
                    if item.get("type").and_then(Value::as_str) == Some("tun") {
                        item["stack"] = json!("system");
                        item["mtu"] = json!(1400);
                        item["address"] = json!(["172.19.0.1/30"]);
                    }
                }
            }
            inb
        };
        assert_eq!(cfg["inbounds"], expected_inbounds);
        let runtime_rule_sets = cfg["route"]["rule_set"]
            .as_array()
            .expect("runtime rule_set");
        assert!(runtime_rule_sets.iter().any(|r| r["tag"] == "rs-geoip-ru"));
        let runtime_rule_sets_without_geoip: Vec<Value> = runtime_rule_sets
            .iter()
            .filter(|r| r["tag"] != "rs-geoip-ru")
            .cloned()
            .collect();
        assert_eq!(
            Value::Array(runtime_rule_sets_without_geoip),
            legacy["route"]["rule_set"]
        );
        let runtime_rules = cfg["route"]["rules"].as_array().expect("runtime rules");
        assert!(runtime_rules
            .iter()
            .any(|r| r["outbound"] == "huggingface-out"));
        let without_hf: Vec<Value> = runtime_rules
            .iter()
            .filter(|r| r.get("outbound").and_then(Value::as_str) != Some("huggingface-out"))
            .filter(|r| r.get("domain_suffix") != Some(&json!(AUDIT_DOMAINS)))
            .filter(|r| r.get("domain_suffix") != Some(&json!(GOOGLE_BASE_DOMAINS)))
            .filter(|r| r.get("domain_suffix") != Some(&json!(ANTIGRAVITY_API_DOMAINS)))
            .filter(|r| r.get("domain_suffix") != Some(&json!(GOOGLE_AUTH_MEDIA_DOMAINS)))
            .filter(|r| r.get("protocol").and_then(Value::as_str) != Some("quic"))
            .filter(|r| r.get("rule_set") != Some(&json!(["rs-geoip-ru"])))
            .filter(|r| r.get("process_name") != Some(&json!(["usque.exe"])))
            .map(|r| {
                if r.get("action").and_then(Value::as_str) == Some("sniff") {
                    assert_eq!(r["timeout"], "100ms");
                    json!({ "action": "sniff" })
                } else if r.get("outbound").and_then(Value::as_str) == Some("direct-out")
                    && r.get("domain_suffix").is_some()
                {
                    let mut c = r.clone();
                    c["domain_suffix"] = json!(DIRECT_TLDS);
                    c
                } else {
                    r.clone()
                }
            })
            .collect();
        let legacy_rules: Vec<Value> = legacy["route"]["rules"]
            .as_array()
            .expect("legacy rules")
            .to_vec();
        assert_eq!(without_hf, legacy_rules);
        assert_eq!(cfg["experimental"], legacy["experimental"]);
        assert_eq!(cfg["log"], legacy["log"]);

        let servers = cfg["dns"]["servers"].as_array().expect("dns servers");
        assert!(servers.iter().any(|s| s["tag"] == "dns-proxy-fallback"));
        assert_eq!(servers.len(), 5);
        let server = |tag: &str| {
            servers
                .iter()
                .find(|s| s["tag"] == tag)
                .unwrap_or_else(|| panic!("missing dns server {tag}"))
        };
        assert!(servers.iter().all(|s| s.get("address").is_none()));
        assert!(servers.iter().all(|s| s.get("address_resolver").is_none()));
        assert!(servers.iter().all(|s| s.get("strategy").is_none()));
        assert!(servers.iter().all(|s| s["tag"] != "dns-block"));
        assert!(servers
            .iter()
            .all(|s| s.get("detour").and_then(Value::as_str) != Some("direct-out")));
        let proxy = server("dns-proxy");
        assert_eq!(proxy["type"], "https");
        assert_eq!(proxy["server"], "dns.example.com");
        assert_eq!(proxy["path"], "/dns-query");
        assert_eq!(proxy["domain_resolver"], "dns-bootstrap");
        assert!(proxy.get("detour").is_none());
        assert!(proxy.get("server_port").is_none());
        let smart = server("dns-smart-ai");
        assert_eq!(smart["type"], "https");
        assert_eq!(smart["server"], "dns.example.com");
        assert_eq!(smart["path"], "/dns-query");
        let bootstrap = server("dns-bootstrap");
        assert_eq!(bootstrap["type"], "udp");
        assert_eq!(bootstrap["server"], "77.88.8.8");
        assert!(bootstrap.get("detour").is_none());

        assert!(cfg["dns"].get("independent_cache").is_none());
        assert_eq!(cfg["dns"]["final"], "dns-direct");
        assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
        let dns_rules = cfg["dns"]["rules"].as_array().expect("dns rules");
        assert_eq!(dns_rules.len(), 3);
        assert!(dns_rules.iter().all(|r| r.get("outbound").is_none()));
        assert!(dns_rules.iter().all(|r| r.get("disable_cache").is_none()));
        assert!(dns_rules.iter().all(|r| r["server"] != "dns-block"));
        let predefined = dns_rules
            .iter()
            .find(|r| r["rule_set"] == json!(["rs-ads-block"]))
            .expect("ads block dns rule");
        assert_eq!(predefined["action"], "predefined");
        assert_eq!(predefined["rcode"], "NOERROR");
        assert!(predefined.get("server").is_none());
        assert!(predefined.get("disable_cache").is_none());
        let routed: Vec<&Value> = dns_rules
            .iter()
            .filter(|r| r.get("server").is_some())
            .collect();
        assert_eq!(routed.len(), 2);
        for rule in routed {
            assert_eq!(rule["action"], "route");
            assert!(rule["server"] == "dns-direct" || rule["server"] == "dns-proxy");
        }
        assert!(dns_rules.iter().any(|r| {
            r["server"] == "dns-proxy"
                && r["domain_suffix"]
                    .as_array()
                    .map(|items| items.iter().any(|v| v == "claude.ai"))
                    .unwrap_or(false)
        }));
    }

    #[test]
    fn migration_to_current_schema_is_idempotent() {
        let legacy = parse(&test_profile());
        let once = migrate_config_to_current_schema(legacy).expect("first migration");
        let twice = migrate_config_to_current_schema(once.clone()).expect("second migration");
        assert_eq!(once, twice);

        let runtime_text = generate_runtime_config(&test_profile()).expect("runtime config");
        let runtime_value: Value = serde_json::from_str(&runtime_text).expect("runtime json");
        let remigrated =
            migrate_config_to_current_schema(runtime_value.clone()).expect("remigrate");
        assert_eq!(remigrated, runtime_value);
    }

    #[test]
    fn migration_handles_dns_port_rcode_and_existing_resolver() {
        let legacy = json!({
            "dns": {
                "servers": [
                    {
                        "tag": "dns-custom",
                        "address": "https://dns.example.com:8443/custom-doh",
                        "address_resolver": "dns-bootstrap",
                        "strategy": "prefer_ipv4",
                        "detour": "direct-out"
                    },
                    { "tag": "dns-blocked", "address": "rcode://refused" },
                    { "tag": "dns-bootstrap", "address": "77.88.8.8", "detour": "direct-out" }
                ],
                "rules": [
                    { "outbound": "any", "server": "dns-bootstrap" },
                    { "domain_suffix": [".example"], "server": "dns-blocked" },
                    {
                        "domain_suffix": ["corp.example"],
                        "server": "dns-custom",
                        "disable_cache": true
                    }
                ],
                "final": "dns-custom"
            },
            "outbounds": [{ "type": "direct", "tag": "direct-out" }],
            "route": { "final": "direct-out", "rules": [] }
        });
        let migrated = migrate_config_to_current_schema(legacy).expect("migrated");
        let servers = migrated["dns"]["servers"].as_array().expect("servers");
        assert_eq!(servers.len(), 2);
        let custom = servers
            .iter()
            .find(|s| s["tag"] == "dns-custom")
            .expect("custom dns server");
        assert_eq!(custom["type"], "https");
        assert_eq!(custom["server"], "dns.example.com");
        assert_eq!(custom["server_port"], 8443);
        assert_eq!(custom["path"], "/custom-doh");
        assert_eq!(custom["domain_resolver"], "dns-bootstrap");
        assert!(custom.get("detour").is_none());
        assert!(!servers.iter().any(|s| s["tag"] == "dns-blocked"));

        let rules = migrated["dns"]["rules"].as_array().expect("rules");
        assert_eq!(rules.len(), 2);
        assert!(!rules.iter().any(|r| r.get("outbound").is_some()));
        let blocked = rules
            .iter()
            .find(|r| r["domain_suffix"] == json!([".example"]))
            .expect("blocked rule");
        assert_eq!(blocked["action"], "predefined");
        assert_eq!(blocked["rcode"], "REFUSED");
        assert!(blocked.get("server").is_none());
        let custom_rule = rules
            .iter()
            .find(|r| r["server"] == "dns-custom")
            .expect("custom rule");
        assert_eq!(custom_rule["action"], "route");
        assert_eq!(custom_rule["disable_cache"], true);
        assert_eq!(
            migrated["route"]["default_domain_resolver"],
            "dns-bootstrap"
        );
        assert_eq!(migrated["dns"]["final"], "dns-custom");

        let existing = json!({
            "dns": {
                "servers": [{ "tag": "dns-bootstrap", "address": "77.88.8.8" }],
                "rules": [{ "outbound": "any", "server": "dns-bootstrap" }]
            },
            "route": { "default_domain_resolver": "custom-resolver" }
        });
        let kept = migrate_config_to_current_schema(existing).expect("kept resolver");
        assert_eq!(kept["route"]["default_domain_resolver"], "custom-resolver");
        assert_eq!(kept["dns"]["rules"].as_array().expect("rules").len(), 0);
    }

    #[test]
    fn runtime_config_passes_service_validator() {
        let cfg = generate_runtime_config(&test_profile()).expect("runtime config");
        crate::service::validate_config_text(&cfg).expect("service must accept runtime config");
    }

    #[test]
    fn runtime_preview_is_migrated_json() {
        let legacy = generate_config(&ProfileInput::default()).expect("preview legacy config");
        let value: Value = serde_json::from_str(&legacy).expect("preview json");
        let cfg = migrate_config_to_current_schema(value).expect("migrated preview");
        assert!(cfg["endpoints"].is_array());
        assert!(cfg["outbounds"]
            .as_array()
            .expect("outbounds")
            .iter()
            .all(|o| o["type"] != "wireguard"));
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-bootstrap");
        let servers = cfg["dns"]["servers"].as_array().expect("servers");
        let direct = servers
            .iter()
            .find(|s| s["tag"] == "dns-direct")
            .expect("dns-direct");
        assert_eq!(direct["type"], "udp");
        assert_eq!(direct["server"], "77.88.8.8");
    }

    #[test]
    fn runtime_config_supports_worker_relays_and_custom_servers_without_warp() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let reality = crate::servers::parse_server_uri(&format!(
            "vless://{test_id}@rel.example.com:443?security=reality&sni=www.microsoft.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=aa#EU%20Reality"
        ))
        .expect("reality");
        let mut p = test_profile();
        p.warp_private_key = String::new();
        p.extra_worker_relays = vec!["nl".into(), "de".into()];
        p.custom_servers = vec![reality.clone()];
        let text = generate_runtime_config(&p).expect("runtime config");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        assert!(cfg.get("endpoints").is_none());
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        let yt = outbounds
            .iter()
            .find(|o| o["tag"] == "youtube-out")
            .expect("youtube-out");
        let yt_list = yt["outbounds"].as_array().expect("yt list");
        assert!(yt_list
            .iter()
            .all(|v| !v.as_str().unwrap_or("").starts_with("cf-worker-")));
        assert!(yt_list
            .iter()
            .any(|v| v.as_str() == Some(reality.outbound_tag().as_str())));
        let claude = outbounds
            .iter()
            .find(|o| o["tag"] == "claude-out")
            .expect("claude-out");
        assert!(claude["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "ai-leak-guard-block"));
        let hf = outbounds
            .iter()
            .find(|o| o["tag"] == "huggingface-out")
            .expect("huggingface-out");
        assert!(hf["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == reality.outbound_tag().as_str()));
        let route_rules = cfg["route"]["rules"].as_array().expect("route rules");
        assert!(route_rules.iter().any(|r| {
            r["outbound"] == "huggingface-out"
                && r["domain_suffix"]
                    .as_array()
                    .map(|a| {
                        a.iter().any(|v| v == "huggingface.co") && a.iter().any(|v| v == "hf.co")
                    })
                    .unwrap_or(false)
        }));
        let dns_rules = cfg["dns"]["rules"].as_array().expect("dns rules");
        assert!(dns_rules.iter().any(|r| {
            r["server"] == "dns-proxy"
                && r["domain_suffix"]
                    .as_array()
                    .map(|a| a.iter().any(|v| v == "huggingface.co"))
                    .unwrap_or(false)
        }));
        crate::service::validate_config_text(&text).expect("service validator must accept");
    }

    #[test]
    fn runtime_config_supports_grpc_tuic_utls_sanitize_and_non_worker_urltest() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let mut grpc = crate::servers::parse_server_uri(&format!(
            "vless://{test_id}@198.51.100.30:443?security=reality&type=grpc&serviceName=tun&sni=www.cloudflare.com&pbk=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB&fp=qq#DE%20gRPC"
        ))
        .expect("grpc");
        grpc.fingerprint = "firefox".into(); // force runtime sanitization
        let tuic = crate::servers::parse_server_uri(&format!(
            "tuic://{test_id}:pw123@198.51.100.40:443?sni=tuic.example.com&congestion_control=bbr#NL%20TUIC"
        ))
        .expect("tuic");
        let mut p = test_profile();
        p.custom_servers = vec![grpc.clone(), tuic.clone()];
        p.preferred_server_tag = "auto".into();
        let text = generate_runtime_config(&p).expect("runtime");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");

        let grpc_ob = outbounds
            .iter()
            .find(|o| o["tag"] == grpc.outbound_tag())
            .expect("grpc ob");
        assert_eq!(grpc_ob["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(grpc_ob["transport"]["type"], "grpc");
        assert_eq!(grpc_ob["transport"]["service_name"], "tun");
        assert!(grpc_ob.get("flow").is_none());

        let tuic_ob = outbounds
            .iter()
            .find(|o| o["tag"] == tuic.outbound_tag())
            .expect("tuic ob");
        assert_eq!(tuic_ob["type"], "tuic");
        assert_eq!(tuic_ob["congestion_control"], "bbr");

        let nw = outbounds
            .iter()
            .find(|o| o["tag"] == "non-worker-auto-out")
            .expect("non-worker-auto-out");
        assert_eq!(nw["type"], "urltest");
        assert!(nw["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| !v.as_str().unwrap_or("").starts_with("cf-worker-")));

        let yt = outbounds
            .iter()
            .find(|o| o["tag"] == "youtube-out")
            .expect("youtube-out");
        assert_eq!(yt["default"], "non-worker-auto-out");
        let hf = outbounds
            .iter()
            .find(|o| o["tag"] == "huggingface-out")
            .expect("huggingface-out");
        assert_eq!(hf["default"], "non-worker-auto-out");
        let claude = outbounds
            .iter()
            .find(|o| o["tag"] == "claude-out")
            .expect("claude-out");
        assert_eq!(claude["default"], "primary-auto-out");
        assert!(claude["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "ai-leak-guard-block"));
        crate::service::validate_config_text(&text)
            .expect("service validator must accept gRPC+TUIC");
    }

    #[test]
    fn runtime_config_v140_transit_cf_free_new_protocols_and_packs() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let socks =
            crate::servers::parse_server_uri("socks5://alice:s3cr3t@198.51.100.51:1080#FI%20SOCKS")
                .expect("socks");
        let https_p =
            crate::servers::parse_server_uri("https-proxy://bob:pw1@198.51.100.52:443#NL%20HTTPS")
                .expect("https proxy");
        let ssh = crate::servers::parse_server_uri("ssh://tunnel:pw99@198.51.100.53:22#DE%20SSH")
            .expect("ssh");
        let hu = crate::servers::parse_server_uri(&format!(
            "vless://{test_id}@198.51.100.54:443?security=tls&type=httpupgrade&path=/up&host=cdn.example.com&sni=cdn.example.com#HU"
        ))
        .expect("httpupgrade");
        let mut p = test_profile();
        p.custom_servers = vec![socks.clone(), https_p.clone(), ssh.clone(), hu.clone()];
        p.transit_mode = true;
        p.cloudflare_free_mode = true;

        let text = generate_runtime_config(&p).expect("runtime v1.4.0");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        let by_tag = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag).expect(tag);

        let primary = by_tag("primary-auto-out");
        assert_eq!(primary["interval"], "45s");
        assert!(primary["outbounds"].as_array().unwrap().iter().all(
            |v| v != "warp-amnezia-out" && !v.as_str().unwrap_or("").starts_with("cf-worker-")
        ));

        let media = by_tag("media-travel-out");
        assert!(media["outbounds"].as_array().unwrap().iter().all(
            |v| v != "primary-auto-out" && !v.as_str().unwrap_or("").starts_with("cf-worker-")
        ));

        assert_eq!(
            by_tag(&hu.outbound_tag())["transport"]["type"],
            "httpupgrade"
        );
        assert_eq!(by_tag(&socks.outbound_tag())["type"], "socks");
        assert_eq!(by_tag(&https_p.outbound_tag())["type"], "http");
        assert_eq!(by_tag(&ssh.outbound_tag())["type"], "ssh");

        let rules = cfg["route"]["rules"].as_array().expect("rules");
        assert!(rules.iter().any(|r| r["outbound"] == "dev-cloud-out"));
        assert!(rules.iter().any(|r| r["outbound"] == "media-travel-out"));
        assert!(rules.iter().any(|r| {
            r["process_name"]
                .as_array()
                .map(|a| a.iter().any(|v| v == "Cursor.exe"))
                .unwrap_or(false)
                && r["outbound"] == "ai-general-out"
        }));
        crate::service::validate_config_text(&text).expect("service validator must accept v1.4.0");
    }

    #[test]
    fn runtime_config_v142_uses_selected_doh_and_direct_ru_services() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let amp = crate::servers::parse_server_uri(&format!(
            "vless://{test_id}@198.51.100.77:443?security=reality&amp;type=tcp&amp;sni=www.microsoft.com&amp;pbk=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC&amp;flow=xtls-rprx-vision#LT%20Amp"
        ))
        .expect("amp uri");
        assert_eq!(
            amp.public_key,
            "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
        );
        assert_eq!(amp.sni, "www.microsoft.com");

        let mut compact = amp.clone();
        compact.source_feed = "slxkware-white".into();
        let mut noisy = amp.clone();
        noisy.port = 80;
        noisy.source_feed = "kort0881-vless".into();
        assert!(servers::score_node(&compact, 100) > servers::score_node(&noisy, 100));

        let mut p = test_profile();
        p.smart_dns_host = "dns.comss.one".into();
        p.custom_servers = vec![compact];
        let text = generate_runtime_config(&p).expect("runtime v1.4.2");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        let dns_servers = cfg["dns"]["servers"].as_array().expect("dns servers");
        let dns_proxy = dns_servers
            .iter()
            .find(|s| s["tag"] == "dns-proxy")
            .expect("dns-proxy");
        assert_eq!(dns_proxy["server"], "dns.comss.one");
        let rules = cfg["route"]["rules"].as_array().expect("rules");
        assert!(rules.iter().any(|r| {
            r["outbound"] == "direct-out"
                && r["domain_suffix"]
                    .as_array()
                    .map(|a| a.iter().any(|d| d == "yandex.net"))
                    .unwrap_or(false)
        }));
        crate::service::validate_config_text(&text).expect("service validator must accept v1.4.2");
    }

    #[test]
    fn runtime_config_v150_dot_doq_fallback_tls_fragment_and_pinned() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let mut ws = crate::servers::parse_server_uri(&format!(
            "vless://{test_id}@198.51.100.81:443?security=tls&type=ws&path=/ws&host=ws.example.com&sni=ws.example.com#WS"
        ))
        .expect("ws");
        ws.pinned = false;
        let mut reality = crate::servers::parse_server_uri(&format!(
            "vless://{test_id}@198.51.100.82:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD&flow=xtls-rprx-vision#PinnedReality"
        ))
        .expect("reality");
        reality.pinned = true;

        let mut p = test_profile();
        p.smart_dns_host = "tls://dns.quad9.net:853".into();
        p.fallback_dns_host = "quic://unfiltered.adguard-dns.com:853".into();
        p.tls_fragment_enabled = true;
        p.custom_servers = vec![ws.clone(), reality.clone()];

        let text = generate_runtime_config(&p).expect("runtime v1.5.0");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        let dns_servers = cfg["dns"]["servers"].as_array().expect("dns servers");
        let dns_proxy = dns_servers
            .iter()
            .find(|s| s["tag"] == "dns-proxy")
            .expect("dns-proxy");
        assert_eq!(dns_proxy["type"], "tls");
        assert_eq!(dns_proxy["server"], "dns.quad9.net");
        assert_eq!(dns_proxy["server_port"], 853);
        let dns_fb = dns_servers
            .iter()
            .find(|s| s["tag"] == "dns-proxy-fallback")
            .expect("dns-proxy-fallback");
        assert_eq!(dns_fb["type"], "quic");
        assert_eq!(dns_fb["server"], "unfiltered.adguard-dns.com");
        assert_eq!(dns_fb["server_port"], 853);

        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        let by_tag = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag).expect(tag);
        assert_eq!(by_tag(&ws.outbound_tag())["tls"]["fragment"], true);
        assert_eq!(by_tag("cf-worker-vless-out")["tls"]["fragment"], true);
        assert!(by_tag(&reality.outbound_tag())["tls"]
            .get("fragment")
            .is_none());
        let primary_members = by_tag("primary-auto-out")["outbounds"]
            .as_array()
            .expect("members");
        assert_eq!(
            primary_members[0].as_str(),
            Some(reality.outbound_tag().as_str())
        );
        crate::service::validate_config_text(&text).expect("service validator must accept v1.5.0");
    }

    #[test]
    fn dns_only_mode_generates_lightweight_tun_and_passes_validator() {
        let mut p = test_profile();
        p.dns_only_mode = true;
        p.smart_dns_host = "dns.comss.one".into();
        p.warp_private_key.clear();
        p.worker_uuid.clear();
        p.custom_servers.clear();
        assert!(p.validate_for_runtime().is_empty());

        let text = generate_runtime_config(&p).expect("dns-only config");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        let tun = cfg["inbounds"].as_array().unwrap()[0].as_object().unwrap();
        assert_eq!(tun["stack"], "system");
        assert_eq!(tun["route_address"], json!(["172.19.0.2/32"]));
        assert_eq!(cfg["dns"]["final"], "dns-proxy");
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["outbounds"][0]["tag"], "direct-out");
        crate::service::validate_config_text(&text)
            .expect("service validator must accept dns-only");
    }

    #[test]
    fn runtime_config_supports_anytls_outbound() {
        let node = crate::servers::parse_server_uri(
            "anytls://any-pass-123@198.51.100.88:443?sni=any.example.com&fp=firefox#NL%20AnyTLS",
        )
        .expect("anytls node");
        let mut p = test_profile();
        p.custom_servers = vec![node];
        let text = generate_runtime_config(&p).expect("anytls runtime config");
        crate::service::validate_config_text(&text)
            .expect("service validator must accept anytls outbound");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        let any = outbounds
            .iter()
            .find(|o| o["type"] == "anytls")
            .expect("anytls outbound present");
        assert_eq!(any["server"], json!("198.51.100.88"));
        assert_eq!(any["server_port"], json!(443));
        assert_eq!(any["password"], json!("any-pass-123"));
        assert_eq!(any["tls"]["enabled"], json!(true));
        assert_eq!(any["tls"]["server_name"], json!("any.example.com"));
        assert_eq!(any["tls"]["utls"]["fingerprint"], json!("chrome"));
        assert!(cfg["route"]["final"] == json!("primary-auto-out"));
    }

    #[test]
    fn runtime_config_warp_masque_outbound_pools_and_invariants() {
        let mut p = test_profile();
        p.warp_masque_enabled = true;
        p.warp_masque_port = 18123;

        let text = generate_runtime_config(&p).expect("masque runtime config");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        let by_tag = |tag: &str| {
            outbounds
                .iter()
                .find(|o| o["tag"] == tag)
                .unwrap_or_else(|| panic!("missing {tag}"))
        };

        let masque = by_tag("warp-masque-out");
        assert_eq!(masque["type"], json!("socks"));
        assert_eq!(masque["server"], json!("127.0.0.1"));
        assert_eq!(masque["server_port"], json!(18123));
        assert_eq!(masque["version"], json!("5"));

        let primary = by_tag("primary-auto-out");
        let primary_members = primary["outbounds"].as_array().expect("primary members");
        assert!(primary_members.iter().any(|v| v == "warp-masque-out"));
        // MASQUE is inserted after custom tags and before the AmneziaWG WARP endpoint.
        assert_eq!(primary_members[0], json!("warp-masque-out"));
        assert_eq!(primary_members[1], json!("warp-amnezia-out"));

        let non_worker = by_tag("non-worker-auto-out");
        assert!(non_worker["outbounds"]
            .as_array()
            .expect("non-worker members")
            .iter()
            .any(|v| v == "warp-masque-out"));

        let yt = by_tag("youtube-out");
        let yt_members = yt["outbounds"].as_array().expect("youtube members");
        assert!(yt_members.iter().any(|v| v == "warp-masque-out"));
        assert!(yt_members.iter().all(
            |v| v != "primary-auto-out" && !v.as_str().unwrap_or("").starts_with("cf-worker-")
        ));
        assert_eq!(yt["default"], json!("non-worker-auto-out"));

        let claude = by_tag("claude-out");
        let claude_members = claude["outbounds"].as_array().expect("claude members");
        assert!(claude_members.iter().any(|v| v == "ai-leak-guard-block"));
        assert!(claude_members.iter().all(|v| v != "direct-out"));

        crate::service::validate_config_text(&text)
            .expect("service validator must accept masque config");

        // Disabled or port < 1024 -> no MASQUE outbound and no pool membership.
        let mut off = test_profile();
        off.warp_masque_enabled = false;
        off.warp_masque_port = 18123;
        let cfg_off: Value = serde_json::from_str(&generate_runtime_config(&off).unwrap()).unwrap();
        assert!(cfg_off["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["tag"] != "warp-masque-out"));

        let mut low = test_profile();
        low.warp_masque_enabled = true;
        low.warp_masque_port = 1023;
        let cfg_low: Value = serde_json::from_str(&generate_runtime_config(&low).unwrap()).unwrap();
        assert!(cfg_low["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["tag"] != "warp-masque-out"));

        // The usque.exe sidecar must bypass the TUN loopback via a direct process rule.
        let rules = cfg["route"]["rules"].as_array().expect("route rules");
        assert_eq!(rules[0]["process_name"], json!(["usque.exe"]));
        assert_eq!(rules[0]["outbound"], json!("direct-out"));
    }

    #[test]
    fn runtime_config_warp_masque_excluded_in_cloudflare_free_mode() {
        let socks =
            crate::servers::parse_server_uri("socks5://alice:s3cr3t@198.51.100.51:1080#FI%20SOCKS")
                .expect("socks");
        let mut p = test_profile();
        p.custom_servers = vec![socks];
        p.cloudflare_free_mode = true;
        p.warp_masque_enabled = true;
        p.warp_masque_port = 18123;

        let text = generate_runtime_config(&p).expect("cf-free masque config");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        let primary = outbounds
            .iter()
            .find(|o| o["tag"] == "primary-auto-out")
            .expect("primary");
        assert!(primary["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v != "warp-masque-out" && v != "warp-amnezia-out"));
        let yt = outbounds
            .iter()
            .find(|o| o["tag"] == "youtube-out")
            .expect("youtube");
        assert!(yt["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v != "warp-masque-out" && v != "warp-amnezia-out"));
        if let Some(nwa) = outbounds.iter().find(|o| o["tag"] == "non-worker-auto-out") {
            assert!(nwa["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| v != "warp-masque-out"));
        }
        crate::service::validate_config_text(&text)
            .expect("service validator must accept cf-free masque config");
    }

    #[test]
    fn validate_for_runtime_accepts_masque_as_a_channel() {
        let mut p = test_profile();
        p.warp_private_key.clear();
        p.warp_ipv6.clear();
        p.worker_server.clear();
        p.worker_uuid.clear();
        p.worker_domain.clear();
        p.proxy_ip.clear();
        p.custom_servers.clear();
        assert!(!p.validate_for_runtime().is_empty());

        p.warp_masque_enabled = true;
        assert!(p.validate_for_runtime().is_empty());

        // Without a running sidecar port (< 1024) the generator still refuses to build an empty pool.
        assert!(generate_runtime_config(&p).is_err());

        // MASQUE-only runtime config is generated, keeps Claude fail-closed and passes validation.
        p.warp_masque_port = 18123;
        let text = generate_runtime_config(&p).expect("masque-only runtime config");
        let cfg: Value = serde_json::from_str(&text).expect("json");
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        assert!(outbounds.iter().any(|o| o["tag"] == "warp-masque-out"));
        let claude = outbounds
            .iter()
            .find(|o| o["tag"] == "claude-out")
            .expect("claude-out");
        assert!(claude["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "ai-leak-guard-block"));
        let yt = outbounds
            .iter()
            .find(|o| o["tag"] == "youtube-out")
            .expect("youtube-out");
        assert!(yt["outbounds"].as_array().unwrap().iter().all(
            |v| v != "primary-auto-out" && !v.as_str().unwrap_or("").starts_with("cf-worker-")
        ));
        crate::service::validate_config_text(&text)
            .expect("service validator must accept masque-only config");
    }
}
