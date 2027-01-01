//! Curated clean regional ProxyIP relays, Cloudflare edge IP scanner, custom server URI
//! parser (VLESS Reality/WS, Hysteria2, Trojan, Shadowsocks, WireGuard/AWG), and parallel
//! latency prober for RoadShield Desktop. Uses only std + base64 + sha2 + serde (no new crates).

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerProtocol {
    VlessReality,
    VlessWs,
    Hysteria2,
    Tuic,
    Trojan,
    Shadowsocks,
    Wireguard,
    Socks5,
    HttpProxy,
    Ssh,
    Anytls,
}

impl ServerProtocol {
    pub fn badge(&self) -> &'static str {
        match self {
            Self::VlessReality => "REALITY",
            Self::VlessWs => "WS+TLS",
            Self::Hysteria2 => "HY2",
            Self::Tuic => "TUIC",
            Self::Trojan => "TROJAN",
            Self::Shadowsocks => "SS",
            Self::Wireguard => "WG",
            Self::Socks5 => "SOCKS5",
            Self::HttpProxy => "HTTP",
            Self::Ssh => "SSH",
            Self::Anytls => "ANYTLS",
        }
    }
}

/// Normalizes uTLS client fingerprints to the safe subset accepted by sing-box 1.15.
/// Prevents `nil ecdheKey` crashes triggered by exotic feed values such as `qq` or `firefox`.
pub fn sanitize_utls_fingerprint(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "chrome" | "safari" | "edge" | "ios" | "android" => raw.trim().to_ascii_lowercase(),
        _ => "chrome".to_string(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CustomServerNode {
    pub id: String,
    pub name: String,
    pub protocol: ServerProtocol,
    pub server: String,
    pub port: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub region: String,
    /// ISO-3166 alpha-2 country code (enriched or explicitly imported); empty when unknown.
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub uuid_or_password: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default = "default_fp")]
    pub fingerprint: String,
    #[serde(default)]
    pub ws_path: String,
    #[serde(default)]
    pub ws_host: String,
    #[serde(default)]
    pub obfs_type: String,
    #[serde(default)]
    pub obfs_password: String,
    #[serde(default)]
    pub grpc_service_name: String,
    #[serde(default)]
    pub http_upgrade: bool,
    #[serde(default)]
    pub congestion_control: String,
    #[serde(default)]
    pub ss_method: String,
    #[serde(default)]
    pub wg_private_key: String,
    #[serde(default)]
    pub wg_peer_public_key: String,
    #[serde(default)]
    pub wg_address_v4: String,
    #[serde(default)]
    pub wg_address_v6: String,
    #[serde(default)]
    pub wg_reserved: Vec<u8>,
    #[serde(default)]
    pub jc: Option<u8>,
    #[serde(default)]
    pub jmin: Option<u8>,
    #[serde(default)]
    pub jmax: Option<u8>,
    #[serde(default)]
    pub quality_score: u8,
    #[serde(default)]
    pub verified_hf: bool,
    #[serde(default)]
    pub verified_claude: bool,
    #[serde(default)]
    pub verified_telegram: bool,
    #[serde(default)]
    pub verified_youtube: bool,
    #[serde(default = "default_latency")]
    pub last_latency_ms: i64,
    #[serde(default)]
    pub source_feed: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub last_verified_ms: i64,
}

fn default_latency() -> i64 {
    -1
}

fn default_true() -> bool {
    true
}

fn default_fp() -> String {
    "chrome".to_string()
}

impl CustomServerNode {
    pub fn outbound_tag(&self) -> String {
        let sanitized: String = self
            .id
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let trimmed = sanitized.trim_matches('-');
        let id = if trimmed.is_empty() { "node" } else { trimmed };
        format!("custom-{}", &id[..id.len().min(40)])
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("server name is empty".into());
        }
        if self.server.trim().is_empty()
            || self
                .server
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
        {
            return Err("server host is invalid".into());
        }
        if self.port == 0 {
            return Err("server port is invalid".into());
        }
        match self.protocol {
            ServerProtocol::VlessReality => {
                if self.uuid_or_password.is_empty() {
                    return Err("VLESS Reality UUID is empty".into());
                }
                if self.public_key.is_empty() {
                    return Err("VLESS Reality public key is empty".into());
                }
                if self.sni.is_empty() {
                    return Err("VLESS Reality SNI is empty".into());
                }
            }
            ServerProtocol::VlessWs => {
                if self.uuid_or_password.is_empty() {
                    return Err("VLESS WS UUID is empty".into());
                }
                if self.sni.is_empty() && self.ws_host.is_empty() {
                    return Err("VLESS WS host/SNI is empty".into());
                }
            }
            ServerProtocol::Hysteria2 => {
                if self.uuid_or_password.is_empty() {
                    return Err("Hysteria2 password is empty".into());
                }
            }
            ServerProtocol::Tuic => {
                let Some((uuid, pass)) = self.uuid_or_password.split_once(':') else {
                    return Err("TUIC credentials must be uuid:password".into());
                };
                if uuid.trim().is_empty() || pass.trim().is_empty() {
                    return Err("TUIC uuid/password is empty".into());
                }
            }
            ServerProtocol::Trojan => {
                if self.uuid_or_password.is_empty() {
                    return Err("Trojan password is empty".into());
                }
            }
            ServerProtocol::Shadowsocks => {
                if self.ss_method.is_empty() || self.uuid_or_password.is_empty() {
                    return Err("Shadowsocks method/password is empty".into());
                }
            }
            ServerProtocol::Wireguard => {
                if self.wg_private_key.is_empty() || self.wg_peer_public_key.is_empty() {
                    return Err("WireGuard keys are empty".into());
                }
                if self.wg_address_v4.is_empty() && self.wg_address_v6.is_empty() {
                    return Err("WireGuard local address is empty".into());
                }
            }
            ServerProtocol::Socks5 | ServerProtocol::HttpProxy => {
                if !self.uuid_or_password.is_empty() && !self.uuid_or_password.contains(':') {
                    return Err(format!(
                        "{} credentials must be user:password or empty",
                        self.protocol.badge()
                    ));
                }
            }
            ServerProtocol::Ssh => {
                let Some((user, pass)) = self.uuid_or_password.split_once(':') else {
                    return Err("SSH credentials must be user:password".into());
                };
                if user.trim().is_empty() || pass.trim().is_empty() {
                    return Err("SSH user/password is empty".into());
                }
            }
            ServerProtocol::Anytls => {
                if self.uuid_or_password.trim().is_empty() {
                    return Err("AnyTLS password is empty".into());
                }
            }
        }
        Ok(())
    }
}

/// Normalizes a Reality public key to sing-box's expected base64url (RawURL, no padding).
pub fn normalize_reality_pubkey(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// True when `raw` decodes as base64url to exactly 32 bytes (X25519 public key).
pub fn is_valid_reality_pubkey(raw: &str) -> bool {
    let norm = normalize_reality_pubkey(raw);
    if norm.len() != 43 {
        return false;
    }
    let bytes = norm.as_bytes();
    let mut acc: u32 = 0;
    let mut bits = 0usize;
    let mut out = 0usize;
    for &b in bytes {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return false,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out += 1;
        }
    }
    out == 32
}

/// True for UUID strings accepted by sing-box (36-char hyphenated or 32 hex chars).
pub fn is_valid_uuid(raw: &str) -> bool {
    let s = raw.trim();
    if s.len() == 36 {
        let lengths: Vec<usize> = s.split('-').map(|p| p.len()).collect();
        return lengths == [8, 4, 4, 4, 12] && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    }
    s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// True when `path` contains no malformed percent escapes or whitespace/control bytes
/// (sing-box rejects both hard while parsing the transport URL).
pub fn is_valid_ws_path(path: &str) -> bool {
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

/// Stricter guard for nodes that are fed into ephemeral sing-box configs/generators:
/// one malformed node otherwise breaks the whole batch config.
pub fn is_singbox_safe(node: &CustomServerNode) -> bool {
    if node.validate().is_err() {
        return false;
    }
    match node.protocol {
        ServerProtocol::VlessReality => {
            is_valid_uuid(&node.uuid_or_password)
                && is_valid_reality_pubkey(&node.public_key)
                && (node.flow.is_empty() || node.flow == "xtls-rprx-vision")
                && node.short_id.len() <= 16
                && node.short_id.len() % 2 == 0
                && node.short_id.chars().all(|c| c.is_ascii_hexdigit())
                && !node.sni.trim().is_empty()
                && !node.sni.chars().any(|c| c.is_whitespace())
                && is_valid_ws_path(&node.ws_path)
        }
        ServerProtocol::VlessWs => {
            is_valid_uuid(&node.uuid_or_password)
                && is_valid_ws_path(&node.ws_path)
                && !node.sni.chars().any(|c| c.is_whitespace())
                && !node.ws_host.chars().any(|c| c.is_whitespace())
        }
        ServerProtocol::Trojan => {
            is_valid_ws_path(&node.ws_path)
                && !node.sni.chars().any(|c| c.is_whitespace())
                && !node.ws_host.chars().any(|c| c.is_whitespace())
        }
        ServerProtocol::Anytls => {
            !node.uuid_or_password.is_empty()
                && !node
                    .uuid_or_password
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
                && !node.sni.chars().any(|c| c.is_whitespace())
                && !node.fingerprint.chars().any(|c| c.is_whitespace())
        }
        _ => true,
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CleanRelayPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub region: &'static str,
    pub proxy_ip: &'static str,
    pub description: &'static str,
    pub outbound_tag: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct SmartDnsPreset {
    pub host: &'static str,
    pub title: &'static str,
    pub description: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct SubscriptionSourcePreset {
    pub id: &'static str,
    pub name: &'static str,
    pub region: &'static str,
    pub url: &'static str,
    pub description: &'static str,
    pub protocols: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct CleanCatalog {
    pub relays: Vec<CleanRelayPreset>,
    pub edge_ips: Vec<&'static str>,
    pub smart_dns: Vec<SmartDnsPreset>,
    pub subscriptions: Vec<SubscriptionSourcePreset>,
}

pub const CLEAN_RELAYS: &[CleanRelayPreset] = &[
    CleanRelayPreset {
        id: "nl",
        name: "Нидерланды",
        region: "NL",
        proxy_ip: "ProxyIP.NL.CMLiussss.net",
        description: "Низкий пинг в Европе, чистый пул",
        outbound_tag: "cf-worker-nl-out",
    },
    CleanRelayPreset {
        id: "de",
        name: "Германия",
        region: "DE",
        proxy_ip: "ProxyIP.DE.CMLiussss.net",
        description: "Стабильный маршрут для AI и Telegram",
        outbound_tag: "cf-worker-de-out",
    },
    CleanRelayPreset {
        id: "us",
        name: "США",
        region: "US",
        proxy_ip: "ProxyIP.US.CMLiussss.net",
        description: "Надёжен для OpenAI и Claude",
        outbound_tag: "cf-worker-us-out",
    },
    CleanRelayPreset {
        id: "sg",
        name: "Сингапур",
        region: "SG",
        proxy_ip: "ProxyIP.SG.CMLiussss.net",
        description: "Азиатский резерв для поездок",
        outbound_tag: "cf-worker-sg-out",
    },
    CleanRelayPreset {
        id: "eu-oracle",
        name: "Европа Oracle",
        region: "EU",
        proxy_ip: "proxyip.oracle.fxxk.dedyn.io",
        description: "Облачный пул Oracle",
        outbound_tag: "cf-worker-eu-oracle-out",
    },
    CleanRelayPreset {
        id: "eu-fast",
        name: "Европа Fast",
        region: "EU",
        proxy_ip: "proxyip.fxxk.dedyn.io",
        description: "Быстрый европейский релей",
        outbound_tag: "cf-worker-eu-fast-out",
    },
    CleanRelayPreset {
        id: "eu-direct",
        name: "Европа Clean",
        region: "EU",
        proxy_ip: "139.100.227.28",
        description: "Прямой чистый IPv4",
        outbound_tag: "cf-worker-eu-direct-out",
    },
    CleanRelayPreset {
        id: "eu-bpb",
        name: "Европа Alt",
        region: "EU",
        proxy_ip: "bpb.yousef.isegaro.com",
        description: "Независимый резервный пул",
        outbound_tag: "cf-worker-eu-bpb-out",
    },
];

pub const CLEAN_CLOUDFLARE_EDGE_IPS: &[&str] = &[
    "173.245.49.10",
    "104.18.32.7",
    "188.114.96.3",
    "162.159.135.42",
    "104.16.132.229",
    "198.41.200.13",
    "172.64.155.209",
    "103.31.4.1",
];

pub const CLEAN_SMART_DNS_PRESETS: &[SmartDnsPreset] = &[
    SmartDnsPreset {
        host: "tls://dns.malw.link:853",
        title: "Malw.link AI+SNI (DoT:853)",
        description: "Проксирует ChatGPT/Claude/Gemini/Notion/Spotify без VPN (проверено 200/302)",
    },
    SmartDnsPreset {
        host: "dns.comss.one",
        title: "Comss AI Unblock",
        description: "Быстрый DoH без Cloudflare (HTTP/2 200)",
    },
    SmartDnsPreset {
        host: "tls://dns.comss.one:853",
        title: "Comss.one DoT (TLS:853)",
        description: "Зашифрованный DoT Comss (~380 мс из РФ)",
    },
    SmartDnsPreset {
        host: "xbox-dns.ru",
        title: "Xbox DNS (Gemini/Xbox)",
        description: "Проксирует Gemini и Xbox Live (внимание: claude.ai → 0.0.0.0)",
    },
    SmartDnsPreset {
        host: "tls://xbox-dns.ru:853",
        title: "Xbox DNS DoT (TLS:853)",
        description: "DoT для Xbox Live и Gemini (без Claude)",
    },
    SmartDnsPreset {
        host: "doh.libredns.gr/noads",
        title: "LibreDNS AdBlock (EU)",
        description: "Сверхбыстрый европейский DoH без рекламы (~194 мс)",
    },
    SmartDnsPreset {
        host: "dns.malw.link",
        title: "Malw.link AI+SNI (DoH)",
        description: "HTTP/2 DoH + SNI-прокси для AI, Notion и Spotify",
    },
    SmartDnsPreset {
        host: "freedns.controld.com",
        title: "Control D (Чистый)",
        description: "Независимый канадский DoH без логов (HTTP/2 200)",
    },
    SmartDnsPreset {
        host: "sky.rethinkdns.com",
        title: "RethinkDNS",
        description: "Открытый DoH с низкой задержкой (HTTP 200)",
    },
    SmartDnsPreset {
        host: "dns.quad9.net",
        title: "Quad9 (Швейцария)",
        description: "Швейцарский некоммерческий DNS с защитой от угроз",
    },
    SmartDnsPreset {
        host: "anycast.uncensoreddns.org",
        title: "UncensoredDNS",
        description: "Независимый датский DoH без цензуры и логов",
    },
    SmartDnsPreset {
        host: "dns.switch.ch",
        title: "SWITCH (Швейцария)",
        description: "Швейцарский академический DoH без логов",
    },
    SmartDnsPreset {
        host: "dnsforge.de",
        title: "DNSForge (Германия)",
        description: "Немецкий независимый DoH с блокировкой рекламы",
    },
    SmartDnsPreset {
        host: "unfiltered.adguard-dns.com",
        title: "AdGuard Чистый",
        description: "Независимый DoH без фильтрации (проверен HTTP/2 200)",
    },
    SmartDnsPreset {
        host: "dns.adguard-dns.com",
        title: "AdGuard AdBlock",
        description: "Блокировка рекламы и трекеров (проверен HTTP/2 200)",
    },
    SmartDnsPreset {
        host: "doh.dns.sb",
        title: "DNS.SB (Европа)",
        description: "Независимый европейский zero-log DoH (проверен HTTP/2 200)",
    },
    SmartDnsPreset {
        host: "tls://dns.sb:853",
        title: "DNS.SB DoT (TLS:853)",
        description: "Зашифрованный европейский DoT без логов",
    },
    SmartDnsPreset {
        host: "dns.brahma.world",
        title: "Brahma World DoH",
        description: "Независимый публичный DoH (HTTP 200)",
    },
    SmartDnsPreset {
        host: "dns.google",
        title: "Google DoH",
        description: "Стабильный глобальный резерв (проверен HTTP/2 200)",
    },
    SmartDnsPreset {
        host: "dns.nextdns.io",
        title: "NextDNS",
        description: "Облачный DoH с низкой задержкой (проверен HTTP/2 200)",
    },
    SmartDnsPreset {
        host: "1.1.1.1",
        title: "Cloudflare (резерв)",
        description: "Резервный anycast DNS (проверен HTTP/2 200)",
    },
    SmartDnsPreset {
        host: "tls://dns.quad9.net:853",
        title: "Quad9 DoT (TLS:853)",
        description: "Зашифрованный DNS-over-TLS через порт 853 (Швейцария)",
    },
    SmartDnsPreset {
        host: "quic://unfiltered.adguard-dns.com:853",
        title: "AdGuard DoQ (QUIC:853)",
        description: "Быстрый DNS-over-QUIC без фильтрации (через туннель)",
    },
    SmartDnsPreset {
        host: "doh.ffmuc.net",
        title: "FFMUC (Германия)",
        description: "Немецкий некоммерческий zero-log DoH (проверен HTTP/2 200)",
    },
    SmartDnsPreset {
        host: "dns.digitale-gesellschaft.ch",
        title: "Digitale Ges. (CH)",
        description: "Швейцарский некоммерческий DoH без логов",
    },
    SmartDnsPreset {
        host: "tls://dns.digitale-gesellschaft.ch:853",
        title: "Digitale Ges. DoT (853)",
        description: "Швейцарский zero-log DNS-over-TLS",
    },
    SmartDnsPreset {
        host: "tls://dns.switch.ch:853",
        title: "SWITCH DoT (TLS:853)",
        description: "Швейцарский академический DNS-over-TLS",
    },
    SmartDnsPreset {
        host: "doh.opendns.com",
        title: "OpenDNS (Cisco) DoH",
        description: "Cisco OpenDNS: стабильный DoH с анти-фишингом и фильтром; не заявляет no-logs для потребителя · DoH · фильтрация",
    },
    SmartDnsPreset {
        host: "77.88.8.8",
        title: "Яндекс DNS (UDP:53)",
        description: "Российский резолвер только по UDP/53; DoH по голому IP не работает · UDP · региональный",
    },
    SmartDnsPreset {
        host: "tls://dns.google:853",
        title: "Google DoT (TLS:853)",
        description: "Шифрованный DNS-over-TLS Google · DoT · региональный",
    },
    SmartDnsPreset {
        host: "quic://dns.google:853",
        title: "Google DoQ (QUIC:853)",
        description: "DNS-over-QUIC Google (порт 853) · DoQ · региональный",
    },
    SmartDnsPreset {
        host: "tls://dns.adguard-dns.com:853",
        title: "AdGuard AdBlock DoT (853)",
        description: "DoT с блокировкой рекламы и трекеров · DoT · фильтрация",
    },
    SmartDnsPreset {
        host: "tls://unfiltered.adguard-dns.com:853",
        title: "AdGuard Без фильтрации DoT (853)",
        description: "DoT без фильтрации · DoT · без цензуры",
    },
    SmartDnsPreset {
        host: "tls://dns.nextdns.io:853",
        title: "NextDNS DoT (853)",
        description: "DoT NextDNS; фильтры и логи настраиваются в профиле · DoT · фильтрация",
    },
];

pub const SUBSCRIPTION_SOURCES: &[SubscriptionSourcePreset] = &[
    SubscriptionSourcePreset {
        id: "subzio-trojan",
        name: "Subzio Trojan (без РФ)",
        region: "EU/GLOBAL",
        url: "https://raw.githubusercontent.com/Subzio/subzio/main/TROJAN.txt",
        description: "47 свежих Trojan TLS узлов без российских выходов",
        protocols: "TROJAN",
    },
    SubscriptionSourcePreset {
        id: "flarefeed-trojan",
        name: "FlareFeed Trojan (40)",
        region: "GLOBAL",
        url: "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/trojan.txt",
        description: "Компактный свежий пул из 40 Trojan TLS узлов",
        protocols: "TROJAN",
    },
    SubscriptionSourcePreset {
        id: "flarefeed-ru",
        name: "FlareFeed RU (топ компакт)",
        region: "RU-CHK",
        url: "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/ru1.txt",
        description: "Компактный проверенный из РФ пул VLESS Reality и Trojan",
        protocols: "REALITY / TROJAN",
    },
    SubscriptionSourcePreset {
        id: "flarefeed-fastest",
        name: "FlareFeed Fastest Top-100",
        region: "MULTI",
        url: "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/fastest.txt",
        description: "Отсортированный по задержке топ-100 (Reality / Hy2 / Trojan)",
        protocols: "REALITY / HY2 / TROJAN",
    },
    SubscriptionSourcePreset {
        id: "flarefeed-top500",
        name: "FlareFeed Top-500 (Reality)",
        region: "MULTI",
        url: "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/Top500.txt",
        description: "248 проверенных узлов (221 Reality, 4 Hy2, 7 Trojan)",
        protocols: "REALITY / HY2 / TROJAN",
    },
    SubscriptionSourcePreset {
        id: "aviamasters-verified",
        name: "AviaMasters Verified (438)",
        region: "RU-2H",
        url: "https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/verified_configs.txt",
        description: "438 проверенных из РФ узлов (112 Reality, 14 Trojan, 2 Hy2)",
        protocols: "REALITY / TROJAN / HY2",
    },
    SubscriptionSourcePreset {
        id: "zieng-lite",
        name: "Lite Reality (TCP+gRPC)",
        region: "MULTI",
        url: "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt",
        description: "Компактный пул Reality TCP/gRPC (проверен HTTP 200)",
        protocols: "REALITY / GRPC",
    },
    SubscriptionSourcePreset {
        id: "zieng-vless",
        name: "Curated Reality (топ)",
        region: "EU/WL",
        url: "https://raw.githubusercontent.com/zieng2/wl/main/vless.txt",
        description: "Минимальный отборный пул Reality без наплыва",
        protocols: "REALITY",
    },
    SubscriptionSourcePreset {
        id: "slxkware-white",
        name: "White Reality RU (компактный)",
        region: "RU-WL",
        url: "https://raw.githubusercontent.com/slxkware/Vless-list/main/White%20Vless.txt",
        description: "Компактный не перегруженный список VLESS Reality для белых списков",
        protocols: "REALITY",
    },
    SubscriptionSourcePreset {
        id: "aviamasters-ru",
        name: "AviaMasters RU (2ч check)",
        region: "RU-2H",
        url: "https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/ru_configs.txt",
        description: "50 проверенных из РФ VLESS-конфигов (обновление каждые 2 часа)",
        protocols: "REALITY",
    },
    SubscriptionSourcePreset {
        id: "igareck-white-cidr",
        name: "Белые списки RU (Поезда/Моб.)",
        region: "RU-TRAIN",
        url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt",
        description: "Проверенные узлы под белые списки мобильных сетей и поездов",
        protocols: "REALITY / WHITE-LIST",
    },
    SubscriptionSourcePreset {
        id: "subzio-hy2",
        name: "Subzio Hysteria2 (без РФ)",
        region: "EU/GLOBAL",
        url: "https://raw.githubusercontent.com/Subzio/subzio/main/HYSTERIA2.txt",
        description: "50 свежих Hysteria2 узлов без российских выходов (72 ч)",
        protocols: "HY2",
    },
    SubscriptionSourcePreset {
        id: "flarefeed-hy2",
        name: "FlareFeed Hysteria2",
        region: "GLOBAL",
        url: "https://raw.githubusercontent.com/svinakraft-maker/FlareFeed/main/public/hysteria2.txt",
        description: "Выделенный компактный пул из 50 Hysteria2 узлов",
        protocols: "HY2",
    },
    SubscriptionSourcePreset {
        id: "whoahaow-bypass",
        name: "Bypass-All Reality (1651)",
        region: "EU/RU-BP",
        url: "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt",
        description: "Большой пул обхода (936 Reality, 16 Hy2, 5 Trojan)",
        protocols: "REALITY / HY2 / TROJAN",
    },
    SubscriptionSourcePreset {
        id: "igareck-mobile",
        name: "Mobile White-List",
        region: "RU-MOB",
        url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
        description: "Мобильный обход белых списков (Reality + Hysteria2)",
        protocols: "REALITY / HY2",
    },
    SubscriptionSourcePreset {
        id: "igareck-white-all",
        name: "White CIDR RU (расшир.)",
        region: "RU-TRAIN",
        url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-all.txt",
        description: "Расширенный пул под белые списки поездов и мобильных сетей",
        protocols: "REALITY / WHITE-LIST",
    },
    SubscriptionSourcePreset {
        id: "igareck-black-mobile",
        name: "Mobile Anti-DPI Reality",
        region: "RU-MOB",
        url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt",
        description: "99 проверенных узлов Reality под мобильных операторов РФ",
        protocols: "REALITY",
    },
    SubscriptionSourcePreset {
        id: "barry-far-sub1",
        name: "Multi-Protocol Reality+Hy2",
        region: "GLOBAL",
        url: "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
        description: "Сборник VLESS Reality (TCP/gRPC) и Hysteria2",
        protocols: "REALITY / HY2",
    },
    SubscriptionSourcePreset {
        id: "barry-far-trojan",
        name: "Trojan TLS (без Cloudflare)",
        region: "GLOBAL",
        url: "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
        description: "Большой пул Trojan TLS напрямую без Workers",
        protocols: "TROJAN TLS",
    },
    SubscriptionSourcePreset {
        id: "igareck-multi-all",
        name: "Мульти-протокол Anti-DPI",
        region: "EU/GLOBAL",
        url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS+All_RUS.txt",
        description: "Резервный микс Reality, Hysteria2 и Trojan без Cloudflare",
        protocols: "REALITY / HY2 / TROJAN",
    },
    SubscriptionSourcePreset {
        id: "zieng-universal",
        name: "Universal Reality Pool",
        region: "MULTI",
        url: "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
        description: "Широкий пул VLESS Reality для автоматического отбора",
        protocols: "REALITY",
    },
    SubscriptionSourcePreset {
        id: "kort0881-vless",
        name: "RU Daily Reality Pool",
        region: "RU/GLOBAL",
        url: "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/output/vless.txt",
        description: "Ежедневная проверка из РФ (опциональный большой пул)",
        protocols: "REALITY",
    },
    SubscriptionSourcePreset {
        id: "igareck-black",
        name: "Anti-DPI Reality (RU)",
        region: "EU/GLOBAL",
        url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt",
        description: "Большой пул VLESS Reality для сетей с DPI/ТСПУ",
        protocols: "REALITY",
    },
    SubscriptionSourcePreset {
        id: "aneek0-goida",
        name: "Goida Mirror Reality (резерв)",
        region: "GLOBAL",
        url: "https://raw.githubusercontent.com/aneek0/goida-vpn-configs/main/githubmirror/26.txt",
        description: "Огромный резервный пул VLESS Reality (3688+ узлов)",
        protocols: "REALITY",
    },
];

pub fn find_relay(id: &str) -> Option<&'static CleanRelayPreset> {
    CLEAN_RELAYS.iter().find(|r| r.id == id)
}

pub fn find_subscription(id: &str) -> Option<&'static SubscriptionSourcePreset> {
    SUBSCRIPTION_SOURCES.iter().find(|s| s.id == id)
}

pub fn is_dpi_resistant(protocol: &ServerProtocol) -> bool {
    matches!(
        protocol,
        ServerProtocol::VlessReality
            | ServerProtocol::Hysteria2
            | ServerProtocol::Tuic
            | ServerProtocol::Wireguard
            | ServerProtocol::Trojan
            | ServerProtocol::Ssh
            | ServerProtocol::Anytls
    )
}

pub fn score_node(node: &CustomServerNode, rtt_ms: i64) -> u8 {
    let mut points: i32 = match node.protocol {
        ServerProtocol::VlessReality => 46,
        ServerProtocol::Hysteria2 => 42,
        ServerProtocol::Tuic => 42,
        ServerProtocol::Wireguard => 40,
        ServerProtocol::Ssh => 38,
        ServerProtocol::Anytls => 44,
        ServerProtocol::Trojan => 34,
        ServerProtocol::HttpProxy => 28,
        ServerProtocol::VlessWs => 26,
        ServerProtocol::Socks5 => 24,
        ServerProtocol::Shadowsocks => 18,
    };
    if node.protocol == ServerProtocol::VlessReality
        && node.flow.to_ascii_lowercase().contains("vision")
    {
        points += 8;
    }
    if !node.sni.is_empty() && !node.sni.to_ascii_lowercase().contains("fuck") {
        points += 4;
    }
    if node.jc.is_some() && node.jmin.is_some() && node.jmax.is_some() {
        points += 6;
    }
    if rtt_ms >= 0 {
        points += if rtt_ms < 80 {
            26
        } else if rtt_ms < 150 {
            20
        } else if rtt_ms < 250 {
            14
        } else if rtt_ms < 400 {
            8
        } else {
            2
        };
    }
    if node.verified_hf {
        points += 5;
    }
    if node.verified_claude {
        points += 6;
    }
    if node.verified_telegram {
        points += 3;
    }
    if node.verified_youtube {
        points += 2;
    }
    if matches!(
        node.source_feed.as_str(),
        "custom"
            | "manual"
            | "slxkware-white"
            | "zieng-vless"
            | "igareck-mobile"
            | "igareck-white-cidr"
            | "igareck-white-all"
            | "igareck-black-mobile"
            | "flarefeed-ru"
            | "flarefeed-trojan"
            | "flarefeed-top500"
            | "flarefeed-hy2"
            | "subzio-hy2"
            | "subzio-trojan"
            | "aviamasters-ru"
            | "aviamasters-verified"
    ) {
        points += 5;
    }
    if matches!(node.port, 80 | 8080 | 2052 | 2082 | 2086 | 2095) {
        points -= 8;
    }
    points.clamp(0, 100) as u8
}

#[allow(dead_code)]
pub fn tier_for_score(score: u8) -> &'static str {
    if score >= 80 {
        "S"
    } else if score >= 62 {
        "A"
    } else if score >= 45 {
        "B"
    } else {
        "C"
    }
}

pub fn is_private_or_loopback_host(raw: &str) -> bool {
    let h = raw
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if h.is_empty() || h == "localhost" || h.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || (o[0] == 100 && (o[1] & 0xc0) == 64)
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
        };
    }
    false
}

fn infer_region(text: &str) -> String {
    let lower = format!(" {} ", text.to_ascii_lowercase());
    let hints: &[(&[&str], &str)] = &[
        (&[" nl", "netherlands", "amsterdam", "nl."], "NL"),
        (&[" de", "germany", "frankfurt", "berlin", "de."], "DE"),
        (&[" fi", "finland", "helsinki", "fi."], "FI"),
        (&[" se", "sweden", "stockholm", "se."], "SE"),
        (&[" us", "usa", "america", "dallas", "us."], "US"),
        (&[" uk", "gb", "london", "britain"], "UK"),
        (&[" fr", "france", "paris"], "FR"),
        (&[" lt", "lithuania", "vilnius", "lt4"], "LT"),
        (&[" pl", "poland", "warsaw"], "PL"),
        (&[" kz", "kazakhstan", "almaty", "kz."], "KZ"),
        (&[" sg", "singapore"], "SG"),
        (&[" ch", "switzerland", "zurich"], "CH"),
        (&[" jp", "japan", "tokyo"], "JP"),
        (&[" ee", "estonia", "tallinn", "ee5"], "EE"),
        (&[" lv", "latvia", "riga"], "LV"),
    ];
    for (tokens, code) in hints {
        if tokens.iter().any(|tok| lower.contains(tok)) {
            return (*code).to_string();
        }
    }
    String::new()
}

pub fn clean_catalog() -> CleanCatalog {
    CleanCatalog {
        relays: CLEAN_RELAYS.to_vec(),
        edge_ips: CLEAN_CLOUDFLARE_EDGE_IPS.to_vec(),
        smart_dns: CLEAN_SMART_DNS_PRESETS.to_vec(),
        subscriptions: SUBSCRIPTION_SOURCES.to_vec(),
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ServerPing {
    pub tag: String,
    pub reachable: bool,
    pub latency_ms: i64,
    pub detail: String,
}

/// Minimal UDP DNS A-record lookup against the bootstrap resolver (77.88.8.8).
/// The Windows system resolver can block 10+ seconds on dead feed domains, which used to add
/// minutes to discovery; this bounds every lookup to `timeout`.
pub fn resolve_ipv4_fast(host: &str, timeout: Duration) -> Vec<IpAddr> {
    let host = host.trim();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip];
    }
    let name = host.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || !name.contains('.') {
        return Vec::new();
    }
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    if socket.set_read_timeout(Some(timeout)).is_err() {
        return Vec::new();
    }
    let txid = (std::process::id() as u16)
        ^ (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.subsec_nanos() & 0xffff) as u16)
            .unwrap_or(0));
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&txid.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Vec::new();
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    if socket.send_to(&query, "77.88.8.8:53").is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 1024];
    let Ok((len, _)) = socket.recv_from(&mut buf) else {
        return Vec::new();
    };
    if len < 12 || u16::from_be_bytes([buf[0], buf[1]]) != txid {
        return Vec::new();
    }
    if buf[3] & 0x0f != 0 {
        return Vec::new();
    }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    if ancount == 0 {
        return Vec::new();
    }
    let skip_name = |data: &[u8], mut pos: usize| -> Option<usize> {
        let mut hops = 0usize;
        loop {
            if pos >= data.len() || hops > 20 {
                return None;
            }
            let len = data[pos] as usize;
            if len == 0 {
                return Some(pos + 1);
            }
            if len & 0xc0 == 0xc0 {
                return (pos + 1 < data.len()).then_some(pos + 2);
            }
            if len > 63 || pos + 1 + len > data.len() {
                return None;
            }
            pos += 1 + len;
            hops += 1;
        }
    };
    let Some(mut pos) = skip_name(&buf[..len], 12) else {
        return Vec::new();
    };
    pos += 4; // QTYPE + QCLASS
    let mut out = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_name(&buf[..len], pos) else {
            break;
        };
        pos = next;
        if pos + 10 > len {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > len {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(IpAddr::V4(std::net::Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            )));
            if out.len() >= 4 {
                break;
            }
        }
        pos += rdlen;
    }
    out
}

pub fn probe_tcp(host: &str, port: u16, timeout_ms: u64) -> ServerPing {
    let target = format!("{host}:{port}");
    let timeout = Duration::from_millis(timeout_ms.clamp(300, 4000));
    let addrs: Vec<SocketAddr> = resolve_ipv4_fast(host, Duration::from_millis(700))
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if addrs.is_empty() {
        return ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "DNS error".into(),
        };
    }
    let started = Instant::now();
    for addr in addrs {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, timeout) {
            let rtt = started.elapsed().as_millis() as i64;
            drop(stream);
            return ServerPing {
                tag: target,
                reachable: true,
                latency_ms: rtt,
                detail: format!("{rtt} мс"),
            };
        }
    }
    ServerPing {
        tag: target,
        reachable: false,
        latency_ms: -1,
        detail: "timeout".into(),
    }
}

pub fn probe_udp_wg(host: &str, port: u16, timeout_ms: u64) -> ServerPing {
    let target = format!("{host}:{port}");
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "UDP bind failed".into(),
        };
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(timeout_ms.clamp(300, 3000))));
    if socket.connect((host, port)).is_err() {
        return ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "UDP connect failed".into(),
        };
    }
    let mut packet = [0u8; 148];
    packet[0] = 1;
    let started = Instant::now();
    if socket.send(&packet).is_err() {
        return ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "UDP send failed".into(),
        };
    }
    let mut buf = [0u8; 2048];
    match socket.recv(&mut buf) {
        Ok(_) => {
            let rtt = started.elapsed().as_millis() as i64;
            ServerPing {
                tag: target,
                reachable: true,
                latency_ms: rtt,
                detail: format!("{rtt} мс"),
            }
        }
        Err(_) => ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "UDP недоступен".into(),
        },
    }
}

pub fn build_quic_probe_packet() -> [u8; 1200] {
    let mut packet = [0u8; 1200];
    // RFC 9000 §14.1 Long Header with Version 0 to elicit a Version Negotiation response.
    packet[0] = 0xC0;
    packet[5] = 8; // DCID length
    packet[6..14].copy_from_slice(&[0x52, 0x53, 0x31, 0x34, 0x01, 0x02, 0x03, 0x04]);
    packet[14] = 8; // SCID length
    packet[15..23].copy_from_slice(&[0x04, 0x03, 0x02, 0x01, 0x34, 0x31, 0x53, 0x52]);
    packet
}

pub fn probe_udp_quic(host: &str, port: u16, timeout_ms: u64) -> ServerPing {
    let target = format!("{host}:{port}");
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "UDP bind failed".into(),
        };
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(timeout_ms.clamp(300, 3000))));
    if socket.connect((host, port)).is_err() {
        return ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "UDP connect failed".into(),
        };
    }
    let packet = build_quic_probe_packet();
    let started = Instant::now();
    if socket.send(&packet).is_err() {
        return ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "UDP send failed".into(),
        };
    }
    let mut buf = [0u8; 2048];
    match socket.recv(&mut buf) {
        Ok(len) if len > 0 => {
            let rtt = started.elapsed().as_millis() as i64;
            ServerPing {
                tag: target,
                reachable: true,
                latency_ms: rtt,
                detail: format!("{rtt} мс (QUIC)"),
            }
        }
        _ => ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "QUIC/UDP недоступен".into(),
        },
    }
}

pub fn scan_edge_ips() -> Vec<ServerPing> {
    let mut results = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = CLEAN_CLOUDFLARE_EDGE_IPS
            .iter()
            .map(|ip| {
                let ip = *ip;
                scope.spawn(move || {
                    let mut ping = probe_tcp(ip, 443, 1800);
                    ping.tag = ip.to_string();
                    ping
                })
            })
            .collect();
        for handle in handles {
            if let Ok(ping) = handle.join() {
                results.push(ping);
            }
        }
    });
    results.sort_by_key(|p| if p.reachable { p.latency_ms } else { i64::MAX });
    results
}

pub fn ping_all(
    warp_server: &str,
    warp_port: u16,
    worker_server: &str,
    custom_servers: &[CustomServerNode],
) -> Vec<ServerPing> {
    let mut tasks: Vec<(String, String, u16, u8)> = Vec::new();
    if !warp_server.trim().is_empty() && !warp_server.contains('<') {
        tasks.push((
            "warp-amnezia-out".into(),
            warp_server.to_string(),
            warp_port.max(1),
            1,
        ));
    }
    if !worker_server.trim().is_empty() && !worker_server.contains('<') {
        tasks.push((
            "cf-worker-vless-out".into(),
            worker_server.to_string(),
            443,
            0,
        ));
    }
    for relay in CLEAN_RELAYS {
        let (host, port) = split_host_port_default(relay.proxy_ip, 443);
        tasks.push((relay.outbound_tag.into(), host, port, 0));
    }
    for node in custom_servers {
        let kind = match node.protocol {
            ServerProtocol::Wireguard => 1,
            ServerProtocol::Hysteria2 | ServerProtocol::Tuic => 2,
            _ => 0,
        };
        tasks.push((node.outbound_tag(), node.server.clone(), node.port, kind));
    }
    let mut results = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = tasks
            .into_iter()
            .map(|(tag, host, port, kind)| {
                scope.spawn(move || {
                    let mut ping = match kind {
                        1 => probe_udp_wg(&host, port, 1800),
                        2 => probe_udp_quic(&host, port, 1800),
                        _ => probe_tcp(&host, port, 2000),
                    };
                    ping.tag = tag;
                    ping
                })
            })
            .collect();
        for handle in handles {
            if let Ok(ping) = handle.join() {
                results.push(ping);
            }
        }
    });
    results
}

fn stable_id(prefix: &str, seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    let hex: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!("{prefix}-{hex}")
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_flex(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let pad = (4 - cleaned.len() % 4) % 4;
    let padded = format!("{cleaned}{}", "=".repeat(pad));
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(padded)
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn split_uri_parts(after_scheme: &str) -> (&str, &str, &str) {
    let (before_frag, frag) = match after_scheme.split_once('#') {
        Some((a, b)) => (a, b),
        None => (after_scheme, ""),
    };
    let (main, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };
    (main, query, frag)
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let normalized = query.replace("&amp;", "&");
    for pair in normalized.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = url_decode(k).to_ascii_lowercase();
        if !key.is_empty() {
            map.insert(key, url_decode(v));
        }
    }
    map
}

fn split_host_port_default(authority: &str, default_port: u16) -> (String, u16) {
    let host_port = authority.split('/').next().unwrap_or(authority).trim();
    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return (host.to_string(), port);
                }
            }
        }
    }
    (host_port.to_string(), default_port)
}

pub fn parse_server_uri(raw: &str) -> Result<CustomServerNode, String> {
    let trimmed = raw.trim();
    let Some((scheme_raw, after)) = trimmed.split_once("://") else {
        return Err("missing URI scheme".into());
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let (main, query_raw, frag_raw) = split_uri_parts(after);
    let params = parse_query(query_raw);
    let frag = url_decode(frag_raw).trim().to_string();

    let node = match scheme.as_str() {
        "vless" => {
            let (user, host_port) = main.split_once('@').ok_or("VLESS missing user@host")?;
            let uuid = url_decode(user).trim().to_string();
            let (host, port) = split_host_port_default(host_port, 443);
            let name = if frag.is_empty() {
                format!("VLESS {host}")
            } else {
                frag
            };
            let security = params
                .get("security")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let pbk =
                normalize_reality_pubkey(params.get("pbk").map(String::as_str).unwrap_or_default());
            let sni = params
                .get("sni")
                .or_else(|| params.get("host"))
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let fp =
                sanitize_utls_fingerprint(params.get("fp").map(String::as_str).unwrap_or("chrome"));
            let id = stable_id("vless", &format!("{host}:{port}:{name}:{pbk}"));
            if security == "reality" || !pbk.is_empty() {
                let transport_type = params
                    .get("type")
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let is_grpc = transport_type == "grpc";
                if !transport_type.is_empty()
                    && transport_type != "tcp"
                    && transport_type != "raw"
                    && !is_grpc
                {
                    return Err(format!(
                        "unsupported VLESS Reality transport: {transport_type}"
                    ));
                }
                let grpc_service_name = if is_grpc {
                    params
                        .get("servicename")
                        .or_else(|| params.get("service_name"))
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "grpc".into())
                } else {
                    String::new()
                };
                let flow = if is_grpc {
                    String::new()
                } else {
                    params
                        .get("flow")
                        .cloned()
                        .filter(|f| f == "xtls-rprx-vision")
                        .unwrap_or_default()
                };
                let region = infer_region(&format!("{name} {sni} {host}"));
                CustomServerNode {
                    id,
                    name,
                    protocol: ServerProtocol::VlessReality,
                    server: host,
                    port,
                    enabled: true,
                    region,
                    country_code: String::new(),
                    uuid_or_password: uuid,
                    sni,
                    flow,
                    public_key: pbk,
                    short_id: params
                        .get("sid")
                        .cloned()
                        .filter(|s| s.len() <= 16 && s.chars().all(|c| c.is_ascii_hexdigit()))
                        .unwrap_or_default(),
                    fingerprint: fp,
                    ws_path: String::new(),
                    ws_host: String::new(),
                    obfs_type: String::new(),
                    obfs_password: String::new(),
                    grpc_service_name,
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
                    quality_score: 0,
                    verified_hf: false,
                    verified_claude: false,
                    verified_telegram: false,
                    verified_youtube: false,
                    last_latency_ms: -1,
                    source_feed: String::new(),
                    pinned: false,
                    last_verified_ms: 0,
                }
            } else {
                let transport_type = params
                    .get("type")
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let is_http_upgrade = transport_type == "httpupgrade";
                if !transport_type.is_empty()
                    && transport_type != "ws"
                    && transport_type != "tcp"
                    && !is_http_upgrade
                {
                    return Err(format!("unsupported VLESS transport: {transport_type}"));
                }
                let raw_path = params.get("path").cloned().unwrap_or_else(|| "/".into());
                let candidate_path = if raw_path.starts_with('/') {
                    raw_path
                } else {
                    format!("/{raw_path}")
                };
                let ws_path = if is_valid_ws_path(&candidate_path) {
                    candidate_path
                } else {
                    "/".to_string()
                };
                let ws_host = params
                    .get("host")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| sni.clone());
                let region = infer_region(&format!("{name} {sni} {host}"));
                CustomServerNode {
                    id,
                    name,
                    protocol: ServerProtocol::VlessWs,
                    server: host,
                    port,
                    enabled: true,
                    region,
                    country_code: String::new(),
                    uuid_or_password: uuid,
                    sni,
                    flow: String::new(),
                    public_key: String::new(),
                    short_id: String::new(),
                    fingerprint: fp,
                    ws_path,
                    ws_host,
                    obfs_type: String::new(),
                    obfs_password: String::new(),
                    grpc_service_name: String::new(),
                    http_upgrade: is_http_upgrade,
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
                    quality_score: 0,
                    verified_hf: false,
                    verified_claude: false,
                    verified_telegram: false,
                    verified_youtube: false,
                    last_latency_ms: -1,
                    source_feed: String::new(),
                    pinned: false,
                    last_verified_ms: 0,
                }
            }
        }
        "hysteria2" | "hy2" => {
            let (user, host_port) = main
                .split_once('@')
                .ok_or("Hysteria2 missing password@host")?;
            let password = url_decode(user).trim().to_string();
            let (host, port) = split_host_port_default(host_port, 443);
            let name = if frag.is_empty() {
                format!("HY2 {host}")
            } else {
                frag
            };
            let sni = params
                .get("sni")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let region = infer_region(&format!("{name} {sni} {host}"));
            CustomServerNode {
                id: stable_id("hy2", &format!("{host}:{port}:{name}")),
                name,
                protocol: ServerProtocol::Hysteria2,
                server: host,
                port,
                enabled: true,
                region,
                country_code: String::new(),
                uuid_or_password: password,
                sni,
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: default_fp(),
                ws_path: String::new(),
                ws_host: String::new(),
                obfs_type: params.get("obfs").cloned().unwrap_or_default(),
                obfs_password: params.get("obfs-password").cloned().unwrap_or_default(),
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
                quality_score: 0,
                verified_hf: false,
                verified_claude: false,
                verified_telegram: false,
                verified_youtube: false,
                last_latency_ms: -1,
                source_feed: String::new(),
                pinned: false,
                last_verified_ms: 0,
            }
        }
        "tuic" => {
            let (user, host_port) = main
                .split_once('@')
                .ok_or("TUIC missing uuid:password@host")?;
            let creds = url_decode(user).trim().to_string();
            let (u, p) = creds
                .split_once(':')
                .ok_or("TUIC credentials must be uuid:password")?;
            if u.trim().is_empty() || p.trim().is_empty() {
                return Err("TUIC uuid/password is empty".into());
            }
            let (host, port) = split_host_port_default(host_port, 443);
            let name = if frag.is_empty() {
                format!("TUIC {host}")
            } else {
                frag
            };
            let sni = params
                .get("sni")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let cc = params
                .get("congestion_control")
                .or_else(|| params.get("congestion-control"))
                .cloned()
                .filter(|s| matches!(s.as_str(), "bbr" | "cubic" | "new_reno"))
                .unwrap_or_else(|| "bbr".into());
            let region = infer_region(&format!("{name} {sni} {host}"));
            CustomServerNode {
                id: stable_id("tuic", &format!("{host}:{port}:{name}")),
                name,
                protocol: ServerProtocol::Tuic,
                server: host,
                port,
                enabled: true,
                region,
                country_code: String::new(),
                uuid_or_password: format!("{}:{}", u.trim(), p.trim()),
                sni,
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: default_fp(),
                ws_path: String::new(),
                ws_host: String::new(),
                obfs_type: String::new(),
                obfs_password: String::new(),
                grpc_service_name: String::new(),
                http_upgrade: false,
                congestion_control: cc,
                ss_method: String::new(),
                wg_private_key: String::new(),
                wg_peer_public_key: String::new(),
                wg_address_v4: String::new(),
                wg_address_v6: String::new(),
                wg_reserved: Vec::new(),
                jc: None,
                jmin: None,
                jmax: None,
                quality_score: 0,
                verified_hf: false,
                verified_claude: false,
                verified_telegram: false,
                verified_youtube: false,
                last_latency_ms: -1,
                source_feed: String::new(),
                pinned: false,
                last_verified_ms: 0,
            }
        }
        "trojan" => {
            let (user, host_port) = main.split_once('@').ok_or("Trojan missing password@host")?;
            let password = url_decode(user).trim().to_string();
            let (host, port) = split_host_port_default(host_port, 443);
            let name = if frag.is_empty() {
                format!("Trojan {host}")
            } else {
                frag
            };
            let sni = params
                .get("sni")
                .or_else(|| params.get("peer"))
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let ws_path = if params
                .get("type")
                .map(|s| s.eq_ignore_ascii_case("ws"))
                .unwrap_or(false)
            {
                let raw = params
                    .get("path")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "/".into());
                let p = if raw.starts_with('/') {
                    raw
                } else {
                    format!("/{raw}")
                };
                if is_valid_ws_path(&p) {
                    p
                } else {
                    "/".to_string()
                }
            } else {
                String::new()
            };
            let region = infer_region(&format!("{name} {sni} {host}"));
            CustomServerNode {
                id: stable_id("trojan", &format!("{host}:{port}:{name}:{ws_path}")),
                name,
                protocol: ServerProtocol::Trojan,
                server: host,
                port,
                enabled: true,
                region,
                country_code: String::new(),
                uuid_or_password: password,
                sni,
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: sanitize_utls_fingerprint(
                    params.get("fp").map(String::as_str).unwrap_or("chrome"),
                ),
                ws_path,
                ws_host: params.get("host").cloned().unwrap_or_default(),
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
                quality_score: 0,
                verified_hf: false,
                verified_claude: false,
                verified_telegram: false,
                verified_youtube: false,
                last_latency_ms: -1,
                source_feed: String::new(),
                pinned: false,
                last_verified_ms: 0,
            }
        }
        "anytls" => {
            let (user, host_port) = main.split_once('@').ok_or("AnyTLS missing password@host")?;
            let password = url_decode(user).trim().to_string();
            if password.is_empty() {
                return Err("AnyTLS password is empty".into());
            }
            let (host, port) = split_host_port_default(host_port, 443);
            let name = if frag.is_empty() {
                format!("AnyTLS {host}")
            } else {
                frag
            };
            let sni = params
                .get("sni")
                .or_else(|| params.get("peer"))
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let region = infer_region(&format!("{name} {sni} {host}"));
            CustomServerNode {
                id: stable_id("anytls", &format!("{host}:{port}:{name}")),
                name,
                protocol: ServerProtocol::Anytls,
                server: host,
                port,
                enabled: true,
                region,
                country_code: String::new(),
                uuid_or_password: password,
                sni,
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: sanitize_utls_fingerprint(
                    params.get("fp").map(String::as_str).unwrap_or("chrome"),
                ),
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
                quality_score: 0,
                verified_hf: false,
                verified_claude: false,
                verified_telegram: false,
                verified_youtube: false,
                last_latency_ms: -1,
                source_feed: String::new(),
                pinned: false,
                last_verified_ms: 0,
            }
        }
        "ss" => {
            let (method, password, host, port) = if let Some((user, host_port)) =
                main.split_once('@')
            {
                let decoded = if user.contains(':') {
                    url_decode(user)
                } else {
                    decode_base64_flex(&url_decode(user))
                        .ok_or("invalid Shadowsocks base64 userinfo")?
                };
                let (m, p) = decoded
                    .split_once(':')
                    .ok_or("invalid Shadowsocks method:password")?;
                let (h, port) = split_host_port_default(host_port, 0);
                (m.to_string(), p.to_string(), h, port)
            } else {
                let decoded = decode_base64_flex(main).ok_or("invalid legacy Shadowsocks URI")?;
                let (creds, host_port) = decoded
                    .rsplit_once('@')
                    .ok_or("invalid legacy Shadowsocks URI")?;
                let (m, p) = creds
                    .split_once(':')
                    .ok_or("invalid Shadowsocks method:password")?;
                let (h, port) = split_host_port_default(host_port, 0);
                (m.to_string(), p.to_string(), h, port)
            };
            let name = if frag.is_empty() {
                format!("SS {host}")
            } else {
                frag
            };
            CustomServerNode {
                id: stable_id("ss", &format!("{host}:{port}:{method}:{name}")),
                name,
                protocol: ServerProtocol::Shadowsocks,
                server: host,
                port,
                enabled: true,
                region: String::new(),
                country_code: String::new(),
                uuid_or_password: password,
                sni: String::new(),
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: default_fp(),
                ws_path: String::new(),
                ws_host: String::new(),
                obfs_type: String::new(),
                obfs_password: String::new(),
                grpc_service_name: String::new(),
                http_upgrade: false,
                congestion_control: String::new(),
                ss_method: method,
                wg_private_key: String::new(),
                wg_peer_public_key: String::new(),
                wg_address_v4: String::new(),
                wg_address_v6: String::new(),
                wg_reserved: Vec::new(),
                jc: None,
                jmin: None,
                jmax: None,
                quality_score: 0,
                verified_hf: false,
                verified_claude: false,
                verified_telegram: false,
                verified_youtube: false,
                last_latency_ms: -1,
                source_feed: String::new(),
                pinned: false,
                last_verified_ms: 0,
            }
        }
        "wireguard" | "wg" => {
            let (user, host_port) = main
                .split_once('@')
                .ok_or("WireGuard missing private_key@host")?;
            let private_key = url_decode(user).trim().to_string();
            let (host, port) = split_host_port_default(host_port, 51820);
            let peer_pub = params.get("publickey").cloned().unwrap_or_default();
            let addresses: Vec<String> = params
                .get("address")
                .map(|s| {
                    s.split(',')
                        .map(|a| a.trim().to_string())
                        .filter(|a| !a.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let v4 = addresses
                .iter()
                .find(|a| !a.contains(':'))
                .cloned()
                .unwrap_or_default();
            let v6 = addresses
                .iter()
                .find(|a| a.contains(':'))
                .cloned()
                .unwrap_or_default();
            let reserved: Vec<u8> = params
                .get("reserved")
                .map(|s| {
                    s.split(',')
                        .filter_map(|v| v.trim().parse::<u8>().ok())
                        .take(3)
                        .collect()
                })
                .unwrap_or_default();
            let name = if frag.is_empty() {
                format!("WG {host}")
            } else {
                frag
            };
            CustomServerNode {
                id: stable_id("wg", &format!("{host}:{port}:{name}")),
                name,
                protocol: ServerProtocol::Wireguard,
                server: host,
                port,
                enabled: true,
                region: String::new(),
                country_code: String::new(),
                uuid_or_password: String::new(),
                sni: String::new(),
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: default_fp(),
                ws_path: String::new(),
                ws_host: String::new(),
                obfs_type: String::new(),
                obfs_password: String::new(),
                grpc_service_name: String::new(),
                http_upgrade: false,
                congestion_control: String::new(),
                ss_method: String::new(),
                wg_private_key: private_key,
                wg_peer_public_key: peer_pub,
                wg_address_v4: v4,
                wg_address_v6: v6,
                wg_reserved: if reserved.len() == 3 {
                    reserved
                } else {
                    Vec::new()
                },
                jc: params.get("jc").and_then(|s| s.parse().ok()),
                jmin: params.get("jmin").and_then(|s| s.parse().ok()),
                jmax: params.get("jmax").and_then(|s| s.parse().ok()),
                quality_score: 0,
                verified_hf: false,
                verified_claude: false,
                verified_telegram: false,
                verified_youtube: false,
                last_latency_ms: -1,
                source_feed: String::new(),
                pinned: false,
                last_verified_ms: 0,
            }
        }
        "socks5" | "socks" => {
            let (creds, host_port) = if let Some((user, hp)) = main.split_once('@') {
                let decoded = url_decode(user).trim().to_string();
                let normalized = if decoded.contains(':') {
                    decoded
                } else {
                    decode_base64_flex(&decoded)
                        .filter(|s| s.contains(':'))
                        .unwrap_or(decoded)
                };
                (normalized, hp)
            } else {
                (String::new(), main)
            };
            let (host, port) = split_host_port_default(host_port, 1080);
            let name = if frag.is_empty() {
                format!("SOCKS5 {host}")
            } else {
                frag
            };
            let region = infer_region(&format!("{name} {host}"));
            CustomServerNode {
                id: stable_id("socks", &format!("{host}:{port}:{name}")),
                name,
                protocol: ServerProtocol::Socks5,
                server: host,
                port,
                enabled: true,
                region,
                country_code: String::new(),
                uuid_or_password: creds,
                sni: String::new(),
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: default_fp(),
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
                quality_score: 0,
                verified_hf: false,
                verified_claude: false,
                verified_telegram: false,
                verified_youtube: false,
                last_latency_ms: -1,
                source_feed: String::new(),
                pinned: false,
                last_verified_ms: 0,
            }
        }
        "http-proxy" | "https-proxy" | "http" | "https" => {
            let is_explicit = scheme == "http-proxy" || scheme == "https-proxy";
            let is_tls = scheme == "https" || scheme == "https-proxy";
            let (creds, host_port) = if let Some((user, hp)) = main.split_once('@') {
                (url_decode(user).trim().to_string(), hp)
            } else {
                if !is_explicit {
                    return Err(
                        "plain web URL rejected; use http-proxy://, https-proxy:// or user:pass@"
                            .into(),
                    );
                }
                (String::new(), main)
            };
            let default_port = if is_tls { 443 } else { 8080 };
            let (host, port) = split_host_port_default(host_port, default_port);
            let name = if frag.is_empty() {
                format!("{} {host}", if is_tls { "HTTPS" } else { "HTTP" })
            } else {
                frag
            };
            let region = infer_region(&format!("{name} {host}"));
            let sni = if is_tls { host.clone() } else { String::new() };
            CustomServerNode {
                id: stable_id("http", &format!("{host}:{port}:{name}")),
                name,
                protocol: ServerProtocol::HttpProxy,
                server: host,
                port,
                enabled: true,
                region,
                country_code: String::new(),
                uuid_or_password: creds,
                sni,
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: default_fp(),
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
                quality_score: 0,
                verified_hf: false,
                verified_claude: false,
                verified_telegram: false,
                verified_youtube: false,
                last_latency_ms: -1,
                source_feed: String::new(),
                pinned: false,
                last_verified_ms: 0,
            }
        }
        "ssh" => {
            let (user, host_port) = main
                .split_once('@')
                .ok_or("SSH missing user:password@host")?;
            let creds = url_decode(user).trim().to_string();
            let (u, p) = creds
                .split_once(':')
                .ok_or("SSH credentials must be user:password")?;
            if u.trim().is_empty() || p.trim().is_empty() {
                return Err("SSH user/password is empty".into());
            }
            let (host, port) = split_host_port_default(host_port, 22);
            let name = if frag.is_empty() {
                format!("SSH {host}")
            } else {
                frag
            };
            let region = infer_region(&format!("{name} {host}"));
            CustomServerNode {
                id: stable_id("ssh", &format!("{host}:{port}:{name}")),
                name,
                protocol: ServerProtocol::Ssh,
                server: host,
                port,
                enabled: true,
                region,
                country_code: String::new(),
                uuid_or_password: format!("{}:{}", u.trim(), p.trim()),
                sni: String::new(),
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: default_fp(),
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
                quality_score: 0,
                verified_hf: false,
                verified_claude: false,
                verified_telegram: false,
                verified_youtube: false,
                last_latency_ms: -1,
                source_feed: String::new(),
                pinned: false,
                last_verified_ms: 0,
            }
        }
        other => return Err(format!("unsupported URI scheme: {other}")),
    };
    node.validate()?;
    Ok(node)
}

pub fn parse_bulk_uris(raw: &str) -> (Vec<CustomServerNode>, Vec<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (Vec::new(), vec!["empty input".into()]);
    }
    let expanded = if !trimmed.contains("://") && trimmed.len() >= 16 {
        decode_base64_flex(trimmed)
            .filter(|s| s.contains("://"))
            .unwrap_or_else(|| trimmed.to_string())
    } else {
        trimmed.to_string()
    };
    let mut nodes = Vec::new();
    let mut errors = Vec::new();
    let mut seen_host_ports: HashSet<String> = HashSet::new();
    for (idx, line) in expanded.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_server_uri(line) {
            Ok(node) => {
                if is_private_or_loopback_host(&node.server) {
                    continue;
                }
                let key = format!("{}:{}", node.server.to_ascii_lowercase(), node.port);
                if seen_host_ports.insert(key) {
                    nodes.push(node);
                }
            }
            Err(err) => errors.push(format!("line {}: {err}", idx + 1)),
        }
    }
    (nodes, errors)
}

pub fn fetch_subscription_nodes(
    url: &str,
    source_id: &str,
    dpi_resistant_only: bool,
) -> Result<Vec<CustomServerNode>, String> {
    if !url.starts_with("https://") {
        return Err("subscription URL must use https://".into());
    }
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(6))
        .timeout(Duration::from_secs(12))
        .user_agent("RoadShield-Desktop/2.1.0")
        .build();
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("fetch failed: {e}"))?;
    let mut bytes = Vec::new();
    resp.into_reader()
        .take(2 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read failed: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    let (parsed, _) = parse_bulk_uris(&text);
    Ok(parsed
        .into_iter()
        .filter(|n| !dpi_resistant_only || is_dpi_resistant(&n.protocol))
        .map(|mut n| {
            n.source_feed = source_id.to_string();
            n
        })
        .collect())
}

/// Round-robin interleaves per-feed candidate lists so a single huge feed (e.g. 5-7k lines)
/// cannot consume the global cap and starve smaller feeds out of discovery.
fn interleave_feed_candidates(
    per_source: Vec<Vec<CustomServerNode>>,
    limit: usize,
) -> Vec<CustomServerNode> {
    let mut candidates: Vec<CustomServerNode> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut idx = 0usize;
    while candidates.len() < limit {
        let mut progressed = false;
        for list in &per_source {
            if let Some(node) = list.get(idx) {
                progressed = true;
                let key = format!("{}:{}", node.server.to_ascii_lowercase(), node.port);
                if seen.insert(key) {
                    candidates.push(node.clone());
                    if candidates.len() >= limit {
                        break;
                    }
                }
            }
        }
        if !progressed {
            break;
        }
        idx += 1;
    }
    candidates
}

/// Fetches curated feeds, filters quarantined/private/malformed entries and returns a broad
/// deduplicated candidate pool for the TLS filter + real-protocol delay scan.
pub fn collect_feed_candidates(
    sources: &[(&str, &str)],
    quarantined_hosts: &HashSet<String>,
    dpi_resistant_only: bool,
    max_total: usize,
) -> (Vec<CustomServerNode>, usize) {
    let limit = max_total.clamp(16, 16000);
    if sources.is_empty() {
        return (Vec::new(), 0);
    }
    let fetched: Vec<Option<Vec<CustomServerNode>>> = {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;
        let slots: Mutex<Vec<Option<Vec<CustomServerNode>>>> =
            Mutex::new((0..sources.len()).map(|_| None).collect());
        let cursor = AtomicUsize::new(0);
        let workers = sources.len().min(8);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let idx = cursor.fetch_add(1, Ordering::Relaxed);
                    let Some((id, url)) = sources.get(idx) else {
                        break;
                    };
                    let result = fetch_subscription_nodes(url, id, dpi_resistant_only).ok();
                    if let Ok(mut guard) = slots.lock() {
                        guard[idx] = result;
                    }
                });
            }
        });
        slots.into_inner().unwrap_or_default()
    };
    let mut per_source: Vec<Vec<CustomServerNode>> = Vec::new();
    let mut fetched_total = 0usize;
    for nodes in fetched.into_iter().flatten() {
        fetched_total += nodes.len();
        let filtered: Vec<CustomServerNode> = nodes
            .into_iter()
            .filter(|node| {
                is_singbox_safe(node)
                    && !quarantined_hosts.contains(&node.server.to_ascii_lowercase())
            })
            .collect();
        if !filtered.is_empty() {
            per_source.push(filtered);
        }
    }
    let candidates = interleave_feed_candidates(per_source, limit);
    (candidates, fetched_total)
}

/// Fetches curated feeds, filters quarantined/private entries, probes TCP/UDP latency in parallel,
/// scores nodes by anti-DPI resilience & RTT, and returns top `max_keep` alive nodes + fetched count.
pub fn discover_and_vet_candidates(
    sources: &[(&str, &str)],
    quarantined_hosts: &HashSet<String>,
    dpi_resistant_only: bool,
    max_keep: usize,
) -> (Vec<CustomServerNode>, usize) {
    let mut candidates: Vec<CustomServerNode> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut fetched_total = 0usize;
    let per_feed_cap = (80 / sources.len().max(1)).clamp(8, 20);
    for (id, url) in sources {
        if candidates.len() >= 96 {
            break;
        }
        let mut added_for_feed = 0usize;
        if let Ok(nodes) = fetch_subscription_nodes(url, id, dpi_resistant_only) {
            fetched_total += nodes.len();
            for node in nodes {
                let host_lc = node.server.to_ascii_lowercase();
                if quarantined_hosts.contains(&host_lc) {
                    continue;
                }
                let key = format!("{host_lc}:{}", node.port);
                if seen.insert(key) {
                    candidates.push(node);
                    added_for_feed += 1;
                }
                if added_for_feed >= per_feed_cap || candidates.len() >= 96 {
                    break;
                }
            }
        }
    }
    if candidates.is_empty() {
        return (Vec::new(), fetched_total);
    }

    let mut alive: Vec<CustomServerNode> = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = candidates
            .into_iter()
            .map(|mut node| {
                scope.spawn(move || {
                    let ping = match node.protocol {
                        ServerProtocol::Wireguard => probe_udp_wg(&node.server, node.port, 1800),
                        ServerProtocol::Hysteria2 | ServerProtocol::Tuic => {
                            probe_udp_quic(&node.server, node.port, 1800)
                        }
                        _ => probe_tcp(&node.server, node.port, 1800),
                    };
                    if ping.reachable {
                        node.last_latency_ms = ping.latency_ms;
                        node.quality_score = score_node(&node, ping.latency_ms);
                        Some(node)
                    } else {
                        None
                    }
                })
            })
            .collect();
        for handle in handles {
            if let Ok(Some(node)) = handle.join() {
                alive.push(node);
            }
        }
    });

    alive.sort_by(|a, b| {
        b.quality_score
            .cmp(&a.quality_score)
            .then_with(|| a.last_latency_ms.cmp(&b.last_latency_ms))
    });
    let limit = max_keep.clamp(1, 20);
    let mut selected: Vec<CustomServerNode> = Vec::new();
    let mut bucket_counts: HashMap<(String, String), usize> = HashMap::new();
    let mut subnet_counts: HashMap<String, usize> = HashMap::new();
    let mut overflow: Vec<CustomServerNode> = Vec::new();
    let subnet_key = |host: &str| -> Option<String> {
        let ip = host.parse::<std::net::Ipv4Addr>().ok()?;
        let o = ip.octets();
        Some(format!("{}.{}.{}", o[0], o[1], o[2]))
    };
    for node in alive {
        let bucket = (node.source_feed.clone(), node.protocol.badge().to_string());
        let b_cnt = *bucket_counts.get(&bucket).unwrap_or(&0);
        let sub_key = subnet_key(&node.server);
        let s_cnt = sub_key
            .as_ref()
            .map(|k| *subnet_counts.get(k).unwrap_or(&0))
            .unwrap_or(0);
        if b_cnt < 2 && s_cnt < 2 && selected.len() < limit {
            bucket_counts.insert(bucket, b_cnt + 1);
            if let Some(k) = sub_key {
                subnet_counts.insert(k, s_cnt + 1);
            }
            selected.push(node);
        } else {
            overflow.push(node);
        }
    }
    for node in overflow {
        if selected.len() >= limit {
            break;
        }
        selected.push(node);
    }
    selected.sort_by(|a, b| {
        b.quality_score
            .cmp(&a.quality_score)
            .then_with(|| a.last_latency_ms.cmp(&b.last_latency_ms))
    });
    (selected, fetched_total)
}

fn build_ephemeral_probe_outbound(node: &CustomServerNode, tag: &str) -> Option<serde_json::Value> {
    use serde_json::{json, Map, Value};
    if !is_singbox_safe(node) {
        return None;
    }
    // Batch scan/vet configs are all-or-nothing: only protocols whose outbounds are
    // strictly validated above are emitted, so one exotic feed node cannot poison the batch.
    if !matches!(
        node.protocol,
        ServerProtocol::VlessReality
            | ServerProtocol::VlessWs
            | ServerProtocol::Trojan
            | ServerProtocol::Anytls
    ) {
        return None;
    }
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
                    "utls": { "enabled": true, "fingerprint": sanitize_utls_fingerprint(&node.fingerprint) },
                    "reality": Value::Object(reality),
                }),
            );
            Some(Value::Object(obj))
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
            Some(json!({
                "type": "vless",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "uuid": node.uuid_or_password,
                "tls": { "enabled": true, "server_name": sni, "utls": { "enabled": true, "fingerprint": sanitize_utls_fingerprint(&node.fingerprint) } },
                "transport": transport
            }))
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
            obj.insert("tls".into(), json!({ "enabled": true, "server_name": if node.sni.is_empty() { node.server.as_str() } else { node.sni.as_str() } }));
            Some(Value::Object(obj))
        }
        ServerProtocol::Tuic => {
            let (uuid, password) = node.uuid_or_password.split_once(':')?;
            let cc = if node.congestion_control.is_empty() {
                "bbr"
            } else {
                node.congestion_control.as_str()
            };
            Some(json!({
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
            }))
        }
        ServerProtocol::Trojan => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("trojan"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(node.server));
            obj.insert("server_port".into(), json!(node.port));
            obj.insert("password".into(), json!(node.uuid_or_password));
            obj.insert("tls".into(), json!({
                "enabled": true,
                "server_name": if node.sni.is_empty() { node.server.as_str() } else { node.sni.as_str() },
                "utls": { "enabled": true, "fingerprint": sanitize_utls_fingerprint(&node.fingerprint) }
            }));
            if !node.ws_path.is_empty() {
                let mut tr = Map::new();
                tr.insert("type".into(), json!("ws"));
                tr.insert("path".into(), json!(node.ws_path));
                if !node.ws_host.is_empty() {
                    tr.insert("headers".into(), json!({ "Host": node.ws_host }));
                }
                obj.insert("transport".into(), Value::Object(tr));
            }
            Some(Value::Object(obj))
        }
        ServerProtocol::Shadowsocks => Some(json!({
            "type": "shadowsocks",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "method": node.ss_method,
            "password": node.uuid_or_password,
        })),
        ServerProtocol::Wireguard => None,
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
            Some(Value::Object(obj))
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
            Some(Value::Object(obj))
        }
        ServerProtocol::Ssh => {
            let (user, pass) = node.uuid_or_password.split_once(':')?;
            Some(json!({
                "type": "ssh",
                "tag": tag,
                "server": node.server,
                "server_port": node.port,
                "user": user.trim(),
                "password": pass.trim(),
            }))
        }
        ServerProtocol::Anytls => Some(json!({
            "type": "anytls",
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
            "password": node.uuid_or_password,
            "idle_session_check_interval": "30s",
            "idle_session_timeout": "30s",
            "min_idle_session": 0,
            "tls": {
                "enabled": true,
                "server_name": if node.sni.is_empty() { node.server.as_str() } else { node.sni.as_str() },
                "utls": { "enabled": true, "fingerprint": sanitize_utls_fingerprint(&node.fingerprint) }
            }
        })),
    }
}

pub fn probe_dns_rfc8484(
    raw_host: &str,
    proxy_port: Option<u16>,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
    timeout_ms: u64,
) -> ServerPing {
    let trimmed = raw_host.trim();
    let timeout = Duration::from_millis(timeout_ms.clamp(800, 6000));
    // RFC 1035 DNS A query for example.com (ID=0x4242)
    const DNS_QUERY: &[u8] = &[
        0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
    ];
    if let Some(rest) = trimmed.strip_prefix("tls://") {
        let (host, port) = split_host_port_default(rest, 853);
        let mut ping = probe_tcp(&host, port, timeout_ms);
        ping.tag = trimmed.to_string();
        if ping.reachable {
            ping.detail = format!("{} мс (DoT)", ping.latency_ms);
        }
        return ping;
    }
    if let Some(rest) = trimmed.strip_prefix("quic://") {
        let (host, port) = split_host_port_default(rest, 853);
        let mut ping = probe_udp_quic(&host, port, timeout_ms);
        ping.tag = trimmed.to_string();
        return ping;
    }
    let clean = trimmed
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let url = if clean.contains('/') {
        format!("https://{clean}")
    } else {
        format!("https://{clean}/dns-query")
    };
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(timeout.min(Duration::from_secs(3)))
        .timeout(timeout);
    if let Some(port) = proxy_port {
        let proxy_url = match (proxy_user, proxy_pass) {
            (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => {
                format!("http://{u}:{p}@127.0.0.1:{port}")
            }
            _ => format!("http://127.0.0.1:{port}"),
        };
        if let Ok(proxy) = ureq::Proxy::new(&proxy_url) {
            builder = builder.proxy(proxy);
        }
    }
    let agent = builder.build();
    let started = Instant::now();
    let resp = agent
        .post(&url)
        .set("Content-Type", "application/dns-message")
        .set("Accept", "application/dns-message")
        .send_bytes(DNS_QUERY);
    let rtt = started.elapsed().as_millis() as i64;
    match resp {
        Ok(r) if r.status() == 200 => {
            let mut body = Vec::new();
            let _ = r.into_reader().take(4096).read_to_end(&mut body);
            let valid =
                body.len() >= 12 && body[0] == 0x42 && body[1] == 0x42 && (body[3] & 0x0f) == 0;
            ServerPing {
                tag: trimmed.to_string(),
                reachable: valid,
                latency_ms: if valid { rtt } else { -1 },
                detail: if valid {
                    format!("{rtt} мс (DoH)")
                } else {
                    "Некорректный DNS-ответ".into()
                },
            }
        }
        Ok(r) if r.status() == 505 => {
            let (host, port) = split_host_port_default(clean, 443);
            let mut ping = probe_tcp(&host, port, timeout_ms);
            ping.tag = trimmed.to_string();
            if ping.reachable {
                ping.detail = format!("{} мс (HTTP/2 DoH)", ping.latency_ms);
            }
            ping
        }
        Ok(r) => ServerPing {
            tag: trimmed.to_string(),
            reachable: false,
            latency_ms: -1,
            detail: format!("HTTP {}", r.status()),
        },
        Err(ureq::Error::Status(505, _)) => {
            let (host, port) = split_host_port_default(clean, 443);
            let mut ping = probe_tcp(&host, port, timeout_ms);
            ping.tag = trimmed.to_string();
            if ping.reachable {
                ping.detail = format!("{} мс (HTTP/2 DoH)", ping.latency_ms);
            }
            ping
        }
        Err(ureq::Error::Status(code, _)) => ServerPing {
            tag: trimmed.to_string(),
            reachable: false,
            latency_ms: -1,
            detail: format!("HTTP {code}"),
        },
        Err(_) => ServerPing {
            tag: trimmed.to_string(),
            reachable: false,
            latency_ms: -1,
            detail: "DoH таймаут".into(),
        },
    }
}

fn http_status_via_local_proxy(port: u16, url: &str) -> (Option<u16>, bool, i64) {
    let Ok(proxy) = ureq::Proxy::new(&format!("http://127.0.0.1:{port}")) else {
        return (None, false, -1);
    };
    let agent = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout_connect(Duration::from_secs(4))
        .timeout(Duration::from_secs(9))
        .redirects(0)
        .user_agent("RoadShield-Desktop/2.1.1")
        .build();
    let started = Instant::now();
    match agent.get(url).call() {
        Ok(resp) => {
            let challenge = resp
                .header("cf-mitigated")
                .map(|v| v.eq_ignore_ascii_case("challenge"))
                .unwrap_or(false);
            (
                Some(resp.status()),
                challenge,
                started.elapsed().as_millis() as i64,
            )
        }
        Err(ureq::Error::Status(code, resp)) => {
            let challenge = resp
                .header("cf-mitigated")
                .map(|v| v.eq_ignore_ascii_case("challenge"))
                .unwrap_or(false);
            (Some(code), challenge, started.elapsed().as_millis() as i64)
        }
        Err(_) => (None, false, -1),
    }
}

/// Filters a broad candidate pool by completing a real TLS handshake with bounded concurrency.
/// Unlike a raw TCP connect, this rejects local-proxy/DPI false positives (every host looks
/// "open" when a transparent proxy accepts the connection). Returns TLS-reachable nodes sorted
/// by handshake latency.
pub fn probe_tls_candidates(
    candidates: &[CustomServerNode],
    timeout_ms: u64,
    max_workers: usize,
) -> Vec<CustomServerNode> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    let workers = max_workers.clamp(16, 512);
    if candidates.is_empty() {
        return Vec::new();
    }
    let alive: Mutex<Vec<CustomServerNode>> = Mutex::new(Vec::new());
    let cursor = AtomicUsize::new(0);
    let timeout = Duration::from_millis(timeout_ms.max(300));
    std::thread::scope(|scope| {
        for _ in 0..workers.min(candidates.len()) {
            scope.spawn(|| loop {
                let idx = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(node) = candidates.get(idx) else {
                    break;
                };
                let sni = if !node.sni.trim().is_empty() {
                    node.sni.trim()
                } else if !node.ws_host.trim().is_empty() {
                    node.ws_host.trim()
                } else {
                    node.server.trim()
                };
                let ips = resolve_ipv4_fast(&node.server, Duration::from_millis(700));
                for ip in ips {
                    let Some(ms) =
                        crate::tls::probe_tls_reachable(&ip.to_string(), node.port, sni, timeout)
                    else {
                        continue;
                    };
                    let mut found = node.clone();
                    let latency = i64::try_from(ms).unwrap_or(i64::MAX).max(1);
                    found.last_latency_ms = latency;
                    found.quality_score = score_node(&found, latency);
                    if let Ok(mut guard) = alive.lock() {
                        guard.push(found);
                    }
                    break;
                }
            });
        }
    });
    let mut alive = alive.into_inner().unwrap_or_default();
    alive.sort_by(|a, b| a.last_latency_ms.cmp(&b.last_latency_ms));
    alive
}

/// Runs a fast real-protocol handshake scan via an ephemeral non-TUN sing-box instance
/// using Clash API `/proxies/<tag>/delay`. Eliminates false TCP-OK results from local proxies/DPI.
pub fn singbox_batch_delay_scan(
    sing_box: &Path,
    workdir: &Path,
    candidates: &[CustomServerNode],
    max_scan: usize,
) -> Vec<CustomServerNode> {
    use serde_json::json;
    let limit = max_scan.clamp(1, 8000);
    let mut active: Vec<(usize, CustomServerNode, serde_json::Value)> = Vec::new();
    for (idx, node) in candidates.iter().take(limit).enumerate() {
        let tag = format!("scan-{idx}");
        if let Some(ob) = build_ephemeral_probe_outbound(node, &tag) {
            active.push((idx, node.clone(), ob));
        }
    }
    if active.is_empty() {
        return Vec::new();
    }
    let clash_port = crate::pick_free_local_port(29255, 29255, 29330);
    let mut in_port = crate::pick_free_local_port(28255, 28255, 28330);
    if in_port == clash_port {
        in_port = crate::pick_free_local_port(in_port.saturating_add(1), 28255, 28330);
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ephemeral_token = format!("rs-{}-{stamp:x}", std::process::id());
    let mut outbounds: Vec<_> = active.iter().map(|(_, _, ob)| ob.clone()).collect();
    outbounds.push(json!({ "type": "direct", "tag": "direct-out" }));
    let cfg = json!({
        "log": { "level": "error" },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_port}"),
                "secret": ephemeral_token
            }
        },
        "dns": {
            "servers": [{ "type": "udp", "tag": "dns-boot", "server": "77.88.8.8" }],
            "final": "dns-boot",
            "strategy": "prefer_ipv4"
        },
        "inbounds": [{
            "type": "mixed",
            "tag": "in-scan",
            "listen": "127.0.0.1",
            "listen_port": in_port,
            "set_system_proxy": false
        }],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-boot",
            "final": "direct-out"
        }
    });
    let tmp_cfg =
        std::env::temp_dir().join(format!("rs-bscan-{}-{stamp}.json", std::process::id()));
    if std::fs::write(&tmp_cfg, cfg.to_string()).is_err() {
        return Vec::new();
    }
    let Ok(mut child) = Command::new(sing_box)
        .arg("run")
        .arg("-D")
        .arg(workdir)
        .arg("-c")
        .arg(&tmp_cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    else {
        let _ = std::fs::remove_file(&tmp_cfg);
        return Vec::new();
    };
    let scan_stderr: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    if let Some(stderr) = child.stderr.take() {
        let sink = std::sync::Arc::clone(&scan_stderr);
        std::thread::spawn(move || {
            use std::io::BufRead;
            let reader = std::io::BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(mut guard) = sink.lock() {
                    guard.push(line);
                    let len = guard.len();
                    if len > 12 {
                        guard.drain(0..len - 12);
                    }
                }
            }
        });
    }
    let api_probe = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(400))
        .timeout(Duration::from_millis(800))
        .build();
    let mut api_ready = false;
    for _ in 0..30 {
        if api_probe
            .get(&format!("http://127.0.0.1:{clash_port}/version"))
            .set("Authorization", &format!("Bearer {ephemeral_token}"))
            .call()
            .is_ok()
        {
            api_ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    if !api_ready {
        let _ = child.kill();
        let _ = child.wait();
        let detail = scan_stderr
            .lock()
            .map(|g| g.join(" | "))
            .unwrap_or_default();
        let _ = std::fs::create_dir_all(crate::app_data_dir());
        let _ = std::fs::write(
            crate::app_data_dir().join("discovery-scan-error.log"),
            format!(
                "api not ready ({} outbounds, clash :{clash_port}, in :{in_port})\n{detail}\nconfig: {}",
                active.len(),
                tmp_cfg.display()
            ),
        );
        let _ = std::fs::remove_file(&tmp_cfg);
        return Vec::new();
    }
    let _ = std::fs::remove_file(crate::app_data_dir().join("discovery-scan-error.log"));

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(2))
        .timeout(Duration::from_millis(4200))
        .build();
    let mut alive: Vec<CustomServerNode> = Vec::new();
    // Moderate concurrency with a slightly longer delay timeout: fragile public nodes need
    // >1s to finish a Reality handshake + probe while dead hosts are dialed in parallel.
    for chunk in active.chunks(96) {
        std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|(idx, node, _)| {
                    let idx = *idx;
                    let mut node = node.clone();
                    let agent = agent.clone();
                    let auth = ephemeral_token.clone();
                    scope.spawn(move || {
                        let tag = format!("scan-{idx}");
                        let url = format!(
                            "http://127.0.0.1:{clash_port}/proxies/{tag}/delay?timeout=3000&url=https%3A%2F%2Fdetectportal.firefox.com%2Fcanonical.html"
                        );
                        let resp = agent
                            .get(&url)
                            .set("Authorization", &format!("Bearer {auth}"))
                            .call()
                            .ok()?;
                        let body = resp.into_string().ok()?;
                        let v: serde_json::Value = serde_json::from_str(&body).ok()?;
                        let delay = v.get("delay").and_then(|d| d.as_i64())?;
                        if delay > 0 {
                            node.last_latency_ms = delay;
                            node.quality_score = score_node(&node, delay);
                            Some(node)
                        } else {
                            None
                        }
                    })
                })
                .collect();
            for handle in handles {
                if let Ok(Some(node)) = handle.join() {
                    alive.push(node);
                }
            }
        });
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&tmp_cfg);
    alive.sort_by(|a, b| {
        b.quality_score
            .cmp(&a.quality_score)
            .then_with(|| a.last_latency_ms.cmp(&b.last_latency_ms))
    });
    alive
}

/// Deep-vets up to 16 candidate servers using an ephemeral non-TUN sing-box instance against
/// Hugging Face, Claude, Telegram, and YouTube. Returns `(vetted_nodes, dirty_claude_hosts)`.
pub fn deep_vet_with_singbox(
    sing_box: &Path,
    workdir: &Path,
    candidates: &[CustomServerNode],
) -> Result<(Vec<CustomServerNode>, Vec<String>), String> {
    use serde_json::json;
    // Pick a block of 16 consecutive free local ports so concurrent vet/discovery runs
    // cannot collide on fixed ports.
    let mut base_port: u16 = 18200;
    'pick_base: for candidate in (18200u16..=30000).step_by(16) {
        let mut probes = Vec::with_capacity(16);
        for offset in 0..16u16 {
            match std::net::TcpListener::bind(("127.0.0.1", candidate + offset)) {
                Ok(listener) => probes.push(listener),
                Err(_) => continue 'pick_base,
            }
        }
        drop(probes);
        base_port = candidate;
        break;
    }
    let mut active: Vec<(usize, CustomServerNode, serde_json::Value)> = Vec::new();
    for (idx, node) in candidates.iter().take(16).enumerate() {
        let tag = format!("vet-{idx}");
        if let Some(ob) = build_ephemeral_probe_outbound(node, &tag) {
            active.push((idx, node.clone(), ob));
        }
    }
    if active.is_empty() {
        return Ok((candidates.to_vec(), Vec::new()));
    }
    let inbounds: Vec<_> = active
        .iter()
        .enumerate()
        .map(|(slot, _)| {
            json!({
                "type": "mixed",
                "tag": format!("in-{slot}"),
                "listen": "127.0.0.1",
                "listen_port": base_port + slot as u16,
                "set_system_proxy": false
            })
        })
        .collect();
    let mut outbounds: Vec<_> = active.iter().map(|(_, _, ob)| ob.clone()).collect();
    outbounds.push(json!({ "type": "direct", "tag": "direct-out" }));
    let rules: Vec<_> = active
        .iter()
        .enumerate()
        .map(|(slot, (idx, _, _))| {
            json!({
                "inbound": [format!("in-{slot}")],
                "outbound": format!("vet-{idx}")
            })
        })
        .collect();
    let cfg = json!({
        "log": { "level": "error" },
        "dns": { "servers": [{ "type": "udp", "tag": "dns-direct", "server": "77.88.8.8" }], "final": "dns-direct" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-direct",
            "rules": rules,
            "final": "direct-out"
        }
    });
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_cfg = std::env::temp_dir().join(format!("rs-vet-{}-{stamp}.json", std::process::id()));
    std::fs::write(
        &tmp_cfg,
        serde_json::to_string(&cfg).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("failed to write vet config: {e}"))?;

    let mut child = Command::new(sing_box)
        .arg("run")
        .arg("-D")
        .arg(workdir)
        .arg("-c")
        .arg(&tmp_cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp_cfg);
            format!("failed to start sing-box vet: {e}")
        })?;
    for _ in 0..30 {
        let ready = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], base_port)),
            Duration::from_millis(300),
        )
        .is_ok();
        if ready {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    let mut vetted: Vec<CustomServerNode> = Vec::new();
    let mut dirty_hosts: Vec<String> = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = active
            .into_iter()
            .enumerate()
            .map(|(slot, (_, mut node, _))| {
                let port = base_port + slot as u16;
                scope.spawn(move || {
                    let (hf_code, _, hf_ms) =
                        http_status_via_local_proxy(port, "https://huggingface.co/");
                    let (cl_code, cl_challenge, _) =
                        http_status_via_local_proxy(port, "https://claude.ai/");
                    let (tg_code, _, _) =
                        http_status_via_local_proxy(port, "https://api.telegram.org/");
                    let (yt_code, _, _) =
                        http_status_via_local_proxy(port, "https://www.youtube.com/");
                    node.verified_hf = matches!(hf_code, Some(200 | 301 | 302 | 307));
                    let claude_dirty = matches!(cl_code, Some(403 | 451)) || cl_challenge;
                    node.verified_claude =
                        !claude_dirty && matches!(cl_code, Some(200 | 301 | 302 | 401));
                    node.verified_telegram = matches!(tg_code, Some(200 | 301 | 302 | 404));
                    node.verified_youtube = matches!(yt_code, Some(200 | 301 | 302));
                    let any_ok = node.verified_hf
                        || node.verified_claude
                        || node.verified_telegram
                        || node.verified_youtube;
                    if hf_ms > 0 {
                        node.last_latency_ms = hf_ms;
                    } else if !any_ok {
                        node.last_latency_ms = -1;
                    }
                    node.quality_score = if any_ok {
                        score_node(&node, node.last_latency_ms)
                    } else {
                        0
                    };
                    (node, claude_dirty)
                })
            })
            .collect();
        for handle in handles {
            if let Ok((node, claude_dirty)) = handle.join() {
                if claude_dirty {
                    dirty_hosts.push(node.server.clone());
                }
                vetted.push(node);
            }
        }
    });

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&tmp_cfg);

    vetted.sort_by(|a, b| {
        let a_all = a.verified_hf && a.verified_claude && a.verified_telegram && a.verified_youtube;
        let b_all = b.verified_hf && b.verified_claude && b.verified_telegram && b.verified_youtube;
        b_all
            .cmp(&a_all)
            .then_with(|| b.quality_score.cmp(&a.quality_score))
            .then_with(|| a.last_latency_ms.cmp(&b.last_latency_ms))
    });
    Ok((vetted, dirty_hosts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reality_hy2_trojan_ss_and_wg() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let reality = parse_server_uri(&format!(
            "vless://{test_id}@example.com:443?security=reality&sni=www.microsoft.com&pbk=TESTKEY&sid=aa&flow=xtls-rprx-vision#NL%20Node"
        ))
        .expect("reality");
        assert_eq!(reality.protocol, ServerProtocol::VlessReality);
        assert_eq!(reality.name, "NL Node");
        assert_eq!(reality.sni, "www.microsoft.com");

        let hy2 = parse_server_uri(
            "hy2://pw@hy.example.com:8443?obfs=salamander&obfs-password=op#DE%20HY2",
        )
        .expect("hy2");
        assert_eq!(hy2.protocol, ServerProtocol::Hysteria2);
        assert_eq!(hy2.obfs_type, "salamander");

        let trojan = parse_server_uri("trojan://pw@tr.example.com:443?type=ws&path=%2Fws#FI")
            .expect("trojan");
        assert_eq!(trojan.protocol, ServerProtocol::Trojan);
        assert_eq!(trojan.ws_path, "/ws");

        let creds = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:ss-pass");
        let ss = parse_server_uri(&format!("ss://{creds}@ss.example.com:8388#SG")).expect("ss");
        assert_eq!(ss.protocol, ServerProtocol::Shadowsocks);
        assert_eq!(ss.ss_method, "aes-256-gcm");

        let wg = parse_server_uri(
            "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@198.51.100.5:51820?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&address=10.0.0.2/32&reserved=1,2,3#WG",
        )
        .expect("wg");
        assert_eq!(wg.protocol, ServerProtocol::Wireguard);
        assert_eq!(wg.wg_reserved, vec![1, 2, 3]);
    }

    #[test]
    fn parses_bulk_base64_and_rejects_bad_lines() {
        let raw =
            "hy2://p1@one.example.com:443#One\ninvalid://bad\ntrojan://p2@two.example.com:443#Two";
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        let (nodes, errors) = parse_bulk_uris(&encoded);
        assert_eq!(nodes.len(), 2);
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn scorer_loopback_filter_and_dedup_work() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let bulk = format!(
            "vless://{test_id}@127.0.0.1:443?security=reality&sni=www.microsoft.com&pbk=KEY1#Loopback\n\
             vless://{test_id}@198.51.100.10:443?security=reality&sni=www.microsoft.com&pbk=KEY2&flow=xtls-rprx-vision#DE%20One\n\
             vless://{test_id}@198.51.100.10:443?security=reality&sni=www.microsoft.com&pbk=KEY3#DE%20Dup\n\
             hy2://pass@198.51.100.20:443?sni=example.com#NL%20Hy2"
        );
        let (nodes, _) = parse_bulk_uris(&bulk);
        assert_eq!(nodes.len(), 2);
        let reality = nodes
            .iter()
            .find(|n| n.protocol == ServerProtocol::VlessReality)
            .expect("reality");
        assert_eq!(reality.region, "DE");
        assert!(is_dpi_resistant(&ServerProtocol::VlessReality));
        assert!(!is_dpi_resistant(&ServerProtocol::Shadowsocks));
        let score = score_node(reality, 60);
        assert_eq!(tier_for_score(score), "S");
        assert!(!clean_catalog().subscriptions.is_empty());
    }

    #[test]
    fn sanitizes_utls_fingerprint_and_parses_grpc_and_tuic() {
        assert_eq!(sanitize_utls_fingerprint("qq"), "chrome");
        assert_eq!(sanitize_utls_fingerprint("firefox"), "chrome");
        assert_eq!(sanitize_utls_fingerprint("random"), "chrome");
        assert_eq!(sanitize_utls_fingerprint("safari"), "safari");
        assert_eq!(sanitize_utls_fingerprint("android"), "android");

        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let grpc = parse_server_uri(&format!(
            "vless://{test_id}@198.51.100.30:443?security=reality&type=grpc&serviceName=tun&sni=www.cloudflare.com&pbk=KEYG&fp=qq&flow=xtls-rprx-vision#DE%20gRPC"
        ))
        .expect("grpc reality");
        assert_eq!(grpc.protocol, ServerProtocol::VlessReality);
        assert_eq!(grpc.grpc_service_name, "tun");
        assert_eq!(grpc.fingerprint, "chrome");
        assert!(grpc.flow.is_empty());

        let tuic = parse_server_uri(&format!(
            "tuic://{test_id}:secretpw@198.51.100.40:443?sni=tuic.example.com&congestion_control=bbr#NL%20TUIC"
        ))
        .expect("tuic");
        assert_eq!(tuic.protocol, ServerProtocol::Tuic);
        assert_eq!(tuic.region, "NL");
        assert_eq!(tuic.congestion_control, "bbr");
        assert!(is_dpi_resistant(&ServerProtocol::Tuic));
    }

    #[test]
    fn parses_socks_http_ssh_and_httpupgrade_and_catalog_has_train_feeds() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let socks =
            parse_server_uri("socks5://alice:s3cr3t@198.51.100.51:1080#FI%20SOCKS").expect("socks");
        assert_eq!(socks.protocol, ServerProtocol::Socks5);
        assert_eq!(socks.region, "FI");

        let https_p = parse_server_uri("https-proxy://bob:pw1@198.51.100.52:443#NL%20HTTPS")
            .expect("https proxy");
        assert_eq!(https_p.protocol, ServerProtocol::HttpProxy);
        assert_eq!(https_p.sni, "198.51.100.52");
        assert!(parse_server_uri("https://example.com/page").is_err());

        let ssh = parse_server_uri("ssh://tunnel:pw99@198.51.100.53:22#DE%20SSH").expect("ssh");
        assert_eq!(ssh.protocol, ServerProtocol::Ssh);
        assert!(is_dpi_resistant(&ServerProtocol::Ssh));

        let hu = parse_server_uri(&format!(
            "vless://{test_id}@198.51.100.54:443?security=tls&type=httpupgrade&path=/up&host=cdn.example.com&sni=cdn.example.com#HU"
        ))
        .expect("httpupgrade");
        assert_eq!(hu.protocol, ServerProtocol::VlessWs);
        assert!(hu.http_upgrade);

        let cat = clean_catalog();
        assert!(cat
            .subscriptions
            .iter()
            .any(|s| s.id == "igareck-white-cidr"));
        assert!(cat
            .subscriptions
            .iter()
            .any(|s| s.id == "aviamasters-verified"));
        assert!(cat.subscriptions.iter().any(|s| s.id == "flarefeed-trojan"));
        assert!(cat.smart_dns.iter().any(|d| d.host == "dns.comss.one"));
        assert!(cat
            .smart_dns
            .iter()
            .any(|d| d.host == "tls://dns.malw.link:853"));
        assert!(cat
            .smart_dns
            .iter()
            .any(|d| d.host == "doh.libredns.gr/noads"));
    }

    #[test]
    fn quic_probe_packet_matches_rfc9000_version_negotiation_trigger() {
        let pkt = build_quic_probe_packet();
        assert_eq!(pkt.len(), 1200);
        assert_eq!(pkt[0], 0xC0);
        assert_eq!(&pkt[1..5], &[0, 0, 0, 0]);
        assert_eq!(pkt[5], 8);
        assert_eq!(pkt[14], 8);
    }

    #[test]
    fn singbox_safe_guard_rejects_malformed_nodes() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let good_pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let good = parse_server_uri(&format!(
            "vless://{test_id}@198.51.100.10:443?security=reality&sni=www.microsoft.com&pbk={good_pbk}&flow=xtls-rprx-vision#OK"
        ))
        .expect("valid reality node");
        assert!(is_singbox_safe(&good));
        assert!(is_valid_reality_pubkey(&format!("{good_pbk}=")));
        assert!(!is_valid_reality_pubkey("short"));
        assert!(is_valid_uuid(&test_id));
        assert!(is_valid_uuid(&test_id.replace('-', "")));
        assert!(!is_valid_uuid("not-a-uuid"));
        assert!(is_valid_ws_path("/ws?ed=2048"));
        assert!(!is_valid_ws_path("/ws%zz"));
        assert!(!is_valid_ws_path("/ws%"));

        let mut poisoned = good.clone();
        poisoned.public_key = String::new();
        assert!(!is_singbox_safe(&poisoned));
        let mut bad_path = good;
        bad_path.protocol = ServerProtocol::VlessWs;
        bad_path.ws_path = "/ws%..".into();
        assert!(!is_singbox_safe(&bad_path));
    }

    #[test]
    fn interleave_feed_candidates_is_fair_across_feeds() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let make = |host: &str| {
            parse_server_uri(&format!(
                "vless://{test_id}@{host}:443?security=reality&sni=www.microsoft.com&pbk={pbk}&flow=xtls-rprx-vision#N"
            ))
            .expect("node")
        };
        let huge: Vec<CustomServerNode> = (0..10)
            .map(|i| make(&format!("198.51.100.{}", i + 1)))
            .collect();
        let small = vec![make("203.0.113.7")];
        let out = interleave_feed_candidates(vec![huge, small.clone(), small], 4);
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].server, "198.51.100.1");
        assert_eq!(out[1].server, "203.0.113.7");
        assert_eq!(out[2].server, "198.51.100.2");
        // Duplicate host:port entries from another feed are deduplicated.
        assert_eq!(out[3].server, "198.51.100.3");
    }

    #[test]
    fn parses_anytls_uri_and_marks_it_dpi_resistant() {
        let node = parse_server_uri(
            "anytls://any-pass-123@198.51.100.88:443?sni=any.example.com&fp=firefox#NL%20AnyTLS",
        )
        .expect("anytls");
        assert_eq!(node.protocol, ServerProtocol::Anytls);
        assert_eq!(node.uuid_or_password, "any-pass-123");
        assert_eq!(node.sni, "any.example.com");
        assert_eq!(node.fingerprint, "chrome");
        assert_eq!(node.region, "NL");
        assert!(is_singbox_safe(&node));
        assert!(is_dpi_resistant(&ServerProtocol::Anytls));
        assert_eq!(ServerProtocol::Anytls.badge(), "ANYTLS");
        let json = serde_json::to_value(&node).expect("serialize");
        assert_eq!(json["protocol"], serde_json::json!("anytls"));
    }
}
