//! Curated clean regional ProxyIP relays, Cloudflare edge IP scanner, custom server URI
//! parser (VLESS Reality/WS, Hysteria2, Trojan, Shadowsocks, WireGuard/AWG), and parallel
//! latency prober for RoadShield Desktop. Uses only std + base64 + sha2 + serde (no new crates).

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerProtocol {
    VlessReality,
    VlessWs,
    Hysteria2,
    Trojan,
    Shadowsocks,
    Wireguard,
}

impl ServerProtocol {
    pub fn badge(&self) -> &'static str {
        match self {
            Self::VlessReality => "REALITY",
            Self::VlessWs => "WS+TLS",
            Self::Hysteria2 => "HY2",
            Self::Trojan => "TROJAN",
            Self::Shadowsocks => "SS",
            Self::Wireguard => "WG",
        }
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
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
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
            || self.server.chars().any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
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
        }
        Ok(())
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
pub struct CleanCatalog {
    pub relays: Vec<CleanRelayPreset>,
    pub edge_ips: Vec<&'static str>,
    pub smart_dns: Vec<SmartDnsPreset>,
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
        host: "dns.google",
        title: "Google DoH",
        description: "Стабильный глобальный DoH",
    },
    SmartDnsPreset {
        host: "1.1.1.1",
        title: "Cloudflare DoH",
        description: "Быстрый anycast DNS",
    },
    SmartDnsPreset {
        host: "dns.quad9.net",
        title: "Quad9 DoH",
        description: "Фильтрация вредоносных доменов",
    },
    SmartDnsPreset {
        host: "dns.adguard-dns.com",
        title: "AdGuard DoH",
        description: "Блокировка рекламы и трекеров",
    },
    SmartDnsPreset {
        host: "freedns.controld.com",
        title: "ControlD DoH",
        description: "Чистый резервный резолвер",
    },
];

pub fn find_relay(id: &str) -> Option<&'static CleanRelayPreset> {
    CLEAN_RELAYS.iter().find(|r| r.id == id)
}

pub fn clean_catalog() -> CleanCatalog {
    CleanCatalog {
        relays: CLEAN_RELAYS.to_vec(),
        edge_ips: CLEAN_CLOUDFLARE_EDGE_IPS.to_vec(),
        smart_dns: CLEAN_SMART_DNS_PRESETS.to_vec(),
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ServerPing {
    pub tag: String,
    pub reachable: bool,
    pub latency_ms: i64,
    pub detail: String,
}

pub fn probe_tcp(host: &str, port: u16, timeout_ms: u64) -> ServerPing {
    let target = format!("{host}:{port}");
    let addr: Option<SocketAddr> = target
        .to_socket_addrs()
        .ok()
        .and_then(|mut iter| iter.next());
    let Some(addr) = addr else {
        return ServerPing {
            tag: target,
            reachable: false,
            latency_ms: -1,
            detail: "DNS error".into(),
        };
    };
    let started = Instant::now();
    match TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms.clamp(300, 4000))) {
        Ok(stream) => {
            let rtt = started.elapsed().as_millis() as i64;
            drop(stream);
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
            detail: "timeout".into(),
        },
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
    let mut tasks: Vec<(String, String, u16, bool)> = Vec::new();
    if !warp_server.trim().is_empty() && !warp_server.contains('<') {
        tasks.push(("warp-amnezia-out".into(), warp_server.to_string(), warp_port.max(1), true));
    }
    if !worker_server.trim().is_empty() && !worker_server.contains('<') {
        tasks.push(("cf-worker-vless-out".into(), worker_server.to_string(), 443, false));
    }
    for relay in CLEAN_RELAYS {
        let (host, port) = split_host_port_default(relay.proxy_ip, 443);
        tasks.push((relay.outbound_tag.into(), host, port, false));
    }
    for node in custom_servers {
        let is_udp = matches!(node.protocol, ServerProtocol::Hysteria2 | ServerProtocol::Wireguard);
        tasks.push((node.outbound_tag(), node.server.clone(), node.port, is_udp));
    }
    let mut results = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = tasks
            .into_iter()
            .map(|(tag, host, port, is_udp)| {
                scope.spawn(move || {
                    let mut ping = if is_udp {
                        probe_udp_wg(&host, port, 1800)
                    } else {
                        probe_tcp(&host, port, 2000)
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
    let bytes = base64::engine::general_purpose::STANDARD.decode(padded).ok()?;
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
    for pair in query.split('&') {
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
            let name = if frag.is_empty() { format!("VLESS {host}") } else { frag };
            let security = params.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let pbk = params.get("pbk").cloned().unwrap_or_default();
            let sni = params
                .get("sni")
                .or_else(|| params.get("host"))
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let fp = params.get("fp").cloned().filter(|s| !s.is_empty()).unwrap_or_else(default_fp);
            let id = stable_id("vless", &format!("{host}:{port}:{name}:{pbk}"));
            if security == "reality" || !pbk.is_empty() {
                CustomServerNode {
                    id,
                    name,
                    protocol: ServerProtocol::VlessReality,
                    server: host,
                    port,
                    enabled: true,
                    region: String::new(),
                    uuid_or_password: uuid,
                    sni,
                    flow: params.get("flow").cloned().unwrap_or_default(),
                    public_key: pbk,
                    short_id: params.get("sid").cloned().unwrap_or_default(),
                    fingerprint: fp,
                    ws_path: String::new(),
                    ws_host: String::new(),
                    obfs_type: String::new(),
                    obfs_password: String::new(),
                    ss_method: String::new(),
                    wg_private_key: String::new(),
                    wg_peer_public_key: String::new(),
                    wg_address_v4: String::new(),
                    wg_address_v6: String::new(),
                    wg_reserved: Vec::new(),
                    jc: None,
                    jmin: None,
                    jmax: None,
                }
            } else {
                let raw_path = params.get("path").cloned().unwrap_or_else(|| "/".into());
                let ws_path = if raw_path.starts_with('/') { raw_path } else { format!("/{raw_path}") };
                let ws_host = params.get("host").cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| sni.clone());
                CustomServerNode {
                    id,
                    name,
                    protocol: ServerProtocol::VlessWs,
                    server: host,
                    port,
                    enabled: true,
                    region: String::new(),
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
                    ss_method: String::new(),
                    wg_private_key: String::new(),
                    wg_peer_public_key: String::new(),
                    wg_address_v4: String::new(),
                    wg_address_v6: String::new(),
                    wg_reserved: Vec::new(),
                    jc: None,
                    jmin: None,
                    jmax: None,
                }
            }
        }
        "hysteria2" | "hy2" => {
            let (user, host_port) = main.split_once('@').ok_or("Hysteria2 missing password@host")?;
            let password = url_decode(user).trim().to_string();
            let (host, port) = split_host_port_default(host_port, 443);
            let name = if frag.is_empty() { format!("HY2 {host}") } else { frag };
            let sni = params.get("sni").cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| host.clone());
            CustomServerNode {
                id: stable_id("hy2", &format!("{host}:{port}:{name}")),
                name,
                protocol: ServerProtocol::Hysteria2,
                server: host,
                port,
                enabled: true,
                region: String::new(),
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
                ss_method: String::new(),
                wg_private_key: String::new(),
                wg_peer_public_key: String::new(),
                wg_address_v4: String::new(),
                wg_address_v6: String::new(),
                wg_reserved: Vec::new(),
                jc: None,
                jmin: None,
                jmax: None,
            }
        }
        "trojan" => {
            let (user, host_port) = main.split_once('@').ok_or("Trojan missing password@host")?;
            let password = url_decode(user).trim().to_string();
            let (host, port) = split_host_port_default(host_port, 443);
            let name = if frag.is_empty() { format!("Trojan {host}") } else { frag };
            let sni = params
                .get("sni")
                .or_else(|| params.get("peer"))
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let ws_path = if params.get("type").map(|s| s.eq_ignore_ascii_case("ws")).unwrap_or(false) {
                params.get("path").cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| "/".into())
            } else {
                String::new()
            };
            CustomServerNode {
                id: stable_id("trojan", &format!("{host}:{port}:{name}:{ws_path}")),
                name,
                protocol: ServerProtocol::Trojan,
                server: host,
                port,
                enabled: true,
                region: String::new(),
                uuid_or_password: password,
                sni,
                flow: String::new(),
                public_key: String::new(),
                short_id: String::new(),
                fingerprint: params.get("fp").cloned().filter(|s| !s.is_empty()).unwrap_or_else(default_fp),
                ws_path,
                ws_host: params.get("host").cloned().unwrap_or_default(),
                obfs_type: String::new(),
                obfs_password: String::new(),
                ss_method: String::new(),
                wg_private_key: String::new(),
                wg_peer_public_key: String::new(),
                wg_address_v4: String::new(),
                wg_address_v6: String::new(),
                wg_reserved: Vec::new(),
                jc: None,
                jmin: None,
                jmax: None,
            }
        }
        "ss" => {
            let (method, password, host, port) = if let Some((user, host_port)) = main.split_once('@') {
                let decoded = if user.contains(':') {
                    url_decode(user)
                } else {
                    decode_base64_flex(&url_decode(user)).ok_or("invalid Shadowsocks base64 userinfo")?
                };
                let (m, p) = decoded.split_once(':').ok_or("invalid Shadowsocks method:password")?;
                let (h, port) = split_host_port_default(host_port, 0);
                (m.to_string(), p.to_string(), h, port)
            } else {
                let decoded = decode_base64_flex(main).ok_or("invalid legacy Shadowsocks URI")?;
                let (creds, host_port) = decoded.rsplit_once('@').ok_or("invalid legacy Shadowsocks URI")?;
                let (m, p) = creds.split_once(':').ok_or("invalid Shadowsocks method:password")?;
                let (h, port) = split_host_port_default(host_port, 0);
                (m.to_string(), p.to_string(), h, port)
            };
            let name = if frag.is_empty() { format!("SS {host}") } else { frag };
            CustomServerNode {
                id: stable_id("ss", &format!("{host}:{port}:{method}:{name}")),
                name,
                protocol: ServerProtocol::Shadowsocks,
                server: host,
                port,
                enabled: true,
                region: String::new(),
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
                ss_method: method,
                wg_private_key: String::new(),
                wg_peer_public_key: String::new(),
                wg_address_v4: String::new(),
                wg_address_v6: String::new(),
                wg_reserved: Vec::new(),
                jc: None,
                jmin: None,
                jmax: None,
            }
        }
        "wireguard" | "wg" => {
            let (user, host_port) = main.split_once('@').ok_or("WireGuard missing private_key@host")?;
            let private_key = url_decode(user).trim().to_string();
            let (host, port) = split_host_port_default(host_port, 51820);
            let peer_pub = params.get("publickey").cloned().unwrap_or_default();
            let addresses: Vec<String> = params
                .get("address")
                .map(|s| s.split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect())
                .unwrap_or_default();
            let v4 = addresses.iter().find(|a| !a.contains(':')).cloned().unwrap_or_default();
            let v6 = addresses.iter().find(|a| a.contains(':')).cloned().unwrap_or_default();
            let reserved: Vec<u8> = params
                .get("reserved")
                .map(|s| s.split(',').filter_map(|v| v.trim().parse::<u8>().ok()).take(3).collect())
                .unwrap_or_default();
            let name = if frag.is_empty() { format!("WG {host}") } else { frag };
            CustomServerNode {
                id: stable_id("wg", &format!("{host}:{port}:{name}")),
                name,
                protocol: ServerProtocol::Wireguard,
                server: host,
                port,
                enabled: true,
                region: String::new(),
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
                ss_method: String::new(),
                wg_private_key: private_key,
                wg_peer_public_key: peer_pub,
                wg_address_v4: v4,
                wg_address_v6: v6,
                wg_reserved: if reserved.len() == 3 { reserved } else { Vec::new() },
                jc: params.get("jc").and_then(|s| s.parse().ok()),
                jmin: params.get("jmin").and_then(|s| s.parse().ok()),
                jmax: params.get("jmax").and_then(|s| s.parse().ok()),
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
    for (idx, line) in expanded.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_server_uri(line) {
            Ok(node) => nodes.push(node),
            Err(err) => errors.push(format!("line {}: {err}", idx + 1)),
        }
    }
    (nodes, errors)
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

        let hy2 = parse_server_uri("hy2://pw@hy.example.com:8443?obfs=salamander&obfs-password=op#DE%20HY2").expect("hy2");
        assert_eq!(hy2.protocol, ServerProtocol::Hysteria2);
        assert_eq!(hy2.obfs_type, "salamander");

        let trojan = parse_server_uri("trojan://pw@tr.example.com:443?type=ws&path=%2Fws#FI").expect("trojan");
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
        let raw = "hy2://p1@one.example.com:443#One\ninvalid://bad\ntrojan://p2@two.example.com:443#Two";
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        let (nodes, errors) = parse_bulk_uris(&encoded);
        assert_eq!(nodes.len(), 2);
        assert_eq!(errors.len(), 1);
    }
}
