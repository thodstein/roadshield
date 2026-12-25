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
pub const DIRECT_TLDS: &[&str] = &[".ru", ".xn--p1ai", ".su", ".by"];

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
}

fn default_true() -> bool {
    true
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
            data_saver_enabled: true,
            ai_guard_openai: true,
            ai_guard_gemini: true,
            custom_proxy_domains: vec![],
            custom_direct_domains: vec![],
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.youtube_channel != "warp-amnezia-out" && self.youtube_channel != "direct-out" {
            problems.push("youtube-out must be warp-amnezia-out or direct-out (never Cloudflare Worker)".into());
        }
        for domain in self.custom_proxy_domains.iter().chain(self.custom_direct_domains.iter()) {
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
        if self.worker_server.contains(['?', '#', '/', ' ']) || self.worker_domain.contains(['?', '#', '/', ' ']) {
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
            vec![domain_part(CLAUDE_DOMAINS), rule_set_part(&["rs-anthropic"])],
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
            vec![domain_part(GOOGLE_AI_DOMAINS), rule_set_part(&["rs-google-ai"])],
        ),
        logical_or(
            "youtube-out",
            vec![domain_part(YOUTUBE_DOMAINS), rule_set_part(&["rs-youtube"])],
        ),
    ];
    if p.data_saver_enabled {
        route_rules.insert(3, json!({ "rule_set": ["rs-ads-block"], "action": "reject" }));
    }
    if !p.custom_direct_domains.is_empty() {
        route_rules.push(json!({ "domain_suffix": p.custom_direct_domains, "outbound": direct_tag }));
    }
    if !p.custom_proxy_domains.is_empty() {
        route_rules.push(json!({ "domain_suffix": p.custom_proxy_domains, "outbound": primary_tag }));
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
        dns_rules.push(json!({ "rule_set": ["rs-ads-block"], "server": "dns-block", "disable_cache": true }));
    }
    dns_rules.push(json!({ "domain_suffix": DIRECT_TLDS, "server": "dns-direct" }));
    dns_rules.push(json!({ "domain_suffix": dns_proxy_domains, "server": "dns-proxy" }));
    if !p.custom_direct_domains.is_empty() {
        dns_rules.push(json!({ "domain_suffix": p.custom_direct_domains, "server": "dns-direct" }));
    }

    let mut ai_general_outbounds: Vec<Value> = vec![
        json!(primary_tag),
        json!(warp_tag),
        json!(worker_tag),
    ];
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
    let route_final = if p.full_tunnel_mode { primary_tag } else { direct_tag };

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

    Ok(config)
}

/// Generates the sing-box config and migrates it to the current sing-box schema used at runtime.
pub fn generate_runtime_config(p: &ProfileInput) -> Result<String, String> {
    let legacy = generate_config(p)?;
    let value: Value = serde_json::from_str(&legacy).map_err(|e| e.to_string())?;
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
            data_saver_enabled: true,
            ai_guard_openai: true,
            ai_guard_gemini: true,
            custom_proxy_domains: vec![],
            custom_direct_domains: vec![],
        }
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
                        .map(|list| list.iter().any(|v| v == "Telegram.exe" || v == "Antigravity.exe"))
                        .unwrap_or(false)
            })
        };
        assert!(find("telegram-out"));
        assert!(find("ai-general-out"));

        let has_proxy_process = rules.iter().any(|rule| {
            rule["process_name"].as_array().map(|l| l.iter().any(|v| v == "antigravity-cli.exe")).unwrap_or(false)
                && rule["outbound"] == "primary-auto-out"
        });
        let has_direct_process = rules.iter().any(|rule| {
            rule["process_name"].as_array().map(|l| l.iter().any(|v| v == "bank-client.exe")).unwrap_or(false)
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
        assert!(rules.iter().any(|r| r["protocol"] == "dns" && r["action"] == "hijack-dns"));
        for rule in rules.iter().filter(|r| r["type"] == "logical") {
            assert_eq!(rule["mode"], "or");
            for part in rule["rules"].as_array().unwrap() {
                assert_eq!(part.as_object().unwrap().len(), 1, "nested rule must contain one matcher family");
            }
        }
        let flat_process_rules_ok = rules
            .iter()
            .filter(|r| r.get("process_name").is_some())
            .all(|r| r.get("domain_suffix").is_none() && r.get("ip_cidr").is_none() && r.get("rule_set").is_none());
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
        let legacy = parse(&test_profile());
        let runtime_text = generate_runtime_config(&test_profile()).expect("runtime config");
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
        assert_eq!(by_tag("claude-out")["default"], "cf-worker-vless-out");
        assert_eq!(
            by_tag("primary-auto-out")["outbounds"],
            json!(["warp-amnezia-out", "cf-worker-vless-out"])
        );
        assert_eq!(cfg["route"]["final"], "direct-out");
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-bootstrap");
        assert_eq!(cfg["inbounds"], legacy["inbounds"]);
        assert_eq!(cfg["route"]["rule_set"], legacy["route"]["rule_set"]);
        assert_eq!(cfg["route"]["rules"], legacy["route"]["rules"]);
        assert_eq!(cfg["experimental"], legacy["experimental"]);
        assert_eq!(cfg["log"], legacy["log"]);

        let servers = cfg["dns"]["servers"].as_array().expect("dns servers");
        assert_eq!(servers.len(), 4);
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
        assert!(servers.iter().all(|s| s.get("detour").and_then(Value::as_str) != Some("direct-out")));
        let proxy = server("dns-proxy");
        assert_eq!(proxy["type"], "https");
        assert_eq!(proxy["server"], "1.1.1.1");
        assert_eq!(proxy["path"], "/dns-query");
        assert_eq!(proxy["domain_resolver"], "dns-bootstrap");
        assert_eq!(proxy["detour"], "primary-auto-out");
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
        assert_eq!(cfg["dns"]["strategy"], "prefer_ipv4");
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
        let text = generate_runtime_config(&ProfileInput::default()).expect("preview config");
        let cfg: Value = serde_json::from_str(&text).expect("preview json");
        assert!(cfg["endpoints"].is_array());
        assert!(cfg["outbounds"]
            .as_array()
            .expect("outbounds")
            .iter()
            .all(|o| o["type"] != "wireguard"));
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-bootstrap");
    }
}
