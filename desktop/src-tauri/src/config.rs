use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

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
    if !p.custom_direct_domains.is_empty() {
        dns_rules.push(json!({ "domain_suffix": p.custom_direct_domains, "server": "dns-direct" }));
    }
    dns_rules.push(json!({ "domain_suffix": dns_proxy_domains, "server": "dns-proxy" }));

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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn test_profile() -> ProfileInput {
        ProfileInput {
            clash_secret: "test-clash-secret".into(),
            warp_private_key: "test-warp-private-key".into(),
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
}
