use crate::health::{classify, HealthItem};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExitIpInfo {
    pub ip: String,
    pub country: Option<String>,
    pub org: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpDnsAuditResult {
    pub direct_ip: Option<String>,
    pub exit_ip: Option<ExitIpInfo>,
    pub dns_resolver: Option<String>,
    #[serde(default)]
    pub exit_ipv6: Option<String>,
    #[serde(default)]
    pub leak_status: String,
    #[serde(default)]
    pub leak_detail: String,
    pub error: Option<String>,
}

fn build_http_agent(
    proxy_port: u16,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
) -> Result<ureq::Agent, String> {
    let proxy_url = match (proxy_user, proxy_pass) {
        (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => {
            format!("http://{user}:{pass}@127.0.0.1:{proxy_port}")
        }
        _ => format!("http://127.0.0.1:{proxy_port}"),
    };
    let proxy = ureq::Proxy::new(&proxy_url).map_err(|e| format!("invalid proxy url: {e}"))?;
    Ok(ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout(Duration::from_secs(5))
        .user_agent("RoadShield-Desktop/2.1.0")
        .build())
}

fn get_json(agent: &ureq::Agent, url: &str) -> Option<serde_json::Value> {
    let response = agent.get(url).call().ok()?;
    response.into_json::<serde_json::Value>().ok()
}

pub fn parse_direct_ip(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value.get("ip")?.as_str().map(|s| s.to_string())
}

pub fn parse_exit_ip(body: &str) -> Option<ExitIpInfo> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let ip = value.get("ip")?.as_str()?.to_string();
    Some(ExitIpInfo {
        ip,
        country: value
            .get("country")
            .and_then(|v| v.as_str())
            .map(String::from),
        org: value
            .get("org")
            .or_else(|| value.get("asn"))
            .and_then(|v| v.as_str())
            .map(String::from),
    })
}

pub fn parse_dns_resolver(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    if let Some(dns) = value.get("dns") {
        let ip = dns.get("ip").and_then(|v| v.as_str());
        let geo = dns.get("geo").and_then(|v| v.as_str());
        return match (ip, geo) {
            (Some(ip), Some(geo)) => Some(format!("{ip} ({geo})")),
            (Some(ip), None) => Some(ip.to_string()),
            _ => None,
        };
    }
    value
        .get("dns_ip")
        .or_else(|| value.get("resolver"))
        .and_then(|v| v.as_str())
        .map(String::from)
}

/// Express IP & DNS Audit: direct IP, tunnel exit IP (country/ASN), DNS resolver.
pub fn run_audit(proxy_user: Option<&str>, proxy_pass: Option<&str>) -> IpDnsAuditResult {
    run_audit_on_port(10808, proxy_user, proxy_pass)
}

pub fn compute_leak_verdict(
    direct_ip: Option<&str>,
    exit_ip: Option<&ExitIpInfo>,
    dns_resolver: Option<&str>,
    exit_ipv6: Option<&str>,
) -> (String, String) {
    if direct_ip.is_none() && exit_ip.is_none() && dns_resolver.is_none() {
        return (
            "WARNING".into(),
            "Нет ответа от диагностических сервисов".into(),
        );
    }
    if let (Some(direct), Some(exit)) = (direct_ip, exit_ip) {
        if !direct.trim().is_empty() && direct.trim() == exit.ip.trim() {
            return (
                "LEAK".into(),
                "IP выхода совпадает с реальным IP — трафик идёт напрямую".into(),
            );
        }
    }
    if let Some(dns) = dns_resolver {
        let lower = dns.to_ascii_lowercase();
        let dns_matches_direct = direct_ip
            .map(|d| !d.trim().is_empty() && lower.starts_with(&d.trim().to_ascii_lowercase()))
            .unwrap_or(false);
        if dns_matches_direct
            || lower.contains("russia")
            || lower.contains("(ru)")
            || lower.contains(" ru)")
            || lower.contains(" - ru")
        {
            return (
                "LEAK".into(),
                format!("Обнаружена утечка DNS через локальный/RU-резолвер: {dns}"),
            );
        }
    }
    if let Some(exit) = exit_ip {
        if exit
            .country
            .as_deref()
            .map(|c| c.eq_ignore_ascii_case("RU"))
            .unwrap_or(false)
        {
            return (
                "WARNING".into(),
                "IP выхода определяется как RU — смените узел перед входом в AI".into(),
            );
        }
        if let Some(ipv6) = exit_ipv6 {
            if !ipv6.trim().is_empty() && ipv6.contains(':') {
                if dns_resolver.is_some() {
                    return (
                        "PROTECTED".into(),
                        "IPv4, IPv6 и DNS защищены туннелем".into(),
                    );
                }
                return (
                    "WARNING".into(),
                    "IPv4/IPv6 скрыты, но DNS-резолвер не ответил".into(),
                );
            }
        }
        if dns_resolver.is_some() {
            return ("PROTECTED".into(), "IP и DNS скрыты туннелем".into());
        }
        return (
            "WARNING".into(),
            "IP скрыт, но проверка DNS-резолвера не ответила".into(),
        );
    }
    (
        "WARNING".into(),
        "Проверка неполная — повторите аудит при активном туннеле".into(),
    )
}

pub fn run_audit_on_port(
    proxy_port: u16,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
) -> IpDnsAuditResult {
    let direct_agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .user_agent("RoadShield-Desktop/2.1.0")
        .build();
    let tunnel_agent = build_http_agent(proxy_port, proxy_user, proxy_pass);

    let direct_ip = get_json(&direct_agent, "https://api.ipify.org?format=json")
        .and_then(|v| v.get("ip").and_then(|ip| ip.as_str()).map(String::from));
    let exit_ip = tunnel_agent
        .as_ref()
        .ok()
        .and_then(|agent| get_json(agent, "https://ipinfo.io/json"))
        .and_then(|v| parse_exit_ip(&v.to_string()));
    let exit_ipv6 = tunnel_agent
        .as_ref()
        .ok()
        .and_then(|agent| get_json(agent, "https://api6.ipify.org?format=json"))
        .and_then(|v| v.get("ip").and_then(|ip| ip.as_str()).map(String::from))
        .filter(|ip| ip.contains(':'));
    let dns_resolver = tunnel_agent
        .as_ref()
        .ok()
        .and_then(|agent| get_json(agent, "https://edns.ip-api.com/json"))
        .and_then(|v| parse_dns_resolver(&v.to_string()));
    let (leak_status, leak_detail) = compute_leak_verdict(
        direct_ip.as_deref(),
        exit_ip.as_ref(),
        dns_resolver.as_deref(),
        exit_ipv6.as_deref(),
    );
    let error = if direct_ip.is_none() && exit_ip.is_none() && dns_resolver.is_none() {
        Some("IP & DNS Audit недоступен: нет ответа от диагностических сервисов".into())
    } else {
        None
    };
    IpDnsAuditResult {
        direct_ip,
        exit_ip,
        dns_resolver,
        exit_ipv6,
        leak_status,
        leak_detail,
        error,
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SniffedRoute {
    Direct,
    Proxy,
    Blocked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SniffedDomain {
    pub host: String,
    pub route: SniffedRoute,
    pub last_seen_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LiveDomainSniffer {
    entries: Vec<SniffedDomain>,
    capacity: usize,
}

impl LiveDomainSniffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Vec::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn record(
        &mut self,
        host: &str,
        route: SniffedRoute,
        now_ms: i64,
    ) -> Option<SniffedDomain> {
        let normalized = host.trim().to_lowercase().trim_end_matches('.').to_string();
        if normalized.is_empty()
            || normalized.len() > 253
            || normalized.contains("..")
            || !normalized.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-' || c == '_'
            })
        {
            return None;
        }
        self.entries.retain(|entry| entry.host != normalized);
        let entry = SniffedDomain {
            host: normalized,
            route,
            last_seen_ms: now_ms,
        };
        self.entries.push(entry.clone());
        if self.entries.len() > self.capacity {
            let overflow = self.entries.len() - self.capacity;
            self.entries.drain(0..overflow);
        }
        Some(entry)
    }

    /// Newest first.
    pub fn snapshot(&self) -> Vec<SniffedDomain> {
        self.entries.iter().rev().cloned().collect()
    }

    pub fn parse_clash_connections(payload: &str) -> Vec<(String, SniffedRoute)> {
        let Ok(root) = serde_json::from_str::<serde_json::Value>(payload) else {
            return Vec::new();
        };
        let Some(connections) = root.get("connections").and_then(|v| v.as_array()) else {
            return Vec::new();
        };
        let mut result = Vec::new();
        for connection in connections {
            let host = connection
                .get("metadata")
                .and_then(|m| m.get("host"))
                .and_then(|h| h.as_str())
                .unwrap_or("")
                .trim()
                .to_lowercase();
            if host.is_empty() {
                continue;
            }
            let chains: Vec<&str> = connection
                .get("chains")
                .and_then(|v| v.as_array())
                .map(|list| list.iter().filter_map(|c| c.as_str()).collect())
                .unwrap_or_default();
            let route = if chains
                .iter()
                .any(|c| *c == "ai-leak-guard-block" || *c == "reject" || *c == "block")
            {
                SniffedRoute::Blocked
            } else if chains.is_empty() || chains.iter().any(|c| *c == "direct-out") {
                SniffedRoute::Direct
            } else {
                SniffedRoute::Proxy
            };
            result.push((host, route));
        }
        result
    }

    pub fn record_clash_connections(&mut self, payload: &str, now_ms: i64) -> usize {
        let parsed = Self::parse_clash_connections(payload);
        let count = parsed.len();
        for (host, route) in parsed {
            self.record(&host, route, now_ms);
        }
        count
    }

    pub fn fetch_from_clash_api(
        clash_secret: &str,
        now_ms: i64,
    ) -> Result<Vec<SniffedDomain>, String> {
        Self::fetch_from_clash_api_on_port(9090, clash_secret, now_ms)
    }

    pub fn fetch_from_clash_api_on_port(
        clash_port: u16,
        clash_secret: &str,
        now_ms: i64,
    ) -> Result<Vec<SniffedDomain>, String> {
        let response = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(2))
            .build()
            .get(&format!("http://127.0.0.1:{clash_port}/connections"))
            .set("Authorization", &format!("Bearer {clash_secret}"))
            .call()
            .map_err(|e| format!("Clash API недоступен: {e}"))?;
        let body = response.into_string().map_err(|e| e.to_string())?;
        let mut sniffer = LiveDomainSniffer::new(30);
        sniffer.record_clash_connections(&body, now_ms);
        Ok(sniffer.snapshot())
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SrsArtifact {
    pub tag: String,
    #[serde(rename = "fileName")]
    pub file_name: String,
    pub urls: Vec<String>,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SrsManifest {
    pub artifacts: Vec<SrsArtifact>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SrsUpdateResult {
    pub updated_tags: Vec<String>,
    pub failed_tags: Vec<String>,
    pub last_updated_epoch_ms: i64,
}

/// Updates .srs rule sets from the pinned manifest, verifying SHA-256 and writing atomically.
/// The fetcher MUST use the active tunnel (local mixed proxy 127.0.0.1:10808).
pub fn update_srs<F>(
    target_dir: &Path,
    artifacts: &[SrsArtifact],
    fetcher: F,
    now_ms: i64,
) -> SrsUpdateResult
where
    F: Fn(&str) -> Result<Vec<u8>, String>,
{
    let _ = std::fs::create_dir_all(target_dir);
    let mut updated = Vec::new();
    let mut failed = Vec::new();
    for artifact in artifacts {
        let safe_name = !artifact.file_name.is_empty()
            && !artifact.file_name.contains('/')
            && !artifact.file_name.contains('\\')
            && !artifact.file_name.contains("..")
            && artifact.file_name.ends_with(".srs");
        if !safe_name || artifact.urls.is_empty() {
            failed.push(artifact.tag.clone());
            continue;
        }
        let target = target_dir.join(&artifact.file_name);
        let previous = std::fs::read(&target).ok();
        let mut applied = false;
        for url in &artifact.urls {
            let Ok(bytes) = fetcher(url) else { continue };
            if !sha256_hex(&bytes).eq_ignore_ascii_case(&artifact.sha256) {
                continue;
            }
            let temp = target_dir.join(format!(".{}.tmp", artifact.file_name));
            let write_ok =
                std::fs::write(&temp, &bytes).is_ok() && std::fs::rename(&temp, &target).is_ok();
            if write_ok {
                applied = true;
                break;
            }
            let _ = std::fs::remove_file(&temp);
        }
        if applied {
            updated.push(artifact.tag.clone());
        } else {
            if let Some(prev) = previous {
                let _ = std::fs::write(&target, prev);
            } else {
                let _ = std::fs::remove_file(&target);
            }
            failed.push(artifact.tag.clone());
        }
    }
    SrsUpdateResult {
        last_updated_epoch_ms: if updated.is_empty() { 0 } else { now_ms },
        updated_tags: updated,
        failed_tags: failed,
    }
}

pub fn fetch_srs_through_tunnel_on_port(
    proxy_port: u16,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
    url: &str,
) -> Result<Vec<u8>, String> {
    let agent = build_http_agent(proxy_port, proxy_user, proxy_pass)?;
    let response = agent
        .get(url)
        .call()
        .map_err(|e| format!("HTTP error: {e}"))?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    Ok(bytes)
}

pub fn fetch_srs_through_tunnel(
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
    url: &str,
) -> Result<Vec<u8>, String> {
    fetch_srs_through_tunnel_on_port(10808, proxy_user, proxy_pass, url)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpeedtestResult {
    pub ok: bool,
    pub ttfb_ms: u64,
    pub download_mbps: f64,
    pub bytes_read: u64,
    pub duration_ms: u64,
    pub endpoint: String,
    pub error: Option<String>,
}

/// Downloads up to 3 MiB through the active local tunnel proxy to measure TTFB and throughput.
pub fn run_tunnel_speedtest(
    proxy_port: u16,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
) -> SpeedtestResult {
    const TARGET_BYTES: u64 = 3_000_000;
    let proxy_url = match (proxy_user, proxy_pass) {
        (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => {
            format!("http://{user}:{pass}@127.0.0.1:{proxy_port}")
        }
        _ => format!("http://127.0.0.1:{proxy_port}"),
    };
    let proxy = match ureq::Proxy::new(&proxy_url) {
        Ok(p) => p,
        Err(e) => {
            return SpeedtestResult {
                ok: false,
                ttfb_ms: 0,
                download_mbps: 0.0,
                bytes_read: 0,
                duration_ms: 0,
                endpoint: String::new(),
                error: Some(format!("Ошибка прокси: {e}")),
            }
        }
    };
    let agent = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout_connect(Duration::from_secs(6))
        .timeout(Duration::from_secs(12))
        .user_agent("RoadShield-Desktop/2.1.0")
        .build();
    let targets = [
        ("https://speed.cloudflare.com/__down?bytes=3000000", None),
        (
            "https://ash-speed.hetzner.com/100MB.bin",
            Some("bytes=0-3145727"),
        ),
    ];
    let mut last_err = String::new();
    for (url, range_hdr) in targets {
        let mut req = agent.get(url);
        if let Some(r) = range_hdr {
            req = req.set("Range", r);
        }
        let started = std::time::Instant::now();
        match req.call() {
            Ok(resp) => {
                let ttfb_ms = started.elapsed().as_millis() as u64;
                let mut reader = resp.into_reader();
                let mut buf = [0u8; 16 * 1024];
                let mut total = 0u64;
                let deadline = started + Duration::from_secs(12);
                while total < TARGET_BYTES && std::time::Instant::now() < deadline {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => total += n as u64,
                        Err(_) => break,
                    }
                }
                let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
                if total > 0 {
                    let mbps = (total as f64 * 8.0) / ((elapsed_ms as f64 / 1000.0) * 1_000_000.0);
                    return SpeedtestResult {
                        ok: true,
                        ttfb_ms,
                        download_mbps: (mbps * 10.0).round() / 10.0,
                        bytes_read: total,
                        duration_ms: elapsed_ms,
                        endpoint: url.split('/').nth(2).unwrap_or(url).to_string(),
                        error: None,
                    };
                }
                last_err = "Пустой ответ от speedtest-сервера".into();
            }
            Err(e) => {
                last_err = format!("{e}");
            }
        }
    }
    SpeedtestResult {
        ok: false,
        ttfb_ms: 0,
        download_mbps: 0.0,
        bytes_read: 0,
        duration_ms: 0,
        endpoint: String::new(),
        error: Some(if last_err.is_empty() {
            "Speedtest недоступен".into()
        } else {
            last_err
        }),
    }
}

/// Claude Safety Indicator: fail-closed on 403/451/Cloudflare Challenge for claude.ai and api.anthropic.com.
pub fn check_claude_safety(
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
) -> Result<(bool, String, Option<String>), String> {
    check_claude_safety_on_port(10808, proxy_user, proxy_pass)
}

pub fn check_claude_safety_on_port(
    proxy_port: u16,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
) -> Result<(bool, String, Option<String>), String> {
    let agent = build_http_agent(proxy_port, proxy_user, proxy_pass)?;
    let timer = |service: &str, url: &str| -> HealthItem {
        let started = std::time::Instant::now();
        match agent.get(url).call() {
            Ok(response) => {
                let latency = started.elapsed().as_millis() as i64;
                let challenge = response
                    .header("cf-mitigated")
                    .map(|v| v.eq_ignore_ascii_case("challenge"))
                    .unwrap_or(false);
                classify(service, Some(response.status()), latency, challenge, None)
            }
            Err(ureq::Error::Status(code, response)) => {
                let latency = started.elapsed().as_millis() as i64;
                let challenge = response
                    .header("cf-mitigated")
                    .map(|v| v.eq_ignore_ascii_case("challenge"))
                    .unwrap_or(false);
                classify(service, Some(code), latency, challenge, None)
            }
            Err(ureq::Error::Transport(t)) => {
                classify(service, None, -1, false, Some(&t.to_string()))
            }
        }
    };
    let claude = timer("Claude", "https://claude.ai/");
    let api = timer("Claude API", "https://api.anthropic.com/v1/models");
    let risky = claude.status == "RED" || api.status == "RED";
    let warning = if risky {
        Some("Высокий риск для аккаунта Claude — смените узел перед входом".to_string())
    } else {
        None
    };
    let indicator = if risky {
        "RED"
    } else if claude.status == "YELLOW" || api.status == "YELLOW" {
        "YELLOW"
    } else {
        "GREEN"
    };
    Ok((!risky, indicator.to_string(), warning))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn audit_parsers_handle_valid_and_broken_json() {
        assert_eq!(
            parse_direct_ip(r#"{"ip":"203.0.113.9"}"#).as_deref(),
            Some("203.0.113.9")
        );
        let exit =
            parse_exit_ip(r#"{"ip":"198.51.100.7","country":"US","org":"AS13335 Cloudflare"}"#)
                .unwrap();
        assert_eq!(exit.ip, "198.51.100.7");
        assert_eq!(exit.country.as_deref(), Some("US"));
        assert_eq!(exit.org.as_deref(), Some("AS13335 Cloudflare"));
        assert_eq!(
            parse_dns_resolver(r#"{"dns":{"ip":"1.1.1.1","geo":"Cloudflare"}}"#).as_deref(),
            Some("1.1.1.1 (Cloudflare)")
        );
        assert!(parse_direct_ip("{broken").is_none());
        assert!(parse_exit_ip("{\"country\":\"US\"}").is_none());
    }

    #[test]
    fn leak_verdict_classifies_protected_warning_and_leak() {
        let exit_nl = ExitIpInfo {
            ip: "198.51.100.7".into(),
            country: Some("NL".into()),
            org: Some("AS12345 Example".into()),
        };
        let exit_ru = ExitIpInfo {
            ip: "198.51.100.8".into(),
            country: Some("RU".into()),
            org: Some("AS12345 Local".into()),
        };
        assert_eq!(
            compute_leak_verdict(
                Some("203.0.113.9"),
                Some(&exit_nl),
                Some("1.1.1.1 (United States)"),
                None
            )
            .0,
            "PROTECTED"
        );
        assert_eq!(
            compute_leak_verdict(
                Some("198.51.100.7"),
                Some(&exit_nl),
                Some("1.1.1.1 (US)"),
                None
            )
            .0,
            "LEAK"
        );
        assert_eq!(
            compute_leak_verdict(
                Some("203.0.113.9"),
                Some(&exit_nl),
                Some("77.88.8.8 (Russia)"),
                None
            )
            .0,
            "LEAK"
        );
        assert_eq!(
            compute_leak_verdict(
                Some("203.0.113.9"),
                Some(&exit_ru),
                Some("1.1.1.1 (US)"),
                None
            )
            .0,
            "WARNING"
        );
        assert_eq!(
            compute_leak_verdict(Some("203.0.113.9"), Some(&exit_nl), None, None).0,
            "WARNING"
        );
    }

    #[test]
    fn sniffer_ring_buffer_and_clash_parser() {
        let mut sniffer = LiveDomainSniffer::new(30);
        for i in 0..40 {
            sniffer.record(
                &format!("sub{i}.example.org"),
                if i % 2 == 0 {
                    SniffedRoute::Proxy
                } else {
                    SniffedRoute::Direct
                },
                i,
            );
        }
        let snapshot = sniffer.snapshot();
        assert_eq!(snapshot.len(), 30);
        assert_eq!(snapshot.first().unwrap().host, "sub39.example.org");
        assert!(snapshot
            .iter()
            .all(|entry| entry.host != "sub9.example.org"));

        let payload = r#"{"connections":[
            {"metadata":{"host":"API.Anthropic.com"},"chains":["warp-amnezia-out","claude-out"]},
            {"metadata":{"host":"yandex.ru"},"chains":["direct-out"]},
            {"metadata":{"host":"tracker.example"},"chains":["ai-leak-guard-block"]},
            {"metadata":{"host":""},"chains":[]}
        ]}"#;
        let parsed = LiveDomainSniffer::parse_clash_connections(payload);
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed[0],
            ("api.anthropic.com".to_string(), SniffedRoute::Proxy)
        );
        assert_eq!(parsed[1].1, SniffedRoute::Direct);
        assert_eq!(parsed[2].1, SniffedRoute::Blocked);
        assert_eq!(sniffer.record_clash_connections(payload, 500), 3);
        assert_eq!(sniffer.record_clash_connections("not json", 600), 0);
    }

    #[test]
    fn srs_updater_verifies_sha_and_keeps_old_on_mismatch() {
        let dir = std::env::temp_dir().join(format!("roadshield-srs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let good = b"artefact-A".to_vec();
        let good_sha = sha256_hex(&good);
        let artifacts = vec![
            SrsArtifact {
                tag: "rs-anthropic".into(),
                file_name: "rs-anthropic.srs".into(),
                urls: vec![
                    "https://rules.example/a1".into(),
                    "https://rules.example/a2".into(),
                ],
                sha256: good_sha,
            },
            SrsArtifact {
                tag: "rs-youtube".into(),
                file_name: "rs-youtube.srs".into(),
                urls: vec!["https://rules.example/y".into()],
                sha256: sha256_hex(b"artefact-Y"),
            },
        ];
        std::fs::write(dir.join("rs-youtube.srs"), b"previous-valid").unwrap();
        let result = update_srs(
            &dir,
            &artifacts,
            |url| match url {
                u if u.ends_with("a1") => Ok(b"wrong".to_vec()),
                u if u.ends_with("a2") => Ok(good.clone()),
                _ => Ok(b"tampered".to_vec()),
            },
            1234,
        );
        assert_eq!(result.updated_tags, vec!["rs-anthropic"]);
        assert_eq!(result.failed_tags, vec!["rs-youtube"]);
        assert_eq!(result.last_updated_epoch_ms, 1234);
        assert_eq!(std::fs::read(dir.join("rs-anthropic.srs")).unwrap(), good);
        assert_eq!(
            std::fs::read(dir.join("rs-youtube.srs")).unwrap(),
            b"previous-valid"
        );

        let unsafe_result = update_srs(
            &dir,
            &[SrsArtifact {
                tag: "evil".into(),
                file_name: "../evil.srs".into(),
                urls: vec!["u".into()],
                sha256: sha256_hex(b"x"),
            }],
            |_| Ok(b"x".to_vec()),
            1,
        );
        assert_eq!(unsafe_result.failed_tags, vec!["evil"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_manifest_matches_core_rules_count() {
        let manifest: SrsManifest = serde_json::from_str(include_str!(
            "../../../app/src/main/assets/srs-manifest.json"
        ))
        .unwrap();
        let rules_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../app/src/main/assets/rules");
        let rule_files = std::fs::read_dir(&rules_dir)
            .expect("app rules directory")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("srs"))
            .count();
        assert_eq!(manifest.artifacts.len(), rule_files);
        assert_eq!(manifest.artifacts.len(), 39);
        assert!(manifest
            .artifacts
            .iter()
            .all(|a| a.sha256.len() == 64 && !a.urls.is_empty()));
        let names: HashSet<&str> = manifest
            .artifacts
            .iter()
            .map(|a| a.file_name.as_str())
            .collect();
        assert!(names.contains("rs-telegram.srs"));
        assert!(names.contains("rs-anthropic.srs"));
        assert!(names.contains("rs-openai.srs"));
        assert!(names.contains("rs-google-ai.srs"));
        assert!(names.contains("rs-youtube.srs"));
        assert!(names.contains("rs-ads-block.srs"));
        assert!(names.contains("rs-geoip-ru.srs"));
        assert!(names.contains("rs-geoip-de.srs"));
        assert!(names.contains("rs-geoip-us.srs"));
    }
}
