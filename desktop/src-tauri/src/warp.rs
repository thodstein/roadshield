use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const WARP_SUBNETS: &[&str] = &[
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
];
pub const WARP_PORTS: &[u16] = &[2408, 1701, 500, 4500, 854, 859, 894];
pub const DEFAULT_BUDGET_MS: u64 = 4000;
pub const DEFAULT_MAX_RTT_MS: u64 = 300;
pub const DEFAULT_TOP_N: usize = 5;
pub const QUARANTINE_TTL_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AmneziaPreset {
    pub jc: u8,
    pub jmin: u8,
    pub jmax: u8,
    pub s1: u8,
    pub s2: u8,
    pub h1: u8,
    pub h2: u8,
    pub h3: u8,
    pub h4: u8,
}

impl AmneziaPreset {
    pub fn validate(&self) -> Vec<String> {
        let mut p = Vec::new();
        if !(3..=6).contains(&self.jc) {
            p.push("jc must be in 3..6".into());
        }
        if !(40..=60).contains(&self.jmin) {
            p.push("jmin must be in 40..60".into());
        }
        if !(80..=120).contains(&self.jmax) {
            p.push("jmax must be in 80..120".into());
        }
        if self.jmin >= self.jmax {
            p.push("jmin must be less than jmax".into());
        }
        if self.s1 != 0 || self.s2 != 0 {
            p.push("s1 and s2 must be 0 for WARP compatibility".into());
        }
        if (self.h1, self.h2, self.h3, self.h4) != (1, 2, 3, 4) {
            p.push("h1..h4 must be 1,2,3,4 for WARP compatibility".into());
        }
        p
    }

    pub fn generate() -> Self {
        let mut rng = rand::thread_rng();
        Self {
            jc: rng.gen_range(3..=6),
            jmin: rng.gen_range(40..=60),
            jmax: rng.gen_range(80..=120),
            s1: 0,
            s2: 0,
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct WarpEndpoint {
    pub host: String,
    pub port: u16,
}

impl WarpEndpoint {
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScannedEndpoint {
    pub host: String,
    pub port: u16,
    pub rtt_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanResult {
    pub endpoints: Vec<ScannedEndpoint>,
    pub probed: usize,
    pub skipped_quarantined: usize,
    pub duration_ms: u64,
}

/// Expands all known Cloudflare WARP subnets (/24) × ports into candidate endpoints.
pub fn expand_candidates() -> Vec<WarpEndpoint> {
    let mut result = Vec::new();
    for subnet in WARP_SUBNETS {
        let prefix = subnet.trim_end_matches(".0/24");
        for last in 1..=254u8 {
            let host = format!("{prefix}.{last}");
            for &port in WARP_PORTS {
                result.push(WarpEndpoint {
                    host: host.clone(),
                    port,
                });
            }
        }
    }
    result
}

/// Real UDP probe (handshake-sized datagram, expects a reply within timeout).
pub fn udp_probe(host: &str, port: u16, timeout_ms: u64) -> Option<u64> {
    let bind_addr: SocketAddr = "0.0.0.0:0".parse().ok()?;
    let socket = UdpSocket::bind(bind_addr).ok()?;
    socket.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(50)))).ok()?;
    socket.connect((host, port)).ok()?;
    let mut payload = [0u8; 148];
    payload[0] = 1;
    for byte in payload.iter_mut().skip(4) {
        *byte = rand::thread_rng().gen();
    }
    let started = Instant::now();
    socket.send(&payload).ok()?;
    let mut response = [0u8; 2048];
    socket.recv(&mut response).ok()?;
    Some(started.elapsed().as_millis() as u64)
}

/// Multi-threaded scanner: top-N lowest RTT (<= max_rtt_ms) within budget, skipping quarantine.
pub fn scan_endpoints<F>(
    candidates: &[WarpEndpoint],
    quarantined: &HashSet<String>,
    budget_ms: u64,
    max_rtt_ms: u64,
    top_n: usize,
    parallel: usize,
    probe: F,
) -> ScanResult
where
    F: Fn(&str, u16, u64) -> Option<u64> + Send + Sync + 'static,
{
    let started = Instant::now();
    let deadline = started + Duration::from_millis(budget_ms);
    let quarantine: HashSet<String> = quarantined.iter().map(|s| s.to_lowercase()).collect();
    let mut eligible = Vec::new();
    let mut skipped = 0usize;
    for endpoint in candidates {
        let key_host = endpoint.host.to_lowercase();
        if quarantine.contains(&key_host) || quarantine.contains(&endpoint.address().to_lowercase()) {
            skipped += 1;
        } else {
            eligible.push(endpoint.clone());
        }
    }
    let probe = std::sync::Arc::new(probe);
    let queue = std::sync::Arc::new(std::sync::Mutex::new(eligible.into_iter()));
    let (tx, rx) = mpsc::channel::<(String, u16, Option<u64>)>();
    let workers = parallel.max(1);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let queue = std::sync::Arc::clone(&queue);
            let probe = std::sync::Arc::clone(&probe);
            let tx = tx.clone();
            scope.spawn(move || loop {
                if Instant::now() >= deadline {
                    break;
                }
                let next = { queue.lock().ok().and_then(|mut guard| guard.next()) };
                let Some(endpoint) = next else { break };
                let remaining = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
                if remaining == 0 {
                    break;
                }
                let rtt = probe(&endpoint.host, endpoint.port, remaining.min(1000));
                if tx.send((endpoint.host, endpoint.port, rtt)).is_err() {
                    break;
                }
            });
        }
    });
    drop(tx);
    let mut successes = Vec::new();
    let mut probed = 0usize;
    for (host, port, rtt) in rx {
        probed += 1;
        if let Some(rtt_ms) = rtt {
            if rtt_ms <= max_rtt_ms {
                successes.push(ScannedEndpoint { host, port, rtt_ms });
            }
        }
    }
    successes.sort_by(|a, b| a.rtt_ms.cmp(&b.rtt_ms).then(a.host.cmp(&b.host)).then(a.port.cmp(&b.port)));
    successes.truncate(top_n);
    ScanResult {
        endpoints: successes,
        probed,
        skipped_quarantined: skipped,
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum QuarantineReason {
    Http403,
    Http451,
    CloudflareChallenge,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineEntry {
    pub address: String,
    pub reason: QuarantineReason,
    pub quarantined_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SmartQuarantine {
    entries: Vec<QuarantineEntry>,
}

impl SmartQuarantine {
    pub fn quarantine(&mut self, address: &str, reason: QuarantineReason, now_ms: i64) -> QuarantineEntry {
        let key = address.trim().to_lowercase();
        self.entries.retain(|entry| entry.address != key);
        let entry = QuarantineEntry {
            address: key,
            reason,
            quarantined_at_ms: now_ms,
            expires_at_ms: now_ms + QUARANTINE_TTL_MS,
        };
        self.entries.push(entry.clone());
        entry
    }

    pub fn is_quarantined(&self, address: &str, now_ms: i64) -> bool {
        let key = address.trim().to_lowercase();
        self.entries
            .iter()
            .any(|entry| entry.address == key && entry.expires_at_ms > now_ms)
    }

    pub fn active(&self, now_ms: i64) -> Vec<QuarantineEntry> {
        let mut active: Vec<QuarantineEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.expires_at_ms > now_ms)
            .cloned()
            .collect();
        active.sort_by_key(|entry| entry.expires_at_ms);
        active
    }

    pub fn active_addresses(&self, now_ms: i64) -> HashSet<String> {
        self.active(now_ms).into_iter().map(|entry| entry.address).collect()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkProfileRecord {
    pub key: String,
    pub kind: String,
    pub best_channel: String,
    pub endpoint: Option<String>,
    pub udp_blocked: bool,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NetworkAwareProfiles {
    records: Vec<NetworkProfileRecord>,
}

impl NetworkAwareProfiles {
    pub fn record_wifi(&mut self, ssid: &str, channel: &str, udp_blocked: bool, now_ms: i64) {
        self.upsert(format!("wifi:{}", ssid.trim()), "wifi", channel, None, udp_blocked, now_ms);
    }

    pub fn record_mobile(&mut self, mcc_mnc: &str, channel: &str, endpoint: Option<String>, udp_blocked: bool, now_ms: i64) {
        self.upsert(format!("mobile:{}", mcc_mnc.trim()), "mobile", channel, endpoint, udp_blocked, now_ms);
    }

    fn upsert(&mut self, key: String, kind: &str, channel: &str, endpoint: Option<String>, udp_blocked: bool, now_ms: i64) {
        self.records.retain(|record| record.key != key);
        self.records.push(NetworkProfileRecord {
            key,
            kind: kind.into(),
            best_channel: channel.into(),
            endpoint,
            udp_blocked,
            updated_at_ms: now_ms,
        });
    }

    pub fn find(&self, key: &str) -> Option<&NetworkProfileRecord> {
        self.records.iter().find(|record| record.key == key)
    }

    pub fn should_start_with_worker(&self, key: &str) -> bool {
        self.find(key).map(|record| record.udp_blocked).unwrap_or(false)
    }

    pub fn should_suggest_full_tunnel_for_new_wifi(&self, ssid: &str) -> bool {
        self.find(&format!("wifi:{}", ssid.trim())).is_none()
    }

    pub fn records(&self) -> &[NetworkProfileRecord] {
        &self.records
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarpRegistration {
    pub private_key: String,
    pub public_key: String,
    pub peer_public_key: String,
    pub ipv4: String,
    pub ipv6: String,
    pub reserved: [u8; 3],
}

pub const WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a5641/reg";
const WARP_CLIENT_VERSION: &str = "a-6.38.9-5641";
const WARP_USER_AGENT: &str = "1.1.1.1/6.38.9-5641 (Android 16.0.0)";

fn decode_client_id_reserved(client_id_b64: &str) -> Result<[u8; 3], String> {
    use base64::Engine;
    let normalized = client_id_b64.trim().replace('-', "+").replace('_', "/");
    let pad = (4 - normalized.len() % 4) % 4;
    let padded = format!("{normalized}{}", "=".repeat(pad));
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(padded)
        .map_err(|_| "client_id не является корректным base64".to_string())?;
    if bytes.len() < 3 {
        return Err("client_id слишком короткий для reserved".into());
    }
    Ok([bytes[0], bytes[1], bytes[2]])
}

pub fn parse_warp_registration_response(
    raw: &str,
    private_key_b64: &str,
    public_key_b64: &str,
) -> Result<WarpRegistration, String> {
    if raw.trim().is_empty() || raw.len() > 64 * 1024 {
        return Err("Пустой или слишком большой ответ WARP".into());
    }
    let root: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| "Ответ WARP не является JSON".to_string())?;
    let cfg = root
        .get("config")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "В ответе WARP отсутствует config".to_string())?;
    let addrs = cfg
        .get("interface")
        .and_then(|v| v.get("addresses"))
        .ok_or_else(|| "В ответе WARP отсутствуют адреса".to_string())?;
    let ipv4 = addrs
        .get("v4")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "В ответе WARP отсутствует IPv4".to_string())?
        .to_string();
    let ipv6 = addrs
        .get("v6")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "В ответе WARP отсутствует IPv6".to_string())?
        .to_string();
    let peer_public_key = cfg
        .get("peers")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|p| p.get("public_key"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "В ответе WARP отсутствует peer public_key".to_string())?
        .to_string();
    let client_id = cfg
        .get("client_id")
        .or_else(|| root.get("client_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "В ответе WARP отсутствует client_id".to_string())?;
    let reserved = decode_client_id_reserved(client_id)?;
    Ok(WarpRegistration {
        private_key: private_key_b64.to_string(),
        public_key: public_key_b64.to_string(),
        peer_public_key,
        ipv4,
        ipv6,
        reserved,
    })
}

fn format_utc_rfc3339_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let h = rem / 3_600;
    let m = (rem % 3_600) / 60;
    let s = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

pub fn register_warp_account() -> Result<WarpRegistration, String> {
    use base64::Engine;
    use rand::rngs::OsRng;
    use x25519_dalek::{PublicKey, StaticSecret};

    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(secret.to_bytes());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(public.to_bytes());
    let body = serde_json::json!({
        "key": pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": format_utc_rfc3339_now(),
        "model": "PC",
        "serial_number": "",
        "locale": "en_US",
        "os_version": "16",
        "key_type": "curve25519",
        "tunnel_type": "wireguard"
    });
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(12))
        .timeout(Duration::from_secs(20))
        .build();
    let mut last_err = String::new();
    for attempt in 0..3u64 {
        let resp = agent
            .post(WARP_REG_URL)
            .set("CF-Client-Version", WARP_CLIENT_VERSION)
            .set("User-Agent", WARP_USER_AGENT)
            .set("Content-Type", "application/json; charset=utf-8")
            .send_json(body.clone());
        match resp {
            Ok(ok) => {
                let text = ok
                    .into_string()
                    .map_err(|e| format!("Ошибка чтения ответа WARP: {e}"))?;
                return parse_warp_registration_response(&text, &priv_b64, &pub_b64);
            }
            Err(ureq::Error::Status(code, _)) => {
                last_err = format!("Регистрация WARP отклонена: HTTP {code}");
                if code != 429 && !(500..=599).contains(&code) {
                    return Err(last_err);
                }
            }
            Err(ureq::Error::Transport(e)) => {
                last_err = format!("Ошибка сети при регистрации WARP: {e}");
            }
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(1000 * (attempt + 1)));
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_valid_and_varied() {
        let presets: Vec<AmneziaPreset> = (0..40).map(|_| AmneziaPreset::generate()).collect();
        for preset in &presets {
            assert!(preset.validate().is_empty(), "invalid preset: {preset:?}");
        }
        let distinct_jc: HashSet<u8> = presets.iter().map(|p| p.jc).collect();
        assert!(distinct_jc.len() > 1);
    }

    #[test]
    fn candidates_cover_all_subnets_and_ports() {
        let candidates = expand_candidates();
        assert_eq!(candidates.len(), 7 * 254 * 7);
        assert!(candidates.contains(&WarpEndpoint { host: "162.159.192.1".into(), port: 2408 }));
        assert!(candidates.contains(&WarpEndpoint { host: "188.114.99.254".into(), port: 894 }));
    }

    #[test]
    fn scanner_selects_top_five_and_skips_quarantine_and_slow() {
        let candidates: Vec<WarpEndpoint> = (1..=12)
            .map(|i| WarpEndpoint { host: format!("162.159.192.{i}"), port: 2408 })
            .collect();
        let rtts = |host: &str| -> Option<u64> {
            match host.rsplit('.').next().unwrap().parse::<u8>().unwrap() {
                1 => Some(250),
                2 => Some(40),
                3 => Some(120),
                4 => Some(400),
                5 => Some(80),
                6 => Some(60),
                7 => Some(95),
                8 => Some(20),
                _ => None,
            }
        };
        let quarantine: HashSet<String> = ["162.159.192.2".to_string()].into_iter().collect();
        let result = scan_endpoints(&candidates, &quarantine, 4000, 300, 5, 4, move |host, _, _| rtts(host));
        assert_eq!(result.skipped_quarantined, 1);
        assert_eq!(result.endpoints.len(), 5);
        let hosts: Vec<&str> = result.endpoints.iter().map(|e| e.host.as_str()).collect();
        assert_eq!(
            hosts,
            vec!["162.159.192.8", "162.159.192.6", "162.159.192.5", "162.159.192.7", "162.159.192.3"]
        );
        assert!(result.endpoints.iter().all(|e| e.rtt_ms <= 300));
    }

    #[test]
    fn quarantine_lasts_24_hours_and_expires() {
        let mut q = SmartQuarantine::default();
        let now = 1_000_000;
        q.quarantine("Worker.Example.COM:443", QuarantineReason::Http403, now);
        assert!(q.is_quarantined("worker.example.com:443", now + 60_000));
        assert!(q.is_quarantined("worker.example.com:443", now + QUARANTINE_TTL_MS - 1));
        assert!(!q.is_quarantined("worker.example.com:443", now + QUARANTINE_TTL_MS));
        assert!(q.active(now + QUARANTINE_TTL_MS).is_empty());
        q.clear();
        assert!(q.active_addresses(now).is_empty());
    }

    #[test]
    fn network_profiles_remember_channel_and_udp_blocking() {
        let mut profiles = NetworkAwareProfiles::default();
        profiles.record_wifi("Hotel-Guest", "cf-worker-vless-out", true, 100);
        profiles.record_mobile("250-01", "warp-amnezia-out", Some("162.159.192.7:2408".into()), false, 200);
        assert!(profiles.should_start_with_worker("wifi:Hotel-Guest"));
        assert!(!profiles.should_start_with_worker("mobile:250-01"));
        assert!(!profiles.should_suggest_full_tunnel_for_new_wifi("Hotel-Guest"));
        assert!(profiles.should_suggest_full_tunnel_for_new_wifi("Airport-WiFi"));
        let json = serde_json::to_string(&profiles).unwrap();
        let restored: NetworkAwareProfiles = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.records().len(), 2);
    }

    #[test]
    fn warp_registration_parser_extracts_ipv6_peer_and_reserved() {
        let sample = r#"{
            "config": {
                "client_id": "AQID",
                "interface": { "addresses": { "v4": "172.16.0.2", "v6": "2606:4700:110:8a36::2" } },
                "peers": [{ "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" }]
            }
        }"#;
        let reg = parse_warp_registration_response(sample, "PRIV==", "PUB==").expect("parse");
        assert_eq!(reg.ipv4, "172.16.0.2");
        assert_eq!(reg.ipv6, "2606:4700:110:8a36::2");
        assert_eq!(reg.reserved, [1, 2, 3]);
        assert!(parse_warp_registration_response("{}", "PRIV==", "PUB==").is_err());
    }
}
