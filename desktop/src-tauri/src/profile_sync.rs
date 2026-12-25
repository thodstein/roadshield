//! Cross-platform sync record mapping for desktop profiles (wire schema shared with
//! Android `ProfileSyncCodec`). Secrets only travel inside the encrypted `.rshield` payload.

use crate::config::{ProfileInput, WARP_PEER_PUBLIC_KEY};
use crate::sync::SyncRecord;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const KEY_WARP: &str = "warp";
pub const KEY_WORKER: &str = "worker";
pub const KEY_SMART_DNS: &str = "smart_dns";
pub const KEY_HOTSPOT: &str = "hotspot";
pub const KEY_DOMAINS: &str = "domains";
pub const KEY_ROUTING: &str = "routing";
pub const MAX_FUTURE_SKEW_SECS: i64 = 86_400;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SyncMetaFile {
    #[serde(default)]
    pub records: BTreeMap<String, SyncMetaEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncMetaEntry {
    pub hash: String,
    pub updated_at: i64,
}

pub fn load_meta(path: &Path) -> SyncMetaFile {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_meta(
    path: &Path,
    meta: &SyncMetaFile,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let raw = serde_json::to_vec(meta).map_err(|e| e.to_string())?;
    std::fs::write(path, raw).map_err(|e| e.to_string())
}

fn hash_value(value: &Value) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn clean(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && !trimmed.contains('<') && !trimmed.contains('>')
}

fn safe_host(value: &str) -> bool {
    clean(value) && !value.chars().any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '&'))
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.contains('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

fn encode_values(profile: &ProfileInput) -> Vec<(&'static str, Value)> {
    let mut values: Vec<(&'static str, Value)> = Vec::new();
    let warp_valid = clean(&profile.warp_private_key)
        && clean(&profile.warp_ipv6)
        && safe_host(&profile.warp_server)
        && profile.warp_port > 0
        && (3..=6).contains(&profile.jc)
        && (40..=60).contains(&profile.jmin)
        && (80..=120).contains(&profile.jmax)
        && profile.jmin < profile.jmax;
    if warp_valid {
        values.push((
            KEY_WARP,
            json!({
                "private_key": profile.warp_private_key,
                "ipv6_address": profile.warp_ipv6,
                "peer_public_key": WARP_PEER_PUBLIC_KEY,
                "server": profile.warp_server,
                "server_port": profile.warp_port,
                "reserved": profile.reserved,
                "jc": profile.jc,
                "jmin": profile.jmin,
                "jmax": profile.jmax,
            }),
        ));
    }
    let worker_valid = safe_host(&profile.worker_server)
        && clean(&profile.worker_uuid)
        && safe_host(&profile.worker_domain)
        && safe_host(&profile.proxy_ip);
    if worker_valid {
        values.push((
            KEY_WORKER,
            json!({
                "server": profile.worker_server,
                "port": 443,
                "uuid": profile.worker_uuid,
                "domain": profile.worker_domain,
                "proxy_ip": profile.proxy_ip,
            }),
        ));
    }
    if safe_host(&profile.smart_dns_host) {
        values.push((KEY_SMART_DNS, json!({ "doh_host": profile.smart_dns_host })));
    }
    if clean(&profile.hotspot_user) && clean(&profile.hotspot_password) {
        values.push((
            KEY_HOTSPOT,
            json!({
                "phone_ip": "192.168.43.1",
                "proxy_port": 10808,
                "pac_port": 10809,
                "username": profile.hotspot_user,
                "password": profile.hotspot_password,
            }),
        ));
    }
    let mut domains: Vec<Value> = profile
        .custom_proxy_domains
        .iter()
        .map(|domain| json!({ "domain": domain, "route": "PROXY" }))
        .collect();
    domains.extend(
        profile
            .custom_direct_domains
            .iter()
            .map(|domain| json!({ "domain": domain, "route": "DIRECT" })),
    );
    values.push((KEY_DOMAINS, Value::Array(domains)));
    let youtube_direct = profile.youtube_channel == "direct-out";
    values.push((
        KEY_ROUTING,
        json!({
            "routing_mode": if profile.full_tunnel_mode { "FULL_TUNNEL" } else { "SMART" },
            "youtube_enabled": !youtube_direct,
            "youtube_channel": if youtube_direct { "direct-out" } else { "warp-amnezia-out" },
            "data_saver_enabled": profile.data_saver_enabled,
            "ai_guard_openai": profile.ai_guard_openai,
            "ai_guard_gemini": profile.ai_guard_gemini,
            "process_proxy": profile.process_proxy,
            "process_direct": profile.process_direct,
        }),
    ));
    values
}

fn skip_initial_empty_domains(key: &str, value: &Value, meta: &SyncMetaFile) -> bool {
    key == KEY_DOMAINS
        && !meta.records.contains_key(key)
        && value.as_array().is_some_and(|items| items.is_empty())
}

pub fn build_local_records(
    profile: &ProfileInput,
    meta: &SyncMetaFile,
    now: i64,
) -> Vec<SyncRecord> {
    encode_values(profile)
        .into_iter()
        .filter_map(|(key, value)| {
            if skip_initial_empty_domains(key, &value, meta) {
                return None;
            }
            let hash = hash_value(&value);
            let updated_at = meta
                .records
                .get(key)
                .filter(|entry| entry.hash == hash)
                .map(|entry| entry.updated_at)
                .unwrap_or(now);
            Some(SyncRecord {
                key: key.to_string(),
                value,
                updated_at,
            })
        })
        .collect()
}

fn record_value<'a>(
    remote: &'a [SyncRecord],
    key: &str,
) -> Option<&'a Value> {
    remote
        .iter()
        .filter(|record| record.key == key && record.updated_at <= i64::MAX / 2)
        .max_by_key(|record| record.updated_at)
        .map(|record| &record.value)
}

fn parse_domains(value: &Value) -> Option<(Vec<String>, Vec<String>)> {
    let items = value.as_array()?;
    let mut proxy = BTreeSet::new();
    let mut direct = BTreeSet::new();
    for item in items {
        let (domain, is_direct) = if let Some(text) = item.as_str() {
            (text, false)
        } else if let Some(object) = item.as_object() {
            let is_direct = match object.get("route").and_then(Value::as_str) {
                Some("DIRECT") => true,
                Some("PROXY") | None => false,
                Some(_) => return None,
            };
            (object.get("domain").and_then(Value::as_str)?, is_direct)
        } else {
            return None;
        };
        let domain = domain.trim().to_ascii_lowercase();
        if !valid_domain(&domain) {
            return None;
        }
        if is_direct {
            direct.insert(domain);
        } else {
            proxy.insert(domain);
        }
    }
    Some((proxy.into_iter().collect(), direct.into_iter().collect()))
}

fn apply_routing(
    profile: &mut ProfileInput,
    value: &Value,
) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let mut candidate = profile.clone();
    let mut provided = 0usize;
    if let Some(raw) = object.get("routing_mode") {
        match raw.as_str() {
            Some("SMART") => {
                candidate.full_tunnel_mode = false;
                provided += 1;
            }
            Some("FULL_TUNNEL") => {
                candidate.full_tunnel_mode = true;
                provided += 1;
            }
            _ => return false,
        }
    }
    for key in ["data_saver_enabled", "ai_guard_openai", "ai_guard_gemini"] {
        if let Some(raw) = object.get(key) {
            let Some(flag) = raw.as_bool() else {
                return false;
            };
            match key {
                "data_saver_enabled" => candidate.data_saver_enabled = flag,
                "ai_guard_openai" => candidate.ai_guard_openai = flag,
                "ai_guard_gemini" => candidate.ai_guard_gemini = flag,
                _ => {}
            }
            provided += 1;
        }
    }
    if let Some(raw) = object.get("youtube_channel") {
        match raw.as_str() {
            Some("direct-out") => {
                candidate.youtube_channel = "direct-out".into();
                provided += 1;
            }
            Some("warp-amnezia-out") => {
                candidate.youtube_channel = "warp-amnezia-out".into();
                provided += 1;
            }
            _ => return false,
        }
    }
    if let Some(raw) = object.get("youtube_enabled") {
        let Some(enabled) = raw.as_bool() else {
            return false;
        };
        if !enabled {
            candidate.youtube_channel = "direct-out".into();
        } else if candidate.youtube_channel == "direct-out" {
            candidate.youtube_channel = "warp-amnezia-out".into();
        }
        provided += 1;
    }
    for key in ["process_proxy", "process_direct"] {
        if let Some(raw) = object.get(key) {
            let Some(items) = raw.as_array() else {
                return false;
            };
            let mut parsed = Vec::new();
            for item in items {
                let Some(text) = item.as_str() else {
                    return false;
                };
                let text = text.trim();
                if text.len() > 260 || text.chars().any(char::is_control) {
                    return false;
                }
                if !text.is_empty() {
                    parsed.push(text.to_string());
                }
            }
            if parsed.len() > 256 {
                return false;
            }
            match key {
                "process_proxy" => candidate.process_proxy = parsed,
                "process_direct" => candidate.process_direct = parsed,
                _ => {}
            }
            provided += 1;
        }
    }
    if provided == 0 {
        return false;
    }
    *profile = candidate;
    true
}

pub fn apply_records(
    profile: &ProfileInput,
    remote: &[SyncRecord],
) -> (ProfileInput, Vec<String>) {
    let mut updated = profile.clone();
    let mut applied = Vec::new();
    if let Some(value) = record_value(remote, KEY_WARP) {
        if let Some(object) = value.as_object() {
            let valid = (|| -> Option<()> {
                let private_key = object.get("private_key")?.as_str()?;
                let ipv6 = object.get("ipv6_address")?.as_str()?;
                let server = object.get("server")?.as_str()?;
                let port = object.get("server_port")?.as_u64()?;
                let reserved = object.get("reserved")?.as_array()?;
                let jc = object.get("jc")?.as_u64()?;
                let jmin = object.get("jmin")?.as_u64()?;
                let jmax = object.get("jmax")?.as_u64()?;
                if !clean(private_key)
                    || !private_key.chars().all(|c| !c.is_whitespace())
                    || !clean(ipv6)
                    || !safe_host(server)
                    || !(1..=65535).contains(&port)
                    || reserved.len() != 3
                    || !(3..=6).contains(&jc)
                    || !(40..=60).contains(&jmin)
                    || !(80..=120).contains(&jmax)
                    || jmin >= jmax
                {
                    return None;
                }
                let mut reserved_bytes = [0u8; 3];
                for (index, item) in reserved.iter().enumerate() {
                    let byte = item.as_u64()?;
                    if byte > 255 {
                        return None;
                    }
                    reserved_bytes[index] = byte as u8;
                }
                updated.warp_private_key = private_key.to_string();
                updated.warp_ipv6 = ipv6.to_string();
                updated.warp_server = server.to_string();
                updated.warp_port = port as u16;
                updated.reserved = reserved_bytes;
                updated.jc = jc as u8;
                updated.jmin = jmin as u8;
                updated.jmax = jmax as u8;
                Some(())
            })();
            if valid.is_some() {
                applied.push(KEY_WARP.to_string());
            }
        }
    }
    if let Some(value) = record_value(remote, KEY_WORKER) {
        if let Some(object) = value.as_object() {
            let valid = (|| -> Option<()> {
                let server = object.get("server")?.as_str()?;
                let uuid = object.get("uuid")?.as_str()?;
                let domain = object.get("domain")?.as_str()?;
                let proxy_ip = object.get("proxy_ip")?.as_str()?;
                if !safe_host(server) || !safe_host(domain) || !safe_host(proxy_ip) || !clean(uuid) || uuid.chars().any(char::is_whitespace) {
                    return None;
                }
                updated.worker_server = server.to_string();
                updated.worker_uuid = uuid.to_string();
                updated.worker_domain = domain.to_string();
                updated.proxy_ip = proxy_ip.to_string();
                Some(())
            })();
            if valid.is_some() {
                applied.push(KEY_WORKER.to_string());
            }
        }
    }
    if let Some(value) = record_value(remote, KEY_SMART_DNS) {
        if let Some(doh_host) = value.get("doh_host").and_then(Value::as_str) {
            if safe_host(doh_host) {
                updated.smart_dns_host = doh_host.to_string();
                applied.push(KEY_SMART_DNS.to_string());
            }
        }
    }
    if let Some(value) = record_value(remote, KEY_HOTSPOT) {
        if let Some(object) = value.as_object() {
            if let (Some(user), Some(password)) = (
                object.get("username").and_then(Value::as_str),
                object.get("password").and_then(Value::as_str),
            ) {
                if clean(user) && clean(password) {
                    updated.hotspot_user = user.to_string();
                    updated.hotspot_password = password.to_string();
                    applied.push(KEY_HOTSPOT.to_string());
                }
            }
        }
    }
    if let Some(value) = record_value(remote, KEY_DOMAINS) {
        if let Some((proxy, direct)) = parse_domains(value) {
            updated.custom_proxy_domains = proxy;
            updated.custom_direct_domains = direct;
            applied.push(KEY_DOMAINS.to_string());
        }
    }
    if let Some(value) = record_value(remote, KEY_ROUTING) {
        if apply_routing(&mut updated, value) {
            applied.push(KEY_ROUTING.to_string());
        }
    }
    (updated, applied)
}

pub fn update_meta_after_merge(
    profile: &ProfileInput,
    previous: &SyncMetaFile,
    merged: &[SyncRecord],
    applied: &[String],
    now: i64,
) -> SyncMetaFile {
    let max_allowed = now.saturating_add(MAX_FUTURE_SKEW_SECS);
    let mut records = BTreeMap::new();
    for (key, value) in encode_values(profile) {
        let hash = hash_value(&value);
        let updated_at = if applied.iter().any(|applied_key| applied_key == key) {
            merged
                .iter()
                .filter(|record| record.key == key && record.updated_at <= max_allowed)
                .map(|record| record.updated_at)
                .max()
                .unwrap_or(now)
        } else {
            previous
                .records
                .get(key)
                .filter(|entry| entry.hash == hash)
                .map(|entry| entry.updated_at)
                .unwrap_or(now)
        };
        records.insert(key.to_string(), SyncMetaEntry { hash, updated_at });
    }
    SyncMetaFile { records }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileInput;

    fn sample_profile() -> ProfileInput {
        ProfileInput {
            clash_secret: "test-clash-secret".into(),
            warp_private_key: "test-warp-private-key".into(),
            warp_ipv6: "2606:4700:110:8a36:df92:102a:9602:fa18".into(),
            warp_server: "162.159.192.1".into(),
            warp_port: 2408,
            reserved: [1, 2, 3],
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
            custom_proxy_domains: vec!["api.example.org".into()],
            custom_direct_domains: vec!["direct.example.org".into()],
            ..ProfileInput::preview()
        }
    }

    #[test]
    fn local_records_reuse_timestamp_for_unchanged_values_and_track_changes() {
        let mut profile = sample_profile();
        let meta = SyncMetaFile::default();
        let first = build_local_records(&profile, &meta, 1000);
        assert!(first.iter().all(|record| record.updated_at == 1000));
        let applied_keys: Vec<String> = first.iter().map(|record| record.key.clone()).collect();
        let meta = update_meta_after_merge(&profile, &SyncMetaFile::default(), &first, &applied_keys, 1000);
        let second = build_local_records(&profile, &meta, 2000);
        assert!(second.iter().all(|record| record.updated_at == 1000));
        profile.custom_proxy_domains = vec!["new.example.org".into()];
        let third = build_local_records(&profile, &meta, 3000);
        let domains = third.iter().find(|record| record.key == KEY_DOMAINS).unwrap();
        assert_eq!(domains.updated_at, 3000);
        let empty_domains = ProfileInput {
            custom_proxy_domains: vec![],
            custom_direct_domains: vec![],
            ..profile.clone()
        };
        let fresh = build_local_records(&empty_domains, &SyncMetaFile::default(), 4000);
        assert!(!fresh.iter().any(|record| record.key == KEY_DOMAINS));
        let mut domains_meta = SyncMetaFile::default();
        domains_meta.records.insert(
            KEY_DOMAINS.to_string(),
            SyncMetaEntry {
                hash: "previous-domains".into(),
                updated_at: 1000,
            },
        );
        let cleared = build_local_records(&empty_domains, &domains_meta, 4000);
        assert!(cleared.iter().any(|record| {
            record.key == KEY_DOMAINS
                && record.value.as_array().is_some_and(|items| items.is_empty())
                && record.updated_at == 4000
        }));
    }

    #[test]
    fn apply_android_style_records_updates_profile_and_rejects_invalid() {
        let profile = ProfileInput {
            warp_private_key: "<WARP_PRIVATE_KEY_X25519>".into(),
            worker_server: "<CLEAN_CLOUDFLARE_IP_OR_WORKER_HOST>".into(),
            custom_proxy_domains: vec![],
            ..sample_profile()
        };
        let remote = vec![
            SyncRecord {
                key: KEY_WARP.into(),
                value: json!({
                    "private_key": "android-warp-key",
                    "ipv6_address": "2606:4700:110:8a36:df92:102a:9602:fa18",
                    "server": "162.159.192.1",
                    "server_port": 2408,
                    "reserved": [4, 5, 6],
                    "jc": 5,
                    "jmin": 45,
                    "jmax": 90
                }),
                updated_at: 100,
            },
            SyncRecord {
                key: KEY_WORKER.into(),
                value: json!({
                    "server": "worker.example.com",
                    "port": 443,
                    "uuid": "android-uuid",
                    "domain": "worker.example.com",
                    "proxy_ip": "203.0.113.20"
                }),
                updated_at: 100,
            },
            SyncRecord {
                key: KEY_DOMAINS.into(),
                value: json!([
                    { "domain": "Claude.ai", "route": "PROXY" },
                    { "domain": "Direct.Example.org", "route": "DIRECT" },
                    "api.example.org"
                ]),
                updated_at: 100,
            },
            SyncRecord {
                key: KEY_SMART_DNS.into(),
                value: json!({ "doh_host": "dns.google" }),
                updated_at: 100,
            },
            SyncRecord {
                key: KEY_ROUTING.into(),
                value: json!({
                    "routing_mode": "FULL_TUNNEL",
                    "youtube_enabled": false,
                    "data_saver_enabled": false,
                    "ai_guard_openai": false,
                    "ai_guard_gemini": true,
                    "telegram_channel": "warp-amnezia-out",
                    "claude_channel": "cf-worker-vless-out",
                    "ai_general_channel": "primary-auto-out",
                    "youtube_channel": "direct-out",
                    "excluded_packages": ["com.android.settings"]
                }),
                updated_at: 100,
            },
            SyncRecord {
                key: KEY_HOTSPOT.into(),
                value: json!({ "username": "rsuser", "password": "synced-password" }),
                updated_at: 100,
            },
        ];
        let (updated, applied) = apply_records(&profile, &remote);
        assert!(applied.contains(&KEY_WARP.to_string()));
        assert!(applied.contains(&KEY_WORKER.to_string()));
        assert_eq!(updated.warp_private_key, "android-warp-key");
        assert_eq!(updated.worker_uuid, "android-uuid");
        assert_eq!(updated.custom_proxy_domains, vec!["api.example.org", "claude.ai"]);
        assert_eq!(updated.custom_direct_domains, vec!["direct.example.org"]);
        assert_eq!(updated.smart_dns_host, "dns.google");
        assert!(updated.full_tunnel_mode);
        assert!(!updated.data_saver_enabled);
        assert_eq!(updated.youtube_channel, "direct-out");
        assert_eq!(updated.hotspot_password, "synced-password");
        assert_eq!(updated.process_proxy, vec!["antigravity-cli.exe"]);
        assert!(updated.validate().is_empty());

        let invalid = vec![SyncRecord {
            key: KEY_WARP.into(),
            value: json!({ "private_key": "x", "server": "bad host" }),
            updated_at: 100,
        }];
        let (unchanged, none) = apply_records(&updated, &invalid);
        assert!(none.is_empty());
        assert_eq!(unchanged.warp_private_key, "android-warp-key");
    }
}
