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
pub const KEY_SERVERS: &str = "servers";
pub const KEY_NETWORK_PROFILES: &str = "network_profiles";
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

pub fn save_meta(path: &Path, meta: &SyncMetaFile) -> Result<(), String> {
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
    clean(value)
        && !value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '&'))
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.contains('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

fn encode_custom_server_for_android(node: &crate::servers::CustomServerNode) -> Value {
    let protocol = match node.protocol {
        crate::servers::ServerProtocol::VlessReality => "VLESS_REALITY",
        crate::servers::ServerProtocol::VlessWs => "VLESS_WS",
        crate::servers::ServerProtocol::Hysteria2 => "HYSTERIA2",
        crate::servers::ServerProtocol::Tuic => "TUIC",
        crate::servers::ServerProtocol::Trojan => "TROJAN",
        crate::servers::ServerProtocol::Shadowsocks => "SHADOWSOCKS",
        crate::servers::ServerProtocol::Wireguard => "WIREGUARD",
        crate::servers::ServerProtocol::Socks5 => "SOCKS5",
        crate::servers::ServerProtocol::HttpProxy => "HTTP_PROXY",
        crate::servers::ServerProtocol::Ssh => "SSH",
        crate::servers::ServerProtocol::Anytls => "ANYTLS",
    };
    json!({
        "id": node.id,
        "name": node.name,
        "protocol": protocol,
        "server": node.server,
        "port": node.port,
        "enabled": node.enabled,
        "region": node.region,
        "country_code": node.country_code,
        "countryCode": node.country_code,
        "uuidOrPassword": node.uuid_or_password,
        "sni": node.sni,
        "flow": node.flow,
        "publicKey": node.public_key,
        "shortId": node.short_id,
        "fingerprint": crate::servers::sanitize_utls_fingerprint(&node.fingerprint),
        "wsPath": node.ws_path,
        "wsHost": node.ws_host,
        "obfsType": node.obfs_type,
        "obfsPassword": node.obfs_password,
        "grpcServiceName": node.grpc_service_name,
        "httpUpgrade": node.http_upgrade,
        "congestionControl": node.congestion_control,
        "ssMethod": node.ss_method,
        "wgPrivateKey": node.wg_private_key,
        "wgPeerPublicKey": node.wg_peer_public_key,
        "wgAddressV4": node.wg_address_v4,
        "wgAddressV6": node.wg_address_v6,
        "wgReserved": node.wg_reserved,
        "qualityScore": node.quality_score,
        "verifiedHf": node.verified_hf,
        "verifiedClaude": node.verified_claude,
        "verifiedTelegram": node.verified_telegram,
        "verifiedYoutube": node.verified_youtube,
        "lastLatencyMs": node.last_latency_ms,
        "sourceFeed": node.source_feed,
        "pinned": node.pinned,
        "lastVerifiedMs": node.last_verified_ms,
    })
}

fn decode_custom_server_from_sync(val: &Value) -> Option<crate::servers::CustomServerNode> {
    let obj = val.as_object()?;
    let str_any = |snake: &str, camel: &str| -> String {
        obj.get(snake)
            .or_else(|| obj.get(camel))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let proto_raw = str_any("protocol", "protocol").to_ascii_uppercase();
    let protocol = match proto_raw.as_str() {
        "VLESS_REALITY" => crate::servers::ServerProtocol::VlessReality,
        "VLESS_WS" => crate::servers::ServerProtocol::VlessWs,
        "HYSTERIA2" | "HY2" => crate::servers::ServerProtocol::Hysteria2,
        "TUIC" => crate::servers::ServerProtocol::Tuic,
        "TROJAN" => crate::servers::ServerProtocol::Trojan,
        "SHADOWSOCKS" | "SS" => crate::servers::ServerProtocol::Shadowsocks,
        "WIREGUARD" | "WG" => crate::servers::ServerProtocol::Wireguard,
        "SOCKS5" | "SOCKS" => crate::servers::ServerProtocol::Socks5,
        "HTTP_PROXY" | "HTTP" | "HTTPS" => crate::servers::ServerProtocol::HttpProxy,
        "SSH" => crate::servers::ServerProtocol::Ssh,
        "ANYTLS" | "ANY_TLS" => crate::servers::ServerProtocol::Anytls,
        _ => return None,
    };
    let server = str_any("server", "server");
    if crate::servers::is_private_or_loopback_host(&server) {
        return None;
    }
    let port_u64 = obj.get("port").and_then(Value::as_u64)?;
    if !(1..=65535).contains(&port_u64) {
        return None;
    }
    let fp = crate::servers::sanitize_utls_fingerprint(&str_any("fingerprint", "fingerprint"));
    let wg_reserved: Vec<u8> = obj
        .get("wg_reserved")
        .or_else(|| obj.get("wgReserved"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .take(3)
                .collect()
        })
        .unwrap_or_default();
    let node = crate::servers::CustomServerNode {
        id: str_any("id", "id"),
        name: str_any("name", "name"),
        protocol,
        server,
        port: port_u64 as u16,
        enabled: obj.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        region: str_any("region", "region"),
        country_code: str_any("country_code", "countryCode"),
        uuid_or_password: str_any("uuid_or_password", "uuidOrPassword"),
        sni: str_any("sni", "sni"),
        flow: str_any("flow", "flow"),
        public_key: str_any("public_key", "publicKey"),
        short_id: str_any("short_id", "shortId"),
        fingerprint: fp,
        ws_path: str_any("ws_path", "wsPath"),
        ws_host: str_any("ws_host", "wsHost"),
        obfs_type: str_any("obfs_type", "obfsType"),
        obfs_password: str_any("obfs_password", "obfsPassword"),
        grpc_service_name: str_any("grpc_service_name", "grpcServiceName"),
        http_upgrade: obj
            .get("http_upgrade")
            .or_else(|| obj.get("httpUpgrade"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        congestion_control: str_any("congestion_control", "congestionControl"),
        ss_method: str_any("ss_method", "ssMethod"),
        wg_private_key: str_any("wg_private_key", "wgPrivateKey"),
        wg_peer_public_key: str_any("wg_peer_public_key", "wgPeerPublicKey"),
        wg_address_v4: str_any("wg_address_v4", "wgAddressV4"),
        wg_address_v6: str_any("wg_address_v6", "wgAddressV6"),
        wg_reserved,
        jc: obj
            .get("jc")
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok()),
        jmin: obj
            .get("jmin")
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok()),
        jmax: obj
            .get("jmax")
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok()),
        quality_score: obj
            .get("quality_score")
            .or_else(|| obj.get("qualityScore"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(100) as u8,
        verified_hf: obj
            .get("verified_hf")
            .or_else(|| obj.get("verifiedHf"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        verified_claude: obj
            .get("verified_claude")
            .or_else(|| obj.get("verifiedClaude"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        verified_telegram: obj
            .get("verified_telegram")
            .or_else(|| obj.get("verifiedTelegram"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        verified_youtube: obj
            .get("verified_youtube")
            .or_else(|| obj.get("verifiedYoutube"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        pinned: obj.get("pinned").and_then(Value::as_bool).unwrap_or(false),
        last_verified_ms: obj
            .get("last_verified_ms")
            .or_else(|| obj.get("lastVerifiedMs"))
            .and_then(Value::as_i64)
            .unwrap_or(0),
        last_latency_ms: obj
            .get("last_latency_ms")
            .or_else(|| obj.get("lastLatencyMs"))
            .and_then(Value::as_i64)
            .unwrap_or(-1),
        source_feed: str_any("source_feed", "sourceFeed"),
    };
    if node.id.is_empty() || node.validate().is_err() {
        return None;
    }
    Some(node)
}

fn encode_values(profile: &ProfileInput) -> Vec<(&'static str, Value)> {
    encode_values_with_networks(profile, None)
}

fn encode_values_with_networks(
    profile: &ProfileInput,
    network_profiles_json: Option<&str>,
) -> Vec<(&'static str, Value)> {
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
        values.push((
            KEY_SMART_DNS,
            json!({
                "doh_host": profile.smart_dns_host,
                "fallback_dns_host": profile.fallback_dns_host,
            }),
        ));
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
            "telegram_channel": profile.telegram_channel,
            "claude_channel": profile.claude_channel,
            "ai_general_channel": profile.ai_general_channel,
            "youtube_channel": if youtube_direct { "direct-out" } else { "warp-amnezia-out" },
            "huggingface_channel": profile.huggingface_channel,
            "data_saver_enabled": profile.data_saver_enabled,
            "ai_guard_openai": profile.ai_guard_openai,
            "ai_guard_gemini": profile.ai_guard_gemini,
            "transit_mode": profile.transit_mode,
            "cloudflare_free_mode": profile.cloudflare_free_mode,
            "warp_masque_enabled": profile.warp_masque_enabled,
            "bypass_ai_extended": profile.bypass_ai_extended,
            "bypass_dev_cloud": profile.bypass_dev_cloud,
            "bypass_productivity": profile.bypass_productivity,
            "bypass_social_comm": profile.bypass_social_comm,
            "bypass_media_travel": profile.bypass_media_travel,
            "tls_fragment_enabled": profile.tls_fragment_enabled,
            "watchdog_enabled": profile.watchdog_enabled,
            "auto_refresh_hours": profile.auto_refresh_hours,
            "geoip_ru_direct": profile.geoip_ru_direct,
            "active_scenario": profile.active_scenario,
            "bypass_google_auth": profile.bypass_google_auth,
            "transport_override": profile.transport_override,
            "wifi_profile": profile.wifi_profile.normalized(),
            "mobile_profile": profile.mobile_profile.normalized(),
            "process_proxy": profile.process_proxy,
            "process_direct": profile.process_direct,
            // MeshVPN SmartRoute settings travel as one nested object whose fields
            // are exactly the snake_case MeshSettings contract (parity with Android).
            "mesh": serde_json::to_value(&profile.mesh).unwrap_or_else(|_| json!({})),
        }),
    ));
    if !profile.extra_worker_relays.is_empty()
        || !profile.custom_servers.is_empty()
        || !profile.subscription_urls.is_empty()
    {
        let servers_json: Vec<Value> = profile
            .custom_servers
            .iter()
            .take(64)
            .map(encode_custom_server_for_android)
            .collect();
        values.push((
            KEY_SERVERS,
            json!({
                "extra_worker_relays": profile.extra_worker_relays,
                "custom_servers": servers_json,
                "subscription_urls": profile.subscription_urls.iter().take(32).collect::<Vec<_>>(),
            }),
        ));
    }
    if let Some(np_json) = network_profiles_json.filter(|s| !s.trim().is_empty()) {
        values.push((KEY_NETWORK_PROFILES, Value::String(np_json.to_string())));
    }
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
    build_local_records_with_networks(profile, None, meta, now)
}

pub fn build_local_records_with_networks(
    profile: &ProfileInput,
    network_profiles_json: Option<&str>,
    meta: &SyncMetaFile,
    now: i64,
) -> Vec<SyncRecord> {
    encode_values_with_networks(profile, network_profiles_json)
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

fn record_value<'a>(remote: &'a [SyncRecord], key: &str) -> Option<&'a Value> {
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

fn apply_routing(profile: &mut ProfileInput, value: &Value) -> bool {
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
    for key in [
        "data_saver_enabled",
        "ai_guard_openai",
        "ai_guard_gemini",
        "transit_mode",
        "cloudflare_free_mode",
        "warp_masque_enabled",
        "bypass_ai_extended",
        "bypass_dev_cloud",
        "bypass_productivity",
        "bypass_social_comm",
        "bypass_media_travel",
        "tls_fragment_enabled",
        "watchdog_enabled",
        "geoip_ru_direct",
        "bypass_google_auth",
    ] {
        if let Some(raw) = object.get(key) {
            let Some(flag) = raw.as_bool() else {
                return false;
            };
            match key {
                "data_saver_enabled" => candidate.data_saver_enabled = flag,
                "ai_guard_openai" => candidate.ai_guard_openai = flag,
                "ai_guard_gemini" => candidate.ai_guard_gemini = flag,
                "transit_mode" => candidate.transit_mode = flag,
                "cloudflare_free_mode" => candidate.cloudflare_free_mode = flag,
                "warp_masque_enabled" => candidate.warp_masque_enabled = flag,
                "bypass_ai_extended" => candidate.bypass_ai_extended = flag,
                "bypass_dev_cloud" => candidate.bypass_dev_cloud = flag,
                "bypass_productivity" => candidate.bypass_productivity = flag,
                "bypass_social_comm" => candidate.bypass_social_comm = flag,
                "bypass_media_travel" => candidate.bypass_media_travel = flag,
                "tls_fragment_enabled" => candidate.tls_fragment_enabled = flag,
                "watchdog_enabled" => candidate.watchdog_enabled = flag,
                "geoip_ru_direct" => candidate.geoip_ru_direct = flag,
                "bypass_google_auth" => candidate.bypass_google_auth = flag,
                _ => {}
            }
            provided += 1;
        }
    }
    if let Some(raw) = object.get("active_scenario") {
        if let Some(s) = raw.as_str() {
            if matches!(s, "" | "train" | "ai_pro" | "hotel" | "home") {
                candidate.active_scenario = s.to_string();
                provided += 1;
            }
        }
    }
    if let Some(raw) = object.get("transport_override") {
        if let Some(s) = raw.as_str() {
            if matches!(s, "auto" | "wifi" | "mobile") {
                candidate.transport_override = s.to_string();
                provided += 1;
            }
        }
    }
    if let Some(raw) = object.get("wifi_profile") {
        if let Ok(wp) =
            serde_json::from_value::<crate::config::TransportProfileSettings>(raw.clone())
        {
            candidate.wifi_profile = wp.normalized();
            provided += 1;
        }
    }
    if let Some(raw) = object.get("mobile_profile") {
        if let Ok(mp) =
            serde_json::from_value::<crate::config::TransportProfileSettings>(raw.clone())
        {
            candidate.mobile_profile = mp.normalized();
            provided += 1;
        }
    }
    if let Some(raw) = object.get("auto_refresh_hours") {
        let Some(hours) = raw.as_u64().filter(|&h| h <= 168) else {
            return false;
        };
        candidate.auto_refresh_hours = hours as u16;
        provided += 1;
    }
    if let Some(raw) = object.get("huggingface_channel") {
        match raw.as_str() {
            Some(
                ch @ ("primary-auto-out"
                | "warp-amnezia-out"
                | "cf-worker-vless-out"
                | "direct-out"),
            ) => {
                candidate.huggingface_channel = ch.into();
                provided += 1;
            }
            _ => return false,
        }
    }
    if let Some(raw) = object.get("telegram_channel") {
        match raw.as_str() {
            Some(ch @ ("primary-auto-out" | "warp-amnezia-out" | "cf-worker-vless-out")) => {
                candidate.telegram_channel = ch.into();
                provided += 1;
            }
            _ => return false,
        }
    }
    if let Some(raw) = object.get("claude_channel") {
        match raw.as_str() {
            Some(ch @ ("warp-amnezia-out" | "cf-worker-vless-out")) => {
                candidate.claude_channel = ch.into();
                provided += 1;
            }
            _ => return false,
        }
    }
    if let Some(raw) = object.get("ai_general_channel") {
        match raw.as_str() {
            Some(ch @ ("primary-auto-out" | "warp-amnezia-out" | "cf-worker-vless-out")) => {
                candidate.ai_general_channel = ch.into();
                provided += 1;
            }
            _ => return false,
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
    // Nested MeshVPN settings object (single source of truth for mesh_* fields).
    if let Some(raw_mesh) = object.get("mesh") {
        if !raw_mesh.is_null() {
            candidate.mesh = serde_json::from_value::<crate::mesh::MeshSettings>(raw_mesh.clone())
                .unwrap_or_default()
                .normalized();
            provided += 1;
        }
    }
    if provided == 0 {
        return false;
    }
    *profile = candidate;
    true
}

pub fn apply_records(profile: &ProfileInput, remote: &[SyncRecord]) -> (ProfileInput, Vec<String>) {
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
                if !safe_host(server)
                    || !safe_host(domain)
                    || !safe_host(proxy_ip)
                    || !clean(uuid)
                    || uuid.chars().any(char::is_whitespace)
                {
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
            if !doh_host.trim().is_empty()
                && !doh_host.contains('<')
                && !doh_host.chars().any(char::is_whitespace)
            {
                updated.smart_dns_host = doh_host.trim().to_string();
                if let Some(fb) = value.get("fallback_dns_host").and_then(Value::as_str) {
                    if !fb.contains('<') && !fb.chars().any(char::is_whitespace) {
                        updated.fallback_dns_host = fb.trim().to_string();
                    }
                }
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
    if let Some(value) = record_value(remote, KEY_SERVERS) {
        if let Some(object) = value.as_object() {
            let mut changed = false;
            if let Some(relays) = object.get("extra_worker_relays").and_then(Value::as_array) {
                let parsed: Vec<String> = relays
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|id| crate::servers::find_relay(id).is_some())
                    .map(|s| s.to_string())
                    .take(16)
                    .collect();
                updated.extra_worker_relays = parsed;
                changed = true;
            }
            if let Some(list) = object.get("custom_servers").and_then(Value::as_array) {
                let mut parsed: Vec<crate::servers::CustomServerNode> = Vec::new();
                for item in list.iter().take(64) {
                    if let Some(node) = decode_custom_server_from_sync(item) {
                        if !parsed.iter().any(|existing| existing.id == node.id) {
                            parsed.push(node);
                        }
                    }
                }
                if !parsed.is_empty() || list.is_empty() {
                    updated.custom_servers = parsed;
                    changed = true;
                }
            }
            if let Some(urls) = object.get("subscription_urls").and_then(Value::as_array) {
                let parsed: Vec<String> = urls
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|u| {
                        u.starts_with("https://")
                            && u.len() <= 512
                            && !u.chars().any(char::is_whitespace)
                    })
                    .map(|s| s.to_string())
                    .take(32)
                    .collect();
                updated.subscription_urls = parsed;
                changed = true;
            }
            if changed {
                applied.push(KEY_SERVERS.to_string());
            }
        }
    }
    (updated, applied)
}

pub fn extract_network_profiles(remote: &[SyncRecord]) -> Option<String> {
    let raw = record_value(remote, KEY_NETWORK_PROFILES)?.as_str()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 * 1024 {
        return None;
    }
    serde_json::from_str::<Value>(trimmed).ok()?;
    Some(trimmed.to_string())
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
        let meta = update_meta_after_merge(
            &profile,
            &SyncMetaFile::default(),
            &first,
            &applied_keys,
            1000,
        );
        let second = build_local_records(&profile, &meta, 2000);
        assert!(second.iter().all(|record| record.updated_at == 1000));
        profile.custom_proxy_domains = vec!["new.example.org".into()];
        let third = build_local_records(&profile, &meta, 3000);
        let domains = third
            .iter()
            .find(|record| record.key == KEY_DOMAINS)
            .unwrap();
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
                && record
                    .value
                    .as_array()
                    .is_some_and(|items| items.is_empty())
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
        assert_eq!(
            updated.custom_proxy_domains,
            vec!["api.example.org", "claude.ai"]
        );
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

    #[test]
    fn servers_and_network_profiles_sync_roundtrip_with_android_schema() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let mut p = sample_profile();
        let node = crate::servers::parse_server_uri(&format!(
            "vless://{test_id}@198.51.100.55:443?security=reality&type=grpc&serviceName=tun&sni=www.cloudflare.com&pbk=KEY55&fp=qq#EE%20Sync"
        ))
        .expect("node");
        p.custom_servers = vec![node];
        p.extra_worker_relays = vec!["nl".into()];
        let np_json = r#"{"records":[]}"#;

        let local =
            build_local_records_with_networks(&p, Some(np_json), &SyncMetaFile::default(), 5000);
        let servers_rec = local
            .iter()
            .find(|r| r.key == KEY_SERVERS)
            .expect("servers rec");
        let list = servers_rec.value["custom_servers"]
            .as_array()
            .expect("list");
        assert_eq!(list[0]["protocol"], "VLESS_REALITY");
        assert_eq!(list[0]["fingerprint"], "chrome");
        assert_eq!(list[0]["grpcServiceName"], "tun");

        let target = sample_profile();
        let (merged, applied) = apply_records(&target, &local);
        assert!(applied.contains(&KEY_SERVERS.to_string()));
        assert_eq!(merged.custom_servers.len(), 1);
        assert_eq!(merged.custom_servers[0].grpc_service_name, "tun");
        assert_eq!(merged.extra_worker_relays, vec!["nl"]);
        assert_eq!(extract_network_profiles(&local).as_deref(), Some(np_json));
    }

    #[test]
    fn channels_and_subscription_urls_roundtrip() {
        let mut p = sample_profile();
        p.telegram_channel = "cf-worker-vless-out".into();
        p.claude_channel = "warp-amnezia-out".into();
        p.ai_general_channel = "warp-amnezia-out".into();
        p.subscription_urls = vec!["https://example.com/sub.txt".into()];
        let local = build_local_records(&p, &SyncMetaFile::default(), 6000);
        let target = sample_profile();
        let (merged, applied) = apply_records(&target, &local);
        assert!(applied.contains(&KEY_ROUTING.to_string()));
        assert!(applied.contains(&KEY_SERVERS.to_string()));
        assert_eq!(merged.telegram_channel, "cf-worker-vless-out");
        assert_eq!(merged.claude_channel, "warp-amnezia-out");
        assert_eq!(merged.ai_general_channel, "warp-amnezia-out");
        assert_eq!(
            merged.subscription_urls,
            vec!["https://example.com/sub.txt"]
        );
    }

    #[test]
    fn warp_masque_enabled_flag_syncs_without_secrets() {
        let mut p = sample_profile();
        p.warp_masque_enabled = true;
        let local = build_local_records(&p, &SyncMetaFile::default(), 7000);
        let routing = local
            .iter()
            .find(|r| r.key == KEY_ROUTING)
            .expect("routing record");
        assert_eq!(routing.value["warp_masque_enabled"], json!(true));
        assert!(routing.value.get("private_key").is_none());
        assert!(routing.value.get("access_token").is_none());

        let target = sample_profile();
        assert!(!target.warp_masque_enabled);
        let (merged, applied) = apply_records(&target, &local);
        assert!(applied.contains(&KEY_ROUTING.to_string()));
        assert!(merged.warp_masque_enabled);
    }
}
