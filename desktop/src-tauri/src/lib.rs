pub mod config;
pub mod diagnostics;
pub mod failover;
pub mod health;
pub mod mdns;
pub mod mesh;
pub mod pac;
pub mod pac_server;
pub mod platform;
pub mod profile_sync;
pub use roadshield_core_service as service;
pub mod servers;
pub mod sync;
pub mod sync_state;
pub mod tls;
pub mod updater;
pub mod usque;
pub mod warp;

use config::ProfileInput;
use diagnostics::{IpDnsAuditResult, LiveDomainSniffer, SniffedDomain};
use failover::FailoverClock;
use health::HealthItem;
use pac::PacConfig;
use serde::Serialize;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Manager, State};
use tauri_plugin_global_shortcut::GlobalShortcutExt;

const MAX_LOCAL_LOGS: usize = 250;
static HELLO_UNLOCKED_UNTIL: Mutex<Option<Instant>> = Mutex::new(None);
static ACTIVE_MIXED_PORT: AtomicU16 = AtomicU16::new(10808);

#[derive(Clone, Debug, Default, Serialize)]
pub struct WatchdogStatus {
    pub enabled: bool,
    pub last_check_ms: i64,
    pub last_ok_ms: i64,
    pub consecutive_failures: u32,
    pub auto_switches: u32,
    pub last_event: String,
    pub events: VecDeque<String>,
}

#[derive(Clone, Debug, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DailyTraffic {
    pub date: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

fn utc_today_string() -> String {
    let secs = SystemClock.now_ms() / 1000;
    format_utc_date(secs / 86_400)
}

fn format_utc_date(days_since_epoch: u64) -> String {
    let z = days_since_epoch as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn traffic_stats_file() -> PathBuf {
    app_data_dir().join("traffic-stats.json")
}

fn load_traffic_stats_from(path: &Path) -> Vec<DailyTraffic> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<DailyTraffic>>(&raw).ok())
        .unwrap_or_default()
}

fn record_traffic_delta_at(path: &Path, date: &str, up_delta: u64, down_delta: u64) -> Vec<DailyTraffic> {
    if up_delta == 0 && down_delta == 0 {
        return load_traffic_stats_from(path);
    }
    let mut stats = load_traffic_stats_from(path);
    if let Some(existing) = stats.iter_mut().find(|item| item.date == date) {
        existing.upload_bytes = existing.upload_bytes.saturating_add(up_delta);
        existing.download_bytes = existing.download_bytes.saturating_add(down_delta);
    } else {
        stats.push(DailyTraffic {
            date: date.to_string(),
            upload_bytes: up_delta,
            download_bytes: down_delta,
        });
    }
    stats.sort_by(|a, b| a.date.cmp(&b.date));
    if stats.len() > 14 {
        let drop_n = stats.len() - 14;
        stats.drain(0..drop_n);
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string(&stats) {
        let _ = std::fs::write(path, json);
    }
    stats
}

fn build_kill_switch_ps_script(enable: bool, singbox_path: &str) -> String {
    if !enable {
        return "Get-NetFirewallRule -DisplayName 'RoadShield-KillSwitch*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule".into();
    }
    let escaped = singbox_path.replace('\'', "''");
    format!(
        "Get-NetFirewallRule -DisplayName 'RoadShield-KillSwitch*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; \
         New-NetFirewallRule -DisplayName 'RoadShield-KillSwitch-AllowSingbox' -Direction Outbound -Action Allow -Program '{escaped}' | Out-Null; \
         New-NetFirewallRule -DisplayName 'RoadShield-KillSwitch-AllowLAN' -Direction Outbound -Action Allow -RemoteAddress @('127.0.0.0/8','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','::1/128','fe80::/10') | Out-Null; \
         New-NetFirewallRule -DisplayName 'RoadShield-KillSwitch-BlockTCP' -Direction Outbound -Protocol TCP -Action Block -RemoteAddress @('0.0.0.0-9.255.255.255','11.0.0.0-126.255.255.255','128.0.0.0-172.15.255.255','172.32.0.0-192.167.255.255','192.169.0.0-255.255.255.255') | Out-Null; \
         New-NetFirewallRule -DisplayName 'RoadShield-KillSwitch-BlockUDP' -Direction Outbound -Protocol UDP -Action Block -RemoteAddress @('0.0.0.0-9.255.255.255','11.0.0.0-126.255.255.255','128.0.0.0-172.15.255.255','172.32.0.0-192.167.255.255','192.169.0.0-255.255.255.255') | Out-Null"
    )
}

fn apply_kill_switch_script(script: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        let escaped = script.replace('\'', "''");
        let launcher = format!(
            "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-Command','{escaped}') -Verb RunAs -PassThru -Wait; exit $p.ExitCode"
        );
        let status = hidden_cmd("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &launcher])
            .status()
            .map_err(|e| format!("Не удалось запустить UAC PowerShell: {e}"))?;
        if !status.success() {
            return Err("Применение Firewall Kill Switch отменено или завершилось ошибкой".into());
        }
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let _ = script;
        Err("Kill Switch поддерживается только на Windows".into())
    }
}

pub struct SidecarState {
    child: Mutex<Option<Child>>,
    active_channel: Mutex<String>,
    started_at: Mutex<Option<Instant>>,
    system_proxy_enabled: AtomicBool,
    mixed_port: AtomicU16,
    clash_port: AtomicU16,
    logs: Arc<Mutex<VecDeque<String>>>,
    tray: Mutex<Option<tauri::tray::TrayIcon>>,
    watchdog: Arc<Mutex<WatchdogStatus>>,
    manual_disconnect_ssid: Mutex<Option<String>>,
    kill_switch_active: AtomicBool,
    last_traffic_totals: Mutex<(u64, u64)>,
    registered_hotkey: Mutex<String>,
    usque: Arc<crate::usque::UsqueState>,
}

impl Default for SidecarState {
    fn default() -> Self {
        Self {
            child: Mutex::new(None),
            active_channel: Mutex::new(String::new()),
            started_at: Mutex::new(None),
            system_proxy_enabled: AtomicBool::new(false),
            mixed_port: AtomicU16::new(10808),
            clash_port: AtomicU16::new(9090),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOCAL_LOGS))),
            tray: Mutex::new(None),
            watchdog: Arc::new(Mutex::new(WatchdogStatus {
                enabled: true,
                last_event: "Ожидание подключения".into(),
                ..WatchdogStatus::default()
            })),
            manual_disconnect_ssid: Mutex::new(None),
            kill_switch_active: AtomicBool::new(false),
            last_traffic_totals: Mutex::new((0, 0)),
            registered_hotkey: Mutex::new(String::new()),
            usque: Arc::new(crate::usque::UsqueState::default()),
        }
    }
}

fn pick_free_local_port(preferred: u16, fallback_start: u16, fallback_end: u16) -> u16 {
    if std::net::TcpListener::bind(("127.0.0.1", preferred)).is_ok() {
        return preferred;
    }
    for port in fallback_start..=fallback_end {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    preferred
}

fn detect_competing_vpn_adapter() -> Option<String> {
    let ifaces = if_addrs::get_if_addrs().ok()?;
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        let lower = iface.name.to_ascii_lowercase();
        if lower == "roadshield-tun" {
            continue;
        }
        let is_tunnel = lower == "wintun"
            || lower.contains("wintun")
            || lower.starts_with("tun")
            || lower.contains("wireguard")
            || lower.starts_with("wg")
            || lower.starts_with("utun")
            || lower.contains("tap-windows");
        if is_tunnel {
            return Some(iface.name);
        }
    }
    None
}

/// Generates a 32x32 RGBA shield status badge icon for the Windows system tray.
fn tray_icon_rgba(status: &str) -> Vec<u8> {
    let (r, g, b): (u8, u8, u8) = match status {
        "connected" => (16, 185, 129),  // emerald
        "warning" => (245, 158, 11),    // amber (reconnecting / Claude safety)
        "error" => (244, 63, 94),       // rose
        _ => (100, 116, 139),           // slate gray (disconnected)
    };
    let mut pixels = vec![0u8; 32 * 32 * 4];
    for y in 0..32usize {
        for x in 0..32usize {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * 32 + x) * 4;
            if dist <= 13.5 {
                let (cr, cg, cb) = if dist <= 5.5 {
                    (248, 250, 252) // crisp white center core
                } else if dist >= 11.2 {
                    (11, 18, 32) // obsidian rim
                } else {
                    (r, g, b)
                };
                pixels[idx] = cr;
                pixels[idx + 1] = cg;
                pixels[idx + 2] = cb;
                pixels[idx + 3] = 255;
            }
        }
    }
    pixels
}

fn update_tray_visual(state: &SidecarState, status: &str, tooltip: &str) {
    if let Ok(guard) = state.tray.lock() {
        if let Some(tray) = guard.as_ref() {
            let img = tauri::image::Image::new_owned(tray_icon_rgba(status), 32, 32);
            let _ = tray.set_icon(Some(img));
            let _ = tray.set_tooltip(Some(tooltip));
        }
    }
}

#[cfg(windows)]
fn hidden_cmd(program: &str) -> Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(not(windows))]
fn hidden_cmd(program: &str) -> Command {
    Command::new(program)
}

/// Detects the current Windows Wi-Fi SSID via `netsh wlan show interfaces` without flashing a console.
/// Returns `(network_key, display_ssid, is_wifi)`.
fn detect_current_wifi_ssid() -> (String, String, bool) {
    #[cfg(windows)]
    {
        if let Ok(output) = hidden_cmd("netsh")
            .args(["wlan", "show", "interfaces"])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let key = k.trim();
                        if key.eq_ignore_ascii_case("SSID") {
                            let ssid = v.trim();
                            if !ssid.is_empty() {
                                return (format!("wifi:{ssid}"), ssid.to_string(), true);
                            }
                        }
                    }
                }
            }
        }
    }
    ("desktop:lan".to_string(), "Ethernet / LAN".to_string(), false)
}

fn push_local_log(logs: &Arc<Mutex<VecDeque<String>>>, line: String) {
    let masked = service::mask_log_line(&line);
    if masked.is_empty() {
        return;
    }
    if let Ok(mut guard) = logs.lock() {
        guard.push_back(masked);
        while guard.len() > MAX_LOCAL_LOGS {
            guard.pop_front();
        }
    }
}

#[derive(Serialize)]
pub struct TunnelStatus {
    running: bool,
    active_channel: String,
    core_path: Option<String>,
    config_path: Option<String>,
    service_pipe: String,
    uptime_seconds: u64,
    mixed_port: u16,
    clash_port: u16,
}

fn find_sidecar() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("ROADSHIELD_SINGBOX_PATH") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    for relative in ["binaries/sing-box.exe", "sing-box.exe"] {
        let candidate = exe_dir.join(relative);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn service_reply(command: &str) -> Option<Result<serde_json::Value, String>> {
    let raw = service::request_blocking(service::DEFAULT_PIPE_NAME, command).ok()?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    if value.get("status").and_then(|v| v.as_str()) == Some("ok") {
        Some(Ok(value))
    } else {
        Some(Err(value
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("ошибка RoadShieldCoreService")
            .to_string()))
    }
}

fn stop_everything(state: &SidecarState) {
    if let Some(Ok(status)) = service_reply("TUNNEL_STATUS") {
        if status.get("running").and_then(|v| v.as_bool()).unwrap_or(false) {
            let _ = service_reply("TUNNEL_STOP");
        }
    }
    if let Ok(mut guard) = state.child.lock() {
        let _ = stop_locked(&mut guard, state);
    }
    if state.system_proxy_enabled.swap(false, Ordering::SeqCst) {
        let _ = clear_system_proxy_inner();
    }
}

pub(crate) fn app_data_dir() -> PathBuf {
    std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("RoadShield")
}

fn profile_file() -> PathBuf {
    app_data_dir().join("profile.dpapi")
}

fn generated_config_file() -> PathBuf {
    app_data_dir().join("config.json")
}

fn config_path() -> Option<PathBuf> {
    if let Some(env_path) = std::env::var("ROADSHIELD_CONFIG_PATH")
        .ok()
        .map(PathBuf::from)
        .filter(|path| path.is_file())
    {
        return Some(env_path);
    }
    let generated = generated_config_file();
    if generated.is_file() {
        return Some(generated);
    }
    None
}

fn validate_real_profile(profile: &ProfileInput) -> Result<(), String> {
    let problems = profile.validate_for_runtime();
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    if !profile.dns_only_mode {
        let checked = [
            ("warp_private_key", profile.warp_private_key.as_str()),
            ("warp_ipv6", profile.warp_ipv6.as_str()),
            ("warp_server", profile.warp_server.as_str()),
            ("worker_server", profile.worker_server.as_str()),
            ("worker_uuid", profile.worker_uuid.as_str()),
            ("worker_domain", profile.worker_domain.as_str()),
            ("proxy_ip", profile.proxy_ip.as_str()),
            ("smart_dns_host", profile.smart_dns_host.as_str()),
            ("clash_secret", profile.clash_secret.as_str()),
            ("hotspot_user", profile.hotspot_user.as_str()),
            ("hotspot_password", profile.hotspot_password.as_str()),
        ];
        for (name, value) in checked {
            if value.contains('<') || value.contains('>') {
                return Err(format!("поле {name} содержит плейсхолдер; укажите реальное значение"));
            }
        }
    }
    Ok(())
}

fn quarantine_file() -> PathBuf {
    app_data_dir().join("quarantine.json")
}

fn network_profiles_file() -> PathBuf {
    app_data_dir().join("network-profiles.json")
}

fn load_quarantine() -> warp::SmartQuarantine {
    std::fs::read_to_string(quarantine_file())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_quarantine(q: &warp::SmartQuarantine) {
    let dir = app_data_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(text) = serde_json::to_string(q) {
        let _ = std::fs::write(quarantine_file(), text);
    }
}

fn load_network_profiles() -> warp::NetworkAwareProfiles {
    std::fs::read_to_string(network_profiles_file())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_network_profiles(np: &warp::NetworkAwareProfiles) {
    let dir = app_data_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(text) = serde_json::to_string(np) {
        let _ = std::fs::write(network_profiles_file(), text);
    }
}

fn resolve_proxy_credentials(
    proxy_user: Option<String>,
    proxy_pass: Option<String>,
) -> (Option<String>, Option<String>) {
    match (proxy_user, proxy_pass) {
        (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => (Some(u), Some(p)),
        _ => {
            let (u, p) = load_hotspot_credentials();
            if !u.is_empty() && !p.is_empty() {
                (Some(u), Some(p))
            } else {
                (None, None)
            }
        }
    }
}

struct RealChannelProbe {
    custom_servers: Vec<servers::CustomServerNode>,
}

impl failover::ChannelProbe for RealChannelProbe {
    fn probe(&self, endpoint: &failover::ChannelEndpoint, timeout_ms: u64) -> failover::ProbeResult {
        let ping = match endpoint.kind {
            failover::ChannelKind::Warp => servers::probe_udp_wg(&endpoint.host, endpoint.port, timeout_ms),
            failover::ChannelKind::Worker | failover::ChannelKind::SmartDns => {
                servers::probe_tcp(&endpoint.host, endpoint.port, timeout_ms)
            }
            failover::ChannelKind::Manual => {
                let is_udp = self
                    .custom_servers
                    .iter()
                    .find(|n| n.outbound_tag() == endpoint.id)
                    .map(|n| matches!(n.protocol, servers::ServerProtocol::Hysteria2 | servers::ServerProtocol::Tuic | servers::ServerProtocol::Wireguard))
                    .unwrap_or(false);
                if is_udp {
                    servers::probe_udp_wg(&endpoint.host, endpoint.port, timeout_ms)
                } else {
                    servers::probe_tcp(&endpoint.host, endpoint.port, timeout_ms)
                }
            }
        };
        failover::ProbeResult {
            success: ping.reachable,
            latency_ms: ping.latency_ms.max(0) as u64,
            detail: ping.detail,
        }
    }
}

struct SystemClock;
impl failover::FailoverClock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

fn select_connect_channel(profile: &ProfileInput) -> (ProfileInput, String) {
    let now_ms = SystemClock.now_ms() as i64;
    let quarantine = load_quarantine();
    let quarantined = quarantine.active_addresses(now_ms);
    let mut np = load_network_profiles();
    let (network_key, _, _) = detect_current_wifi_ssid();
    let prefer_worker = np.should_start_with_worker(&network_key);

    let mut effective = profile.clone();
    let explicit_pref = !effective.preferred_server_tag.is_empty() && effective.preferred_server_tag != "auto";
    if explicit_pref {
        if let Some(node) = effective
            .custom_servers
            .iter()
            .find(|n| n.enabled && n.outbound_tag() == effective.preferred_server_tag)
        {
            let ping = match node.protocol {
                servers::ServerProtocol::Wireguard => servers::probe_udp_wg(&node.server, node.port, 1800),
                servers::ServerProtocol::Hysteria2 | servers::ServerProtocol::Tuic => {
                    servers::probe_udp_quic(&node.server, node.port, 1800)
                }
                _ => servers::probe_tcp(&node.server, node.port, 1800),
            };
            if ping.reachable {
                let label = format!("{} ({}) • {} мс", node.name, node.protocol.badge(), ping.latency_ms);
                return (effective, label);
            }
        }
        if let Some(relay) = servers::CLEAN_RELAYS
            .iter()
            .find(|r| r.outbound_tag == effective.preferred_server_tag)
        {
            if effective.has_valid_worker() {
                let ping = servers::probe_tcp(&effective.worker_server, 443, 1800);
                if ping.reachable {
                    let label = format!("Worker • {} • {} мс", relay.name, ping.latency_ms);
                    return (effective, label);
                }
            }
        }
    }

    let reliability = load_node_reliability();
    // Multi-node auto pool: sort enabled custom servers by verified status, reliability, quality score, and latency.
    let mut active_nodes: Vec<servers::CustomServerNode> = effective
        .active_custom_servers()
        .into_iter()
        .cloned()
        .collect();
    let is_historically_dead = |node: &servers::CustomServerNode| -> bool {
        reliability
            .iter()
            .any(|(k, (ok, fail))| *ok == 0 && *fail >= 2 && k.contains(&node.name))
    };
    active_nodes.sort_by(|a, b| {
        let a_dead = is_historically_dead(a);
        let b_dead = is_historically_dead(b);
        a_dead
            .cmp(&b_dead)
            .then_with(|| {
                let av = a.verified_hf || a.verified_claude;
                let bv = b.verified_hf || b.verified_claude;
                bv.cmp(&av)
            })
            .then_with(|| b.quality_score.cmp(&a.quality_score))
            .then_with(|| {
                let la = if a.last_latency_ms > 0 { a.last_latency_ms } else { i64::MAX };
                let lb = if b.last_latency_ms > 0 { b.last_latency_ms } else { i64::MAX };
                la.cmp(&lb)
            })
    });
    if !active_nodes.is_empty() && (!explicit_pref || !effective.has_valid_warp()) {
        for node in &active_nodes {
            if is_historically_dead(node) {
                continue;
            }
            let host_lower = node.server.to_ascii_lowercase();
            if quarantined.iter().any(|q| q.to_ascii_lowercase().starts_with(&host_lower)) {
                continue;
            }
            let ping = match node.protocol {
                servers::ServerProtocol::Wireguard => servers::probe_udp_wg(&node.server, node.port, 1600),
                servers::ServerProtocol::Hysteria2 | servers::ServerProtocol::Tuic => {
                    servers::probe_udp_quic(&node.server, node.port, 1600)
                }
                _ => servers::probe_tcp(&node.server, node.port, 1600),
            };
            if ping.reachable {
                let label = if active_nodes.len() > 1 {
                    format!("Авто ({} узлов) • {} ({})", active_nodes.len(), node.name, node.protocol.badge())
                } else {
                    format!("{} ({}) • {} мс", node.name, node.protocol.badge(), ping.latency_ms)
                };
                return (effective, label);
            }
        }
        if effective.cloudflare_free_mode {
            return (
                effective,
                format!("Без Cloudflare • Авто ({} узлов)", active_nodes.len()),
            );
        }
    }

    let primary_warp = if effective.has_valid_warp() {
        Some(failover::ChannelEndpoint {
            kind: failover::ChannelKind::Warp,
            id: "warp-amnezia-out".into(),
            host: effective.warp_server.clone(),
            port: effective.warp_port,
        })
    } else {
        None
    };
    let backup_warps: Vec<failover::ChannelEndpoint> = if effective.has_valid_warp() {
        np.records()
            .iter()
            .filter_map(|r| {
                let ep = r.endpoint.as_deref()?;
                if ep == effective.warp_server || ep.is_empty() {
                    return None;
                }
                Some(failover::ChannelEndpoint {
                    kind: failover::ChannelKind::Warp,
                    id: format!("warp-backup-{ep}"),
                    host: ep.to_string(),
                    port: effective.warp_port,
                })
            })
            .take(3)
            .collect()
    } else {
        Vec::new()
    };
    let manual = active_nodes.first().map(|n| failover::ChannelEndpoint {
        kind: failover::ChannelKind::Manual,
        id: n.outbound_tag(),
        host: n.server.clone(),
        port: n.port,
    });
    let worker_ep = if effective.has_valid_worker() {
        failover::ChannelEndpoint {
            kind: failover::ChannelKind::Worker,
            id: "cf-worker-vless-out".into(),
            host: effective.worker_server.clone(),
            port: 443,
        }
    } else if let Some(ref m) = manual {
        m.clone()
    } else {
        failover::ChannelEndpoint {
            kind: failover::ChannelKind::SmartDns,
            id: "dns-smart-ai".into(),
            host: if effective.smart_dns_host.is_empty() { "dns.google".into() } else { effective.smart_dns_host.clone() },
            port: 443,
        }
    };
    let smart_dns = failover::ChannelEndpoint {
        kind: failover::ChannelKind::SmartDns,
        id: "dns-smart-ai".into(),
        host: if effective.smart_dns_host.is_empty() { "dns.google".into() } else { effective.smart_dns_host.clone() },
        port: 443,
    };
    let probe = RealChannelProbe {
        custom_servers: effective.custom_servers.clone(),
    };
    let input = failover::FailoverInput {
        primary_warp,
        backup_warps,
        worker: worker_ep,
        smart_dns,
        manual,
        prefer_worker_immediately: prefer_worker || !effective.has_valid_warp(),
        quarantined,
    };
    let result = failover::failover(&probe, &SystemClock, &failover::FailoverConfig::default(), &input);
    let udp_blocked = effective.has_valid_warp()
        && result
            .steps
            .iter()
            .any(|s| s.channel == failover::ChannelKind::Warp && s.outcome.starts_with("failed:"));
    if udp_blocked && effective.telegram_channel == "warp-amnezia-out" && effective.has_valid_worker() {
        effective.telegram_channel = "cf-worker-vless-out".into();
    }
    let latency = result
        .selected_id
        .as_deref()
        .and_then(|id| result.steps.iter().find(|s| s.endpoint_id == id && s.outcome == "ok"))
        .and_then(|s| s.latency_ms);
    let label = match result.selected_kind {
        Some(failover::ChannelKind::Warp) => {
            np.record_mobile(&network_key, "warp-amnezia-out", Some(effective.warp_server.clone()), false, now_ms);
            save_network_profiles(&np);
            match latency {
                Some(ms) => format!("WARP + AmneziaWG • {ms} мс"),
                None => "WARP + AmneziaWG".into(),
            }
        }
        Some(failover::ChannelKind::Worker) => {
            np.record_mobile(&network_key, "cf-worker-vless-out", None, udp_blocked, now_ms);
            save_network_profiles(&np);
            match latency {
                Some(ms) => format!("Cloudflare Worker ({}) • {ms} мс", effective.proxy_ip),
                None => format!("Cloudflare Worker ({})", effective.proxy_ip),
            }
        }
        Some(failover::ChannelKind::Manual) => {
            let name = result
                .selected_id
                .as_deref()
                .and_then(|id| effective.custom_servers.iter().find(|n| n.outbound_tag() == id))
                .map(|n| format!("{} ({})", n.name, n.protocol.badge()))
                .unwrap_or_else(|| "Ручной сервер".into());
            match latency {
                Some(ms) => format!("{name} • {ms} мс"),
                None => name,
            }
        }
        _ => "Авто (urltest)".into(),
    };
    (effective, label)
}

fn hello_lock_file() -> PathBuf {
    app_data_dir().join("hello.lock")
}

fn hello_lock_enabled() -> bool {
    hello_lock_file().is_file()
}

fn mark_hello_unlocked() {
    if let Ok(mut guard) = HELLO_UNLOCKED_UNTIL.lock() {
        *guard = Some(Instant::now() + Duration::from_secs(300));
    }
}

fn require_hello() -> Result<(), String> {
    if !hello_lock_enabled() {
        return Ok(());
    }
    if let Ok(guard) = HELLO_UNLOCKED_UNTIL.lock() {
        if let Some(until) = *guard {
            if Instant::now() < until {
                return Ok(());
            }
        }
    }
    if platform::verify_windows_hello("Доступ к ключам и бэкапам RoadShield")? {
        mark_hello_unlocked();
        Ok(())
    } else {
        Err("Требуется подтверждение Windows Hello".into())
    }
}

fn save_profile_raw(profile_json: String) -> Result<String, String> {
    use base64::Engine;
    let profile: ProfileInput =
        serde_json::from_str(&profile_json).map_err(|e| format!("Некорректный профиль: {e}"))?;
    validate_real_profile(&profile)?;
    let raw = serde_json::to_string(&profile).map_err(|e| e.to_string())?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
    let protected = platform::protect_secret_base64(&encoded)?;
    let dir = app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(profile_file(), protected).map_err(|e| e.to_string())?;
    Ok("Профиль сохранён (DPAPI)".into())
}

fn load_profile_raw() -> Result<String, String> {
    use base64::Engine;
    let protected = std::fs::read_to_string(profile_file()).map_err(|_| "Профиль не сохранён".to_string())?;
    let encoded = platform::unprotect_secret_base64(protected.trim())?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| e.to_string())?;
    String::from_utf8(raw).map_err(|e| e.to_string())
}

#[tauri::command]
fn save_profile(profile_json: String) -> Result<String, String> {
    require_hello()?;
    save_profile_raw(profile_json)
}

#[tauri::command]
fn load_profile() -> Result<String, String> {
    require_hello()?;
    load_profile_raw()
}

#[tauri::command]
fn enable_hello_lock() -> Result<String, String> {
    if !platform::verify_windows_hello("Включение защиты ключей Windows Hello")? {
        return Err("Windows Hello не подтверждён".into());
    }
    let dir = app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(hello_lock_file(), b"enabled").map_err(|e| e.to_string())?;
    mark_hello_unlocked();
    Ok("Защита Windows Hello включена".into())
}

#[tauri::command]
fn disable_hello_lock() -> Result<String, String> {
    if hello_lock_enabled() {
        require_hello()?;
    }
    let _ = std::fs::remove_file(hello_lock_file());
    Ok("Защита Windows Hello отключена".into())
}

#[tauri::command]
fn hello_lock_state() -> bool {
    hello_lock_enabled()
}

fn toggle_tray_mode() -> String {
    if let Err(err) = require_hello() {
        return format!("Режим не изменён: {err}");
    }
    let raw = match load_profile_raw() {
        Ok(raw) => raw,
        Err(err) => return format!("Режим не изменён: {err}"),
    };
    let mut profile: ProfileInput = match serde_json::from_str(&raw) {
        Ok(profile) => profile,
        Err(err) => return format!("Режим не изменён: {err}"),
    };
    profile.full_tunnel_mode = !profile.full_tunnel_mode;
    let label = if profile.full_tunnel_mode { "Весь трафик" } else { "Умный" };
    let json = match serde_json::to_string(&profile) {
        Ok(json) => json,
        Err(err) => return format!("Режим не изменён: {err}"),
    };
    match save_profile_raw(json) {
        Ok(_) => format!("Режим: {label}"),
        Err(err) => format!("Режим не изменён: {err}"),
    }
}

#[tauri::command]
fn profile_configured() -> bool {
    profile_file().is_file()
}

#[tauri::command]
fn masque_status(state: State<'_, SidecarState>) -> usque::MasqueStatus {
    usque::masque_status(&state.usque)
}

#[tauri::command]
async fn register_masque(state: State<'_, SidecarState>) -> Result<usque::MasqueStatus, String> {
    let usque_state = Arc::clone(&state.usque);
    let logs = Arc::clone(&state.logs);
    tauri::async_runtime::spawn_blocking(move || {
        let result = usque::register_usque(&usque_state);
        match &result {
            Ok(_) => push_local_log(&logs, "masque: регистрация usque завершена".into()),
            Err(err) => push_local_log(&logs, format!("masque: регистрация не удалась: {err}")),
        }
        result
    })
    .await
    .map_err(|e| format!("usque register failed: {e}"))?
}

#[tauri::command]
fn set_masque_enabled(
    state: State<'_, SidecarState>,
    enabled: bool,
) -> Result<usque::MasqueStatus, String> {
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput =
        serde_json::from_str(&raw).map_err(|e| format!("Профиль повреждён: {e}"))?;
    profile.warp_masque_enabled = enabled;
    save_profile_raw(serde_json::to_string(&profile).map_err(|e| e.to_string())?)?;
    if !enabled {
        usque::stop_masque(&state.usque);
    }
    push_local_log(
        &state.logs,
        format!(
            "masque: {}",
            if enabled { "включён" } else { "выключен" }
        ),
    );
    Ok(usque::masque_status(&state.usque))
}

const FAIL_CLOSED_PAC: &str =
    "function FindProxyForURL(url, host) { return \"PROXY 127.0.0.1:10808; SOCKS5 127.0.0.1:10808\"; }\n";

fn append_enabled_pac_domains(profile: &ProfileInput, domains: &mut Vec<String>) {
    let mut push_slice = |slice: &[&str]| {
        for domain in slice {
            if !domains.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
                domains.push((*domain).to_string());
            }
        }
    };
    if profile.huggingface_channel != "direct-out" {
        push_slice(config::HUGGINGFACE_DOMAINS);
    }
    if profile.bypass_ai_extended {
        push_slice(config::AI_EXTENDED_DOMAINS);
    }
    if profile.bypass_dev_cloud {
        push_slice(config::DEV_CLOUD_DOMAINS);
    }
    if profile.bypass_productivity {
        push_slice(config::PRODUCTIVITY_DOMAINS);
    }
    if profile.bypass_social_comm {
        push_slice(config::SOCIAL_COMM_DOMAINS);
    }
    if profile.bypass_media_travel {
        push_slice(config::MEDIA_TRAVEL_DOMAINS);
    }
}

fn pac_body() -> String {
    let profile = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok());
    let active_port = ACTIVE_MIXED_PORT.load(Ordering::Relaxed);
    let config = match profile {
        Some(profile) => {
            let mut domains = profile.custom_proxy_domains.clone();
            append_enabled_pac_domains(&profile, &mut domains);
            PacConfig {
                phone_ip: "127.0.0.1".into(),
                proxy_port: active_port,
                full_tunnel_mode: profile.full_tunnel_mode,
                ai_geo_leak_guard: true,
                youtube_proxy_enabled: profile.youtube_channel != "direct-out",
                custom_proxy_domains: domains,
            }
        }
        None => PacConfig {
            phone_ip: "127.0.0.1".into(),
            proxy_port: active_port,
            ..PacConfig::default()
        },
    };
    pac::generate_pac(&config).unwrap_or_else(|_| FAIL_CLOSED_PAC.to_string())
}

fn find_proxy_script() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("ROADSHIELD_WINDOWS_PROXY_SCRIPT") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let candidates = [
        exe_dir.join("roadshield-windows-proxy.ps1"),
        exe_dir.join("scripts/roadshield-windows-proxy.ps1"),
        exe_dir.join("../../scripts/roadshield-windows-proxy.ps1"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/roadshield-windows-proxy.ps1"),
    ];
    candidates.into_iter().find(|path| path.is_file())
}

fn load_hotspot_credentials() -> (String, String) {
    let profile = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok());
    match profile {
        Some(p) => (p.hotspot_user, p.hotspot_password),
        None => ("rsuser".into(), String::new()),
    }
}

fn powershell_exe() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let candidate = PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    if candidate.is_file() {
        candidate
    } else {
        PathBuf::from("powershell.exe")
    }
}

fn run_proxy_script(script: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(powershell_exe())
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(script)
        .args(args)
        .output()
        .map_err(|e| format!("Не удалось запустить roadshield-windows-proxy.ps1: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "Скрипт прокси завершился с ошибкой: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[tauri::command]
fn set_system_proxy(mode: Option<String>, state: State<'_, SidecarState>) -> Result<String, String> {
    let script = find_proxy_script().ok_or_else(|| {
        "roadshield-windows-proxy.ps1 не найден рядом с приложением или в scripts/".to_string()
    })?;
    let mode = mode.unwrap_or_else(|| "Pac".into());
    if !matches!(mode.as_str(), "Pac" | "Full" | "EnvOnly") {
        return Err(format!("Неизвестный режим прокси: {mode}"));
    }
    let (user, pass) = load_hotspot_credentials();
    let mixed_port = state.mixed_port.load(Ordering::Relaxed).to_string();
    let args: Vec<String> = vec![
        "-PhoneIp".into(),
        "127.0.0.1".into(),
        "-ProxyPort".into(),
        mixed_port,
        "-PacPort".into(),
        "10809".into(),
        "-User".into(),
        user,
        "-Pass".into(),
        pass,
        "-Mode".into(),
        mode,
    ];
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = run_proxy_script(&script, &arg_refs)?;
    state.system_proxy_enabled.store(true, Ordering::SeqCst);
    Ok(result)
}

fn clear_system_proxy_inner() -> Result<String, String> {
    let script = find_proxy_script().ok_or_else(|| {
        "roadshield-windows-proxy.ps1 не найден рядом с приложением или в scripts/".to_string()
    })?;
    run_proxy_script(&script, &["-Off"])
}

fn disable_system_proxy_if_enabled(state: &SidecarState) {
    if state.system_proxy_enabled.swap(false, Ordering::SeqCst) {
        let _ = clear_system_proxy_inner();
    }
}

#[tauri::command]
fn clear_system_proxy(state: State<'_, SidecarState>) -> Result<String, String> {
    let result = clear_system_proxy_inner();
    state.system_proxy_enabled.store(false, Ordering::SeqCst);
    result
}

fn ensure_config_from_profile(state: &SidecarState) -> Result<(PathBuf, String), String> {
    if let Some(env_path) = std::env::var("ROADSHIELD_CONFIG_PATH")
        .ok()
        .map(PathBuf::from)
        .filter(|path| path.is_file())
    {
        return Ok((env_path, "Custom config".into()));
    }
    let raw = load_profile_raw()?;
    let profile: ProfileInput =
        serde_json::from_str(&raw).map_err(|e| format!("Профиль повреждён: {e}"))?;
    validate_real_profile(&profile)?;
    let (mut effective, active_label) = if profile.dns_only_mode {
        let host = if profile.smart_dns_host.trim().is_empty() {
            "dns.comss.one"
        } else {
            profile.smart_dns_host.trim()
        };
        let label = format!("Только DNS • {host}");
        (profile, label)
    } else {
        select_connect_channel(&profile)
    };
    if effective.warp_masque_enabled && !effective.dns_only_mode {
        match usque::ensure_masque_running(&state.usque) {
            Some(port) => {
                effective.warp_masque_port = port;
                push_local_log(
                    &state.logs,
                    format!("masque: usque socks готов на 127.0.0.1:{port} (канал warp-masque-out)"),
                );
            }
            None => {
                effective.warp_masque_port = 0;
                push_local_log(
                    &state.logs,
                    "masque: usque не запущен — подключение продолжается по другим каналам".into(),
                );
            }
        }
    } else {
        effective.warp_masque_port = 0;
    }
    let is_mobile = detect_is_mobile_network();
    let mut config_text = config::generate_runtime_config_for_network(&effective, is_mobile)?;
    // Automatically pick free local ports if 10808/9090 are occupied (e.g. by another proxy like xray).
    let mixed_port = pick_free_local_port(10808, 10818, 10838);
    let clash_port = pick_free_local_port(9090, 9095, 9115);
    if let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&config_text) {
        if let Some(inbounds) = root.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            for inbound in inbounds.iter_mut() {
                if inbound.get("type").and_then(|v| v.as_str()) == Some("mixed") {
                    inbound["listen_port"] = serde_json::json!(mixed_port);
                }
            }
        }
        if let Some(api) = root.get_mut("experimental").and_then(|e| e.get_mut("clash_api")) {
            api["external_controller"] = serde_json::json!(format!("127.0.0.1:{clash_port}"));
        }
        if let Ok(patched) = serde_json::to_string_pretty(&root) {
            config_text = patched;
        }
    }
    state.mixed_port.store(mixed_port, Ordering::Relaxed);
    state.clash_port.store(clash_port, Ordering::Relaxed);
    ACTIVE_MIXED_PORT.store(mixed_port, Ordering::Relaxed);
    let dir = app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = generated_config_file();
    std::fs::write(&path, config_text).map_err(|e| e.to_string())?;
    Ok((path, active_label))
}

#[tauri::command]
fn get_status(state: State<'_, SidecarState>) -> TunnelStatus {
    let mut guard = state.child.lock().expect("sidecar lock");
    let mut running = match guard.as_mut() {
        Some(child) => match child.try_wait() {
            Ok(Some(_)) => {
                *guard = None;
                false
            }
            Ok(None) => true,
            Err(_) => false,
        },
        None => false,
    };
    let mut service_uptime: Option<u64> = None;
    if !running {
        if let Some(Ok(status)) = service_reply("TUNNEL_STATUS") {
            if status.get("running").and_then(|v| v.as_bool()).unwrap_or(false) {
                running = true;
                service_uptime = Some(status.get("uptime_seconds").and_then(|v| v.as_u64()).unwrap_or(0));
            }
        }
    }
    let uptime = service_uptime.unwrap_or_else(|| {
        state
            .started_at
            .lock()
            .ok()
            .and_then(|started| *started)
            .filter(|_| running)
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    });
    TunnelStatus {
        running,
        active_channel: if running {
            state
                .active_channel
                .lock()
                .map(|c| {
                    if c.is_empty() {
                        "WARP + AmneziaWG → Cloudflare Worker".to_string()
                    } else {
                        c.clone()
                    }
                })
                .unwrap_or_else(|_| "WARP + AmneziaWG → Cloudflare Worker".into())
        } else {
            "Не подключено".into()
        },
        core_path: find_sidecar().map(|p| p.display().to_string()),
        config_path: config_path().map(|p| p.display().to_string()),
        service_pipe: service::DEFAULT_PIPE_NAME.to_string(),
        uptime_seconds: uptime,
        mixed_port: state.mixed_port.load(Ordering::Relaxed),
        clash_port: state.clash_port.load(Ordering::Relaxed),
    }
}

fn stop_locked(guard: &mut Option<Child>, state: &SidecarState) -> Result<(), String> {
    if let Some(mut child) = guard.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if let Ok(mut channel) = state.active_channel.lock() {
        channel.clear();
    }
    if let Ok(mut started) = state.started_at.lock() {
        *started = None;
    }
    let _ = std::fs::remove_file(generated_config_file());
    crate::usque::stop_masque(&state.usque);
    Ok(())
}

fn do_toggle(state: &SidecarState) -> Result<String, String> {
    if let Some(Ok(status)) = service_reply("TUNNEL_STATUS") {
        let running = status.get("running").and_then(|v| v.as_bool()).unwrap_or(false);
        if running {
            service_reply("TUNNEL_STOP")
                .ok_or_else(|| "RoadShieldCoreService не ответила на TUNNEL_STOP".to_string())??;
            if let Ok(mut channel) = state.active_channel.lock() {
                channel.clear();
            }
            if let Ok(mut started) = state.started_at.lock() {
                *started = None;
            }
            disable_system_proxy_if_enabled(state);
            let (_, ssid, is_wifi) = detect_current_wifi_ssid();
            if is_wifi && !ssid.is_empty() {
                if let Ok(mut md) = state.manual_disconnect_ssid.lock() {
                    *md = Some(ssid);
                }
            }
            if let Ok(mut lt) = state.last_traffic_totals.lock() {
                *lt = (0, 0);
            }
            crate::usque::stop_masque(&state.usque);
            update_tray_visual(state, "disconnected", "RoadShield — Отключено");
            return Ok("Туннель остановлен: RoadShieldCoreService".into());
        }
        require_hello()?;
        update_tray_visual(state, "warning", "RoadShield — Подключение...");
        let (cfg, active_label) = match ensure_config_from_profile(state) {
            Ok(pair) => pair,
            Err(err) => {
                update_tray_visual(state, "error", "RoadShield — Ошибка");
                return Err(err);
            }
        };
        let response = service_reply(&format!("TUNNEL_START\t{}", cfg.display()));
        let _ = std::fs::remove_file(&cfg);
        if let Err(err) = response.ok_or_else(|| "RoadShieldCoreService не ответила на TUNNEL_START".to_string()).and_then(|r| r) {
            update_tray_visual(state, "error", "RoadShield — Ошибка запуска");
            return Err(err);
        }
        if let Ok(mut channel) = state.active_channel.lock() {
            *channel = active_label.clone();
        }
        if let Ok(mut started) = state.started_at.lock() {
            *started = Some(Instant::now());
        }
        if let Ok(mut md) = state.manual_disconnect_ssid.lock() {
            *md = None;
        }
        if let Ok(mut lt) = state.last_traffic_totals.lock() {
            *lt = (0, 0);
        }
        update_tray_visual(state, "connected", &format!("RoadShield — {active_label}"));
        spawn_startup_urltest_retest(state.clash_port.load(Ordering::Relaxed));
        return Ok(format!("Туннель запущен: {active_label}"));
    }
    let mut guard = state.child.lock().map_err(|_| "sidecar lock poisoned".to_string())?;
    if let Some(child) = guard.as_mut() {
        if child.try_wait().map_err(|e| e.to_string())?.is_none() {
            stop_locked(&mut guard, state)?;
            disable_system_proxy_if_enabled(state);
            update_tray_visual(state, "disconnected", "RoadShield — Отключено");
            return Ok("Туннель остановлен".into());
        }
        *guard = None;
    }
    require_hello()?;
    let sidecar = find_sidecar().ok_or_else(|| {
        update_tray_visual(state, "error", "RoadShield — sing-box не найден");
        "sing-box.exe sidecar не найден: запустите scripts/fetch-desktop-binaries.ps1 (Windows amd64, AmneziaWG-сборка)".to_string()
    })?;
    update_tray_visual(state, "warning", "RoadShield — Подключение...");
    let (cfg, active_label) = match ensure_config_from_profile(state) {
        Ok(pair) => pair,
        Err(err) => {
            update_tray_visual(state, "error", "RoadShield — Ошибка");
            return Err(err);
        }
    };
    let base_dir = sidecar
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| cfg.parent().map(|p| p.to_path_buf()).unwrap_or_default());
    let workdir = if base_dir.join("rules").is_dir() {
        base_dir
    } else if cfg.parent().map(|p| p.join("rules").is_dir()).unwrap_or(false) {
        cfg.parent().map(|p| p.to_path_buf()).unwrap_or_default()
    } else {
        base_dir
    };
    if let Ok(mut logs) = state.logs.lock() {
        logs.clear();
    }
    let child_result = Command::new(&sidecar)
        .arg("run")
        .arg("-D")
        .arg(&workdir)
        .arg("-c")
        .arg(&cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child_result {
        Ok(child) => child,
        Err(err) => {
            let _ = std::fs::remove_file(&cfg);
            return Err(format!("Не удалось запустить sing-box.exe: {err}"));
        }
    };
    if let Some(stdout) = child.stdout.take() {
        let logs = Arc::clone(&state.logs);
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                push_local_log(&logs, line);
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let logs = Arc::clone(&state.logs);
        std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                push_local_log(&logs, line);
            }
        });
    }
    std::thread::sleep(Duration::from_millis(450));
    if let Ok(Some(exit_status)) = child.try_wait() {
        let _ = std::fs::remove_file(&cfg);
        let tail: Vec<String> = state
            .logs
            .lock()
            .map(|g| g.iter().rev().take(6).rev().cloned().collect())
            .unwrap_or_default();
        let detail = if tail.is_empty() {
            format!("exit code {:?}", exit_status.code())
        } else {
            tail.join(" | ")
        };
        return Err(format!("sing-box завершился с ошибкой: {detail}"));
    }
    *guard = Some(child);
    let cleanup_cfg = cfg.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2));
        let _ = std::fs::remove_file(cleanup_cfg);
    });
    if let Ok(mut channel) = state.active_channel.lock() {
        *channel = active_label.clone();
    }
    if let Ok(mut started) = state.started_at.lock() {
        *started = Some(Instant::now());
    }
    update_tray_visual(state, "connected", &format!("RoadShield — {active_label}"));
    spawn_startup_urltest_retest(state.clash_port.load(Ordering::Relaxed));
    Ok(format!("Туннель запущен: {active_label}"))
}

fn node_reliability_file() -> PathBuf {
    app_data_dir().join("node-reliability.json")
}

fn sub_refresh_file() -> PathBuf {
    app_data_dir().join("sub-refresh.json")
}

fn load_node_reliability() -> std::collections::BTreeMap<String, (u32, u32)> {
    let path = node_reliability_file();
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn spawn_startup_urltest_retest(clash_port: u16) {
    // Intentionally lightweight: in mesh mode groups start on their first member (the config
    // sorts verified/pinned nodes and groups first) and sing-box re-tests them at the configured
    // interval. Forcing group delay tests on every group/nested mesh group right after connect
    // stormed fragile public nodes with parallel probes and broke the first seconds of traffic;
    // for plain VPN only the primary group is re-ranked once.
    let Some(profile) = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
    else {
        return;
    };
    if profile.mesh.enabled || profile.clash_secret.is_empty() {
        return;
    }
    let secret = profile.clash_secret;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(2200));
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).build();
        let url = format!(
            "http://127.0.0.1:{clash_port}/group/primary-auto-out/delay?url=https%3A%2F%2Fdetectportal.firefox.com%2Fcanonical.html&timeout=3500"
        );
        let _ = agent
            .get(&url)
            .set("Authorization", &format!("Bearer {secret}"))
            .call();
    });
}

fn record_node_outcome(tag: &str, ok: bool) {
    if tag.trim().is_empty() {
        return;
    }
    let path = node_reliability_file();
    let mut map: std::collections::BTreeMap<String, (u32, u32)> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let entry = map.entry(tag.to_string()).or_insert((0, 0));
    if ok {
        entry.0 = entry.0.saturating_add(1);
    } else {
        entry.1 = entry.1.saturating_add(1);
    }
    let _ = std::fs::create_dir_all(app_data_dir());
    if let Ok(text) = serde_json::to_string(&map) {
        let _ = std::fs::write(path, text);
    }
}

struct PoolDiscoveryResult {
    nodes: Vec<servers::CustomServerNode>,
    fetched: usize,
    tls_alive: usize,
    alive: usize,
    quarantined: usize,
}

/// Serializes discovery pipeline runs (UI button, Mesh refresh, watchdog auto-refresh, fix)
/// so two ephemeral sing-box scanners never fight over the same network/CPU budget.
static POOL_DISCOVERY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Shared discovery pipeline: broad per-feed pool (round-robin) -> fast DNS + TLS handshake
/// pre-filter -> real-protocol Clash delay scan -> deep service vetting (best-effort).
fn run_pool_discovery(
    sources: &[(&str, &str)],
    dpi_resistant_only: bool,
    do_deep: bool,
) -> PoolDiscoveryResult {
    let _discovery_guard = POOL_DISCOVERY_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let quarantined: std::collections::HashSet<String> = load_quarantine()
        .active(SystemClock.now_ms() as i64)
        .into_iter()
        .map(|q| q.address.split(':').next().unwrap_or("").to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let sidecar = find_sidecar();
    let has_sidecar = sidecar.is_some();
    let (candidates, fetched_count) =
        servers::collect_feed_candidates(sources, &quarantined, dpi_resistant_only, 16000);
    // Reality servers only answer authenticated Reality ClientHellos; unauthenticated probes
    // are forwarded to the SNI decoy and usually time out. So only WS/TLS/Trojan go through the
    // TLS handshake pre-filter, while every Reality node is validated by the real-protocol scan.
    let (reality_candidates, tls_candidates): (Vec<_>, Vec<_>) = candidates
        .into_iter()
        .partition(|n| matches!(n.protocol, servers::ServerProtocol::VlessReality));
    let mut pre_scan = servers::probe_tls_candidates(&tls_candidates, 1800, 256);
    pre_scan.extend(reality_candidates);
    let tls_alive_count = pre_scan.len();
    let handshake_alive = if let Some(ref sb) = sidecar {
        let workdir = sb
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(app_data_dir);
        let scan_input: Vec<servers::CustomServerNode> = pre_scan.into_iter().take(8000).collect();
        servers::singbox_batch_delay_scan(sb, &workdir, &scan_input, 8000)
    } else {
        pre_scan.into_iter().take(32).collect()
    };
    let alive_count = handshake_alive.len();
    let scan_alive_snapshot = handshake_alive.clone();
    let (vetted_nodes, dirty_hosts) = if do_deep && !handshake_alive.is_empty() {
        if let Some(ref sb) = sidecar {
            let workdir = sb
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(app_data_dir);
            // Deep vet is best-effort: a vet-side failure must not discard nodes that
            // passed the real-protocol delay scan.
            servers::deep_vet_with_singbox(sb, &workdir, &handshake_alive)
                .unwrap_or_else(|_| (scan_alive_snapshot, Vec::new()))
        } else {
            (handshake_alive, Vec::new())
        }
    } else {
        (handshake_alive, Vec::new())
    };
    let vetted_now = SystemClock.now_ms() as i64;
    // Keep every node that passed the real-protocol scan: on hostile networks a node may
    // reach the scan probe while individual service checks time out. Verified flags stay
    // honest and sorted first so the UI can still prefer clean nodes.
    let mut final_nodes: Vec<servers::CustomServerNode> = if do_deep && has_sidecar {
        vetted_nodes
            .into_iter()
            .map(|mut n| {
                n.last_verified_ms = vetted_now;
                n
            })
            .collect()
    } else {
        vetted_nodes
    };
    final_nodes.sort_by(|a, b| {
        let bucket = |n: &servers::CustomServerNode| -> u8 {
            if n.verified_hf && n.verified_claude && n.verified_telegram {
                2
            } else if n.verified_hf
                || n.verified_claude
                || n.verified_telegram
                || n.verified_youtube
            {
                1
            } else {
                0
            }
        };
        bucket(b)
            .cmp(&bucket(a))
            .then_with(|| (b.last_latency_ms > 0).cmp(&(a.last_latency_ms > 0)))
            .then_with(|| b.quality_score.cmp(&a.quality_score))
            .then_with(|| a.last_latency_ms.cmp(&b.last_latency_ms))
    });
    let quarantined_count = dirty_hosts.len();
    if !dirty_hosts.is_empty() {
        let mut q = load_quarantine();
        let now = SystemClock.now_ms() as i64;
        for host in &dirty_hosts {
            q.quarantine(host, warp::QuarantineReason::Http403, now);
        }
        save_quarantine(&q);
    }
    PoolDiscoveryResult {
        nodes: final_nodes,
        fetched: fetched_count,
        tls_alive: tls_alive_count,
        alive: alive_count,
        quarantined: quarantined_count,
    }
}

fn refresh_subscription_pool(force_even_if_populated: bool, extra_urls: &[String]) -> Option<usize> {
    let raw = load_profile_raw().ok()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).ok()?;
    let verified_alive = profile
        .active_custom_servers()
        .into_iter()
        .filter(|n| n.verified_hf || n.verified_claude || n.verified_telegram || n.verified_youtube)
        .count();
    if !force_even_if_populated && profile.active_custom_servers().len() >= 2 && verified_alive >= 1 {
        return None;
    }
    let mut owned_sources: Vec<(String, String)> = Vec::new();
    for (idx, u) in extra_urls.iter().enumerate() {
        let trimmed = u.trim();
        if trimmed.starts_with("https://") && !trimmed.contains(' ') {
            owned_sources.push((format!("sub-{idx}"), trimmed.to_string()));
        }
    }
    for s in servers::SUBSCRIPTION_SOURCES {
        owned_sources.push((s.id.to_string(), s.url.to_string()));
    }
    let sources: Vec<(&str, &str)> = owned_sources
        .iter()
        .map(|(id, url)| (id.as_str(), url.as_str()))
        .collect();
    let result = run_pool_discovery(&sources, true, true);
    if result.nodes.is_empty() {
        return None;
    }
    let count = result.nodes.len();
    // Replace stale dead nodes with freshly scan-alive ones; keep pinned nodes and
    // already-verified survivors.
    let pinned: Vec<servers::CustomServerNode> = profile
        .custom_servers
        .iter()
        .filter(|n| n.pinned)
        .cloned()
        .collect();
    let old_verified: Vec<servers::CustomServerNode> = profile
        .custom_servers
        .iter()
        .filter(|n| {
            !n.pinned
                && (n.verified_hf || n.verified_claude || n.verified_telegram || n.verified_youtube)
        })
        .cloned()
        .collect();
    let mut merged: Vec<servers::CustomServerNode> = pinned;
    for node in result.nodes {
        if !merged
            .iter()
            .any(|m| m.server.eq_ignore_ascii_case(&node.server) && m.port == node.port)
        {
            merged.push(node);
        }
    }
    for old in old_verified {
        if merged.len() >= 32 {
            break;
        }
        if !merged
            .iter()
            .any(|m| m.server.eq_ignore_ascii_case(&old.server) && m.port == old.port)
        {
            merged.push(old);
        }
    }
    merged.truncate(32);
    profile.custom_servers = merged;
    if profile.preferred_server_tag.trim().is_empty() {
        profile.preferred_server_tag = "auto".into();
    }
    let now_ms = SystemClock.now_ms() as i64;
    if let Ok(json) = serde_json::to_string(&profile) {
        let _ = save_profile_raw(json);
    }
    let _ = std::fs::create_dir_all(app_data_dir());
    let _ = std::fs::write(
        sub_refresh_file(),
        serde_json::json!({ "last_refresh_ms": now_ms }).to_string(),
    );
    Some(count)
}

fn push_watchdog_event(wd: &Arc<Mutex<WatchdogStatus>>, msg: String) {
    if let Ok(mut g) = wd.lock() {
        g.last_event = msg.clone();
        g.events.push_back(msg);
        while g.events.len() > 20 {
            g.events.pop_front();
        }
    }
}

fn spawn_watchdog(handle: tauri::AppHandle) {
    std::thread::spawn(move || {
        let mut last_switch = Instant::now() - Duration::from_secs(120);
        let mut last_full_fix = Instant::now() - Duration::from_secs(300);
        let mut last_sub_check = Instant::now() - Duration::from_secs(700);
        let mut was_running = false;
        loop {
            std::thread::sleep(Duration::from_secs(20));
            let state = handle.state::<SidecarState>();
            let profile = load_profile_raw()
                .ok()
                .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok());
            let Some(profile) = profile else {
                continue;
            };
            if let Ok(mut g) = state.watchdog.lock() {
                g.enabled = profile.watchdog_enabled;
            }
            if last_sub_check.elapsed() >= Duration::from_secs(600) {
                last_sub_check = Instant::now();
                if profile.auto_refresh_hours > 0 && !profile.data_saver_enabled {
                    let last_ms = std::fs::read_to_string(sub_refresh_file())
                        .ok()
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                        .and_then(|v| v.get("last_refresh_ms").and_then(|x| x.as_i64()))
                        .unwrap_or(0);
                    let now_ms = SystemClock.now_ms() as i64;
                    let interval_ms = (profile.auto_refresh_hours as i64) * 3_600_000;
                    if now_ms - last_ms >= interval_ms {
                        let urls = profile.subscription_urls.clone();
                        if let Some(n) = refresh_subscription_pool(true, &urls) {
                            push_watchdog_event(&state.watchdog, format!("Подписки обновлены (+{n} живых узлов)"));
                        }
                    }
                }
            }
            let running_now = is_tunnel_running_now(state.inner());
            // Never carry failure counters across tunnel sessions: a fresh connection must get
            // its full grace period, otherwise an old failure streak triggers an immediate fix.
            if running_now != was_running {
                was_running = running_now;
                if running_now {
                    if let Ok(mut g) = state.watchdog.lock() {
                        g.consecutive_failures = 0;
                    }
                }
            }
            if !running_now {
                if let Ok(mut g) = state.watchdog.lock() {
                    g.consecutive_failures = 0;
                }
                if profile.auto_connect_untrusted_wifi {
                    let (_, ssid, is_wifi) = detect_current_wifi_ssid();
                    if is_wifi && !ssid.is_empty() {
                        let trusted = profile
                            .trusted_wifi_ssids
                            .iter()
                            .any(|t| t.trim().eq_ignore_ascii_case(&ssid));
                        let manually_stopped_here = state
                            .manual_disconnect_ssid
                            .lock()
                            .ok()
                            .and_then(|g| g.clone())
                            .map(|m| m.eq_ignore_ascii_case(&ssid))
                            .unwrap_or(false);
                        if !trusted && !manually_stopped_here {
                            push_watchdog_event(
                                &state.watchdog,
                                format!("Wi-Fi «{ssid}» не в списке доверенных — автоподключение"),
                            );
                            let _ = do_toggle(state.inner());
                        } else if trusted {
                            if let Ok(mut md) = state.manual_disconnect_ssid.lock() {
                                *md = None;
                            }
                        }
                    }
                }
                continue;
            }
            if !profile.watchdog_enabled {
                continue;
            }
            let proxy_port = state.mixed_port.load(Ordering::Relaxed);
            let clash_port = state.clash_port.load(Ordering::Relaxed);
            let (u, p) = resolve_proxy_credentials(None, None);
            let now_ms = SystemClock.now_ms() as i64;
            let ok = diagnostics::fetch_srs_through_tunnel_on_port(
                proxy_port,
                u.as_deref(),
                p.as_deref(),
                "https://detectportal.firefox.com/canonical.html",
            )
            .is_ok();
            let active_tag = state.active_channel.lock().map(|s| s.clone()).unwrap_or_default();
            record_node_outcome(&active_tag, ok);
            if ok {
                if let Ok(mut g) = state.watchdog.lock() {
                    g.last_check_ms = now_ms;
                    g.last_ok_ms = now_ms;
                    g.consecutive_failures = 0;
                }
                continue;
            }
            let failures = if let Ok(mut g) = state.watchdog.lock() {
                g.last_check_ms = now_ms;
                g.consecutive_failures = g.consecutive_failures.saturating_add(1);
                g.consecutive_failures
            } else {
                0
            };
            if failures >= 3 && last_switch.elapsed() >= Duration::from_secs(90) {
                last_switch = Instant::now();
                let secret = profile.clash_secret.clone();
                if !secret.is_empty() {
                    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).build();
                    for group in ["primary-auto-out", "mesh-auto-out"] {
                        let url = format!(
                            "http://127.0.0.1:{clash_port}/group/{group}/delay?url=https%3A%2F%2Fdetectportal.firefox.com%2Fcanonical.html&timeout=3500"
                        );
                        let _ = agent.get(&url).set("Authorization", &format!("Bearer {secret}")).call();
                    }
                }
                if let Ok(mut g) = state.watchdog.lock() {
                    g.auto_switches = g.auto_switches.saturating_add(1);
                }
                push_watchdog_event(&state.watchdog, "Автопилот: переключение на следующий живой узел".into());
                std::thread::sleep(Duration::from_secs(4));
                let recovered = diagnostics::fetch_srs_through_tunnel_on_port(
                    proxy_port,
                    u.as_deref(),
                    p.as_deref(),
                    "https://detectportal.firefox.com/canonical.html",
                )
                .is_ok();
                if !recovered && last_full_fix.elapsed() >= Duration::from_secs(120) {
                    last_full_fix = Instant::now();
                    push_watchdog_event(&state.watchdog, "Автопилот: перезапуск и обновление пула".into());
                    let _ = do_fix(state.inner());
                }
            }
        }
    });
}

#[tauri::command]
fn get_watchdog_status(state: State<'_, SidecarState>) -> WatchdogStatus {
    state.watchdog.lock().map(|g| g.clone()).unwrap_or_default()
}

#[tauri::command]
fn toggle_pin_server(id: String) -> Result<String, String> {
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let mut found_state = None;
    let mut name = String::new();
    for node in &mut profile.custom_servers {
        if node.id == id {
            node.pinned = !node.pinned;
            found_state = Some(node.pinned);
            name = node.name.clone();
            break;
        }
    }
    let Some(is_pinned) = found_state else {
        return Err("Сервер не найден".into());
    };
    profile.custom_servers.sort_by(|a, b| b.pinned.cmp(&a.pinned));
    save_profile_raw(serde_json::to_string(&profile).map_err(|e| e.to_string())?)?;
    Ok(if is_pinned {
        format!("Закреплён: {name}")
    } else {
        format!("Откреплён: {name}")
    })
}

#[tauri::command]
async fn check_desktop_update() -> Result<serde_json::Value, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    tauri::async_runtime::spawn_blocking(move || {
        match updater::check_update(&current)? {
            Some(manifest) => Ok(serde_json::json!({
                "available": true,
                "current_version": current,
                "manifest": manifest,
            })),
            None => Ok(serde_json::json!({
                "available": false,
                "current_version": current,
            })),
        }
    })
    .await
    .map_err(|e| format!("update check failed: {e}"))?
}

#[tauri::command]
async fn install_desktop_update(manifest: updater::DesktopUpdateManifest) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || updater::download_and_launch_installer(&manifest))
        .await
        .map_err(|e| format!("update install failed: {e}"))?
}

fn do_fix(state: &SidecarState) -> Result<String, String> {
    update_tray_visual(state, "warning", "RoadShield — Восстановление связи...");
    // Drop any stalled Clash connections before stopping so sockets reset cleanly.
    if is_tunnel_running_now(state) {
        if let Ok(raw) = load_profile_raw() {
            if let Ok(profile) = serde_json::from_str::<ProfileInput>(&raw) {
                if !profile.clash_secret.is_empty() {
                    let clash_port = state.clash_port.load(Ordering::Relaxed);
                    let _ = ureq::AgentBuilder::new()
                        .timeout(Duration::from_millis(900))
                        .build()
                        .delete(&format!("http://127.0.0.1:{clash_port}/connections"))
                        .set("Authorization", &format!("Bearer {}", profile.clash_secret))
                        .call();
                }
            }
        }
    }
    if let Some(Ok(status)) = service_reply("TUNNEL_STATUS") {
        if status.get("running").and_then(|v| v.as_bool()).unwrap_or(false) {
            service_reply("TUNNEL_STOP")
                .ok_or_else(|| "RoadShieldCoreService не ответила на TUNNEL_STOP".to_string())??;
        }
    }
    {
        let mut guard = state.child.lock().map_err(|_| "sidecar lock poisoned".to_string())?;
        stop_locked(&mut guard, state)?;
    }
    // Refresh the pool with the real-protocol discovery pipeline. When no fresh candidates are
    // found the existing profile is left untouched, so one bad vet pass can never empty it.
    let refreshed = refresh_subscription_pool(true, &[]);
    let message = do_toggle(state)?;
    let mut parts: Vec<String> = Vec::new();
    if let Some(n) = refreshed {
        parts.push(format!("обновлено живых узлов: {n}"));
    }
    if parts.is_empty() {
        Ok(format!("Соединение перезапущено: {message}"))
    } else {
        Ok(format!("{} • {message}", parts.join(", ")))
    }
}

#[tauri::command]
fn toggle_tunnel(state: State<'_, SidecarState>) -> Result<String, String> {
    do_toggle(state.inner())
}

#[tauri::command]
fn fix_connection(state: State<'_, SidecarState>) -> Result<String, String> {
    do_fix(state.inner())
}

#[tauri::command]
fn get_config_preview(profile: Option<ProfileInput>) -> Result<String, String> {
    let p = profile.unwrap_or_default();
    if p.has_valid_warp()
        || p.has_valid_worker()
        || p.warp_masque_enabled
        || !p.active_custom_servers().is_empty()
    {
        config::generate_runtime_config(&p)
    } else {
        let legacy = config::generate_config(&p)?;
        let value: serde_json::Value = serde_json::from_str(&legacy).map_err(|e| e.to_string())?;
        let migrated = config::migrate_config_to_current_schema(value)?;
        serde_json::to_string_pretty(&migrated).map_err(|e| e.to_string())
    }
}

#[tauri::command]
fn get_pac_preview(pac_config: Option<PacConfig>) -> Result<String, String> {
    let mut cfg = pac_config.unwrap_or_default();
    if let Ok(raw) = load_profile_raw() {
        if let Ok(p) = serde_json::from_str::<ProfileInput>(&raw) {
            append_enabled_pac_domains(&p, &mut cfg.custom_proxy_domains);
        }
    }
    pac::generate_pac(&cfg)
}

#[tauri::command]
fn get_windows_proxy_command(
    phone_ip: Option<String>,
    proxy_port: Option<u16>,
    pac_port: Option<u16>,
    user: Option<String>,
    pass: Option<String>,
) -> String {
    pac::windows_proxy_command(
        phone_ip.as_deref().unwrap_or("192.168.43.1"),
        proxy_port.unwrap_or(10808),
        pac_port.unwrap_or(10809),
        user.as_deref().unwrap_or("rsuser"),
        pass.as_deref().unwrap_or(""),
    )
}

#[tauri::command]
async fn check_health(
    state: State<'_, SidecarState>,
    proxy_user: Option<String>,
    proxy_pass: Option<String>,
) -> Result<Vec<HealthItem>, String> {
    let port = state.mixed_port.load(Ordering::Relaxed);
    let (user, pass) = resolve_proxy_credentials(proxy_user, proxy_pass);
    tauri::async_runtime::spawn_blocking(move || {
        health::check_services_on_port(port, user.as_deref(), pass.as_deref())
    })
    .await
    .map_err(|e| format!("health check failed: {e}"))
}

#[tauri::command]
async fn ping_service() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| {
        service::request_blocking(service::DEFAULT_PIPE_NAME, "PING")
    })
    .await
    .map_err(|e| format!("RoadShieldCoreService недоступна: {e}"))?
    .map_err(|e| format!("RoadShieldCoreService недоступна: {e}"))
}

#[tauri::command]
async fn scan_warp_endpoints(quarantined: Option<Vec<String>>) -> Result<warp::ScanResult, String> {
    let quarantine: std::collections::HashSet<String> = quarantined.unwrap_or_default().into_iter().collect();
    tauri::async_runtime::spawn_blocking(move || {
        let candidates = warp::expand_candidates();
        warp::scan_endpoints(
            &candidates,
            &quarantine,
            warp::DEFAULT_BUDGET_MS,
            warp::DEFAULT_MAX_RTT_MS,
            warp::DEFAULT_TOP_N,
            64,
            warp::udp_probe,
        )
    })
    .await
    .map_err(|e| format!("scanner failed: {e}"))
}

#[tauri::command]
fn regenerate_amnezia_preset() -> warp::AmneziaPreset {
    warp::AmneziaPreset::generate()
}

#[tauri::command]
async fn run_ip_dns_audit(
    state: State<'_, SidecarState>,
    proxy_user: Option<String>,
    proxy_pass: Option<String>,
) -> Result<IpDnsAuditResult, String> {
    let port = state.mixed_port.load(Ordering::Relaxed);
    let (user, pass) = resolve_proxy_credentials(proxy_user, proxy_pass);
    tauri::async_runtime::spawn_blocking(move || {
        diagnostics::run_audit_on_port(port, user.as_deref(), pass.as_deref())
    })
    .await
    .map_err(|e| format!("audit failed: {e}"))
}

#[tauri::command]
async fn fetch_sniffer(state: State<'_, SidecarState>, clash_secret: String) -> Result<Vec<SniffedDomain>, String> {
    let clash_port = state.clash_port.load(Ordering::Relaxed);
    let secret = if clash_secret.trim().is_empty() {
        let raw = load_profile_raw()?;
        let profile: ProfileInput =
            serde_json::from_str(&raw).map_err(|e| format!("Профиль повреждён: {e}"))?;
        profile.clash_secret
    } else {
        clash_secret
    };
    tauri::async_runtime::spawn_blocking(move || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        LiveDomainSniffer::fetch_from_clash_api_on_port(clash_port, &secret, now)
    })
    .await
    .map_err(|e| format!("sniffer failed: {e}"))?
}

#[tauri::command]
async fn check_claude_safety(
    state: State<'_, SidecarState>,
    proxy_user: Option<String>,
    proxy_pass: Option<String>,
) -> Result<serde_json::Value, String> {
    let port = state.mixed_port.load(Ordering::Relaxed);
    let (user, pass) = resolve_proxy_credentials(proxy_user, proxy_pass);
    let (safe, indicator, warning) = tauri::async_runtime::spawn_blocking(move || {
        diagnostics::check_claude_safety_on_port(port, user.as_deref(), pass.as_deref())
    })
    .await
    .map_err(|e| format!("claude safety failed: {e}"))??;
    if !safe {
        update_tray_visual(state.inner(), "warning", "RoadShield — Риск IP для Claude");
        if let Ok(raw) = load_profile_raw() {
            if let Ok(profile) = serde_json::from_str::<ProfileInput>(&raw) {
                let target = if profile.claude_channel == "warp-amnezia-out" {
                    format!("{}:{}", profile.warp_server, profile.warp_port)
                } else {
                    profile.proxy_ip.clone()
                };
                if !target.trim().is_empty() && !target.contains('<') {
                    let mut q = load_quarantine();
                    q.quarantine(&target, warp::QuarantineReason::Http403, SystemClock.now_ms() as i64);
                    save_quarantine(&q);
                }
            }
        }
    }
    Ok(serde_json::json!({ "safe": safe, "indicator": indicator, "warning": warning }))
}

#[tauri::command]
fn get_clean_catalog() -> servers::CleanCatalog {
    servers::clean_catalog()
}

#[tauri::command]
fn import_server_uris(raw_text: String) -> Result<serde_json::Value, String> {
    let (nodes, errors) = servers::parse_bulk_uris(&raw_text);
    if nodes.is_empty() {
        return Err(errors.first().cloned().unwrap_or_else(|| "Не удалось распознать URI".into()));
    }
    Ok(serde_json::json!({ "nodes": nodes, "errors": errors }))
}

#[tauri::command]
async fn ping_servers(
    warp_server: Option<String>,
    warp_port: Option<u16>,
    worker_server: Option<String>,
    custom_servers: Option<Vec<servers::CustomServerNode>>,
) -> Result<Vec<servers::ServerPing>, String> {
    let (ws, wp, workers, custom) = match load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
    {
        Some(p) => (
            warp_server.unwrap_or(p.warp_server),
            warp_port.unwrap_or(p.warp_port),
            worker_server.unwrap_or(p.worker_server),
            custom_servers.unwrap_or(p.custom_servers),
        ),
        None => (
            warp_server.unwrap_or_default(),
            warp_port.unwrap_or(2408),
            worker_server.unwrap_or_default(),
            custom_servers.unwrap_or_default(),
        ),
    };
    tauri::async_runtime::spawn_blocking(move || servers::ping_all(&ws, wp, &workers, &custom))
        .await
        .map_err(|e| format!("ping failed: {e}"))
}

#[tauri::command]
async fn scan_edge_ips() -> Result<Vec<servers::ServerPing>, String> {
    tauri::async_runtime::spawn_blocking(servers::scan_edge_ips)
        .await
        .map_err(|e| format!("edge scan failed: {e}"))
}

#[tauri::command]
async fn discover_quality_servers(
    feed_ids: Vec<String>,
    custom_url: Option<String>,
    dpi_resistant_only: Option<bool>,
    deep_verify: Option<bool>,
) -> Result<serde_json::Value, String> {
    let dpi_only = dpi_resistant_only.unwrap_or(true);
    let do_deep = deep_verify.unwrap_or(true);
    tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let mut sources: Vec<(String, String)> = Vec::new();
        for id in &feed_ids {
            if let Some(preset) = servers::find_subscription(id) {
                sources.push((preset.id.to_string(), preset.url.to_string()));
            }
        }
        if let Some(url) = custom_url {
            let trimmed = url.trim().to_string();
            if trimmed.starts_with("https://") && !trimmed.contains(' ') {
                sources.push(("custom".into(), trimmed));
            }
        }
        if sources.is_empty() {
            for preset in servers::SUBSCRIPTION_SOURCES {
                sources.push((preset.id.to_string(), preset.url.to_string()));
            }
        }
        let borrowed: Vec<(&str, &str)> = sources
            .iter()
            .map(|(id, url)| (id.as_str(), url.as_str()))
            .collect();
        let result = run_pool_discovery(&borrowed, dpi_only, do_deep);
        let verified_clean = result
            .nodes
            .iter()
            .filter(|n| n.verified_hf && n.verified_claude && n.verified_telegram)
            .count();
        Ok(serde_json::json!({
            "nodes": result.nodes,
            "fetched": result.fetched,
            "tls_alive": result.tls_alive,
            "alive": result.alive,
            "verified_clean": verified_clean,
            "quarantined_count": result.quarantined,
        }))
    })
    .await
    .map_err(|e| format!("discovery failed: {e}"))?
}

#[tauri::command]
async fn clean_dead_servers() -> Result<serde_json::Value, String> {
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    if profile.custom_servers.is_empty() {
        return Err("Список серверов пуст".into());
    }
    let sidecar = find_sidecar().ok_or_else(|| "sing-box.exe не найден".to_string())?;
    let workdir = sidecar
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(app_data_dir);
    let nodes = profile.custom_servers.clone();
    let (vetted, dirty_hosts) = tauri::async_runtime::spawn_blocking(move || {
        servers::deep_vet_with_singbox(&sidecar, &workdir, &nodes)
    })
    .await
    .map_err(|e| format!("clean failed: {e}"))??;
    let now = SystemClock.now_ms() as i64;
    if !dirty_hosts.is_empty() {
        let mut q = load_quarantine();
        for host in &dirty_hosts {
            q.quarantine(host, warp::QuarantineReason::Http403, now);
        }
        save_quarantine(&q);
    }
    let before = profile.custom_servers.len();
    let vetted_ids: std::collections::HashSet<String> = vetted.iter().map(|n| n.id.clone()).collect();
    let mut kept: Vec<servers::CustomServerNode> = vetted
        .into_iter()
        .filter(|n| {
            n.pinned || n.verified_hf || n.verified_claude || n.verified_telegram || n.verified_youtube
        })
        .map(|mut n| {
            n.last_verified_ms = now;
            n
        })
        .collect();
    // Keep nodes that were beyond the 16-node vet batch untouched.
    for old in profile.custom_servers.into_iter() {
        if !vetted_ids.contains(&old.id) {
            kept.push(old);
        }
    }
    let removed = before.saturating_sub(kept.len());
    let verified_clean = kept
        .iter()
        .filter(|n| n.verified_hf && n.verified_claude && n.verified_telegram)
        .count();
    profile.custom_servers = kept.clone();
    if !profile.preferred_server_tag.is_empty()
        && profile.preferred_server_tag != "auto"
        && profile.preferred_server_tag.starts_with("custom-")
        && !kept.iter().any(|n| n.outbound_tag() == profile.preferred_server_tag)
    {
        profile.preferred_server_tag = "auto".into();
    }
    save_profile_raw(serde_json::to_string(&profile).map_err(|e| e.to_string())?)?;
    Ok(serde_json::json!({
        "nodes": kept,
        "removed": removed,
        "kept": before - removed,
        "verified_clean": verified_clean,
        "quarantined_count": dirty_hosts.len(),
    }))
}

#[tauri::command]
async fn set_routing_mode(state: State<'_, SidecarState>, mode: String) -> Result<String, String> {
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let label = match mode.as_str() {
        "dns_only" => {
            profile.dns_only_mode = true;
            profile.full_tunnel_mode = false;
            "Только DNS (без VPN)"
        }
        "full" => {
            profile.dns_only_mode = false;
            profile.full_tunnel_mode = true;
            "Весь трафик (VPN)"
        }
        "smart" => {
            profile.dns_only_mode = false;
            profile.full_tunnel_mode = false;
            "Умный VPN"
        }
        other => return Err(format!("Неизвестный режим: {other}")),
    };
    save_profile_raw(serde_json::to_string(&profile).map_err(|e| e.to_string())?)?;
    if is_tunnel_running_now(state.inner()) {
        if let Some(Ok(status)) = service_reply("TUNNEL_STATUS") {
            if status.get("running").and_then(|v| v.as_bool()).unwrap_or(false) {
                let _ = service_reply("TUNNEL_STOP");
            }
        }
        if let Ok(mut guard) = state.child.lock() {
            let _ = stop_locked(&mut guard, state.inner());
        }
        let _ = do_toggle(state.inner())?;
    }
    Ok(format!("Режим: {label}"))
}

/// Builds the MeshVPN overview (settings + deterministic plan + country cards).
/// Uses the raw DPAPI profile path so the UI can refresh without a Hello prompt;
/// falls back to default settings when no profile has been saved yet.
#[tauri::command]
fn get_mesh_overview() -> Result<serde_json::Value, String> {
    let profile = match load_profile_raw() {
        Ok(raw) => serde_json::from_str::<ProfileInput>(&raw).unwrap_or_default(),
        Err(_) => ProfileInput::default(),
    };
    let active_nodes: Vec<servers::CustomServerNode> =
        profile.active_custom_servers().into_iter().cloned().collect();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let plan = mesh::plan(
        &active_nodes,
        &profile.mesh,
        &mesh::bundled_geo_set(),
        now_ms,
    );
    let countries: Vec<serde_json::Value> = plan
        .country_groups
        .iter()
        .map(|group| {
            serde_json::json!({
                "code": group.country_code,
                "name": group.country_name,
                "group_tag": group.group_tag,
                "rule_set_tag": group.rule_set_tag,
                "exit_count": group.exit_count,
                "path_tags": group.path_tags,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "settings": profile.mesh,
        "plan": plan,
        "countries": countries,
        "node_count": profile.custom_servers.len(),
    }))
}

/// Persists MeshVPN settings and, when the tunnel is live, restarts it so the new
/// mesh topology is materialised immediately. Returns the fresh overview.
#[tauri::command]
async fn set_mesh_settings(
    state: State<'_, SidecarState>,
    settings: mesh::MeshSettings,
) -> Result<serde_json::Value, String> {
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    profile.mesh = settings.normalized();
    save_profile_raw(serde_json::to_string(&profile).map_err(|e| e.to_string())?)?;

    if is_tunnel_running_now(state.inner()) {
        if let Some(Ok(status)) = service_reply("TUNNEL_STATUS") {
            if status.get("running").and_then(|v| v.as_bool()).unwrap_or(false) {
                let _ = service_reply("TUNNEL_STOP");
            }
        }
        if let Ok(mut guard) = state.child.lock() {
            let _ = stop_locked(&mut guard, state.inner());
        }
        let _ = do_toggle(state.inner())?;
    }
    get_mesh_overview()
}

#[tauri::command]
async fn quick_probe_tunnel(state: State<'_, SidecarState>) -> Result<serde_json::Value, String> {
    if !is_tunnel_running_now(state.inner()) {
        return Ok(serde_json::json!({ "ok": false, "latency_ms": -1, "exit_ip": null, "detail": "Туннель не запущен" }));
    }
    if let Ok(raw) = load_profile_raw() {
        if let Ok(profile) = serde_json::from_str::<ProfileInput>(&raw) {
            if profile.dns_only_mode {
                let dns_host = if profile.smart_dns_host.trim().is_empty() {
                    "dns.comss.one".to_string()
                } else {
                    profile.smart_dns_host.trim().to_string()
                };
                return tauri::async_runtime::spawn_blocking(move || {
                    let ping = servers::probe_dns_rfc8484(&dns_host, None, None, None, 4000);
                    serde_json::json!({
                        "ok": ping.reachable,
                        "latency_ms": ping.latency_ms,
                        "exit_ip": format!("DNS: {}", ping.tag),
                        "detail": if ping.reachable {
                            format!("Только DNS работает • {}", ping.detail)
                        } else {
                            format!("DNS не отвечает: {}", ping.detail)
                        },
                    })
                })
                .await
                .map_err(|e| format!("dns probe failed: {e}"));
            }
        }
    }
    let port = state.mixed_port.load(Ordering::Relaxed);
    let (user, pass) = resolve_proxy_credentials(None, None);
    tauri::async_runtime::spawn_blocking(move || {
        let proxy_url = match (user.as_deref(), pass.as_deref()) {
            (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => {
                format!("http://{u}:{p}@127.0.0.1:{port}")
            }
            _ => format!("http://127.0.0.1:{port}"),
        };
        let Ok(proxy) = ureq::Proxy::new(&proxy_url) else {
            return serde_json::json!({ "ok": false, "latency_ms": -1, "exit_ip": null, "detail": "Некорректный адрес прокси" });
        };
        let agent = ureq::AgentBuilder::new()
            .proxy(proxy)
            .timeout_connect(Duration::from_secs(3))
            .timeout(Duration::from_secs(6))
            .user_agent("RoadShield-Desktop/2.1.1")
            .build();
        let started = Instant::now();
        match agent.get("https://api.ipify.org?format=json").call() {
            Ok(resp) if resp.status() == 200 => {
                let rtt = started.elapsed().as_millis() as i64;
                let ip = resp
                    .into_json::<serde_json::Value>()
                    .ok()
                    .and_then(|v| v.get("ip").and_then(|x| x.as_str()).map(String::from));
                serde_json::json!({
                    "ok": true,
                    "latency_ms": rtt,
                    "exit_ip": ip,
                    "detail": format!("Выход работает • {rtt} мс"),
                })
            }
            Ok(resp) => serde_json::json!({
                "ok": false,
                "latency_ms": -1,
                "exit_ip": null,
                "detail": format!("HTTP {} через туннель", resp.status()),
            }),
            Err(e) => serde_json::json!({
                "ok": false,
                "latency_ms": -1,
                "exit_ip": null,
                "detail": format!("Туннель не пропускает трафик: {e}"),
            }),
        }
    })
    .await
    .map_err(|e| format!("quick probe failed: {e}"))
}

#[tauri::command]
async fn vet_existing_servers() -> Result<serde_json::Value, String> {
    let raw = load_profile_raw()?;
    let profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    if profile.custom_servers.is_empty() {
        return Err("Список серверов пуст — сначала нажмите «Найти и проверить»".into());
    }
    let sidecar = find_sidecar().ok_or_else(|| "sing-box.exe не найден".to_string())?;
    let workdir = sidecar
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(app_data_dir);
    let nodes = profile.custom_servers.clone();
    let (vetted, dirty_hosts) = tauri::async_runtime::spawn_blocking(move || {
        servers::deep_vet_with_singbox(&sidecar, &workdir, &nodes)
    })
    .await
    .map_err(|e| format!("vetting failed: {e}"))??;
    if !dirty_hosts.is_empty() {
        let mut q = load_quarantine();
        let now = SystemClock.now_ms() as i64;
        for host in &dirty_hosts {
            q.quarantine(host, warp::QuarantineReason::Http403, now);
        }
        save_quarantine(&q);
    }
    let verified_clean = vetted
        .iter()
        .filter(|n| n.verified_hf && n.verified_claude && n.verified_telegram)
        .count();
    Ok(serde_json::json!({
        "nodes": vetted,
        "verified_clean": verified_clean,
        "quarantined_count": dirty_hosts.len(),
    }))
}

fn detect_is_mobile_network() -> bool {
    let (key, ssid, is_wifi) = detect_current_wifi_ssid();
    if is_wifi {
        let lower = ssid.to_ascii_lowercase();
        // Common phone-hotspot SSIDs are treated as mobile when override is auto.
        if lower.contains("iphone") || lower.contains("androidap") || lower.contains("galaxy") || lower.contains("huawei") {
            return true;
        }
        return false;
    }
    let lower_key = key.to_ascii_lowercase();
    lower_key.contains("mobile") || lower_key.contains("cellular") || lower_key.contains("wwan") || lower_key.contains("rmnet")
}

fn guess_routed_outbound(profile: &ProfileInput, raw_domain: &str) -> String {
    let d = raw_domain
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();
    let ends_any = |list: &[&str]| {
        list.iter().any(|s| {
            let clean = s.trim_start_matches('.');
            d == clean || d.ends_with(&format!(".{clean}"))
        })
    };
    if ends_any(config::DIRECT_TLDS) || ends_any(config::DIRECT_RU_SERVICES) {
        return "direct-out".into();
    }
    if ends_any(config::CLAUDE_DOMAINS) {
        return "claude-out".into();
    }
    if ends_any(config::TELEGRAM_DOMAINS) {
        return "telegram-out".into();
    }
    if ends_any(config::OPENAI_DOMAINS)
        || ends_any(config::GOOGLE_AI_DOMAINS)
        || ends_any(config::ANTIGRAVITY_API_DOMAINS)
        || (profile.bypass_google_auth && ends_any(config::GOOGLE_AUTH_MEDIA_DOMAINS))
        || (profile.bypass_ai_extended && ends_any(config::AI_EXTENDED_DOMAINS))
    {
        return "ai-general-out".into();
    }
    if ends_any(config::YOUTUBE_DOMAINS) {
        return "youtube-out".into();
    }
    if ends_any(config::HUGGINGFACE_DOMAINS) {
        return "huggingface-out".into();
    }
    if profile.bypass_dev_cloud && ends_any(config::DEV_CLOUD_DOMAINS) {
        return "dev-cloud-out".into();
    }
    if profile.bypass_media_travel && ends_any(config::MEDIA_TRAVEL_DOMAINS) {
        return "media-travel-out".into();
    }
    if profile.bypass_productivity && ends_any(config::PRODUCTIVITY_DOMAINS) {
        return "primary-auto-out".into();
    }
    if profile.bypass_social_comm && ends_any(config::SOCIAL_COMM_DOMAINS) {
        return "non-worker-auto-out".into();
    }
    if profile.custom_proxy_domains.iter().any(|s| d == *s || d.ends_with(&format!(".{s}"))) {
        return "primary-auto-out".into();
    }
    if profile.full_tunnel_mode {
        "primary-auto-out".into()
    } else {
        "direct-out".into()
    }
}

#[tauri::command]
async fn diagnose_site(
    state: State<'_, SidecarState>,
    domain: String,
) -> Result<health::SiteTroubleshootResult, String> {
    let running = get_status(state.clone()).running;
    let port = if running {
        Some(state.mixed_port.load(Ordering::Relaxed))
    } else {
        None
    };
    let (profile, user, pass) = match load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
    {
        Some(p) => (Some(p.clone()), Some(p.hotspot_user), Some(p.hotspot_password)),
        None => (None, None, None),
    };
    let routed = profile
        .as_ref()
        .map(|p| guess_routed_outbound(p, &domain))
        .unwrap_or_else(|| "unknown".into());
    tauri::async_runtime::spawn_blocking(move || {
        health::diagnose_site(&domain, &routed, port, user.as_deref(), pass.as_deref())
    })
    .await
    .map_err(|e| format!("diagnose_site failed: {e}"))
}

#[tauri::command]
fn get_current_network_info() -> serde_json::Value {
    let (network_key, ssid, is_wifi) = detect_current_wifi_ssid();
    let is_mobile = detect_is_mobile_network();
    let np = load_network_profiles();
    let known = np.records().iter().any(|r| r.key == network_key);
    let competing_vpn = detect_competing_vpn_adapter();
    serde_json::json!({
        "network_key": network_key,
        "ssid": ssid,
        "is_wifi": is_wifi,
        "is_mobile": is_mobile,
        "is_new_wifi": is_wifi && !known,
        "competing_vpn": competing_vpn,
    })
}

#[tauri::command]
async fn get_clash_stats(state: State<'_, SidecarState>) -> Result<serde_json::Value, String> {
    let clash_port = state.clash_port.load(Ordering::Relaxed);
    let secret = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
        .map(|p| p.clash_secret)
        .unwrap_or_default();
    if secret.is_empty() {
        return Ok(serde_json::json!({ "upload_total": 0, "download_total": 0, "active_connections": 0 }));
    }
    let (up, down, conns) = tauri::async_runtime::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_millis(800))
            .timeout(Duration::from_millis(1200))
            .build();
        match agent
            .get(&format!("http://127.0.0.1:{clash_port}/connections"))
            .set("Authorization", &format!("Bearer {secret}"))
            .call()
        {
            Ok(resp) => {
                if let Ok(v) = resp.into_json::<serde_json::Value>() {
                    let up = v.get("uploadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
                    let down = v.get("downloadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
                    let conns = v
                        .get("connections")
                        .and_then(|x| x.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    return (up, down, conns);
                }
                (0, 0, 0)
            }
            Err(_) => (0, 0, 0),
        }
    })
    .await
    .unwrap_or((0, 0, 0));

    if (up > 0 || down > 0) && is_tunnel_running_now(state.inner()) {
        if let Ok(mut lt) = state.last_traffic_totals.lock() {
            let (prev_up, prev_down) = *lt;
            let up_delta = up.saturating_sub(prev_up);
            let down_delta = down.saturating_sub(prev_down);
            *lt = (up, down);
            if up_delta > 0 || down_delta > 0 {
                let path = traffic_stats_file();
                let today = utc_today_string();
                let _ = record_traffic_delta_at(&path, &today, up_delta, down_delta);
            }
        }
    }

    Ok(serde_json::json!({
        "upload_total": up,
        "download_total": down,
        "active_connections": conns,
    }))
}

#[tauri::command]
async fn get_live_connections(state: State<'_, SidecarState>) -> Result<serde_json::Value, String> {
    let clash_port = state.clash_port.load(Ordering::Relaxed);
    let secret = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
        .map(|p| p.clash_secret)
        .unwrap_or_default();
    if secret.is_empty() {
        return Ok(serde_json::json!([]));
    }
    tauri::async_runtime::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_millis(800))
            .timeout(Duration::from_millis(1500))
            .build();
        let resp = agent
            .get(&format!("http://127.0.0.1:{clash_port}/connections"))
            .set("Authorization", &format!("Bearer {secret}"))
            .call()
            .map_err(|e| format!("Clash API недоступен: {e}"))?;
        let root: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
        let mut items: Vec<serde_json::Value> = root
            .get("connections")
            .and_then(|v| v.as_array())
            .map(|list| {
                list.iter()
                    .map(|c| {
                        let meta = c.get("metadata").cloned().unwrap_or_else(|| serde_json::json!({}));
                        let host = meta
                            .get("host")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .or_else(|| meta.get("destinationIP").and_then(|v| v.as_str()))
                            .unwrap_or("")
                            .to_string();
                        let chains: Vec<String> = c
                            .get("chains")
                            .and_then(|v| v.as_array())
                            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                            .unwrap_or_default();
                        serde_json::json!({
                            "id": c.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                            "host": host,
                            "network": meta.get("network").and_then(|v| v.as_str()).unwrap_or("tcp"),
                            "dst_port": meta.get("destinationPort").and_then(|v| v.as_str()).unwrap_or(""),
                            "chains": chains,
                            "rule": c.get("rule").and_then(|v| v.as_str()).unwrap_or(""),
                            "upload": c.get("upload").and_then(|v| v.as_u64()).unwrap_or(0),
                            "download": c.get("download").and_then(|v| v.as_u64()).unwrap_or(0),
                            "start": c.get("start").and_then(|v| v.as_str()).unwrap_or(""),
                        })
                    })
                    .filter(|item| !item["host"].as_str().unwrap_or("").is_empty())
                    .collect()
            })
            .unwrap_or_default();
        items.sort_by(|a, b| {
            let ta = a["upload"].as_u64().unwrap_or(0) + a["download"].as_u64().unwrap_or(0);
            let tb = b["upload"].as_u64().unwrap_or(0) + b["download"].as_u64().unwrap_or(0);
            tb.cmp(&ta)
        });
        items.truncate(100);
        Ok(serde_json::Value::Array(items))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn close_clash_connection(state: State<'_, SidecarState>, id: String) -> Result<String, String> {
    if id.trim().is_empty() || id.contains('/') || id.contains("..") {
        return Err("Некорректный ID соединения".into());
    }
    let clash_port = state.clash_port.load(Ordering::Relaxed);
    let secret = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
        .map(|p| p.clash_secret)
        .unwrap_or_default();
    if secret.is_empty() {
        return Err("Clash API secret не задан".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(1200))
            .build()
            .delete(&format!("http://127.0.0.1:{clash_port}/connections/{id}"))
            .set("Authorization", &format!("Bearer {secret}"))
            .call()
            .map_err(|e| format!("Не удалось закрыть соединение: {e}"))?;
        Ok("Соединение закрыто".into())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn close_all_clash_connections(state: State<'_, SidecarState>) -> Result<String, String> {
    let clash_port = state.clash_port.load(Ordering::Relaxed);
    let secret = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
        .map(|p| p.clash_secret)
        .unwrap_or_default();
    if secret.is_empty() {
        return Err("Clash API secret не задан".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(1500))
            .build()
            .delete(&format!("http://127.0.0.1:{clash_port}/connections"))
            .set("Authorization", &format!("Bearer {secret}"))
            .call()
            .map_err(|e| format!("Не удалось закрыть соединения: {e}"))?;
        Ok("Все активные соединения сброшены".into())
    })
    .await
    .map_err(|e| e.to_string())?
}

fn apply_scenario_inner(state: &SidecarState, scenario: &str) -> Result<String, String> {
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let label = match scenario {
        "train" => {
            profile.full_tunnel_mode = false;
            profile.transit_mode = true;
            profile.tls_fragment_enabled = true;
            profile.data_saver_enabled = true;
            profile.watchdog_enabled = true;
            profile.geoip_ru_direct = true;
            profile.bypass_ai_extended = true;
            profile.bypass_social_comm = true;
            profile.bypass_media_travel = true;
            profile.active_scenario = "train".into();
            "Сценарий «Поезд»: 45с urltest, TLS Fragment, Data Saver, GeoIP RU напрямую"
        }
        "ai_pro" => {
            profile.full_tunnel_mode = false;
            profile.ai_guard_openai = true;
            profile.ai_guard_gemini = true;
            profile.bypass_ai_extended = true;
            profile.bypass_dev_cloud = true;
            profile.bypass_productivity = true;
            profile.watchdog_enabled = true;
            profile.geoip_ru_direct = true;
            profile.smart_dns_host = "dns.comss.one".into();
            profile.active_scenario = "ai_pro".into();
            "Сценарий «AI Pro»: Comss DNS, AI Guard (Claude/OpenAI/Gemini), Dev & AI пакеты"
        }
        "hotel" => {
            profile.full_tunnel_mode = true;
            profile.transit_mode = false;
            profile.tls_fragment_enabled = true;
            profile.ai_guard_openai = true;
            profile.ai_guard_gemini = true;
            profile.watchdog_enabled = true;
            profile.active_scenario = "hotel".into();
            "Сценарий «Отель / Wi-Fi»: Весь трафик через туннель, TLS Fragment, AI Guard"
        }
        "home" => {
            profile.full_tunnel_mode = false;
            profile.transit_mode = false;
            profile.data_saver_enabled = false;
            profile.tls_fragment_enabled = false;
            profile.geoip_ru_direct = true;
            profile.watchdog_enabled = true;
            profile.active_scenario = "home".into();
            "Сценарий «Дом»: Умный режим, 3м urltest, без лимита рекламы/экономии, GeoIP RU напрямую"
        }
        _ => return Err("Неизвестный сценарий".into()),
    };
    save_profile_raw(serde_json::to_string(&profile).map_err(|e| e.to_string())?)?;
    if is_tunnel_running_now(state) {
        let _ = do_fix(state);
    }
    Ok(label.into())
}

#[tauri::command]
fn apply_scenario(state: State<'_, SidecarState>, scenario: String) -> Result<String, String> {
    apply_scenario_inner(state.inner(), &scenario)
}

#[tauri::command]
fn get_traffic_stats() -> Vec<DailyTraffic> {
    load_traffic_stats_from(&traffic_stats_file())
}

#[tauri::command]
fn reset_traffic_stats() -> Result<String, String> {
    let _ = std::fs::remove_file(traffic_stats_file());
    Ok("Статистика трафика сброшена".into())
}

#[tauri::command]
fn get_kill_switch_status(state: State<'_, SidecarState>) -> bool {
    state.kill_switch_active.load(Ordering::Relaxed)
}

#[tauri::command]
fn set_kill_switch_enabled(state: State<'_, SidecarState>, enabled: bool) -> Result<String, String> {
    let sb_path = find_sidecar()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| r"C:\Program Files\RoadShieldCore\sing-box.exe".into());
    let script = build_kill_switch_ps_script(enabled, &sb_path);
    apply_kill_switch_script(&script)?;
    state.kill_switch_active.store(enabled, Ordering::Relaxed);
    if let Ok(raw) = load_profile_raw() {
        if let Ok(mut profile) = serde_json::from_str::<ProfileInput>(&raw) {
            profile.kill_switch_enabled = enabled;
            if let Ok(text) = serde_json::to_string(&profile) {
                let _ = save_profile_raw(text);
            }
        }
    }
    Ok(if enabled {
        "Kill Switch (Windows Firewall) включён: разрешены только LAN и sing-box.exe".into()
    } else {
        "Kill Switch (Windows Firewall) выключен, правила удалены".into()
    })
}

#[tauri::command]
async fn register_warp_account() -> Result<serde_json::Value, String> {
    let reg = tauri::async_runtime::spawn_blocking(warp::register_warp_account)
        .await
        .map_err(|e| format!("WARP registration task failed: {e}"))??;
    let mut profile = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
        .unwrap_or_else(ProfileInput::preview);
    profile.warp_private_key = reg.private_key;
    profile.warp_ipv6 = reg.ipv6.clone();
    profile.reserved = reg.reserved;
    let preset = warp::AmneziaPreset::generate();
    profile.jc = preset.jc;
    profile.jmin = preset.jmin;
    profile.jmax = preset.jmax;
    let serialized = serde_json::to_string(&profile).map_err(|e| e.to_string())?;
    save_profile_raw(serialized)?;
    Ok(serde_json::json!({
        "ipv4": reg.ipv4,
        "ipv6": reg.ipv6,
        "reserved": reg.reserved,
        "jc": preset.jc,
        "jmin": preset.jmin,
        "jmax": preset.jmax,
    }))
}

#[tauri::command]
fn set_global_hotkey(
    app: tauri::AppHandle,
    state: State<'_, SidecarState>,
    shortcut: String,
) -> Result<String, String> {
    let trimmed = shortcut.trim().to_string();
    let prev = state
        .registered_hotkey
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    if !prev.is_empty() {
        let _ = app.global_shortcut().unregister(prev.as_str());
    }
    if !trimmed.is_empty() {
        app.global_shortcut()
            .register(trimmed.as_str())
            .map_err(|e| format!("Не удалось назначить клавишу {trimmed}: {e}"))?;
    }
    if let Ok(mut g) = state.registered_hotkey.lock() {
        *g = trimmed.clone();
    }
    if let Ok(raw) = load_profile_raw() {
        if let Ok(mut profile) = serde_json::from_str::<ProfileInput>(&raw) {
            profile.global_hotkey = trimmed.clone();
            if let Ok(text) = serde_json::to_string(&profile) {
                let _ = save_profile_raw(text);
            }
        }
    }
    Ok(if trimmed.is_empty() {
        "Глобальная горячая клавиша отключена".into()
    } else {
        format!("Глобальная горячая клавиша: {trimmed}")
    })
}

#[tauri::command]
async fn switch_claude_route(state: State<'_, SidecarState>) -> Result<String, String> {
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let mut candidates: Vec<String> = Vec::new();
    for node in profile
        .active_custom_servers()
        .into_iter()
        .filter(|n| n.verified_claude || n.verified_hf)
    {
        candidates.push(node.outbound_tag());
    }
    if profile.has_valid_worker() {
        candidates.push("cf-worker-vless-out".into());
    }
    if profile.has_valid_warp() {
        candidates.push("warp-amnezia-out".into());
    }
    if candidates.is_empty() {
        return Err("Нет доступных резервных каналов для Claude".into());
    }
    let next = match candidates.iter().position(|c| c == &profile.claude_channel) {
        Some(idx) => candidates[(idx + 1) % candidates.len()].clone(),
        None => candidates[0].clone(),
    };
    profile.claude_channel = next.clone();
    let serialized = serde_json::to_string(&profile).map_err(|e| e.to_string())?;
    save_profile_raw(serialized)?;
    if is_tunnel_running_now(state.inner()) && !profile.clash_secret.is_empty() {
        let clash_port = state.clash_port.load(Ordering::Relaxed);
        let secret = profile.clash_secret.clone();
        let target = next.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(3)).build();
            let _ = agent
                .put(&format!("http://127.0.0.1:{clash_port}/proxies/claude-out"))
                .set("Authorization", &format!("Bearer {secret}"))
                .send_json(serde_json::json!({ "name": target }));
        })
        .await;
    }
    Ok(format!("Маршрут Claude переключён на {next}"))
}

#[tauri::command]
async fn run_speedtest(state: State<'_, SidecarState>) -> Result<diagnostics::SpeedtestResult, String> {
    if !is_tunnel_running_now(state.inner()) {
        return Err("Подключите туннель перед замером скорости".into());
    }
    let proxy_port = state.mixed_port.load(Ordering::Relaxed);
    let (u, p) = resolve_proxy_credentials(None, None);
    let result = tauri::async_runtime::spawn_blocking(move || {
        diagnostics::run_tunnel_speedtest(proxy_port, u.as_deref(), p.as_deref())
    })
    .await
    .map_err(|e| format!("Speedtest task failed: {e}"))?;
    Ok(result)
}

#[tauri::command]
async fn get_clash_proxies(state: State<'_, SidecarState>) -> Result<serde_json::Value, String> {
    let clash_port = state.clash_port.load(Ordering::Relaxed);
    let secret = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
        .map(|p| p.clash_secret)
        .unwrap_or_default();
    if secret.is_empty() {
        return Ok(serde_json::json!({}));
    }
    Ok(tauri::async_runtime::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_millis(800))
            .timeout(Duration::from_millis(1200))
            .build();
        let Ok(resp) = agent
            .get(&format!("http://127.0.0.1:{clash_port}/proxies"))
            .set("Authorization", &format!("Bearer {secret}"))
            .call()
        else {
            return serde_json::json!({});
        };
        let Ok(root) = resp.into_json::<serde_json::Value>() else {
            return serde_json::json!({});
        };
        let proxies = root.get("proxies").and_then(|v| v.as_object());
        let now_of = |tag: &str| -> String {
            proxies
                .and_then(|m| m.get(tag))
                .and_then(|p| p.get("now"))
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_string()
        };
        let mut delays = serde_json::Map::new();
        if let Some(map) = proxies {
            for (tag, val) in map {
                if let Some(hist) = val.get("history").and_then(|h| h.as_array()) {
                    if let Some(last_delay) = hist.last().and_then(|e| e.get("delay")).and_then(|d| d.as_u64()) {
                        delays.insert(tag.clone(), serde_json::json!(last_delay));
                    }
                }
            }
        }
        let mesh_auto_now = now_of("mesh-auto-out");
        let mesh_group_now = if mesh_auto_now.starts_with("mesh-") && mesh_auto_now.ends_with("-auto") {
            mesh_auto_now.clone()
        } else {
            String::new()
        };
        let mesh_path_now = if mesh_group_now.is_empty() {
            mesh_auto_now.clone()
        } else {
            now_of(&mesh_group_now)
        };
        serde_json::json!({
            "primary_now": now_of("primary-auto-out"),
            "non_worker_now": now_of("non-worker-auto-out"),
            "huggingface_now": now_of("huggingface-out"),
            "claude_now": now_of("claude-out"),
            "dev_cloud_now": now_of("dev-cloud-out"),
            "media_travel_now": now_of("media-travel-out"),
            "mesh_auto_now": mesh_auto_now,
            "mesh_group_now": mesh_group_now,
            "mesh_path_now": mesh_path_now,
            "delays": serde_json::Value::Object(delays),
        })
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({})))
}

#[tauri::command]
async fn switch_clash_proxy(
    state: State<'_, SidecarState>,
    group: String,
    target: String,
) -> Result<String, String> {
    if !matches!(
        group.as_str(),
        "primary-auto-out"
            | "non-worker-auto-out"
            | "huggingface-out"
            | "claude-out"
            | "telegram-out"
            | "ai-general-out"
            | "youtube-out"
            | "dev-cloud-out"
            | "media-travel-out"
    ) {
        return Err(format!("Недопустимая группа прокси: {group}"));
    }
    let clash_port = state.clash_port.load(Ordering::Relaxed);
    let secret = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
        .map(|p| p.clash_secret)
        .unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(3)).build();
        let url = format!("http://127.0.0.1:{clash_port}/proxies/{group}");
        agent
            .put(&url)
            .set("Authorization", &format!("Bearer {secret}"))
            .send_json(serde_json::json!({ "name": target }))
            .map_err(|e| format!("Не удалось переключить узел: {e}"))?;
        Ok(format!("{group} → {target}"))
    })
    .await
    .map_err(|e| format!("switch failed: {e}"))?
}

fn is_tunnel_running_now(state: &SidecarState) -> bool {
    let local_running = state
        .child
        .lock()
        .ok()
        .and_then(|mut g| {
            let alive = g.as_mut().and_then(|c| c.try_wait().ok().map(|s| s.is_none())).unwrap_or(false);
            if !alive {
                *g = None;
            }
            Some(alive)
        })
        .unwrap_or(false);
    if local_running {
        return true;
    }
    service_reply("TUNNEL_STATUS")
        .and_then(Result::ok)
        .and_then(|v| v.get("running").and_then(|r| r.as_bool()))
        .unwrap_or(false)
}

#[tauri::command]
async fn select_smart_dns(state: State<'_, SidecarState>, host: String) -> Result<String, String> {
    let clean = host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string();
    if clean.is_empty()
        || clean.len() > 160
        || clean.starts_with('/')
        || clean.chars().any(|c| c.is_whitespace() || matches!(c, '?' | '#' | '&'))
    {
        return Err(format!("Некорректный DoH-хост: {host}"));
    }
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    profile.smart_dns_host = clean.clone();
    save_profile_raw(serde_json::to_string(&profile).map_err(|e| e.to_string())?)?;

    let was_running = is_tunnel_running_now(state.inner());
    let title = servers::CLEAN_SMART_DNS_PRESETS
        .iter()
        .find(|p| p.host.eq_ignore_ascii_case(&clean))
        .map(|p| p.title)
        .unwrap_or(clean.as_str());
    if was_running {
        if let Some(Ok(status)) = service_reply("TUNNEL_STATUS") {
            if status.get("running").and_then(|v| v.as_bool()).unwrap_or(false) {
                let _ = service_reply("TUNNEL_STOP");
            }
        }
        if let Ok(mut guard) = state.child.lock() {
            let _ = stop_locked(&mut guard, state.inner());
        }
        let _ = do_toggle(state.inner())?;
        Ok(format!("DNS переключён на {title} ({clean})"))
    } else {
        Ok(format!("Выбран DNS: {title} ({clean})"))
    }
}

#[tauri::command]
async fn probe_smart_dns_presets(state: State<'_, SidecarState>) -> Result<Vec<servers::ServerPing>, String> {
    let tunnel_running = is_tunnel_running_now(state.inner());
    let proxy_port = state.mixed_port.load(Ordering::Relaxed);
    let (user, pass) = if tunnel_running {
        resolve_proxy_credentials(None, None)
    } else {
        (None, None)
    };
    tauri::async_runtime::spawn_blocking(move || {
        let mut results: Vec<servers::ServerPing> = Vec::new();
        std::thread::scope(|scope| {
            let handles: Vec<_> = servers::CLEAN_SMART_DNS_PRESETS
                .iter()
                .map(|preset| {
                    let host = preset.host;
                    let u = user.clone();
                    let p = pass.clone();
                    scope.spawn(move || {
                        let proxy_opt = if tunnel_running { Some(proxy_port) } else { None };
                        servers::probe_dns_rfc8484(
                            host,
                            proxy_opt,
                            u.as_deref(),
                            p.as_deref(),
                            4000,
                        )
                    })
                })
                .collect();
            for h in handles {
                if let Ok(item) = h.join() {
                    results.push(item);
                }
            }
        });
        results.sort_by(|a, b| {
            b.reachable
                .cmp(&a.reachable)
                .then_with(|| a.latency_ms.cmp(&b.latency_ms))
        });
        results
    })
    .await
    .map_err(|e| format!("dns probe failed: {e}"))
}

#[tauri::command]
async fn select_active_server(state: State<'_, SidecarState>, tag: String) -> Result<String, String> {
    let normalized = if tag.trim().is_empty() || tag.trim().eq_ignore_ascii_case("auto") {
        "auto".to_string()
    } else {
        tag.trim().to_string()
    };
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    profile.preferred_server_tag = normalized.clone();
    save_profile_raw(serde_json::to_string(&profile).map_err(|e| e.to_string())?)?;

    let display = if normalized == "auto" {
        "Авто (urltest)".to_string()
    } else if normalized == "warp-amnezia-out" {
        "WARP + AmneziaWG".to_string()
    } else if normalized == "cf-worker-vless-out" {
        "Cloudflare Worker".to_string()
    } else if let Some(relay) = servers::CLEAN_RELAYS.iter().find(|r| r.outbound_tag == normalized) {
        format!("Worker • {}", relay.name)
    } else if let Some(node) = profile.custom_servers.iter().find(|n| n.outbound_tag() == normalized) {
        format!("{} ({})", node.name, node.protocol.badge())
    } else {
        normalized.clone()
    };

    if !is_tunnel_running_now(state.inner()) {
        return Ok(format!("Выбран сервер: {display}"));
    }

    let clash_port = state.clash_port.load(Ordering::Relaxed);
    let secret = profile.clash_secret.clone();
    let target = normalized.clone();
    let switched_live = tauri::async_runtime::spawn_blocking(move || -> bool {
        if secret.is_empty() {
            return false;
        }
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(2)).build();
        let is_worker = target.starts_with("cf-worker-");
        let groups: Vec<(&str, &str)> = if target == "auto" {
            vec![
                ("telegram-out", "primary-auto-out"),
                ("claude-out", "primary-auto-out"),
                ("ai-general-out", "primary-auto-out"),
                ("huggingface-out", "non-worker-auto-out"),
                ("dev-cloud-out", "non-worker-auto-out"),
                ("youtube-out", "non-worker-auto-out"),
                ("media-travel-out", "non-worker-auto-out"),
            ]
        } else {
            let mut g = vec![
                ("telegram-out", target.as_str()),
                ("claude-out", target.as_str()),
                ("ai-general-out", target.as_str()),
                ("huggingface-out", target.as_str()),
                ("dev-cloud-out", target.as_str()),
            ];
            if !is_worker {
                g.push(("youtube-out", target.as_str()));
                g.push(("media-travel-out", target.as_str()));
            }
            g
        };
        let mut core_ok = 0usize;
        for (group, dest) in groups {
            let url = format!("http://127.0.0.1:{clash_port}/proxies/{group}");
            let res = agent
                .put(&url)
                .set("Authorization", &format!("Bearer {secret}"))
                .send_json(serde_json::json!({ "name": dest }));
            if res.is_ok() {
                if matches!(group, "telegram-out" | "claude-out" | "ai-general-out") {
                    core_ok += 1;
                }
            } else if target == "auto" && dest == "non-worker-auto-out" {
                let _ = agent
                    .put(&url)
                    .set("Authorization", &format!("Bearer {secret}"))
                    .send_json(serde_json::json!({ "name": "primary-auto-out" }));
            }
        }
        core_ok >= 2
    })
    .await
    .unwrap_or(false);

    if switched_live {
        if let Ok(mut ch) = state.active_channel.lock() {
            *ch = display.clone();
        }
        update_tray_visual(state.inner(), "connected", &format!("RoadShield — {display}"));
        Ok(format!("Переключено без обрыва: {display}"))
    } else {
        if let Some(Ok(status)) = service_reply("TUNNEL_STATUS") {
            if status.get("running").and_then(|v| v.as_bool()).unwrap_or(false) {
                let _ = service_reply("TUNNEL_STOP");
            }
        }
        if let Ok(mut guard) = state.child.lock() {
            let _ = stop_locked(&mut guard, state.inner());
        }
        let _ = do_toggle(state.inner())?;
        Ok(format!("Переподключено на: {display}"))
    }
}

#[tauri::command]
async fn retest_clash_urltest(state: State<'_, SidecarState>) -> Result<serde_json::Value, String> {
    let clash_port = state.clash_port.load(Ordering::Relaxed);
    let secret = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
        .map(|p| p.clash_secret)
        .unwrap_or_default();
    if secret.is_empty() {
        return Err("Clash API secret отсутствует".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(7)).build();
        let mut results = serde_json::Map::new();
        for group in ["primary-auto-out", "non-worker-auto-out"] {
            let url = format!(
                "http://127.0.0.1:{clash_port}/group/{group}/delay?url=https%3A%2F%2Fdetectportal.firefox.com%2Fcanonical.html&timeout=5000"
            );
            if let Ok(resp) = agent
                .get(&url)
                .set("Authorization", &format!("Bearer {secret}"))
                .call()
            {
                if let Ok(v) = resp.into_json::<serde_json::Value>() {
                    results.insert(group.to_string(), v);
                }
            }
        }
        Ok(serde_json::Value::Object(results))
    })
    .await
    .map_err(|e| format!("retest failed: {e}"))?
}

#[tauri::command]
fn get_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        if let Ok(out) = hidden_cmd("reg")
            .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "RoadShield"])
            .output()
        {
            return out.status.success();
        }
    }
    false
}

#[tauri::command]
fn set_autostart_enabled(enabled: bool) -> Result<String, String> {
    #[cfg(windows)]
    {
        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let value = format!("\"{}\"", exe.display());
            let out = hidden_cmd("reg")
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "RoadShield",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &value,
                    "/f",
                ])
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok("Автозапуск с Windows включён".into())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
            }
        } else {
            let _ = hidden_cmd("reg")
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "RoadShield",
                    "/f",
                ])
                .output();
            Ok("Автозапуск с Windows отключён".into())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("Автозапуск поддерживается только на Windows".into())
    }
}

#[tauri::command]
async fn install_or_update_core_service() -> Result<String, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(|| {
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .ok_or_else(|| "Не найден каталог приложения".to_string())?;
            let script = [
                exe_dir.join("install-core-service.ps1"),
                exe_dir.join("resources/install-core-service.ps1"),
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install-core-service.ps1"),
            ]
            .into_iter()
            .find(|p| p.is_file())
            .ok_or_else(|| "install-core-service.ps1 не найден".to_string())?;
            let bin = [
                exe_dir.join("roadshield-core-service.exe"),
                exe_dir.join("binaries/roadshield-core-service.exe"),
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("binaries/roadshield-core-service.exe"),
            ]
            .into_iter()
            .find(|p| p.is_file())
            .ok_or_else(|| "roadshield-core-service.exe не найден".to_string())?;
            let sha = sha256_file_hex(&bin).ok_or_else(|| "Не удалось вычислить SHA-256".to_string())?;
            let ps_cmd = format!(
                "$p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"{}\" -BinaryPath \"{}\" -ExpectedSha256 {}'; exit $p.ExitCode",
                script.display(),
                bin.display(),
                sha
            );
            let out = hidden_cmd("powershell.exe")
                .args(["-NoLogo", "-NoProfile", "-Command", &ps_cmd])
                .output()
                .map_err(|e| format!("Не удалось запустить установщик: {e}"))?;
            if out.status.success() {
                Ok("Служба RoadShieldCoreService успешно установлена/обновлена".into())
            } else {
                Err(format!("Установка службы не завершена (код {:?})", out.status.code()))
            }
        })
        .await
        .map_err(|e| format!("installer failed: {e}"))?
    }
    #[cfg(not(windows))]
    {
        Err("Служба поддерживается только на Windows".into())
    }
}

#[tauri::command]
async fn list_running_processes() -> Vec<String> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut names = std::collections::BTreeSet::new();
        if let Ok(output) = hidden_cmd("tasklist").args(["/FO", "CSV", "/NH"]).output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    if let Some(first) = line.split(',').next() {
                        let exe = first.trim().trim_matches('"').trim();
                        if exe.to_ascii_lowercase().ends_with(".exe") && !exe.is_empty() {
                            names.insert(exe.to_string());
                        }
                    }
                }
            }
        }
        names.into_iter().take(200).collect()
    })
    .await
    .unwrap_or_default()
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).ok()?;
    let digest = Sha256::digest(&bytes);
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[tauri::command]
async fn get_service_diagnostics() -> serde_json::Value {
    tauri::async_runtime::spawn_blocking(|| {
        let reachable = service::request_blocking(service::DEFAULT_PIPE_NAME, "PING").is_ok();
        let installed = PathBuf::from(r"C:\Program Files\RoadShieldCore\roadshield-core-service.exe");
        let bundled = std::env::current_exe().ok().and_then(|e| {
            let dir = e.parent()?.to_path_buf();
            [dir.join("roadshield-core-service.exe"), dir.join("binaries/roadshield-core-service.exe")]
                .into_iter()
                .find(|p| p.is_file())
        });
        let installed_sha = if installed.is_file() { sha256_file_hex(&installed) } else { None };
        let bundled_sha = bundled.as_ref().and_then(|p| sha256_file_hex(p));
        let version_matches = match (&installed_sha, &bundled_sha) {
            (Some(a), Some(b)) => a == b,
            _ => installed.is_file() && reachable,
        };
        serde_json::json!({
            "reachable": reachable,
            "installed": installed.is_file(),
            "version_matches": version_matches,
            "install_hint": "scripts/install-core-service.ps1",
        })
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({ "reachable": false, "installed": false, "version_matches": false }))
}

#[tauri::command]
fn get_quarantine() -> Vec<warp::QuarantineEntry> {
    load_quarantine().active(SystemClock.now_ms() as i64)
}

#[tauri::command]
fn clear_quarantine() -> Result<String, String> {
    let mut q = load_quarantine();
    q.clear();
    save_quarantine(&q);
    Ok("Карантин очищен".into())
}

#[tauri::command]
fn get_network_profiles() -> Vec<warp::NetworkProfileRecord> {
    load_network_profiles().records().to_vec()
}

#[tauri::command]
fn clear_network_profiles() -> Result<String, String> {
    save_network_profiles(&warp::NetworkAwareProfiles::default());
    Ok("Память сетей очищена".into())
}

#[tauri::command]
fn add_custom_domain(domain: String, route: String) -> Result<String, String> {
    require_hello()?;
    let normalized = domain.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized.contains("..")
        || !normalized.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
    {
        return Err(format!("Некорректный домен: {domain}"));
    }
    let raw = load_profile_raw()?;
    let mut profile: ProfileInput = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    profile.custom_proxy_domains.retain(|d| d != &normalized);
    profile.custom_direct_domains.retain(|d| d != &normalized);
    if route.eq_ignore_ascii_case("DIRECT") {
        profile.custom_direct_domains.push(normalized.clone());
    } else {
        profile.custom_proxy_domains.push(normalized.clone());
    }
    save_profile_raw(serde_json::to_string(&profile).map_err(|e| e.to_string())?)?;
    Ok(format!("Домен {normalized} добавлен"))
}

#[tauri::command]
fn get_core_logs(state: State<'_, SidecarState>) -> Vec<String> {
    if let Some(Ok(value)) = service_reply("TUNNEL_LOGS") {
        if let Some(lines) = value.get("logs").and_then(|v| v.as_array()) {
            let parsed: Vec<String> = lines.iter().filter_map(|v| v.as_str().map(String::from)).collect();
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    state
        .logs
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

#[tauri::command]
fn export_diagnostics(state: State<'_, SidecarState>) -> Result<String, String> {
    let mut lines: Vec<String> = Vec::new();
    lines.push("RoadShield Desktop diagnostics".to_string());
    lines.push(format!("version={}", env!("CARGO_PKG_VERSION")));
    lines.push(format!("os={} arch={}", std::env::consts::OS, std::env::consts::ARCH));
    lines.push(format!("service_reachable={}", service_reply("PING").is_some()));
    lines.push(format!(
        "mixed_port={} clash_port={}",
        state.mixed_port.load(Ordering::Relaxed),
        state.clash_port.load(Ordering::Relaxed)
    ));
    if let Ok(raw) = load_profile_raw() {
        if let Ok(p) = serde_json::from_str::<ProfileInput>(&raw) {
            lines.push(format!(
                "mode: full_tunnel={} dns_only={} smart_dns={} fallback_dns={}",
                p.full_tunnel_mode, p.dns_only_mode, p.smart_dns_host, p.fallback_dns_host
            ));
            lines.push(format!(
                "channels: warp={} worker={} masque_enabled={} custom_servers={} subscription_urls={}",
                p.has_valid_warp(),
                p.has_valid_worker(),
                p.warp_masque_enabled,
                p.active_custom_servers().len(),
                p.subscription_urls.len()
            ));
            lines.push("servers:".to_string());
            for node in &p.custom_servers {
                lines.push(format!(
                    "  - {} {:?} {}:{} enabled={} verified={}/{}/{}/{} latency={}ms",
                    node.name,
                    node.protocol,
                    node.server,
                    node.port,
                    node.enabled,
                    node.verified_hf,
                    node.verified_claude,
                    node.verified_telegram,
                    node.verified_youtube,
                    node.last_latency_ms
                ));
            }
        }
    }
    let masque = usque::masque_status(&state.usque);
    lines.push(format!(
        "masque: running={} port={} registered={} error={}",
        masque.running,
        masque.port,
        masque.registered,
        masque.last_error.as_deref().unwrap_or("-")
    ));
    lines.push("logs:".to_string());
    let mut logs: Vec<String> = Vec::new();
    if let Some(Ok(value)) = service_reply("TUNNEL_LOGS") {
        if let Some(arr) = value.get("logs").and_then(|v| v.as_array()) {
            logs = arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
        }
    }
    if logs.is_empty() {
        if let Ok(guard) = state.logs.lock() {
            logs = guard.iter().cloned().collect();
        }
    }
    for line in logs {
        lines.push(service::mask_log_line(&line));
    }
    let dir = app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("roadshield-diagnostics-{stamp}.txt"));
    std::fs::write(&path, lines.join("\n")).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[tauri::command]
async fn update_srs(
    state: State<'_, SidecarState>,
    proxy_user: Option<String>,
    proxy_pass: Option<String>,
    target_dir: String,
) -> Result<diagnostics::SrsUpdateResult, String> {
    let relative = Path::new(target_dir.trim());
    if target_dir.trim() != "rules"
        || relative.is_absolute()
        || relative.components().any(|component| {
            matches!(component, Component::ParentDir | Component::RootDir | Component::Prefix(_))
        })
    {
        return Err("target_dir must be the relative 'rules' directory".into());
    }
    let tunnel_running = {
        let mut guard = state.child.lock().map_err(|_| "sidecar lock poisoned".to_string())?;
        let local_running = match guard.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(_)) => {
                    *guard = None;
                    false
                }
                Ok(None) => true,
                Err(_) => false,
            },
            None => false,
        };
        if local_running {
            true
        } else {
            service_reply("TUNNEL_STATUS")
                .and_then(Result::ok)
                .and_then(|v| v.get("running").and_then(|r| r.as_bool()))
                .unwrap_or(false)
        }
    };
    if !tunnel_running {
        return Err("Обновление баз .srs доступно только при подключённом VPN".into());
    }
    let proxy_port = state.mixed_port.load(Ordering::Relaxed);
    let rules_dir = find_sidecar()
        .and_then(|sidecar| sidecar.parent().map(|parent| parent.join("rules")))
        .filter(|candidate| candidate.is_dir())
        .unwrap_or_else(|| app_data_dir().join("rules"));
    std::fs::create_dir_all(&rules_dir).map_err(|e| e.to_string())?;
    let manifest: diagnostics::SrsManifest =
        serde_json::from_str(include_str!("../../../app/src/main/assets/srs-manifest.json"))
            .map_err(|e| format!("manifest parse failed: {e}"))?;
    let (user, pass) = resolve_proxy_credentials(proxy_user, proxy_pass);
    tauri::async_runtime::spawn_blocking(move || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        diagnostics::update_srs(
            &rules_dir,
            &manifest.artifacts,
            |url| diagnostics::fetch_srs_through_tunnel_on_port(proxy_port, user.as_deref(), pass.as_deref(), url),
            now,
        )
    })
    .await
    .map_err(|e| format!("srs update failed: {e}"))
}

#[tauri::command]
fn protect_secret(value: String) -> Result<String, String> {
    require_hello()?;
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(value.as_bytes());
    platform::protect_secret_base64(&encoded)
}

#[tauri::command]
fn unprotect_secret(protected_b64: String) -> Result<String, String> {
    require_hello()?;
    use base64::Engine;
    let encoded = platform::unprotect_secret_base64(&protected_b64)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_windows_hello(reason: Option<String>) -> Result<bool, String> {
    let verified =
        platform::verify_windows_hello(reason.as_deref().unwrap_or("Доступ к ключам и бэкапам RoadShield"))?;
    if verified {
        mark_hello_unlocked();
    }
    Ok(verified)
}

#[tauri::command]
fn create_rshield_backup(payload_json: String, password: String) -> Result<String, String> {
    require_hello()?;
    use base64::Engine;
    let container = sync::encrypt_rshield(
        payload_json.as_bytes(),
        &password,
        sync::DEFAULT_ITERATIONS,
    )
    .map_err(|e| format!("encrypt failed: {e:?}"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(container))
}

#[tauri::command]
fn open_rshield_backup(container_b64: String, password: String) -> Result<String, String> {
    require_hello()?;
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(container_b64.trim().as_bytes())
        .map_err(|e| format!("invalid base64: {e}"))?;
    let plain = sync::decrypt_rshield(&raw, &password).map_err(|e| format!("decrypt failed: {e:?}"))?;
    String::from_utf8(plain).map_err(|e| e.to_string())
}

#[tauri::command]
fn merge_sync_payloads(local_json: String, remote_json: String) -> Result<String, String> {
    let local: Vec<sync::SyncRecord> =
        serde_json::from_str(&local_json).map_err(|e| format!("local records: {e}"))?;
    let mut remote: Vec<sync::SyncRecord> =
        serde_json::from_str(&remote_json).map_err(|e| format!("remote records: {e}"))?;
    sync::sanitize_records(&mut remote);
    serde_json::to_string(&sync::merge_records(local, remote)).map_err(|e| e.to_string())
}

#[tauri::command]
async fn discover_sync_peers(timeout_ms: Option<u64>) -> Result<Vec<mdns::DiscoveredPeer>, String> {
    tauri::async_runtime::spawn_blocking(move || mdns::discover(timeout_ms.unwrap_or(5000)))
        .await
        .map_err(|e| format!("mDNS discovery failed: {e}"))?
}

#[tauri::command]
fn generate_sync_pin() -> String {
    sync::generate_pin()
}

fn sync_meta_file() -> PathBuf {
    app_data_dir().join("sync-meta.json")
}

fn sync_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn is_private_sync_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    // CGNAT 100.64.0.0/10 (RFC 6598) is used by mobile hotspots and carrier Wi-Fi.
    let cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || cgnat
}

fn is_private_sync_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => is_private_sync_ipv4(ip),
        std::net::IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_private_sync_ipv4(mapped);
            }
            let first = ip.segments()[0];
            ip.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

fn is_private_sync_peer(address: &std::net::SocketAddr) -> bool {
    is_private_sync_ip(address.ip())
}

fn load_saved_sync_profile() -> Result<ProfileInput, String> {
    require_hello()?;
    let raw = load_profile_raw()
        .map_err(|_| "Профиль не сохранён: сохраните профиль перед синхронизацией".to_string())?;
    let profile: ProfileInput =
        serde_json::from_str(&raw).map_err(|e| format!("Профиль повреждён: {e}"))?;
    validate_real_profile(&profile)?;
    Ok(profile)
}

fn sync_result_json(applied: Vec<String>, record_count: usize) -> serde_json::Value {
    serde_json::json!({
        "applied": applied,
        "records": record_count,
        "tls": "1.3-mtls",
        "paired": true
    })
}

#[tauri::command]
async fn sync_as_client(
    host: String,
    port: Option<u16>,
    pin: String,
) -> Result<serde_json::Value, String> {
    sync::validate_pin(&pin)?;
    let profile = load_saved_sync_profile()?;
    let meta_path = sync_meta_file();
    let worker_meta_path = meta_path.clone();
    let state_path = sync_state::default_state_path();
    let result = tauri::async_runtime::spawn_blocking(
        move || -> Result<(sync::SyncOutcome, ProfileInput, Vec<String>, profile_sync::SyncMetaFile), String> {
            let now = sync_now_secs();
            let meta = profile_sync::load_meta(&worker_meta_path);
            let np_json = std::fs::read_to_string(network_profiles_file()).ok();
            let records = profile_sync::build_local_records_with_networks(&profile, np_json.as_deref(), &meta, now);
            let mut device_state = sync_state::ensure_identity(&state_path)?;
            let identity =
                sync::PairingIdentity::from_seed(sync_state::ed25519_seed(&device_state)?);
            let tls_identity = sync_state::tls_identity(&device_state)?;
            let (pinned_ed25519, pinned_tls_sha256) =
                match sync_state::trusted_peer_pins(&device_state)? {
                    Some((ed25519, tls_sha256)) => (Some(ed25519), Some(tls_sha256)),
                    None => (None, None),
                };
            let stream = std::net::TcpStream::connect((host.as_str(), port.unwrap_or(sync::SYNC_PORT)))
                .map_err(|e| format!("connect failed: {e}"))?;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(20))).ok();
            stream.set_write_timeout(Some(std::time::Duration::from_secs(20))).ok();
            let mut tls_stream = tls::connect_pinned(stream, &tls_identity, pinned_tls_sha256)?;
            let outcome = sync::perform_sync_client_trusted(
                &mut tls_stream,
                &identity,
                records,
                &pin,
                pinned_ed25519,
                pinned_tls_sha256,
            )?;
            tls_stream.conn.send_close_notify();
            let _ = std::io::Write::flush(&mut tls_stream);
            let (updated, applied) = profile_sync::apply_records(&profile, &outcome.records);
            validate_real_profile(&updated)?;
            if let Some(np_remote) = profile_sync::extract_network_profiles(&outcome.records) {
                let dir = app_data_dir();
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::write(network_profiles_file(), np_remote);
            }
            let next_meta = profile_sync::update_meta_after_merge(
                &updated,
                &meta,
                &outcome.records,
                &applied,
                now,
            );
            sync_state::remember_peer(
                &state_path,
                &mut device_state,
                outcome.peer_public_key,
                outcome.peer_tls_cert_sha256,
                now,
            )?;
            Ok((outcome, updated, applied, next_meta))
        },
    )
    .await
    .map_err(|e| format!("sync client failed: {e}"))??;
    let (outcome, updated, applied, next_meta) = result;
    save_profile_raw(serde_json::to_string(&updated).map_err(|e| e.to_string())?)?;
    profile_sync::save_meta(&meta_path, &next_meta)?;
    Ok(sync_result_json(applied, outcome.records.len()))
}

#[tauri::command]
async fn sync_as_server(
    port: Option<u16>,
    timeout_secs: Option<u64>,
    pin: String,
) -> Result<serde_json::Value, String> {
    sync::validate_pin(&pin)?;
    let profile = load_saved_sync_profile()?;
    let meta_path = sync_meta_file();
    let worker_meta_path = meta_path.clone();
    let state_path = sync_state::default_state_path();
    let result = tauri::async_runtime::spawn_blocking(
        move || -> Result<(sync::SyncOutcome, ProfileInput, Vec<String>, profile_sync::SyncMetaFile), String> {
            let now = sync_now_secs();
            let meta = profile_sync::load_meta(&worker_meta_path);
            let np_json = std::fs::read_to_string(network_profiles_file()).ok();
            let records = profile_sync::build_local_records_with_networks(&profile, np_json.as_deref(), &meta, now);
            let mut device_state = sync_state::ensure_identity(&state_path)?;
            let identity =
                sync::PairingIdentity::from_seed(sync_state::ed25519_seed(&device_state)?);
            let tls_identity = sync_state::tls_identity(&device_state)?;
            let (pinned_ed25519, pinned_tls_sha256) =
                match sync_state::trusted_peer_pins(&device_state)? {
                    Some((ed25519, tls_sha256)) => (Some(ed25519), Some(tls_sha256)),
                    None => (None, None),
                };
            let local_ip = mdns::local_ip()
                .ok_or_else(|| "Не удалось определить локальный IP для синхронизации".to_string())?;
            let listener = std::net::TcpListener::bind((local_ip, port.unwrap_or(sync::SYNC_PORT)))
                .map_err(|e| format!("bind failed ({local_ip}): {e}"))?;
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let bound_port = listener
                .local_addr()
                .map_err(|e| format!("local addr failed: {e}"))?
                .port();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.unwrap_or(60));
            let stream = {
                // Advertise only while waiting for the peer; best-effort, so a failing mDNS
                // daemon never blocks manual-IP sync. The guard shuts the daemon down on drop.
                let _advertisement = mdns::Advertisement::start(mdns::SYNC_INSTANCE, bound_port).ok();
                loop {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            if !is_private_sync_peer(&peer) {
                                // Ignore non-local peers without aborting the wait window.
                                drop(stream);
                                continue;
                            }
                            break stream;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() >= deadline {
                                return Err("sync timeout: no peer connected".into());
                            }
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                        Err(err) => return Err(format!("accept failed: {err}")),
                    }
                }
            };
            stream.set_nonblocking(false).ok();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(20))).ok();
            stream.set_write_timeout(Some(std::time::Duration::from_secs(20))).ok();
            let mut tls_stream = tls::accept_pinned(stream, &tls_identity, pinned_tls_sha256)?;
            let outcome = sync::perform_sync_server_trusted(
                &mut tls_stream,
                &identity,
                records,
                &pin,
                pinned_ed25519,
                pinned_tls_sha256,
            )?;
            tls_stream.conn.send_close_notify();
            let _ = std::io::Write::flush(&mut tls_stream);
            let (updated, applied) = profile_sync::apply_records(&profile, &outcome.records);
            validate_real_profile(&updated)?;
            if let Some(np_remote) = profile_sync::extract_network_profiles(&outcome.records) {
                let dir = app_data_dir();
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::write(network_profiles_file(), np_remote);
            }
            let next_meta = profile_sync::update_meta_after_merge(
                &updated,
                &meta,
                &outcome.records,
                &applied,
                now,
            );
            sync_state::remember_peer(
                &state_path,
                &mut device_state,
                outcome.peer_public_key,
                outcome.peer_tls_cert_sha256,
                now,
            )?;
            Ok((outcome, updated, applied, next_meta))
        },
    )
    .await
    .map_err(|e| format!("sync server failed: {e}"))??;
    let (outcome, updated, applied, next_meta) = result;
    save_profile_raw(serde_json::to_string(&updated).map_err(|e| e.to_string())?)?;
    profile_sync::save_meta(&meta_path, &next_meta)?;
    Ok(sync_result_json(applied, outcome.records.len()))
}

#[tauri::command]
fn forget_sync_peer() -> Result<String, String> {
    require_hello()?;
    let state_path = sync_state::default_state_path();
    let mut device_state = sync_state::ensure_identity(&state_path)?;
    sync_state::forget_peer(&state_path, &mut device_state)?;
    Ok("Доверенное устройство забыто, ключи синхронизации обновлены. Сбросьте доверие на телефоне или пересопрягите заново.".into())
}

fn spawn_resume_watcher(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        let mut last = Instant::now();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let now = Instant::now();
            // A large gap between ticks means the machine was suspended (sleep/hibernate);
            // on resume restart the tunnel automatically (PBT_APMRESUMEAUTOMATIC behavior).
            if now.duration_since(last) > std::time::Duration::from_secs(30) {
                let state = app.state::<SidecarState>();
                let local_running = match state.child.lock() {
                    Ok(mut guard) => match guard.as_mut() {
                        Some(child) => matches!(child.try_wait(), Ok(None)),
                        None => false,
                    },
                    Err(_) => false,
                };
                let service_running = matches!(
                    service_reply("TUNNEL_STATUS"),
                    Some(Ok(status)) if status.get("running").and_then(|v| v.as_bool()).unwrap_or(false)
                );
                if local_running || service_running {
                    let _ = do_fix(state.inner());
                }
            }
            last = now;
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == tauri_plugin_global_shortcut::ShortcutState::Pressed {
                        let state = app.state::<SidecarState>();
                        let _ = do_toggle(state.inner());
                    }
                })
                .build(),
        )
        .manage(SidecarState::default())
        .setup(|app| {
            let _ = std::fs::remove_file(generated_config_file());
            let toggle_item = tauri::menu::MenuItem::with_id(
                app,
                "toggle",
                "Подключить / Отключить",
                true,
                None::<&str>,
            )?;
            let fix_item = tauri::menu::MenuItem::with_id(
                app,
                "fix",
                "Починить связь",
                true,
                None::<&str>,
            )?;
            let mode_item = tauri::menu::MenuItem::with_id(
                app,
                "mode",
                "Режим: Умный / Весь трафик",
                true,
                None::<&str>,
            )?;
            let sep1 = tauri::menu::PredefinedMenuItem::separator(app)?;
            let sc_train = tauri::menu::MenuItem::with_id(app, "scenario_train", "🚆 Сценарий: Поезд", true, None::<&str>)?;
            let sc_ai = tauri::menu::MenuItem::with_id(app, "scenario_ai", "🤖 Сценарий: AI Pro", true, None::<&str>)?;
            let sc_hotel = tauri::menu::MenuItem::with_id(app, "scenario_hotel", "🏨 Сценарий: Отель", true, None::<&str>)?;
            let sc_home = tauri::menu::MenuItem::with_id(app, "scenario_home", "🏠 Сценарий: Дом", true, None::<&str>)?;
            let sep2 = tauri::menu::PredefinedMenuItem::separator(app)?;
            let show_item =
                tauri::menu::MenuItem::with_id(app, "show", "Показать окно", true, None::<&str>)?;
            let quit_item =
                tauri::menu::MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let menu = tauri::menu::Menu::with_items(
                app,
                &[&toggle_item, &fix_item, &mode_item, &sep1, &sc_train, &sc_ai, &sc_hotel, &sc_home, &sep2, &show_item, &quit_item],
            )?;
            let icon = tauri::image::Image::new_owned(
                tray_icon_rgba("disconnected"),
                32,
                32,
            );
            let tray = tauri::tray::TrayIconBuilder::new()
                .icon(icon)
                .tooltip("RoadShield — Отключено")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "toggle" => {
                        let state = app.state::<SidecarState>();
                        let _ = do_toggle(state.inner());
                    }
                    "fix" => {
                        let state = app.state::<SidecarState>();
                        let _ = do_fix(state.inner());
                    }
                    "mode" => {
                        let _ = toggle_tray_mode();
                    }
                    "scenario_train" => {
                        let state = app.state::<SidecarState>();
                        let _ = apply_scenario_inner(state.inner(), "train");
                    }
                    "scenario_ai" => {
                        let state = app.state::<SidecarState>();
                        let _ = apply_scenario_inner(state.inner(), "ai_pro");
                    }
                    "scenario_hotel" => {
                        let state = app.state::<SidecarState>();
                        let _ = apply_scenario_inner(state.inner(), "hotel");
                    }
                    "scenario_home" => {
                        let state = app.state::<SidecarState>();
                        let _ = apply_scenario_inner(state.inner(), "home");
                    }
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => {
                        let state = app.state::<SidecarState>();
                        if state.kill_switch_active.swap(false, Ordering::Relaxed) {
                            let _ = apply_kill_switch_script(&build_kill_switch_ps_script(false, ""));
                        }
                        stop_everything(state.inner());
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;
            if let Ok(mut guard) = app.state::<SidecarState>().tray.lock() {
                *guard = Some(tray);
            }
            let initial_hotkey = load_profile_raw()
                .ok()
                .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
                .map(|p| p.global_hotkey)
                .unwrap_or_else(|| "Control+Alt+R".into());
            if !initial_hotkey.trim().is_empty() {
                if let Err(err) = app.global_shortcut().register(initial_hotkey.as_str()) {
                    eprintln!("Global shortcut register failed: {err}");
                } else if let Ok(mut g) = app.state::<SidecarState>().registered_hotkey.lock() {
                    *g = initial_hotkey;
                }
            }
            if let Err(err) = pac_server::spawn(10809, pac_body) {
                eprintln!("PAC server bind failed: {err}");
            }
            spawn_resume_watcher(app.handle().clone());
            spawn_watchdog(app.handle().clone());
            let resume_handle = app.handle().clone();
            platform::spawn_power_resume_listener(move || {
                // Win32 WM_POWERBROADCAST (PBT_APMRESUMEAUTOMATIC / PBT_APMRESUMESUSPEND).
                let state = resume_handle.state::<SidecarState>();
                let was_running = get_status(state.clone()).running;
                if !was_running {
                    return;
                }
                std::thread::sleep(Duration::from_millis(2500));
                let _ = do_fix(state.inner());
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            toggle_tunnel,
            fix_connection,
            get_config_preview,
            get_pac_preview,
            get_windows_proxy_command,
            check_health,
            ping_service,
            scan_warp_endpoints,
            regenerate_amnezia_preset,
            run_ip_dns_audit,
            fetch_sniffer,
            check_claude_safety,
            update_srs,
            protect_secret,
            unprotect_secret,
            verify_windows_hello,
            create_rshield_backup,
            open_rshield_backup,
            merge_sync_payloads,
            discover_sync_peers,
            generate_sync_pin,
            sync_as_client,
            sync_as_server,
            forget_sync_peer,
            save_profile,
            load_profile,
            profile_configured,
            masque_status,
            register_masque,
            set_masque_enabled,
            enable_hello_lock,
            disable_hello_lock,
            hello_lock_state,
            set_system_proxy,
            clear_system_proxy,
            get_clean_catalog,
            import_server_uris,
            ping_servers,
            scan_edge_ips,
            discover_quality_servers,
            vet_existing_servers,
            clean_dead_servers,
            quick_probe_tunnel,
            set_routing_mode,
            get_mesh_overview,
            set_mesh_settings,
            get_quarantine,
            clear_quarantine,
            get_network_profiles,
            clear_network_profiles,
            add_custom_domain,
            get_core_logs,
            export_diagnostics,
            get_current_network_info,
            get_clash_stats,
            list_running_processes,
            get_service_diagnostics,
            get_clash_proxies,
            switch_clash_proxy,
            retest_clash_urltest,
            select_smart_dns,
            probe_smart_dns_presets,
            select_active_server,
            get_watchdog_status,
            toggle_pin_server,
            check_desktop_update,
            install_desktop_update,
            get_live_connections,
            close_clash_connection,
            close_all_clash_connections,
            apply_scenario,
            get_traffic_stats,
            reset_traffic_stats,
            get_kill_switch_status,
            set_kill_switch_enabled,
            register_warp_account,
            set_global_hotkey,
            switch_claude_route,
            run_speedtest,
            get_autostart_enabled,
            set_autostart_enabled,
            install_or_update_core_service,
            diagnose_site
        ])
        .run(tauri::generate_context!())
        .expect("error while running RoadShield Desktop");
}

#[cfg(test)]
mod tests {
    use super::{is_private_sync_ip, is_private_sync_peer, sync_result_json};
    use std::net::{IpAddr, SocketAddr};

    #[test]
    fn sync_result_json_has_no_pin_field() {
        let value = sync_result_json(vec!["domains".to_string()], 2);
        assert_eq!(value["applied"], serde_json::json!(["domains"]));
        assert_eq!(value["records"], serde_json::json!(2));
        assert_eq!(value["tls"], serde_json::json!("1.3-mtls"));
        assert_eq!(value["paired"], serde_json::json!(true));
        assert!(value.get("pin").is_none());
        assert!(value.get("pin_used").is_none());
    }

    fn peer(addr: &str) -> SocketAddr {
        SocketAddr::new(addr.parse::<IpAddr>().expect("peer IP"), 45873)
    }

    #[test]
    fn private_sync_peer_accepts_lan_cgnat_and_mapped_ipv4() {
        for addr in [
            "192.168.1.20",
            "10.0.0.5",
            "172.16.4.2",
            "127.0.0.1",
            "169.254.10.1",
            "100.64.0.1",
            "100.127.255.254",
            "fd12:3456::1",
            "fe80::1",
            "::1",
            "::ffff:192.168.43.2",
            "::ffff:100.70.1.9",
        ] {
            assert!(is_private_sync_peer(&peer(addr)), "{addr} must be accepted");
        }
        assert!(is_private_sync_ip("192.168.1.20".parse().unwrap()));
    }

    #[test]
    fn private_sync_peer_rejects_public_and_out_of_range_addresses() {
        for addr in [
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "192.0.2.1",
            "2001:db8::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_private_sync_peer(&peer(addr)), "{addr} must be rejected");
        }
        assert!(!is_private_sync_ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn pick_free_local_port_skips_occupied_port() {
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = occupied.local_addr().expect("addr").port();
        let chosen = super::pick_free_local_port(port, port.saturating_add(1), port.saturating_add(20));
        assert_ne!(chosen, port);
        assert!(chosen >= port.saturating_add(1) && chosen <= port.saturating_add(20));
    }

    #[test]
    fn traffic_stats_rollover_caps_at_14_days() {
        let path = std::env::temp_dir().join(format!("roadshield-traffic-test-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        for day in 1..=18 {
            super::record_traffic_delta_at(&path, &format!("2026-12-{day:02}"), 100, 200);
        }
        let stats = super::record_traffic_delta_at(&path, "2026-12-18", 50, 75);
        let _ = std::fs::remove_file(&path);
        assert_eq!(stats.len(), 14);
        assert_eq!(stats.first().unwrap().date, "2026-12-05");
        assert_eq!(stats.last().unwrap().date, "2026-12-18");
        assert_eq!(stats.last().unwrap().upload_bytes, 150);
        assert_eq!(stats.last().unwrap().download_bytes, 275);
    }

    #[test]
    fn kill_switch_script_contains_rules_and_remove() {
        let on = super::build_kill_switch_ps_script(true, r"C:\RoadShield\sing-box.exe");
        assert!(on.contains("RoadShield-KillSwitch-AllowSingbox"));
        assert!(on.contains("RoadShield-KillSwitch-AllowLAN"));
        assert!(on.contains("RoadShield-KillSwitch-BlockTCP"));
        assert!(on.contains("RoadShield-KillSwitch-BlockUDP"));
        let off = super::build_kill_switch_ps_script(false, "");
        assert!(off.contains("Remove-NetFirewallRule"));
    }

    #[test]
    fn utc_date_format_matches_epoch() {
        assert_eq!(super::format_utc_date(0), "1970-01-01");
        assert_eq!(super::format_utc_date(20_813), "2026-12-26");
    }
}
