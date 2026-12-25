pub mod config;
pub mod diagnostics;
pub mod failover;
pub mod health;
pub mod mdns;
pub mod pac;
pub mod pac_server;
pub mod platform;
pub mod profile_sync;
pub use roadshield_core_service as service;
pub mod servers;
pub mod sync;
pub mod sync_state;
pub mod tls;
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Manager, State};
use tauri_plugin_global_shortcut::GlobalShortcutExt;

const MAX_LOCAL_LOGS: usize = 250;
static HELLO_UNLOCKED_UNTIL: Mutex<Option<Instant>> = Mutex::new(None);

pub struct SidecarState {
    child: Mutex<Option<Child>>,
    active_channel: Mutex<String>,
    started_at: Mutex<Option<Instant>>,
    system_proxy_enabled: AtomicBool,
    logs: Arc<Mutex<VecDeque<String>>>,
}

impl Default for SidecarState {
    fn default() -> Self {
        Self {
            child: Mutex::new(None),
            active_channel: Mutex::new(String::new()),
            started_at: Mutex::new(None),
            system_proxy_enabled: AtomicBool::new(false),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOCAL_LOGS))),
        }
    }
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
                    .map(|n| matches!(n.protocol, servers::ServerProtocol::Hysteria2 | servers::ServerProtocol::Wireguard))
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
    let prefer_worker = np.should_start_with_worker("desktop:default");

    let mut effective = profile.clone();
    if !effective.preferred_server_tag.is_empty() {
        if let Some(node) = effective
            .custom_servers
            .iter()
            .find(|n| n.enabled && n.outbound_tag() == effective.preferred_server_tag)
        {
            let ping = if matches!(node.protocol, servers::ServerProtocol::Hysteria2 | servers::ServerProtocol::Wireguard) {
                servers::probe_udp_wg(&node.server, node.port, 1800)
            } else {
                servers::probe_tcp(&node.server, node.port, 1800)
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
    let manual = effective.active_custom_servers().first().map(|n| failover::ChannelEndpoint {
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
        backup_warps: Vec::new(),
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
            np.record_mobile("desktop:default", "warp-amnezia-out", Some(effective.warp_server.clone()), false, now_ms);
            save_network_profiles(&np);
            match latency {
                Some(ms) => format!("WARP + AmneziaWG • {ms} мс"),
                None => "WARP + AmneziaWG".into(),
            }
        }
        Some(failover::ChannelKind::Worker) => {
            np.record_mobile("desktop:default", "cf-worker-vless-out", None, udp_blocked, now_ms);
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
        _ => "Авто (WARP → Worker)".into(),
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

const FAIL_CLOSED_PAC: &str =
    "function FindProxyForURL(url, host) { return \"PROXY 127.0.0.1:10808; SOCKS5 127.0.0.1:10808\"; }\n";

fn pac_body() -> String {
    let profile = load_profile_raw()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok());
    let config = match profile {
        Some(profile) => PacConfig {
            phone_ip: "127.0.0.1".into(),
            proxy_port: 10808,
            full_tunnel_mode: profile.full_tunnel_mode,
            ai_geo_leak_guard: true,
            youtube_proxy_enabled: profile.youtube_channel != "direct-out",
            custom_proxy_domains: profile.custom_proxy_domains,
        },
        None => PacConfig {
            phone_ip: "127.0.0.1".into(),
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
    let args: Vec<String> = vec![
        "-PhoneIp".into(),
        "127.0.0.1".into(),
        "-ProxyPort".into(),
        "10808".into(),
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

fn ensure_config_from_profile() -> Result<(PathBuf, String), String> {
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
    let (effective, active_label) = select_connect_channel(&profile);
    let config_text = config::generate_runtime_config(&effective)?;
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
            return Ok("Туннель остановлен: RoadShieldCoreService".into());
        }
        require_hello()?;
        let (cfg, active_label) = ensure_config_from_profile()?;
        let response = service_reply(&format!("TUNNEL_START\t{}", cfg.display()));
        let _ = std::fs::remove_file(&cfg);
        response.ok_or_else(|| "RoadShieldCoreService не ответила на TUNNEL_START".to_string())??;
        if let Ok(mut channel) = state.active_channel.lock() {
            *channel = active_label.clone();
        }
        if let Ok(mut started) = state.started_at.lock() {
            *started = Some(Instant::now());
        }
        return Ok(format!("Туннель запущен: {active_label}"));
    }
    let mut guard = state.child.lock().map_err(|_| "sidecar lock poisoned".to_string())?;
    if let Some(child) = guard.as_mut() {
        if child.try_wait().map_err(|e| e.to_string())?.is_none() {
            stop_locked(&mut guard, state)?;
            disable_system_proxy_if_enabled(state);
            return Ok("Туннель остановлен".into());
        }
        *guard = None;
    }
    require_hello()?;
    let sidecar = find_sidecar().ok_or_else(|| {
        "sing-box.exe sidecar не найден: запустите scripts/fetch-desktop-binaries.ps1 (Windows amd64, AmneziaWG-сборка)".to_string()
    })?;
    let (cfg, active_label) = ensure_config_from_profile()?;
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
    Ok(format!("Туннель запущен: {active_label}"))
}

fn do_fix(state: &SidecarState) -> Result<String, String> {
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
    let message = do_toggle(state)?;
    Ok(format!("Соединение перезапущено: {message}"))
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
    if p.has_valid_warp() || p.has_valid_worker() || !p.active_custom_servers().is_empty() {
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
    pac::generate_pac(&pac_config.unwrap_or_default())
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
async fn check_health(proxy_user: Option<String>, proxy_pass: Option<String>) -> Result<Vec<HealthItem>, String> {
    let (user, pass) = resolve_proxy_credentials(proxy_user, proxy_pass);
    tauri::async_runtime::spawn_blocking(move || {
        health::check_services(user.as_deref(), pass.as_deref())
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
async fn run_ip_dns_audit(proxy_user: Option<String>, proxy_pass: Option<String>) -> Result<IpDnsAuditResult, String> {
    let (user, pass) = resolve_proxy_credentials(proxy_user, proxy_pass);
    tauri::async_runtime::spawn_blocking(move || {
        diagnostics::run_audit(user.as_deref(), pass.as_deref())
    })
    .await
    .map_err(|e| format!("audit failed: {e}"))
}

#[tauri::command]
async fn fetch_sniffer(clash_secret: String) -> Result<Vec<SniffedDomain>, String> {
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
        LiveDomainSniffer::fetch_from_clash_api(&secret, now)
    })
    .await
    .map_err(|e| format!("sniffer failed: {e}"))?
}

#[tauri::command]
async fn check_claude_safety(proxy_user: Option<String>, proxy_pass: Option<String>) -> Result<serde_json::Value, String> {
    let (user, pass) = resolve_proxy_credentials(proxy_user, proxy_pass);
    let (safe, indicator, warning) = tauri::async_runtime::spawn_blocking(move || {
        diagnostics::check_claude_safety(user.as_deref(), pass.as_deref())
    })
    .await
    .map_err(|e| format!("claude safety failed: {e}"))??;
    if !safe {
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
async fn update_srs(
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
            |url| diagnostics::fetch_srs_through_tunnel(user.as_deref(), pass.as_deref(), url),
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
            let records = profile_sync::build_local_records(&profile, &meta, now);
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
            let records = profile_sync::build_local_records(&profile, &meta, now);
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
            let show_item =
                tauri::menu::MenuItem::with_id(app, "show", "Показать окно", true, None::<&str>)?;
            let quit_item =
                tauri::menu::MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let menu = tauri::menu::Menu::with_items(
                app,
                &[&toggle_item, &fix_item, &mode_item, &show_item, &quit_item],
            )?;
            let icon = tauri::image::Image::new_owned(
                include_bytes!("../icons/icon_rgba.bin").to_vec(),
                32,
                32,
            );
            tauri::tray::TrayIconBuilder::new()
                .icon(icon)
                .tooltip("RoadShield")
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
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => {
                        let state = app.state::<SidecarState>();
                        stop_everything(state.inner());
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;
            if let Err(err) = app.global_shortcut().register("Control+Alt+R") {
                eprintln!("Global shortcut register failed: {err}");
            }
            if let Err(err) = pac_server::spawn(10809, pac_body) {
                eprintln!("PAC server bind failed: {err}");
            }
            spawn_resume_watcher(app.handle().clone());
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
            enable_hello_lock,
            disable_hello_lock,
            hello_lock_state,
            set_system_proxy,
            clear_system_proxy,
            get_clean_catalog,
            import_server_uris,
            ping_servers,
            scan_edge_ips,
            get_quarantine,
            clear_quarantine,
            get_network_profiles,
            clear_network_profiles,
            add_custom_domain,
            get_core_logs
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
}
