pub mod config;
pub mod diagnostics;
pub mod failover;
pub mod health;
pub mod mdns;
pub mod pac;
pub mod pac_server;
pub mod platform;
pub use roadshield_core_service as service;
pub mod sync;
pub mod tls;
pub mod warp;

use config::ProfileInput;
use diagnostics::{IpDnsAuditResult, LiveDomainSniffer, SniffedDomain};
use health::HealthItem;
use pac::PacConfig;
use serde::Serialize;
use service::PipeService;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;
use tauri::{Manager, State};
use tauri_plugin_global_shortcut::GlobalShortcutExt;

#[derive(Default)]
pub struct SidecarState {
    child: Mutex<Option<Child>>,
    active_channel: Mutex<String>,
    started_at: Mutex<Option<Instant>>,
    mdns_daemon: Mutex<Option<mdns_sd::ServiceDaemon>>,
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
}

fn app_data_dir() -> PathBuf {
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
    let problems = profile.validate();
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let secrets = [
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
    for (name, value) in secrets {
        if value.trim().is_empty() {
            return Err(format!("поле {name} не заполнено"));
        }
        if value.contains('<') || value.contains('>') {
            return Err(format!("поле {name} содержит плейсхолдер; укажите реальное значение"));
        }
        if value.chars().any(|c| c.is_whitespace()) && name != "warp_private_key" && name != "worker_uuid" {
            return Err(format!("поле {name} не должно содержать пробелы"));
        }
    }
    Ok(())
}

#[tauri::command]
fn save_profile(profile_json: String) -> Result<String, String> {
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

#[tauri::command]
fn load_profile() -> Result<String, String> {
    use base64::Engine;
    let protected = std::fs::read_to_string(profile_file()).map_err(|_| "Профиль не сохранён".to_string())?;
    let encoded = platform::unprotect_secret_base64(protected.trim())?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| e.to_string())?;
    String::from_utf8(raw).map_err(|e| e.to_string())
}

fn toggle_tray_mode() -> String {
    let raw = match load_profile() {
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
    match save_profile(json) {
        Ok(_) => format!("Режим: {label}"),
        Err(err) => format!("Режим не изменён: {err}"),
    }
}

#[tauri::command]
fn profile_configured() -> bool {
    profile_file().is_file()
}

fn pac_body() -> String {
    let config = load_profile()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok())
        .map(|profile| PacConfig {
            phone_ip: "127.0.0.1".into(),
            proxy_port: 10808,
            full_tunnel_mode: profile.full_tunnel_mode,
            ai_geo_leak_guard: true,
            youtube_proxy_enabled: profile.youtube_channel != "direct-out",
            custom_proxy_domains: profile.custom_proxy_domains,
        })
        .unwrap_or_else(|| PacConfig {
            phone_ip: "127.0.0.1".into(),
            ..PacConfig::default()
        });
    pac::generate_pac(&config).unwrap_or_else(|_| "function FindProxyForURL(url, host) { return \"DIRECT\"; }".into())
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
    let profile = load_profile()
        .ok()
        .and_then(|raw| serde_json::from_str::<ProfileInput>(&raw).ok());
    match profile {
        Some(p) => (p.hotspot_user, p.hotspot_password),
        None => ("rsuser".into(), String::new()),
    }
}

#[tauri::command]
fn set_system_proxy(mode: Option<String>) -> Result<String, String> {
    let script = find_proxy_script().ok_or_else(|| {
        "roadshield-windows-proxy.ps1 не найден рядом с приложением или в scripts/".to_string()
    })?;
    let mode = mode.unwrap_or_else(|| "Pac".into());
    if !matches!(mode.as_str(), "Pac" | "Full" | "EnvOnly") {
        return Err(format!("Неизвестный режим прокси: {mode}"));
    }
    let (user, pass) = load_hotspot_credentials();
    let output = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .args([
            "-PhoneIp",
            "127.0.0.1",
            "-ProxyPort",
            "10808",
            "-PacPort",
            "10809",
            "-User",
            &user,
            "-Pass",
            &pass,
            "-Mode",
            &mode,
        ])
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
fn clear_system_proxy() -> Result<String, String> {
    let script = find_proxy_script().ok_or_else(|| {
        "roadshield-windows-proxy.ps1 не найден рядом с приложением или в scripts/".to_string()
    })?;
    let output = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .arg("-Off")
        .output()
        .map_err(|e| format!("Не удалось запустить roadshield-windows-proxy.ps1: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

fn ensure_config_from_profile() -> Result<PathBuf, String> {
    if let Some(env_path) = std::env::var("ROADSHIELD_CONFIG_PATH")
        .ok()
        .map(PathBuf::from)
        .filter(|path| path.is_file())
    {
        return Ok(env_path);
    }
    let raw = load_profile()?;
    let profile: ProfileInput =
        serde_json::from_str(&raw).map_err(|e| format!("Профиль повреждён: {e}"))?;
    validate_real_profile(&profile)?;
    let config_text = config::generate_config(&profile)?;
    let dir = app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = generated_config_file();
    std::fs::write(&path, config_text).map_err(|e| e.to_string())?;
    Ok(path)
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
            return Ok("Туннель остановлен: RoadShieldCoreService".into());
        }
        let cfg = ensure_config_from_profile()?;
        service_reply(&format!("TUNNEL_START\t{}", cfg.display()))
            .ok_or_else(|| "RoadShieldCoreService не ответила на TUNNEL_START".to_string())??;
        if let Ok(mut channel) = state.active_channel.lock() {
            *channel = "WARP + AmneziaWG → Cloudflare Worker (service)".into();
        }
        if let Ok(mut started) = state.started_at.lock() {
            *started = Some(Instant::now());
        }
        return Ok("Туннель запущен: RoadShieldCoreService".into());
    }
    let mut guard = state.child.lock().map_err(|_| "sidecar lock poisoned".to_string())?;
    if let Some(child) = guard.as_mut() {
        if child.try_wait().map_err(|e| e.to_string())?.is_none() {
            stop_locked(&mut guard, state)?;
            return Ok("Туннель остановлен".into());
        }
        *guard = None;
    }
    let sidecar = find_sidecar().ok_or_else(|| {
        "sing-box.exe sidecar не найден: запустите scripts/fetch-desktop-binaries.ps1 (Windows amd64, AmneziaWG-сборка)".to_string()
    })?;
    let cfg = ensure_config_from_profile()?;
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
    let child = Command::new(&sidecar)
        .arg("run")
        .arg("-D")
        .arg(&workdir)
        .arg("-c")
        .arg(&cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Не удалось запустить sing-box.exe: {e}"))?;
    *guard = Some(child);
    if let Ok(mut channel) = state.active_channel.lock() {
        *channel = "WARP + AmneziaWG → Cloudflare Worker".into();
    }
    if let Ok(mut started) = state.started_at.lock() {
        *started = Some(Instant::now());
    }
    Ok("Туннель запущен: sing-box.exe".into())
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
    config::generate_config(&profile.unwrap_or_default())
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
    tauri::async_runtime::spawn_blocking(move || {
        health::check_services(proxy_user.as_deref(), proxy_pass.as_deref())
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
    tauri::async_runtime::spawn_blocking(move || {
        diagnostics::run_audit(proxy_user.as_deref(), proxy_pass.as_deref())
    })
    .await
    .map_err(|e| format!("audit failed: {e}"))
}

#[tauri::command]
async fn fetch_sniffer(clash_secret: String) -> Result<Vec<SniffedDomain>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        LiveDomainSniffer::fetch_from_clash_api(&clash_secret, now)
    })
    .await
    .map_err(|e| format!("sniffer failed: {e}"))?
}

#[tauri::command]
async fn check_claude_safety(proxy_user: Option<String>, proxy_pass: Option<String>) -> Result<serde_json::Value, String> {
    let (safe, indicator, warning) = tauri::async_runtime::spawn_blocking(move || {
        diagnostics::check_claude_safety(proxy_user.as_deref(), proxy_pass.as_deref())
    })
    .await
    .map_err(|e| format!("claude safety failed: {e}"))??;
    Ok(serde_json::json!({ "safe": safe, "indicator": indicator, "warning": warning }))
}

#[tauri::command]
async fn update_srs(
    proxy_user: Option<String>,
    proxy_pass: Option<String>,
    target_dir: String,
) -> Result<diagnostics::SrsUpdateResult, String> {
    let manifest: diagnostics::SrsManifest =
        serde_json::from_str(include_str!("../../../app/src/main/assets/srs-manifest.json"))
            .map_err(|e| format!("manifest parse failed: {e}"))?;
    tauri::async_runtime::spawn_blocking(move || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let dir = std::path::PathBuf::from(target_dir);
        diagnostics::update_srs(
            &dir,
            &manifest.artifacts,
            |url| diagnostics::fetch_srs_through_tunnel(proxy_user.as_deref(), proxy_pass.as_deref(), url),
            now,
        )
    })
    .await
    .map_err(|e| format!("srs update failed: {e}"))
}

#[tauri::command]
fn protect_secret(value: String) -> Result<String, String> {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(value.as_bytes());
    platform::protect_secret_base64(&encoded)
}

#[tauri::command]
fn unprotect_secret(protected_b64: String) -> Result<String, String> {
    use base64::Engine;
    let encoded = platform::unprotect_secret_base64(&protected_b64)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_windows_hello(reason: Option<String>) -> Result<bool, String> {
    platform::verify_windows_hello(reason.as_deref().unwrap_or("Доступ к ключам и бэкапам RoadShield"))
}

#[tauri::command]
fn create_rshield_backup(payload_json: String, password: String) -> Result<String, String> {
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
    let remote: Vec<sync::SyncRecord> =
        serde_json::from_str(&remote_json).map_err(|e| format!("remote records: {e}"))?;
    serde_json::to_string(&sync::merge_records(local, remote)).map_err(|e| e.to_string())
}

#[tauri::command]
async fn discover_sync_peers(timeout_ms: Option<u64>) -> Result<Vec<mdns::DiscoveredPeer>, String> {
    tauri::async_runtime::spawn_blocking(move || mdns::discover(timeout_ms.unwrap_or(5000)))
        .await
        .map_err(|e| format!("mDNS discovery failed: {e}"))?
}

#[tauri::command]
async fn sync_as_client(
    host: String,
    port: Option<u16>,
    local_json: String,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let identity = sync::PairingIdentity::generate();
        let records: Vec<sync::SyncRecord> =
            serde_json::from_str(&local_json).map_err(|e| format!("local records: {e}"))?;
        let stream = std::net::TcpStream::connect((host.as_str(), port.unwrap_or(sync::SYNC_PORT)))
            .map_err(|e| format!("connect failed: {e}"))?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(20))).ok();
        stream.set_write_timeout(Some(std::time::Duration::from_secs(20))).ok();
        let tls_identity = tls::TlsIdentity::generate()?;
        let mut tls_stream = tls::connect(stream, &tls_identity)?;
        let (merged, pin) = sync::perform_sync_client(&mut tls_stream, &identity, records)?;
        tls_stream.conn.send_close_notify();
        let _ = std::io::Write::flush(&mut tls_stream);
        Ok(serde_json::json!({ "pin": pin, "records": merged, "tls": "1.3-mtls" }))
    })
    .await
    .map_err(|e| format!("sync client failed: {e}"))?
}

#[tauri::command]
async fn sync_as_server(
    port: Option<u16>,
    local_json: String,
    timeout_secs: Option<u64>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let identity = sync::PairingIdentity::generate();
        let records: Vec<sync::SyncRecord> =
            serde_json::from_str(&local_json).map_err(|e| format!("local records: {e}"))?;
        let listener = std::net::TcpListener::bind(("0.0.0.0", port.unwrap_or(sync::SYNC_PORT)))
            .map_err(|e| format!("bind failed: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.unwrap_or(60));
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return Err("sync timeout: no peer connected".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(err) => return Err(format!("accept failed: {err}")),
            }
        };
        stream.set_nonblocking(false).ok();
        stream.set_read_timeout(Some(std::time::Duration::from_secs(20))).ok();
        stream.set_write_timeout(Some(std::time::Duration::from_secs(20))).ok();
        let tls_identity = tls::TlsIdentity::generate()?;
        let mut tls_stream = tls::accept(stream, &tls_identity)?;
        let (merged, pin) = sync::perform_sync_server(&mut tls_stream, &identity, records)?;
        tls_stream.conn.send_close_notify();
        let _ = std::io::Write::flush(&mut tls_stream);
        Ok(serde_json::json!({ "pin": pin, "records": merged, "tls": "1.3-mtls" }))
    })
    .await
    .map_err(|e| format!("sync server failed: {e}"))?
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
                let was_running = match state.child.lock() {
                    Ok(mut guard) => match guard.as_mut() {
                        Some(child) => matches!(child.try_wait(), Ok(None)),
                        None => false,
                    },
                    Err(_) => false,
                };
                if was_running {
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
            #[cfg(windows)]
            {
                if service_reply("PING").is_none() {
                    let pipe = PipeService::new(service::DEFAULT_PIPE_NAME);
                    tauri::async_runtime::spawn(async move { pipe.run().await });
                }
            }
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
            let _ = app.global_shortcut().register("Control+Alt+R");
            let _ = pac_server::spawn(10809, pac_body);
            if let Ok(daemon) = mdns::advertise(mdns::SYNC_INSTANCE, sync::SYNC_PORT) {
                if let Ok(mut guard) = app.state::<SidecarState>().mdns_daemon.lock() {
                    *guard = Some(daemon);
                }
            }
            spawn_resume_watcher(app.handle().clone());
            Ok(())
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
            sync_as_client,
            sync_as_server,
            save_profile,
            load_profile,
            profile_configured,
            set_system_proxy,
            clear_system_proxy
        ])
        .run(tauri::generate_context!())
        .expect("error while running RoadShield Desktop");
}
