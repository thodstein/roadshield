//! Cloudflare WARP MASQUE sidecar integration (usque v5.0.0, HTTP/2 over TCP/443).
//!
//! The Go sidecar is registered once (`usque register --accept-tos -n RoadShield -c <file>`),
//! its config is validated and stored DPAPI-protected in `%APPDATA%\RoadShield\usque.dpapi`.
//! While MASQUE is enabled, `ensure_masque_running` writes a short-lived runtime config and
//! starts `usque socks --http2 -b 127.0.0.1 -p <port> -c <file>`; sing-box then reaches WARP
//! through the local SOCKS5 outbound `warp-masque-out`.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const REGISTER_TIMEOUT: Duration = Duration::from_secs(60);
const START_TIMEOUT: Duration = Duration::from_secs(6);
const MASQUE_PORT_START: u16 = 18100;
const MASQUE_PORT_END: u16 = 18140;
const TAIL_LINES: usize = 20;
const MAX_TAIL_LINE_CHARS: usize = 300;

/// Status exposed to the Desktop UI via the `masque_status` Tauri command.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasqueStatus {
    pub enabled: bool,
    pub registered: bool,
    pub running: bool,
    pub port: u16,
    pub last_error: Option<String>,
}

pub struct UsqueState {
    child: Mutex<Option<Child>>,
    port: AtomicU16,
    status: Mutex<MasqueStatus>,
    config: Mutex<Option<String>>,
    op: Mutex<()>,
    tail: Arc<Mutex<VecDeque<String>>>,
}

impl Default for UsqueState {
    fn default() -> Self {
        Self {
            child: Mutex::new(None),
            port: AtomicU16::new(0),
            status: Mutex::new(MasqueStatus::default()),
            config: Mutex::new(None),
            op: Mutex::new(()),
            tail: Arc::new(Mutex::new(VecDeque::new())),
        }
    }
}

fn config_dpapi_file() -> PathBuf {
    crate::app_data_dir().join("usque.dpapi")
}

fn register_temp_file() -> PathBuf {
    crate::app_data_dir().join("usque-register.json")
}

fn runtime_config_file() -> PathBuf {
    crate::app_data_dir().join("usque-runtime.json")
}

/// Locates `usque.exe`: explicit env override, installed `%LOCALAPPDATA%\RoadShield\usque.exe`,
/// then next to the desktop executable / current dir, then `binaries/usque.exe`.
pub fn find_usque() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("ROADSHIELD_USQUE_PATH") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let candidate = PathBuf::from(local).join("RoadShield").join("usque.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("usque.exe"));
            candidates.push(dir.join("binaries").join("usque.exe"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("usque.exe"));
        candidates.push(cwd.join("binaries").join("usque.exe"));
    }
    candidates.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("binaries")
            .join("usque.exe"),
    );
    candidates.into_iter().find(|path| path.is_file())
}

fn clean_scalar_field(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<String, String> {
    let raw = object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("usque config: поле {key} отсутствует или не строка"))?;
    let value = raw.trim();
    if value.is_empty() {
        return Err(format!("usque config: поле {key} пустое"));
    }
    if value.contains('<') || value.contains('>') {
        return Err(format!("usque config: поле {key} содержит плейсхолдер"));
    }
    if value.chars().any(char::is_whitespace) {
        return Err(format!("usque config: поле {key} содержит пробелы"));
    }
    Ok(value.to_string())
}

/// Strict structural validation of an usque `config.json`. Secrets are only checked for
/// non-emptiness / absence of placeholders and whitespace; nothing is logged here.
pub fn validate_usque_config(json: &str) -> Result<(), String> {
    let value: Value =
        serde_json::from_str(json).map_err(|e| format!("usque config: некорректный JSON: {e}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "usque config: ожидается JSON-объект".to_string())?;
    for key in ["private_key", "endpoint_v4", "id", "access_token"] {
        clean_scalar_field(object, key)?;
    }
    // endpoint_pub_key is a PEM public key (multi-line), so only trim/placeholder checks apply.
    let pub_key = object
        .get("endpoint_pub_key")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "usque config: поле endpoint_pub_key отсутствует или не строка".to_string()
        })?;
    let pub_key_trimmed = pub_key.trim();
    if pub_key_trimmed.is_empty() {
        return Err("usque config: поле endpoint_pub_key пустое".into());
    }
    if pub_key_trimmed.contains('<') || pub_key_trimmed.contains('>') {
        return Err("usque config: поле endpoint_pub_key содержит плейсхолдер".into());
    }
    let ipv4 = clean_scalar_field(object, "ipv4")?;
    ipv4.parse::<Ipv4Addr>()
        .map_err(|_| "usque config: поле ipv4 не является IPv4-адресом".to_string())?;
    Ok(())
}

fn save_config_dpapi(json: &str) -> Result<(), String> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(json.as_bytes());
    let protected = crate::platform::protect_secret_base64(&encoded)?;
    let dir = crate::app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать каталог данных: {e}"))?;
    std::fs::write(config_dpapi_file(), protected)
        .map_err(|e| format!("Не удалось сохранить usque.dpapi: {e}"))
}

fn load_config_dpapi() -> Result<String, String> {
    let protected = std::fs::read_to_string(config_dpapi_file())
        .map_err(|_| "WARP MASQUE не зарегистрирован".to_string())?;
    let encoded = crate::platform::unprotect_secret_base64(protected.trim())?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| format!("usque.dpapi: некорректный base64: {e}"))?;
    let json =
        String::from_utf8(raw).map_err(|e| format!("usque.dpapi: некорректный UTF-8: {e}"))?;
    validate_usque_config(&json)?;
    Ok(json)
}

fn spawn_tail_reader<R: Read + Send + 'static>(
    stream: R,
    tail: Arc<Mutex<VecDeque<String>>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            let masked = crate::service::mask_log_line(&line);
            let trimmed: String = masked.chars().take(MAX_TAIL_LINE_CHARS).collect();
            if trimmed.trim().is_empty() {
                continue;
            }
            if let Ok(mut guard) = tail.lock() {
                guard.push_back(trimmed);
                while guard.len() > TAIL_LINES {
                    guard.pop_front();
                }
            }
        }
    })
}

fn tail_preview(tail: &Arc<Mutex<VecDeque<String>>>) -> String {
    tail.lock()
        .map(|guard| {
            guard
                .iter()
                .rev()
                .take(5)
                .rev()
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .unwrap_or_default()
}

fn profile_masque_enabled() -> Option<bool> {
    let raw = crate::load_profile_raw().ok()?;
    let profile: crate::config::ProfileInput = serde_json::from_str(&raw).ok()?;
    Some(profile.warp_masque_enabled)
}

fn set_last_error(state: &UsqueState, error: Option<String>) {
    if let Ok(mut st) = state.status.lock() {
        st.last_error = error;
        if let Some(enabled) = profile_masque_enabled() {
            st.enabled = enabled;
        }
    }
}

fn update_status(state: &UsqueState, running: bool, port: u16, error: Option<String>) {
    if let Ok(mut st) = state.status.lock() {
        st.running = running;
        st.port = port;
        st.last_error = error;
        if running {
            st.registered = true;
        }
        if let Some(enabled) = profile_masque_enabled() {
            st.enabled = enabled;
        }
    }
}

fn pick_free_masque_port() -> Option<u16> {
    (MASQUE_PORT_START..=MASQUE_PORT_END)
        .find(|port| std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok())
}

/// Registers a new WARP identity via `usque register` and stores the config DPAPI-protected.
/// Blocking (up to 60 s); call from `tauri::async_runtime::spawn_blocking`.
pub fn register_usque(state: &UsqueState) -> Result<MasqueStatus, String> {
    let _op = state
        .op
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let result = register_usque_inner(state);
    match &result {
        Ok(_) => set_last_error(state, None),
        Err(err) => set_last_error(state, Some(err.clone())),
    }
    result
}

fn register_usque_inner(state: &UsqueState) -> Result<MasqueStatus, String> {
    let binary = find_usque().ok_or_else(|| {
        "usque.exe не найден: запустите scripts/fetch-desktop-binaries.ps1".to_string()
    })?;
    let dir = crate::app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать каталог данных: {e}"))?;
    let temp = register_temp_file();
    let _ = std::fs::remove_file(&temp);

    let mut cmd = crate::hidden_cmd(binary.to_string_lossy().as_ref());
    cmd.args(["register", "--accept-tos", "-n", "RoadShield", "-c"])
        .arg(&temp)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Не удалось запустить usque.exe: {e}"))?;

    let tail: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::new()));
    let out_handle = child
        .stdout
        .take()
        .map(|stdout| spawn_tail_reader(stdout, Arc::clone(&tail)));
    let err_handle = child
        .stderr
        .take()
        .map(|stderr| spawn_tail_reader(stderr, Arc::clone(&tail)));

    let deadline = Instant::now() + REGISTER_TIMEOUT;
    let mut exit_status: Option<ExitStatus> = None;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_file(&temp);
                return Err(format!("usque register: ошибка ожидания процесса: {e}"));
            }
        }
    }
    if exit_status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if let Some(handle) = out_handle {
        let _ = handle.join();
    }
    if let Some(handle) = err_handle {
        let _ = handle.join();
    }
    let detail = tail_preview(&tail);

    let Some(status) = exit_status else {
        let _ = std::fs::remove_file(&temp);
        return Err(if detail.is_empty() {
            "usque register: таймаут 60 с".to_string()
        } else {
            format!("usque register: таймаут 60 с: {detail}")
        });
    };
    if !status.success() {
        let _ = std::fs::remove_file(&temp);
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "?".to_string());
        return Err(if detail.is_empty() {
            format!("usque register завершился с кодом {code}")
        } else {
            format!("usque register завершился с кодом {code}: {detail}")
        });
    }

    let json = match std::fs::read_to_string(&temp) {
        Ok(json) => json,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(format!("usque register: не создан файл конфигурации: {e}"));
        }
    };
    let validation = validate_usque_config(&json);
    let _ = std::fs::remove_file(&temp);
    validation?;
    save_config_dpapi(&json)?;
    if let Ok(mut cfg) = state.config.lock() {
        *cfg = Some(json);
    }
    if let Ok(mut st) = state.status.lock() {
        st.registered = true;
        st.last_error = None;
        if let Some(enabled) = profile_masque_enabled() {
            st.enabled = enabled;
        }
    }
    Ok(masque_status(state))
}

/// Ensures the `usque socks` sidecar is running and returns its local SOCKS5 port.
/// Returns `None` (with `last_error` updated) when MASQUE is not registered or failed to start.
pub fn ensure_masque_running(state: &UsqueState) -> Option<u16> {
    let _op = state
        .op
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    {
        let mut guard = state
            .child
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    let port = state.port.load(Ordering::Relaxed);
                    if port >= 1024 {
                        return Some(port);
                    }
                }
                Ok(Some(_)) | Err(_) => {
                    *guard = None;
                }
            }
        }
    }

    let json = match load_config_dpapi() {
        Ok(json) => json,
        Err(err) => {
            update_status(state, false, 0, Some(err));
            return None;
        }
    };
    let binary = match find_usque() {
        Some(path) => path,
        None => {
            update_status(
                state,
                false,
                0,
                Some("usque.exe не найден: запустите scripts/fetch-desktop-binaries.ps1".into()),
            );
            return None;
        }
    };

    let runtime_file = runtime_config_file();
    if let Some(parent) = runtime_file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(err) = std::fs::write(&runtime_file, &json) {
        update_status(
            state,
            false,
            0,
            Some(format!("Не удалось записать usque-runtime.json: {err}")),
        );
        return None;
    }
    let Some(port) = pick_free_masque_port() else {
        let _ = std::fs::remove_file(&runtime_file);
        update_status(
            state,
            false,
            0,
            Some("Нет свободного локального порта 18100–18140 для MASQUE".into()),
        );
        return None;
    };
    if let Ok(mut tail) = state.tail.lock() {
        tail.clear();
    }

    let mut cmd = crate::hidden_cmd(binary.to_string_lossy().as_ref());
    cmd.args(["socks", "--http2", "-b", "127.0.0.1", "-p"])
        .arg(port.to_string())
        .arg("-c")
        .arg(&runtime_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let _ = std::fs::remove_file(&runtime_file);
            update_status(
                state,
                false,
                0,
                Some(format!("Не удалось запустить usque.exe: {err}")),
            );
            return None;
        }
    };
    if let Some(stdout) = child.stdout.take() {
        spawn_tail_reader(stdout, Arc::clone(&state.tail));
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_tail_reader(stderr, Arc::clone(&state.tail));
    }

    let deadline = Instant::now() + START_TIMEOUT;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut ready = false;
    let mut exited = false;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => {
                exited = true;
                break;
            }
            Ok(None) => {}
            Err(_) => {
                exited = true;
                break;
            }
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&runtime_file);
        std::thread::sleep(Duration::from_millis(150));
        let detail = tail_preview(&state.tail);
        let message = if exited {
            if detail.is_empty() {
                "usque socks завершился до открытия SOCKS-порта".to_string()
            } else {
                format!("usque socks завершился: {detail}")
            }
        } else if detail.is_empty() {
            "usque socks не открыл SOCKS-порт за 6 с".to_string()
        } else {
            format!("usque socks не открыл SOCKS-порт за 6 с: {detail}")
        };
        update_status(state, false, 0, Some(message));
        return None;
    }

    if let Ok(mut guard) = state.child.lock() {
        *guard = Some(child);
    }
    state.port.store(port, Ordering::Relaxed);
    if let Ok(mut cfg) = state.config.lock() {
        *cfg = Some(json);
    }
    update_status(state, true, port, None);
    Some(port)
}

/// Stops the `usque socks` sidecar and removes the short-lived runtime config.
pub fn stop_masque(state: &UsqueState) {
    let _op = state
        .op
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Ok(mut guard) = state.child.lock() {
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    let _ = std::fs::remove_file(runtime_config_file());
    state.port.store(0, Ordering::Relaxed);
    if let Ok(mut cfg) = state.config.lock() {
        *cfg = None;
    }
    if let Ok(mut st) = state.status.lock() {
        st.running = false;
        st.port = 0;
    }
}

/// Returns the current MASQUE status, refreshing `running`/`last_error` if the sidecar exited.
pub fn masque_status(state: &UsqueState) -> MasqueStatus {
    let mut exited: Option<String> = None;
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    exited = Some(match status.code() {
                        Some(code) => format!("usque socks завершился (код {code})"),
                        None => "usque socks завершился".to_string(),
                    });
                }
                Ok(None) => {}
                Err(_) => {}
            }
        }
    }
    if exited.is_some() {
        let _ = std::fs::remove_file(runtime_config_file());
        state.port.store(0, Ordering::Relaxed);
    }

    let enabled = profile_masque_enabled();
    let config_on_disk = config_dpapi_file().is_file();
    let mut st = state
        .status
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    if let Some(message) = exited {
        let detail = tail_preview(&state.tail);
        st.running = false;
        st.port = 0;
        st.last_error = Some(if detail.is_empty() {
            message
        } else {
            format!("{message}: {detail}")
        });
    }
    if let Some(enabled) = enabled {
        st.enabled = enabled;
    }
    st.registered = st.registered || config_on_disk;
    if st.running && state.port.load(Ordering::Relaxed) == 0 {
        st.running = false;
    }
    if !st.running {
        st.port = 0;
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid_config_json() -> String {
        json!({
            "private_key": "test-key-alpha",
            "endpoint_v4": "162.159.198.2",
            "endpoint_v6": "2606:4700:103::2",
            "endpoint_h2_v4": "162.159.198.2",
            "endpoint_h2_v6": "",
            "endpoint_pub_key": "-----BEGIN PUBLIC KEY-----\nTESTKEY\n-----END PUBLIC KEY-----\n",
            "id": "test-device-id",
            "access_token": "test-access-token",
            "ipv4": "172.16.0.2",
            "ipv6": "2606:4700:110:8920:1288:26fc:a4c2:5c08"
        })
        .to_string()
    }

    #[test]
    fn validate_usque_config_accepts_valid_and_rejects_garbage() {
        let valid = valid_config_json();
        assert!(validate_usque_config(&valid).is_ok());

        assert!(validate_usque_config("not-json").is_err());
        assert!(validate_usque_config("[]").is_err());
        assert!(validate_usque_config("{}").is_err());
        assert!(validate_usque_config("null").is_err());

        let missing = json!({ "private_key": "test-key-alpha" }).to_string();
        assert!(validate_usque_config(&missing).is_err());

        let placeholder = valid.replace("test-key-alpha", "<PRIVATE_KEY>");
        assert!(validate_usque_config(&placeholder).is_err());

        let spaced = valid.replace("test-device-id", "test device id");
        assert!(validate_usque_config(&spaced).is_err());

        let empty_token = valid.replace("test-access-token", "   ");
        assert!(validate_usque_config(&empty_token).is_err());

        let bad_ipv4 = valid.replace("172.16.0.2", "999.16.0.2");
        assert!(validate_usque_config(&bad_ipv4).is_err());

        let empty_pub = valid.replace(
            "-----BEGIN PUBLIC KEY-----\\nTESTKEY\\n-----END PUBLIC KEY-----\\n",
            "",
        );
        assert!(validate_usque_config(&empty_pub).is_err());

        let placeholder_pub = valid.replace("TESTKEY", "<TESTKEY>");
        assert!(validate_usque_config(&placeholder_pub).is_err());
    }

    #[test]
    fn masque_status_defaults_are_empty() {
        let state = UsqueState::default();
        let status = masque_status(&state);
        assert!(!status.running);
        assert_eq!(status.port, 0);
    }
}
