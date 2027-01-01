//! RoadShieldCoreService IPC over Windows Named Pipes (ТЗ §11.1).
//! The pipe server runs inside the elevated Windows service; the Tauri UI talks to it
//! through `request_blocking`. Tunnel configs are validated and copied into a protected
//! directory before `sing-box.exe` is started as LocalSystem.

use std::collections::{BTreeSet, VecDeque};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_COMMAND_BYTES: usize = 4096;
const MAX_CONFIG_BYTES: usize = 512 * 1024;
const MAX_LOG_LINES: usize = 250;
const IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Masks obvious secret-like tokens before exposing core log lines over IPC.
pub fn mask_log_line(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lowered = trimmed.to_ascii_lowercase();
    for marker in ["private_key", "password", "secret", "uuid", "authorization", "bearer ", "basic "] {
        if lowered.contains(marker) {
            return format!("[masked: {marker}]");
        }
    }
    trimmed.chars().take(400).collect()
}

static ALLOWED_SID: OnceLock<String> = OnceLock::new();

/// Extracts `--allowed-sid <sid>` / `--allowed-sid=<sid>` from SCM service arguments.
/// The SCM may deliver the launch arguments either as separate tokens or as one combined
/// argument, so join and whitespace-split to accept both forms.
pub fn parse_allowed_sid(arguments: &[std::ffi::OsString]) -> Option<String> {
    let joined = arguments
        .iter()
        .filter_map(|argument| argument.to_str())
        .collect::<Vec<_>>()
        .join(" ");
    let tokens: Vec<&str> = joined.split_whitespace().collect();
    let mut index = 0;
    while index < tokens.len() {
        let token = tokens[index];
        if token == "--allowed-sid" {
            if let Some(value) = tokens.get(index + 1) {
                let value = value.trim_matches('"');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        } else if let Some(value) = token.strip_prefix("--allowed-sid=") {
            let value = value.trim_matches('"');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
        index += 1;
    }
    None
}

/// SID of the user allowed to talk to the service pipe, passed by the installer as a
/// service argument (`--allowed-sid S-1-5-...`). Falls back to Interactive Users (IU)
/// for portable/dev runs without an installed service.
pub fn set_allowed_sid(sid: String) {
    let trimmed = sid.trim();
    let valid = trimmed.starts_with("S-1-")
        && trimmed.len() <= 80
        && trimmed[4..]
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-');
    if valid {
        let _ = ALLOWED_SID.set(trimmed.to_string());
    }
}

fn pipe_trustee() -> String {
    if let Some(sid) = ALLOWED_SID.get() {
        return sid.clone();
    }
    if cfg!(test) {
        // Unit tests run as the same user as the in-process test client.
        "IU".to_string()
    } else {
        // Fail closed for service runs without --allowed-sid: only SYSTEM/Administrators.
        "BA".to_string()
    }
}

#[cfg(windows)]
mod imp {
    use super::{pipe_trustee, TunnelHost, IO_TIMEOUT, MAX_COMMAND_BYTES};
    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};

    #[derive(Clone)]
    pub struct PipeService {
        pipe_name: String,
    }

    impl PipeService {
        pub fn new(pipe_name: impl Into<String>) -> Self {
            Self {
                pipe_name: pipe_name.into(),
            }
        }

        pub fn pipe_name(&self) -> &str {
            &self.pipe_name
        }

        pub async fn accept_once(&self) -> std::io::Result<()> {
            let server = create_server(&self.pipe_name)?;
            server.connect().await?;
            handle(server, None).await
        }

        pub async fn accept_once_with(&self, host: &TunnelHost) -> std::io::Result<()> {
            let server = create_server(&self.pipe_name)?;
            server.connect().await?;
            handle(server, Some(host)).await
        }

        pub async fn run(&self) {
            loop {
                if let Err(err) = self.accept_once().await {
                    eprintln!("RoadShieldCoreService pipe error: {err}");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }

        pub async fn request(&self, command: &str) -> std::io::Result<String> {
            let client = ClientOptions::new().open(&self.pipe_name)?;
            let (reader, mut writer) = tokio::io::split(client);
            let mut reader = tokio::io::BufReader::new(reader);
            writer.write_all(format!("{command}\n").as_bytes()).await?;
            writer.flush().await?;
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            Ok(line.trim().to_string())
        }
    }

    use std::time::Duration;

    /// Creates the pipe with an explicit DACL so the allowed interactive user can reach
    /// RoadShieldCoreService while remote clients stay rejected. SYSTEM/Administrators keep
    /// full control; when the installer passes `--allowed-sid`, only that user gets access.
    fn create_server(pipe_name: &str) -> std::io::Result<NamedPipeServer> {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

        let trustee = pipe_trustee();
        let sddl_text = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{trustee})");
        let sddl: Vec<u16> = sddl_text
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        let mut options = ServerOptions::new();
        options.reject_remote_clients(true);
        if ok == 0 || descriptor.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "failed to build pipe security descriptor",
            ));
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = unsafe {
            options.create_with_security_attributes_raw(
                pipe_name,
                &mut attrs as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
        };
        unsafe {
            LocalFree(descriptor);
        }
        result
    }

    async fn read_command<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<String> {
        let mut buf = Vec::with_capacity(128);
        let mut chunk = [0u8; 256];
        loop {
            let read = reader.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            for &byte in &chunk[..read] {
                if byte == b'\n' {
                    return Ok(String::from_utf8_lossy(&buf).trim().to_string());
                }
                if byte == b'\r' {
                    continue;
                }
                if buf.len() >= MAX_COMMAND_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "command too long",
                    ));
                }
                buf.push(byte);
            }
        }
        Ok(String::from_utf8_lossy(&buf).trim().to_string())
    }

    async fn handle(pipe: NamedPipeServer, host: Option<&TunnelHost>) -> std::io::Result<()> {
        let (mut reader, mut writer) = tokio::io::split(pipe);
        let request = match tokio::time::timeout(IO_TIMEOUT, read_command(&mut reader)).await {
            Ok(Ok(command)) => command,
            Ok(Err(_)) => return Ok(()),
            Err(_) => return Ok(()),
        };
        let response = if request.is_empty() {
            r#"{"status":"error","message":"empty request"}"#.to_string()
        } else if request == "PING" {
            r#"{"status":"ok","service":"RoadShieldCoreService"}"#.to_string()
        } else if let Some(host) = host {
            host.handle_command(&request)
        } else {
            format!(
                r#"{{"status":"error","message":"unknown command: {}"}}"#,
                request
                    .chars()
                    .take(80)
                    .collect::<String>()
                    .replace('"', "'")
                    .replace('\r', " ")
                    .replace('\n', " ")
            )
        };
        let write_all = async {
            writer.write_all(response.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await
        };
        let _ = tokio::time::timeout(IO_TIMEOUT, write_all).await;
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    #[derive(Clone)]
    pub struct PipeService {
        pipe_name: String,
    }

    impl PipeService {
        pub fn new(pipe_name: impl Into<String>) -> Self {
            Self {
                pipe_name: pipe_name.into(),
            }
        }

        pub fn pipe_name(&self) -> &str {
            &self.pipe_name
        }

        pub async fn accept_once(&self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Windows Named Pipes are only available on Windows",
            ))
        }

        pub async fn run(&self) {
            let _ = self.accept_once().await;
        }

        pub async fn request(&self, _command: &str) -> std::io::Result<String> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Windows Named Pipes are only available on Windows",
            ))
        }
    }
}

pub use imp::PipeService;

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\RoadShieldCore";

struct HostState {
    child: Option<(Child, Instant)>,
    run_config: Option<PathBuf>,
    logs: Arc<Mutex<VecDeque<String>>>,
}

impl Default for HostState {
    fn default() -> Self {
        Self {
            child: None,
            run_config: None,
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
        }
    }
}

fn push_log(logs: &Arc<Mutex<VecDeque<String>>>, line: String) {
    let masked = mask_log_line(&line);
    if masked.is_empty() {
        return;
    }
    if let Ok(mut guard) = logs.lock() {
        guard.push_back(masked);
        while guard.len() > MAX_LOG_LINES {
            guard.pop_front();
        }
    }
}

/// Process host owned by RoadShieldCoreService: starts/stops sing-box (TUN/wintun requires
/// elevation) on request from the unprivileged Tauri UI over the Named Pipe.
pub struct TunnelHost {
    sing_box: PathBuf,
    workdir: PathBuf,
    state: Mutex<HostState>,
}

impl TunnelHost {
    pub fn new(sing_box: PathBuf, workdir: PathBuf) -> Self {
        Self {
            sing_box,
            workdir,
            state: Mutex::new(HostState::default()),
        }
    }

    pub fn from_service_exe() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        let sing_box = std::env::var("ROADSHIELD_SINGBOX_PATH")
            .ok()
            .map(PathBuf::from)
            .filter(|candidate| candidate.is_file())
            .or_else(|| {
                ["sing-box.exe", "binaries/sing-box.exe"]
                    .iter()
                    .map(|relative| exe_dir.join(relative))
                    .find(|candidate| candidate.is_file())
            })
            .unwrap_or_else(|| exe_dir.join("sing-box.exe"));
        let workdir = if exe_dir.join("rules").is_dir() {
            exe_dir.clone()
        } else {
            exe_dir
        };
        Self::new(sing_box, workdir)
    }

    fn reap_locked(state: &mut HostState) -> bool {
        let status = match state.child.as_mut() {
            Some((child, _)) => child.try_wait(),
            None => return false,
        };
        match status {
            Ok(None) => true,
            Ok(Some(_)) => {
                state.child = None;
                false
            }
            // Do not drop the handle on transient query errors: killing it on stop is safer
            // than leaving an orphaned SYSTEM process behind.
            Err(_) => true,
        }
    }

    fn cleanup_run_config(state: &mut HostState) {
        if let Some(path) = state.run_config.take() {
            let _ = std::fs::remove_file(path);
        }
    }

    fn status_json(&self) -> serde_json::Value {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => {
                return serde_json::json!({
                    "status": "error",
                    "message": "tunnel state lock poisoned"
                })
            }
        };
        let running = Self::reap_locked(&mut state);
        let (pid, uptime_seconds) = match state.child.as_ref() {
            Some((child, started)) => (Some(child.id()), started.elapsed().as_secs()),
            None => (None, 0),
        };
        serde_json::json!({
            "status": "ok",
            "running": running,
            "pid": pid,
            "uptime_seconds": uptime_seconds,
        })
    }

    fn start_json(&self, config_path: &str) -> serde_json::Value {
        let config_path = config_path.trim();
        if config_path.is_empty()
            || config_path.contains('\t')
            || config_path.contains('\r')
            || config_path.contains('\n')
            || config_path.starts_with(r"\\")
            || config_path.starts_with("//")
        {
            return serde_json::json!({"status": "error", "message": "invalid config path"});
        }
        let config = Path::new(config_path);
        if !config.is_absolute() {
            return serde_json::json!({"status": "error", "message": "config path must be absolute"});
        }
        if config.file_name().and_then(|name| name.to_str()) != Some("config.json") {
            return serde_json::json!({"status": "error", "message": "config file name must be config.json"});
        }
        let metadata = match std::fs::metadata(config) {
            Ok(metadata) => metadata,
            Err(_) => {
                return serde_json::json!({"status": "error", "message": "config file not found"})
            }
        };
        if !metadata.is_file() || metadata.len() as usize > MAX_CONFIG_BYTES {
            return serde_json::json!({"status": "error", "message": "config file invalid or too large"});
        }
        let text = match std::fs::read_to_string(config) {
            Ok(text) => text,
            Err(_) => {
                return serde_json::json!({"status": "error", "message": "config read failed"})
            }
        };
        if let Err(err) = validate_config_text(&text) {
            return serde_json::json!({
                "status": "error",
                "message": format!("config rejected: {err}"),
            });
        }
        if !self.sing_box.is_file() {
            return serde_json::json!({
                "status": "error",
                "message": "sing-box.exe not found next to RoadShieldCoreService",
            });
        }
        let data_dir = service_data_dir();
        if let Err(err) = prepare_protected_dir(&data_dir) {
            return serde_json::json!({
                "status": "error",
                "message": format!("service data directory error: {err}"),
            });
        }
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => {
                return serde_json::json!({
                    "status": "error",
                    "message": "tunnel state lock poisoned"
                })
            }
        };
        if Self::reap_locked(&mut state) {
            let pid = state.child.as_ref().map(|(child, _)| child.id());
            return serde_json::json!({
                "status": "ok",
                "running": true,
                "already_running": true,
                "pid": pid,
            });
        }
        Self::cleanup_run_config(&mut state);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let run_path = data_dir.join(format!("run-{}-{stamp}.json", std::process::id()));
        if std::fs::write(&run_path, text.as_bytes()).is_err() {
            return serde_json::json!({"status": "error", "message": "failed to write runtime config"});
        }
        let logs_ref = Arc::clone(&state.logs);
        let mut last_conflict = String::new();
        for attempt in 0..2u8 {
            if let Ok(mut guard) = logs_ref.lock() {
                guard.clear();
            }
            let child_result = Command::new(&self.sing_box)
                .arg("run")
                .arg("-D")
                .arg(&self.workdir)
                .arg("-c")
                .arg(&run_path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();
            match child_result {
                Ok(mut child) => {
                    if let Some(stdout) = child.stdout.take() {
                        let logs_out = Arc::clone(&logs_ref);
                        std::thread::spawn(move || {
                            let reader = BufReader::new(stdout);
                            for line in reader.lines().map_while(Result::ok) {
                                push_log(&logs_out, line);
                            }
                        });
                    }
                    if let Some(stderr) = child.stderr.take() {
                        let logs_err = Arc::clone(&logs_ref);
                        std::thread::spawn(move || {
                            let reader = BufReader::new(stderr);
                            for line in reader.lines().map_while(Result::ok) {
                                push_log(&logs_err, line);
                            }
                        });
                    }
                    // Detect immediate sing-box startup failures instead of reporting false success.
                    std::thread::sleep(Duration::from_millis(450));
                    if let Ok(Some(exit_status)) = child.try_wait() {
                        let tail: Vec<String> = logs_ref
                            .lock()
                            .map(|g| g.iter().rev().take(6).rev().cloned().collect())
                            .unwrap_or_default();
                        let detail = if tail.is_empty() {
                            format!("exit code {:?}", exit_status.code())
                        } else {
                            tail.join(" | ")
                        };
                        // A stale wintun adapter from a previous crashed run can block creation
                        // ("file already exists" / "open existing adapter"); retry once.
                        let adapter_conflict = detail.contains("file already exists")
                            || detail.contains("open existing adapter");
                        if attempt == 0 && adapter_conflict {
                            last_conflict = detail;
                            std::thread::sleep(Duration::from_millis(900));
                            continue;
                        }
                        let _ = std::fs::remove_file(&run_path);
                        return serde_json::json!({
                            "status": "error",
                            "message": format!("sing-box завершился с ошибкой: {detail}"),
                        });
                    }
                    let pid = child.id();
                    state.child = Some((child, Instant::now()));
                    state.run_config = Some(run_path.clone());
                    let cleanup_path = run_path;
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_secs(2));
                        let _ = std::fs::remove_file(&cleanup_path);
                    });
                    return serde_json::json!({"status": "ok", "running": true, "pid": pid});
                }
                Err(_) => {
                    let _ = std::fs::remove_file(&run_path);
                    return serde_json::json!({"status": "error", "message": "sing-box spawn failed"});
                }
            }
        }
        let _ = std::fs::remove_file(&run_path);
        serde_json::json!({
            "status": "error",
            "message": format!("sing-box завершился с ошибкой: {last_conflict}"),
        })
    }

    fn stop_json(&self) -> serde_json::Value {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => {
                return serde_json::json!({
                    "status": "error",
                    "message": "tunnel state lock poisoned"
                })
            }
        };
        let stopped = match state.child.take() {
            Some((mut child, _)) => {
                let _ = child.kill();
                let _ = child.wait();
                true
            }
            None => false,
        };
        Self::cleanup_run_config(&mut state);
        serde_json::json!({"status": "ok", "stopped": stopped, "running": false})
    }

    fn logs_json(&self) -> serde_json::Value {
        let lines: Vec<String> = self
            .state
            .lock()
            .ok()
            .and_then(|state| state.logs.lock().ok().map(|g| g.iter().cloned().collect()))
            .unwrap_or_default();
        serde_json::json!({ "status": "ok", "logs": lines })
    }

    pub fn handle_command(&self, command: &str) -> String {
        let trimmed = command.trim();
        let value = if trimmed == "TUNNEL_STATUS" {
            self.status_json()
        } else if trimmed == "TUNNEL_STOP" {
            self.stop_json()
        } else if trimmed == "TUNNEL_LOGS" {
            self.logs_json()
        } else if let Some(rest) = trimmed.strip_prefix("TUNNEL_START") {
            let config = rest.trim_start_matches(|c| c == ' ' || c == '\t');
            self.start_json(config)
        } else {
            serde_json::json!({
                "status": "error",
                "message": format!("unknown command: {}", trimmed.chars().take(80).collect::<String>()),
            })
        };
        value.to_string()
    }
}

fn service_data_dir() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    exe_dir.join("data")
}

#[cfg(windows)]
fn prepare_protected_dir(dir: &Path) -> Result<(), String> {
    match std::fs::create_dir(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(format!("create data directory: {err}")),
    }
    let metadata = std::fs::symlink_metadata(dir).map_err(|e| format!("data directory: {e}"))?;
    if !metadata.is_dir() {
        return Err("service data path is not a directory".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("service data directory must not be a reparse point".into());
        }
    }
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let icacls = PathBuf::from(system_root).join(r"System32\icacls.exe");
    if !icacls.is_file() {
        return Err("icacls.exe not found".to_string());
    }
    let owner = Command::new(&icacls)
        .arg(dir)
        .args(["/setowner", "*S-1-5-18"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("icacls setowner failed: {e}"))?;
    if !owner.status.success() {
        return Err("icacls setowner failed".to_string());
    }
    let acl = Command::new(&icacls)
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("icacls failed: {e}"))?;
    if !acl.status.success() {
        return Err("icacls hardening failed".to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
fn prepare_protected_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create_dir_all: {e}"))
}

/// Accepts an IPv4/IPv6 address with an optional CIDR prefix (`/0..=32` for IPv4,
/// `/0..=128` for IPv6). IPv4-mapped IPv6 literals parse as `IpAddr::V6`.
fn is_valid_ip_or_cidr(value: &str) -> bool {
    if value.is_empty() || value.len() > 64 {
        return false;
    }
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (value, None),
    };
    let parsed = match address.parse::<std::net::IpAddr>() {
        Ok(ip) => ip,
        Err(_) => return false,
    };
    match prefix {
        None => true,
        Some(prefix) => {
            if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            let Ok(prefix) = prefix.parse::<u32>() else {
                return false;
            };
            match parsed {
                std::net::IpAddr::V4(_) => prefix <= 32,
                std::net::IpAddr::V6(_) => prefix <= 128,
            }
        }
    }
}

/// WARP/WireGuard keys are 32-byte X25519 keys in standard base64 with `=` padding:
/// exactly 44 ASCII characters, first 43 in `[A-Za-z0-9+/]`, last one `=`.
/// Unpadded 43-character keys are rejected because WARP base64 is always padded.
fn is_valid_wireguard_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 44
        && bytes[43] == b'='
        && bytes[..43]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// DNS server/host value: valid IPv4/IPv6 or a hostname in `[A-Za-z0-9.-]`, 1..=253 chars.
fn is_valid_dns_host(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
}

/// WireGuard peer endpoint: valid IP or hostname over `[A-Za-z0-9.:-]`, 1..=253 chars,
/// no whitespace/control characters or `/`.
fn is_valid_peer_host(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-'))
}

/// Validates a generated RoadShield sing-box config before it is handed to sing-box.exe
/// running as LocalSystem. Only the documented RoadShield schema is accepted; file-writing
/// features (`log.output`, arbitrary cache path, external web UI, non-local rule sets) are
/// rejected so an unprivileged pipe client cannot turn the service into a file-write/LPE
/// primitive.
pub fn validate_config_text(text: &str) -> Result<(), String> {
    if text.is_empty() || text.len() > MAX_CONFIG_BYTES {
        return Err("config size out of range".into());
    }
    let root: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("invalid json: {e}"))?;
    let obj = root.as_object().ok_or("config root must be an object")?;
    let allowed_top = [
        "log",
        "experimental",
        "dns",
        "inbounds",
        "outbounds",
        "route",
        "endpoints",
    ];
    for key in obj.keys() {
        if !allowed_top.contains(&key.as_str()) {
            return Err(format!("unexpected top-level key: {key}"));
        }
    }
    for required in ["inbounds", "outbounds", "route"] {
        if !obj.contains_key(required) {
            return Err(format!("missing {required}"));
        }
    }
    if let Some(log) = obj.get("log") {
        let log = log.as_object().ok_or("log must be an object")?;
        for key in log.keys() {
            if !matches!(key.as_str(), "level" | "timestamp" | "disable_color") {
                return Err(format!("log.{key} is not allowed"));
            }
        }
    }
    if let Some(experimental) = obj.get("experimental") {
        let experimental = experimental.as_object().ok_or("experimental must be an object")?;
        for key in experimental.keys() {
            if !matches!(key.as_str(), "cache_file" | "clash_api") {
                return Err(format!("experimental.{key} is not allowed"));
            }
        }
        if let Some(cache) = experimental.get("cache_file") {
            let cache = cache.as_object().ok_or("cache_file must be an object")?;
            for key in cache.keys() {
                if !matches!(key.as_str(), "enabled" | "path" | "store_fakeip") {
                    return Err(format!("cache_file.{key} is not allowed"));
                }
            }
            if let Some(path) = cache.get("path").and_then(|v| v.as_str()) {
                if path.is_empty()
                    || path.contains('/')
                    || path.contains('\\')
                    || path.contains("..")
                    || path.contains(':')
                {
                    return Err("cache_file.path must be a plain file name".into());
                }
            }
        }
        if let Some(api) = experimental.get("clash_api") {
            let api = api.as_object().ok_or("clash_api must be an object")?;
            for key in api.keys() {
                if !matches!(key.as_str(), "external_controller" | "secret") {
                    return Err(format!("clash_api.{key} is not allowed"));
                }
            }
            let controller = api
                .get("external_controller")
                .and_then(|v| v.as_str())
                .ok_or("clash_api.external_controller is required")?;
            if !controller.starts_with("127.0.0.1:") {
                return Err("clash_api.external_controller must bind 127.0.0.1".into());
            }
            let secret = api.get("secret").and_then(|v| v.as_str()).unwrap_or("");
            if secret.is_empty() {
                return Err("clash_api.secret is required".into());
            }
        }
    }
    let mut dns_tags: BTreeSet<String> = BTreeSet::new();
    if let Some(dns) = obj.get("dns") {
        let dns = dns.as_object().ok_or("dns must be an object")?;
        for key in dns.keys() {
            if !matches!(
                key.as_str(),
                "servers" | "rules" | "final" | "strategy" | "independent_cache"
            ) {
                return Err(format!("dns.{key} is not allowed"));
            }
        }
        if let Some(servers) = dns.get("servers") {
            let servers = servers.as_array().ok_or("dns.servers must be an array")?;
            if servers.is_empty() || servers.len() > 16 {
                return Err("dns.servers count invalid".into());
            }
            for server in servers {
                let server = server.as_object().ok_or("dns server must be an object")?;
                if let Some(tag) = server.get("tag") {
                    let tag = tag.as_str().ok_or("dns.server.tag must be a string")?;
                    if !tag.is_empty() && !dns_tags.insert(tag.to_string()) {
                        return Err(format!("duplicate dns.server.tag: {tag}"));
                    }
                }
            }
            for server in servers {
                let server = server.as_object().ok_or("dns server must be an object")?;
                if server.contains_key("type") {
                    for key in server.keys() {
                        if !matches!(
                            key.as_str(),
                            "tag"
                                | "type"
                                | "server"
                                | "server_port"
                                | "path"
                                | "domain_resolver"
                                | "detour"
                                | "inet4_range"
                                | "inet6_range"
                        ) {
                            return Err(format!("dns.server.{key} is not allowed"));
                        }
                    }
                    let tag = server.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                    if tag.is_empty()
                        || tag.len() > 64
                        || !tag
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    {
                        return Err("dns.server.tag is invalid".into());
                    }
                    let kind = server.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if !matches!(kind, "https" | "tls" | "quic" | "udp" | "fakeip") {
                        return Err("dns.server.type is not allowed".into());
                    }
                    if kind == "fakeip" {
                        if let Some(r4) = server.get("inet4_range").and_then(|v| v.as_str()) {
                            if !is_valid_ip_or_cidr(r4) {
                                return Err("dns.server.inet4_range is not allowed".into());
                            }
                        }
                        if let Some(r6) = server.get("inet6_range").and_then(|v| v.as_str()) {
                            if !is_valid_ip_or_cidr(r6) {
                                return Err("dns.server.inet6_range is not allowed".into());
                            }
                        }
                        continue;
                    }
                    let host = server.get("server").and_then(|v| v.as_str()).unwrap_or("");
                    if !is_valid_dns_host(host) {
                        return Err("dns.server.server is not allowed".into());
                    }
                    if let Some(port) = server.get("server_port") {
                        let port = port
                            .as_u64()
                            .ok_or("dns.server.server_port must be a number")?;
                        if !(1..=65535u64).contains(&port) {
                            return Err("dns.server.server_port out of range".into());
                        }
                    }
                    if let Some(path) = server.get("path") {
                        let path = path.as_str().ok_or("dns.server.path must be a string")?;
                        if path.len() > 256
                            || !path.starts_with('/')
                            || path.contains("..")
                            || !path.chars().all(|c| {
                                c.is_ascii_alphanumeric()
                                    || matches!(c, '.' | '_' | '~' | '%' | '/' | '-')
                            })
                        {
                            return Err("dns.server.path is not allowed".into());
                        }
                    }
                    if let Some(resolver) = server.get("domain_resolver") {
                        let resolver = resolver
                            .as_str()
                            .ok_or("dns.server.domain_resolver must be a string")?;
                        if resolver.is_empty() {
                            return Err("dns.server.domain_resolver is empty".into());
                        }
                        if !dns_tags.contains(resolver) {
                            return Err(format!(
                                "dns.server.domain_resolver references unknown tag: {resolver}"
                            ));
                        }
                    }
                    if let Some(detour) = server.get("detour") {
                        let detour = detour
                            .as_str()
                            .ok_or("dns.server.detour must be a string")?;
                        if detour.is_empty()
                            || detour == "direct-out"
                            || !detour
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                        {
                            return Err("dns.server.detour is not allowed".into());
                        }
                    }
                } else {
                    for key in server.keys() {
                        if !matches!(
                            key.as_str(),
                            "tag" | "address" | "address_resolver" | "strategy" | "detour"
                        ) {
                            return Err(format!("dns.server.{key} is not allowed"));
                        }
                    }
                    let address = server.get("address").and_then(|v| v.as_str()).unwrap_or("");
                    let ip_like = !address.is_empty()
                        && address
                            .chars()
                            .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':');
                    if !(address.starts_with("https://")
                        || address.starts_with("tls://")
                        || address.starts_with("quic://")
                        || address.starts_with("rcode://")
                        || ip_like)
                    {
                        return Err("dns.server.address is not allowed".into());
                    }
                }
            }
        }
    }
    let inbounds = obj
        .get("inbounds")
        .and_then(|v| v.as_array())
        .ok_or("inbounds must be an array")?;
    if inbounds.is_empty() || inbounds.len() > 16 {
        return Err("inbounds count invalid".into());
    }
    for inbound in inbounds {
        let inbound = inbound.as_object().ok_or("inbound must be an object")?;
        let kind = inbound.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match kind {
            "tun" => {
                if inbound.get("interface_name").and_then(|v| v.as_str()) != Some("RoadShield-TUN") {
                    return Err("tun.interface_name must be RoadShield-TUN".into());
                }
                for key in inbound.keys() {
                    if !matches!(
                        key.as_str(),
                        "type"
                            | "tag"
                            | "interface_name"
                            | "address"
                            | "route_address"
                            | "mtu"
                            | "auto_route"
                            | "strict_route"
                            | "stack"
                    ) {
                        return Err(format!("tun.{key} is not allowed"));
                    }
                }
                if let Some(routes) = inbound.get("route_address") {
                    let routes = routes
                        .as_array()
                        .ok_or("tun.route_address must be an array")?;
                    if routes.is_empty() || routes.len() > 32 {
                        return Err("tun.route_address count invalid".into());
                    }
                    for item in routes {
                        let cidr = item
                            .as_str()
                            .ok_or("tun.route_address entry must be a string")?;
                        if !is_valid_ip_or_cidr(cidr) {
                            return Err("tun.route_address contains invalid CIDR".into());
                        }
                    }
                }
            }
            "mixed" => {
                let listen = inbound.get("listen").and_then(|v| v.as_str()).unwrap_or("");
                if !matches!(listen, "0.0.0.0" | "127.0.0.1") {
                    return Err("mixed.listen is not allowed".into());
                }
                if inbound
                    .get("set_system_proxy")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    return Err("mixed.set_system_proxy must be false".into());
                }
                let users = inbound
                    .get("users")
                    .and_then(|v| v.as_array())
                    .ok_or("mixed.users is required")?;
                if users.is_empty() || users.len() > 16 {
                    return Err("mixed.users count invalid".into());
                }
                for user in users {
                    let user = user.as_object().ok_or("mixed user must be an object")?;
                    for key in user.keys() {
                        if !matches!(key.as_str(), "username" | "password") {
                            return Err(format!("mixed user.{key} is not allowed"));
                        }
                    }
                    let name = user.get("username").and_then(|v| v.as_str()).unwrap_or("");
                    let pass = user.get("password").and_then(|v| v.as_str()).unwrap_or("");
                    if name.is_empty() || pass.is_empty() {
                        return Err("mixed user credentials are required".into());
                    }
                }
                for key in inbound.keys() {
                    if !matches!(
                        key.as_str(),
                        "type" | "tag" | "listen" | "listen_port" | "users" | "set_system_proxy"
                    ) {
                        return Err(format!("mixed.{key} is not allowed"));
                    }
                }
            }
            other => return Err(format!("inbound type not allowed: {other}")),
        }
    }
    let outbounds = obj
        .get("outbounds")
        .and_then(|v| v.as_array())
        .ok_or("outbounds must be an array")?;
    if outbounds.is_empty() || outbounds.len() > 128 {
        return Err("outbounds count invalid".into());
    }
    for outbound in outbounds {
        let outbound = outbound.as_object().ok_or("outbound must be an object")?;
        let kind = outbound.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(
            kind,
            "urltest" | "selector" | "wireguard" | "vless" | "hysteria2" | "trojan" | "shadowsocks" | "tuic" | "anytls" | "socks" | "http" | "ssh" | "direct" | "block"
        ) {
            return Err(format!("outbound type not allowed: {kind}"));
        }
    }
    if let Some(endpoints) = obj.get("endpoints") {
        let endpoints = endpoints.as_array().ok_or("endpoints must be an array")?;
        if endpoints.is_empty() || endpoints.len() > 32 {
            return Err("endpoints count invalid".into());
        }
        for endpoint in endpoints {
            let endpoint = endpoint.as_object().ok_or("endpoint must be an object")?;
            if endpoint.get("type").and_then(|v| v.as_str()) != Some("wireguard") {
                return Err("endpoint type not allowed".into());
            }
            for key in endpoint.keys() {
                if !matches!(
                    key.as_str(),
                    "type"
                        | "tag"
                        | "mtu"
                        | "address"
                        | "private_key"
                        | "peers"
                        | "jc"
                        | "jmin"
                        | "jmax"
                        | "s1"
                        | "s2"
                        | "h1"
                        | "h2"
                        | "h3"
                        | "h4"
                ) {
                    return Err(format!("endpoint.{key} is not allowed"));
                }
            }
            let tag = endpoint.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            if tag.is_empty() {
                return Err("endpoint.tag is required".into());
            }
            if let Some(mtu) = endpoint.get("mtu") {
                let mtu = mtu.as_u64().ok_or("endpoint.mtu must be a number")?;
                if !(576..=1500u64).contains(&mtu) {
                    return Err("endpoint.mtu out of range".into());
                }
            }
            let address = endpoint
                .get("address")
                .and_then(|v| v.as_array())
                .ok_or("endpoint.address must be an array")?;
            if address.is_empty()
                || address.len() > 8
                || !address
                    .iter()
                    .all(|v| v.as_str().is_some_and(is_valid_ip_or_cidr))
            {
                return Err("endpoint.address must contain valid IP/CIDR entries".into());
            }
            let private_key = endpoint
                .get("private_key")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if private_key.is_empty() {
                return Err("endpoint.private_key is required".into());
            }
            if !is_valid_wireguard_key(private_key) {
                return Err(
                    "endpoint.private_key must be a 44-character '='-padded base64 key (32 bytes); unpadded keys are rejected"
                        .into(),
                );
            }
            let peers = endpoint
                .get("peers")
                .and_then(|v| v.as_array())
                .ok_or("endpoint.peers must be an array")?;
            if peers.is_empty() || peers.len() > 8 {
                return Err("endpoint.peers count invalid".into());
            }
            for peer in peers {
                let peer = peer.as_object().ok_or("endpoint peer must be an object")?;
                for key in peer.keys() {
                    if !matches!(
                        key.as_str(),
                        "address" | "port" | "public_key" | "allowed_ips" | "reserved"
                    ) {
                        return Err(format!("endpoint peer.{key} is not allowed"));
                    }
                }
                let peer_address = peer.get("address").and_then(|v| v.as_str()).unwrap_or("");
                if peer_address.is_empty() {
                    return Err("endpoint peer.address is required".into());
                }
                if !is_valid_peer_host(peer_address) {
                    return Err("endpoint peer.address is invalid".into());
                }
                let port = peer
                    .get("port")
                    .and_then(|v| v.as_u64())
                    .ok_or("endpoint peer.port is required")?;
                if !(1..=65535u64).contains(&port) {
                    return Err("endpoint peer.port out of range".into());
                }
                let public_key = peer
                    .get("public_key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if public_key.is_empty() {
                    return Err("endpoint peer.public_key is required".into());
                }
                if !is_valid_wireguard_key(public_key) {
                    return Err(
                        "endpoint peer.public_key must be a 44-character '='-padded base64 key (32 bytes); unpadded keys are rejected"
                            .into(),
                    );
                }
                if let Some(allowed_ips) = peer.get("allowed_ips") {
                    let allowed_ips = allowed_ips
                        .as_array()
                        .ok_or("endpoint peer.allowed_ips must be an array")?;
                    if allowed_ips.is_empty()
                        || allowed_ips.len() > 8
                        || !allowed_ips
                            .iter()
                            .all(|v| v.as_str().is_some_and(is_valid_ip_or_cidr))
                    {
                        return Err("endpoint peer.allowed_ips is invalid".into());
                    }
                }
                if let Some(reserved) = peer.get("reserved") {
                    let reserved = reserved
                        .as_array()
                        .ok_or("endpoint peer.reserved must be an array")?;
                    if reserved.len() != 3
                        || !reserved
                            .iter()
                            .all(|v| v.as_u64().map(|n| n <= 255).unwrap_or(false))
                    {
                        return Err("endpoint peer.reserved is invalid".into());
                    }
                }
            }
        }
    }
    let route = obj
        .get("route")
        .and_then(|v| v.as_object())
        .ok_or("route must be an object")?;
    for key in route.keys() {
        if !matches!(
            key.as_str(),
            "auto_detect_interface" | "final" | "rules" | "rule_set" | "default_domain_resolver"
        ) {
            return Err(format!("route.{key} is not allowed"));
        }
    }
    if let Some(resolver) = route.get("default_domain_resolver") {
        let resolver = resolver
            .as_str()
            .ok_or("route.default_domain_resolver must be a string")?;
        if resolver.is_empty() {
            return Err("route.default_domain_resolver is empty".into());
        }
        if !dns_tags.contains(resolver) {
            return Err(format!(
                "route.default_domain_resolver references unknown tag: {resolver}"
            ));
        }
    }
    if let Some(rule_sets) = route.get("rule_set") {
        let rule_sets = rule_sets.as_array().ok_or("route.rule_set must be an array")?;
        if rule_sets.len() > 32 {
            return Err("too many rule_sets".into());
        }
        for rule_set in rule_sets {
            let rule_set = rule_set.as_object().ok_or("rule_set must be an object")?;
            for key in rule_set.keys() {
                if !matches!(key.as_str(), "tag" | "type" | "format" | "path") {
                    return Err(format!("rule_set.{key} is not allowed"));
                }
            }
            if rule_set.get("type").and_then(|v| v.as_str()) != Some("local") {
                return Err("rule_set.type must be local".into());
            }
            if rule_set.get("format").and_then(|v| v.as_str()) != Some("binary") {
                return Err("rule_set.format must be binary".into());
            }
            let path = rule_set.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let file = path
                .strip_prefix("./rules/")
                .ok_or("rule_set.path must be under ./rules/")?;
            if file.is_empty()
                || !file.ends_with(".srs")
                || file.contains('/')
                || file.contains('\\')
                || file.contains("..")
                || !file
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                return Err("rule_set.path is not allowed".into());
            }
            let tag = rule_set.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            if !tag.starts_with("rs-")
                || !tag
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                return Err("rule_set.tag is not allowed".into());
            }
        }
    }
    reject_dangerous_keys(&root)?;
    Ok(())
}

fn reject_dangerous_keys(value: &serde_json::Value) -> Result<(), String> {
    const FORBIDDEN: [&str; 7] = [
        "output",
        "external_ui",
        "exec",
        "script",
        "shell",
        "command",
        "args",
    ];
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                if FORBIDDEN.contains(&key.as_str()) {
                    return Err(format!("forbidden key: {key}"));
                }
                reject_dangerous_keys(child)?;
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                reject_dangerous_keys(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(windows)]
pub fn request_blocking(pipe_name: &str, command: &str) -> std::io::Result<String> {
    use std::io::{BufRead, BufReader, Read, Write};

    fn request_once(pipe_name: &str, command: &str) -> std::io::Result<String> {
        let mut stream = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(pipe_name)?;
        stream.write_all(format!("{command}\n").as_bytes())?;
        stream.flush()?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let read = std::io::Read::take(reader.by_ref(), 64 * 1024);
        BufReader::new(read).read_line(&mut line)?;
        Ok(line.trim().to_string())
    }

    let (tx, rx) = std::sync::mpsc::channel();
    let owned_name = pipe_name.to_string();
    let owned_command = command.to_string();
    std::thread::spawn(move || {
        let result = request_once(&owned_name, &owned_command);
        let _ = tx.send(result);
    });
    match rx.recv_timeout(IO_TIMEOUT) {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "RoadShieldCoreService pipe timeout",
        )),
    }
}

#[cfg(not(windows))]
pub fn request_blocking(_pipe_name: &str, _command: &str) -> std::io::Result<String> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows Named Pipes are only available on Windows",
    ))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn sample_config() -> serde_json::Value {
        serde_json::json!({
            "log": { "level": "info", "timestamp": true },
            "experimental": {
                "cache_file": { "enabled": true, "path": "cache.db", "store_fakeip": false },
                "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "test-secret" }
            },
            "dns": {
                "servers": [
                    { "tag": "dns-bootstrap", "address": "77.88.8.8", "detour": "direct-out" },
                    { "tag": "dns-proxy", "address": "https://1.1.1.1/dns-query", "address_resolver": "dns-bootstrap", "detour": "primary-auto-out" }
                ],
                "rules": [],
                "final": "dns-direct",
                "strategy": "prefer_ipv4",
                "independent_cache": true
            },
            "inbounds": [
                { "type": "tun", "tag": "tun-in", "interface_name": "RoadShield-TUN", "address": ["172.19.0.1/30"], "mtu": 1280, "auto_route": true, "strict_route": true, "stack": "mixed" },
                { "type": "mixed", "tag": "mixed-lan-in", "listen": "0.0.0.0", "listen_port": 10808, "users": [{ "username": "rsuser", "password": "test-pass" }], "set_system_proxy": false }
            ],
            "outbounds": [
                { "type": "selector", "tag": "youtube-out", "outbounds": ["warp-amnezia-out", "direct-out"] },
                { "type": "direct", "tag": "direct-out" }
            ],
            "route": {
                "auto_detect_interface": true,
                "final": "direct-out",
                "rules": [],
                "rule_set": [
                    { "tag": "rs-telegram", "type": "local", "format": "binary", "path": "./rules/rs-telegram.srs" }
                ]
            }
        })
    }

    #[test]
    fn config_validator_accepts_roadshield_schema_and_rejects_dangerous_fields() {
        let valid = sample_config().to_string();
        validate_config_text(&valid).expect("valid config");

        let mut log_output = sample_config();
        log_output["log"]["output"] = serde_json::json!("C:\\Windows\\Temp\\evil.log");
        assert!(validate_config_text(&log_output.to_string()).is_err());

        let mut absolute_cache = sample_config();
        absolute_cache["experimental"]["cache_file"]["path"] =
            serde_json::json!("C:\\Windows\\Temp\\cache.db");
        assert!(validate_config_text(&absolute_cache.to_string()).is_err());

        let mut external_ui = sample_config();
        external_ui["experimental"]["clash_api"]["external_ui"] =
            serde_json::json!("C:\\Windows\\System32");
        assert!(validate_config_text(&external_ui.to_string()).is_err());

        let mut bad_rule = sample_config();
        bad_rule["route"]["rule_set"][0]["path"] = serde_json::json!("./rules/../../evil.srs");
        assert!(validate_config_text(&bad_rule.to_string()).is_err());

        let mut bad_inbound = sample_config();
        bad_inbound["inbounds"][1]["type"] = serde_json::json!("shadowsocks");
        assert!(validate_config_text(&bad_inbound.to_string()).is_err());

        let mut bad_outbound = sample_config();
        bad_outbound["outbounds"][0]["type"] = serde_json::json!("tor");
        assert!(validate_config_text(&bad_outbound.to_string()).is_err());

        let mut system_proxy = sample_config();
        system_proxy["inbounds"][1]["set_system_proxy"] = serde_json::json!(true);
        assert!(validate_config_text(&system_proxy.to_string()).is_err());
    }

    fn sample_runtime_config() -> serde_json::Value {
        serde_json::json!({
            "log": { "level": "info", "timestamp": true },
            "experimental": {
                "cache_file": { "enabled": true, "path": "cache.db", "store_fakeip": false },
                "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "test-secret" }
            },
            "dns": {
                "servers": [
                    {
                        "type": "https",
                        "tag": "dns-proxy",
                        "server": "1.1.1.1",
                        "path": "/dns-query",
                        "domain_resolver": "dns-bootstrap",
                        "detour": "primary-auto-out"
                    },
                    { "type": "udp", "tag": "dns-bootstrap", "server": "77.88.8.8" }
                ],
                "rules": [
                    { "rule_set": ["rs-ads-block"], "action": "predefined", "rcode": "NOERROR" },
                    { "domain_suffix": [".ru"], "server": "dns-bootstrap", "action": "route" }
                ],
                "final": "dns-bootstrap",
                "strategy": "prefer_ipv4"
            },
            "inbounds": [
                { "type": "tun", "tag": "tun-in", "interface_name": "RoadShield-TUN", "address": ["172.19.0.1/30"], "mtu": 1280, "auto_route": true, "strict_route": true, "stack": "mixed" },
                { "type": "mixed", "tag": "mixed-lan-in", "listen": "0.0.0.0", "listen_port": 10808, "users": [{ "username": "rsuser", "password": "test-pass" }], "set_system_proxy": false }
            ],
            "outbounds": [
                { "type": "selector", "tag": "youtube-out", "outbounds": ["warp-amnezia-out", "direct-out"] },
                { "type": "direct", "tag": "direct-out" }
            ],
            "endpoints": [
                {
                    "type": "wireguard",
                    "tag": "warp-amnezia-out",
                    "mtu": 1280,
                    "address": ["172.16.0.2/32", "2606:4700:110:8a36:df92:102a:9602:fa18/128"],
                    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "peers": [
                        {
                            "address": "162.159.192.1",
                            "port": 2408,
                            "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                            "allowed_ips": ["0.0.0.0/0", "::/0"],
                            "reserved": [0, 0, 0]
                        }
                    ],
                    "jc": 4,
                    "jmin": 40,
                    "jmax": 80,
                    "s1": 0,
                    "s2": 0,
                    "h1": 1,
                    "h2": 2,
                    "h3": 3,
                    "h4": 4
                }
            ],
            "route": {
                "auto_detect_interface": true,
                "final": "direct-out",
                "default_domain_resolver": "dns-bootstrap",
                "rules": [],
                "rule_set": [
                    { "tag": "rs-telegram", "type": "local", "format": "binary", "path": "./rules/rs-telegram.srs" }
                ]
            }
        })
    }

    #[test]
    fn config_validator_accepts_current_dns_and_endpoint_schema() {
        let valid = sample_runtime_config().to_string();
        validate_config_text(&valid).expect("current schema config");

        let mut bad_dns_path = sample_runtime_config();
        bad_dns_path["dns"]["servers"][0]["path"] = serde_json::json!("C:\\evil");
        assert!(validate_config_text(&bad_dns_path.to_string()).is_err());

        let mut bad_endpoint_type = sample_runtime_config();
        bad_endpoint_type["endpoints"][0]["type"] = serde_json::json!("tor");
        assert!(validate_config_text(&bad_endpoint_type.to_string()).is_err());

        let mut bad_endpoint_field = sample_runtime_config();
        bad_endpoint_field["endpoints"][0]["output"] = serde_json::json!("C:\\evil");
        assert!(validate_config_text(&bad_endpoint_field.to_string()).is_err());

        let mut bad_peer = sample_runtime_config();
        bad_peer["endpoints"][0]["peers"][0]["port"] = serde_json::json!(70000);
        assert!(validate_config_text(&bad_peer.to_string()).is_err());
    }

    #[test]
    fn config_validator_rejects_invalid_dns_and_endpoint_values() {
        let mut short_private_key = sample_runtime_config();
        short_private_key["endpoints"][0]["private_key"] = serde_json::json!("test-private-key");
        assert!(validate_config_text(&short_private_key.to_string()).is_err());

        let mut unpadded_private_key = sample_runtime_config();
        unpadded_private_key["endpoints"][0]["private_key"] =
            serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert!(validate_config_text(&unpadded_private_key.to_string()).is_err());

        let mut bad_private_key_chars = sample_runtime_config();
        bad_private_key_chars["endpoints"][0]["private_key"] =
            serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!=");
        assert!(validate_config_text(&bad_private_key_chars.to_string()).is_err());

        let mut short_public_key = sample_runtime_config();
        short_public_key["endpoints"][0]["peers"][0]["public_key"] =
            serde_json::json!("test-peer-public-key");
        assert!(validate_config_text(&short_public_key.to_string()).is_err());

        let mut bad_endpoint_address = sample_runtime_config();
        bad_endpoint_address["endpoints"][0]["address"] = serde_json::json!(["evil"]);
        assert!(validate_config_text(&bad_endpoint_address.to_string()).is_err());

        let mut bad_v4_prefix = sample_runtime_config();
        bad_v4_prefix["endpoints"][0]["address"] = serde_json::json!(["172.16.0.2/33"]);
        assert!(validate_config_text(&bad_v4_prefix.to_string()).is_err());

        let mut bad_v6_prefix = sample_runtime_config();
        bad_v6_prefix["endpoints"][0]["address"] =
            serde_json::json!(["2606:4700:110:8a36:df92:102a:9602:fa18/129"]);
        assert!(validate_config_text(&bad_v6_prefix.to_string()).is_err());

        let mut mapped_address = sample_runtime_config();
        mapped_address["endpoints"][0]["address"] = serde_json::json!(["::ffff:172.16.0.2/128"]);
        validate_config_text(&mapped_address.to_string()).expect("IPv4-mapped IPv6 CIDR");

        let mut bad_allowed_ips = sample_runtime_config();
        bad_allowed_ips["endpoints"][0]["peers"][0]["allowed_ips"] =
            serde_json::json!(["0.0.0.0/0", "not-a-cidr"]);
        assert!(validate_config_text(&bad_allowed_ips.to_string()).is_err());

        let mut too_many_allowed_ips = sample_runtime_config();
        too_many_allowed_ips["endpoints"][0]["peers"][0]["allowed_ips"] = serde_json::json!([
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/8",
            "10.0.0.0/8",
            "10.0.0.0/8",
            "10.0.0.0/8",
            "10.0.0.0/8",
            "10.0.0.0/8",
            "10.0.0.0/8"
        ]);
        assert!(validate_config_text(&too_many_allowed_ips.to_string()).is_err());

        let mut bad_peer_address = sample_runtime_config();
        bad_peer_address["endpoints"][0]["peers"][0]["address"] =
            serde_json::json!("162.159.192.1 /evil");
        assert!(validate_config_text(&bad_peer_address.to_string()).is_err());

        let mut unknown_domain_resolver = sample_runtime_config();
        unknown_domain_resolver["dns"]["servers"][0]["domain_resolver"] =
            serde_json::json!("missing-dns");
        assert!(validate_config_text(&unknown_domain_resolver.to_string()).is_err());

        let mut unknown_default_resolver = sample_runtime_config();
        unknown_default_resolver["route"]["default_domain_resolver"] =
            serde_json::json!("missing-dns");
        assert!(validate_config_text(&unknown_default_resolver.to_string()).is_err());

        let mut traversal_path = sample_runtime_config();
        traversal_path["dns"]["servers"][0]["path"] = serde_json::json!("/dns-query/../evil");
        assert!(validate_config_text(&traversal_path.to_string()).is_err());

        let mut space_path = sample_runtime_config();
        space_path["dns"]["servers"][0]["path"] = serde_json::json!("/dns query");
        assert!(validate_config_text(&space_path.to_string()).is_err());

        let mut space_host = sample_runtime_config();
        space_host["dns"]["servers"][0]["server"] = serde_json::json!("1.1.1.1 evil");
        assert!(validate_config_text(&space_host.to_string()).is_err());

        let mut slash_host = sample_runtime_config();
        slash_host["dns"]["servers"][0]["server"] = serde_json::json!("1.1.1.1/evil");
        assert!(validate_config_text(&slash_host.to_string()).is_err());

        let mut bad_dns_tag = sample_runtime_config();
        bad_dns_tag["dns"]["servers"][0]["tag"] = serde_json::json!("dns proxy!");
        assert!(validate_config_text(&bad_dns_tag.to_string()).is_err());

        let mut duplicate_tag = sample_runtime_config();
        duplicate_tag["dns"]["servers"][0]["tag"] = serde_json::json!("dns-bootstrap");
        assert!(validate_config_text(&duplicate_tag.to_string()).is_err());

        let mut direct_detour = sample_runtime_config();
        direct_detour["dns"]["servers"][1]["detour"] = serde_json::json!("direct-out");
        assert!(validate_config_text(&direct_detour.to_string()).is_err());
    }

    #[tokio::test]
    async fn named_pipe_ping_roundtrip() {
        let name = format!(r"\\.\pipe\RoadShieldCoreTest{}", std::process::id());
        let server = PipeService::new(&name);
        let server_task = tokio::spawn(async move {
            let _ = server.accept_once().await;
        });
        let client = PipeService::new(&name);
        let mut response = String::new();
        for _ in 0..40 {
            match client.request("PING").await {
                Ok(value) => {
                    response = value;
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        assert!(response.contains("\"status\":\"ok\""), "unexpected response: {response}");
        let _ = server_task.await;
    }

    #[test]
    fn tunnel_host_reports_status_and_rejects_bad_requests() {
        let host = TunnelHost::new(
            PathBuf::from("missing-sing-box.exe"),
            PathBuf::from("."),
        );
        let status: serde_json::Value =
            serde_json::from_str(&host.handle_command("TUNNEL_STATUS")).expect("status json");
        assert_eq!(status["status"], "ok");
        assert_eq!(status["running"], false);
        let empty: serde_json::Value =
            serde_json::from_str(&host.handle_command("TUNNEL_START\t")).expect("empty json");
        assert_eq!(empty["status"], "error");
        let missing = std::env::temp_dir().join("roadshield-missing-config.json");
        let missing_reply: serde_json::Value = serde_json::from_str(&host.handle_command(&format!(
            "TUNNEL_START\t{}",
            missing.display()
        )))
        .expect("missing json");
        assert_eq!(missing_reply["status"], "error");
        let unknown: serde_json::Value =
            serde_json::from_str(&host.handle_command("NOPE")).expect("unknown json");
        assert_eq!(unknown["status"], "error");
        let stopped: serde_json::Value =
            serde_json::from_str(&host.handle_command("TUNNEL_STOP")).expect("stop json");
        assert_eq!(stopped["status"], "ok");
        assert_eq!(stopped["running"], false);
    }

    #[test]
    fn blocking_client_reports_missing_service() {
        let name = format!(r"\\.\pipe\RoadShieldMissing{}", std::process::id());
        assert!(request_blocking(&name, "PING").is_err());
    }

    #[test]
    fn parse_allowed_sid_accepts_split_combined_and_equals_forms() {
        use std::ffi::OsString;
        let sid = "S-1-5-21-1-2-3-1001";
        assert_eq!(
            parse_allowed_sid(&[
                OsString::from("RoadShieldCoreService"),
                OsString::from("--allowed-sid"),
                OsString::from(sid),
            ]),
            Some(sid.to_string())
        );
        assert_eq!(
            parse_allowed_sid(&[OsString::from(format!("--allowed-sid {sid}"))]),
            Some(sid.to_string())
        );
        assert_eq!(
            parse_allowed_sid(&[OsString::from("RoadShieldCoreService"), OsString::from(format!("--allowed-sid={sid}"))]),
            Some(sid.to_string())
        );
        assert_eq!(
            parse_allowed_sid(&[OsString::from("--allowed-sid")]),
            None
        );
        assert_eq!(parse_allowed_sid(&[]), None);
    }

    #[test]
    fn config_validator_accepts_dot_doq_and_tls_fragment() {
        let test_id = ["00112233", "4455", "6677", "8899", "aabbccddeeff"].join("-");
        let cfg = serde_json::json!({
            "dns": {
                "servers": [
                    { "type": "tls", "tag": "dns-proxy", "server": "dns.quad9.net", "server_port": 853, "domain_resolver": "dns-bootstrap", "detour": "primary-auto-out" },
                    { "type": "quic", "tag": "dns-proxy-fallback", "server": "unfiltered.adguard-dns.com", "server_port": 853, "domain_resolver": "dns-bootstrap", "detour": "primary-auto-out" },
                    { "type": "udp", "tag": "dns-bootstrap", "server": "77.88.8.8" }
                ]
            },
            "inbounds": [
                { "type": "mixed", "tag": "mixed-lan-in", "listen": "127.0.0.1", "listen_port": 10818, "users": [{ "username": "rsuser", "password": "pw" }], "set_system_proxy": false }
            ],
            "outbounds": [
                { "type": "urltest", "tag": "primary-auto-out", "outbounds": ["test-ws"], "url": "https://detectportal.firefox.com/canonical.html" },
                { "type": "vless", "tag": "test-ws", "server": "198.51.100.10", "server_port": 443, "uuid": test_id, "tls": { "enabled": true, "server_name": "example.com", "fragment": true, "fragment_fallback_delay": "500ms" }, "transport": { "type": "ws", "path": "/" } },
                { "type": "direct", "tag": "direct-out" }
            ],
            "route": { "default_domain_resolver": "dns-bootstrap", "final": "direct-out", "rules": [] }
        });
        validate_config_text(&cfg.to_string()).expect("DoT/DoQ and tls.fragment must be accepted");
    }
}
