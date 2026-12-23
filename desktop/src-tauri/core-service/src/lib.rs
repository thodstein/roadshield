//! RoadShieldCoreService IPC over Windows Named Pipes (ТЗ §11.1).
//! The pipe server is intended to run inside the elevated Windows service; the Tauri UI
//! talks to it through `PipeService::request`.

#[cfg(windows)]
mod imp {
    use super::TunnelHost;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
            }
        }

        pub async fn request(&self, command: &str) -> std::io::Result<String> {
            let client = ClientOptions::new().open(&self.pipe_name)?;
            let (reader, mut writer) = tokio::io::split(client);
            let mut reader = BufReader::new(reader);
            writer.write_all(format!("{command}\n").as_bytes()).await?;
            writer.flush().await?;
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            Ok(line.trim().to_string())
        }
    }

    /// Creates the pipe with an explicit DACL so an unelevated interactive user can talk to
    /// RoadShieldCoreService (LocalSystem default DACL would deny access), while remote clients
    /// remain rejected and only SYSTEM/Administrators get full control.
    fn create_server(pipe_name: &str) -> std::io::Result<NamedPipeServer> {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

        let sddl: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"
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
            return options.create(pipe_name);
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

    async fn handle(pipe: NamedPipeServer, host: Option<&TunnelHost>) -> std::io::Result<()> {
        let (reader, mut writer) = tokio::io::split(pipe);
        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        let read = reader.read_line(&mut line).await?;
        let request = line.trim().to_string();
        let response = if read == 0 {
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
        writer.write_all(response.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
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

/// Process host owned by RoadShieldCoreService: starts/stops sing-box (TUN/wintun requires
/// elevation) on request from the unprivileged Tauri UI over the Named Pipe.
pub struct TunnelHost {
    sing_box: std::path::PathBuf,
    workdir: std::path::PathBuf,
    child: std::sync::Mutex<Option<(std::process::Child, std::time::Instant)>>,
}

impl TunnelHost {
    pub fn new(sing_box: std::path::PathBuf, workdir: std::path::PathBuf) -> Self {
        Self {
            sing_box,
            workdir,
            child: std::sync::Mutex::new(None),
        }
    }

    pub fn from_service_exe() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(std::path::Path::to_path_buf))
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let sing_box = std::env::var("ROADSHIELD_SINGBOX_PATH")
            .ok()
            .map(std::path::PathBuf::from)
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

    fn reap_locked(slot: &mut Option<(std::process::Child, std::time::Instant)>) -> bool {
        let exited = match slot.as_mut() {
            Some((child, _)) => !matches!(child.try_wait(), Ok(None)),
            None => false,
        };
        if exited {
            *slot = None;
        }
        slot.is_some()
    }

    fn status_json(&self) -> serde_json::Value {
        let mut guard = match self.child.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return serde_json::json!({
                    "status": "error",
                    "message": "tunnel state lock poisoned"
                })
            }
        };
        let running = Self::reap_locked(&mut guard);
        let (pid, uptime_seconds) = match guard.as_ref() {
            Some((child, started)) => (Some(child.id()), started.elapsed().as_secs()),
            None => (None, 0),
        };
        serde_json::json!({
            "status": "ok",
            "running": running,
            "pid": pid,
            "uptime_seconds": uptime_seconds,
            "core": self.sing_box.display().to_string(),
        })
    }

    fn start_json(&self, config_path: &str) -> serde_json::Value {
        let config_path = config_path.trim();
        if config_path.is_empty()
            || config_path.contains('\t')
            || config_path.contains('\r')
            || config_path.contains('\n')
        {
            return serde_json::json!({"status": "error", "message": "invalid config path"});
        }
        let config = std::path::Path::new(config_path);
        if !config.is_file() {
            return serde_json::json!({
                "status": "error",
                "message": format!("config file not found: {config_path}"),
            });
        }
        if !self.sing_box.is_file() {
            return serde_json::json!({
                "status": "error",
                "message": format!("sing-box.exe not found: {}", self.sing_box.display()),
            });
        }
        let mut guard = match self.child.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return serde_json::json!({
                    "status": "error",
                    "message": "tunnel state lock poisoned"
                })
            }
        };
        if Self::reap_locked(&mut guard) {
            let pid = guard.as_ref().map(|(child, _)| child.id());
            return serde_json::json!({
                "status": "ok",
                "running": true,
                "already_running": true,
                "pid": pid,
            });
        }
        match std::process::Command::new(&self.sing_box)
            .arg("run")
            .arg("-D")
            .arg(&self.workdir)
            .arg("-c")
            .arg(config)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(child) => {
                let pid = child.id();
                *guard = Some((child, std::time::Instant::now()));
                serde_json::json!({"status": "ok", "running": true, "pid": pid})
            }
            Err(err) => serde_json::json!({
                "status": "error",
                "message": format!("sing-box spawn failed: {err}"),
            }),
        }
    }

    fn stop_json(&self) -> serde_json::Value {
        let mut guard = match self.child.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return serde_json::json!({
                    "status": "error",
                    "message": "tunnel state lock poisoned"
                })
            }
        };
        let stopped = match guard.take() {
            Some((mut child, _)) => {
                let _ = child.kill();
                let _ = child.wait();
                true
            }
            None => false,
        };
        serde_json::json!({"status": "ok", "stopped": stopped, "running": false})
    }

    pub fn handle_command(&self, command: &str) -> String {
        let trimmed = command.trim();
        let value = if trimmed == "TUNNEL_STATUS" {
            self.status_json()
        } else if trimmed == "TUNNEL_STOP" {
            self.stop_json()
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

#[cfg(windows)]
pub fn request_blocking(pipe_name: &str, command: &str) -> std::io::Result<String> {
    use std::io::{BufRead, BufReader, Write};
    let mut stream = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pipe_name)?;
    stream.write_all(format!("{command}\n").as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line.trim().to_string())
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
    use std::time::Duration;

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
            std::path::PathBuf::from("missing-sing-box.exe"),
            std::path::PathBuf::from("."),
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
}
