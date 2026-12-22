//! RoadShieldCoreService IPC over Windows Named Pipes (ТЗ §11.1).
//! The pipe server is intended to run inside the elevated Windows service; the Tauri UI
//! talks to it through `PipeService::request`.

#[cfg(windows)]
mod imp {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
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
            let server = ServerOptions::new().create(&self.pipe_name)?;
            server.connect().await?;
            handle(server).await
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

    async fn handle(mut pipe: NamedPipeServer) -> std::io::Result<()> {
        let mut buffer = [0u8; 512];
        let read = pipe.read(&mut buffer).await?;
        let request = String::from_utf8_lossy(&buffer[..read]).trim().to_string();
        let response = match request.as_str() {
            "PING" => r#"{"status":"ok","service":"RoadShieldCoreService"}"#.to_string(),
            other => format!(
                r#"{{"status":"error","message":"unknown command: {}"}}"#,
                other.replace('"', "'")
            ),
        };
        pipe.write_all(response.as_bytes()).await?;
        pipe.write_all(b"\n").await?;
        pipe.flush().await?;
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
}
