//! Local HTTP server for the dynamic Desktop proxy.pac (127.0.0.1:10809/proxy.pac).

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_CONCURRENT_REQUESTS: usize = 32;

pub fn spawn(
    port: u16,
    provider: impl Fn() -> String + Send + Sync + 'static,
) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let bound = listener.local_addr()?.port();
    let provider: Arc<dyn Fn() -> String + Send + Sync> = Arc::new(provider);
    let active = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if active.load(Ordering::SeqCst) >= MAX_CONCURRENT_REQUESTS {
                continue;
            }
            active.fetch_add(1, Ordering::SeqCst);
            let provider = Arc::clone(&provider);
            let active = Arc::clone(&active);
            std::thread::spawn(move || {
                let _ = handle(stream, provider.as_ref());
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(bound)
}

fn handle(stream: TcpStream, provider: &(dyn Fn() -> String + Send + Sync)) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut headers = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        headers += 1;
        if headers > 64 {
            break;
        }
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return respond(stream, 400, "Bad Request", "text/plain", b"Bad Request", false, "");
    }
    let method = parts[0].to_uppercase();
    if method != "GET" && method != "HEAD" {
        return respond(
            stream,
            405,
            "Method Not Allowed",
            "text/plain",
            b"Method Not Allowed",
            false,
            "Allow: GET, HEAD\r\n",
        );
    }
    let path = parts[1].split('?').next().unwrap_or("");
    if path != "/proxy.pac" {
        return respond(stream, 404, "Not Found", "text/plain", b"Not Found", method == "HEAD", "");
    }
    let body = provider();
    respond(
        stream,
        200,
        "OK",
        "application/x-ns-proxy-autoconfig",
        body.as_bytes(),
        method == "HEAD",
        "Cache-Control: no-store\r\n",
    )
}

fn respond(
    mut stream: TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    extra_headers: &str,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if !head_only {
        stream.write_all(body)?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn serves_pac_and_rejects_other_paths_and_methods() {
        let port = spawn(0, || "var PHONE_IP = \"127.0.0.1\";".to_string()).expect("spawn");
        let get = |request: &str| -> String {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
            stream.write_all(request.as_bytes()).expect("write");
            let mut response = String::new();
            stream.read_to_string(&mut response).expect("read");
            response
        };
        let ok = get("GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
        assert!(ok.contains("application/x-ns-proxy-autoconfig"));
        assert!(ok.ends_with("var PHONE_IP = \"127.0.0.1\";"));
        let head = get("HEAD /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(!head.contains("var PHONE_IP"));
        let missing = get("GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"));
        let post = get("POST /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        assert!(post.starts_with("HTTP/1.1 405 Method Not Allowed"));
    }
}
