use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum HealthStatus {
    Green,
    Yellow,
    Red,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthItem {
    pub service: String,
    pub status: String,
    pub latency_ms: i64,
    pub http_status: Option<u16>,
    pub detail: String,
}

pub const TARGETS: [(&str, &str); 8] = [
    ("Telegram", "https://telegram.org/"),
    ("Gemini", "https://gemini.google.com/"),
    ("Antigravity", "https://antigravity.google/"),
    ("ChatGPT", "https://chatgpt.com/"),
    ("Claude", "https://claude.ai/"),
    ("Hugging Face", "https://huggingface.co/"),
    ("Perplexity", "https://www.perplexity.ai/"),
    ("Discord", "https://discord.com/"),
];

pub const SLOW_LATENCY_MS: i64 = 1500;

pub fn classify(
    service: &str,
    http_status: Option<u16>,
    latency_ms: i64,
    challenge: bool,
    error: Option<&str>,
) -> HealthItem {
    let (status, detail) = match (error, http_status) {
        (Some(err), _) => (
            HealthStatus::Red,
            format!("ошибка сети: {err}"),
        ),
        (None, Some(code)) if code == 403 || code == 451 => (
            HealthStatus::Red,
            format!("HTTP {code} (геоблок/бан IP)"),
        ),
        (None, Some(code)) if latency_ms > SLOW_LATENCY_MS => (
            HealthStatus::Yellow,
            format!("высокая задержка {latency_ms} мс (HTTP {code})"),
        ),
        (None, Some(_)) if challenge => (HealthStatus::Yellow, "Cloudflare Challenge".to_string()),
        (None, Some(code)) if matches!(code, 200 | 301 | 302 | 401) => (
            HealthStatus::Green,
            format!("HTTP {code}, {latency_ms} мс"),
        ),
        (None, Some(code)) => (HealthStatus::Yellow, format!("подозрительный статус HTTP {code}")),
        (None, None) => (HealthStatus::Red, "нет ответа".to_string()),
    };
    HealthItem {
        service: service.to_string(),
        status: match status {
            HealthStatus::Green => "GREEN",
            HealthStatus::Yellow => "YELLOW",
            HealthStatus::Red => "RED",
        }
        .to_string(),
        latency_ms,
        http_status,
        detail,
    }
}

fn build_agent(proxy_port: u16, proxy_user: Option<&str>, proxy_pass: Option<&str>) -> Result<ureq::Agent, String> {
    let proxy_url = match (proxy_user, proxy_pass) {
        (Some(user), Some(pass)) if !user.is_empty() && !pass.is_empty() => {
            format!("http://{user}:{pass}@127.0.0.1:{proxy_port}")
        }
        _ => format!("http://127.0.0.1:{proxy_port}"),
    };
    let proxy = ureq::Proxy::new(&proxy_url).map_err(|e| format!("invalid proxy url: {e}"))?;
    Ok(ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout_connect(Duration::from_secs(3))
        .timeout(Duration::from_secs(8))
        .user_agent("RoadShield-Desktop/1.4.1")
        .build())
}

/// Parallel Traffic Light check through the local sing-box mixed port (127.0.0.1:10808).
pub fn check_services(proxy_user: Option<&str>, proxy_pass: Option<&str>) -> Vec<HealthItem> {
    check_services_on_port(10808, proxy_user, proxy_pass)
}

/// Parallel Traffic Light check through a specific local sing-box mixed port.
pub fn check_services_on_port(proxy_port: u16, proxy_user: Option<&str>, proxy_pass: Option<&str>) -> Vec<HealthItem> {
    let agent = match build_agent(proxy_port, proxy_user, proxy_pass) {
        Ok(agent) => agent,
        Err(err) => {
            return TARGETS
                .iter()
                .map(|(service, _)| classify(service, None, -1, false, Some(&err)))
                .collect()
        }
    };
    let handles: Vec<_> = TARGETS
        .iter()
        .map(|(service, url)| {
            let agent = agent.clone();
            let service = service.to_string();
            let url = url.to_string();
            std::thread::spawn(move || {
                let started = Instant::now();
                let result = agent.get(&url).call();
                let latency = started.elapsed().as_millis() as i64;
                match result {
                    Ok(response) => {
                        let code = response.status();
                        let challenge = response
                            .header("cf-mitigated")
                            .map(|v| v.eq_ignore_ascii_case("challenge"))
                            .unwrap_or(false);
                        classify(&service, Some(code), latency, challenge, None)
                    }
                    Err(ureq::Error::Status(code, response)) => {
                        let challenge = response
                            .header("cf-mitigated")
                            .map(|v| v.eq_ignore_ascii_case("challenge"))
                            .unwrap_or(false);
                        classify(&service, Some(code), latency, challenge, None)
                    }
                    Err(ureq::Error::Transport(transport)) => {
                        classify(&service, None, latency, false, Some(&transport.to_string()))
                    }
                }
            })
        })
        .collect();
    handles
        .into_iter()
        .map(|handle| {
            handle.join().unwrap_or_else(|_| HealthItem {
                service: "unknown".into(),
                status: "RED".into(),
                latency_ms: -1,
                http_status: None,
                detail: "health check thread panicked".into(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_matches_tz() {
        assert_eq!(classify("Claude", Some(200), 120, false, None).status, "GREEN");
        assert_eq!(classify("Claude", Some(401), 120, false, None).status, "GREEN");
        assert_eq!(classify("Claude", Some(302), 120, false, None).status, "GREEN");
        assert_eq!(classify("Claude", Some(200), 1501, false, None).status, "YELLOW");
        assert_eq!(classify("Claude", Some(503), 100, true, None).status, "YELLOW");
        assert_eq!(classify("Claude", Some(403), 100, false, None).status, "RED");
        assert_eq!(classify("Claude", Some(451), 100, false, None).status, "RED");
        assert_eq!(classify("Telegram", None, 100, false, Some("timeout")).status, "RED");
        assert_eq!(classify("ChatGPT", Some(503), 100, false, None).status, "YELLOW");
    }

    #[test]
    fn unreachable_proxy_reports_red_for_all_services() {
        let results = check_services(Some("rsuser"), Some("wrong-password"));
        assert_eq!(results.len(), 8);
        assert!(results.iter().all(|item| item.status == "RED"));
    }
}
