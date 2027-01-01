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

pub const ANTIGRAVITY_API_URL: &str = "https://antigravity-unleash.goog/";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SiteTroubleshootResult {
    pub domain: String,
    pub direct_status: Option<u16>,
    pub direct_latency_ms: i64,
    pub direct_error: Option<String>,
    pub proxy_status: Option<u16>,
    pub proxy_latency_ms: i64,
    pub proxy_error: Option<String>,
    pub routed_outbound: String,
    pub verdict: String,
    pub suggestion: String,
}

fn probe_url_status(agent: &ureq::Agent, url: &str) -> (Option<u16>, i64, bool, Option<String>) {
    let started = Instant::now();
    let result = agent.get(url).call();
    let latency = started.elapsed().as_millis() as i64;
    match result {
        Ok(response) => {
            let code = response.status();
            let challenge = response
                .header("cf-mitigated")
                .map(|v| v.eq_ignore_ascii_case("challenge"))
                .unwrap_or(false);
            (Some(code), latency, challenge, None)
        }
        Err(ureq::Error::Status(code, response)) => {
            let challenge = response
                .header("cf-mitigated")
                .map(|v| v.eq_ignore_ascii_case("challenge"))
                .unwrap_or(false);
            (Some(code), latency, challenge, None)
        }
        Err(ureq::Error::Transport(transport)) => {
            (None, latency, false, Some(transport.to_string()))
        }
    }
}

/// Diagnoses why a domain may fail or hang by comparing direct vs tunneled HTTP responses.
pub fn diagnose_site(
    raw_domain: &str,
    routed_outbound: &str,
    proxy_port: Option<u16>,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
) -> SiteTroubleshootResult {
    let trimmed = raw_domain.trim().to_ascii_lowercase();
    let domain = trimmed
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();
    let url = format!("https://{domain}/");
    let direct_agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(3))
        .timeout(Duration::from_secs(6))
        .user_agent("RoadShield-Desktop/2.5.0")
        .build();
    let (d_code, d_lat, _d_ch, d_err) = probe_url_status(&direct_agent, &url);
    let (p_code, p_lat, p_err) = if let Some(port) = proxy_port {
        match build_agent(port, proxy_user, proxy_pass) {
            Ok(agent) => {
                let (c, l, _ch, e) = probe_url_status(&agent, &url);
                (c, l, e)
            }
            Err(e) => (None, -1, Some(e)),
        }
    } else {
        (None, -1, Some("VPN отключён".into()))
    };
    let ok_code = |c: Option<u16>| matches!(c, Some(200 | 301 | 302 | 401 | 404));
    let d_ok = ok_code(d_code);
    let p_ok = ok_code(p_code);
    let (verdict, suggestion) = if proxy_port.is_none() && !d_ok {
        (
            "Сайт не открывается напрямую",
            format!("Подключите VPN и добавьте {domain} в прокси"),
        )
    } else if p_ok && !d_ok && routed_outbound == "direct-out" {
        (
            "Заблокирован напрямую, через VPN работает",
            format!("Добавьте {domain} в туннель (+ В туннель)"),
        )
    } else if !p_ok && d_ok && routed_outbound != "direct-out" {
        (
            "Напрямую OK, через VPN ошибка",
            format!("Добавьте {domain} в Direct или смените узел"),
        )
    } else if !p_ok && !d_ok && proxy_port.is_some() {
        (
            "Не отвечает ни напрямую, ни через VPN",
            "Смените узел, попробуйте MTU 1280, IPv4-only и блок QUIC".into(),
        )
    } else if p_ok && p_lat > 1800 {
        (
            "Медленно через VPN",
            "Попробуйте сменить узел, включить блок QUIC или DNS Smart DoT".into(),
        )
    } else if p_ok {
        (
            "Через VPN открывается",
            "Если висит в браузере — включите блок QUIC и MTU 1280".into(),
        )
    } else {
        (
            "Напрямую открывается",
            "Проверьте QUIC/IPv6 или поддомены API в сниффере".into(),
        )
    };
    SiteTroubleshootResult {
        domain,
        direct_status: d_code,
        direct_latency_ms: d_lat,
        direct_error: d_err,
        proxy_status: p_code,
        proxy_latency_ms: p_lat,
        proxy_error: p_err,
        routed_outbound: routed_outbound.to_string(),
        verdict: verdict.to_string(),
        suggestion,
    }
}

pub const SLOW_LATENCY_MS: i64 = 1500;

pub fn classify(
    service: &str,
    http_status: Option<u16>,
    latency_ms: i64,
    challenge: bool,
    error: Option<&str>,
) -> HealthItem {
    let (status, detail) = match (error, http_status) {
        (Some(err), _) => (HealthStatus::Red, format!("ошибка сети: {err}")),
        (None, Some(code)) if code == 403 || code == 451 => {
            (HealthStatus::Red, format!("HTTP {code} (геоблок/бан IP)"))
        }
        (None, Some(code)) if latency_ms > SLOW_LATENCY_MS => (
            HealthStatus::Yellow,
            format!("высокая задержка {latency_ms} мс (HTTP {code})"),
        ),
        (None, Some(_)) if challenge => (HealthStatus::Yellow, "Cloudflare Challenge".to_string()),
        (None, Some(code)) if matches!(code, 200 | 301 | 302 | 401) => {
            (HealthStatus::Green, format!("HTTP {code}, {latency_ms} мс"))
        }
        (None, Some(code)) => (
            HealthStatus::Yellow,
            format!("подозрительный статус HTTP {code}"),
        ),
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

fn build_agent(
    proxy_port: u16,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
) -> Result<ureq::Agent, String> {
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
        .user_agent("RoadShield-Desktop/2.1.0")
        .build())
}

/// Parallel Traffic Light check through the local sing-box mixed port (127.0.0.1:10808).
pub fn check_services(proxy_user: Option<&str>, proxy_pass: Option<&str>) -> Vec<HealthItem> {
    check_services_on_port(10808, proxy_user, proxy_pass)
}

/// Parallel Traffic Light check through a specific local sing-box mixed port.
pub fn check_services_on_port(
    proxy_port: u16,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
) -> Vec<HealthItem> {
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
                let (code, latency, challenge, err) = probe_url_status(&agent, &url);
                let mut item = classify(&service, code, latency, challenge, err.as_deref());
                if service == "Antigravity" && item.status == "GREEN" {
                    let (api_code, _api_lat, api_ch, api_err) = probe_url_status(&agent, ANTIGRAVITY_API_URL);
                    let api_item = classify("Antigravity API", api_code, 0, api_ch, api_err.as_deref());
                    if api_item.status != "GREEN" {
                        item.status = "YELLOW".into();
                        item.detail = format!(
                            "Лендинг OK ({latency} мс), API Antigravity недоступен — включите Google Auth / проверьте маршрут"
                        );
                    } else {
                        item.detail = format!("Веб + API OK, {latency} мс");
                    }
                }
                item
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
        assert_eq!(
            classify("Claude", Some(200), 120, false, None).status,
            "GREEN"
        );
        assert_eq!(
            classify("Claude", Some(401), 120, false, None).status,
            "GREEN"
        );
        assert_eq!(
            classify("Claude", Some(302), 120, false, None).status,
            "GREEN"
        );
        assert_eq!(
            classify("Claude", Some(200), 1501, false, None).status,
            "YELLOW"
        );
        assert_eq!(
            classify("Claude", Some(503), 100, true, None).status,
            "YELLOW"
        );
        assert_eq!(
            classify("Claude", Some(403), 100, false, None).status,
            "RED"
        );
        assert_eq!(
            classify("Claude", Some(451), 100, false, None).status,
            "RED"
        );
        assert_eq!(
            classify("Telegram", None, 100, false, Some("timeout")).status,
            "RED"
        );
        assert_eq!(
            classify("ChatGPT", Some(503), 100, false, None).status,
            "YELLOW"
        );
    }

    #[test]
    fn unreachable_proxy_reports_red_for_all_services() {
        // Use a freshly released ephemeral port so the test never depends on third-party
        // proxies that may occupy the default 10808 port on the developer machine.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral");
        let closed_port = listener.local_addr().expect("local addr").port();
        drop(listener);
        let results = check_services_on_port(closed_port, Some("rsuser"), Some("wrong-password"));
        assert_eq!(results.len(), 8);
        assert!(results.iter().all(|item| item.status == "RED"));
    }
}
