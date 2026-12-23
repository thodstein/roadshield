use serde::{Deserialize, Serialize};

const REFERENCE_PAC: &str = include_str!("../../../docs/reference/roadshield-v1.2.1-proxy.pac");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PacConfig {
    pub phone_ip: String,
    pub proxy_port: u16,
    pub full_tunnel_mode: bool,
    pub ai_geo_leak_guard: bool,
    pub youtube_proxy_enabled: bool,
    pub custom_proxy_domains: Vec<String>,
}

impl Default for PacConfig {
    fn default() -> Self {
        Self {
            phone_ip: "192.168.43.1".into(),
            proxy_port: 10808,
            full_tunnel_mode: false,
            ai_geo_leak_guard: true,
            youtube_proxy_enabled: true,
            custom_proxy_domains: vec![],
        }
    }
}

fn is_valid_ipv4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.chars().all(|c| c.is_ascii_digit())
                && part.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
        })
}

fn is_valid_domain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
        && !value.starts_with('.')
        && !value.starts_with('-')
        && !value.ends_with('.')
        && !value.ends_with('-')
        && !value.contains("..")
}

fn escape_js(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"").replace(['\r', '\n'], "")
}

/// Generates the dynamic proxy.pac from the canonical RoadShield v1.2.1 reference template.
pub fn generate_pac(cfg: &PacConfig) -> Result<String, String> {
    if !is_valid_ipv4(&cfg.phone_ip) {
        return Err("phone_ip must be a valid IPv4 address".into());
    }
    if cfg.proxy_port == 0 {
        return Err("proxy_port is invalid".into());
    }
    for domain in &cfg.custom_proxy_domains {
        if !is_valid_domain(&domain.to_ascii_lowercase()) {
            return Err(format!("invalid custom proxy domain: {domain}"));
        }
    }
    let domains: Vec<String> = cfg
        .custom_proxy_domains
        .iter()
        .map(|d| format!("\"{}\"", escape_js(&d.to_ascii_lowercase())))
        .collect();

    let mut out = REFERENCE_PAC.to_string();
    let replacements = [
        (
            "var PHONE_IP = \"192.168.43.1\";",
            format!("var PHONE_IP = \"{}\";", escape_js(&cfg.phone_ip)),
        ),
        (
            "var PROXY_PORT = 10808;",
            format!("var PROXY_PORT = {};", cfg.proxy_port),
        ),
        (
            "var FULL_TUNNEL_MODE = false;",
            format!("var FULL_TUNNEL_MODE = {};", cfg.full_tunnel_mode),
        ),
        (
            "var AI_GEO_LEAK_GUARD = true;",
            format!("var AI_GEO_LEAK_GUARD = {};", cfg.ai_geo_leak_guard),
        ),
        (
            "var YOUTUBE_PROXY_ENABLED = true;",
            format!("var YOUTUBE_PROXY_ENABLED = {};", cfg.youtube_proxy_enabled),
        ),
        (
            "var CUSTOM_PROXY_DOMAINS = [];",
            format!("var CUSTOM_PROXY_DOMAINS = [{}];", domains.join(", ")),
        ),
    ];
    for (target, replacement) in replacements {
        if !out.contains(target) {
            return Err(format!("PAC template is missing marker: {target}"));
        }
        out = out.replace(target, &replacement);
    }
    Ok(out)
}

/// One-line PowerShell command compatible with scripts/roadshield-windows-proxy.ps1.
pub fn windows_proxy_command(phone_ip: &str, proxy_port: u16, pac_port: u16, user: &str, pass: &str) -> String {
    let candidate = phone_ip.trim();
    let phone_ip = if candidate.parse::<std::net::Ipv4Addr>().is_ok() {
        candidate
    } else {
        "192.168.43.1"
    };
    let quote = |value: &str| format!("'{}'", value.replace('\'', "''"));
    format!(
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\roadshield-windows-proxy.ps1 -PhoneIp {phone_ip} -ProxyPort {proxy_port} -PacPort {pac_port} -User {} -Pass {} -Mode Pac",
        quote(user),
        quote(pass)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalize(text: &str) -> String {
        text.replace("\r\n", "\n").trim_end().to_string()
    }

    #[test]
    fn default_config_matches_reference_pac() {
        let generated = generate_pac(&PacConfig::default()).expect("pac");
        assert_eq!(normalize(&generated), normalize(REFERENCE_PAC));
    }

    #[test]
    fn pac_has_no_dns_resolve_and_keeps_fail_closed_guard() {
        let pac = generate_pac(&PacConfig {
            full_tunnel_mode: true,
            custom_proxy_domains: vec!["api.example.org".into()],
            ..PacConfig::default()
        })
        .expect("pac");
        let code_without_comments: String = pac
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!code_without_comments.contains("dnsResolve("));
        assert!(pac.contains("return AI_GEO_LEAK_GUARD ? HTTP_AND_SOCKS_STRICT : HTTP_AND_SOCKS_FALLBACK;"));
        assert!(pac.contains("var CUSTOM_PROXY_DOMAINS = [\"api.example.org\"];"));
        assert!(pac.contains("var FULL_TUNNEL_MODE = true;"));
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        assert!(generate_pac(&PacConfig { phone_ip: "999.1.1.1".into(), ..PacConfig::default() }).is_err());
        assert!(generate_pac(&PacConfig { custom_proxy_domains: vec!["evil.com\"; return \"DIRECT\"; //".into()], ..PacConfig::default() }).is_err());
        assert!(generate_pac(&PacConfig { proxy_port: 0, ..PacConfig::default() }).is_err());
    }

    #[test]
    fn windows_command_is_single_line_and_escaped() {
        let cmd = windows_proxy_command("192.168.43.1", 10808, 10809, "rsuser", "p'ass");
        assert!(!cmd.contains('\n'));
        assert!(cmd.contains("-PhoneIp 192.168.43.1"));
        assert!(cmd.contains("-Pass 'p''ass'"));
        assert!(cmd.ends_with("-Mode Pac"));
    }
}
