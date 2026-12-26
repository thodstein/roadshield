use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

pub const KV_DESKTOP_MANIFEST_URL: &str =
    "https://roadshield-updates.roadshield-worker.workers.dev/updates/desktop-latest.json";
pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/thodstein/roadshield/releases/latest";
const MAX_INSTALLER_BYTES: u64 = 157_286_400; // 150 MiB

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DesktopUpdateManifest {
    pub version: String,
    #[serde(alias = "setup_url")]
    pub setup_url: String,
    pub sha256: String,
    #[serde(alias = "size_bytes")]
    pub size_bytes: u64,
    #[serde(default)]
    pub notes: String,
    #[serde(default, alias = "published_at")]
    pub published_at: String,
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(c), Some(n)) => n > c,
        _ => false,
    }
}

pub fn parse_and_validate_manifest(raw: &str) -> Result<DesktopUpdateManifest, String> {
    let manifest: DesktopUpdateManifest =
        serde_json::from_str(raw).map_err(|e| format!("Некорректный манифест обновления: {e}"))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

pub fn validate_manifest(manifest: &DesktopUpdateManifest) -> Result<(), String> {
    if parse_semver(&manifest.version).is_none() {
        return Err("Некорректный формат версии в манифесте".into());
    }
    if !manifest.setup_url.starts_with("https://") {
        return Err("URL установщика должен использовать HTTPS".into());
    }
    let sha_ok = manifest.sha256.len() == 64
        && manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit());
    if !sha_ok {
        return Err("Некорректный SHA-256 в манифесте обновления".into());
    }
    if manifest.size_bytes == 0 || manifest.size_bytes > MAX_INSTALLER_BYTES {
        return Err("Недопустимый размер установщика в манифесте".into());
    }
    Ok(())
}

pub fn parse_github_release_manifest(raw: &str) -> Result<DesktopUpdateManifest, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Ошибка ответа GitHub Releases: {e}"))?;
    let tag = value
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "В релизе GitHub отсутствует tag_name".to_string())?;
    let version = tag.trim().trim_start_matches('v').trim_start_matches('V').to_string();
    let notes = value
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .take(800)
        .collect::<String>();
    let published_at = value
        .get("published_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let assets = value
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "В релизе GitHub нет артефактов".to_string())?;
    let asset = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(|v| v.as_str())
                .map(|n| n.ends_with("_x64-setup.exe"))
                .unwrap_or(false)
        })
        .ok_or_else(|| "В релизе GitHub не найден *_x64-setup.exe".to_string())?;
    let setup_url = asset
        .get("browser_download_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let size_bytes = asset.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    let digest_raw = asset.get("digest").and_then(|v| v.as_str()).unwrap_or("");
    let sha256 = digest_raw
        .strip_prefix("sha256:")
        .unwrap_or(digest_raw)
        .to_ascii_lowercase();
    let manifest = DesktopUpdateManifest {
        version,
        setup_url,
        sha256,
        size_bytes,
        notes,
        published_at,
    };
    validate_manifest(&manifest)?;
    Ok(manifest)
}

fn http_agent(timeout_secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("RoadShield-Desktop/1.6.0")
        .build()
}

pub fn check_update(current_version: &str) -> Result<Option<DesktopUpdateManifest>, String> {
    let agent = http_agent(8);
    let kv_result = agent
        .get(KV_DESKTOP_MANIFEST_URL)
        .call()
        .ok()
        .and_then(|resp| resp.into_string().ok())
        .and_then(|body| parse_and_validate_manifest(&body).ok());

    let manifest = match kv_result {
        Some(m) => m,
        None => {
            let resp = agent
                .get(GITHUB_LATEST_RELEASE_URL)
                .set("Accept", "application/vnd.github+json")
                .call()
                .map_err(|e| format!("Не удалось проверить обновления: {e}"))?;
            let body = resp.into_string().map_err(|e| e.to_string())?;
            parse_github_release_manifest(&body)?
        }
    };

    if is_newer_version(current_version, &manifest.version) {
        Ok(Some(manifest))
    } else {
        Ok(None)
    }
}

pub fn verify_sha256_bytes(bytes: &[u8], expected_hex: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    actual.eq_ignore_ascii_case(expected_hex.trim())
}

fn installer_path_for(version: &str) -> Result<PathBuf, String> {
    let safe_ver: String = version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    if safe_ver.is_empty() {
        return Err("Некорректная версия для имени файла установщика".into());
    }
    Ok(std::env::temp_dir().join(format!("RoadShield-setup-{safe_ver}.exe")))
}

pub fn download_and_launch_installer(manifest: &DesktopUpdateManifest) -> Result<String, String> {
    validate_manifest(manifest)?;
    let agent = http_agent(120);
    let resp = agent
        .get(&manifest.setup_url)
        .call()
        .map_err(|e| format!("Ошибка загрузки установщика: {e}"))?;
    let mut bytes = Vec::with_capacity(manifest.size_bytes.min(MAX_INSTALLER_BYTES) as usize);
    resp.into_reader()
        .take(MAX_INSTALLER_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Ошибка чтения установщика: {e}"))?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_INSTALLER_BYTES {
        return Err("Размер загруженного файла превышает допустимый лимит".into());
    }
    if bytes.len() as u64 != manifest.size_bytes {
        return Err(format!(
            "Размер файла не совпадает: получено {} Б, ожидалось {} Б",
            bytes.len(),
            manifest.size_bytes
        ));
    }
    if !verify_sha256_bytes(&bytes, &manifest.sha256) {
        return Err("Контрольная сумма SHA-256 установщика не совпадает".into());
    }
    let path = installer_path_for(&manifest.version)?;
    std::fs::write(&path, &bytes).map_err(|e| format!("Не удалось сохранить установщик: {e}"))?;

    #[cfg(windows)]
    {
        std::process::Command::new(&path)
            .spawn()
            .map_err(|e| format!("Не удалось запустить установщик: {e}"))?;
    }
    Ok(format!(
        "Установщик v{} проверен по SHA-256 и запущен: {}",
        manifest.version,
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sha() -> String {
        "a".repeat(64)
    }

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("1.4.2", "1.5.0"));
        assert!(is_newer_version("1.4.2", "v1.4.3"));
        assert!(!is_newer_version("1.5.0", "1.5.0"));
        assert!(!is_newer_version("1.5.0", "1.4.9"));
        assert!(!is_newer_version("invalid", "1.5.0"));
    }

    #[test]
    fn manifest_validation_rejects_http_bad_sha_and_oversize() {
        let valid = serde_json::json!({
            "version": "1.5.0",
            "setupUrl": "https://github.com/thodstein/roadshield/releases/download/v1.5.0/RoadShield_1.5.0_x64-setup.exe",
            "sha256": sample_sha(),
            "sizeBytes": 22_000_000u64,
            "notes": "v1.5.0 release",
            "publishedAt": "2026-12-26T00:00:00Z"
        })
        .to_string();
        assert!(parse_and_validate_manifest(&valid).is_ok());

        let http_bad = valid.replace("https://", "http://");
        assert!(parse_and_validate_manifest(&http_bad).is_err());

        let sha_bad = valid.replace(&sample_sha(), "deadbeef");
        assert!(parse_and_validate_manifest(&sha_bad).is_err());

        let size_bad = valid.replace("22000000", "200000000");
        assert!(parse_and_validate_manifest(&size_bad).is_err());
    }

    #[test]
    fn parses_github_release_asset_digest() {
        let sha = "b".repeat(64);
        let payload = serde_json::json!({
            "tag_name": "v1.5.0",
            "body": "Notes here",
            "published_at": "2026-12-26T12:00:00Z",
            "assets": [
                {"name": "roadshield-release.apk", "browser_download_url": "https://example.com/a.apk", "size": 1000, "digest": format!("sha256:{sha}")},
                {"name": "RoadShield_1.5.0_x64-setup.exe", "browser_download_url": "https://example.com/RoadShield_1.5.0_x64-setup.exe", "size": 25_000_000, "digest": format!("sha256:{sha}")}
            ]
        })
        .to_string();
        let parsed = parse_github_release_manifest(&payload).expect("valid release");
        assert_eq!(parsed.version, "1.5.0");
        assert_eq!(parsed.sha256, sha);
        assert_eq!(parsed.size_bytes, 25_000_000);
    }

    #[test]
    fn verify_sha256_matches_known_payload() {
        let data = b"roadshield-update";
        let expected: String = Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(verify_sha256_bytes(data, &expected));
        assert!(!verify_sha256_bytes(b"tampered", &expected));
    }
}
