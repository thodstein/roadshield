//! Persistent sync device identity and trusted peer pinning, stored as DPAPI-protected JSON
//! (`%APPDATA%\RoadShield\sync-state.dpapi`) next to the profile.

use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SYNC_STATE_VERSION: u8 = 1;
const STATE_FILE_NAME: &str = "sync-state.dpapi";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedSyncPeer {
    pub ed25519_public_key_b64: String,
    pub tls_cert_sha256_b64: String,
    pub paired_at_epoch_sec: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncDeviceState {
    pub version: u8,
    pub ed25519_seed_b64: String,
    pub tls_cert_der_b64: String,
    pub tls_key_pkcs8_b64: String,
    pub trusted_peer: Option<TrustedSyncPeer>,
}

pub fn default_state_path() -> PathBuf {
    crate::app_data_dir().join(STATE_FILE_NAME)
}

pub fn encode_b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn decode_b64_exact<const N: usize>(encoded: &str, name: &str) -> Result<[u8; N], String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| format!("{name}: invalid base64: {e}"))?;
    let len = raw.len();
    raw.try_into()
        .map_err(|_| format!("{name}: expected {N} bytes, got {len}"))
}

fn decode_b64_non_empty(encoded: &str, name: &str) -> Result<Vec<u8>, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| format!("{name}: invalid base64: {e}"))?;
    if raw.is_empty() {
        return Err(format!("{name}: must not be empty"));
    }
    Ok(raw)
}

fn validate_state(state: &SyncDeviceState) -> Result<(), String> {
    if state.version != SYNC_STATE_VERSION {
        return Err(format!("unsupported version: {}", state.version));
    }
    decode_b64_exact::<32>(&state.ed25519_seed_b64, "ed25519_seed")?;
    let cert_der = decode_b64_non_empty(&state.tls_cert_der_b64, "tls_cert_der")?;
    let key_pkcs8_der = decode_b64_non_empty(&state.tls_key_pkcs8_b64, "tls_key_pkcs8")?;
    crate::tls::TlsIdentity::from_der(cert_der, key_pkcs8_der)
        .map_err(|e| format!("tls identity: {e}"))?;
    if let Some(peer) = &state.trusted_peer {
        decode_b64_exact::<32>(
            &peer.ed25519_public_key_b64,
            "trusted_peer.ed25519_public_key",
        )?;
        decode_b64_exact::<32>(&peer.tls_cert_sha256_b64, "trusted_peer.tls_cert_sha256")?;
    }
    Ok(())
}

pub fn ed25519_seed(state: &SyncDeviceState) -> Result<[u8; 32], String> {
    decode_b64_exact::<32>(&state.ed25519_seed_b64, "ed25519_seed")
}

pub fn tls_identity(state: &SyncDeviceState) -> Result<crate::tls::TlsIdentity, String> {
    let cert_der = decode_b64_non_empty(&state.tls_cert_der_b64, "tls_cert_der")?;
    let key_pkcs8_der = decode_b64_non_empty(&state.tls_key_pkcs8_b64, "tls_key_pkcs8")?;
    crate::tls::TlsIdentity::from_der(cert_der, key_pkcs8_der)
}

/// Decodes the pinned Ed25519 public key and leaf certificate SHA-256 of the trusted peer.
pub fn trusted_peer_pins(
    state: &SyncDeviceState,
) -> Result<Option<([u8; 32], [u8; 32])>, String> {
    match &state.trusted_peer {
        None => Ok(None),
        Some(peer) => Ok(Some((
            decode_b64_exact::<32>(
                &peer.ed25519_public_key_b64,
                "trusted_peer.ed25519_public_key",
            )?,
            decode_b64_exact::<32>(&peer.tls_cert_sha256_b64, "trusted_peer.tls_cert_sha256")?,
        ))),
    }
}

fn generate_state() -> Result<SyncDeviceState, String> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let tls_identity = crate::tls::TlsIdentity::generate()?;
    let (cert_der, key_pkcs8_der) = tls_identity.to_der();
    Ok(SyncDeviceState {
        version: SYNC_STATE_VERSION,
        ed25519_seed_b64: encode_b64(&seed),
        tls_cert_der_b64: encode_b64(&cert_der),
        tls_key_pkcs8_b64: encode_b64(&key_pkcs8_der),
        trusted_peer: None,
    })
}

/// Loads the DPAPI-protected state. Missing file means "not initialized" (`Ok(None)`);
/// corrupted or unsupported content is an error and is never silently regenerated.
pub fn load(path: &Path) -> Result<Option<SyncDeviceState>, String> {
    let protected = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("sync state read failed: {err}")),
    };
    let encoded = crate::platform::unprotect_secret_base64(protected.trim())
        .map_err(|e| format!("sync state is corrupted: DPAPI: {e}"))?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| format!("sync state is corrupted: base64 payload: {e}"))?;
    let json =
        String::from_utf8(raw).map_err(|e| format!("sync state is corrupted: UTF-8: {e}"))?;
    let state: SyncDeviceState =
        serde_json::from_str(&json).map_err(|e| format!("sync state is corrupted: JSON: {e}"))?;
    validate_state(&state).map_err(|e| format!("sync state is corrupted: {e}"))?;
    Ok(Some(state))
}

pub fn save(path: &Path, state: &SyncDeviceState) -> Result<(), String> {
    validate_state(state).map_err(|e| format!("invalid sync state: {e}"))?;
    let json = serde_json::to_string(state).map_err(|e| format!("serialize sync state: {e}"))?;
    let encoded = encode_b64(json.as_bytes());
    let protected = crate::platform::protect_secret_base64(&encoded)?;
    let parent = path
        .parent()
        .ok_or_else(|| "invalid sync state path".to_string())?;
    std::fs::create_dir_all(parent).map_err(|e| format!("sync state directory: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "invalid sync state file name".to_string())?;
    let temp = parent.join(format!(".{file_name}.tmp"));
    std::fs::write(&temp, protected).map_err(|e| format!("sync state write: {e}"))?;
    if let Err(err) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("sync state replace: {err}"));
    }
    Ok(())
}

pub fn ensure_identity(path: &Path) -> Result<SyncDeviceState, String> {
    if let Some(state) = load(path)? {
        return Ok(state);
    }
    let state = generate_state()?;
    save(path, &state)?;
    Ok(state)
}

/// Stores (or refreshes) the trusted peer pins. Re-confirming the same peer preserves
/// `paired_at_epoch_sec`; a different peer receives the new pairing timestamp.
pub fn remember_peer(
    path: &Path,
    state: &mut SyncDeviceState,
    peer_public_key: [u8; 32],
    peer_tls_cert_sha256: [u8; 32],
    now_epoch_sec: i64,
) -> Result<(), String> {
    validate_state(state).map_err(|e| format!("invalid sync state: {e}"))?;
    let peer_public_key_b64 = encode_b64(&peer_public_key);
    let peer_tls_cert_sha256_b64 = encode_b64(&peer_tls_cert_sha256);
    let paired_at_epoch_sec = match &state.trusted_peer {
        Some(existing)
            if existing.ed25519_public_key_b64 == peer_public_key_b64
                && existing.tls_cert_sha256_b64 == peer_tls_cert_sha256_b64 =>
        {
            existing.paired_at_epoch_sec
        }
        _ => now_epoch_sec,
    };
    state.trusted_peer = Some(TrustedSyncPeer {
        ed25519_public_key_b64: peer_public_key_b64,
        tls_cert_sha256_b64: peer_tls_cert_sha256_b64,
        paired_at_epoch_sec,
    });
    save(path, state)
}

/// Drops the trusted peer and rotates the local Ed25519 seed + TLS certificate/key.
pub fn forget_peer(path: &Path, state: &mut SyncDeviceState) -> Result<(), String> {
    let rotated = generate_state()?;
    *state = rotated;
    save(path, state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rand::RngCore;

    #[test]
    fn base64_encoding_roundtrip_and_length_checks() {
        let value = [0xABu8; 32];
        let encoded = encode_b64(&value);
        assert_eq!(decode_b64_exact::<32>(&encoded, "key").unwrap(), value);
        assert!(decode_b64_exact::<16>(&encoded, "key").is_err());
        assert!(decode_b64_exact::<32>("not-base64!!", "key").is_err());
        let zeros = [0u8; 32];
        assert_eq!(
            decode_b64_exact::<32>(&encode_b64(&zeros), "key").unwrap(),
            zeros
        );
    }

    #[test]
    fn load_returns_none_when_state_file_is_missing() {
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        let path = std::env::temp_dir().join(format!(
            "roadshield-missing-sync-state-{}-{:016x}",
            std::process::id(),
            u64::from_be_bytes(nonce)
        ));
        assert!(load(&path).expect("missing state must not fail").is_none());
    }

    #[test]
    fn validate_rejects_malformed_state_and_pins_decode() {
        let identity = crate::tls::TlsIdentity::generate().expect("tls identity");
        let (cert, key) = identity.to_der();
        let valid = SyncDeviceState {
            version: SYNC_STATE_VERSION,
            ed25519_seed_b64: encode_b64(&[5u8; 32]),
            tls_cert_der_b64: encode_b64(&cert),
            tls_key_pkcs8_b64: encode_b64(&key),
            trusted_peer: Some(TrustedSyncPeer {
                ed25519_public_key_b64: encode_b64(&[6u8; 32]),
                tls_cert_sha256_b64: encode_b64(&[7u8; 32]),
                paired_at_epoch_sec: 42,
            }),
        };
        assert!(validate_state(&valid).is_ok());
        assert_eq!(ed25519_seed(&valid).expect("seed"), [5u8; 32]);
        assert_eq!(
            trusted_peer_pins(&valid).expect("pins"),
            Some(([6u8; 32], [7u8; 32]))
        );
        assert!(tls_identity(&valid).is_ok());

        let mut wrong_version = valid.clone();
        wrong_version.version = 2;
        assert!(validate_state(&wrong_version).is_err());

        let mut short_seed = valid.clone();
        short_seed.ed25519_seed_b64 = encode_b64(&[0u8; 31]);
        assert!(validate_state(&short_seed).is_err());

        let mut empty_cert = valid.clone();
        empty_cert.tls_cert_der_b64 = String::new();
        assert!(validate_state(&empty_cert).is_err());

        let mut empty_key = valid.clone();
        empty_key.tls_key_pkcs8_b64 = String::new();
        assert!(validate_state(&empty_key).is_err());

        let mut bad_peer = valid.clone();
        if let Some(peer) = bad_peer.trusted_peer.as_mut() {
            peer.tls_cert_sha256_b64 = encode_b64(&[0u8; 16]);
        }
        assert!(validate_state(&bad_peer).is_err());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use base64::Engine;
    use rand::rngs::OsRng;
    use rand::RngCore;
    use std::path::{Path, PathBuf};

    struct TempStateDir {
        path: PathBuf,
    }

    impl TempStateDir {
        fn new(label: &str) -> Self {
            let nonce = OsRng.next_u64();
            let path = std::env::temp_dir().join(format!(
                "roadshield-sync-state-{}-{label}-{nonce:016x}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp state dir");
            Self { path }
        }

        fn state_file(&self) -> PathBuf {
            self.path.join(STATE_FILE_NAME)
        }
    }

    impl Drop for TempStateDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn write_protected(path: &Path, plaintext: &[u8]) {
        let encoded = encode_b64(plaintext);
        let protected =
            crate::platform::protect_secret_base64(&encoded).expect("protect test state");
        std::fs::write(path, protected).expect("write protected test state");
    }

    #[test]
    fn ensure_identity_creates_and_load_roundtrip() {
        let dir = TempStateDir::new("roundtrip");
        let path = dir.state_file();
        assert!(load(&path).expect("load missing").is_none());

        let state = ensure_identity(&path).expect("ensure identity");
        assert_eq!(state.version, SYNC_STATE_VERSION);
        assert!(state.trusted_peer.is_none());
        assert_eq!(ed25519_seed(&state).expect("seed").len(), 32);
        assert!(tls_identity(&state).is_ok());
        assert_ne!(state.ed25519_seed_b64, state.tls_key_pkcs8_b64);

        let loaded = load(&path).expect("load state").expect("state exists");
        assert_eq!(loaded.version, state.version);
        assert_eq!(loaded.ed25519_seed_b64, state.ed25519_seed_b64);
        assert_eq!(loaded.tls_cert_der_b64, state.tls_cert_der_b64);
        assert_eq!(loaded.tls_key_pkcs8_b64, state.tls_key_pkcs8_b64);
        assert!(loaded.trusted_peer.is_none());

        let again = ensure_identity(&path).expect("ensure identity again");
        assert_eq!(again.ed25519_seed_b64, state.ed25519_seed_b64);
        assert_eq!(again.tls_cert_der_b64, state.tls_cert_der_b64);
        assert_eq!(again.tls_key_pkcs8_b64, state.tls_key_pkcs8_b64);
    }

    #[test]
    fn remember_peer_preserves_timestamp_and_forget_rotates_identity() {
        let dir = TempStateDir::new("forget");
        let path = dir.state_file();
        let mut state = ensure_identity(&path).expect("ensure identity");
        let first_seed = state.ed25519_seed_b64.clone();
        let first_cert = state.tls_cert_der_b64.clone();
        let first_key = state.tls_key_pkcs8_b64.clone();
        let peer_public_key = [7u8; 32];
        let peer_tls_sha = [9u8; 32];

        remember_peer(
            &path,
            &mut state,
            peer_public_key,
            peer_tls_sha,
            1_700_000_000,
        )
        .expect("remember peer");
        let loaded = load(&path).expect("load").expect("state");
        let trusted = loaded.trusted_peer.as_ref().expect("trusted peer");
        assert_eq!(
            trusted.ed25519_public_key_b64,
            encode_b64(&peer_public_key)
        );
        assert_eq!(trusted.tls_cert_sha256_b64, encode_b64(&peer_tls_sha));
        assert_eq!(trusted.paired_at_epoch_sec, 1_700_000_000);
        assert_eq!(
            trusted_peer_pins(&loaded).expect("pins"),
            Some((peer_public_key, peer_tls_sha))
        );

        remember_peer(
            &path,
            &mut state,
            peer_public_key,
            peer_tls_sha,
            1_800_000_000,
        )
        .expect("remember same peer");
        assert_eq!(
            state
                .trusted_peer
                .as_ref()
                .expect("trusted")
                .paired_at_epoch_sec,
            1_700_000_000
        );

        forget_peer(&path, &mut state).expect("forget peer");
        assert!(state.trusted_peer.is_none());
        assert_ne!(state.ed25519_seed_b64, first_seed);
        assert_ne!(state.tls_cert_der_b64, first_cert);
        assert_ne!(state.tls_key_pkcs8_b64, first_key);
        let rotated = load(&path).expect("load").expect("state");
        assert!(rotated.trusted_peer.is_none());
        assert_eq!(rotated.ed25519_seed_b64, state.ed25519_seed_b64);
        assert_eq!(rotated.tls_cert_der_b64, state.tls_cert_der_b64);
        assert_eq!(rotated.tls_key_pkcs8_b64, state.tls_key_pkcs8_b64);
        assert_ne!(
            ed25519_seed(&rotated).expect("rotated seed"),
            decode_b64_exact::<32>(&first_seed, "first seed").expect("first seed decode")
        );
    }

    #[test]
    fn load_rejects_corrupted_json_and_invalid_fields() {
        let dir = TempStateDir::new("corrupt-json");
        let path = dir.state_file();
        write_protected(&path, b"{not-json");
        let err = load(&path).expect_err("corrupted JSON must fail");
        assert!(err.starts_with("sync state is corrupted:"), "{err}");
        assert!(
            ensure_identity(&path).is_err(),
            "corrupted state must not be silently regenerated"
        );

        let dir = TempStateDir::new("corrupt-fields");
        let path = dir.state_file();
        ensure_identity(&path).expect("ensure identity");
        let valid: serde_json::Value = {
            let loaded = load(&path).expect("load").expect("state");
            serde_json::to_value(&loaded).expect("state json")
        };

        let mut wrong_version = valid.clone();
        wrong_version["version"] = serde_json::json!(2);
        write_protected(
            &path,
            serde_json::to_string(&wrong_version).unwrap().as_bytes(),
        );
        let err = load(&path).expect_err("unsupported version must fail");
        assert!(err.starts_with("sync state is corrupted:"), "{err}");

        let mut short_seed = valid.clone();
        short_seed["ed25519_seed_b64"] = serde_json::json!(encode_b64(&[1u8; 16]));
        write_protected(
            &path,
            serde_json::to_string(&short_seed).unwrap().as_bytes(),
        );
        let err = load(&path).expect_err("short seed must fail");
        assert!(err.starts_with("sync state is corrupted:"), "{err}");

        let mut empty_key = valid.clone();
        empty_key["tls_key_pkcs8_b64"] = serde_json::json!("");
        write_protected(
            &path,
            serde_json::to_string(&empty_key).unwrap().as_bytes(),
        );
        let err = load(&path).expect_err("empty key must fail");
        assert!(err.starts_with("sync state is corrupted:"), "{err}");

        let mut bad_peer = valid.clone();
        bad_peer["trusted_peer"] = serde_json::json!({
            "ed25519_public_key_b64": encode_b64(&[1u8; 16]),
            "tls_cert_sha256_b64": encode_b64(&[2u8; 32]),
            "paired_at_epoch_sec": 1,
        });
        write_protected(&path, serde_json::to_string(&bad_peer).unwrap().as_bytes());
        let err = load(&path).expect_err("invalid trusted peer must fail");
        assert!(err.starts_with("sync state is corrupted:"), "{err}");
    }

    #[test]
    fn load_rejects_tampered_dpapi_blob_without_regenerating() {
        let dir = TempStateDir::new("tamper");
        let path = dir.state_file();
        ensure_identity(&path).expect("ensure identity");
        let content = std::fs::read_to_string(&path).expect("read state");
        let mut blob = base64::engine::general_purpose::STANDARD
            .decode(content.trim().as_bytes())
            .expect("state is base64 DPAPI blob");
        let last = blob.len() - 1;
        blob[last] ^= 0x55;
        std::fs::write(
            &path,
            base64::engine::general_purpose::STANDARD.encode(blob),
        )
        .expect("write tampered blob");
        let err = load(&path).expect_err("tampered DPAPI blob must fail");
        assert!(err.starts_with("sync state is corrupted:"), "{err}");
        let err = ensure_identity(&path).expect_err("must not regenerate silently");
        assert!(err.starts_with("sync state is corrupted:"), "{err}");
    }
}
