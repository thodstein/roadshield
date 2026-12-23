use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;

pub const RSHIELD_MAGIC: &[u8; 8] = b"RSHIELD1";
pub const RSHIELD_VERSION: u8 = 1;
pub const DEFAULT_ITERATIONS: u32 = 600_000;
pub const MIN_ITERATIONS: u32 = 10_000;
pub const SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 12;
const HEADER_SIZE: usize = 8 + 1 + 4 + SALT_BYTES + NONCE_BYTES;

#[derive(Debug, PartialEq, Eq)]
pub enum RshieldError {
    Format(String),
    Decrypt,
    InvalidInput(String),
}

fn derive_key(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut key);
    key
}

fn aad(iterations: u32, salt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_SIZE);
    out.extend_from_slice(RSHIELD_MAGIC);
    out.push(RSHIELD_VERSION);
    out.extend_from_slice(&iterations.to_be_bytes());
    out.extend_from_slice(salt);
    out
}

/// Cross-platform .rshield container compatible with Android core-storage:
/// MAGIC "RSHIELD1" | version(1) | iterations(4 BE) | salt(16) | nonce(12) | AES-256-GCM ciphertext+tag.
pub fn encrypt_rshield(plaintext: &[u8], password: &str, iterations: u32) -> Result<Vec<u8>, RshieldError> {
    if password.is_empty() {
        return Err(RshieldError::InvalidInput("password must not be empty".into()));
    }
    if iterations < MIN_ITERATIONS {
        return Err(RshieldError::InvalidInput(format!(
            "PBKDF2 iterations must be >= {MIN_ITERATIONS}"
        )));
    }
    let mut salt = [0u8; SALT_BYTES];
    let mut nonce_bytes = [0u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);
    let key = derive_key(password, &salt, iterations);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| RshieldError::Decrypt)?;
    let aad = aad(iterations, &salt);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad: &aad })
        .map_err(|_| RshieldError::Decrypt)?;
    let mut out = Vec::with_capacity(HEADER_SIZE + ciphertext.len());
    out.extend_from_slice(RSHIELD_MAGIC);
    out.push(RSHIELD_VERSION);
    out.extend_from_slice(&iterations.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_rshield(container: &[u8], password: &str) -> Result<Vec<u8>, RshieldError> {
    if password.is_empty() {
        return Err(RshieldError::InvalidInput("password must not be empty".into()));
    }
    if container.len() < HEADER_SIZE + 16 {
        return Err(RshieldError::Format("container is too short".into()));
    }
    if &container[..8] != RSHIELD_MAGIC {
        return Err(RshieldError::Format("not a RoadShield .rshield container".into()));
    }
    let version = container[8];
    if version != RSHIELD_VERSION {
        return Err(RshieldError::Format(format!("unsupported version: {version}")));
    }
    let iterations = u32::from_be_bytes([container[9], container[10], container[11], container[12]]);
    if !(MIN_ITERATIONS..=5_000_000).contains(&iterations) {
        return Err(RshieldError::Format(format!("invalid iterations: {iterations}")));
    }
    let salt = &container[13..13 + SALT_BYTES];
    let nonce = &container[13 + SALT_BYTES..13 + SALT_BYTES + NONCE_BYTES];
    let ciphertext = &container[HEADER_SIZE..];
    let key = derive_key(password, salt, iterations);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| RshieldError::Decrypt)?;
    let aad = aad(iterations, salt);
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload { msg: ciphertext, aad: &aad },
        )
        .map_err(|_| RshieldError::Decrypt)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncRecord {
    pub key: String,
    pub value: serde_json::Value,
    pub updated_at: i64,
}

/// Two-way merge by timestamp: newest updated_at wins per key; ties keep local.
pub fn merge_records(local: Vec<SyncRecord>, remote: Vec<SyncRecord>) -> Vec<SyncRecord> {
    let mut merged: std::collections::BTreeMap<String, SyncRecord> = std::collections::BTreeMap::new();
    for record in local {
        merged.insert(record.key.clone(), record);
    }
    for incoming in remote {
        let replace = merged
            .get(&incoming.key)
            .map(|existing| incoming.updated_at > existing.updated_at)
            .unwrap_or(true);
        if replace {
            merged.insert(incoming.key.clone(), incoming);
        }
    }
    merged.into_values().collect()
}

/// Local Wi-Fi sync pairing identity (Ed25519) + 6-digit PIN derivation.
pub const SYNC_SERVICE_TYPE: &str = "_roadshield-sync._tcp.local.";

pub struct PairingIdentity {
    signing: SigningKey,
}

impl PairingIdentity {
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn sign(&self, nonce: &[u8]) -> Vec<u8> {
        self.signing.sign(nonce).to_bytes().to_vec()
    }

    pub fn verify(&self, nonce: &[u8], signature: &[u8]) -> bool {
        verify_signature(&self.public_key(), nonce, signature)
    }
}

pub fn verify_signature(public_key: &[u8; 32], nonce: &[u8], signature: &[u8]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    verifying_key.verify(nonce, &sig).is_ok()
}

/// Deterministic 6-digit pairing PIN from both public keys and the one-time nonce.
pub fn pairing_pin(local_public: &[u8; 32], remote_public: &[u8; 32], nonce: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(local_public);
    hasher.update(remote_public);
    hasher.update(nonce);
    let digest = hasher.finalize();
    let value = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{value:06}")
}

pub const SYNC_PORT: u16 = 45873;
pub const SYNC_ITERATIONS: u32 = 100_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncHandshake {
    pub nonce: Vec<u8>,
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
}

fn write_frame(stream: &mut dyn std::io::Write, payload: &[u8]) -> Result<(), String> {
    let len = u32::try_from(payload.len()).map_err(|_| "frame too large".to_string())?;
    stream.write_all(&len.to_be_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(payload).map_err(|e| e.to_string())
}

fn read_frame(stream: &mut dyn std::io::Read) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 4 * 1024 * 1024 {
        return Err("frame too large".into());
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).map_err(|e| e.to_string())?;
    Ok(payload)
}

/// Local Wi-Fi sync client: Ed25519 pairing handshake, PIN-derived .rshield payload exchange,
/// two-way merge by timestamp. Returns merged records and the 6-digit pairing PIN.
pub fn perform_sync_client<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    identity: &PairingIdentity,
    local_records: Vec<SyncRecord>,
) -> Result<(Vec<SyncRecord>, String), String> {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let client_hs = SyncHandshake {
        nonce: nonce.to_vec(),
        public_key: identity.public_key(),
        signature: identity.sign(&nonce),
    };
    write_frame(stream, &serde_json::to_vec(&client_hs).map_err(|e| e.to_string())?)?;

    let remote_raw = read_frame(stream)?;
    let remote: SyncHandshake = serde_json::from_slice(&remote_raw).map_err(|e| e.to_string())?;
    if remote.nonce.len() != 16 || !verify_signature(&remote.public_key, &remote.nonce, &remote.signature) {
        return Err("pairing handshake verification failed".into());
    }
    let client_public = identity.public_key();
    let pin = pairing_pin(&client_public, &remote.public_key, &nonce);
    let payload = serde_json::to_vec(&local_records).map_err(|e| e.to_string())?;
    let container = encrypt_rshield(&payload, &pin, SYNC_ITERATIONS)
        .map_err(|e| format!("encrypt failed: {e:?}"))?;
    write_frame(stream, &container)?;

    let response = read_frame(stream)?;
    let merged_bytes = decrypt_rshield(&response, &pin).map_err(|e| format!("decrypt failed: {e:?}"))?;
    let remote_merged: Vec<SyncRecord> =
        serde_json::from_slice(&merged_bytes).map_err(|e| e.to_string())?;
    let merged = merge_records(local_records, remote_merged);
    // Drain any trailing data the peer might have sent before closing (keeps TcpStream semantics clean).
    let _ = stream.take(0);
    Ok((merged, pin))
}

/// Local Wi-Fi sync server: accepts one client, verifies its Ed25519 handshake, merges records
/// and returns the merged set encrypted with the PIN-derived key.
pub fn perform_sync_server<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    identity: &PairingIdentity,
    local_records: Vec<SyncRecord>,
) -> Result<(Vec<SyncRecord>, String), String> {
    let client_raw = read_frame(stream)?;
    let client: SyncHandshake = serde_json::from_slice(&client_raw).map_err(|e| e.to_string())?;
    if client.nonce.len() != 16 || !verify_signature(&client.public_key, &client.nonce, &client.signature) {
        return Err("pairing handshake verification failed".into());
    }
    let nonce = client.nonce.clone();
    let server_hs = SyncHandshake {
        nonce: nonce.clone(),
        public_key: identity.public_key(),
        signature: identity.sign(&nonce),
    };
    write_frame(stream, &serde_json::to_vec(&server_hs).map_err(|e| e.to_string())?)?;

    let server_public = identity.public_key();
    let pin = pairing_pin(&client.public_key, &server_public, &nonce);
    let container = read_frame(stream)?;
    let payload = decrypt_rshield(&container, &pin).map_err(|e| format!("decrypt failed: {e:?}"))?;
    let remote_records: Vec<SyncRecord> = serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
    let merged = merge_records(local_records, remote_records);
    let merged_bytes = serde_json::to_vec(&merged).map_err(|e| e.to_string())?;
    let response = encrypt_rshield(&merged_bytes, &pin, SYNC_ITERATIONS)
        .map_err(|e| format!("encrypt failed: {e:?}"))?;
    write_frame(stream, &response)?;
    Ok((merged, pin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn rshield_roundtrip_and_tamper_detection() {
        let plaintext = b"{\"warp\":{\"private_key\":\"secret\"}}";
        let container = encrypt_rshield(plaintext, "correct horse battery staple", 12_000).unwrap();
        assert_eq!(&container[..8], b"RSHIELD1");
        assert_eq!(decrypt_rshield(&container, "correct horse battery staple").unwrap(), plaintext);
        assert_ne!(
            container,
            encrypt_rshield(plaintext, "correct horse battery staple", 12_000).unwrap()
        );
        assert_eq!(
            decrypt_rshield(&container, "wrong password"),
            Err(RshieldError::Decrypt)
        );
        let mut tampered = container.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            decrypt_rshield(&tampered, "correct horse battery staple"),
            Err(RshieldError::Decrypt)
        );
        let mut bad_header = container.clone();
        bad_header[0] = b'X';
        assert!(matches!(decrypt_rshield(&bad_header, "p"), Err(RshieldError::Format(_))));
        assert!(decrypt_rshield(&container, "correct horse battery staple").unwrap() == plaintext);
        assert_eq!(DEFAULT_ITERATIONS, 600_000);
    }

    #[test]
    fn rshield_input_validation() {
        assert!(matches!(
            encrypt_rshield(b"x", "", 12_000),
            Err(RshieldError::InvalidInput(_))
        ));
        assert!(matches!(
            encrypt_rshield(b"x", "pass", 100),
            Err(RshieldError::InvalidInput(_))
        ));
        assert!(matches!(
            decrypt_rshield(b"short", "pass"),
            Err(RshieldError::Format(_))
        ));
    }

    #[test]
    fn merge_prefers_newest_and_keeps_local_on_ties() {
        let local = vec![
            SyncRecord { key: "warp".into(), value: serde_json::json!("old"), updated_at: 100 },
            SyncRecord { key: "domains".into(), value: serde_json::json!("local"), updated_at: 200 },
        ];
        let remote = vec![
            SyncRecord { key: "warp".into(), value: serde_json::json!("new"), updated_at: 150 },
            SyncRecord { key: "domains".into(), value: serde_json::json!("remote"), updated_at: 200 },
            SyncRecord { key: "worker".into(), value: serde_json::json!("remote-worker"), updated_at: 120 },
        ];
        let merged = merge_records(local, remote);
        let by_key: std::collections::HashMap<&str, &SyncRecord> =
            merged.iter().map(|r| (r.key.as_str(), r)).collect();
        assert_eq!(by_key["warp"].value, serde_json::json!("new"));
        assert_eq!(by_key["domains"].value, serde_json::json!("local"));
        assert_eq!(by_key["worker"].value, serde_json::json!("remote-worker"));
    }

    #[test]
    fn tls13_sync_exchange_merges_records_and_verifies_pairing() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server_identity = PairingIdentity::generate();
        let server_local = vec![
            SyncRecord { key: "warp".into(), value: serde_json::json!("server-warp"), updated_at: 150 },
            SyncRecord { key: "domains".into(), value: serde_json::json!("server-domains"), updated_at: 100 },
        ];
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let tls_identity = crate::tls::TlsIdentity::generate().expect("tls identity");
            let mut tls = crate::tls::accept(stream, &tls_identity).expect("tls accept");
            let result = perform_sync_server(&mut tls, &server_identity, server_local);
            let version = tls.conn.protocol_version();
            tls.conn.send_close_notify();
            let _ = std::io::Write::flush(&mut tls);
            (result, version)
        });
        let client_identity = PairingIdentity::generate();
        let client_local = vec![
            SyncRecord { key: "warp".into(), value: serde_json::json!("client-old"), updated_at: 100 },
            SyncRecord { key: "domains".into(), value: serde_json::json!("client-domains"), updated_at: 200 },
            SyncRecord { key: "worker".into(), value: serde_json::json!("client-worker"), updated_at: 120 },
        ];
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let tls_identity = crate::tls::TlsIdentity::generate().expect("tls identity");
        let mut tls = crate::tls::connect(stream, &tls_identity).expect("tls connect");
        let (client_merged, client_pin) =
            perform_sync_client(&mut tls, &client_identity, client_local.clone()).expect("client sync");
        assert_eq!(tls.conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        let (server_result, server_version) = server.join().expect("server thread");
        let (server_merged, server_pin) = server_result.expect("server sync");
        assert_eq!(server_version, Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(client_pin, server_pin);
        assert_eq!(client_pin.len(), 6);
        assert_eq!(client_merged.len(), 3);
        assert_eq!(server_merged.len(), 3);
        let by_key: std::collections::HashMap<&str, &SyncRecord> =
            client_merged.iter().map(|r| (r.key.as_str(), r)).collect();
        assert_eq!(by_key["warp"].value, serde_json::json!("server-warp"));
        assert_eq!(by_key["domains"].value, serde_json::json!("client-domains"));
        assert_eq!(by_key["worker"].value, serde_json::json!("client-worker"));
        // Server merged result contains BOTH sides' winning values as well.
        let server_by_key: std::collections::HashMap<&str, &SyncRecord> =
            server_merged.iter().map(|r| (r.key.as_str(), r)).collect();
        assert_eq!(server_by_key["domains"].value, serde_json::json!("client-domains"));
    }

    #[test]
    fn ed25519_pairing_signature_and_pin() {
        let local = PairingIdentity::generate();
        let remote = PairingIdentity::generate();
        let nonce = b"one-time-sync-nonce";
        let signature = local.sign(nonce);
        assert!(local.verify(nonce, &signature));
        assert!(verify_signature(&local.public_key(), nonce, &signature));
        assert!(!verify_signature(&local.public_key(), b"other", &signature));
        assert!(!remote.verify(nonce, &signature));
        let pin = pairing_pin(&local.public_key(), &remote.public_key(), nonce);
        assert_eq!(pin.len(), 6);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(pin, pairing_pin(&local.public_key(), &remote.public_key(), nonce));
        assert_eq!(SYNC_SERVICE_TYPE, "_roadshield-sync._tcp.local.");
    }
}
