use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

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

/// Local Wi-Fi sync pairing identity (Ed25519) + 6-digit PIN pairing.
pub const SYNC_SERVICE_TYPE: &str = "_roadshield-sync._tcp.local.";
pub const SYNC_PORT: u16 = 45873;
/// PBKDF2 cost for the PIN-authenticated handshake key (matches `.rshield` default).
pub const SYNC_PIN_ITERATIONS: u32 = 600_000;
/// PBKDF2 cost for the payload container; the password is a high-entropy derived key.
pub const SYNC_PAYLOAD_ITERATIONS: u32 = 100_000;
const HANDSHAKE_LABEL: &[u8] = b"roadshield-sync-v1";
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_FUTURE_SKEW_SECS: i64 = 86_400;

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

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.signing.sign(message).to_bytes().to_vec()
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        verify_signature(&self.public_key(), message, signature)
    }
}

pub fn verify_signature(public_key: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    verifying_key.verify(message, &sig).is_ok()
}

/// Generates a one-time 6-digit pairing PIN; the user enters it on the peer device.
pub fn generate_pin() -> String {
    loop {
        let value = OsRng.next_u32();
        if value < 4_294_000_000 {
            return format!("{:06}", value % 1_000_000);
        }
    }
}

pub fn validate_pin(pin: &str) -> Result<(), String> {
    if pin.len() == 6 && pin.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err("PIN должен состоять из 6 цифр".into())
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for index in 0..BLOCK {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&digest);
    result
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

fn transcript(
    nonce_client: &[u8],
    nonce_server: &[u8],
    client_pub: &[u8; 32],
    server_pub: &[u8; 32],
    client_ecdh: &[u8],
    server_ecdh: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        HANDSHAKE_LABEL.len() + nonce_client.len() + nonce_server.len() + 64 + 64,
    );
    out.extend_from_slice(HANDSHAKE_LABEL);
    out.extend_from_slice(nonce_client);
    out.extend_from_slice(nonce_server);
    out.extend_from_slice(client_pub);
    out.extend_from_slice(server_pub);
    out.extend_from_slice(client_ecdh);
    out.extend_from_slice(server_ecdh);
    out
}

fn client_hello_message(
    nonce_client: &[u8],
    client_pub: &[u8; 32],
    client_ecdh: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + nonce_client.len() + 32 + client_ecdh.len());
    out.extend_from_slice(b"client");
    out.extend_from_slice(nonce_client);
    out.extend_from_slice(client_pub);
    out.extend_from_slice(client_ecdh);
    out
}

fn server_hello_message(transcript_bytes: &[u8]) -> Vec<u8> {
    let mut out = b"server".to_vec();
    out.extend_from_slice(transcript_bytes);
    out
}

fn derive_pin_key(pin: &str, transcript_bytes: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(b"roadshield-sync-pin-salt");
    salt_hasher.update(transcript_bytes);
    let salt = salt_hasher.finalize();
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(pin.as_bytes(), &salt, iterations, &mut key);
    key
}

fn proof(key: &[u8; 32], label: &[u8], transcript_bytes: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(label.len() + transcript_bytes.len());
    data.extend_from_slice(label);
    data.extend_from_slice(transcript_bytes);
    hmac_sha256(key, &data).to_vec()
}

fn payload_password(key: &[u8; 32], transcript_bytes: &[u8], shared_secret: &[u8; 32]) -> String {
    use base64::Engine;
    let mut data = Vec::with_capacity(18 + transcript_bytes.len() + 32);
    data.extend_from_slice(b"roadshield-payload");
    data.extend_from_slice(transcript_bytes);
    data.extend_from_slice(shared_secret);
    let derived = hmac_sha256(key, &data);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(derived)
}

fn sanitize_remote_records(records: &mut Vec<SyncRecord>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let max_allowed = now.saturating_add(MAX_FUTURE_SKEW_SECS);
    records.retain(|record| {
        !record.key.trim().is_empty()
            && record.key.len() <= 128
            && record.updated_at <= max_allowed
    });
}

pub fn sanitize_records(records: &mut Vec<SyncRecord>) {
    sanitize_remote_records(records);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncHandshake {
    pub nonce: Vec<u8>,
    pub public_key: [u8; 32],
    pub ecdh_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ServerHandshake {
    nonce: Vec<u8>,
    echo_nonce: Vec<u8>,
    public_key: [u8; 32],
    ecdh_public_key: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ClientProof {
    proof: Vec<u8>,
}

fn write_frame(stream: &mut dyn std::io::Write, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err("frame too large".into());
    }
    let len = u32::try_from(payload.len()).map_err(|_| "frame too large".to_string())?;
    stream.write_all(&len.to_be_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(payload).map_err(|e| e.to_string())
}

const MAX_HANDSHAKE_BYTES: usize = 4096;
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn read_exact_deadline(
    stream: &mut dyn std::io::Read,
    buffer: &mut [u8],
    deadline: Option<std::time::Instant>,
) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        if let Some(deadline) = deadline {
            if std::time::Instant::now() >= deadline {
                return Err("handshake timeout".into());
            }
        }
        match stream.read(&mut buffer[offset..]) {
            Ok(0) => return Err("unexpected end of stream".into()),
            Ok(read) => offset += read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(())
}

fn read_frame(stream: &mut dyn std::io::Read) -> Result<Vec<u8>, String> {
    read_frame_limited(stream, MAX_FRAME_BYTES, None)
}

fn read_frame_limited(
    stream: &mut dyn std::io::Read,
    max_bytes: usize,
    deadline: Option<std::time::Instant>,
) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    read_exact_deadline(stream, &mut len_buf, deadline)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_bytes {
        return Err("frame too large".into());
    }
    let mut payload = vec![0u8; len];
    read_exact_deadline(stream, &mut payload, deadline)?;
    Ok(payload)
}

/// Local Wi-Fi sync client: TLS 1.3 channel, fresh server nonce echo, PIN-authenticated
/// HMAC proof (server proves PIN knowledge before any records are sent), encrypted
/// `.rshield` exchange and two-way merge by timestamp.
pub fn perform_sync_client<S: Read + Write>(
    stream: &mut S,
    identity: &PairingIdentity,
    local_records: Vec<SyncRecord>,
    pin: &str,
) -> Result<(Vec<SyncRecord>, String), String> {
    perform_sync_client_with_iters(
        stream,
        identity,
        local_records,
        pin,
        SYNC_PIN_ITERATIONS,
        SYNC_PAYLOAD_ITERATIONS,
    )
}

pub(crate) fn perform_sync_client_with_iters<S: Read + Write>(
    stream: &mut S,
    identity: &PairingIdentity,
    local_records: Vec<SyncRecord>,
    pin: &str,
    pin_iterations: u32,
    payload_iterations: u32,
) -> Result<(Vec<SyncRecord>, String), String> {
    validate_pin(pin)?;
    let mut local_records = local_records;
    sanitize_remote_records(&mut local_records);
    let handshake_deadline = Some(std::time::Instant::now() + HANDSHAKE_TIMEOUT);
    let mut nonce_client = [0u8; 16];
    OsRng.fill_bytes(&mut nonce_client);
    let client_pub = identity.public_key();
    let client_ecdh_secret = X25519Secret::random_from_rng(OsRng);
    let client_ecdh_public = X25519PublicKey::from(&client_ecdh_secret).to_bytes().to_vec();
    let hello = SyncHandshake {
        nonce: nonce_client.to_vec(),
        public_key: client_pub,
        ecdh_public_key: client_ecdh_public.clone(),
        signature: identity.sign(&client_hello_message(&nonce_client, &client_pub, &client_ecdh_public)),
    };
    write_frame(stream, &serde_json::to_vec(&hello).map_err(|e| e.to_string())?)?;

    let server_raw = read_frame_limited(stream, MAX_HANDSHAKE_BYTES, handshake_deadline)?;
    let server: ServerHandshake = serde_json::from_slice(&server_raw).map_err(|e| e.to_string())?;
    if server.echo_nonce != nonce_client.to_vec() {
        return Err("pairing nonce echo mismatch".into());
    }
    if server.nonce.len() != 16 {
        return Err("invalid server nonce".into());
    }
    if server.public_key == client_pub {
        return Err("reflected pairing key rejected".into());
    }
    let server_ecdh: [u8; 32] = server
        .ecdh_public_key
        .as_slice()
        .try_into()
        .map_err(|_| "invalid server ecdh key".to_string())?;
    if server_ecdh.as_slice() == client_ecdh_public.as_slice() {
        return Err("reflected ecdh key rejected".into());
    }
    let transcript_bytes = transcript(
        &nonce_client,
        &server.nonce,
        &client_pub,
        &server.public_key,
        &client_ecdh_public,
        &server.ecdh_public_key,
    );
    if !verify_signature(
        &server.public_key,
        &server_hello_message(&transcript_bytes),
        &server.signature,
    ) {
        return Err("pairing handshake verification failed".into());
    }
    let key = derive_pin_key(pin, &transcript_bytes, pin_iterations);
    let client_proof = proof(&key, b"client-proof", &transcript_bytes);
    write_frame(
        stream,
        &serde_json::to_vec(&ClientProof { proof: client_proof }).map_err(|e| e.to_string())?,
    )?;

    let proof_raw = read_frame_limited(stream, MAX_HANDSHAKE_BYTES, handshake_deadline)?;
    let server_proof: ClientProof = serde_json::from_slice(&proof_raw).map_err(|e| e.to_string())?;
    let expected_server_proof = proof(&key, b"server-proof", &transcript_bytes);
    if !constant_time_eq(&expected_server_proof, &server_proof.proof) {
        return Err("pairing PIN rejected by server proof".into());
    }

    let shared = client_ecdh_secret.diffie_hellman(&X25519PublicKey::from(server_ecdh));
    if !shared.was_contributory() {
        return Err("invalid ecdh shared secret".into());
    }
    let password = payload_password(&key, &transcript_bytes, shared.as_bytes());
    let payload = serde_json::to_vec(&local_records).map_err(|e| e.to_string())?;
    let container = encrypt_rshield(&payload, &password, payload_iterations)
        .map_err(|e| format!("encrypt failed: {e:?}"))?;
    write_frame(stream, &container)?;

    let response = read_frame(stream)?;
    let merged_bytes =
        decrypt_rshield(&response, &password).map_err(|e| format!("decrypt failed: {e:?}"))?;
    let mut remote_merged: Vec<SyncRecord> =
        serde_json::from_slice(&merged_bytes).map_err(|e| e.to_string())?;
    sanitize_remote_records(&mut remote_merged);
    let merged = merge_records(remote_merged, local_records);
    Ok((merged, pin.to_string()))
}

/// Local Wi-Fi sync server: proves knowledge of the shared PIN, verifies the client proof
/// before decrypting records, merges by timestamp and returns the merged set encrypted with
/// the same derived session password.
pub fn perform_sync_server<S: Read + Write>(
    stream: &mut S,
    identity: &PairingIdentity,
    local_records: Vec<SyncRecord>,
    pin: &str,
) -> Result<(Vec<SyncRecord>, String), String> {
    perform_sync_server_with_iters(
        stream,
        identity,
        local_records,
        pin,
        SYNC_PIN_ITERATIONS,
        SYNC_PAYLOAD_ITERATIONS,
    )
}

pub(crate) fn perform_sync_server_with_iters<S: Read + Write>(
    stream: &mut S,
    identity: &PairingIdentity,
    local_records: Vec<SyncRecord>,
    pin: &str,
    pin_iterations: u32,
    payload_iterations: u32,
) -> Result<(Vec<SyncRecord>, String), String> {
    validate_pin(pin)?;
    let mut local_records = local_records;
    sanitize_remote_records(&mut local_records);
    let handshake_deadline = Some(std::time::Instant::now() + HANDSHAKE_TIMEOUT);
    let client_raw = read_frame_limited(stream, MAX_HANDSHAKE_BYTES, handshake_deadline)?;
    let client: SyncHandshake = serde_json::from_slice(&client_raw).map_err(|e| e.to_string())?;
    if client.nonce.len() != 16 {
        return Err("invalid client nonce".into());
    }
    let server_pub = identity.public_key();
    if client.public_key == server_pub {
        return Err("reflected pairing key rejected".into());
    }
    let client_ecdh: [u8; 32] = client
        .ecdh_public_key
        .as_slice()
        .try_into()
        .map_err(|_| "invalid client ecdh key".to_string())?;
    if !verify_signature(
        &client.public_key,
        &client_hello_message(&client.nonce, &client.public_key, &client.ecdh_public_key),
        &client.signature,
    ) {
        return Err("pairing handshake verification failed".into());
    }
    let mut nonce_server = [0u8; 16];
    OsRng.fill_bytes(&mut nonce_server);
    let server_ecdh_secret = X25519Secret::random_from_rng(OsRng);
    let server_ecdh_public = X25519PublicKey::from(&server_ecdh_secret).to_bytes().to_vec();
    if server_ecdh_public == client.ecdh_public_key {
        return Err("reflected ecdh key rejected".into());
    }
    let transcript_bytes = transcript(
        &client.nonce,
        &nonce_server,
        &client.public_key,
        &server_pub,
        &client.ecdh_public_key,
        &server_ecdh_public,
    );
    let key = derive_pin_key(pin, &transcript_bytes, pin_iterations);
    let server_hello = ServerHandshake {
        nonce: nonce_server.to_vec(),
        echo_nonce: client.nonce.clone(),
        public_key: server_pub,
        ecdh_public_key: server_ecdh_public,
        signature: identity.sign(&server_hello_message(&transcript_bytes)),
    };
    write_frame(
        stream,
        &serde_json::to_vec(&server_hello).map_err(|e| e.to_string())?,
    )?;

    let client_proof_raw = read_frame_limited(stream, MAX_HANDSHAKE_BYTES, handshake_deadline)?;
    let client_proof: ClientProof =
        serde_json::from_slice(&client_proof_raw).map_err(|e| e.to_string())?;
    let expected_client_proof = proof(&key, b"client-proof", &transcript_bytes);
    if !constant_time_eq(&expected_client_proof, &client_proof.proof) {
        return Err("pairing PIN verification failed".into());
    }
    let server_proof = proof(&key, b"server-proof", &transcript_bytes);
    write_frame(
        stream,
        &serde_json::to_vec(&ClientProof { proof: server_proof }).map_err(|e| e.to_string())?,
    )?;
    let shared = server_ecdh_secret.diffie_hellman(&X25519PublicKey::from(client_ecdh));
    if !shared.was_contributory() {
        return Err("invalid ecdh shared secret".into());
    }
    let password = payload_password(&key, &transcript_bytes, shared.as_bytes());
    let container = read_frame(stream)?;
    let payload =
        decrypt_rshield(&container, &password).map_err(|e| format!("decrypt failed: {e:?}"))?;
    let mut remote_records: Vec<SyncRecord> =
        serde_json::from_slice(&payload).map_err(|e| e.to_string())?;
    sanitize_remote_records(&mut remote_records);
    let merged = merge_records(local_records, remote_records);
    let merged_bytes = serde_json::to_vec(&merged).map_err(|e| e.to_string())?;
    let response = encrypt_rshield(&merged_bytes, &password, payload_iterations)
        .map_err(|e| format!("encrypt failed: {e:?}"))?;
    write_frame(stream, &response)?;
    Ok((merged, pin.to_string()))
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
    fn tls13_sync_exchange_merges_records_and_verifies_pairing_pin() {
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
            let result = perform_sync_server_with_iters(&mut tls, &server_identity, server_local, "123456", 2_000, 10_000);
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
            SyncRecord { key: "future".into(), value: serde_json::json!("evil"), updated_at: i64::MAX / 2 },
        ];
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let tls_identity = crate::tls::TlsIdentity::generate().expect("tls identity");
        let mut tls = crate::tls::connect(stream, &tls_identity).expect("tls connect");
        let (client_merged, client_pin) =
            perform_sync_client_with_iters(&mut tls, &client_identity, client_local.clone(), "123456", 2_000, 10_000)
                .expect("client sync");
        assert_eq!(tls.conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        let (server_result, server_version) = server.join().expect("server thread");
        let (server_merged, server_pin) = server_result.expect("server sync");
        assert_eq!(server_version, Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(client_pin, "123456");
        assert_eq!(server_pin, "123456");
        assert_eq!(client_merged.len(), 3);
        assert_eq!(server_merged.len(), 3);
        let by_key: std::collections::HashMap<&str, &SyncRecord> =
            client_merged.iter().map(|r| (r.key.as_str(), r)).collect();
        assert_eq!(by_key["warp"].value, serde_json::json!("server-warp"));
        assert_eq!(by_key["domains"].value, serde_json::json!("client-domains"));
        assert_eq!(by_key["worker"].value, serde_json::json!("client-worker"));
        assert!(!by_key.contains_key("future"));
        let server_by_key: std::collections::HashMap<&str, &SyncRecord> =
            server_merged.iter().map(|r| (r.key.as_str(), r)).collect();
        assert_eq!(server_by_key["domains"].value, serde_json::json!("client-domains"));
    }

    #[test]
    fn sync_client_prefers_server_value_on_timestamp_ties() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server_identity = PairingIdentity::generate();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
            stream.set_write_timeout(Some(std::time::Duration::from_secs(5))).ok();
            perform_sync_server_with_iters(
                &mut stream,
                &server_identity,
                vec![SyncRecord { key: "domains".into(), value: serde_json::json!("server-tie"), updated_at: 100 }],
                "123456",
                1_000,
                10_000,
            )
        });
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
        stream.set_write_timeout(Some(std::time::Duration::from_secs(5))).ok();
        let (merged, _) = perform_sync_client_with_iters(
            &mut stream,
            &PairingIdentity::generate(),
            vec![SyncRecord { key: "domains".into(), value: serde_json::json!("client-tie"), updated_at: 100 }],
            "123456",
            1_000,
            10_000,
        )
        .expect("client sync");
        let server_merged = server.join().expect("server thread").expect("server sync").0;
        assert_eq!(merged[0].value, serde_json::json!("server-tie"));
        assert_eq!(server_merged[0].value, serde_json::json!("server-tie"));
    }

    #[test]
    fn sync_rejects_wrong_pin_before_sending_records() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server_identity = PairingIdentity::generate();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
            stream.set_write_timeout(Some(std::time::Duration::from_secs(5))).ok();
            let server_local = vec![SyncRecord {
                key: "warp".into(),
                value: serde_json::json!("server-secret"),
                updated_at: 1,
            }];
            perform_sync_server_with_iters(&mut stream, &server_identity, server_local, "123456", 1_000, 10_000)
        });
        let client_identity = PairingIdentity::generate();
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
        stream.set_write_timeout(Some(std::time::Duration::from_secs(5))).ok();
        let client_result = perform_sync_client_with_iters(
            &mut stream,
            &client_identity,
            vec![SyncRecord { key: "domains".into(), value: serde_json::json!("client-only"), updated_at: 2 }],
            "654321",
            1_000,
            10_000,
        );
        drop(stream);
        assert!(client_result.is_err(), "wrong PIN must fail client proof verification");
        let server_result = server.join().expect("server thread");
        assert!(server_result.is_err(), "server must reject wrong PIN");
    }

    #[test]
    fn ed25519_pairing_signature_and_pin_validation() {
        let local = PairingIdentity::generate();
        let remote = PairingIdentity::generate();
        let message = b"roadshield-sync-handshake";
        let signature = local.sign(message);
        assert!(local.verify(message, &signature));
        assert!(verify_signature(&local.public_key(), message, &signature));
        assert!(!verify_signature(&local.public_key(), b"other", &signature));
        assert!(!remote.verify(message, &signature));
        let pin = generate_pin();
        assert_eq!(pin.len(), 6);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));
        assert!(validate_pin(&pin).is_ok());
        assert!(validate_pin("12345").is_err());
        assert!(validate_pin("12345a").is_err());
        assert_eq!(SYNC_PIN_ITERATIONS, 600_000);
        assert_eq!(SYNC_PAYLOAD_ITERATIONS, 100_000);
        assert_eq!(SYNC_SERVICE_TYPE, "_roadshield-sync._tcp.local.");
    }

    #[test]
    fn payload_password_matches_android_vector() {
        let key: [u8; 32] = std::array::from_fn(|index| index as u8);
        let shared: [u8; 32] = std::array::from_fn(|index| 0xA0 + index as u8);
        assert_eq!(
            payload_password(&key, b"test-transcript", &shared),
            "-YsIqhTaokDUcxxILxH3Grh6ZG3deASfbKiw_6l4J8A"
        );
    }
}
