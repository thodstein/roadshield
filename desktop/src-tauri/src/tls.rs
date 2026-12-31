//! TLS 1.3 mutual-authentication wrapper for the local Wi-Fi sync transport.
//! Both sides present persistent self-signed certificates; the leaf certificate SHA-256 can be
//! pinned to a previously trusted peer (TOFU once per pairing), while the Ed25519 pairing
//! handshake + one-time 6-digit PIN authenticate the channel inside TLS.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection,
    SignatureScheme, StreamOwned,
};
use sha2::{Digest, Sha256};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

pub const TLS_SERVER_NAME: &str = "roadshield-sync.local";

pub struct TlsIdentity {
    cert_der: CertificateDer<'static>,
    key_pkcs8_der: Vec<u8>,
}

impl TlsIdentity {
    pub fn generate() -> Result<Self, String> {
        let certified = rcgen::generate_simple_self_signed(vec![TLS_SERVER_NAME.to_string()])
            .map_err(|e| format!("certificate generation failed: {e}"))?;
        let cert_der = certified.cert.der().clone();
        let key_pkcs8_der = certified.key_pair.serialize_der();
        Ok(Self {
            cert_der,
            key_pkcs8_der,
        })
    }

    pub fn from_der(cert_der: Vec<u8>, key_pkcs8_der: Vec<u8>) -> Result<Self, String> {
        if cert_der.is_empty() || key_pkcs8_der.is_empty() {
            return Err("TLS certificate and key must not be empty".into());
        }
        let identity = Self {
            cert_der: CertificateDer::from(cert_der),
            key_pkcs8_der,
        };
        // Fail closed unless rustls accepts the certificate/key pair as-is.
        server_config(&identity).map_err(|e| format!("invalid TLS identity: {e}"))?;
        Ok(identity)
    }

    pub fn to_der(&self) -> (Vec<u8>, Vec<u8>) {
        (self.cert_der.as_ref().to_vec(), self.key_pkcs8_der.clone())
    }

    pub fn cert_sha256(&self) -> [u8; 32] {
        sha256_bytes(self.cert_der.as_ref())
    }

    fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8_der.clone()))
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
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

fn verify_pinned_leaf(
    end_entity: &CertificateDer<'_>,
    expected_leaf_sha256: Option<[u8; 32]>,
) -> Result<(), rustls::Error> {
    if let Some(expected) = expected_leaf_sha256 {
        let actual = sha256_bytes(end_entity.as_ref());
        if !constant_time_eq(&actual, &expected) {
            return Err(rustls::Error::General("pinned certificate mismatch".into()));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct AcceptAnyServerCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected_leaf_sha256: Option<[u8; 32]>,
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        verify_pinned_leaf(end_entity, self.expected_leaf_sha256)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct AcceptAnyClientCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected_leaf_sha256: Option<[u8; 32]>,
}

impl ClientCertVerifier for AcceptAnyClientCert {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        verify_pinned_leaf(end_entity, self.expected_leaf_sha256)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

fn server_config_pinned(
    identity: &TlsIdentity,
    expected_client_cert_sha256: Option<[u8; 32]>,
) -> Result<Arc<ServerConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(AcceptAnyClientCert {
        provider: Arc::clone(&provider),
        expected_leaf_sha256: expected_client_cert_sha256,
    });
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 protocol versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.cert_der.clone()], identity.key_der())
        .map_err(|e| format!("server TLS config: {e}"))?;
    Ok(Arc::new(config))
}

fn client_config_pinned(
    identity: &TlsIdentity,
    expected_server_cert_sha256: Option<[u8; 32]>,
) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(AcceptAnyServerCert {
        provider: Arc::clone(&provider),
        expected_leaf_sha256: expected_server_cert_sha256,
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.cert_der.clone()], identity.key_der())
        .map_err(|e| format!("client TLS config: {e}"))?;
    Ok(Arc::new(config))
}

/// Performs a real TLS handshake against `host:port` for `sni` within `timeout` and returns
/// handshake latency in milliseconds. Used by server discovery as a TCP false-positive filter
/// (a local proxy can accept TCP for any host); certificates are not verified because proxy node
/// certificates are not trusted anchors.
pub fn probe_tls_reachable(host: &str, port: u16, sni: &str, timeout: Duration) -> Option<u64> {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Instant;
    let started = Instant::now();
    let server_name_text = if sni.trim().is_empty() {
        host.to_string()
    } else {
        sni.trim().to_string()
    };
    let server_name = ServerName::try_from(server_name_text).ok()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(AcceptAnyServerCert {
        provider: Arc::clone(&provider),
        expected_leaf_sha256: None,
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let config = Arc::new(config);
    let addrs: Vec<_> = (host, port).to_socket_addrs().ok()?.collect();
    for addr in addrs {
        let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let Ok(mut conn) = ClientConnection::new(Arc::clone(&config), server_name.clone()) else {
            continue;
        };
        if conn.complete_io(&mut stream).is_ok() {
            return Some(started.elapsed().as_millis() as u64);
        }
    }
    None
}

pub fn server_config(identity: &TlsIdentity) -> Result<Arc<ServerConfig>, String> {
    server_config_pinned(identity, None)
}

pub fn client_config(identity: &TlsIdentity) -> Result<Arc<ClientConfig>, String> {
    client_config_pinned(identity, None)
}

pub type TlsClientStream = StreamOwned<ClientConnection, TcpStream>;
pub type TlsServerStream = StreamOwned<ServerConnection, TcpStream>;

/// Completes the TLS 1.3 mutual handshake immediately so a pinned-certificate mismatch fails
/// before any sync handshake frame or encrypted record is exchanged.
pub fn connect_pinned(
    mut stream: TcpStream,
    identity: &TlsIdentity,
    server_cert_sha256: Option<[u8; 32]>,
) -> Result<TlsClientStream, String> {
    let config = client_config_pinned(identity, server_cert_sha256)?;
    let server_name = ServerName::try_from(TLS_SERVER_NAME).map_err(|e| e.to_string())?;
    let mut conn =
        ClientConnection::new(config, server_name).map_err(|e| format!("TLS connect: {e}"))?;
    conn.complete_io(&mut stream)
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    Ok(StreamOwned::new(conn, stream))
}

/// Completes the TLS 1.3 mutual handshake immediately so a pinned-certificate mismatch fails
/// before any sync handshake frame or encrypted record is exchanged.
pub fn accept_pinned(
    mut stream: TcpStream,
    identity: &TlsIdentity,
    client_cert_sha256: Option<[u8; 32]>,
) -> Result<TlsServerStream, String> {
    let config = server_config_pinned(identity, client_cert_sha256)?;
    let mut conn = ServerConnection::new(config).map_err(|e| format!("TLS accept: {e}"))?;
    conn.complete_io(&mut stream)
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    Ok(StreamOwned::new(conn, stream))
}

pub fn connect(stream: TcpStream, identity: &TlsIdentity) -> Result<TlsClientStream, String> {
    connect_pinned(stream, identity, None)
}

pub fn accept(stream: TcpStream, identity: &TlsIdentity) -> Result<TlsServerStream, String> {
    accept_pinned(stream, identity, None)
}

fn peer_cert_sha256(certificates: Option<&[CertificateDer<'static>]>) -> Result<[u8; 32], String> {
    let chain = certificates.ok_or_else(|| "peer certificate is not available".to_string())?;
    let leaf = chain
        .first()
        .ok_or_else(|| "peer certificate chain is empty".to_string())?;
    Ok(sha256_bytes(leaf.as_ref()))
}

/// SHA-256 of the server leaf certificate observed in a completed client TLS session.
pub fn client_peer_cert_sha256(stream: &TlsClientStream) -> Result<[u8; 32], String> {
    peer_cert_sha256(stream.conn.peer_certificates())
}

/// SHA-256 of the client leaf certificate observed in a completed server TLS session.
pub fn server_peer_cert_sha256(stream: &TlsServerStream) -> Result<[u8; 32], String> {
    peer_cert_sha256(stream.conn.peer_certificates())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn tls13_mutual_handshake_and_echoback() {
        let server_identity = TlsIdentity::generate().expect("server identity");
        let client_identity = TlsIdentity::generate().expect("client identity");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut tls = accept(stream, &server_identity).expect("tls accept");
            let mut buffer = [0u8; 5];
            tls.read_exact(&mut buffer).expect("read");
            let version = tls.conn.protocol_version();
            tls.write_all(&buffer).expect("write");
            tls.conn.send_close_notify();
            tls.flush().ok();
            version
        });
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let mut tls = connect(stream, &client_identity).expect("tls connect");
        tls.write_all(b"hello").expect("client write");
        let mut response = [0u8; 5];
        tls.read_exact(&mut response).expect("client read");
        assert_eq!(&response, b"hello");
        let server_version = server.join().expect("server thread");
        assert_eq!(
            tls.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(server_version, Some(rustls::ProtocolVersion::TLSv1_3));
    }

    #[test]
    fn identity_der_roundtrip_and_cert_sha256() {
        let identity = TlsIdentity::generate().expect("identity");
        let (cert, key) = identity.to_der();
        assert!(!cert.is_empty());
        assert!(!key.is_empty());
        let restored = TlsIdentity::from_der(cert.clone(), key.clone()).expect("from_der");
        assert_eq!(restored.to_der(), (cert.clone(), key.clone()));
        assert_eq!(restored.cert_sha256(), identity.cert_sha256());
        assert_eq!(identity.cert_sha256(), sha256_bytes(&cert));
        assert!(TlsIdentity::from_der(Vec::new(), key.clone()).is_err());
        assert!(TlsIdentity::from_der(cert.clone(), Vec::new()).is_err());
        assert!(TlsIdentity::from_der(cert, vec![1, 2, 3]).is_err());
    }

    #[test]
    fn pinned_mutual_handshake_exposes_peer_cert_sha256() {
        let server_identity = TlsIdentity::generate().expect("server identity");
        let client_identity = TlsIdentity::generate().expect("client identity");
        let server_sha = server_identity.cert_sha256();
        let client_sha = client_identity.cert_sha256();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut tls =
                accept_pinned(stream, &server_identity, Some(client_sha)).expect("tls accept");
            let observed = server_peer_cert_sha256(&tls).expect("server peer cert sha");
            let mut buffer = [0u8; 5];
            tls.read_exact(&mut buffer).expect("read");
            tls.write_all(&buffer).expect("write");
            let version = tls.conn.protocol_version();
            tls.conn.send_close_notify();
            tls.flush().ok();
            (observed, version)
        });
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let mut tls =
            connect_pinned(stream, &client_identity, Some(server_sha)).expect("tls connect");
        let observed = client_peer_cert_sha256(&tls).expect("client peer cert sha");
        tls.write_all(b"hello").expect("client write");
        let mut response = [0u8; 5];
        tls.read_exact(&mut response).expect("client read");
        assert_eq!(&response, b"hello");
        let (server_observed, server_version) = server.join().expect("server thread");
        assert_eq!(observed, server_sha);
        assert_eq!(server_observed, client_sha);
        assert_eq!(
            tls.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(server_version, Some(rustls::ProtocolVersion::TLSv1_3));
    }

    #[test]
    fn pinned_handshake_rejects_mismatched_server_certificate() {
        let server_identity = TlsIdentity::generate().expect("server identity");
        let client_identity = TlsIdentity::generate().expect("client identity");
        let client_sha = client_identity.cert_sha256();
        let mut wrong_server_sha = server_identity.cert_sha256();
        wrong_server_sha[0] ^= 0xff;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            accept_pinned(stream, &server_identity, Some(client_sha))
        });
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let error = match connect_pinned(stream, &client_identity, Some(wrong_server_sha)) {
            Ok(_) => panic!("mismatched server certificate pin must fail"),
            Err(error) => error,
        };
        assert!(
            error.contains("pinned certificate mismatch"),
            "unexpected error: {error}"
        );
        assert!(
            server.join().expect("server thread").is_err(),
            "server handshake must fail after the client rejects its certificate"
        );
    }

    #[test]
    fn pinned_handshake_rejects_mismatched_client_certificate() {
        let server_identity = TlsIdentity::generate().expect("server identity");
        let client_identity = TlsIdentity::generate().expect("client identity");
        let server_sha = server_identity.cert_sha256();
        let mut wrong_client_sha = client_identity.cert_sha256();
        wrong_client_sha[0] ^= 0xff;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            accept_pinned(stream, &server_identity, Some(wrong_client_sha))
        });
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let client_result = connect_pinned(stream, &client_identity, Some(server_sha));
        let error = match server.join().expect("server thread") {
            Ok(_) => panic!("mismatched client certificate pin must fail"),
            Err(error) => error,
        };
        assert!(
            error.contains("pinned certificate mismatch"),
            "unexpected error: {error}"
        );
        if let Ok(mut tls) = client_result {
            // The server alert may arrive after the client finished its handshake.
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    }
}
