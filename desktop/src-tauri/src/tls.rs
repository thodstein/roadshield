//! TLS 1.3 mutual-authentication wrapper for the local Wi-Fi sync transport.
//! Both sides present fresh self-signed certificates (certificate pinning is replaced by
//! the Ed25519 pairing handshake + 6-digit PIN executed inside the encrypted TLS channel).

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection, SignatureScheme, StreamOwned};
use std::net::TcpStream;
use std::sync::Arc;

pub const TLS_SERVER_NAME: &str = "roadshield-sync.local";

pub struct TlsIdentity {
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
}

impl TlsIdentity {
    pub fn generate() -> Result<Self, String> {
        let certified = rcgen::generate_simple_self_signed(vec![TLS_SERVER_NAME.to_string()])
            .map_err(|e| format!("certificate generation failed: {e}"))?;
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        Ok(Self { cert_der, key_der })
    }
}

#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug)]
struct AcceptAnyClientCert(Arc<rustls::crypto::CryptoProvider>);

impl ClientCertVerifier for AcceptAnyClientCert {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

pub fn server_config(identity: &TlsIdentity) -> Result<Arc<ServerConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(AcceptAnyClientCert(Arc::clone(&provider)));
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 protocol versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.cert_der.clone()], identity.key_der.clone_key())
        .map_err(|e| format!("server TLS config: {e}"))?;
    Ok(Arc::new(config))
}

pub fn client_config(identity: &TlsIdentity) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(AcceptAnyServerCert(Arc::clone(&provider)));
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.cert_der.clone()], identity.key_der.clone_key())
        .map_err(|e| format!("client TLS config: {e}"))?;
    Ok(Arc::new(config))
}

pub type TlsClientStream = StreamOwned<ClientConnection, TcpStream>;
pub type TlsServerStream = StreamOwned<ServerConnection, TcpStream>;

pub fn connect(stream: TcpStream, identity: &TlsIdentity) -> Result<TlsClientStream, String> {
    let config = client_config(identity)?;
    let server_name = ServerName::try_from(TLS_SERVER_NAME).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(config, server_name).map_err(|e| format!("TLS connect: {e}"))?;
    Ok(StreamOwned::new(conn, stream))
}

pub fn accept(stream: TcpStream, identity: &TlsIdentity) -> Result<TlsServerStream, String> {
    let config = server_config(identity)?;
    let conn = ServerConnection::new(config).map_err(|e| format!("TLS accept: {e}"))?;
    Ok(StreamOwned::new(conn, stream))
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
        assert_eq!(tls.conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(server_version, Some(rustls::ProtocolVersion::TLSv1_3));
    }
}
