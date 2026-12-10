//! TLS 1.3 configuration for QUIC (QS-DOC-05 §2).
//!
//! * Key exchange: **X25519MLKEM768 only** (hybrid, draft-ietf-tls-ecdhe-mlkem). Both ends are
//!   QuantumShield, so there is no classical fallback to negotiate down to.
//! * Certificates: a fresh self-signed ECDSA P-256 certificate per process (never stored). Its
//!   SHA-384 fingerprint travels inside authenticated channels (presence beacons, invitations),
//!   and clients pin it when they know it.
//! * No client certificates: QSH authenticates the initiator.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use zeroize::Zeroizing;

use crate::NetError;

/// ALPN protocol identifier.
pub const ALPN: &[u8] = b"qs1";
/// Server name used in the (unchecked) SNI. Certificates are pinned, not named.
pub const SERVER_NAME: &str = "quantumshield.invalid";

/// SHA-384 of a certificate's DER encoding.
pub type CertFingerprint = [u8; 48];

/// This process's ephemeral TLS certificate.
pub struct LocalCert {
    cert: CertificateDer<'static>,
    key: Zeroizing<Vec<u8>>,
    fingerprint: CertFingerprint,
}

impl LocalCert {
    /// Generates a fresh self-signed ECDSA P-256 certificate.
    ///
    /// # Errors
    /// [`NetError::Tls`] if generation fails.
    pub fn generate() -> Result<Self, NetError> {
        let kp =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| NetError::Tls(e.to_string()))?;
        let params =
            rcgen::CertificateParams::new(vec![SERVER_NAME.to_owned()]).map_err(|e| NetError::Tls(e.to_string()))?;
        let cert = params.self_signed(&kp).map_err(|e| NetError::Tls(e.to_string()))?;
        let der = cert.der().clone();
        let fingerprint = qs_crypto::hash::sha384(&der);
        Ok(Self { cert: der, key: Zeroizing::new(kp.serialize_der()), fingerprint })
    }

    /// The certificate's SHA-384 fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> &CertFingerprint {
        &self.fingerprint
    }
}

/// The crypto provider: aws-lc-rs with the hybrid group only.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(p)
}

/// Server configuration presenting `cert`.
///
/// # Errors
/// [`NetError::Tls`] on configuration failure.
pub fn server_config(cert: &LocalCert) -> Result<rustls::ServerConfig, NetError> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key.to_vec()));
    let mut c = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.clone()], key)
        .map_err(|e| NetError::Tls(e.to_string()))?;
    c.alpn_protocols = vec![ALPN.to_vec()];
    // Every connection runs a full handshake: no session tickets, no resumption, no 0-RTT data
    // (which could be replayed). QSH inside does not rely on any of them.
    c.send_tls13_tickets = 0;
    c.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    c.max_early_data_size = 0;
    Ok(c)
}

/// Client configuration. With `pin`, only the certificate with that fingerprint is accepted.
/// Without it, any certificate is accepted at L0 and QSH's channel binding carries the
/// security (QS-DOC-03 §3).
///
/// # Errors
/// [`NetError::Tls`] on configuration failure.
pub fn client_config(pin: Option<CertFingerprint>) -> Result<rustls::ClientConfig, NetError> {
    let provider = provider();
    let verifier = Arc::new(PinVerifier { pin, provider: provider.clone() });
    let mut c = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    c.alpn_protocols = vec![ALPN.to_vec()];
    // Full handshakes only, so the pin is checked on every connection; never early data.
    c.resumption = rustls::client::Resumption::disabled();
    c.enable_early_data = false;
    Ok(c)
}

#[derive(Debug)]
struct PinVerifier {
    pin: Option<CertFingerprint>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.pin {
            Some(pin) if !qs_crypto::mac::ct_eq(&qs_crypto::hash::sha384(end_entity), &pin) => {
                Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
            }
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_resumption_no_tickets_no_early_data() {
        let cert = LocalCert::generate().unwrap();
        let s = server_config(&cert).unwrap();
        assert_eq!((s.send_tls13_tickets, s.max_early_data_size), (0, 0));
        assert!(!s.session_storage.can_cache());
        let c = client_config(None).unwrap();
        assert!(!c.enable_early_data);
    }
}
