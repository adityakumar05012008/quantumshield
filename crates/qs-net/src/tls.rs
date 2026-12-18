//! TLS 1.3 configuration for QUIC (QS-DOC-05 §2).
//!
//! * Key exchange: **X25519MLKEM768 only**, the hybrid group 0x11EC of RFC 10024 (formerly
//!   draft-ietf-tls-ecdhe-mlkem), built the way RFC 9954 describes hybrid key exchange in
//!   TLS 1.3. Both ends are QuantumShield, so there is no classical group to fall back to: a
//!   peer that offers only classical groups fails the handshake. RFC 10024 does not forbid such
//!   a fallback; refusing it is QuantumShield's own rule (ADR-0004, N8).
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

    /// A certificate kept from an earlier [`LocalCert::generate`] ([`LocalCert::parts`]), for a
    /// server whose fingerprint others pin for a long time (a coordination node, [`crate::node`]).
    ///
    /// # Errors
    /// [`NetError::Tls`] if the key cannot be used with the certificate.
    pub fn from_parts(cert_der: Vec<u8>, key_pkcs8: Zeroizing<Vec<u8>>) -> Result<Self, NetError> {
        let fingerprint = qs_crypto::hash::sha384(&cert_der);
        let cert = Self { cert: CertificateDer::from(cert_der), key: key_pkcs8, fingerprint };
        // rustls checks that the key parses and belongs to the certificate.
        server_config_for(&cert, ALPN)?;
        Ok(cert)
    }

    /// The certificate (DER) and its private key (PKCS#8 DER), for keeping them encrypted.
    #[must_use]
    pub fn parts(&self) -> (&[u8], &Zeroizing<Vec<u8>>) {
        (self.cert.as_ref(), &self.key)
    }

    /// The certificate's SHA-384 fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> &CertFingerprint {
        &self.fingerprint
    }
}

/// The crypto provider: aws-lc-rs with the hybrid group X25519MLKEM768 (0x11EC) only.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(p)
}

/// Server configuration presenting `cert`, for QuantumShield devices ([`ALPN`]).
///
/// # Errors
/// [`NetError::Tls`] on configuration failure.
pub fn server_config(cert: &LocalCert) -> Result<rustls::ServerConfig, NetError> {
    server_config_for(cert, ALPN)
}

/// Server configuration presenting `cert`, offering only the ALPN protocol `alpn`.
///
/// # Errors
/// [`NetError::Tls`] on configuration failure, including a key that does not belong to the
/// certificate.
pub fn server_config_for(cert: &LocalCert, alpn: &[u8]) -> Result<rustls::ServerConfig, NetError> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key.to_vec()));
    let mut c = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.clone()], key)
        .map_err(|e| NetError::Tls(e.to_string()))?;
    c.alpn_protocols = vec![alpn.to_vec()];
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
    client_config_for(pin, ALPN)
}

/// As [`client_config`], asking for the ALPN protocol `alpn`.
///
/// # Errors
/// [`NetError::Tls`] on configuration failure.
pub fn client_config_for(pin: Option<CertFingerprint>, alpn: &[u8]) -> Result<rustls::ClientConfig, NetError> {
    let provider = provider();
    let verifier = Arc::new(PinVerifier { pin, provider: provider.clone() });
    let mut c = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    c.alpn_protocols = vec![alpn.to_vec()];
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
    use rustls::NamedGroup;
    use rustls::quic::{ClientConnection, Connection, KeyChange, ServerConnection, Space, Version};

    #[test]
    fn no_resumption_no_tickets_no_early_data() {
        let cert = LocalCert::generate().unwrap();
        let s = server_config(&cert).unwrap();
        assert_eq!((s.send_tls13_tickets, s.max_early_data_size), (0, 0));
        assert!(!s.session_storage.can_cache());
        let c = client_config(None).unwrap();
        assert!(!c.enable_early_data);
    }

    /// The provider with X25519 alone: a peer that offers only a classical group.
    fn classical_only() -> Arc<CryptoProvider> {
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        Arc::new(p)
    }

    /// Moves handshake data from one side to the other in the packet number space it was
    /// written in (`space`, the writer's current one), as QUIC does. Whether anything moved.
    fn pump(from: &mut Connection, to: &mut Connection, space: &mut Space) -> Result<bool, rustls::Error> {
        let mut moved = false;
        loop {
            let mut buf = Vec::new();
            let key_change = from.write_hs(&mut buf);
            if !buf.is_empty() {
                to.read_hs_in_space(&buf, *space)?;
                moved = true;
            }
            match key_change {
                Some(KeyChange::Handshake { .. }) => *space = Space::Handshake,
                Some(KeyChange::OneRtt { .. }) => *space = Space::ApplicationData,
                None if buf.is_empty() => return Ok(moved),
                None => {}
            }
        }
    }

    /// Runs a QUIC-TLS handshake in memory, the way quinn drives rustls, until it completes or
    /// one side fails. Transport parameters are opaque to rustls; any bytes will do.
    fn handshake(
        client: rustls::ClientConfig,
        server: rustls::ServerConfig,
    ) -> Result<(Connection, Connection), rustls::Error> {
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        let mut c = Connection::Client(ClientConnection::new(Arc::new(client), Version::V1, name, vec![1, 2, 3])?);
        let mut s = Connection::Server(ServerConnection::new(Arc::new(server), Version::V1, vec![4, 5, 6])?);
        let (mut c_space, mut s_space) = (Space::Initial, Space::Initial);
        loop {
            let moved = pump(&mut c, &mut s, &mut c_space)? | pump(&mut s, &mut c, &mut s_space)?;
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok((c, s));
            }
            assert!(moved, "the handshake stalled");
        }
    }

    /// F2 (private network plan §2.1): the group actually negotiated is the hybrid one, 0x11EC.
    #[test]
    fn the_handshake_negotiates_x25519mlkem768() {
        let cert = LocalCert::generate().unwrap();
        let (c, s) = handshake(client_config(Some(*cert.fingerprint())).unwrap(), server_config(&cert).unwrap())
            .expect("QuantumShield to QuantumShield completes");
        for side in [&c, &s] {
            let group = side.negotiated_key_exchange_group().expect("a group was negotiated").name();
            assert_eq!(group, NamedGroup::X25519MLKEM768);
            assert_eq!(u16::from(group), 0x11EC);
        }
    }

    /// F2: a client that offers only X25519 is refused by a QuantumShield server.
    #[test]
    fn a_client_offering_only_x25519_is_refused() {
        let cert = LocalCert::generate().unwrap();
        let mut classical = rustls::ClientConfig::builder_with_provider(classical_only())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier { pin: None, provider: classical_only() }))
            .with_no_client_auth();
        classical.alpn_protocols = vec![ALPN.to_vec()];
        let Err(err) = handshake(classical, server_config(&cert).unwrap()) else {
            panic!("the server accepted a client that offers only X25519")
        };
        assert!(
            matches!(err, rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)),
            "{err:?}"
        );
    }

    /// F2: a QuantumShield client does not fall back when a server offers only X25519.
    #[test]
    fn a_server_offering_only_x25519_is_refused() {
        let cert = LocalCert::generate().unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key.to_vec()));
        let mut classical = rustls::ServerConfig::builder_with_provider(classical_only())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.clone()], key)
            .unwrap();
        classical.alpn_protocols = vec![ALPN.to_vec()];
        assert!(handshake(client_config(None).unwrap(), classical).is_err());
        // Our client offers nothing else: X25519MLKEM768 is its only group.
        assert_eq!(provider().kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>(), vec![NamedGroup::X25519MLKEM768]);
    }
}
