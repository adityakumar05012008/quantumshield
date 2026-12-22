//! What iroh may use: the algorithms of QuantumShield's own TLS (QS-DOC-05 §12.2), for lines and
//! for the connections to relays.
//!
//! * Key exchange: X25519MLKEM768 only (`qs_net::tls` says why).
//! * TLS 1.3 only.
//! * Signatures: Ed25519, with which iroh endpoints prove their identity, and ECDSA on P-256 and
//!   P-384, with which the relays' certificates are signed. Not the list rustls would use, which
//!   also has the algorithm QuantumShield does not allow anywhere.
//!
//! aws-lc-rs does all of it. iroh also uses the `ed25519-dalek` crate to sign with its endpoint
//! keys: an exception to "one crypto provider" (ADR-0001 D1) for the carrier only (ADR-0006).

use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use webpki::aws_lc_rs as algs;

static SIGNATURES: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        algs::ECDSA_P256_SHA256,
        algs::ECDSA_P256_SHA384,
        algs::ECDSA_P384_SHA256,
        algs::ECDSA_P384_SHA384,
        algs::ED25519,
    ],
    mapping: &[
        // TLS 1.3 fixes the curve with the scheme (RFC 8446 §4.2.3); the first entry is used.
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[algs::ECDSA_P384_SHA384]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[algs::ECDSA_P256_SHA256]),
        (SignatureScheme::ED25519, &[algs::ED25519]),
    ],
};

/// The crypto provider for iroh.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    p.cipher_suites.retain(|s| s.tls13().is_some());
    p.signature_verification_algorithms = SIGNATURES;
    Arc::new(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn only_the_hybrid_group_tls_1_3_and_the_listed_signatures() {
        let p = provider();
        let groups: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
        assert!(!p.cipher_suites.is_empty());
        assert!(p.cipher_suites.iter().all(|s| s.tls13().is_some()));
        assert_eq!(
            p.signature_verification_algorithms.supported_schemes(),
            [SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ED25519]
        );
    }
}
