//! Ephemeral key exchange for QSH (QS-DOC-03 §7.3, §9): ML-KEM-768/1024, optionally combined
//! with X25519 in the hybrid suite.
//!
//! The combined IKM is `ss_mlkem ‖ ss_x25519` (ML-KEM first, as in X25519MLKEM768). It is only
//! ever used as HKDF-Extract input inside a transcript-bound key schedule, never directly.

use crate::{CryptoError, mac::ct_eq};
use aws_lc_rs::{
    agreement,
    kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey},
};
use zeroize::Zeroizing;

/// X25519 public key / shared secret length.
pub const X25519_LEN: usize = 32;
/// ML-KEM shared secret length.
pub const MLKEM_SS_LEN: usize = 32;

/// Key-exchange algorithm of a QSH suite (QS-DOC-03 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KexAlg {
    /// X25519 + ML-KEM-768 (suite 0x0101, "Standard").
    X25519MlKem768,
    /// ML-KEM-768 only (suite 0x0102, "Post-quantum only").
    MlKem768,
    /// ML-KEM-1024 only (suite 0x0103, "High").
    MlKem1024,
}

impl KexAlg {
    fn kem(self) -> &'static kem::Algorithm {
        match self {
            Self::X25519MlKem768 | Self::MlKem768 => &kem::ML_KEM_768,
            Self::MlKem1024 => &kem::ML_KEM_1024,
        }
    }

    /// ML-KEM encapsulation key length (1184 or 1568).
    #[must_use]
    pub fn mlkem_ek_len(self) -> usize {
        match self {
            Self::X25519MlKem768 | Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }

    /// ML-KEM ciphertext length (1088 or 1568).
    #[must_use]
    pub fn mlkem_ct_len(self) -> usize {
        match self {
            Self::X25519MlKem768 | Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }

    /// Whether the suite adds X25519.
    #[must_use]
    pub fn uses_x25519(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }

    /// Length of the combined shared secret (32 or 64 bytes).
    #[must_use]
    pub fn shared_secret_len(self) -> usize {
        MLKEM_SS_LEN + if self.uses_x25519() { X25519_LEN } else { 0 }
    }
}

/// Combined shared secret `ss_mlkem [‖ ss_x25519]`. Zeroised on drop. No `Debug`.
pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
    /// The IKM bytes, to be fed into `HKDF-Extract` only.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

fn combine(alg: KexAlg, mlkem: &[u8], x25519: Option<&[u8]>) -> Result<SharedSecret, CryptoError> {
    if mlkem.len() != MLKEM_SS_LEN {
        return Err(CryptoError::Internal);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(alg.shared_secret_len()));
    out.extend_from_slice(mlkem);
    match (alg.uses_x25519(), x25519) {
        (true, Some(x)) => out.extend_from_slice(x),
        (false, None) => {}
        _ => return Err(CryptoError::Internal),
    }
    Ok(SharedSecret(out))
}

/// X25519 with the all-zero-output check of QS-DOC-03 §7.3 (defence in depth: aws-lc also
/// rejects low-order points, ADR-0001).
fn x25519_shared(private: &agreement::PrivateKey, peer: &[u8]) -> Result<Zeroizing<[u8; X25519_LEN]>, CryptoError> {
    if peer.len() != X25519_LEN {
        return Err(CryptoError::InvalidInput);
    }
    let shared = agreement::agree(
        private,
        agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
        CryptoError::VerificationFailed,
        |k| {
            let mut out = Zeroizing::new([0u8; X25519_LEN]);
            if k.len() != X25519_LEN {
                return Err(CryptoError::Internal);
            }
            out.copy_from_slice(k);
            Ok(out)
        },
    )?;
    if ct_eq(shared.as_ref(), &[0u8; X25519_LEN]) {
        return Err(CryptoError::VerificationFailed);
    }
    Ok(shared)
}

fn x25519_public(private: &agreement::PrivateKey) -> Result<[u8; X25519_LEN], CryptoError> {
    let public = private.compute_public_key().map_err(|_| CryptoError::Internal)?;
    let mut out = [0u8; X25519_LEN];
    if public.as_ref().len() != X25519_LEN {
        return Err(CryptoError::Internal);
    }
    out.copy_from_slice(public.as_ref());
    Ok(out)
}

fn mlkem_decapsulate(alg: KexAlg, dk: &DecapsulationKey, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ct.len() != alg.mlkem_ct_len() {
        return Err(CryptoError::InvalidInput);
    }
    let ss = dk.decapsulate(Ciphertext::from(ct)).map_err(|_| CryptoError::VerificationFailed)?;
    Ok(Zeroizing::new(ss.as_ref().to_vec()))
}

/// The initiator side: holds ephemeral private keys until [`KexInitiator::finish`] consumes them.
pub struct KexInitiator {
    alg: KexAlg,
    dk: DecapsulationKey,
    ek: Vec<u8>,
    x25519: Option<(agreement::PrivateKey, [u8; X25519_LEN])>,
}

impl KexInitiator {
    /// Generates fresh ephemeral keys for `alg`.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library or RNG failure.
    pub fn generate(alg: KexAlg) -> Result<Self, CryptoError> {
        let dk = DecapsulationKey::generate(alg.kem())?;
        let ek = dk.encapsulation_key()?.key_bytes()?.as_ref().to_vec();
        if ek.len() != alg.mlkem_ek_len() {
            return Err(CryptoError::Internal);
        }
        let x25519 = if alg.uses_x25519() {
            let sk = agreement::PrivateKey::generate(&agreement::X25519)?;
            let pk = x25519_public(&sk)?;
            Some((sk, pk))
        } else {
            None
        };
        Ok(Self { alg, dk, ek, x25519 })
    }

    /// The algorithm.
    #[must_use]
    pub fn alg(&self) -> KexAlg {
        self.alg
    }

    /// ML-KEM encapsulation key to send.
    #[must_use]
    pub fn mlkem_public(&self) -> &[u8] {
        &self.ek
    }

    /// X25519 public key to send (hybrid suite only).
    #[must_use]
    pub fn x25519_public(&self) -> Option<&[u8; X25519_LEN]> {
        self.x25519.as_ref().map(|(_, pk)| pk)
    }

    /// Completes the exchange with the responder's ciphertext (and X25519 key in hybrid mode).
    /// Consumes `self`, so the ephemeral private keys are destroyed whatever the outcome.
    ///
    /// # Errors
    /// [`CryptoError::InvalidInput`] on wrong lengths or a missing/unexpected X25519 key;
    /// [`CryptoError::VerificationFailed`] if X25519 yields a low-order/zero result.
    /// (A tampered ML-KEM ciphertext does **not** error: implicit rejection yields an unrelated
    /// secret, and the handshake then fails at the first authenticated record.)
    pub fn finish(self, mlkem_ct: &[u8], peer_x25519: Option<&[u8]>) -> Result<SharedSecret, CryptoError> {
        let ss_kem = mlkem_decapsulate(self.alg, &self.dk, mlkem_ct)?;
        let ss_x = match (&self.x25519, peer_x25519) {
            (Some((sk, _)), Some(peer)) => Some(x25519_shared(sk, peer)?),
            (None, None) => None,
            _ => return Err(CryptoError::InvalidInput),
        };
        combine(self.alg, &ss_kem, ss_x.as_ref().map(|x| &x[..]))
    }
}

/// What the responder sends back.
pub struct KexResponse {
    /// ML-KEM ciphertext.
    pub mlkem_ct: Vec<u8>,
    /// Responder's ephemeral X25519 public key (hybrid suite only).
    pub x25519_public: Option<[u8; X25519_LEN]>,
}

/// The responder side: encapsulates to the initiator's key (and runs X25519 in hybrid mode).
/// The FIPS 203 encapsulation-key check runs inside `encapsulate` (ADR-0001).
///
/// # Errors
/// [`CryptoError::InvalidInput`] on wrong lengths or X25519 presence mismatch;
/// [`CryptoError::VerificationFailed`] if the peer's ML-KEM key fails validation or X25519 yields
/// a low-order/zero result.
pub fn respond(
    alg: KexAlg,
    peer_mlkem_ek: &[u8],
    peer_x25519: Option<&[u8]>,
) -> Result<(KexResponse, SharedSecret), CryptoError> {
    if peer_mlkem_ek.len() != alg.mlkem_ek_len() || alg.uses_x25519() != peer_x25519.is_some() {
        return Err(CryptoError::InvalidInput);
    }
    let ek = EncapsulationKey::new(alg.kem(), peer_mlkem_ek).map_err(|_| CryptoError::VerificationFailed)?;
    let (ct, ss) = ek.encapsulate().map_err(|_| CryptoError::VerificationFailed)?;
    let ss_kem = Zeroizing::new(ss.as_ref().to_vec());
    drop(ss);
    let (x_pub, ss_x) = match peer_x25519 {
        Some(peer) => {
            let sk = agreement::PrivateKey::generate(&agreement::X25519)?;
            let shared = x25519_shared(&sk, peer)?;
            (Some(x25519_public(&sk)?), Some(shared))
        }
        None => (None, None),
    };
    let secret = combine(alg, &ss_kem, ss_x.as_ref().map(|x| &x[..]))?;
    Ok((KexResponse { mlkem_ct: ct.as_ref().to_vec(), x25519_public: x_pub }, secret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wycheproof::TestResult;

    const ALL: [KexAlg; 3] = [KexAlg::X25519MlKem768, KexAlg::MlKem768, KexAlg::MlKem1024];

    #[test]
    fn roundtrip_all_suites() {
        for alg in ALL {
            let init = KexInitiator::generate(alg).unwrap();
            assert_eq!(init.mlkem_public().len(), alg.mlkem_ek_len());
            let (resp, ss_r) = respond(alg, init.mlkem_public(), init.x25519_public().map(|x| &x[..])).unwrap();
            assert_eq!(resp.mlkem_ct.len(), alg.mlkem_ct_len());
            let ss_i = init.finish(&resp.mlkem_ct, resp.x25519_public.as_ref().map(|x| &x[..])).unwrap();
            assert_eq!(ss_i.expose(), ss_r.expose());
            assert_eq!(ss_i.expose().len(), alg.shared_secret_len());
        }
    }

    #[test]
    fn tampered_ciphertext_gives_unrelated_secret() {
        let init = KexInitiator::generate(KexAlg::MlKem768).unwrap();
        let (mut resp, ss_r) = respond(KexAlg::MlKem768, init.mlkem_public(), None).unwrap();
        resp.mlkem_ct[0] ^= 1;
        let ss_i = init.finish(&resp.mlkem_ct, None).unwrap();
        assert_ne!(ss_i.expose(), ss_r.expose());
    }

    #[test]
    fn rejects_bad_lengths_and_presence_mismatch() {
        let init = KexInitiator::generate(KexAlg::X25519MlKem768).unwrap();
        let x = init.x25519_public().copied();
        let ek = init.mlkem_public().to_vec();
        assert!(respond(KexAlg::X25519MlKem768, &ek, None).is_err());
        assert!(respond(KexAlg::MlKem768, &ek, x.as_ref().map(|x| &x[..])).is_err());
        assert!(respond(KexAlg::X25519MlKem768, &ek[1..], x.as_ref().map(|x| &x[..])).is_err());
        assert!(respond(KexAlg::MlKem1024, &ek, None).is_err());
        let (resp, _) = respond(KexAlg::X25519MlKem768, &ek, x.as_ref().map(|x| &x[..])).unwrap();
        assert!(init.finish(&resp.mlkem_ct, None).is_err());
    }

    #[test]
    fn rejects_low_order_x25519() {
        let init = KexInitiator::generate(KexAlg::X25519MlKem768).unwrap();
        let r = respond(KexAlg::X25519MlKem768, init.mlkem_public(), Some(&[0u8; 32]));
        assert_eq!(r.err(), Some(CryptoError::VerificationFailed));
    }

    #[test]
    fn rejects_mlkem_key_with_coefficient_out_of_range() {
        // FIPS 203 §7.2 modulus check (ADR-0001): first coefficient := 0xFFF >= q.
        let init = KexInitiator::generate(KexAlg::MlKem768).unwrap();
        let mut ek = init.mlkem_public().to_vec();
        ek[0] = 0xFF;
        ek[1] |= 0x0F;
        assert_eq!(respond(KexAlg::MlKem768, &ek, None).err(), Some(CryptoError::VerificationFailed));
    }

    fn wycheproof_param(alg: KexAlg) -> wycheproof::mlkem::MlKemParameterSet {
        match alg {
            KexAlg::MlKem1024 => wycheproof::mlkem::MlKemParameterSet::MlKem1024,
            _ => wycheproof::mlkem::MlKemParameterSet::MlKem768,
        }
    }

    /// Wycheproof ML-KEM key-generation vectors give (seed, ek, expanded dk). aws-lc-rs cannot
    /// derive `ek` from an imported raw dk (ADR-0001 addendum), so the pair is checked by
    /// behaviour instead: aws-lc encapsulates to the vector's `ek` and must recover the same
    /// secret by decapsulating with the vector's `dk`. The independent RustCrypto implementation
    /// must also expand the seed to exactly this `ek`.
    #[test]
    fn wycheproof_mlkem_keygen_vectors_pairwise() {
        use ml_kem::{FromSeed, MlKem768, MlKem1024, kem::KeyExport};
        use wycheproof::mlkem::{TestName, TestSet};
        for (name, alg) in
            [(TestName::MlKem768KeyGenSeed, KexAlg::MlKem768), (TestName::MlKem1024KeyGenSeed, KexAlg::MlKem1024)]
        {
            let set = TestSet::load(name).unwrap();
            let mut n = 0;
            for g in &set.test_groups {
                assert_eq!(g.parameter_set, wycheproof_param(alg));
                for t in &g.tests {
                    let (Some(seed), Some(dk), Some(ek)) = (&t.seed, &t.decaps_key, &t.encaps_key) else { continue };
                    let (resp, ss) = respond(alg, ek, None).unwrap();
                    let key = DecapsulationKey::new(alg.kem(), dk).unwrap();
                    let recovered = mlkem_decapsulate(alg, &key, &resp.mlkem_ct).unwrap();
                    assert_eq!(&recovered[..], ss.expose(), "tcId {}", t.tc_id);

                    let seed: [u8; 64] = seed[..].try_into().unwrap();
                    let rc_ek = match alg {
                        KexAlg::MlKem1024 => MlKem1024::from_seed(&seed.into()).1.to_bytes().to_vec(),
                        _ => MlKem768::from_seed(&seed.into()).1.to_bytes().to_vec(),
                    };
                    assert_eq!(&rc_ek[..], &ek[..], "tcId {}", t.tc_id);
                    n += 1;
                }
            }
            assert!(n > 0);
        }
    }

    /// Wycheproof ML-KEM decapsulation with expanded keys, including malformed keys/ciphertexts.
    #[test]
    fn wycheproof_mlkem_semi_expanded_decaps() {
        use wycheproof::mlkem::{TestName, TestSet};
        for (name, alg) in [
            (TestName::MlKem768SemiExpandedDecaps, KexAlg::MlKem768),
            (TestName::MlKem1024SemiExpandedDecaps, KexAlg::MlKem1024),
        ] {
            let set = TestSet::load(name).unwrap();
            let mut n = 0;
            for g in &set.test_groups {
                for t in &g.tests {
                    let outcome = (|| -> Result<Zeroizing<Vec<u8>>, CryptoError> {
                        let dk = t.decaps_key.as_ref().ok_or(CryptoError::InvalidInput)?;
                        let ct = t.ct.as_ref().ok_or(CryptoError::InvalidInput)?;
                        let key = DecapsulationKey::new(alg.kem(), dk).map_err(|_| CryptoError::InvalidInput)?;
                        mlkem_decapsulate(alg, &key, ct)
                    })();
                    match t.result {
                        TestResult::Valid => {
                            let k = t.shared_secret.as_ref().unwrap();
                            assert_eq!(&outcome.unwrap()[..], &k[..], "tcId {}", t.tc_id);
                        }
                        TestResult::Invalid => {
                            // Must not produce the vector's secret; most are rejected outright.
                            if let (Ok(got), Some(k)) = (&outcome, &t.shared_secret) {
                                assert_ne!(&got[..], &k[..], "tcId {} accepted an invalid key", t.tc_id);
                            }
                        }
                        TestResult::Acceptable => {}
                    }
                    n += 1;
                }
            }
            assert!(n > 0);
        }
    }

    /// Wycheproof ML-KEM encapsulation vectors: every key marked invalid (e.g. modulus overflow)
    /// must be rejected by `respond`, and every valid key accepted.
    #[test]
    fn wycheproof_mlkem_encaps_key_validation() {
        use wycheproof::mlkem::{TestName, TestSet};
        for (name, alg) in
            [(TestName::MlKem768Encaps, KexAlg::MlKem768), (TestName::MlKem1024Encaps, KexAlg::MlKem1024)]
        {
            let set = TestSet::load(name).unwrap();
            let (mut valid, mut invalid) = (0, 0);
            for g in &set.test_groups {
                for t in &g.tests {
                    let Some(ek) = &t.encaps_key else { continue };
                    let r = respond(alg, ek, None);
                    match t.result {
                        TestResult::Valid => {
                            r.unwrap();
                            valid += 1;
                        }
                        TestResult::Invalid => {
                            assert!(r.is_err(), "tcId {} invalid key accepted", t.tc_id);
                            invalid += 1;
                        }
                        TestResult::Acceptable => {}
                    }
                }
            }
            assert!(valid > 0 && invalid > 0, "valid {valid} invalid {invalid}");
        }
    }

    /// Wycheproof ML-KEM decapsulation from seeds. aws-lc-rs has no seeded key generation, so the
    /// independent RustCrypto implementation expands the seed. That expansion is cross-checked
    /// against the vector's `ek`, and aws-lc performs the decapsulation under test.
    #[test]
    fn wycheproof_mlkem_seed_decaps_with_independent_expansion() {
        #[allow(deprecated)]
        use ml_kem::ExpandedKeyEncoding;
        use ml_kem::{FromSeed, MlKem768, kem::KeyExport};
        use wycheproof::mlkem::{TestName, TestSet};
        let set = TestSet::load(TestName::MlKem768).unwrap();
        let mut n = 0;
        for g in &set.test_groups {
            for t in &g.tests {
                let (Some(seed), Some(ct)) = (&t.seed, &t.ct) else { continue };
                let Ok(seed_arr) = <&[u8; 64]>::try_from(&seed[..]) else { continue };
                let (rc_dk, rc_ek) = MlKem768::from_seed(&(*seed_arr).into());
                if let Some(ek) = &t.encaps_key {
                    assert_eq!(&rc_ek.to_bytes()[..], &ek[..], "tcId {}", t.tc_id);
                }
                #[allow(deprecated)]
                let expanded = rc_dk.to_expanded_bytes();
                let key = DecapsulationKey::new(&kem::ML_KEM_768, &expanded).unwrap();
                let got = mlkem_decapsulate(KexAlg::MlKem768, &key, ct);
                match t.result {
                    TestResult::Valid => {
                        assert_eq!(&got.unwrap()[..], &t.shared_secret.as_ref().unwrap()[..], "tcId {}", t.tc_id);
                        n += 1;
                    }
                    TestResult::Invalid => assert!(got.is_err(), "tcId {}", t.tc_id),
                    TestResult::Acceptable => {}
                }
            }
        }
        assert!(n > 0);
    }

    /// Wycheproof X25519 through our wrapper: valid vectors must match; any vector whose shared
    /// secret is all-zero must be rejected (QS-DOC-03 §7.3).
    #[test]
    fn wycheproof_x25519() {
        use wycheproof::xdh::{TestName, TestSet};
        let set = TestSet::load(TestName::X25519).unwrap();
        let mut n = 0;
        for g in &set.test_groups {
            for t in &g.tests {
                let sk = agreement::PrivateKey::from_private_key(&agreement::X25519, &t.private_key).unwrap();
                let r = x25519_shared(&sk, &t.public_key);
                let zero = t.shared_secret.iter().all(|b| *b == 0);
                if zero {
                    assert!(r.is_err(), "tcId {} accepted zero secret", t.tc_id);
                } else if t.result == TestResult::Valid {
                    assert_eq!(&r.unwrap()[..], &t.shared_secret[..], "tcId {}", t.tc_id);
                } else if let Ok(s) = r {
                    assert_eq!(&s[..], &t.shared_secret[..], "tcId {}", t.tc_id);
                }
                n += 1;
            }
        }
        assert!(n > 100);
    }

    /// Differential: aws-lc encapsulates to a RustCrypto key; RustCrypto must decapsulate to the
    /// same secret.
    #[test]
    fn differential_mlkem_768_against_rustcrypto() {
        use ml_kem::{
            FromSeed, MlKem768,
            kem::{Decapsulate, KeyExport},
        };
        for i in 0..20u8 {
            let (rc_dk, rc_ek) = MlKem768::from_seed(&[i; 64].into());
            let (resp, ss) = respond(KexAlg::MlKem768, &rc_ek.to_bytes(), None).unwrap();
            let ct = <&[u8; 1088]>::try_from(&resp.mlkem_ct[..]).unwrap();
            let theirs = rc_dk.decapsulate(&(*ct).into());
            assert_eq!(&theirs[..], ss.expose());
        }
    }
}
