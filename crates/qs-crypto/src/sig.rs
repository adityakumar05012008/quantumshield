//! ML-DSA (FIPS 204) device identities and purpose-labelled signatures (QS-DOC-03 §2.3, §4).
//!
//! Every signature is over `SigInput(label, data) = "QS1-SIG" ‖ 0x00 ‖ u8 len(label) ‖ label ‖ data`
//! with the FIPS 204 context string left empty (aws-lc-rs does not expose it, ADR-0001), so a
//! signature made for one purpose can never verify for another.

use crate::{CryptoError, rand};
use aws_lc_rs::signature::{
    self, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm,
    UnparsedPublicKey,
};
use zeroize::Zeroizing;

/// FIPS 204 key-generation seed length (ξ).
pub const SEED_LEN: usize = 32;

const SIG_INPUT_PREFIX: &[u8] = b"QS1-SIG\x00";

/// Identity signature algorithm (QS-DOC-03 §2.2 SigAlg registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigAlg {
    /// ML-DSA-65 (`0x0001`), the default.
    MlDsa65,
    /// ML-DSA-87 (`0x0002`), the High profile.
    MlDsa87,
}

impl SigAlg {
    /// Wire identifier.
    #[must_use]
    pub fn id(self) -> u16 {
        match self {
            Self::MlDsa65 => 0x0001,
            Self::MlDsa87 => 0x0002,
        }
    }

    /// Parses a wire identifier.
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::MlDsa65),
            0x0002 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// Public key length (1952 or 2592).
    #[must_use]
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Signature length (3309 or 4627).
    #[must_use]
    pub fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    fn signing(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa65 => &ML_DSA_65_SIGNING,
            Self::MlDsa87 => &ML_DSA_87_SIGNING,
        }
    }

    fn verification(self) -> &'static signature::PqdsaVerificationAlgorithm {
        match self {
            Self::MlDsa65 => &ML_DSA_65,
            Self::MlDsa87 => &ML_DSA_87,
        }
    }
}

/// The 32-byte FIPS 204 seed from which an identity key is derived. This is the form in which
/// identity keys are stored (encrypted under the KWK, QS-DOC-03 §4.4). Zeroised on drop.
pub struct IdentitySeed(Zeroizing<[u8; SEED_LEN]>);

impl IdentitySeed {
    /// Loads a seed from (decrypted) storage.
    ///
    /// # Errors
    /// [`CryptoError::InvalidInput`] if `bytes` is not 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SEED_LEN {
            return Err(CryptoError::InvalidInput);
        }
        let mut s = Zeroizing::new([0u8; SEED_LEN]);
        s.copy_from_slice(bytes);
        Ok(Self(s))
    }

    /// Exposes the seed for encrypted persistence only.
    #[must_use]
    pub fn expose(&self) -> &[u8; SEED_LEN] {
        &self.0
    }
}

/// `SigInput(label, data)`.
///
/// # Errors
/// [`CryptoError::InvalidInput`] if the label is empty or longer than 255 bytes.
pub fn sig_input(label: &str, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let len = u8::try_from(label.len()).map_err(|_| CryptoError::InvalidInput)?;
    if len == 0 {
        return Err(CryptoError::InvalidInput);
    }
    let mut m = Vec::with_capacity(SIG_INPUT_PREFIX.len() + 1 + label.len() + data.len());
    m.extend_from_slice(SIG_INPUT_PREFIX);
    m.push(len);
    m.extend_from_slice(label.as_bytes());
    m.extend_from_slice(data);
    Ok(m)
}

/// A device identity signing key. The private key lives inside aws-lc and is cleansed on drop.
pub struct IdentityKeyPair {
    alg: SigAlg,
    kp: PqdsaKeyPair,
}

impl IdentityKeyPair {
    /// Generates a new identity from a fresh random seed. Returns the seed for encrypted storage.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library or RNG failure.
    pub fn generate(alg: SigAlg) -> Result<(Self, IdentitySeed), CryptoError> {
        let seed = IdentitySeed(rand::secret_array::<SEED_LEN>()?);
        let kp = Self::from_seed(alg, &seed)?;
        Ok((kp, seed))
    }

    /// Re-creates an identity from its stored seed (deterministic, FIPS 204 `KeyGen_internal`).
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library failure.
    pub fn from_seed(alg: SigAlg, seed: &IdentitySeed) -> Result<Self, CryptoError> {
        let kp = PqdsaKeyPair::from_seed(alg.signing(), seed.expose()).map_err(|_| CryptoError::Internal)?;
        Ok(Self { alg, kp })
    }

    /// The algorithm.
    #[must_use]
    pub fn alg(&self) -> SigAlg {
        self.alg
    }

    /// The encoded public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.kp.public_key().as_ref()
    }

    /// Signs `SigInput(label, data)` with hedged ML-DSA, then verifies the result before
    /// returning it (fault-attack countermeasure, QS-DOC-01 IR-6).
    ///
    /// # Errors
    /// [`CryptoError::InvalidInput`] for a bad label; [`CryptoError::Internal`] if signing fails
    /// or the self-check does not pass.
    pub fn sign(&self, label: &str, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let msg = sig_input(label, data)?;
        let mut sig = vec![0u8; self.alg.signature_len()];
        let n = self.kp.sign(&msg, &mut sig).map_err(|_| CryptoError::Internal)?;
        sig.truncate(n);
        verify_raw(self.alg, self.public_key(), &msg, &sig).map_err(|_| CryptoError::Internal)?;
        Ok(sig)
    }
}

/// Verifies a purpose-labelled signature.
///
/// # Errors
/// [`CryptoError::VerificationFailed`] for a wrong-length key or signature or a bad signature;
/// [`CryptoError::InvalidInput`] for a bad label.
pub fn verify(alg: SigAlg, public_key: &[u8], label: &str, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    verify_raw(alg, public_key, &sig_input(label, data)?, signature)
}

fn verify_raw(alg: SigAlg, public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    if public_key.len() != alg.public_key_len() || signature.len() != alg.signature_len() {
        return Err(CryptoError::VerificationFailed);
    }
    UnparsedPublicKey::new(alg.verification(), public_key)
        .verify(msg, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wycheproof::TestResult;

    #[test]
    fn sign_verify_and_label_separation() {
        for alg in [SigAlg::MlDsa65, SigAlg::MlDsa87] {
            let (kp, seed) = IdentityKeyPair::generate(alg).unwrap();
            assert_eq!(kp.public_key().len(), alg.public_key_len());
            let sig = kp.sign("manifest", b"data").unwrap();
            assert_eq!(sig.len(), alg.signature_len());
            verify(alg, kp.public_key(), "manifest", b"data", &sig).unwrap();
            // Wrong label, data, key, or algorithm: all rejected.
            assert!(verify(alg, kp.public_key(), "roster commit", b"data", &sig).is_err());
            assert!(verify(alg, kp.public_key(), "manifest", b"datb", &sig).is_err());
            let (other, _) = IdentityKeyPair::generate(alg).unwrap();
            assert!(verify(alg, other.public_key(), "manifest", b"data", &sig).is_err());
            let wrong = if alg == SigAlg::MlDsa65 { SigAlg::MlDsa87 } else { SigAlg::MlDsa65 };
            assert!(verify(wrong, kp.public_key(), "manifest", b"data", &sig).is_err());
            // Deterministic regeneration from the seed.
            let again = IdentityKeyPair::from_seed(alg, &seed).unwrap();
            assert_eq!(again.public_key(), kp.public_key());
        }
    }

    #[test]
    fn signing_is_hedged() {
        let (kp, _) = IdentityKeyPair::generate(SigAlg::MlDsa65).unwrap();
        assert_ne!(kp.sign("x", b"m").unwrap(), kp.sign("x", b"m").unwrap());
    }

    #[test]
    fn sig_input_is_unambiguous_at_label_boundary() {
        // ("ab", "c") and ("a", "bc") must give different signing inputs.
        assert_ne!(sig_input("ab", b"c").unwrap(), sig_input("a", b"bc").unwrap());
        assert!(sig_input("", b"x").is_err());
        assert!(sig_input(&"l".repeat(256), b"x").is_err());
        assert_eq!(&sig_input("hs responder", b"").unwrap()[..9], b"QS1-SIG\x00\x0c");
    }

    #[test]
    fn rejects_wrong_lengths() {
        let (kp, _) = IdentityKeyPair::generate(SigAlg::MlDsa65).unwrap();
        let sig = kp.sign("x", b"m").unwrap();
        assert!(verify(SigAlg::MlDsa65, &kp.public_key()[1..], "x", b"m", &sig).is_err());
        assert!(verify(SigAlg::MlDsa65, kp.public_key(), "x", b"m", &sig[1..]).is_err());
        assert!(verify(SigAlg::MlDsa65, kp.public_key(), "x", b"m", &[sig.clone(), vec![0]].concat()).is_err());
    }

    fn verify_vectors(name: wycheproof::mldsa_verify::TestName, alg: SigAlg) {
        let set = wycheproof::mldsa_verify::TestSet::load(name).unwrap();
        let (mut ok, mut bad, mut skipped) = (0, 0, 0);
        for g in &set.test_groups {
            for t in &g.tests {
                if t.ctx.as_ref().is_some_and(|c| !c.is_empty()) {
                    skipped += 1; // non-empty FIPS 204 contexts are never used by QuantumShield
                    continue;
                }
                let r = verify_raw(alg, &g.pubkey, &t.msg, &t.sig);
                match t.result {
                    TestResult::Valid => {
                        assert!(r.is_ok(), "tcId {} {}", t.tc_id, t.comment);
                        ok += 1;
                    }
                    TestResult::Invalid => {
                        assert!(r.is_err(), "tcId {} {}", t.tc_id, t.comment);
                        bad += 1;
                    }
                    TestResult::Acceptable => {}
                }
            }
        }
        assert!(ok > 0 && bad > 10, "valid {ok} invalid {bad} skipped {skipped}");
    }

    /// Wycheproof ML-DSA verification, incl. malformed hints, norm violations and bad lengths.
    #[test]
    fn wycheproof_mldsa_verify() {
        use wycheproof::mldsa_verify::TestName;
        verify_vectors(TestName::MlDsa65Verify, SigAlg::MlDsa65);
        verify_vectors(TestName::MlDsa87Verify, SigAlg::MlDsa87);
    }

    /// Wycheproof ML-DSA seeded vectors: our seed-based key generation must reproduce the
    /// vector's public key, and the vector's signatures must verify under it.
    #[test]
    fn wycheproof_mldsa_seed_keygen() {
        use wycheproof::mldsa_sign::{TestName, TestSet};
        for (name, alg) in [(TestName::MlDsa65SignSeed, SigAlg::MlDsa65), (TestName::MlDsa87SignSeed, SigAlg::MlDsa87)]
        {
            let set = TestSet::load(name).unwrap();
            let mut n = 0;
            for g in &set.test_groups {
                let (Some(seed), Some(pk)) = (&g.privseed, &g.pubkey) else { continue };
                let kp = IdentityKeyPair::from_seed(alg, &IdentitySeed::from_slice(seed).unwrap()).unwrap();
                assert_eq!(kp.public_key(), &pk[..]);
                for t in &g.tests {
                    if t.result != TestResult::Valid || t.ctx.as_ref().is_some_and(|c| !c.is_empty()) {
                        continue;
                    }
                    let Some(msg) = &t.msg else { continue };
                    verify_raw(alg, kp.public_key(), msg, &t.sig).unwrap();
                    n += 1;
                }
            }
            assert!(n > 0);
        }
    }

    /// Differential: same seed → same public key in aws-lc and RustCrypto; each verifies the
    /// other's signatures.
    #[test]
    fn differential_mldsa_65_against_rustcrypto() {
        use ml_dsa::{ExpandedSigningKey, MlDsa65, Signature};
        for i in 0..10u8 {
            let seed = IdentitySeed::from_slice(&[i; 32]).unwrap();
            let ours = IdentityKeyPair::from_seed(SigAlg::MlDsa65, &seed).unwrap();
            let rc = ExpandedSigningKey::<MlDsa65>::from_seed(&(*seed.expose()).into());
            let rc_vk = rc.verifying_key();
            assert_eq!(ours.public_key(), rc_vk.encode().as_slice());

            let msg = sig_input("differential", &[i; 100]).unwrap();
            let our_sig = ours.sign("differential", &[i; 100]).unwrap();
            let parsed = Signature::<MlDsa65>::try_from(our_sig.as_slice()).unwrap();
            assert!(rc_vk.verify_with_context(&msg, &[], &parsed));

            let rc_sig = rc.sign_deterministic(&msg, &[]).unwrap();
            verify_raw(SigAlg::MlDsa65, ours.public_key(), &msg, rc_sig.encode().as_slice()).unwrap();
        }
    }
}
