//! HKDF-SHA-384 with the TLS-1.3-style labelled expansion of QS-DOC-03 §2.3:
//!
//! ```text
//! struct { uint16 length; opaque label<4..255> = "qs1 " ‖ Label; opaque context<0..255>; } QsHkdfLabel;
//! HKDF-Expand-Label(Secret, Label, Context, L) = HKDF-Expand(Secret, QsHkdfLabel, L)
//! Derive-Secret(Secret, Label, TH)             = HKDF-Expand-Label(Secret, Label, TH, 48)
//! ```
//!
//! Raw `HKDF-Expand` with arbitrary `info` is intentionally not public: every key in
//! QuantumShield is derived through a registered label (QS-DOC-03 Appendix A).

use crate::{CryptoError, hash::Digest};
use aws_lc_rs::hkdf;
use zeroize::Zeroizing;

/// Length of key-schedule secrets (SHA-384 output length).
pub const SECRET_LEN: usize = 48;

/// Prefix applied to every label on the wire.
pub const LABEL_PREFIX: &str = "qs1 ";

/// Maximum HKDF-SHA-384 output (255 · HashLen).
const MAX_OUTPUT: usize = 255 * SECRET_LEN;

/// A 48-byte secret from the key schedule (traffic secrets, chaining values, exporter secrets).
/// Zeroised on drop. No `Debug`, no `Display`, no `Clone`.
pub struct Secret48(Zeroizing<[u8; SECRET_LEN]>);

impl Secret48 {
    /// Wraps secret bytes that are already held in zeroising storage.
    #[must_use]
    pub fn from_zeroizing(bytes: Zeroizing<[u8; SECRET_LEN]>) -> Self {
        Self(bytes)
    }

    /// Copies a secret from a slice of exactly 48 bytes (for loading persisted state).
    ///
    /// # Errors
    /// [`CryptoError::InvalidInput`] if `bytes` is not 48 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut out = Zeroizing::new([0u8; SECRET_LEN]);
        if bytes.len() != SECRET_LEN {
            return Err(CryptoError::InvalidInput);
        }
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// The all-zero value used as IKM/salt where TLS 1.3 uses `0^HashLen`.
    #[must_use]
    pub fn zero() -> Self {
        Self(Zeroizing::new([0u8; SECRET_LEN]))
    }

    /// Exposes the secret bytes. Use only to feed another primitive or to persist the value
    /// under encryption; never log or display it.
    #[must_use]
    pub fn expose(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

/// An HKDF-SHA-384 pseudorandom key. Its bytes are held inside aws-lc and never exposed.
pub struct Prk(hkdf::Prk);

struct OutLen(usize);

impl hkdf::KeyType for OutLen {
    fn len(&self) -> usize {
        self.0
    }
}

impl Prk {
    /// `HKDF-Extract(salt, ikm)` with SHA-384.
    #[must_use]
    pub fn extract(salt: &[u8], ikm: &[u8]) -> Self {
        Self(hkdf::Salt::new(hkdf::HKDF_SHA384, salt).extract(ikm))
    }

    /// Uses a 48-byte key-schedule secret directly as an HKDF PRK (as TLS 1.3 does for
    /// `Derive-Secret` outputs).
    #[must_use]
    pub fn from_secret(secret: &Secret48) -> Self {
        Self(hkdf::Prk::new_less_safe(hkdf::HKDF_SHA384, secret.expose()))
    }

    /// Raw `HKDF-Expand`. Private: public callers must use a registered label.
    fn expand_raw(&self, info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        if out.is_empty() || out.len() > MAX_OUTPUT {
            return Err(CryptoError::InvalidInput);
        }
        self.0
            .expand(info, OutLen(out.len()))
            .map_err(|_| CryptoError::Internal)?
            .fill(out)
            .map_err(|_| CryptoError::Internal)
    }

    /// `HKDF-Expand-Label(self, label, context, out.len())`.
    ///
    /// # Errors
    /// [`CryptoError::InvalidInput`] if the label is empty or too long, the context exceeds
    /// 255 bytes, or the output length is out of range.
    pub fn expand_label(&self, label: &str, context: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
        let info = hkdf_label(out.len(), label, context)?;
        self.expand_raw(&[&info], out)
    }

    /// `HKDF-Expand-Label` producing a 48-byte [`Secret48`].
    ///
    /// # Errors
    /// As [`Prk::expand_label`].
    pub fn expand_label_secret(&self, label: &str, context: &[u8]) -> Result<Secret48, CryptoError> {
        let mut out = Zeroizing::new([0u8; SECRET_LEN]);
        self.expand_label(label, context, out.as_mut())?;
        Ok(Secret48(out))
    }

    /// `HKDF-Expand-Label` producing an `N`-byte secret key (e.g. a 32-byte AEAD key).
    ///
    /// # Errors
    /// As [`Prk::expand_label`].
    pub fn expand_label_key<const N: usize>(
        &self,
        label: &str,
        context: &[u8],
    ) -> Result<Zeroizing<[u8; N]>, CryptoError> {
        let mut out = Zeroizing::new([0u8; N]);
        self.expand_label(label, context, out.as_mut())?;
        Ok(out)
    }

    /// `Derive-Secret(self, label, TH) = HKDF-Expand-Label(self, label, TH, 48)` where `TH` is
    /// an already-computed transcript hash.
    ///
    /// # Errors
    /// As [`Prk::expand_label`].
    pub fn derive_secret(&self, label: &str, transcript_hash: &Digest) -> Result<Secret48, CryptoError> {
        self.expand_label_secret(label, transcript_hash)
    }
}

/// Encodes `QsHkdfLabel` (QS-DOC-03 §2.3).
///
/// # Errors
/// [`CryptoError::InvalidInput`] on out-of-range lengths or an empty label.
pub fn hkdf_label(length: usize, label: &str, context: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let full_label_len = LABEL_PREFIX.len() + label.len();
    if label.is_empty() || full_label_len > 255 || context.len() > 255 {
        return Err(CryptoError::InvalidInput);
    }
    let length = u16::try_from(length).map_err(|_| CryptoError::InvalidInput)?;
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&length.to_be_bytes());
    info.push(u8::try_from(full_label_len).map_err(|_| CryptoError::InvalidInput)?);
    info.extend_from_slice(LABEL_PREFIX.as_bytes());
    info.extend_from_slice(label.as_bytes());
    info.push(u8::try_from(context.len()).map_err(|_| CryptoError::InvalidInput)?);
    info.extend_from_slice(context);
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wycheproof::{
        TestResult,
        hkdf::{TestName, TestSet},
    };

    /// HKDF-SHA-384 against every Wycheproof vector (independent test vectors).
    #[test]
    fn wycheproof_hkdf_sha384() {
        let set = TestSet::load(TestName::HkdfSha384).unwrap();
        let mut checked = 0;
        for group in &set.test_groups {
            for t in &group.tests {
                let prk = Prk::extract(&t.salt, &t.ikm);
                let mut out = vec![0u8; t.size];
                let r = prk.expand_raw(&[&t.info], &mut out);
                match t.result {
                    TestResult::Valid | TestResult::Acceptable => {
                        r.unwrap();
                        assert_eq!(out.as_slice(), &t.okm[..], "tcId {}", t.tc_id);
                    }
                    TestResult::Invalid => assert!(r.is_err(), "tcId {}", t.tc_id),
                }
                checked += 1;
            }
        }
        assert!(checked > 50, "too few vectors: {checked}");
    }

    /// Differential test: our Expand-Label equals RustCrypto HKDF over the same encoded label.
    #[test]
    fn expand_label_matches_independent_hkdf() {
        let secret = Secret48::from_slice(&[0x42; 48]).unwrap();
        let ctx = [7u8; 48];
        let mut ours = [0u8; 48];
        Prk::from_secret(&secret).expand_label("i ctl traffic", &ctx, &mut ours).unwrap();

        let info = hkdf_label(48, "i ctl traffic", &ctx).unwrap();
        let rc = ::hkdf::Hkdf::<sha2::Sha384>::from_prk(secret.expose()).unwrap();
        let mut theirs = [0u8; 48];
        rc.expand(&info, &mut theirs).unwrap();
        assert_eq!(ours, theirs);
    }

    #[test]
    fn label_encoding_layout() {
        let info = hkdf_label(32, "key", b"").unwrap();
        assert_eq!(info, [&[0, 32, 7][..], b"qs1 key", &[0]].concat());
    }

    #[test]
    fn labels_and_contexts_separate_outputs() {
        let prk = Prk::from_secret(&Secret48::from_slice(&[1; 48]).unwrap());
        let a = prk.expand_label_secret("i ctl traffic", b"").unwrap();
        let b = prk.expand_label_secret("r ctl traffic", b"").unwrap();
        let c = prk.expand_label_secret("i ctl traffic", b"x").unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(a.expose(), c.expose());
    }

    #[test]
    fn rejects_bad_lengths() {
        let prk = Prk::extract(b"", b"ikm");
        let mut out = [0u8; 16];
        assert_eq!(prk.expand_label("", b"", &mut out), Err(CryptoError::InvalidInput));
        assert_eq!(prk.expand_label("x", &[0u8; 256], &mut out), Err(CryptoError::InvalidInput));
        assert_eq!(prk.expand_label(&"y".repeat(252), b"", &mut out), Err(CryptoError::InvalidInput));
        let mut empty: [u8; 0] = [];
        assert_eq!(prk.expand_label("x", b"", &mut empty), Err(CryptoError::InvalidInput));
        assert!(Secret48::from_slice(&[0; 47]).is_err());
    }
}
