//! AES-256-GCM with nonce construction owned by the key type (QS-DOC-03 §8, §11).
//!
//! There is no public API that accepts a nonce. Each key type derives its nonces from state
//! that guarantees uniqueness for that key:
//!
//! | Type | Nonce | Uniqueness argument |
//! |---|---|---|
//! | [`SealingChain`] / [`OpeningChain`] | `iv XOR (0⁴ ‖ u64 seq)` | `seq` is owned and strictly increasing; hard cap 2³² |
//! | [`ChunkKey`] | `u8 final ‖ 0³ ‖ u64 chunk_index` | one key per (transfer, entry, segment); each index sealed once |
//! | [`OneShotKey`] | all-zero | the key is consumed by its single use |
//! | [`StorageKey`] | 96 random bits, drawn inside `seal` | collision probability ≤ 2⁻³³ over the per-key cap of 2³⁰ seals (QS-DOC-03 §14) |

use crate::{
    CryptoError,
    kdf::{Prk, Secret48},
};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroizing;

/// AES-256 key length.
pub const KEY_LEN: usize = 32;
/// GCM nonce length.
pub const NONCE_LEN: usize = 12;
/// GCM tag length.
pub const TAG_LEN: usize = 16;
/// Hard cap on records per chain secret. QS-DOC-03 §8.3 requires a KeyUpdate long before this.
pub const MAX_SEQ: u64 = 1 << 32;

fn less_safe_key(key: &[u8; KEY_LEN]) -> Result<LessSafeKey, CryptoError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CryptoError::Internal)?;
    Ok(LessSafeKey::new(unbound))
}

fn seal(key: &LessSafeKey, nonce: [u8; NONCE_LEN], aad: &[u8], buf: &mut Vec<u8>) -> Result<(), CryptoError> {
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buf)
        .map_err(|_| CryptoError::Internal)
}

fn open<'a>(
    key: &LessSafeKey,
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    buf: &'a mut [u8],
) -> Result<&'a mut [u8], CryptoError> {
    if buf.len() < TAG_LEN {
        return Err(CryptoError::VerificationFailed);
    }
    key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buf)
        .map_err(|_| CryptoError::VerificationFailed)
}

fn chain_key_iv(traffic_secret: &Secret48) -> Result<(LessSafeKey, [u8; NONCE_LEN]), CryptoError> {
    let prk = Prk::from_secret(traffic_secret);
    let key = prk.expand_label_key::<KEY_LEN>("key", b"")?;
    let iv = prk.expand_label_key::<NONCE_LEN>("iv", b"")?;
    Ok((less_safe_key(&key)?, *iv))
}

fn chain_nonce(iv: &[u8; NONCE_LEN], seq: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *iv;
    for (n, s) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *n ^= s;
    }
    nonce
}

/// The sending half of one record chain (one direction of one stream, one secret epoch).
pub struct SealingChain {
    key: LessSafeKey,
    iv: [u8; NONCE_LEN],
    seq: u64,
}

impl SealingChain {
    /// Derives `key = Expand-Label(S, "key")`, `iv = Expand-Label(S, "iv")` from a traffic secret.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library failure.
    pub fn new(traffic_secret: &Secret48) -> Result<Self, CryptoError> {
        let (key, iv) = chain_key_iv(traffic_secret)?;
        Ok(Self { key, iv, seq: 0 })
    }

    /// Encrypts `buf` in place and appends the tag, using the next sequence number.
    ///
    /// # Errors
    /// [`CryptoError::LimitExceeded`] once [`MAX_SEQ`] records have been sealed.
    pub fn seal(&mut self, aad: &[u8], buf: &mut Vec<u8>) -> Result<(), CryptoError> {
        if self.seq >= MAX_SEQ {
            return Err(CryptoError::LimitExceeded);
        }
        seal(&self.key, chain_nonce(&self.iv, self.seq), aad, buf)?;
        self.seq += 1;
        Ok(())
    }

    /// Records sealed so far under this secret.
    #[must_use]
    pub fn records(&self) -> u64 {
        self.seq
    }
}

/// The receiving half of one record chain.
pub struct OpeningChain {
    key: LessSafeKey,
    iv: [u8; NONCE_LEN],
    seq: u64,
}

impl OpeningChain {
    /// See [`SealingChain::new`].
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library failure.
    pub fn new(traffic_secret: &Secret48) -> Result<Self, CryptoError> {
        let (key, iv) = chain_key_iv(traffic_secret)?;
        Ok(Self { key, iv, seq: 0 })
    }

    /// Decrypts and authenticates the next record in place, returning the plaintext.
    /// The sequence number only advances on success; any failure must end the session.
    ///
    /// # Errors
    /// [`CryptoError::VerificationFailed`] if the record does not authenticate as the next one.
    pub fn open<'a>(&mut self, aad: &[u8], buf: &'a mut [u8]) -> Result<&'a mut [u8], CryptoError> {
        if self.seq >= MAX_SEQ {
            return Err(CryptoError::LimitExceeded);
        }
        let pt = open(&self.key, chain_nonce(&self.iv, self.seq), aad, buf)?;
        self.seq += 1;
        Ok(pt)
    }

    /// Records opened so far under this secret.
    #[must_use]
    pub fn records(&self) -> u64 {
        self.seq
    }
}

/// Derives the next chain secret: `S' = Expand-Label(S, "traffic upd", "", 48)` (KeyUpdate).
///
/// # Errors
/// [`CryptoError::Internal`] on library failure.
pub fn next_traffic_secret(secret: &Secret48) -> Result<Secret48, CryptoError> {
    Prk::from_secret(secret).expand_label_secret("traffic upd", b"")
}

/// A file-chunk key `CK[e, s]` (QS-DOC-03 §11.2–11.3). The nonce is built from the chunk
/// index and the final-chunk flag.
pub struct ChunkKey(LessSafeKey);

fn chunk_nonce(chunk_index: u64, final_chunk: bool) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[0] = u8::from(final_chunk);
    n[4..].copy_from_slice(&chunk_index.to_be_bytes());
    n
}

impl ChunkKey {
    /// Wraps a derived chunk key.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library failure.
    pub fn new(key: &Zeroizing<[u8; KEY_LEN]>) -> Result<Self, CryptoError> {
        Ok(Self(less_safe_key(key)?))
    }

    /// Encrypts chunk `chunk_index` in place and appends the tag. Callers must never seal two
    /// different plaintexts under the same index (QS-DOC-03 §11.6, TOCTOU guard).
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library failure.
    pub fn seal(&self, chunk_index: u64, final_chunk: bool, aad: &[u8], buf: &mut Vec<u8>) -> Result<(), CryptoError> {
        seal(&self.0, chunk_nonce(chunk_index, final_chunk), aad, buf)
    }

    /// Decrypts and authenticates chunk `chunk_index` in place.
    ///
    /// # Errors
    /// [`CryptoError::VerificationFailed`] if it does not authenticate.
    pub fn open<'a>(
        &self,
        chunk_index: u64,
        final_chunk: bool,
        aad: &[u8],
        buf: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        open(&self.0, chunk_nonce(chunk_index, final_chunk), aad, buf)
    }
}

/// A key that encrypts exactly once, with an all-zero nonce (QS-DOC-03 §11.5 TK wrapping).
/// `seal` and `open` consume the key.
pub struct OneShotKey(LessSafeKey);

impl OneShotKey {
    /// Wraps a derived single-use key.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library failure.
    pub fn new(key: &Zeroizing<[u8; KEY_LEN]>) -> Result<Self, CryptoError> {
        Ok(Self(less_safe_key(key)?))
    }

    /// Encrypts `buf` in place and appends the tag, consuming the key.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library failure.
    pub fn seal(self, aad: &[u8], buf: &mut Vec<u8>) -> Result<(), CryptoError> {
        seal(&self.0, [0u8; NONCE_LEN], aad, buf)
    }

    /// Decrypts and authenticates `buf` in place, consuming the key.
    ///
    /// # Errors
    /// [`CryptoError::VerificationFailed`] if it does not authenticate.
    pub fn open<'a>(self, aad: &[u8], buf: &'a mut [u8]) -> Result<&'a mut [u8], CryptoError> {
        open(&self.0, [0u8; NONCE_LEN], aad, buf)
    }
}

/// Maximum seals under one [`StorageKey`] (QS-DOC-03 §14: the key rotates before 2^30).
pub const MAX_STORAGE_SEALS: u64 = 1 << 30;

/// A key for data at rest (key files, database columns): every seal draws a fresh random 96-bit
/// nonce inside this type and prepends it to the output. Callers track the number of seals across
/// processes and rotate the key before [`MAX_STORAGE_SEALS`].
pub struct StorageKey(LessSafeKey);

impl StorageKey {
    /// Wraps a 32-byte key (KWK, DSK-derived table key, …).
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on library failure.
    pub fn new(key: &Zeroizing<[u8; KEY_LEN]>) -> Result<Self, CryptoError> {
        Ok(Self(less_safe_key(key)?))
    }

    /// Returns `nonce ‖ ciphertext ‖ tag`.
    ///
    /// # Errors
    /// [`CryptoError::Internal`] on RNG or library failure.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce: [u8; NONCE_LEN] = crate::rand::array()?;
        let mut buf = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
        buf.extend_from_slice(plaintext);
        seal(&self.0, nonce, aad, &mut buf)?;
        let mut out = Vec::with_capacity(NONCE_LEN + buf.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    /// Opens `nonce ‖ ciphertext ‖ tag`. The plaintext is returned in zeroising storage.
    ///
    /// # Errors
    /// [`CryptoError::VerificationFailed`] if it is too short or does not authenticate.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (nonce, ct) = sealed.split_at_checked(NONCE_LEN).ok_or(CryptoError::VerificationFailed)?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::VerificationFailed)?;
        let mut buf = Zeroizing::new(ct.to_vec());
        let n = open(&self.0, nonce, aad, &mut buf)?.len();
        buf.truncate(n);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;
    use wycheproof::{
        TestResult,
        aead::{TestName, TestSet},
    };

    fn secret(b: u8) -> Secret48 {
        Secret48::from_slice(&[b; 48]).unwrap()
    }

    /// AES-256-GCM against Wycheproof (256-bit keys, 96-bit IVs, 128-bit tags only:
    /// the only parameters QuantumShield uses).
    #[test]
    fn wycheproof_aes_256_gcm() {
        let set = TestSet::load(TestName::AesGcm).unwrap();
        let mut checked = 0;
        for group in &set.test_groups {
            if group.key_size != 256 || group.nonce_size != 96 || group.tag_size != 128 {
                continue;
            }
            for t in &group.tests {
                let mut key_arr = [0u8; KEY_LEN];
                key_arr.copy_from_slice(&t.key);
                let key = less_safe_key(&key_arr).unwrap();
                let mut nonce = [0u8; NONCE_LEN];
                nonce.copy_from_slice(&t.nonce);
                let mut ct = [&t.ct[..], &t.tag[..]].concat();
                let opened = open(&key, nonce, &t.aad, &mut ct).map(|p| p.to_vec());
                match t.result {
                    TestResult::Valid | TestResult::Acceptable => {
                        assert_eq!(opened.as_deref(), Ok(&t.pt[..]), "tcId {}", t.tc_id);
                        let mut buf = t.pt.to_vec();
                        seal(&key, nonce, &t.aad, &mut buf).unwrap();
                        assert_eq!(buf, [&t.ct[..], &t.tag[..]].concat(), "tcId {}", t.tc_id);
                    }
                    TestResult::Invalid => assert!(opened.is_err(), "tcId {}", t.tc_id),
                }
                checked += 1;
            }
        }
        assert!(checked > 20, "too few vectors: {checked}");
    }

    /// Differential test against RustCrypto aes-gcm.
    #[test]
    fn matches_independent_aes_gcm() {
        use aes_gcm::{
            Aes256Gcm, KeyInit,
            aead::{Aead, Payload},
        };
        let key = [9u8; 32];
        let nonce = [3u8; 12];
        let mut buf = b"QuantumShield chunk".to_vec();
        seal(&less_safe_key(&key).unwrap(), nonce, b"aad", &mut buf).unwrap();
        let rc = Aes256Gcm::new_from_slice(&key).unwrap();
        let theirs = rc.encrypt(&nonce.into(), Payload { msg: b"QuantumShield chunk", aad: b"aad" }).unwrap();
        assert_eq!(buf, theirs);
    }

    #[test]
    fn chain_roundtrip_and_ordering() {
        let mut tx = SealingChain::new(&secret(1)).unwrap();
        let mut rx = OpeningChain::new(&secret(1)).unwrap();
        let mut records = Vec::new();
        for i in 0..5u8 {
            let mut b = vec![i; 10];
            tx.seal(b"hdr", &mut b).unwrap();
            records.push(b);
        }
        // Replaying or skipping a record fails: the receiver expects exactly the next seq.
        let mut skipped = records[1].clone();
        assert_eq!(rx.open(b"hdr", &mut skipped).err(), Some(CryptoError::VerificationFailed));
        for (i, r) in records.iter().enumerate() {
            let mut b = r.clone();
            assert_eq!(rx.open(b"hdr", &mut b).unwrap(), &[u8::try_from(i).unwrap(); 10][..]);
        }
        let mut replay = records[0].clone();
        assert!(rx.open(b"hdr", &mut replay).is_err());
        assert_eq!(rx.records(), 5);
    }

    #[test]
    fn chain_rejects_tamper_wrong_aad_wrong_key() {
        let mut tx = SealingChain::new(&secret(1)).unwrap();
        let mut b = b"payload".to_vec();
        tx.seal(b"hdr", &mut b).unwrap();
        for i in 0..b.len() {
            let mut t = b.clone();
            t[i] ^= 0x80;
            assert!(OpeningChain::new(&secret(1)).unwrap().open(b"hdr", &mut t).is_err());
        }
        assert!(OpeningChain::new(&secret(1)).unwrap().open(b"HDR", &mut b.clone()).is_err());
        assert!(OpeningChain::new(&secret(2)).unwrap().open(b"hdr", &mut b.clone()).is_err());
        assert!(OpeningChain::new(&secret(1)).unwrap().open(b"hdr", &mut b[..10].to_vec()).is_err());
    }

    #[test]
    fn key_update_changes_keys() {
        let s0 = secret(5);
        let s1 = next_traffic_secret(&s0).unwrap();
        assert_ne!(s0.expose(), s1.expose());
        let mut tx = SealingChain::new(&s1).unwrap();
        let mut b = b"x".to_vec();
        tx.seal(b"", &mut b).unwrap();
        assert!(OpeningChain::new(&s0).unwrap().open(b"", &mut b.clone()).is_err());
        OpeningChain::new(&s1).unwrap().open(b"", &mut b).unwrap();
    }

    #[test]
    fn chain_nonces_unique() {
        let iv = [0xA5u8; 12];
        let nonces: HashSet<_> = (0..100_000u64).map(|s| chain_nonce(&iv, s)).collect();
        assert_eq!(nonces.len(), 100_000);
    }

    #[test]
    fn chunk_nonce_layout_and_final_flag_binding() {
        assert_eq!(chunk_nonce(0x0102, true), [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]);
        let ck = ChunkKey::new(&Zeroizing::new([7; 32])).unwrap();
        let mut b = b"last chunk".to_vec();
        ck.seal(3, true, b"aad", &mut b).unwrap();
        // Same index without the final flag (truncation attack) does not authenticate.
        assert!(ck.open(3, false, b"aad", &mut b.clone()).is_err());
        assert!(ck.open(4, true, b"aad", &mut b.clone()).is_err());
        assert_eq!(ck.open(3, true, b"aad", &mut b).unwrap(), b"last chunk");
    }

    #[test]
    fn one_shot_roundtrip() {
        let k = Zeroizing::new([1u8; 32]);
        let mut b = vec![0xEE; 32];
        OneShotKey::new(&k).unwrap().seal(b"wrap", &mut b).unwrap();
        assert!(OneShotKey::new(&k).unwrap().open(b"other", &mut b.clone()).is_err());
        assert_eq!(OneShotKey::new(&k).unwrap().open(b"wrap", &mut b).unwrap(), &[0xEE; 32]);
    }

    #[test]
    fn storage_key_roundtrip_fresh_nonces_and_tamper() {
        let k = StorageKey::new(&Zeroizing::new([4u8; 32])).unwrap();
        let a = k.seal(b"file", b"seed bytes").unwrap();
        let b = k.seal(b"file", b"seed bytes").unwrap();
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN], "fresh random nonce per seal");
        assert_eq!(a.len(), NONCE_LEN + 10 + TAG_LEN);
        assert_eq!(&k.open(b"file", &a).unwrap()[..], b"seed bytes");
        assert!(k.open(b"other", &a).is_err());
        for i in 0..a.len() {
            let mut t = a.clone();
            t[i] ^= 1;
            assert!(k.open(b"file", &t).is_err());
        }
        assert!(k.open(b"file", &a[..NONCE_LEN + TAG_LEN - 1]).is_err());
        assert!(StorageKey::new(&Zeroizing::new([5u8; 32])).unwrap().open(b"file", &a).is_err());
    }

    proptest! {
        #[test]
        fn chain_roundtrip_arbitrary(payloads in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..512), 1..20),
                                     aad in proptest::collection::vec(any::<u8>(), 0..16)) {
            let mut tx = SealingChain::new(&secret(9)).unwrap();
            let mut rx = OpeningChain::new(&secret(9)).unwrap();
            for p in &payloads {
                let mut b = p.clone();
                tx.seal(&aad, &mut b).unwrap();
                prop_assert_eq!(b.len(), p.len() + TAG_LEN);
                prop_assert_eq!(rx.open(&aad, &mut b).unwrap(), &p[..]);
            }
        }
    }
}
