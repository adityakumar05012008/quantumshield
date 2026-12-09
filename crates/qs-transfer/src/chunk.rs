//! Chunk keys, AAD, Merkle leaves and roots (QS-DOC-03 §11.2–11.4).

use qs_crypto::aead::ChunkKey;
use qs_crypto::hash::{Digest, HASH_LEN, sha384_parts};
use qs_crypto::kdf::Prk;
use zeroize::Zeroizing;

use crate::TransferError;

/// One chunk key covers at most 2^34 bytes (16 GiB) of plaintext.
const SEGMENT_BYTES: u64 = 1 << 34;

/// `leaf_i = H(0x00 ‖ u64(i) ‖ P_i)`.
#[must_use]
pub fn leaf(index: u64, plaintext: &[u8]) -> Digest {
    sha384_parts(&[&[0x00], &index.to_be_bytes(), plaintext])
}

fn node(left: &Digest, right: &Digest) -> Digest {
    sha384_parts(&[&[0x01], left.as_ref(), right.as_ref()])
}

/// RFC 9162 Merkle tree head over leaf hashes (`leaves` must be non-empty).
#[must_use]
pub fn merkle_root(leaves: &[Digest]) -> Digest {
    match leaves.len() {
        0 => sha384_parts(&[]),
        1 => leaves[0],
        n => {
            // Largest power of two strictly smaller than n.
            let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
            node(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
        }
    }
}

/// Splits concatenated 48-byte leaves into digests.
///
/// # Errors
/// [`TransferError::Protocol`] if the length is not a multiple of 48.
pub fn split_leaves(bytes: &[u8]) -> Result<Vec<Digest>, TransferError> {
    let (leaves, rest) = bytes.as_chunks::<HASH_LEN>();
    if leaves.is_empty() || !rest.is_empty() {
        return Err(TransferError::Protocol("leaf list length"));
    }
    Ok(leaves.to_vec())
}

/// The per-transfer key schedule: `PRK_T = HKDF-Extract(transfer_id, TK)`.
pub struct TransferKeys {
    prk: Prk,
    transfer_id: [u8; 32],
    chunk_size: u32,
    mh: Digest,
}

impl TransferKeys {
    /// Derives `PRK_T` for a transfer.
    #[must_use]
    pub fn new(tk: &Zeroizing<[u8; 32]>, transfer_id: [u8; 32], chunk_size: u32, mh: Digest) -> Self {
        Self { prk: Prk::extract(&transfer_id, tk.as_ref()), transfer_id, chunk_size, mh }
    }

    fn segment(&self, chunk_index: u64) -> u32 {
        let per_key = (SEGMENT_BYTES / u64::from(self.chunk_size.max(1))).max(1);
        u32::try_from(chunk_index / per_key).unwrap_or(u32::MAX)
    }

    /// `CK[e, s]` for the segment that holds `chunk_index`.
    ///
    /// # Errors
    /// [`TransferError::Crypto`] on library failure.
    pub fn chunk_key(&self, entry_index: u32, chunk_index: u64) -> Result<ChunkKey, TransferError> {
        let mut ctx = [0u8; 8];
        ctx[..4].copy_from_slice(&entry_index.to_be_bytes());
        ctx[4..].copy_from_slice(&self.segment(chunk_index).to_be_bytes());
        let key = self.prk.expand_label_key::<32>("chunk key", &ctx).map_err(|_| TransferError::Crypto)?;
        ChunkKey::new(&key).map_err(|_| TransferError::Crypto)
    }

    /// `AAD_i = "qs1 chunk" ‖ transfer_id ‖ u32(e) ‖ u64(i) ‖ u32(chunk_count) ‖ u8(final) ‖ MH`.
    #[must_use]
    pub fn aad(&self, entry_index: u32, chunk_index: u64, chunk_count: u32) -> Vec<u8> {
        let mut a = Vec::with_capacity(9 + 32 + 4 + 8 + 4 + 1 + HASH_LEN);
        a.extend_from_slice(b"qs1 chunk");
        a.extend_from_slice(&self.transfer_id);
        a.extend_from_slice(&entry_index.to_be_bytes());
        a.extend_from_slice(&chunk_index.to_be_bytes());
        a.extend_from_slice(&chunk_count.to_be_bytes());
        a.push(u8::from(is_final(chunk_index, chunk_count)));
        a.extend_from_slice(self.mh.as_ref());
        a
    }

    /// Encrypts chunk `chunk_index` of entry `entry_index` in place.
    ///
    /// # Errors
    /// [`TransferError::Crypto`] on library failure.
    pub fn seal(
        &self,
        entry_index: u32,
        chunk_index: u64,
        chunk_count: u32,
        buf: &mut Vec<u8>,
    ) -> Result<(), TransferError> {
        let key = self.chunk_key(entry_index, chunk_index)?;
        let aad = self.aad(entry_index, chunk_index, chunk_count);
        key.seal(chunk_index, is_final(chunk_index, chunk_count), &aad, buf).map_err(|_| TransferError::Crypto)
    }

    /// Decrypts and authenticates a chunk in place; returns the plaintext slice.
    ///
    /// # Errors
    /// [`TransferError::ChunkAuth`] if it does not authenticate.
    pub fn open<'a>(
        &self,
        entry_index: u32,
        chunk_index: u64,
        chunk_count: u32,
        buf: &'a mut [u8],
    ) -> Result<&'a mut [u8], TransferError> {
        let key = self.chunk_key(entry_index, chunk_index)?;
        let aad = self.aad(entry_index, chunk_index, chunk_count);
        key.open(chunk_index, is_final(chunk_index, chunk_count), &aad, buf).map_err(|_| TransferError::ChunkAuth)
    }
}

/// Whether `chunk_index` is the last chunk of its entry.
#[must_use]
pub fn is_final(chunk_index: u64, chunk_count: u32) -> bool {
    chunk_index + 1 == u64::from(chunk_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(b: u8) -> Digest {
        Digest::from([b; HASH_LEN])
    }

    #[test]
    fn merkle_follows_rfc9162_split() {
        let l: Vec<Digest> = (0..5).map(d).collect();
        // n = 5: k = 4 → H(1, MTH(0..4), MTH(4..5)); MTH(0..4) = H(1, H(1,l0,l1), H(1,l2,l3)).
        let left = node(&node(&l[0], &l[1]), &node(&l[2], &l[3]));
        assert_eq!(merkle_root(&l), node(&left, &l[4]));
        assert_eq!(merkle_root(&l[..1]), l[0]);
        assert_eq!(merkle_root(&l[..3]), node(&node(&l[0], &l[1]), &l[2]));
    }

    #[test]
    fn chunk_round_trip_and_binding() {
        let tk = Zeroizing::new([7u8; 32]);
        let k = TransferKeys::new(&tk, [1; 32], 1 << 20, d(9));
        let mut buf = b"hello".to_vec();
        k.seal(0, 3, 4, &mut buf).unwrap();
        let mut c = buf.clone();
        assert_eq!(k.open(0, 3, 4, &mut c).unwrap(), b"hello");
        // Any change of index, entry, count or MH fails.
        for (e, i, n) in [(1, 3, 4), (0, 2, 4), (0, 3, 5)] {
            let mut c = buf.clone();
            assert!(k.open(e, i, n, &mut c).is_err(), "{e} {i} {n}");
        }
        let other = TransferKeys::new(&tk, [1; 32], 1 << 20, d(8));
        let mut c = buf.clone();
        assert!(other.open(0, 3, 4, &mut c).is_err());
    }

    #[test]
    fn segments_change_every_16_gib() {
        let k = TransferKeys::new(&Zeroizing::new([0; 32]), [0; 32], 1 << 20, d(0));
        assert_eq!(k.segment(0), 0);
        assert_eq!(k.segment((1 << 14) - 1), 0);
        assert_eq!(k.segment(1 << 14), 1);
    }
}
