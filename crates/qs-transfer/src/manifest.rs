//! The signed manifest (QS-DOC-03 §11.4) and the receiver's offer checks (QS-DOC-06 §4.1).

use qs_crypto::hash::{Digest, HASH_LEN, sha384};
use qs_crypto::sig::{self, SigAlg};
use qs_proto::identity::DeviceId;
use qs_proto::{IdentityDocument, LocalIdentity};
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};

use crate::TransferError;
use crate::path::check_paths;

/// Manifest format version.
pub const MANIFEST_VERSION: u16 = 0x0001;
/// Signature label for manifests (`SigInput("manifest", …)`).
pub const MANIFEST_SIG_LABEL: &str = "manifest";
/// Smallest allowed chunk size (64 KiB).
pub const MIN_CHUNK_SIZE: u32 = 1 << 16;
/// Largest chunk size in QS1 (2 MiB, QS-DOC-06 §2).
pub const MAX_CHUNK_SIZE: u32 = 1 << 21;
/// Default chunk size (1 MiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 1 << 20;
/// Most entries in one transfer (QS-DOC-06 §2).
pub const MAX_ENTRIES: usize = 100_000;
/// Largest encoded signed manifest (64 MiB, QS-DOC-06 §2).
pub const MAX_MANIFEST_BYTES: usize = 64 << 20;
/// Longest note, in bytes.
pub const MAX_NOTE: usize = 1024;
/// Longest offer lifetime accepted (30 days).
pub const MAX_LIFETIME_MS: u64 = 30 * 24 * 3600 * 1000;
/// Default offer lifetime (7 days).
pub const DEFAULT_LIFETIME_MS: u64 = 7 * 24 * 3600 * 1000;
/// Clock skew tolerated for `created_at` (5 minutes).
pub const MAX_SKEW_MS: u64 = 5 * 60 * 1000;

/// Entry type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// 1: a regular file.
    File,
    /// 2: a directory.
    Directory,
}

/// One file or directory of a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Position in `entries`.
    pub entry_index: u32,
    /// File or directory.
    pub kind: EntryKind,
    /// `/`-separated relative path (validated, QS-DOC-06 §5).
    pub rel_path: String,
    /// Plaintext size in bytes (0 for a directory).
    pub size: u64,
    /// Modification time, ms since the Unix epoch (informational).
    pub mtime: u64,
    /// `max(1, ⌈size / chunk_size⌉)` for a file, 0 for a directory.
    pub chunk_count: u32,
    /// Merkle root over the plaintext chunk leaves (all zero for a directory).
    pub merkle_root: [u8; HASH_LEN],
    /// SHA-384 of the whole plaintext file (all zero for a directory).
    pub sha384: [u8; HASH_LEN],
}

/// The transfer manifest (QS-DOC-03 §11.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Random transfer identifier.
    pub transfer_id: [u8; 32],
    /// The sender's DeviceId.
    pub sender: DeviceId,
    /// Recipient DeviceIds (one for a pairwise transfer).
    pub recipients: Vec<DeviceId>,
    /// Group identifier, empty for a pairwise transfer.
    pub group_id: Vec<u8>,
    /// Group epoch, 0 for a pairwise transfer.
    pub group_epoch: u64,
    /// Creation time, ms since the Unix epoch.
    pub created_at: u64,
    /// Expiry, ms since the Unix epoch.
    pub expires_at: u64,
    /// Chunk size in bytes.
    pub chunk_size: u32,
    /// Files and directories, in order.
    pub entries: Vec<Entry>,
    /// Optional message from the sender.
    pub note: String,
}

impl Encode for Entry {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u32(self.entry_index).u8(match self.kind {
            EntryKind::File => 1,
            EntryKind::Directory => 2,
        });
        w.vec(Prefix::U16, self.rel_path.as_bytes())?;
        w.u64(self.size).u64(self.mtime).u32(self.chunk_count).fixed(&self.merkle_root).fixed(&self.sha384);
        Ok(())
    }
}

impl<'a> Decode<'a> for Entry {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        let entry_index = r.u32()?;
        let kind = match r.u8()? {
            1 => EntryKind::File,
            2 => EntryKind::Directory,
            _ => return Err(WireError::InvalidValue),
        };
        let path = r.vec(Prefix::U16, 1, 4096)?;
        let rel_path = core::str::from_utf8(path).map_err(|_| WireError::InvalidValue)?.to_owned();
        Ok(Self {
            entry_index,
            kind,
            rel_path,
            size: r.u64()?,
            mtime: r.u64()?,
            chunk_count: r.u32()?,
            merkle_root: r.fixed()?,
            sha384: r.fixed()?,
        })
    }
}

impl Encode for Manifest {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u16(MANIFEST_VERSION).fixed(&self.transfer_id).fixed(&self.sender);
        w.nested(Prefix::U16, |w| {
            for r in &self.recipients {
                w.fixed(r);
            }
            Ok(())
        })?;
        w.vec(Prefix::U8, &self.group_id)?;
        w.u64(self.group_epoch).u64(self.created_at).u64(self.expires_at).u32(self.chunk_size);
        w.nested(Prefix::U32, |w| {
            for e in &self.entries {
                e.encode(w)?;
            }
            Ok(())
        })?;
        w.vec(Prefix::U16, self.note.as_bytes())?;
        Ok(())
    }
}

impl<'a> Decode<'a> for Manifest {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        if r.u16()? != MANIFEST_VERSION {
            return Err(WireError::InvalidValue);
        }
        let transfer_id = r.fixed()?;
        let sender = r.fixed()?;
        let rec = r.vec(Prefix::U16, 32, 0xFFFF)?;
        let (ids, rest) = rec.as_chunks::<32>();
        if !rest.is_empty() {
            return Err(WireError::InvalidValue);
        }
        let recipients = ids.to_vec();
        let group_id = r.vec(Prefix::U8, 0, 32)?.to_vec();
        let group_epoch = r.u64()?;
        let created_at = r.u64()?;
        let expires_at = r.u64()?;
        let chunk_size = r.u32()?;
        let mut er = r.nested(Prefix::U32, 1, MAX_MANIFEST_BYTES)?;
        let mut entries = Vec::new();
        while !er.is_empty() {
            if entries.len() == MAX_ENTRIES {
                return Err(WireError::InvalidValue);
            }
            entries.push(Entry::decode(&mut er)?);
        }
        let note = r.vec(Prefix::U16, 0, MAX_NOTE)?;
        let note = core::str::from_utf8(note).map_err(|_| WireError::InvalidValue)?.to_owned();
        Ok(Self {
            transfer_id,
            sender,
            recipients,
            group_id,
            group_epoch,
            created_at,
            expires_at,
            chunk_size,
            entries,
            note,
        })
    }
}

/// `max(1, ⌈size / chunk_size⌉)`, or `None` if it does not fit in 32 bits.
#[must_use]
pub fn chunk_count(size: u64, chunk_size: u32) -> Option<u32> {
    let cs = u64::from(chunk_size.max(1));
    u32::try_from(size.div_ceil(cs).max(1)).ok()
}

/// Plaintext length of chunk `index` of a file of `size` bytes.
#[must_use]
pub fn chunk_len(size: u64, chunk_size: u32, index: u64) -> u64 {
    let start = index.saturating_mul(u64::from(chunk_size));
    size.saturating_sub(start).min(u64::from(chunk_size))
}

/// A manifest with its sender's signature. Keeps the exact encoded manifest bytes, so `MH` and
/// the signature are always computed over what was received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedManifest {
    manifest: Manifest,
    encoded: Vec<u8>,
    sig_alg: SigAlg,
    signature: Vec<u8>,
}

impl SignedManifest {
    /// Encodes and signs `manifest` with the local identity.
    ///
    /// # Errors
    /// [`TransferError::Invalid`] if the manifest does not encode; [`TransferError::Crypto`] if
    /// signing fails.
    pub fn sign(manifest: Manifest, me: &LocalIdentity) -> Result<Self, TransferError> {
        let encoded = manifest.to_bytes().map_err(|_| TransferError::Invalid("manifest too large"))?;
        if encoded.len() > MAX_MANIFEST_BYTES {
            return Err(TransferError::Invalid("manifest too large"));
        }
        let signature = me.sign(MANIFEST_SIG_LABEL, &encoded).map_err(|_| TransferError::Crypto)?;
        Ok(Self { manifest, encoded, sig_alg: me.doc().sig_alg(), signature })
    }

    /// The manifest.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// `MH = H(encode(manifest))`.
    #[must_use]
    pub fn mh(&self) -> Digest {
        sha384(&self.encoded)
    }

    /// Verifies the signature under `sender`'s identity key, and that the manifest names that
    /// sender.
    ///
    /// # Errors
    /// [`TransferError::BadOffer`] on any mismatch.
    pub fn verify(&self, sender: &IdentityDocument) -> Result<(), TransferError> {
        if self.manifest.sender != *sender.device_id() || self.sig_alg != sender.sig_alg() {
            return Err(TransferError::BadOffer("not signed by the session peer"));
        }
        sig::verify(self.sig_alg, sender.sig_pk(), MANIFEST_SIG_LABEL, &self.encoded, &self.signature)
            .map_err(|_| TransferError::BadOffer("manifest signature does not verify"))
    }
}

impl Encode for SignedManifest {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.fixed(&self.encoded).u16(self.sig_alg.id());
        w.vec(Prefix::U16, &self.signature)?;
        Ok(())
    }
}

impl<'a> Decode<'a> for SignedManifest {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        let before = r.remaining();
        let rest = r.peek_rest();
        let manifest = Manifest::decode(r)?;
        let used = before - r.remaining();
        let encoded = rest[..used].to_vec();
        let sig_alg = SigAlg::from_id(r.u16()?).ok_or(WireError::InvalidValue)?;
        let signature = r.vec(Prefix::U16, 1, 0xFFFF)?.to_vec();
        Ok(Self { manifest, encoded, sig_alg, signature })
    }
}

/// Checks QS-DOC-06 §4.1 items 3–7 for a pairwise offer received by `me` at `now_ms`.
/// (Items 1–2 are decoding and [`SignedManifest::verify`]; item 8, local limits, belongs to the
/// receiver's store.)
///
/// # Errors
/// [`TransferError::BadOffer`] or [`TransferError::Expired`] with the first failed check.
pub fn validate_pairwise(m: &Manifest, me: &DeviceId, offered_id: &[u8; 32], now_ms: u64) -> Result<(), TransferError> {
    let bad = TransferError::BadOffer;
    if !m.recipients.contains(me) {
        return Err(bad("this device is not a recipient"));
    }
    if !m.group_id.is_empty() || m.group_epoch != 0 {
        return Err(bad("group transfers are not supported yet"));
    }
    if &m.transfer_id != offered_id {
        return Err(bad("transfer id mismatch"));
    }
    if m.created_at > now_ms.saturating_add(MAX_SKEW_MS) || m.expires_at > m.created_at.saturating_add(MAX_LIFETIME_MS)
    {
        return Err(bad("bad timestamps"));
    }
    if now_ms >= m.expires_at {
        return Err(TransferError::Expired);
    }
    if !m.chunk_size.is_power_of_two() || !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&m.chunk_size) {
        return Err(bad("chunk size not allowed"));
    }
    if m.entries.is_empty() || m.entries.len() > MAX_ENTRIES {
        return Err(bad("entry count out of range"));
    }
    for (i, e) in m.entries.iter().enumerate() {
        if usize::try_from(e.entry_index).ok() != Some(i) {
            return Err(bad("entries out of order"));
        }
        match e.kind {
            EntryKind::Directory => {
                if e.size != 0 || e.chunk_count != 0 || e.merkle_root != [0; HASH_LEN] || e.sha384 != [0; HASH_LEN] {
                    return Err(bad("malformed directory entry"));
                }
            }
            EntryKind::File => {
                if chunk_count(e.size, m.chunk_size) != Some(e.chunk_count) {
                    return Err(bad("chunk count does not match size"));
                }
            }
        }
    }
    check_paths(m.entries.iter().map(|e| (e.rel_path.as_str(), e.kind == EntryKind::Directory)))
        .map_err(TransferError::BadOffer)
}
