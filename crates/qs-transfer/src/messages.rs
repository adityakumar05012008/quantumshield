//! Transfer messages (QS-DOC-06 §3–4): control messages and bulk-record bodies.

use qs_crypto::hash::HASH_LEN;
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};

/// Control types (QS-DOC-06 §3).
pub mod control_type {
    /// `TransferOffer`.
    pub const OFFER: u16 = 0x0200;
    /// `TransferAccept` (also resume).
    pub const ACCEPT: u16 = 0x0201;
    /// `TransferDecline`.
    pub const DECLINE: u16 = 0x0202;
    /// `TransferCancel`.
    pub const CANCEL: u16 = 0x0203;
    /// `EntryComplete`.
    pub const ENTRY_COMPLETE: u16 = 0x0204;
    /// `TransferDone`.
    pub const DONE: u16 = 0x0205;
    /// `TransferPause`.
    pub const PAUSE: u16 = 0x0206;

    /// Whether `t` belongs to the transfer protocol.
    #[must_use]
    pub fn is_transfer(t: u16) -> bool {
        (0x0200..=0x02FF).contains(&t)
    }
}

/// Most parts of one offer.
pub const MAX_OFFER_PARTS: u32 = 32;
/// Largest offer part (2 MiB).
pub const MAX_OFFER_PART: usize = 1 << 21;
/// Most leaves in one `LeafHashes` record.
pub const MAX_LEAVES_PER_RECORD: usize = 65_536;

/// Reason codes (QS-DOC-06 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// 1: the user declined.
    Declined,
    /// 2: `expires_at` passed.
    Expired,
    /// 3: over the receiver's limits or free space.
    TooLarge,
    /// 4: chunk, Merkle or SHA-384 failure.
    Integrity,
    /// 5: a source file changed after the pre-pass.
    SourceChanged,
    /// 6: the manifest failed to verify or validate.
    BadOffer,
    /// 7: the user cancelled.
    Cancelled,
    /// 8: a local error.
    Internal,
    /// Any other code (shown as "cancelled").
    Other(u16),
}

impl Reason {
    /// The wire code.
    #[must_use]
    pub fn code(self) -> u16 {
        match self {
            Self::Declined => 1,
            Self::Expired => 2,
            Self::TooLarge => 3,
            Self::Integrity => 4,
            Self::SourceChanged => 5,
            Self::BadOffer => 6,
            Self::Cancelled => 7,
            Self::Internal => 8,
            Self::Other(c) => c,
        }
    }

    /// From a wire code.
    #[must_use]
    pub fn from_code(c: u16) -> Self {
        match c {
            1 => Self::Declined,
            2 => Self::Expired,
            3 => Self::TooLarge,
            4 => Self::Integrity,
            5 => Self::SourceChanged,
            6 => Self::BadOffer,
            7 => Self::Cancelled,
            8 => Self::Internal,
            c => Self::Other(c),
        }
    }

    /// Plain-language description for the user.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::Declined => "declined by the recipient",
            Self::Expired => "the offer expired",
            Self::TooLarge => "too large for the recipient (limits or free space)",
            Self::Integrity => "stopped: received data failed an integrity check",
            Self::SourceChanged => "stopped: a file changed while it was being sent",
            Self::BadOffer => "rejected: the offer did not verify",
            Self::Cancelled | Self::Other(_) => "cancelled",
            Self::Internal => "stopped by a local error",
        }
    }
}

/// `ChunkRange { uint64 first; uint64 count; }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRange {
    /// First chunk index.
    pub first: u64,
    /// Number of chunks (≥ 1).
    pub count: u64,
}

/// `EntryNeed { uint32 entry_index; ChunkRange ranges<0..2^24-1>; }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryNeed {
    /// Entry index.
    pub entry_index: u32,
    /// Ascending, non-overlapping ranges.
    pub ranges: Vec<ChunkRange>,
}

/// A decoded transfer control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// `TransferOffer` (one part).
    Offer {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Part index.
        part_index: u32,
        /// Number of parts.
        part_count: u32,
        /// TK in part 0, empty otherwise.
        tk: Vec<u8>,
        /// Slice of the encoded `SignedManifest`.
        part: Vec<u8>,
    },
    /// `TransferAccept` (also resume).
    Accept {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Chunks still needed.
        need: Vec<EntryNeed>,
    },
    /// `TransferDecline`.
    Decline {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Reason.
        reason: Reason,
    },
    /// `TransferCancel`.
    Cancel {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Reason.
        reason: Reason,
    },
    /// `EntryComplete`.
    EntryComplete {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Entry index.
        entry_index: u32,
        /// SHA-384 of the received file.
        sha384: [u8; HASH_LEN],
    },
    /// `TransferDone`.
    Done {
        /// Transfer id.
        transfer_id: [u8; 32],
    },
    /// `TransferPause`.
    Pause {
        /// Transfer id.
        transfer_id: [u8; 32],
    },
}

impl Control {
    /// The transfer this message is about.
    #[must_use]
    pub fn transfer_id(&self) -> &[u8; 32] {
        match self {
            Self::Offer { transfer_id, .. }
            | Self::Accept { transfer_id, .. }
            | Self::Decline { transfer_id, .. }
            | Self::Cancel { transfer_id, .. }
            | Self::EntryComplete { transfer_id, .. }
            | Self::Done { transfer_id }
            | Self::Pause { transfer_id } => transfer_id,
        }
    }

    /// `(msg_type, body)` for [`qs_proto::Session::send_control`].
    ///
    /// # Errors
    /// [`WireError::TooLong`] if a field exceeds its encodable length.
    pub fn encode(&self) -> qs_wire::Result<(u16, Vec<u8>)> {
        let mut w = Writer::new();
        let t = match self {
            Self::Offer { transfer_id, part_index, part_count, tk, part } => {
                w.fixed(transfer_id).u32(*part_index).u32(*part_count);
                w.vec(Prefix::U8, tk)?;
                w.vec(Prefix::U24, part)?;
                control_type::OFFER
            }
            Self::Accept { transfer_id, need } => {
                w.fixed(transfer_id);
                w.nested(Prefix::U24, |w| {
                    for n in need {
                        w.u32(n.entry_index);
                        w.nested(Prefix::U24, |w| {
                            for r in &n.ranges {
                                w.u64(r.first).u64(r.count);
                            }
                            Ok(())
                        })?;
                    }
                    Ok(())
                })?;
                control_type::ACCEPT
            }
            Self::Decline { transfer_id, reason } => {
                w.fixed(transfer_id).u16(reason.code());
                control_type::DECLINE
            }
            Self::Cancel { transfer_id, reason } => {
                w.fixed(transfer_id).u16(reason.code());
                control_type::CANCEL
            }
            Self::EntryComplete { transfer_id, entry_index, sha384 } => {
                w.fixed(transfer_id).u32(*entry_index).fixed(sha384);
                control_type::ENTRY_COMPLETE
            }
            Self::Done { transfer_id } => {
                w.fixed(transfer_id);
                control_type::DONE
            }
            Self::Pause { transfer_id } => {
                w.fixed(transfer_id);
                control_type::PAUSE
            }
        };
        Ok((t, w.into_bytes()))
    }

    /// Decodes a transfer control message strictly.
    ///
    /// # Errors
    /// Any [`WireError`]; [`WireError::InvalidValue`] for a type outside the transfer range.
    pub fn decode(msg_type: u16, body: &[u8]) -> qs_wire::Result<Self> {
        let mut r = Reader::new(body);
        let transfer_id: [u8; 32] = r.fixed()?;
        let m = match msg_type {
            control_type::OFFER => {
                let part_index = r.u32()?;
                let part_count = r.u32()?;
                if part_count == 0 || part_count > MAX_OFFER_PARTS || part_index >= part_count {
                    return Err(WireError::InvalidValue);
                }
                let tk = r.vec(Prefix::U8, 0, 32)?.to_vec();
                if (part_index == 0) != (tk.len() == 32) || !(tk.is_empty() || tk.len() == 32) {
                    return Err(WireError::InvalidValue);
                }
                let part = r.vec(Prefix::U24, 1, MAX_OFFER_PART)?.to_vec();
                Self::Offer { transfer_id, part_index, part_count, tk, part }
            }
            control_type::ACCEPT => {
                let mut nr = r.nested(Prefix::U24, 0, 0xFF_FFFF)?;
                let mut need = Vec::new();
                while !nr.is_empty() {
                    let entry_index = nr.u32()?;
                    let mut rr = nr.nested(Prefix::U24, 0, 0xFF_FFFF)?;
                    let mut ranges = Vec::new();
                    let mut next = 0u64;
                    while !rr.is_empty() {
                        let first = rr.u64()?;
                        let count = rr.u64()?;
                        if count == 0 || first < next {
                            return Err(WireError::InvalidValue);
                        }
                        next = first.checked_add(count).ok_or(WireError::InvalidValue)?;
                        ranges.push(ChunkRange { first, count });
                    }
                    need.push(EntryNeed { entry_index, ranges });
                }
                Self::Accept { transfer_id, need }
            }
            control_type::DECLINE => Self::Decline { transfer_id, reason: Reason::from_code(r.u16()?) },
            control_type::CANCEL => Self::Cancel { transfer_id, reason: Reason::from_code(r.u16()?) },
            control_type::ENTRY_COMPLETE => {
                Self::EntryComplete { transfer_id, entry_index: r.u32()?, sha384: r.fixed()? }
            }
            control_type::DONE => Self::Done { transfer_id },
            control_type::PAUSE => Self::Pause { transfer_id },
            _ => return Err(WireError::InvalidValue),
        };
        r.finish()?;
        Ok(m)
    }
}

/// `LeafHashes` record body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafHashes {
    /// Transfer id.
    pub transfer_id: [u8; 32],
    /// Entry index.
    pub entry_index: u32,
    /// Index of the first leaf in `leaves`.
    pub first_leaf: u32,
    /// Concatenated 48-byte leaves.
    pub leaves: Vec<u8>,
}

impl Encode for LeafHashes {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.fixed(&self.transfer_id).u32(self.entry_index).u32(self.first_leaf);
        w.vec(Prefix::U24, &self.leaves)?;
        Ok(())
    }
}

impl<'a> Decode<'a> for LeafHashes {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        let transfer_id = r.fixed()?;
        let entry_index = r.u32()?;
        let first_leaf = r.u32()?;
        let leaves = r.vec(Prefix::U24, HASH_LEN, HASH_LEN * MAX_LEAVES_PER_RECORD)?;
        if leaves.len() % HASH_LEN != 0 {
            return Err(WireError::InvalidValue);
        }
        Ok(Self { transfer_id, entry_index, first_leaf, leaves: leaves.to_vec() })
    }
}

/// `Chunk` record body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// Transfer id.
    pub transfer_id: [u8; 32],
    /// Entry index.
    pub entry_index: u32,
    /// Chunk index.
    pub chunk_index: u64,
    /// AES-256-GCM ciphertext with tag.
    pub ciphertext: Vec<u8>,
}

impl Encode for Chunk {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.fixed(&self.transfer_id).u32(self.entry_index).u64(self.chunk_index);
        w.vec(Prefix::U24, &self.ciphertext)?;
        Ok(())
    }
}

impl<'a> Decode<'a> for Chunk {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        Ok(Self {
            transfer_id: r.fixed()?,
            entry_index: r.u32()?,
            chunk_index: r.u64()?,
            ciphertext: r.vec(Prefix::U24, 16, 0xFF_FFFF)?.to_vec(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn control_round_trips() {
        let id = [3u8; 32];
        for m in [
            Control::Offer { transfer_id: id, part_index: 0, part_count: 2, tk: vec![1; 32], part: vec![9; 10] },
            Control::Offer { transfer_id: id, part_index: 1, part_count: 2, tk: vec![], part: vec![9; 1] },
            Control::Accept {
                transfer_id: id,
                need: vec![
                    EntryNeed {
                        entry_index: 0,
                        ranges: vec![ChunkRange { first: 0, count: 3 }, ChunkRange { first: 5, count: 1 }],
                    },
                    EntryNeed { entry_index: 2, ranges: vec![] },
                ],
            },
            Control::Accept { transfer_id: id, need: vec![] },
            Control::Decline { transfer_id: id, reason: Reason::Declined },
            Control::Cancel { transfer_id: id, reason: Reason::Other(999) },
            Control::EntryComplete { transfer_id: id, entry_index: 7, sha384: [5; 48] },
            Control::Done { transfer_id: id },
            Control::Pause { transfer_id: id },
        ] {
            let (t, b) = m.encode().unwrap();
            assert!(control_type::is_transfer(t));
            assert_eq!(Control::decode(t, &b).unwrap(), m);
        }
    }

    #[test]
    fn malformed_controls_are_rejected() {
        let id = [3u8; 32];
        // TK missing from part 0, TK present in part 1, part index out of range.
        for (pi, pc, tk) in [(0u32, 1u32, vec![]), (1, 2, vec![1; 32]), (2, 2, vec![]), (0, 33, vec![1; 32])] {
            let mut w = Writer::new();
            w.fixed(&id).u32(pi).u32(pc);
            w.vec(Prefix::U8, &tk).unwrap();
            w.vec(Prefix::U24, &[1]).unwrap();
            assert!(Control::decode(control_type::OFFER, &w.into_bytes()).is_err(), "{pi} {pc}");
        }
        // Overlapping ranges.
        let bad = Control::Accept {
            transfer_id: id,
            need: vec![EntryNeed {
                entry_index: 0,
                ranges: vec![ChunkRange { first: 0, count: 3 }, ChunkRange { first: 2, count: 1 }],
            }],
        };
        let (t, b) = bad.encode().unwrap();
        assert!(Control::decode(t, &b).is_err());
        // Trailing bytes, unknown type.
        let (t, mut b) = Control::Done { transfer_id: id }.encode().unwrap();
        b.push(0);
        assert!(Control::decode(t, &b).is_err());
        assert!(Control::decode(0x02FF, &[0; 32]).is_err());
    }
}
