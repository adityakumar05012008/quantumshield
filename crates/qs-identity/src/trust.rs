//! Trust records and revocation tombstones (QS-DOC-03 §5.3, §13.5).
//!
//! ```text
//! struct {
//!     IdentityDocument peer;
//!     uint16 pinned_suite;
//!     uint8  method;                 // 1 = invite, 2 = manual
//!     uint64 paired_at;
//!     uint8  same_owner;             // 0 | 1
//!     opaque mailboxes<0..128>;      // up to 4 × 32-byte mailbox IDs
//!     uint32 k_sig_epoch;
//!     opaque k_sig[32];
//!     opaque k_sig_prev<0..32>;      // kept until the first message under k_sig arrives
//! } TrustRecord;
//! struct { opaque device_id[32]; opaque pk_hash[48]; uint64 revoked_at; uint8 reason; } Tombstone;
//! struct { opaque device_id[32]; opaque label<1..64>; } Label;   // UTF-8, the user's name for a device
//! struct {
//!     TrustRecord records<0..2^24-1>;
//!     Tombstone tombstones<0..2^24-1>;
//!     Label labels<0..2^24-1>;          // present only when it or the next list has an entry
//!     DeviceId auto_accept<32..2^24-1>; // present only when it has an entry
//! } TrustDb;
//! ```
//!
//! `auto_accept` names the paired devices whose transfers are saved without asking
//! (QS-DOC-06 §4.1). A store without labels encodes exactly as before labels existed, and one
//! without `auto_accept` exactly as before that list existed.

use crate::IdentityError;
use qs_crypto::hash::{Digest, sha384};
use qs_proto::{
    IdentityDocument, Suite, TrustedPeer,
    identity::{DeviceId, fingerprint_display},
};
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};
use zeroize::Zeroizing;

/// Maximum peer mailboxes kept per record.
pub const MAX_MAILBOXES: usize = 4;

/// How a peer was paired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingMethod {
    /// QR code or link with an invitation secret.
    Invite,
    /// Manual fingerprint comparison.
    Manual,
}

/// Why a device was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    /// 0
    Unspecified,
    /// 1
    LostOrStolen,
    /// 2
    Compromised,
    /// 3: the device retired itself (uninstall).
    Retired,
    /// 4: the user removed it.
    Removed,
}

impl RevocationReason {
    fn code(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::LostOrStolen => 1,
            Self::Compromised => 2,
            Self::Retired => 3,
            Self::Removed => 4,
        }
    }
    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => Self::Unspecified,
            1 => Self::LostOrStolen,
            2 => Self::Compromised,
            3 => Self::Retired,
            4 => Self::Removed,
            _ => return None,
        })
    }
}

/// A paired device. Its `k_sig` keys are secret and zeroised on drop; the type has no `Debug`.
pub struct TrustRecord {
    peer: IdentityDocument,
    pinned_suite: Suite,
    method: PairingMethod,
    paired_at: u64,
    same_owner: bool,
    mailboxes: Vec<[u8; 32]>,
    k_sig_epoch: u32,
    k_sig: Zeroizing<[u8; 32]>,
    k_sig_prev: Option<Zeroizing<[u8; 32]>>,
}

/// Inputs for a new trust record, produced by a completed pairing (both sides approved).
pub struct NewTrustRecord {
    /// The peer's authenticated identity document.
    pub peer: IdentityDocument,
    /// The pinned suite both sides computed and confirmed.
    pub pinned_suite: Suite,
    /// How the pairing was done.
    pub method: PairingMethod,
    /// Unix seconds.
    pub paired_at: u64,
    /// The user ticked "This is one of my own devices".
    pub same_owner: bool,
    /// The peer's signaling mailboxes.
    pub mailboxes: Vec<[u8; 32]>,
    /// `K_sig_0` from the pairing session's EMS.
    pub k_sig: Zeroizing<[u8; 32]>,
}

impl TrustRecord {
    /// Builds a record.
    ///
    /// # Errors
    /// [`IdentityError::Corrupt`] if there are too many mailboxes or the pinned suite does not
    /// permit the peer's signature algorithm.
    pub fn new(n: NewTrustRecord) -> Result<Self, IdentityError> {
        if n.mailboxes.len() > MAX_MAILBOXES || !n.pinned_suite.permits(n.peer.sig_alg()) {
            return Err(IdentityError::Corrupt);
        }
        Ok(Self {
            peer: n.peer,
            pinned_suite: n.pinned_suite,
            method: n.method,
            paired_at: n.paired_at,
            same_owner: n.same_owner,
            mailboxes: n.mailboxes,
            k_sig_epoch: 0,
            k_sig: n.k_sig,
            k_sig_prev: None,
        })
    }

    /// The peer's identity document.
    #[must_use]
    pub fn peer(&self) -> &IdentityDocument {
        &self.peer
    }
    /// The peer's device ID.
    #[must_use]
    pub fn device_id(&self) -> &DeviceId {
        self.peer.device_id()
    }
    /// The pinned suite.
    #[must_use]
    pub fn pinned_suite(&self) -> Suite {
        self.pinned_suite
    }
    /// The pairing method.
    #[must_use]
    pub fn method(&self) -> PairingMethod {
        self.method
    }
    /// When the pairing happened (Unix seconds).
    #[must_use]
    pub fn paired_at(&self) -> u64 {
        self.paired_at
    }
    /// Whether the user marked the peer as one of their own devices.
    #[must_use]
    pub fn same_owner(&self) -> bool {
        self.same_owner
    }
    /// The peer's signaling mailboxes.
    #[must_use]
    pub fn mailboxes(&self) -> &[[u8; 32]] {
        &self.mailboxes
    }
    /// The current signaling epoch.
    #[must_use]
    pub fn k_sig_epoch(&self) -> u32 {
        self.k_sig_epoch
    }
    /// The current signaling key.
    #[must_use]
    pub fn k_sig(&self) -> &[u8; 32] {
        &self.k_sig
    }
    /// The 40-digit fingerprint shown to the user.
    #[must_use]
    pub fn fingerprint_display(&self) -> String {
        fingerprint_display(&self.peer.fingerprint())
    }

    /// What the handshake needs to pin this peer.
    #[must_use]
    pub fn trusted_peer(&self) -> TrustedPeer {
        TrustedPeer {
            device_id: *self.peer.device_id(),
            sig_alg: self.peer.sig_alg(),
            sig_pk: self.peer.sig_pk().to_vec(),
            pinned_suite: self.pinned_suite,
            revoked: false,
        }
    }

    /// The previous epoch's signaling key, kept until a message under [`TrustRecord::k_sig`]
    /// arrives (QS-DOC-03 §6).
    #[must_use]
    pub fn k_sig_prev(&self) -> Option<&[u8; 32]> {
        self.k_sig_prev.as_deref()
    }

    /// Moves to `K_sig_{e+1}` after a successful session (QS-DOC-03 §6). The previous key is kept
    /// until [`TrustRecord::drop_previous_k_sig`] is called on the first message under the new one.
    pub fn advance_k_sig(&mut self, next: Zeroizing<[u8; 32]>) {
        self.k_sig_prev = Some(core::mem::replace(&mut self.k_sig, next));
        self.k_sig_epoch = self.k_sig_epoch.wrapping_add(1);
    }

    /// Erases the previous epoch's signaling key.
    pub fn drop_previous_k_sig(&mut self) {
        self.k_sig_prev = None;
    }
}

/// A revoked device: never cleared automatically (QS-DOC-03 §13.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    /// The revoked device ID.
    pub device_id: DeviceId,
    /// `SHA-384(sig_pk)` of the revoked key.
    pub pk_hash: Digest,
    /// Unix seconds.
    pub revoked_at: u64,
    /// Why.
    pub reason: RevocationReason,
}

/// Longest device label, in bytes.
pub const MAX_LABEL: usize = 64;

fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LABEL && s == s.trim() && !s.chars().any(char::is_control)
}

/// All trust state of one installation.
#[derive(Default)]
pub struct TrustStore {
    records: Vec<TrustRecord>,
    tombstones: Vec<Tombstone>,
    labels: Vec<(DeviceId, String)>,
    auto_accept: Vec<DeviceId>,
}

impl TrustStore {
    /// The trusted peers.
    #[must_use]
    pub fn records(&self) -> &[TrustRecord] {
        &self.records
    }

    /// The tombstones.
    #[must_use]
    pub fn tombstones(&self) -> &[Tombstone] {
        &self.tombstones
    }

    /// The record for `device_id`.
    #[must_use]
    pub fn get(&self, device_id: &DeviceId) -> Option<&TrustRecord> {
        self.records.iter().find(|r| r.device_id() == device_id)
    }

    /// The record for `device_id`, mutably.
    pub fn get_mut(&mut self, device_id: &DeviceId) -> Option<&mut TrustRecord> {
        self.records.iter_mut().find(|r| r.device_id() == device_id)
    }

    /// The unique record whose device ID starts with the hex prefix (at least 4 hex digits).
    ///
    /// # Errors
    /// [`IdentityError::UnknownPeer`] if none or more than one matches.
    pub fn find_by_hex_prefix(&self, prefix: &str) -> Result<&TrustRecord, IdentityError> {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.len() < 4 {
            return Err(IdentityError::UnknownPeer);
        }
        let mut hits = self.records.iter().filter(|r| crate::hex(r.device_id()).starts_with(&prefix));
        match (hits.next(), hits.next()) {
            (Some(r), None) => Ok(r),
            _ => Err(IdentityError::UnknownPeer),
        }
    }

    /// The name the user gave a paired device, if any.
    #[must_use]
    pub fn label(&self, device_id: &DeviceId) -> Option<&str> {
        self.labels.iter().find(|(id, _)| id == device_id).map(|(_, l)| l.as_str())
    }

    /// Names a paired device for this user (trimmed); `None` or blank text removes the name.
    ///
    /// # Errors
    /// [`IdentityError::UnknownPeer`] if it is not paired; [`IdentityError::InvalidLabel`] if the
    /// name is longer than [`MAX_LABEL`] bytes or holds control characters.
    pub fn set_label(&mut self, device_id: &DeviceId, label: Option<&str>) -> Result<(), IdentityError> {
        if self.get(device_id).is_none() {
            return Err(IdentityError::UnknownPeer);
        }
        let label = label.map(str::trim).filter(|l| !l.is_empty());
        // Text-direction characters are refused for new labels only: a stored one still loads, and
        // is shown neutralised (qs_proto::text).
        if label.is_some_and(|l| !valid_label(l) || qs_proto::text::has_bidi_control(l)) {
            return Err(IdentityError::InvalidLabel);
        }
        self.labels.retain(|(id, _)| id != device_id);
        if let Some(l) = label {
            self.labels.push((*device_id, l.to_owned()));
        }
        Ok(())
    }

    /// Whether the user chose to save what a paired device sends without being asked.
    #[must_use]
    pub fn auto_accepts(&self, device_id: &DeviceId) -> bool {
        self.auto_accept.contains(device_id)
    }

    /// Saves what a paired device sends without asking (`on`), or asks again. Off for a newly
    /// paired device.
    ///
    /// # Errors
    /// [`IdentityError::UnknownPeer`] if it is not paired.
    pub fn set_auto_accept(&mut self, device_id: &DeviceId, on: bool) -> Result<(), IdentityError> {
        if self.get(device_id).is_none() {
            return Err(IdentityError::UnknownPeer);
        }
        self.auto_accept.retain(|id| id != device_id);
        if on {
            self.auto_accept.push(*device_id);
        }
        Ok(())
    }

    /// Whether the device or its key is tombstoned.
    #[must_use]
    pub fn is_revoked(&self, device_id: &DeviceId, sig_pk: &[u8]) -> bool {
        let pk_hash = sha384(sig_pk);
        self.tombstones.iter().any(|t| &t.device_id == device_id || t.pk_hash == pk_hash)
    }

    /// The pin for a handshake with `device_id`, if trusted and not revoked.
    #[must_use]
    pub fn trusted_peer(&self, device_id: &DeviceId) -> Option<TrustedPeer> {
        let r = self.get(device_id)?;
        let mut p = r.trusted_peer();
        p.revoked = self.is_revoked(r.device_id(), r.peer.sig_pk());
        Some(p)
    }

    /// Adds a newly paired device.
    ///
    /// # Errors
    /// [`IdentityError::Revoked`] if the device or key is tombstoned;
    /// [`IdentityError::AlreadyTrusted`] if it is already paired.
    pub fn add(&mut self, record: TrustRecord) -> Result<(), IdentityError> {
        if self.is_revoked(record.device_id(), record.peer.sig_pk()) {
            return Err(IdentityError::Revoked);
        }
        if self.get(record.device_id()).is_some() {
            return Err(IdentityError::AlreadyTrusted);
        }
        self.records.push(record);
        Ok(())
    }

    /// Revokes a paired device: its record (and `K_sig`) is erased and a tombstone kept forever.
    ///
    /// # Errors
    /// [`IdentityError::UnknownPeer`] if it is not paired.
    pub fn revoke(
        &mut self,
        device_id: &DeviceId,
        reason: RevocationReason,
        now: u64,
    ) -> Result<Tombstone, IdentityError> {
        let idx = self.records.iter().position(|r| r.device_id() == device_id).ok_or(IdentityError::UnknownPeer)?;
        let record = self.records.remove(idx);
        self.labels.retain(|(id, _)| id != device_id);
        self.auto_accept.retain(|id| id != device_id);
        let t = Tombstone { device_id: *device_id, pk_hash: sha384(record.peer.sig_pk()), revoked_at: now, reason };
        drop(record);
        self.tombstones.push(t.clone());
        Ok(t)
    }

    /// Encodes the store (plaintext; the caller encrypts it under the DSK table key).
    ///
    /// # Errors
    /// [`IdentityError::Corrupt`] if a field cannot be encoded.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        let mut w = Writer::new();
        w.nested(Prefix::U24, |list| {
            for r in &self.records {
                encode_record(r, list)?;
            }
            Ok(())
        })?;
        w.nested(Prefix::U24, |list| {
            for t in &self.tombstones {
                list.fixed(&t.device_id).fixed(&t.pk_hash).u64(t.revoked_at).u8(t.reason.code());
            }
            Ok(())
        })?;
        if !self.labels.is_empty() || !self.auto_accept.is_empty() {
            w.nested(Prefix::U24, |list| {
                for (id, l) in &self.labels {
                    list.fixed(id).vec(Prefix::U8, l.as_bytes())?;
                }
                Ok(())
            })?;
        }
        if !self.auto_accept.is_empty() {
            w.nested(Prefix::U24, |list| {
                for id in &self.auto_accept {
                    list.fixed(id);
                }
                Ok(())
            })?;
        }
        Ok(Zeroizing::new(w.into_bytes()))
    }

    /// Decodes a store.
    ///
    /// # Errors
    /// [`IdentityError::Corrupt`] on any malformed or inconsistent content.
    pub fn decode(bytes: &[u8]) -> Result<Self, IdentityError> {
        let mut r = Reader::new(bytes);
        let mut store = Self::default();
        let mut list = r.nested(Prefix::U24, 0, 0xFF_FFFF)?;
        while !list.is_empty() {
            let rec = decode_record(&mut list)?;
            if store.get(rec.device_id()).is_some() {
                return Err(IdentityError::Corrupt);
            }
            store.records.push(rec);
        }
        let mut list = r.nested(Prefix::U24, 0, 0xFF_FFFF)?;
        while !list.is_empty() {
            store.tombstones.push(Tombstone {
                device_id: list.fixed()?,
                pk_hash: list.fixed()?,
                revoked_at: list.u64()?,
                reason: RevocationReason::from_code(list.u8()?).ok_or(WireError::InvalidValue)?,
            });
        }
        if !r.is_empty() {
            let mut list = r.nested(Prefix::U24, 0, 0xFF_FFFF)?;
            // Written empty only in front of the next list.
            if list.is_empty() && r.is_empty() {
                return Err(IdentityError::Corrupt);
            }
            while !list.is_empty() {
                let id: DeviceId = list.fixed()?;
                let l = std::str::from_utf8(list.vec(Prefix::U8, 1, MAX_LABEL)?).map_err(|_| IdentityError::Corrupt)?;
                if !valid_label(l) || store.get(&id).is_none() || store.label(&id).is_some() {
                    return Err(IdentityError::Corrupt);
                }
                store.labels.push((id, l.to_owned()));
            }
        }
        if !r.is_empty() {
            let mut list = r.nested(Prefix::U24, 32, 0xFF_FFFF)?;
            while !list.is_empty() {
                let id: DeviceId = list.fixed()?;
                if store.get(&id).is_none() || store.auto_accepts(&id) {
                    return Err(IdentityError::Corrupt);
                }
                store.auto_accept.push(id);
            }
        }
        r.finish()?;
        Ok(store)
    }
}

fn encode_record(r: &TrustRecord, w: &mut Writer) -> qs_wire::Result<()> {
    r.peer.encode(w)?;
    w.u16(r.pinned_suite.id());
    w.u8(match r.method {
        PairingMethod::Invite => 1,
        PairingMethod::Manual => 2,
    });
    w.u64(r.paired_at).u8(u8::from(r.same_owner));
    w.nested(Prefix::U8, |m| {
        for mb in &r.mailboxes {
            m.fixed(mb);
        }
        Ok(())
    })?;
    w.u32(r.k_sig_epoch).fixed(r.k_sig.as_ref());
    w.vec(Prefix::U8, r.k_sig_prev.as_ref().map_or(&[][..], |k| &k[..]))?;
    Ok(())
}

fn decode_record(r: &mut Reader<'_>) -> Result<TrustRecord, IdentityError> {
    let peer = IdentityDocument::decode(r)?;
    let pinned_suite = Suite::from_id(r.u16()?).ok_or(IdentityError::Corrupt)?;
    let method = match r.u8()? {
        1 => PairingMethod::Invite,
        2 => PairingMethod::Manual,
        _ => return Err(IdentityError::Corrupt),
    };
    let paired_at = r.u64()?;
    let same_owner = match r.u8()? {
        0 => false,
        1 => true,
        _ => return Err(IdentityError::Corrupt),
    };
    let raw = r.vec(Prefix::U8, 0, 32 * MAX_MAILBOXES)?;
    let (chunks, rest) = raw.as_chunks::<32>();
    if !rest.is_empty() {
        return Err(IdentityError::Corrupt);
    }
    let k_sig_epoch = r.u32()?;
    let k_sig = Zeroizing::new(r.fixed::<32>()?);
    let prev = r.vec(Prefix::U8, 0, 32)?;
    let k_sig_prev = match prev.len() {
        0 => None,
        32 => Some(Zeroizing::new(prev.try_into().map_err(|_| IdentityError::Corrupt)?)),
        _ => return Err(IdentityError::Corrupt),
    };
    let mut rec = TrustRecord::new(NewTrustRecord {
        peer,
        pinned_suite,
        method,
        paired_at,
        same_owner,
        mailboxes: chunks.to_vec(),
        k_sig,
    })?;
    rec.k_sig_epoch = k_sig_epoch;
    rec.k_sig_prev = k_sig_prev;
    Ok(rec)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use qs_crypto::sig::{IdentityKeyPair, SigAlg};
    use qs_proto::{IdentityFields, Platform};

    pub(crate) fn peer_doc(name: &str) -> IdentityDocument {
        let (kp, _) = IdentityKeyPair::generate(SigAlg::MlDsa65).unwrap();
        IdentityDocument::new(
            SigAlg::MlDsa65,
            kp.public_key(),
            IdentityFields {
                created_at: 1,
                display_name: name.into(),
                platform: Platform::Windows,
                profile_suite: Suite::Standard,
                supported_suites: Suite::ALL.to_vec(),
                doc_serial: 1,
            },
        )
        .unwrap()
    }

    pub(crate) fn record(name: &str) -> TrustRecord {
        TrustRecord::new(NewTrustRecord {
            peer: peer_doc(name),
            pinned_suite: Suite::Standard,
            method: PairingMethod::Invite,
            paired_at: 1_765_000_000,
            same_owner: true,
            mailboxes: vec![[7; 32], [8; 32]],
            k_sig: Zeroizing::new([9; 32]),
        })
        .unwrap()
    }

    #[test]
    fn roundtrip() {
        let mut s = TrustStore::default();
        s.add(record("phone")).unwrap();
        let mut r2 = record("tablet");
        r2.advance_k_sig(Zeroizing::new([1; 32]));
        let id2 = *r2.device_id();
        s.add(r2).unwrap();
        s.revoke(&id2, RevocationReason::LostOrStolen, 5).unwrap();
        s.add(record("desktop")).unwrap();
        let bytes = s.encode().unwrap();
        let back = TrustStore::decode(&bytes).unwrap();
        assert_eq!(back.records().len(), 2);
        assert_eq!(back.tombstones(), s.tombstones());
        assert_eq!(back.records()[0].peer(), s.records()[0].peer());
        assert_eq!(back.records()[0].k_sig(), &[9; 32]);
        assert_eq!(back.records()[0].mailboxes(), &[[7; 32], [8; 32]]);
        assert_eq!(back.encode().unwrap(), bytes, "canonical encoding");
        for n in 0..bytes.len() {
            assert!(TrustStore::decode(&bytes[..n]).is_err());
        }
    }

    #[test]
    fn new_labels_refuse_text_direction_characters_but_stored_ones_still_load() {
        let mut s = TrustStore::default();
        s.add(record("MacBook")).unwrap();
        let a = *s.records()[0].device_id();
        assert!(matches!(s.set_label(&a, Some("Office\u{202E}PC")), Err(IdentityError::InvalidLabel)));
        assert!(matches!(s.set_label(&a, Some("\u{2067}Mac\u{2069}")), Err(IdentityError::InvalidLabel)));
        assert_eq!(s.label(&a), None);
        // A label stored before this rule existed keeps loading: refusing it would lock the
        // owner out of the whole trust store. The interface shows it neutralised.
        s.labels.push((a, "Old\u{202E}name".to_owned()));
        let back = TrustStore::decode(&s.encode().unwrap()).unwrap();
        assert_eq!(back.label(&a), Some("Old\u{202E}name"));
    }

    #[test]
    fn labels_roundtrip_and_stay_strict() {
        let mut s = TrustStore::default();
        s.add(record("MacBook")).unwrap();
        s.add(record("MacBook")).unwrap();
        let (a, b) = (*s.records()[0].device_id(), *s.records()[1].device_id());
        let plain = s.encode().unwrap();

        s.set_label(&a, Some("  Studio Mac  ")).unwrap();
        assert_eq!(s.label(&a), Some("Studio Mac"));
        assert_eq!(s.label(&b), None);
        let bytes = s.encode().unwrap();
        assert!(bytes.starts_with(&plain) && bytes.len() > plain.len());
        let back = TrustStore::decode(&bytes).unwrap();
        assert_eq!(back.label(&a), Some("Studio Mac"));
        assert_eq!(back.encode().unwrap(), bytes, "canonical encoding");
        // Stores written before labels existed still decode.
        assert!(TrustStore::decode(&plain).unwrap().label(&a).is_none());
        // Removing every label gives back the label-free encoding.
        s.set_label(&a, Some("   ")).unwrap();
        assert_eq!(s.encode().unwrap(), plain);
        s.set_label(&a, Some("x")).unwrap();
        s.set_label(&a, None).unwrap();
        assert_eq!(s.encode().unwrap(), plain);

        assert!(matches!(s.set_label(&a, Some(&"x".repeat(MAX_LABEL + 1))), Err(IdentityError::InvalidLabel)));
        assert!(matches!(s.set_label(&a, Some("tab\there")), Err(IdentityError::InvalidLabel)));
        assert!(matches!(s.set_label(&[1; 32], Some("ok")), Err(IdentityError::UnknownPeer)));
        s.set_label(&a, Some(&"é".repeat(MAX_LABEL / 2))).unwrap();
        s.set_label(&a, None).unwrap();

        // Revoking a device forgets its label.
        s.set_label(&b, Some("Old one")).unwrap();
        s.revoke(&b, RevocationReason::Removed, 1).unwrap();
        assert_eq!(s.label(&b), None);

        // Hand-made label lists: only well-formed labels of paired devices, each once.
        let with = |entries: &[(&[u8; 32], &str)]| {
            let mut w = Writer::new();
            w.nested(Prefix::U24, |l| {
                for (id, t) in entries {
                    l.fixed(*id).vec(Prefix::U8, t.as_bytes())?;
                }
                Ok(())
            })
            .unwrap();
            [plain.as_slice(), &w.into_bytes()].concat()
        };
        assert!(TrustStore::decode(&with(&[(&a, "ok"), (&b, "fine")])).is_ok());
        assert!(TrustStore::decode(&with(&[(&[1; 32], "ok")])).is_err(), "not paired");
        assert!(TrustStore::decode(&with(&[(&a, "one"), (&a, "two")])).is_err(), "duplicate");
        assert!(TrustStore::decode(&with(&[])).is_err(), "empty list");
        assert!(TrustStore::decode(&with(&[(&a, " padded")])).is_err(), "not trimmed");
        assert!(TrustStore::decode(&with(&[(&a, "bell\u{7}")])).is_err(), "control character");
    }

    #[test]
    fn auto_accept_roundtrips_and_stays_strict() {
        let mut s = TrustStore::default();
        s.add(record("Mac")).unwrap();
        s.add(record("Phone")).unwrap();
        let (a, b) = (*s.records()[0].device_id(), *s.records()[1].device_id());
        let plain = s.encode().unwrap();
        s.set_label(&a, Some("Studio Mac")).unwrap();
        let labelled = s.encode().unwrap();
        assert!(!s.auto_accepts(&a) && !s.auto_accepts(&b), "off for a newly paired device");

        // Behind a label list, and with an empty one in front.
        for label in [Some("Studio Mac"), None] {
            s.set_label(&a, label).unwrap();
            let without = s.encode().unwrap();
            s.set_auto_accept(&b, true).unwrap();
            s.set_auto_accept(&b, true).unwrap();
            let bytes = s.encode().unwrap();
            let back = TrustStore::decode(&bytes).unwrap();
            assert!(back.auto_accepts(&b) && !back.auto_accepts(&a));
            assert_eq!(back.label(&a), label);
            assert_eq!(back.encode().unwrap(), bytes, "canonical encoding");
            // Off again: byte for byte what it was before.
            s.set_auto_accept(&b, false).unwrap();
            assert!(!s.auto_accepts(&b));
            assert_eq!(s.encode().unwrap(), without);
        }
        // Stores written before this list existed still decode, as "ask".
        for old in [&plain, &labelled] {
            assert!(!TrustStore::decode(old).unwrap().auto_accepts(&b));
        }
        assert!(matches!(s.set_auto_accept(&[1; 32], true), Err(IdentityError::UnknownPeer)));

        // Revoking a device forgets the choice.
        s.set_auto_accept(&b, true).unwrap();
        s.revoke(&b, RevocationReason::Removed, 1).unwrap();
        assert!(!s.auto_accepts(&b));
        assert!(!TrustStore::decode(&s.encode().unwrap()).unwrap().auto_accepts(&b));

        // Hand-made lists: only paired devices, each once, and never an empty list.
        let with = |front: &[u8], ids: &[&[u8; 32]]| {
            let mut w = Writer::new();
            w.nested(Prefix::U24, |l| {
                for id in ids {
                    l.fixed(*id);
                }
                Ok(())
            })
            .unwrap();
            TrustStore::decode(&[front, &w.into_bytes()].concat())
        };
        let empty_labels = [plain.as_slice(), &[0, 0, 0]].concat();
        for front in [labelled.as_slice(), &empty_labels] {
            assert!(with(front, &[&a, &b]).unwrap().auto_accepts(&a));
            assert!(with(front, &[&[1; 32]]).is_err(), "not paired");
            assert!(with(front, &[&a, &a]).is_err(), "duplicate");
            assert!(with(front, &[]).is_err(), "empty list");
        }
        assert!(TrustStore::decode(&empty_labels).is_err(), "an empty label list with nothing behind it");
    }

    #[test]
    fn revocation_is_permanent_and_blocks_re_adding() {
        let mut s = TrustStore::default();
        let r = record("laptop");
        let doc = r.peer().clone();
        let id = *r.device_id();
        s.add(r).unwrap();
        assert!(s.trusted_peer(&id).is_some());
        let t = s.revoke(&id, RevocationReason::Compromised, 99).unwrap();
        assert_eq!(t.pk_hash, sha384(doc.sig_pk()));
        assert!(s.get(&id).is_none());
        assert!(s.trusted_peer(&id).is_none());
        assert!(s.is_revoked(&id, doc.sig_pk()));
        // Re-adding the same device (same key) after pairing again is refused.
        let again = TrustRecord::new(NewTrustRecord {
            peer: doc,
            pinned_suite: Suite::Standard,
            method: PairingMethod::Manual,
            paired_at: 100,
            same_owner: false,
            mailboxes: vec![],
            k_sig: Zeroizing::new([0; 32]),
        })
        .unwrap();
        assert_eq!(s.add(again).err(), Some(IdentityError::Revoked));
        assert_eq!(s.revoke(&id, RevocationReason::Removed, 100).err(), Some(IdentityError::UnknownPeer));
    }

    #[test]
    fn duplicates_and_prefix_lookup() {
        let mut s = TrustStore::default();
        let r = record("a");
        let id = *r.device_id();
        let copy = TrustRecord::new(NewTrustRecord {
            peer: r.peer().clone(),
            pinned_suite: Suite::Standard,
            method: PairingMethod::Invite,
            paired_at: 0,
            same_owner: false,
            mailboxes: vec![],
            k_sig: Zeroizing::new([0; 32]),
        })
        .unwrap();
        s.add(r).unwrap();
        assert_eq!(s.add(copy).err(), Some(IdentityError::AlreadyTrusted));
        let hex = crate::hex(&id);
        assert_eq!(s.find_by_hex_prefix(&hex[..8]).unwrap().device_id(), &id);
        assert_eq!(s.find_by_hex_prefix(&hex[..8].to_uppercase()).unwrap().device_id(), &id);
        assert!(s.find_by_hex_prefix(&hex[..3]).is_err());
        assert!(s.find_by_hex_prefix("zzzz").is_err());
    }

    #[test]
    fn high_pin_requires_mldsa87() {
        let r = TrustRecord::new(NewTrustRecord {
            peer: peer_doc("x"),
            pinned_suite: Suite::High,
            method: PairingMethod::Invite,
            paired_at: 0,
            same_owner: false,
            mailboxes: vec![],
            k_sig: Zeroizing::new([0; 32]),
        });
        assert_eq!(r.err().map(|e| e.to_string()), Some(IdentityError::Corrupt.to_string()));
    }
}
