//! Unfinished transfers across restarts (QS-DOC-03 §11.7): what an [`Engine`] saves, and how it
//! comes back. The caller seals the bytes at rest (they hold transfer keys).
//!
//! ```text
//! struct {
//!   uint16 version = 1;
//!   uint32 n; Send sends[n];
//!   uint32 n; Recv receives[n];
//!   uint32 n; { opaque transfer_id[32]; uint8 outcome; uint64 expires_at; } finished[n];
//! }
//! Send = struct {
//!   opaque offer<1..2^32-1>;                    // the SignedManifest, as offered
//!   opaque tk[32];
//!   uint32 n; { Path path; opaque leaves<0..2^32-1>; } sources[n];   // n = manifest entries
//! }
//! Recv = struct {
//!   opaque offer<1..2^32-1>;                    // the SignedManifest, as received
//!   opaque tk[32];
//!   Path dest;
//!   uint32 n; { uint8 done; Path saved_as; opaque leaves<0..2^32-1>; opaque have<0..2^32-1>; } entries[n];
//! }
//! Path = opaque<0..2^16-1>, UTF-8; empty means none
//! outcome: 0 completed, 1 declined, 2 cancelled
//! ```
//!
//! `have` is a bitmap: chunk `i` is bit `i mod 8` of byte `i / 8`. Offers still waiting for this
//! user's decision are not saved: the sender offers them again. `sends` are in the order they were
//! made, which is the order they are offered in.
//!
//! Restoring checks what it can: the receiver re-verifies the sender's signature and the offer's
//! limits, every leaf list against the signed Merkle root, and every chunk marked present against
//! its leaf hash (a crash can leave a torn write behind a set bit). Expired transfers, and those
//! whose files or folders are gone, are dropped and reported.

use std::fs::File;
use std::path::PathBuf;

use qs_crypto::hash::{Digest, HASH_LEN};
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};
use zeroize::Zeroizing;

use super::{Direction, Engine, Finished, Receiving, RecvEntry, RecvState, Sending};
use crate::TransferError;
use crate::chunk::{TransferKeys, leaf, merkle_root, split_leaves};
use crate::fsops;
use crate::manifest::{EntryKind, MAX_MANIFEST_BYTES, SignedManifest, chunk_len, validate_pairwise};
use crate::scan::Source;

const VERSION: u16 = 1;
/// Transfers of one kind kept per peer (at most 16 of them incoming).
const MAX_ITEMS: usize = 4096;
const MAX_PATH: usize = u16::MAX as usize;
const MAX_LIST: usize = u32::MAX as usize;

/// One unfinished transfer, enough to show it again after a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferSummary {
    /// Transfer id.
    pub transfer_id: [u8; 32],
    /// Direction.
    pub direction: Direction,
    /// Number of files.
    pub files: u32,
    /// Bytes in all files.
    pub total_bytes: u64,
    /// Bytes verified at this end (a sender learns the receiver's count when it accepts again).
    pub done_bytes: u64,
    /// Relative paths, in manifest order (at most 50).
    pub names: Vec<String>,
    /// The sender's note.
    pub note: String,
    /// When the sender made it (ms since the Unix epoch, the sender's clock).
    pub created_at: u64,
    /// When it expires (ms since the Unix epoch).
    pub expires_at: u64,
    /// Receiving: the folder files go to.
    pub dest: Option<PathBuf>,
    /// Receiving: files already verified and saved, with their SHA-384.
    pub received: Vec<(PathBuf, [u8; HASH_LEN])>,
}

/// What [`Engine::restore`] did.
#[derive(Debug, Default)]
pub struct RestoreReport {
    /// Transfers that continue when the peer is next reachable.
    pub resumed: Vec<TransferSummary>,
    /// Transfers that cannot continue, and why (plain language).
    pub dropped: Vec<(TransferSummary, String)>,
}

struct RawSend {
    offer: Vec<u8>,
    signed: SignedManifest,
    tk: Zeroizing<[u8; 32]>,
    sources: Vec<(String, Vec<u8>)>,
}

struct RawEntry {
    done: bool,
    saved_as: String,
    leaves: Vec<u8>,
    have: Vec<u8>,
}

struct RawRecv {
    signed: SignedManifest,
    tk: Zeroizing<[u8; 32]>,
    dest: String,
    entries: Vec<RawEntry>,
}

fn path_bytes(p: &std::path::Path) -> Option<&[u8]> {
    p.to_str().map(str::as_bytes)
}

fn leaves_bytes(leaves: &[Digest]) -> Vec<u8> {
    leaves.iter().flat_map(|d| d.iter().copied()).collect()
}

fn bitmap(have: &[bool]) -> Vec<u8> {
    let mut b = vec![0u8; have.len().div_ceil(8)];
    for (i, h) in have.iter().enumerate() {
        if *h {
            b[i / 8] |= 1 << (i % 8);
        }
    }
    b
}

/// The bits of a bitmap for `count` chunks, or `None` if its length or spare bits are wrong.
fn bits(b: &[u8], count: usize) -> Option<Vec<bool>> {
    if b.len() != count.div_ceil(8) {
        return None;
    }
    let spare = b.len() * 8 - count;
    if spare > 0 && b.last().is_some_and(|last| last >> (8 - spare) != 0) {
        return None;
    }
    Some((0..count).map(|i| b[i / 8] & (1 << (i % 8)) != 0).collect())
}

fn read_count(r: &mut Reader<'_>, max: usize) -> Result<usize, WireError> {
    let n = r.u32()? as usize;
    if n > max { Err(WireError::InvalidValue) } else { Ok(n) }
}

fn read_text(r: &mut Reader<'_>) -> Result<String, WireError> {
    String::from_utf8(r.vec(Prefix::U16, 0, MAX_PATH)?.to_vec()).map_err(|_| WireError::InvalidValue)
}

fn read_tk(r: &mut Reader<'_>) -> Result<Zeroizing<[u8; 32]>, WireError> {
    let mut tk = Zeroizing::new([0u8; 32]);
    tk.copy_from_slice(r.bytes(32)?);
    Ok(tk)
}

fn read_offer(r: &mut Reader<'_>) -> Result<(Vec<u8>, SignedManifest), WireError> {
    let offer = r.vec(Prefix::U32, 1, MAX_MANIFEST_BYTES)?.to_vec();
    let signed = SignedManifest::from_bytes(&offer)?;
    Ok((offer, signed))
}

struct Saved {
    sends: Vec<RawSend>,
    recvs: Vec<RawRecv>,
    finished: Vec<([u8; 32], Finished, u64)>,
}

enum Outcome {
    Resumed(TransferSummary),
    Dropped(TransferSummary, String),
}

/// Decodes saved state without touching any file (fuzz targets): how many sending, receiving
/// and finished transfers it holds.
pub(crate) fn decoded_counts(bytes: &[u8]) -> Option<(usize, usize, usize)> {
    decode(bytes).ok().map(|s| (s.sends.len(), s.recvs.len(), s.finished.len()))
}

fn decode(bytes: &[u8]) -> Result<Saved, WireError> {
    let mut r = Reader::new(bytes);
    if r.u16()? != VERSION {
        return Err(WireError::InvalidValue);
    }
    let mut sends = Vec::new();
    for _ in 0..read_count(&mut r, MAX_ITEMS)? {
        let (offer, signed) = read_offer(&mut r)?;
        let tk = read_tk(&mut r)?;
        let mut sources = Vec::new();
        for _ in 0..read_count(&mut r, signed.manifest().entries.len())? {
            let path = read_text(&mut r)?;
            sources.push((path, r.vec(Prefix::U32, 0, MAX_LIST)?.to_vec()));
        }
        sends.push(RawSend { offer, signed, tk, sources });
    }
    let mut recvs = Vec::new();
    for _ in 0..read_count(&mut r, MAX_ITEMS)? {
        let (_, signed) = read_offer(&mut r)?;
        let tk = read_tk(&mut r)?;
        let dest = read_text(&mut r)?;
        let mut entries = Vec::new();
        for _ in 0..read_count(&mut r, signed.manifest().entries.len())? {
            let done = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(WireError::InvalidValue),
            };
            let saved_as = read_text(&mut r)?;
            let leaves = r.vec(Prefix::U32, 0, MAX_LIST)?.to_vec();
            let have = r.vec(Prefix::U32, 0, MAX_LIST)?.to_vec();
            entries.push(RawEntry { done, saved_as, leaves, have });
        }
        recvs.push(RawRecv { signed, tk, dest, entries });
    }
    let mut finished = Vec::new();
    for _ in 0..read_count(&mut r, MAX_LIST)? {
        let id = r.fixed::<32>()?;
        let outcome = match r.u8()? {
            0 => Finished::Completed,
            1 => Finished::Declined,
            2 => Finished::Cancelled,
            _ => return Err(WireError::InvalidValue),
        };
        finished.push((id, outcome, r.u64()?));
    }
    r.finish()?;
    Ok(Saved { sends, recvs, finished })
}

fn summary(signed: &SignedManifest, direction: Direction) -> TransferSummary {
    let m = signed.manifest();
    TransferSummary {
        transfer_id: m.transfer_id,
        direction,
        files: u32::try_from(m.entries.iter().filter(|e| e.kind == EntryKind::File).count()).unwrap_or(u32::MAX),
        total_bytes: m.entries.iter().map(|e| e.size).fold(0, u64::saturating_add),
        done_bytes: 0,
        names: m.entries.iter().take(50).map(|e| e.rel_path.clone()).collect(),
        note: m.note.clone(),
        created_at: m.created_at,
        expires_at: m.expires_at,
        dest: None,
        received: Vec::new(),
    }
}

/// The leaves of a file entry, checked against the signed Merkle root.
fn checked_leaves(bytes: &[u8], e: &crate::manifest::Entry) -> Option<Vec<Digest>> {
    let leaves = split_leaves(bytes).ok()?;
    (leaves.len() == e.chunk_count as usize && merkle_root(&leaves) == e.merkle_root).then_some(leaves)
}

impl Engine {
    /// The unfinished transfers and recent outcomes with this peer, for [`Engine::restore`]
    /// after a restart. Flushes partly received files first, so the saved state describes data
    /// on disk. A transfer whose paths are not UTF-8 is left out (it cannot resume).
    #[must_use]
    pub fn save(&self) -> Zeroizing<Vec<u8>> {
        let mut in_order: Vec<&Sending> = self.sending.values().collect();
        in_order.sort_by_key(|s| s.seq);
        let sends: Vec<Vec<u8>> = in_order.into_iter().filter_map(|s| encode_send(s).ok()).collect();
        let mut recvs = Vec::new();
        for r in self.receiving.values().filter(|r| r.state == RecvState::Receiving) {
            for st in &r.entries {
                if let Some(f) = &st.file {
                    let _ = f.sync_data();
                }
            }
            if let Ok(b) = encode_recv(r) {
                recvs.push(b);
            }
        }
        let mut w = Writer::with_capacity(sends.iter().chain(&recvs).map(|b| b.len()).sum::<usize>() + 64);
        w.u16(VERSION);
        for list in [&sends, &recvs] {
            w.u32(u32::try_from(list.len()).unwrap_or(0));
            for b in list.iter() {
                w.fixed(b);
            }
        }
        w.u32(u32::try_from(self.finished.len()).unwrap_or(0));
        for (id, (f, expires)) in &self.finished {
            let outcome = match f {
                Finished::Completed => 0,
                Finished::Declined => 1,
                Finished::Cancelled => 2,
            };
            w.fixed(id).u8(outcome).u64(*expires);
        }
        Zeroizing::new(w.into_bytes())
    }

    /// Whether [`Engine::save`] keeps transfer `id`: outgoing, or incoming and accepted, with
    /// paths it can write down.
    #[must_use]
    pub fn resumable(&self, id: &[u8; 32]) -> bool {
        self.sending.get(id).is_some_and(|s| encode_send(s).is_ok())
            || self.receiving.get(id).is_some_and(|r| r.state == RecvState::Receiving && encode_recv(r).is_ok())
    }

    /// Brings back what [`Engine::save`] wrote, before the first session (the engine must have
    /// no transfers yet). Resumed transfers continue when the peer is next reachable: outgoing
    /// ones are offered again, and incoming ones answer the offer with the chunks still needed.
    /// Reads every partly received file to check it, so this can take a while.
    ///
    /// # Errors
    /// [`TransferError::Protocol`] if the bytes do not decode; nothing is restored then.
    pub fn restore(&mut self, bytes: &[u8], now: u64) -> Result<RestoreReport, TransferError> {
        let mut report = RestoreReport::default();
        if bytes.is_empty() {
            return Ok(report);
        }
        let Saved { sends, recvs, finished } = decode(bytes).map_err(|_| TransferError::Protocol("saved transfers"))?;
        for (id, f, expires) in finished {
            if expires > now {
                self.finished.insert(id, (f, expires));
            }
        }
        for s in sends {
            match self.restore_send(s, now) {
                Outcome::Resumed(sum) => report.resumed.push(sum),
                Outcome::Dropped(sum, why) => report.dropped.push((sum, why)),
            }
        }
        for r in recvs {
            match self.restore_recv(r, now) {
                Outcome::Resumed(sum) => {
                    let id = sum.transfer_id;
                    report.resumed.push(sum);
                    // Files whose last chunk arrived just before the restart.
                    self.finish_entries(&id);
                }
                Outcome::Dropped(sum, why) => report.dropped.push((sum, why)),
            }
        }
        Ok(report)
    }

    fn restore_send(&mut self, raw: RawSend, now: u64) -> Outcome {
        let sum = summary(&raw.signed, Direction::Send);
        let m = raw.signed.manifest();
        let id = m.transfer_id;
        let fail = |why: &str| Outcome::Dropped(sum.clone(), why.to_owned());
        if m.sender != self.cfg.me || m.recipients != [*self.peer.device_id()] {
            return fail("the saved transfer belongs to another device");
        }
        if now >= m.expires_at {
            return fail("it expired");
        }
        if self.sending.contains_key(&id) || self.receiving.contains_key(&id) || raw.sources.len() != m.entries.len() {
            return fail("its saved state is incomplete");
        }
        let mut sources = Vec::with_capacity(m.entries.len());
        for (e, (path, leaves)) in m.entries.iter().zip(raw.sources) {
            let path = PathBuf::from(path);
            let leaves = match e.kind {
                EntryKind::Directory if leaves.is_empty() => Vec::new(),
                EntryKind::File => match checked_leaves(&leaves, e) {
                    Some(l) => l,
                    None => return fail("its saved state is incomplete"),
                },
                EntryKind::Directory => return fail("its saved state is incomplete"),
            };
            if e.kind == EntryKind::File && std::fs::metadata(&path).map_or(true, |md| md.len() != e.size) {
                return Outcome::Dropped(sum, format!("{} was moved, deleted or changed", e.rel_path));
            }
            sources.push(Source { entry: e.clone(), path, leaves });
        }
        let keys = TransferKeys::new(&raw.tk, id, m.chunk_size, raw.signed.mh());
        let seq = self.take_seq();
        self.sending.insert(
            id,
            Sending {
                seq,
                offered: false,
                offer: raw.offer,
                tk: raw.tk,
                keys,
                manifest: m.clone(),
                sources,
                plan: std::collections::VecDeque::new(),
                leaves_sent: std::collections::BTreeSet::new(),
                accepted: false,
                open: None,
                total: sum.total_bytes,
                sent: 0,
                verified: std::collections::BTreeSet::new(),
            },
        );
        self.offer_waiting();
        Outcome::Resumed(sum)
    }

    fn restore_recv(&mut self, raw: RawRecv, now: u64) -> Outcome {
        let mut sum = summary(&raw.signed, Direction::Receive);
        let id = sum.transfer_id;
        let dest = PathBuf::from(&raw.dest);
        sum.dest = Some(dest.clone());
        let drop_it = |sum: TransferSummary, why: &str| {
            if !raw.dest.is_empty() {
                fsops::remove_quarantine(&dest, &id);
            }
            Outcome::Dropped(sum, why.to_owned())
        };
        if raw.signed.verify(&self.peer).is_err() {
            return drop_it(sum, "the saved offer no longer verifies");
        }
        match validate_pairwise(raw.signed.manifest(), &self.cfg.me, &id, now) {
            Ok(()) => {}
            Err(TransferError::Expired) => return drop_it(sum, "it expired"),
            Err(_) => return drop_it(sum, "the saved offer is no longer valid"),
        }
        let m = raw.signed.manifest();
        if self.sending.contains_key(&id) || self.receiving.contains_key(&id) || raw.entries.len() != m.entries.len() {
            return drop_it(sum, "its saved state is incomplete");
        }
        if raw.dest.is_empty() || !dest.is_dir() {
            return drop_it(sum, "the folder it was saving to is missing");
        }
        if fsops::create_private_dir(&fsops::quarantine_dir(&dest, &id)).is_err() {
            return drop_it(sum, "its partial files cannot be opened");
        }
        let mut entries = Vec::with_capacity(m.entries.len());
        let mut done_bytes = 0u64;
        for (i, (e, raw_e)) in m.entries.iter().zip(&raw.entries).enumerate() {
            if e.kind == EntryKind::Directory {
                entries.push(RecvEntry {
                    leaves: Vec::new(),
                    leaves_ok: true,
                    have: Vec::new(),
                    count_have: 0,
                    done: true,
                    file: None,
                    saved_as: None,
                });
                continue;
            }
            let count = e.chunk_count as usize;
            let leaves = if raw_e.leaves.is_empty() { None } else { checked_leaves(&raw_e.leaves, e) };
            if !raw_e.leaves.is_empty() && leaves.is_none() {
                return drop_it(sum, "its saved state is incomplete");
            }
            if raw_e.done {
                if raw_e.saved_as.is_empty() {
                    return drop_it(sum, "its saved state is incomplete");
                }
                let saved_as = PathBuf::from(&raw_e.saved_as);
                sum.received.push((saved_as.clone(), e.sha384));
                done_bytes = done_bytes.saturating_add(e.size);
                entries.push(RecvEntry {
                    leaves_ok: leaves.is_some(),
                    leaves: leaves.unwrap_or_default(),
                    have: vec![true; count],
                    count_have: e.chunk_count,
                    done: true,
                    file: None,
                    saved_as: Some(saved_as),
                });
                continue;
            }
            let Some(mut have) = bits(&raw_e.have, count) else {
                return drop_it(sum, "its saved state is incomplete");
            };
            match &leaves {
                // Chunks are only stored after their leaves arrive.
                None if have.iter().any(|h| *h) => return drop_it(sum, "its saved state is incomplete"),
                None => {}
                Some(l) => {
                    let q = fsops::quarantine_dir(&dest, &id).join(i.to_string());
                    recheck(&q, e, m.chunk_size, l, &mut have);
                }
            }
            let mut count_have = 0u32;
            for (k, h) in have.iter().enumerate() {
                if *h {
                    count_have += 1;
                    done_bytes = done_bytes.saturating_add(chunk_len(e.size, m.chunk_size, k as u64));
                }
            }
            entries.push(RecvEntry {
                leaves_ok: leaves.is_some(),
                leaves: leaves.unwrap_or_default(),
                have,
                count_have,
                done: false,
                file: None,
                saved_as: None,
            });
        }
        sum.done_bytes = done_bytes;
        let keys = TransferKeys::new(&raw.tk, id, m.chunk_size, raw.signed.mh());
        let total = sum.total_bytes;
        self.receiving.insert(
            id,
            Receiving {
                signed: raw.signed,
                keys,
                _tk: raw.tk,
                state: RecvState::Receiving,
                dest,
                entries,
                failures: 0,
                total,
                done: done_bytes,
            },
        );
        Outcome::Resumed(sum)
    }
}

/// Clears every bit whose chunk on disk does not match its leaf hash (or cannot be read).
fn recheck(q: &std::path::Path, e: &crate::manifest::Entry, chunk_size: u32, leaves: &[Digest], have: &mut [bool]) {
    if !have.iter().any(|h| *h) {
        return;
    }
    let Ok(mut f) = File::open(q) else {
        have.iter_mut().for_each(|h| *h = false);
        return;
    };
    let mut buf = Vec::new();
    for (k, h) in have.iter_mut().enumerate() {
        if !*h {
            continue;
        }
        let len = usize::try_from(chunk_len(e.size, chunk_size, k as u64)).unwrap_or(0);
        buf.resize(len, 0);
        let offset = (k as u64).saturating_mul(u64::from(chunk_size));
        let ok = fsops::read_at(&mut f, offset, &mut buf).is_ok_and(|n| n == len) && leaf(k as u64, &buf) == leaves[k];
        *h = ok;
    }
}

fn encode_send(s: &Sending) -> Result<Vec<u8>, WireError> {
    let mut w = Writer::new();
    w.vec(Prefix::U32, &s.offer)?;
    w.fixed(s.tk.as_ref());
    w.u32(u32::try_from(s.sources.len()).map_err(|_| WireError::InvalidValue)?);
    for src in &s.sources {
        let p = path_bytes(&src.path).ok_or(WireError::InvalidValue)?;
        w.vec(Prefix::U16, p)?;
        w.vec(Prefix::U32, &leaves_bytes(&src.leaves))?;
    }
    Ok(w.into_bytes())
}

fn encode_recv(r: &Receiving) -> Result<Vec<u8>, WireError> {
    let mut w = Writer::new();
    w.vec(Prefix::U32, &r.signed.to_bytes()?)?;
    w.fixed(r._tk.as_ref());
    w.vec(Prefix::U16, path_bytes(&r.dest).ok_or(WireError::InvalidValue)?)?;
    w.u32(u32::try_from(r.entries.len()).map_err(|_| WireError::InvalidValue)?);
    for st in &r.entries {
        w.u8(u8::from(st.done));
        let saved = match &st.saved_as {
            Some(p) => path_bytes(p).ok_or(WireError::InvalidValue)?,
            None => &[],
        };
        w.vec(Prefix::U16, saved)?;
        let leaves = if st.leaves_ok { leaves_bytes(&st.leaves) } else { Vec::new() };
        w.vec(Prefix::U32, &leaves)?;
        let have = if st.leaves_ok && !st.done { bitmap(&st.have) } else { bitmap(&vec![false; st.have.len()]) };
        w.vec(Prefix::U32, &have)?;
    }
    Ok(w.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmaps_roundtrip_and_reject_spare_bits() {
        let have = vec![true, false, true, true, false, false, false, false, true, false];
        let b = bitmap(&have);
        assert_eq!(b.len(), 2);
        assert_eq!(bits(&b, have.len()).unwrap(), have);
        // Two bytes hold 9 or 10 chunks; a bit past the last chunk is refused.
        assert!(bits(&[0x0D, 0x02], 9).is_none());
        assert!(bits(&[0x00, 0x04], 10).is_none());
        assert!(bits(&[0x00], 10).is_none());
        assert_eq!(bits(&[], 0).unwrap(), Vec::<bool>::new());
    }
}
