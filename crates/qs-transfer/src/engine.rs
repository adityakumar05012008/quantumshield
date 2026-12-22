//! Per-peer transfer engine (QS-DOC-06): sending and receiving state machines.
//!
//! One [`Engine`] exists per paired peer and outlives sessions: transfers continue in the next
//! session after a disconnect. The caller feeds it the transfer-related [`qs_proto::Event`]s of
//! a session ([`Engine::on_control`], [`Engine::on_leaf_hashes`], [`Engine::on_chunk`]), asks it
//! for records to send ([`Engine::poll`]), and shows the user its [`Notice`]s.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::path::{Path, PathBuf};

use qs_crypto::hash::{Digest, HASH_LEN};
use qs_proto::identity::DeviceId;
use qs_proto::{IdentityDocument, LocalIdentity};
use qs_wire::{Decode, Encode};
use zeroize::Zeroizing;

use crate::chunk::{TransferKeys, is_final, leaf, merkle_root, split_leaves};
use crate::fsops;
use crate::manifest::{
    DEFAULT_CHUNK_SIZE, DEFAULT_LIFETIME_MS, EntryKind, MAX_MANIFEST_BYTES, Manifest, SignedManifest, chunk_len,
    validate_pairwise,
};
use crate::messages::{
    Chunk, ChunkRange, Control, EntryNeed, LeafHashes, MAX_LEAVES_PER_RECORD, MAX_OFFER_PART, Reason,
};
use crate::path::local_path;
use crate::scan::{Source, scan};
use crate::{TransferError, now_ms};

pub(crate) mod saved;
pub use saved::{RestoreReport, TransferSummary};

/// Records for unknown transfers tolerated per session before it is closed (QS-DOC-06 §7).
const MAX_STRAY: u32 = 64;
/// Chunk failures before a transfer is cancelled (QS-DOC-03 §11.6).
const MAX_CHUNK_FAILURES: u32 = 3;

/// Engine settings.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// This device's DeviceId.
    pub me: DeviceId,
    /// Largest incoming transfer accepted (default 1 TiB).
    pub max_incoming_bytes: u64,
    /// Most concurrent incoming transfers from this peer (default 16).
    pub max_incoming: usize,
    /// Most outgoing transfers offered at a time (default 16, what the peer keeps); the others
    /// wait their turn, oldest first (QS-DOC-06 §7).
    pub max_outgoing: usize,
    /// Chunk size for new outgoing transfers.
    pub chunk_size: u32,
}

impl EngineConfig {
    /// Defaults for `me`.
    #[must_use]
    pub fn new(me: DeviceId) -> Self {
        Self { me, max_incoming_bytes: 1 << 40, max_incoming: 16, max_outgoing: 16, chunk_size: DEFAULT_CHUNK_SIZE }
    }
}

/// Which way a transfer goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// This device sends.
    Send,
    /// This device receives.
    Receive,
}

/// What the user needs to decide on an incoming offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferSummary {
    /// Transfer id.
    pub transfer_id: [u8; 32],
    /// Number of files.
    pub files: u32,
    /// Number of folders.
    pub folders: u32,
    /// Total bytes.
    pub total_bytes: u64,
    /// Relative paths, in manifest order (at most 50).
    pub names: Vec<String>,
    /// Entries that can run code when opened ([`crate::kinds`]), shown safely (at most 20).
    pub runnable: Vec<String>,
    /// How many entries can run code when opened.
    pub runnable_count: u32,
    /// The sender's note.
    pub note: String,
    /// When the offer expires (ms since the Unix epoch).
    pub expires_at: u64,
}

/// Something to show the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// The peer offers files; call [`Engine::accept`] or [`Engine::decline`].
    OfferReceived(OfferSummary),
    /// An offer from the peer failed verification and was declined automatically.
    OfferRejected {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Why.
        detail: String,
    },
    /// The peer offers more transfers than this device keeps at a time
    /// ([`EngineConfig::max_incoming`]). The offer was left unanswered, not declined: the peer
    /// offers it again in the next session.
    OfferHeld {
        /// Transfer id.
        transfer_id: [u8; 32],
    },
    /// The peer accepted (or resumed) an outgoing transfer.
    Accepted {
        /// Transfer id.
        transfer_id: [u8; 32],
    },
    /// Bytes sent or received so far.
    Progress {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Direction.
        direction: Direction,
        /// Bytes done.
        done: u64,
        /// Bytes in all.
        total: u64,
    },
    /// A received file verified and is now in place.
    FileReceived {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Where it was saved.
        path: PathBuf,
        /// Its SHA-384.
        sha384: [u8; HASH_LEN],
    },
    /// The transfer finished: every file verified at the receiver.
    Completed {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Direction.
        direction: Direction,
    },
    /// The transfer stopped.
    Failed {
        /// Transfer id.
        transfer_id: [u8; 32],
        /// Direction.
        direction: Direction,
        /// Why.
        reason: Reason,
        /// Detail for the security log.
        detail: String,
    },
}

/// A record for the session to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outgoing {
    /// [`qs_proto::Session::send_control`].
    Control {
        /// Control type.
        msg_type: u16,
        /// Body.
        body: Vec<u8>,
    },
    /// [`qs_proto::Session::send_leaf_hashes`].
    LeafHashes(Vec<u8>),
    /// [`qs_proto::Session::send_chunk`].
    Chunk {
        /// Encoded [`Chunk`].
        body: Vec<u8>,
        /// Padmé (final chunk of an entry).
        pad: bool,
    },
}

struct Sending {
    /// Its place in line: transfers are offered in the order they were made. Not a time, so
    /// setting the clock does not reorder them.
    seq: u64,
    /// Offered in this session.
    offered: bool,
    offer: Vec<u8>,
    tk: Zeroizing<[u8; 32]>,
    keys: TransferKeys,
    manifest: Manifest,
    sources: Vec<Source>,
    /// Remaining (entry, range) pairs to send, from the last accept.
    plan: VecDeque<(u32, ChunkRange)>,
    leaves_sent: BTreeSet<u32>,
    accepted: bool,
    open: Option<(u32, File)>,
    total: u64,
    sent: u64,
    verified: BTreeSet<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecvState {
    Pending,
    Receiving,
}

struct RecvEntry {
    leaves: Vec<Digest>,
    leaves_ok: bool,
    have: Vec<bool>,
    count_have: u32,
    done: bool,
    file: Option<File>,
    /// Where the verified file was saved (set when `done`, for files).
    saved_as: Option<PathBuf>,
}

struct Receiving {
    signed: SignedManifest,
    keys: TransferKeys,
    _tk: Zeroizing<[u8; 32]>,
    state: RecvState,
    dest: PathBuf,
    entries: Vec<RecvEntry>,
    failures: u32,
    total: u64,
    done: u64,
}

struct Assembly {
    part_count: u32,
    tk: Zeroizing<[u8; 32]>,
    bytes: Vec<u8>,
    next: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Finished {
    Completed,
    Declined,
    Cancelled,
}

/// The result of the sending pre-pass (QS-DOC-03 §11.6 step 1): every file hashed. Cloning it
/// lets one pre-pass serve several recipients (pairwise fan-out: each gets its own transfer).
#[derive(Clone)]
pub struct Prepared {
    scan: crate::scan::Scan,
    note: String,
    chunk_size: u32,
}

impl Prepared {
    /// Scans and hashes `roots` (files or folders) with `chunk_size`.
    ///
    /// # Errors
    /// [`TransferError`] if the note is too long or the files cannot be read.
    pub fn new(roots: &[PathBuf], note: &str, chunk_size: u32) -> Result<Self, TransferError> {
        if note.len() > crate::manifest::MAX_NOTE {
            return Err(TransferError::Invalid("note too long (1024 bytes at most)"));
        }
        if !(crate::manifest::MIN_CHUNK_SIZE..=crate::manifest::MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(TransferError::Invalid("chunk size outside 64 KiB .. 2 MiB"));
        }
        Ok(Self { scan: scan(roots, chunk_size)?, note: note.to_owned(), chunk_size })
    }

    /// Total bytes in all files.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.scan.total_bytes
    }

    /// Number of files and folders.
    #[must_use]
    pub fn entries(&self) -> usize {
        self.scan.sources.len()
    }

    /// Number of files.
    #[must_use]
    pub fn files(&self) -> usize {
        self.scan.sources.iter().filter(|s| s.entry.kind == EntryKind::File).count()
    }
}

/// The transfer engine for one peer.
pub struct Engine {
    cfg: EngineConfig,
    peer: IdentityDocument,
    sending: BTreeMap<[u8; 32], Sending>,
    next_seq: u64,
    receiving: BTreeMap<[u8; 32], Receiving>,
    assembling: HashMap<[u8; 32], Assembly>,
    finished: BTreeMap<[u8; 32], (Finished, u64)>,
    queue: VecDeque<Outgoing>,
    rr: VecDeque<[u8; 32]>,
    notices: Vec<Notice>,
    stray: u32,
    online: bool,
}

impl Engine {
    /// A new engine for transfers with `peer`.
    #[must_use]
    pub fn new(cfg: EngineConfig, peer: IdentityDocument) -> Self {
        Self {
            cfg,
            peer,
            sending: BTreeMap::new(),
            next_seq: 0,
            receiving: BTreeMap::new(),
            assembling: HashMap::new(),
            finished: BTreeMap::new(),
            queue: VecDeque::new(),
            rr: VecDeque::new(),
            notices: Vec::new(),
            stray: 0,
            online: false,
        }
    }

    /// The peer.
    #[must_use]
    pub fn peer(&self) -> &IdentityDocument {
        &self.peer
    }

    /// Notices since the last call.
    pub fn take_notices(&mut self) -> Vec<Notice> {
        core::mem::take(&mut self.notices)
    }

    /// Whether anything is waiting to be sent.
    #[must_use]
    pub fn has_output(&self) -> bool {
        !self.queue.is_empty() || self.rr.iter().any(|id| self.sending.get(id).is_some_and(|s| !s.plan.is_empty()))
    }

    /// Outgoing transfers not yet finished.
    #[must_use]
    pub fn active_sends(&self) -> usize {
        self.sending.len()
    }

    /// The note and the first 50 relative paths of an outgoing transfer.
    #[must_use]
    pub fn outgoing_summary(&self, transfer_id: &[u8; 32]) -> Option<(String, Vec<String>)> {
        let s = self.sending.get(transfer_id)?;
        Some((s.manifest.note.clone(), s.manifest.entries.iter().take(50).map(|e| e.rel_path.clone()).collect()))
    }

    /// Incoming transfers not yet finished (including those awaiting a decision).
    #[must_use]
    pub fn active_receives(&self) -> usize {
        self.receiving.len()
    }

    /// A session with the peer is up: re-offer the unfinished outgoing transfers, so the peer can
    /// accept or resume them (QS-DOC-06 §3), at most [`EngineConfig::max_outgoing`] at a time.
    pub fn session_started(&mut self) {
        self.online = true;
        self.stray = 0;
        self.assembling.clear();
        for s in self.sending.values_mut() {
            s.plan.clear();
            s.leaves_sent.clear();
            s.accepted = false;
            s.offered = false;
        }
        self.rr.clear();
        self.offer_waiting();
    }

    /// The session ended: everything in flight waits for the next session.
    pub fn session_ended(&mut self) {
        self.online = false;
        self.queue.clear();
        self.rr.clear();
        self.assembling.clear();
        for s in self.sending.values_mut() {
            s.plan.clear();
            s.accepted = false;
            s.offered = false;
            s.open = None;
        }
        // Partly received files are closed too, and reopened when data arrives again: no file
        // stays open while the peer is away (on Windows an open file would keep the user from
        // moving or deleting the folder it is in).
        for r in self.receiving.values_mut() {
            for e in &mut r.entries {
                e.file = None;
            }
        }
    }

    /// Starts sending `roots` (files or folders) to the peer: pre-pass, sign, offer.
    /// Returns the transfer id and any skipped special files (symlinks, devices).
    ///
    /// # Errors
    /// [`TransferError`] if the files cannot be read or the manifest cannot be built.
    pub fn send(
        &mut self,
        me: &LocalIdentity,
        roots: &[PathBuf],
        note: &str,
    ) -> Result<([u8; 32], Vec<PathBuf>), TransferError> {
        let prepared = Prepared::new(roots, note, self.cfg.chunk_size)?;
        self.send_prepared(me, prepared)
    }

    /// Signs and queues a transfer whose pre-pass ran with [`Prepared::new`] (which may take
    /// minutes for large files, so callers run it without holding the engine).
    ///
    /// # Errors
    /// [`TransferError`] if the manifest cannot be built or signed.
    pub fn send_prepared(
        &mut self,
        me: &LocalIdentity,
        prepared: Prepared,
    ) -> Result<([u8; 32], Vec<PathBuf>), TransferError> {
        let Prepared { scan: sc, note, chunk_size } = prepared;
        let transfer_id = qs_crypto::rand::array::<32>().map_err(|_| TransferError::Crypto)?;
        let tk = qs_crypto::rand::secret_array::<32>().map_err(|_| TransferError::Crypto)?;
        let created_at = now_ms();
        let manifest = Manifest {
            transfer_id,
            sender: *me.doc().device_id(),
            recipients: vec![*self.peer.device_id()],
            group_id: Vec::new(),
            group_epoch: 0,
            created_at,
            expires_at: created_at + DEFAULT_LIFETIME_MS,
            chunk_size,
            entries: sc.sources.iter().map(|s| s.entry.clone()).collect(),
            note,
        };
        let signed = SignedManifest::sign(manifest.clone(), me)?;
        let offer = signed.to_bytes().map_err(|_| TransferError::Invalid("manifest too large"))?;
        if offer.len() > MAX_MANIFEST_BYTES {
            return Err(TransferError::Invalid("too many files in one transfer"));
        }
        let keys = TransferKeys::new(&tk, transfer_id, chunk_size, signed.mh());
        let seq = self.take_seq();
        self.sending.insert(
            transfer_id,
            Sending {
                seq,
                offered: false,
                offer,
                tk,
                keys,
                manifest,
                sources: sc.sources,
                plan: VecDeque::new(),
                leaves_sent: BTreeSet::new(),
                accepted: false,
                open: None,
                total: sc.total_bytes,
                sent: 0,
                verified: BTreeSet::new(),
            },
        );
        self.offer_waiting();
        Ok((transfer_id, sc.skipped))
    }

    fn take_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }

    /// Offers the transfers waiting for their turn, oldest first, while fewer than
    /// [`EngineConfig::max_outgoing`] are open. The peer keeps no more than that, so offers beyond
    /// it would come to nothing (QS-DOC-06 §7).
    fn offer_waiting(&mut self) {
        if !self.online {
            return;
        }
        let mut open = self.sending.values().filter(|s| s.offered).count();
        while open < self.cfg.max_outgoing {
            let next = self.sending.iter_mut().filter(|(_, s)| !s.offered).min_by_key(|(_, s)| s.seq);
            let Some((id, s)) = next else { return };
            s.offered = true;
            let id = *id;
            self.queue_offer(&id);
            open += 1;
        }
    }

    fn queue_offer(&mut self, id: &[u8; 32]) {
        let Some(s) = self.sending.get(id) else { return };
        let parts: Vec<&[u8]> = s.offer.chunks(MAX_OFFER_PART).collect();
        let count = u32::try_from(parts.len()).unwrap_or(u32::MAX);
        let messages: Vec<Control> = parts
            .iter()
            .enumerate()
            .map(|(i, p)| Control::Offer {
                transfer_id: *id,
                part_index: u32::try_from(i).unwrap_or(u32::MAX),
                part_count: count,
                tk: if i == 0 { s.tk.to_vec() } else { Vec::new() },
                part: p.to_vec(),
            })
            .collect();
        for m in &messages {
            self.push_control(m);
        }
    }

    fn push_control(&mut self, m: &Control) {
        if let Ok((msg_type, body)) = m.encode() {
            self.queue.push_back(Outgoing::Control { msg_type, body });
        }
    }

    /// Accepts an offered transfer, saving into `dest` (a folder chosen by the user).
    ///
    /// # Errors
    /// [`TransferError::Unknown`] for an unknown or already-decided transfer;
    /// [`TransferError::Io`] if the quarantine folder cannot be created.
    pub fn accept(&mut self, transfer_id: &[u8; 32], dest: &Path) -> Result<(), TransferError> {
        let r = self.receiving.get_mut(transfer_id).ok_or(TransferError::Unknown)?;
        if r.state != RecvState::Pending {
            return Err(TransferError::Unknown);
        }
        fsops::create_private_dir(&fsops::quarantine_dir(dest, transfer_id))?;
        r.dest = dest.to_path_buf();
        r.state = RecvState::Receiving;
        let need = need_list(r);
        self.push_control(&Control::Accept { transfer_id: *transfer_id, need });
        self.maybe_complete(transfer_id);
        Ok(())
    }

    /// Declines an offered transfer.
    pub fn decline(&mut self, transfer_id: &[u8; 32]) {
        if let Some(r) = self.receiving.remove(transfer_id) {
            self.finished.insert(*transfer_id, (Finished::Declined, r.signed.manifest().expires_at));
            self.push_control(&Control::Decline { transfer_id: *transfer_id, reason: Reason::Declined });
        }
    }

    /// Cancels a transfer in either direction.
    pub fn cancel(&mut self, transfer_id: &[u8; 32]) {
        self.abort(transfer_id, Reason::Cancelled, "cancelled on this device", true);
    }

    /// Stops a transfer being received because its disk is (nearly) full. The sender is told
    /// `too large`; the partial files are removed.
    pub fn stop_for_space(&mut self, transfer_id: &[u8; 32], detail: &str) {
        if self.receiving.contains_key(transfer_id) {
            self.abort(transfer_id, Reason::TooLarge, detail, true);
        }
    }

    fn abort(&mut self, id: &[u8; 32], reason: Reason, detail: &str, tell_peer: bool) {
        let mut found = None;
        if let Some(s) = self.sending.remove(id) {
            found = Some((Direction::Send, s.manifest.expires_at));
        }
        if let Some(r) = self.receiving.remove(id) {
            fsops::remove_quarantine(&r.dest, id);
            found = Some((Direction::Receive, r.signed.manifest().expires_at));
        }
        let Some((direction, expires)) = found else { return };
        self.rr.retain(|x| x != id);
        self.finished.insert(*id, (Finished::Cancelled, expires));
        if tell_peer {
            self.push_control(&Control::Cancel { transfer_id: *id, reason });
        }
        self.notices.push(Notice::Failed { transfer_id: *id, direction, reason, detail: detail.to_owned() });
        self.offer_waiting();
    }

    fn stray(&mut self) -> Result<(), TransferError> {
        self.stray += 1;
        if self.stray > MAX_STRAY { Err(TransferError::PeerMisbehaving) } else { Ok(()) }
    }

    /// Handles a transfer control message from the session.
    ///
    /// # Errors
    /// Only [`TransferError::PeerMisbehaving`], which means: close the session. Every other
    /// problem cancels the transfer concerned and is reported as a [`Notice`].
    pub fn on_control(&mut self, msg_type: u16, body: &[u8]) -> Result<(), TransferError> {
        let Ok(m) = Control::decode(msg_type, body) else { return self.stray() };
        let id = *m.transfer_id();
        match m {
            Control::Offer { part_index, part_count, tk, part, .. } => {
                self.on_offer(id, part_index, part_count, tk, part)
            }
            Control::Accept { need, .. } => self.on_accept(id, need),
            Control::Decline { reason, .. } | Control::Cancel { reason, .. } => {
                let known = self.sending.contains_key(&id) || self.receiving.contains_key(&id);
                if known {
                    self.abort(&id, reason, reason.describe(), false);
                    Ok(())
                } else if self.finished.contains_key(&id) {
                    Ok(())
                } else {
                    self.stray()
                }
            }
            Control::EntryComplete { entry_index, sha384, .. } => {
                let Some(s) = self.sending.get_mut(&id) else { return self.stray() };
                let ok = s.manifest.entries.get(entry_index as usize).is_some_and(|e| e.sha384 == sha384);
                if ok {
                    s.verified.insert(entry_index);
                    Ok(())
                } else {
                    self.abort(&id, Reason::Integrity, "the receiver reported a different SHA-384", true);
                    Ok(())
                }
            }
            Control::Done { .. } => {
                let Some(s) = self.sending.remove(&id) else {
                    return if self.finished.contains_key(&id) { Ok(()) } else { self.stray() };
                };
                self.rr.retain(|x| x != &id);
                self.finished.insert(id, (Finished::Completed, s.manifest.expires_at));
                self.notices.push(Notice::Completed { transfer_id: id, direction: Direction::Send });
                self.offer_waiting();
                Ok(())
            }
            Control::Pause { .. } => {
                let Some(s) = self.sending.get_mut(&id) else { return self.stray() };
                s.plan.clear();
                self.rr.retain(|x| x != &id);
                Ok(())
            }
        }
    }

    fn on_offer(
        &mut self,
        id: [u8; 32],
        idx: u32,
        count: u32,
        tk: Vec<u8>,
        part: Vec<u8>,
    ) -> Result<(), TransferError> {
        // A re-sent offer for a transfer this device already knows (new session): answer it.
        if let Some(r) = self.receiving.get(&id) {
            if idx == 0 && r.state == RecvState::Receiving {
                let need = need_list(r);
                self.push_control(&Control::Accept { transfer_id: id, need });
            }
            return Ok(());
        }
        if let Some((f, _)) = self.finished.get(&id) {
            if idx == 0 {
                let m = match f {
                    Finished::Completed => Control::Done { transfer_id: id },
                    Finished::Declined => Control::Decline { transfer_id: id, reason: Reason::Declined },
                    Finished::Cancelled => Control::Cancel { transfer_id: id, reason: Reason::Cancelled },
                };
                self.push_control(&m);
            }
            return Ok(());
        }
        // Assemble parts in order.
        if idx == 0 {
            if self.assembling.contains_key(&id) {
                self.assembling.remove(&id);
                return self.stray();
            }
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&tk);
            self.assembling.insert(id, Assembly { part_count: count, tk: k, bytes: Vec::new(), next: 0 });
        }
        let Some(a) = self.assembling.get_mut(&id) else { return self.stray() };
        if a.part_count != count || a.next != idx || a.bytes.len() + part.len() > MAX_MANIFEST_BYTES {
            self.assembling.remove(&id);
            return self.stray();
        }
        a.bytes.extend_from_slice(&part);
        a.next += 1;
        if a.next < a.part_count {
            return Ok(());
        }
        let Some(a) = self.assembling.remove(&id) else { return Ok(()) };
        match self.check_offer(&id, &a.bytes) {
            // No room for it now. Declining would end the transfer for good at the sender;
            // unanswered, it is offered again in the next session.
            Ok(_) if self.receiving.len() >= self.cfg.max_incoming => {
                self.notices.push(Notice::OfferHeld { transfer_id: id });
            }
            Ok(signed) => self.offer_ready(id, signed, a.tk),
            Err(e) => {
                let reason = match e {
                    TransferError::Expired => Reason::Expired,
                    TransferError::Invalid(_) => Reason::TooLarge,
                    _ => Reason::BadOffer,
                };
                self.finished.insert(id, (Finished::Declined, now_ms() + DEFAULT_LIFETIME_MS));
                self.push_control(&Control::Decline { transfer_id: id, reason });
                self.notices.push(Notice::OfferRejected { transfer_id: id, detail: e.to_string() });
            }
        }
        Ok(())
    }

    fn check_offer(&self, id: &[u8; 32], bytes: &[u8]) -> Result<SignedManifest, TransferError> {
        let signed =
            SignedManifest::from_bytes(bytes).map_err(|_| TransferError::BadOffer("manifest does not decode"))?;
        signed.verify(&self.peer)?;
        validate_pairwise(signed.manifest(), &self.cfg.me, id, now_ms())?;
        let total: u64 = signed.manifest().entries.iter().map(|e| e.size).fold(0, u64::saturating_add);
        if total > self.cfg.max_incoming_bytes {
            return Err(TransferError::Invalid("over the size limit"));
        }
        Ok(signed)
    }

    fn offer_ready(&mut self, id: [u8; 32], signed: SignedManifest, tk: Zeroizing<[u8; 32]>) {
        let m = signed.manifest();
        let keys = TransferKeys::new(&tk, id, m.chunk_size, signed.mh());
        let entries = m
            .entries
            .iter()
            .map(|e| RecvEntry {
                leaves: Vec::new(),
                leaves_ok: e.kind == EntryKind::Directory,
                have: vec![false; e.chunk_count as usize],
                count_have: 0,
                done: e.kind == EntryKind::Directory,
                file: None,
                saved_as: None,
            })
            .collect();
        let total = m.entries.iter().map(|e| e.size).fold(0, u64::saturating_add);
        // An `.app` is a folder: report it once, not every file inside it.
        let mut runnable: Vec<&str> = Vec::new();
        for e in &m.entries {
            if let Some(part) = crate::kinds::runnable_part(&e.rel_path)
                && !runnable.contains(&part)
            {
                runnable.push(part);
            }
        }
        let summary = OfferSummary {
            transfer_id: id,
            files: u32::try_from(m.entries.iter().filter(|e| e.kind == EntryKind::File).count()).unwrap_or(u32::MAX),
            folders: u32::try_from(m.entries.iter().filter(|e| e.kind == EntryKind::Directory).count())
                .unwrap_or(u32::MAX),
            total_bytes: total,
            names: m.entries.iter().take(50).map(|e| crate::kinds::visible(&e.rel_path)).collect(),
            runnable: runnable.iter().take(20).map(|p| crate::kinds::visible(p)).collect(),
            runnable_count: u32::try_from(runnable.len()).unwrap_or(u32::MAX),
            note: m.note.clone(),
            expires_at: m.expires_at,
        };
        self.receiving.insert(
            id,
            Receiving {
                signed,
                keys,
                _tk: tk,
                state: RecvState::Pending,
                dest: PathBuf::new(),
                entries,
                failures: 0,
                total,
                done: 0,
            },
        );
        self.notices.push(Notice::OfferReceived(summary));
    }

    fn on_accept(&mut self, id: [u8; 32], need: Vec<EntryNeed>) -> Result<(), TransferError> {
        let Some(s) = self.sending.get_mut(&id) else {
            return if self.finished.contains_key(&id) { Ok(()) } else { self.stray() };
        };
        let mut plan = VecDeque::new();
        for n in need {
            let ok = s.manifest.entries.get(n.entry_index as usize).is_some_and(|e| {
                e.kind == EntryKind::File
                    && n.ranges.iter().all(|r| r.first.saturating_add(r.count) <= u64::from(e.chunk_count))
            });
            if !ok {
                self.abort(&id, Reason::Integrity, "the receiver asked for chunks that do not exist", true);
                return Ok(());
            }
            for r in n.ranges {
                plan.push_back((n.entry_index, r));
            }
        }
        let first = !s.accepted;
        // Progress restarts from what the receiver already has (a resume, or a restart).
        let missing: u64 = plan
            .iter()
            .map(|(e, r)| range_bytes(&s.manifest.entries[*e as usize], s.manifest.chunk_size, *r))
            .fold(0, u64::saturating_add);
        s.sent = s.total.saturating_sub(missing);
        s.plan = plan;
        s.accepted = true;
        if !self.rr.contains(&id) {
            self.rr.push_back(id);
        }
        if first {
            self.notices.push(Notice::Accepted { transfer_id: id });
        }
        Ok(())
    }

    /// Handles a `LeafHashes` record.
    ///
    /// # Errors
    /// Only [`TransferError::PeerMisbehaving`].
    pub fn on_leaf_hashes(&mut self, body: &[u8]) -> Result<(), TransferError> {
        let Ok(l) = LeafHashes::from_bytes(body) else { return self.stray() };
        let id = l.transfer_id;
        let Some(r) = self.receiving.get_mut(&id) else {
            return if self.finished.contains_key(&id) { Ok(()) } else { self.stray() };
        };
        let res = (|| {
            if r.state != RecvState::Receiving {
                return Err("leaves before accept");
            }
            let m = r.signed.manifest();
            let e = m.entries.get(l.entry_index as usize).ok_or("leaves for an unknown entry")?;
            if e.kind != EntryKind::File {
                return Err("leaves for a folder");
            }
            let entry = &mut r.entries[l.entry_index as usize];
            let leaves = split_leaves(&l.leaves).map_err(|_| "malformed leaves")?;
            if entry.leaves_ok {
                // Re-sent in a new session: must match what was verified.
                let start = l.first_leaf as usize;
                let same = entry.leaves.get(start..start + leaves.len()).is_some_and(|s| s == leaves.as_slice());
                return if same { Ok(()) } else { Err("leaves changed between sessions") };
            }
            if l.first_leaf as usize != entry.leaves.len() {
                return Err("leaves out of order");
            }
            entry.leaves.extend(leaves);
            if entry.leaves.len() > e.chunk_count as usize {
                return Err("too many leaves");
            }
            if entry.leaves.len() == e.chunk_count as usize {
                if merkle_root(&entry.leaves) != e.merkle_root {
                    return Err("Merkle root does not match the signed manifest");
                }
                entry.leaves_ok = true;
            }
            Ok(())
        })();
        if let Err(why) = res {
            self.abort(&id, Reason::Integrity, why, true);
        }
        Ok(())
    }

    /// Handles a `Chunk` record.
    ///
    /// # Errors
    /// Only [`TransferError::PeerMisbehaving`].
    pub fn on_chunk(&mut self, body: &[u8]) -> Result<(), TransferError> {
        let Ok(c) = Chunk::from_bytes(body) else { return self.stray() };
        let id = c.transfer_id;
        let Some(r) = self.receiving.get_mut(&id) else {
            return if self.finished.contains_key(&id) { Ok(()) } else { self.stray() };
        };
        match receive_chunk(r, c) {
            Ok(ChunkResult::Stored(n)) => {
                r.done = r.done.saturating_add(n);
                self.notices.push(Notice::Progress {
                    transfer_id: id,
                    direction: Direction::Receive,
                    done: r.done,
                    total: r.total,
                });
                self.finish_entries(&id);
            }
            Ok(ChunkResult::Duplicate) => {}
            Err(ChunkFailure::Fatal(why)) => self.abort(&id, Reason::Integrity, why, true),
            Err(ChunkFailure::Bad(why)) => {
                r.failures += 1;
                if r.failures >= MAX_CHUNK_FAILURES {
                    self.abort(&id, Reason::Integrity, why, true);
                }
            }
            Err(ChunkFailure::Io(TransferError::Io(_, e))) if e.kind() == std::io::ErrorKind::StorageFull => {
                self.abort(&id, Reason::TooLarge, "the disk is full", true);
            }
            Err(ChunkFailure::Io(e)) => self.abort(&id, Reason::Internal, &e.to_string(), true),
        }
        Ok(())
    }

    /// Releases every entry whose chunks are all present.
    fn finish_entries(&mut self, id: &[u8; 32]) {
        let Some(r) = self.receiving.get_mut(id) else { return };
        let mut released = Vec::new();
        let mut failure = None;
        for (i, e) in r.signed.manifest().entries.iter().enumerate() {
            let st = &mut r.entries[i];
            if st.done || e.kind != EntryKind::File || st.count_have != e.chunk_count {
                continue;
            }
            st.file = None; // close before hashing and renaming
            let q = fsops::quarantine_dir(&r.dest, id).join(i.to_string());
            match fsops::sha384_file(&q) {
                Ok(h) if h == e.sha384 => {}
                Ok(_) => {
                    failure = Some((Reason::Integrity, "the file's SHA-384 does not match the manifest".to_owned()));
                    break;
                }
                Err(err) => {
                    failure = Some((Reason::Internal, err.to_string()));
                    break;
                }
            }
            match fsops::release(&q, &local_path(&r.dest, &e.rel_path)) {
                Ok(path) => {
                    fsops::mark_downloaded(&path);
                    st.done = true;
                    st.saved_as = Some(path.clone());
                    released.push((u32::try_from(i).unwrap_or(u32::MAX), path, e.sha384));
                }
                Err(err) => {
                    failure = Some((Reason::Internal, err.to_string()));
                    break;
                }
            }
        }
        for (entry_index, path, sha384) in released {
            self.push_control(&Control::EntryComplete { transfer_id: *id, entry_index, sha384 });
            self.notices.push(Notice::FileReceived { transfer_id: *id, path, sha384 });
        }
        if let Some((reason, detail)) = failure {
            self.abort(id, reason, &detail, true);
            return;
        }
        self.maybe_complete(id);
    }

    fn maybe_complete(&mut self, id: &[u8; 32]) {
        let Some(r) = self.receiving.get(id) else { return };
        if r.state != RecvState::Receiving || !r.entries.iter().all(|e| e.done) {
            return;
        }
        for e in &r.signed.manifest().entries {
            if e.kind == EntryKind::Directory {
                let _ = std::fs::create_dir_all(local_path(&r.dest, &e.rel_path));
            }
        }
        fsops::remove_quarantine(&r.dest, id);
        let expires = r.signed.manifest().expires_at;
        self.receiving.remove(id);
        self.finished.insert(*id, (Finished::Completed, expires));
        self.push_control(&Control::Done { transfer_id: *id });
        self.notices.push(Notice::Completed { transfer_id: *id, direction: Direction::Receive });
    }

    /// Up to `max` records to send: control messages first, then chunks, one per active
    /// outgoing transfer in turn (QS-DOC-06 §7, scheduling).
    pub fn poll(&mut self, max: usize) -> Vec<Outgoing> {
        let mut out = Vec::new();
        while out.len() < max {
            if let Some(o) = self.queue.pop_front() {
                out.push(o);
                continue;
            }
            let Some(id) = self.rr.pop_front() else { break };
            match self.next_chunk(&id) {
                Ok(Some(mut records)) => {
                    out.append(&mut records);
                    if self.sending.get(&id).is_some_and(|s| !s.plan.is_empty()) {
                        self.rr.push_back(id);
                    }
                }
                Ok(None) => {}
                Err((reason, detail)) => self.abort(&id, reason, &detail, true),
            }
        }
        out
    }

    /// Leaves (if not yet sent this session) and the next chunk of transfer `id`.
    fn next_chunk(&mut self, id: &[u8; 32]) -> Result<Option<Vec<Outgoing>>, (Reason, String)> {
        let Some(s) = self.sending.get_mut(id) else { return Ok(None) };
        let Some((entry_index, range)) = s.plan.front().copied() else { return Ok(None) };
        let mut out = Vec::new();
        let e = s.manifest.entries[entry_index as usize].clone();
        if s.leaves_sent.insert(entry_index) {
            let src = &s.sources[entry_index as usize];
            for (k, piece) in src.leaves.chunks(MAX_LEAVES_PER_RECORD).enumerate() {
                let l = LeafHashes {
                    transfer_id: *id,
                    entry_index,
                    first_leaf: u32::try_from(k * MAX_LEAVES_PER_RECORD).unwrap_or(u32::MAX),
                    leaves: piece.iter().flat_map(|d| d.iter().copied()).collect(),
                };
                if let Ok(b) = l.to_bytes() {
                    out.push(Outgoing::LeafHashes(b));
                }
            }
        }
        let index = range.first;
        // Advance the plan.
        if let Some(front) = s.plan.front_mut() {
            if front.1.count > 1 {
                front.1.first += 1;
                front.1.count -= 1;
            } else {
                s.plan.pop_front();
            }
        }
        // Read the chunk and re-check its leaf (TOCTOU guard, QS-DOC-03 §11.6 step 3).
        let len = usize::try_from(chunk_len(e.size, s.manifest.chunk_size, index)).unwrap_or(0);
        let mut buf = vec![0u8; len];
        let reopen = !matches!(&s.open, Some((i, _)) if *i == entry_index);
        if reopen {
            let f = File::open(&s.sources[entry_index as usize].path)
                .map_err(|err| (Reason::SourceChanged, format!("cannot open {}: {err}", e.rel_path)))?;
            s.open = Some((entry_index, f));
        }
        let Some((_, f)) = s.open.as_mut() else { return Ok(None) };
        let offset = index * u64::from(s.manifest.chunk_size);
        let n = fsops::read_at(f, offset, &mut buf).map_err(|err| (Reason::SourceChanged, err.to_string()))?;
        if n != len || leaf(index, &buf) != s.sources[entry_index as usize].leaves[index as usize] {
            return Err((Reason::SourceChanged, format!("{} changed after it was prepared", e.rel_path)));
        }
        s.keys
            .seal(entry_index, index, e.chunk_count, &mut buf)
            .map_err(|_| (Reason::Internal, "encryption failed".to_owned()))?;
        let body = Chunk { transfer_id: *id, entry_index, chunk_index: index, ciphertext: buf }
            .to_bytes()
            .map_err(|_| (Reason::Internal, "chunk too large".to_owned()))?;
        out.push(Outgoing::Chunk { body, pad: is_final(index, e.chunk_count) });
        s.sent = s.sent.saturating_add(len as u64);
        let (done, total) = (s.sent.min(s.total), s.total);
        self.notices.push(Notice::Progress { transfer_id: *id, direction: Direction::Send, done, total });
        Ok(Some(out))
    }
}

/// Bytes in chunks `r` of entry `e`.
fn range_bytes(e: &crate::manifest::Entry, chunk_size: u32, r: ChunkRange) -> u64 {
    let start = r.first.saturating_mul(u64::from(chunk_size));
    let end = r.first.saturating_add(r.count).saturating_mul(u64::from(chunk_size)).min(e.size);
    end.saturating_sub(start)
}

enum ChunkResult {
    Stored(u64),
    Duplicate,
}

enum ChunkFailure {
    /// A protocol violation: cancel at once.
    Fatal(&'static str),
    /// A chunk that failed authentication or its leaf: count it.
    Bad(&'static str),
    /// A local I/O error.
    Io(TransferError),
}

fn receive_chunk(r: &mut Receiving, c: Chunk) -> Result<ChunkResult, ChunkFailure> {
    if r.state != RecvState::Receiving {
        return Err(ChunkFailure::Fatal("chunk before accept"));
    }
    let m = r.signed.manifest();
    let e = m.entries.get(c.entry_index as usize).ok_or(ChunkFailure::Fatal("chunk for an unknown entry"))?;
    if e.kind != EntryKind::File {
        return Err(ChunkFailure::Fatal("chunk for a folder"));
    }
    let st = &mut r.entries[c.entry_index as usize];
    if !st.leaves_ok {
        return Err(ChunkFailure::Fatal("chunk before its leaf hashes"));
    }
    let i = usize::try_from(c.chunk_index).map_err(|_| ChunkFailure::Fatal("chunk index out of range"))?;
    if i >= st.have.len() {
        return Err(ChunkFailure::Fatal("chunk index out of range"));
    }
    if st.have[i] {
        return Ok(ChunkResult::Duplicate);
    }
    let mut buf = c.ciphertext;
    let pt = r
        .keys
        .open(c.entry_index, c.chunk_index, e.chunk_count, &mut buf)
        .map_err(|_| ChunkFailure::Bad("a chunk failed authentication"))?;
    if pt.len() as u64 != chunk_len(e.size, m.chunk_size, c.chunk_index) {
        return Err(ChunkFailure::Bad("a chunk has the wrong length"));
    }
    if leaf(c.chunk_index, pt) != st.leaves[i] {
        return Err(ChunkFailure::Bad("a chunk does not match its leaf hash"));
    }
    if st.file.is_none() {
        let q = fsops::quarantine_dir(&r.dest, &m.transfer_id).join(c.entry_index.to_string());
        st.file = Some(fsops::open_quarantine_file(&q, e.size).map_err(ChunkFailure::Io)?);
    }
    let Some(f) = st.file.as_mut() else { return Err(ChunkFailure::Fatal("internal")) };
    fsops::write_at(f, c.chunk_index * u64::from(m.chunk_size), pt).map_err(ChunkFailure::Io)?;
    st.have[i] = true;
    st.count_have += 1;
    Ok(ChunkResult::Stored(pt.len() as u64))
}

/// The receiver's need list: every missing chunk of every unfinished file entry.
fn need_list(r: &Receiving) -> Vec<EntryNeed> {
    let mut need = Vec::new();
    for (i, st) in r.entries.iter().enumerate() {
        if st.done {
            continue;
        }
        let mut ranges = Vec::new();
        let mut run: Option<ChunkRange> = None;
        for (k, have) in st.have.iter().enumerate() {
            let k = k as u64;
            if *have {
                if let Some(rg) = run.take() {
                    ranges.push(rg);
                }
            } else {
                match run.as_mut() {
                    Some(rg) => rg.count += 1,
                    None => run = Some(ChunkRange { first: k, count: 1 }),
                }
            }
        }
        if let Some(rg) = run {
            ranges.push(rg);
        }
        if !ranges.is_empty() {
            need.push(EntryNeed { entry_index: u32::try_from(i).unwrap_or(u32::MAX), ranges });
        }
    }
    need
}
