//! An established QSH session (QS-DOC-03 §8–10), sans-IO.
//!
//! The caller moves bytes: [`Session::feed`] takes bytes received on a QUIC stream and returns
//! [`Event`]s, and [`Session::take_output`] returns bytes to write to a stream. Four independent
//! record chains (control and bulk, each direction) each own their secret, nonce sequence and
//! epoch. Any authentication or protocol failure is fatal: the session refuses all further
//! calls and the caller closes QUIC with [`ProtocolError::code`].

use crate::{
    error::{ProtocolError, Reason},
    identity::IdentityDocument,
    messages::{
        FIRST_APP_CONTROL_TYPE, HandshakeMode, KeyUpdate, KeyUpdateKind, RekeyShare, check_key_share, control_type,
    },
    record::{ContentType, Limits, RecordReader, RecordWriter, record_len},
    schedule::{AppSecrets, session_id, signaling_key},
    suite::Suite,
};
use qs_crypto::{
    hash::sha384_parts,
    kdf::Secret48,
    kex::{KexInitiator, respond},
};
use qs_wire::{Decode, Encode};
use std::collections::VecDeque;
use zeroize::Zeroizing;

/// Which QSH role this endpoint played.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The initiator, I (QUIC client).
    Initiator,
    /// The responder, R (QUIC server).
    Responder,
}

/// A QUIC stream carrying records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// Bidirectional stream 0: the handshake, then control records.
    Control,
    /// Bidirectional stream 4: leaf hashes and chunks.
    Bulk,
}

impl Stream {
    fn idx(self) -> usize {
        match self {
            Self::Control => 0,
            Self::Bulk => 1,
        }
    }
}

const CTL: usize = 0;
const BULK: usize = 1;
/// Rekey epochs a receiving chain may lag behind before the peer is considered abusive. Peers
/// that follow §9 (start only when settled, defer answering until settled) never queue more
/// than one; this is the hard bound against one that does not.
const MAX_PENDING_EPOCHS: usize = 2;

/// Something the peer sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// An application control message (`msg_type ≥ 0x0100`).
    Control {
        /// The message type.
        msg_type: u16,
        /// The message body.
        body: Vec<u8>,
    },
    /// A file chunk (authenticated by the session; the transfer layer still checks the chunk AEAD).
    Chunk(Vec<u8>),
    /// Merkle leaf hashes.
    LeafHashes(Vec<u8>),
    /// A PQ rekey finished: this side now sends under epoch `epoch` secrets.
    RekeyComplete {
        /// The new rekey epoch.
        epoch: u32,
    },
    /// The peer started an orderly close.
    PeerClosing {
        /// The peer's reason code.
        reason: u16,
    },
    /// Both directions are closed and every session secret has been zeroised.
    Closed,
}

struct TxChain {
    writer: Option<RecordWriter>,
    epoch: u32,
    out: Vec<u8>,
}

struct RxChain {
    reader: Option<RecordReader>,
    epoch: u32,
    pending: VecDeque<(u32, Secret48)>,
    /// Set after an `AdoptRekey` marker whose secrets are not known yet (QUIC does not order
    /// streams relative to each other, so the bulk marker can overtake the control-stream
    /// RekeyResp). The stream's input waits until the rekey completes.
    awaiting: Option<u32>,
    closed: bool,
    input: Vec<u8>,
}

enum Rekey {
    Idle,
    Sent { epoch: u32, kex: KexInitiator, init: Vec<u8> },
}

/// An established session.
pub struct Session {
    role: Role,
    suite: Suite,
    mode: HandshakeMode,
    peer: IdentityDocument,
    session_id: [u8; 16],
    signaling_key: Zeroizing<[u8; 32]>,
    ems: Secret48,
    rc: Secret48,
    epoch: u32,
    tx: [TxChain; 2],
    rx: [RxChain; 2],
    rekey: Rekey,
    /// A peer `RekeyInit` received while a receiving chain still waited for the peer's marker
    /// of the current epoch; answered once every chain has it (QS-DOC-03 §9).
    deferred_init: Option<Vec<u8>>,
    limits: Limits,
    failed: bool,
    closed: bool,
}

fn tx_chain(secret: Secret48) -> Result<TxChain, ProtocolError> {
    Ok(TxChain { writer: Some(RecordWriter::new(secret)?), epoch: 0, out: Vec::new() })
}

fn rx_chain(secret: Secret48) -> Result<RxChain, ProtocolError> {
    Ok(RxChain {
        reader: Some(RecordReader::new(secret)?),
        epoch: 0,
        pending: VecDeque::new(),
        awaiting: None,
        closed: false,
        input: Vec::new(),
    })
}

/// Splits epoch secrets into (tx control, tx bulk, rx control, rx bulk) for `role`.
fn split(role: Role, s: AppSecrets) -> (Secret48, Secret48, Secret48, Secret48, Secret48, Secret48) {
    match role {
        Role::Initiator => (s.i_ctl, s.i_bulk, s.r_ctl, s.r_bulk, s.ems, s.rc),
        Role::Responder => (s.r_ctl, s.r_bulk, s.i_ctl, s.i_bulk, s.ems, s.rc),
    }
}

impl Session {
    pub(crate) fn new(
        role: Role,
        suite: Suite,
        mode: HandshakeMode,
        peer: IdentityDocument,
        secrets: AppSecrets,
        limits: Limits,
    ) -> Result<Self, ProtocolError> {
        let (tx_ctl, tx_bulk, rx_ctl, rx_bulk, ems, rc) = split(role, secrets);
        Ok(Self {
            role,
            suite,
            mode,
            peer,
            session_id: session_id(&ems)?,
            signaling_key: signaling_key(&ems)?,
            ems,
            rc,
            epoch: 0,
            tx: [tx_chain(tx_ctl)?, tx_chain(tx_bulk)?],
            rx: [rx_chain(rx_ctl)?, rx_chain(rx_bulk)?],
            rekey: Rekey::Idle,
            deferred_init: None,
            limits,
            failed: false,
            closed: false,
        })
    }

    /// This endpoint's role.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }
    /// The suite in use.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }
    /// The handshake mode. Pairing sessions carry only control messages.
    #[must_use]
    pub fn mode(&self) -> HandshakeMode {
        self.mode
    }
    /// The authenticated peer identity.
    #[must_use]
    pub fn peer(&self) -> &IdentityDocument {
        &self.peer
    }
    /// `session_id`, shown in the UI under "Session info".
    #[must_use]
    pub fn session_id(&self) -> &[u8; 16] {
        &self.session_id
    }
    /// `K_sig` for the next signaling epoch, derived from this session's handshake EMS
    /// (QS-DOC-03 §5.3, §6).
    #[must_use]
    pub fn signaling_key(&self) -> &[u8; 32] {
        &self.signaling_key
    }
    /// The last completed PQ rekey epoch (0 = handshake secrets).
    #[must_use]
    pub fn rekey_epoch(&self) -> u32 {
        self.epoch
    }
    /// Whether both directions have closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    /// Records sent on `stream` under its current secret (for tests and diagnostics).
    #[must_use]
    pub fn records_sent_on_current_secret(&self, stream: Stream) -> u64 {
        self.tx[stream.idx()].writer.as_ref().map_or(0, RecordWriter::records)
    }

    /// Bytes waiting to be written to `stream`.
    pub fn take_output(&mut self, stream: Stream) -> Vec<u8> {
        core::mem::take(&mut self.tx[stream.idx()].out)
    }

    fn guard(&self) -> Result<(), ProtocolError> {
        if self.failed {
            return Err(ProtocolError::internal(Reason::AlreadyFailed));
        }
        Ok(())
    }

    fn fail<T>(&mut self, e: ProtocolError) -> Result<T, ProtocolError> {
        let harmless = matches!(e.reason, Reason::Usage | Reason::PairingSession | Reason::RekeyNotReady);
        if !harmless || e.code != crate::error::ErrorCode::Internal {
            self.failed = true;
            self.zeroise();
        }
        Err(e)
    }

    fn zeroise(&mut self) {
        for t in &mut self.tx {
            t.writer = None;
        }
        for r in &mut self.rx {
            r.reader = None;
            r.pending.clear();
            r.input.clear();
        }
        self.rekey = Rekey::Idle;
        self.deferred_init = None;
        self.ems = Secret48::zero();
        self.rc = Secret48::zero();
    }

    /// Seals one record on `s`, switching to a ratcheted secret first if a send limit is reached.
    fn send(&mut self, s: usize, ty: ContentType, content: &[u8], pad: bool) -> Result<(), ProtocolError> {
        let limits = self.limits;
        let writer = self.tx[s].writer.as_ref().ok_or(ProtocolError::internal(Reason::Usage))?;
        if writer.records() >= limits.send_records || writer.bytes() >= limits.send_bytes {
            self.ratchet_tx(s)?;
        }
        let chain = &mut self.tx[s];
        let writer = chain.writer.as_mut().ok_or(ProtocolError::internal(Reason::Usage))?;
        chain.out.extend(writer.seal(ty, content, pad)?);
        Ok(())
    }

    fn send_control_raw(&mut self, msg_type: u16, body: &[u8]) -> Result<(), ProtocolError> {
        let mut content = Vec::with_capacity(2 + body.len());
        content.extend_from_slice(&msg_type.to_be_bytes());
        content.extend_from_slice(body);
        self.send(CTL, ContentType::Control, &content, true)
    }

    /// Sends an application control message (`msg_type ≥ 0x0100`), Padmé-padded.
    ///
    /// # Errors
    /// [`Reason::Usage`] for a reserved type or after close; fatal errors as for [`Session::feed`].
    pub fn send_control(&mut self, msg_type: u16, body: &[u8]) -> Result<(), ProtocolError> {
        self.guard()?;
        if msg_type < FIRST_APP_CONTROL_TYPE {
            return Err(ProtocolError::internal(Reason::Usage));
        }
        let r = self.send_control_raw(msg_type, body);
        r.or_else(|e| self.fail(e))
    }

    /// Sends a file chunk on the bulk stream. `pad` applies Padmé (used for the final chunk of
    /// each entry, QS-DOC-03 §8.5).
    ///
    /// # Errors
    /// [`Reason::PairingSession`] in a pairing session; [`Reason::Usage`] after close.
    pub fn send_chunk(&mut self, chunk: &[u8], pad: bool) -> Result<(), ProtocolError> {
        self.send_bulk(ContentType::Chunk, chunk, pad)
    }

    /// Sends Merkle leaf hashes on the bulk stream (Padmé-padded).
    ///
    /// # Errors
    /// As [`Session::send_chunk`].
    pub fn send_leaf_hashes(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        self.send_bulk(ContentType::LeafHashes, data, true)
    }

    fn send_bulk(&mut self, ty: ContentType, data: &[u8], pad: bool) -> Result<(), ProtocolError> {
        self.guard()?;
        if self.mode != HandshakeMode::Session {
            return Err(ProtocolError::internal(Reason::PairingSession));
        }
        let r = self.send(BULK, ty, data, pad);
        r.or_else(|e| self.fail(e))
    }

    /// Sends `KeyUpdate{ratchet}` on `stream` and switches that chain to the next secret
    /// (used for the 1-hour time limit; the record and byte limits trigger this automatically).
    ///
    /// # Errors
    /// [`Reason::Usage`] after close.
    pub fn key_update(&mut self, stream: Stream) -> Result<(), ProtocolError> {
        self.guard()?;
        let r = self.ratchet_tx(stream.idx());
        r.or_else(|e| self.fail(e))
    }

    fn ratchet_tx(&mut self, s: usize) -> Result<(), ProtocolError> {
        let chain = &mut self.tx[s];
        let writer = chain.writer.as_mut().ok_or(ProtocolError::internal(Reason::Usage))?;
        let ku = KeyUpdate { kind: KeyUpdateKind::Ratchet, rekey_epoch: chain.epoch }
            .to_bytes()
            .map_err(|_| ProtocolError::internal(Reason::Crypto))?;
        chain.out.extend(writer.seal(ContentType::KeyUpdate, &ku, false)?);
        writer.ratchet()
    }

    /// Starts a PQ rekey (QS-DOC-03 §9): sends `RekeyInit` with a fresh ephemeral key share.
    ///
    /// # Errors
    /// [`Reason::RekeyNotReady`] (not fatal, retry later) while the previous rekey has not
    /// settled on every stream or a peer rekey is waiting for an answer; [`Reason::Usage`] if a
    /// rekey is already in progress or the session is closing; [`Reason::PairingSession`] in a
    /// pairing session.
    pub fn start_rekey(&mut self) -> Result<(), ProtocolError> {
        self.guard()?;
        if self.mode != HandshakeMode::Session {
            return Err(ProtocolError::internal(Reason::PairingSession));
        }
        if !matches!(self.rekey, Rekey::Idle) || self.tx[CTL].writer.is_none() {
            return Err(ProtocolError::internal(Reason::Usage));
        }
        if !self.rx_settled() || self.deferred_init.is_some() {
            return Err(ProtocolError::internal(Reason::RekeyNotReady));
        }
        let r = (|| {
            let epoch = self.epoch.checked_add(1).ok_or(ProtocolError::internal(Reason::Usage))?;
            let kex = KexInitiator::generate(self.suite.kex())?;
            let share = RekeyShare {
                rekey_epoch: epoch,
                mlkem: kex.mlkem_public().to_vec(),
                x25519_pk: kex.x25519_public().map(|x| x.to_vec()).unwrap_or_default(),
            };
            let init = share.to_bytes().map_err(|_| ProtocolError::internal(Reason::Crypto))?;
            self.send_control_raw(control_type::REKEY_INIT, &init)?;
            self.rekey = Rekey::Sent { epoch, kex, init };
            Ok(())
        })();
        r.or_else(|e| self.fail(e))
    }

    /// Starts an orderly close: `Close{reason}` on control, then a `close` record on both sending
    /// chains. Idempotent.
    ///
    /// # Errors
    /// Only on local failure.
    pub fn close(&mut self, reason: u16) -> Result<(), ProtocolError> {
        self.guard()?;
        let mut events = Vec::new();
        let r = self.close_inner(reason).and_then(|()| self.maybe_closed(&mut events));
        r.or_else(|e| self.fail(e))
    }

    fn close_inner(&mut self, reason: u16) -> Result<(), ProtocolError> {
        if self.tx[CTL].writer.is_none() {
            return Ok(());
        }
        self.deferred_init = None; // closing: no new keys
        self.send_control_raw(control_type::CLOSE, &reason.to_be_bytes())?;
        for chain in &mut self.tx {
            if let Some(mut w) = chain.writer.take() {
                chain.out.extend(w.seal(ContentType::Close, &[], false)?);
            }
        }
        Ok(())
    }

    fn maybe_closed(&mut self, events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        if self.closed || !self.rx.iter().all(|r| r.closed) {
            return Ok(());
        }
        // The peer closed both chains: reply in kind, then erase everything.
        self.close_inner(0)?;
        self.closed = true;
        self.zeroise();
        events.push(Event::Closed);
        Ok(())
    }

    /// Processes bytes received on `stream` and returns what the peer sent.
    ///
    /// # Errors
    /// Any [`ProtocolError`] is fatal: close QUIC with its [`ErrorCode`](crate::ErrorCode).
    pub fn feed(&mut self, stream: Stream, bytes: &[u8]) -> Result<Vec<Event>, ProtocolError> {
        self.guard()?;
        let s = stream.idx();
        if self.rx[s].closed && !bytes.is_empty() {
            return self.fail(ProtocolError::record(Reason::AfterClose));
        }
        self.rx[s].input.extend_from_slice(bytes);
        let mut events = Vec::new();
        let r = self.process(&mut events);
        r.or_else(|e| self.fail(e))?;
        Ok(events)
    }

    fn process(&mut self, events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        // Processing control can unblock bulk (rekey), so loop until neither stream progresses.
        while self.step(CTL, events)? || self.step(BULK, events)? {}
        Ok(())
    }

    fn step(&mut self, s: usize, events: &mut Vec<Event>) -> Result<bool, ProtocolError> {
        let limits = self.limits;
        let (ty, content) = {
            let rx = &mut self.rx[s];
            if rx.awaiting.is_some() {
                return Ok(false);
            }
            if rx.closed {
                return if rx.input.is_empty() { Ok(false) } else { Err(ProtocolError::record(Reason::AfterClose)) };
            }
            let Some(n) = record_len(&rx.input)? else { return Ok(false) };
            let frame: Vec<u8> = rx.input.drain(..n).collect();
            let reader = rx.reader.as_mut().ok_or(ProtocolError::internal(Reason::Usage))?;
            reader.open(&frame, &limits)?
        };
        self.handle(s, ty, content, events)?;
        Ok(true)
    }

    fn handle(
        &mut self,
        s: usize,
        ty: ContentType,
        content: Vec<u8>,
        events: &mut Vec<Event>,
    ) -> Result<(), ProtocolError> {
        match (s, ty) {
            (CTL, ContentType::Control) => self.on_control(&content, events),
            (BULK, ContentType::Chunk | ContentType::LeafHashes) => {
                if self.mode != HandshakeMode::Session {
                    return Err(ProtocolError::policy(Reason::PairingSession));
                }
                events.push(if ty == ContentType::Chunk { Event::Chunk(content) } else { Event::LeafHashes(content) });
                Ok(())
            }
            (_, ContentType::KeyUpdate) => {
                self.on_key_update(s, &content)?;
                self.answer_deferred_rekey(events)
            }
            (_, ContentType::Close) => {
                if !content.is_empty() {
                    return Err(ProtocolError::record(Reason::Decode));
                }
                let rx = &mut self.rx[s];
                rx.closed = true;
                rx.reader = None;
                rx.pending.clear();
                if !rx.input.is_empty() {
                    return Err(ProtocolError::record(Reason::AfterClose));
                }
                self.answer_deferred_rekey(events)?;
                self.maybe_closed(events)
            }
            _ => Err(ProtocolError::record(Reason::BadContentType)),
        }
    }

    fn on_control(&mut self, content: &[u8], events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        let (ty, body) = content.split_at_checked(2).ok_or(ProtocolError::record(Reason::Decode))?;
        let msg_type = u16::from_be_bytes([ty[0], ty[1]]);
        match msg_type {
            control_type::REKEY_INIT => self.on_rekey_init(body, events),
            control_type::REKEY_RESP => self.on_rekey_resp(body, events),
            control_type::CLOSE => {
                let reason: [u8; 2] = body.try_into().map_err(|_| ProtocolError::record(Reason::Decode))?;
                events.push(Event::PeerClosing { reason: u16::from_be_bytes(reason) });
                Ok(())
            }
            t if t >= FIRST_APP_CONTROL_TYPE => {
                events.push(Event::Control { msg_type, body: body.to_vec() });
                Ok(())
            }
            _ => Err(ProtocolError::record(Reason::Decode)),
        }
    }

    fn on_key_update(&mut self, s: usize, content: &[u8]) -> Result<(), ProtocolError> {
        let ku = KeyUpdate::from_bytes(content).map_err(|_| ProtocolError::record(Reason::BadKeyUpdate))?;
        let rx = &mut self.rx[s];
        match ku.kind {
            KeyUpdateKind::Ratchet => {
                if ku.rekey_epoch != rx.epoch {
                    return Err(ProtocolError::record(Reason::BadKeyUpdate));
                }
                rx.reader.as_mut().ok_or(ProtocolError::internal(Reason::Usage))?.ratchet()
            }
            KeyUpdateKind::AdoptRekey => {
                if Some(ku.rekey_epoch) != rx.epoch.checked_add(1) {
                    return Err(ProtocolError::record(Reason::BadKeyUpdate));
                }
                // The old key is never used again, whether or not the new one is known yet.
                rx.reader = None;
                match rx.pending.pop_front() {
                    Some((e, secret)) if e == ku.rekey_epoch => {
                        rx.reader = Some(RecordReader::new(secret)?);
                        rx.epoch = e;
                        Ok(())
                    }
                    Some(_) => Err(ProtocolError::record(Reason::BadKeyUpdate)),
                    None => {
                        rx.awaiting = Some(ku.rekey_epoch);
                        Ok(())
                    }
                }
            }
        }
    }

    fn on_rekey_init(&mut self, body: &[u8], events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        if self.mode != HandshakeMode::Session {
            return Err(ProtocolError::policy(Reason::PairingSession));
        }
        let bad = || ProtocolError::policy(Reason::BadRekey);
        let init = RekeyShare::from_bytes(body).map_err(|_| bad())?;
        let kex_alg = self.suite.kex();
        if Some(init.rekey_epoch) != self.epoch.checked_add(1)
            || !check_key_share(self.suite, &init.mlkem, kex_alg.mlkem_ek_len(), &init.x25519_pk)
            || self.deferred_init.is_some()
        {
            return Err(bad());
        }
        if self.tx[CTL].writer.is_none() {
            return Ok(()); // closing: no new keys
        }
        match &self.rekey {
            Rekey::Sent { epoch, .. } if *epoch == init.rekey_epoch => {
                if self.role == Role::Initiator {
                    return Ok(()); // simultaneous rekey: I's wins, R discards its own
                }
                self.rekey = Rekey::Idle;
            }
            Rekey::Sent { .. } => return Err(bad()),
            Rekey::Idle => {}
        }
        if !self.rx_settled() {
            // A receiving chain still waits for the peer's marker of the current epoch (its
            // stream is slower than control). Answer once it arrives, so no chain ever queues
            // more than one epoch (QS-DOC-03 §9).
            self.deferred_init = Some(body.to_vec());
            return Ok(());
        }
        self.answer_rekey(body, events)
    }

    /// Whether every open receiving chain has the peer's marker for the current epoch.
    fn rx_settled(&self) -> bool {
        self.rx.iter().all(|r| r.closed || (r.pending.is_empty() && r.awaiting.is_none()))
    }

    fn answer_deferred_rekey(&mut self, events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        if self.deferred_init.is_none() || !self.rx_settled() {
            return Ok(());
        }
        match self.deferred_init.take() {
            Some(body) if self.tx[CTL].writer.is_some() => self.answer_rekey(&body, events),
            _ => Ok(()),
        }
    }

    /// Answers a validated `RekeyInit` and adopts the new epoch.
    fn answer_rekey(&mut self, body: &[u8], events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        let bad = || ProtocolError::policy(Reason::BadRekey);
        let init = RekeyShare::from_bytes(body).map_err(|_| bad())?;
        let kex_alg = self.suite.kex();
        let x = (!init.x25519_pk.is_empty()).then_some(&init.x25519_pk[..]);
        let (resp, ss) = respond(kex_alg, &init.mlkem, x).map_err(|_| bad())?;
        let share = RekeyShare {
            rekey_epoch: init.rekey_epoch,
            mlkem: resp.mlkem_ct,
            x25519_pk: resp.x25519_public.map(|k| k.to_vec()).unwrap_or_default(),
        };
        let resp_bytes = share.to_bytes().map_err(|_| ProtocolError::internal(Reason::Crypto))?;
        self.send_control_raw(control_type::REKEY_RESP, &resp_bytes)?;
        let rth = sha384_parts(&[body, &resp_bytes]);
        let secrets = AppSecrets::rekey(&self.rc, &ss, &rth)?;
        drop(ss);
        self.adopt(init.rekey_epoch, secrets, events)
    }

    fn on_rekey_resp(&mut self, body: &[u8], events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        let bad = || ProtocolError::policy(Reason::BadRekey);
        let Rekey::Sent { epoch, kex, init } = core::mem::replace(&mut self.rekey, Rekey::Idle) else {
            return Err(bad());
        };
        let resp = RekeyShare::from_bytes(body).map_err(|_| bad())?;
        if resp.rekey_epoch != epoch
            || !check_key_share(self.suite, &resp.mlkem, self.suite.kex().mlkem_ct_len(), &resp.x25519_pk)
        {
            return Err(bad());
        }
        let x = (!resp.x25519_pk.is_empty()).then_some(&resp.x25519_pk[..]);
        let ss = kex.finish(&resp.mlkem, x).map_err(|_| bad())?;
        let rth = sha384_parts(&[&init, body]);
        let secrets = AppSecrets::rekey(&self.rc, &ss, &rth)?;
        drop(ss);
        self.adopt(epoch, secrets, events)
    }

    /// Installs a completed rekey: queue the receiving secrets until each chain's marker arrives,
    /// send `KeyUpdate{adopt}` as the last record under the old key on each sending chain, switch.
    fn adopt(&mut self, epoch: u32, secrets: AppSecrets, events: &mut Vec<Event>) -> Result<(), ProtocolError> {
        let (tx_ctl, tx_bulk, rx_ctl, rx_bulk, ems, rc) = split(self.role, secrets);
        self.ems = ems;
        self.rc = rc;
        self.epoch = epoch;
        for (rx, secret) in self.rx.iter_mut().zip([rx_ctl, rx_bulk]) {
            if rx.closed {
                continue;
            }
            if rx.awaiting == Some(epoch) {
                rx.reader = Some(RecordReader::new(secret)?);
                rx.epoch = epoch;
                rx.awaiting = None;
            } else {
                if rx.pending.len() >= MAX_PENDING_EPOCHS {
                    return Err(ProtocolError::policy(Reason::BadRekey));
                }
                rx.pending.push_back((epoch, secret));
            }
        }
        let marker = KeyUpdate { kind: KeyUpdateKind::AdoptRekey, rekey_epoch: epoch }
            .to_bytes()
            .map_err(|_| ProtocolError::internal(Reason::Crypto))?;
        for (tx, secret) in self.tx.iter_mut().zip([tx_ctl, tx_bulk]) {
            if let Some(w) = tx.writer.as_mut() {
                tx.out.extend(w.seal(ContentType::KeyUpdate, &marker, false)?);
                tx.writer = Some(RecordWriter::new(secret)?);
                tx.epoch = epoch;
            }
        }
        events.push(Event::RekeyComplete { epoch });
        Ok(())
    }
}
