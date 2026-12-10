//! The QSH handshake (QS-DOC-03 §7), as sans-IO state machines.
//!
//! Both sides follow the same pattern: [`Initiator::feed`] / [`Responder::feed`] take bytes from
//! QUIC stream 0, `take_output` returns bytes to write to it, and once the status is
//! [`Status::Complete`], `finish` yields the established [`Session`].
//!
//! ```text
//! I → R   ClientHello                                         (plaintext)
//! R → I   ServerHello                                         (plaintext)
//! R → I   {Identity_R} {IdentityVerify_R} {Finished_R}         (r_hs records)
//! I → R   {Identity_I} {IdentityVerify_I} [{PairProof}] {Finished_I}   (i_hs records)
//! ```
//!
//! Every transcript hash starts with the 48-byte channel binding `CB` (the QUIC/TLS exporter
//! value, not sent). Every failure is fatal and reported to the peer only as
//! `QS_HANDSHAKE_FAILURE`. The 30-second handshake timeout is the caller's job.

use crate::{
    error::{ProtocolError, Reason},
    identity::{DeviceId, IdentityDocument, LocalIdentity, TrustedPeer},
    messages::{
        ClientHello, HandshakeMode, HandshakeType, IdentityVerify, Mac48, PROTOCOL_VERSION, ServerHello,
        check_key_share, frame_handshake, handshake_frame_len, parse_handshake,
    },
    record::{ContentType, Limits, RecordReader, RecordWriter, record_len},
    schedule::{HandshakeSecrets, Invitation, Side, handshake_secrets},
    session::{Event, Role, Session, Stream},
    suite::Suite,
};
use qs_crypto::{
    CryptoError,
    hash::{Digest, Sha384},
    kdf::Secret48,
    kex::{KexInitiator, respond},
    sig,
};
use qs_wire::{Decode, Encode};
use std::sync::Arc;

/// Length of the channel-binding value (QUIC/TLS exporter output).
pub const CHANNEL_BINDING_LEN: usize = 48;
/// QUIC/TLS exporter label for the channel binding.
pub const EXPORTER_LABEL: &str = "EXPORTER-QuantumShield-v1";

const SIG_LABEL_RESPONDER: &str = "hs responder";
const SIG_LABEL_INITIATOR: &str = "hs initiator";

/// Handshake progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// More input is needed.
    InProgress,
    /// The handshake succeeded; call `finish`.
    Complete,
}

/// Whom the initiator is connecting to.
pub enum Target {
    /// A paired device. The suite is the pair's pinned suite.
    Session(TrustedPeer),
    /// Pairing with a scanned invitation. R's key must hash to `inviter`.
    PairingInvite {
        /// The DeviceId from the QR code.
        inviter: DeviceId,
        /// The invitation from the QR code.
        invitation: Invitation,
    },
    /// Pairing by manual fingerprint comparison (no prior knowledge of R).
    PairingManual,
}

/// Initiator configuration.
pub struct InitiatorConfig {
    /// This device's identity.
    pub identity: Arc<LocalIdentity>,
    /// Whom to connect to.
    pub target: Target,
    /// `CB` = QUIC/TLS exporter(`EXPORTER-QuantumShield-v1`, "", 48) of this connection.
    pub channel_binding: [u8; CHANNEL_BINDING_LEN],
    /// Record-layer limits for the resulting session.
    pub limits: Limits,
}

/// Responder configuration: what this device will accept on this QUIC connection.
pub struct ResponderConfig {
    /// This device's identity.
    pub identity: Arc<LocalIdentity>,
    /// `CB` of this connection.
    pub channel_binding: [u8; CHANNEL_BINDING_LEN],
    /// Suites enabled on this device.
    pub enabled_suites: Vec<Suite>,
    /// For `session` mode: the trusted peer whose authenticated `ConnectOffer` set up this
    /// connection (QS-DOC-03 §6). `None` means session handshakes are refused.
    pub expected_peer: Option<TrustedPeer>,
    /// For `pairing_invite` mode: the live invitation, if any.
    pub invitation: Option<Invitation>,
    /// For `pairing_manual` mode: whether a lookup code is currently active.
    pub manual_pairing_open: bool,
    /// Record-layer limits for the resulting session.
    pub limits: Limits,
}

struct Transcript(Sha384);

impl Transcript {
    fn new(cb: &[u8; CHANNEL_BINDING_LEN]) -> Self {
        let mut h = Sha384::new();
        h.update(cb);
        Self(h)
    }
    fn add(&mut self, frame: &[u8]) {
        self.0.update(frame);
    }
    fn hash(&self) -> Digest {
        self.0.snapshot()
    }
}

fn hs_err(reason: Reason) -> ProtocolError {
    ProtocolError::handshake(reason)
}

fn copy_secret(s: &Secret48) -> Result<Secret48, ProtocolError> {
    Secret48::from_slice(s.expose()).map_err(ProtocolError::from)
}

fn kex_err(e: CryptoError) -> ProtocolError {
    match e {
        CryptoError::InvalidInput => hs_err(Reason::KeyShareSize),
        CryptoError::VerificationFailed => hs_err(Reason::KeyExchange),
        CryptoError::LimitExceeded | CryptoError::Internal => ProtocolError::internal(Reason::Crypto),
    }
}

/// Takes one complete plaintext handshake frame from `input`.
fn take_plain(input: &mut Vec<u8>) -> Result<Option<Vec<u8>>, ProtocolError> {
    let Some(n) = handshake_frame_len(input).map_err(|_| hs_err(Reason::Decode))? else { return Ok(None) };
    Ok(Some(input.drain(..n).collect()))
}

/// Takes and opens one encrypted handshake record from `input`, returning the handshake frame.
fn take_encrypted(
    input: &mut Vec<u8>,
    reader: &mut RecordReader,
    limits: &Limits,
) -> Result<Option<Vec<u8>>, ProtocolError> {
    let Some(n) = record_len(input).map_err(|e| hs_err(e.reason))? else { return Ok(None) };
    let frame: Vec<u8> = input.drain(..n).collect();
    let (ty, content) = reader.open(&frame, limits).map_err(|e| hs_err(e.reason))?;
    if ty != ContentType::Handshake {
        return Err(hs_err(Reason::UnexpectedMessage));
    }
    Ok(Some(content))
}

/// Parses `frame` as exactly one handshake message of type `want`.
fn expect<'a, T: Decode<'a>>(frame: &'a [u8], want: HandshakeType) -> Result<T, ProtocolError> {
    let (ty, body) = parse_handshake(frame).map_err(|_| hs_err(Reason::Decode))?;
    if ty != want {
        return Err(hs_err(Reason::UnexpectedMessage));
    }
    T::from_bytes(body).map_err(|_| hs_err(Reason::Decode))
}

/// Frames `msg`, adds it to the transcript and seals it as one handshake record.
fn send_encrypted(
    out: &mut Vec<u8>,
    writer: &mut RecordWriter,
    transcript: &mut Transcript,
    ty: HandshakeType,
    body: &[u8],
) -> Result<(), ProtocolError> {
    let frame = frame_handshake(ty, body).map_err(|_| ProtocolError::internal(Reason::Crypto))?;
    transcript.add(&frame);
    out.extend(writer.seal(ContentType::Handshake, &frame, true)?);
    Ok(())
}

fn encode<T: Encode>(v: &T) -> Result<Vec<u8>, ProtocolError> {
    v.to_bytes().map_err(|_| ProtocolError::internal(Reason::Crypto))
}

/// Sends `{Identity} {IdentityVerify}` for `me` under `writer`.
fn send_identity_and_verify(
    out: &mut Vec<u8>,
    writer: &mut RecordWriter,
    transcript: &mut Transcript,
    me: &LocalIdentity,
    label: &str,
) -> Result<(), ProtocolError> {
    send_encrypted(out, writer, transcript, HandshakeType::Identity, &encode(me.doc())?)?;
    let signature = me.sign(label, &transcript.hash())?;
    send_encrypted(out, writer, transcript, HandshakeType::IdentityVerify, &encode(&IdentityVerify { signature })?)
}

/// Checks a received IdentityVerify against `TH(CB..Identity)`.
fn verify_identity(
    peer: &IdentityDocument,
    label: &str,
    th: &Digest,
    iv: &IdentityVerify,
) -> Result<(), ProtocolError> {
    sig::verify(peer.sig_alg(), peer.sig_pk(), label, th, &iv.signature).map_err(|_| hs_err(Reason::BadSignature))
}

/// Identity checks common to every mode, plus the session-mode pin check.
fn check_peer_identity(
    me: &LocalIdentity,
    peer: &IdentityDocument,
    suite: Suite,
    pinned: Option<&TrustedPeer>,
) -> Result<(), ProtocolError> {
    if peer.device_id() == me.doc().device_id() {
        return Err(hs_err(Reason::SelfConnection));
    }
    if let Some(p) = pinned {
        if p.revoked {
            return Err(hs_err(Reason::Revoked));
        }
        if !p.matches(peer) {
            return Err(hs_err(Reason::PeerNotExpected));
        }
        if !suite.permits(peer.sig_alg()) {
            return Err(hs_err(Reason::SigAlgNotPermitted));
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------------------------------
// Initiator
// ----------------------------------------------------------------------------------------------

enum IState {
    WaitServerHello { kex: KexInitiator, ch: ClientHello },
    WaitIdentity { keys: HandshakeSecrets, reader: RecordReader },
    WaitIdentityVerify { keys: HandshakeSecrets, reader: RecordReader, peer: IdentityDocument },
    WaitFinished { keys: HandshakeSecrets, reader: RecordReader, peer: IdentityDocument },
    Complete(Box<Session>),
    Failed,
}

/// The initiator side of QSH.
pub struct Initiator {
    identity: Arc<LocalIdentity>,
    target: Target,
    suite: Suite,
    mode: HandshakeMode,
    limits: Limits,
    transcript: Transcript,
    input: Vec<u8>,
    output: Vec<u8>,
    state: IState,
}

impl Initiator {
    /// Starts a handshake: generates ephemeral keys and queues the ClientHello.
    ///
    /// # Errors
    /// [`Reason::Revoked`] or [`Reason::SigAlgNotPermitted`] if the target cannot be used;
    /// [`Reason::Crypto`] on RNG/library failure.
    pub fn start(config: InitiatorConfig) -> Result<Self, ProtocolError> {
        let me = config.identity.doc();
        let (suite, mode, pairing_ref) = match &config.target {
            Target::Session(peer) => {
                if peer.revoked {
                    return Err(hs_err(Reason::Revoked));
                }
                if !peer.pinned_suite.permits(me.sig_alg()) || !peer.pinned_suite.permits(peer.sig_alg) {
                    return Err(hs_err(Reason::SigAlgNotPermitted));
                }
                (peer.pinned_suite, HandshakeMode::Session, Vec::new())
            }
            Target::PairingInvite { invitation, .. } => {
                (me.profile_suite(), HandshakeMode::PairingInvite, invitation.id().to_vec())
            }
            Target::PairingManual => (me.profile_suite(), HandshakeMode::PairingManual, Vec::new()),
        };
        let kex = KexInitiator::generate(suite.kex())?;
        let ch = ClientHello {
            version: PROTOCOL_VERSION,
            suite: suite.id(),
            random: qs_crypto::rand::array()?,
            mlkem_ek: kex.mlkem_public().to_vec(),
            x25519_pk: kex.x25519_public().map(|x| x.to_vec()).unwrap_or_default(),
            mode,
            pairing_ref,
        };
        let frame = frame_handshake(HandshakeType::ClientHello, &encode(&ch)?)
            .map_err(|_| ProtocolError::internal(Reason::Crypto))?;
        let mut transcript = Transcript::new(&config.channel_binding);
        transcript.add(&frame);
        Ok(Self {
            identity: config.identity,
            target: config.target,
            suite,
            mode,
            limits: config.limits,
            transcript,
            input: Vec::new(),
            output: frame,
            state: IState::WaitServerHello { kex, ch },
        })
    }

    /// Bytes to write to stream 0.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// Processes bytes received on stream 0.
    ///
    /// # Errors
    /// Any [`ProtocolError`] is fatal; all later calls return [`Reason::AlreadyFailed`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Status, ProtocolError> {
        if matches!(self.state, IState::Failed) {
            return Err(ProtocolError::internal(Reason::AlreadyFailed));
        }
        self.input.extend_from_slice(bytes);
        loop {
            match self.step() {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    self.state = IState::Failed;
                    self.input.clear();
                    self.output.clear();
                    return Err(e);
                }
            }
        }
        Ok(if matches!(self.state, IState::Complete(_)) { Status::Complete } else { Status::InProgress })
    }

    /// The established session, plus events for any session data that arrived with the last
    /// handshake flight.
    ///
    /// # Errors
    /// [`Reason::Usage`] if the handshake is not complete.
    pub fn finish(self) -> Result<(Session, Vec<Event>), ProtocolError> {
        let IState::Complete(mut session) = self.state else {
            return Err(ProtocolError::internal(Reason::Usage));
        };
        let events = session.feed(Stream::Control, &self.input)?;
        Ok((*session, events))
    }

    fn step(&mut self) -> Result<bool, ProtocolError> {
        match core::mem::replace(&mut self.state, IState::Failed) {
            IState::WaitServerHello { kex, ch } => {
                let Some(frame) = take_plain(&mut self.input)? else {
                    self.state = IState::WaitServerHello { kex, ch };
                    return Ok(false);
                };
                let sh: ServerHello = expect(&frame, HandshakeType::ServerHello)?;
                if sh.version != ch.version || sh.suite != ch.suite {
                    return Err(hs_err(Reason::SuiteMismatch));
                }
                if !check_key_share(self.suite, &sh.mlkem_ct, self.suite.kex().mlkem_ct_len(), &sh.x25519_pk) {
                    return Err(hs_err(Reason::KeyShareSize));
                }
                self.transcript.add(&frame);
                let x = (!sh.x25519_pk.is_empty()).then_some(&sh.x25519_pk[..]);
                let ikm = kex.finish(&sh.mlkem_ct, x).map_err(kex_err)?;
                let keys = handshake_secrets(&ikm, &self.transcript.hash())?;
                drop(ikm);
                let reader = RecordReader::new(copy_secret(&keys.r_hs)?)?;
                self.state = IState::WaitIdentity { keys, reader };
            }
            IState::WaitIdentity { keys, mut reader } => {
                let Some(frame) = take_encrypted(&mut self.input, &mut reader, &self.limits)? else {
                    self.state = IState::WaitIdentity { keys, reader };
                    return Ok(false);
                };
                let peer: IdentityDocument = expect(&frame, HandshakeType::Identity)?;
                let pinned = match &self.target {
                    Target::Session(p) => Some(p),
                    Target::PairingInvite { inviter, .. } => {
                        if peer.device_id() != inviter {
                            return Err(hs_err(Reason::PeerNotExpected));
                        }
                        None
                    }
                    Target::PairingManual => None,
                };
                check_peer_identity(&self.identity, &peer, self.suite, pinned)?;
                self.transcript.add(&frame);
                self.state = IState::WaitIdentityVerify { keys, reader, peer };
            }
            IState::WaitIdentityVerify { keys, mut reader, peer } => {
                let Some(frame) = take_encrypted(&mut self.input, &mut reader, &self.limits)? else {
                    self.state = IState::WaitIdentityVerify { keys, reader, peer };
                    return Ok(false);
                };
                let iv: IdentityVerify = expect(&frame, HandshakeType::IdentityVerify)?;
                verify_identity(&peer, SIG_LABEL_RESPONDER, &self.transcript.hash(), &iv)?;
                self.transcript.add(&frame);
                self.state = IState::WaitFinished { keys, reader, peer };
            }
            IState::WaitFinished { keys, mut reader, peer } => {
                let Some(frame) = take_encrypted(&mut self.input, &mut reader, &self.limits)? else {
                    self.state = IState::WaitFinished { keys, reader, peer };
                    return Ok(false);
                };
                let fin: Mac48 = expect(&frame, HandshakeType::Finished)?;
                keys.verify_finished(Side::Responder, &self.transcript.hash(), &fin.0)
                    .map_err(|_| hs_err(Reason::BadFinished))?;
                self.transcript.add(&frame);
                let session = self.send_flight(keys, peer)?;
                self.state = IState::Complete(Box::new(session));
            }
            s @ (IState::Complete(_) | IState::Failed) => {
                self.state = s;
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Sends I's encrypted flight and derives the application secrets.
    fn send_flight(&mut self, keys: HandshakeSecrets, peer: IdentityDocument) -> Result<Session, ProtocolError> {
        let mut writer = RecordWriter::new(copy_secret(&keys.i_hs)?)?;
        let t = &mut self.transcript;
        send_identity_and_verify(&mut self.output, &mut writer, t, &self.identity, SIG_LABEL_INITIATOR)?;
        if let Target::PairingInvite { invitation, .. } = &self.target {
            let proof = invitation.pair_proof(&t.hash())?;
            send_encrypted(&mut self.output, &mut writer, t, HandshakeType::PairProof, &proof)?;
        }
        let fin = keys.finished(Side::Initiator, &t.hash());
        send_encrypted(&mut self.output, &mut writer, t, HandshakeType::Finished, &fin)?;
        let secrets = keys.into_app_secrets(&t.hash())?;
        Session::new(Role::Initiator, self.suite, self.mode, peer, secrets, self.limits)
    }
}

// ----------------------------------------------------------------------------------------------
// Responder
// ----------------------------------------------------------------------------------------------

enum RState {
    WaitClientHello,
    WaitIdentity { keys: HandshakeSecrets, reader: RecordReader },
    WaitIdentityVerify { keys: HandshakeSecrets, reader: RecordReader, peer: IdentityDocument },
    WaitPairProof { keys: HandshakeSecrets, reader: RecordReader, peer: IdentityDocument },
    WaitFinished { keys: HandshakeSecrets, reader: RecordReader, peer: IdentityDocument },
    Complete(Box<Session>),
    Failed,
}

/// The responder side of QSH.
pub struct Responder {
    config: ResponderConfig,
    suite: Suite,
    mode: HandshakeMode,
    transcript: Transcript,
    input: Vec<u8>,
    output: Vec<u8>,
    state: RState,
}

impl Responder {
    /// Waits for a ClientHello under `config`.
    #[must_use]
    pub fn new(config: ResponderConfig) -> Self {
        let transcript = Transcript::new(&config.channel_binding);
        Self {
            config,
            suite: Suite::Standard,
            mode: HandshakeMode::Session,
            transcript,
            input: Vec::new(),
            output: Vec::new(),
            state: RState::WaitClientHello,
        }
    }

    /// Bytes to write to stream 0.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// Processes bytes received on stream 0.
    ///
    /// # Errors
    /// Any [`ProtocolError`] is fatal; all later calls return [`Reason::AlreadyFailed`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Status, ProtocolError> {
        if matches!(self.state, RState::Failed) {
            return Err(ProtocolError::internal(Reason::AlreadyFailed));
        }
        self.input.extend_from_slice(bytes);
        loop {
            match self.step() {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    self.state = RState::Failed;
                    self.input.clear();
                    self.output.clear();
                    return Err(e);
                }
            }
        }
        Ok(if matches!(self.state, RState::Complete(_)) { Status::Complete } else { Status::InProgress })
    }

    /// The established session, plus events for any session data that arrived together with
    /// `Finished_I`.
    ///
    /// # Errors
    /// [`Reason::Usage`] if the handshake is not complete; any session error from that data.
    pub fn finish(self) -> Result<(Session, Vec<Event>), ProtocolError> {
        let RState::Complete(mut session) = self.state else {
            return Err(ProtocolError::internal(Reason::Usage));
        };
        let events = session.feed(Stream::Control, &self.input)?;
        Ok((*session, events))
    }

    /// The ClientHello checks of QS-DOC-03 §7.2, before any expensive work.
    fn check_client_hello(&self, ch: &ClientHello) -> Result<Suite, ProtocolError> {
        let cfg = &self.config;
        if ch.version != PROTOCOL_VERSION {
            return Err(hs_err(Reason::UnsupportedVersion));
        }
        let suite = Suite::from_id(ch.suite)
            .filter(|s| cfg.enabled_suites.contains(s))
            .ok_or(hs_err(Reason::SuiteNotEnabled))?;
        if !check_key_share(suite, &ch.mlkem_ek, suite.kex().mlkem_ek_len(), &ch.x25519_pk) {
            return Err(hs_err(Reason::KeyShareSize));
        }
        match ch.mode {
            HandshakeMode::Session => {
                // The authenticated ConnectOffer already named the peer, so its pinned suite can
                // be checked now; its identity is checked once Identity_I arrives.
                let peer = cfg.expected_peer.as_ref().ok_or(hs_err(Reason::ModeNotPermitted))?;
                if peer.revoked {
                    return Err(hs_err(Reason::Revoked));
                }
                if peer.pinned_suite != suite {
                    return Err(hs_err(Reason::SuiteMismatch));
                }
                if !suite.permits(cfg.identity.doc().sig_alg()) {
                    return Err(hs_err(Reason::SigAlgNotPermitted));
                }
                if !ch.pairing_ref.is_empty() {
                    return Err(hs_err(Reason::PairingRefMismatch));
                }
            }
            HandshakeMode::PairingInvite => {
                let inv = cfg.invitation.as_ref().ok_or(hs_err(Reason::ModeNotPermitted))?;
                if ch.pairing_ref.as_slice() != inv.id() {
                    return Err(hs_err(Reason::PairingRefMismatch));
                }
            }
            HandshakeMode::PairingManual => {
                if !cfg.manual_pairing_open {
                    return Err(hs_err(Reason::ModeNotPermitted));
                }
                if !ch.pairing_ref.is_empty() {
                    return Err(hs_err(Reason::PairingRefMismatch));
                }
            }
        }
        Ok(suite)
    }

    fn step(&mut self) -> Result<bool, ProtocolError> {
        let limits = self.config.limits;
        match core::mem::replace(&mut self.state, RState::Failed) {
            RState::WaitClientHello => {
                let Some(frame) = take_plain(&mut self.input)? else {
                    self.state = RState::WaitClientHello;
                    return Ok(false);
                };
                let ch: ClientHello = expect(&frame, HandshakeType::ClientHello)?;
                self.suite = self.check_client_hello(&ch)?;
                self.mode = ch.mode;
                self.transcript.add(&frame);
                self.state = self.send_flight(&ch)?;
            }
            RState::WaitIdentity { keys, mut reader } => {
                let Some(frame) = take_encrypted(&mut self.input, &mut reader, &limits)? else {
                    self.state = RState::WaitIdentity { keys, reader };
                    return Ok(false);
                };
                let peer: IdentityDocument = expect(&frame, HandshakeType::Identity)?;
                let pinned =
                    (self.mode == HandshakeMode::Session).then_some(self.config.expected_peer.as_ref()).flatten();
                if self.mode == HandshakeMode::Session && pinned.is_none() {
                    return Err(hs_err(Reason::ModeNotPermitted));
                }
                check_peer_identity(&self.config.identity, &peer, self.suite, pinned)?;
                self.transcript.add(&frame);
                self.state = RState::WaitIdentityVerify { keys, reader, peer };
            }
            RState::WaitIdentityVerify { keys, mut reader, peer } => {
                let Some(frame) = take_encrypted(&mut self.input, &mut reader, &limits)? else {
                    self.state = RState::WaitIdentityVerify { keys, reader, peer };
                    return Ok(false);
                };
                let iv: IdentityVerify = expect(&frame, HandshakeType::IdentityVerify)?;
                verify_identity(&peer, SIG_LABEL_INITIATOR, &self.transcript.hash(), &iv)?;
                self.transcript.add(&frame);
                self.state = if self.mode == HandshakeMode::PairingInvite {
                    RState::WaitPairProof { keys, reader, peer }
                } else {
                    RState::WaitFinished { keys, reader, peer }
                };
            }
            RState::WaitPairProof { keys, mut reader, peer } => {
                let Some(frame) = take_encrypted(&mut self.input, &mut reader, &limits)? else {
                    self.state = RState::WaitPairProof { keys, reader, peer };
                    return Ok(false);
                };
                let proof: Mac48 = expect(&frame, HandshakeType::PairProof)?;
                let inv = self.config.invitation.as_ref().ok_or(hs_err(Reason::ModeNotPermitted))?;
                inv.verify_pair_proof(&self.transcript.hash(), &proof.0).map_err(|_| hs_err(Reason::BadPairProof))?;
                self.transcript.add(&frame);
                self.state = RState::WaitFinished { keys, reader, peer };
            }
            RState::WaitFinished { keys, mut reader, peer } => {
                let Some(frame) = take_encrypted(&mut self.input, &mut reader, &limits)? else {
                    self.state = RState::WaitFinished { keys, reader, peer };
                    return Ok(false);
                };
                let fin: Mac48 = expect(&frame, HandshakeType::Finished)?;
                keys.verify_finished(Side::Initiator, &self.transcript.hash(), &fin.0)
                    .map_err(|_| hs_err(Reason::BadFinished))?;
                self.transcript.add(&frame);
                let secrets = keys.into_app_secrets(&self.transcript.hash())?;
                let session = Session::new(Role::Responder, self.suite, self.mode, peer, secrets, limits)?;
                self.state = RState::Complete(Box::new(session));
            }
            s @ (RState::Complete(_) | RState::Failed) => {
                self.state = s;
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Encapsulates, sends ServerHello and R's encrypted flight, and prepares to read I's flight.
    fn send_flight(&mut self, ch: &ClientHello) -> Result<RState, ProtocolError> {
        let suite = self.suite;
        let x = (!ch.x25519_pk.is_empty()).then_some(&ch.x25519_pk[..]);
        let (resp, ikm) = respond(suite.kex(), &ch.mlkem_ek, x).map_err(kex_err)?;
        let sh = ServerHello {
            version: ch.version,
            suite: ch.suite,
            random: qs_crypto::rand::array()?,
            mlkem_ct: resp.mlkem_ct,
            x25519_pk: resp.x25519_public.map(|k| k.to_vec()).unwrap_or_default(),
        };
        let frame = frame_handshake(HandshakeType::ServerHello, &encode(&sh)?)
            .map_err(|_| ProtocolError::internal(Reason::Crypto))?;
        self.transcript.add(&frame);
        self.output.extend_from_slice(&frame);
        let keys = handshake_secrets(&ikm, &self.transcript.hash())?;
        drop(ikm);

        let mut writer = RecordWriter::new(copy_secret(&keys.r_hs)?)?;
        let t = &mut self.transcript;
        send_identity_and_verify(&mut self.output, &mut writer, t, &self.config.identity, SIG_LABEL_RESPONDER)?;
        let fin = keys.finished(Side::Responder, &t.hash());
        send_encrypted(&mut self.output, &mut writer, t, HandshakeType::Finished, &fin)?;
        let reader = RecordReader::new(copy_secret(&keys.i_hs)?)?;
        Ok(RState::WaitIdentity { keys, reader })
    }
}
