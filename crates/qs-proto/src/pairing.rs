//! Pairing above the handshake (QS-DOC-03 §5): the invitation payload (QR code or link), the
//! inviter's invitation rules, and the `PairingDecision` exchange inside a pairing session.
//!
//! ```text
//! Invitation text = "QS1INV:" ‖ base32( u8 1 ‖ inviter_device_id[32] ‖ invitation_id[16] ‖ PS[32]
//!                                       ‖ u32 expires_at ‖ opaque server_url<0..255> )
//!
//! PairingDecision (control type 0x0100, pairing sessions only)
//! struct { uint8 decision; uint16 pinned_suite; opaque mailboxes<0..128>; }   // 0 reject, 1 approve
//! ```
//!
//! Trust is committed only when **both** sides approved and both computed the same pinned suite.

use crate::{
    error::{ProtocolError, Reason},
    identity::{DeviceId, IdentityDocument},
    messages::HandshakeMode,
    schedule::Invitation,
    session::{Event, Session, Stream},
    suite::{PinError, PinInput, Suite, pin_suite},
};
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};
use zeroize::Zeroizing;

/// Control type of `PairingDecision`.
pub const PAIRING_DECISION: u16 = 0x0100;
/// Text prefix of an invitation.
pub const INVITE_PREFIX: &str = "QS1INV:";
/// Invitation lifetime (10 minutes).
pub const INVITE_LIFETIME_SECS: u64 = 600;
/// Failed attempts after which an invitation is burned.
pub const INVITE_MAX_FAILURES: u8 = 3;
/// Mailboxes exchanged per device.
pub const MAX_MAILBOXES: usize = 4;

// ----------------------------------------------------------------------------------------------
// Base32 (RFC 4648 alphabet, no padding). Encoding only; decoding accepts either case.
// ----------------------------------------------------------------------------------------------

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(B32[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(B32[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

fn base32_decode(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8));
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = B32.iter().position(|x| *x == c.to_ascii_uppercase())?;
        acc = ((acc << 5) | v as u32) & 0xFFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Leftover bits must be zero padding of fewer than 5 bits (canonical encoding only).
    (bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

// ----------------------------------------------------------------------------------------------
// Invitation payload
// ----------------------------------------------------------------------------------------------

/// Why an invitation text was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationError {
    /// Not a QuantumShield invitation, or damaged.
    Malformed,
    /// Made by a newer version.
    UnsupportedVersion,
    /// Older than 10 minutes.
    Expired,
}

/// The contents of an invitation QR code or link.
pub struct InvitationPayload {
    /// The inviter's DeviceId: its key must hash to this.
    pub inviter: DeviceId,
    /// The invitation ID and secret PS.
    pub invitation: Invitation,
    /// Unix seconds.
    pub expires_at: u32,
    /// Signaling server URL (may be empty).
    pub server_url: String,
}

impl InvitationPayload {
    /// The text for the QR code or link. **Contains the secret PS**: display it, never log it.
    ///
    /// # Errors
    /// [`WireError::TooLong`] if the server URL exceeds 255 bytes.
    pub fn to_text(&self) -> Result<Zeroizing<String>, WireError> {
        let mut w = Writer::new();
        w.u8(1).fixed(&self.inviter).fixed(self.invitation.id()).fixed(self.invitation.secret());
        w.u32(self.expires_at).vec(Prefix::U8, self.server_url.as_bytes())?;
        let raw = Zeroizing::new(w.into_bytes());
        Ok(Zeroizing::new(format!("{INVITE_PREFIX}{}", base32_encode(&raw))))
    }

    /// Parses invitation text (scanned or pasted) and checks its expiry against `now`.
    ///
    /// # Errors
    /// [`InvitationError`].
    pub fn parse(text: &str, now: u64) -> Result<Self, InvitationError> {
        let body = text.trim().strip_prefix(INVITE_PREFIX).ok_or(InvitationError::Malformed)?;
        if body.len() > 1024 {
            return Err(InvitationError::Malformed);
        }
        let raw = base32_decode(body).ok_or(InvitationError::Malformed)?;
        let mut r = Reader::new(&raw);
        let bad = |_: WireError| InvitationError::Malformed;
        match r.u8().map_err(bad)? {
            1 => {}
            0 => return Err(InvitationError::Malformed),
            _ => return Err(InvitationError::UnsupportedVersion),
        }
        let inviter: DeviceId = r.fixed().map_err(bad)?;
        let id: [u8; 16] = r.fixed().map_err(bad)?;
        let ps = Zeroizing::new(r.fixed::<32>().map_err(bad)?);
        let expires_at = r.u32().map_err(bad)?;
        let url = r.vec(Prefix::U8, 0, 255).map_err(bad)?;
        r.finish().map_err(bad)?;
        let server_url = core::str::from_utf8(url).map_err(|_| InvitationError::Malformed)?.to_owned();
        if now >= u64::from(expires_at) {
            return Err(InvitationError::Expired);
        }
        Ok(Self { inviter, invitation: Invitation::from_parts(id, ps), expires_at, server_url })
    }
}

/// The inviter's live invitation: valid for 10 minutes and one successful pairing, burned after
/// three failed attempts (QS-DOC-03 §5.1).
pub struct InvitationSlot {
    invitation: Invitation,
    inviter: DeviceId,
    expires_at: u32,
    failures: u8,
    used: bool,
}

impl InvitationSlot {
    /// Creates an invitation for `inviter` at time `now` (Unix seconds).
    ///
    /// # Errors
    /// [`ProtocolError`] if the RNG fails or `now` is out of range.
    pub fn new(inviter: DeviceId, now: u64) -> Result<Self, ProtocolError> {
        let expires_at = u32::try_from(now.saturating_add(INVITE_LIFETIME_SECS))
            .map_err(|_| ProtocolError::internal(Reason::Usage))?;
        Ok(Self { invitation: Invitation::generate()?, inviter, expires_at, failures: 0, used: false })
    }

    /// The payload to show as a QR code or link.
    #[must_use]
    pub fn payload(&self, server_url: &str) -> InvitationPayload {
        InvitationPayload {
            inviter: self.inviter,
            invitation: self.invitation.duplicate(),
            expires_at: self.expires_at,
            server_url: server_url.to_owned(),
        }
    }

    /// A handle for one pairing attempt, or `None` if the invitation is used, burned or expired.
    #[must_use]
    pub fn for_attempt(&self, now: u64) -> Option<Invitation> {
        let live = !self.used && self.failures < INVITE_MAX_FAILURES && now < u64::from(self.expires_at);
        live.then(|| self.invitation.duplicate())
    }

    /// The line identities of this invitation ([`Invitation::line_seeds`]): the inviter's, then
    /// the joiner's.
    ///
    /// # Errors
    /// [`ProtocolError`] on library failure.
    #[allow(clippy::type_complexity)]
    pub fn line_seeds(&self) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), ProtocolError> {
        Ok(self.invitation.line_seeds()?)
    }

    /// Records a failed attempt (handshake failure, bad PairProof, rejection).
    pub fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }

    /// Marks the invitation as used by a successful pairing.
    pub fn consume(&mut self) {
        self.used = true;
    }

    /// The inviter's temporary signaling mailbox.
    ///
    /// # Errors
    /// [`ProtocolError`] on library failure.
    pub fn mailbox(&self) -> Result<[u8; 32], ProtocolError> {
        Ok(self.invitation.mailbox()?)
    }
}

// ----------------------------------------------------------------------------------------------
// PairingDecision exchange
// ----------------------------------------------------------------------------------------------

/// The local user's decision.
#[derive(Debug, Clone)]
pub struct Decision {
    /// Approve the pairing.
    pub approve: bool,
    /// Manual mode: the user ticked "I compared every group of digits on both screens".
    pub fingerprints_compared: bool,
    /// The user ticked "This is one of my own devices" (stored locally, not sent).
    pub same_owner: bool,
    /// This device's signaling mailboxes, for the peer.
    pub mailboxes: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WireDecision {
    approve: bool,
    pinned_suite: u16,
    mailboxes: Vec<[u8; 32]>,
}

impl Encode for WireDecision {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u8(u8::from(self.approve)).u16(self.pinned_suite);
        w.nested(Prefix::U8, |m| {
            for mb in &self.mailboxes {
                m.fixed(mb);
            }
            Ok(())
        })?;
        Ok(())
    }
}

impl<'a> Decode<'a> for WireDecision {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        let approve = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(WireError::InvalidValue),
        };
        let pinned_suite = r.u16()?;
        let raw = r.vec(Prefix::U8, 0, 32 * MAX_MAILBOXES)?;
        let (chunks, rest) = raw.as_chunks::<32>();
        if !rest.is_empty() {
            return Err(WireError::InvalidValue);
        }
        Ok(Self { approve, pinned_suite, mailboxes: chunks.to_vec() })
    }
}

/// Where a pairing stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingStatus {
    /// Waiting for the local user (show the peer's name and fingerprint).
    AwaitingLocalDecision,
    /// The local user approved; waiting for the peer.
    AwaitingPeerDecision,
    /// Both approved. Call [`Pairing::outcome`] and store the trust record.
    Approved,
    /// One side rejected (or could not agree on a suite). Nothing is stored.
    Rejected {
        /// Whether the peer rejected (otherwise the local user did).
        by_peer: bool,
    },
}

/// The result of an approved pairing, everything a trust record needs.
pub struct PairingOutcome {
    /// The peer's authenticated identity.
    pub peer: IdentityDocument,
    /// The pinned suite both sides computed.
    pub pinned_suite: Suite,
    /// `PairingInvite` or `PairingManual`.
    pub mode: HandshakeMode,
    /// The local "same owner" checkbox.
    pub same_owner: bool,
    /// The peer's signaling mailboxes.
    pub peer_mailboxes: Vec<[u8; 32]>,
    /// `K_sig_0` from the pairing session's EMS.
    pub k_sig: Zeroizing<[u8; 32]>,
}

/// A pairing session in progress (sans-IO, wraps the established pairing [`Session`]).
pub struct Pairing {
    session: Session,
    pin: Result<Suite, PinError>,
    local: Option<Decision>,
    peer: Option<WireDecision>,
    close_sent: bool,
}

impl Pairing {
    /// Starts the decision exchange on an established pairing session.
    ///
    /// # Errors
    /// [`Reason::Usage`] if `session` is not a pairing session.
    pub fn new(session: Session, me: &IdentityDocument) -> Result<Self, ProtocolError> {
        if session.mode() == HandshakeMode::Session {
            return Err(ProtocolError::internal(Reason::Usage));
        }
        let peer = session.peer();
        let pin = pin_suite(
            PinInput { profile: me.profile_suite(), sig_alg: me.sig_alg(), supported: me.supported_suites() },
            PinInput { profile: peer.profile_suite(), sig_alg: peer.sig_alg(), supported: peer.supported_suites() },
        );
        Ok(Self { session, pin, local: None, peer: None, close_sent: false })
    }

    /// The peer's authenticated identity (show name, platform and fingerprint before deciding).
    #[must_use]
    pub fn peer(&self) -> &IdentityDocument {
        self.session.peer()
    }

    /// The handshake mode (invite or manual).
    #[must_use]
    pub fn mode(&self) -> HandshakeMode {
        self.session.mode()
    }

    /// The suite this pair will be pinned to, or why no suite works (show it to the user).
    ///
    /// # Errors
    /// [`PinError`] if the stricter profile is unusable.
    pub fn pinned_suite(&self) -> Result<Suite, PinError> {
        self.pin
    }

    /// The session ID (shown under "Session info").
    #[must_use]
    pub fn session_id(&self) -> &[u8; 16] {
        self.session.session_id()
    }

    /// Bytes to write to `stream`.
    pub fn take_output(&mut self, stream: Stream) -> Vec<u8> {
        self.session.take_output(stream)
    }

    /// Whether both directions have closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.session.is_closed()
    }

    /// Current status.
    #[must_use]
    pub fn status(&self) -> PairingStatus {
        match (&self.local, &self.peer) {
            (Some(l), _) if !l.approve => PairingStatus::Rejected { by_peer: false },
            (_, Some(p)) if !p.approve => PairingStatus::Rejected { by_peer: true },
            (None, _) => PairingStatus::AwaitingLocalDecision,
            (Some(_), None) => PairingStatus::AwaitingPeerDecision,
            (Some(_), Some(_)) => PairingStatus::Approved,
        }
    }

    /// Sends the local decision. Approving requires a usable pinned suite and, in manual mode,
    /// the "compared every group" confirmation.
    ///
    /// # Errors
    /// [`Reason::Usage`] if already decided, approving without the required confirmation, or
    /// approving with no usable suite; session errors.
    pub fn decide(&mut self, decision: Decision) -> Result<PairingStatus, ProtocolError> {
        let usage = ProtocolError::internal(Reason::Usage);
        if self.local.is_some() || decision.mailboxes.len() > MAX_MAILBOXES {
            return Err(usage);
        }
        if decision.approve
            && (self.pin.is_err() || (self.mode() == HandshakeMode::PairingManual && !decision.fingerprints_compared))
        {
            return Err(usage);
        }
        let wire = WireDecision {
            approve: decision.approve,
            pinned_suite: self.pin.map_or(0, Suite::id),
            mailboxes: decision.mailboxes.clone(),
        };
        let body = wire.to_bytes().map_err(|_| ProtocolError::internal(Reason::Crypto))?;
        self.session.send_control(PAIRING_DECISION, &body)?;
        self.local = Some(decision);
        self.after_change()
    }

    /// Processes bytes from the peer.
    ///
    /// # Errors
    /// Any session error; [`Reason::UnexpectedMessage`] for a second decision or any other
    /// message; [`Reason::SuiteMismatch`] if the peer approved a different pinned suite.
    pub fn feed(&mut self, stream: Stream, bytes: &[u8]) -> Result<PairingStatus, ProtocolError> {
        let events = self.session.feed(stream, bytes)?;
        self.on_events(events)
    }

    /// Processes the early events the handshake returned with this session
    /// ([`Initiator::finish`](crate::Initiator::finish), [`Responder::finish`](crate::Responder::finish)).
    /// The peer may decide the moment its side of the handshake completes, so its decision can
    /// arrive in the same read as its last handshake message. Early events get the same checks
    /// as [`Pairing::feed`].
    ///
    /// # Errors
    /// As [`Pairing::feed`].
    pub fn feed_early(&mut self, events: Vec<Event>) -> Result<PairingStatus, ProtocolError> {
        self.on_events(events)
    }

    fn on_events(&mut self, events: Vec<Event>) -> Result<PairingStatus, ProtocolError> {
        for event in events {
            match event {
                Event::Control { msg_type: PAIRING_DECISION, body } => {
                    let d = WireDecision::from_bytes(&body).map_err(|_| ProtocolError::policy(Reason::Decode))?;
                    if self.peer.is_some() {
                        return Err(ProtocolError::policy(Reason::UnexpectedMessage));
                    }
                    if d.approve && Ok(d.pinned_suite) != self.pin.map(Suite::id) {
                        return Err(ProtocolError::policy(Reason::SuiteMismatch));
                    }
                    self.peer = Some(d);
                }
                Event::PeerClosing { .. } | Event::Closed => {}
                _ => return Err(ProtocolError::policy(Reason::UnexpectedMessage)),
            }
        }
        self.after_change()
    }

    /// Closes the pairing session once the outcome is final.
    fn after_change(&mut self) -> Result<PairingStatus, ProtocolError> {
        let status = self.status();
        if !self.close_sent && matches!(status, PairingStatus::Approved | PairingStatus::Rejected { .. }) {
            self.close_sent = true;
            self.session.close(0)?;
        }
        Ok(status)
    }

    /// The approved outcome, or `None` unless both sides approved.
    #[must_use]
    pub fn outcome(&self) -> Option<PairingOutcome> {
        let (Some(local), Some(peer)) = (&self.local, &self.peer) else { return None };
        let pinned_suite = self.pin.ok()?;
        (self.status() == PairingStatus::Approved).then(|| PairingOutcome {
            peer: self.session.peer().clone(),
            pinned_suite,
            mode: self.session.mode(),
            same_owner: local.same_owner,
            peer_mailboxes: peer.mailboxes.clone(),
            k_sig: Zeroizing::new(*self.session.signaling_key()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn base32_rfc4648_vectors() {
        for (pt, ct) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32_encode(pt.as_bytes()), ct);
            assert_eq!(&base32_decode(ct).unwrap()[..], pt.as_bytes());
            assert_eq!(&base32_decode(&ct.to_lowercase()).unwrap()[..], pt.as_bytes());
        }
        assert!(base32_decode("MZ").is_none(), "non-zero leftover bits");
        assert!(base32_decode("M1").is_none(), "bad character");
        assert!(base32_decode("MZXW6=").is_none(), "padding not accepted");
    }

    fn slot() -> InvitationSlot {
        InvitationSlot::new([5; 32], 1_000).unwrap()
    }

    #[test]
    fn payload_roundtrip_and_expiry() {
        let s = slot();
        let text = s.payload("wss://signal.example").to_text().unwrap();
        assert!(text.starts_with("QS1INV:"));
        let p = InvitationPayload::parse(&text, 1_599).unwrap();
        assert_eq!(p.inviter, [5; 32]);
        assert_eq!(p.invitation.id(), s.invitation.id());
        assert_eq!(p.invitation.secret(), s.invitation.secret());
        assert_eq!(p.server_url, "wss://signal.example");
        assert_eq!(InvitationPayload::parse(&text, 1_600).err(), Some(InvitationError::Expired));
        assert_eq!(InvitationPayload::parse("QS1INV:AAAA", 0).err(), Some(InvitationError::Malformed));
        assert_eq!(InvitationPayload::parse("https://evil", 0).err(), Some(InvitationError::Malformed));
        let mut damaged = text.to_string();
        damaged.push('A');
        assert!(InvitationPayload::parse(&damaged, 1_000).is_err());
    }

    #[test]
    fn slot_rules() {
        let mut s = slot();
        assert!(s.for_attempt(1_000).is_some());
        assert!(s.for_attempt(1_600).is_none(), "expired after 10 minutes");
        s.record_failure();
        s.record_failure();
        assert!(s.for_attempt(1_001).is_some());
        s.record_failure();
        assert!(s.for_attempt(1_001).is_none(), "burned after 3 failures");
        let mut s = slot();
        s.consume();
        assert!(s.for_attempt(1_001).is_none(), "single use");
    }

    #[test]
    fn decision_strict_decode() {
        let d = WireDecision { approve: true, pinned_suite: 0x0101, mailboxes: vec![[1; 32]] };
        let b = d.to_bytes().unwrap();
        assert_eq!(WireDecision::from_bytes(&b).unwrap(), d);
        assert!(WireDecision::from_bytes(&[2, 1, 1, 0]).is_err());
        assert!(WireDecision::from_bytes(&[1, 1, 1, 3, 0, 0, 0]).is_err(), "partial mailbox");
        assert!(WireDecision::from_bytes(&[b.clone(), vec![0]].concat()).is_err());
    }

    proptest! {
        #[test]
        fn base32_roundtrip(data in proptest::collection::vec(any::<u8>(), 0..200)) {
            prop_assert_eq!(&base32_decode(&base32_encode(&data)).unwrap()[..], &data[..]);
        }

        #[test]
        fn invitation_parse_never_panics(text in ".{0,300}") {
            let _ = InvitationPayload::parse(&text, 0);
            let _ = InvitationPayload::parse(&format!("QS1INV:{text}"), 0);
        }
    }
}
