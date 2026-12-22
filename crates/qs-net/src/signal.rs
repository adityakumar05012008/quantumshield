//! End-to-end signaling envelopes (QS-DOC-03 §6, QS-DOC-05 §4).
//!
//! ```text
//! K_dir(X→Y) = HKDF-Expand-Label(HKDF-Extract("", K_sig_e), "sig dir", X.device_id ‖ Y.device_id, 32)
//!
//! struct { opaque tag[32]; opaque nonce[12]; opaque ciphertext<17..2^16-1>; } SignalEnvelope;
//!     ciphertext = AES-256-GCM(K_dir, nonce, SignalPlaintext, AAD = tag)
//! struct { opaque sender_device_id[32]; uint64 counter; uint64 timestamp_ms;
//!          uint8 body_type; opaque body<0..2^16-1>; } SignalPlaintext;
//! ```
//!
//! `tag` is QS-DOC-03's `recipient_mailbox`: an opaque routing value, authenticated as AAD. On
//! the LAN it is a per-minute value derived from `K_dir` (see [`crate::lan`]), so passive
//! observers cannot link beacons across minutes. Through a coordination node it is the
//! mailbox derived from `K_dir` ([`DirKey::node_mailbox`], [`crate::node`]), which changes each
//! time the pair's signaling key does. On a line (QS-DOC-05 §12) nothing is routed by it, and it
//! is all zero.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use qs_crypto::aead::StorageKey;
use qs_crypto::kdf::Prk;
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};
use zeroize::Zeroizing;

use crate::{DeviceId, NetError, now_ms};

/// Largest accepted clock difference for a signaling message (QS-DOC-03 §6).
pub const MAX_SKEW_MS: u64 = 5 * 60 * 1000;
/// Length of the routing tag.
pub const TAG_LEN: usize = 32;
/// Most addresses in one [`SignalBody::Candidates`].
pub const MAX_CANDIDATES: usize = 8;
const NONCE_LEN: usize = 12;

/// `K_dir(from → to)` for the signaling key `k_sig`, as an AEAD key.
///
/// # Errors
/// [`NetError::Crypto`] on library failure.
pub fn k_dir(k_sig: &[u8; 32], from: &DeviceId, to: &DeviceId) -> Result<DirKey, NetError> {
    let prk = Prk::extract(b"", k_sig);
    let key = prk.expand_label_key::<32>("sig dir", &[&from[..], &to[..]].concat()).map_err(|_| NetError::Crypto)?;
    let tag_prk = Prk::extract(b"", key.as_ref());
    Ok(DirKey { aead: StorageKey::new(&key).map_err(|_| NetError::Crypto)?, tag_prk })
}

/// A directional signaling key.
pub struct DirKey {
    aead: StorageKey,
    tag_prk: Prk,
}

impl DirKey {
    /// The LAN routing tag for minute `minute` (QS-DOC-05 §5):
    /// `HKDF-Expand-Label(HKDF-Extract("", K_dir), "lan tag", uint64 minute, 32)`.
    ///
    /// # Errors
    /// [`NetError::Crypto`] on library failure.
    pub fn lan_tag(&self, minute: u64) -> Result<[u8; TAG_LEN], NetError> {
        let t =
            self.tag_prk.expand_label_key::<TAG_LEN>("lan tag", &minute.to_be_bytes()).map_err(|_| NetError::Crypto)?;
        Ok(*t)
    }

    /// The coordination node mailbox for envelopes sealed under this key, and the token that
    /// claims it (QS-DOC-05 §9):
    ///
    /// ```text
    /// mailbox = HKDF-Expand-Label(HKDF-Extract("", K_dir), "node mailbox", "", 32)
    /// token   = HKDF-Expand-Label(HKDF-Extract("", K_dir), "node token",   "", 32)
    /// ```
    ///
    /// Only the two devices of the pair can compute either. The node keeps a hash of the token,
    /// not the token. Both change when the pair's signaling key advances, after each session.
    ///
    /// # Errors
    /// [`NetError::Crypto`] on library failure.
    pub fn node_mailbox(&self) -> Result<([u8; TAG_LEN], [u8; 32]), NetError> {
        let mailbox = self.tag_prk.expand_label_key::<TAG_LEN>("node mailbox", b"").map_err(|_| NetError::Crypto)?;
        let token = self.tag_prk.expand_label_key::<32>("node token", b"").map_err(|_| NetError::Crypto)?;
        Ok((*mailbox, *token))
    }

    /// The secret half of the sender's identity on the line between the two devices
    /// (QS-DOC-05 §12.2), an Ed25519 seed:
    ///
    /// ```text
    /// line_seed(X→Y) = HKDF-Expand-Label(HKDF-Extract("", K_dir(X→Y)), "line key", "", 32)
    /// ```
    ///
    /// Each device derives both seeds of the pair, so each knows the identity it must have and
    /// the only one it accepts, and nothing has to be exchanged or looked up. Both change when
    /// the pair's signaling key advances, after each session. **Not a security claim:** a line
    /// carries sessions, and QSH authenticates the devices inside them.
    ///
    /// # Errors
    /// [`NetError::Crypto`] on library failure.
    pub fn line_seed(&self) -> Result<Zeroizing<[u8; 32]>, NetError> {
        self.tag_prk.expand_label_key::<32>("line key", b"").map_err(|_| NetError::Crypto)
    }

    /// Seals `pt` into an envelope with routing tag `tag`.
    ///
    /// # Errors
    /// [`NetError::Crypto`] on failure.
    pub fn seal(&self, tag: &[u8; TAG_LEN], pt: &SignalPlaintext) -> Result<Vec<u8>, NetError> {
        let encoded = pt.to_bytes().map_err(|_| NetError::Crypto)?;
        let sealed = self.aead.seal(tag, &encoded).map_err(|_| NetError::Crypto)?;
        let (nonce, ct) = sealed.split_at(NONCE_LEN);
        let mut w = Writer::new();
        w.fixed(tag).fixed(nonce);
        w.vec(Prefix::U16, ct).map_err(|_| NetError::Crypto)?;
        Ok(w.into_bytes())
    }

    /// Opens an envelope. Freshness and replay are the caller's checks ([`check_fresh`],
    /// [`ReplayWindow`]); so is checking that `sender` is the device this key belongs to.
    ///
    /// # Errors
    /// [`NetError::Signal`] if it is malformed or does not authenticate under this key.
    pub fn open(&self, envelope: &[u8]) -> Result<SignalPlaintext, NetError> {
        let mut r = Reader::new(envelope);
        type Parts = ([u8; TAG_LEN], [u8; NONCE_LEN], Vec<u8>);
        let parse = |r: &mut Reader<'_>| -> Result<Parts, WireError> {
            let tag = r.fixed::<TAG_LEN>()?;
            let nonce = r.fixed::<NONCE_LEN>()?;
            let ct = r.vec(Prefix::U16, 17, 0xFFFF)?.to_vec();
            r.finish()?;
            Ok((tag, nonce, ct))
        };
        let (tag, nonce, ct) = parse(&mut r).map_err(|_| NetError::Signal("malformed envelope"))?;
        let sealed = [&nonce[..], &ct[..]].concat();
        let pt = self.aead.open(&tag, &sealed).map_err(|_| NetError::Signal("does not open"))?;
        SignalPlaintext::from_bytes(&pt).map_err(|_| NetError::Signal("malformed plaintext"))
    }
}

/// The routing tag of an envelope, without opening it.
#[must_use]
pub fn envelope_tag(envelope: &[u8]) -> Option<[u8; TAG_LEN]> {
    envelope.get(..TAG_LEN).and_then(|t| t.try_into().ok())
}

/// What a signaling message says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalBody {
    /// LAN presence (QS-DOC-05 §5): "I listen on UDP `port` of the address this came from,
    /// with the certificate whose SHA-384 is `cert_fp`."
    Presence {
        /// QUIC port.
        port: u16,
        /// Current TLS certificate fingerprint.
        cert_fp: [u8; 48],
    },
    /// The preamble of a direct session-mode connection (QS-DOC-05 §3.2), bound to that QUIC
    /// connection by its exporter value, so it cannot be replayed on another one.
    DirectConnect {
        /// The connection's `EXPORTER-QuantumShield-v1` value.
        channel_binding: [u8; 48],
    },
    /// Sent through a coordination node (QS-DOC-05 §9): "I listen at these addresses, with the
    /// certificate whose SHA-384 is `cert_fp`." Between 1 and [`MAX_CANDIDATES`] addresses,
    /// none of them unspecified, multicast or broadcast, and no port 0.
    ///
    /// ```text
    /// body_type 0x12 Candidates { opaque cert_fp[48]; uint8 flags; uint8 count; Address addrs[count]; }
    /// flags: bit 0 = connect (the sender is connecting now: connect back); other bits 0
    /// ```
    Candidates {
        /// Current TLS certificate fingerprint.
        cert_fp: [u8; 48],
        /// Where to connect, in the sender's order of preference.
        addrs: Vec<SocketAddr>,
        /// The sender is connecting to the recipient now and asks it to connect back at the same
        /// time, which gets through more NATs.
        connect: bool,
    },
    /// Sent through a coordination node (QS-DOC-05 §11.2), in place of `Candidates` from
    /// version 2 of the node protocol: where the sender can be reached, what kind of address
    /// each is, what its NAT does, and its relay slot.
    ///
    /// ```text
    /// body_type 0x13 Paths { opaque cert_fp[48]; uint8 flags; uint8 nat; uint8 count;
    ///                        Candidate candidates[count];
    ///                        [opaque relay_slot[32];]          if flags bit 1
    ///                        [Address seen;] }                 if flags bit 2
    /// flags: bit 0 = connect; bit 1 = relay slot; bit 2 = seen; other bits 0
    /// nat: 0 unknown, 1 none, 2 endpoint-independent mapping, 3 endpoint-dependent mapping
    /// Candidate: uint8 kind (1 host, 2 reflexive) ‖ Address
    /// count: 0 to 8; 0 only with a relay slot
    /// ```
    Paths {
        /// Current TLS certificate fingerprint.
        cert_fp: [u8; 48],
        /// Where to connect directly, in the sender's order of preference.
        candidates: Vec<Candidate>,
        /// As in [`SignalBody::Candidates`].
        connect: bool,
        /// What the sender's NAT does, as far as it could tell.
        nat: NatMapping,
        /// The relay slot under which the sender can be reached through the node's relay.
        relay: Option<[u8; 32]>,
        /// The recipient's address as the sender saw it on their direct session, if one is up
        /// over IPv4: a second observation of the recipient's public address, made without the
        /// node (QS-VR-025).
        seen: Option<SocketAddr>,
    },
    /// The first message each side sends on a line (QS-DOC-05 §12.3): "I am at the other end of
    /// this very connection, and my certificate is the one whose SHA-384 is `cert_fp`." It
    /// counts as hearing from the device, like a beacon.
    ///
    /// ```text
    /// body_type 0x14 Line { opaque link_binding[48]; opaque cert_fp[48]; }
    /// ```
    Line {
        /// The line's TLS exporter value: the message is of no use on any other connection.
        link_binding: [u8; 48],
        /// Current TLS certificate fingerprint.
        cert_fp: [u8; 48],
    },
}

/// What kind of address a candidate is (RFC 8445 §5.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateKind {
    /// One of the sender's own addresses.
    Host,
    /// The sender's address as the coordination node sees it: the public address a NAT gave it.
    Reflexive,
}

/// An address a device can be reached at directly, and its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Host or reflexive.
    pub kind: CandidateKind,
    /// The address.
    pub addr: SocketAddr,
}

/// How a device's NAT maps its socket to public addresses, as far as the device could tell
/// from the coordination node's two ports (QS-DOC-05 §11.1, RFC 4787 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatMapping {
    /// Not checked, or the check failed.
    #[default]
    Unknown,
    /// No NAT: the node saw one of the device's own addresses.
    None,
    /// The same public address and port toward both of the node's ports: endpoint-independent
    /// mapping, which other devices can usually reach once both sides send.
    Independent,
    /// A different public port toward each of the node's ports: a new mapping for each
    /// destination ("symmetric NAT"), which other devices usually cannot reach.
    Dependent,
}

impl NatMapping {
    /// The byte in [`SignalBody::Paths`].
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::None => 1,
            Self::Independent => 2,
            Self::Dependent => 3,
        }
    }

    /// The value of a [`SignalBody::Paths`] byte; `None` for an unknown one.
    #[must_use]
    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::Unknown,
            1 => Self::None,
            2 => Self::Independent,
            3 => Self::Dependent,
            _ => return None,
        })
    }
}

const BODY_PRESENCE: u8 = 0x10;
const BODY_DIRECT_CONNECT: u8 = 0x11;
const BODY_CANDIDATES: u8 = 0x12;
const BODY_PATHS: u8 = 0x13;
const BODY_LINE: u8 = 0x14;
const PATHS_CONNECT: u8 = 1;
const PATHS_RELAY: u8 = 2;
const PATHS_SEEN: u8 = 4;

/// Writes `addr` as `uint8 family (4 | 6) ‖ opaque ip[4 | 16] ‖ uint16 port`. An IPv4-mapped
/// IPv6 address is written as IPv4; an IPv6 zone is not written.
pub(crate) fn write_address(w: &mut Writer, addr: SocketAddr) {
    match crate::canonical(addr) {
        SocketAddr::V4(a) => {
            w.u8(4).fixed(&a.ip().octets()).u16(a.port());
        }
        SocketAddr::V6(a) => {
            w.u8(6).fixed(&a.ip().octets()).u16(a.port());
        }
    }
}

/// Reads what [`write_address`] writes, and only that: an IPv4 address written as IPv4-mapped
/// IPv6 is refused, so what is read re-encodes to the same bytes.
pub(crate) fn read_address(r: &mut Reader<'_>) -> qs_wire::Result<SocketAddr> {
    let ip = match r.u8()? {
        4 => IpAddr::V4(Ipv4Addr::from(r.fixed::<4>()?)),
        6 => {
            let v6 = Ipv6Addr::from(r.fixed::<16>()?);
            if v6.to_ipv4_mapped().is_some() {
                return Err(WireError::InvalidValue);
            }
            IpAddr::V6(v6)
        }
        _ => return Err(WireError::InvalidValue),
    };
    Ok(SocketAddr::new(ip, r.u16()?))
}

/// The sealed content of an envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalPlaintext {
    /// The sender. Must equal the device the opening key belongs to.
    pub sender: DeviceId,
    /// Strictly increasing per (sender, recipient).
    pub counter: u64,
    /// Sender's clock, ms since the Unix epoch.
    pub timestamp_ms: u64,
    /// The message.
    pub body: SignalBody,
}

impl Encode for SignalPlaintext {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.fixed(&self.sender).u64(self.counter).u64(self.timestamp_ms);
        let mut b = Writer::new();
        let ty = match &self.body {
            SignalBody::Presence { port, cert_fp } => {
                b.u16(*port).fixed(cert_fp);
                BODY_PRESENCE
            }
            SignalBody::DirectConnect { channel_binding } => {
                b.fixed(channel_binding);
                BODY_DIRECT_CONNECT
            }
            SignalBody::Candidates { cert_fp, addrs, connect } => {
                if addrs.is_empty() || addrs.len() > MAX_CANDIDATES {
                    return Err(WireError::InvalidValue);
                }
                b.fixed(cert_fp).u8(u8::from(*connect));
                b.u8(u8::try_from(addrs.len()).map_err(|_| WireError::InvalidValue)?);
                for a in addrs {
                    write_address(&mut b, *a);
                }
                BODY_CANDIDATES
            }
            SignalBody::Paths { cert_fp, candidates, connect, nat, relay, seen } => {
                if candidates.len() > MAX_CANDIDATES || (candidates.is_empty() && relay.is_none()) {
                    return Err(WireError::InvalidValue);
                }
                let mut flags = 0;
                for (on, bit) in
                    [(*connect, PATHS_CONNECT), (relay.is_some(), PATHS_RELAY), (seen.is_some(), PATHS_SEEN)]
                {
                    if on {
                        flags |= bit;
                    }
                }
                b.fixed(cert_fp).u8(flags).u8(nat.byte());
                b.u8(u8::try_from(candidates.len()).map_err(|_| WireError::InvalidValue)?);
                for c in candidates {
                    b.u8(match c.kind {
                        CandidateKind::Host => 1,
                        CandidateKind::Reflexive => 2,
                    });
                    write_address(&mut b, c.addr);
                }
                if let Some(slot) = relay {
                    b.fixed(slot);
                }
                if let Some(a) = seen {
                    write_address(&mut b, *a);
                }
                BODY_PATHS
            }
            SignalBody::Line { link_binding, cert_fp } => {
                b.fixed(link_binding).fixed(cert_fp);
                BODY_LINE
            }
        };
        w.u8(ty);
        w.vec(Prefix::U16, &b.into_bytes())?;
        Ok(())
    }
}

impl<'a> Decode<'a> for SignalPlaintext {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        let sender = r.fixed::<32>()?;
        let counter = r.u64()?;
        let timestamp_ms = r.u64()?;
        let ty = r.u8()?;
        let mut b = r.nested(Prefix::U16, 0, 0xFFFF)?;
        let body = match ty {
            BODY_PRESENCE => SignalBody::Presence { port: b.u16()?, cert_fp: b.fixed()? },
            BODY_DIRECT_CONNECT => SignalBody::DirectConnect { channel_binding: b.fixed()? },
            BODY_CANDIDATES => {
                let cert_fp = b.fixed()?;
                let connect = match b.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(WireError::InvalidValue),
                };
                let n = usize::from(b.u8()?);
                if n == 0 || n > MAX_CANDIDATES {
                    return Err(WireError::InvalidValue);
                }
                let mut addrs = Vec::with_capacity(n);
                for _ in 0..n {
                    let a = read_address(&mut b)?;
                    if !crate::invite::is_listen_address(&a) {
                        return Err(WireError::InvalidValue);
                    }
                    addrs.push(a);
                }
                SignalBody::Candidates { cert_fp, addrs, connect }
            }
            BODY_PATHS => {
                let cert_fp = b.fixed()?;
                let flags = b.u8()?;
                if flags & !(PATHS_CONNECT | PATHS_RELAY | PATHS_SEEN) != 0 {
                    return Err(WireError::InvalidValue);
                }
                let nat = NatMapping::from_byte(b.u8()?).ok_or(WireError::InvalidValue)?;
                let n = usize::from(b.u8()?);
                if n > MAX_CANDIDATES || (n == 0 && flags & PATHS_RELAY == 0) {
                    return Err(WireError::InvalidValue);
                }
                let mut candidates = Vec::with_capacity(n);
                for _ in 0..n {
                    let kind = match b.u8()? {
                        1 => CandidateKind::Host,
                        2 => CandidateKind::Reflexive,
                        _ => return Err(WireError::InvalidValue),
                    };
                    let addr = read_address(&mut b)?;
                    if !crate::invite::is_listen_address(&addr) {
                        return Err(WireError::InvalidValue);
                    }
                    candidates.push(Candidate { kind, addr });
                }
                let relay = if flags & PATHS_RELAY != 0 { Some(b.fixed()?) } else { None };
                let seen = if flags & PATHS_SEEN != 0 {
                    let a = read_address(&mut b)?;
                    if !crate::invite::is_listen_address(&a) {
                        return Err(WireError::InvalidValue);
                    }
                    Some(a)
                } else {
                    None
                };
                SignalBody::Paths { cert_fp, candidates, connect: flags & PATHS_CONNECT != 0, nat, relay, seen }
            }
            BODY_LINE => SignalBody::Line { link_binding: b.fixed()?, cert_fp: b.fixed()? },
            _ => return Err(WireError::InvalidValue),
        };
        b.finish()?;
        Ok(Self { sender, counter, timestamp_ms, body })
    }
}

/// Whether `timestamp_ms` is within [`MAX_SKEW_MS`] of `now_ms`.
#[must_use]
pub fn check_fresh(timestamp_ms: u64, now_ms: u64) -> bool {
    timestamp_ms.abs_diff(now_ms) <= MAX_SKEW_MS
}

/// A counter that increases strictly across process restarts without storage:
/// `max(previous + 1, now_ms × 1024)`.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    /// The next value.
    pub fn next(&self) -> u64 {
        self.reserve(1)
    }

    /// The first of `n` consecutive values, none of which is handed out again. Messages that
    /// can arrive in any order (the copies of one beacon, the envelopes of connection attempts
    /// made in parallel) take their counters from one block, which keeps them inside the
    /// receiver's 64-message [`ReplayWindow`] whatever the order, as long as `n` ≤ 64. Counters
    /// read from the clock alone would not: two messages a millisecond apart are 1024 apart.
    pub fn reserve(&self, n: u64) -> u64 {
        let floor = now_ms().saturating_mul(1024);
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let first = floor.max(cur.saturating_add(1));
            let last = first.saturating_add(n.max(1) - 1);
            match self.0.compare_exchange_weak(cur, last, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return first,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// A 64-message sliding replay window (QS-DOC-03 §6).
#[derive(Debug, Default, Clone, Copy)]
pub struct ReplayWindow {
    high: u64,
    seen: u64,
}

impl ReplayWindow {
    /// Accepts `counter` once: true if it is new, false for a replay or one too old.
    pub fn accept(&mut self, counter: u64) -> bool {
        if counter == 0 {
            return false;
        }
        if counter > self.high {
            let shift = counter - self.high;
            self.seen = if shift >= 64 { 0 } else { self.seen << shift };
            self.seen |= 1;
            self.high = counter;
            return true;
        }
        let back = self.high - counter;
        if back >= 64 || self.seen & (1 << back) != 0 {
            return false;
        }
        self.seen |= 1 << back;
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn pt(counter: u64) -> SignalPlaintext {
        SignalPlaintext {
            sender: [1; 32],
            counter,
            timestamp_ms: now_ms(),
            body: SignalBody::Presence { port: 47801, cert_fp: [7; 48] },
        }
    }

    #[test]
    fn a_reserved_block_is_accepted_in_any_order_and_never_handed_out_again() {
        let c = Counter::default();
        let before = c.next();
        let first = c.reserve(16);
        assert!(first > before);
        assert!(c.next() >= first + 16);
        let mut w = ReplayWindow::default();
        assert!(w.accept(c.next()), "a later message first");
        for n in (first..first + 16).rev() {
            assert!(w.accept(n), "{n}");
        }
        assert!((first..first + 16).all(|n| !w.accept(n)), "each once");
        // Counters from the clock alone are too far apart for the window.
        let (a, b) = (c.next(), c.reserve(1) + 1024);
        let mut w = ReplayWindow::default();
        assert!(w.accept(b) && !w.accept(a));
    }

    #[test]
    fn seal_open_round_trip_and_direction_matters() {
        let k = [9u8; 32];
        let ab = k_dir(&k, &[1; 32], &[2; 32]).unwrap();
        let ba = k_dir(&k, &[2; 32], &[1; 32]).unwrap();
        let tag = ab.lan_tag(5).unwrap();
        let p = pt(3);
        let env = ab.seal(&tag, &p).unwrap();
        assert_eq!(envelope_tag(&env), Some(tag));
        assert_eq!(ab.open(&env).unwrap(), p);
        assert!(ba.open(&env).is_err(), "the reverse direction's key must not open it");
        assert!(k_dir(&[8; 32], &[1; 32], &[2; 32]).unwrap().open(&env).is_err());
    }

    #[test]
    fn any_change_to_an_envelope_is_rejected() {
        let k = k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap();
        let env = k.seal(&[0xAA; 32], &pt(3)).unwrap();
        for i in 0..env.len() {
            let mut e = env.clone();
            e[i] ^= 1;
            assert!(k.open(&e).is_err(), "byte {i}");
        }
        assert!(k.open(&env[..env.len() - 1]).is_err());
    }

    #[test]
    fn tags_rotate_per_minute_and_differ_per_direction() {
        let k = k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap();
        let back = k_dir(&[9; 32], &[2; 32], &[1; 32]).unwrap();
        assert_ne!(k.lan_tag(1).unwrap(), k.lan_tag(2).unwrap());
        assert_ne!(k.lan_tag(1).unwrap(), back.lan_tag(1).unwrap());
        assert_eq!(k.lan_tag(1).unwrap(), k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap().lan_tag(1).unwrap());
    }

    #[test]
    fn candidates_round_trip_and_are_bounded() {
        let k = k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap();
        let addrs: Vec<SocketAddr> = vec![
            "203.0.113.7:47801".parse().unwrap(),
            "[2001:db8::7]:47801".parse().unwrap(),
            // A dual-stack socket's view of an IPv4 address comes back as plain IPv4.
            "[::ffff:192.168.1.20]:5000".parse().unwrap(),
        ];
        let body = SignalBody::Candidates { cert_fp: [3; 48], addrs, connect: true };
        let p = SignalPlaintext { sender: [1; 32], counter: 5, timestamp_ms: now_ms(), body };
        let opened = k.open(&k.seal(&[0xAB; 32], &p).unwrap()).unwrap();
        let expected = SignalBody::Candidates {
            connect: true,
            cert_fp: [3; 48],
            addrs: ["203.0.113.7:47801", "[2001:db8::7]:47801", "192.168.1.20:5000"]
                .iter()
                .map(|a| a.parse().unwrap())
                .collect(),
        };
        assert_eq!(opened.body, expected);

        let many = |n: usize| SignalPlaintext {
            body: SignalBody::Candidates {
                cert_fp: [3; 48],
                addrs: vec!["203.0.113.7:1".parse().unwrap(); n],
                connect: false,
            },
            ..p.clone()
        };
        assert!(many(0).to_bytes().is_err());
        assert!(many(MAX_CANDIDATES).to_bytes().is_ok());
        assert!(many(MAX_CANDIDATES + 1).to_bytes().is_err());

        // Addresses no device can listen on are refused when read.
        for bad in ["0.0.0.0:47801", "224.0.0.1:47801", "203.0.113.7:0", "[::]:47801"] {
            let mut w = Writer::new();
            w.fixed(&[1; 32]).u64(5).u64(now_ms()).u8(BODY_CANDIDATES);
            let mut b = Writer::new();
            b.fixed(&[3; 48]).u8(0).u8(1);
            write_address(&mut b, bad.parse().unwrap());
            w.vec(Prefix::U16, &b.into_bytes()).unwrap();
            assert!(SignalPlaintext::from_bytes(&w.into_bytes()).is_err(), "{bad}");
        }

        // Only one encoding is accepted: no other flag bits, and no IPv4 address written as
        // IPv4-mapped IPv6.
        let body = |flags: u8, family: u8, ip: &[u8]| {
            let mut w = Writer::new();
            w.fixed(&[1; 32]).u64(5).u64(now_ms()).u8(BODY_CANDIDATES);
            let mut b = Writer::new();
            b.fixed(&[3; 48]).u8(flags).u8(1).u8(family).fixed(ip).u16(47801);
            w.vec(Prefix::U16, &b.into_bytes()).unwrap();
            w.into_bytes()
        };
        let mapped = "::ffff:203.0.113.7".parse::<Ipv6Addr>().unwrap().octets();
        assert!(SignalPlaintext::from_bytes(&body(1, 4, &[203, 0, 113, 7])).is_ok());
        assert!(SignalPlaintext::from_bytes(&body(2, 4, &[203, 0, 113, 7])).is_err());
        assert!(SignalPlaintext::from_bytes(&body(0, 6, &mapped)).is_err());
    }

    #[test]
    fn paths_round_trip_and_are_bounded() {
        let k = k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap();
        let host = Candidate { kind: CandidateKind::Host, addr: "192.168.1.20:47801".parse().unwrap() };
        let reflexive = Candidate { kind: CandidateKind::Reflexive, addr: "203.0.113.7:40000".parse().unwrap() };
        let p = |body| SignalPlaintext { sender: [1; 32], counter: 5, timestamp_ms: now_ms(), body };
        let bodies = [
            SignalBody::Paths {
                cert_fp: [3; 48],
                candidates: vec![reflexive, host],
                connect: true,
                nat: NatMapping::Independent,
                relay: Some([7; 32]),
                seen: Some("198.51.100.4:41000".parse().unwrap()),
            },
            SignalBody::Paths {
                cert_fp: [3; 48],
                candidates: vec![host],
                connect: false,
                nat: NatMapping::Unknown,
                relay: None,
                seen: None,
            },
            // Only a relay slot: a device whose NAT no other device can reach.
            SignalBody::Paths {
                cert_fp: [3; 48],
                candidates: Vec::new(),
                connect: false,
                nat: NatMapping::Dependent,
                relay: Some([8; 32]),
                seen: None,
            },
        ];
        for body in bodies {
            let pt = p(body);
            assert_eq!(k.open(&k.seal(&[0xAB; 32], &pt).unwrap()).unwrap(), pt);
        }
        let many = |n: usize, relay: Option<[u8; 32]>| {
            p(SignalBody::Paths {
                cert_fp: [3; 48],
                candidates: vec![host; n],
                connect: false,
                nat: NatMapping::None,
                relay,
                seen: None,
            })
        };
        assert!(many(0, None).to_bytes().is_err(), "nothing to connect to");
        assert!(many(MAX_CANDIDATES, Some([1; 32])).to_bytes().is_ok());
        assert!(many(MAX_CANDIDATES + 1, None).to_bytes().is_err());

        // Hand-made bodies: one candidate, then whatever follows.
        let raw = |flags: u8, nat: u8, kind: u8, tail: &[u8]| {
            let mut w = Writer::new();
            w.fixed(&[1; 32]).u64(5).u64(now_ms()).u8(BODY_PATHS);
            let mut b = Writer::new();
            b.fixed(&[3; 48]).u8(flags).u8(nat).u8(1).u8(kind).u8(4).fixed(&[203, 0, 113, 7]).u16(47801);
            b.fixed(tail);
            w.vec(Prefix::U16, &b.into_bytes()).unwrap();
            SignalPlaintext::from_bytes(&w.into_bytes())
        };
        assert!(raw(0, 0, 1, &[]).is_ok());
        assert!(raw(1, 3, 2, &[]).is_ok());
        assert!(raw(8, 0, 1, &[]).is_err(), "an unknown flag");
        assert!(raw(0, 4, 1, &[]).is_err(), "an unknown NAT behaviour");
        assert!(raw(0, 0, 3, &[]).is_err(), "an unknown kind");
        assert!(raw(2, 0, 1, &[0; 31]).is_err(), "a short relay slot");
        assert!(raw(2, 0, 1, &[0; 32]).is_ok());
        assert!(raw(0, 0, 1, &[0]).is_err(), "trailing bytes");
        assert!(raw(4, 0, 1, &[4, 198, 51, 100, 4, 0xA0, 0x28]).is_ok());
        assert!(raw(4, 0, 1, &[4, 0, 0, 0, 0, 0xA0, 0x28]).is_err(), "an unspecified address seen");
        assert!(raw(4, 0, 1, &[4, 198, 51, 100, 4, 0, 0]).is_err(), "port 0 seen");
    }

    #[test]
    fn node_mailboxes_are_per_direction_and_per_key() {
        let ab = k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap().node_mailbox().unwrap();
        // The recipient derives the same mailbox and token from the same key.
        assert_eq!(ab, k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap().node_mailbox().unwrap());
        let ba = k_dir(&[9; 32], &[2; 32], &[1; 32]).unwrap().node_mailbox().unwrap();
        let next = k_dir(&[8; 32], &[1; 32], &[2; 32]).unwrap().node_mailbox().unwrap();
        assert_ne!(ab.0, ba.0);
        assert_ne!(ab.0, next.0);
        assert_ne!(ab.0, ab.1, "the token is not the mailbox");
        // Neither is the LAN tag of any minute.
        let k = k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap();
        assert_ne!(ab.0, k.lan_tag(0).unwrap());
    }

    #[test]
    fn line_seeds_are_per_direction_and_per_key_and_no_other_value() {
        let seed = |key: u8, from: u8, to: u8| k_dir(&[key; 32], &[from; 32], &[to; 32]).unwrap().line_seed().unwrap();
        // Both devices derive the same seed for each direction.
        assert_eq!(*seed(9, 1, 2), *seed(9, 1, 2));
        assert_ne!(*seed(9, 1, 2), *seed(9, 2, 1));
        assert_ne!(*seed(9, 1, 2), *seed(8, 1, 2), "a new signaling key gives a new identity");
        let k = k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap();
        let (mailbox, token) = k.node_mailbox().unwrap();
        for other in [mailbox, token, k.lan_tag(0).unwrap()] {
            assert_ne!(*k.line_seed().unwrap(), other);
        }
    }

    #[test]
    fn a_lines_first_message_round_trips_and_has_one_encoding() {
        let k = k_dir(&[9; 32], &[1; 32], &[2; 32]).unwrap();
        let p = SignalPlaintext {
            sender: [1; 32],
            counter: 5,
            timestamp_ms: now_ms(),
            body: SignalBody::Line { link_binding: [4; 48], cert_fp: [3; 48] },
        };
        assert_eq!(k.open(&k.seal(&[0; 32], &p).unwrap()).unwrap(), p);
        for (len, ok) in [(48, false), (95, false), (96, true), (97, false)] {
            let mut w = Writer::new();
            w.fixed(&[1; 32]).u64(5).u64(now_ms()).u8(BODY_LINE);
            w.vec(Prefix::U16, &vec![3; len]).unwrap();
            assert_eq!(SignalPlaintext::from_bytes(&w.into_bytes()).is_ok(), ok, "{len} bytes");
        }
    }

    #[test]
    fn freshness_is_five_minutes_either_way() {
        let now = 1_796_852_449_000;
        assert!(check_fresh(now, now));
        assert!(check_fresh(now - MAX_SKEW_MS, now));
        assert!(check_fresh(now + MAX_SKEW_MS, now));
        assert!(!check_fresh(now - MAX_SKEW_MS - 1, now));
        assert!(!check_fresh(now + MAX_SKEW_MS + 1, now));
        assert!(!check_fresh(0, now));
        assert!(!check_fresh(u64::MAX, now));
    }

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::default();
        assert!(w.accept(10));
        assert!(!w.accept(10));
        assert!(w.accept(8));
        assert!(!w.accept(8));
        assert!(w.accept(100));
        assert!(!w.accept(36), "more than 64 behind");
        assert!(w.accept(37));
        assert!(!w.accept(0));
    }

    #[test]
    fn counters_increase() {
        let c = Counter::default();
        let a = c.next();
        assert!(c.next() > a);
    }
}
