//! The coordination node protocol (QS-DOC-05 §9).
//!
//! A coordination node passes signaling envelopes ([`crate::signal`]) between paired devices
//! that are on different networks, so they can tell each other where they are. It sees IP
//! addresses, mailbox IDs, timing and sizes. It never sees which devices these are, their keys,
//! or what the envelopes say: a mailbox is derived from a pair's signaling key
//! ([`crate::signal::DirKey::node_mailbox`]) and envelopes are sealed end to end.
//!
//! A device connects to the node over QUIC with the ALPN protocol [`ALPN`], from its own
//! endpoint ([`crate::quic::Node::connect_node`]), and pins the node's certificate by the
//! fingerprint in the node address ([`NodeAddress`]). The device opens one bidirectional
//! stream for control frames, which go both ways on it, and, to use the relay, a second one for
//! relayed packets (version 2):
//!
//! ```text
//! frame: uint8 type ‖ uint16 length ‖ body
//!
//! control stream
//! device → node   0x01 Hello     { uint8 version; }               first, once
//!                 0x02 Claim     { opaque mailbox[32]; opaque token[32]; }
//!                 0x03 Release   { opaque mailbox[32]; }
//!                 0x04 Post      { opaque envelope<63..1024>; }   the first 32 bytes name the mailbox
//!                 0x05 Listen    { opaque slot[32]; opaque token[32]; }          version 2
//!                 0x06 Open      { uint32 request; opaque slot[32]; }            version 2
//!                 0x07 Close     { uint32 channel; }                             version 2
//! node → device   0x81 Welcome   { uint8 version; Address observed;
//!                                  [uint16 probe_port; uint8 services;] }        the [...] from version 2
//!                 0x82 Deliver   { opaque envelope<63..1024>; }
//!                 0x83 Claimed   { opaque mailbox[32]; uint8 status; }  0 ok, 1 taken, 2 limit
//!                 0x84 Observed  { Address observed; }            the device's address changed
//!                 0x85 Listening { opaque slot[32]; uint8 status; }              version 2
//!                 0x86 Opened    { uint32 request; uint32 channel; uint8 status; } version 2
//!                 0x87 Closed    { uint32 channel; }                             version 2
//! relay stream (version 2)
//! device → node   0x21 Start     { }                              first, once
//! both ways       0x20 Data      { uint32 channel; opaque packet<1..1500>; }
//!
//! Address: uint8 family (4 | 6) ‖ opaque ip[4 | 16] ‖ uint16 port
//! services: bit 0 = relay; other bits 0
//! relay status: 0 ok, 1 taken, 2 absent, 3 limit, 4 off
//! ```
//!
//! `observed` is the device's address as the node sees it. Behind a NAT that is the public
//! address and port the NAT gave this device's socket. A node can lie about it; the worst that
//! does is send the device's peers to a wrong address, where the certificate pin and QSH stop
//! any session (QS-DOC-05 §9.6, QS-VR-025).
//!
//! **Probe port (version 2).** The node also answers on a second UDP port, `probe_port`, with
//! the same certificate: a device that connects there from the same socket gets a second
//! observation. If it differs from the first, the device's NAT gives each destination its own
//! mapping ("symmetric"), and other devices are unlikely to reach it directly (QS-DOC-05 §11.1).
//!
//! **Relay (version 2).** A device holds a relay slot ([`ToNode::Listen`]) and tells its paired
//! devices about it in sealed envelopes only. A paired device opens a channel to the slot
//! ([`ToNode::Open`]); the node then copies [`RelayFrame::Data`] packets between the two
//! devices' relay streams, renumbering the channel for each side. The packets are the devices'
//! own QUIC packets, protected end to end; the node cannot read them (QS-DOC-05 §11.3).

use core::fmt;
use std::net::{IpAddr, SocketAddr};

use qs_wire::{Reader, WireError, Writer};
use quinn::{RecvStream, SendStream};

use crate::NetError;
use crate::invite::{hex, hex_decode};
use crate::signal::{TAG_LEN, read_address, write_address};
use crate::tls::CertFingerprint;

/// ALPN protocol identifier of the coordination node.
pub const ALPN: &[u8] = b"qs1-node";
/// The node's default UDP port.
pub const DEFAULT_PORT: u16 = 47810;
/// The protocol version this build speaks.
pub const VERSION: u8 = 2;
/// The oldest version a node still serves (stage N2 devices): no probe port and no relay.
pub const MIN_VERSION: u8 = 1;
/// The node's default probe port: the default port plus one.
pub const DEFAULT_PROBE_PORT: u16 = DEFAULT_PORT + 1;
/// Shortest envelope: tag, nonce, length and the smallest ciphertext ([`crate::signal`]).
pub const MIN_ENVELOPE: usize = TAG_LEN + 12 + 2 + 17;
/// Longest envelope the node passes on.
pub const MAX_ENVELOPE: usize = 1024;
/// Longest control frame body.
pub const MAX_FRAME_BODY: usize = MAX_ENVELOPE;
/// Longest relayed packet: above the 1452 bytes to which QUIC's path MTU discovery goes by
/// default, so that it never needs to go lower.
pub const MAX_RELAY_PACKET: usize = 1500;
/// Longest relay frame body: a channel number and a packet.
pub const MAX_RELAY_BODY: usize = 4 + MAX_RELAY_PACKET;

/// A mailbox ID.
pub type Mailbox = [u8; TAG_LEN];
/// A relay slot: a random ID under which a device can be reached through the relay.
pub type Slot = [u8; 32];

const HELLO: u8 = 0x01;
const CLAIM: u8 = 0x02;
const RELEASE: u8 = 0x03;
const POST: u8 = 0x04;
const LISTEN: u8 = 0x05;
const OPEN: u8 = 0x06;
const CLOSE: u8 = 0x07;
const WELCOME: u8 = 0x81;
const DELIVER: u8 = 0x82;
const CLAIMED: u8 = 0x83;
const OBSERVED: u8 = 0x84;
const LISTENING: u8 = 0x85;
const OPENED: u8 = 0x86;
const CLOSED: u8 = 0x87;
const RELAY_DATA: u8 = 0x20;
const RELAY_START: u8 = 0x21;

/// A frame from a device to the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToNode {
    /// The first frame.
    Hello {
        /// [`VERSION`].
        version: u8,
    },
    /// Deliver envelopes for `mailbox` on this connection. The first claim binds the mailbox to
    /// its token; later claims must present the same token.
    Claim {
        /// The mailbox.
        mailbox: Mailbox,
        /// The token that claims it.
        token: [u8; 32],
    },
    /// Stop delivering envelopes for `mailbox` on this connection.
    Release {
        /// The mailbox.
        mailbox: Mailbox,
    },
    /// Pass `envelope` on to the mailbox its tag names.
    Post {
        /// A sealed signaling envelope.
        envelope: Vec<u8>,
    },
    /// Hold `slot`: channels opened to it come to this connection. The first listen binds the
    /// slot to its token; later ones must present the same token. Version 2.
    Listen {
        /// The slot.
        slot: Slot,
        /// The token that holds it.
        token: [u8; 32],
    },
    /// Open a relay channel to whoever holds `slot`. Answered by [`FromNode::Opened`] with the
    /// same `request`. Version 2.
    Open {
        /// Chosen by the device, to match the answer.
        request: u32,
        /// The slot.
        slot: Slot,
    },
    /// Close relay channel `channel`. Version 2.
    Close {
        /// This connection's number for the channel.
        channel: u32,
    },
}

/// The answer to [`ToNode::Listen`] and [`ToNode::Open`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayStatus {
    /// Done.
    Ok,
    /// Listen: the slot is bound to another token.
    Taken,
    /// Open: nobody holds the slot now.
    Absent,
    /// This connection, or the node, has as many slots or channels as it allows.
    Limit,
    /// This node does not relay.
    Off,
}

impl RelayStatus {
    fn byte(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Taken => 1,
            Self::Absent => 2,
            Self::Limit => 3,
            Self::Off => 4,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::Ok,
            1 => Self::Taken,
            2 => Self::Absent,
            3 => Self::Limit,
            4 => Self::Off,
            _ => return None,
        })
    }
}

/// What a node offers beyond mailboxes, in its [`FromNode::Welcome`] (version 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Offers {
    /// The UDP port of the node's second listener, on the same IP address; 0: none.
    pub probe_port: u16,
    /// Whether the node relays.
    pub relay: bool,
}

/// The answer to a [`ToNode::Claim`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimStatus {
    /// Envelopes for the mailbox now come to this connection.
    Ok,
    /// The mailbox is bound to another token.
    Taken,
    /// This connection, or the node, holds as many mailboxes as it allows.
    Limit,
}

/// A frame from the node to a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromNode {
    /// The answer to [`ToNode::Hello`].
    Welcome {
        /// The version the device said hello with, which the node speaks from now on.
        version: u8,
        /// The device's address as the node sees it.
        observed: SocketAddr,
        /// What else the node offers. Always the default for version 1, which does not carry it.
        offers: Offers,
    },
    /// An envelope for a mailbox this connection claimed.
    Deliver {
        /// The envelope, as posted.
        envelope: Vec<u8>,
    },
    /// The answer to a [`ToNode::Claim`].
    Claimed {
        /// The mailbox.
        mailbox: Mailbox,
        /// What happened.
        status: ClaimStatus,
    },
    /// The device's address as the node sees it changed (the connection migrated).
    Observed {
        /// The new address.
        observed: SocketAddr,
    },
    /// The answer to [`ToNode::Listen`].
    Listening {
        /// The slot.
        slot: Slot,
        /// What happened.
        status: RelayStatus,
    },
    /// The answer to [`ToNode::Open`].
    Opened {
        /// The device's request number.
        request: u32,
        /// This connection's number for the new channel; 0 unless `status` is
        /// [`RelayStatus::Ok`].
        channel: u32,
        /// What happened.
        status: RelayStatus,
    },
    /// The other end closed relay channel `channel`, or its device left.
    Closed {
        /// This connection's number for the channel.
        channel: u32,
    },
}

/// A frame on the relay stream (version 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayFrame {
    /// The first frame of the stream, from the device.
    Start,
    /// A packet on relay channel `channel`, either way. From a device, the packet goes to the
    /// other end of the channel; from the node, it came from there.
    Data {
        /// The receiving or sending connection's number for the channel.
        channel: u32,
        /// One QUIC packet, 1 to [`MAX_RELAY_PACKET`] bytes.
        packet: Vec<u8>,
    },
}

fn frame(ty: u8, body: &[u8]) -> Result<Vec<u8>, NetError> {
    frame_max(ty, body, MAX_FRAME_BODY)
}

fn frame_max(ty: u8, body: &[u8], max: usize) -> Result<Vec<u8>, NetError> {
    if body.len() > max {
        return Err(NetError::Protocol("node frame too large"));
    }
    let len = u16::try_from(body.len()).map_err(|_| NetError::Protocol("node frame too large"))?;
    let mut out = Vec::with_capacity(3 + body.len());
    out.push(ty);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn check_envelope(envelope: &[u8]) -> Result<(), NetError> {
    if (MIN_ENVELOPE..=MAX_ENVELOPE).contains(&envelope.len()) {
        Ok(())
    } else {
        Err(NetError::Protocol("envelope size"))
    }
}

impl ToNode {
    /// The frame's bytes.
    ///
    /// # Errors
    /// [`NetError::Protocol`] for an envelope outside [`MIN_ENVELOPE`]..=[`MAX_ENVELOPE`].
    pub fn encode(&self) -> Result<Vec<u8>, NetError> {
        match self {
            Self::Hello { version } => frame(HELLO, &[*version]),
            Self::Claim { mailbox, token } => frame(CLAIM, &[&mailbox[..], &token[..]].concat()),
            Self::Release { mailbox } => frame(RELEASE, mailbox),
            Self::Post { envelope } => {
                check_envelope(envelope)?;
                frame(POST, envelope)
            }
            Self::Listen { slot, token } => frame(LISTEN, &[&slot[..], &token[..]].concat()),
            Self::Open { request, slot } => frame(OPEN, &[&request.to_be_bytes()[..], &slot[..]].concat()),
            Self::Close { channel } => frame(CLOSE, &channel.to_be_bytes()),
        }
    }

    /// Parses a frame's type and body.
    ///
    /// # Errors
    /// [`NetError::Protocol`] for an unknown type or a malformed body.
    pub fn decode(ty: u8, body: &[u8]) -> Result<Self, NetError> {
        let bad = |_| NetError::Protocol("malformed node frame");
        let mut r = Reader::new(body);
        let f = match ty {
            HELLO => Self::Hello { version: r.u8().map_err(bad)? },
            CLAIM => Self::Claim { mailbox: r.fixed().map_err(bad)?, token: r.fixed().map_err(bad)? },
            RELEASE => Self::Release { mailbox: r.fixed().map_err(bad)? },
            POST => {
                check_envelope(body)?;
                return Ok(Self::Post { envelope: body.to_vec() });
            }
            LISTEN => Self::Listen { slot: r.fixed().map_err(bad)?, token: r.fixed().map_err(bad)? },
            OPEN => Self::Open { request: r.u32().map_err(bad)?, slot: r.fixed().map_err(bad)? },
            CLOSE => Self::Close { channel: r.u32().map_err(bad)? },
            _ => return Err(NetError::Protocol("unknown node frame")),
        };
        r.finish().map_err(bad)?;
        Ok(f)
    }
}

impl FromNode {
    /// The frame's bytes.
    ///
    /// # Errors
    /// [`NetError::Protocol`] for an envelope outside [`MIN_ENVELOPE`]..=[`MAX_ENVELOPE`].
    pub fn encode(&self) -> Result<Vec<u8>, NetError> {
        match self {
            Self::Welcome { version, observed, offers } => {
                let mut w = Writer::new();
                w.u8(*version);
                write_address(&mut w, *observed);
                if *version >= 2 {
                    w.u16(offers.probe_port).u8(u8::from(offers.relay));
                } else if *offers != Offers::default() {
                    return Err(NetError::Protocol("version 1 has no offers"));
                }
                frame(WELCOME, &w.into_bytes())
            }
            Self::Deliver { envelope } => {
                check_envelope(envelope)?;
                frame(DELIVER, envelope)
            }
            Self::Claimed { mailbox, status } => {
                let s = match status {
                    ClaimStatus::Ok => 0,
                    ClaimStatus::Taken => 1,
                    ClaimStatus::Limit => 2,
                };
                frame(CLAIMED, &[&mailbox[..], &[s]].concat())
            }
            Self::Observed { observed } => {
                let mut w = Writer::new();
                write_address(&mut w, *observed);
                frame(OBSERVED, &w.into_bytes())
            }
            Self::Listening { slot, status } => frame(LISTENING, &[&slot[..], &[status.byte()]].concat()),
            Self::Opened { request, channel, status } => {
                if (*status == RelayStatus::Ok) == (*channel == 0) {
                    return Err(NetError::Protocol("a channel exactly when opened"));
                }
                let mut w = Writer::new();
                w.u32(*request).u32(*channel).u8(status.byte());
                frame(OPENED, &w.into_bytes())
            }
            Self::Closed { channel } => frame(CLOSED, &channel.to_be_bytes()),
        }
    }

    /// Parses a frame's type and body.
    ///
    /// # Errors
    /// [`NetError::Protocol`] for an unknown type or a malformed body.
    pub fn decode(ty: u8, body: &[u8]) -> Result<Self, NetError> {
        let bad = |_: WireError| NetError::Protocol("malformed node frame");
        let mut r = Reader::new(body);
        let f = match ty {
            WELCOME => {
                let version = r.u8().map_err(bad)?;
                let observed = read_address(&mut r).map_err(bad)?;
                let offers = match version {
                    0 => return Err(NetError::Protocol("malformed node frame")),
                    1 => Offers::default(),
                    _ => {
                        let probe_port = r.u16().map_err(bad)?;
                        let relay = match r.u8().map_err(bad)? {
                            0 => false,
                            1 => true,
                            _ => return Err(NetError::Protocol("malformed node frame")),
                        };
                        Offers { probe_port, relay }
                    }
                };
                Self::Welcome { version, observed, offers }
            }
            DELIVER => {
                check_envelope(body)?;
                return Ok(Self::Deliver { envelope: body.to_vec() });
            }
            CLAIMED => {
                let mailbox = r.fixed().map_err(bad)?;
                let status = match r.u8().map_err(bad)? {
                    0 => ClaimStatus::Ok,
                    1 => ClaimStatus::Taken,
                    2 => ClaimStatus::Limit,
                    _ => return Err(NetError::Protocol("malformed node frame")),
                };
                Self::Claimed { mailbox, status }
            }
            OBSERVED => Self::Observed { observed: read_address(&mut r).map_err(bad)? },
            LISTENING => {
                let slot = r.fixed().map_err(bad)?;
                let status =
                    RelayStatus::from_byte(r.u8().map_err(bad)?).ok_or(NetError::Protocol("malformed node frame"))?;
                Self::Listening { slot, status }
            }
            OPENED => {
                let request = r.u32().map_err(bad)?;
                let channel = r.u32().map_err(bad)?;
                let status =
                    RelayStatus::from_byte(r.u8().map_err(bad)?).ok_or(NetError::Protocol("malformed node frame"))?;
                if (status == RelayStatus::Ok) == (channel == 0) {
                    return Err(NetError::Protocol("malformed node frame"));
                }
                Self::Opened { request, channel, status }
            }
            CLOSED => Self::Closed { channel: r.u32().map_err(bad)? },
            _ => return Err(NetError::Protocol("unknown node frame")),
        };
        r.finish().map_err(bad)?;
        Ok(f)
    }
}

impl RelayFrame {
    /// The frame's bytes.
    ///
    /// # Errors
    /// [`NetError::Protocol`] for an empty packet or one longer than [`MAX_RELAY_PACKET`].
    pub fn encode(&self) -> Result<Vec<u8>, NetError> {
        match self {
            Self::Start => frame(RELAY_START, &[]),
            Self::Data { channel, packet } => {
                if packet.is_empty() || packet.len() > MAX_RELAY_PACKET {
                    return Err(NetError::Protocol("relayed packet size"));
                }
                frame_max(RELAY_DATA, &[&channel.to_be_bytes()[..], packet].concat(), MAX_RELAY_BODY)
            }
        }
    }

    /// Parses a frame's type and body.
    ///
    /// # Errors
    /// [`NetError::Protocol`] for an unknown type or a malformed body.
    pub fn decode(ty: u8, body: &[u8]) -> Result<Self, NetError> {
        match ty {
            RELAY_START if body.is_empty() => Ok(Self::Start),
            RELAY_DATA => {
                let (channel, packet) =
                    body.split_first_chunk::<4>().ok_or(NetError::Protocol("malformed relay frame"))?;
                if packet.is_empty() || packet.len() > MAX_RELAY_PACKET {
                    return Err(NetError::Protocol("relayed packet size"));
                }
                Ok(Self::Data { channel: u32::from_be_bytes(*channel), packet: packet.to_vec() })
            }
            _ => Err(NetError::Protocol("malformed relay frame")),
        }
    }
}

/// Reads one control frame: its type and body. `None` when the other side finished the stream
/// between frames.
///
/// # Errors
/// [`NetError::Protocol`] for a frame cut short or longer than [`MAX_FRAME_BODY`];
/// [`NetError::Io`] if the stream fails.
pub async fn read_frame(recv: &mut RecvStream) -> Result<Option<(u8, Vec<u8>)>, NetError> {
    read_frame_max(recv, MAX_FRAME_BODY).await
}

/// Reads one relay stream frame ([`RelayFrame`]), as [`read_frame`] reads a control frame.
///
/// # Errors
/// As [`read_frame`], for frames longer than [`MAX_RELAY_BODY`].
pub async fn read_relay_frame(recv: &mut RecvStream) -> Result<Option<RelayFrame>, NetError> {
    match read_frame_max(recv, MAX_RELAY_BODY).await? {
        Some((ty, body)) => RelayFrame::decode(ty, &body).map(Some),
        None => Ok(None),
    }
}

async fn read_frame_max(recv: &mut RecvStream, max: usize) -> Result<Option<(u8, Vec<u8>)>, NetError> {
    let mut head = [0u8; 3];
    match recv.read_exact(&mut head).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(quinn::ReadExactError::FinishedEarly(_)) => return Err(NetError::Protocol("node frame cut short")),
        Err(quinn::ReadExactError::ReadError(e)) => return Err(NetError::io(e)),
    }
    let len = usize::from(u16::from_be_bytes([head[1], head[2]]));
    if len > max {
        return Err(NetError::Protocol("node frame too large"));
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body).await.map_err(|e| match e {
        quinn::ReadExactError::FinishedEarly(_) => NetError::Protocol("node frame cut short"),
        quinn::ReadExactError::ReadError(e) => NetError::io(e),
    })?;
    Ok(Some((head[0], body)))
}

/// Writes one encoded frame.
///
/// # Errors
/// [`NetError::Io`] if the stream fails.
pub async fn write_frame(send: &mut SendStream, frame: &[u8]) -> Result<(), NetError> {
    send.write_all(frame).await.map_err(NetError::io)
}

/// Where a coordination node listens, and the SHA-384 fingerprint of its certificate, as people
/// pass it on:
///
/// ```text
/// qsnode://<host>:<port>/<fingerprint, 96 hex digits>
/// host: a DNS name, an IPv4 address, or an IPv6 address in brackets
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAddress {
    /// DNS name or IP address (an IPv6 address without brackets).
    pub host: String,
    /// UDP port.
    pub port: u16,
    /// The certificate fingerprint to pin.
    pub fingerprint: CertFingerprint,
}

const SCHEME: &str = "qsnode://";
/// Longest host name (RFC 1035 §2.3.4).
const MAX_HOST: usize = 253;

fn is_dns_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= MAX_HOST
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl NodeAddress {
    /// Parses `qsnode://host:port/fingerprint`. Leading and trailing spaces are ignored; nothing
    /// else may follow the fingerprint.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let rest = text.trim().strip_prefix(SCHEME)?;
        let (authority, fp) = rest.split_once('/')?;
        let fingerprint: CertFingerprint = hex_decode(fp)?.try_into().ok()?;
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (ip, port) = v6.split_once("]:")?;
            let ip: std::net::Ipv6Addr = ip.parse().ok()?;
            (ip.to_string(), port)
        } else {
            let (host, port) = authority.rsplit_once(':')?;
            if host.contains(':') || !is_dns_name(host) {
                return None;
            }
            (host.to_ascii_lowercase(), port)
        };
        if !port.bytes().all(|b| b.is_ascii_digit()) || port.len() > 5 {
            return None;
        }
        let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
        Some(Self { host, port, fingerprint })
    }

    /// The node's addresses: the host itself if it is an IP address, otherwise what DNS returns
    /// for it (IPv6 first).
    ///
    /// # Errors
    /// [`NetError::Io`] if the name cannot be resolved.
    pub async fn resolve(&self) -> Result<Vec<SocketAddr>, NetError> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        let mut found: Vec<SocketAddr> = tokio::net::lookup_host((self.host.as_str(), self.port))
            .await
            .map_err(|e| NetError::Io(format!("cannot find {}: {e}", self.host)))?
            .map(crate::canonical)
            .collect();
        found.sort_by_key(|a| !a.is_ipv6());
        found.dedup();
        if found.is_empty() {
            return Err(NetError::Io(format!("cannot find {}", self.host)));
        }
        Ok(found)
    }

    /// `host:port`, with an IPv6 address in brackets.
    #[must_use]
    pub fn host_port(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for NodeAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}", self.host_port(), hex(&self.fingerprint))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn env(n: usize) -> Vec<u8> {
        vec![7; n]
    }

    #[test]
    fn frames_round_trip() {
        let to = [
            ToNode::Hello { version: VERSION },
            ToNode::Claim { mailbox: [1; 32], token: [2; 32] },
            ToNode::Release { mailbox: [3; 32] },
            ToNode::Post { envelope: env(MIN_ENVELOPE) },
            ToNode::Post { envelope: env(MAX_ENVELOPE) },
            ToNode::Listen { slot: [5; 32], token: [6; 32] },
            ToNode::Open { request: 7, slot: [5; 32] },
            ToNode::Close { channel: u32::MAX },
        ];
        for f in to {
            let b = f.encode().unwrap();
            assert_eq!(usize::from(u16::from_be_bytes([b[1], b[2]])), b.len() - 3);
            assert_eq!(ToNode::decode(b[0], &b[3..]).unwrap(), f);
        }
        let from = [
            FromNode::Welcome {
                version: VERSION,
                observed: "203.0.113.9:40000".parse().unwrap(),
                offers: Offers { probe_port: 47811, relay: true },
            },
            FromNode::Welcome {
                version: VERSION,
                observed: "[2001:db8::9]:40000".parse().unwrap(),
                offers: Offers::default(),
            },
            FromNode::Welcome { version: 1, observed: "203.0.113.9:1".parse().unwrap(), offers: Offers::default() },
            FromNode::Deliver { envelope: env(100) },
            FromNode::Claimed { mailbox: [4; 32], status: ClaimStatus::Ok },
            FromNode::Claimed { mailbox: [4; 32], status: ClaimStatus::Taken },
            FromNode::Claimed { mailbox: [4; 32], status: ClaimStatus::Limit },
            FromNode::Observed { observed: "198.51.100.1:1".parse().unwrap() },
            FromNode::Listening { slot: [8; 32], status: RelayStatus::Ok },
            FromNode::Listening { slot: [8; 32], status: RelayStatus::Taken },
            FromNode::Opened { request: 9, channel: 1, status: RelayStatus::Ok },
            FromNode::Opened { request: 9, channel: 0, status: RelayStatus::Absent },
            FromNode::Opened { request: 9, channel: 0, status: RelayStatus::Off },
            FromNode::Closed { channel: 3 },
        ];
        for f in from {
            let b = f.encode().unwrap();
            assert_eq!(FromNode::decode(b[0], &b[3..]).unwrap(), f);
        }
        let relay = [
            RelayFrame::Start,
            RelayFrame::Data { channel: 1, packet: vec![0x40] },
            RelayFrame::Data { channel: u32::MAX, packet: env(MAX_RELAY_PACKET) },
        ];
        for f in relay {
            let b = f.encode().unwrap();
            assert_eq!(usize::from(u16::from_be_bytes([b[1], b[2]])), b.len() - 3);
            assert_eq!(RelayFrame::decode(b[0], &b[3..]).unwrap(), f);
        }
    }

    #[test]
    fn bad_relay_frames_are_refused() {
        assert!(RelayFrame::Data { channel: 1, packet: Vec::new() }.encode().is_err());
        assert!(RelayFrame::Data { channel: 1, packet: env(MAX_RELAY_PACKET + 1) }.encode().is_err());
        assert!(RelayFrame::decode(RELAY_DATA, &[0, 0, 0, 1]).is_err(), "no packet");
        assert!(RelayFrame::decode(RELAY_DATA, &[0, 0, 1]).is_err(), "short channel");
        assert!(RelayFrame::decode(RELAY_START, &[0]).is_err(), "a body after start");
        assert!(RelayFrame::decode(POST, &env(100)).is_err(), "a control frame on the relay stream");
        // A channel number exactly when opened.
        assert!(FromNode::Opened { request: 1, channel: 0, status: RelayStatus::Ok }.encode().is_err());
        assert!(FromNode::Opened { request: 1, channel: 2, status: RelayStatus::Limit }.encode().is_err());
        assert!(FromNode::decode(OPENED, &[0, 0, 0, 1, 0, 0, 0, 0, 0]).is_err());
        assert!(FromNode::decode(OPENED, &[0, 0, 0, 1, 0, 0, 0, 5, 3]).is_err());
        assert!(FromNode::decode(OPENED, &[0, 0, 0, 1, 0, 0, 0, 5, 5]).is_err(), "unknown status");
        assert!(FromNode::decode(LISTENING, &[&[0u8; 32][..], &[9]].concat()).is_err(), "unknown status");
        // Version 1 welcomes carry no offers; version 2 ones carry them exactly.
        let v1 = [1u8, 4, 203, 0, 113, 9, 0, 1];
        assert!(FromNode::decode(WELCOME, &v1).is_ok());
        assert!(FromNode::decode(WELCOME, &[&v1[..], &[0, 0, 0]].concat()).is_err(), "offers in version 1");
        let v2 = [2u8, 4, 203, 0, 113, 9, 0, 1];
        assert!(FromNode::decode(WELCOME, &v2).is_err(), "version 2 without offers");
        assert!(FromNode::decode(WELCOME, &[&v2[..], &[0xBA, 0x83, 1]].concat()).is_ok());
        assert!(FromNode::decode(WELCOME, &[&v2[..], &[0xBA, 0x83, 2]].concat()).is_err(), "unknown service bit");
        assert!(FromNode::decode(WELCOME, &[0u8, 4, 203, 0, 113, 9, 0, 1]).is_err(), "version 0");
        let offers = Offers { probe_port: 1, relay: false };
        let observed = "203.0.113.9:1".parse().unwrap();
        assert!(FromNode::Welcome { version: 1, observed, offers }.encode().is_err(), "offers cannot go in version 1");
    }

    #[test]
    fn bad_frames_are_refused() {
        assert!(ToNode::Post { envelope: env(MIN_ENVELOPE - 1) }.encode().is_err());
        assert!(ToNode::Post { envelope: env(MAX_ENVELOPE + 1) }.encode().is_err());
        assert!(ToNode::decode(POST, &env(MAX_ENVELOPE + 1)).is_err());
        assert!(ToNode::decode(CLAIM, &[0; 63]).is_err(), "short claim");
        assert!(ToNode::decode(CLAIM, &[0; 65]).is_err(), "trailing bytes");
        assert!(ToNode::decode(0x7F, &[]).is_err(), "unknown type");
        assert!(ToNode::decode(WELCOME, &[1, 4, 1, 2, 3, 4, 0, 1]).is_err(), "a node frame sent to the node");
        assert!(ToNode::decode(OPEN, &[0; 35]).is_err(), "short open");
        assert!(ToNode::decode(CLOSE, &[0; 5]).is_err(), "trailing bytes");
        assert!(FromNode::decode(CLAIMED, &[&[0u8; 32][..], &[3]].concat()).is_err(), "unknown status");
        assert!(FromNode::decode(WELCOME, &[1, 5, 1, 2, 3, 4, 0, 1]).is_err(), "unknown family");
    }

    #[test]
    fn node_addresses() {
        let fp = "ab".repeat(48);
        let a = NodeAddress::parse(&format!("  qsnode://Node.Example.org:47810/{fp} ")).unwrap();
        assert_eq!((a.host.as_str(), a.port, a.fingerprint), ("node.example.org", 47810, [0xAB; 48]));
        assert_eq!(a.to_string(), format!("qsnode://node.example.org:47810/{fp}"));
        assert_eq!(NodeAddress::parse(&a.to_string()).unwrap(), a);

        let v6 = NodeAddress::parse(&format!("qsnode://[2001:db8::1]:9/{}", "AB".repeat(48))).unwrap();
        assert_eq!(v6.host, "2001:db8::1");
        assert_eq!(v6.host_port(), "[2001:db8::1]:9");
        assert_eq!(NodeAddress::parse(&v6.to_string()).unwrap(), v6);
        let v4 = NodeAddress::parse(&format!("qsnode://203.0.113.5:47810/{fp}")).unwrap();
        assert_eq!(v4.host, "203.0.113.5");

        for bad in [
            format!("qsnode://node.example.org/{fp}"),
            format!("qsnode://node.example.org:0/{fp}"),
            format!("qsnode://node.example.org:65536/{fp}"),
            format!("qsnode://node.example.org:+1/{fp}"),
            format!("qsnode://user@node.example.org:47810/{fp}"),
            format!("qsnode://node.example.org:47810/{fp}/extra"),
            format!("qsnode://node.example.org:47810/{}", "ab".repeat(47)),
            format!("qsnode://-bad.example.org:47810/{fp}"),
            format!("qsnode://2001:db8::1:47810/{fp}"),
            format!("https://node.example.org:47810/{fp}"),
            format!("qsnode://[zz::1]:47810/{fp}"),
        ] {
            assert!(NodeAddress::parse(&bad).is_none(), "{bad}");
        }
    }

    #[tokio::test]
    async fn ip_hosts_resolve_without_dns() {
        let a = NodeAddress::parse(&format!("qsnode://127.0.0.1:47810/{}", "00".repeat(48))).unwrap();
        assert_eq!(a.resolve().await.unwrap(), vec!["127.0.0.1:47810".parse().unwrap()]);
    }
}
