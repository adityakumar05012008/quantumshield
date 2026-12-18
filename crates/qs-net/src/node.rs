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
//! stream; frames go both ways on it:
//!
//! ```text
//! frame: uint8 type ‖ uint16 length ‖ body
//!
//! device → node   0x01 Hello    { uint8 version; }               first, once
//!                 0x02 Claim    { opaque mailbox[32]; opaque token[32]; }
//!                 0x03 Release  { opaque mailbox[32]; }
//!                 0x04 Post     { opaque envelope<63..1024>; }   the first 32 bytes name the mailbox
//! node → device   0x81 Welcome  { uint8 version; Address observed; }
//!                 0x82 Deliver  { opaque envelope<63..1024>; }
//!                 0x83 Claimed  { opaque mailbox[32]; uint8 status; }  0 ok, 1 taken, 2 limit
//!                 0x84 Observed { Address observed; }            the device's address changed
//! Address: uint8 family (4 | 6) ‖ opaque ip[4 | 16] ‖ uint16 port
//! ```
//!
//! `observed` is the device's address as the node sees it. Behind a NAT that is the public
//! address and port the NAT gave this device's socket. A node can lie about it; the worst that
//! does is send the device's peers to a wrong address, where the certificate pin and QSH stop
//! any session (QS-DOC-05 §9.4).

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
/// Protocol version.
pub const VERSION: u8 = 1;
/// Shortest envelope: tag, nonce, length and the smallest ciphertext ([`crate::signal`]).
pub const MIN_ENVELOPE: usize = TAG_LEN + 12 + 2 + 17;
/// Longest envelope the node passes on.
pub const MAX_ENVELOPE: usize = 1024;
/// Longest frame body.
pub const MAX_FRAME_BODY: usize = MAX_ENVELOPE;

/// A mailbox ID.
pub type Mailbox = [u8; TAG_LEN];

const HELLO: u8 = 0x01;
const CLAIM: u8 = 0x02;
const RELEASE: u8 = 0x03;
const POST: u8 = 0x04;
const WELCOME: u8 = 0x81;
const DELIVER: u8 = 0x82;
const CLAIMED: u8 = 0x83;
const OBSERVED: u8 = 0x84;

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
        /// [`VERSION`].
        version: u8,
        /// The device's address as the node sees it.
        observed: SocketAddr,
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
}

fn frame(ty: u8, body: &[u8]) -> Result<Vec<u8>, NetError> {
    if body.len() > MAX_FRAME_BODY {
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
            Self::Welcome { version, observed } => {
                let mut w = Writer::new();
                w.u8(*version);
                write_address(&mut w, *observed);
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
            WELCOME => Self::Welcome { version: r.u8().map_err(bad)?, observed: read_address(&mut r).map_err(bad)? },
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
            _ => return Err(NetError::Protocol("unknown node frame")),
        };
        r.finish().map_err(bad)?;
        Ok(f)
    }
}

/// Reads one frame: its type and body. `None` when the other side finished the stream between
/// frames.
///
/// # Errors
/// [`NetError::Protocol`] for a frame cut short or longer than [`MAX_FRAME_BODY`];
/// [`NetError::Io`] if the stream fails.
pub async fn read_frame(recv: &mut RecvStream) -> Result<Option<(u8, Vec<u8>)>, NetError> {
    let mut head = [0u8; 3];
    match recv.read_exact(&mut head).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(quinn::ReadExactError::FinishedEarly(_)) => return Err(NetError::Protocol("node frame cut short")),
        Err(quinn::ReadExactError::ReadError(e)) => return Err(NetError::io(e)),
    }
    let len = usize::from(u16::from_be_bytes([head[1], head[2]]));
    if len > MAX_FRAME_BODY {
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
        ];
        for f in to {
            let b = f.encode().unwrap();
            assert_eq!(usize::from(u16::from_be_bytes([b[1], b[2]])), b.len() - 3);
            assert_eq!(ToNode::decode(b[0], &b[3..]).unwrap(), f);
        }
        let from = [
            FromNode::Welcome { version: VERSION, observed: "203.0.113.9:40000".parse().unwrap() },
            FromNode::Welcome { version: VERSION, observed: "[2001:db8::9]:40000".parse().unwrap() },
            FromNode::Deliver { envelope: env(100) },
            FromNode::Claimed { mailbox: [4; 32], status: ClaimStatus::Ok },
            FromNode::Claimed { mailbox: [4; 32], status: ClaimStatus::Taken },
            FromNode::Claimed { mailbox: [4; 32], status: ClaimStatus::Limit },
            FromNode::Observed { observed: "198.51.100.1:1".parse().unwrap() },
        ];
        for f in from {
            let b = f.encode().unwrap();
            assert_eq!(FromNode::decode(b[0], &b[3..]).unwrap(), f);
        }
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
