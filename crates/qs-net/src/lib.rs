//! QuantumShield transport (layer L0, QS-DOC-03 §3) and signaling (§6), as specified in
//! QS-DOC-05.
//!
//! * [`tls`]: TLS 1.3 for QUIC with the hybrid X25519MLKEM768 group only, an ephemeral ECDSA
//!   certificate per process, and certificate pinning by SHA-384 fingerprint.
//! * [`quic`]: the QUIC endpoint (quinn), the two QSH streams, the connection preamble and the
//!   exporter channel binding (`EXPORTER-QuantumShield-v1`).
//! * [`signal`]: the end-to-end signaling envelope sealed with pairwise keys `K_dir`.
//! * [`lan`]: presence beacons on the local network, sealed the same way.
//! * [`invite`]: the inviter's addresses and certificate pin, carried in invitations.
//! * [`node`]: the coordination node protocol, which passes envelopes between devices on
//!   different networks, and relays packets between devices that cannot reach each other.
//! * [`relay`]: a socket for a second QUIC endpoint whose packets travel through a carrier: the
//!   node's relay, or a line to a device on another network (the `qs-line` crate).
//!
//! The endpoint listens on IPv6 and IPv4 through one dual-stack socket where the system allows
//! it (QS-DOC-05 §2). Such a socket reports IPv4 peers as IPv4-mapped IPv6 addresses;
//! [`canonical`] writes them as IPv4 again.
//!
//! **L0 adds defence in depth, not the security claims.** QSH (L1) authenticates both devices
//! and binds itself to the QUIC connection through the exporter, so an attacker who terminates
//! QUIC on both sides (with any certificate) is detected by QSH.

pub mod admission;
pub mod invite;
pub mod lan;
pub mod node;
pub mod quic;
pub mod relay;
pub mod signal;
pub mod tls;

use core::fmt;

/// A transport error. Never carries secrets.
#[derive(Debug)]
pub enum NetError {
    /// TLS or certificate setup failed.
    Tls(String),
    /// A socket, QUIC or I/O error.
    Io(String),
    /// The peer broke the connection protocol (QS-DOC-05).
    Protocol(&'static str),
    /// A signaling envelope did not open under any known key, or was replayed or stale.
    Signal(&'static str),
    /// A cryptographic operation failed.
    Crypto,
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(e) => write!(f, "TLS setup: {e}"),
            Self::Io(e) => write!(f, "network: {e}"),
            Self::Protocol(e) => write!(f, "connection protocol: {e}"),
            Self::Signal(e) => write!(f, "signaling: {e}"),
            Self::Crypto => f.write_str("cryptographic failure"),
        }
    }
}

impl std::error::Error for NetError {}

impl NetError {
    pub(crate) fn io(e: impl fmt::Display) -> Self {
        Self::Io(e.to_string())
    }
}

/// A 32-byte device identifier (QS-DOC-03 §4.1).
pub type DeviceId = [u8; 32];

/// `addr` with an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, the way a dual-stack socket
/// reports IPv4 peers) written as plain IPv4. Any other address, IPv6 zone included, is returned
/// unchanged.
#[must_use]
pub fn canonical(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    match addr {
        std::net::SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => std::net::SocketAddr::from((v4, v6.port())),
            None => addr,
        },
        std::net::SocketAddr::V4(_) => addr,
    }
}

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
