//! LAN presence (QS-DOC-05 §5): how paired devices find each other on the local network
//! without a server.
//!
//! Every few seconds a device sends, for each paired device, one UDP datagram to the multicast
//! group [`PRESENCE_GROUP`]:[`PRESENCE_PORT`]:
//!
//! ```text
//! "QS1P" ‖ SignalEnvelope{ tag = lan_tag(K_dir(me→peer), minute), Presence{ port, cert_fp } }
//! ```
//!
//! A receiver computes the tags it expects (each paired device, current and previous signaling
//! key, this minute ± 1) and opens only envelopes with a matching tag. Observers on the network
//! see random-looking tags that change every minute; they learn that some QuantumShield devices
//! are present and how many pairings each has, not which devices they are.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

use crate::NetError;

/// UDP port for presence beacons.
pub const PRESENCE_PORT: u16 = 47802;
/// Multicast group for presence beacons (organization-local scope, RFC 2365).
pub const PRESENCE_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 81, 49);
/// How often each device announces itself.
pub const BEACON_INTERVAL: Duration = Duration::from_secs(3);
/// Largest datagram accepted.
pub const MAX_DATAGRAM: usize = 1200;

const MAGIC: &[u8; 4] = b"QS1P";

/// The minute number used in LAN tags.
#[must_use]
pub fn minute(now_ms: u64) -> u64 {
    now_ms / 60_000
}

/// A socket that sends and receives presence beacons.
pub struct PresenceSocket {
    sock: tokio::net::UdpSocket,
    dest: Vec<SocketAddr>,
}

impl PresenceSocket {
    /// Joins the presence group on `port` (shared with other processes on the same host).
    /// Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// [`NetError::Io`] if the socket cannot be set up (for example, no multicast route).
    pub fn bind(port: u16) -> Result<Self, NetError> {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(NetError::io)?;
        s.set_reuse_address(true).map_err(NetError::io)?;
        #[cfg(unix)]
        s.set_reuse_port(true).map_err(NetError::io)?;
        s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into()).map_err(NetError::io)?;
        s.join_multicast_v4(&PRESENCE_GROUP, &Ipv4Addr::UNSPECIFIED).map_err(NetError::io)?;
        s.set_multicast_loop_v4(true).map_err(NetError::io)?;
        s.set_multicast_ttl_v4(1).map_err(NetError::io)?;
        s.set_nonblocking(true).map_err(NetError::io)?;
        let sock = tokio::net::UdpSocket::from_std(s.into()).map_err(NetError::io)?;
        Ok(Self { sock, dest: vec![SocketAddr::V4(SocketAddrV4::new(PRESENCE_GROUP, port))] })
    }

    /// A presence socket without multicast: bound to `local`, sending each beacon to every
    /// address in `targets`. For networks that filter multicast, and for tests.
    ///
    /// # Errors
    /// [`NetError::Io`] if the socket cannot be bound.
    pub fn bind_unicast(local: SocketAddr, targets: Vec<SocketAddr>) -> Result<Self, NetError> {
        let std = std::net::UdpSocket::bind(local).map_err(NetError::io)?;
        std.set_nonblocking(true).map_err(NetError::io)?;
        let sock = tokio::net::UdpSocket::from_std(std).map_err(NetError::io)?;
        Ok(Self { sock, dest: targets })
    }

    /// Sends one beacon carrying `envelope`.
    ///
    /// # Errors
    /// [`NetError::Io`] on send failure.
    pub async fn send(&self, envelope: &[u8]) -> Result<(), NetError> {
        let mut d = Vec::with_capacity(MAGIC.len() + envelope.len());
        d.extend_from_slice(MAGIC);
        d.extend_from_slice(envelope);
        if d.len() > MAX_DATAGRAM {
            return Err(NetError::Protocol("beacon too large"));
        }
        let mut result = Ok(());
        for dest in &self.dest {
            if let Err(e) = self.sock.send_to(&d, dest).await {
                result = Err(NetError::io(e));
            }
        }
        result
    }

    /// The next beacon: its envelope and the address it came from. Other datagrams are skipped.
    ///
    /// # Errors
    /// [`NetError::Io`] on socket failure.
    pub async fn recv(&self) -> Result<(Vec<u8>, SocketAddr), NetError> {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            let (n, from) = self.sock.recv_from(&mut buf).await.map_err(NetError::io)?;
            if let Some(env) = buf[..n].strip_prefix(MAGIC.as_slice()) {
                return Ok((env.to_vec(), from));
            }
        }
    }
}
