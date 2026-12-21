//! LAN presence (QS-DOC-05 §5): how paired devices find each other on the local network
//! without a server.
//!
//! Every few seconds a device sends, for each paired device, one UDP datagram to the IPv4
//! multicast group [`PRESENCE_GROUP`] and one to the IPv6 group [`PRESENCE_GROUP_V6`] on each
//! of its network interfaces, port [`PRESENCE_PORT`]:
//!
//! ```text
//! "QS1P" ‖ SignalEnvelope{ tag = lan_tag(K_dir(me→peer), minute), Presence{ port, cert_fp } }
//! ```
//!
//! A receiver computes the tags it expects (each paired device, current and previous signaling
//! key, this minute ± 1) and opens only envelopes with a matching tag. Observers on the network
//! see random-looking tags that change every minute; they learn that some QuantumShield devices
//! are present and how many pairings each has, not which devices they are.
//!
//! The IPv6 beacons find devices on IPv6-only networks too. They arrive from the sender's
//! link-local address, with the zone of the interface they came in on, which is an address the
//! receiver can connect to straight away.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, Type};

use crate::NetError;

/// UDP port for presence beacons.
pub const PRESENCE_PORT: u16 = 47802;
/// Multicast group for presence beacons over IPv4 (organization-local scope, RFC 2365).
pub const PRESENCE_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 81, 49);
/// Multicast group for presence beacons over IPv6: link-local scope, marked transient
/// (`ff12::/16`, RFC 4291 §2.7), so it is not one that IANA assigns. Its last 16 bits are those
/// of [`PRESENCE_GROUP`].
pub const PRESENCE_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff12, 0, 0, 0, 0, 0, 0, 0x5131);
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

/// A socket and where its beacons go.
struct Channel {
    sock: tokio::net::UdpSocket,
    dest: Vec<SocketAddr>,
}

/// The IPv6 group, joined on (and sent to through) each interface in `ifaces`.
struct Multicast6 {
    sock: tokio::net::UdpSocket,
    port: u16,
    ifaces: Mutex<Vec<u32>>,
}

/// The sockets that send and receive presence beacons: IPv4 multicast and IPv6 link-local
/// multicast, or one socket that sends to listed addresses.
pub struct PresenceSocket {
    main: Option<Channel>,
    v6: Option<Multicast6>,
}

impl PresenceSocket {
    /// Joins the IPv4 presence group on `port` and, with `ipv6`, opens the IPv6 one, which is
    /// joined on the interfaces given to [`PresenceSocket::set_ipv6_interfaces`]. One of the two
    /// may be missing (an IPv6-only network has no IPv4 multicast). The sockets are shared with
    /// other processes on the same host. Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// [`NetError::Io`] if neither can be set up (for example, no multicast route).
    pub fn bind(port: u16, ipv6: bool) -> Result<Self, NetError> {
        let v6 = if ipv6 { bind_v6(port).ok() } else { None };
        let v6 = v6.map(|sock| Multicast6 { sock, port, ifaces: Mutex::new(Vec::new()) });
        let main = match bind_v4(port) {
            Ok(sock) => Some(Channel { sock, dest: vec![SocketAddr::V4(SocketAddrV4::new(PRESENCE_GROUP, port))] }),
            Err(e) if v6.is_none() => return Err(e),
            Err(_) => None,
        };
        Ok(Self { main, v6 })
    }

    /// A presence socket without multicast: bound to `local`, sending each beacon to every
    /// address in `targets`. For networks that filter multicast, and for tests. Bound to the
    /// IPv6 wildcard address it is dual-stack, so `targets` may mix IPv4 and IPv6.
    ///
    /// # Errors
    /// [`NetError::Io`] if the socket cannot be bound.
    pub fn bind_unicast(local: SocketAddr, targets: Vec<SocketAddr>) -> Result<Self, NetError> {
        let s = Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP)).map_err(NetError::io)?;
        if let SocketAddr::V6(v6) = local
            && v6.ip().is_unspecified()
        {
            s.set_only_v6(false).map_err(NetError::io)?;
        }
        s.bind(&local.into()).map_err(NetError::io)?;
        s.set_nonblocking(true).map_err(NetError::io)?;
        let sock = tokio::net::UdpSocket::from_std(s.into()).map_err(NetError::io)?;
        // An IPv6 socket reaches IPv4 addresses only in their IPv4-mapped form.
        let dest = if local.is_ipv6() { targets.into_iter().map(mapped).collect() } else { targets };
        Ok(Self { main: Some(Channel { sock, dest }), v6: None })
    }

    /// Joins the IPv6 group on these interfaces (by index) and leaves it on any others; beacons
    /// go out through each of them. Call it again whenever the interfaces may have changed. An
    /// interface that cannot join (no multicast) is tried again on the next call. Does nothing
    /// without IPv6 multicast.
    pub fn set_ipv6_interfaces(&self, wanted: &[u32]) {
        let Some(m) = &self.v6 else { return };
        let sock = SockRef::from(&m.sock);
        let mut joined = m.ifaces.lock().unwrap_or_else(PoisonError::into_inner);
        joined.retain(|i| {
            let keep = wanted.contains(i);
            if !keep {
                let _ = sock.leave_multicast_v6(&PRESENCE_GROUP_V6, *i);
            }
            keep
        });
        for &i in wanted {
            if joined.contains(&i) {
                continue;
            }
            match sock.join_multicast_v6(&PRESENCE_GROUP_V6, i) {
                // Already a member: joined before the interface went away and came back.
                Ok(()) => joined.push(i),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => joined.push(i),
                Err(_) => {}
            }
        }
    }

    /// Whether beacons can go out over IPv6 multicast.
    #[must_use]
    pub fn has_ipv6(&self) -> bool {
        self.v6.is_some()
    }

    /// How many copies [`PresenceSocket::send`] sends, one for each destination: the IPv4 group,
    /// each unicast target and each IPv6 interface.
    #[must_use]
    pub fn copies(&self) -> usize {
        let main = self.main.as_ref().map_or(0, |c| c.dest.len());
        let v6 = self.v6.as_ref().map_or(0, |m| m.ifaces.lock().unwrap_or_else(PoisonError::into_inner).len());
        main + v6
    }

    /// Sends one beacon everywhere it goes. Each copy carries its own envelope from `seal`: a
    /// receiver drops an envelope it has seen before as a replay, so copies that shared one
    /// would teach it only the address of whichever copy arrived first.
    ///
    /// # Errors
    /// [`NetError::Io`] when not one copy could be sent; [`NetError::Protocol`] if a beacon is
    /// too large; any error from `seal`.
    pub async fn send(&self, mut seal: impl FnMut() -> Result<Vec<u8>, NetError>) -> Result<(), NetError> {
        let (mut sent, mut failed) = (false, None);
        if let Some(c) = &self.main {
            for dest in &c.dest {
                match c.sock.send_to(&beacon(seal()?)?, dest).await {
                    Ok(_) => sent = true,
                    Err(e) => failed = Some(NetError::io(e)),
                }
            }
        }
        if let Some(m) = &self.v6 {
            let ifaces = m.ifaces.lock().unwrap_or_else(PoisonError::into_inner).clone();
            for i in ifaces {
                let d = beacon(seal()?)?;
                // The zone of a link-local destination picks the interface; so does
                // IPV6_MULTICAST_IF, which some systems look at instead.
                let _ = SockRef::from(&m.sock).set_multicast_if_v6(i);
                match m.sock.send_to(&d, SocketAddrV6::new(PRESENCE_GROUP_V6, m.port, 0, i)).await {
                    Ok(_) => sent = true,
                    Err(e) => failed = Some(NetError::io(e)),
                }
            }
        }
        match failed {
            Some(e) if !sent => Err(e),
            _ => Ok(()),
        }
    }

    /// Sends one beacon to each of `targets` as well, from the IPv4 socket (or the one socket of
    /// [`PresenceSocket::bind_unicast`]), each copy with its own envelope from `seal` as in
    /// [`PresenceSocket::send`]: for devices that multicast does not reach, such as those across
    /// a mesh VPN. A target that socket cannot reach (IPv6 from an IPv4 socket) is skipped.
    ///
    /// # Errors
    /// [`NetError::Io`] when there are targets and not one copy could be sent;
    /// [`NetError::Protocol`] if a beacon is too large; any error from `seal`.
    pub async fn send_to(
        &self,
        targets: &[SocketAddr],
        mut seal: impl FnMut() -> Result<Vec<u8>, NetError>,
    ) -> Result<(), NetError> {
        if targets.is_empty() {
            return Ok(());
        }
        let Some(c) = &self.main else { return Err(NetError::Io("no IPv4 presence socket".into())) };
        let v6 = c.sock.local_addr().map_err(NetError::io)?.is_ipv6();
        let (mut sent, mut failed) = (false, None);
        for t in targets {
            let dest = match (v6, t) {
                (true, _) => mapped(*t),
                (false, SocketAddr::V4(_)) => *t,
                (false, SocketAddr::V6(_)) => continue,
            };
            match c.sock.send_to(&beacon(seal()?)?, dest).await {
                Ok(_) => sent = true,
                Err(e) => failed = Some(NetError::io(e)),
            }
        }
        match failed {
            Some(e) if !sent => Err(e),
            _ => Ok(()),
        }
    }

    /// The next beacon: its envelope and the address it came from (IPv4 as IPv4; IPv6
    /// link-local with the zone it arrived on). Other datagrams are skipped.
    ///
    /// # Errors
    /// [`NetError::Io`] on socket failure.
    pub async fn recv(&self) -> Result<(Vec<u8>, SocketAddr), NetError> {
        let mut a = vec![0u8; MAX_DATAGRAM];
        let mut b = vec![0u8; MAX_DATAGRAM];
        loop {
            let got = match (&self.main, &self.v6) {
                (Some(c), Some(m)) => tokio::select! {
                    r = c.sock.recv_from(&mut a) => r.map(|(n, from)| (n, from, false)),
                    r = m.sock.recv_from(&mut b) => r.map(|(n, from)| (n, from, true)),
                },
                (Some(c), None) => c.sock.recv_from(&mut a).await.map(|(n, from)| (n, from, false)),
                (None, Some(m)) => m.sock.recv_from(&mut b).await.map(|(n, from)| (n, from, true)),
                (None, None) => return Err(NetError::Io("no presence socket".into())),
            };
            let (n, from, v6) = match got {
                Ok(x) => x,
                // Windows reports an ICMP "port unreachable" for an earlier send, such as a beacon
                // to a paired device whose app is closed, as an error on the next receive. It says
                // nothing about this socket (quinn ignores it too).
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(NetError::io(e)),
            };
            let datagram = if v6 { &b[..n] } else { &a[..n] };
            if let Some(env) = datagram.strip_prefix(MAGIC.as_slice()) {
                return Ok((env.to_vec(), crate::canonical(from)));
            }
        }
    }
}

/// `"QS1P" ‖ envelope`, if it fits in [`MAX_DATAGRAM`].
fn beacon(envelope: Vec<u8>) -> Result<Vec<u8>, NetError> {
    let mut d = Vec::with_capacity(MAGIC.len() + envelope.len());
    d.extend_from_slice(MAGIC);
    d.extend_from_slice(&envelope);
    if d.len() > MAX_DATAGRAM {
        return Err(NetError::Protocol("beacon too large"));
    }
    Ok(d)
}

fn bind_v4(port: u16) -> Result<tokio::net::UdpSocket, NetError> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(NetError::io)?;
    s.set_reuse_address(true).map_err(NetError::io)?;
    #[cfg(unix)]
    s.set_reuse_port(true).map_err(NetError::io)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into()).map_err(NetError::io)?;
    s.join_multicast_v4(&PRESENCE_GROUP, &Ipv4Addr::UNSPECIFIED).map_err(NetError::io)?;
    s.set_multicast_loop_v4(true).map_err(NetError::io)?;
    s.set_multicast_ttl_v4(1).map_err(NetError::io)?;
    s.set_nonblocking(true).map_err(NetError::io)?;
    tokio::net::UdpSocket::from_std(s.into()).map_err(NetError::io)
}

fn bind_v6(port: u16) -> Result<tokio::net::UdpSocket, NetError> {
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).map_err(NetError::io)?;
    // IPv6 only: the IPv4 socket keeps the IPv4 side of the port.
    s.set_only_v6(true).map_err(NetError::io)?;
    s.set_reuse_address(true).map_err(NetError::io)?;
    #[cfg(unix)]
    s.set_reuse_port(true).map_err(NetError::io)?;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into()).map_err(NetError::io)?;
    s.set_multicast_loop_v6(true).map_err(NetError::io)?;
    // Link-local scope already keeps beacons on the link; a hop limit of 1 matches IPv4's TTL.
    s.set_multicast_hops_v6(1).map_err(NetError::io)?;
    s.set_nonblocking(true).map_err(NetError::io)?;
    tokio::net::UdpSocket::from_std(s.into()).map_err(NetError::io)
}

/// An IPv4 address in the IPv4-mapped IPv6 form a dual-stack socket sends to.
fn mapped(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V4(v4) => SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)),
        v6 => v6,
    }
}
