//! The QUIC endpoint and the connection layout (QS-DOC-05 §3).
//!
//! One UDP socket serves as both server and client, so the source address of an outgoing
//! connection is also where its device listens. By default it is one dual-stack IPv6 socket
//! (`[::]`, `IPV6_V6ONLY` off) that handles IPv4 too, and an IPv4 socket where the system has no
//! IPv6 or refuses dual-stack sockets ([`Node::bind_any`]). A connection carries exactly two
//! bidirectional streams, both opened by the client:
//!
//! ```text
//! stream 0 (control): "QS1C" ‖ uint8 purpose ‖ [uint16 len ‖ SignalEnvelope]   then QSH (stream 0 of DOC-03 §7)
//! stream 4 (bulk):    "QS1B"                                                   then the QSH bulk chain
//! purpose: 1 = session (envelope = DirectConnect), 2 = pairing_invite, 3 = pairing_manual
//! ```

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::{AsyncUdpSocket, Connection, Endpoint, RecvStream, Runtime, SendStream, TransportConfig, VarInt};
use socket2::{Domain, Protocol, Socket, Type};

use crate::NetError;
use crate::relay::RelaySocket;
use crate::tls::{self, CertFingerprint, LocalCert};

/// Default UDP port for QUIC. Taken ports fall back to a random one.
pub const DEFAULT_PORT: u16 = 47801;
/// TLS exporter label for the QSH channel binding (QS-DOC-03 §3).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-QuantumShield-v1";
/// Largest preamble envelope.
pub const MAX_PREAMBLE_ENVELOPE: usize = 1024;
/// How long the server waits for the client's streams and preamble.
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(10);

const MAGIC_CONTROL: &[u8; 4] = b"QS1C";
const MAGIC_BULK: &[u8; 4] = b"QS1B";

/// QUIC application close codes (QS-DOC-05 §3.1).
pub mod close_code {
    /// Orderly close after QSH closed.
    pub const NORMAL: u32 = 0;
    /// The session preamble did not open under any paired device's key.
    pub const UNKNOWN_PEER: u32 = 0x51;
    /// A session with this device is already running (simultaneous connect).
    pub const DUPLICATE: u32 = 0x52;
    /// Not accepting this purpose now (no live invitation, or shutting down).
    pub const NOT_ACCEPTING: u32 = 0x53;
    /// The preamble or stream layout was wrong.
    pub const PROTOCOL: u32 = 0x54;
    /// QSH failed (the reason is in the local security log, not on the wire).
    pub const QSH_FAILED: u32 = 0x55;
    /// The initiator tried several of the device's addresses at once, and another attempt got
    /// there first (RFC 8305). Nothing went wrong.
    pub const SUPERSEDED: u32 = 0x56;
}

/// Whether the other side closed `conn` because another of its parallel attempts got there
/// first ([`close_code::SUPERSEDED`]).
#[must_use]
pub fn superseded(conn: &Connection) -> bool {
    matches!(
        conn.close_reason(),
        Some(quinn::ConnectionError::ApplicationClosed(ref a)) if a.error_code == close_code::SUPERSEDED.into()
    )
}

/// The other side's address, with an IPv4 peer of a dual-stack socket written as IPv4
/// ([`crate::canonical`]). It changes if the peer moves to another address mid-connection
/// (QUIC connection migration, RFC 9000 §9).
#[must_use]
pub fn remote_address(conn: &Connection) -> SocketAddr {
    crate::canonical(conn.remote_address())
}

/// A UDP socket bound to `addr`. On the IPv6 wildcard address it is dual-stack: it fails rather
/// than silently becoming IPv6-only, so [`Node::bind_any`] can fall back to IPv4.
///
/// # Errors
/// If the socket cannot be created or bound.
pub fn udp_socket(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if let SocketAddr::V6(v6) = addr
        && v6.ip().is_unspecified()
    {
        s.set_only_v6(false)?;
    }
    s.bind(&addr.into())?;
    Ok(s.into())
}

/// Why a connection was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// A session between paired devices; carries a sealed `DirectConnect` envelope.
    Session(Vec<u8>),
    /// Pairing with an invitation.
    PairingInvite,
    /// Pairing by fingerprint comparison.
    PairingManual,
}

impl Purpose {
    fn byte(&self) -> u8 {
        match self {
            Self::Session(_) => 1,
            Self::PairingInvite => 2,
            Self::PairingManual => 3,
        }
    }
}

/// The two QSH streams of a connection.
pub struct Streams {
    /// Control stream, sending half.
    pub ctl_send: SendStream,
    /// Control stream, receiving half.
    pub ctl_recv: RecvStream,
    /// Bulk stream, sending half.
    pub bulk_send: SendStream,
    /// Bulk stream, receiving half.
    pub bulk_recv: RecvStream,
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_idle_timeout(Some(quinn::IdleTimeout::from(VarInt::from_u32(30_000))));
    t.keep_alive_interval(Some(Duration::from_secs(5)));
    t.max_concurrent_bidi_streams(VarInt::from_u32(2));
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    t.stream_receive_window(VarInt::from_u32(16 << 20));
    t.receive_window(VarInt::from_u32(32 << 20));
    t.send_window(32 << 20);
    Arc::new(t)
}

/// A QUIC endpoint with this process's ephemeral certificate, and a second endpoint with the
/// same certificate for paths through a coordination node's relay or a line ([`crate::relay`]).
pub struct Node {
    endpoint: Endpoint,
    relay_endpoint: Endpoint,
    relay: Arc<RelaySocket>,
    cert: LocalCert,
}

fn server_config(cert: &LocalCert) -> Result<quinn::ServerConfig, NetError> {
    let tls = tls::server_config(cert)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| NetError::Tls(e.to_string()))?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(transport());
    // Bound what waiting connections can hold before admission decides on them. No 0-RTT
    // data is accepted (TLS early data is off), so the buffers only hold Initial packets.
    server.max_incoming(256);
    server.incoming_buffer_size(64 * 1024);
    server.incoming_buffer_size_total(4 << 20);
    Ok(server)
}

impl Node {
    /// Binds `addr` (port 0: any free port). The IPv6 wildcard address `[::]` gives one
    /// dual-stack socket for IPv6 and IPv4, or an error where the system does not allow that.
    /// Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// [`NetError`] if the certificate or socket cannot be set up.
    pub fn bind(addr: SocketAddr) -> Result<Self, NetError> {
        Self::with_socket(udp_socket(addr).map_err(NetError::io)?)
    }

    fn with_socket(socket: std::net::UdpSocket) -> Result<Self, NetError> {
        Self::with_abstract_socket(quinn::TokioRuntime.wrap_udp_socket(socket).map_err(NetError::io)?)
    }

    /// An endpoint on `socket` instead of a UDP socket of its own: for tests that put a
    /// simulated NAT in front of a device. Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// [`NetError`] if the certificate or endpoint cannot be set up.
    #[doc(hidden)]
    pub fn with_abstract_socket(socket: Arc<dyn AsyncUdpSocket>) -> Result<Self, NetError> {
        let cert = LocalCert::generate()?;
        let runtime = Arc::new(quinn::TokioRuntime);
        let endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config(&cert)?),
            socket,
            runtime.clone(),
        )
        .map_err(NetError::io)?;
        let relay = RelaySocket::new();
        let relay_endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config(&cert)?),
            relay.clone(),
            runtime,
        )
        .map_err(NetError::io)?;
        Ok(Self { endpoint, relay_endpoint, relay, cert })
    }

    /// Binds `port` on all interfaces: one dual-stack IPv6 socket where the system allows it,
    /// otherwise IPv4 only (no IPv6 on this machine, or no dual-stack sockets). A port that is
    /// taken is an error, not a reason to settle for IPv4.
    ///
    /// # Errors
    /// As [`Node::bind`], for example when the port is taken.
    pub fn bind_any(port: u16) -> Result<Self, NetError> {
        let socket = match udp_socket(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => return Err(NetError::io(e)),
            Err(_) => udp_socket(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).map_err(NetError::io)?,
        };
        Self::with_socket(socket)
    }

    /// Binds [`DEFAULT_PORT`] on all interfaces ([`Node::bind_any`]), or any free port if it is
    /// taken.
    ///
    /// # Errors
    /// As [`Node::bind`].
    pub fn bind_default() -> Result<Self, NetError> {
        Self::bind_any(DEFAULT_PORT).or_else(|_| Self::bind_any(0))
    }

    /// The bound address.
    ///
    /// # Errors
    /// [`NetError::Io`] if the socket is gone.
    pub fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.endpoint.local_addr().map_err(NetError::io)
    }

    /// Whether the socket is IPv6 (dual-stack or IPv6 only), so it can reach IPv6 addresses.
    #[must_use]
    pub fn is_ipv6(&self) -> bool {
        self.local_addr().is_ok_and(|a| a.is_ipv6())
    }

    /// Moves the endpoint to a new UDP socket bound to `addr` (the same rules as [`Node::bind`]).
    /// Connections carry on over it: the other side sees this device's address change and QUIC
    /// migrates the connection (RFC 9000 §9). On error the old socket stays.
    ///
    /// # Errors
    /// [`NetError::Io`] if the new socket cannot be bound.
    pub fn rebind(&self, addr: SocketAddr) -> Result<(), NetError> {
        let socket = udp_socket(addr).map_err(NetError::io)?;
        self.endpoint.rebind(socket).map_err(NetError::io)
    }

    /// This process's certificate fingerprint.
    #[must_use]
    pub fn cert_fingerprint(&self) -> &CertFingerprint {
        self.cert.fingerprint()
    }

    /// Connects to `addr`, pinning the certificate fingerprint when known. A virtual address
    /// ([`crate::relay::is_virtual`]) is reached through the relay endpoint.
    ///
    /// # Errors
    /// [`NetError`] if the connection fails (including a pin mismatch).
    pub async fn connect(&self, addr: SocketAddr, pin: Option<CertFingerprint>) -> Result<Connection, NetError> {
        let tls = tls::client_config(pin)?;
        let crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| NetError::Tls(e.to_string()))?;
        let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
        cfg.transport_config(transport());
        let endpoint = if crate::relay::is_virtual(addr) { &self.relay_endpoint } else { &self.endpoint };
        let connecting = endpoint.connect_with(cfg, addr, tls::SERVER_NAME).map_err(NetError::io)?;
        connecting.await.map_err(NetError::io)
    }

    /// The socket under the relay endpoint, which the connection to the coordination node and
    /// the lines feed ([`crate::relay`]).
    #[must_use]
    pub fn relay(&self) -> &Arc<RelaySocket> {
        &self.relay
    }

    /// The next connection that came through the relay or a line, or `None` once the endpoint is
    /// closed.
    pub async fn accept_relayed(&self) -> Option<quinn::Incoming> {
        self.relay_endpoint.accept().await
    }

    /// Connects to a coordination node at `addr` ([`crate::node`]), which must present the
    /// certificate whose fingerprint is `pin`. From this endpoint's own socket, so the address
    /// the node sees is the one other devices can reach this device at, where the network
    /// allows that.
    ///
    /// # Errors
    /// [`NetError`] if the connection fails (including a pin mismatch).
    pub async fn connect_node(&self, addr: SocketAddr, pin: CertFingerprint) -> Result<Connection, NetError> {
        let tls = tls::client_config_for(Some(pin), crate::node::ALPN)?;
        let crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| NetError::Tls(e.to_string()))?;
        let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
        cfg.transport_config(transport());
        let connecting = self.endpoint.connect_with(cfg, addr, tls::SERVER_NAME).map_err(NetError::io)?;
        connecting.await.map_err(NetError::io)
    }

    /// The next incoming connection, or `None` once the endpoint is closed.
    pub async fn accept(&self) -> Option<quinn::Incoming> {
        self.endpoint.accept().await
    }

    /// Closes every connection and both endpoints.
    pub fn close(&self) {
        self.endpoint.close(VarInt::from_u32(close_code::NOT_ACCEPTING), b"shutting down");
        self.relay_endpoint.close(VarInt::from_u32(close_code::NOT_ACCEPTING), b"shutting down");
    }
}

/// The connection's channel binding: `TLS-Exporter("EXPORTER-QuantumShield-v1", "", 48)`.
///
/// # Errors
/// [`NetError::Tls`] if the exporter is unavailable.
pub fn channel_binding(conn: &Connection) -> Result<[u8; 48], NetError> {
    let mut out = [0u8; 48];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, b"")
        .map_err(|_| NetError::Tls("exporter unavailable".into()))?;
    Ok(out)
}

/// Client side: opens both streams and writes the preamble.
///
/// # Errors
/// [`NetError`] on connection failure or an oversized envelope.
pub async fn open_streams(conn: &Connection, purpose: &Purpose) -> Result<Streams, NetError> {
    let (mut ctl_send, ctl_recv) = conn.open_bi().await.map_err(NetError::io)?;
    let mut pre = MAGIC_CONTROL.to_vec();
    pre.push(purpose.byte());
    if let Purpose::Session(env) = purpose {
        if env.len() > MAX_PREAMBLE_ENVELOPE {
            return Err(NetError::Protocol("preamble too large"));
        }
        pre.extend_from_slice(
            &u16::try_from(env.len()).map_err(|_| NetError::Protocol("preamble too large"))?.to_be_bytes(),
        );
        pre.extend_from_slice(env);
    }
    ctl_send.write_all(&pre).await.map_err(NetError::io)?;
    let (mut bulk_send, bulk_recv) = conn.open_bi().await.map_err(NetError::io)?;
    bulk_send.write_all(MAGIC_BULK).await.map_err(NetError::io)?;
    Ok(Streams { ctl_send, ctl_recv, bulk_send, bulk_recv })
}

/// Server side: accepts both streams and reads the preamble, within [`PREAMBLE_TIMEOUT`].
///
/// # Errors
/// [`NetError::Protocol`] for a wrong layout; [`NetError::Io`] on connection failure or timeout.
pub async fn accept_streams(conn: &Connection) -> Result<(Purpose, Streams), NetError> {
    tokio::time::timeout(PREAMBLE_TIMEOUT, accept_inner(conn))
        .await
        .map_err(|_| NetError::Io("preamble timeout".into()))?
}

async fn accept_inner(conn: &Connection) -> Result<(Purpose, Streams), NetError> {
    let (ctl_send, mut ctl_recv) = conn.accept_bi().await.map_err(NetError::io)?;
    let mut head = [0u8; 5];
    ctl_recv.read_exact(&mut head).await.map_err(|_| NetError::Protocol("short preamble"))?;
    if &head[..4] != MAGIC_CONTROL {
        return Err(NetError::Protocol("not a QuantumShield control stream"));
    }
    let purpose = match head[4] {
        1 => {
            let mut len = [0u8; 2];
            ctl_recv.read_exact(&mut len).await.map_err(|_| NetError::Protocol("short preamble"))?;
            let len = usize::from(u16::from_be_bytes(len));
            if len == 0 || len > MAX_PREAMBLE_ENVELOPE {
                return Err(NetError::Protocol("bad preamble length"));
            }
            let mut env = vec![0u8; len];
            ctl_recv.read_exact(&mut env).await.map_err(|_| NetError::Protocol("short preamble"))?;
            Purpose::Session(env)
        }
        2 => Purpose::PairingInvite,
        3 => Purpose::PairingManual,
        _ => return Err(NetError::Protocol("unknown purpose")),
    };
    let (bulk_send, mut bulk_recv) = conn.accept_bi().await.map_err(NetError::io)?;
    let mut magic = [0u8; 4];
    bulk_recv.read_exact(&mut magic).await.map_err(|_| NetError::Protocol("short bulk preamble"))?;
    if &magic != MAGIC_BULK {
        return Err(NetError::Protocol("not a QuantumShield bulk stream"));
    }
    Ok((purpose, Streams { ctl_send, ctl_recv, bulk_send, bulk_recv }))
}
