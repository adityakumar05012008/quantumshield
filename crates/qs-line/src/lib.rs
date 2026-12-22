//! Lines: connections between two paired devices wherever they are (QS-DOC-05 §12, ADR-0006).
//!
//! A **line** is an [iroh](https://docs.rs/iroh) connection between exactly two devices. iroh
//! finds the other device through public relay servers, tries to get a direct path through both
//! devices' NATs, and keeps using a relay where that does not work. Nobody has to run a server,
//! open a port, sign in or type an address.
//!
//! **A line is not trusted with anything.** It carries the QUIC packets of the device's relay
//! endpoint (`qs_net::relay::RelaySocket`), which are already encrypted end to end: TLS 1.3 with
//! X25519MLKEM768 and a pinned certificate, and QSH inside. What iroh protects its own
//! connection with is one more layer around them, and no security claim of QuantumShield rests
//! on it. A relay learns the two devices' network addresses, their identities on this line, and
//! when and how much they send; never what, nor who they are to QuantumShield.
//!
//! **Identities.** iroh names an endpoint by an Ed25519 public key. A device uses a different one
//! on each line, derived from a secret that only the two devices share
//! (`qs_net::signal::DirKey::line_seed`), so both know in advance which identity to call and
//! which one to accept, and nothing is published anywhere. A caller with any other identity is
//! turned away ([`Line::accept`]).
//!
//! **Cryptography** (`crypto`): X25519MLKEM768 only, like QuantumShield's own TLS, for the line
//! and for the connections to the relays; and no RSA, also not to check the relays'
//! certificates.
//!
//! **Packets** travel as QUIC datagrams, so a slow relay drops what it cannot carry instead of
//! queueing it: with a stream, delays through a public relay grew to half a minute. Only packets
//! that do not fit in a datagram but must arrive (QUIC's minimum of 1200 bytes, before iroh has
//! found out how large packets can be) go through a stream ([`Link::carry`]).
//!
//! This crate knows nothing about pairing, sessions or files. It is the only one that uses
//! iroh.
//!
//! **Android:** iroh asks the system about the phone's networks through `ndk-context`, which the
//! app has to have set up by then, or the process ends. Tauri does that when the app starts.

mod crypto;
mod resolve;

use core::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use iroh::endpoint::{
    Connection, ConnectionError, NetReportConfig, PortmapperConfig, QuicTransportConfig, RecvStream, SendStream,
    VarInt, presets,
};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr, Watcher,
};
use rustls::pki_types::CertificateDer;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

/// The protocol name in the line's TLS handshake. Relays and anyone else on the path can read
/// it, so it does not name QuantumShield.
const ALPN: &[u8] = b"line/1";
/// The TLS exporter label of [`Link::binding`].
const BINDING_LABEL: &[u8] = b"EXPORTER-line-binding";
/// How long a call waits for the other device.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a caller has to complete the handshake, and how many may be at it at a time.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HANDSHAKES: usize = 8;
/// How long the other end has to send its first message.
const GREETING_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest first message.
pub const MAX_GREETING: usize = 1024;
/// QUIC packets up to this size must get through (RFC 9000 §14); larger ones are attempts to
/// find out whether they do.
const MUST_FIT: usize = 1200;
/// Datagrams waiting to be sent, in bytes. Small on purpose: on a slow path the oldest are
/// dropped and the sessions inside slow down, instead of waiting behind a long queue.
const DATAGRAM_BUFFER: usize = 64 * 1024;
/// Bytes of the stream sent and not yet acknowledged, for the same reason.
const STREAM_WINDOW: u64 = 256 * 1024;

/// Why a line was closed.
pub mod close_code {
    /// The device is done with it: it stops, or the pair is no longer paired.
    pub const NORMAL: u32 = 0;
    /// Another line between the same two devices is kept instead.
    pub const SUPERSEDED: u32 = 1;
    /// The caller is not the device this line is for.
    pub const NOT_EXPECTED: u32 = 2;
    /// The first message did not come or was not accepted.
    pub const REFUSED: u32 = 3;
}

/// A relay server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    /// `https://host[:port]`.
    pub url: String,
    /// The UDP port on which it tells devices their public address, if it does.
    pub address_port: Option<u16>,
}

/// The relay servers lines are set up through.
#[derive(Debug, Clone)]
pub struct Relays {
    relays: Vec<Relay>,
    /// DER certificates to check the relays against instead of the public web's.
    roots: Vec<Vec<u8>>,
    relay_only: bool,
}

/// Hosts of the public relays: North America (east, west), Europe and Asia.
const PUBLIC: [&str; 4] = [
    "use1-1.relay.n0.iroh.link",
    "usw1-1.relay.n0.iroh.link",
    "euc1-1.relay.n0.iroh.link",
    "aps1-1.relay.n0.iroh.link",
];

impl Relays {
    /// The public relays run by number 0, who make iroh. Free, without an account, and meant for
    /// "development and hobby use" (<https://docs.iroh.computer/iroh-services/relays/public>):
    /// no promise that they are up, and a transfer that cannot get a direct path is slow through
    /// them. An app for many people needs relays of its own ([`Relays::custom`]).
    #[must_use]
    pub fn public() -> Self {
        let relay = |host: &&str| Relay {
            // With the final dot, the name is not looked up in the network's own domain first.
            url: format!("https://{host}."),
            address_port: Some(iroh::defaults::DEFAULT_RELAY_QUIC_PORT),
        };
        Self { relays: PUBLIC.iter().map(relay).collect(), roots: Vec::new(), relay_only: false }
    }

    /// Other relays. `roots`: the certificates (DER) to check them against; empty: the public
    /// web's certificate authorities.
    #[must_use]
    pub fn custom(relays: Vec<Relay>, roots: Vec<Vec<u8>>) -> Self {
        Self { relays, roots, relay_only: false }
    }

    /// The same relays, with lines that stay on them and never try a direct path: what happens
    /// between two networks that allow none. Used by tests.
    #[must_use]
    pub fn relay_only(self) -> Self {
        Self { relay_only: true, ..self }
    }

    /// The relays' host names, for showing to the user.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        let host = |r: &Relay| {
            let rest = r.url.strip_prefix("https://").unwrap_or(&r.url);
            rest.split(['/', ':']).next().unwrap_or_default().trim_end_matches('.').to_owned()
        };
        self.relays.iter().map(host).collect()
    }

    fn map(&self) -> Result<RelayMap, LineError> {
        let mut v = Vec::new();
        for r in &self.relays {
            let url: RelayUrl =
                r.url.parse().map_err(|_| LineError::Setup(format!("{} is not a relay address", r.url)))?;
            let mut relay = RelayConfig::from(url);
            match (r.address_port, relay.quic.as_mut()) {
                (Some(port), Some(q)) => q.port = port,
                _ => relay.quic = None,
            }
            v.push(relay);
        }
        if v.is_empty() {
            return Err(LineError::Setup("no relay is set".into()));
        }
        Ok(v.into_iter().collect())
    }
}

/// Why there is no line. Never carries secrets or addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineError {
    /// This device could not set its end up.
    Setup(String),
    /// The other device did not answer: it is off, has no internet connection, or uses another
    /// key.
    NoAnswer,
    /// The other device answered, and the line broke before it was ready.
    Broken,
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup(e) => write!(f, "the network connection could not be opened: {e}"),
            Self::NoAnswer => f.write_str("the device did not answer"),
            Self::Broken => f.write_str("the connection broke off"),
        }
    }
}

impl std::error::Error for LineError {}

/// This device's end of the line to one other device: it can call the other device and be called
/// by it. Dropping it closes it in the background; [`Line::close`] also waits until that is done.
#[derive(Debug)]
pub struct Line {
    endpoint: Endpoint,
    peer: EndpointId,
    relays: Vec<TransportAddr>,
    accepted: tokio::sync::Mutex<mpsc::Receiver<Link>>,
    /// Takes calls; stops when this is dropped.
    _calls: JoinSet<()>,
}

impl Line {
    /// Sets up this device's end. `mine` and `theirs` are the two devices' secret seeds on this
    /// line, which both devices know. Returns at once; the connection to a relay follows
    /// ([`Line::ready`]). Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// [`LineError::Setup`].
    pub async fn open(mine: &[u8; 32], theirs: &[u8; 32], relays: &Relays) -> Result<Self, LineError> {
        let peer = SecretKey::from_bytes(theirs).public();
        let map = relays.map()?;
        let urls: Vec<TransportAddr> = map.urls::<Vec<_>>().into_iter().map(TransportAddr::Relay).collect();
        // What iroh asks the relays to find out about this network: which is nearest, over UDP
        // and, where UDP is blocked, over HTTPS. Without the plain HTTP request it can also make
        // to detect sign-in pages of public Wi-Fi.
        let mut report = NetReportConfig::minimal();
        report.https_probes = true;
        let transport = QuicTransportConfig::builder()
            .max_concurrent_uni_streams(VarInt::from_u32(1))
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .datagram_send_buffer_size(DATAGRAM_BUFFER)
            .send_window(STREAM_WINDOW)
            .build();
        // `presets::Empty`: no address lookup service, so nothing about this device is published.
        let mut builder = Endpoint::builder(presets::Empty)
            .crypto_provider(crypto::provider())
            .secret_key(SecretKey::from_bytes(mine))
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(RelayMode::Custom(map))
            .dns_resolver(resolve::system())
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(report)
            .transport_config(transport);
        if !relays.roots.is_empty() {
            let roots = relays.roots.iter().map(|der| CertificateDer::from(der.clone()));
            builder = builder.ca_tls_config(iroh::tls::CaTlsConfig::custom_roots(roots));
        }
        if relays.relay_only {
            builder = builder.clear_ip_transports();
        }
        let endpoint = builder.bind().await.map_err(|e| LineError::Setup(e.to_string()))?;
        let (tx, accepted) = mpsc::channel(MAX_HANDSHAKES);
        let mut calls = JoinSet::new();
        calls.spawn(accept_calls(endpoint.clone(), peer, tx));
        Ok(Self { endpoint, peer, relays: urls, accepted: tokio::sync::Mutex::new(accepted), _calls: calls })
    }

    /// Whether a relay is connected now, so that the other device can call this one.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.endpoint.home_relay_status().get().iter().any(iroh::endpoint::RelayStatus::is_connected)
    }

    /// Waits until a relay is connected. Without an internet connection, that is never.
    pub async fn ready(&self) {
        self.endpoint.online().await;
    }

    /// Calls the other device, through every relay at once: which one it uses is not known.
    ///
    /// # Errors
    /// [`LineError::NoAnswer`] after 10 seconds, or sooner if it is certain.
    pub async fn dial(&self) -> Result<Link, LineError> {
        let to = EndpointAddr::from_parts(self.peer, self.relays.iter().cloned());
        match tokio::time::timeout(DIAL_TIMEOUT, self.endpoint.connect(to, ALPN)).await {
            // iroh has checked that the other end holds the expected identity.
            Ok(Ok(conn)) => Ok(Link { conn, dialed: true }),
            Ok(Err(_)) | Err(_) => Err(LineError::NoAnswer),
        }
    }

    /// The next line the other device opened by calling this one. Callers with any other
    /// identity are turned away before this. `None` once the line is closed.
    pub async fn accept(&self) -> Option<Link> {
        self.accepted.lock().await.recv().await
    }

    /// Tells iroh that this device may be on another network now. It notices by itself on
    /// computers, but not on phones.
    pub async fn network_changed(&self) {
        self.endpoint.network_change().await;
    }

    /// Closes the line and tells the other device. Takes up to 3 seconds if that is not
    /// confirmed.
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        if self.endpoint.is_closed() {
            return;
        }
        // Without this, the other device would notice only after a while.
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let endpoint = self.endpoint.clone();
            rt.spawn(async move { endpoint.close().await });
        }
    }
}

/// Lets callers complete the handshake, a few at a time, and passes on the expected one.
async fn accept_calls(endpoint: Endpoint, peer: EndpointId, tx: mpsc::Sender<Link>) {
    let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    while let Some(incoming) = endpoint.accept().await {
        // Someone who sends calls with made-up addresses must not take the places the other
        // device needs: once half are taken, callers first prove their address (RFC 9000 §8.1).
        if slots.available_permits() <= MAX_HANDSHAKES / 2 && !incoming.remote_addr_validated() {
            let _ = incoming.retry();
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let Ok(accepting) = incoming.accept() else { return };
            let Ok(Ok(conn)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, accepting).await else { return };
            if conn.remote_id() != peer {
                conn.close(close_code::NOT_EXPECTED.into(), b"");
                return;
            }
            let _ = tx.send(Link { conn, dialed: false }).await;
        });
    }
}

/// How a line reaches the other device at the moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPath {
    /// Straight to the device, at this address.
    Direct(SocketAddr),
    /// Through a relay.
    Relay,
}

/// An open line to the other device.
#[derive(Debug, Clone)]
pub struct Link {
    conn: Connection,
    dialed: bool,
}

/// Packets waiting to be carried to the other device (`qs_net::relay::Carrier::outgoing`; the
/// number that comes with each is not used). Shared, because one link can take over from another
/// while the sessions inside carry on.
pub type Packets = Arc<tokio::sync::Mutex<mpsc::Receiver<(u32, Vec<u8>)>>>;

/// The stream halves of a line whose first messages were exchanged ([`Link::greet`]).
#[derive(Debug)]
pub struct Greeted {
    send: SendStream,
    recv: RecvStream,
}

impl Link {
    /// Whether this device made the call.
    #[must_use]
    pub fn dialed(&self) -> bool {
        self.dialed
    }

    /// How the line runs now. It usually starts through a relay and moves to a direct path
    /// within seconds, where one can be made. `None` while it is between paths, or closed.
    #[must_use]
    pub fn path(&self) -> Option<LinkPath> {
        let paths = self.conn.paths();
        let selected = paths.iter().find(|p| p.is_selected())?;
        match selected.remote_addr() {
            TransportAddr::Ip(a) => Some(LinkPath::Direct(canonical(*a))),
            _ => Some(LinkPath::Relay),
        }
    }

    /// A value that only the two ends of this very connection can compute (RFC 9266's idea: a TLS
    /// exporter). A message that contains it, and that only the other device can have made, shows
    /// that nobody sits between the two ends.
    ///
    /// # Errors
    /// [`LineError::Broken`] if the connection cannot tell.
    pub fn binding(&self) -> Result<[u8; 48], LineError> {
        let mut out = [0u8; 48];
        self.conn.export_keying_material(&mut out, BINDING_LABEL, b"").map_err(|_| LineError::Broken)?;
        Ok(out)
    }

    /// Sends this end's first message and waits for the other end's; both up to
    /// [`MAX_GREETING`] bytes, possibly empty.
    ///
    /// # Errors
    /// [`LineError::Broken`] if the line closes, or the message does not come within 10 seconds
    /// or is too long.
    pub async fn greet(&self, message: &[u8]) -> Result<(Vec<u8>, Greeted), LineError> {
        let exchange = async {
            let mut send = self.conn.open_uni().await.map_err(|_| LineError::Broken)?;
            write_block(&mut send, message).await?;
            let mut recv = self.conn.accept_uni().await.map_err(|_| LineError::Broken)?;
            let theirs = read_block(&mut recv, MAX_GREETING).await?;
            Ok((theirs, Greeted { send, recv }))
        };
        tokio::time::timeout(GREETING_TIMEOUT, exchange).await.unwrap_or(Err(LineError::Broken))
    }

    /// Carries packets until the line closes: those of `outgoing` to the other device, and the
    /// other device's to `deliver`, which must not block. Packets can be lost, or arrive in
    /// another order. Dropping the future stops it, and leaves `outgoing` to the next link.
    pub async fn carry(&self, streams: Greeted, outgoing: Packets, deliver: impl Fn(Vec<u8>) + Send + Sync + 'static) {
        let Greeted { send, mut recv } = streams;
        let deliver = Arc::new(deliver);
        // Aborted when this future ends or is dropped.
        let mut tasks = JoinSet::new();
        tasks.spawn(send_packets(self.conn.clone(), send, outgoing));
        let (conn, d) = (self.conn.clone(), deliver.clone());
        tasks.spawn(async move {
            while let Ok(p) = conn.read_datagram().await {
                d(p.to_vec());
            }
        });
        tasks.spawn(async move {
            while let Ok(p) = read_block(&mut recv, MUST_FIT).await {
                deliver(p);
            }
            // The other end sends what does not fit in a datagram here, so without the stream
            // the line is of no use.
        });
        // Each of them ends only when the line does.
        let _ = tasks.join_next().await;
        self.close(close_code::NORMAL);
    }

    /// Waits until the line is closed, by either end or because the network failed.
    pub async fn closed(&self) {
        self.conn.closed().await;
    }

    /// The [`close_code`] with which the other device closed this line; `None` if it did not:
    /// the line is open, this end closed it, or the network failed.
    #[must_use]
    pub fn closed_by_peer(&self) -> Option<u32> {
        match self.conn.close_reason()? {
            ConnectionError::ApplicationClosed(a) => u32::try_from(a.error_code.into_inner()).ok(),
            _ => None,
        }
    }

    /// Whether the line is closed, whoever or whatever closed it.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    /// Closes the line with a [`close_code`].
    pub fn close(&self, code: u32) {
        self.conn.close(code.into(), b"");
    }
}

/// Sends packets as datagrams; one that does not fit goes through the stream if it must arrive
/// ([`MUST_FIT`]), and is dropped otherwise.
async fn send_packets(conn: Connection, mut stream: SendStream, outgoing: Packets) {
    let mut outgoing = outgoing.lock().await;
    let closed = conn.closed();
    tokio::pin!(closed);
    loop {
        let next = tokio::select! {
            // A link that was closed takes no more packets: they are for the one that replaces it.
            biased;
            _ = &mut closed => return,
            p = outgoing.recv() => p,
        };
        let Some((_, packet)) = next else { return };
        let must = packet.len() <= MUST_FIT;
        let packet = Bytes::from(packet);
        if conn.max_datagram_size().is_some_and(|max| packet.len() <= max) && conn.send_datagram(packet.clone()).is_ok()
        {
            continue;
        }
        if must && write_block(&mut stream, &packet).await.is_err() {
            return;
        }
        if conn.close_reason().is_some() {
            return;
        }
    }
}

/// `uint16 length ‖ data`.
async fn write_block(send: &mut SendStream, data: &[u8]) -> Result<(), LineError> {
    let len = u16::try_from(data.len()).map_err(|_| LineError::Broken)?;
    let block = [&len.to_be_bytes()[..], data].concat();
    send.write_all(&block).await.map_err(|_| LineError::Broken)
}

/// Reads what [`write_block`] writes, up to `max` bytes of data.
async fn read_block(recv: &mut RecvStream, max: usize) -> Result<Vec<u8>, LineError> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await.map_err(|_| LineError::Broken)?;
    let len = usize::from(u16::from_be_bytes(len));
    if len > max {
        return Err(LineError::Broken);
    }
    let mut data = vec![0u8; len];
    recv.read_exact(&mut data).await.map_err(|_| LineError::Broken)?;
    Ok(data)
}

/// An IPv4-mapped IPv6 address as IPv4.
fn canonical(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(a, |v4| SocketAddr::from((v4, a.port()))),
        IpAddr::V4(_) => a,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_public_relays_are_the_ones_iroh_ships_with() {
        // If an upgrade of iroh changes its list, this one has to follow (and the documents).
        let ours = Relays::public();
        let theirs = RelayMode::Default.relay_map();
        let mut a: Vec<_> = ours.map().unwrap().relays::<Vec<_>>().iter().map(|r| (**r).clone()).collect();
        let mut b: Vec<_> = theirs.relays::<Vec<_>>().iter().map(|r| (**r).clone()).collect();
        a.sort_by_key(|r| r.url.to_string());
        b.sort_by_key(|r| r.url.to_string());
        assert_eq!(a, b);
        assert_eq!(ours.hosts(), PUBLIC);
    }

    #[test]
    fn relay_addresses_are_checked() {
        let relay = |url: &str| Relays::custom(vec![Relay { url: url.into(), address_port: None }], Vec::new());
        assert!(relay("https://relay.example:8443").map().is_ok());
        assert_eq!(relay("https://relay.example:8443/x").hosts(), ["relay.example"]);
        assert!(relay("not a url").map().is_err());
        assert!(Relays::custom(Vec::new(), Vec::new()).map().is_err());
    }

    #[test]
    fn addresses_of_dual_stack_sockets_read_as_ipv4() {
        assert_eq!(canonical("[::ffff:192.0.2.7]:5".parse().unwrap()), "192.0.2.7:5".parse().unwrap());
        for a in ["192.0.2.7:5", "[2001:db8::7]:5"] {
            assert_eq!(canonical(a.parse().unwrap()), a.parse().unwrap());
        }
    }
}
