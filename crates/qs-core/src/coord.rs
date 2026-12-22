//! Paired devices on different networks, through a coordination node (QS-DOC-05 §9).
//!
//! While a node is set and switched on, the device keeps one connection to it from its own QUIC
//! endpoint ([`qs_net::quic::Node::connect_node`]), so the address the node sees ("observed") is
//! where devices on other networks can reach it, if its network lets them. Every
//! [`ANNOUNCE_EVERY`] it posts each paired device a sealed `Candidates` envelope with its
//! addresses, to the mailbox only that pair can derive ([`qs_net::signal::DirKey::node_mailbox`]),
//! and it claims the mailboxes its paired devices post to. What arrives is handled like a LAN
//! beacon: the device's addresses are learned, and it shows as online.
//!
//! **A signal before every session (F9).** Before connecting to a device, this one posts it a
//! `Paths` envelope with `connect` set, and the other device connects back at the same time,
//! which also gets through many NATs. While a node is in use, a connection from an internet
//! address is accepted only from an address a paired device announced in the last
//! [`EXPECT_FOR_MS`], or where a paired device was reached before ([`admits`]).
//!
//! **Version 2 of the node protocol (QS-DOC-05 §11).** After the welcome the device checks its
//! NAT on the node's probe port ([`probe`]), and, while the path policy allows it and the node
//! relays, opens the relay stream and holds a relay slot. `Paths` envelopes then carry the kind
//! of each address, what the NAT does, and the slot; paired devices that cannot reach this one
//! directly open a relay channel to it ([`open_channel`]).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use qs_net::node::{
    ClaimStatus, FromNode, Mailbox, NodeAddress, Offers, RelayFrame, RelayStatus, Slot, ToNode, VERSION, read_frame,
    read_relay_frame, write_frame,
};
use qs_net::relay::{RelaySocket, channel_of, virtual_addr};
use qs_net::signal::{
    Candidate, CandidateKind, DirKey, MAX_CANDIDATES, NatMapping, SignalBody, SignalPlaintext, check_fresh,
    envelope_tag, k_dir,
};
use qs_proto::identity::DeviceId;
use qs_wire::{Prefix, Reader, Writer};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::service::{Inner, lock, stopped};
use crate::{CoreEvent, NodeInfo, PathPolicy};

/// How often each paired device is told where this one is. Under the 10-second window in which
/// a device counts as online, like LAN beacons.
const ANNOUNCE_EVERY: Duration = Duration::from_secs(8);
/// At most one connect signal to a device in this time.
const SIGNAL_GAP_MS: u64 = 3_000;
/// How long an announced internet address may connect to this device (F9).
pub(crate) const EXPECT_FOR_MS: u64 = 120_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Waits between attempts to reach the node: 2 s, doubling, at most a minute.
const RETRY_FIRST: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// Frames waiting to be written to the node.
const OUTBOX: usize = 256;
/// Most announced addresses remembered for F9.
const MAX_EXPECTED: usize = 1024;
/// How long the node has to answer a relay channel request.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the probe port has to answer.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The user's node setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeSettings {
    pub address: NodeAddress,
    pub enabled: bool,
}

/// The connection to the node, as shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LinkState {
    #[default]
    Off,
    Connecting,
    Connected,
    Unreachable,
}

#[derive(Default)]
pub(crate) struct NodeState {
    pub settings: Option<NodeSettings>,
    /// Which paths sessions may take.
    pub policy: PathPolicy,
    pub state: LinkState,
    /// Counts connections to the node, so that late results of an earlier one are ignored.
    pub link_id: u64,
    /// This device's address as the node sees it.
    pub observed: Option<SocketAddr>,
    pub problem: Option<String>,
    /// Frames for the node, while connected.
    pub out: Option<mpsc::Sender<Vec<u8>>>,
    /// When a connect signal last went to each device.
    pub signalled: HashMap<DeviceId, u64>,
    /// Internet addresses paired devices announced, and until when they may connect (F9).
    pub expected: HashMap<IpAddr, u64>,
    /// What the node offers, while connected.
    pub offers: Offers,
    /// What this device's NAT does, from the probe.
    pub nat: NatMapping,
    /// The relay connection's number ([`qs_net::relay`]) while this device holds its slot.
    pub relay_link: Option<u32>,
    /// Relay channel requests waiting for the node's answer.
    pub opens: HashMap<u32, oneshot::Sender<Result<u32, RelayStatus>>>,
    pub next_request: u32,
    /// The public IPv4 address a paired device saw this one at, when it is not the one the node
    /// reports (QS-VR-025).
    pub disputed: Option<SocketAddr>,
}

impl NodeState {
    pub(crate) fn info(&self) -> NodeInfo {
        let state = match (self.settings.as_ref().map(|s| s.enabled), self.state) {
            (None | Some(false), _) | (_, LinkState::Off) => "off",
            (_, LinkState::Connecting) => "connecting",
            (_, LinkState::Connected) => "connected",
            (_, LinkState::Unreachable) => "unreachable",
        };
        let connected = self.state == LinkState::Connected;
        NodeInfo {
            address: self.settings.as_ref().map(|s| s.address.to_string()),
            enabled: self.settings.as_ref().is_some_and(|s| s.enabled),
            state,
            observed: self.observed.map(|a| a.to_string()),
            problem: self.problem.clone(),
            nat: match self.nat {
                _ if !connected => "unknown",
                NatMapping::Unknown => "unknown",
                NatMapping::None => "none",
                NatMapping::Independent => "independent",
                NatMapping::Dependent => "dependent",
            },
            relay: connected && self.relay_link.is_some(),
            relay_allowed: self.policy == PathPolicy::RelayAllowed,
            check: self.disputed.filter(|_| connected).map(|a| {
                format!(
                    "A paired device sees this one at {}, not at the address the node reports. The node may be \
                     misreporting it, or this network sends from more than one public address. Connections still \
                     need the paired device's certificate and keys.",
                    a.ip()
                )
            }),
            // [`Inner::node_info`] fills it in.
            internet: crate::InternetInfo::default(),
        }
    }

    /// Whether to accept a connection from internet address `ip` at `now_ms` ([`admits`]).
    fn expects(&self, ip: IpAddr, now_ms: u64) -> bool {
        self.expected.get(&ip).is_some_and(|until| now_ms <= *until)
    }
}

/// The network settings: the node, the path policy, and whether devices on other networks are
/// found through public relays; and where paired devices were last known to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stored {
    pub node: Option<NodeSettings>,
    pub policy: PathPolicy,
    /// Lines to paired devices on other networks ([`crate::line`]): on until the user switches
    /// them off.
    pub internet: bool,
    /// Each paired device's known addresses, newest first, by device ID ([`known_addrs`]): kept
    /// across restarts, so that devices that can reach each other only by address (over a mesh
    /// VPN such as Tailscale, or after **Set address…**) still can (QS-DOC-05 §3.6).
    pub addrs: KnownAddrs,
}

impl Default for Stored {
    fn default() -> Self {
        Self { node: None, policy: PathPolicy::default(), internet: true, addrs: Vec::new() }
    }
}

/// Paired devices' known addresses, newest first, each device once, by device ID.
pub(crate) type KnownAddrs = Vec<(DeviceId, Vec<SocketAddr>)>;

/// Most addresses kept for one device: as many as the running service knows.
pub(crate) const MAX_STORED_ADDRS: usize = 8;

/// The addresses to keep for each paired device, from what the service knows (`known`, each
/// device's addresses newest first): IPv6 without zone or flow label, IPv4-mapped ones as IPv4,
/// and only addresses a device could listen at; at most [`MAX_STORED_ADDRS`] each, by device
/// ID, devices with none left out.
pub(crate) fn known_addrs(known: impl IntoIterator<Item = (DeviceId, Vec<SocketAddr>)>) -> KnownAddrs {
    let mut v: KnownAddrs = known
        .into_iter()
        .filter_map(|(id, addrs)| {
            let mut kept: Vec<SocketAddr> = Vec::new();
            for a in addrs.into_iter().map(qs_net::invite::portable) {
                if qs_net::invite::is_listen_address(&a) && !qs_net::relay::is_virtual(a) && !kept.contains(&a) {
                    kept.push(a);
                }
            }
            kept.truncate(MAX_STORED_ADDRS);
            (!kept.is_empty()).then_some((id, kept))
        })
        .collect();
    v.sort_by_key(|(id, _)| *id);
    v.dedup_by_key(|(id, _)| *id);
    v
}

/// Settings file (`network.db`, encrypted by the install):
///
/// ```text
/// uint8 version = 4 ‖ uint8 has_node ‖ [opaque address<1..1024> ‖ uint8 enabled] ‖ uint8 policy ‖
/// uint8 internet ‖ uint16 devices ‖ devices × { opaque device_id[32] ‖ uint8 n ‖ n × Address }
/// policy: 0 relay allowed, 1 direct only
/// internet: 0 off, 1 on (paired devices are found through public relays, QS-DOC-05 §12)
/// Address: uint8 family (4 | 6) ‖ opaque ip[4 | 16] ‖ uint16 port
/// ```
///
/// Devices are in ascending order of ID, each with 1 to [`MAX_STORED_ADDRS`] addresses, newest
/// first. Version 1 (stage N2) has no policy byte, and the relay is allowed; versions 1 and 2 keep
/// no addresses; versions 1 to 3 have no internet byte, and it is on.
pub(crate) fn encode(s: &Stored) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(4);
    match &s.node {
        None => {
            w.u8(0);
        }
        Some(n) => {
            w.u8(1);
            // A node address is far shorter than the prefix allows.
            let _ = w.vec(Prefix::U16, n.address.to_string().as_bytes());
            w.u8(u8::from(n.enabled));
        }
    }
    w.u8(match s.policy {
        PathPolicy::RelayAllowed => 0,
        PathPolicy::DirectOnly => 1,
    });
    w.u8(u8::from(s.internet));
    // `known_addrs` gives each device at most eight, and the devices in order, once each.
    let addrs = known_addrs(s.addrs.iter().cloned());
    w.u16(u16::try_from(addrs.len()).unwrap_or(u16::MAX));
    for (id, list) in addrs.iter().take(usize::from(u16::MAX)) {
        w.fixed(id);
        w.u8(u8::try_from(list.len()).unwrap_or(0));
        for a in list {
            match a {
                SocketAddr::V4(v4) => w.u8(4).fixed(&v4.ip().octets()),
                SocketAddr::V6(v6) => w.u8(6).fixed(&v6.ip().octets()),
            };
            w.u16(a.port());
        }
    }
    w.into_bytes()
}

/// One stored address (see [`encode`]): only one a device could listen at, in the form
/// [`known_addrs`] keeps.
fn read_stored_addr(r: &mut Reader<'_>) -> Result<SocketAddr, String> {
    let bad = |_| "malformed network settings".to_owned();
    let ip = match r.u8().map_err(bad)? {
        4 => IpAddr::from(r.fixed::<4>().map_err(bad)?),
        6 => IpAddr::from(r.fixed::<16>().map_err(bad)?),
        _ => return Err("malformed network settings".into()),
    };
    let a = SocketAddr::new(ip, r.u16().map_err(bad)?);
    if qs_net::invite::portable(a) != a || !qs_net::invite::is_listen_address(&a) || qs_net::relay::is_virtual(a) {
        return Err("malformed network settings".into());
    }
    Ok(a)
}

pub(crate) fn decode(b: &[u8]) -> Result<Stored, String> {
    if b.is_empty() {
        return Ok(Stored::default());
    }
    let bad = |_| "malformed network settings".to_owned();
    let mut r = Reader::new(b);
    let version = r.u8().map_err(bad)?;
    if !(1..=4).contains(&version) {
        return Err("network settings from a newer version".into());
    }
    let node = match r.u8().map_err(bad)? {
        0 => None,
        1 => {
            let text = core::str::from_utf8(r.vec(Prefix::U16, 1, 1024).map_err(bad)?)
                .map_err(|_| "malformed network settings")?;
            let address = NodeAddress::parse(text).ok_or("malformed network settings")?;
            let enabled = match r.u8().map_err(bad)? {
                0 => false,
                1 => true,
                _ => return Err("malformed network settings".into()),
            };
            Some(NodeSettings { address, enabled })
        }
        _ => return Err("malformed network settings".into()),
    };
    let policy = match version {
        1 => PathPolicy::RelayAllowed,
        _ => match r.u8().map_err(bad)? {
            0 => PathPolicy::RelayAllowed,
            1 => PathPolicy::DirectOnly,
            _ => return Err("malformed network settings".into()),
        },
    };
    let internet = version < 4
        || match r.u8().map_err(bad)? {
            0 => false,
            1 => true,
            _ => return Err("malformed network settings".into()),
        };
    let mut addrs: KnownAddrs = Vec::new();
    if version >= 3 {
        for _ in 0..r.u16().map_err(bad)? {
            let id: DeviceId = r.fixed().map_err(bad)?;
            // In ascending order, each device once.
            if addrs.last().is_some_and(|(last, _)| *last >= id) {
                return Err("malformed network settings".into());
            }
            let n = usize::from(r.u8().map_err(bad)?);
            if !(1..=MAX_STORED_ADDRS).contains(&n) {
                return Err("malformed network settings".into());
            }
            let mut list = Vec::with_capacity(n);
            for _ in 0..n {
                let a = read_stored_addr(&mut r)?;
                if list.contains(&a) {
                    return Err("malformed network settings".into());
                }
                list.push(a);
            }
            addrs.push((id, list));
        }
    }
    r.finish().map_err(bad)?;
    Ok(Stored { node, policy, internet, addrs })
}

fn load(install: &mut qs_identity::Install) -> Result<Stored, crate::CoreError> {
    let bytes = install.load_network().map_err(|e| crate::CoreError::new(e.to_string()))?;
    decode(&bytes).map_err(crate::CoreError::new)
}

fn save(install: &mut qs_identity::Install, s: &Stored) -> Result<(), crate::CoreError> {
    install.save_network(&encode(s)).map_err(|e| crate::CoreError::new(e.to_string()))
}

/// The node setting stored in `install`, as `(address, switched on)`: for the command-line tool,
/// which reads and changes it without starting the service.
///
/// # Errors
/// The setting cannot be read.
pub fn stored_node(install: &mut qs_identity::Install) -> Result<Option<(String, bool)>, crate::CoreError> {
    Ok(load(install)?.node.map(|s| (s.address.to_string(), s.enabled)))
}

/// Stores the node setting in `install` (see [`stored_node`]); `None`: no node. A running
/// service reads it when it starts.
///
/// # Errors
/// A malformed address; the setting cannot be saved.
pub fn store_node(
    install: &mut qs_identity::Install,
    address: Option<&str>,
    enabled: bool,
) -> Result<(), crate::CoreError> {
    let node = match address {
        None => None,
        Some(a) => Some(NodeSettings {
            address: NodeAddress::parse(a).ok_or_else(|| crate::CoreError::new(BAD_ADDRESS))?,
            enabled,
        }),
    };
    let s = Stored { node, ..load(install)? };
    save(install, &s)
}

/// The path policy stored in `install`, for the command-line tool.
///
/// # Errors
/// The setting cannot be read.
pub fn stored_path_policy(install: &mut qs_identity::Install) -> Result<PathPolicy, crate::CoreError> {
    Ok(load(install)?.policy)
}

/// Stores the path policy in `install`. A running service reads it when it starts.
///
/// # Errors
/// The setting cannot be saved.
pub fn store_path_policy(install: &mut qs_identity::Install, policy: PathPolicy) -> Result<(), crate::CoreError> {
    let s = Stored { policy, ..load(install)? };
    save(install, &s)
}

/// Whether devices on other networks are found through public relays, as stored in `install`: for
/// the command-line tool.
///
/// # Errors
/// The setting cannot be read.
pub fn stored_internet(install: &mut qs_identity::Install) -> Result<bool, crate::CoreError> {
    Ok(load(install)?.internet)
}

/// Stores that setting in `install`. A running service reads it when it starts.
///
/// # Errors
/// The setting cannot be saved.
pub fn store_internet(install: &mut qs_identity::Install, on: bool) -> Result<(), crate::CoreError> {
    let s = Stored { internet: on, ..load(install)? };
    save(install, &s)
}

/// Shown for a malformed node address.
pub(crate) const BAD_ADDRESS: &str = "This is not a node address. One looks like qsnode://name:47810/ followed by 96 \
                                      letters and digits; ask whoever runs the node for it.";

/// An address on the internet, as opposed to this device's own networks: not loopback, private
/// (RFC 1918), shared (100.64.0.0/10, carrier-grade NAT and some VPNs), link-local, or IPv6
/// unique local.
#[must_use]
pub(crate) fn is_internet(ip: IpAddr) -> bool {
    match qs_net::canonical(SocketAddr::new(ip, 0)).ip() {
        IpAddr::V4(v) => {
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || crate::addr::is_shared(v))
        }
        IpAddr::V6(v) => !(v.is_loopback() || v.is_unspecified() || v.is_unique_local() || v.is_unicast_link_local()),
    }
}

/// F9: whether to accept a connection from `ip` before any handshake. Always, unless a node is
/// in use and `ip` is an internet address; then only if a paired device announced it lately, or
/// a paired device was reached there before.
pub(crate) fn admits(inner: &Inner, ip: IpAddr) -> bool {
    if !is_internet(ip) {
        return true;
    }
    {
        let st = lock(&inner.coord);
        if !st.settings.as_ref().is_some_and(|s| s.enabled) || st.expects(ip, qs_net::now_ms()) {
            return true;
        }
    }
    let ip = qs_net::canonical(SocketAddr::new(ip, 0)).ip();
    lock(&inner.peers).values().any(|s| s.addrs.iter().any(|a| qs_net::canonical(*a).ip() == ip))
}

fn changed(inner: &Inner) {
    inner.emit(CoreEvent::NodeChanged(inner.node_info()));
}

fn set_state(inner: &Inner, state: LinkState, problem: Option<String>) {
    {
        let mut st = lock(&inner.coord);
        if st.state == state && st.problem == problem {
            return;
        }
        st.state = state;
        st.problem = problem;
        if state != LinkState::Connected {
            st.observed = None;
            st.out = None;
            st.offers = Offers::default();
            st.nat = NatMapping::Unknown;
            st.relay_link = None;
            st.disputed = None;
            st.opens.clear();
        }
    }
    changed(inner);
}

/// Keeps the connection to the node while one is set and switched on.
pub(crate) async fn run(inner: Arc<Inner>) {
    let mut settings_rx = inner.coord_changed.subscribe();
    let mut stop = inner.shutdown.subscribe();
    let mut wait = RETRY_FIRST;
    loop {
        let settings = lock(&inner.coord).settings.clone().filter(|s| s.enabled);
        let Some(s) = settings else {
            set_state(&inner, LinkState::Off, None);
            tokio::select! {
                r = settings_rx.changed() => if r.is_err() { return },
                () = stopped(&mut stop) => return,
            }
            wait = RETRY_FIRST;
            continue;
        };
        set_state(&inner, LinkState::Connecting, None);
        let r = tokio::select! {
            r = link(&inner, &s.address) => r,
            _ = settings_rx.changed() => { wait = RETRY_FIRST; continue }
            () = stopped(&mut stop) => return,
        };
        let reached = r.as_ref().is_ok_and(|reached| *reached);
        let problem = match r {
            Ok(_) => "the connection to the node ended".to_owned(),
            Err(e) => e,
        };
        set_state(&inner, LinkState::Unreachable, Some(problem));
        if reached {
            wait = RETRY_FIRST;
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            r = settings_rx.changed() => { if r.is_err() { return } wait = RETRY_FIRST; continue }
            () = stopped(&mut stop) => return,
        }
        wait = (wait * 2).min(RETRY_MAX);
    }
}

/// Ends the connection to the node however [`link`] stops, also when [`run`] drops it.
struct Link {
    conn: quinn::Connection,
    writer: tokio::task::JoinHandle<()>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.writer.abort();
        self.conn.close(0u32.into(), b"");
    }
}

/// The relay stream of a connection to the node, feeding this device's [`RelaySocket`]. When
/// it stops, every relay channel of the connection is gone.
struct RelayPump {
    relay: Arc<RelaySocket>,
    link: u32,
    writer: tokio::task::JoinHandle<()>,
    reader: tokio::task::JoinHandle<()>,
}

impl Drop for RelayPump {
    fn drop(&mut self) {
        self.writer.abort();
        self.reader.abort();
        self.relay.detach(self.link);
    }
}

/// Opens the relay stream on `conn` and connects it to this device's relay socket.
async fn start_relay(inner: &Inner, conn: &quinn::Connection) -> Result<RelayPump, String> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    let start = RelayFrame::Start.encode().map_err(|e| e.to_string())?;
    write_frame(&mut send, &start).await.map_err(|e| e.to_string())?;
    let relay = inner.node.relay().clone();
    let carrier = relay.attach();
    let link = carrier.link;
    let mut outgoing = carrier.outgoing;
    let writer = tokio::spawn(async move {
        while let Some((channel, packet)) = outgoing.recv().await {
            // Packets larger than the node takes are QUIC looking for the path's limit: dropped.
            let Ok(f) = (RelayFrame::Data { channel, packet }).encode() else { continue };
            if write_frame(&mut send, &f).await.is_err() {
                break;
            }
        }
        let _ = send.finish();
    });
    let r = relay.clone();
    let reader = tokio::spawn(async move {
        while let Ok(Some(RelayFrame::Data { channel, packet })) = read_relay_frame(&mut recv).await {
            r.deliver(link, channel, packet);
        }
    });
    Ok(RelayPump { relay, link, writer, reader })
}

/// One connection to the node, until it fails. `Ok(true)`: it was up for a while.
///
/// IPv4 first: the address the node sees over IPv4 is the one a NAT gives this device, which
/// the device cannot learn otherwise; its global IPv6 address it knows from its own interfaces.
async fn link(inner: &Arc<Inner>, address: &NodeAddress) -> Result<bool, String> {
    let ipv6 = inner.node.is_ipv6();
    let mut addrs: Vec<SocketAddr> =
        address.resolve().await.map_err(|e| e.to_string())?.into_iter().filter(|a| ipv6 || a.is_ipv4()).collect();
    addrs.sort_by_key(SocketAddr::is_ipv6);
    let mut conn = None;
    let mut last = format!("cannot reach {}", address.host_port());
    for a in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, inner.node.connect_node(a, address.fingerprint)).await {
            Ok(Ok(c)) => {
                conn = Some((c, a));
                break;
            }
            Ok(Err(e)) => last = format!("cannot reach {}: {e}", address.host_port()),
            Err(_) => last = format!("{} did not answer", address.host_port()),
        }
    }
    let (conn, node_addr) = conn.ok_or(last)?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    let hello = (ToNode::Hello { version: VERSION }).encode().map_err(|e| e.to_string())?;
    write_frame(&mut send, &hello).await.map_err(|e| e.to_string())?;
    let (observed, offers) = match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut recv)).await {
        Ok(Ok(Some((ty, body)))) => match FromNode::decode(ty, &body) {
            Ok(FromNode::Welcome { version: VERSION, observed, offers }) => (observed, offers),
            _ => return Err("the node answered in a way this version does not understand".into()),
        },
        Ok(Ok(None) | Err(_)) if conn.close_reason().is_some() => {
            return Err("the node closed the connection: it may run an older version".into());
        }
        _ => return Err("the node did not answer".into()),
    };
    let policy = lock(&inner.coord).policy;
    let use_relay = offers.relay && policy == PathPolicy::RelayAllowed;
    let pump = if use_relay { Some(start_relay(inner, &conn).await?) } else { None };
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(OUTBOX);
    let link_id = {
        let mut st = lock(&inner.coord);
        st.state = LinkState::Connected;
        st.problem = None;
        st.observed = Some(observed);
        st.out = Some(tx.clone());
        st.offers = offers;
        st.nat = NatMapping::Unknown;
        st.relay_link = None;
        st.disputed = None;
        st.link_id = st.link_id.wrapping_add(1);
        st.link_id
    };
    if pump.is_some()
        && let Ok(f) = (ToNode::Listen { slot: inner.relay_slot, token: *inner.relay_token }).encode()
    {
        let _ = tx.try_send(f);
    }
    changed(inner);
    inner.log("info", format!("Connected to the coordination node at {}.", address.host_port()));
    if !offers.relay && policy == PathPolicy::RelayAllowed {
        inner.log(
            "info",
            "The coordination node does not relay: devices that cannot reach each other directly will not connect.",
        );
    }
    let writer = tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            if write_frame(&mut send, &f).await.is_err() {
                break;
            }
        }
        let _ = send.finish();
    });
    let link = Link { conn, writer };
    if offers.probe_port != 0 {
        tokio::spawn(probe(inner.clone(), link_id, node_addr, offers.probe_port, address.fingerprint));
    }
    let started = std::time::Instant::now();
    let mut claimed: HashMap<Mailbox, [u8; 32]> = HashMap::new();
    let mut inboxes: HashMap<Mailbox, (DeviceId, Arc<DirKey>)> = HashMap::new();
    let (mut warned, mut relay_warned) = (false, false);
    let mut tick = tokio::time::interval(ANNOUNCE_EVERY);
    let end = loop {
        tokio::select! {
            _ = tick.tick() => {
                inboxes = claim(inner, &tx, &mut claimed);
                announce(inner, &tx, false, None);
            }
            f = read_frame(&mut recv) => match f {
                Ok(Some((ty, body))) => match FromNode::decode(ty, &body) {
                    Ok(FromNode::Deliver { envelope }) => received(inner, &inboxes, &envelope),
                    Ok(FromNode::Observed { observed }) => {
                        {
                            let mut st = lock(&inner.coord);
                            st.observed = Some(observed);
                            st.disputed = None;
                        }
                        changed(inner);
                        announce(inner, &tx, false, None);
                        if offers.probe_port != 0 {
                            tokio::spawn(probe(inner.clone(), link_id, node_addr, offers.probe_port, address.fingerprint));
                        }
                    }
                    Ok(FromNode::Claimed { status: ClaimStatus::Taken | ClaimStatus::Limit, .. }) => {
                        if !warned {
                            warned = true;
                            inner.log("warning", "The coordination node refused a mailbox; messages from some paired devices may not arrive through it.");
                        }
                    }
                    Ok(FromNode::Listening { slot, status }) if slot == inner.relay_slot => {
                        if let (RelayStatus::Ok, Some(p)) = (status, &pump) {
                            lock(&inner.coord).relay_link = Some(p.link);
                            changed(inner);
                            announce(inner, &tx, false, None);
                        } else if !relay_warned {
                            relay_warned = true;
                            inner.log("warning", "The coordination node refused this device's relay slot: devices that cannot reach this one directly will not connect.");
                        }
                    }
                    Ok(FromNode::Opened { request, channel, status }) => {
                        let waiting = lock(&inner.coord).opens.remove(&request);
                        let r = if status == RelayStatus::Ok { Ok(channel) } else { Err(status) };
                        let unclaimed = match waiting {
                            Some(w) => w.send(r).err().and_then(Result::ok),
                            None => r.ok(),
                        };
                        // Nobody waits for this channel any more: close it again.
                        if let Some(ch) = unclaimed
                            && let Ok(f) = (ToNode::Close { channel: ch }).encode()
                        {
                            let _ = tx.try_send(f);
                        }
                    }
                    Ok(FromNode::Closed { channel }) => {
                        if let Some(p) = &pump {
                            p.relay.close(p.link, channel);
                        }
                    }
                    Ok(_) => {}
                    Err(e) => break e.to_string(),
                },
                Ok(None) => break "the node closed the connection".to_owned(),
                Err(e) => break e.to_string(),
            },
        }
    };
    drop(pump);
    drop(link);
    let reached = started.elapsed() > ANNOUNCE_EVERY;
    inner.log("warning", format!("Lost the connection to the coordination node ({end}). Trying again."));
    Ok(reached)
}

/// Checks what this device's NAT does (QS-DOC-05 §11.1): connects to the node's probe port from
/// the same socket, and compares the address the probe port sees with the one the main port
/// sees. A different port means the NAT gives each destination its own mapping. The result
/// counts only while connection `link_id` to the node is up.
async fn probe(inner: Arc<Inner>, link_id: u64, node: SocketAddr, port: u16, pin: [u8; 48]) {
    let probe_addr = SocketAddr::new(node.ip(), port);
    let seen = tokio::time::timeout(PROBE_TIMEOUT, async {
        let conn = inner.node.connect_node(probe_addr, pin).await.ok()?;
        let r = async {
            let (mut send, mut recv) = conn.open_bi().await.ok()?;
            write_frame(&mut send, &(ToNode::Hello { version: VERSION }).encode().ok()?).await.ok()?;
            let (ty, body) = read_frame(&mut recv).await.ok()??;
            match FromNode::decode(ty, &body).ok()? {
                FromNode::Welcome { observed, .. } => Some(observed),
                _ => None,
            }
        }
        .await;
        conn.close(0u32.into(), b"");
        r
    })
    .await
    .ok()
    .flatten();
    let own = own_addresses(&inner);
    let nat = {
        let mut st = lock(&inner.coord);
        if st.link_id != link_id || st.state != LinkState::Connected {
            return;
        }
        let Some(main) = st.observed else { return };
        let nat = classify(main, seen, &own);
        if st.nat == nat {
            return;
        }
        st.nat = nat;
        nat
    };
    changed(&inner);
    let text = match nat {
        NatMapping::Unknown => "could not be checked (the node's probe port did not answer)",
        NatMapping::None => "none: the node sees this device's own address",
        NatMapping::Independent => {
            "one public address and port for every destination; other devices can usually reach this one"
        }
        NatMapping::Dependent => {
            "a new public port for each destination; other devices usually cannot reach this one directly, so sessions with them go through the relay"
        }
    };
    inner.log("info", format!("This network's NAT: {text}."));
    // Not `if let Some(tx) = lock(..).out.clone()`: the guard would live through the block, and
    // `announce` takes the lock again.
    let out = lock(&inner.coord).out.clone();
    if let Some(tx) = out {
        announce(&inner, &tx, false, None);
    }
}

/// What the NAT does, from the address the node's main port sees (`main`) and the one its
/// probe port sees from the same socket (`probe`). `own`: this device's own addresses.
pub(crate) fn classify(main: SocketAddr, probe: Option<SocketAddr>, own: &[SocketAddr]) -> NatMapping {
    let main = qs_net::canonical(main);
    match probe.map(qs_net::canonical) {
        None => NatMapping::Unknown,
        Some(p) if p != main => NatMapping::Dependent,
        Some(_) if own.iter().any(|a| qs_net::canonical(*a) == main) => NatMapping::None,
        Some(_) => NatMapping::Independent,
    }
}

/// This device's own addresses with its QUIC port: what it advertises, and its interfaces'.
fn own_addresses(inner: &Inner) -> Vec<SocketAddr> {
    let mut v = inner.reachable_at();
    if let Ok(local) = inner.node.local_addr() {
        v.extend(crate::addr::local_addrs(local.is_ipv6()).into_iter().map(|ip| SocketAddr::new(ip, local.port())));
        if !local.ip().is_unspecified() {
            v.push(local);
        }
    }
    v
}

/// The mailboxes this device receives in: one per paired device and signaling key (current and
/// previous). Claims the new ones and releases the ones no longer needed; returns them with the
/// device and key each belongs to.
fn claim(
    inner: &Inner,
    tx: &mpsc::Sender<Vec<u8>>,
    claimed: &mut HashMap<Mailbox, [u8; 32]>,
) -> HashMap<Mailbox, (DeviceId, Arc<DirKey>)> {
    let mut want: HashMap<Mailbox, ([u8; 32], DeviceId, Arc<DirKey>)> = HashMap::new();
    {
        let install = lock(&inner.install);
        let trust = install.trust();
        for r in trust.records() {
            if trust.is_revoked(r.device_id(), r.peer().sig_pk()) {
                continue;
            }
            for k in std::iter::once(r.k_sig()).chain(r.k_sig_prev()) {
                let Ok(dk) = k_dir(k, r.device_id(), &inner.me) else { continue };
                let Ok((mailbox, token)) = dk.node_mailbox() else { continue };
                want.insert(mailbox, (token, *r.device_id(), Arc::new(dk)));
            }
        }
    }
    claimed.retain(|m, _| {
        let keep = want.contains_key(m);
        if !keep && let Ok(f) = (ToNode::Release { mailbox: *m }).encode() {
            let _ = tx.try_send(f);
        }
        keep
    });
    for (m, (token, _, _)) in &want {
        if !claimed.contains_key(m)
            && let Ok(f) = (ToNode::Claim { mailbox: *m, token: *token }).encode()
            && tx.try_send(f).is_ok()
        {
            claimed.insert(*m, *token);
        }
    }
    want.into_iter().map(|(m, (_, peer, dk))| (m, (peer, dk))).collect()
}

/// This device's addresses for devices on other networks: the one the node sees first (or, if
/// a paired device saw another public address, that one first), then the ones it has on its
/// own networks (link-local IPv6 left out: its zone means nothing elsewhere).
fn candidates(inner: &Inner) -> Vec<Candidate> {
    let mut hosts = Vec::new();
    for a in inner.reachable_at() {
        let a = qs_net::invite::portable(a);
        let link_local = matches!(a, SocketAddr::V6(s) if s.ip().is_unicast_link_local());
        if !link_local && !hosts.contains(&a) && qs_net::invite::is_listen_address(&a) {
            hosts.push(a);
        }
    }
    let (observed, disputed) = {
        let st = lock(&inner.coord);
        (st.observed, st.disputed)
    };
    let mut v: Vec<Candidate> = Vec::new();
    let mut add = |kind, addr: SocketAddr| {
        if qs_net::invite::is_listen_address(&addr) && !v.iter().any(|c| c.addr == addr) {
            v.push(Candidate { kind, addr });
        }
    };
    for a in disputed.into_iter().chain(observed) {
        let kind = if hosts.contains(&a) { CandidateKind::Host } else { CandidateKind::Reflexive };
        add(kind, a);
    }
    for a in hosts {
        add(CandidateKind::Host, a);
    }
    v.truncate(MAX_CANDIDATES);
    v
}

/// This device's relay slot, while it holds it.
fn relay_slot(inner: &Inner) -> Option<Slot> {
    lock(&inner.coord).relay_link.map(|_| inner.relay_slot)
}

/// Where this device sees `peer` on a direct session over IPv4 from the internet, if one is up
/// (the `seen` of [`SignalBody::Paths`]).
fn seen(inner: &Inner, peer: &DeviceId) -> Option<SocketAddr> {
    let peers = lock(&inner.peers);
    let a = qs_net::quic::remote_address(&peers.get(peer)?.session.as_ref()?.conn);
    (a.is_ipv4() && is_internet(a.ip())).then_some(a)
}

/// Posts this device's paths to every paired device, or only to `only`.
fn announce(inner: &Inner, tx: &mpsc::Sender<Vec<u8>>, connect: bool, only: Option<DeviceId>) {
    let candidates = candidates(inner);
    let relay = relay_slot(inner);
    if candidates.is_empty() && relay.is_none() {
        return;
    }
    let nat = lock(&inner.coord).nat;
    let cert_fp = *inner.node.cert_fingerprint();
    let keys: Vec<(DeviceId, Zeroizing<[u8; 32]>)> = {
        let install = lock(&inner.install);
        let trust = install.trust();
        trust
            .records()
            .iter()
            .filter(|r| !trust.is_revoked(r.device_id(), r.peer().sig_pk()))
            .filter(|r| only.is_none_or(|o| o == *r.device_id()))
            .map(|r| (*r.device_id(), Zeroizing::new(*r.k_sig())))
            .collect()
    };
    for (peer, k) in keys {
        let Ok(dk) = k_dir(&k, &inner.me, &peer) else { continue };
        let Ok((mailbox, _)) = dk.node_mailbox() else { continue };
        let pt = SignalPlaintext {
            sender: inner.me,
            counter: inner.counter.next(),
            timestamp_ms: qs_net::now_ms(),
            body: SignalBody::Paths {
                cert_fp,
                candidates: candidates.clone(),
                connect,
                nat,
                relay,
                seen: seen(inner, &peer),
            },
        };
        if let Ok(envelope) = dk.seal(&mailbox, &pt)
            && let Ok(f) = (ToNode::Post { envelope }).encode()
        {
            let _ = tx.try_send(f);
        }
    }
}

/// F9: before connecting to `peer`, tell it through the node, so it accepts this device's
/// address and connects back. Nothing happens without a node connection, or if `peer` was
/// signalled in the last [`SIGNAL_GAP_MS`].
pub(crate) fn signal(inner: &Inner, peer: DeviceId) {
    let now = qs_net::now_ms();
    let tx = {
        let mut st = lock(&inner.coord);
        let Some(tx) = st.out.clone() else { return };
        if st.signalled.get(&peer).is_some_and(|t| now < t.saturating_add(SIGNAL_GAP_MS)) {
            return;
        }
        st.signalled.insert(peer, now);
        tx
    };
    announce(inner, &tx, true, Some(peer));
}

/// An envelope from the node: open it with the key of the mailbox it came to, then check its
/// sender, age and counter, as for a LAN beacon.
fn received(inner: &Arc<Inner>, inboxes: &HashMap<Mailbox, (DeviceId, Arc<DirKey>)>, envelope: &[u8]) {
    let Some(tag) = envelope_tag(envelope) else { return };
    let Some((peer, key)) = inboxes.get(&tag) else { return };
    let Ok(pt) = key.open(envelope) else { return };
    if pt.sender != *peer || !check_fresh(pt.timestamp_ms, qs_net::now_ms()) {
        return;
    }
    if !lock(&inner.node_replay).entry(*peer).or_default().accept(pt.counter) {
        return;
    }
    match pt.body {
        // Stage N2 devices.
        SignalBody::Candidates { cert_fp, addrs, connect } => {
            let paths = Paths { addrs, reflexive: Vec::new(), nat: NatMapping::Unknown, relay: None };
            learned(inner, *peer, &paths, cert_fp, connect);
        }
        SignalBody::Paths { cert_fp, candidates, connect, nat, relay, seen } => {
            let paths = Paths {
                addrs: candidates.iter().map(|c| c.addr).collect(),
                reflexive: candidates.iter().filter(|c| c.kind == CandidateKind::Reflexive).map(|c| c.addr).collect(),
                nat,
                relay,
            };
            if let Some(a) = seen {
                check_seen(inner, *peer, a);
            }
            learned(inner, *peer, &paths, cert_fp, connect);
        }
        _ => {}
    }
}

/// What a paired device announced about its paths.
struct Paths {
    addrs: Vec<SocketAddr>,
    reflexive: Vec<SocketAddr>,
    nat: NatMapping,
    relay: Option<Slot>,
}

/// QS-VR-025: a paired device says where it sees this one, on a direct session over IPv4. If
/// that is not the public IP address the node reports, the node may be misreporting it (or this
/// network sends from several public addresses). The address the paired device saw is then
/// announced first, and the user is told once.
fn check_seen(inner: &Inner, peer: DeviceId, seen: SocketAddr) {
    if !seen.is_ipv4() || !is_internet(seen.ip()) {
        return;
    }
    let first = {
        let mut st = lock(&inner.coord);
        let Some(observed) = st.observed.filter(SocketAddr::is_ipv4) else { return };
        if observed.ip() == seen.ip() {
            if st.disputed.take().is_none() {
                return;
            }
            None
        } else {
            if st.disputed.is_some_and(|d| d.ip() == seen.ip()) {
                return;
            }
            st.disputed = Some(seen);
            Some(observed)
        }
    };
    changed(inner);
    if let Some(observed) = first {
        let name = inner.peer_name(&peer);
        inner.log(
            "warning",
            format!(
                "\"{name}\" sees this device at {}, but the coordination node reports {}. Paired devices are told \
                 both. Connections still need each device's certificate and keys.",
                seen.ip(),
                observed.ip()
            ),
        );
    }
}

fn learned(inner: &Arc<Inner>, peer: DeviceId, paths: &Paths, cert_fp: [u8; 48], connect: bool) {
    let addrs = &paths.addrs;
    let now = qs_net::now_ms();
    {
        let mut st = lock(&inner.coord);
        if connect {
            // The device is connecting already: connecting back needs no signal of its own.
            st.signalled.insert(peer, now);
        }
        if st.expected.len() >= MAX_EXPECTED {
            st.expected.retain(|_, until| *until >= now);
        }
        for a in addrs.iter().filter(|a| is_internet(a.ip())) {
            if st.expected.len() < MAX_EXPECTED || st.expected.contains_key(&a.ip()) {
                st.expected.insert(a.ip(), now + EXPECT_FOR_MS);
            }
        }
    }
    let (became_online, wants) = {
        let mut peers = lock(&inner.peers);
        let Some(s) = peers.get_mut(&peer) else { return };
        let mut new = false;
        // Learned last-to-first, so the sender's first choice ends up first.
        for a in addrs.iter().rev() {
            new |= s.learn(*a);
        }
        new |= s.relay_slot != paths.relay && paths.relay.is_some();
        s.relay_slot = paths.relay;
        s.nat = paths.nat;
        s.reflexive.clone_from(&paths.reflexive);
        if new || s.cert_fp != Some(cert_fp) || connect {
            s.try_now();
        }
        s.cert_fp = Some(cert_fp);
        s.heard(now);
        let became = !s.was_online;
        s.was_online = true;
        (became, connect || s.should_connect(now))
    };
    if became_online {
        inner.emit(CoreEvent::PeersChanged);
    }
    if wants {
        crate::session::ensure_session(inner.clone(), peer);
    }
}

/// Opens a relay channel to `slot` (QS-DOC-05 §11.3) and returns its virtual address, to
/// connect to through the relay endpoint. Close it with [`close_channel`].
pub(crate) async fn open_channel(inner: &Inner, slot: Slot) -> Result<SocketAddr, String> {
    let (rx, link, request) = {
        let mut st = lock(&inner.coord);
        let (Some(link), Some(tx)) = (st.relay_link, st.out.clone()) else {
            return Err("the coordination node's relay is not in use".into());
        };
        st.next_request = st.next_request.wrapping_add(1);
        let request = st.next_request;
        let f = (ToNode::Open { request, slot }).encode().map_err(|e| e.to_string())?;
        let (otx, orx) = oneshot::channel();
        st.opens.insert(request, otx);
        if tx.try_send(f).is_err() {
            st.opens.remove(&request);
            return Err("the connection to the coordination node is busy".into());
        }
        (orx, link, request)
    };
    match tokio::time::timeout(OPEN_TIMEOUT, rx).await {
        Ok(Ok(Ok(channel))) => Ok(virtual_addr(link, channel)),
        Ok(Ok(Err(status))) => Err(match status {
            RelayStatus::Absent => "the device is not connected to the relay".into(),
            RelayStatus::Limit => "the relay is at its limit".into(),
            RelayStatus::Off => "the coordination node does not relay".into(),
            RelayStatus::Ok | RelayStatus::Taken => "the relay refused the channel".into(),
        }),
        Ok(Err(_)) => Err("the connection to the coordination node ended".into()),
        Err(_) => {
            lock(&inner.coord).opens.remove(&request);
            Err("the relay did not answer".into())
        }
    }
}

/// Closes the relay channel behind virtual address `addr`, if it is still open: the node tells
/// the other end.
pub(crate) fn close_channel(inner: &Inner, addr: SocketAddr) {
    let Some((link, channel)) = channel_of(addr) else { return };
    let relay = inner.node.relay();
    if !relay.is_open(addr) {
        return;
    }
    relay.close(link, channel);
    let st = lock(&inner.coord);
    if st.relay_link == Some(link)
        && let Some(tx) = &st.out
        && let Ok(f) = (ToNode::Close { channel }).encode()
    {
        let _ = tx.try_send(f);
    }
}

/// Closes the relay channel of `conn` once the connection ends.
pub(crate) fn close_channel_when_closed(inner: &Arc<Inner>, conn: &quinn::Connection) {
    let addr = conn.remote_address();
    if channel_of(addr).is_none() {
        return;
    }
    let (inner, conn) = (inner.clone(), conn.clone());
    tokio::spawn(async move {
        conn.closed().await;
        close_channel(&inner, addr);
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn internet_addresses() {
        for ip in ["203.0.113.7", "8.8.8.8", "100.63.255.255", "100.128.0.1", "2001:db8::1", "2a00::1"] {
            assert!(is_internet(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.20",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd12:3456::1",
            "::ffff:192.168.1.20",
        ] {
            assert!(!is_internet(ip.parse().unwrap()), "{ip}");
        }
        assert!(is_internet("::ffff:203.0.113.7".parse().unwrap()), "an IPv4-mapped internet address");
    }

    #[test]
    fn settings_round_trip() {
        let fp = "cd".repeat(48);
        let n = NodeSettings {
            address: NodeAddress::parse(&format!("qsnode://node.example:47810/{fp}")).unwrap(),
            enabled: true,
        };
        let s = Stored { node: Some(n.clone()), ..Stored::default() };
        assert_eq!(decode(&encode(&s)).unwrap(), s);
        let off = Stored {
            node: Some(NodeSettings { enabled: false, ..n.clone() }),
            policy: PathPolicy::DirectOnly,
            internet: false,
            addrs: Vec::new(),
        };
        assert_eq!(decode(&encode(&off)).unwrap(), off);
        let none = Stored { policy: PathPolicy::DirectOnly, ..Stored::default() };
        assert_eq!(decode(&encode(&none)).unwrap(), none);
        assert_eq!(decode(&[]).unwrap(), Stored::default(), "no file yet");
        assert!(Stored::default().internet, "on until the user switches it off");
        assert!(decode(&[5, 0, 0, 0, 0, 0]).is_err(), "a newer version");
        assert_eq!(decode(&[4, 0, 0, 0, 0, 0]).unwrap(), Stored { internet: false, ..Stored::default() });
        assert!(decode(&[4, 0, 0, 0, 0, 0, 0]).is_err(), "trailing bytes");
        assert!(decode(&[4, 0, 2, 1, 0, 0]).is_err(), "an unknown policy");
        assert!(decode(&[4, 0, 0, 2, 0, 0]).is_err(), "neither on nor off");
        assert!(decode(&[4, 0, 0, 1, 0]).is_err(), "no device count");
        // Version 3 (before lines): nothing about them, so they are on.
        assert_eq!(decode(&[3, 0, 1, 0, 0]).unwrap(), Stored { policy: PathPolicy::DirectOnly, ..Stored::default() });
        assert!(decode(&[3, 0, 0, 0, 0, 0]).is_err(), "trailing bytes in version 3");
        // Version 2 (stage N3): no addresses.
        assert_eq!(decode(&[2, 0, 1]).unwrap(), Stored { policy: PathPolicy::DirectOnly, ..Stored::default() });
        assert!(decode(&[2, 0, 0, 0]).is_err(), "trailing bytes in version 2");
        assert!(decode(&[2, 0]).is_err(), "no policy");
        // Version 1 (stage N2): no policy byte, the relay is allowed.
        assert_eq!(decode(&[1, 0]).unwrap(), Stored::default());
        let mut v1 = vec![1u8, 1];
        let text = n.address.to_string();
        v1.extend((text.len() as u16).to_be_bytes());
        v1.extend(text.as_bytes());
        v1.push(1);
        assert_eq!(decode(&v1).unwrap(), Stored { node: Some(n), ..Stored::default() });
        assert!(decode(&[1, 0, 0]).is_err(), "trailing bytes in version 1");
    }

    #[test]
    fn known_addresses_round_trip_in_one_form() {
        let a = |s: &str| -> SocketAddr { s.parse().unwrap() };
        let (x, y) = ([7u8; 32], [3u8; 32]);
        let s = Stored {
            addrs: vec![
                (x, vec![a("100.101.102.103:47801"), a("[fe80::1%4]:47801"), a("[::ffff:192.168.1.20]:47801")]),
                (y, vec![a("[2001:db8::5]:47801")]),
                ([9; 32], Vec::new()),
            ],
            ..Stored::default()
        };
        let back = decode(&encode(&s)).unwrap();
        // By device ID; no zones, IPv4-mapped as IPv4; a device without addresses left out.
        assert_eq!(
            back.addrs,
            [
                (y, vec![a("[2001:db8::5]:47801")]),
                (x, vec![a("100.101.102.103:47801"), a("[fe80::1]:47801"), a("192.168.1.20:47801")]),
            ]
        );
        assert_eq!(encode(&back), encode(&s), "one form");
        // What could not be listened at, a relay path, and repeats are not kept; at most eight.
        let many: Vec<SocketAddr> = (1..=12).map(|i| a(&format!("10.0.0.{i}:47801"))).collect();
        let s = Stored {
            addrs: vec![(
                x,
                [
                    vec![a("0.0.0.0:47801"), a("10.0.0.1:0"), qs_net::relay::virtual_addr(1, 2), a("10.0.0.1:47801")],
                    many,
                ]
                .concat(),
            )],
            ..Stored::default()
        };
        let kept = &decode(&encode(&s)).unwrap().addrs[0].1;
        assert_eq!(kept.len(), MAX_STORED_ADDRS);
        assert_eq!(kept[..2], [a("10.0.0.1:47801"), a("10.0.0.2:47801")]);
        // Strict decoding: one form only.
        let one = |id: u8, addr: &[u8]| [&[id; 32][..], &[1u8], addr].concat();
        let v4 = [4u8, 10, 0, 0, 1, 0xBA, 0xB9]; // 10.0.0.1:47801
        let file = |devices: &[Vec<u8>]| {
            let mut b = vec![4u8, 0, 0, 1];
            b.extend(u16::try_from(devices.len()).unwrap().to_be_bytes());
            for d in devices {
                b.extend(d);
            }
            b
        };
        assert_eq!(decode(&file(&[one(1, &v4)])).unwrap().addrs, [([1; 32], vec![a("10.0.0.1:47801")])]);
        assert!(decode(&file(&[one(2, &v4), one(1, &v4)])).is_err(), "out of order");
        assert!(decode(&file(&[one(1, &v4), one(1, &v4)])).is_err(), "a device twice");
        assert!(decode(&file(&[[&[1u8; 32][..], &[0u8]].concat()])).is_err(), "no address");
        assert!(decode(&file(&[[&[1u8; 32][..], &[2u8], &v4, &v4].concat()])).is_err(), "an address twice");
        assert!(decode(&file(&[[&[1u8; 32][..], &[9u8]].concat()])).is_err(), "more than eight");
        assert!(decode(&file(&[one(1, &[4, 10, 0, 0, 1, 0, 0])])).is_err(), "port 0");
        assert!(decode(&file(&[one(1, &[5, 10, 0, 0, 1, 0, 1])])).is_err(), "unknown family");
        let mapped = [&[6u8][..], &[0; 10], &[0xFF, 0xFF, 10, 0, 0, 1], &[0xBA, 0xB9]].concat();
        assert!(decode(&file(&[one(1, &mapped)])).is_err(), "IPv4-mapped");
        let relayed = [&[6u8][..], &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2], &[0, 1]].concat();
        assert!(decode(&file(&[one(1, &relayed)])).is_err(), "a relay path");
    }

    #[test]
    fn nat_behaviour_from_two_observations() {
        let own = ["192.168.1.5:47801".parse().unwrap(), "[2001:db8::5]:47801".parse().unwrap()];
        let a = |s: &str| -> SocketAddr { s.parse().unwrap() };
        assert_eq!(classify(a("203.0.113.7:40000"), None, &own), NatMapping::Unknown);
        assert_eq!(classify(a("203.0.113.7:40000"), Some(a("203.0.113.7:40001")), &own), NatMapping::Dependent);
        assert_eq!(classify(a("203.0.113.7:40000"), Some(a("203.0.113.7:40000")), &own), NatMapping::Independent);
        assert_eq!(classify(a("192.168.1.5:47801"), Some(a("192.168.1.5:47801")), &own), NatMapping::None);
        assert_eq!(
            classify(a("[2001:db8::5]:47801"), Some(a("[::ffff:192.168.1.5]:47801")), &own),
            NatMapping::Dependent,
            "another address altogether"
        );
        assert_eq!(classify(a("[::ffff:203.0.113.7]:4"), Some(a("203.0.113.7:4")), &own), NatMapping::Independent);
    }

    #[test]
    fn expected_addresses_expire() {
        let mut st = NodeState::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        st.expected.insert(ip, 1_000 + EXPECT_FOR_MS);
        assert!(st.expects(ip, 1_000));
        assert!(st.expects(ip, 1_000 + EXPECT_FOR_MS));
        assert!(!st.expects(ip, 1_001 + EXPECT_FOR_MS));
        assert!(!st.expects("203.0.113.8".parse().unwrap(), 1_000));
    }
}
