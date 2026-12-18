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
//! `Candidates` envelope with `connect` set, and the other device connects back at the same
//! time, which also gets through many NATs. While a node is in use, a connection from an
//! internet address is accepted only from an address a paired device announced in the last
//! [`EXPECT_FOR_MS`], or where a paired device was reached before ([`admits`]).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use qs_net::node::{ClaimStatus, FromNode, Mailbox, NodeAddress, ToNode, VERSION, read_frame, write_frame};
use qs_net::signal::{DirKey, MAX_CANDIDATES, SignalBody, SignalPlaintext, check_fresh, envelope_tag, k_dir};
use qs_proto::identity::DeviceId;
use qs_wire::{Prefix, Reader, Writer};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::service::{Inner, lock};
use crate::{CoreEvent, NodeInfo};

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
    pub state: LinkState,
    /// This device's address as the node sees it.
    pub observed: Option<SocketAddr>,
    pub problem: Option<String>,
    /// Frames for the node, while connected.
    pub out: Option<mpsc::Sender<Vec<u8>>>,
    /// When a connect signal last went to each device.
    pub signalled: HashMap<DeviceId, u64>,
    /// Internet addresses paired devices announced, and until when they may connect (F9).
    pub expected: HashMap<IpAddr, u64>,
}

impl NodeState {
    pub(crate) fn info(&self) -> NodeInfo {
        let state = match (self.settings.as_ref().map(|s| s.enabled), self.state) {
            (None | Some(false), _) | (_, LinkState::Off) => "off",
            (_, LinkState::Connecting) => "connecting",
            (_, LinkState::Connected) => "connected",
            (_, LinkState::Unreachable) => "unreachable",
        };
        NodeInfo {
            address: self.settings.as_ref().map(|s| s.address.to_string()),
            enabled: self.settings.as_ref().is_some_and(|s| s.enabled),
            state,
            observed: self.observed.map(|a| a.to_string()),
            problem: self.problem.clone(),
        }
    }

    /// Whether to accept a connection from internet address `ip` at `now_ms` ([`admits`]).
    fn expects(&self, ip: IpAddr, now_ms: u64) -> bool {
        self.expected.get(&ip).is_some_and(|until| now_ms <= *until)
    }
}

/// Settings file (`network.db`, encrypted by the install):
/// `uint8 version = 1 ‖ uint8 has_node ‖ [opaque address<1..1024> ‖ uint8 enabled]`.
pub(crate) fn encode(s: Option<&NodeSettings>) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(1);
    match s {
        None => {
            w.u8(0);
        }
        Some(s) => {
            w.u8(1);
            // A node address is far shorter than the prefix allows.
            let _ = w.vec(Prefix::U16, s.address.to_string().as_bytes());
            w.u8(u8::from(s.enabled));
        }
    }
    w.into_bytes()
}

pub(crate) fn decode(b: &[u8]) -> Result<Option<NodeSettings>, String> {
    if b.is_empty() {
        return Ok(None);
    }
    let bad = |_| "malformed network settings".to_owned();
    let mut r = Reader::new(b);
    if r.u8().map_err(bad)? != 1 {
        return Err("network settings from a newer version".into());
    }
    let s = match r.u8().map_err(bad)? {
        0 => None,
        1 => {
            let text = core::str::from_utf8(r.vec(Prefix::U16, 1, 1024).map_err(bad)?)
                .map_err(|_| "malformed network settings")?;
            let address = NodeAddress::parse(text).ok_or("malformed network settings")?;
            Some(NodeSettings { address, enabled: r.u8().map_err(bad)? == 1 })
        }
        _ => return Err("malformed network settings".into()),
    };
    r.finish().map_err(bad)?;
    Ok(s)
}

/// The node setting stored in `install`, as `(address, switched on)`: for the command-line tool,
/// which reads and changes it without starting the service.
///
/// # Errors
/// The setting cannot be read.
pub fn stored_node(install: &mut qs_identity::Install) -> Result<Option<(String, bool)>, crate::CoreError> {
    let bytes = install.load_network().map_err(|e| crate::CoreError::new(e.to_string()))?;
    Ok(decode(&bytes).map_err(crate::CoreError::new)?.map(|s| (s.address.to_string(), s.enabled)))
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
    let settings = match address {
        None => None,
        Some(a) => Some(NodeSettings {
            address: NodeAddress::parse(a).ok_or_else(|| crate::CoreError::new(BAD_ADDRESS))?,
            enabled,
        }),
    };
    install.save_network(&encode(settings.as_ref())).map_err(|e| crate::CoreError::new(e.to_string()))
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
            let [a, b, ..] = v.octets();
            let shared = a == 100 && (64..128).contains(&b);
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || shared)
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
    let info = lock(&inner.coord).info();
    inner.emit(CoreEvent::NodeChanged(info));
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
                _ = stop.changed() => return,
            }
            wait = RETRY_FIRST;
            continue;
        };
        set_state(&inner, LinkState::Connecting, None);
        let r = tokio::select! {
            r = link(&inner, &s.address) => r,
            _ = settings_rx.changed() => { wait = RETRY_FIRST; continue }
            _ = stop.changed() => return,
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
            _ = stop.changed() => return,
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
                conn = Some(c);
                break;
            }
            Ok(Err(e)) => last = format!("cannot reach {}: {e}", address.host_port()),
            Err(_) => last = format!("{} did not answer", address.host_port()),
        }
    }
    let conn = conn.ok_or(last)?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    let hello = (ToNode::Hello { version: VERSION }).encode().map_err(|e| e.to_string())?;
    write_frame(&mut send, &hello).await.map_err(|e| e.to_string())?;
    let observed = match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut recv)).await {
        Ok(Ok(Some((ty, body)))) => match FromNode::decode(ty, &body) {
            Ok(FromNode::Welcome { version: VERSION, observed }) => observed,
            _ => return Err("the node answered in a way this version does not understand".into()),
        },
        _ => return Err("the node did not answer".into()),
    };
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(OUTBOX);
    {
        let mut st = lock(&inner.coord);
        st.state = LinkState::Connected;
        st.problem = None;
        st.observed = Some(observed);
        st.out = Some(tx.clone());
    }
    changed(inner);
    inner.log("info", format!("Connected to the coordination node at {}.", address.host_port()));
    let writer = tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            if write_frame(&mut send, &f).await.is_err() {
                break;
            }
        }
        let _ = send.finish();
    });
    let link = Link { conn, writer };
    let started = std::time::Instant::now();
    let mut claimed: HashMap<Mailbox, [u8; 32]> = HashMap::new();
    let mut inboxes: HashMap<Mailbox, (DeviceId, Arc<DirKey>)> = HashMap::new();
    let mut warned = false;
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
                        lock(&inner.coord).observed = Some(observed);
                        changed(inner);
                        announce(inner, &tx, false, None);
                    }
                    Ok(FromNode::Claimed { status: ClaimStatus::Taken | ClaimStatus::Limit, .. }) => {
                        if !warned {
                            warned = true;
                            inner.log("warning", "The coordination node refused a mailbox; messages from some paired devices may not arrive through it.");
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
    drop(link);
    let reached = started.elapsed() > ANNOUNCE_EVERY;
    inner.log("warning", format!("Lost the connection to the coordination node ({end}). Trying again."));
    Ok(reached)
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

/// This device's addresses for devices on other networks: the one the node sees first, then the
/// ones it has on its own networks (link-local IPv6 left out: its zone means nothing elsewhere).
fn candidates(inner: &Inner) -> Vec<SocketAddr> {
    let mut v: Vec<SocketAddr> = lock(&inner.coord).observed.into_iter().collect();
    for a in inner.reachable_at() {
        let a = qs_net::invite::portable(a);
        let link_local = matches!(a, SocketAddr::V6(s) if s.ip().is_unicast_link_local());
        if !link_local && !v.contains(&a) && qs_net::invite::is_listen_address(&a) {
            v.push(a);
        }
    }
    v.truncate(MAX_CANDIDATES);
    v
}

/// Posts this device's candidates to every paired device, or only to `only`.
fn announce(inner: &Inner, tx: &mpsc::Sender<Vec<u8>>, connect: bool, only: Option<DeviceId>) {
    let addrs = candidates(inner);
    if addrs.is_empty() {
        return;
    }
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
            body: SignalBody::Candidates { cert_fp, addrs: addrs.clone(), connect },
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
    let SignalBody::Candidates { cert_fp, addrs, connect } = pt.body else { return };
    learned(inner, *peer, &addrs, cert_fp, connect);
}

fn learned(inner: &Arc<Inner>, peer: DeviceId, addrs: &[SocketAddr], cert_fp: [u8; 48], connect: bool) {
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
        if new || s.cert_fp != Some(cert_fp) || connect {
            s.next_try_ms = 0;
        }
        s.cert_fp = Some(cert_fp);
        s.last_seen_ms = now;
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
        let s = NodeSettings {
            address: NodeAddress::parse(&format!("qsnode://node.example:47810/{fp}")).unwrap(),
            enabled: true,
        };
        assert_eq!(decode(&encode(Some(&s))).unwrap(), Some(s.clone()));
        let off = NodeSettings { enabled: false, ..s };
        assert_eq!(decode(&encode(Some(&off))).unwrap(), Some(off));
        assert_eq!(decode(&encode(None)).unwrap(), None);
        assert_eq!(decode(&[]).unwrap(), None, "no file yet");
        assert!(decode(&[2, 0]).is_err(), "a newer version");
        assert!(decode(&[1, 0, 0]).is_err(), "trailing bytes");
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
