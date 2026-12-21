//! Devices behind simulated NATs, on loopback (QS-DOC-05 §11): which pairs of NATs give a direct
//! session, which need the coordination node's relay, what strict mode does, and what the relay
//! and the devices' networks carry (the plan's leak checks, §8 of the private network plan).
//!
//! [`NatSocket`] stands in for a device's UDP socket. It sends from "external" sockets bound to
//! 127.0.0.1, as a NAT would from its public address, with one of two mapping behaviours
//! (RFC 4787 §4.1):
//! * endpoint-independent: one external socket for every destination;
//! * address-and-port-dependent ("symmetric"): a new external socket for each destination;
//!
//! and one of two filtering behaviours (§5):
//! * endpoint-independent ("full cone"): an external socket takes packets from anyone;
//! * address-and-port-dependent: only from where it has sent to.
//!
//! The device's own address (its host candidate) is a socket that nobody reads, like a private
//! address that devices on other networks cannot reach. All addresses are 127.0.0.1, so this
//! cannot tell address-dependent from port-dependent behaviour; ports are what differ.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::{HashMap, HashSet};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use qs_core::{Config, Core, CoreEvent, PathKind, PathPolicy, SocketFactory, TransferState};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::broadcast::Receiver;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const PASS: &str = "violet anchor quartz meadow 1987";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// In every file sent: if it shows up in any packet, file data left the tunnel.
const CANARY: &[u8] = b"QS-LEAK-CANARY-7f3a9c";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    Independent,
    Dependent,
}
use Behaviour::{Dependent, Independent};

#[derive(Debug, Clone, Copy)]
struct NatKind {
    mapping: Behaviour,
    filtering: Behaviour,
}

const FULL_CONE: NatKind = NatKind { mapping: Independent, filtering: Independent };
const PORT_RESTRICTED: NatKind = NatKind { mapping: Independent, filtering: Dependent };
const SYMMETRIC: NatKind = NatKind { mapping: Dependent, filtering: Dependent };

/// What a device sent and received through its NAT, packet by packet.
type Capture = Arc<Mutex<Vec<Vec<u8>>>>;

/// One device's side of the simulated internet: copies of what crossed its NAT, and a switch
/// that cuts it off.
#[derive(Clone, Default)]
struct Network {
    capture: Capture,
    /// Whether to keep copies of the packets.
    record: bool,
    /// While set, nothing goes in or out.
    cut: Arc<AtomicBool>,
}

impl Network {
    fn recorded() -> Self {
        Self { record: true, ..Self::default() }
    }

    fn keep(&self, packet: &[u8]) {
        if self.record {
            self.capture.lock().unwrap().push(packet.to_vec());
        }
    }

    fn is_cut(&self) -> bool {
        self.cut.load(Ordering::Relaxed)
    }
}

/// The addresses an external socket has sent to: its filter.
type SentTo = Arc<Mutex<HashSet<SocketAddr>>>;

/// One external socket of a [`NatSocket`].
struct Mapping {
    socket: Arc<tokio::net::UdpSocket>,
    sent_to: SentTo,
}

#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A device's socket behind a simulated NAT (see the module documentation).
struct NatSocket {
    kind: NatKind,
    /// The device's own address: bound, never read.
    internal: std::net::UdpSocket,
    /// By destination (`None` for endpoint-independent mapping).
    mappings: Mutex<HashMap<Option<SocketAddr>, Mapping>>,
    inbox_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    inbox: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    net: Network,
    runtime: tokio::runtime::Handle,
}

impl std::fmt::Debug for NatSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NatSocket").field("kind", &self.kind).finish_non_exhaustive()
    }
}

impl NatSocket {
    fn new(kind: NatKind, net: Network) -> io::Result<Arc<Self>> {
        let (inbox_tx, inbox) = mpsc::channel(4096);
        Ok(Arc::new(Self {
            kind,
            internal: std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
            mappings: Mutex::new(HashMap::new()),
            inbox_tx,
            inbox: Mutex::new(inbox),
            net,
            runtime: tokio::runtime::Handle::current(),
        }))
    }

    /// The external socket for `to`, made on first use.
    fn mapping(&self, to: SocketAddr) -> io::Result<(Arc<tokio::net::UdpSocket>, SentTo)> {
        let key = (self.kind.mapping == Dependent).then_some(to);
        let mut m = self.mappings.lock().unwrap();
        if let Some(x) = m.get(&key) {
            return Ok((x.socket.clone(), x.sent_to.clone()));
        }
        let std = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        std.set_nonblocking(true)?;
        let socket = {
            let _guard = self.runtime.enter();
            Arc::new(tokio::net::UdpSocket::from_std(std)?)
        };
        let sent_to = Arc::new(Mutex::new(HashSet::new()));
        let (s, seen, tx, filtering, net) =
            (socket.clone(), sent_to.clone(), self.inbox_tx.clone(), self.kind.filtering, self.net.clone());
        self.runtime.spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let (n, from) = match s.recv_from(&mut buf).await {
                    Ok(x) => x,
                    // Windows reports an ICMP "port unreachable" for an earlier send (for example
                    // to an address a device kept from before its restart) as an error on the next
                    // receive. A NAT's mapping does not end for that, and quinn ignores it too.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                if net.is_cut() || (filtering == Dependent && !seen.lock().unwrap().contains(&from)) {
                    continue;
                }
                net.keep(&buf[..n]);
                let _ = tx.try_send((from, buf[..n].to_vec()));
            }
        });
        m.insert(key, Mapping { socket: socket.clone(), sent_to: sent_to.clone() });
        Ok((socket, sent_to))
    }
}

impl AsyncUdpSocket for NatSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let to = match t.destination {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::from((v4, v6.port())),
                None => return Ok(()),
            },
            a => a,
        };
        if self.net.is_cut() {
            return Ok(());
        }
        let (socket, sent_to) = self.mapping(to)?;
        sent_to.lock().unwrap().insert(to);
        let size = t.segment_size.unwrap_or(t.contents.len()).max(1);
        for packet in t.contents.chunks(size) {
            self.net.keep(packet);
            let _ = socket.try_send_to(packet, to);
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut inbox = self.inbox.lock().unwrap();
        let Poll::Ready(Some((from, packet))) = inbox.poll_recv(cx) else { return Poll::Pending };
        let len = packet.len().min(bufs[0].len());
        bufs[0][..len].copy_from_slice(&packet[..len]);
        meta[0] = RecvMeta { addr: from, len, stride: len, ecn: None, dst_ip: None };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.internal.local_addr()
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("qs-core-nat-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A device on loopback without LAN discovery; behind `nat` if given.
fn cfg(base: &Path, who: &str, nat: Option<(NatKind, Network)>) -> Config {
    let mut c = Config::new(base.join(who).join("data"), base.join(who).join("downloads"));
    c.port = Some(0);
    c.bind_ip = LOOPBACK;
    c.presence = None;
    c.advertise = vec![LOOPBACK];
    c.low_memory_kdf = true;
    if let Some((kind, net)) = nat {
        c.socket = Some(SocketFactory(Arc::new(move || {
            NatSocket::new(kind, net.clone()).map(|s| s as Arc<dyn AsyncUdpSocket>)
        })));
    }
    c
}

fn pass() -> Zeroizing<String> {
    Zeroizing::new(PASS.to_owned())
}

async fn wait_for<T>(rx: &mut Receiver<CoreEvent>, what: &str, f: impl FnMut(&CoreEvent) -> Option<T>) -> T {
    wait_for_within(rx, what, Duration::from_secs(60), f).await
}

async fn wait_for_within<T>(
    rx: &mut Receiver<CoreEvent>,
    what: &str,
    within: Duration,
    mut f: impl FnMut(&CoreEvent) -> Option<T>,
) -> T {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let ev = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
            .unwrap_or_else(|e| panic!("event stream ended waiting for {what}: {e}"));
        if let Some(t) = f(&ev) {
            return t;
        }
    }
}

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !f() {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn pair(a: &Core, b: &Core) {
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let inv = a.invite().unwrap();
    b.join(&inv.text).unwrap();
    for (rx, core) in [(&mut ea, a), (&mut eb, b)] {
        let id = wait_for(rx, "pairing confirmation", |e| match e {
            CoreEvent::PairingConfirm { pairing_id, problem: None, .. } => Some(*pairing_id),
            _ => None,
        })
        .await;
        core.decide_pairing(id, true).unwrap();
    }
    for rx in [&mut ea, &mut eb] {
        let ok = wait_for(rx, "pairing finished", |e| match e {
            CoreEvent::PairingFinished { ok, .. } => Some(*ok),
            _ => None,
        })
        .await;
        assert!(ok);
    }
}

fn node_text(addr: SocketAddr, fingerprint: &[u8; 48]) -> String {
    let hex: String = fingerprint.iter().map(|b| format!("{b:02x}")).collect();
    format!("qsnode://{}:{}/{hex}", addr.ip(), addr.port())
}

struct Node {
    text: String,
    capture: qs_node::RelayCapture,
    stats: qs_node::StatsHandle,
    _stop: tokio::sync::oneshot::Sender<()>,
}

fn node() -> Node {
    let key = qs_node::NodeKey::generate().unwrap();
    let server = qs_node::Server::bind(&key, (Ipv4Addr::LOCALHOST, 0).into(), qs_node::Limits::default()).unwrap();
    let text = node_text(server.local_addr().unwrap(), key.fingerprint());
    let capture = server.capture_relay();
    let stats = server.stats_handle();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = stopped.await;
    }));
    Node { text, capture, stats, _stop: stop }
}

/// Two devices, paired on loopback with plain sockets and set to use `node`, then restarted
/// behind NATs of kinds `ka` and `kb`: from then on only the node can tell them where the other
/// is. With the path policy `policy` on both; `record`: keep copies of the packets.
async fn devices_behind(
    d: &Dir,
    node: &Node,
    (ka, kb): (NatKind, NatKind),
    policy: PathPolicy,
    record: bool,
) -> (Core, Core, Network, Network) {
    let a = Core::create(cfg(&d.0, "a", None), "Alice", pass(), false).await.unwrap();
    let b = Core::create(cfg(&d.0, "b", None), "Bob", pass(), false).await.unwrap();
    pair(&a, &b).await;
    for c in [&a, &b] {
        c.set_node(Some(&node.text)).unwrap();
        c.set_path_policy(policy).unwrap();
        c.shutdown().await;
    }
    drop((a, b));
    let net = || if record { Network::recorded() } else { Network::default() };
    let (na, nb) = (net(), net());
    let a = Core::unlock(cfg(&d.0, "a", Some((ka, na.clone()))), pass()).await.unwrap();
    let b = Core::unlock(cfg(&d.0, "b", Some((kb, nb.clone()))), pass()).await.unwrap();
    assert_eq!(a.path_policy(), policy, "the policy is kept");
    wait_until("both devices are connected to the node", || {
        a.node_info().state == "connected" && b.node_info().state == "connected"
    })
    .await;
    let nat = |k: NatKind| if k.mapping == Dependent { "dependent" } else { "independent" };
    wait_until("both devices have checked their NAT", || a.node_info().nat == nat(ka) && b.node_info().nat == nat(kb))
        .await;
    (a, b, na, nb)
}

/// Writes a file of `size` bytes full of [`CANARY`].
fn canary_file(base: &Path, name: &str, size: usize) -> PathBuf {
    let f = base.join(name);
    let data: Vec<u8> = CANARY.iter().copied().cycle().take(size).collect();
    std::fs::write(&f, data).unwrap();
    f
}

/// Sends `file` from `from` to `to`, `to` accepts, and waits until it has it.
async fn transfer(from: &Core, to: &Core, file: PathBuf) -> String {
    let mut et = to.subscribe();
    let id = from.send(&to.me().device_id, vec![file], String::new()).await.unwrap();
    accept_and_wait(to, &mut et, &id).await;
    id
}

async fn accept_and_wait(to: &Core, et: &mut Receiver<CoreEvent>, id: &str) {
    wait_for(et, "the offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    to.accept(id, None).unwrap();
    wait_for(et, "the file", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        CoreEvent::Transfer(t) if t.id == id && matches!(t.state, TransferState::Failed { .. }) => {
            panic!("failed: {t:?}")
        }
        _ => None,
    })
    .await;
}

fn path_to(core: &Core, peer: &Core) -> Option<PathKind> {
    let id = peer.me().device_id;
    core.peers().into_iter().find(|p| p.device_id == id).and_then(|p| p.path)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// No packet carries file data in the clear.
fn no_canary(what: &str, packets: &[Vec<u8>]) {
    assert!(!packets.is_empty(), "{what}: nothing captured");
    let probe = &CANARY[..12];
    assert!(!packets.iter().any(|p| contains(p, probe)), "{what}: file data in the clear");
}

/// Every packet the relay carried looks like a QUIC packet (RFC 9000 §17): a long header names
/// version 1; a short header carries nothing readable. The fixed bit (0x40) says nothing here:
/// both ends grease it (RFC 9287).
fn only_quic(packets: &[Vec<u8>]) {
    for p in packets {
        assert!((1..=1500).contains(&p.len()), "a relayed packet of {} bytes", p.len());
        if p[0] & 0x80 != 0 {
            assert_eq!(
                p.get(1..5),
                Some(&[0, 0, 0, 1][..]),
                "a long header that is not QUIC version 1: {:02x?}",
                &p[..8]
            );
        }
    }
}

/// One NAT combination: the file goes both ways, over the path expected.
async fn matrix_case(name: &str, kinds: (NatKind, NatKind), expect: PathKind) {
    let d = Dir::new(name);
    let n = node();
    let (a, b, na, nb) = devices_behind(&d, &n, kinds, PathPolicy::RelayAllowed, true).await;
    let f = canary_file(&d.0, "file.bin", 256 << 10);
    transfer(&a, &b, f).await;
    assert_eq!(std::fs::read(d.0.join("b/downloads/file.bin")).unwrap().len(), 256 << 10);
    assert_eq!(path_to(&a, &b), Some(expect), "{name}: A's path");
    assert_eq!(path_to(&b, &a), Some(expect), "{name}: B's path");
    let back = canary_file(&d.0, "back.bin", 64 << 10);
    transfer(&b, &a, back).await;
    // What the devices' networks carried, and what the relay carried.
    no_canary("device A's network", &na.capture.lock().unwrap());
    no_canary("device B's network", &nb.capture.lock().unwrap());
    let relayed = n.capture.take();
    if expect == PathKind::Relayed {
        no_canary("the relay", &relayed);
        only_quic(&relayed);
        assert!(n.stats.get().relayed_bytes > 256 << 10);
        let info = a.node_info();
        assert!(info.relay && info.relay_allowed, "{info:?}");
    } else {
        assert!(relayed.is_empty(), "{name}: {} packets relayed on a direct path", relayed.len());
    }
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_restricted_cone_nats_on_both_sides_connect_directly() {
    matrix_case("prc-prc", (PORT_RESTRICTED, PORT_RESTRICTED), PathKind::DirectIpv4).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_cone_nat_and_a_symmetric_nat_connect_directly() {
    matrix_case("fc-sym", (FULL_CONE, SYMMETRIC), PathKind::DirectIpv4).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_port_restricted_cone_nat_and_a_symmetric_nat_need_the_relay() {
    matrix_case("prc-sym", (PORT_RESTRICTED, SYMMETRIC), PathKind::Relayed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn symmetric_nats_on_both_sides_need_the_relay() {
    matrix_case("sym-sym", (SYMMETRIC, SYMMETRIC), PathKind::Relayed).await;
}

/// Strict mode (QS-DOC-05 §11.5; check 3 of the plan): with no direct path, nothing goes
/// through the relay, the transfer waits and the device says why. Allowed again, the relay
/// carries it. Switched back on mid-session, the relayed session ends at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_mode_pauses_instead_of_using_the_relay() {
    let d = Dir::new("strict");
    let n = node();
    let (a, b, _, _) = devices_behind(&d, &n, (SYMMETRIC, SYMMETRIC), PathPolicy::DirectOnly, false).await;
    let info = a.node_info();
    assert!(!info.relay && !info.relay_allowed, "{info:?}");
    let before = n.stats.get();
    let _ = n.capture.take();
    let bob = b.me().device_id;
    let f = canary_file(&d.0, "strict.bin", 128 << 10);
    let mut eb = b.subscribe();
    let id = a.send(&bob, vec![f], String::new()).await.unwrap();
    wait_until("A shows why it cannot reach B", || {
        a.peers().iter().any(|p| p.device_id == bob && p.online && p.blocked.is_some())
    })
    .await;
    let peer = a.peers().into_iter().find(|p| p.device_id == bob).unwrap();
    assert!(peer.blocked.unwrap().contains("strict mode"));
    assert!(!peer.connected);
    assert!(a.transfers().iter().any(|t| t.id == id && t.state == TransferState::WaitingForPeer));
    assert!(n.capture.take().is_empty(), "nothing went through the relay");
    let s = n.stats.get();
    assert_eq!((s.relay_opened, s.relayed_packets), (before.relay_opened, before.relayed_packets), "{s:?}");

    // Relay allowed: the transfer goes through the relay.
    a.set_path_policy(PathPolicy::RelayAllowed).unwrap();
    b.set_path_policy(PathPolicy::RelayAllowed).unwrap();
    accept_and_wait(&b, &mut eb, &id).await;
    assert_eq!(path_to(&a, &b), Some(PathKind::Relayed));
    assert!(a.peers().iter().all(|p| p.blocked.is_none()));
    let relayed = n.capture.take();
    no_canary("the relay", &relayed);
    only_quic(&relayed);

    // Strict mode again, on A alone, while the relayed session is up: it ends at once, and from
    // then on nothing goes through the relay.
    a.set_path_policy(PathPolicy::DirectOnly).unwrap();
    wait_until("the relayed session ends", || path_to(&a, &b).is_none() && path_to(&b, &a).is_none()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = n.capture.take();
    let f2 = canary_file(&d.0, "later.bin", 64 << 10);
    let id2 = a.send(&bob, vec![f2], String::new()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(n.capture.take().is_empty(), "something went through the relay under strict mode");
    assert!(a.transfers().iter().any(|t| t.id == id2 && t.state == TransferState::WaitingForPeer));
    assert!(path_to(&a, &b).is_none());
    a.shutdown().await;
    b.shutdown().await;
}

/// Strict mode when the direct path is cut during a transfer (check 3 of the plan): the transfer
/// pauses, nothing goes through the relay while it waits, and it completes once the path is
/// back. The session ends at QUIC's idle timeout (30 s). A transfer cut off like this resumes
/// within seconds of the path coming back (QS-DOC-05 §3.6): the sender tries again a second after
/// the session ended, and again as soon as it hears from the other device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_mode_pauses_when_the_direct_path_is_cut() {
    let d = Dir::new("cut");
    let n = node();
    let (a, b, na, _) = devices_behind(&d, &n, (PORT_RESTRICTED, PORT_RESTRICTED), PathPolicy::DirectOnly, false).await;
    let size = 64 << 20;
    let f = canary_file(&d.0, "big.bin", size);
    let before = n.stats.get();
    let _ = n.capture.take();
    let mut eb = b.subscribe();
    let id = a.send(&b.me().device_id, vec![f], String::new()).await.unwrap();
    wait_for(&mut eb, "the offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    b.accept(&id, None).unwrap();
    let received = |b: &Core| b.transfers().into_iter().find(|t| t.id == id).map(|t| (t.done_bytes, t.state));
    wait_until("data moves", || received(&b).is_some_and(|(done, _)| done > 0)).await;
    assert_eq!(path_to(&a, &b), Some(PathKind::DirectIpv4));

    // A's network goes away mid-transfer.
    na.cut.store(true, Ordering::Relaxed);
    let cut = tokio::time::Instant::now();
    let (at_cut, state) = received(&b).unwrap();
    assert!(at_cut < size as u64 && state != TransferState::Completed, "the transfer ended before the cut");
    wait_until("the session ends", || path_to(&a, &b).is_none() && path_to(&b, &a).is_none()).await;
    let ended = cut.elapsed();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (paused_at, state) = received(&b).unwrap();
    assert!(paused_at < size as u64 && state != TransferState::Completed, "{state:?}");
    assert!(n.capture.take().is_empty(), "something went through the relay under strict mode");
    let s = n.stats.get();
    assert_eq!((s.relay_opened, s.relayed_packets), (before.relay_opened, before.relayed_packets), "{s:?}");

    // Back: within seconds the devices reconnect directly and the transfer moves on, then completes.
    na.cut.store(false, Ordering::Relaxed);
    let back = tokio::time::Instant::now();
    wait_for_within(&mut eb, "the transfer to resume", Duration::from_secs(10), |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.done_bytes > paused_at => Some(()),
        _ => None,
    })
    .await;
    let resumed = back.elapsed();
    wait_for_within(&mut eb, "the file", Duration::from_secs(30), |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        CoreEvent::Transfer(t) if t.id == id && matches!(t.state, TransferState::Failed { .. }) => {
            panic!("failed: {t:?}")
        }
        _ => None,
    })
    .await;
    eprintln!(
        "cut: session ended after {ended:?}; path back: resumed after {resumed:?}, complete after {:?}",
        back.elapsed()
    );
    assert_eq!(std::fs::metadata(d.0.join("b/downloads/big.bin")).unwrap().len(), size as u64);
    assert!(n.capture.take().is_empty(), "something went through the relay under strict mode");
    a.shutdown().await;
    b.shutdown().await;
}
