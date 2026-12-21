//! Paired devices that can find each other only through a coordination node (QS-DOC-05 §9):
//! a real node, then a dishonest one that drops, forges, replays and misdirects. A node sees
//! sealed envelopes only; whatever it does, no device gets a session with the wrong device.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qs_core::{Config, Core, CoreEvent, TransferState};
use qs_net::node::{ALPN, ClaimStatus, FromNode, Mailbox, Offers, ToNode, VERSION, read_frame, write_frame};
use tokio::sync::broadcast::Receiver;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const PASS: &str = "violet anchor quartz meadow 1987";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Documentation addresses (RFC 5737): nothing answers there.
const NOWHERE_A: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const NOWHERE_B: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("qs-core-node-{name}-{}", std::process::id()));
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

/// A device on loopback without LAN discovery, telling other devices it is at `advertise`.
fn cfg(base: &Path, who: &str, advertise: IpAddr) -> Config {
    let mut c = Config::new(base.join(who).join("data"), base.join(who).join("downloads"));
    c.port = Some(0);
    c.bind_ip = LOOPBACK;
    c.presence = None;
    c.advertise = vec![advertise];
    c.low_memory_kdf = true;
    c
}

fn pass() -> Zeroizing<String> {
    Zeroizing::new(PASS.to_owned())
}

async fn device(base: &Path, who: &str, name: &str) -> Core {
    Core::create(cfg(base, who, LOOPBACK), name, pass(), false).await.unwrap()
}

/// Stops `core` and starts it again on a new port: it no longer knows where any device is, and
/// no device knows where it is.
async fn restart(core: Core, base: &Path, who: &str, advertise: IpAddr) -> Core {
    core.shutdown().await;
    drop(core);
    Core::unlock(cfg(base, who, advertise), pass()).await.unwrap()
}

async fn wait_for<T>(rx: &mut Receiver<CoreEvent>, what: &str, mut f: impl FnMut(&CoreEvent) -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Pairs `a` (inviter) and `b` (joiner).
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

/// Sends a file from `from` to `to` and waits until `to` has it.
async fn transfer(from: &Core, to: &Core, base: &Path, name: &str) {
    let f = base.join(name);
    std::fs::write(&f, name.as_bytes()).unwrap();
    let mut et = to.subscribe();
    let id = from.send(&to.me().device_id, vec![f], String::new()).await.unwrap();
    wait_for(&mut et, "the offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    to.accept(&id, None).unwrap();
    wait_for(&mut et, "the file", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        CoreEvent::Transfer(t) if t.id == id && matches!(t.state, TransferState::Failed { .. }) => {
            panic!("failed: {t:?}")
        }
        _ => None,
    })
    .await;
}

fn node_text(addr: SocketAddr, fingerprint: &[u8; 48]) -> String {
    let hex: String = fingerprint.iter().map(|b| format!("{b:02x}")).collect();
    format!("qsnode://{}:{}/{hex}", addr.ip(), addr.port())
}

fn connected(core: &Core, peer: &Core) -> bool {
    let id = peer.me().device_id;
    core.peers().iter().any(|p| p.device_id == id && p.connected)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paired_devices_find_each_other_through_a_node() {
    let d = Dir::new("find");
    let key = qs_node::NodeKey::generate().unwrap();
    let server = qs_node::Server::bind(&key, (Ipv4Addr::LOCALHOST, 0).into(), qs_node::Limits::default()).unwrap();
    let node = node_text(server.local_addr().unwrap(), key.fingerprint());
    let stats = server.stats_handle();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = stopped.await;
    }));

    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    assert!(a.set_node(Some("qsnode://node.example:47810/abc")).is_err(), "a malformed address");
    assert_eq!(a.node_info().address, None);
    let info = a.set_node(Some(&format!("  {node}\n"))).unwrap();
    assert!(info.enabled);
    assert_eq!(info.address.as_deref(), Some(node.as_str()));
    b.set_node(Some(&node)).unwrap();

    // The setting is kept (sealed: the node's address is not in the clear). After a restart, both
    // on new ports, the addresses each device kept for the other are out of date: only the node
    // can tell them where the other is now.
    let a = restart(a, &d.0, "a", LOOPBACK).await;
    let b = restart(b, &d.0, "b", LOOPBACK).await;
    assert_eq!(a.node_info().address.as_deref(), Some(node.as_str()));
    let raw = std::fs::read(d.0.join("a/data/network.db")).unwrap();
    assert!(!raw.windows(9).any(|w| w == b"127.0.0.1"));
    assert!(!a.peers()[0].connected);
    wait_until("both devices are connected to the node", || {
        a.node_info().state == "connected" && b.node_info().state == "connected"
    })
    .await;
    // The node reports the address it sees: here, the device's own.
    assert_eq!(a.node_info().observed, Some(a.local_addr().unwrap().to_string()));

    transfer(&a, &b, &d.0, "through-the-node.txt").await;
    assert_eq!(std::fs::read(d.0.join("b/downloads/through-the-node.txt")).unwrap(), b"through-the-node.txt");
    transfer(&b, &a, &d.0, "and-back.txt").await;
    let s = stats.get();
    assert!(s.posted > 0 && s.delivered > 0, "{s:?}");

    // Switched off: the connection to the node ends, and the address stays for later.
    let info = a.set_node_enabled(false).unwrap();
    assert!(!info.enabled);
    assert_eq!(info.state, "off");
    wait_until("the node sees one device", || stats.get().open == 1).await;
    let info = a.set_node(None).unwrap();
    assert_eq!(info.address, None);
    assert!(a.set_node_enabled(true).is_err(), "no node to switch on");

    a.shutdown().await;
    b.shutdown().await;
    let _ = stop.send(());
}

/// A dishonest node: it can report any address as the one it sees, drop posts, inject anything
/// into a mailbox, and deliver what was posted again.
#[derive(Default)]
struct Dishonest {
    /// Reported to every device as its address.
    lie: Option<SocketAddr>,
    /// Posts are kept, not delivered.
    hold: bool,
    /// Everything posted, with the mailbox it went to.
    posted: Vec<(Mailbox, Vec<u8>)>,
    /// Who claimed each mailbox: frames to it.
    holders: HashMap<Mailbox, mpsc::UnboundedSender<Vec<u8>>>,
    /// Every connection and the address it comes from, to tell it the truth later.
    conns: Vec<(SocketAddr, mpsc::UnboundedSender<Vec<u8>>)>,
}

impl Dishonest {
    fn deliver(&self, mailbox: &Mailbox, envelope: Vec<u8>) {
        if let Some(h) = self.holders.get(mailbox) {
            let _ = h.send((FromNode::Deliver { envelope }).encode().unwrap());
        }
    }
}

/// Runs a dishonest node on loopback; returns its address text.
fn dishonest_node(state: Arc<Mutex<Dishonest>>) -> String {
    let cert = qs_net::tls::LocalCert::generate().unwrap();
    let tls = qs_net::tls::server_config_for(&cert, ALPN).unwrap();
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(server, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let text = node_text(endpoint.local_addr().unwrap(), cert.fingerprint());
    tokio::spawn(async move {
        while let Some(inc) = endpoint.accept().await {
            let st = state.clone();
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
                let Ok(Some((ty, body))) = read_frame(&mut recv).await else { return };
                assert!(matches!(ToNode::decode(ty, &body), Ok(ToNode::Hello { version: VERSION })));
                let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                let observed = {
                    let mut s = st.lock().unwrap();
                    s.conns.push((conn.remote_address(), tx.clone()));
                    s.lie.unwrap_or_else(|| conn.remote_address())
                };
                tx.send(
                    (FromNode::Welcome { version: VERSION, observed, offers: Offers::default() }).encode().unwrap(),
                )
                .unwrap();
                tokio::spawn(async move {
                    while let Some(f) = rx.recv().await {
                        if write_frame(&mut send, &f).await.is_err() {
                            break;
                        }
                    }
                });
                while let Ok(Some((ty, body))) = read_frame(&mut recv).await {
                    let mut s = st.lock().unwrap();
                    match ToNode::decode(ty, &body).unwrap() {
                        ToNode::Claim { mailbox, .. } => {
                            s.holders.insert(mailbox, tx.clone());
                            let _ = tx.send((FromNode::Claimed { mailbox, status: ClaimStatus::Ok }).encode().unwrap());
                        }
                        ToNode::Post { envelope } => {
                            let mailbox: Mailbox = envelope[..32].try_into().unwrap();
                            s.posted.push((mailbox, envelope.clone()));
                            if !s.hold {
                                s.deliver(&mailbox, envelope);
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    text
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dishonest_node_cannot_connect_a_device_to_the_wrong_device() {
    let d = Dir::new("dishonest");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    // Mallory is a device both trust.
    let m = device(&d.0, "m", "Mallory").await;
    pair(&a, &b).await;
    pair(&a, &m).await;
    pair(&b, &m).await;
    let mallory = m.local_addr().unwrap();

    let state = Arc::new(Mutex::new(Dishonest { hold: true, lie: Some(mallory), ..Default::default() }));
    let node = dishonest_node(state.clone());
    a.set_node(Some(&node)).unwrap();
    b.set_node(Some(&node)).unwrap();
    // A and B restart on new ports, telling others they are at addresses where nothing answers.
    // What the node says it sees is all they have: it says Mallory's address.
    let a = restart(a, &d.0, "a", NOWHERE_A).await;
    let b = restart(b, &d.0, "b", NOWHERE_B).await;
    wait_until("both devices are connected to the node", || {
        a.node_info().state == "connected" && b.node_info().state == "connected"
    })
    .await;
    assert_eq!(a.node_info().observed, Some(mallory.to_string()));
    let f = d.0.join("for-bob.txt");
    std::fs::write(&f, b"for Bob only").unwrap();
    let id = a.send(&b.me().device_id, vec![f], String::new()).await.unwrap();

    // Dropped: nothing arrives, so nobody connects.
    wait_until("posts reach the node", || state.lock().unwrap().posted.len() >= 2).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!a.peers().iter().any(|p| p.online) && !b.peers().iter().any(|p| p.online));

    // Forged and injected: random bytes after a real mailbox tag, and real envelopes with one
    // byte changed, are dropped by the devices.
    {
        let s = state.lock().unwrap();
        for (mailbox, envelope) in &s.posted {
            let mut forged = mailbox.to_vec();
            forged.extend((0..120u8).map(|i| i.wrapping_mul(37)));
            s.deliver(mailbox, forged);
            for pos in [33, 44, envelope.len() - 1] {
                let mut t = envelope.clone();
                t[pos] ^= 0x40;
                s.deliver(mailbox, t);
            }
        }
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!a.peers().iter().any(|p| p.online) && !b.peers().iter().any(|p| p.online));

    // Delivered, with Mallory's address as the only one that answers: A and B try it, and the
    // device there cannot pass as the one they expect. No session forms, with Mallory either.
    {
        let mut s = state.lock().unwrap();
        s.hold = false;
        for (mailbox, envelope) in s.posted.clone() {
            s.deliver(&mailbox, envelope);
        }
    }
    let bob = b.me().device_id;
    wait_until("A hears from B", || a.peers().iter().any(|p| p.device_id == bob && p.online)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    // A was told B is at Mallory's address, and tried it.
    let at = a.peers().into_iter().find(|p| p.device_id == bob).unwrap().address;
    assert_eq!(at, Some(mallory.to_string()));
    assert!(!connected(&a, &b) && !connected(&b, &a));
    assert!(!connected(&a, &m) && !connected(&b, &m) && !connected(&m, &a) && !connected(&m, &b));
    assert!(!m.transfers().iter().any(|t| t.direction == "receive"), "Mallory was offered nothing");
    assert!(a.transfers().iter().any(|t| t.id == id && t.state == TransferState::WaitingForPeer));

    // An honest answer again: the devices find each other and the file arrives, at B.
    {
        let mut s = state.lock().unwrap();
        s.lie = None;
        for (observed, tx) in &s.conns {
            let _ = tx.send((FromNode::Observed { observed: *observed }).encode().unwrap());
        }
    }
    let mut eb = b.subscribe();
    wait_for(&mut eb, "the offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    b.accept(&id, None).unwrap();
    wait_for(&mut eb, "the file", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        _ => None,
    })
    .await;
    assert_eq!(std::fs::read(d.0.join("b/downloads/for-bob.txt")).unwrap(), b"for Bob only");
    assert!(!connected(&m, &a) && !connected(&m, &b));

    // Replayed: once A has stopped and B shows it offline, the node delivers everything ever
    // posted again. B does not take A for online.
    a.shutdown().await;
    drop(a);
    let alice = |b: &Core| b.peers().into_iter().find(|p| p.name == "Alice").unwrap();
    wait_until("B shows A offline", || !alice(&b).online).await;
    {
        let s = state.lock().unwrap();
        for (mailbox, envelope) in &s.posted {
            s.deliver(mailbox, envelope.clone());
        }
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!alice(&b).online && !alice(&b).connected, "{:?}", alice(&b));
    b.shutdown().await;
    m.shutdown().await;
}
