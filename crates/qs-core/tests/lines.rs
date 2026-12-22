//! Devices on different networks, with nothing set up (QS-DOC-05 §12): pairing and transfers over
//! lines through iroh's relay server, which runs inside this process.
//!
//! "Different networks" means here that neither device knows an address of the other that works,
//! and that there is no LAN discovery and no coordination node: the line is the only way. Both
//! devices are on this computer, so the line itself finds a direct path between them, unless
//! the test takes that away ([`qs_core::Relays::relay_only`]).
//!
//! The `live_` tests do the same through the public relays that the app uses. They depend on
//! servers that are not ours, so they are ignored by default:
//!
//! ```text
//! cargo test --release -p qs-core --test lines -- --ignored --nocapture
//! ```
//!
//! Two machines that really are on different networks: `scripts/two-networks.sh`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stderr)] // test code

#[path = "../../qs-line/tests/common/mod.rs"]
mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::TestRelay;
use qs_core::{Config, Core, CoreEvent, PathKind, PathPolicy, PeerInfo, Relay, Relays, TransferState};
use qs_identity::{Install, RevocationReason, Unlock};
use qs_line::{Greeted, Line, Link, Packets, close_code};
use qs_net::invite::{InviteAddress, hex_decode};
use qs_net::signal::{DirKey, SignalBody, SignalPlaintext, k_dir};
use qs_proto::InvitationPayload;
use tokio::sync::broadcast::Receiver;
use tokio::sync::{Notify, mpsc};
use zeroize::Zeroizing;

const PASS: &str = "violet anchor quartz meadow 1987";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Documentation addresses (RFC 5737): nothing answers there.
const NOWHERE_A: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const NOWHERE_B: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
/// Not an address to give to anyone, so invitations carry none.
const NONE: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
/// In every file sent: if it shows up in any packet, file data left the tunnel.
const CANARY: &[u8] = b"QS-LEAK-CANARY-7f3a9c";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("qs-core-lines-{name}-{}", std::process::id()));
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

/// A device without LAN discovery that tells others it is at `advertise`, and finds them through
/// `internet`.
fn cfg(base: &Path, who: &str, advertise: IpAddr, internet: Option<&Relays>) -> Config {
    let mut c = Config::new(base.join(who).join("data"), base.join(who).join("downloads"));
    c.port = Some(0);
    c.bind_ip = LOOPBACK;
    c.presence = None;
    c.advertise = vec![advertise];
    c.low_memory_kdf = true;
    c.internet = internet.cloned();
    c
}

fn pass() -> Zeroizing<String> {
    Zeroizing::new(PASS.to_owned())
}

async fn wait_for<T>(rx: &mut Receiver<CoreEvent>, what: &str, mut f: impl FnMut(&CoreEvent) -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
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

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) -> Duration {
    let start = tokio::time::Instant::now();
    while !f() {
        assert!(start.elapsed() < Duration::from_secs(60), "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    start.elapsed()
}

/// Pairs `a` (inviter) and `b` (joiner).
async fn pair(a: &Core, b: &Core) {
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let inv = a.invite().unwrap();
    b.join(&inv.text).unwrap();
    for (rx, core) in [(&mut ea, a), (&mut eb, b)] {
        let id = wait_for(rx, "pairing confirmation", |e| match e {
            CoreEvent::PairingConfirm { pairing_id, problem: None, .. } => Some(*pairing_id),
            CoreEvent::PairingFinished { message, .. } => panic!("pairing ended early: {message}"),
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

/// Two devices, paired on this computer without lines and stopped: neither will find the other
/// again by the address it knows, as both start on new ports.
async fn paired_and_stopped(d: &Dir) {
    let a = Core::create(cfg(&d.0, "a", LOOPBACK, None), "Alice", pass(), false).await.unwrap();
    let b = Core::create(cfg(&d.0, "b", LOOPBACK, None), "Bob", pass(), false).await.unwrap();
    pair(&a, &b).await;
    tokio::join!(a.shutdown(), b.shutdown());
}

async fn start(d: &Dir, who: &str, internet: Option<&Relays>) -> Core {
    let at = if who == "a" { NOWHERE_A } else { NOWHERE_B };
    Core::unlock(cfg(&d.0, who, at, internet), pass()).await.unwrap()
}

fn peer(core: &Core, of: &Core) -> PeerInfo {
    let id = of.me().device_id;
    core.peers().into_iter().find(|p| p.device_id == id).expect("paired")
}

async fn both_online(a: &Core, b: &Core) -> Duration {
    wait_until("both devices see each other", || peer(a, b).online && peer(b, a).online).await
}

/// Writes a file of `size` bytes full of [`CANARY`].
fn canary_file(base: &Path, name: &str, size: usize) -> PathBuf {
    let f = base.join(name);
    let data: Vec<u8> = CANARY.iter().copied().cycle().take(size).collect();
    std::fs::write(&f, data).unwrap();
    f
}

/// Accepts transfer `id` and waits until its file is there.
async fn accept_and_wait(to: &Core, et: &mut Receiver<CoreEvent>, id: &str) {
    let awaiting = |t: &qs_core::TransferInfo| t.id == id && t.state == TransferState::AwaitingDecision;
    if !to.transfers().iter().any(awaiting) {
        wait_for(et, "the offer", |e| match e {
            CoreEvent::Transfer(t) if awaiting(t) => Some(()),
            _ => None,
        })
        .await;
    }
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

/// Sends a file of `size` bytes from `from` to `to`, and waits until it is there.
async fn transfer(d: &Dir, from: &Core, to: &Core, name: &str, size: usize) {
    let f = canary_file(&d.0, name, size);
    let mut et = to.subscribe();
    let id = from.send(&to.me().device_id, vec![f], String::new()).await.unwrap();
    accept_and_wait(to, &mut et, &id).await;
}

fn received(d: &Dir, who: &str, name: &str) -> usize {
    std::fs::read(d.0.join(who).join("downloads").join(name)).unwrap().len()
}

fn sessions(core: &Core) -> usize {
    core.log().iter().filter(|l| l.message.starts_with("Secure session ")).count()
}

fn shown(core: &Core) -> &'static str {
    core.node_info().internet.state
}

/// The whole way, as a user goes it: the invitation is passed on, and that is all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_on_different_networks_pair_and_send_files_with_nothing_set_up() {
    let relay = TestRelay::start().await;
    let d = Dir::new("whole");
    let a = Core::create(cfg(&d.0, "a", NONE, Some(&relay.relays)), "Alice", pass(), false).await.unwrap();
    let b = Core::create(cfg(&d.0, "b", NONE, Some(&relay.relays)), "Bob", pass(), false).await.unwrap();
    let info = a.node_info().internet;
    assert!(info.available && info.enabled, "on without the user doing anything");
    assert_eq!(info.state, "idle", "nobody is paired, so no relay is contacted");
    assert_eq!(info.relays, ["127.0.0.1"]);
    pair(&a, &b).await;
    both_online(&a, &b).await;
    assert_eq!((shown(&a), shown(&b)), ("ready", "ready"));
    transfer(&d, &a, &b, "there.bin", 300 << 10).await;
    assert_eq!(received(&d, "b", "there.bin"), 300 << 10);
    transfer(&d, &b, &a, "back.bin", 100 << 10).await;
    assert_eq!(received(&d, "a", "back.bin"), 100 << 10);
    // Both are on this computer, so the line gets a direct path, and is shown as that.
    let direct =
        |p: PeerInfo| matches!(p.path, Some(PathKind::DirectIpv4 | PathKind::DirectIpv6)) && p.address.is_some();
    wait_until("both show a direct path", || direct(peer(&a, &b)) && direct(peer(&b, &a))).await;
    // From then on the relay is not needed.
    relay.stop().await;
    transfer(&d, &a, &b, "without-relay.bin", 100 << 10).await;
    tokio::join!(a.shutdown(), b.shutdown());
    // No address of the line is kept as if it were the device's.
    let d2 = std::fs::read(d.0.join("a/data/network.db"));
    assert!(d2.is_err(), "there was nothing to keep");
}

/// Two networks that allow no direct path: the public relay carries the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_direct_path_the_public_relay_carries_the_session() {
    let relay = TestRelay::start().await;
    let relays = relay.relays.clone().relay_only();
    let d = Dir::new("relayed");
    paired_and_stopped(&d).await;
    let (a, b) = tokio::join!(start(&d, "a", Some(&relays)), start(&d, "b", Some(&relays)));
    both_online(&a, &b).await;
    transfer(&d, &a, &b, "relayed.bin", 300 << 10).await;
    assert_eq!(received(&d, "b", "relayed.bin"), 300 << 10);
    for p in [peer(&a, &b), peer(&b, &a)] {
        assert_eq!((p.path, p.address), (Some(PathKind::PublicRelay), None));
    }
    assert!(a.log().iter().any(|l| l.message.contains("through a public relay")), "the log says so");
    // Strict mode, on one device: the session ends, and the relay is left.
    a.set_path_policy(PathPolicy::DirectOnly).unwrap();
    wait_until("the session ends on both", || !peer(&a, &b).connected && !peer(&b, &a).connected).await;
    wait_until("A leaves the relay", || shown(&a) == "off" && !peer(&a, &b).online).await;
    // Allowed again: found again.
    a.set_path_policy(PathPolicy::RelayAllowed).unwrap();
    both_online(&a, &b).await;
    // The same with the switch for this alone, which is kept.
    a.set_internet(false).unwrap();
    wait_until("B notices", || !peer(&b, &a).online).await;
    a.shutdown().await;
    let a = start(&d, "a", Some(&relays)).await;
    let info = a.node_info().internet;
    assert!(!info.enabled && info.state == "off", "{info:?}");
    a.set_internet(true).unwrap();
    both_online(&a, &b).await;
    tokio::join!(a.shutdown(), b.shutdown());
}

/// Both devices send at the same moment, on a line that is just coming up: one session, and both
/// files arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_that_send_at_once_share_one_session() {
    let relay = TestRelay::start().await;
    let d = Dir::new("at-once");
    paired_and_stopped(&d).await;
    let (a, b) = tokio::join!(start(&d, "a", Some(&relay.relays)), start(&d, "b", Some(&relay.relays)));
    let (fa, fb) = (canary_file(&d.0, "from-a.bin", 50_000), canary_file(&d.0, "from-b.bin", 60_000));
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let (ida, idb) = (a.me().device_id, b.me().device_id);
    let (to_b, to_a) = tokio::join!(a.send(&idb, vec![fa], String::new()), b.send(&ida, vec![fb], String::new()));
    let (to_b, to_a) = (to_b.unwrap(), to_a.unwrap());
    tokio::join!(accept_and_wait(&b, &mut eb, &to_b), accept_and_wait(&a, &mut ea, &to_a));
    assert_eq!((received(&d, "b", "from-a.bin"), received(&d, "a", "from-b.bin")), (50_000, 60_000));
    assert!(peer(&a, &b).connected && peer(&b, &a).connected);
    tokio::join!(a.shutdown(), b.shutdown());
}

/// A file sent right after the start first goes to the address known from before, where nobody
/// answers any more. The line that comes up meanwhile joins that attempt, instead of waiting
/// until it has failed: a phone that was asleep has only seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_that_comes_up_joins_the_attempt_that_is_running() {
    let relay = TestRelay::start().await;
    let d = Dir::new("joins");
    paired_and_stopped(&d).await;
    let (a, b) = tokio::join!(start(&d, "a", Some(&relay.relays)), start(&d, "b", Some(&relay.relays)));
    assert!(peer(&a, &b).address.is_some(), "the old address is known");
    let mut ea = a.subscribe();
    let f = canary_file(&d.0, "soon.bin", 50_000);
    let id = a.send(&b.me().device_id, vec![f], String::new()).await.unwrap();
    let log = |e: &CoreEvent, start: &str| match e {
        CoreEvent::Log(l) if l.message.starts_with(start) => Some(()),
        _ => None,
    };
    wait_for(&mut ea, "the line", |e| log(e, "Found ")).await;
    let t = Instant::now();
    wait_for(&mut ea, "the session", |e| log(e, "Secure session ")).await;
    assert!(t.elapsed() < Duration::from_secs(3), "{:?} after the line was up", t.elapsed());
    accept_and_wait(&b, &mut b.subscribe(), &id).await;
    tokio::join!(a.shutdown(), b.shutdown());
}

/// On one network, a session uses the devices' own sockets, although a line is up as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_the_same_network_the_line_is_not_used() {
    let relay = TestRelay::start().await;
    let d = Dir::new("same");
    let internet = Some(&relay.relays);
    let a = Core::create(cfg(&d.0, "a", LOOPBACK, internet), "Alice", pass(), false).await.unwrap();
    let b = Core::create(cfg(&d.0, "b", LOOPBACK, internet), "Bob", pass(), false).await.unwrap();
    pair(&a, &b).await;
    wait_until("the lines are up", || {
        [&a, &b].iter().all(|c| c.log().iter().any(|l| l.message.contains("over the internet")))
    })
    .await;
    transfer(&d, &b, &a, "direct.bin", 50_000).await;
    assert_eq!(peer(&b, &a).address, Some(a.local_addr().unwrap().to_string()));
    tokio::join!(a.shutdown(), b.shutdown());
}

/// A relay's address where the test counts who connects.
async fn counting_relay() -> (Relays, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (Relays::custom(vec![Relay { url, address_port: None }], Vec::new()), count)
}

/// Strict mode, the switch, and having no paired device each mean that no relay is contacted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_relay_is_contacted_when_that_is_not_wanted_or_not_needed() {
    let d = Dir::new("quiet");
    let quiet = Duration::from_secs(3);
    let (relays, count) = counting_relay().await;
    let alone = Core::create(cfg(&d.0, "alone", LOOPBACK, Some(&relays)), "Alone", pass(), false).await.unwrap();
    tokio::time::sleep(quiet).await;
    assert_eq!((count.load(Ordering::SeqCst), shown(&alone)), (0, "idle"), "no device is paired");

    paired_and_stopped(&d).await;
    // Without relays to use (the default): there is nothing to switch on.
    let a = start(&d, "a", None).await;
    let info = a.node_info().internet;
    assert!(!info.available && info.state == "off" && info.relays.is_empty(), "{info:?}");
    assert!(a.set_internet(true).is_err());
    a.set_path_policy(PathPolicy::DirectOnly).unwrap();
    a.shutdown().await;

    let a = start(&d, "a", Some(&relays)).await;
    tokio::time::sleep(quiet).await;
    // An invitation does not get a line either.
    a.invite().unwrap();
    tokio::time::sleep(quiet).await;
    assert_eq!((count.load(Ordering::SeqCst), shown(&a)), (0, "off"), "strict mode");
    a.set_internet(false).unwrap();
    a.set_path_policy(PathPolicy::RelayAllowed).unwrap();
    a.invite().unwrap();
    tokio::time::sleep(quiet).await;
    assert_eq!((count.load(Ordering::SeqCst), shown(&a)), (0, "off"), "switched off");
    // The check works: switched on, it does connect. This is no relay, which the user is told.
    a.set_internet(true).unwrap();
    wait_until("the relay is contacted", || count.load(Ordering::SeqCst) > 0).await;
    wait_until("the user is told that no relay works", || {
        let i = a.node_info().internet;
        i.state == "unreachable" && i.problem.is_some()
    })
    .await;
    tokio::join!(a.shutdown(), alone.shutdown());
}

/// The only relay is gone for a few seconds, and nothing else connects the devices: the session
/// waits, and carries on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_outlasts_a_relay_that_restarts() {
    let mut relay = TestRelay::start().await;
    let relays = relay.relays.clone().relay_only();
    let d = Dir::new("restart");
    paired_and_stopped(&d).await;
    let (a, b) = tokio::join!(start(&d, "a", Some(&relays)), start(&d, "b", Some(&relays)));
    both_online(&a, &b).await;
    let mut eb = b.subscribe();
    let f = canary_file(&d.0, "waits.bin", 200 << 10);
    let id = a.send(&b.me().device_id, vec![f], String::new()).await.unwrap();
    wait_until("the offer is there", || b.transfers().iter().any(|t| t.id == id)).await;
    let (stopped, ()) = (Instant::now(), relay.restart(Duration::from_secs(3)).await);
    accept_and_wait(&b, &mut eb, &id).await;
    assert_eq!(received(&d, "b", "waits.bin"), 200 << 10);
    assert_eq!((sessions(&a), sessions(&b)), (1, 1), "the same session, {:?} later", stopped.elapsed());
    tokio::join!(a.shutdown(), b.shutdown());
}

/// The app is killed (a phone's system does that) and opened again: the other device still holds
/// the old line, and takes the new one at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_was_killed_is_back_within_seconds() {
    let relay = TestRelay::start().await;
    let d = Dir::new("killed");
    paired_and_stopped(&d).await;
    let a = start(&d, "a", Some(&relay.relays)).await;
    // B lives in a runtime of its own, which can go away without a word.
    let phone = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let config = cfg(&d.0, "b", NOWHERE_B, Some(&relay.relays));
    let b = phone.spawn(async move { Core::unlock(config, pass()).await.unwrap() }).await.unwrap();
    both_online(&a, &b).await;
    // A session, after which the pair has a new key and the line still runs under the old one.
    transfer(&d, &a, &b, "before.bin", 50_000).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    drop(b);
    phone.shutdown_background();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(a.peers()[0].connected, "A has not noticed");

    let killed = Instant::now();
    let b = start(&d, "b", Some(&relay.relays)).await;
    transfer(&d, &b, &a, "after.bin", 50_000).await;
    let took = killed.elapsed();
    assert_eq!(received(&d, "a", "after.bin"), 50_000);
    // Without the listening end under the new key this takes at least 12 seconds.
    assert!(took < Duration::from_secs(10), "back after {took:?}");
    tokio::join!(a.shutdown(), b.shutdown());
}

/// One of the devices is one signaling key ahead, as after a session whose last message was lost
/// (QS-DOC-03 §6): they still find each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_whose_keys_are_one_step_apart_find_each_other() {
    let relay = TestRelay::start().await;
    let d = Dir::new("apart");
    paired_and_stopped(&d).await;
    {
        let mut install = Install::unlock(&d.0.join("a/data"), Unlock::Passphrase(PASS)).unwrap();
        let id = *install.trust().records()[0].device_id();
        install.trust_mut().get_mut(&id).unwrap().advance_k_sig(Zeroizing::new([7; 32]));
        install.save_trust().unwrap();
    }
    let (a, b) = tokio::join!(start(&d, "a", Some(&relay.relays)), start(&d, "b", Some(&relay.relays)));
    both_online(&a, &b).await;
    transfer(&d, &b, &a, "apart.bin", 50_000).await;
    tokio::join!(a.shutdown(), b.shutdown());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_device_loses_its_line() {
    let relay = TestRelay::start().await;
    let d = Dir::new("revoked");
    paired_and_stopped(&d).await;
    let (a, b) = tokio::join!(start(&d, "a", Some(&relay.relays)), start(&d, "b", Some(&relay.relays)));
    both_online(&a, &b).await;
    transfer(&d, &a, &b, "before.bin", 50_000).await;
    a.revoke(&b.me().device_id, RevocationReason::LostOrStolen).unwrap();
    wait_until("B notices", || !peer(&b, &a).online && !peer(&b, &a).connected).await;
    assert_eq!(shown(&a), "idle");
    // B calls again when it wants to send something. Nobody answers.
    let f = canary_file(&d.0, "after.bin", 1000);
    let id = b.send(&a.me().device_id, vec![f], String::new()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(b.transfers().iter().any(|t| t.id == id && t.state == TransferState::WaitingForPeer));
    assert!(a.transfers().iter().all(|t| t.id != id) && !peer(&b, &a).online);
    tokio::join!(a.shutdown(), b.shutdown());
}

// --- Someone in the middle ---------------------------------------------------------------------

/// Someone who sits on the line between two devices and knows all there is to know about it: the
/// pair's signaling key, and with it who both ends say they are. It plays each device to the
/// other, passes packets on, and keeps a copy of each. A relay is in a weaker position.
struct Middle {
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    /// While set, every 20th packet is changed on the way.
    meddle: Arc<AtomicBool>,
    leave: Arc<Notify>,
    run: tokio::task::JoinSet<()>,
}

/// One of the two devices: its ID, and its certificate.
#[derive(Clone, Copy)]
struct Side {
    id: [u8; 32],
    cert_fp: [u8; 48],
}

impl Side {
    fn of(core: &Core) -> Self {
        let text = core.invite().unwrap().text;
        core.cancel_invite();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let url = InvitationPayload::parse(&text, now).unwrap().server_url;
        let id = hex_decode(&core.me().device_id).unwrap().try_into().unwrap();
        Self { id, cert_fp: InviteAddress::parse(&url).unwrap().cert_fp }
    }
}

impl Middle {
    /// `a` can only be reached through `relay_a`, and `b` through `relay_b`.
    async fn between(k_sig: &[u8; 32], a: Side, b: Side, relay_a: &Relays, relay_b: &Relays) -> Self {
        let (from_a, from_b) = (k_dir(k_sig, &a.id, &b.id).unwrap(), k_dir(k_sig, &b.id, &a.id).unwrap());
        let (seed_a, seed_b) = (from_a.line_seed().unwrap(), from_b.line_seed().unwrap());
        let to_a = Line::open(&seed_b, &seed_a, relay_a).await.unwrap();
        let to_b = Line::open(&seed_a, &seed_b, relay_b).await.unwrap();
        let (seen, meddle) = (Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicBool::new(false)));
        let leave = Arc::new(Notify::new());
        let mut run = tokio::task::JoinSet::new();
        let (s, m, l) = (seen.clone(), meddle.clone(), leave.clone());
        run.spawn(async move {
            // Both devices call.
            let (la, lb) = tokio::join!(to_a.accept(), to_b.accept());
            let (la, lb) = (la.unwrap(), lb.unwrap());
            let (ga, gb) = tokio::join!(Self::greet(&la, &from_b, b), Self::greet(&lb, &from_a, a));
            let (tx_a, rx_a) = mpsc::channel(1024);
            let (tx_b, rx_b) = mpsc::channel(1024);
            let pass = |tx: mpsc::Sender<(u32, Vec<u8>)>| {
                let (s, m, n) = (s.clone(), m.clone(), AtomicUsize::new(0));
                move |mut p: Vec<u8>| {
                    s.lock().unwrap().push(p.clone());
                    if m.load(Ordering::Relaxed) && n.fetch_add(1, Ordering::Relaxed) % 20 == 19 {
                        let last = p.len() - 1;
                        p[last] ^= 1;
                    }
                    let _ = tx.try_send((0, p));
                }
            };
            let packets = |rx| -> Packets { Arc::new(tokio::sync::Mutex::new(rx)) };
            let carry = async {
                tokio::join!(la.carry(ga, packets(rx_a), pass(tx_b)), lb.carry(gb, packets(rx_b), pass(tx_a)));
                // Keep both ends open until the test is over.
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = carry => {}
                () = l.notified() => {}
            }
            // No goodbye: for the devices, the line just broke off.
            la.close(close_code::SUPERSEDED);
            lb.close(close_code::SUPERSEDED);
            tokio::join!(to_a.close(), to_b.close());
        });
        Self { seen, meddle, leave, run }
    }

    /// Breaks the line off.
    async fn leave(mut self) {
        self.leave.notify_one();
        self.run.join_next().await;
    }

    /// Says to the device at the other end of `link` that it is `as_side`.
    async fn greet(link: &Link, key: &DirKey, as_side: Side) -> Greeted {
        let pt = SignalPlaintext {
            sender: as_side.id,
            counter: 1,
            timestamp_ms: qs_net::now_ms(),
            body: SignalBody::Line { link_binding: link.binding().unwrap(), cert_fp: as_side.cert_fp },
        };
        link.greet(&key.seal(&[0; 32], &pt).unwrap()).await.unwrap().1
    }
}

/// A paired device that was taken over opens link after link and never says who it is. Only a few
/// at a time take up room, and the real device still gets through afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_that_say_nothing_are_held_to_a_few() {
    let relay = TestRelay::start().await;
    let d = Dir::new("silent");
    paired_and_stopped(&d).await;
    let k_sig = k_sig(&d, "a");
    let (a, b) = tokio::join!(start(&d, "a", Some(&relay.relays)), start(&d, "b", None));
    let (ida, idb) = (Side::of(&a).id, Side::of(&b).id);
    b.shutdown().await;
    let (from_a, from_b) = (k_dir(&k_sig, &ida, &idb).unwrap(), k_dir(&k_sig, &idb, &ida).unwrap());
    let line = Line::open(&from_b.line_seed().unwrap(), &from_a.line_seed().unwrap(), &relay.relays).await.unwrap();
    line.ready().await;
    let mut links = Vec::new();
    for _ in 0..7 {
        links.push(line.dial().await.unwrap());
    }
    let refused = |links: &[Link]| links.iter().filter(|l| l.closed_by_peer() == Some(close_code::REFUSED)).count();
    wait_until("the last ones are turned away", || refused(&links) == 3).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(refused(&links), 3, "the first four have their 10 seconds");
    line.close().await;
    let b = start(&d, "b", Some(&relay.relays)).await;
    both_online(&a, &b).await;
    tokio::join!(a.shutdown(), b.shutdown());
}

/// The pair's signaling key, as `who` keeps it now.
fn k_sig(d: &Dir, who: &str) -> [u8; 32] {
    let install = Install::unlock(&d.0.join(who).join("data"), Unlock::Passphrase(PASS)).unwrap();
    *install.trust().records()[0].k_sig()
}

/// A line that breaks off, and comes back under the pair's next key: the session on it carries
/// on, as if some packets had been lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_outlasts_a_line_that_breaks_off() {
    let (ra, rb) = tokio::join!(TestRelay::start(), TestRelay::start());
    let d = Dir::new("breaks");
    paired_and_stopped(&d).await;
    let first = k_sig(&d, "a");
    let (a, b) = tokio::join!(start(&d, "a", Some(&ra.relays)), start(&d, "b", Some(&rb.relays)));
    let middle = Middle::between(&first, Side::of(&a), Side::of(&b), &ra.relays, &rb.relays).await;
    both_online(&a, &b).await;
    let mut eb = b.subscribe();
    let f = canary_file(&d.0, "breaks.bin", 200 << 10);
    let id = a.send(&b.me().device_id, vec![f], String::new()).await.unwrap();
    wait_until("the offer is there", || b.transfers().iter().any(|t| t.id == id)).await;
    let next = k_sig(&d, "a");
    assert!(next != first && next == k_sig(&d, "b"), "the session gave the pair its next key");

    middle.leave().await;
    wait_until("both notice", || [&a, &b].iter().all(|c| c.node_info().internet.state == "ready")).await;
    assert!(peer(&a, &b).connected && peer(&b, &a).connected, "the session waits");
    let _middle = Middle::between(&next, Side::of(&a), Side::of(&b), &ra.relays, &rb.relays).await;
    accept_and_wait(&b, &mut eb, &id).await;
    assert_eq!(received(&d, "b", "breaks.bin"), 200 << 10);
    assert_eq!((sessions(&a), sessions(&b)), (1, 1), "the same session all the time");
    tokio::join!(a.shutdown(), b.shutdown());
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// What a line carries is sealed: whoever is in the middle, even with the pair's signaling key,
/// sees QUIC packets and no file data, name or identity, and can only lose or spoil them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_is_in_the_middle_of_a_line_sees_only_sealed_packets() {
    let (ra, rb) = tokio::join!(TestRelay::start(), TestRelay::start());
    let d = Dir::new("middle");
    paired_and_stopped(&d).await;
    let k_sig = k_sig(&d, "a");
    let (a, b) = tokio::join!(start(&d, "a", Some(&ra.relays)), start(&d, "b", Some(&rb.relays)));
    let middle = Middle::between(&k_sig, Side::of(&a), Side::of(&b), &ra.relays, &rb.relays).await;
    both_online(&a, &b).await;
    transfer(&d, &a, &b, "sealed.bin", 400 << 10).await;
    assert_eq!(received(&d, "b", "sealed.bin"), 400 << 10);
    // It changes packets: they are thrown away and sent again, and the file is what it was.
    middle.meddle.store(true, Ordering::Relaxed);
    transfer(&d, &b, &a, "spoiled.bin", 400 << 10).await;
    let got = std::fs::read(d.0.join("a/downloads/spoiled.bin")).unwrap();
    assert_eq!(got, std::fs::read(d.0.join("spoiled.bin")).unwrap());
    assert_eq!((sessions(&a), sessions(&b)), (1, 1), "the same session all the time");

    let seen = std::mem::take(&mut *middle.seen.lock().unwrap());
    assert!(seen.iter().map(Vec::len).sum::<usize>() > 800 << 10, "everything went through the middle");
    let (alice, bob) = (hex_decode(&a.me().device_id).unwrap(), hex_decode(&b.me().device_id).unwrap());
    for p in seen.iter() {
        for secret in [&CANARY[..12], b"Alice", b"sealed.bin", &alice[..8], &bob[..8]] {
            assert!(!contains(p, secret), "readable: {:?}", String::from_utf8_lossy(secret));
        }
        // QUIC version 1 (RFC 9000 §17): a long header names the version. A short header, and the
        // fixed bit, which both ends grease (RFC 9287), say nothing.
        assert!((1..=1500).contains(&p.len()), "a packet of {} bytes", p.len());
        assert!(p[0] & 0x80 == 0 || p.get(1..5) == Some(&[0, 0, 0, 1][..]), "not QUIC version 1");
    }
    tokio::join!(a.shutdown(), b.shutdown());
}

/// Pairs two new devices through `relays`, sends `size` bytes and starts both again. Prints how
/// long everything took, and returns the path the file took.
async fn live(name: &str, relays: &Relays, size: usize) -> Option<PathKind> {
    let d = Dir::new(name);
    let new = |who, called| Core::create(cfg(&d.0, who, NONE, Some(relays)), called, pass(), false);
    let (a, b) = tokio::join!(new("a", "Alice"), new("b", "Bob"));
    let (a, b) = (a.unwrap(), b.unwrap());
    let t = Instant::now();
    pair(&a, &b).await;
    eprintln!("{name}: paired after {:.1?}", t.elapsed());
    let t = Instant::now();
    transfer(&d, &a, &b, "first.bin", 1000).await;
    eprintln!("{name}: first file after {:.1?}", t.elapsed());
    let t = Instant::now();
    transfer(&d, &a, &b, "live.bin", size).await;
    let took = t.elapsed();
    assert_eq!(received(&d, "b", "live.bin"), size);
    let path = peer(&a, &b).path;
    let mbit = size as f64 * 8.0 / 1e6 / took.as_secs_f64();
    eprintln!("{name}: {size} bytes in {took:.1?} ({mbit:.1} Mbit/s), {path:?}, {:?} ms", peer(&a, &b).rtt_ms);
    let t = Instant::now();
    tokio::join!(a.shutdown(), b.shutdown());
    eprintln!("{name}: both stopped after {:.1?}", t.elapsed());
    let t = Instant::now();
    let (a, b) = tokio::join!(start(&d, "a", Some(relays)), start(&d, "b", Some(relays)));
    both_online(&a, &b).await;
    eprintln!("{name}: started again, and found each other after {:.1?}", t.elapsed());
    tokio::join!(a.shutdown(), b.shutdown());
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses public servers: see the top of this file"]
async fn live_with_a_direct_path() {
    let path = live("direct", &Relays::public(), 50 << 20).await;
    assert!(matches!(path, Some(PathKind::DirectIpv4 | PathKind::DirectIpv6)), "{path:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses public servers: see the top of this file"]
async fn live_without_a_direct_path() {
    let path = live("relayed", &Relays::public().relay_only(), 1 << 20).await;
    assert_eq!(path, Some(PathKind::PublicRelay));
}
