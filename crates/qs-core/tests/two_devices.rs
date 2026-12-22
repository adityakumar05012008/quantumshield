//! Two (and three) real services on loopback: invitation pairing, transfers both ways, refusal
//! of unpaired and revoked devices, restart, the network paths of stage N1: IPv6, dual-stack
//! sockets, parallel connection attempts and connection migration, and resuming a transfer after
//! a device's network went away (QS-DOC-05).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use qs_core::{Config, Core, CoreEvent, PathKind, SocketFactory, TransferState};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use tokio::sync::broadcast::Receiver;
use zeroize::Zeroizing;

const PASS: &str = "violet anchor quartz meadow 1987";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("qs-core-{name}-{}", std::process::id()));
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

fn cfg(base: &Path, who: &str) -> Config {
    let mut c = Config::new(base.join(who).join("data"), base.join(who).join("downloads"));
    c.port = Some(0);
    c.bind_ip = LOOPBACK;
    c.presence = None;
    c.advertise = vec![LOOPBACK];
    c.low_memory_kdf = true;
    c
}

async fn device(base: &Path, who: &str, name: &str) -> Core {
    Core::create(cfg(base, who), name, Zeroizing::new(PASS.to_owned()), false).await.unwrap()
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

/// Pairs `a` (inviter) and `b` (joiner); both users approve after comparing fingerprints.
/// Returns the invitation text that was used.
async fn pair(a: &Core, b: &Core) -> String {
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let inv = a.invite().unwrap();
    assert!(inv.text.starts_with("QS1INV:"));
    let joined = b.join(&inv.text).unwrap();
    let (pa, fa) = wait_for(&mut ea, "confirm on A", |e| match e {
        CoreEvent::PairingConfirm { pairing_id, fingerprint, problem: None, .. } => {
            Some((*pairing_id, fingerprint.clone()))
        }
        _ => None,
    })
    .await;
    let (pb, fb) = wait_for(&mut eb, "confirm on B", |e| match e {
        CoreEvent::PairingConfirm { pairing_id, fingerprint, problem: None, .. } => {
            Some((*pairing_id, fingerprint.clone()))
        }
        _ => None,
    })
    .await;
    assert_eq!(pb, joined);
    // Each side is shown the other's real fingerprint.
    assert_eq!(fa, b.me().fingerprint);
    assert_eq!(fb, a.me().fingerprint);
    a.decide_pairing(pa, true).unwrap();
    b.decide_pairing(pb, true).unwrap();
    for (rx, who) in [(&mut ea, "A"), (&mut eb, "B")] {
        let ok = wait_for(rx, &format!("pairing finished on {who}"), |e| match e {
            CoreEvent::PairingFinished { ok, .. } => Some(*ok),
            _ => None,
        })
        .await;
        assert!(ok, "pairing failed on {who}");
    }
    inv.text
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed)).collect()
}

/// Sends `files` from `from` to `to`, accepts on `to`, and waits until both report completion.
async fn transfer(from: &Core, to: &Core, files: Vec<PathBuf>) -> qs_core::TransferInfo {
    let mut et = to.subscribe();
    let mut ef = from.subscribe();
    let id = from.send(&to.me().device_id, files, "from the test".into()).await.unwrap();
    wait_for(&mut et, "offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    to.accept(&id, None).unwrap();
    let done = wait_for(&mut et, "receive complete", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(t.clone()),
        CoreEvent::Transfer(t) if t.id == id && matches!(t.state, TransferState::Failed { .. }) => {
            panic!("failed: {t:?}")
        }
        _ => None,
    })
    .await;
    wait_for(&mut ef, "send complete", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        _ => None,
    })
    .await;
    done
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pair_then_transfer_both_ways_over_quic() {
    let d = Dir::new("both-ways");
    let a = device(&d.0, "a", "Alice laptop").await;
    let b = device(&d.0, "b", "Bob desktop").await;
    pair(&a, &b).await;
    assert_eq!(a.peers().len(), 1);
    assert_eq!(b.peers()[0].name, "Alice laptop");

    // B → A: a file and a folder.
    let src = d.0.join("src");
    std::fs::create_dir_all(src.join("album/sub")).unwrap();
    let big = pattern(3_000_000, 1);
    std::fs::write(src.join("video.bin"), &big).unwrap();
    std::fs::write(src.join("album/a.txt"), b"alpha").unwrap();
    std::fs::write(src.join("album/sub/b.txt"), b"beta").unwrap();
    let t = transfer(&b, &a, vec![src.join("video.bin"), src.join("album")]).await;
    let dl = d.0.join("a/downloads");
    assert_eq!(std::fs::read(dl.join("video.bin")).unwrap(), big);
    assert_eq!(std::fs::read(dl.join("album/sub/b.txt")).unwrap(), b"beta");
    assert_eq!(t.received.len(), 3);
    assert!(!dl.join(".qs-partial").exists(), "quarantine cleaned up");

    // A → B over a fresh or reused session.
    let note = d.0.join("note.txt");
    std::fs::write(&note, b"hello Bob").unwrap();
    transfer(&a, &b, vec![note]).await;
    assert_eq!(std::fs::read(d.0.join("b/downloads/note.txt")).unwrap(), b"hello Bob");

    // Logs say what happened, without secrets.
    let log = a.log();
    assert!(log.iter().any(|l| l.message.contains("Secure session")));
    assert!(!log.iter().any(|l| l.message.contains(PASS)));
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpaired_and_revoked_devices_are_refused() {
    let d = Dir::new("refused");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    let c = device(&d.0, "c", "Mallory").await;
    pair(&a, &b).await;
    pair(&a, &c).await;

    // A third device that is paired with A but not with B cannot reach B: B does not know it.
    assert!(c.send(&b.me().device_id[..8], vec![], String::new()).await.is_err());

    // A revokes C; C's attempts are refused.
    let mut ea = a.subscribe();
    a.revoke(&c.me().device_id, qs_identity::RevocationReason::Removed).unwrap();
    assert_eq!(a.peers().len(), 1);
    let f = d.0.join("x.txt");
    std::fs::write(&f, b"x").unwrap();
    let id = c.send(&a.me().device_id, vec![f], String::new()).await.unwrap();
    wait_for(&mut ea, "refusal logged", |e| match e {
        CoreEvent::Log(l) if l.level == "security" && l.message.contains("not from a paired device") => {
            assert!(l.alert, "a refused connection is shown to the user: {l:?}");
            Some(())
        }
        _ => None,
    })
    .await;
    let t = c.transfers().into_iter().find(|t| t.id == id).unwrap();
    assert_ne!(t.state, TransferState::Completed);
    assert!(a.transfers().is_empty(), "nothing reached A");
    for x in [a, b, c] {
        x.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declining_and_a_wrong_invitation() {
    let d = Dir::new("decline");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    // A pairing that A declines stores nothing on either side.
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let inv = a.invite().unwrap();
    b.join(&inv.text).unwrap();
    let pa = wait_for(&mut ea, "confirm", |e| match e {
        CoreEvent::PairingConfirm { pairing_id, .. } => Some(*pairing_id),
        _ => None,
    })
    .await;
    a.decide_pairing(pa, false).unwrap();
    let ok = wait_for(&mut eb, "B told", |e| match e {
        CoreEvent::PairingFinished { ok, .. } => Some(*ok),
        _ => None,
    })
    .await;
    assert!(!ok);
    assert!(a.peers().is_empty() && b.peers().is_empty());
    // Garbage and own invitations are refused up front.
    assert!(b.join("QS1INV:AAAA").is_err());
    let own = a.invite().unwrap();
    assert!(a.join(&own.text).is_err());
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_survives_a_restart_and_a_wrong_passphrase_is_refused() {
    let d = Dir::new("restart");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    a.shutdown().await;
    drop(a);
    assert!(Core::unlock(cfg(&d.0, "a"), Zeroizing::new("wrong passphrase entirely".into())).await.is_err());
    let a = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    assert_eq!(a.peers().len(), 1);
    // A restarted on a new port; tell B where it is (LAN discovery is off in tests).
    b.set_peer_address(&a.me().device_id, a.local_addr().unwrap()).unwrap();
    let f = d.0.join("after-restart.txt");
    std::fs::write(&f, b"still paired").unwrap();
    transfer(&b, &a, vec![f]).await;
    assert_eq!(std::fs::read(d.0.join("a/downloads/after-restart.txt")).unwrap(), b"still paired");
    a.shutdown().await;
    b.shutdown().await;
}

/// Where paired devices were last known to be is kept, sealed, across a restart (QS-DOC-05
/// §3.6). Over a mesh VPN such as Tailscale no LAN beacon tells a restarted device where the
/// other one is; without this, only Set address would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_addresses_survive_a_restart() {
    let d = Dir::new("addrs-restart");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    // Set address as well: kept along with what pairing taught, newest first. (A is bound to
    // loopback, so nothing is sent to this one.)
    let vpn: std::net::SocketAddr = "100.101.102.103:47801".parse().unwrap();
    a.set_peer_address(&b.me().device_id, vpn).unwrap();
    a.shutdown().await;
    drop(a);
    let a = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    assert_eq!(a.peers()[0].address, Some(vpn.to_string()));
    // B kept running where it was, and A finds it there without being told.
    let f = d.0.join("remembered.txt");
    std::fs::write(&f, b"found again").unwrap();
    transfer(&a, &b, vec![f]).await;
    assert_eq!(std::fs::read(d.0.join("b/downloads/remembered.txt")).unwrap(), b"found again");
    a.shutdown().await;
    b.shutdown().await;
}

/// A `network.db` that cannot be read (damaged, or written by a newer version) is not written
/// over just because addresses were learned: only a network setting the user changes replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_network_file_is_left_alone() {
    let d = Dir::new("network-unreadable");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    a.shutdown().await;
    drop(a);
    let file = d.0.join("a/data/network.db");
    let junk = b"not a sealed table file".to_vec();
    std::fs::write(&file, &junk).unwrap();
    let a = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    assert!(a.log().iter().any(|l| l.message.contains("network settings could not be read")));
    a.set_peer_address(&b.me().device_id, b.local_addr().unwrap()).unwrap();
    // Background checks run every 5 s; a save would have happened by now.
    tokio::time::sleep(Duration::from_secs(6)).await;
    a.shutdown().await;
    assert_eq!(std::fs::read(&file).unwrap(), junk);
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_send_to_two_devices_makes_independent_transfers() {
    let d = Dir::new("fanout");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    let c = device(&d.0, "c", "Carol").await;
    pair(&a, &b).await;
    pair(&a, &c).await;
    let f = d.0.join("for-both.bin");
    std::fs::write(&f, pattern(300_000, 5)).unwrap();
    let (mut ea, mut eb, mut ec) = (a.subscribe(), b.subscribe(), c.subscribe());
    let (bid, cid) = (b.me().device_id, c.me().device_id);
    // The same device twice counts once; an unknown device stops the whole send.
    assert!(a.send_to(&[bid.clone(), "ffffffff".into()], vec![f.clone()], String::new()).await.is_err());
    assert!(a.transfers().is_empty());
    let ids = a.send_to(&[bid.clone(), cid.clone(), bid.clone()], vec![f], "to both".into()).await.unwrap();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    for (rx, id) in [(&mut eb, ids[0].clone()), (&mut ec, ids[1].clone())] {
        wait_for(rx, "offer", |e| match e {
            CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
            _ => None,
        })
        .await;
    }
    b.accept(&ids[0], None).unwrap();
    c.decline(&ids[1]).unwrap();
    let mut outcomes = std::collections::HashMap::new();
    while outcomes.len() < 2 {
        let (id, st) = wait_for(&mut ea, "both outcomes", |e| match e {
            CoreEvent::Transfer(t) if ids.contains(&t.id) && qs_core_final(&t.state) => {
                Some((t.id.clone(), t.state.clone()))
            }
            _ => None,
        })
        .await;
        outcomes.insert(id, st);
    }
    assert_eq!(outcomes[&ids[0]], TransferState::Completed);
    assert!(matches!(&outcomes[&ids[1]], TransferState::Failed { .. }));
    assert_eq!(std::fs::read(d.0.join("b/downloads/for-both.bin")).unwrap(), pattern(300_000, 5));
    assert!(!d.0.join("c/downloads/for-both.bin").exists());
    for t in a.transfers() {
        assert_eq!(t.note, "to both");
        assert_eq!(t.files, 1);
    }
    a.shutdown().await;
    b.shutdown().await;
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renamed_device_keeps_its_name_across_restarts() {
    let d = Dir::new("rename");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "MacBook").await;
    pair(&a, &b).await;
    let bid = b.me().device_id;
    assert!(a.rename_peer(&bid, &"x".repeat(65)).is_err());
    assert!(a.rename_peer(&bid, "line\nbreak").is_err());
    assert!(a.rename_peer("ffffffff", "Nobody").is_err());
    a.rename_peer(&bid, "  Upstairs MacBook ").unwrap();
    let p = &a.peers()[0];
    assert_eq!((p.name.as_str(), p.own_name.as_str()), ("Upstairs MacBook", "MacBook"));
    assert_eq!(p.label.as_deref(), Some("Upstairs MacBook"));

    // Transfers and the log use the new name.
    let f = d.0.join("hello.txt");
    std::fs::write(&f, b"hi").unwrap();
    let id = a.send(&bid, vec![f], String::new()).await.unwrap();
    assert_eq!(a.transfers().iter().find(|t| t.id == id).unwrap().peer_name, "Upstairs MacBook");

    a.shutdown().await;
    drop(a);
    let a = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    assert_eq!(a.peers()[0].name, "Upstairs MacBook");
    assert_eq!(a.transfers().iter().find(|t| t.id == id).unwrap().peer_name, "Upstairs MacBook");
    // Blank text goes back to the device's own name.
    a.rename_peer(&bid, "   ").unwrap();
    assert_eq!(a.peers()[0].name, "MacBook");
    assert_eq!(a.peers()[0].label, None);
    a.shutdown().await;
    b.shutdown().await;
}

fn qs_core_final(s: &TransferState) -> bool {
    matches!(s, TransferState::Completed | TransferState::Failed { .. })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn history_survives_a_restart_and_can_be_cleared() {
    let d = Dir::new("history");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    let f = d.0.join("kept-file.txt");
    std::fs::write(&f, b"remember me").unwrap();
    let done = transfer(&a, &b, vec![f]).await;
    assert_eq!(done.received.len(), 1);

    // An offer B never answers: still open when B closes. B keeps no record of it (the sender
    // offers it again); the sender keeps it, to resume.
    let g = d.0.join("unanswered.txt");
    std::fs::write(&g, b"no answer").unwrap();
    let mut eb = b.subscribe();
    let pending = a.send(&b.me().device_id, vec![g], String::new()).await.unwrap();
    wait_for(&mut eb, "second offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == pending && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    b.shutdown().await;
    drop(b);

    let b = Core::unlock(cfg(&d.0, "b"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    let h = b.transfers();
    assert_eq!(h.len(), 1);
    let kept = h.iter().find(|t| t.id == done.id).expect("the completed transfer is kept");
    assert_eq!(kept.state, TransferState::Completed);
    assert_eq!((kept.direction, kept.peer_name.as_str()), ("receive", "Alice"));
    assert_eq!(kept.received, done.received);
    assert_eq!(kept.names, done.names);
    // On disk it is sealed: no file name in the clear.
    let raw = std::fs::read(d.0.join("b/data/history.db")).unwrap();
    assert!(!raw.windows(13).any(|w| w == b"kept-file.txt"));
    // The sender keeps its side too.
    a.shutdown().await;
    drop(a);
    let a = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    let sent = a.transfers();
    assert!(sent.iter().any(|t| t.id == done.id && t.direction == "send" && t.state == TransferState::Completed));
    assert!(sent.iter().any(|t| t.id == pending && t.state == TransferState::WaitingForPeer), "{sent:?}");

    b.clear_history().unwrap();
    assert!(b.transfers().is_empty());
    b.shutdown().await;
    drop(b);
    let b = Core::unlock(cfg(&d.0, "b"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    assert!(b.transfers().is_empty());
    assert!(!b.log().iter().any(|l| l.level == "warning"), "{:?}", b.log());
    b.shutdown().await;
    a.shutdown().await;
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind((LOOPBACK, 0)).unwrap().local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn presence_finds_a_restarted_device_and_delivers_a_queued_transfer() {
    let d = Dir::new("presence");
    let (pa, pb) = (free_udp_port(), free_udp_port());
    let with_presence = |who: &str, mine: u16, theirs: u16| {
        let mut c = cfg(&d.0, who);
        c.presence = Some(mine);
        c.presence_unicast = vec![std::net::SocketAddr::new(LOOPBACK, theirs)];
        c
    };
    let a = Core::create(with_presence("a", pa, pb), "Alice", Zeroizing::new(PASS.to_owned()), false).await.unwrap();
    let b = Core::create(with_presence("b", pb, pa), "Bob", Zeroizing::new(PASS.to_owned()), false).await.unwrap();
    pair(&a, &b).await;
    // A session first, so the signaling key has advanced once on both sides.
    let f1 = d.0.join("one.txt");
    std::fs::write(&f1, b"one").unwrap();
    transfer(&b, &a, vec![f1]).await;

    // A goes away. B queues a file for it while it is offline.
    let a_id = a.me().device_id;
    a.shutdown().await;
    drop(a);
    let f2 = d.0.join("two.txt");
    std::fs::write(&f2, b"queued while offline").unwrap();
    let mut eb = b.subscribe();
    let id = b.send(&a_id, vec![f2], String::new()).await.unwrap();

    // A comes back on a different QUIC port. Nobody tells B where: only A's beacons can.
    let a = Core::unlock(with_presence("a", pa, pb), Zeroizing::new(PASS.to_owned())).await.unwrap();
    let mut ea = a.subscribe();
    let tid = wait_for(&mut ea, "offer after rediscovery", |e| match e {
        CoreEvent::Transfer(t) if t.state == TransferState::AwaitingDecision => Some(t.id.clone()),
        _ => None,
    })
    .await;
    assert_eq!(tid, id);
    a.accept(&tid, None).unwrap();
    wait_for(&mut eb, "delivered", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        _ => None,
    })
    .await;
    assert_eq!(std::fs::read(d.0.join("a/downloads/two.txt")).unwrap(), b"queued while offline");
    let p = b.peers();
    assert!(p[0].online, "B sees A online through its beacons: {p:?}");
    assert_eq!(p[0].address.as_deref(), Some(a.local_addr().unwrap().to_string().as_str()));
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transfer_cut_off_by_quitting_both_apps_resumes_after_they_restart() {
    let d = Dir::new("resume-restart");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    let (a_id, b_id) = (a.me().device_id, b.me().device_id);
    let data = pattern(64 << 20, 4);
    let f = d.0.join("large.bin");
    std::fs::write(&f, &data).unwrap();

    // B sends, A accepts, and A quits as soon as data is moving.
    let mut ea = a.subscribe();
    let id = b.send(&a_id, vec![f], "resume me".into()).await.unwrap();
    wait_for(&mut ea, "offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    a.accept(&id, None).unwrap();
    wait_for(&mut ea, "first data", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.done_bytes > 0 => Some(()),
        _ => None,
    })
    .await;
    a.shutdown().await;
    drop(a);
    b.shutdown().await;
    drop(b);

    // Both start again on new ports; neither has a new prompt to answer.
    let a = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    let b = Core::unlock(cfg(&d.0, "b"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    let at = a.transfers().into_iter().find(|t| t.id == id).expect("A still lists it");
    assert_eq!(at.state, TransferState::WaitingForPeer);
    assert!(at.done_bytes > 0 && at.done_bytes < at.total_bytes, "partly received: {at:?}");
    let bt = b.transfers().into_iter().find(|t| t.id == id).expect("B still lists it");
    assert_eq!((bt.direction, &bt.state), ("send", &TransferState::WaitingForPeer));

    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    a.set_peer_address(&b_id, b.local_addr().unwrap()).unwrap();
    b.set_peer_address(&a_id, a.local_addr().unwrap()).unwrap();
    b.connect(&a_id).unwrap();
    let mut prompted = false;
    wait_for(&mut ea, "receive complete after restart", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => {
            prompted = true;
            None
        }
        CoreEvent::Transfer(t) if t.id == id && matches!(t.state, TransferState::Failed { .. }) => {
            panic!("failed: {t:?}")
        }
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        _ => None,
    })
    .await;
    assert!(!prompted, "the resumed transfer did not ask again");
    wait_for(&mut eb, "send complete after restart", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        _ => None,
    })
    .await;
    assert!(std::fs::read(d.0.join("a/downloads/large.bin")).unwrap() == data);
    assert!(!d.0.join("a/downloads/.qs-partial").exists());
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_by_address_needs_an_open_window_and_both_comparisons() {
    let d = Dir::new("manual");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let a_addr = a.local_addr().unwrap().to_string();

    // Not open: A refuses, and B says so.
    let pid = b.pair_with_address(&a_addr).await.unwrap();
    let msg = wait_for(&mut eb, "refusal", |e| match e {
        CoreEvent::PairingFinished { pairing_id, ok: false, message } if *pairing_id == pid => Some(message.clone()),
        _ => None,
    })
    .await;
    assert!(msg.contains("not accepting"), "{msg}");
    assert!(b.pair_with_address(&b.local_addr().unwrap().to_string()).await.is_err(), "its own address");
    assert!(b.pair_with_address("not an address").await.is_err());

    // Open on A; B enters the address A shows.
    let m = a.open_manual_pairing().unwrap();
    assert_eq!(m.addresses, vec![a_addr.clone()]);
    let pid = b.pair_with_address(&m.addresses[0]).await.unwrap();
    let (pa, fa, ma) = confirm_manual(&mut ea, "confirm on A").await;
    let (pb, fb, mb) = confirm_manual(&mut eb, "confirm on B").await;
    assert_eq!(pb, pid);
    assert!(ma && mb, "both sides know no invitation was used");
    assert_eq!((fa, fb), (b.me().fingerprint, a.me().fingerprint));
    a.decide_pairing(pa, true).unwrap();
    b.decide_pairing(pb, true).unwrap();
    for (rx, who) in [(&mut ea, "A"), (&mut eb, "B")] {
        let ok = wait_for(rx, &format!("paired on {who}"), |e| match e {
            CoreEvent::PairingFinished { ok, .. } => Some(*ok),
            _ => None,
        })
        .await;
        assert!(ok, "pairing failed on {who}");
    }
    wait_for(&mut ea, "window closed after one device", |e| matches!(e, CoreEvent::ManualPairingClosed).then_some(()))
        .await;
    assert_eq!((a.peers().len(), b.peers().len()), (1, 1));

    // Paired for real: a file goes through, and a third device can no longer use the window.
    let f = d.0.join("by-address.txt");
    std::fs::write(&f, b"compared").unwrap();
    transfer(&b, &a, vec![f]).await;
    let c = device(&d.0, "c", "Carol").await;
    let mut ec = c.subscribe();
    let pid = c.pair_with_address(&a_addr).await.unwrap();
    wait_for(&mut ec, "refused after the window closed", |e| match e {
        CoreEvent::PairingFinished { pairing_id, ok: false, .. } if *pairing_id == pid => Some(()),
        _ => None,
    })
    .await;
    for x in [a, b, c] {
        x.shutdown().await;
    }
}

async fn confirm_manual(rx: &mut Receiver<CoreEvent>, who: &str) -> (u64, String, bool) {
    wait_for(rx, who, |e| match e {
        CoreEvent::PairingConfirm { pairing_id, fingerprint, manual, problem: None, .. } => {
            Some((*pairing_id, fingerprint.clone(), *manual))
        }
        _ => None,
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn security_events_are_kept_and_a_changed_log_is_reported() {
    let d = Dir::new("seclog");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    let peer = b.me().device_id;
    a.revoke(&peer, qs_identity::RevocationReason::Removed).unwrap();
    let info = a.security_log().await;
    assert!(info.available && info.problem.is_none() && info.earlier_problem.is_none(), "{info:?}");
    assert!(info.recorded >= 3, "invitation, pairing and revocation: {info:?}");
    assert_eq!(info.kept, info.recorded);
    // The user's own actions are logged without an alert: the app reports them in its own way.
    let own: Vec<_> = a.log().into_iter().filter(|e| e.level == "security").collect();
    assert!(own.len() >= 3 && own.iter().all(|e| !e.alert), "{own:?}");
    a.shutdown().await;
    drop(a);
    b.shutdown().await;

    // After a restart the earlier events are still listed, and the log still verifies.
    let a = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    let log = a.log();
    let security: Vec<&str> = log.iter().filter(|e| e.level == "security").map(|e| e.message.as_str()).collect();
    assert!(security.iter().any(|m| m.starts_with("Pairing: Paired with \"Bob\"")), "{security:?}");
    assert!(security.iter().any(|m| m.starts_with("Revoked \"Bob\"")), "{security:?}");
    let before = a.security_log().await;
    assert_eq!((before.recorded, before.problem.as_deref()), (info.recorded, None));
    a.shutdown().await;
    drop(a);

    // Cut the last entry while the app is closed: the next unlock says so.
    let path = d.0.join("a").join("data").join("security.log");
    let raw = std::fs::read(&path).unwrap();
    std::fs::write(&path, &raw[..raw.len() - 40]).unwrap();
    let a = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    let after = a.security_log().await;
    let why = after.earlier_problem.expect("the change is reported");
    assert!(why.contains("removed"), "{why}");
    assert!(after.problem.is_none(), "the new log verifies");
    assert!(after.recorded > info.recorded, "numbering continues");
    assert!(
        a.log().iter().any(|e| e.level == "security" && e.alert && e.message.contains("changed outside QuantumShield"))
    );
    assert!(
        a.log().iter().filter(|e| !e.message.contains("changed outside")).all(|e| !e.alert),
        "earlier events replay quietly"
    );
    assert!(path.with_extension("log.damaged").exists());
    a.shutdown().await;
}

/// A bounded local flood: one address opens 64 connections at once against a device with small
/// limits. Synthetic client, loopback only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_flood_from_one_address_is_capped_and_the_device_keeps_working() {
    let d = Dir::new("flood");
    let mut c = cfg(&d.0, "a");
    c.admission = qs_net::admission::Limits {
        max_active: 16,
        max_active_per_ip: 4,
        retry_above: 8,
        burst_per_ip: 10,
        per_ip_per_minute: 600,
    };
    let a = Core::create(c, "Alice", Zeroizing::new(PASS.to_owned()), false).await.unwrap();
    let target: std::net::SocketAddr = a.local_addr().unwrap();
    let flood = std::sync::Arc::new(qs_net::quic::Node::bind(std::net::SocketAddr::new(LOOPBACK, 0)).unwrap());
    let started = std::time::Instant::now();
    let attempts = (0..64).map(|_| {
        let f = flood.clone();
        async move { tokio::time::timeout(Duration::from_secs(5), f.connect(target, None)).await }
    });
    let results = futures_join_all(attempts).await;
    let held: Vec<_> = results.into_iter().filter_map(|r| r.ok().and_then(Result::ok)).collect();
    let elapsed = started.elapsed();
    eprintln!("flood: 64 attempts, {} admitted, {:?} to settle", held.len(), elapsed);
    assert!(held.len() <= 4, "at most 4 from one address at once, got {}", held.len());
    assert!(!held.is_empty(), "the first ones are admitted");
    assert!(elapsed < Duration::from_secs(5), "refusals are immediate");

    // The flood ends; the device works normally.
    for conn in &held {
        conn.close(0u32.into(), b"");
    }
    drop(held);
    flood.close();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    let f = d.0.join("after-flood.txt");
    std::fs::write(&f, b"still working").unwrap();
    let done = transfer(&b, &a, vec![f]).await;
    assert_eq!(done.state, TransferState::Completed);
    a.shutdown().await;
    b.shutdown().await;
}

async fn futures_join_all<F>(futs: impl IntoIterator<Item = F>) -> Vec<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let mut set = Vec::new();
    for f in futs {
        set.push(tokio::spawn(f));
    }
    let mut out = Vec::new();
    for h in set {
        out.push(h.await.expect("task"));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepting_needs_room_on_the_disk() {
    let d = Dir::new("space");
    let a = device(&d.0, "a", "Alice").await;
    let mut c = cfg(&d.0, "b");
    // More than any disk has: accepting must be refused, whatever the free space.
    c.keep_free_bytes = u64::MAX / 2;
    let b = Core::create(c, "Bob", Zeroizing::new(PASS.to_owned()), false).await.unwrap();
    pair(&a, &b).await;
    let f = d.0.join("needs-room.txt");
    std::fs::write(&f, b"x").unwrap();
    let mut eb = b.subscribe();
    let id = a.send(&b.me().device_id, vec![f], String::new()).await.unwrap();
    wait_for(&mut eb, "offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    let err = b.accept(&id, None).unwrap_err().to_string();
    assert!(err.contains("Not enough free space"), "{err}");
    assert!(b.transfers().iter().any(|t| t.id == id && t.state == TransferState::AwaitingDecision), "still open");
    b.decline(&id).unwrap();
    a.shutdown().await;
    b.shutdown().await;
}

/// Waits until transfer `id` is complete. Panics if the user is asked about it on the way.
async fn arrives_unasked(rx: &mut Receiver<CoreEvent>, id: &str) -> qs_core::TransferInfo {
    wait_for(rx, "a transfer saved without asking", |e| match e {
        CoreEvent::Transfer(t) if t.id == id => match &t.state {
            TransferState::Completed => Some(t.clone()),
            TransferState::Running => None,
            other => panic!("the user would see {other:?}"),
        },
        _ => None,
    })
    .await
}

async fn asked_about(rx: &mut Receiver<CoreEvent>, id: &str) {
    wait_for(rx, "a question", |e| match e {
        CoreEvent::Transfer(t) if t.id == id => match &t.state {
            TransferState::AwaitingDecision => Some(()),
            other => panic!("not asked: {other:?}"),
        },
        _ => None,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chosen_device_saves_without_asking_and_the_others_still_ask() {
    let d = Dir::new("unasked");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    let c = device(&d.0, "c", "Carol").await;
    pair(&a, &b).await;
    pair(&c, &b).await;
    let b_id = b.me().device_id;
    let choice = |core: &Core, name: &str| core.peers().into_iter().find(|p| p.name == name).unwrap().auto_accept;
    assert!(!choice(&b, "Alice") && !choice(&b, "Carol"), "off for a newly paired device");
    b.set_auto_accept(&a.me().device_id, true).unwrap();
    assert!(choice(&b, "Alice") && !choice(&b, "Carol"));
    assert!(b.log().iter().any(|l| l.level == "security" && l.message.contains("saved without asking")));
    assert!(b.set_auto_accept("ffffffff", true).is_err(), "not a paired device");

    let file = |name: &str| {
        let p = d.0.join(name);
        std::fs::write(&p, name).unwrap();
        p
    };
    let mut eb = b.subscribe();
    let id = a.send(&b_id, vec![file("photo.jpg")], String::new()).await.unwrap();
    let t = arrives_unasked(&mut eb, &id).await;
    let downloads = d.0.join("b").join("downloads");
    assert_eq!(t.dest.as_deref(), downloads.to_str());
    assert_eq!(std::fs::read(downloads.join("photo.jpg")).unwrap(), b"photo.jpg");
    // A folder with nothing in it is complete as soon as it is accepted.
    std::fs::create_dir_all(d.0.join("empty folder")).unwrap();
    let id = a.send(&b_id, vec![d.0.join("empty folder")], String::new()).await.unwrap();
    arrives_unasked(&mut eb, &id).await;
    assert!(downloads.join("empty folder").is_dir());

    // Still asked: a device without the choice, and anything that can run code.
    let id = c.send(&b_id, vec![file("from-carol.txt")], String::new()).await.unwrap();
    asked_about(&mut eb, &id).await;
    let id = a.send(&b_id, vec![file("ok.txt"), file("run-me.command")], String::new()).await.unwrap();
    asked_about(&mut eb, &id).await;
    assert!(!downloads.join("ok.txt").exists(), "nothing of it is saved before the answer");
    b.decline(&id).unwrap();

    // The choice survives a restart, and switching it off asks again.
    b.shutdown().await;
    drop(b);
    let b = Core::unlock(cfg(&d.0, "b"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    assert!(choice(&b, "Alice") && !choice(&b, "Carol"));
    a.set_peer_address(&b_id, b.local_addr().unwrap()).unwrap();
    let mut eb = b.subscribe();
    let id = a.send(&b_id, vec![file("later.txt")], String::new()).await.unwrap();
    arrives_unasked(&mut eb, &id).await;
    b.set_auto_accept(&a.me().device_id, false).unwrap();
    let id = a.send(&b_id, vec![file("ask-me.txt")], String::new()).await.unwrap();
    asked_about(&mut eb, &id).await;
    for x in [a, b, c] {
        x.shutdown().await;
    }
}

/// What this is for: files sent to a device that is switched off arrive on their own once it is
/// back, however many there are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everything_sent_to_a_device_while_it_was_off_arrives_by_itself() {
    let d = Dir::new("while-off");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    b.set_auto_accept(&a.me().device_id, true).unwrap();
    let b_id = b.me().device_id;
    b.shutdown().await;
    drop(b);
    let gone = async {
        while a.peers()[0].connected {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), gone).await.expect("A sees B leave");

    let mut sent = Vec::new();
    for i in 0..40 {
        let f = d.0.join(format!("photo {i}.jpg"));
        std::fs::write(&f, pattern(10_000 + i, 7)).unwrap();
        sent.push(a.send(&b_id, vec![f], String::new()).await.unwrap());
    }
    assert!(a.transfers().iter().all(|t| t.state == TransferState::WaitingForPeer));
    // The sender restarts as well: the queue is kept.
    a.shutdown().await;
    drop(a);
    let a = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();

    let b = Core::unlock(cfg(&d.0, "b"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    let mut eb = b.subscribe();
    a.set_peer_address(&b_id, b.local_addr().unwrap()).unwrap();
    let mut left: std::collections::HashSet<String> = sent.iter().cloned().collect();
    wait_for(&mut eb, "all 40 transfers", |e| {
        if let CoreEvent::Transfer(t) = e {
            match &t.state {
                TransferState::Completed => _ = left.remove(&t.id),
                TransferState::Running => {}
                other => panic!("the user would see {other:?}"),
            }
        }
        left.is_empty().then_some(())
    })
    .await;
    for i in 0..40 {
        let got = std::fs::read(d.0.join(format!("b/downloads/photo {i}.jpg"))).unwrap();
        assert_eq!(got, pattern(10_000 + i, 7));
    }
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saving_without_asking_needs_more_room_on_the_disk() {
    let d = Dir::new("unasked-space");
    let a = device(&d.0, "a", "Alice").await;
    let mut c = cfg(&d.0, "b");
    c.keep_free_unasked_bytes = u64::MAX / 2;
    let b = Core::create(c, "Bob", Zeroizing::new(PASS.to_owned()), false).await.unwrap();
    pair(&a, &b).await;
    b.set_auto_accept(&a.me().device_id, true).unwrap();
    let f = d.0.join("fits-if-you-say-so.txt");
    std::fs::write(&f, b"x").unwrap();
    let mut eb = b.subscribe();
    let id = a.send(&b.me().device_id, vec![f], String::new()).await.unwrap();
    asked_about(&mut eb, &id).await;
    assert!(b.log().iter().any(|l| l.message.contains("Asking before saving") && l.message.contains("free")));
    // The user may still say yes.
    b.accept(&id, None).unwrap();
    wait_for(&mut eb, "completion", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        _ => None,
    })
    .await;
    a.shutdown().await;
    b.shutdown().await;
}

/// Every event still buffered in `rx`, formatted. Panics if any were dropped.
fn drain(rx: &mut Receiver<CoreEvent>) -> String {
    use tokio::sync::broadcast::error::TryRecvError;
    let mut out = String::new();
    loop {
        match rx.try_recv() {
            Ok(e) => out.push_str(&format!("{e:?}\n")),
            Err(TryRecvError::Lagged(n)) => panic!("{n} events were dropped; the scan would be incomplete"),
            Err(_) => return out,
        }
    }
}

/// Every file under `dir` whose bytes contain `needle`.
fn files_containing(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if std::fs::read(&p).unwrap().windows(needle.len()).any(|w| w == needle) {
                hits.push(p);
            }
        }
    }
    hits
}

/// Canary test (QS-DOC-03 §14). Passphrases, the invitation, a file's contents and its folder
/// are planted in a full pair-and-send run between two devices. None of them may appear in any
/// event, in the activity log or in anything the app gives its window, nor in the clear in
/// either device's data folder. The activity log also names no file and no full path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn planted_secrets_never_reach_logs_events_or_the_data_folders() {
    const PASS_A: &str = "harbor QSCANARYpassA lantern epoch 2611";
    const PASS_B: &str = "cobalt QSCANARYpassB quorum tundra 4407";
    const WRONG: &str = "velvet QSCANARYwrong gazebo plinth 5150";
    const CONTENT: &str = "QSCANARYcontent-1f6e, the file's own bytes";
    const SRC_DIR: &str = "QSCANARYsrcdir";
    const DEST_DIR: &str = "QSCANARYdestdir";
    const NAME: &str = "QSCANARYname-report.txt";
    let d = Dir::new("canary");
    let mut cb = cfg(&d.0, "b");
    cb.download_dir = d.0.join("b").join(DEST_DIR);
    let a = Core::create(cfg(&d.0, "a"), "Alice", Zeroizing::new(PASS_A.to_owned()), false).await.unwrap();
    let b = Core::create(cb, "Bob", Zeroizing::new(PASS_B.to_owned()), false).await.unwrap();
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let invitation = pair(&a, &b).await;
    let src = d.0.join(SRC_DIR);
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join(NAME), CONTENT).unwrap();
    let done = transfer(&a, &b, vec![src.join(NAME)]).await;
    assert!(done.dest.as_deref().is_some_and(|p| p.contains(DEST_DIR)), "the window is told where files went");

    let events = drain(&mut ea) + &drain(&mut eb);
    let logs = format!("{:?}\n{:?}", a.log(), b.log());
    let window = format!(
        "{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}",
        a.me(),
        b.me(),
        a.peers(),
        b.peers(),
        a.transfers(),
        b.transfers(),
        a.security_log().await,
        b.security_log().await
    );
    assert!(events.contains("Completed") && logs.contains("Secure session"), "the scans see real output");
    let payload = invitation.trim_start_matches("QS1INV:");
    let secrets =
        [("passphrase A", PASS_A), ("passphrase B", PASS_B), ("file contents", CONTENT), ("invitation", payload)];
    for (what, c) in secrets.iter().chain(&[("source folder", SRC_DIR)]) {
        for (place, text) in [("events", &events), ("activity log", &logs), ("window data", &window)] {
            assert!(!text.contains(c), "{what} found in {place}");
        }
    }
    for (what, c) in [("destination folder", DEST_DIR), ("file name", NAME)] {
        assert!(!logs.contains(c), "{what} found in the activity log");
    }

    a.shutdown().await;
    b.shutdown().await;
    let err = Core::unlock(cfg(&d.0, "a"), Zeroizing::new(WRONG.to_owned())).await.err().unwrap().to_string();
    assert!(!err.contains("QSCANARY"), "a wrong passphrase is not echoed: {err}");
    for who in ["a", "b"] {
        let data = d.0.join(who).join("data");
        for (what, c) in secrets.iter().chain(&[
            ("wrong passphrase", WRONG),
            ("source folder", SRC_DIR),
            ("destination folder", DEST_DIR),
            ("file name", NAME),
        ]) {
            let hits = files_containing(&data, c.as_bytes());
            assert!(hits.is_empty(), "{what} stored in the clear in {hits:?}");
        }
    }
    // The scan works: the delivered file does contain the contents.
    assert_eq!(files_containing(&d.0.join("b").join(DEST_DIR), CONTENT.as_bytes()).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offers_say_which_files_can_run_code() {
    let d = Dir::new("runnable");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    let folder = d.0.join("Holiday");
    let macos = folder.join("Viewer.app").join("Contents").join("MacOS");
    std::fs::create_dir_all(&macos).unwrap();
    std::fs::write(macos.join("Viewer"), b"\x7fELF not really").unwrap();
    std::fs::write(folder.join("Viewer.app").join("Contents").join("Info.plist"), b"<plist/>").unwrap();
    std::fs::write(folder.join("photo.jpeg"), b"jpeg").unwrap();
    std::fs::write(folder.join("open-me.command"), b"#!/bin/sh").unwrap();
    let mut eb = b.subscribe();
    let id = a.send(&b.me().device_id, vec![folder], String::new()).await.unwrap();
    let offer = wait_for(&mut eb, "offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(t.clone()),
        _ => None,
    })
    .await;
    let mut runnable = offer.runnable.clone();
    runnable.sort();
    assert_eq!(runnable, ["Holiday/Viewer.app", "Holiday/open-me.command"], "the bundle once, not its files");
    assert_eq!(offer.runnable_count, 2);
    b.decline(&id).unwrap();
    a.shutdown().await;
    b.shutdown().await;
}

/// Declining and quitting at once (what `qs receive --once` does) still tells the sender. The
/// decline used to be lost when the session saw the stop before it had sent what the engine had
/// queued, and the sender then waited for an answer that never came. One worker thread, and the
/// decline and the stop come from a task on it, so the session sees both at once every round, as
/// it sometimes did on a busy machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_decline_reaches_the_sender_when_the_recipient_quits_straight_away() {
    let d = Dir::new("decline-quit");
    let a = device(&d.0, "a", "Alice").await;
    let mut b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    let b_id = b.me().device_id;
    let f = d.0.join("declined.txt");
    std::fs::write(&f, b"no thanks").unwrap();
    for round in 0..6 {
        let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
        let id = a.send(&b_id, vec![f.clone()], String::new()).await.unwrap();
        wait_for(&mut eb, "offer", |e| match e {
            CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
            _ => None,
        })
        .await;
        let (b2, id2) = (b.clone(), id.clone());
        tokio::spawn(async move {
            b2.decline(&id2).unwrap();
            b2.shutdown().await;
        })
        .await
        .unwrap();
        let reason = wait_for(&mut ea, &format!("the decline on A (round {round})"), |e| match e {
            CoreEvent::Transfer(t) if t.id == id => match &t.state {
                TransferState::Failed { reason } => Some(reason.clone()),
                _ => None,
            },
            _ => None,
        })
        .await;
        assert!(reason.contains("declined"), "round {round}: {reason}");
        drop(b);
        b = Core::unlock(cfg(&d.0, "b"), Zeroizing::new(PASS.to_owned())).await.unwrap();
        a.set_peer_address(&b_id, b.local_addr().unwrap()).unwrap();
    }
    a.shutdown().await;
    b.shutdown().await;
}

/// A device name with a text-direction character could make one device look like another on the
/// pairing screen (qs_proto::text). It is refused before anything is created.
#[tokio::test]
async fn a_device_name_with_a_text_direction_character_is_refused() {
    let base = Dir::new("bidi-name");
    let c = cfg(&base.0, "a");
    let data = c.data_dir.clone();
    let err = Core::create(c, "Office\u{202E}CP", Zeroizing::new(PASS.to_owned()), false).await.err().expect("refused");
    assert!(err.0.contains("text-direction"), "{}", err.0);
    assert!(!Core::exists(&data), "nothing was created");
}

/// A device whose name holds a text-direction character (made by an older build, or by other
/// software) can still pair, but the other side shows the character as U+FFFD everywhere: on the
/// pairing screen, in the device list and after a restart. New labels with one are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_name_with_a_text_direction_character_is_shown_neutralised() {
    use qs_crypto::sig::SigAlg;
    use qs_identity::{Install, KdfParams, KwkSource};
    use qs_proto::{IdentityFields, Platform, Suite};

    let base = Dir::new("bidi-peer");
    let tricky = "Office\u{202E}CP";
    let fields = IdentityFields {
        created_at: 1_765_000_000,
        display_name: tricky.to_owned(),
        platform: Platform::Linux,
        profile_suite: Suite::Standard,
        supported_suites: Suite::ALL.to_vec(),
        doc_serial: 1,
    };
    let cb = cfg(&base.0, "b");
    drop(
        Install::create(
            &cb.data_dir,
            KwkSource::Passphrase { passphrase: PASS, params: KdfParams::FLOOR },
            SigAlg::MlDsa65,
            fields,
        )
        .unwrap(),
    );
    let b = Core::unlock(cb, Zeroizing::new(PASS.to_owned())).await.unwrap();
    assert_eq!(b.me().name, "Office\u{FFFD}CP", "its own name, as its own screen shows it");

    let a = device(&base.0, "a", "Laptop").await;
    let mut ea = a.subscribe();
    pair(&a, &b).await;
    let shown = wait_for(&mut ea, "confirm on A", |e| match e {
        CoreEvent::PairingConfirm { peer_name, .. } => Some(peer_name.clone()),
        _ => None,
    })
    .await;
    assert_eq!(shown, "Office\u{FFFD}CP");
    let p = a.peers().into_iter().next().unwrap();
    assert_eq!((p.name.as_str(), p.own_name.as_str()), ("Office\u{FFFD}CP", "Office\u{FFFD}CP"));
    assert!(a.rename_peer(&p.device_id, "Mac\u{2067}x").is_err(), "new labels refuse them");
    a.shutdown().await;
    b.shutdown().await;

    // After a restart, the name comes from the trust store and is still neutralised.
    let a = Core::unlock(cfg(&base.0, "a"), Zeroizing::new(PASS.to_owned())).await.unwrap();
    assert_eq!(a.peers()[0].name, "Office\u{FFFD}CP");
    a.shutdown().await;
}

/// A device whose QUIC socket is bound to `ip` (and invitations carry it).
async fn device_at(base: &Path, who: &str, name: &str, ip: IpAddr) -> Core {
    let mut c = cfg(base, who);
    c.bind_ip = ip;
    c.advertise = if ip.is_unspecified() { vec![LOOPBACK] } else { vec![ip] };
    Core::create(c, name, Zeroizing::new(PASS.to_owned()), false).await.unwrap()
}

fn ipv6_loopback_works() -> bool {
    std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

/// Waits until `core` has a session with its only paired device; how long that took.
async fn connected(core: &Core) -> Duration {
    let t0 = tokio::time::Instant::now();
    while !core.peers().first().is_some_and(|p| p.connected) {
        assert!(t0.elapsed() < Duration::from_secs(20), "no session: {:?}", core.peers());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    t0.elapsed()
}

fn sessions_started(core: &Core) -> usize {
    core.log().iter().filter(|l| l.message.starts_with("Secure session")).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_pair_and_transfer_over_ipv6_and_show_the_path_and_round_trip_time() {
    if !ipv6_loopback_works() {
        eprintln!("no IPv6 loopback: skipped");
        return;
    }
    let d = Dir::new("ipv6");
    let a = device_at(&d.0, "a", "Alice", Ipv6Addr::LOCALHOST.into()).await;
    let b = device_at(&d.0, "b", "Bob", Ipv6Addr::LOCALHOST.into()).await;
    assert!(a.me().addresses.iter().all(|x| x.starts_with("[::1]:")), "{:?}", a.me().addresses);
    pair(&a, &b).await;
    let f = d.0.join("v6.txt");
    std::fs::write(&f, b"over IPv6").unwrap();
    transfer(&b, &a, vec![f]).await;
    assert_eq!(std::fs::read(d.0.join("a/downloads/v6.txt")).unwrap(), b"over IPv6");
    for (me, other) in [(&a, &b), (&b, &a)] {
        let p = &me.peers()[0];
        assert!(p.connected);
        assert_eq!(p.path, Some(PathKind::DirectIpv6));
        let rtt = p.rtt_ms.expect("a round-trip time while connected");
        assert!((0.0..1000.0).contains(&rtt), "{rtt}");
        if me.me().device_id == b.me().device_id {
            // B opened the session, to A's listening address.
            assert_eq!(p.address.as_deref(), Some(other.local_addr().unwrap().to_string().as_str()));
        }
    }
    a.shutdown().await;
    b.shutdown().await;
    // Without a session there is no path or round-trip time to show.
    let p = &b.peers()[0];
    assert_eq!((p.connected, p.path, p.rtt_ms), (false, None, None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dual_stack_device_names_ipv4_peers_as_ipv4() {
    let d = Dir::new("dual-stack");
    let any = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let a = device_at(&d.0, "a", "Alice", any).await;
    let b = device_at(&d.0, "b", "Bob", any).await;
    if !a.local_addr().unwrap().is_ipv6() {
        eprintln!("no dual-stack socket: skipped");
        return;
    }
    assert!(a.me().listen.starts_with("[::]:"), "{}", a.me().listen);
    pair(&a, &b).await;
    let f = d.0.join("v4.txt");
    std::fs::write(&f, b"over IPv4 on a dual-stack socket").unwrap();
    transfer(&b, &a, vec![f]).await;
    let (pa, pb) = (a.local_addr().unwrap().port(), b.local_addr().unwrap().port());
    let on_b = &b.peers()[0];
    assert_eq!(on_b.path, Some(PathKind::DirectIpv4));
    assert_eq!(on_b.address, Some(format!("127.0.0.1:{pa}")), "not ::ffff:127.0.0.1");
    assert_eq!(a.peers()[0].address, Some(format!("127.0.0.1:{pb}")));
    a.shutdown().await;
    b.shutdown().await;
}

/// RFC 8305: an address that never answers (an old address, a network that drops the packets)
/// does not hold up the session; the next attempt starts 250 ms later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_comes_up_through_a_working_address_when_the_newest_one_is_silent() {
    let d = Dir::new("parallel-silent");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    // A bound socket that reads nothing: datagrams to it vanish without an error.
    let hole = std::net::UdpSocket::bind((LOOPBACK, 0)).unwrap();
    let a_id = a.me().device_id;
    b.set_peer_address(&a_id, hole.local_addr().unwrap()).unwrap();
    b.connect(&a_id).unwrap();
    let took = connected(&b).await;
    // The silent address went first, and one attempt at a time would have waited 5 s for it.
    assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(3), "took {took:?}");
    let direct = Some(a.local_addr().unwrap().to_string());
    assert_eq!(b.peers()[0].address, direct);
    a.shutdown().await;
    b.shutdown().await;
    // The address that worked now comes first, ahead of the newer silent one.
    assert_eq!((b.peers()[0].connected, b.peers()[0].address.clone()), (false, direct));
}

/// A UDP relay to `to`: a slow route to a device. Datagrams to it arrive `there` late and its
/// replies `back` late, in the order they were sent.
async fn slow_relay(to: SocketAddr, there: Duration, back: Duration) -> SocketAddr {
    let front = Arc::new(tokio::net::UdpSocket::bind((LOOPBACK, 0)).await.unwrap());
    let rear = Arc::new(tokio::net::UdpSocket::bind((LOOPBACK, 0)).await.unwrap());
    let addr = front.local_addr().unwrap();
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    let c = client.clone();
    forward(front.clone(), rear.clone(), there, move |from| {
        *c.lock().unwrap() = Some(from);
        Some(to)
    });
    forward(rear, front, back, move |_| *client.lock().unwrap());
    addr
}

/// Sends each datagram that arrives at `from` out of `out`, `delay` after it arrived and in
/// order, to the address `dest` names for its source.
fn forward(
    from: Arc<tokio::net::UdpSocket>,
    out: Arc<tokio::net::UdpSocket>,
    delay: Duration,
    dest: impl Fn(SocketAddr) -> Option<SocketAddr> + Send + 'static,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, src)) = from.recv_from(&mut buf).await {
            let Some(to) = dest(src) else { continue };
            if tx.send((tokio::time::Instant::now() + delay, to, buf[..n].to_vec())).is_err() {
                return;
            }
        }
    });
    tokio::spawn(async move {
        while let Some((due, to, datagram)) = rx.recv().await {
            tokio::time::sleep_until(due).await;
            let _ = out.send_to(&datagram, to).await;
        }
    });
}

/// Two working addresses: the attempt over a slow route is still running when the quick one
/// completes. Only one session starts on either side, and the other device raises no alarm,
/// though it sees the attempts' envelopes out of order and the slow one dropped half-way through
/// its handshake (QS-DOC-05 §3.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_attempts_start_one_session_and_raise_no_alarm() {
    let d = Dir::new("parallel-slow");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    let a_id = a.me().device_id;
    let direct = a.local_addr().unwrap();
    // Learned last, so tried first, through a relay that delays datagrams to A by 100 ms and
    // replies by 5 ms. A asks every new address for a QUIC Retry (QS-VR-024), so in ms:
    //   0    B starts the slow attempt.
    //   210  Its QUIC is up (two round trips). B seals its envelope and starts QSH.
    //   250  B starts the direct attempt, whose envelope (a later counter) reaches A at once.
    //   ~255 The direct attempt completes; B closes the slow one with code 0x56.
    //   310  The slow attempt's envelope reaches A, after the later one, and A starts QSH.
    //   315  When the slow attempt would have completed, had B kept it.
    //   ~355 The close reaches A while it waits for B's last flight, which B never sends.
    let slow = slow_relay(direct, Duration::from_millis(100), Duration::from_millis(5)).await;
    b.set_peer_address(&a_id, slow).unwrap();
    b.connect(&a_id).unwrap();
    let took = connected(&b).await;
    assert!(took < Duration::from_secs(3), "took {took:?}");
    connected(&a).await;
    // Time for the dropped attempt's close to travel the slow route.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let alerts: Vec<String> = a.log().into_iter().filter(|l| l.alert).map(|l| l.message).collect();
    assert!(alerts.is_empty(), "A raised: {alerts:?}");
    let warnings: Vec<String> = b.log().into_iter().filter(|l| l.level == "warning").map(|l| l.message).collect();
    assert!(warnings.is_empty(), "B logged: {warnings:?}");
    assert_eq!((sessions_started(&a), sessions_started(&b)), (1, 1));
    let via = b.peers()[0].address.clone().unwrap();
    eprintln!("session ran at {via} (direct: {direct}) after {took:?}");
    a.shutdown().await;
    b.shutdown().await;
}

/// F6: QUIC connection migration. The sending device moves to a new UDP socket (a new port, as
/// after a change of network) while a transfer runs; the transfer completes and the receiving
/// device follows it to the new address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transfer_carries_on_when_the_sender_moves_to_a_new_socket() {
    let d = Dir::new("migration");
    let a = device(&d.0, "a", "Alice").await;
    let b = device(&d.0, "b", "Bob").await;
    pair(&a, &b).await;
    let a_id = a.me().device_id;
    let data = pattern(64 << 20, 9);
    let f = d.0.join("moving.bin");
    std::fs::write(&f, &data).unwrap();
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    // B sends, so B opens the session: the QUIC client, the side that can move.
    let id = b.send(&a_id, vec![f], String::new()).await.unwrap();
    wait_for(&mut ea, "offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    a.accept(&id, None).unwrap();
    let first = wait_for(&mut ea, "first data", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.done_bytes > 0 => Some(t.clone()),
        _ => None,
    })
    .await;
    let old = b.local_addr().unwrap();
    let new = b.rebind(SocketAddr::new(LOOPBACK, 0)).unwrap();
    assert_ne!(new, old);
    assert!(first.done_bytes < first.total_bytes, "moved mid-transfer: {first:?}");
    wait_for(&mut ea, "receive complete", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && matches!(t.state, TransferState::Failed { .. }) => {
            panic!("failed: {t:?}")
        }
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        _ => None,
    })
    .await;
    wait_for(&mut eb, "send complete", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        _ => None,
    })
    .await;
    assert!(std::fs::read(d.0.join("a/downloads/moving.bin")).unwrap() == data);
    // The same session throughout, now at B's new address.
    let p = &a.peers()[0];
    assert!(p.connected);
    assert_eq!(p.address, Some(new.to_string()));
    assert_eq!((sessions_started(&a), sessions_started(&b)), (1, 1));
    // The session notices the move at its next once-a-second check, which can come after the
    // transfer has finished.
    let moved = format!("moved to {new}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !a.log().iter().any(|l| l.message.contains(&moved)) {
        assert!(tokio::time::Instant::now() < deadline, "{:?}", a.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    a.shutdown().await;
    b.shutdown().await;
}

/// Connection attempts, and when each reached a socket: one per destination connection ID of a
/// QUIC Initial packet (a resent Initial keeps its ID).
type Attempts = Arc<Mutex<Vec<(Vec<u8>, tokio::time::Instant)>>>;

/// One device's network in the tests below. While it is cut, the device's QUIC socket
/// ([`Cuttable`]) drops every datagram both ways, and so do the paths of the LAN beacons between
/// the devices ([`gate`]).
#[derive(Debug, Clone, Default)]
struct Net {
    cut: Arc<AtomicBool>,
    /// The connection attempts that reached the QUIC socket while it was cut.
    attempts: Attempts,
}

impl Net {
    fn set_cut(&self, cut: bool) {
        self.cut.store(cut, Ordering::SeqCst);
    }

    fn is_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }

    /// Notes a datagram dropped while cut, if it starts a new QUIC connection: a long header of
    /// type Initial, QUIC version 1 (RFC 9000 §17.2.2). Bit 0x40 is not checked: quinn greases it.
    fn dropped(&self, d: &[u8]) {
        if d.len() < 6 || d[0] & 0xb0 != 0x80 || d[1..5] != [0, 0, 0, 1] {
            return;
        }
        let Some(dcid) = d.get(6..6 + usize::from(d[5])) else { return };
        let mut seen = self.attempts.lock().unwrap();
        if !seen.iter().any(|(id, _)| id == dcid) {
            seen.push((dcid.to_vec(), tokio::time::Instant::now()));
        }
    }

    /// When each connection attempt reached the socket while it was cut.
    fn attempt_times(&self) -> Vec<tokio::time::Instant> {
        self.attempts.lock().unwrap().iter().map(|(_, t)| *t).collect()
    }
}

/// A device's UDP socket on loopback that follows its [`Net`].
#[derive(Debug)]
struct Cuttable {
    inner: Arc<dyn AsyncUdpSocket>,
    net: Net,
}

impl Cuttable {
    fn factory(net: Net) -> SocketFactory {
        SocketFactory(Arc::new(move || {
            let s = std::net::UdpSocket::bind((LOOPBACK, 0))?;
            s.set_nonblocking(true)?;
            let inner = quinn::TokioRuntime.wrap_udp_socket(s)?;
            Ok(Arc::new(Self { inner, net: net.clone() }) as Arc<dyn AsyncUdpSocket>)
        }))
    }
}

impl AsyncUdpSocket for Cuttable {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        if self.net.is_cut() {
            return Ok(());
        }
        self.inner.try_send(t)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let n = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => n,
                other => return other,
            };
            if !self.net.is_cut() {
                return Poll::Ready(Ok(n));
            }
            for (buf, m) in bufs.iter().zip(meta.iter()).take(n) {
                for d in buf[..m.len].chunks(m.stride.max(1)) {
                    self.net.dropped(d);
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Forwards what reaches a new loopback socket to `to`, except while `net` is cut, and returns
/// the socket's address: the path of one device's LAN beacons to the other.
async fn gate(to: SocketAddr, net: Net) -> SocketAddr {
    let s = tokio::net::UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, _)) = s.recv_from(&mut buf).await {
            if !net.is_cut() {
                let _ = s.send_to(&buf[..n], to).await;
            }
        }
    });
    addr
}

/// Two paired devices on loopback: A on a [`Cuttable`] socket, B on a plain one. With
/// `presence`, each sends its LAN beacons to the other through a [`gate`] that A's network cuts.
async fn devices_with_a_cuttable_network(d: &Dir, presence: bool) -> (Core, Core, Net) {
    let net = Net::default();
    let mut ca = cfg(&d.0, "a");
    ca.socket = Some(Cuttable::factory(net.clone()));
    let mut cb = cfg(&d.0, "b");
    if presence {
        let (pa, pb) = (free_udp_port(), free_udp_port());
        ca.presence = Some(pa);
        ca.presence_unicast = vec![gate(SocketAddr::new(LOOPBACK, pb), net.clone()).await];
        cb.presence = Some(pb);
        cb.presence_unicast = vec![gate(SocketAddr::new(LOOPBACK, pa), net.clone()).await];
    }
    let a = Core::create(ca, "Alice", Zeroizing::new(PASS.to_owned()), false).await.unwrap();
    let b = Core::create(cb, "Bob", Zeroizing::new(PASS.to_owned()), false).await.unwrap();
    pair(&a, &b).await;
    (a, b, net)
}

/// B sends `file` to A, A accepts, and A's network is cut as soon as data moves. Returns the
/// transfer's ID, how much A has, and when B's session ended (QUIC's idle timeout, 30 s). A's
/// can last a few seconds longer: its keep-alives, sent every 5 s, restart its idle timer.
async fn cut_mid_transfer(a: &Core, b: &Core, net: &Net, file: PathBuf) -> (String, u64, tokio::time::Instant) {
    let mut ea = a.subscribe();
    let id = b.send(&a.me().device_id, vec![file], String::new()).await.unwrap();
    wait_for(&mut ea, "offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    a.accept(&id, None).unwrap();
    wait_for(&mut ea, "first data", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.done_bytes > 0 => Some(()),
        _ => None,
    })
    .await;
    net.set_cut(true);
    let on = |c: &Core| c.transfers().into_iter().find(|t| t.id == id).unwrap();
    assert_ne!(on(a).state, TransferState::Completed, "the transfer ended before the cut");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while b.peers()[0].connected || on(b).state != TransferState::WaitingForPeer {
        assert!(tokio::time::Instant::now() < deadline, "the session did not end");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ended = tokio::time::Instant::now();
    let t = on(a);
    assert!(t.done_bytes < t.total_bytes, "{t:?}");
    (id, t.done_bytes, ended)
}

/// Waits until A's part of transfer `id` grows past `paused_at`, then until it is complete;
/// returns how long the first took.
async fn resumed_and_complete(ea: &mut Receiver<CoreEvent>, id: &str, paused_at: u64) -> Duration {
    let back = tokio::time::Instant::now();
    wait_for(ea, "the transfer to resume", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.done_bytes > paused_at => Some(()),
        _ => None,
    })
    .await;
    let resumed = back.elapsed();
    wait_for(ea, "the file", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
        CoreEvent::Transfer(t) if t.id == id && matches!(t.state, TransferState::Failed { .. }) => {
            panic!("failed: {t:?}")
        }
        _ => None,
    })
    .await;
    resumed
}

/// A device's network goes away while it receives a transfer, long enough for the session to
/// end, and is back by the time the sender's session ends. The sender tries again a second later
/// (QS-DOC-05 §3.6), so the transfer moves on within seconds, over one new session. That session
/// replaces the receiver's old one if it has not timed out yet (same initiator, §3.3). The sender
/// used to wait 60 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_transfer_resumes_within_seconds_once_the_network_is_back() {
    let d = Dir::new("cut-resume");
    let (a, b, net) = devices_with_a_cuttable_network(&d, false).await;
    let data = pattern(64 << 20, 11);
    let f = d.0.join("cut.bin");
    std::fs::write(&f, &data).unwrap();
    let (id, paused_at, _) = cut_mid_transfer(&a, &b, &net, f).await;
    let mut ea = a.subscribe();
    net.set_cut(false);
    let resumed = resumed_and_complete(&mut ea, &id, paused_at).await;
    eprintln!("resumed {resumed:?} after the network came back");
    assert!(resumed < Duration::from_secs(5), "resumed after {resumed:?}");
    assert!(std::fs::read(d.0.join("a/downloads/cut.bin")).unwrap() == data);
    assert_eq!((sessions_started(&a), sessions_started(&b)), (2, 2), "one session before the cut, one after");
    a.shutdown().await;
    b.shutdown().await;
}

/// While a device cannot be reached, the sender's attempts to resume a transfer it was cut off
/// from stay few: a second after the session ended, then 5 s, 10 s, 20 s, 40 s and 60 s apart
/// (QS-DOC-05 §3.6), each after a 5 s attempt. Once the device is heard from again (its LAN
/// beacons), the sender does not wait out the backoff, and the transfer resumes within seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_attempts_stay_bounded_while_a_device_is_unreachable() {
    let d = Dir::new("cut-bounded");
    let (a, b, net) = devices_with_a_cuttable_network(&d, true).await;
    let data = pattern(64 << 20, 12);
    let f = d.0.join("bounded.bin");
    std::fs::write(&f, &data).unwrap();
    let (id, paused_at, ended) = cut_mid_transfer(&a, &b, &net, f).await;

    // B's attempts reach A's socket, which drops them. Wait for the third, and for it to fail
    // (no answer within 5 s): the next one would come 20 s after that.
    let deadline = ended + Duration::from_secs(60);
    while net.attempt_times().len() < 3 {
        assert!(tokio::time::Instant::now() < deadline, "attempts after {:?}", net.attempt_times());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(6)).await;
    let times = net.attempt_times();
    let after: Vec<Duration> = times.iter().map(|t| t.saturating_duration_since(ended)).collect();
    eprintln!("attempts while unreachable, after the sender's session ended: {after:?}");
    assert_eq!(times.len(), 3, "{after:?}");
    assert!(
        after[0] >= Duration::from_millis(500) && after[0] < Duration::from_secs(3),
        "the first attempt comes a second after the end: {after:?}"
    );
    let gaps: Vec<Duration> = times.windows(2).map(|w| w[1] - w[0]).collect();
    // A 5 s attempt, then 5 s and 10 s of backoff.
    assert!(gaps[0] >= Duration::from_millis(9_500) && gaps[1] >= Duration::from_millis(14_500), "{gaps:?}");

    // A's network comes back. Its beacons reach B within 3 s, and B tries at once.
    let mut ea = a.subscribe();
    net.set_cut(false);
    let resumed = resumed_and_complete(&mut ea, &id, paused_at).await;
    eprintln!("resumed {resumed:?} after the network came back");
    assert!(resumed < Duration::from_secs(10), "resumed after {resumed:?}; the backoff alone waits about 20 s");
    assert!(std::fs::read(d.0.join("a/downloads/bounded.bin")).unwrap() == data);
    assert_eq!((sessions_started(&a), sessions_started(&b)), (2, 2), "one session before the cut, one after");
    a.shutdown().await;
    b.shutdown().await;
}
