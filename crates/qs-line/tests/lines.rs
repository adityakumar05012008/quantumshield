//! Lines between two endpoints in this process, through iroh's own relay server on loopback.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::TestRelay;
use qs_line::{Greeted, Line, LineError, Link, LinkPath, MAX_GREETING, Packets, Relay, Relays, close_code};
use tokio::sync::mpsc;
use tokio::time::timeout;

const A: [u8; 32] = [1; 32];
const B: [u8; 32] = [2; 32];
const STRANGER: [u8; 32] = [3; 32];
const SOON: Duration = Duration::from_secs(20);

async fn pair(relays: &Relays) -> (Line, Line) {
    let (a, b) = tokio::join!(Line::open(&A, &B, relays), Line::open(&B, &A, relays));
    let (a, b) = (a.unwrap(), b.unwrap());
    timeout(SOON, async { tokio::join!(a.ready(), b.ready()) }).await.expect("both are connected to the relay");
    (a, b)
}

/// `a` calls `b`: both ends of the line, after their first messages.
async fn call(a: &Line, b: &Line) -> ((Link, Greeted), (Link, Greeted)) {
    let (x, y) = tokio::join!(a.dial(), timeout(SOON, b.accept()));
    let (x, y) = (x.unwrap(), y.unwrap().unwrap());
    assert!(x.dialed() && !y.dialed());
    assert_eq!(x.binding().unwrap(), y.binding().unwrap(), "both ends see the same connection");
    let (gx, gy) = tokio::join!(x.greet(b"from a"), y.greet(b"from b"));
    let ((mx, gx), (my, gy)) = (gx.unwrap(), gy.unwrap());
    assert_eq!((&mx[..], &my[..]), (&b"from b"[..], &b"from a"[..]));
    ((x, gx), (y, gy))
}

/// The sending side of a line and what comes out of it.
struct Wire {
    link: Link,
    tx: mpsc::Sender<(u32, Vec<u8>)>,
    outgoing: Packets,
    got: mpsc::UnboundedSender<Vec<u8>>,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    carrying: tokio::task::JoinHandle<()>,
}

fn carry(end: (Link, Greeted)) -> Wire {
    let (tx, outgoing) = mpsc::channel(1024);
    let outgoing: Packets = Arc::new(tokio::sync::Mutex::new(outgoing));
    let (got, rx) = mpsc::unbounded_channel();
    let carrying = start(&end.0, end.1, &outgoing, &got);
    Wire { link: end.0, tx, outgoing, got, rx, carrying }
}

fn start(
    link: &Link,
    greeted: Greeted,
    outgoing: &Packets,
    got: &mpsc::UnboundedSender<Vec<u8>>,
) -> tokio::task::JoinHandle<()> {
    let (link, outgoing, got) = (link.clone(), outgoing.clone(), got.clone());
    tokio::spawn(async move {
        link.carry(greeted, outgoing, move |p| {
            let _ = got.send(p);
        })
        .await;
    })
}

impl Wire {
    /// Carries on over another link, as `qs-core` does it: the old one is closed first.
    fn switch(&mut self, end: (Link, Greeted)) {
        self.link.close(close_code::SUPERSEDED);
        self.carrying.abort();
        self.carrying = start(&end.0, end.1, &self.outgoing, &self.got);
        self.link = end.0;
    }

    async fn next(&mut self) -> Vec<u8> {
        timeout(SOON, self.rx.recv()).await.expect("a packet arrives").unwrap()
    }
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    timeout(SOON, async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} did not happen"));
}

#[tokio::test(flavor = "multi_thread")]
async fn two_devices_find_each_other_and_get_a_direct_path() {
    let relay = TestRelay::start().await;
    let (a, b) = pair(&relay.relays).await;
    assert!(a.is_ready() && b.is_ready());
    let (x, y) = call(&a, &b).await;
    let (mut x, mut y) = (carry(x), carry(y));
    x.tx.send((0, b"hello".to_vec())).await.unwrap();
    assert_eq!(y.next().await, b"hello");
    y.tx.send((0, b"hello yourself".to_vec())).await.unwrap();
    assert_eq!(x.next().await, b"hello yourself");
    // Both ends are on this computer, so a direct path exists.
    let direct = |l: &Link| matches!(l.path(), Some(LinkPath::Direct(_)));
    until("a direct path", || direct(&x.link) && direct(&y.link)).await;
    // With a direct path, the line no longer needs the relay.
    relay.stop().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    x.tx.send((0, b"still here".to_vec())).await.unwrap();
    assert_eq!(y.next().await, b"still here");
    tokio::join!(a.close(), b.close());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_direct_path_the_relay_carries_every_size_that_must_get_through() {
    let relay = TestRelay::start().await;
    let (a, b) = pair(&relay.relays.clone().relay_only()).await;
    let (x, y) = call(&a, &b).await;
    let (x, mut y) = (carry(x), carry(y));
    assert_eq!(x.link.path(), Some(LinkPath::Relay));
    // At first iroh takes less than 1200 bytes in a datagram; QUIC's first packets are larger.
    // One is sent at a time, as nothing promises an order.
    for len in [1usize, 100, 1100, 1163, 1199, 1200] {
        let packet: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        x.tx.send((0, packet.clone())).await.unwrap();
        assert_eq!(y.next().await, packet, "{len} bytes");
    }
    // A packet no path can take is dropped, and the line goes on.
    x.tx.send((0, vec![7; 9000])).await.unwrap();
    x.tx.send((0, b"after".to_vec())).await.unwrap();
    assert_eq!(y.next().await, b"after");
    assert_eq!((x.link.path(), y.link.path()), (Some(LinkPath::Relay), Some(LinkPath::Relay)));
    tokio::join!(a.close(), b.close());
}

#[tokio::test(flavor = "multi_thread")]
async fn one_link_takes_over_from_another() {
    let relay = TestRelay::start().await;
    let (a, b) = pair(&relay.relays).await;
    let (x, y) = call(&a, &b).await;
    let (mut x, mut y) = (carry(x), carry(y));
    x.tx.send((0, b"over the first".to_vec())).await.unwrap();
    assert_eq!(y.next().await, b"over the first");
    let (x2, y2) = call(&b, &a).await;
    // `call` returns the caller's end first.
    x.switch(y2);
    y.switch(x2);
    // Nothing sent from now on is lost, although the old link's tasks may not have ended yet.
    x.tx.send((0, b"over the second".to_vec())).await.unwrap();
    assert_eq!(y.next().await, b"over the second");
    y.tx.send((0, b"and back".to_vec())).await.unwrap();
    assert_eq!(x.next().await, b"and back");
    tokio::join!(a.close(), b.close());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_with_another_identity_is_turned_away() {
    let relay = TestRelay::start().await;
    let (a, b) = pair(&relay.relays).await;
    // The stranger knows whom to call (a relay does), but not the secret of the pair.
    let stranger = Line::open(&STRANGER, &B, &relay.relays).await.unwrap();
    timeout(SOON, stranger.ready()).await.unwrap();
    // It may get as far as a connection, but never to a first message, and it is not passed on.
    if let Ok(l) = stranger.dial().await {
        assert_eq!(l.greet(b"let me in").await.unwrap_err(), LineError::Broken);
    }
    assert!(timeout(Duration::from_secs(2), b.accept()).await.is_err(), "nobody was let in");
    // The right device still is.
    call(&a, &b).await;
    tokio::join!(a.close(), b.close(), stranger.close());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_other_end_learns_at_once_that_a_line_was_closed_and_why() {
    let relay = TestRelay::start().await;
    let (a, b) = pair(&relay.relays).await;
    let ((x, _gx), (y, _gy)) = call(&a, &b).await;
    x.close(close_code::SUPERSEDED);
    timeout(Duration::from_secs(5), y.closed()).await.expect("noticed");
    assert_eq!((y.closed_by_peer(), x.closed_by_peer()), (Some(close_code::SUPERSEDED), None));
    assert!(x.is_closed() && y.is_closed());
    let ((x, _gx), (y, _gy)) = call(&b, &a).await;
    // The whole device goes away.
    b.close().await;
    timeout(Duration::from_secs(5), y.closed()).await.expect("noticed");
    assert_eq!(y.closed_by_peer(), Some(close_code::NORMAL));
    drop(x);
    a.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_line_that_is_dropped_says_goodbye_as_well() {
    let relay = TestRelay::start().await;
    let (a, b) = pair(&relay.relays).await;
    let ((_x, _gx), (y, _gy)) = call(&a, &b).await;
    drop(a);
    timeout(Duration::from_secs(5), y.closed()).await.expect("noticed");
    assert_eq!(y.closed_by_peer(), Some(close_code::NORMAL));
    b.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_that_is_too_long_or_missing_ends_the_line() {
    let relay = TestRelay::start().await;
    let (a, b) = pair(&relay.relays).await;
    let (x, y) = tokio::join!(a.dial(), b.accept());
    let (x, y) = (x.unwrap(), y.unwrap());
    let long = vec![0; MAX_GREETING + 1];
    let (rx, ry) = tokio::join!(x.greet(&long), y.greet(b""));
    assert!(rx.is_ok(), "an empty message is allowed");
    assert_eq!(ry.unwrap_err(), LineError::Broken);
    // Nothing comes: given up after a while, not waited for forever.
    let (x, y) = tokio::join!(b.dial(), a.accept());
    let (_x, y) = (x.unwrap(), y.unwrap());
    assert_eq!(timeout(SOON, y.greet(b"anyone?")).await.unwrap().unwrap_err(), LineError::Broken);
    tokio::join!(a.close(), b.close());
}

#[tokio::test(flavor = "multi_thread")]
async fn relays_are_checked_and_must_offer_the_hybrid_key_exchange() {
    let (good, classical) = tokio::join!(TestRelay::start(), TestRelay::classical());
    let unknown = Line::open(&A, &B, &good.untrusted).await.unwrap();
    let weak = Line::open(&A, &B, &classical.relays).await.unwrap();
    let known = Line::open(&A, &B, &good.relays).await.unwrap();
    timeout(SOON, known.ready()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!unknown.is_ready(), "a certificate nobody vouches for");
    assert!(!weak.is_ready(), "a relay without X25519MLKEM768");
    tokio::join!(unknown.close(), weak.close(), known.close());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_relay_or_the_other_device_a_call_fails_in_time() {
    let relay = TestRelay::start().await;
    let alone = Line::open(&A, &B, &relay.relays).await.unwrap();
    timeout(SOON, alone.ready()).await.unwrap();
    // Nothing listens on this port.
    let nowhere = Relays::custom(vec![Relay { url: "https://127.0.0.1:9".into(), address_port: None }], Vec::new());
    let offline = Line::open(&A, &B, &nowhere).await.unwrap();
    let (x, y) = tokio::join!(timeout(SOON, alone.dial()), timeout(SOON, offline.dial()));
    assert_eq!(x.unwrap().unwrap_err(), LineError::NoAnswer);
    assert_eq!(y.unwrap().unwrap_err(), LineError::NoAnswer);
    assert!(!offline.is_ready());
    tokio::join!(alone.close(), offline.close());
}
