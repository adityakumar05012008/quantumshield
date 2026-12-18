//! The coordination node over real QUIC on loopback: claims, delivery, waiting envelopes,
//! tokens, limits, the observed address, and certificate pinning.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::Duration;

use qs_net::node::{ClaimStatus, FromNode, Mailbox, ToNode, VERSION, read_frame, write_frame};
use qs_net::quic::Node;
use qs_node::{Limits, NodeKey, Server, StatsHandle};
use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::oneshot;

struct Running {
    addr: SocketAddr,
    fp: [u8; 48],
    stats: StatsHandle,
    _stop: oneshot::Sender<()>,
}

async fn start(limits: Limits) -> Running {
    let key = NodeKey::generate().unwrap();
    let server = Server::bind(&key, "127.0.0.1:0".parse().unwrap(), limits).unwrap();
    let addr = server.local_addr().unwrap();
    let stats = server.stats_handle();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async {
        let _ = rx.await;
    }));
    Running { addr, fp: *key.fingerprint(), stats, _stop: tx }
}

struct Client {
    node: Node,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    observed: SocketAddr,
}

async fn client(n: &Running) -> Client {
    let node = Node::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = node.connect_node(n.addr, n.fp).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &ToNode::Hello { version: VERSION }.encode().unwrap()).await.unwrap();
    let (ty, body) = read_frame(&mut recv).await.unwrap().unwrap();
    let FromNode::Welcome { version, observed } = FromNode::decode(ty, &body).unwrap() else {
        panic!("expected a welcome")
    };
    assert_eq!(version, VERSION);
    Client { node, conn, send, recv, observed }
}

impl Client {
    async fn say(&mut self, f: ToNode) {
        write_frame(&mut self.send, &f.encode().unwrap()).await.unwrap();
    }

    async fn next(&mut self) -> FromNode {
        let (ty, body) = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut self.recv))
            .await
            .expect("a frame within 5 s")
            .unwrap()
            .expect("the stream is open");
        FromNode::decode(ty, &body).unwrap()
    }

    /// No frame arrives within `d`.
    async fn quiet_for(&mut self, d: Duration) -> bool {
        tokio::time::timeout(d, read_frame(&mut self.recv)).await.is_err()
    }

    async fn claim(&mut self, mailbox: Mailbox, token: [u8; 32]) -> ClaimStatus {
        self.say(ToNode::Claim { mailbox, token }).await;
        match self.next().await {
            FromNode::Claimed { mailbox: m, status } if m == mailbox => status,
            other => panic!("expected the claim's answer, got {other:?}"),
        }
    }
}

fn env(mailbox: Mailbox, fill: u8) -> Vec<u8> {
    let mut v = mailbox.to_vec();
    v.extend(std::iter::repeat_n(fill, 68));
    v
}

async fn delivered(c: &mut Client) -> Vec<u8> {
    match c.next().await {
        FromNode::Deliver { envelope } => envelope,
        other => panic!("expected an envelope, got {other:?}"),
    }
}

#[tokio::test]
async fn the_node_tells_a_device_its_address_and_passes_envelopes_on() {
    let n = start(Limits::default()).await;
    let mut a = client(&n).await;
    let mut b = client(&n).await;
    assert_eq!(a.observed, a.node.local_addr().unwrap(), "the address the node sees");

    assert_eq!(a.claim([1; 32], [11; 32]).await, ClaimStatus::Ok);
    b.say(ToNode::Post { envelope: env([1; 32], 0xAA) }).await;
    assert_eq!(delivered(&mut a).await, env([1; 32], 0xAA), "passed on unchanged");
    assert!(b.quiet_for(Duration::from_millis(200)).await, "nothing goes back to the sender");

    // The device that claimed a mailbox can post to its own as well; nothing else is special.
    a.say(ToNode::Post { envelope: env([1; 32], 0xAB) }).await;
    assert_eq!(delivered(&mut a).await, env([1; 32], 0xAB));
    let s = n.stats.get();
    assert_eq!((s.posted, s.delivered, s.claims), (2, 2, 1));
}

#[tokio::test]
async fn envelopes_wait_for_a_mailbox_until_it_is_claimed() {
    let n = start(Limits::default()).await;
    let mut b = client(&n).await;
    b.say(ToNode::Post { envelope: env([2; 32], 1) }).await;
    b.say(ToNode::Post { envelope: env([2; 32], 2) }).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(n.stats.get().waiting, 2);
    let mut a = client(&n).await;
    // The claim's answer comes first, then what waited, in order.
    assert_eq!(a.claim([2; 32], [22; 32]).await, ClaimStatus::Ok);
    assert_eq!(delivered(&mut a).await, env([2; 32], 1));
    assert_eq!(delivered(&mut a).await, env([2; 32], 2));
    assert_eq!(n.stats.get().waiting, 0);
}

#[tokio::test]
async fn only_the_first_token_claims_a_mailbox_and_the_latest_holder_receives() {
    let n = start(Limits::default()).await;
    let mut a = client(&n).await;
    let mut thief = client(&n).await;
    let mut b = client(&n).await;
    assert_eq!(a.claim([3; 32], [33; 32]).await, ClaimStatus::Ok);
    assert_eq!(thief.claim([3; 32], [34; 32]).await, ClaimStatus::Taken);
    b.say(ToNode::Post { envelope: env([3; 32], 9) }).await;
    assert_eq!(delivered(&mut a).await, env([3; 32], 9));
    assert!(thief.quiet_for(Duration::from_millis(200)).await);

    // The same device on a new connection (it restarted, or its network changed) takes over.
    let mut again = client(&n).await;
    assert_eq!(again.claim([3; 32], [33; 32]).await, ClaimStatus::Ok);
    b.say(ToNode::Post { envelope: env([3; 32], 10) }).await;
    assert_eq!(delivered(&mut again).await, env([3; 32], 10));
    assert!(a.quiet_for(Duration::from_millis(200)).await);

    // Released: envelopes wait again instead of going anywhere.
    again.say(ToNode::Release { mailbox: [3; 32] }).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    b.say(ToNode::Post { envelope: env([3; 32], 11) }).await;
    assert!(again.quiet_for(Duration::from_millis(200)).await);
    assert_eq!(n.stats.get().waiting, 1);
    // And still only the first token can claim it.
    assert_eq!(thief.claim([3; 32], [34; 32]).await, ClaimStatus::Taken);
}

#[tokio::test]
async fn a_closed_connection_gives_up_its_mailboxes() {
    let n = start(Limits::default()).await;
    let a = client(&n).await;
    let mut a = a;
    assert_eq!(a.claim([4; 32], [44; 32]).await, ClaimStatus::Ok);
    a.conn.close(0u32.into(), b"bye");
    drop(a);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut b = client(&n).await;
    b.say(ToNode::Post { envelope: env([4; 32], 5) }).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(n.stats.get().waiting, 1, "kept for the device's next connection");
}

#[tokio::test]
async fn limits_hold() {
    let limits = Limits {
        mailboxes_per_connection: 2,
        posts_per_second: 1,
        post_burst: 3,
        queued_per_mailbox: 2,
        ..Limits::default()
    };
    let n = start(limits).await;
    let mut a = client(&n).await;
    assert_eq!(a.claim([5; 32], [1; 32]).await, ClaimStatus::Ok);
    assert_eq!(a.claim([6; 32], [1; 32]).await, ClaimStatus::Ok);
    assert_eq!(a.claim([7; 32], [1; 32]).await, ClaimStatus::Limit, "two mailboxes per connection");
    assert_eq!(a.claim([5; 32], [1; 32]).await, ClaimStatus::Ok, "claiming one again is not another");

    // Three posts in a burst, then one a second.
    let mut b = client(&n).await;
    for i in 0..10 {
        b.say(ToNode::Post { envelope: env([5; 32], i) }).await;
    }
    let mut got = 0;
    while !a.quiet_for(Duration::from_millis(300)).await {
        got += 1;
    }
    assert!((3..=4).contains(&got), "{got} delivered");
    assert!(n.stats.get().dropped >= 6);

    // At most two envelopes wait per mailbox; the oldest go.
    let mut c = client(&n).await;
    for i in 0..3 {
        c.say(ToNode::Post { envelope: env([8; 32], i) }).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut d = client(&n).await;
    assert_eq!(d.claim([8; 32], [2; 32]).await, ClaimStatus::Ok);
    assert_eq!(delivered(&mut d).await, env([8; 32], 1));
    assert_eq!(delivered(&mut d).await, env([8; 32], 2));
}

#[tokio::test]
async fn envelopes_that_wait_too_long_are_dropped() {
    let n = start(Limits { queue_ttl: Duration::from_millis(300), ..Limits::default() }).await;
    let mut b = client(&n).await;
    b.say(ToNode::Post { envelope: env([9; 32], 1) }).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let mut a = client(&n).await;
    assert_eq!(a.claim([9; 32], [9; 32]).await, ClaimStatus::Ok);
    assert!(a.quiet_for(Duration::from_millis(300)).await);
    assert_eq!(n.stats.get().waiting, 0);
}

#[tokio::test]
async fn protocol_errors_close_the_connection() {
    let n = start(Limits::default()).await;
    // A frame body longer than any envelope.
    let mut a = client(&n).await;
    let mut big = vec![0x04, 0x08, 0x00];
    big.extend(vec![0u8; 0x0800]);
    a.send.write_all(&big).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(5), a.conn.closed()).await.is_ok());

    // A second hello.
    let mut b = client(&n).await;
    b.say(ToNode::Hello { version: VERSION }).await;
    assert!(tokio::time::timeout(Duration::from_secs(5), b.conn.closed()).await.is_ok());

    // Another version.
    let node = Node::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = node.connect_node(n.addr, n.fp).await.unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &ToNode::Hello { version: 99 }.encode().unwrap()).await.unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await.unwrap();
    assert!(
        matches!(reason, quinn::ConnectionError::ApplicationClosed(ref c) if c.error_code == qs_node::server::close_code::VERSION.into()),
        "{reason:?}"
    );
}

#[tokio::test]
async fn devices_pin_the_node_and_the_node_speaks_only_its_protocol() {
    let n = start(Limits::default()).await;
    let node = Node::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut wrong = n.fp;
    wrong[0] ^= 1;
    assert!(node.connect_node(n.addr, wrong).await.is_err(), "another certificate is refused");
    // A device's own protocol (ALPN qs1) is not offered by the node.
    assert!(node.connect(n.addr, Some(n.fp)).await.is_err());
}

#[tokio::test]
async fn the_node_reports_a_new_address_when_the_device_moves() {
    let n = start(Limits::default()).await;
    let mut a = client(&n).await;
    a.node.rebind("127.0.0.1:0".parse().unwrap()).unwrap();
    let moved = a.node.local_addr().unwrap();
    assert_ne!(moved, a.observed);
    // Any packet from the new address makes the node see it.
    a.say(ToNode::Release { mailbox: [0; 32] }).await;
    loop {
        match a.next().await {
            FromNode::Observed { observed } if observed == moved => break,
            FromNode::Observed { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}
