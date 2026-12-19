//! The coordination node over real QUIC on loopback: claims, delivery, waiting envelopes,
//! tokens, limits, the observed address, certificate pinning, the probe port and the relay.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::Duration;

use qs_net::node::{
    ClaimStatus, FromNode, MAX_RELAY_PACKET, Mailbox, Offers, RelayFrame, RelayStatus, Slot, ToNode, VERSION,
    read_frame, read_relay_frame, write_frame,
};
use qs_net::quic::Node;
use qs_node::{Limits, NodeKey, RelayCapture, Server, StatsHandle};
use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::oneshot;

struct Running {
    addr: SocketAddr,
    probe: Option<SocketAddr>,
    fp: [u8; 48],
    stats: StatsHandle,
    capture: RelayCapture,
    _stop: oneshot::Sender<()>,
}

async fn start(limits: Limits) -> Running {
    let key = NodeKey::generate().unwrap();
    let server = Server::bind(&key, "127.0.0.1:0".parse().unwrap(), limits).unwrap();
    let addr = server.local_addr().unwrap();
    let probe = server.probe_addr();
    let stats = server.stats_handle();
    let capture = server.capture_relay();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async {
        let _ = rx.await;
    }));
    Running { addr, probe, fp: *key.fingerprint(), stats, capture, _stop: tx }
}

struct Client {
    node: Node,
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    observed: SocketAddr,
    offers: Offers,
}

async fn client_with(n: &Running, version: u8) -> Client {
    let node = Node::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let conn = node.connect_node(n.addr, n.fp).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &ToNode::Hello { version }.encode().unwrap()).await.unwrap();
    let (ty, body) = read_frame(&mut recv).await.unwrap().unwrap();
    let FromNode::Welcome { version: v, observed, offers } = FromNode::decode(ty, &body).unwrap() else {
        panic!("expected a welcome")
    };
    assert_eq!(v, version, "the node speaks the device's version");
    Client { node, conn, send, recv, observed, offers }
}

async fn client(n: &Running) -> Client {
    client_with(n, VERSION).await
}

/// A device's relay stream.
struct Relay {
    send: SendStream,
    recv: RecvStream,
}

impl Relay {
    async fn data(&mut self, channel: u32, packet: &[u8]) {
        let f = RelayFrame::Data { channel, packet: packet.to_vec() }.encode().unwrap();
        write_frame(&mut self.send, &f).await.unwrap();
    }

    async fn next(&mut self) -> (u32, Vec<u8>) {
        match tokio::time::timeout(Duration::from_secs(5), read_relay_frame(&mut self.recv))
            .await
            .expect("a relayed packet within 5 s")
            .unwrap()
            .expect("the relay stream is open")
        {
            RelayFrame::Data { channel, packet } => (channel, packet),
            RelayFrame::Start => panic!("a start from the node"),
        }
    }

    async fn quiet_for(&mut self, d: Duration) -> bool {
        tokio::time::timeout(d, read_relay_frame(&mut self.recv)).await.is_err()
    }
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

    /// Opens the relay stream.
    async fn relay(&self) -> Relay {
        let (mut send, recv) = self.conn.open_bi().await.unwrap();
        write_frame(&mut send, &RelayFrame::Start.encode().unwrap()).await.unwrap();
        // Let the node take the stream before anything is sent to this device.
        tokio::time::sleep(Duration::from_millis(100)).await;
        Relay { send, recv }
    }

    async fn listen(&mut self, slot: Slot, token: [u8; 32]) -> RelayStatus {
        self.say(ToNode::Listen { slot, token }).await;
        match self.next().await {
            FromNode::Listening { slot: s, status } if s == slot => status,
            other => panic!("expected the listen's answer, got {other:?}"),
        }
    }

    async fn open(&mut self, request: u32, slot: Slot) -> (u32, RelayStatus) {
        self.say(ToNode::Open { request, slot }).await;
        match self.next().await {
            FromNode::Opened { request: r, channel, status } if r == request => (channel, status),
            other => panic!("expected the open's answer, got {other:?}"),
        }
    }

    async fn closed(&mut self) -> u32 {
        match self.next().await {
            FromNode::Closed { channel } => channel,
            other => panic!("expected a closed channel, got {other:?}"),
        }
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

#[tokio::test]
async fn the_probe_port_sees_the_same_socket_at_the_same_address() {
    let n = start(Limits::default()).await;
    let a = client(&n).await;
    let probe = n.probe.expect("a probe port");
    assert_eq!(a.offers, Offers { probe_port: probe.port(), relay: true });
    assert_ne!(probe.port(), n.addr.port());
    // From the same socket: on loopback no NAT is in the way, so both ports see one address.
    let conn = a.node.connect_node(probe, n.fp).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_frame(&mut send, &ToNode::Hello { version: VERSION }.encode().unwrap()).await.unwrap();
    let (ty, body) = read_frame(&mut recv).await.unwrap().unwrap();
    let FromNode::Welcome { observed, offers, .. } = FromNode::decode(ty, &body).unwrap() else { panic!() };
    assert_eq!(observed, a.observed);
    assert_eq!(offers, Offers::default(), "the probe port offers nothing");
    assert!(read_frame(&mut recv).await.unwrap().is_none(), "and says nothing else");
    conn.close(0u32.into(), b"");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(n.stats.get().probes, 1);

    // Without a probe port the welcome says so.
    let key = NodeKey::generate().unwrap();
    let server = Server::bind_with_probe(&key, "127.0.0.1:0".parse().unwrap(), None, Limits::default()).unwrap();
    assert!(server.probe_addr().is_none());
}

#[tokio::test]
async fn version_1_devices_get_mailboxes_only() {
    let n = start(Limits::default()).await;
    let mut old = client_with(&n, 1).await;
    assert_eq!(old.offers, Offers::default());
    assert_eq!(old.claim([1; 32], [2; 32]).await, ClaimStatus::Ok);
    old.say(ToNode::Listen { slot: [3; 32], token: [4; 32] }).await;
    assert!(tokio::time::timeout(Duration::from_secs(5), old.conn.closed()).await.is_ok(), "a version 2 frame");
}

#[tokio::test]
async fn the_relay_carries_packets_between_two_devices() {
    let n = start(Limits::default()).await;
    let mut a = client(&n).await;
    let mut b = client(&n).await;
    let mut ra = a.relay().await;
    let mut rb = b.relay().await;
    assert_eq!(b.listen([7; 32], [70; 32]).await, RelayStatus::Ok);
    let (ca, status) = a.open(1, [7; 32]).await;
    assert_eq!(status, RelayStatus::Ok);
    assert_ne!(ca, 0);

    ra.data(ca, b"hello through the relay").await;
    let (cb, got) = rb.next().await;
    assert_eq!(got, b"hello through the relay");
    rb.data(cb, b"and back").await;
    assert_eq!(ra.next().await, (ca, b"and back".to_vec()));
    // The largest packet goes through whole.
    let big = vec![0x5A; MAX_RELAY_PACKET];
    ra.data(ca, &big).await;
    assert_eq!(rb.next().await, (cb, big.clone()));

    // A second channel to the same slot gets its own numbers.
    let (ca2, _) = a.open(2, [7; 32]).await;
    assert_ne!(ca2, ca);
    ra.data(ca2, b"second").await;
    let (cb2, got) = rb.next().await;
    assert_ne!(cb2, cb);
    assert_eq!(got, b"second");

    // Closing tells the other end; packets on a closed channel go nowhere.
    a.say(ToNode::Close { channel: ca }).await;
    assert_eq!(b.closed().await, cb);
    ra.data(ca, b"too late").await;
    assert!(rb.quiet_for(Duration::from_millis(200)).await);

    // The node saw exactly what the devices sent, and nothing else.
    let seen = n.capture.take();
    assert_eq!(seen, vec![b"hello through the relay".to_vec(), b"and back".to_vec(), big, b"second".to_vec()]);
    let s = n.stats.get();
    assert_eq!((s.relay_opened, s.relayed_packets, s.relay_channels), (2, 4, 1));
    assert_eq!(s.relay_dropped, 1);
}

#[tokio::test]
async fn relay_slots_are_bound_to_their_token() {
    let n = start(Limits::default()).await;
    let mut b = client(&n).await;
    let mut thief = client(&n).await;
    let mut a = client(&n).await;
    assert_eq!(b.listen([8; 32], [80; 32]).await, RelayStatus::Ok);
    assert_eq!(thief.listen([8; 32], [81; 32]).await, RelayStatus::Taken);
    assert_eq!(a.open(1, [9; 32]).await, (0, RelayStatus::Absent), "nobody holds it");
    assert_eq!(b.open(2, [8; 32]).await, (0, RelayStatus::Absent), "not to itself");
    // The holder's next connection takes the slot over with the same token.
    let mut b2 = client(&n).await;
    let _rb2 = b2.relay().await;
    assert_eq!(b2.listen([8; 32], [80; 32]).await, RelayStatus::Ok);
    assert_eq!(a.open(3, [8; 32]).await.1, RelayStatus::Ok);
    // When the holder leaves, its channels close and the slot has no holder.
    b2.conn.close(0u32.into(), b"bye");
    let _ = a.closed().await;
    assert_eq!(a.open(4, [8; 32]).await, (0, RelayStatus::Absent));
    // The binding stays: another token still cannot take it.
    assert_eq!(thief.listen([8; 32], [81; 32]).await, RelayStatus::Taken);
}

#[tokio::test]
async fn relay_limits_hold() {
    let limits = Limits {
        relay_slots_per_connection: 1,
        relay_channels_per_connection: 2,
        relay_bytes_per_second: 1000,
        relay_burst: 3000,
        relay_idle: Duration::from_millis(400),
        ..Limits::default()
    };
    let n = start(limits).await;
    let mut a = client(&n).await;
    let mut b = client(&n).await;
    let mut ra = a.relay().await;
    let mut rb = b.relay().await;
    assert_eq!(b.listen([1; 32], [10; 32]).await, RelayStatus::Ok);
    assert_eq!(b.listen([2; 32], [10; 32]).await, RelayStatus::Limit, "one slot per connection");
    let (c1, _) = a.open(1, [1; 32]).await;
    let (_, s2) = a.open(2, [1; 32]).await;
    assert_eq!(s2, RelayStatus::Ok);
    assert_eq!(a.open(3, [1; 32]).await, (0, RelayStatus::Limit), "two channels per connection");

    // 3000 bytes in a burst, then 1000 a second.
    for _ in 0..10 {
        ra.data(c1, &[1; 1000]).await;
    }
    let mut got = 0;
    while !rb.quiet_for(Duration::from_millis(300)).await {
        got += 1;
    }
    assert!((3..=4).contains(&got), "{got} relayed");
    assert!(n.stats.get().relay_dropped >= 6);

    // Idle channels close at both ends.
    let closed = [a.closed().await, a.closed().await];
    assert_ne!(closed[0], closed[1]);
    let _ = b.closed().await;
    assert_eq!(n.stats.get().relay_channels, 0);

    // A node that does not relay says so.
    let off = start(Limits { relay: false, ..Limits::default() }).await;
    let mut c = client(&off).await;
    assert!(!c.offers.relay);
    assert_eq!(c.listen([3; 32], [30; 32]).await, RelayStatus::Off);
    assert_eq!(c.open(1, [3; 32]).await, (0, RelayStatus::Off));
}

#[tokio::test]
async fn a_relay_stream_must_start_properly() {
    let n = start(Limits::default()).await;
    let a = client(&n).await;
    let (mut send, _recv) = a.conn.open_bi().await.unwrap();
    // Data before the start.
    let f = RelayFrame::Data { channel: 1, packet: vec![1] }.encode().unwrap();
    write_frame(&mut send, &f).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(5), a.conn.closed()).await.is_ok());
}
