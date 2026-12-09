//! Loopback tests for the QUIC layer and LAN presence (QS-DOC-05).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::net::SocketAddr;

use qs_net::lan::PresenceSocket;
use qs_net::quic::{Node, Purpose, accept_streams, channel_binding, open_streams};
use qs_net::signal::{SignalBody, SignalPlaintext, k_dir};

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

async fn pair() -> (Node, Node, SocketAddr) {
    let server = Node::bind(loopback()).unwrap();
    let client = Node::bind(loopback()).unwrap();
    let addr = server.local_addr().unwrap();
    (server, client, addr)
}

#[tokio::test]
async fn both_sides_derive_the_same_channel_binding_with_the_pinned_certificate() {
    let (server, client, addr) = pair().await;
    let pin = *server.cert_fingerprint();
    let accept = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let cb = channel_binding(&conn).unwrap();
        let (purpose, mut s) = accept_streams(&conn).await.unwrap();
        let mut buf = [0u8; 5];
        s.ctl_recv.read_exact(&mut buf).await.unwrap();
        s.bulk_send.write_all(b"bulk!").await.unwrap();
        s.bulk_send.finish().unwrap();
        conn.closed().await;
        (cb, purpose, buf)
    });
    let conn = client.connect(addr, Some(pin)).await.unwrap();
    let cb = channel_binding(&conn).unwrap();
    let mut s = open_streams(&conn, &Purpose::Session(vec![7; 100])).await.unwrap();
    s.ctl_send.write_all(b"hello").await.unwrap();
    let got = s.bulk_recv.read_to_end(100).await.unwrap();
    assert_eq!(got, b"bulk!");
    conn.close(0u32.into(), b"");
    let (server_cb, purpose, buf) = accept.await.unwrap();
    assert_eq!(cb, server_cb, "exporter values must match");
    assert_ne!(cb, [0; 48]);
    assert_eq!(purpose, Purpose::Session(vec![7; 100]));
    assert_eq!(&buf, b"hello");
}

#[tokio::test]
async fn a_wrong_certificate_pin_fails_the_connection() {
    let (server, client, addr) = pair().await;
    tokio::spawn(async move {
        while let Some(inc) = server.accept().await {
            let _ = inc.await;
        }
    });
    let mut pin = [0u8; 48];
    pin[0] = 1;
    assert!(client.connect(addr, Some(pin)).await.is_err());
}

#[tokio::test]
async fn different_connections_have_different_channel_bindings() {
    let (server, client, addr) = pair().await;
    let accept = tokio::spawn(async move {
        let mut v = Vec::new();
        for _ in 0..2 {
            let conn = server.accept().await.unwrap().await.unwrap();
            v.push(channel_binding(&conn).unwrap());
        }
        v
    });
    let a = channel_binding(&client.connect(addr, None).await.unwrap()).unwrap();
    let b = channel_binding(&client.connect(addr, None).await.unwrap()).unwrap();
    assert_ne!(a, b);
    let server_side = accept.await.unwrap();
    assert_eq!(server_side, vec![a, b]);
}

#[tokio::test]
async fn a_non_quantumshield_preamble_is_refused() {
    let (server, client, addr) = pair().await;
    let accept = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        accept_streams(&conn).await.map(|_| ())
    });
    let conn = client.connect(addr, None).await.unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    assert!(accept.await.unwrap().is_err());
}

#[tokio::test]
async fn presence_beacons_round_trip_over_loopback_multicast() {
    // Multicast needs a route; skip quietly where the environment has none (some CI sandboxes).
    let port = 47_000 + u16::try_from(std::process::id() % 1000).unwrap();
    let (Ok(a), Ok(b)) = (PresenceSocket::bind(port), PresenceSocket::bind(port)) else {
        eprintln!("multicast unavailable: skipped");
        return;
    };
    let key = k_dir(&[5; 32], &[1; 32], &[2; 32]).unwrap();
    let pt = SignalPlaintext {
        sender: [1; 32],
        counter: 1,
        timestamp_ms: qs_net::now_ms(),
        body: SignalBody::Presence { port: 47801, cert_fp: [3; 48] },
    };
    let env = key.seal(&key.lan_tag(1).unwrap(), &pt).unwrap();
    if let Err(e) = a.send(&env).await {
        eprintln!("multicast send failed ({e}): skipped");
        return;
    }
    let got = tokio::time::timeout(std::time::Duration::from_secs(3), b.recv()).await;
    let Ok(Ok((e, _from))) = got else {
        eprintln!("no multicast loopback: skipped");
        return;
    };
    assert_eq!(key.open(&e).unwrap(), pt);
}
