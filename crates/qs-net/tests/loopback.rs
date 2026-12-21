//! Loopback tests for the QUIC layer and LAN presence (QS-DOC-05).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use qs_net::lan::PresenceSocket;
use qs_net::quic::{Node, Purpose, accept_streams, channel_binding, open_streams, remote_address};
use qs_net::signal::{SignalBody, SignalPlaintext, k_dir};

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn loopback6() -> SocketAddr {
    SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
}

async fn pair() -> (Node, Node, SocketAddr) {
    let server = Node::bind(loopback()).unwrap();
    let client = Node::bind(loopback()).unwrap();
    let addr = server.local_addr().unwrap();
    (server, client, addr)
}

/// Accepts `n` connections and returns each one's channel binding and the client address the
/// server saw.
fn serve(server: Node, n: usize) -> tokio::task::JoinHandle<Vec<([u8; 48], SocketAddr)>> {
    tokio::spawn(async move {
        let mut seen = Vec::new();
        while seen.len() < n {
            let conn = server.accept().await.unwrap().await.unwrap();
            seen.push((channel_binding(&conn).unwrap(), remote_address(&conn)));
        }
        seen
    })
}

/// A node on `[::1]`, or `None` where this machine has no IPv6 loopback.
fn bind6() -> Option<Node> {
    Node::bind(loopback6()).ok()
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
    let (Ok(a), Ok(b)) = (PresenceSocket::bind(port, false), PresenceSocket::bind(port, false)) else {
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
    if let Err(e) = a.send(|| Ok(env.clone())).await {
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

#[tokio::test]
async fn a_connection_runs_over_ipv6_loopback() {
    let (Some(server), Some(client)) = (bind6(), bind6()) else {
        eprintln!("no IPv6 loopback: skipped");
        return;
    };
    let addr = server.local_addr().unwrap();
    let client_addr = client.local_addr().unwrap();
    let pin = *server.cert_fingerprint();
    let accept = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let cb = channel_binding(&conn).unwrap();
        let (_, mut s) = accept_streams(&conn).await.unwrap();
        let got = s.bulk_recv.read_to_end(100).await.unwrap();
        (cb, remote_address(&conn), got)
    });
    let conn = client.connect(addr, Some(pin)).await.unwrap();
    let cb = channel_binding(&conn).unwrap();
    assert_eq!(remote_address(&conn), addr);
    let mut s = open_streams(&conn, &Purpose::PairingInvite).await.unwrap();
    s.bulk_send.write_all(b"over IPv6").await.unwrap();
    s.bulk_send.finish().unwrap();
    let (server_cb, from, got) = accept.await.unwrap();
    assert_eq!(server_cb, cb);
    assert_eq!(from, client_addr);
    assert_eq!(got, b"over IPv6");
}

#[tokio::test]
async fn a_dual_stack_node_serves_ipv4_and_ipv6_and_names_ipv4_peers_as_ipv4() {
    let server = Node::bind_any(0).unwrap();
    if !server.is_ipv6() {
        eprintln!("no dual-stack socket: skipped");
        return;
    }
    let Some(v6_client) = bind6() else {
        eprintln!("no IPv6 loopback: skipped");
        return;
    };
    let port = server.local_addr().unwrap().port();
    let v4_client = Node::bind(loopback()).unwrap();
    let dual_client = Node::bind_any(0).unwrap();
    let seen = serve(server, 3);
    let to4 = SocketAddr::from(([127, 0, 0, 1], port));
    let to6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let a = v4_client.connect(to4, None).await.unwrap();
    let b = v6_client.connect(to6, None).await.unwrap();
    // A dual-stack client reaches an IPv4 address through its IPv4-mapped form, and still
    // names the peer by its IPv4 address.
    let c = dual_client.connect(to4, None).await.unwrap();
    assert_eq!(remote_address(&c), to4);
    let dual_port = dual_client.local_addr().unwrap().port();
    let expected = vec![
        (channel_binding(&a).unwrap(), v4_client.local_addr().unwrap()),
        (channel_binding(&b).unwrap(), v6_client.local_addr().unwrap()),
        (channel_binding(&c).unwrap(), SocketAddr::from(([127, 0, 0, 1], dual_port))),
    ];
    assert_eq!(seen.await.unwrap(), expected);
}

/// Accepts any certificate; for a client that is not QuantumShield's own.
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// F2 over a real QUIC connection: a node refuses a client whose only key exchange is X25519.
#[tokio::test]
async fn a_node_refuses_a_client_that_offers_only_x25519() {
    let server = Node::bind(loopback()).unwrap();
    let addr = server.local_addr().unwrap();
    let accepted = tokio::spawn(async move { server.accept().await.unwrap().await.map(|_| ()) });
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let provider = Arc::new(provider);
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![qs_net::tls::ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let client = quinn::Endpoint::client(loopback()).unwrap();
    let connecting =
        client.connect_with(quinn::ClientConfig::new(Arc::new(crypto)), addr, qs_net::tls::SERVER_NAME).unwrap();
    let Err(err) = tokio::time::timeout(Duration::from_secs(10), connecting).await.unwrap() else {
        panic!("a node accepted a client that offers only X25519")
    };
    // TLS alert handshake_failure (40), sent as QUIC CRYPTO_ERROR 0x100 + 40 (RFC 9001 §4.8).
    let quinn::ConnectionError::ConnectionClosed(close) = &err else { panic!("unexpected error: {err}") };
    assert_eq!(close.error_code, quinn::TransportErrorCode::crypto(40), "{err}");
    assert!(accepted.await.unwrap().is_err());
}

/// F6: QUIC connection migration. The client moves to a new UDP socket (a new port, as after a
/// network change) halfway through a transfer; the transfer completes and the server follows.
#[tokio::test]
async fn a_transfer_carries_on_after_the_client_moves_to_a_new_socket() {
    const HALF: usize = 4 << 20;
    let (server, client, addr) = pair().await;
    let old = client.local_addr().unwrap();
    let data: Vec<u8> = (0..2 * HALF).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let receive = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let (_, mut s) = accept_streams(&conn).await.unwrap();
        let mut first = vec![0u8; HALF];
        s.bulk_recv.read_exact(&mut first).await.unwrap();
        let before = remote_address(&conn);
        s.ctl_send.write_all(b"move").await.unwrap();
        let rest = s.bulk_recv.read_to_end(HALF + 1).await.unwrap();
        let after = remote_address(&conn);
        s.ctl_send.write_all(b"done").await.unwrap();
        s.ctl_send.finish().unwrap();
        conn.closed().await;
        first.extend_from_slice(&rest);
        (first, before, after)
    });
    let conn = client.connect(addr, None).await.unwrap();
    let mut s = open_streams(&conn, &Purpose::PairingInvite).await.unwrap();
    s.bulk_send.write_all(&data[..HALF]).await.unwrap();
    let mut word = [0u8; 4];
    s.ctl_recv.read_exact(&mut word).await.unwrap();
    assert_eq!(&word, b"move");
    client.rebind(loopback()).unwrap();
    let new = client.local_addr().unwrap();
    assert_ne!(new, old);
    s.bulk_send.write_all(&data[HALF..]).await.unwrap();
    s.bulk_send.finish().unwrap();
    tokio::time::timeout(Duration::from_secs(20), s.ctl_recv.read_exact(&mut word)).await.unwrap().unwrap();
    assert_eq!(&word, b"done");
    conn.close(0u32.into(), b"");
    let (got, before, after) = receive.await.unwrap();
    assert_eq!(before, old);
    assert_eq!(after, new, "the server follows the client to its new address");
    assert!(got == data, "every byte arrives, in order");
}

/// A UDP port that was free a moment ago, on both IPv4 and IPv6 (`None` without IPv6).
fn free_dual_port() -> Option<u16> {
    let s = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).ok()?;
    s.set_only_v6(false).ok()?;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into()).ok()?;
    s.local_addr().ok()?.as_socket().map(|a| a.port())
}

#[tokio::test]
async fn presence_beacons_reach_a_dual_stack_socket_over_ipv4_and_ipv6() {
    let Some(port) = free_dual_port() else {
        eprintln!("no dual-stack socket: skipped");
        return;
    };
    let to4 = SocketAddr::from(([127, 0, 0, 1], port));
    let to6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let rx = PresenceSocket::bind_unicast(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)), Vec::new()).unwrap();
    let v4 = PresenceSocket::bind_unicast(loopback(), vec![to4]).unwrap();
    let v6 = PresenceSocket::bind_unicast(loopback6(), vec![to6]).unwrap();
    // A dual-stack sender given an IPv4 target (sent in its IPv4-mapped form).
    let dual = PresenceSocket::bind_unicast(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)), vec![to4]).unwrap();
    for (sock, beacon, from) in [
        (&v4, b"four", std::net::IpAddr::from([127, 0, 0, 1])),
        (&v6, b"six!", Ipv6Addr::LOCALHOST.into()),
        (&dual, b"dual", std::net::IpAddr::from([127, 0, 0, 1])),
    ] {
        sock.send(|| Ok(beacon.to_vec())).await.unwrap();
        let (got, src) = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await.unwrap().unwrap();
        assert_eq!((got.as_slice(), src.ip()), (beacon.as_slice(), from));
    }
}

/// Each copy of a beacon is sealed on its own (QS-DOC-05 §5): a receiver that drops repeated
/// envelopes still learns each address the beacon reached it at.
#[tokio::test]
async fn each_copy_of_a_beacon_gets_its_own_envelope() {
    let Some(port) = free_dual_port() else {
        eprintln!("no dual-stack socket: skipped");
        return;
    };
    let rx = PresenceSocket::bind_unicast(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)), Vec::new()).unwrap();
    let targets = vec![SocketAddr::from(([127, 0, 0, 1], port)), SocketAddr::from((Ipv6Addr::LOCALHOST, port))];
    let tx = PresenceSocket::bind_unicast(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)), targets).unwrap();
    assert_eq!(tx.copies(), 2);
    let mut sealed = 0u8;
    tx.send(|| {
        sealed += 1;
        Ok(vec![b'#', sealed])
    })
    .await
    .unwrap();
    assert_eq!(sealed, 2);
    let mut got = Vec::new();
    for _ in 0..2 {
        let (beacon, src) = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await.unwrap().unwrap();
        got.push((beacon, src.is_ipv4()));
    }
    got.sort();
    assert_eq!(got, vec![(vec![b'#', 1], true), (vec![b'#', 2], false)]);
}

/// Beacons sent straight to a device's address (over a mesh VPN such as Tailscale,
/// QS-DOC-05 §5): each copy sealed on its own, IPv4 from a dual-stack socket in its mapped
/// form, IPv6 skipped by an IPv4 socket, and nothing to send is no error.
#[tokio::test]
async fn beacons_go_straight_to_listed_addresses_too() {
    let Some(port) = free_dual_port() else {
        eprintln!("no dual-stack socket: skipped");
        return;
    };
    let rx = PresenceSocket::bind_unicast(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)), Vec::new()).unwrap();
    let to4 = SocketAddr::from(([127, 0, 0, 1], port));
    let to6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let dual = PresenceSocket::bind_unicast(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)), Vec::new()).unwrap();
    let mut sealed = 0u8;
    let mut seal = || {
        sealed += 1;
        Ok(vec![b'@', sealed])
    };
    dual.send_to(&[to4, to6], &mut seal).await.unwrap();
    dual.send_to(&[], &mut seal).await.unwrap();
    assert_eq!(sealed, 2);
    let mut got = Vec::new();
    for _ in 0..2 {
        let (beacon, src) = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await.unwrap().unwrap();
        got.push((beacon, src.is_ipv4()));
    }
    got.sort();
    assert_eq!(got, vec![(vec![b'@', 1], true), (vec![b'@', 2], false)]);
    // An IPv4 socket sends the IPv4 copy only.
    let v4 = PresenceSocket::bind_unicast(loopback(), Vec::new()).unwrap();
    let mut n = 0;
    v4.send_to(&[to6, to4], || {
        n += 1;
        Ok(b"v4only".to_vec())
    })
    .await
    .unwrap();
    assert_eq!(n, 1);
    let (beacon, src) = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await.unwrap().unwrap();
    assert_eq!((beacon.as_slice(), src.ip()), (b"v4only".as_slice(), std::net::IpAddr::from([127, 0, 0, 1])));
}

#[tokio::test]
async fn presence_beacons_round_trip_over_ipv6_multicast() {
    // The loopback interface's index; the test joins the group there only, so nothing leaves
    // the machine over IPv6.
    let lo = if_addrs::get_if_addrs()
        .ok()
        .and_then(|ifs| ifs.into_iter().find(|i| i.is_loopback() && i.ip().is_ipv6()).and_then(|i| i.index));
    let Some(lo) = lo else {
        eprintln!("no IPv6 loopback interface: skipped");
        return;
    };
    let port = 46_000 + u16::try_from(std::process::id() % 1000).unwrap();
    let (Ok(a), Ok(b)) = (PresenceSocket::bind(port, true), PresenceSocket::bind(port, true)) else {
        eprintln!("multicast unavailable: skipped");
        return;
    };
    if !a.has_ipv6() || !b.has_ipv6() {
        eprintln!("IPv6 multicast unavailable: skipped");
        return;
    }
    a.set_ipv6_interfaces(&[lo]);
    b.set_ipv6_interfaces(&[lo]);
    if let Err(e) = a.send(|| Ok(b"beacon over IPv6".to_vec())).await {
        eprintln!("multicast send failed ({e}): skipped");
        return;
    }
    // The IPv4 copy may arrive too; wait for the IPv6 one.
    let got = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (env, from) = b.recv().await.unwrap();
            if from.is_ipv6() {
                return (env, from);
            }
        }
    })
    .await;
    let Ok((env, from)) = got else {
        eprintln!("no IPv6 multicast loopback: skipped");
        return;
    };
    assert_eq!(env, b"beacon over IPv6");
    // A link-local source carries the zone of the interface it arrived on, so it can be
    // connected to as it is.
    if let SocketAddr::V6(v6) = from
        && v6.ip().is_unicast_link_local()
    {
        assert_eq!(v6.scope_id(), lo);
    }
}
