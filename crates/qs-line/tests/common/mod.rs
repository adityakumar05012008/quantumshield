//! iroh's relay server, inside the test process, on loopback. Also used by `qs-core`'s tests.
#![allow(dead_code, clippy::unwrap_used)]

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use iroh_relay::server::{CertConfig, QuicConfig, RelayConfig, RelayUrls, Server, ServerConfig, TlsConfig};
use qs_line::{Relay, Relays};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

/// A relay with a certificate of its own, which only `relays` accepts.
pub struct TestRelay {
    pub relays: Relays,
    /// The same relay for a device that does not know its certificate.
    pub untrusted: Relays,
    /// `None` while it is stopped.
    server: Option<Server>,
    tls: rustls::ServerConfig,
    /// Where it takes connections (TCP), and where it tells devices their address (UDP).
    at: (SocketAddr, SocketAddr),
}

impl TestRelay {
    pub async fn start() -> Self {
        Self::with_groups(vec![kx_group::X25519MLKEM768]).await
    }

    /// A relay that offers no post-quantum key exchange.
    pub async fn classical() -> Self {
        Self::with_groups(vec![kx_group::X25519, kx_group::SECP256R1]).await
    }

    async fn with_groups(groups: Vec<&'static dyn SupportedKxGroup>) -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap().self_signed(&key).unwrap();
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let tcp = listener.local_addr().unwrap();
        let server = Self::serve(listener, (Ipv4Addr::LOCALHOST, 0).into(), tls.clone()).await;
        let udp = server.quic_addr().unwrap();
        let relay = vec![Relay { url: format!("https://{tcp}"), address_port: Some(udp.port()) }];
        Self {
            relays: Relays::custom(relay.clone(), vec![cert.der().to_vec()]),
            untrusted: Relays::custom(relay, Vec::new()),
            server: Some(server),
            tls,
            at: (tcp, udp),
        }
    }

    async fn serve(listener: TcpListener, udp: SocketAddr, tls: rustls::ServerConfig) -> Server {
        let url = format!("https://{}", listener.local_addr().unwrap());
        let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        relay.tls = Some(TlsConfig::from_https_listener(listener, CertConfig::Manual { server_config: tls }).unwrap());
        relay.relay_urls = Some(RelayUrls::new([url.parse().unwrap()]).unwrap());
        let mut config = ServerConfig::default();
        config.relay = Some(relay);
        config.quic = Some(QuicConfig::new(udp));
        Server::spawn(config).await.unwrap()
    }

    /// Stops the relay, and starts it again at the same place after `pause`.
    pub async fn restart(&mut self, pause: Duration) {
        self.shut_down().await;
        tokio::time::sleep(pause).await;
        let listener = TcpListener::bind(self.at.0).unwrap();
        self.server = Some(Self::serve(listener, self.at.1, self.tls.clone()).await);
    }

    /// Stops the relay, as if it had failed.
    pub async fn stop(mut self) {
        self.shut_down().await;
    }

    async fn shut_down(&mut self) {
        if let Some(s) = self.server.take() {
            let _ = s.shutdown().await;
        }
    }
}
