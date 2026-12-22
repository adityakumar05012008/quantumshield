//! iroh's relay server, inside the test process, on loopback. Also used by `qs-core`'s tests.
#![allow(dead_code, clippy::unwrap_used)]

use std::net::Ipv4Addr;
use std::sync::Arc;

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
    server: Server,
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
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        relay.tls = Some(TlsConfig::from_https_listener(listener, CertConfig::Manual { server_config: tls }).unwrap());
        relay.relay_urls = Some(RelayUrls::new([url.parse().unwrap()]).unwrap());
        let mut config = ServerConfig::default();
        config.relay = Some(relay);
        config.quic = Some(QuicConfig::new((Ipv4Addr::LOCALHOST, 0)));
        let server = Server::spawn(config).await.unwrap();
        let relay = vec![Relay { url, address_port: server.quic_addr().map(|a| a.port()) }];
        Self {
            relays: Relays::custom(relay.clone(), vec![cert.der().to_vec()]),
            untrusted: Relays::custom(relay, Vec::new()),
            server,
        }
    }

    /// Stops the relay, as if it had failed.
    pub async fn stop(self) {
        let _ = self.server.shutdown().await;
    }
}
