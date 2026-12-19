//! The device's side of the coordination node's relay (QS-DOC-05 §11.3).
//!
//! [`RelaySocket`] is a [`quinn::AsyncUdpSocket`] that carries QUIC packets over the relay
//! stream of the device's connection to the node ([`crate::node::RelayFrame`]) instead of UDP.
//! A second QUIC endpoint runs on it, with the same certificate as the device's UDP endpoint
//! ([`crate::quic::Node`]), so a relayed connection is an ordinary QUIC connection with TLS 1.3
//! (X25519MLKEM768 only), certificate pinning, the exporter channel binding and QSH inside. The
//! node copies its packets and cannot read them.
//!
//! **Virtual addresses.** Each relay channel looks to quinn like a peer at its own address in
//! the discard prefix `100::/64` (RFC 6666), which no network routes:
//!
//! ```text
//! [100::<link, 32 bits>:<channel, 32 bits>]:1
//! ```
//!
//! `link` numbers the connections to the node since the process started. Channel numbers are
//! per connection, so a packet for a channel of an earlier connection is dropped rather than
//! sent on a new channel that happens to have the same number.
//!
//! **Never blocks.** A packet that finds no connection to the node, or a full queue, is
//! dropped, as a congested network would; QUIC resends what it needs.
//!
//! **The boundary.** Only this module and [`crate::node`] know how packets reach the node. A
//! TURN client (RFC 8656), or iroh's relay, would replace them behind the same socket, so the
//! rest of QuantumShield does not change with the decision in ADR-0005.

use std::collections::HashSet;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;

use crate::node::RelayFrame;

/// The first 64 bits of every virtual address: `100::/64` (RFC 6666).
const PREFIX: u16 = 0x0100;
/// The port of every virtual address.
const PORT: u16 = 1;
/// Packets from the node waiting for quinn.
const INBOX: usize = 1024;
/// Relay frames waiting to be written to the node.
const OUTBOX: usize = 1024;

/// The virtual address of `channel` on connection `link` to the node.
#[must_use]
pub fn virtual_addr(link: u32, channel: u32) -> SocketAddr {
    let [l0, l1] = [(link >> 16) as u16, link as u16];
    let [c0, c1] = [(channel >> 16) as u16, channel as u16];
    SocketAddr::new(IpAddr::V6(Ipv6Addr::new(PREFIX, 0, 0, 0, l0, l1, c0, c1)), PORT)
}

/// The connection to the node and the channel a virtual address stands for; `None` for any
/// other address.
#[must_use]
pub fn channel_of(addr: SocketAddr) -> Option<(u32, u32)> {
    let SocketAddr::V6(a) = addr else { return None };
    let s = a.ip().segments();
    if s[..4] != [PREFIX, 0, 0, 0] || a.port() != PORT {
        return None;
    }
    let link = u32::from(s[4]) << 16 | u32::from(s[5]);
    let channel = u32::from(s[6]) << 16 | u32::from(s[7]);
    (link != 0 && channel != 0).then_some((link, channel))
}

/// Whether `addr` is a virtual address: a path through the relay.
#[must_use]
pub fn is_relayed(addr: SocketAddr) -> bool {
    channel_of(addr).is_some()
}

/// A connection to the node that carries relayed packets ([`RelaySocket::attach`]).
pub struct Carrier {
    /// Its number in virtual addresses.
    pub link: u32,
    /// Encoded [`RelayFrame::Data`] frames to write to the relay stream, in order.
    pub outgoing: mpsc::Receiver<Vec<u8>>,
}

#[derive(Default)]
struct State {
    /// The connection carrying packets now (0: none), and the last number handed out.
    link: u32,
    last_link: u32,
    carrier: Option<mpsc::Sender<Vec<u8>>>,
    /// Channels of the current connection that are closed.
    closed: HashSet<u32>,
}

/// A socket whose packets go through the coordination node's relay. See the module
/// documentation.
pub struct RelaySocket {
    state: Mutex<State>,
    inbox_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    inbox: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl core::fmt::Debug for RelaySocket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RelaySocket").field("link", &lock(&self.state).link).finish_non_exhaustive()
    }
}

impl RelaySocket {
    /// A socket with no connection to the node yet: packets are dropped until
    /// [`RelaySocket::attach`].
    #[must_use]
    pub fn new() -> Arc<Self> {
        let (inbox_tx, inbox) = mpsc::channel(INBOX);
        Arc::new(Self { state: Mutex::new(State::default()), inbox_tx, inbox: Mutex::new(inbox) })
    }

    /// Carries packets over a new connection to the node from now on. Channels of the previous
    /// one are gone: their virtual addresses lead nowhere.
    pub fn attach(&self) -> Carrier {
        let (tx, outgoing) = mpsc::channel(OUTBOX);
        let mut st = lock(&self.state);
        st.last_link = st.last_link.checked_add(1).unwrap_or(1);
        st.link = st.last_link;
        st.carrier = Some(tx);
        st.closed.clear();
        Carrier { link: st.link, outgoing }
    }

    /// The connection to the node ended: drop packets until the next [`RelaySocket::attach`].
    pub fn detach(&self, link: u32) {
        let mut st = lock(&self.state);
        if st.link == link {
            st.link = 0;
            st.carrier = None;
            st.closed.clear();
        }
    }

    /// The current connection's number, while one carries packets.
    #[must_use]
    pub fn link(&self) -> Option<u32> {
        let l = lock(&self.state).link;
        (l != 0).then_some(l)
    }

    /// A packet the node relayed on `channel` of connection `link`. Dropped if the connection
    /// is no longer current, the channel is closed, or quinn has not read what came before.
    pub fn deliver(&self, link: u32, channel: u32, packet: Vec<u8>) {
        {
            let st = lock(&self.state);
            if st.link != link || link == 0 || channel == 0 || st.closed.contains(&channel) {
                return;
            }
        }
        let _ = self.inbox_tx.try_send((virtual_addr(link, channel), packet));
    }

    /// Marks a channel of the current connection closed, by this device or the node: packets
    /// to and from it are dropped from now on.
    pub fn close(&self, link: u32, channel: u32) {
        let mut st = lock(&self.state);
        if st.link == link {
            st.closed.insert(channel);
        }
    }

    /// Whether the path to virtual address `addr` still exists: its connection to the node is
    /// current and its channel open.
    #[must_use]
    pub fn is_open(&self, addr: SocketAddr) -> bool {
        let Some((link, channel)) = channel_of(addr) else { return false };
        let st = lock(&self.state);
        st.link == link && !st.closed.contains(&channel)
    }
}

/// Always writable: [`RelaySocket::try_send`] never blocks.
#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for RelaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let Some((link, channel)) = channel_of(t.destination) else { return Ok(()) };
        let carrier = {
            let st = lock(&self.state);
            if st.link != link || st.closed.contains(&channel) {
                return Ok(());
            }
            let Some(c) = st.carrier.clone() else { return Ok(()) };
            c
        };
        let size = t.segment_size.unwrap_or(t.contents.len()).max(1);
        for packet in t.contents.chunks(size) {
            if let Ok(f) = (RelayFrame::Data { channel, packet: packet.to_vec() }).encode() {
                // A full queue drops the packet, as a congested network would.
                let _ = carrier.try_send(f);
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut inbox = lock(&self.inbox);
        let mut n = 0;
        while n < bufs.len().min(meta.len()) {
            let next = if n == 0 {
                match inbox.poll_recv(cx) {
                    Poll::Ready(Some(p)) => p,
                    // The sender lives in `self`: the inbox never closes.
                    Poll::Ready(None) | Poll::Pending => return Poll::Pending,
                }
            } else {
                match inbox.try_recv() {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };
            let (from, packet) = next;
            let len = packet.len().min(bufs[n].len());
            bufs[n][..len].copy_from_slice(&packet[..len]);
            meta[n] = RecvMeta { addr: from, len, stride: len, ecn: None, dst_ip: None };
            n += 1;
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::new(PREFIX, 0, 0, 0, 0, 0, 0, 0)), PORT))
    }

    fn may_fragment(&self) -> bool {
        // Relayed packets are never fragmented: quinn may probe the path MTU, up to
        // MAX_RELAY_PACKET.
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn virtual_addresses_round_trip() {
        for (link, channel) in [(1, 1), (7, 0x1234_5678), (u32::MAX, u32::MAX)] {
            let a = virtual_addr(link, channel);
            assert_eq!(channel_of(a), Some((link, channel)));
            assert!(is_relayed(a));
        }
        assert_eq!(virtual_addr(1, 2).to_string(), "[100::1:0:2]:1");
        for other in ["127.0.0.1:1", "[100::1:0:2]:2", "[101::1:0:2]:1", "[2001:db8::1:0:2]:1", "[100::]:1"] {
            assert!(!is_relayed(other.parse().unwrap()), "{other}");
        }
    }

    #[tokio::test]
    async fn packets_go_out_on_the_current_link_only() {
        let s = RelaySocket::new();
        let send = |to: SocketAddr, data: &[u8]| {
            s.try_send(&Transmit { destination: to, ecn: None, contents: data, segment_size: None, src_ip: None })
                .unwrap();
        };
        // No link: dropped.
        send(virtual_addr(1, 1), b"lost");
        let mut c = s.attach();
        assert_eq!(c.link, 1);
        send(virtual_addr(1, 5), b"hello");
        let f = c.outgoing.try_recv().unwrap();
        assert_eq!(
            RelayFrame::decode(f[0], &f[3..]).unwrap(),
            RelayFrame::Data { channel: 5, packet: b"hello".to_vec() }
        );
        // Another link's address, a closed channel, a non-virtual address: dropped.
        send(virtual_addr(2, 5), b"x");
        s.close(1, 5);
        assert!(!s.is_open(virtual_addr(1, 5)));
        send(virtual_addr(1, 5), b"x");
        send("127.0.0.1:9".parse().unwrap(), b"x");
        assert!(c.outgoing.try_recv().is_err());
        // A new link makes the old addresses dead.
        let c2 = s.attach();
        assert_eq!(c2.link, 2);
        assert!(!s.is_open(virtual_addr(1, 6)));
        assert!(s.is_open(virtual_addr(2, 6)));
        s.detach(1);
        assert_eq!(s.link(), Some(2), "detaching an old link changes nothing");
        s.detach(2);
        assert_eq!(s.link(), None);
    }

    #[tokio::test]
    async fn delivered_packets_come_from_their_channel() {
        let s = RelaySocket::new();
        let c = s.attach();
        s.deliver(c.link, 3, b"one".to_vec());
        s.deliver(c.link + 1, 3, b"wrong link".to_vec());
        s.deliver(c.link, 4, b"two".to_vec());
        let mut b1 = [0u8; 64];
        let mut b2 = [0u8; 64];
        let mut bufs = [IoSliceMut::new(&mut b1), IoSliceMut::new(&mut b2)];
        let mut meta = [RecvMeta::default(), RecvMeta::default()];
        let n = std::future::poll_fn(|cx| s.poll_recv(cx, &mut bufs, &mut meta)).await.unwrap();
        assert_eq!(n, 2);
        assert_eq!((meta[0].addr, meta[0].len), (virtual_addr(c.link, 3), 3));
        assert_eq!((meta[1].addr, meta[1].len), (virtual_addr(c.link, 4), 3));
        assert_eq!(&b1[..3], b"one");
        assert_eq!(&b2[..3], b"two");
    }
}
