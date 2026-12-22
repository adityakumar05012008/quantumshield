//! The socket under relayed and tunnelled sessions (QS-DOC-05 §11.3, §12.3).
//!
//! [`RelaySocket`] is a [`quinn::AsyncUdpSocket`] that hands QUIC packets to whatever is
//! attached to it, instead of UDP. A second QUIC endpoint runs on it, with the same certificate
//! as the device's UDP endpoint ([`crate::quic::Node`]), so a connection through it is an
//! ordinary QUIC connection with TLS 1.3 (X25519MLKEM768 only), certificate pinning, the
//! exporter channel binding and QSH inside. What carries its packets cannot read them.
//!
//! Two kinds of carrier attach to it, each as a **link** with a number of its own:
//!
//! * the connection to a coordination node, whose relay stream carries packets on numbered
//!   channels ([`crate::node::RelayFrame`]); one at a time ([`RelaySocket::attach`]);
//! * a **line** to one paired device on another network (the `qs-line` crate), any number of
//!   them at a time ([`RelaySocket::attach_line`]).
//!
//! **Virtual addresses.** Each channel and each line looks to quinn like a peer at its own
//! address in the discard prefix `100::/64` (RFC 6666), which no network routes:
//!
//! ```text
//! [100::<link, 32 bits>:<channel, 32 bits>]:1        channel 0: the link is a line
//! ```
//!
//! `link` numbers the carriers attached since the process started. Channel numbers are per
//! link, so a packet for a channel of an earlier connection is dropped rather than sent on a new
//! channel that happens to have the same number.
//!
//! **Never blocks.** A packet that finds no carrier, or a full queue, is dropped, as a congested
//! network would; QUIC resends what it needs.
//!
//! **The boundary.** This module does not know how a carrier moves packets, and sessions do not
//! know that one does: a TURN client (RFC 8656) would attach the same way (ADR-0005, ADR-0006).

use std::collections::{HashMap, HashSet};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;

/// The first 64 bits of every virtual address: `100::/64` (RFC 6666).
const PREFIX: u16 = 0x0100;
/// The port of every virtual address.
const PORT: u16 = 1;
/// Packets from all carriers waiting for quinn.
const INBOX: usize = 1024;
/// Packets waiting for one carrier.
const OUTBOX: usize = 1024;
/// The channel number that stands for a line. The node numbers its channels from 1.
const LINE: u32 = 0;

/// The virtual address of `channel` on connection `link` to the node.
#[must_use]
pub fn virtual_addr(link: u32, channel: u32) -> SocketAddr {
    let [l0, l1] = [(link >> 16) as u16, link as u16];
    let [c0, c1] = [(channel >> 16) as u16, channel as u16];
    SocketAddr::new(IpAddr::V6(Ipv6Addr::new(PREFIX, 0, 0, 0, l0, l1, c0, c1)), PORT)
}

/// The virtual address of the line attached as `link` ([`RelaySocket::attach_line`]).
#[must_use]
pub fn line_addr(link: u32) -> SocketAddr {
    virtual_addr(link, LINE)
}

/// The link and channel in a virtual address; `None` for any other address.
fn split(addr: SocketAddr) -> Option<(u32, u32)> {
    let SocketAddr::V6(a) = addr else { return None };
    let s = a.ip().segments();
    if s[..4] != [PREFIX, 0, 0, 0] || a.port() != PORT {
        return None;
    }
    let link = u32::from(s[4]) << 16 | u32::from(s[5]);
    let channel = u32::from(s[6]) << 16 | u32::from(s[7]);
    (link != 0).then_some((link, channel))
}

/// The connection to the node and the channel a virtual address stands for; `None` for a line
/// and for any other address.
#[must_use]
pub fn channel_of(addr: SocketAddr) -> Option<(u32, u32)> {
    split(addr).filter(|(_, channel)| *channel != LINE)
}

/// The line a virtual address stands for; `None` for the node's channels and for any other
/// address.
#[must_use]
pub fn line_of(addr: SocketAddr) -> Option<u32> {
    split(addr).filter(|(_, channel)| *channel == LINE).map(|(link, _)| link)
}

/// Whether `addr` is a virtual address: a path through a carrier, not a place on any network.
#[must_use]
pub fn is_virtual(addr: SocketAddr) -> bool {
    split(addr).is_some()
}

/// Something attached to the socket that carries packets ([`RelaySocket::attach`],
/// [`RelaySocket::attach_line`]).
pub struct Carrier {
    /// Its number in virtual addresses.
    pub link: u32,
    /// Packets to carry, in order, each with its channel (always 0 on a line).
    pub outgoing: mpsc::Receiver<(u32, Vec<u8>)>,
}

/// An attached carrier.
struct Link {
    outgoing: mpsc::Sender<(u32, Vec<u8>)>,
    line: bool,
    /// Channels that are closed.
    closed: HashSet<u32>,
}

impl Link {
    /// Whether packets pass on `channel`: a line has channel 0 only, the node every other one.
    fn passes(&self, channel: u32) -> bool {
        self.line == (channel == LINE) && !self.closed.contains(&channel)
    }
}

#[derive(Default)]
struct State {
    /// The connection to the node that carries packets now (0: none).
    node: u32,
    /// The last number handed out.
    last_link: u32,
    links: HashMap<u32, Link>,
}

impl State {
    fn attach(&mut self, line: bool) -> Carrier {
        let (tx, outgoing) = mpsc::channel(OUTBOX);
        self.last_link = self.last_link.checked_add(1).unwrap_or(1);
        self.links.insert(self.last_link, Link { outgoing: tx, line, closed: HashSet::new() });
        Carrier { link: self.last_link, outgoing }
    }
}

/// A socket whose packets travel through the carriers attached to it. See the module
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
        let st = lock(&self.state);
        f.debug_struct("RelaySocket").field("node", &st.node).field("links", &st.links.len()).finish_non_exhaustive()
    }
}

impl RelaySocket {
    /// A socket with nothing attached yet: packets are dropped until something is.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let (inbox_tx, inbox) = mpsc::channel(INBOX);
        Arc::new(Self { state: Mutex::new(State::default()), inbox_tx, inbox: Mutex::new(inbox) })
    }

    /// Carries packets over a new connection to the node from now on. Channels of the previous
    /// one are gone: their virtual addresses lead nowhere. Lines are not affected.
    pub fn attach(&self) -> Carrier {
        let mut st = lock(&self.state);
        let old = st.node;
        st.links.remove(&old);
        let c = st.attach(false);
        st.node = c.link;
        c
    }

    /// Attaches a line: packets to [`line_addr`] of its link go out through it, until
    /// [`RelaySocket::detach`].
    pub fn attach_line(&self) -> Carrier {
        lock(&self.state).attach(true)
    }

    /// The carrier `link` ended: its virtual addresses lead nowhere from now on.
    pub fn detach(&self, link: u32) {
        let mut st = lock(&self.state);
        st.links.remove(&link);
        if st.node == link {
            st.node = 0;
        }
    }

    /// The number of the current connection to the node, while one carries packets.
    #[must_use]
    pub fn link(&self) -> Option<u32> {
        let l = lock(&self.state).node;
        (l != 0).then_some(l)
    }

    /// A packet that arrived on `channel` of `link` (channel 0: on that line). Dropped if the
    /// link is no longer attached, the channel is closed, or quinn has not read what came before.
    pub fn deliver(&self, link: u32, channel: u32, packet: Vec<u8>) {
        if !lock(&self.state).links.get(&link).is_some_and(|l| l.passes(channel)) {
            return;
        }
        let _ = self.inbox_tx.try_send((virtual_addr(link, channel), packet));
    }

    /// Marks a channel of a connection to the node closed, by this device or the node: packets
    /// to and from it are dropped from now on.
    pub fn close(&self, link: u32, channel: u32) {
        if let Some(l) = lock(&self.state).links.get_mut(&link) {
            l.closed.insert(channel);
        }
    }

    /// Whether the path to virtual address `addr` still exists: its link is attached and its
    /// channel open.
    #[must_use]
    pub fn is_open(&self, addr: SocketAddr) -> bool {
        let Some((link, channel)) = split(addr) else { return false };
        lock(&self.state).links.get(&link).is_some_and(|l| l.passes(channel))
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
        let Some((link, channel)) = split(t.destination) else { return Ok(()) };
        let outgoing = {
            let st = lock(&self.state);
            let Some(l) = st.links.get(&link).filter(|l| l.passes(channel)) else { return Ok(()) };
            l.outgoing.clone()
        };
        let size = t.segment_size.unwrap_or(t.contents.len()).max(1);
        for packet in t.contents.chunks(size) {
            // A full queue drops the packet, as a congested network would.
            let _ = outgoing.try_send((channel, packet.to_vec()));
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
        // Carriers never fragment packets: quinn may probe the path MTU, up to what the carrier
        // takes (`crate::node::MAX_RELAY_PACKET` through the node).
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
            assert_eq!(line_of(a), None);
            assert!(is_virtual(a));
        }
        assert_eq!(virtual_addr(1, 2).to_string(), "[100::1:0:2]:1");
        // A line's address is told apart from every channel's.
        for link in [1, 0x1_0000, u32::MAX] {
            let a = line_addr(link);
            assert_eq!((line_of(a), channel_of(a)), (Some(link), None));
            assert!(is_virtual(a));
        }
        for other in ["127.0.0.1:1", "[100::1:0:2]:2", "[101::1:0:2]:1", "[2001:db8::1:0:2]:1", "[100::]:1"] {
            let a = other.parse().unwrap();
            assert!(!is_virtual(a) && line_of(a).is_none() && channel_of(a).is_none(), "{other}");
        }
    }

    fn send(s: &RelaySocket, to: SocketAddr, data: &[u8]) {
        s.try_send(&Transmit { destination: to, ecn: None, contents: data, segment_size: None, src_ip: None }).unwrap();
    }

    #[tokio::test]
    async fn packets_go_out_on_the_current_link_only() {
        let s = RelaySocket::new();
        // No link: dropped.
        send(&s, virtual_addr(1, 1), b"lost");
        let mut c = s.attach();
        assert_eq!(c.link, 1);
        send(&s, virtual_addr(1, 5), b"hello");
        assert_eq!(c.outgoing.try_recv().unwrap(), (5, b"hello".to_vec()));
        // Another link's address, a closed channel, a non-virtual address: dropped.
        send(&s, virtual_addr(2, 5), b"x");
        s.close(1, 5);
        assert!(!s.is_open(virtual_addr(1, 5)));
        send(&s, virtual_addr(1, 5), b"x");
        send(&s, "127.0.0.1:9".parse().unwrap(), b"x");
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
    async fn lines_and_the_node_do_not_disturb_each_other() {
        let s = RelaySocket::new();
        let mut node = s.attach();
        let mut a = s.attach_line();
        let mut b = s.attach_line();
        assert_eq!(s.link(), Some(node.link), "a line is not the connection to the node");
        send(&s, line_addr(a.link), b"to a");
        send(&s, line_addr(b.link), b"to b");
        send(&s, virtual_addr(node.link, 9), b"to the node");
        assert_eq!(a.outgoing.try_recv().unwrap(), (0, b"to a".to_vec()));
        assert_eq!(b.outgoing.try_recv().unwrap(), (0, b"to b".to_vec()));
        assert_eq!(node.outgoing.try_recv().unwrap(), (9, b"to the node".to_vec()));
        // A line has no channels, and the node no channel 0.
        send(&s, virtual_addr(a.link, 1), b"x");
        send(&s, line_addr(node.link), b"x");
        assert!(a.outgoing.try_recv().is_err() && node.outgoing.try_recv().is_err());
        assert!(!s.is_open(virtual_addr(a.link, 1)) && !s.is_open(line_addr(node.link)));
        // A new connection to the node replaces the old one and leaves the lines alone.
        let node2 = s.attach();
        assert!(s.is_open(line_addr(a.link)) && s.is_open(line_addr(b.link)));
        assert!(!s.is_open(virtual_addr(node.link, 9)));
        s.detach(a.link);
        assert!(!s.is_open(line_addr(a.link)) && s.is_open(line_addr(b.link)));
        assert_eq!(s.link(), Some(node2.link));
    }

    #[tokio::test]
    async fn delivered_packets_come_from_their_channel() {
        let s = RelaySocket::new();
        let c = s.attach();
        let line = s.attach_line();
        s.deliver(c.link, 3, b"one".to_vec());
        s.deliver(line.link + 1, 3, b"no such link".to_vec());
        s.deliver(c.link, 0, b"not a channel".to_vec());
        s.deliver(line.link, 3, b"not a channel of a line".to_vec());
        s.deliver(line.link, 0, b"two".to_vec());
        let mut b1 = [0u8; 64];
        let mut b2 = [0u8; 64];
        let mut b3 = [0u8; 64];
        let mut bufs = [IoSliceMut::new(&mut b1), IoSliceMut::new(&mut b2), IoSliceMut::new(&mut b3)];
        let mut meta = [RecvMeta::default(); 3];
        let n = std::future::poll_fn(|cx| s.poll_recv(cx, &mut bufs, &mut meta)).await.unwrap();
        assert_eq!(n, 2);
        assert_eq!((meta[0].addr, meta[0].len), (virtual_addr(c.link, 3), 3));
        assert_eq!((meta[1].addr, meta[1].len), (line_addr(line.link), 3));
        assert_eq!(&b1[..3], b"one");
        assert_eq!(&b2[..3], b"two");
    }
}
