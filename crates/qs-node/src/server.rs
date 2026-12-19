//! The node's server: mailboxes, delivery and limits (QS-DOC-05 §9.3).
//!
//! * **Mailboxes.** The first [`ToNode::Claim`] of a mailbox binds it to the SHA-384 of its token;
//!   from then on only that token claims it, until nobody has claimed it for
//!   [`Limits::binding_ttl`]. The latest connection to claim a mailbox receives its envelopes.
//! * **Posting** needs no token: envelopes are sealed end to end, and the recipient drops any it
//!   cannot open. An envelope for a mailbox nobody holds waits up to [`Limits::queue_ttl`].
//! * **Limits** bound what one device can make the node hold or do ([`Limits`]); incoming
//!   connections go through the same admission control as a device's ([`Admission`]).
//! * **The probe port** (QS-DOC-05 §11.1) answers a device's hello with the address it sees, and
//!   nothing else, so the device can tell whether its NAT gives each destination its own
//!   mapping.
//! * **The relay** (§11.3): a device holds a slot ([`ToNode::Listen`]), bound to a token like a
//!   mailbox; a device that knows the slot opens a channel to it ([`ToNode::Open`]), and the node
//!   copies packets between the two devices' relay streams, within [`Limits`]. The packets are
//!   the devices' own QUIC packets; the node cannot read them.
//! * **Logs** are counters only ([`Stats`]): no addresses, mailbox IDs, slots, tokens,
//!   envelopes or packets.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use qs_net::admission::{Admission, Decision};
use qs_net::node::{
    ALPN, ClaimStatus, FromNode, MIN_VERSION, Mailbox, Offers, RelayFrame, RelayStatus, Slot as RelaySlotId, ToNode,
    VERSION, read_frame, read_relay_frame, write_frame,
};
use qs_net::{NetError, canonical, now_ms};
use quinn::{Connection, Endpoint, RecvStream, SendStream, TransportConfig, VarInt};
use tokio::sync::{mpsc, watch};

use crate::NodeKey;

/// What the node allows. The defaults suit one person's or one family's devices on a small
/// server or a home computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Incoming connections (QS-DOC-05 §2.1).
    pub admission: qs_net::admission::Limits,
    /// Mailboxes one connection may hold.
    pub mailboxes_per_connection: usize,
    /// Mailboxes the node keeps, bound or waiting for a claim.
    pub mailboxes: usize,
    /// Envelopes waiting for one mailbox; the oldest goes first.
    pub queued_per_mailbox: usize,
    /// Bytes of waiting envelopes in all.
    pub queued_bytes: usize,
    /// How long an envelope waits for its mailbox to be claimed.
    pub queue_ttl: Duration,
    /// How long a mailbox stays bound to its token after its last claim.
    pub binding_ttl: Duration,
    /// Envelopes one connection may post per second, and in a burst.
    pub posts_per_second: u32,
    /// See [`Limits::posts_per_second`].
    pub post_burst: u32,
    /// Envelopes waiting to be written to one connection.
    pub outgoing_per_connection: usize,
    /// Whether the node relays packets between devices.
    pub relay: bool,
    /// Relay slots one connection may hold.
    pub relay_slots_per_connection: usize,
    /// Relay slots the node keeps, held or bound.
    pub relay_slots: usize,
    /// Relay channels one connection may have open, at either end.
    pub relay_channels_per_connection: usize,
    /// Relay channels open on the node.
    pub relay_channels: usize,
    /// Bytes one connection may send through the relay per second, and in a burst.
    pub relay_bytes_per_second: u64,
    /// See [`Limits::relay_bytes_per_second`].
    pub relay_burst: u64,
    /// Bytes the node relays per second for all connections together, and in a burst.
    pub relay_total_bytes_per_second: u64,
    /// See [`Limits::relay_total_bytes_per_second`].
    pub relay_total_burst: u64,
    /// Relayed packets waiting to be written to one connection; more are dropped.
    pub relay_queue: usize,
    /// A relay channel that carries no packet for this long is closed.
    pub relay_idle: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            admission: qs_net::admission::Limits {
                max_active: 4096,
                max_active_per_ip: 32,
                retry_above: 0,
                burst_per_ip: 20,
                per_ip_per_minute: 60,
            },
            mailboxes_per_connection: 256,
            mailboxes: 100_000,
            queued_per_mailbox: 16,
            queued_bytes: 32 << 20,
            queue_ttl: Duration::from_secs(120),
            binding_ttl: Duration::from_secs(24 * 3600),
            posts_per_second: 20,
            post_burst: 100,
            outgoing_per_connection: 256,
            relay: true,
            relay_slots_per_connection: 4,
            relay_slots: 16_384,
            relay_channels_per_connection: 32,
            relay_channels: 4096,
            relay_bytes_per_second: 8 << 20,
            relay_burst: 16 << 20,
            relay_total_bytes_per_second: 32 << 20,
            relay_total_burst: 64 << 20,
            relay_queue: 1024,
            relay_idle: Duration::from_secs(60),
        }
    }
}

/// Counters since the node started. They name no device, address or mailbox.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Connections open now.
    pub open: u64,
    /// Connections accepted.
    pub accepted: u64,
    /// Connections refused by admission control.
    pub refused: u64,
    /// Mailboxes the node keeps now.
    pub mailboxes: u64,
    /// Claims granted.
    pub claims: u64,
    /// Claims refused: another token, or a limit.
    pub claims_refused: u64,
    /// Envelopes posted.
    pub posted: u64,
    /// Envelopes written to the device that holds their mailbox.
    pub delivered: u64,
    /// Envelopes waiting now.
    pub waiting: u64,
    /// Envelopes dropped: over a rate or size limit, or waited too long.
    pub dropped: u64,
    /// Probes answered on the probe port.
    pub probes: u64,
    /// Relay slots the node keeps now.
    pub relay_slots: u64,
    /// Relay channels open now.
    pub relay_channels: u64,
    /// Relay channels opened.
    pub relay_opened: u64,
    /// Relay listens and opens refused: no such slot, another token, a limit, or relaying off.
    pub relay_refused: u64,
    /// Packets relayed, and their bytes.
    pub relayed_packets: u64,
    /// See [`Stats::relayed_packets`].
    pub relayed_bytes: u64,
    /// Packets not relayed: over a rate limit, a full queue, or no such channel.
    pub relay_dropped: u64,
}

#[derive(Default)]
struct Counters {
    open: AtomicU64,
    accepted: AtomicU64,
    refused: AtomicU64,
    claims: AtomicU64,
    claims_refused: AtomicU64,
    posted: AtomicU64,
    delivered: AtomicU64,
    dropped: AtomicU64,
    probes: AtomicU64,
    relay_opened: AtomicU64,
    relay_refused: AtomicU64,
    relayed_packets: AtomicU64,
    relayed_bytes: AtomicU64,
    relay_dropped: AtomicU64,
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// A connection's queue of frames to write.
type Outbox = mpsc::Sender<Vec<u8>>;

struct Slot {
    /// SHA-384 of the token that claims the mailbox; `None` while nobody has claimed it.
    token_hash: Option<[u8; 48]>,
    holder: Option<(u64, Outbox)>,
    queue: VecDeque<(Instant, Vec<u8>)>,
    last_claim: Instant,
}

#[derive(Default)]
struct Table {
    slots: HashMap<Mailbox, Slot>,
    queued_bytes: usize,
}

/// A relay slot: bound to the SHA-384 of its token, held by at most one connection.
struct RelaySlot {
    token_hash: [u8; 48],
    holder: Option<u64>,
    last_listen: Instant,
}

/// One end of a relay channel: the other connection and its number for the channel.
struct Far {
    conn: u64,
    channel: u32,
    last: Instant,
}

/// A connection's part in the relay.
struct RelayConn {
    /// Its control frames, for `Closed` notifications.
    control: Outbox,
    /// Its relay stream's frames, once it started one.
    stream: Option<mpsc::Sender<Vec<u8>>>,
    /// Its channels, by its own number for each.
    channels: HashMap<u32, Far>,
    next_channel: u32,
    slots: Vec<RelaySlotId>,
    bucket: ByteBucket,
}

impl RelayConn {
    /// An unused channel number, never 0.
    fn new_channel(&mut self) -> u32 {
        loop {
            self.next_channel = self.next_channel.wrapping_add(1).max(1);
            if !self.channels.contains_key(&self.next_channel) {
                return self.next_channel;
            }
        }
    }
}

#[derive(Default)]
struct RelayTable {
    slots: HashMap<RelaySlotId, RelaySlot>,
    conns: HashMap<u64, RelayConn>,
    channels: usize,
    total: ByteBucket,
}

/// A copy of every relayed packet, for tests that check what the relay sees.
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct RelayCapture(Arc<Mutex<Vec<Vec<u8>>>>);

/// Most packets a capture keeps.
const CAPTURE_MAX: usize = 1 << 20;

impl RelayCapture {
    /// The packets relayed since the capture started, or since the last call.
    #[must_use]
    pub fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *lock(&self.0))
    }
}

struct State {
    limits: Limits,
    table: Mutex<Table>,
    relay: Mutex<RelayTable>,
    capture: Mutex<Option<RelayCapture>>,
    counters: Counters,
    next_conn: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl State {
    /// Sends `frame` to the holder, or drops it if its queue is full (the device is not
    /// reading). True if it was handed over.
    fn hand_over(&self, holder: &Outbox, frame: Vec<u8>) -> bool {
        if holder.try_send(frame).is_ok() {
            bump(&self.counters.delivered);
            true
        } else {
            bump(&self.counters.dropped);
            false
        }
    }

    fn post(&self, envelope: Vec<u8>) {
        bump(&self.counters.posted);
        let Some(mailbox) = qs_net::signal::envelope_tag(&envelope) else { return };
        let Ok(frame) = (FromNode::Deliver { envelope }).encode() else { return };
        let l = self.limits;
        let mut t = lock(&self.table);
        let table = &mut *t;
        if !table.slots.contains_key(&mailbox) {
            if table.slots.len() >= l.mailboxes {
                bump(&self.counters.dropped);
                return;
            }
            table.slots.insert(
                mailbox,
                Slot { token_hash: None, holder: None, queue: VecDeque::new(), last_claim: Instant::now() },
            );
        }
        let Some(slot) = table.slots.get_mut(&mailbox) else { return };
        if let Some((_, out)) = &slot.holder {
            self.hand_over(out, frame);
            return;
        }
        if slot.queue.len() >= l.queued_per_mailbox
            && let Some((_, old)) = slot.queue.pop_front()
        {
            table.queued_bytes -= old.len();
            bump(&self.counters.dropped);
        }
        if table.queued_bytes + frame.len() > l.queued_bytes {
            bump(&self.counters.dropped);
            return;
        }
        table.queued_bytes += frame.len();
        slot.queue.push_back((Instant::now(), frame));
    }

    /// Binds or checks the token, makes `conn` the holder, and returns what waited for the
    /// mailbox, for the caller to send after the answer.
    fn claim(
        &self,
        conn: u64,
        out: &Outbox,
        held: &mut Vec<Mailbox>,
        mailbox: Mailbox,
        token: &[u8; 32],
    ) -> (ClaimStatus, Vec<Vec<u8>>) {
        let l = self.limits;
        let hash = qs_crypto::hash::sha384(token);
        let mut t = lock(&self.table);
        let table = &mut *t;
        if !held.contains(&mailbox) && held.len() >= l.mailboxes_per_connection {
            bump(&self.counters.claims_refused);
            return (ClaimStatus::Limit, Vec::new());
        }
        if !table.slots.contains_key(&mailbox) {
            if table.slots.len() >= l.mailboxes {
                bump(&self.counters.claims_refused);
                return (ClaimStatus::Limit, Vec::new());
            }
            table.slots.insert(
                mailbox,
                Slot { token_hash: None, holder: None, queue: VecDeque::new(), last_claim: Instant::now() },
            );
        }
        let Some(slot) = table.slots.get_mut(&mailbox) else { return (ClaimStatus::Limit, Vec::new()) };
        match &slot.token_hash {
            Some(h) if !qs_crypto::mac::ct_eq(h, &hash) => {
                bump(&self.counters.claims_refused);
                return (ClaimStatus::Taken, Vec::new());
            }
            Some(_) => {}
            None => slot.token_hash = Some(hash),
        }
        slot.holder = Some((conn, out.clone()));
        slot.last_claim = Instant::now();
        if !held.contains(&mailbox) {
            held.push(mailbox);
        }
        bump(&self.counters.claims);
        let now = Instant::now();
        let mut waiting = Vec::new();
        for (at, f) in slot.queue.drain(..) {
            table.queued_bytes -= f.len();
            if now.duration_since(at) <= l.queue_ttl {
                waiting.push(f);
            } else {
                bump(&self.counters.dropped);
            }
        }
        (ClaimStatus::Ok, waiting)
    }

    fn release(&self, conn: u64, mailbox: &Mailbox) {
        let mut t = lock(&self.table);
        if let Some(slot) = t.slots.get_mut(mailbox)
            && slot.holder.as_ref().is_some_and(|(c, _)| *c == conn)
        {
            slot.holder = None;
            slot.last_claim = Instant::now();
        }
    }

    /// Drops envelopes that waited too long, and mailboxes nobody holds or needs any more.
    fn sweep(&self) {
        let l = self.limits;
        let now = Instant::now();
        let mut t = lock(&self.table);
        let table = &mut *t;
        let mut freed = 0usize;
        let mut expired = 0u64;
        table.slots.retain(|_, s| {
            while s.queue.front().is_some_and(|(at, _)| now.duration_since(*at) > l.queue_ttl) {
                if let Some((_, f)) = s.queue.pop_front() {
                    freed += f.len();
                    expired += 1;
                }
            }
            if s.holder.as_ref().is_some_and(|(_, out)| out.is_closed()) {
                s.holder = None;
            }
            let bound_and_fresh = s.token_hash.is_some() && now.duration_since(s.last_claim) <= l.binding_ttl;
            s.holder.is_some() || !s.queue.is_empty() || bound_and_fresh
        });
        table.queued_bytes -= freed;
        self.counters.dropped.fetch_add(expired, Ordering::Relaxed);
        drop(t);
        self.sweep_relay(now);
    }

    /// Unbinds relay slots nobody held for [`Limits::binding_ttl`], and closes channels idle
    /// for [`Limits::relay_idle`].
    fn sweep_relay(&self, now: Instant) {
        let l = self.limits;
        let mut t = lock(&self.relay);
        t.slots.retain(|_, s| s.holder.is_some() || now.duration_since(s.last_listen) <= l.binding_ttl);
        let idle: Vec<(u64, u32)> = t
            .conns
            .iter()
            .flat_map(|(id, c)| c.channels.iter().map(move |(ch, far)| (*id, *ch, far)))
            .filter(|(_, _, far)| now.duration_since(far.last) > l.relay_idle)
            .map(|(id, ch, _)| (id, ch))
            .collect();
        for (id, ch) in idle {
            // Both ends hear of it: the channel may be idle on this side only.
            if let Some(far) = close_channel(&mut t, id, ch) {
                notify_closed(&t, id, ch);
                notify_closed(&t, far.conn, far.channel);
            }
        }
    }

    /// Holds `slot` for connection `conn`.
    fn listen(&self, conn: u64, slot: RelaySlotId, token: &[u8; 32]) -> RelayStatus {
        let l = self.limits;
        if !l.relay {
            bump(&self.counters.relay_refused);
            return RelayStatus::Off;
        }
        let hash = qs_crypto::hash::sha384(token);
        let mut t = lock(&self.relay);
        let t = &mut *t;
        let Some(c) = t.conns.get_mut(&conn) else { return RelayStatus::Off };
        if !c.slots.contains(&slot) && c.slots.len() >= l.relay_slots_per_connection {
            bump(&self.counters.relay_refused);
            return RelayStatus::Limit;
        }
        match t.slots.get_mut(&slot) {
            Some(s) if !qs_crypto::mac::ct_eq(&s.token_hash, &hash) => {
                bump(&self.counters.relay_refused);
                return RelayStatus::Taken;
            }
            Some(s) => {
                s.holder = Some(conn);
                s.last_listen = Instant::now();
            }
            None => {
                if t.slots.len() >= l.relay_slots {
                    bump(&self.counters.relay_refused);
                    return RelayStatus::Limit;
                }
                t.slots.insert(slot, RelaySlot { token_hash: hash, holder: Some(conn), last_listen: Instant::now() });
            }
        }
        if !c.slots.contains(&slot) {
            c.slots.push(slot);
        }
        RelayStatus::Ok
    }

    /// Opens a channel from connection `conn` to whoever holds `slot`: this connection's number
    /// for it, or why not.
    fn open(&self, conn: u64, slot: &RelaySlotId) -> Result<u32, RelayStatus> {
        let l = self.limits;
        let refused = |s| {
            bump(&self.counters.relay_refused);
            Err(s)
        };
        if !l.relay {
            return refused(RelayStatus::Off);
        }
        let mut t = lock(&self.relay);
        let t = &mut *t;
        let Some(holder) = t.slots.get(slot).and_then(|s| s.holder).filter(|h| *h != conn) else {
            return refused(RelayStatus::Absent);
        };
        let full = |c: Option<&RelayConn>| c.is_none_or(|c| c.channels.len() >= l.relay_channels_per_connection);
        if t.channels >= l.relay_channels || full(t.conns.get(&conn)) || full(t.conns.get(&holder)) {
            return refused(RelayStatus::Limit);
        }
        let now = Instant::now();
        let (Some(near), true) = (t.conns.get_mut(&conn).map(RelayConn::new_channel), t.conns.contains_key(&holder))
        else {
            return refused(RelayStatus::Absent);
        };
        let Some(h) = t.conns.get_mut(&holder) else { return refused(RelayStatus::Absent) };
        let far = h.new_channel();
        h.channels.insert(far, Far { conn, channel: near, last: now });
        if let Some(c) = t.conns.get_mut(&conn) {
            c.channels.insert(near, Far { conn: holder, channel: far, last: now });
        }
        t.channels += 1;
        bump(&self.counters.relay_opened);
        Ok(near)
    }

    /// Connection `conn` closed its channel `channel`: the other end hears of it.
    fn close(&self, conn: u64, channel: u32) {
        let mut t = lock(&self.relay);
        if let Some(far) = close_channel(&mut t, conn, channel) {
            notify_closed(&t, far.conn, far.channel);
        }
    }

    /// Copies `packet` from connection `from`'s channel `channel` to its other end.
    fn forward(&self, from: u64, channel: u32, packet: Vec<u8>) {
        let l = self.limits;
        let n = packet.len() as u64;
        let now = Instant::now();
        let mut t = lock(&self.relay);
        let RelayTable { conns, total, .. } = &mut *t;
        let target = conns.get_mut(&from).and_then(|c| {
            let far = c.channels.get_mut(&channel)?;
            far.last = now;
            let target = (far.conn, far.channel);
            c.bucket.take(n, l.relay_bytes_per_second, l.relay_burst, now).then_some(target)
        });
        let Some((to, to_channel)) =
            target.filter(|_| total.take(n, l.relay_total_bytes_per_second, l.relay_total_burst, now))
        else {
            bump(&self.counters.relay_dropped);
            return;
        };
        let Some(dst) = conns.get_mut(&to) else {
            bump(&self.counters.relay_dropped);
            return;
        };
        if let Some(far) = dst.channels.get_mut(&to_channel) {
            far.last = now;
        }
        let captured = lock(&self.capture).as_ref().map(|c| c.0.clone());
        if let Some(c) = captured {
            let mut v = lock(&c);
            if v.len() < CAPTURE_MAX {
                v.push(packet.clone());
            }
        }
        let sent = dst
            .stream
            .as_ref()
            .zip((RelayFrame::Data { channel: to_channel, packet }).encode().ok())
            .is_some_and(|(out, f)| out.try_send(f).is_ok());
        if sent {
            bump(&self.counters.relayed_packets);
            self.counters.relayed_bytes.fetch_add(n, Ordering::Relaxed);
        } else {
            bump(&self.counters.relay_dropped);
        }
    }

    /// A connection joins the relay (version 2).
    fn relay_join(&self, conn: u64, control: &Outbox) {
        let mut t = lock(&self.relay);
        t.conns.insert(
            conn,
            RelayConn {
                control: control.clone(),
                stream: None,
                channels: HashMap::new(),
                next_channel: 0,
                slots: Vec::new(),
                bucket: ByteBucket::full(self.limits.relay_burst),
            },
        );
        if t.total.last.is_none() {
            t.total = ByteBucket::full(self.limits.relay_total_burst);
        }
    }

    /// The connection started its relay stream: relayed packets for it go to `stream`.
    fn relay_stream(&self, conn: u64, stream: mpsc::Sender<Vec<u8>>) {
        if let Some(c) = lock(&self.relay).conns.get_mut(&conn) {
            c.stream = Some(stream);
        }
    }

    /// The connection ended: its channels close, and the other ends hear of it; its slots
    /// wait for their holder to come back.
    fn relay_leave(&self, conn: u64) {
        let mut t = lock(&self.relay);
        let Some(c) = t.conns.remove(&conn) else { return };
        let now = Instant::now();
        for slot in &c.slots {
            if let Some(s) = t.slots.get_mut(slot)
                && s.holder == Some(conn)
            {
                s.holder = None;
                s.last_listen = now;
            }
        }
        for far in c.channels.values() {
            t.channels -= 1;
            if let Some(other) = t.conns.get_mut(&far.conn) {
                other.channels.remove(&far.channel);
            }
            notify_closed(&t, far.conn, far.channel);
        }
    }

    fn stats(&self) -> Stats {
        let c = &self.counters;
        let (mailboxes, waiting) = {
            let t = lock(&self.table);
            (t.slots.len() as u64, t.slots.values().map(|s| s.queue.len() as u64).sum())
        };
        let (relay_slots, relay_channels) = {
            let t = lock(&self.relay);
            (t.slots.len() as u64, t.channels as u64)
        };
        Stats {
            probes: c.probes.load(Ordering::Relaxed),
            relay_slots,
            relay_channels,
            relay_opened: c.relay_opened.load(Ordering::Relaxed),
            relay_refused: c.relay_refused.load(Ordering::Relaxed),
            relayed_packets: c.relayed_packets.load(Ordering::Relaxed),
            relayed_bytes: c.relayed_bytes.load(Ordering::Relaxed),
            relay_dropped: c.relay_dropped.load(Ordering::Relaxed),
            open: c.open.load(Ordering::Relaxed),
            accepted: c.accepted.load(Ordering::Relaxed),
            refused: c.refused.load(Ordering::Relaxed),
            mailboxes,
            claims: c.claims.load(Ordering::Relaxed),
            claims_refused: c.claims_refused.load(Ordering::Relaxed),
            posted: c.posted.load(Ordering::Relaxed),
            delivered: c.delivered.load(Ordering::Relaxed),
            waiting,
            dropped: c.dropped.load(Ordering::Relaxed),
        }
    }
}

/// Removes channel `channel` of connection `conn` at both ends; the far end, if it existed.
fn close_channel(t: &mut RelayTable, conn: u64, channel: u32) -> Option<Far> {
    let far = t.conns.get_mut(&conn)?.channels.remove(&channel)?;
    if let Some(other) = t.conns.get_mut(&far.conn) {
        other.channels.remove(&far.channel);
    }
    t.channels -= 1;
    Some(far)
}

/// Tells connection `conn` that its channel `channel` is closed.
fn notify_closed(t: &RelayTable, conn: u64, channel: u32) {
    if let Some(c) = t.conns.get(&conn)
        && let Ok(f) = (FromNode::Closed { channel }).encode()
    {
        let _ = c.control.try_send(f);
    }
}

/// A token bucket in bytes, for relayed packets.
#[derive(Default)]
struct ByteBucket {
    tokens: u64,
    last: Option<Instant>,
}

impl ByteBucket {
    fn full(burst: u64) -> Self {
        Self { tokens: burst, last: Some(Instant::now()) }
    }

    fn take(&mut self, n: u64, per_second: u64, burst: u64, now: Instant) -> bool {
        let last = self.last.unwrap_or(now);
        let micros = u64::try_from(now.saturating_duration_since(last).as_micros()).unwrap_or(u64::MAX);
        let refill = micros.saturating_mul(per_second) / 1_000_000;
        // Keep the remainder of a refill too small to count: move `last` only by what it paid for.
        if refill > 0 {
            self.tokens = self.tokens.saturating_add(refill).min(burst);
            self.last = Some(now);
        } else if self.last.is_none() {
            self.last = Some(now);
        }
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }
}

/// A token bucket for one connection's posts.
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn take(&mut self, l: &Limits) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.last).as_secs_f64() * f64::from(l.posts_per_second);
        self.tokens = (self.tokens + refill).min(f64::from(l.post_burst));
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    // Devices send QUIC keep-alives every 5 seconds; a minute of silence means one is gone.
    t.max_idle_timeout(Some(quinn::IdleTimeout::from(VarInt::from_u32(60_000))));
    // The control stream and the relay stream.
    t.max_concurrent_bidi_streams(VarInt::from_u32(2));
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    // Room for a burst of relayed packets; quinn's flow control holds a device that sends
    // faster than the node reads.
    t.stream_receive_window(VarInt::from_u32(1 << 20));
    t.receive_window(VarInt::from_u32(2 << 20));
    t.send_window(4 << 20);
    Arc::new(t)
}

fn probe_transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_idle_timeout(Some(quinn::IdleTimeout::from(VarInt::from_u32(10_000))));
    t.max_concurrent_bidi_streams(VarInt::from_u32(1));
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    t.stream_receive_window(VarInt::from_u32(4 << 10));
    t.receive_window(VarInt::from_u32(8 << 10));
    t.send_window(8 << 10);
    Arc::new(t)
}

/// How long a device has to send its first frame.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the node looks for envelopes that waited too long (or sooner, for a short
/// [`Limits::queue_ttl`]).
const SWEEP_EVERY: Duration = Duration::from_secs(5);
/// How often the node checks whether a connection migrated to another address.
const OBSERVE_EVERY: Duration = Duration::from_secs(1);

/// A running coordination node.
pub struct Server {
    endpoint: Endpoint,
    probe: Option<Endpoint>,
    admission: Arc<Admission>,
    state: Arc<State>,
}

fn endpoint(key: &NodeKey, addr: SocketAddr, transport: Arc<TransportConfig>) -> Result<Endpoint, NetError> {
    let tls = qs_net::tls::server_config_for(key.cert(), ALPN)?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| NetError::Tls(e.to_string()))?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(transport);
    server.max_incoming(1024);
    server.incoming_buffer_size(16 * 1024);
    server.incoming_buffer_size_total(8 << 20);
    let socket = qs_net::quic::udp_socket(addr).map_err(|e| NetError::Io(e.to_string()))?;
    Endpoint::new(quinn::EndpointConfig::default(), Some(server), socket, Arc::new(quinn::TokioRuntime))
        .map_err(|e| NetError::Io(e.to_string()))
}

/// The probe port for main port `port`: the next one up (0, any free port, for 0).
#[must_use]
pub fn probe_port_for(port: u16) -> Option<u16> {
    if port == 0 { Some(0) } else { port.checked_add(1) }
}

impl Server {
    /// Binds `addr` (`[::]:port` gives one dual-stack socket for IPv6 and IPv4) with `key`'s
    /// certificate, and the probe port on the same IP address: the port after `addr`'s, or any
    /// free port if `addr`'s is 0. Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// [`NetError`] if a socket or TLS cannot be set up.
    pub fn bind(key: &NodeKey, addr: SocketAddr, limits: Limits) -> Result<Self, NetError> {
        Self::bind_with_probe(key, addr, probe_port_for(addr.port()), limits)
    }

    /// As [`Server::bind`], with the probe port given: `None` for no probe port.
    ///
    /// # Errors
    /// [`NetError`] if a socket or TLS cannot be set up.
    pub fn bind_with_probe(
        key: &NodeKey,
        addr: SocketAddr,
        probe: Option<u16>,
        limits: Limits,
    ) -> Result<Self, NetError> {
        let main = endpoint(key, addr, transport())?;
        let probe = match probe {
            Some(p) => Some(endpoint(key, SocketAddr::new(addr.ip(), p), probe_transport())?),
            None => None,
        };
        Ok(Self {
            endpoint: main,
            probe,
            admission: Arc::new(Admission::new(limits.admission)),
            state: Arc::new(State {
                limits,
                table: Mutex::new(Table::default()),
                relay: Mutex::new(RelayTable::default()),
                capture: Mutex::new(None),
                counters: Counters::default(),
                next_conn: AtomicU64::new(1),
            }),
        })
    }

    /// The bound address.
    ///
    /// # Errors
    /// [`NetError::Io`] if the socket is gone.
    pub fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.endpoint.local_addr().map_err(|e| NetError::Io(e.to_string()))
    }

    /// The probe port's address, if there is one.
    #[must_use]
    pub fn probe_addr(&self) -> Option<SocketAddr> {
        self.probe.as_ref().and_then(|e| e.local_addr().ok())
    }

    /// Starts keeping a copy of every packet the node relays, for tests that check what a
    /// relay can see.
    #[doc(hidden)]
    #[must_use]
    pub fn capture_relay(&self) -> RelayCapture {
        lock(&self.state.capture).get_or_insert_with(RelayCapture::default).clone()
    }

    /// Counters since the start.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.state.stats()
    }

    /// A handle that reads the counters while [`Server::run`] runs.
    #[must_use]
    pub fn stats_handle(&self) -> StatsHandle {
        StatsHandle(self.state.clone())
    }

    /// Serves until `shutdown` completes, then closes every connection.
    pub async fn run(self, shutdown: impl Future<Output = ()>) {
        let (stop_tx, _) = watch::channel(false);
        let sweeper = {
            let state = self.state.clone();
            let mut stop = stop_tx.subscribe();
            let l = state.limits;
            let every = SWEEP_EVERY.min(l.queue_ttl / 2).min(l.relay_idle / 2).max(Duration::from_millis(10));
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(every);
                loop {
                    tokio::select! {
                        _ = tick.tick() => state.sweep(),
                        _ = stop.changed() => return,
                    }
                }
            })
        };
        let offers = Offers { probe_port: self.probe_addr().map_or(0, |a| a.port()), relay: self.state.limits.relay };
        let prober = self.probe.clone().map(|probe| {
            let (state, admission, stop) = (self.state.clone(), self.admission.clone(), stop_tx.subscribe());
            tokio::spawn(async move {
                let mut stop = stop;
                loop {
                    tokio::select! {
                        inc = probe.accept() => {
                            let Some(inc) = inc else { break };
                            admit(&state, &admission, inc, |state, conn| async move { serve_probe(&state, conn).await });
                        }
                        _ = stop.changed() => break,
                    }
                }
            })
        });
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                inc = self.endpoint.accept() => {
                    let Some(inc) = inc else { break };
                    let stop = stop_tx.subscribe();
                    admit(&self.state, &self.admission, inc, move |state, conn| async move {
                        state.counters.open.fetch_add(1, Ordering::Relaxed);
                        serve_connection(&state, conn, stop, offers).await;
                        state.counters.open.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                () = &mut shutdown => break,
            }
        }
        let _ = stop_tx.send(true);
        sweeper.abort();
        if let Some(p) = prober {
            p.abort();
        }
        self.endpoint.close(VarInt::from_u32(0), b"node shutting down");
        if let Some(p) = &self.probe {
            p.close(VarInt::from_u32(0), b"node shutting down");
        }
        self.endpoint.wait_idle().await;
    }
}

/// Admission control for an incoming connection; `serve` runs for the ones accepted, holding
/// their admission permit.
fn admit<F, Fut>(state: &Arc<State>, admission: &Admission, inc: quinn::Incoming, serve: F)
where
    F: FnOnce(Arc<State>, Connection) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let ip = canonical(inc.remote_address()).ip();
    match admission.decide(ip, inc.remote_address_validated(), inc.may_retry(), now_ms()) {
        (Decision::Accept, Some(permit)) => {
            let state = state.clone();
            tokio::spawn(async move {
                if let Ok(conn) = inc.await {
                    bump(&state.counters.accepted);
                    serve(state, conn).await;
                }
                drop(permit);
            });
        }
        (Decision::Retry, _) => {
            if let Err(e) = inc.retry() {
                e.into_incoming().refuse();
            }
        }
        _ => {
            bump(&state.counters.refused);
            inc.refuse();
        }
    }
}

/// The probe port: the device's hello gets the address the node sees, and nothing else.
async fn serve_probe(state: &State, conn: Connection) {
    let answered = tokio::time::timeout(HELLO_TIMEOUT, async {
        let (mut send, mut recv) = conn.accept_bi().await.ok()?;
        let (ty, body) = read_frame(&mut recv).await.ok()??;
        let ToNode::Hello { version } = ToNode::decode(ty, &body).ok()? else { return None };
        if !(MIN_VERSION..=VERSION).contains(&version) {
            return None;
        }
        let observed = canonical(conn.remote_address());
        let welcome = (FromNode::Welcome { version, observed, offers: Offers::default() }).encode().ok()?;
        write_frame(&mut send, &welcome).await.ok()?;
        let _ = send.finish();
        Some(())
    })
    .await;
    if matches!(answered, Ok(Some(()))) {
        bump(&state.counters.probes);
        // The device closes once it has read the answer.
        let _ = tokio::time::timeout(HELLO_TIMEOUT, conn.closed()).await;
    } else {
        close(&conn, close_code::PROTOCOL, "expected hello");
    }
}

/// Reads the counters of a running [`Server`].
#[derive(Clone)]
pub struct StatsHandle(Arc<State>);

impl StatsHandle {
    /// Counters since the start.
    #[must_use]
    pub fn get(&self) -> Stats {
        self.0.stats()
    }
}

/// Close codes the node uses (QUIC application error codes).
pub mod close_code {
    /// The device broke the node protocol.
    pub const PROTOCOL: u32 = 0x61;
    /// The device speaks another protocol version.
    pub const VERSION: u32 = 0x62;
}

fn close(conn: &Connection, code: u32, reason: &'static str) {
    conn.close(VarInt::from_u32(code), reason.as_bytes());
}

async fn serve_connection(state: &Arc<State>, conn: Connection, mut stop: watch::Receiver<bool>, offers: Offers) {
    let id = state.next_conn.fetch_add(1, Ordering::Relaxed);
    let Ok(Ok((send, mut recv))) = tokio::time::timeout(HELLO_TIMEOUT, conn.accept_bi()).await else {
        close(&conn, close_code::PROTOCOL, "no stream");
        return;
    };
    let version = match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut recv)).await {
        Ok(Ok(Some((ty, body)))) => match ToNode::decode(ty, &body) {
            Ok(ToNode::Hello { version }) if (MIN_VERSION..=VERSION).contains(&version) => version,
            Ok(ToNode::Hello { .. }) => return close(&conn, close_code::VERSION, "unsupported version"),
            _ => return close(&conn, close_code::PROTOCOL, "expected hello"),
        },
        _ => return close(&conn, close_code::PROTOCOL, "expected hello"),
    };
    let (out, rx) = mpsc::channel::<Vec<u8>>(state.limits.outgoing_per_connection);
    let observed = canonical(conn.remote_address());
    let offers = if version >= 2 { offers } else { Offers::default() };
    let Ok(welcome) = (FromNode::Welcome { version, observed, offers }).encode() else { return };
    if out.try_send(welcome).is_err() {
        return;
    }
    let writer = tokio::spawn(write_loop(conn.clone(), send, rx, observed));
    // Version 2: the relay. The relay stream is the connection's second stream, opened when the
    // device wants it.
    let relay = (version >= 2).then(|| {
        state.relay_join(id, &out);
        tokio::spawn(serve_relay_stream(state.clone(), conn.clone(), id))
    });
    let mut held: Vec<Mailbox> = Vec::new();
    let mut bucket = Bucket { tokens: f64::from(state.limits.post_burst), last: Instant::now() };
    loop {
        let frame = tokio::select! {
            f = read_frame(&mut recv) => f,
            _ = stop.changed() => break,
        };
        let (ty, body) = match frame {
            Ok(Some(f)) => f,
            Ok(None) | Err(NetError::Io(_)) => break,
            Err(_) => {
                close(&conn, close_code::PROTOCOL, "bad frame");
                break;
            }
        };
        match ToNode::decode(ty, &body) {
            Ok(ToNode::Claim { mailbox, token }) => {
                let (status, waiting) = state.claim(id, &out, &mut held, mailbox, &token);
                // The answer goes first, then what waited for the mailbox.
                if let Ok(f) = (FromNode::Claimed { mailbox, status }).encode() {
                    let _ = out.try_send(f);
                }
                for f in waiting {
                    state.hand_over(&out, f);
                }
            }
            Ok(ToNode::Release { mailbox }) => {
                state.release(id, &mailbox);
                held.retain(|m| *m != mailbox);
            }
            Ok(ToNode::Post { envelope }) => {
                if bucket.take(&state.limits) {
                    state.post(envelope);
                } else {
                    bump(&state.counters.dropped);
                }
            }
            // Listens and opens share the posts' rate limit.
            Ok(ToNode::Listen { slot, token }) if version >= 2 => {
                let status =
                    if bucket.take(&state.limits) { state.listen(id, slot, &token) } else { RelayStatus::Limit };
                if let Ok(f) = (FromNode::Listening { slot, status }).encode() {
                    let _ = out.try_send(f);
                }
            }
            Ok(ToNode::Open { request, slot }) if version >= 2 => {
                let r = if bucket.take(&state.limits) { state.open(id, &slot) } else { Err(RelayStatus::Limit) };
                let (channel, status) = match r {
                    Ok(c) => (c, RelayStatus::Ok),
                    Err(s) => (0, s),
                };
                if let Ok(f) = (FromNode::Opened { request, channel, status }).encode() {
                    let _ = out.try_send(f);
                }
            }
            Ok(ToNode::Close { channel }) if version >= 2 => state.close(id, channel),
            Ok(ToNode::Hello { .. } | ToNode::Listen { .. } | ToNode::Open { .. } | ToNode::Close { .. }) | Err(_) => {
                close(&conn, close_code::PROTOCOL, "bad frame");
                break;
            }
        }
    }
    for m in &held {
        state.release(id, m);
    }
    if let Some(r) = relay {
        state.relay_leave(id);
        r.abort();
    }
    drop(out);
    let _ = writer.await;
}

/// The relay stream of connection `id`: it starts with [`RelayFrame::Start`], then carries
/// packets both ways.
async fn serve_relay_stream(state: Arc<State>, conn: Connection, id: u64) {
    let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
    match tokio::time::timeout(HELLO_TIMEOUT, read_relay_frame(&mut recv)).await {
        Ok(Ok(Some(RelayFrame::Start))) => {}
        _ => return close(&conn, close_code::PROTOCOL, "expected relay start"),
    }
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(state.limits.relay_queue.max(1));
    state.relay_stream(id, tx);
    let writer = tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            if write_frame(&mut send, &f).await.is_err() {
                break;
            }
        }
    });
    relay_reader(&state, &conn, id, &mut recv).await;
    writer.abort();
}

async fn relay_reader(state: &State, conn: &Connection, id: u64, recv: &mut RecvStream) {
    loop {
        match read_relay_frame(recv).await {
            Ok(Some(RelayFrame::Data { channel, packet })) => state.forward(id, channel, packet),
            Ok(None) | Err(NetError::Io(_)) => return,
            Ok(Some(RelayFrame::Start)) | Err(_) => return close(conn, close_code::PROTOCOL, "bad relay frame"),
        }
    }
}

async fn write_loop(conn: Connection, mut send: SendStream, mut rx: mpsc::Receiver<Vec<u8>>, mut observed: SocketAddr) {
    let mut tick = tokio::time::interval(OBSERVE_EVERY);
    loop {
        tokio::select! {
            f = rx.recv() => {
                let Some(f) = f else { break };
                if write_frame(&mut send, &f).await.is_err() {
                    break;
                }
            }
            _ = tick.tick() => {
                let now = canonical(conn.remote_address());
                if now != observed {
                    observed = now;
                    let Ok(f) = (FromNode::Observed { observed }).encode() else { continue };
                    if write_frame(&mut send, &f).await.is_err() {
                        break;
                    }
                }
            }
            _ = conn.closed() => break,
        }
    }
    let _ = send.finish();
}
