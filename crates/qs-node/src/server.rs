//! The node's server: mailboxes, delivery and limits (QS-DOC-05 §9.3).
//!
//! * **Mailboxes.** The first [`ToNode::Claim`] of a mailbox binds it to the SHA-384 of its token;
//!   from then on only that token claims it, until nobody has claimed it for
//!   [`Limits::binding_ttl`]. The latest connection to claim a mailbox receives its envelopes.
//! * **Posting** needs no token: envelopes are sealed end to end, and the recipient drops any it
//!   cannot open. An envelope for a mailbox nobody holds waits up to [`Limits::queue_ttl`].
//! * **Limits** bound what one device can make the node hold or do ([`Limits`]); incoming
//!   connections go through the same admission control as a device's ([`Admission`]).
//! * **Logs** are counters only ([`Stats`]): no addresses, mailbox IDs, tokens or envelopes.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use qs_net::admission::{Admission, Decision};
use qs_net::node::{ALPN, ClaimStatus, FromNode, Mailbox, ToNode, VERSION, read_frame, write_frame};
use qs_net::{NetError, canonical, now_ms};
use quinn::{Connection, Endpoint, SendStream, TransportConfig, VarInt};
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

struct State {
    limits: Limits,
    table: Mutex<Table>,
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
    }

    fn stats(&self) -> Stats {
        let c = &self.counters;
        let (mailboxes, waiting) = {
            let t = lock(&self.table);
            (t.slots.len() as u64, t.slots.values().map(|s| s.queue.len() as u64).sum())
        };
        Stats {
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
    t.max_concurrent_bidi_streams(VarInt::from_u32(1));
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    t.stream_receive_window(VarInt::from_u32(64 << 10));
    t.receive_window(VarInt::from_u32(128 << 10));
    t.send_window(1 << 20);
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
    admission: Admission,
    state: Arc<State>,
}

impl Server {
    /// Binds `addr` (`[::]:port` gives one dual-stack socket for IPv6 and IPv4) with `key`'s
    /// certificate. Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// [`NetError`] if the socket or TLS cannot be set up.
    pub fn bind(key: &NodeKey, addr: SocketAddr, limits: Limits) -> Result<Self, NetError> {
        let tls = qs_net::tls::server_config_for(key.cert(), ALPN)?;
        let crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| NetError::Tls(e.to_string()))?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server.transport_config(transport());
        server.max_incoming(1024);
        server.incoming_buffer_size(16 * 1024);
        server.incoming_buffer_size_total(8 << 20);
        let socket = qs_net::quic::udp_socket(addr).map_err(|e| NetError::Io(e.to_string()))?;
        let endpoint =
            Endpoint::new(quinn::EndpointConfig::default(), Some(server), socket, Arc::new(quinn::TokioRuntime))
                .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(Self {
            endpoint,
            admission: Admission::new(limits.admission),
            state: Arc::new(State {
                limits,
                table: Mutex::new(Table::default()),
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
            let every = SWEEP_EVERY.min(state.limits.queue_ttl / 2).max(Duration::from_millis(10));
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
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                inc = self.endpoint.accept() => {
                    let Some(inc) = inc else { break };
                    let ip = canonical(inc.remote_address()).ip();
                    match self.admission.decide(ip, inc.remote_address_validated(), inc.may_retry(), now_ms()) {
                        (Decision::Accept, Some(permit)) => {
                            let state = self.state.clone();
                            let stop = stop_tx.subscribe();
                            tokio::spawn(async move {
                                if let Ok(conn) = inc.await {
                                    bump(&state.counters.accepted);
                                    state.counters.open.fetch_add(1, Ordering::Relaxed);
                                    serve_connection(&state, conn, stop).await;
                                    state.counters.open.fetch_sub(1, Ordering::Relaxed);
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
                            bump(&self.state.counters.refused);
                            inc.refuse();
                        }
                    }
                }
                () = &mut shutdown => break,
            }
        }
        let _ = stop_tx.send(true);
        sweeper.abort();
        self.endpoint.close(VarInt::from_u32(0), b"node shutting down");
        self.endpoint.wait_idle().await;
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

async fn serve_connection(state: &Arc<State>, conn: Connection, mut stop: watch::Receiver<bool>) {
    let id = state.next_conn.fetch_add(1, Ordering::Relaxed);
    let Ok(Ok((send, mut recv))) = tokio::time::timeout(HELLO_TIMEOUT, conn.accept_bi()).await else {
        close(&conn, close_code::PROTOCOL, "no stream");
        return;
    };
    match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut recv)).await {
        Ok(Ok(Some((ty, body)))) => match ToNode::decode(ty, &body) {
            Ok(ToNode::Hello { version: VERSION }) => {}
            Ok(ToNode::Hello { .. }) => return close(&conn, close_code::VERSION, "unsupported version"),
            _ => return close(&conn, close_code::PROTOCOL, "expected hello"),
        },
        _ => return close(&conn, close_code::PROTOCOL, "expected hello"),
    }
    let (out, rx) = mpsc::channel::<Vec<u8>>(state.limits.outgoing_per_connection);
    let observed = canonical(conn.remote_address());
    let Ok(welcome) = (FromNode::Welcome { version: VERSION, observed }).encode() else { return };
    if out.try_send(welcome).is_err() {
        return;
    }
    let writer = tokio::spawn(write_loop(conn.clone(), send, rx, observed));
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
            Ok(ToNode::Hello { .. }) | Err(_) => {
                close(&conn, close_code::PROTOCOL, "bad frame");
                break;
            }
        }
    }
    for m in &held {
        state.release(id, m);
    }
    drop(out);
    let _ = writer.await;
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
