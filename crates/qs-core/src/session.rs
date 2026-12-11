//! Session-mode connections between paired devices (QS-DOC-05 §3.2).
//!
//! The initiator seals a `DirectConnect` envelope under `K_dir(I→R)` that carries the QUIC
//! connection's exporter value. The responder opens it with each paired device's key, which
//! names the peer before QSH starts (QS-DOC-03 §6: QSH's `expected_peer`), and the exporter
//! value stops the envelope from being replayed on another connection. QSH then authenticates
//! both devices and pins their identities.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use qs_identity::hex;
use qs_net::quic::{Purpose, Streams, channel_binding, close_code, open_streams};
use qs_net::signal::{SignalBody, SignalPlaintext, check_fresh, k_dir};
use qs_proto::identity::DeviceId;
use qs_proto::{
    Event, Initiator, InitiatorConfig, Limits, Reason, Responder, ResponderConfig, Session, Status, Stream, Suite,
    Target,
};
use qs_transfer::Outgoing;
use qs_transfer::messages::control_type;
use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::{Notify, mpsc, watch};
use zeroize::Zeroizing;

use crate::CoreEvent;
use crate::service::{Inner, PeerShared, SessionMeta, lock};

/// Handshake time limit.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// QUIC connect time limit.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Stop pulling chunks from the engine while this much is queued for the network.
const HIGH_WATER: usize = 8 << 20;
/// QS-DOC-03 §8.4.
const IDLE_CLOSE: Duration = Duration::from_secs(10 * 60);
const MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// QS-DOC-03 §9: PQ rekey every 30 minutes (started by the initiator).
const REKEY_EVERY: Duration = Duration::from_secs(30 * 60);
/// QS-DOC-03 §8.3: KeyUpdate within the 1-hour limit.
const KEY_UPDATE_EVERY: Duration = Duration::from_secs(50 * 60);

#[derive(Debug)]
enum ConnectError {
    /// The responder did not recognise our envelope (try the previous signaling key).
    Refused,
    Other(String),
}

/// Starts a connection to `peer` unless one is up or being made.
pub(crate) fn ensure_session(inner: Arc<Inner>, peer: DeviceId) {
    let target = {
        let mut peers = lock(&inner.peers);
        let Some(slot) = peers.get_mut(&peer) else { return };
        if let Some(m) = &slot.session {
            m.wake.notify_one();
            return;
        }
        if slot.connecting || qs_net::now_ms() < slot.next_try_ms {
            return;
        }
        let Some(addr) = slot.addr else { return };
        slot.connecting = true;
        (addr, slot.cert_fp)
    };
    tokio::spawn(async move {
        let r = connect(inner.clone(), peer, target.0, target.1).await;
        let failures = {
            let mut peers = lock(&inner.peers);
            let Some(s) = peers.get_mut(&peer) else { return };
            s.connecting = false;
            if r.is_err() {
                // Back off: 5 s, 10 s, 20 s, 40 s, then once a minute.
                s.failures = s.failures.saturating_add(1);
                let wait = (5_000u64 << s.failures.min(4).saturating_sub(1)).min(60_000);
                s.next_try_ms = qs_net::now_ms() + wait;
            }
            s.failures
        };
        if let Err(e) = r {
            // Log the first failure of a run, then once every ten attempts.
            if failures % 10 == 1 {
                let name = inner.peer_name(&peer);
                inner.log("warning", format!("Could not reach \"{name}\" at {}: {e}", target.0));
            }
        }
    });
}

/// Connects to `peer` at `addr`, trying the current signaling key and then the previous one.
async fn connect(inner: Arc<Inner>, peer: DeviceId, addr: SocketAddr, pin: Option<[u8; 48]>) -> Result<(), String> {
    let (keys, tag) = {
        let install = lock(&inner.install);
        let r = install.trust().get(&peer).ok_or("not paired")?;
        let mut keys = vec![Zeroizing::new(*r.k_sig())];
        if let Some(p) = r.k_sig_prev() {
            keys.push(Zeroizing::new(*p));
        }
        (keys, r.mailboxes().first().copied().unwrap_or([0; 32]))
    };
    let mut last = String::new();
    for (i, key) in keys.iter().enumerate() {
        match connect_with(&inner, peer, addr, pin, key, &tag).await {
            Ok(()) => return Ok(()),
            Err(ConnectError::Refused) if i + 1 < keys.len() => {}
            Err(ConnectError::Refused) => {
                return Err("the device did not recognise this one (is it still paired?)".into());
            }
            Err(ConnectError::Other(e)) => {
                last = e;
                break;
            }
        }
    }
    Err(last)
}

async fn connect_with(
    inner: &Arc<Inner>,
    peer: DeviceId,
    addr: SocketAddr,
    pin: Option<[u8; 48]>,
    k_sig: &[u8; 32],
    tag: &[u8; 32],
) -> Result<(), ConnectError> {
    let other = |e: &dyn std::fmt::Display| ConnectError::Other(e.to_string());
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, inner.node.connect(addr, pin))
        .await
        .map_err(|_| ConnectError::Other("no answer".into()))?
        .map_err(|e| other(&e))?;
    let cb = channel_binding(&conn).map_err(|e| other(&e))?;
    let pt = SignalPlaintext {
        sender: inner.me,
        counter: inner.counter.next(),
        timestamp_ms: qs_net::now_ms(),
        body: SignalBody::DirectConnect { channel_binding: cb },
    };
    let env = k_dir(k_sig, &inner.me, &peer).and_then(|k| k.seal(tag, &pt)).map_err(|e| other(&e))?;
    let mut streams = open_streams(&conn, &Purpose::Session(env)).await.map_err(|e| other(&e))?;
    let trusted = lock(&inner.install).trust().trusted_peer(&peer).filter(|p| !p.revoked);
    let Some(trusted) = trusted else { return Err(ConnectError::Other("not paired".into())) };
    let cfg = InitiatorConfig {
        identity: inner.identity.clone(),
        target: Target::Session(trusted),
        channel_binding: cb,
        limits: Limits::default(),
    };
    let hs = Initiator::start(cfg).map_err(|e| other(&e))?;
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, drive_initiator(hs, &mut streams)).await {
        Ok(Ok((session, early))) => {
            established(inner.clone(), peer, conn, streams, session, early, inner.me).await;
            Ok(())
        }
        Ok(Err(e)) => {
            let refused = matches!(
                conn.close_reason(),
                Some(quinn::ConnectionError::ApplicationClosed(ref a)) if a.error_code == close_code::UNKNOWN_PEER.into()
            );
            conn.close(close_code::QSH_FAILED.into(), b"");
            if refused { Err(ConnectError::Refused) } else { Err(ConnectError::Other(e)) }
        }
        Err(_) => {
            conn.close(close_code::QSH_FAILED.into(), b"");
            Err(ConnectError::Other("handshake timed out".into()))
        }
    }
}

/// Server side of a session-mode connection.
pub(crate) async fn accept(inner: Arc<Inner>, conn: Connection, mut streams: Streams, env: Vec<u8>) {
    let from = conn.remote_address();
    let Ok(cb) = channel_binding(&conn) else {
        conn.close(close_code::PROTOCOL.into(), b"");
        return;
    };
    let Some((peer, under_prev)) = identify(&inner, &env, &cb) else {
        inner.log("security", format!("Refused a connection from {from}: it is not from a paired device."));
        conn.close(close_code::UNKNOWN_PEER.into(), b"");
        return;
    };
    if !under_prev {
        let mut install = lock(&inner.install);
        let had_prev = install.trust().get(&peer).is_some_and(|r| r.k_sig_prev().is_some());
        if had_prev {
            if let Some(r) = install.trust_mut().get_mut(&peer) {
                r.drop_previous_k_sig();
            }
            inner.save_trust(&mut install);
        }
    }
    let trusted = lock(&inner.install).trust().trusted_peer(&peer).filter(|p| !p.revoked);
    let Some(trusted) = trusted else {
        conn.close(close_code::UNKNOWN_PEER.into(), b"");
        return;
    };
    let cfg = ResponderConfig {
        identity: inner.identity.clone(),
        channel_binding: cb,
        enabled_suites: Suite::ALL.to_vec(),
        expected_peer: Some(trusted),
        invitation: None,
        manual_pairing_open: false,
        limits: Limits::default(),
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, drive_responder(Responder::new(cfg), &mut streams)).await {
        Ok(Ok((session, early))) => {
            if let Some(s) = lock(&inner.peers).get_mut(&peer) {
                s.addr = Some(from);
            }
            established(inner.clone(), peer, conn, streams, session, early, peer).await;
        }
        Ok(Err(e)) => {
            let name = inner.peer_name(&peer);
            inner.log("security", format!("Session handshake with \"{name}\" failed: {e}"));
            conn.close(close_code::QSH_FAILED.into(), b"");
        }
        Err(_) => conn.close(close_code::QSH_FAILED.into(), b""),
    }
}

/// Finds which paired device sealed `env` for this connection.
fn identify(inner: &Inner, env: &[u8], cb: &[u8; 48]) -> Option<(DeviceId, bool)> {
    let candidates: Vec<(DeviceId, Zeroizing<[u8; 32]>, bool)> = {
        let install = lock(&inner.install);
        let trust = install.trust();
        trust
            .records()
            .iter()
            .filter(|r| !trust.is_revoked(r.device_id(), r.peer().sig_pk()))
            .flat_map(|r| {
                let mut v = vec![(*r.device_id(), Zeroizing::new(*r.k_sig()), false)];
                if let Some(p) = r.k_sig_prev() {
                    v.push((*r.device_id(), Zeroizing::new(*p), true));
                }
                v
            })
            .collect()
    };
    for (peer, key, prev) in candidates {
        let Ok(k) = k_dir(&key, &peer, &inner.me) else { continue };
        let Ok(pt) = k.open(env) else { continue };
        let SignalBody::DirectConnect { channel_binding } = pt.body else { return None };
        let fresh = check_fresh(pt.timestamp_ms, qs_net::now_ms());
        if pt.sender != peer || !qs_crypto::mac::ct_eq(&channel_binding, cb) || !fresh {
            return None;
        }
        if !lock(&inner.replay).entry(peer).or_default().accept(pt.counter) {
            return None;
        }
        return Some((peer, prev));
    }
    None
}

async fn read_some(recv: &mut RecvStream) -> Result<Vec<u8>, String> {
    match recv.read_chunk(1 << 16, true).await {
        Ok(Some(c)) => Ok(c.bytes.to_vec()),
        Ok(None) => Err("the other device closed the connection".into()),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) async fn drive_initiator(mut hs: Initiator, s: &mut Streams) -> Result<(Session, Vec<Event>), String> {
    s.ctl_send.write_all(&hs.take_output()).await.map_err(|e| e.to_string())?;
    loop {
        let data = read_some(&mut s.ctl_recv).await?;
        let status = hs.feed(&data).map_err(|e| e.to_string())?;
        let out = hs.take_output();
        if !out.is_empty() {
            s.ctl_send.write_all(&out).await.map_err(|e| e.to_string())?;
        }
        if status == Status::Complete {
            return hs.finish().map_err(|e| e.to_string());
        }
    }
}

pub(crate) async fn drive_responder(mut hs: Responder, s: &mut Streams) -> Result<(Session, Vec<Event>), String> {
    loop {
        let data = read_some(&mut s.ctl_recv).await?;
        let status = hs.feed(&data).map_err(|e| e.to_string())?;
        let out = hs.take_output();
        if !out.is_empty() {
            s.ctl_send.write_all(&out).await.map_err(|e| e.to_string())?;
        }
        if status == Status::Complete {
            return hs.finish().map_err(|e| e.to_string());
        }
    }
}

/// QSH completed: advance the signaling key, register the session (one per peer) and run it.
async fn established(
    inner: Arc<Inner>,
    peer: DeviceId,
    conn: Connection,
    streams: Streams,
    session: Session,
    early: Vec<Event>,
    initiator: DeviceId,
) {
    {
        let mut install = lock(&inner.install);
        if let Some(r) = install.trust_mut().get_mut(&peer) {
            r.advance_k_sig(Zeroizing::new(*session.signaling_key()));
        }
        inner.save_trust(&mut install);
    }
    let id = inner.next_id();
    let wake = Arc::new(Notify::new());
    let (stop_tx, stop_rx) = watch::channel(false);
    let shared = {
        let mut peers = lock(&inner.peers);
        let Some(slot) = peers.get_mut(&peer) else {
            conn.close(close_code::UNKNOWN_PEER.into(), b"");
            return;
        };
        if let Some(old) = &slot.session {
            // Simultaneous connections: keep the one opened by the lower device ID on both sides.
            // A new connection from the same initiator replaces a stale one.
            let keep_new = old.initiator == initiator || initiator < old.initiator;
            if !keep_new {
                drop(peers);
                conn.close(close_code::DUPLICATE.into(), b"");
                return;
            }
            let _ = old.stop.send(true);
        }
        slot.session = Some(SessionMeta { id, initiator, stop: stop_tx, wake: wake.clone() });
        slot.was_online = true;
        slot.want = false;
        slot.failures = 0;
        slot.next_try_ms = 0;
        slot.shared.clone()
    };
    {
        let mut e = lock(&shared.engine);
        shared.current.store(id, Ordering::SeqCst);
        e.session_ended();
        e.session_started();
    }
    let name = inner.peer_name(&peer);
    inner.log(
        "info",
        format!(
            "Secure session {} with \"{name}\" ({}).",
            hex(&session.session_id()[..4]),
            crate::service::suite_name(session.suite())
        ),
    );
    inner.emit(CoreEvent::PeersChanged);
    // Offers re-sent on session start move "waiting" transfers to "offered".
    let p = hex(&peer);
    let waiting: Vec<[u8; 32]> = lock(&inner.transfers)
        .iter()
        .filter(|(_, (t, _))| t.peer == p && t.direction == "send" && t.state == crate::TransferState::WaitingForPeer)
        .map(|(k, _)| *k)
        .collect();
    for t in waiting {
        inner.update_transfer(&t, true, |x| x.state = crate::TransferState::Offered);
    }
    let i_am_initiator = initiator == inner.me;
    run(inner.clone(), peer, shared.clone(), &conn, streams, session, early, id, wake, stop_rx, i_am_initiator).await;
    // Hand the engine back unless a newer session took it over.
    {
        let mut e = lock(&shared.engine);
        if shared.current.load(Ordering::SeqCst) == id {
            e.session_ended();
            shared.current.store(0, Ordering::SeqCst);
        }
    }
    let replaced = {
        let mut peers = lock(&inner.peers);
        match peers.get_mut(&peer) {
            Some(s) if s.session.as_ref().is_some_and(|m| m.id == id) => {
                s.session = None;
                s.last_session_end_ms = qs_net::now_ms();
                false
            }
            _ => true,
        }
    };
    if !replaced {
        inner.transfers_interrupted(&peer);
    }
    inner.emit(CoreEvent::PeersChanged);
}

enum Input {
    Data(Stream, Vec<u8>),
    Eof,
    Lost,
}

async fn reader(stream: Stream, mut recv: RecvStream, tx: mpsc::UnboundedSender<Input>) {
    loop {
        let msg = match recv.read_chunk(1 << 20, true).await {
            Ok(Some(c)) => Input::Data(stream, c.bytes.to_vec()),
            Ok(None) => Input::Eof,
            Err(_) => Input::Lost,
        };
        let end = !matches!(msg, Input::Data(..));
        if tx.send(msg).is_err() || end {
            return;
        }
    }
}

async fn writer(
    mut send: SendStream,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Arc<AtomicUsize>,
    wake: Arc<Notify>,
) {
    while let Some(buf) = rx.recv().await {
        let n = buf.len();
        if send.write_all(&buf).await.is_err() {
            return;
        }
        pending.fetch_sub(n, Ordering::SeqCst);
        wake.notify_one();
    }
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_secs(3), send.stopped()).await;
}

struct Out {
    ctl: mpsc::UnboundedSender<Vec<u8>>,
    bulk: mpsc::UnboundedSender<Vec<u8>>,
    pending: Arc<AtomicUsize>,
}

impl Out {
    fn flush(&self, session: &mut Session) {
        for (s, tx) in [(Stream::Control, &self.ctl), (Stream::Bulk, &self.bulk)] {
            let out = session.take_output(s);
            if !out.is_empty() {
                self.pending.fetch_add(out.len(), Ordering::SeqCst);
                let _ = tx.send(out);
            }
        }
    }
}

/// Feeds peer events to the engine. Err: the peer misbehaved (close the session).
fn dispatch(shared: &PeerShared, id: u64, session: &mut Session, events: Vec<Event>) -> Result<bool, ()> {
    let mut app = false;
    let mut e = lock(&shared.engine);
    let current = shared.current.load(Ordering::SeqCst) == id;
    for ev in events {
        match ev {
            Event::Control { msg_type, body } if current && control_type::is_transfer(msg_type) => {
                app = true;
                e.on_control(msg_type, &body).map_err(|_| ())?;
            }
            Event::LeafHashes(b) if current => {
                app = true;
                e.on_leaf_hashes(&b).map_err(|_| ())?;
            }
            Event::Chunk(b) if current => {
                app = true;
                e.on_chunk(&b).map_err(|_| ())?;
            }
            Event::PeerClosing { .. } => {
                let _ = session.close(0);
            }
            _ => {}
        }
    }
    Ok(app)
}

/// Moves engine output into the session while the network queue has room. `None` once this
/// session no longer owns the engine.
fn pump(shared: &PeerShared, id: u64, session: &mut Session, out: &Out) -> Option<(Vec<qs_transfer::Notice>, bool)> {
    let mut e = lock(&shared.engine);
    if shared.current.load(Ordering::SeqCst) != id {
        return None;
    }
    let mut sent = false;
    while out.pending.load(Ordering::SeqCst) < HIGH_WATER && !session.is_closed() {
        let batch = e.poll(8);
        if batch.is_empty() {
            break;
        }
        sent = true;
        for o in batch {
            let r = match o {
                Outgoing::Control { msg_type, body } => session.send_control(msg_type, &body),
                Outgoing::LeafHashes(b) => session.send_leaf_hashes(&b),
                Outgoing::Chunk { body, pad } => session.send_chunk(&body, pad),
            };
            if r.is_err() {
                break;
            }
        }
        out.flush(session);
    }
    Some((e.take_notices(), sent))
}

#[allow(clippy::too_many_arguments)]
async fn run(
    inner: Arc<Inner>,
    peer: DeviceId,
    shared: Arc<PeerShared>,
    conn: &Connection,
    streams: Streams,
    mut session: Session,
    early: Vec<Event>,
    id: u64,
    wake: Arc<Notify>,
    mut stop: watch::Receiver<bool>,
    i_am_initiator: bool,
) {
    let Streams { ctl_send, ctl_recv, bulk_send, bulk_recv } = streams;
    let (in_tx, mut in_rx) = mpsc::unbounded_channel();
    tokio::spawn(reader(Stream::Control, ctl_recv, in_tx.clone()));
    tokio::spawn(reader(Stream::Bulk, bulk_recv, in_tx));
    let pending = Arc::new(AtomicUsize::new(0));
    let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
    let (bulk_tx, bulk_rx) = mpsc::unbounded_channel();
    let w1 = tokio::spawn(writer(ctl_send, ctl_rx, pending.clone(), wake.clone()));
    let w2 = tokio::spawn(writer(bulk_send, bulk_rx, pending.clone(), wake.clone()));
    let out = Out { ctl: ctl_tx, bulk: bulk_tx, pending };

    let started = Instant::now();
    let (mut last_app, mut last_rekey, mut last_ku) = (Instant::now(), Instant::now(), Instant::now());
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut events = early;
    let mut eofs = 0;
    let mut clean = true;
    loop {
        let shared2 = shared.clone();
        let evs = std::mem::take(&mut events);
        let (dispatched, pumped) = tokio::task::block_in_place(|| {
            let d = dispatch(&shared2, id, &mut session, evs);
            let p = if d.is_ok() { pump(&shared2, id, &mut session, &out) } else { None };
            (d, p)
        });
        match dispatched {
            Ok(true) => last_app = Instant::now(),
            Ok(false) => {}
            Err(()) => {
                let name = inner.peer_name(&peer);
                inner.log(
                    "security",
                    format!("Closed the session with \"{name}\": it kept sending records for unknown transfers."),
                );
                clean = false;
                break;
            }
        }
        match pumped {
            Some((notices, sent)) => {
                if sent {
                    last_app = Instant::now();
                }
                inner.handle_notices(&peer, notices);
            }
            None if !session.is_closed() => {
                // Replaced by a newer session: close this one in an orderly way.
                let _ = session.close(0);
            }
            None => {}
        }
        out.flush(&mut session);
        if session.is_closed() {
            break;
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    // First send what the engine has queued: a decline made just before the app
                    // stops would otherwise be lost, and the sender would wait for an answer
                    // that never comes.
                    let shared2 = shared.clone();
                    if let Some((notices, _)) =
                        tokio::task::block_in_place(|| pump(&shared2, id, &mut session, &out))
                    {
                        inner.handle_notices(&peer, notices);
                    }
                    let _ = session.close(0);
                }
            }
            m = in_rx.recv() => match m {
                Some(Input::Data(s, b)) => match session.feed(s, &b) {
                    Ok(ev) => events = ev,
                    Err(e) => {
                        let name = inner.peer_name(&peer);
                        inner.log("security", format!("Session with \"{name}\" failed: {e}"));
                        clean = false;
                        break;
                    }
                },
                Some(Input::Eof) => {
                    eofs += 1;
                    if eofs >= 2 && !session.is_closed() {
                        clean = false;
                        break;
                    }
                }
                Some(Input::Lost) | None => {
                    clean = false;
                    break;
                }
            },
            () = wake.notified() => {}
            _ = tick.tick() => {
                let now = Instant::now();
                if now.duration_since(started) > MAX_AGE || now.duration_since(last_app) > IDLE_CLOSE {
                    let _ = session.close(0);
                }
                if i_am_initiator && now.duration_since(last_rekey) > REKEY_EVERY {
                    match session.start_rekey() {
                        Ok(()) => last_rekey = now,
                        Err(e) if e.reason == Reason::RekeyNotReady => {}
                        Err(_) => last_rekey = now,
                    }
                }
                if now.duration_since(last_ku) > KEY_UPDATE_EVERY {
                    let _ = session.key_update(Stream::Control);
                    let _ = session.key_update(Stream::Bulk);
                    last_ku = now;
                }
            }
        }
    }
    out.flush(&mut session);
    drop(out);
    if clean {
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            let _ = w1.await;
            let _ = w2.await;
        })
        .await;
        conn.close(close_code::NORMAL.into(), b"");
    } else {
        conn.close(close_code::QSH_FAILED.into(), b"");
    }
    let name = inner.peer_name(&peer);
    inner.log("info", format!("Session with \"{name}\" ended."));
}
