//! Session-mode connections between paired devices (QS-DOC-05 §3.2).
//!
//! The initiator seals a `DirectConnect` envelope under `K_dir(I→R)` that carries the QUIC
//! connection's exporter value. The responder opens it with each paired device's key, which
//! names the peer before QSH starts (QS-DOC-03 §6: QSH's `expected_peer`), and the exporter
//! value stops the envelope from being replayed on another connection. QSH then authenticates
//! both devices and pins their identities.
//!
//! The initiator tries every path it knows for the device at once, a new attempt every 250 ms
//! (QS-DOC-05 §3.6, RFC 8305), in the order of [`crate::paths`]: its addresses, then the line to
//! it (§12) and the coordination node's relay where the path policy allows them (§11). Each
//! attempt runs QSH up to
//! the initiator's last flight and holds it back: only the first attempt to get there sends it,
//! so the responder sees one session complete, and the others are closed as superseded.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use qs_identity::hex;
use qs_net::quic::{Purpose, Streams, channel_binding, close_code, open_streams, remote_address, superseded};
use qs_net::signal::{SignalBody, SignalPlaintext, check_fresh, k_dir};
use qs_proto::identity::DeviceId;
use qs_proto::{
    Event, Initiator, InitiatorConfig, Limits, Reason, Responder, ResponderConfig, Session, Status, Stream, Suite,
    Target,
};
use qs_transfer::Outgoing;
use qs_transfer::messages::control_type;
use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use zeroize::Zeroizing;

use crate::addr::link_local_scopes;
use crate::paths::{Known, Pair, order};
use crate::race::{ATTEMPT_DELAY, Race, first};
use crate::service::{Inner, PeerShared, RESUME_DELAY, RESUME_MIN_SESSION_MS, SessionMeta, lock};
use crate::{CoreEvent, PathPolicy};

/// Handshake time limit.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long direct paths have before the relay or the line is tried, unless it goes first
/// ([`crate::paths`]): a direct path that answers in this time is used instead.
const HEAD_START: Duration = Duration::from_secs(1);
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

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused => f.write_str("refused"),
            Self::Other(e) => f.write_str(e),
        }
    }
}

/// An attempt that ran QSH up to the initiator's last flight, which it holds back.
struct Ready {
    conn: Connection,
    streams: Streams,
    hs: Initiator,
    last: Vec<u8>,
}

/// The wait after `failures` failed attempts in a row: 5 s, 10 s, 20 s, 40 s, then once a minute.
pub(crate) fn backoff_ms(failures: u32) -> u64 {
    (5_000u64 << (failures.clamp(1, 5) - 1)).min(60_000)
}

/// Starts a connection to `peer` unless one is up or being made.
pub(crate) fn ensure_session(inner: Arc<Inner>, peer: DeviceId) {
    // No new sessions once the service is stopping.
    if *inner.shutdown.borrow() {
        return;
    }
    // The relay counts only where the policy allows it and this device holds its slot.
    let (relay_ok, my_nat) = {
        let st = lock(&inner.coord);
        (st.policy == PathPolicy::RelayAllowed && st.relay_link.is_some(), st.nat)
    };
    let (late, turned_up) = oneshot::channel();
    let (addrs, reflexive, proven, nat, relay, line, pin) = {
        let mut peers = lock(&inner.peers);
        let Some(slot) = peers.get_mut(&peer) else { return };
        if let Some(m) = &slot.session {
            m.wake.notify_one();
            return;
        }
        let relay = slot.relay_slot.filter(|_| relay_ok);
        let line = slot.line_up().map(|l| (l.addr, l.direct().is_some()));
        let no_path = slot.addrs.is_empty() && relay.is_none() && line.is_none();
        if slot.connecting || qs_net::now_ms() < slot.next_try_ms || no_path {
            return;
        }
        slot.connecting = true;
        slot.late = Some(late);
        (slot.addrs.clone(), slot.reflexive.clone(), slot.proven, slot.nat, relay, line, slot.cert_fp)
    };
    // F9: tell the device first, through the coordination node if one is in use, so that it
    // accepts this connection from the internet and connects back at the same time.
    crate::coord::signal(&inner, peer);
    tokio::spawn(async move {
        let known = Known { addrs: &addrs, reflexive: &reflexive, proven, nat, relay, line };
        let pairs = order(&known, my_nat, &link_local_scopes(), inner.node.is_ipv6());
        let r = connect(inner.clone(), peer, pairs, turned_up, pin).await;
        let (failures, retry) = {
            let mut peers = lock(&inner.peers);
            let Some(s) = peers.get_mut(&peer) else { return };
            s.connecting = false;
            s.late = None;
            let again = std::mem::take(&mut s.again);
            if r.is_err() {
                // Back off, unless a reason to try at once came during the attempt
                // (`PeerSlot::try_now`, QS-DOC-05 §3.6).
                s.failures = s.failures.saturating_add(1);
                s.next_try_ms = if again { 0 } else { qs_net::now_ms() + backoff_ms(s.failures) };
            }
            (s.failures, again && r.is_err() && s.should_connect(qs_net::now_ms()))
        };
        if let Err(e) = r {
            // Log the first failure of a run, then once every ten attempts.
            if failures % 10 == 1 {
                let name = inner.peer_name(&peer);
                inner.log("warning", format!("Could not reach \"{name}\": {e}"));
            }
        }
        if retry {
            ensure_session(inner, peer);
        }
    });
}

/// Connects to `peer`, trying `pairs` in parallel, and `late` if it comes before that has failed;
/// the first attempt to complete QSH becomes the session.
async fn connect(
    inner: Arc<Inner>,
    peer: DeviceId,
    pairs: Vec<Pair>,
    late: oneshot::Receiver<Pair>,
    pin: Option<[u8; 48]>,
) -> Result<(), String> {
    if pairs.is_empty() {
        return Err("no address this device can use is known for it".into());
    }
    let (keys, tag) = {
        let install = lock(&inner.install);
        let r = install.trust().get(&peer).ok_or("not paired")?;
        let mut keys = vec![Zeroizing::new(*r.k_sig())];
        if let Some(p) = r.k_sig_prev() {
            keys.push(Zeroizing::new(*p));
        }
        (Arc::new(keys), r.mailboxes().first().copied().unwrap_or([0; 32]))
    };
    let race = Arc::new(Race::default());
    // The attempts' envelopes can reach the device in any order. Their counters come from one
    // block (at most 8 addresses, the relay, the line and the late one, × 2 keys), which its
    // 64-message replay window accepts in any order; counters read from the clock would not be
    // (QS-DOC-05 §3.6).
    let per = keys.len() as u64;
    let block = inner.counter.reserve((pairs.len() as u64 + 1) * per);
    let mut started = 0;
    let began = Instant::now();
    let each = |pair| {
        let counters = block + started * per;
        let wait = match pair {
            _ if started == 0 => Duration::ZERO,
            Pair::Direct(_) => Duration::ZERO,
            // Known to work, unlike the others: it need not wait for all of them.
            Pair::Line(_) => HEAD_START.saturating_sub(began.elapsed()),
            Pair::Relay(_) => HEAD_START,
        };
        started += 1;
        let (inner, keys, race) = (inner.clone(), keys.clone(), race.clone());
        async move {
            tokio::time::sleep(wait).await;
            attempt_pair(&inner, peer, pair, pin, &keys, &tag, &race, counters).await
        }
    };
    // With the certificate pinned, a refusal comes from the device itself: it does not know this
    // one, whichever path it is reached by. Without a pin, it may be another device that now has
    // one of the old addresses.
    let stop = |e: &ConnectError| pin.is_some() && matches!(e, ConnectError::Refused);
    let late = async { late.await.ok() };
    let won = first(pairs, late, ATTEMPT_DELAY, each, stop, |r: &Ready| race.decide(Some(&r.conn))).await;
    let Ready { conn, mut streams, hs, last } = match won {
        Ok(r) => r,
        Err(errors) => {
            race.decide(None);
            return Err(describe(&errors));
        }
    };
    let finished = match streams.ctl_send.write_all(&last).await {
        Ok(()) => hs.finish().map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    match finished {
        Ok((session, early)) => {
            // A direct address that worked is tried first next time.
            let to = remote_address(&conn);
            if !qs_net::relay::is_virtual(to)
                && let Some(s) = lock(&inner.peers).get_mut(&peer)
            {
                s.learn(to);
                s.proven = Some(to);
            }
            established(inner.clone(), peer, conn, streams, session, early, inner.me).await;
            Ok(())
        }
        Err(e) => {
            conn.close(close_code::QSH_FAILED.into(), b"");
            Err(e)
        }
    }
}

/// Why no attempt worked, for the log.
fn describe(errors: &[(Pair, ConnectError)]) -> String {
    if errors.iter().any(|(_, e)| matches!(e, ConnectError::Refused)) {
        return "the device did not recognise this one (is it still paired?)".into();
    }
    let each: Vec<String> = errors.iter().map(|(a, e)| format!("{a} ({e})")).collect();
    format!("tried {}", each.join(", "))
}

/// One pair. Over the line: with the certificate the device named there. Through the relay: open
/// a channel to the device's slot first, and close it again unless the attempt becomes the
/// session.
#[allow(clippy::too_many_arguments)]
async fn attempt_pair(
    inner: &Arc<Inner>,
    peer: DeviceId,
    pair: Pair,
    pin: Option<[u8; 48]>,
    keys: &[Zeroizing<[u8; 32]>],
    tag: &[u8; 32],
    race: &Race,
    counters: u64,
) -> Result<Ready, ConnectError> {
    // The device may have connected to this one in the meantime, directly: then a relay or the
    // line is not needed.
    let up = || lock(&inner.peers).get(&peer).is_some_and(|s| s.session.is_some());
    match pair {
        Pair::Direct(addr) => attempt(inner, peer, addr, pin, keys, tag, race, counters).await,
        Pair::Line(addr) => {
            if up() {
                return Err(ConnectError::Other("a session is up already".into()));
            }
            let pin = lock(&inner.peers)
                .get(&peer)
                .and_then(|s| s.line_up())
                .filter(|l| l.addr == addr)
                .map(|l| l.cert_fp)
                .ok_or_else(|| ConnectError::Other("it broke off".into()))?;
            attempt(inner, peer, addr, Some(pin), keys, tag, race, counters).await
        }
        Pair::Relay(slot) => {
            if up() {
                return Err(ConnectError::Other("a session is up already".into()));
            }
            let addr = crate::coord::open_channel(inner, slot).await.map_err(ConnectError::Other)?;
            let r = attempt(inner, peer, addr, pin, keys, tag, race, counters).await;
            match &r {
                Ok(ready) => crate::coord::close_channel_when_closed(inner, &ready.conn),
                Err(_) => crate::coord::close_channel(inner, addr),
            }
            r
        }
    }
}

/// One address: with the current signaling key, then with the previous one if the device did
/// not recognise the first. Envelope counters: `counters`, then `counters + 1`.
#[allow(clippy::too_many_arguments)]
async fn attempt(
    inner: &Arc<Inner>,
    peer: DeviceId,
    addr: SocketAddr,
    pin: Option<[u8; 48]>,
    keys: &[Zeroizing<[u8; 32]>],
    tag: &[u8; 32],
    race: &Race,
    counters: u64,
) -> Result<Ready, ConnectError> {
    let mut result = Err(ConnectError::Refused);
    for (counter, key) in (counters..).zip(keys) {
        result = attempt_with(inner, peer, addr, pin, key, tag, race, counter).await;
        if !matches!(result, Err(ConnectError::Refused)) {
            break;
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn attempt_with(
    inner: &Arc<Inner>,
    peer: DeviceId,
    addr: SocketAddr,
    pin: Option<[u8; 48]>,
    k_sig: &[u8; 32],
    tag: &[u8; 32],
    race: &Race,
    counter: u64,
) -> Result<Ready, ConnectError> {
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, inner.node.connect(addr, pin))
        .await
        .map_err(|_| ConnectError::Other("no answer".into()))?
        .map_err(|e| ConnectError::Other(e.to_string()))?;
    if !race.register(&conn) {
        return Err(ConnectError::Other("another address answered first".into()));
    }
    match handshake(inner, peer, &conn, k_sig, tag, counter).await {
        Ok((streams, hs, last)) => Ok(Ready { conn, streams, hs, last }),
        Err(e) => {
            let refused = matches!(
                conn.close_reason(),
                Some(quinn::ConnectionError::ApplicationClosed(ref a)) if a.error_code == close_code::UNKNOWN_PEER.into()
            );
            conn.close(close_code::QSH_FAILED.into(), b"");
            Err(if refused { ConnectError::Refused } else { ConnectError::Other(e) })
        }
    }
}

/// The preamble and QSH over `conn`, up to the initiator's last flight.
async fn handshake(
    inner: &Arc<Inner>,
    peer: DeviceId,
    conn: &Connection,
    k_sig: &[u8; 32],
    tag: &[u8; 32],
    counter: u64,
) -> Result<(Streams, Initiator, Vec<u8>), String> {
    let cb = channel_binding(conn).map_err(|e| e.to_string())?;
    let pt = SignalPlaintext {
        sender: inner.me,
        counter,
        timestamp_ms: qs_net::now_ms(),
        body: SignalBody::DirectConnect { channel_binding: cb },
    };
    let env = k_dir(k_sig, &inner.me, &peer).and_then(|k| k.seal(tag, &pt)).map_err(|e| e.to_string())?;
    let mut streams = open_streams(conn, &Purpose::Session(env)).await.map_err(|e| e.to_string())?;
    let trusted = lock(&inner.install).trust().trusted_peer(&peer).filter(|p| !p.revoked);
    let trusted = trusted.ok_or_else(|| "not paired".to_owned())?;
    let cfg = InitiatorConfig {
        identity: inner.identity.clone(),
        target: Target::Session(trusted),
        channel_binding: cb,
        limits: Limits::default(),
    };
    let hs = Initiator::start(cfg).map_err(|e| e.to_string())?;
    let (hs, last) = tokio::time::timeout(HANDSHAKE_TIMEOUT, drive_initiator_held(hs, &mut streams))
        .await
        .map_err(|_| "handshake timed out".to_owned())??;
    Ok((streams, hs, last))
}

/// Server side of a session-mode connection.
pub(crate) async fn accept(inner: Arc<Inner>, conn: Connection, mut streams: Streams, env: Vec<u8>) {
    let from = remote_address(&conn);
    let Ok(cb) = channel_binding(&conn) else {
        conn.close(close_code::PROTOCOL.into(), b"");
        return;
    };
    let Some((peer, under_prev)) = identify(&inner, &env, &cb) else {
        let from = crate::line::place(from);
        inner.alert(format!("Refused a connection from {from}: it is not from a paired device."));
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
            if !qs_net::relay::is_virtual(from)
                && let Some(s) = lock(&inner.peers).get_mut(&peer)
            {
                s.learn(from);
            }
            established(inner.clone(), peer, conn, streams, session, early, peer).await;
        }
        // The other device reached this one at another address first.
        Ok(Err(_)) if superseded(&conn) => {}
        Ok(Err(e)) => {
            let name = inner.peer_name(&peer);
            inner.alert(format!("Session handshake with \"{name}\" failed: {e}"));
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
        if !lock(&inner.session_replay).entry(peer).or_default().accept(pt.counter) {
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

pub(crate) async fn drive_initiator(hs: Initiator, s: &mut Streams) -> Result<(Session, Vec<Event>), String> {
    let (hs, last) = drive_initiator_held(hs, s).await?;
    s.ctl_send.write_all(&last).await.map_err(|e| e.to_string())?;
    hs.finish().map_err(|e| e.to_string())
}

/// Runs the initiator's side of QSH until it is complete, without sending its last flight: the
/// responder completes when that flight arrives, so it is sent only by the attempt kept.
async fn drive_initiator_held(mut hs: Initiator, s: &mut Streams) -> Result<(Initiator, Vec<u8>), String> {
    s.ctl_send.write_all(&hs.take_output()).await.map_err(|e| e.to_string())?;
    loop {
        let data = read_some(&mut s.ctl_recv).await?;
        let status = hs.feed(&data).map_err(|e| e.to_string())?;
        let out = hs.take_output();
        if status == Status::Complete {
            return Ok((hs, out));
        }
        if !out.is_empty() {
            s.ctl_send.write_all(&out).await.map_err(|e| e.to_string())?;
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
            // Simultaneous connections: both sides keep the same one. A new connection from the
            // same initiator replaces a stale one. Otherwise a direct one is kept over one on
            // the line, and that over one through the node's relay; between two of a kind, the
            // one opened by the lower device ID.
            let rank = |c: &Connection| match c.remote_address() {
                a if !qs_net::relay::is_virtual(a) => 0,
                a if qs_net::relay::line_of(a).is_some() => 1,
                _ => 2,
            };
            let keep_new = if old.initiator == initiator {
                true
            } else {
                (rank(&conn), initiator) < (rank(&old.conn), old.initiator)
            };
            if !keep_new {
                drop(peers);
                conn.close(close_code::DUPLICATE.into(), b"");
                return;
            }
            let _ = old.stop.send(true);
        }
        slot.session = Some(SessionMeta { id, initiator, stop: stop_tx, wake: wake.clone(), conn: conn.clone() });
        slot.was_online = true;
        slot.want = false;
        slot.failures = 0;
        slot.next_try_ms = 0;
        slot.shared.clone()
    };
    let started = qs_net::now_ms();
    {
        let mut e = lock(&shared.engine);
        shared.current.store(id, Ordering::SeqCst);
        e.session_ended();
        e.session_started();
    }
    let name = inner.peer_name(&peer);
    let path = remote_address(&conn);
    let via = if qs_net::relay::line_of(path).is_some() {
        let direct = lock(&inner.peers).get(&peer).and_then(|s| s.line_up()?.direct());
        match direct {
            Some(a) => format!("over the internet, direct to {a}"),
            None => "over the internet, through a public relay for now, which cannot read it".to_owned(),
        }
    } else if qs_net::relay::is_virtual(path) {
        "through the coordination node's relay, which cannot read it".to_owned()
    } else {
        format!("direct to {path}")
    };
    inner.log(
        "info",
        format!(
            "Secure session {} with \"{name}\" ({}), {via}.",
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
    // Read before the transfers are marked as waiting.
    let running = inner.sending_to(&peer);
    let ended = {
        let mut peers = lock(&inner.peers);
        match peers.get_mut(&peer) {
            Some(s) if s.session.as_ref().is_some_and(|m| m.id == id) => {
                s.session = None;
                let now = qs_net::now_ms();
                s.last_session_end_ms = now;
                // A transfer to the device was cut off on a session that had held up: connect
                // again soon (QS-DOC-05 §3.6). Otherwise the re-offer rule decides.
                let resume = running && now.saturating_sub(started) >= RESUME_MIN_SESSION_MS;
                s.want |= resume;
                Some(resume)
            }
            // Replaced by a newer session, or the device was revoked.
            _ => None,
        }
    };
    if let Some(resume) = ended {
        inner.transfers_interrupted(&peer);
        if resume {
            let inner = inner.clone();
            tokio::spawn(async move {
                tokio::time::sleep(RESUME_DELAY).await;
                let due = lock(&inner.peers).get(&peer).is_some_and(|s| s.should_connect(qs_net::now_ms()));
                if due {
                    ensure_session(inner, peer);
                }
            });
        }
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
    let mut path = remote_address(conn);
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
            // Here too: accepting an offer and saving the history touch the disk.
            let p = p.map(|(notices, sent)| {
                inner.handle_notices(&peer, notices);
                sent
            });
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
            Some(true) => last_app = Instant::now(),
            Some(false) => {}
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
                        inner.alert(format!("Session with \"{name}\" failed: {e}"));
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
                let now_path = remote_address(conn);
                if qs_net::relay::is_virtual(now_path) {
                    // The relay channel closed, the connection to the node ended, or the line is
                    // gone: so is the path, and waiting for QUIC's idle timeout would only delay
                    // the next one. Under strict mode such a session must not carry on either.
                    if !inner.node.relay().is_open(now_path) {
                        clean = false;
                        break;
                    }
                    if lock(&inner.coord).policy == PathPolicy::DirectOnly {
                        let _ = session.close(0);
                    }
                } else if now_path != path {
                    path = now_path;
                    moved(&inner, &peer, now_path);
                }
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

/// QUIC moved the session to another address of the other device (connection migration,
/// RFC 9000 §9): its network or its address changed.
fn moved(inner: &Arc<Inner>, peer: &DeviceId, to: SocketAddr) {
    if let Some(s) = lock(&inner.peers).get_mut(peer) {
        s.learn(to);
    }
    let name = inner.peer_name(peer);
    inner.log("info", format!("The session with \"{name}\" moved to {to}."));
    inner.emit(CoreEvent::PeersChanged);
}

#[cfg(test)]
mod tests {
    use super::backoff_ms;

    #[test]
    fn failed_attempts_back_off_to_once_a_minute() {
        let waits: Vec<u64> = (1..=7).map(backoff_ms).collect();
        assert_eq!(waits, [5_000, 10_000, 20_000, 40_000, 60_000, 60_000, 60_000]);
        assert_eq!(backoff_ms(u32::MAX), 60_000);
    }
}
