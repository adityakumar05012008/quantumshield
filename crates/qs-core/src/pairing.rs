//! Pairing (QS-DOC-05 §6): with an invitation (QS-DOC-03 §5.1), over a direct QUIC connection or,
//! between devices on different networks, over a line derived from the invitation (QS-DOC-05
//! §12.4); or by address with fingerprint comparison only (§5.2; on a local network the address
//! stands in for the lookup code until the rendezvous server exists).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use qs_identity::{NewTrustRecord, PairingMethod, TrustRecord, hex};
use qs_net::quic::{Purpose, Streams, channel_binding, close_code, open_streams, remote_address};
use qs_proto::identity::fingerprint_display;
use qs_proto::{
    Decision, Event, Initiator, InitiatorConfig, Invitation, InvitationPayload, Limits, Pairing, PairingStatus,
    Responder, ResponderConfig, Session, Stream, Suite, Target,
};
use quinn::Connection;
use tokio::sync::oneshot;

use crate::CoreEvent;
use crate::addr::{attempt_order, link_local_scopes};
use crate::line::{Visit, place};
use crate::race::{ATTEMPT_DELAY, Race, first};
use crate::service::{Inner, InviteState, MANUAL_MAX_FAILURES, ManualState, lock, now_s};
use crate::session::{drive_initiator, drive_responder};
use qs_net::invite::InviteAddress;

/// How long the users have to compare and confirm.
const DECISION_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long one address may take to answer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// The invitation's addresses have this long before the line to the inviting device is tried.
const HEAD_START: Duration = Duration::from_secs(1);
/// How long connecting over that line may take, which can start out through a distant relay.
const LINE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn finished(inner: &Inner, pairing_id: u64, ok: bool, message: impl Into<String>) {
    let message = message.into();
    // Pairing outcomes belong in the security log (QS-DOC-03 §14).
    inner.log("security", format!("Pairing: {message}"));
    inner.emit(CoreEvent::PairingFinished { pairing_id, ok, message });
}

/// Joiner side: connect to the inviter, run QSH in `pairing_invite` mode, then the decision.
pub(crate) async fn join(inner: Arc<Inner>, payload: InvitationPayload, addr: InviteAddress, pairing_id: u64) {
    let Some((conn, visit)) = reach_inviter(&inner, &payload, &addr).await else {
        let why = if crate::line::relays(&inner).is_some() {
            "Could not reach the inviting device. Check that both devices are connected to the internet or on the same \
             network, that QuantumShield is open on both, and that the invitation is the newest one."
        } else {
            "Could not reach the inviting device. Both devices must be on the same network, as finding devices over the \
             internet is off here, and the invitation must be current."
        };
        finished(&inner, pairing_id, false, why);
        return;
    };
    let result = async {
        let cb = channel_binding(&conn).map_err(|e| e.to_string())?;
        let mut streams = open_streams(&conn, &Purpose::PairingInvite).await.map_err(|e| e.to_string())?;
        let cfg = InitiatorConfig {
            identity: inner.identity.clone(),
            target: Target::PairingInvite { inviter: payload.inviter, invitation: payload.invitation },
            channel_binding: cb,
            limits: Limits::default(),
        };
        let hs = Initiator::start(cfg).map_err(|e| e.to_string())?;
        let (session, early) = tokio::time::timeout(HANDSHAKE_TIMEOUT, drive_initiator(hs, &mut streams))
            .await
            .map_err(|_| "the handshake timed out".to_owned())??;
        let known = Known { addrs: &addr.addrs, cert_fp: Some(addr.cert_fp) };
        decide(&inner, &conn, streams, session, early, pairing_id, known, PairingMethod::Invite).await
    }
    .await;
    report(&inner, &conn, pairing_id, result);
    if let Some(v) = visit {
        v.close().await;
    }
}

/// Connects to the inviting device: at the addresses in the invitation, and over the line that
/// both devices derive from it (QS-DOC-05 §12.4), whichever works first. The line, if it was
/// used, must stay until the pairing is over.
async fn reach_inviter(
    inner: &Arc<Inner>,
    payload: &InvitationPayload,
    addr: &InviteAddress,
) -> Option<(Connection, Option<Visit>)> {
    let direct = async { reach(inner, &addr.addrs, Some(addr.cert_fp)).await.map(|c| (c, None)) };
    let line = async {
        let relays = crate::line::relays(inner)?;
        let seeds = payload.invitation.line_seeds().ok()?;
        if !addr.addrs.is_empty() {
            tokio::time::sleep(HEAD_START).await;
        }
        let visit = crate::line::visit(inner, &seeds, &relays).await?;
        let connecting = inner.node.connect(visit.addr, Some(addr.cert_fp));
        let conn = tokio::time::timeout(LINE_CONNECT_TIMEOUT, connecting).await.ok()?.ok()?;
        Some((conn, Some(visit)))
    };
    tokio::pin!(direct, line);
    tokio::select! {
        r = &mut direct => if r.is_some() { r } else { line.await },
        r = &mut line => if r.is_some() { r } else { direct.await },
    }
}

/// Manual pairing, joiner side: connect to an address the user typed and run QSH in
/// `pairing_manual` mode. Nothing about the other device is known in advance; the users'
/// fingerprint comparison is the only check.
pub(crate) async fn join_manual(inner: Arc<Inner>, addrs: Vec<SocketAddr>, pairing_id: u64) {
    let Some(conn) = reach(&inner, &addrs, None).await else {
        finished(
            &inner,
            pairing_id,
            false,
            "Could not reach that address. Check it on the other device (This device → Reachable at), and that both are on the same network.",
        );
        return;
    };
    let result = async {
        let cb = channel_binding(&conn).map_err(|e| e.to_string())?;
        let mut streams = open_streams(&conn, &Purpose::PairingManual).await.map_err(|e| e.to_string())?;
        let cfg = InitiatorConfig {
            identity: inner.identity.clone(),
            target: Target::PairingManual,
            channel_binding: cb,
            limits: Limits::default(),
        };
        let hs = Initiator::start(cfg).map_err(|e| e.to_string())?;
        let (session, early) = tokio::time::timeout(HANDSHAKE_TIMEOUT, drive_initiator(hs, &mut streams))
            .await
            .map_err(|_| "the handshake timed out".to_owned())??;
        let known = Known { addrs: &addrs, cert_fp: None };
        decide(&inner, &conn, streams, session, early, pairing_id, known, PairingMethod::Manual).await
    }
    .await;
    report(&inner, &conn, pairing_id, result);
}

/// Connects to whichever of `addrs` answers first, trying them in parallel (QS-DOC-05 §3.6);
/// the connections to the others are closed as superseded before any pairing starts on them.
async fn reach(inner: &Arc<Inner>, addrs: &[SocketAddr], pin: Option<[u8; 48]>) -> Option<Connection> {
    let addrs = attempt_order(addrs, &link_local_scopes(), inner.node.is_ipv6());
    let race = Arc::new(Race::default());
    let each = |a| {
        let (inner, race) = (inner.clone(), race.clone());
        async move {
            let conn = tokio::time::timeout(CONNECT_TIMEOUT, inner.node.connect(a, pin))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            if race.register(&conn) { Ok(conn) } else { Err(()) }
        }
    };
    let won =
        first(addrs, std::future::pending(), ATTEMPT_DELAY, each, |()| false, |c: &Connection| race.decide(Some(c)))
            .await;
    if won.is_err() {
        race.decide(None);
    }
    won.ok()
}

/// Manual pairing, the side that opened its window: an incoming `pairing_manual` connection.
pub(crate) async fn accept_manual(inner: Arc<Inner>, conn: Connection, mut streams: Streams) {
    let from = remote_address(&conn);
    let window = begin_manual_attempt(&mut lock(&inner.manual), now_s());
    let Some(window) = window else {
        inner.alert(format!("Refused a pairing request from {from}: pairing by address is not open."));
        conn.close(close_code::NOT_ACCEPTING.into(), b"");
        return;
    };
    let pairing_id = inner.next_id();
    let result = async {
        let cb = channel_binding(&conn).map_err(|e| e.to_string())?;
        let cfg = ResponderConfig {
            identity: inner.identity.clone(),
            channel_binding: cb,
            enabled_suites: Suite::ALL.to_vec(),
            expected_peer: None,
            invitation: None,
            manual_pairing_open: true,
            limits: Limits::default(),
        };
        let (session, early) =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, drive_responder(Responder::new(cfg), &mut streams))
                .await
                .map_err(|_| "the handshake timed out".to_owned())??;
        let known = Known { addrs: &[], cert_fp: None };
        decide(&inner, &conn, streams, session, early, pairing_id, known, PairingMethod::Manual).await
    }
    .await;
    let ok = result.as_ref().is_ok_and(|s| *s);
    let closed = end_manual_attempt(&mut lock(&inner.manual), window, ok);
    if closed {
        inner.emit(CoreEvent::ManualPairingClosed);
    }
    if let Err(e) = &result {
        inner.log("security", format!("A pairing attempt from {from} failed: {e}"));
    }
    report(&inner, &conn, pairing_id, result);
}

/// Inviter side: an incoming `pairing_invite` connection.
pub(crate) async fn accept_invite(inner: Arc<Inner>, conn: Connection, mut streams: Streams) {
    let from = remote_address(&conn);
    let taken = begin_invite_attempt(&mut lock(&inner.invitation), now_s());
    let Some((invite_id, invitation)) = taken else {
        inner.alert(format!("Refused a pairing request from {}: no invitation is open.", place(from)));
        conn.close(close_code::NOT_ACCEPTING.into(), b"");
        return;
    };
    let pairing_id = inner.next_id();
    let result = async {
        let cb = channel_binding(&conn).map_err(|e| e.to_string())?;
        let cfg = ResponderConfig {
            identity: inner.identity.clone(),
            channel_binding: cb,
            enabled_suites: Suite::ALL.to_vec(),
            expected_peer: None,
            invitation: Some(invitation),
            manual_pairing_open: false,
            limits: Limits::default(),
        };
        let (session, early) =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, drive_responder(Responder::new(cfg), &mut streams))
                .await
                .map_err(|_| "the handshake timed out".to_owned())??;
        let known = Known { addrs: &[], cert_fp: None };
        decide(&inner, &conn, streams, session, early, pairing_id, known, PairingMethod::Invite).await
    }
    .await;
    let ok = result.as_ref().is_ok_and(|s| *s);
    let closed = end_invite_attempt(&mut lock(&inner.invitation), invite_id, ok, now_s());
    if closed {
        inner.emit(CoreEvent::InvitationClosed);
    }
    if let Err(e) = &result {
        inner.log("security", format!("A pairing attempt from {} failed: {e}", place(from)));
    }
    report(&inner, &conn, pairing_id, result);
}

/// Starts an attempt under the open invitation, if there is one, it can still be used, and no
/// other attempt is running. Returns the invitation's ID and the attempt's handle.
pub(crate) fn begin_invite_attempt(inv: &mut Option<InviteState>, now: u64) -> Option<(u64, Invitation)> {
    let st = inv.as_mut().filter(|st| !st.busy)?;
    let invitation = st.slot.for_attempt(now)?;
    st.busy = true;
    Some((st.id, invitation))
}

/// Ends an attempt begun under invitation `id`: a pairing uses the invitation up, a failure
/// counts against it, and an invitation that can take no more attempts is removed (returns
/// `true`). An invitation created while the attempt ran has another ID and is left alone.
/// Without that check, a pairing that ended just after the user created a new invitation used
/// up the new one, and the next device to join was refused.
pub(crate) fn end_invite_attempt(inv: &mut Option<InviteState>, id: u64, ok: bool, now: u64) -> bool {
    let Some(st) = inv.as_mut().filter(|st| st.id == id) else { return false };
    st.busy = false;
    if ok {
        st.slot.consume();
    } else {
        st.slot.record_failure();
    }
    let dead = st.slot.for_attempt(now).is_none();
    if dead {
        *inv = None;
    }
    dead
}

/// Starts an attempt in the open window for pairing by address, if it is open and free.
/// Returns the window's ID.
pub(crate) fn begin_manual_attempt(m: &mut Option<ManualState>, now: u64) -> Option<u64> {
    let st = m.as_mut().filter(|st| !st.busy && now < st.until)?;
    st.busy = true;
    Some(st.id)
}

/// Ends an attempt begun in window `id`. One device per window: a pairing closes it, and so do
/// [`MANUAL_MAX_FAILURES`] attempts that fail (returns `true`). A window opened while the
/// attempt ran is left alone, as in [`end_invite_attempt`].
pub(crate) fn end_manual_attempt(m: &mut Option<ManualState>, id: u64, ok: bool) -> bool {
    let Some(st) = m.as_mut().filter(|st| st.id == id) else { return false };
    st.busy = false;
    st.failures = st.failures.saturating_add(u32::from(!ok));
    let dead = ok || st.failures >= MANUAL_MAX_FAILURES;
    if dead {
        *m = None;
    }
    dead
}

fn report(inner: &Inner, conn: &Connection, pairing_id: u64, result: Result<bool, String>) {
    match result {
        Ok(true) => {}
        Ok(false) => {}
        Err(e) => {
            let e = match ended_by(conn) {
                Some(why) => format!("{e} ({why})"),
                None => e,
            };
            conn.close(close_code::QSH_FAILED.into(), b"");
            finished(inner, pairing_id, false, format!("Pairing failed: {e}"));
        }
    }
}

/// How the connection ended, when the other device or the network ended it.
fn ended_by(conn: &Connection) -> Option<String> {
    use quinn::ConnectionError as E;
    Some(match conn.close_reason()? {
        E::ApplicationClosed(a) => {
            let code = a.error_code.into_inner();
            match u32::try_from(code) {
                Ok(close_code::NORMAL) => "the other device closed the connection normally".to_owned(),
                Ok(close_code::QSH_FAILED) => "the other device stopped: its security check failed".to_owned(),
                Ok(close_code::NOT_ACCEPTING) => "the other device is not accepting pairing now".to_owned(),
                _ => format!("the other device closed the connection with code {code:#x}"),
            }
        }
        E::TimedOut => "the connection timed out".to_owned(),
        E::Reset => "the other device reset the connection".to_owned(),
        E::LocallyClosed => return None,
        other => other.to_string(),
    })
}

async fn write(streams: &mut Streams, p: &mut Pairing) -> Result<(), String> {
    for (s, send) in [(Stream::Control, &mut streams.ctl_send), (Stream::Bulk, &mut streams.bulk_send)] {
        let out = p.take_output(s);
        if !out.is_empty() {
            send.write_all(&out).await.map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// What the joining side knew about the other device before pairing: the addresses it was given
/// (besides the one that answered) and its certificate.
struct Known<'a> {
    addrs: &'a [SocketAddr],
    cert_fp: Option<[u8; 48]>,
}

/// Shows the peer to the user, exchanges decisions and stores the trust record.
/// Ok(true): paired. Ok(false): someone declined (already reported).
#[allow(clippy::too_many_arguments)]
async fn decide(
    inner: &Arc<Inner>,
    conn: &Connection,
    mut streams: Streams,
    session: Session,
    early: Vec<Event>,
    pairing_id: u64,
    known: Known<'_>,
    method: PairingMethod,
) -> Result<bool, String> {
    let mut p = Pairing::new(session, inner.identity.doc()).map_err(|e| e.to_string())?;
    // The other device may decide as soon as its side of the handshake completes, so its
    // decision can arrive in the same read as its last handshake message.
    p.feed_early(early).map_err(|e| e.to_string())?;
    let peer = p.peer().clone();
    if inner.install_has(peer.device_id()) {
        return Err("this device is already paired with that one".into());
    }
    let problem = p.pinned_suite().err().map(|e| match e {
        qs_proto::suite::PinError::HighRequiresMlDsa87 => {
            "The other device must also use the High profile to pair with this one.".to_owned()
        }
        qs_proto::suite::PinError::Unsupported => "The two devices have no security suite in common.".to_owned(),
    });
    let (tx, mut rx) = oneshot::channel();
    lock(&inner.pairings).insert(pairing_id, tx);
    inner.emit(CoreEvent::PairingConfirm {
        pairing_id,
        peer_name: crate::service::shown(peer.display_name()),
        platform: crate::service::platform_name(peer.platform()).to_owned(),
        fingerprint: fingerprint_display(&peer.fingerprint()),
        device_id: hex(peer.device_id()),
        problem: problem.clone(),
        manual: method == PairingMethod::Manual,
    });
    let deadline = tokio::time::sleep(DECISION_TIMEOUT);
    tokio::pin!(deadline);
    let (mut decided, mut ctl_eof, mut bulk_eof) = (false, false, false);
    let outcome: Result<PairingStatus, String> = loop {
        write(&mut streams, &mut p).await?;
        if p.is_closed() {
            break Ok(p.status());
        }
        tokio::select! {
            d = &mut rx, if !decided => {
                decided = true;
                let approve = d.unwrap_or(false) && problem.is_none();
                let mailbox = qs_crypto::rand::array::<32>().map_err(|e| e.to_string())?;
                // Approving means the user compared every group of digits on both screens: the
                // apps ask for that before they allow it (required in manual mode).
                let decision = Decision { approve, fingerprints_compared: approve, same_owner: false, mailboxes: vec![mailbox] };
                p.decide(decision).map_err(|e| e.to_string())?;
            }
            r = streams.ctl_recv.read_chunk(1 << 16, true), if !ctl_eof => match r {
                Ok(Some(c)) => { p.feed(Stream::Control, &c.bytes).map_err(|e| e.to_string())?; }
                Ok(None) => ctl_eof = true,
                Err(e) => break Err(e.to_string()),
            },
            r = streams.bulk_recv.read_chunk(1 << 16, true), if !bulk_eof => match r {
                Ok(Some(c)) => { p.feed(Stream::Bulk, &c.bytes).map_err(|e| e.to_string())?; }
                Ok(None) => bulk_eof = true,
                Err(e) => break Err(e.to_string()),
            },
            () = &mut deadline => break Err("no decision within 5 minutes".into()),
        }
        if ctl_eof && bulk_eof && !p.is_closed() {
            break Err("the other device closed the connection".into());
        }
    };
    lock(&inner.pairings).remove(&pairing_id);
    let _ = streams.ctl_send.finish();
    let _ = streams.bulk_send.finish();
    let _ = tokio::time::timeout(Duration::from_secs(2), streams.ctl_send.stopped()).await;
    let name = crate::service::shown(peer.display_name());
    match outcome? {
        PairingStatus::Approved => {
            let o = p.outcome().ok_or("pairing incomplete")?;
            let record = TrustRecord::new(NewTrustRecord {
                peer: o.peer.clone(),
                pinned_suite: o.pinned_suite,
                method,
                paired_at: now_s(),
                same_owner: o.same_owner,
                mailboxes: o.peer_mailboxes,
                k_sig: o.k_sig,
            })
            .map_err(|e| e.to_string())?;
            {
                let mut install = lock(&inner.install);
                install.trust_mut().add(record).map_err(|e| e.to_string())?;
                install.save_trust().map_err(|e| e.to_string())?;
            }
            // The address that answered first, then the others it was given. An invitation's
            // line ends with the pairing, so its address is none to remember.
            let at = remote_address(conn);
            let mut addrs: Vec<SocketAddr> = (!qs_net::relay::is_virtual(at)).then_some(at).into_iter().collect();
            addrs.extend_from_slice(known.addrs);
            inner.add_peer(o.peer, &addrs, known.cert_fp);
            conn.close(close_code::NORMAL.into(), b"");
            finished(inner, pairing_id, true, format!("Paired with \"{name}\"."));
            Ok(true)
        }
        PairingStatus::Rejected { by_peer } => {
            conn.close(close_code::NORMAL.into(), b"");
            let who = if by_peer { format!("\"{name}\" declined.") } else { "Declined on this device.".to_owned() };
            finished(inner, pairing_id, false, who);
            Ok(false)
        }
        _ => Err("pairing incomplete".into()),
    }
}

impl Inner {
    fn install_has(&self, id: &qs_proto::identity::DeviceId) -> bool {
        lock(&self.install).trust().get(id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qs_proto::InvitationSlot;

    const NOW: u64 = 1_000_000;

    fn invitation(id: u64) -> Option<InviteState> {
        Some(InviteState { id, slot: InvitationSlot::new([7; 32], NOW).unwrap(), busy: false })
    }

    fn window(id: u64) -> Option<ManualState> {
        Some(ManualState { id, until: NOW + 600, busy: false, failures: 0 })
    }

    #[test]
    fn a_late_attempt_cannot_use_up_or_close_a_newer_invitation() {
        let mut inv = invitation(1);
        let (old, _) = begin_invite_attempt(&mut inv, NOW).unwrap();
        assert!(begin_invite_attempt(&mut inv, NOW).is_none(), "one attempt at a time");
        // The pairing has been reported to the user, who creates a new invitation before the
        // attempt's own bookkeeping has run.
        inv = invitation(2);
        assert!(!end_invite_attempt(&mut inv, old, true, NOW + 1));
        assert!(!end_invite_attempt(&mut inv, old, false, NOW + 1));
        let (new, _) = begin_invite_attempt(&mut inv, NOW + 1).expect("the new invitation is still open and free");
        assert_eq!(new, 2);
        assert!(end_invite_attempt(&mut inv, new, true, NOW + 2), "its own attempt uses it up");
        assert!(inv.is_none());
    }

    #[test]
    fn an_invitation_closes_after_three_failed_attempts_or_when_it_expires() {
        let mut inv = invitation(1);
        for n in 1..=3 {
            let (id, _) = begin_invite_attempt(&mut inv, NOW).unwrap();
            assert_eq!(end_invite_attempt(&mut inv, id, false, NOW), n == 3);
        }
        assert!(inv.is_none());
        let mut inv = invitation(2);
        let (id, _) = begin_invite_attempt(&mut inv, NOW).unwrap();
        assert!(end_invite_attempt(&mut inv, id, false, NOW + 10 * 60), "expired while the attempt ran");
        assert!(begin_invite_attempt(&mut invitation(3), NOW + 10 * 60).is_none());
    }

    #[test]
    fn a_late_attempt_cannot_close_a_newer_window() {
        let mut m = window(1);
        let old = begin_manual_attempt(&mut m, NOW).unwrap();
        assert!(begin_manual_attempt(&mut m, NOW).is_none(), "one attempt at a time");
        m = window(2);
        assert!(!end_manual_attempt(&mut m, old, true));
        let new = begin_manual_attempt(&mut m, NOW).expect("the new window is still open and free");
        assert!(end_manual_attempt(&mut m, new, true), "a pairing closes its own window");
        assert!(m.is_none());
        let mut m = window(3);
        for n in 1..=MANUAL_MAX_FAILURES {
            let id = begin_manual_attempt(&mut m, NOW).unwrap();
            assert_eq!(end_manual_attempt(&mut m, id, false), n == MANUAL_MAX_FAILURES);
        }
        assert!(begin_manual_attempt(&mut window(4), NOW + 600).is_none(), "closed when the time is up");
    }
}
