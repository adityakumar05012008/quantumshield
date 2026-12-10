//! Pairing with an invitation over a direct QUIC connection (QS-DOC-03 §5.1, QS-DOC-05 §6).

use std::sync::Arc;
use std::time::Duration;

use qs_identity::{NewTrustRecord, PairingMethod, TrustRecord, hex};
use qs_net::quic::{Purpose, Streams, channel_binding, close_code, open_streams};
use qs_proto::identity::fingerprint_display;
use qs_proto::{
    Decision, Event, Initiator, InitiatorConfig, InvitationPayload, Limits, Pairing, PairingStatus, Responder,
    ResponderConfig, Session, Stream, Suite, Target,
};
use quinn::Connection;
use tokio::sync::oneshot;

use crate::CoreEvent;
use crate::service::{Inner, lock, now_s};
use crate::session::{drive_initiator, drive_responder};
use qs_net::invite::InviteAddress;

/// How long the users have to compare and confirm.
const DECISION_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

fn finished(inner: &Inner, pairing_id: u64, ok: bool, message: impl Into<String>) {
    let message = message.into();
    inner.log(if ok { "info" } else { "warning" }, format!("Pairing: {message}"));
    inner.emit(CoreEvent::PairingFinished { pairing_id, ok, message });
}

/// Joiner side: connect to the inviter, run QSH in `pairing_invite` mode, then the decision.
pub(crate) async fn join(inner: Arc<Inner>, payload: InvitationPayload, addr: InviteAddress, pairing_id: u64) {
    let mut conn = None;
    for a in &addr.addrs {
        if let Ok(Ok(c)) =
            tokio::time::timeout(Duration::from_secs(4), inner.node.connect(*a, Some(addr.cert_fp))).await
        {
            conn = Some(c);
            break;
        }
    }
    let Some(conn) = conn else {
        finished(
            &inner,
            pairing_id,
            false,
            "Could not reach the inviting device. Both devices must be on the same network, and the invitation must be current.",
        );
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
        decide(&inner, &conn, streams, session, early, pairing_id, Some(addr.cert_fp)).await
    }
    .await;
    report(&inner, &conn, pairing_id, result);
}

/// Inviter side: an incoming `pairing_invite` connection.
pub(crate) async fn accept_invite(inner: Arc<Inner>, conn: Connection, mut streams: Streams) {
    let from = conn.remote_address();
    let invitation = {
        let mut inv = lock(&inner.invitation);
        match inv.as_mut() {
            Some(st) if !st.busy => st.slot.for_attempt(now_s()).inspect(|_| st.busy = true),
            _ => None,
        }
    };
    let Some(invitation) = invitation else {
        inner.log("info", format!("Refused a pairing request from {from}: no invitation is open."));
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
        decide(&inner, &conn, streams, session, early, pairing_id, None).await
    }
    .await;
    let closed = {
        let mut inv = lock(&inner.invitation);
        let ok = result.as_ref().is_ok_and(|s| *s);
        if let Some(st) = inv.as_mut() {
            st.busy = false;
            if ok {
                st.slot.consume();
            } else {
                st.slot.record_failure();
            }
        }
        let dead = inv.as_ref().is_some_and(|st| st.slot.for_attempt(now_s()).is_none());
        if dead {
            *inv = None;
        }
        dead
    };
    if closed {
        inner.emit(CoreEvent::InvitationClosed);
    }
    if let Err(e) = &result {
        inner.log("security", format!("A pairing attempt from {from} failed: {e}"));
    }
    report(&inner, &conn, pairing_id, result);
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

/// Shows the peer to the user, exchanges decisions and stores the trust record.
/// Ok(true): paired. Ok(false): someone declined (already reported).
async fn decide(
    inner: &Arc<Inner>,
    conn: &Connection,
    mut streams: Streams,
    session: Session,
    early: Vec<Event>,
    pairing_id: u64,
    peer_cert: Option<[u8; 48]>,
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
        peer_name: peer.display_name().to_owned(),
        platform: crate::service::platform_name(peer.platform()).to_owned(),
        fingerprint: fingerprint_display(&peer.fingerprint()),
        device_id: hex(peer.device_id()),
        problem: problem.clone(),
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
    let name = peer.display_name().to_owned();
    match outcome? {
        PairingStatus::Approved => {
            let o = p.outcome().ok_or("pairing incomplete")?;
            let record = TrustRecord::new(NewTrustRecord {
                peer: o.peer.clone(),
                pinned_suite: o.pinned_suite,
                method: PairingMethod::Invite,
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
            inner.add_peer(o.peer, Some(conn.remote_address()), peer_cert);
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
