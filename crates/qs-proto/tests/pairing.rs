//! End-to-end pairing: invitation payload → pairing handshake → PairingDecision exchange.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

mod common;

use common::{device, handshake, initiator_cfg, responder_cfg, std_device};
use qs_crypto::sig::SigAlg;
use qs_proto::{
    Decision, Event, Initiator, InvitationPayload, InvitationSlot, LocalIdentity, Pairing, PairingStatus, Reason,
    Responder, Session, Status, Stream, Suite, Target, messages::HandshakeMode, pairing::PAIRING_DECISION,
};
use std::sync::Arc;

const NOW: u64 = 1_765_000_000;

fn approve(mailbox: u8) -> Decision {
    Decision { approve: true, fingerprints_compared: true, same_owner: true, mailboxes: vec![[mailbox; 32]] }
}

fn reject() -> Decision {
    Decision { approve: false, fingerprints_compared: false, same_owner: false, mailboxes: vec![] }
}

/// Moves pairing traffic both ways until quiet; returns the final statuses.
fn pump(a: &mut Pairing, b: &mut Pairing) -> Result<(PairingStatus, PairingStatus), qs_proto::ProtocolError> {
    let (mut sa, mut sb) = (a.status(), b.status());
    loop {
        let mut moved = false;
        for s in [Stream::Control, Stream::Bulk] {
            let out = a.take_output(s);
            if !out.is_empty() {
                moved = true;
                sb = b.feed(s, &out)?;
            }
            let out = b.take_output(s);
            if !out.is_empty() {
                moved = true;
                sa = a.feed(s, &out)?;
            }
        }
        if !moved {
            return Ok((sa, sb));
        }
    }
}

/// Invite flow: the inviter shows a QR, the joiner scans it and connects.
fn invite_pair(inviter: &Arc<LocalIdentity>, joiner: &Arc<LocalIdentity>) -> (Pairing, Pairing) {
    let slot = InvitationSlot::new(*inviter.doc().device_id(), NOW).unwrap();
    let text = slot.payload("wss://signal.example").to_text().unwrap();
    let scanned = InvitationPayload::parse(&text, NOW + 30).unwrap();
    let target = Target::PairingInvite { inviter: scanned.inviter, invitation: scanned.invitation };
    let mut r_cfg = responder_cfg(inviter, None);
    r_cfg.invitation = Some(slot.for_attempt(NOW + 31).unwrap());
    let (si, sr) = handshake(initiator_cfg(joiner, target), r_cfg, |_, _, _| {}).unwrap();
    (Pairing::new(si, joiner.doc()).unwrap(), Pairing::new(sr, inviter.doc()).unwrap())
}

fn manual_pair(a: &Arc<LocalIdentity>, b: &Arc<LocalIdentity>) -> (Pairing, Pairing) {
    let mut r_cfg = responder_cfg(b, None);
    r_cfg.manual_pairing_open = true;
    let (si, sr) = handshake(initiator_cfg(a, Target::PairingManual), r_cfg, |_, _, _| {}).unwrap();
    (Pairing::new(si, a.doc()).unwrap(), Pairing::new(sr, b.doc()).unwrap())
}

#[test]
fn invite_both_approve_yields_matching_outcomes() {
    let inviter = std_device("Inviter Mac");
    let joiner = device("Joiner PC", SigAlg::MlDsa65, Suite::PqOnly);
    let (mut j, mut i) = invite_pair(&inviter, &joiner);
    assert_eq!(j.status(), PairingStatus::AwaitingLocalDecision);
    assert_eq!(j.peer(), inviter.doc());
    assert_eq!(j.pinned_suite(), Ok(Suite::PqOnly), "stricter profile wins");
    assert_eq!(j.mode(), HandshakeMode::PairingInvite);
    assert!(j.outcome().is_none());

    assert_eq!(j.decide(approve(1)).unwrap(), PairingStatus::AwaitingPeerDecision);
    let (sj, si) = pump(&mut j, &mut i).unwrap();
    assert_eq!((sj, si), (PairingStatus::AwaitingPeerDecision, PairingStatus::AwaitingLocalDecision));
    assert!(i.outcome().is_none(), "no trust before the local user decides");
    i.decide(approve(2)).unwrap();
    let (sj, si) = pump(&mut j, &mut i).unwrap();
    assert_eq!((sj, si), (PairingStatus::Approved, PairingStatus::Approved));

    let (oj, oi) = (j.outcome().unwrap(), i.outcome().unwrap());
    assert_eq!(&oj.peer, inviter.doc());
    assert_eq!(&oi.peer, joiner.doc());
    assert_eq!(oj.pinned_suite, oi.pinned_suite);
    assert_eq!(*oj.k_sig, *oi.k_sig);
    assert_eq!(oj.peer_mailboxes, vec![[2; 32]]);
    assert_eq!(oi.peer_mailboxes, vec![[1; 32]]);
    assert!(j.is_closed() && i.is_closed(), "the pairing session closes once decided");
}

/// The joiner may decide the moment its side of the handshake completes, so its decision can
/// reach the inviter in the same read as its last handshake message (seen on Linux, where
/// received packets are batched). The inviter's handshake returns it as an early event, and the
/// pairing must take it like any later message.
#[test]
fn a_decision_that_arrives_with_the_last_handshake_message_counts() {
    for approves in [true, false] {
        let (inviter, joiner) = (std_device("Inviter"), std_device("Joiner"));
        let slot = InvitationSlot::new(*inviter.doc().device_id(), NOW).unwrap();
        let scanned = InvitationPayload::parse(&slot.payload("").to_text().unwrap(), NOW + 30).unwrap();
        let target = Target::PairingInvite { inviter: scanned.inviter, invitation: scanned.invitation };
        let mut r_cfg = responder_cfg(&inviter, None);
        r_cfg.invitation = Some(slot.for_attempt(NOW + 31).unwrap());
        let mut i = Initiator::start(initiator_cfg(&joiner, target)).unwrap();
        let mut r = Responder::new(r_cfg);

        // Run the handshake until the joiner completes; hold back its last message.
        let last = loop {
            let out = i.take_output();
            if !out.is_empty() {
                r.feed(&out).unwrap();
            }
            if i.feed(&r.take_output()).unwrap() == Status::Complete {
                break i.take_output();
            }
        };
        let (si, early) = i.finish().unwrap();
        assert!(early.is_empty());
        let mut j = Pairing::new(si, joiner.doc()).unwrap();
        j.decide(if approves { approve(1) } else { reject() }).unwrap();

        // One read at the inviter: the last handshake message and the decision together.
        let together = [last, j.take_output(Stream::Control)].concat();
        assert_eq!(r.feed(&together).unwrap(), Status::Complete);
        let (sr, early) = r.finish().unwrap();
        assert!(
            early.iter().any(|e| matches!(e, Event::Control { msg_type: PAIRING_DECISION, .. })),
            "the decision arrived with the handshake: {early:?}"
        );
        let mut p = Pairing::new(sr, inviter.doc()).unwrap();
        let peer_said =
            if approves { PairingStatus::AwaitingLocalDecision } else { PairingStatus::Rejected { by_peer: true } };
        assert_eq!(p.feed_early(early).unwrap(), peer_said);

        if approves {
            assert_eq!(p.decide(approve(2)).unwrap(), PairingStatus::Approved);
            assert_eq!(pump(&mut j, &mut p).unwrap(), (PairingStatus::Approved, PairingStatus::Approved));
            assert_eq!(p.outcome().unwrap().peer_mailboxes, vec![[1; 32]]);
        } else {
            let (sj, sp) = pump(&mut j, &mut p).unwrap();
            assert_eq!(
                (sj, sp),
                (PairingStatus::Rejected { by_peer: false }, PairingStatus::Rejected { by_peer: true })
            );
            assert!(p.outcome().is_none());
        }
        assert!(j.is_closed() && p.is_closed());
    }
}

#[test]
fn rejection_by_either_side_stores_nothing() {
    for rejecter_is_joiner in [true, false] {
        let (mut j, mut i) = invite_pair(&std_device("I"), &std_device("J"));
        let (rej, app) = if rejecter_is_joiner { (&mut j, &mut i) } else { (&mut i, &mut j) };
        app.decide(approve(3)).unwrap();
        assert_eq!(rej.decide(reject()).unwrap(), PairingStatus::Rejected { by_peer: false });
        let (s_rej, s_app) = pump(rej, app).unwrap();
        assert_eq!(s_rej, PairingStatus::Rejected { by_peer: false });
        assert_eq!(s_app, PairingStatus::Rejected { by_peer: true });
        assert!(rej.outcome().is_none() && app.outcome().is_none());
    }
}

#[test]
fn manual_requires_fingerprint_confirmation() {
    let (a, b) = (std_device("A"), std_device("B"));
    let (mut pa, mut pb) = manual_pair(&a, &b);
    assert_eq!(pa.mode(), HandshakeMode::PairingManual);
    let unconfirmed = Decision { fingerprints_compared: false, ..approve(1) };
    assert_eq!(pa.decide(unconfirmed).err().map(|e| e.reason), Some(Reason::Usage));
    pa.decide(approve(1)).unwrap();
    pb.decide(approve(2)).unwrap();
    assert_eq!(pump(&mut pa, &mut pb).unwrap(), (PairingStatus::Approved, PairingStatus::Approved));
    assert!(pa.decide(approve(1)).is_err(), "a decision is final");
}

#[test]
fn high_profile_against_mldsa65_cannot_be_approved() {
    let high = device("High", SigAlg::MlDsa87, Suite::High);
    let std = std_device("Std");
    let (mut j, mut i) = invite_pair(&high, &std);
    assert!(j.pinned_suite().is_err() && i.pinned_suite().is_err());
    assert_eq!(j.decide(approve(1)).err().map(|e| e.reason), Some(Reason::Usage));
    j.decide(reject()).unwrap();
    assert_eq!(pump(&mut j, &mut i).unwrap().1, PairingStatus::Rejected { by_peer: true });
}

/// A raw session that bypasses `Pairing` to send hostile decisions.
fn raw_pair() -> (Session, Pairing) {
    let (a, b) = (std_device("A"), std_device("B"));
    let mut r_cfg = responder_cfg(&b, None);
    r_cfg.manual_pairing_open = true;
    let (si, sr) = handshake(initiator_cfg(&a, Target::PairingManual), r_cfg, |_, _, _| {}).unwrap();
    (si, Pairing::new(sr, b.doc()).unwrap())
}

#[test]
fn peer_claiming_a_different_pinned_suite_is_fatal() {
    let (mut raw, mut p) = raw_pair();
    // approve=1, pinned_suite=High (0x0103) while both computed Standard.
    raw.send_control(PAIRING_DECISION, &[1, 0x01, 0x03, 0]).unwrap();
    let err = p.feed(Stream::Control, &raw.take_output(Stream::Control)).unwrap_err();
    assert_eq!(err.reason, Reason::SuiteMismatch);
}

#[test]
fn duplicate_or_malformed_decisions_are_fatal() {
    let (mut raw, mut p) = raw_pair();
    raw.send_control(PAIRING_DECISION, &[1, 0x01, 0x01, 0]).unwrap();
    raw.send_control(PAIRING_DECISION, &[1, 0x01, 0x01, 0]).unwrap();
    assert_eq!(
        p.feed(Stream::Control, &raw.take_output(Stream::Control)).unwrap_err().reason,
        Reason::UnexpectedMessage
    );

    let (mut raw, mut p) = raw_pair();
    raw.send_control(PAIRING_DECISION, &[7, 0x01, 0x01, 0]).unwrap();
    assert_eq!(p.feed(Stream::Control, &raw.take_output(Stream::Control)).unwrap_err().reason, Reason::Decode);

    let (mut raw, mut p) = raw_pair();
    raw.send_control(0x0200, b"not a decision").unwrap();
    assert_eq!(
        p.feed(Stream::Control, &raw.take_output(Stream::Control)).unwrap_err().reason,
        Reason::UnexpectedMessage
    );
}

#[test]
fn pairing_wrapper_refuses_normal_sessions() {
    let (si, _) = common::session_pair(Suite::Standard, SigAlg::MlDsa65, qs_proto::Limits::default());
    let me = std_device("x");
    assert_eq!(Pairing::new(si, me.doc()).err().map(|e| e.reason), Some(Reason::Usage));
}

#[test]
fn used_invitation_cannot_pair_again() {
    let inviter = std_device("Inviter");
    let mut slot = InvitationSlot::new(*inviter.doc().device_id(), NOW).unwrap();
    assert!(slot.for_attempt(NOW).is_some());
    slot.consume();
    assert!(slot.for_attempt(NOW).is_none());
}
