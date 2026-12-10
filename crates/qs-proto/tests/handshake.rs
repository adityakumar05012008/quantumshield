//! QSH handshake: successful runs in every suite and mode (QS-DOC-03 §7).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: failing loudly is the point

mod common;

use common::*;
use qs_crypto::sig::SigAlg;
use qs_proto::{
    Event, Initiator, Invitation, Responder, Role, Status, Stream, Suite, Target, identity::fingerprint_display,
    messages::HandshakeMode,
};

#[test]
fn session_mode_all_suites() {
    for (suite, alg) in
        [(Suite::Standard, SigAlg::MlDsa65), (Suite::PqOnly, SigAlg::MlDsa65), (Suite::High, SigAlg::MlDsa87)]
    {
        let a = device("A", alg, suite);
        let b = device("B", alg, suite);
        let (si, sr) = handshake(
            initiator_cfg(&a, Target::Session(trusted(&b, suite))),
            responder_cfg(&b, Some(trusted(&a, suite))),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(si.role(), Role::Initiator);
        assert_eq!(sr.role(), Role::Responder);
        assert_eq!(si.suite(), suite);
        assert_eq!(sr.suite(), suite);
        assert_eq!(si.mode(), HandshakeMode::Session);
        assert_eq!(si.peer(), b.doc());
        assert_eq!(sr.peer(), a.doc());
        assert_eq!(si.session_id(), sr.session_id());
        assert_eq!(si.signaling_key(), sr.signaling_key());
    }
}

#[test]
fn standard_suite_with_mldsa87_identities() {
    let a = device("A", SigAlg::MlDsa87, Suite::Standard);
    let b = device("B", SigAlg::MlDsa65, Suite::Standard);
    handshake(
        initiator_cfg(&a, Target::Session(trusted(&b, Suite::Standard))),
        responder_cfg(&b, Some(trusted(&a, Suite::Standard))),
        |_, _, _| {},
    )
    .unwrap();
}

#[test]
fn sessions_are_independent() {
    let a = std_device("A");
    let b = std_device("B");
    let run = || {
        handshake(
            initiator_cfg(&a, Target::Session(trusted(&b, Suite::Standard))),
            responder_cfg(&b, Some(trusted(&a, Suite::Standard))),
            |_, _, _| {},
        )
        .unwrap()
    };
    let (s1, _) = run();
    let (s2, _) = run();
    assert_ne!(s1.session_id(), s2.session_id(), "fresh ephemerals and randoms every time");
    assert_ne!(s1.signaling_key(), s2.signaling_key());
}

#[test]
fn pairing_invite() {
    let inviter = std_device("Inviter");
    let joiner = device("Joiner", SigAlg::MlDsa65, Suite::PqOnly);
    let inv = Invitation::generate().unwrap();
    let target = Target::PairingInvite { inviter: *inviter.doc().device_id(), invitation: copy_invitation(&inv) };
    let mut r_cfg = responder_cfg(&inviter, None);
    r_cfg.invitation = Some(inv);
    let (si, sr) = handshake(initiator_cfg(&joiner, target), r_cfg, |_, _, _| {}).unwrap();
    assert_eq!(si.mode(), HandshakeMode::PairingInvite);
    assert_eq!(si.suite(), Suite::PqOnly, "pairing uses the initiator's profile");
    assert_eq!(sr.peer(), joiner.doc());
    assert_eq!(si.signaling_key(), sr.signaling_key(), "K_sig_0 for the new pair");
}

#[test]
fn pairing_manual_shows_matching_fingerprints() {
    let a = std_device("A");
    let b = std_device("B");
    let mut r_cfg = responder_cfg(&b, None);
    r_cfg.manual_pairing_open = true;
    let (si, sr) = handshake(initiator_cfg(&a, Target::PairingManual), r_cfg, |_, _, _| {}).unwrap();
    assert_eq!(si.mode(), HandshakeMode::PairingManual);
    // What each screen shows for the *other* device equals that device's own fingerprint.
    assert_eq!(fingerprint_display(&si.peer().fingerprint()), fingerprint_display(&b.doc().fingerprint()));
    assert_eq!(fingerprint_display(&sr.peer().fingerprint()), fingerprint_display(&a.doc().fingerprint()));
    assert_eq!(fingerprint_display(&a.doc().fingerprint()).len(), 47);
}

#[test]
fn byte_at_a_time_delivery() {
    let a = std_device("A");
    let b = std_device("B");
    let mut i = Initiator::start(initiator_cfg(&a, Target::Session(trusted(&b, Suite::Standard)))).unwrap();
    let mut r = Responder::new(responder_cfg(&b, Some(trusted(&a, Suite::Standard))));
    let mut done = (false, false);
    for _ in 0..4 {
        for byte in i.take_output() {
            done.1 = r.feed(&[byte]).unwrap() == Status::Complete;
        }
        for byte in r.take_output() {
            done.0 = i.feed(&[byte]).unwrap() == Status::Complete;
        }
    }
    assert_eq!(done, (true, true));
}

#[test]
fn data_sent_with_final_flight_is_delivered() {
    let a = std_device("A");
    let b = std_device("B");
    let mut i = Initiator::start(initiator_cfg(&a, Target::Session(trusted(&b, Suite::Standard)))).unwrap();
    let mut r = Responder::new(responder_cfg(&b, Some(trusted(&a, Suite::Standard))));
    r.feed(&i.take_output()).unwrap();
    assert_eq!(i.feed(&r.take_output()).unwrap(), Status::Complete);
    let mut flight = i.take_output();
    let (mut si, _) = i.finish().unwrap();
    si.send_control(0x0100, b"offer").unwrap();
    flight.extend(si.take_output(Stream::Control));
    // R receives Finished_I and the first control record in one read.
    assert_eq!(r.feed(&flight).unwrap(), Status::Complete);
    let (_, events) = r.finish().unwrap();
    assert_eq!(events, vec![Event::Control { msg_type: 0x0100, body: b"offer".to_vec() }]);
}

#[test]
fn handshake_sizes_match_budget() {
    // QS-DOC-03 §7.7: ≈ 13.3 KB (Standard), ≈ 13.2 KB (PQ-only), ≈ 17.9 KB (High).
    for (suite, alg, budget) in [
        (Suite::Standard, SigAlg::MlDsa65, 13_300),
        (Suite::PqOnly, SigAlg::MlDsa65, 13_200),
        (Suite::High, SigAlg::MlDsa87, 17_900),
    ] {
        let a = device("A", alg, suite);
        let b = device("B", alg, suite);
        let mut i = Initiator::start(initiator_cfg(&a, Target::Session(trusted(&b, suite)))).unwrap();
        let mut r = Responder::new(responder_cfg(&b, Some(trusted(&a, suite))));
        let wire = run_with(&mut i, &mut r, |_, _, _| {}).unwrap();
        let total: usize = wire.i_to_r.iter().chain(&wire.r_to_i).map(Vec::len).sum();
        // Padmé padding of the encrypted handshake records adds a few percent.
        assert!(total > budget * 95 / 100 && total < budget * 112 / 100, "{suite:?}: {total} bytes vs budget {budget}");
        println!("{suite:?}: {total} bytes on the wire");
    }
}
