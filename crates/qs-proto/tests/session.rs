//! Established sessions: record layer, KeyUpdate, PQ rekey, close (QS-DOC-03 §8–10).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: failing loudly is the point

mod common;

use common::*;
use qs_crypto::sig::SigAlg;
use qs_proto::{ErrorCode, Event, Limits, Reason, Stream, Suite, Target};

fn std_pair() -> (qs_proto::Session, qs_proto::Session) {
    session_pair(Suite::Standard, SigAlg::MlDsa65, Limits::default())
}

#[test]
fn data_flows_both_ways_on_both_streams() {
    let (mut i, mut r) = std_pair();
    i.send_control(0x0101, b"transfer offer").unwrap();
    i.send_leaf_hashes(&[7; 96]).unwrap();
    i.send_chunk(&[1; 4096], false).unwrap();
    r.send_control(0x0102, b"accept").unwrap();
    r.send_chunk(b"", true).unwrap();
    let (at_i, at_r) = pump(&mut i, &mut r).unwrap();
    assert_eq!(
        at_r,
        vec![
            Event::Control { msg_type: 0x0101, body: b"transfer offer".to_vec() },
            Event::LeafHashes(vec![7; 96]),
            Event::Chunk(vec![1; 4096]),
        ]
    );
    assert_eq!(at_i, vec![Event::Control { msg_type: 0x0102, body: b"accept".to_vec() }, Event::Chunk(vec![])]);
}

#[test]
fn control_messages_are_length_padded() {
    let (mut i, _r) = std_pair();
    i.send_control(0x0100, &[0; 990]).unwrap();
    let a = i.take_output(Stream::Control).len();
    i.send_control(0x0100, &[0; 1010]).unwrap();
    let b = i.take_output(Stream::Control).len();
    assert_eq!(a, b, "Padmé hides small length differences");
}

#[test]
fn reserved_control_types_are_refused() {
    let (mut i, _r) = std_pair();
    let e = i.send_control(0x0001, b"fake rekey").unwrap_err();
    assert_eq!(e.reason, Reason::Usage);
    i.send_control(0x0100, b"still usable").unwrap();
}

#[test]
fn automatic_key_update_on_record_limit() {
    let limits = Limits { send_records: 3, ..Limits::default() };
    let (mut i, mut r) = session_pair(Suite::Standard, SigAlg::MlDsa65, limits);
    for n in 0..20u8 {
        i.send_chunk(&[n; 100], false).unwrap();
    }
    assert!(i.records_sent_on_current_secret(Stream::Bulk) <= 3);
    let (_, at_r) = pump(&mut i, &mut r).unwrap();
    let chunks: Vec<_> =
        at_r.into_iter().filter_map(|e| if let Event::Chunk(c) = e { Some(c[0]) } else { None }).collect();
    assert_eq!(chunks, (0..20).collect::<Vec<u8>>());
}

#[test]
fn automatic_key_update_on_byte_limit() {
    let limits = Limits { send_bytes: 10_000, ..Limits::default() };
    let (mut i, mut r) = session_pair(Suite::PqOnly, SigAlg::MlDsa65, limits);
    for _ in 0..10 {
        i.send_chunk(&[9; 4000], false).unwrap();
    }
    let (_, at_r) = pump(&mut i, &mut r).unwrap();
    assert_eq!(at_r.len(), 10);
}

#[test]
fn explicit_key_update_each_stream() {
    let (mut i, mut r) = std_pair();
    for s in [Stream::Control, Stream::Bulk] {
        i.key_update(s).unwrap();
        r.key_update(s).unwrap();
        assert_eq!(i.records_sent_on_current_secret(s), 0);
    }
    i.send_control(0x0100, b"after update").unwrap();
    r.send_chunk(b"after update", false).unwrap();
    let (at_i, at_r) = pump(&mut i, &mut r).unwrap();
    assert_eq!(at_r, vec![Event::Control { msg_type: 0x0100, body: b"after update".to_vec() }]);
    assert_eq!(at_i, vec![Event::Chunk(b"after update".to_vec())]);
}

#[test]
fn receiver_enforces_its_own_limits() {
    // The peer ignores the send limit (simulated by large send limits); we abort with QS_POLICY.
    let a = std_device("A");
    let b = std_device("B");
    let mut i_cfg = initiator_cfg(&a, Target::Session(trusted(&b, Suite::Standard)));
    i_cfg.limits = Limits { send_records: u64::MAX, ..Limits::default() };
    let mut r_cfg = responder_cfg(&b, Some(trusted(&a, Suite::Standard)));
    r_cfg.limits = Limits { recv_records: 5, ..Limits::default() };
    let (mut i, mut r) = handshake(i_cfg, r_cfg, |_, _, _| {}).unwrap();
    for _ in 0..6 {
        i.send_chunk(b"x", false).unwrap();
    }
    let e = r.feed(Stream::Bulk, &i.take_output(Stream::Bulk)).unwrap_err();
    assert_eq!(e.code, ErrorCode::Policy);
    assert_eq!(e.reason, Reason::LimitExceeded);
}

fn rekey_then_traffic(starter_is_i: bool, suite: Suite, alg: SigAlg) {
    let (mut i, mut r) = session_pair(suite, alg, Limits::default());
    if starter_is_i {
        i.start_rekey().unwrap()
    } else {
        r.start_rekey().unwrap()
    }
    let (at_i, at_r) = pump(&mut i, &mut r).unwrap();
    assert!(at_i.contains(&Event::RekeyComplete { epoch: 1 }));
    assert!(at_r.contains(&Event::RekeyComplete { epoch: 1 }));
    assert_eq!((i.rekey_epoch(), r.rekey_epoch()), (1, 1));
    i.send_chunk(b"post-rekey", false).unwrap();
    r.send_control(0x0100, b"post-rekey").unwrap();
    let (at_i, at_r) = pump(&mut i, &mut r).unwrap();
    assert_eq!(at_r, vec![Event::Chunk(b"post-rekey".to_vec())]);
    assert_eq!(at_i, vec![Event::Control { msg_type: 0x0100, body: b"post-rekey".to_vec() }]);
}

#[test]
fn pq_rekey_started_by_either_side_in_every_suite() {
    for (suite, alg) in
        [(Suite::Standard, SigAlg::MlDsa65), (Suite::PqOnly, SigAlg::MlDsa65), (Suite::High, SigAlg::MlDsa87)]
    {
        rekey_then_traffic(true, suite, alg);
        rekey_then_traffic(false, suite, alg);
    }
}

#[test]
fn repeated_rekeys() {
    let (mut i, mut r) = std_pair();
    for epoch in 1..=5 {
        if epoch % 2 == 0 {
            i.start_rekey().unwrap()
        } else {
            r.start_rekey().unwrap()
        }
        i.send_chunk(&[epoch as u8], false).unwrap();
        pump(&mut i, &mut r).unwrap();
        assert_eq!((i.rekey_epoch(), r.rekey_epoch()), (epoch, epoch));
    }
}

#[test]
fn simultaneous_rekey_initiator_wins() {
    let (mut i, mut r) = std_pair();
    i.start_rekey().unwrap();
    r.start_rekey().unwrap();
    let (at_i, at_r) = pump(&mut i, &mut r).unwrap();
    let completions = |ev: &[Event]| ev.iter().filter(|e| matches!(e, Event::RekeyComplete { .. })).count();
    assert_eq!((completions(&at_i), completions(&at_r)), (1, 1), "exactly one rekey runs");
    assert_eq!((i.rekey_epoch(), r.rekey_epoch()), (1, 1));
    i.send_control(0x0100, b"ok").unwrap();
    assert_eq!(pump(&mut i, &mut r).unwrap().1.len(), 1);
}

#[test]
fn bulk_marker_overtaking_control_waits_for_rekey() {
    // QUIC does not order streams against each other: R's bulk-stream KeyUpdate{adopt} may reach I
    // before R's RekeyResp on the control stream.
    let (mut i, mut r) = std_pair();
    i.start_rekey().unwrap();
    r.feed(Stream::Control, &i.take_output(Stream::Control)).unwrap();
    r.send_chunk(b"under epoch 1", false).unwrap();
    let ctl = r.take_output(Stream::Control);
    let bulk = r.take_output(Stream::Bulk);
    assert!(i.feed(Stream::Bulk, &bulk).unwrap().is_empty(), "chunk waits: epoch-1 key not known yet");
    let events = i.feed(Stream::Control, &ctl).unwrap();
    assert!(events.contains(&Event::RekeyComplete { epoch: 1 }));
    assert!(events.contains(&Event::Chunk(b"under epoch 1".to_vec())), "released once the rekey completes");
}

/// Found by the session fuzzer (libFuzzer, 2026-12-10): with the bulk stream stalled, three
/// completed rekeys overflowed a receiving chain's queue of pending epochs and killed an honest
/// session (`BadRekey`). QS-DOC-03 §9 now has each side start a rekey only when settled and
/// defer answering a peer's RekeyInit until settled.
#[test]
fn rekeys_while_a_bulk_stream_is_stalled_wait_instead_of_failing() {
    let (mut i, mut r) = std_pair();
    // Chunks keep flowing on bulk, but neither side's bulk bytes are delivered for a while.
    let (mut i_bulk, mut r_bulk) = (Vec::new(), Vec::new());
    let ctl_only = |i: &mut qs_proto::Session, r: &mut qs_proto::Session| loop {
        let (a, b) = (i.take_output(Stream::Control), r.take_output(Stream::Control));
        if a.is_empty() && b.is_empty() {
            break;
        }
        r.feed(Stream::Control, &a).unwrap();
        i.feed(Stream::Control, &b).unwrap();
    };
    i.start_rekey().unwrap();
    ctl_only(&mut i, &mut r);
    assert_eq!((i.rekey_epoch(), r.rekey_epoch()), (1, 1));
    i.send_chunk(b"epoch 1 data", false).unwrap();
    i_bulk.extend(i.take_output(Stream::Bulk));
    r_bulk.extend(r.take_output(Stream::Bulk));

    // Neither side may start another rekey: its bulk chain lacks the peer's epoch-1 marker.
    for s in [&mut i, &mut r] {
        assert_eq!(s.start_rekey().unwrap_err().reason, Reason::RekeyNotReady);
    }
    i.send_control(0x0100, b"still usable").unwrap();
    ctl_only(&mut i, &mut r);

    // Once bulk catches up, rekeys proceed again, as often as wanted.
    let ev = r.feed(Stream::Bulk, &i_bulk).unwrap();
    assert!(ev.contains(&Event::Chunk(b"epoch 1 data".to_vec())));
    i.feed(Stream::Bulk, &r_bulk).unwrap();
    for n in 2..=5 {
        let starter = if n % 2 == 0 { &mut r } else { &mut i };
        starter.start_rekey().unwrap();
        pump(&mut i, &mut r).unwrap();
        assert_eq!((i.rekey_epoch(), r.rekey_epoch()), (n, n));
    }
}

#[test]
fn rekey_init_waits_for_the_slow_stream_on_the_answering_side() {
    let (mut i, mut r) = std_pair();
    i.start_rekey().unwrap();
    pump(&mut i, &mut r).unwrap(); // epoch 1, fully settled
    // R starts epoch 2; I answers, but I's bulk-stream marker for epoch 2 is held back.
    r.start_rekey().unwrap();
    i.feed(Stream::Control, &r.take_output(Stream::Control)).unwrap(); // I answers, adopts 2
    let held_i_bulk = i.take_output(Stream::Bulk);
    r.feed(Stream::Control, &i.take_output(Stream::Control)).unwrap(); // R adopts 2
    i.feed(Stream::Control, &r.take_output(Stream::Control)).unwrap(); // R's markers reach I
    i.feed(Stream::Bulk, &r.take_output(Stream::Bulk)).unwrap();
    assert_eq!((i.rekey_epoch(), r.rekey_epoch()), (2, 2));
    // I is settled (it has R's markers); R is not (it lacks I's bulk marker). I starts epoch 3.
    i.start_rekey().unwrap();
    let ev = r.feed(Stream::Control, &i.take_output(Stream::Control)).unwrap();
    assert!(ev.is_empty(), "R defers its answer");
    assert!(r.take_output(Stream::Control).is_empty(), "no RekeyResp yet");
    // The held marker arrives: R answers at once.
    let ev = r.feed(Stream::Bulk, &held_i_bulk).unwrap();
    assert!(ev.contains(&Event::RekeyComplete { epoch: 3 }));
    pump(&mut i, &mut r).unwrap();
    assert_eq!((i.rekey_epoch(), r.rekey_epoch()), (3, 3));
    i.send_chunk(b"after", true).unwrap();
    assert!(pump(&mut i, &mut r).unwrap().1.contains(&Event::Chunk(b"after".to_vec())));
}

#[test]
fn orderly_close() {
    let (mut i, mut r) = std_pair();
    i.send_control(0x0100, b"last words").unwrap();
    i.close(7).unwrap();
    let (at_i, at_r) = pump(&mut i, &mut r).unwrap();
    assert_eq!(
        at_r,
        vec![
            Event::Control { msg_type: 0x0100, body: b"last words".to_vec() },
            Event::PeerClosing { reason: 7 },
            Event::Closed
        ]
    );
    assert_eq!(at_i, vec![Event::PeerClosing { reason: 0 }, Event::Closed]);
    assert!(i.is_closed() && r.is_closed());
    assert_eq!(i.send_control(0x0100, b"x").unwrap_err().reason, Reason::Usage);
    assert_eq!(r.start_rekey().unwrap_err().reason, Reason::Usage);
}

#[test]
fn data_after_close_record_is_rejected() {
    let (mut i, mut r) = std_pair();
    let earlier = {
        i.send_control(0x0100, b"x").unwrap();
        i.take_output(Stream::Control)
    };
    i.close(0).unwrap();
    r.feed(Stream::Control, &earlier).unwrap();
    r.feed(Stream::Control, &i.take_output(Stream::Control)).unwrap();
    // Anything after the close record on that stream is fatal.
    let e = r.feed(Stream::Control, &earlier).unwrap_err();
    assert_eq!(e.reason, Reason::AfterClose);
}

#[test]
fn pairing_sessions_carry_control_only() {
    let a = std_device("A");
    let b = std_device("B");
    let mut r_cfg = responder_cfg(&b, None);
    r_cfg.manual_pairing_open = true;
    let (mut i, mut r) = handshake(initiator_cfg(&a, Target::PairingManual), r_cfg, |_, _, _| {}).unwrap();
    assert_eq!(i.send_chunk(b"file", false).unwrap_err().reason, Reason::PairingSession);
    assert_eq!(i.start_rekey().unwrap_err().reason, Reason::PairingSession);
    i.send_control(0x0110, b"PairingDecision(approve)").unwrap();
    assert_eq!(pump(&mut i, &mut r).unwrap().1.len(), 1);
}
