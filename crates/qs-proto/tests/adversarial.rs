//! Adversarial tests against the threat model (QS-DOC-02 §6): MITM, key substitution, transcript
//! tampering, replay, downgrade, revoked/unknown identities, pairing attacks, malformed input.
//!
//! The attacker controls the network (AD-1..AD-3): it can read, drop, reorder, replay, rewrite and
//! inject bytes, terminate QUIC separately on each side, and run its own QSH endpoints with its own
//! valid identity. It does not hold either device's identity key or invitation secret.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: failing loudly is the point

mod common;

use common::*;
use proptest::prelude::*;
use qs_crypto::sig::SigAlg;
use qs_proto::{
    ErrorCode, Initiator, Invitation, Limits, Reason, Responder, Status, Stream, Suite, Target,
    messages::{ClientHello, HandshakeType, frame_handshake, handshake_frame_len, parse_handshake},
};
use qs_wire::{Decode, Encode};

fn fails_with(
    result: Result<(qs_proto::Session, qs_proto::Session), (Who, qs_proto::ProtocolError)>,
    who: Who,
    reason: Reason,
) {
    match result {
        Ok(_) => panic!("handshake succeeded; expected {who:?} to fail with {reason:?}"),
        Err((w, e)) => {
            assert_eq!((w, e.reason), (who, reason), "unexpected failure");
            assert_eq!(e.code, ErrorCode::HandshakeFailure, "peers only ever see the generic code");
        }
    }
}

/// Rewrites the ClientHello inside the first I→R flight.
fn rewrite_client_hello(flight: &mut Vec<u8>, f: impl FnOnce(&mut ClientHello)) {
    let (ty, body) = parse_handshake(flight).unwrap();
    assert_eq!(ty, HandshakeType::ClientHello);
    let mut ch = ClientHello::from_bytes(body).unwrap();
    f(&mut ch);
    *flight = frame_handshake(HandshakeType::ClientHello, &ch.to_bytes().unwrap()).unwrap();
}

struct Pair {
    a: std::sync::Arc<qs_proto::LocalIdentity>,
    b: std::sync::Arc<qs_proto::LocalIdentity>,
}

impl Pair {
    fn new() -> Self {
        Self { a: std_device("Alice"), b: std_device("Bob") }
    }
    fn i_cfg(&self) -> qs_proto::InitiatorConfig {
        initiator_cfg(&self.a, Target::Session(trusted(&self.b, Suite::Standard)))
    }
    fn r_cfg(&self) -> qs_proto::ResponderConfig {
        responder_cfg(&self.b, Some(trusted(&self.a, Suite::Standard)))
    }
}

// --- MITM and key substitution ---------------------------------------------------------------

#[test]
fn mitm_impersonating_responder_is_rejected() {
    // Mallory answers Alice's ClientHello herself, with her own valid identity.
    let p = Pair::new();
    let mallory = std_device("Bob"); // same display name: names are never trusted
    let r = handshake(p.i_cfg(), responder_cfg(&mallory, Some(trusted(&p.a, Suite::Standard))), |_, _, _| {});
    fails_with(r, Who::I, Reason::PeerNotExpected);
}

#[test]
fn mitm_impersonating_initiator_is_rejected() {
    // Bob expects Alice (from the authenticated ConnectOffer); Mallory connects instead.
    let p = Pair::new();
    let mallory = std_device("Alice");
    let r =
        handshake(initiator_cfg(&mallory, Target::Session(trusted(&p.b, Suite::Standard))), p.r_cfg(), |_, _, _| {});
    fails_with(r, Who::R, Reason::PeerNotExpected);
}

#[test]
fn substituted_kem_key_breaks_the_handshake() {
    // Mallory swaps Alice's ML-KEM key for her own. Bob encapsulates to Mallory, so Alice cannot
    // decrypt Bob's flight; Mallory can, but cannot forge anything that Alice will accept.
    let p = Pair::new();
    let mallory_kex = qs_crypto::kex::KexInitiator::generate(qs_crypto::kex::KexAlg::X25519MlKem768).unwrap();
    let r = handshake(p.i_cfg(), p.r_cfg(), |who, n, bytes| {
        if who == Who::I && n == 0 {
            rewrite_client_hello(bytes, |ch| ch.mlkem_ek = mallory_kex.mlkem_public().to_vec());
        }
    });
    fails_with(r, Who::I, Reason::RecordAuth);
}

#[test]
fn split_quic_termination_is_detected_by_channel_binding() {
    // Mallory terminates QUIC separately with each side and relays QSH bytes unchanged.
    // The two QUIC connections have different exporter values.
    let p = Pair::new();
    let mut r_cfg = p.r_cfg();
    r_cfg.channel_binding = [0xAA; 48];
    fails_with(handshake(p.i_cfg(), r_cfg, |_, _, _| {}), Who::I, Reason::RecordAuth);
}

#[test]
fn any_modified_byte_aborts_the_handshake() {
    // Flip one byte at a time (sampled) in every flight; no tampering may go unnoticed.
    let p = Pair::new();
    let mut i = Initiator::start(p.i_cfg()).unwrap();
    let mut r = Responder::new(p.r_cfg());
    let wire = run_with(&mut i, &mut r, |_, _, _| {}).unwrap();
    let flights =
        [(Who::I, 0, wire.i_to_r[0].len()), (Who::R, 0, wire.r_to_i[0].len()), (Who::I, 1, wire.i_to_r[1].len())];
    let mut tried = 0;
    for (target, idx, len) in flights {
        for pos in (0..len).step_by(97).chain([len - 1]) {
            let result = handshake(p.i_cfg(), p.r_cfg(), |who, n, bytes| {
                if who == target && n == idx {
                    bytes[pos] ^= 0x01;
                }
            });
            assert!(result.is_err(), "flip at {target:?} flight {idx} byte {pos} went unnoticed");
            tried += 1;
        }
    }
    assert!(tried > 100);
}

// --- Replay ---------------------------------------------------------------------------------

#[test]
fn replayed_initiator_flight_fails_in_a_new_handshake() {
    let p = Pair::new();
    let mut i = Initiator::start(p.i_cfg()).unwrap();
    let mut r = Responder::new(p.r_cfg());
    let wire = run_with(&mut i, &mut r, |_, _, _| {}).unwrap();
    // Replay Alice's recorded ClientHello and final flight to a fresh Bob (fresh KEM, random).
    let mut bob2 = Responder::new(p.r_cfg());
    assert_eq!(bob2.feed(&wire.i_to_r[0]).unwrap(), Status::InProgress);
    let e = bob2.feed(&wire.i_to_r[1]).unwrap_err();
    assert_eq!(e.reason, Reason::RecordAuth);
}

#[test]
fn replayed_reordered_dropped_or_cross_session_records_are_fatal() {
    let (mut i, mut r) = session_pair(Suite::Standard, SigAlg::MlDsa65, Limits::default());
    let mut recs = Vec::new();
    for n in 0..3u8 {
        i.send_control(0x0100, &[n]).unwrap();
        recs.push(i.take_output(Stream::Control));
    }
    // Replay.
    let mut r1 = session_pair(Suite::Standard, SigAlg::MlDsa65, Limits::default()).1;
    assert_eq!(r1.feed(Stream::Control, &recs[0]).unwrap_err().reason, Reason::RecordAuth, "cross-session");
    r.feed(Stream::Control, &recs[0]).unwrap();
    assert_eq!(r.feed(Stream::Control, &recs[0]).unwrap_err().reason, Reason::RecordAuth, "replay");
    // The session is dead after any failure.
    assert_eq!(r.feed(Stream::Control, &recs[1]).unwrap_err().reason, Reason::AlreadyFailed);

    // Reorder and drop.
    let (mut i2, mut r2) = session_pair(Suite::Standard, SigAlg::MlDsa65, Limits::default());
    i2.send_chunk(b"0", false).unwrap();
    let first = i2.take_output(Stream::Bulk);
    i2.send_chunk(b"1", false).unwrap();
    let second = i2.take_output(Stream::Bulk);
    assert_eq!(r2.feed(Stream::Bulk, &second).unwrap_err().reason, Reason::RecordAuth, "reorder/drop");
    drop(first);

    // A record moved to the other stream.
    let (mut i3, mut r3) = session_pair(Suite::Standard, SigAlg::MlDsa65, Limits::default());
    i3.send_control(0x0100, b"x").unwrap();
    assert_eq!(r3.feed(Stream::Bulk, &i3.take_output(Stream::Control)).unwrap_err().reason, Reason::RecordAuth);
    drop(i);
}

// --- Downgrade --------------------------------------------------------------------------------

#[test]
fn suite_downgrade_to_pq_only_is_rejected() {
    // Mallory rewrites Standard → PQ-only and strips the X25519 share.
    let p = Pair::new();
    let r = handshake(p.i_cfg(), p.r_cfg(), |who, n, bytes| {
        if who == Who::I && n == 0 {
            rewrite_client_hello(bytes, |ch| {
                ch.suite = Suite::PqOnly.id();
                ch.x25519_pk.clear();
            });
        }
    });
    fails_with(r, Who::R, Reason::SuiteMismatch);
}

#[test]
fn suite_rewrite_is_caught_even_if_responder_would_accept_it() {
    // Even if Bob's pin happened to allow the rewritten suite, the transcripts differ.
    let p = Pair::new();
    let r_cfg = responder_cfg(&p.b, Some(trusted(&p.a, Suite::PqOnly)));
    let r = handshake(p.i_cfg(), r_cfg, |who, n, bytes| {
        if who == Who::I && n == 0 {
            rewrite_client_hello(bytes, |ch| {
                ch.suite = Suite::PqOnly.id();
                ch.x25519_pk.clear();
            });
        }
    });
    fails_with(r, Who::I, Reason::SuiteMismatch);
}

#[test]
fn unknown_suite_and_version_rejected() {
    let p = Pair::new();
    let r = handshake(p.i_cfg(), p.r_cfg(), |who, n, bytes| {
        if who == Who::I && n == 0 {
            rewrite_client_hello(bytes, |ch| ch.suite = 0x0001);
        }
    });
    fails_with(r, Who::R, Reason::SuiteNotEnabled);
    let r = handshake(p.i_cfg(), p.r_cfg(), |who, n, bytes| {
        if who == Who::I && n == 0 {
            rewrite_client_hello(bytes, |ch| ch.version = 0x0002);
        }
    });
    fails_with(r, Who::R, Reason::UnsupportedVersion);
}

#[test]
fn disabled_suite_rejected() {
    let p = Pair::new();
    let mut r_cfg = p.r_cfg();
    r_cfg.enabled_suites = vec![Suite::PqOnly, Suite::High];
    fails_with(handshake(p.i_cfg(), r_cfg, |_, _, _| {}), Who::R, Reason::SuiteNotEnabled);
}

#[test]
fn high_suite_requires_mldsa87_on_both_sides() {
    let a = device("A", SigAlg::MlDsa87, Suite::Standard);
    let b = device("B", SigAlg::MlDsa65, Suite::Standard);
    // A (mis)configured High pin with an ML-DSA-65 peer is refused before anything is sent.
    let e = Initiator::start(initiator_cfg(&a, Target::Session(trusted(&b, Suite::High)))).err().unwrap();
    assert_eq!(e.reason, Reason::SigAlgNotPermitted);
    // And by the responder for its own ML-DSA-65 identity.
    let r = handshake(
        initiator_cfg(&a, Target::Session(TrustedPeer { sig_alg: SigAlg::MlDsa87, ..trusted(&b, Suite::High) })),
        responder_cfg(&b, Some(trusted(&a, Suite::High))),
        |_, _, _| {},
    );
    assert!(r.is_err());
}

use qs_proto::TrustedPeer;

// --- Revoked and unknown identities -----------------------------------------------------------

#[test]
fn revoked_peers_rejected_on_both_sides() {
    let p = Pair::new();
    let mut revoked = trusted(&p.b, Suite::Standard);
    revoked.revoked = true;
    let e = Initiator::start(initiator_cfg(&p.a, Target::Session(revoked))).err().unwrap();
    assert_eq!(e.reason, Reason::Revoked);

    let mut r_cfg = p.r_cfg();
    r_cfg.expected_peer.as_mut().unwrap().revoked = true;
    fails_with(handshake(p.i_cfg(), r_cfg, |_, _, _| {}), Who::R, Reason::Revoked);
}

#[test]
fn unknown_initiator_rejected() {
    let p = Pair::new();
    let stranger = std_device("Stranger");
    // No authenticated ConnectOffer: session mode is refused outright.
    fails_with(handshake(p.i_cfg(), responder_cfg(&p.b, None), |_, _, _| {}), Who::R, Reason::ModeNotPermitted);
    // ConnectOffer was from a different trusted device.
    fails_with(
        handshake(p.i_cfg(), responder_cfg(&p.b, Some(trusted(&stranger, Suite::Standard))), |_, _, _| {}),
        Who::R,
        Reason::PeerNotExpected,
    );
}

#[test]
fn pinned_key_change_rejected() {
    // Same device ID claim is impossible with another key (DeviceId commits to the key), so a
    // rotated or substituted key shows up as a different device.
    let p = Pair::new();
    let mut pin = trusted(&p.b, Suite::Standard);
    pin.sig_pk = std_device("x").doc().sig_pk().to_vec();
    fails_with(
        handshake(initiator_cfg(&p.a, Target::Session(pin)), p.r_cfg(), |_, _, _| {}),
        Who::I,
        Reason::PeerNotExpected,
    );
}

#[test]
fn reflection_to_self_rejected() {
    let a = std_device("A");
    let r = handshake(
        initiator_cfg(&a, Target::Session(trusted(&a, Suite::Standard))),
        responder_cfg(&a, Some(trusted(&a, Suite::Standard))),
        |_, _, _| {},
    );
    fails_with(r, Who::I, Reason::SelfConnection);
}

// --- Pairing attacks --------------------------------------------------------------------------

fn invite_setup() -> (std::sync::Arc<qs_proto::LocalIdentity>, std::sync::Arc<qs_proto::LocalIdentity>, Invitation) {
    (std_device("Inviter"), std_device("Joiner"), Invitation::generate().unwrap())
}

#[test]
fn pair_proof_without_the_invitation_secret_fails() {
    // Someone who learned the invitation ID but not PS (or guesses PS).
    let (inviter, joiner, inv) = invite_setup();
    let wrong = Invitation::from_parts(*inv.id(), zeroize::Zeroizing::new([0x42; 32]));
    let mut r_cfg = responder_cfg(&inviter, None);
    r_cfg.invitation = Some(inv);
    let target = Target::PairingInvite { inviter: *inviter.doc().device_id(), invitation: wrong };
    fails_with(handshake(initiator_cfg(&joiner, target), r_cfg, |_, _, _| {}), Who::R, Reason::BadPairProof);
}

#[test]
fn invitation_mismatch_or_absent_rejected() {
    let (inviter, joiner, inv) = invite_setup();
    let other = Invitation::generate().unwrap();
    let mut r_cfg = responder_cfg(&inviter, None);
    r_cfg.invitation = Some(inv);
    let target = Target::PairingInvite { inviter: *inviter.doc().device_id(), invitation: other };
    fails_with(handshake(initiator_cfg(&joiner, target), r_cfg, |_, _, _| {}), Who::R, Reason::PairingRefMismatch);

    let inv2 = Invitation::generate().unwrap();
    let target = Target::PairingInvite { inviter: *inviter.doc().device_id(), invitation: inv2 };
    fails_with(
        handshake(initiator_cfg(&joiner, target), responder_cfg(&inviter, None), |_, _, _| {}),
        Who::R,
        Reason::ModeNotPermitted,
    );
}

#[test]
fn joiner_rejects_a_responder_that_is_not_the_qr_device() {
    // Mallory intercepts the joiner's connection and answers with her own identity. She can even
    // hold the real invitation (e.g. she saw the QR), but her key does not hash to the QR DeviceId.
    let (inviter, joiner, inv) = invite_setup();
    let mallory = std_device("Inviter");
    let target = Target::PairingInvite { inviter: *inviter.doc().device_id(), invitation: copy_invitation(&inv) };
    let mut r_cfg = responder_cfg(&mallory, None);
    r_cfg.invitation = Some(inv);
    fails_with(handshake(initiator_cfg(&joiner, target), r_cfg, |_, _, _| {}), Who::I, Reason::PeerNotExpected);
}

#[test]
fn manual_pairing_requires_an_open_lookup_code() {
    let p = Pair::new();
    fails_with(
        handshake(initiator_cfg(&p.a, Target::PairingManual), responder_cfg(&p.b, None), |_, _, _| {}),
        Who::R,
        Reason::ModeNotPermitted,
    );
}

#[test]
fn mode_rewrite_from_session_to_manual_pairing_rejected() {
    // Mallory rewrites mode=session to mode=pairing_manual to dodge the pin check.
    let p = Pair::new();
    let mut r_cfg = p.r_cfg();
    r_cfg.manual_pairing_open = true; // worst case: Bob also has a lookup code open
    let r = handshake(p.i_cfg(), r_cfg, |who, n, bytes| {
        if who == Who::I && n == 0 {
            rewrite_client_hello(bytes, |ch| ch.mode = qs_proto::messages::HandshakeMode::PairingManual);
        }
    });
    assert!(r.is_err(), "transcript mismatch must abort");
}

// --- Malformed key shares and input -----------------------------------------------------------

#[test]
fn all_zero_and_low_order_x25519_rejected() {
    let p = Pair::new();
    for bad in [[0u8; 32], {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    }] {
        let r = handshake(p.i_cfg(), p.r_cfg(), |who, n, bytes| {
            if who == Who::I && n == 0 {
                rewrite_client_hello(bytes, |ch| ch.x25519_pk = bad.to_vec());
            }
        });
        fails_with(r, Who::R, Reason::KeyExchange);
    }
}

#[test]
fn invalid_mlkem_key_rejected() {
    // FIPS 203 encapsulation-key check: a coefficient ≥ q.
    let p = Pair::new();
    let r = handshake(p.i_cfg(), p.r_cfg(), |who, n, bytes| {
        if who == Who::I && n == 0 {
            rewrite_client_hello(bytes, |ch| {
                ch.mlkem_ek[0] = 0xFF;
                ch.mlkem_ek[1] |= 0x0F;
            });
        }
    });
    fails_with(r, Who::R, Reason::KeyExchange);
}

#[test]
fn wrong_key_share_sizes_rejected() {
    let p = Pair::new();
    for f in [
        (|ch: &mut ClientHello| ch.mlkem_ek.truncate(1183)) as fn(&mut ClientHello),
        |ch| ch.mlkem_ek.push(0),
        |ch| ch.x25519_pk.clear(),
        |ch| ch.x25519_pk.truncate(31),
    ] {
        let r = handshake(p.i_cfg(), p.r_cfg(), |who, n, bytes| {
            if who == Who::I && n == 0 {
                rewrite_client_hello(bytes, f);
            }
        });
        fails_with(r, Who::R, Reason::KeyShareSize);
    }
}

#[test]
fn truncated_and_oversized_input() {
    let p = Pair::new();
    let mut i = Initiator::start(p.i_cfg()).unwrap();
    let ch = i.take_output();
    // Truncated: just waits for more, never panics or misparses.
    let mut r = Responder::new(p.r_cfg());
    assert_eq!(r.feed(&ch[..ch.len() - 1]).unwrap(), Status::InProgress);
    assert!(r.take_output().is_empty());
    // Oversized declared length: rejected from the 4-byte header, nothing buffered beyond it.
    let mut r = Responder::new(p.r_cfg());
    assert_eq!(r.feed(&[1, 0xFF, 0xFF, 0xFF]).unwrap_err().reason, Reason::Decode);
    assert_eq!(r.feed(&ch).unwrap_err().reason, Reason::AlreadyFailed);
    // Wrong first message.
    let mut r = Responder::new(p.r_cfg());
    assert_eq!(
        r.feed(&frame_handshake(HandshakeType::Finished, &[0; 48]).unwrap()).unwrap_err().reason,
        Reason::UnexpectedMessage
    );
    // Trailing bytes inside a message.
    let mut r = Responder::new(p.r_cfg());
    let (_, body) = parse_handshake(&ch).unwrap();
    let padded = frame_handshake(HandshakeType::ClientHello, &[body, &[0]].concat()).unwrap();
    assert_eq!(r.feed(&padded).unwrap_err().reason, Reason::Decode);
    // Oversized record header after the handshake.
    let (mut si, _) = session_pair(Suite::Standard, SigAlg::MlDsa65, Limits::default());
    assert_eq!(si.feed(Stream::Bulk, &[1, 0xFF, 0xFF, 0xFF, 0xFF]).unwrap_err().reason, Reason::RecordLength);
}

#[test]
fn injected_plaintext_after_server_hello_rejected() {
    // Mallory injects a plaintext Identity message where an encrypted record is expected.
    let p = Pair::new();
    let r = handshake(p.i_cfg(), p.r_cfg(), |who, n, bytes| {
        if who == Who::R && n == 0 {
            let sh_len = handshake_frame_len(bytes).unwrap().unwrap();
            let injected = frame_handshake(HandshakeType::Identity, &p.b.doc().to_bytes().unwrap()).unwrap();
            bytes.splice(sh_len.., injected);
        }
    });
    fails_with(r, Who::I, Reason::RecordLength);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Arbitrary bytes never make a responder panic.
    #[test]
    fn responder_survives_arbitrary_input(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let p = Pair::new();
        let mut r = Responder::new(p.r_cfg());
        let _ = r.feed(&data);
    }

    /// Arbitrary bytes after a valid ClientHello never make a responder panic.
    #[test]
    fn responder_survives_arbitrary_record_input(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let p = Pair::new();
        let mut i = Initiator::start(p.i_cfg()).unwrap();
        let mut r = Responder::new(p.r_cfg());
        r.feed(&i.take_output()).unwrap();
        // Either rejected, or (for a plausible but incomplete record header) still waiting.
        if let Ok(status) = r.feed(&data) {
            prop_assert_eq!(status, Status::InProgress);
        }
    }

    /// Arbitrary bytes never make an established session panic, and never yield events.
    #[test]
    fn session_survives_arbitrary_input(data in proptest::collection::vec(any::<u8>(), 0..4096), bulk in any::<bool>()) {
        let (_, mut r) = session_pair(Suite::PqOnly, SigAlg::MlDsa65, Limits::default());
        let s = if bulk { Stream::Bulk } else { Stream::Control };
        if let Ok(events) = r.feed(s, &data) {
            prop_assert!(events.is_empty());
        }
    }
}
