//! Seeds themselves must satisfy every oracle.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

mod seeds;

#[test]
fn every_seed_passes() {
    for s in seeds::decoders() {
        qs_fuzz::decoders(&s);
    }
    for s in seeds::invitation() {
        qs_fuzz::invitation(&s);
    }
    for s in seeds::handshake() {
        qs_fuzz::handshake(&s);
    }
    for s in seeds::session() {
        qs_fuzz::session(&s);
    }
    for s in seeds::transfer() {
        qs_fuzz::transfer(&s);
    }
    for s in seeds::network() {
        qs_fuzz::network(&s);
    }
}

#[test]
fn network_seeds_reach_the_deep_paths() {
    use qs_net::invite::InviteAddress;
    let s = seeds::network();
    assert!(qs_fuzz::network_key().open(&s[2][1..]).is_ok(), "sealed seed opens");
    assert!(InviteAddress::parse(std::str::from_utf8(&s[4][1..]).unwrap()).is_some());
    assert!(InviteAddress::parse(std::str::from_utf8(&s[5][1..]).unwrap()).is_some());
}

#[test]
fn transfer_seed_manifest_is_valid_and_paths_are_checked() {
    use qs_transfer::SignedManifest;
    use qs_wire::Decode;
    let (a, b) = qs_fuzz::devices();
    let sm = SignedManifest::from_bytes(&seeds::transfer_manifest()).unwrap();
    sm.verify(a.doc()).unwrap();
    let m = sm.manifest();
    qs_transfer::manifest::validate_pairwise(m, b.doc().device_id(), &m.transfer_id, m.created_at).unwrap();
    assert!(qs_transfer::path::validate_rel_path("../escape").is_err());
}

#[test]
fn honest_script_is_not_vacuous() {
    let r = qs_fuzz::session_report(&seeds::honest_session_script());
    assert!(!r.mutated);
    assert_eq!(r.delivered, 4, "{r:?}"); // hello, chunk, chunk, leaf hashes
    assert!(r.epochs[0] >= 3 && r.epochs[0] == r.epochs[1], "{r:?}");
    assert!(r.closed, "{r:?}");
    let corrupt = &seeds::session()[2];
    assert!(qs_fuzz::session_report(corrupt).mutated);
}

/// Inputs that once failed an oracle (kept forever).
#[test]
fn regressions() {
    // libFuzzer, 2026-12-10: honest rekeys with a stalled bulk stream overflowed the pending-epoch
    // queue (QS-DOC-03 §9 fix: start only when settled, defer answers until settled).
    let r = qs_fuzz::session_report(include_bytes!("regressions/session-rekey-queue-overflow.bin"));
    assert!(!r.mutated && r.closed, "{r:?}");
}
