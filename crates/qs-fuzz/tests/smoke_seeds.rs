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
    for s in seeds::storage() {
        qs_fuzz::storage(&s);
    }
}

#[test]
fn storage_seeds_are_genuine() {
    let s = seeds::storage();
    let (entries, problem) = qs_identity::fuzzing::security_log(&s[0][1..]);
    assert_eq!((entries.len(), problem), (qs_fuzz::LOG_MESSAGES.len(), None), "the whole log verifies");
    let (cut, problem) = qs_identity::fuzzing::security_log(&s[1][1..]);
    assert!(cut.len() < entries.len() && problem.is_none(), "a torn last entry is dropped quietly");
    for (i, &(t, n, p)) in qs_fuzz::TABLE_CONTENTS.iter().enumerate() {
        assert_eq!(qs_identity::fuzzing::open(t, &s[3 + i][1..]), Some((n, p.to_vec())));
    }
    assert!(qs_core::fuzzing::pending(&s[7][1..]).is_some());
    assert!(qs_core::fuzzing::history(&s[8][1..]).is_some());
    assert_eq!(qs_transfer::fuzzing::saved_engine_state(&s[9][1..]), Some((1, 1, 1)), "saved state decodes in full");
}

#[test]
fn network_seeds_reach_the_deep_paths() {
    use qs_net::invite::InviteAddress;
    let s = seeds::network();
    assert!(qs_fuzz::network_key().open(&s[2][1..]).is_ok(), "sealed seed opens");
    assert!(InviteAddress::parse(std::str::from_utf8(&s[4][1..]).unwrap()).is_some());
    assert!(InviteAddress::parse(std::str::from_utf8(&s[5][1..]).unwrap()).is_some());
    let [.., line, bare] = &s[..] else { panic!("no seeds for lines") };
    assert!(qs_fuzz::network_key().open(&line[1..]).is_ok(), "the first message on a line opens");
    assert!(InviteAddress::parse(std::str::from_utf8(&bare[1..]).unwrap()).unwrap().addrs.is_empty());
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
    // Stable runner, 2026-12-10: history.db records out of order decoded, then encoded in
    // another order (fix: decoding refuses records out of order).
    let input = include_bytes!("regressions/storage-history-order.bin");
    assert!(qs_core::fuzzing::history(&input[1..]).is_none());
    qs_fuzz::storage(input);
}
