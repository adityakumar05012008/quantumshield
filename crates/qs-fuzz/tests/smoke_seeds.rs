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
