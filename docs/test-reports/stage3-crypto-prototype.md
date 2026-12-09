# Stage 3 test record: cryptographic prototype

| | |
|---|---|
| Date | 2026-12-10 |
| Stage | 3 (cryptographic prototype), first and second increments |
| Spec | QS-DOC-03 Draft v0.1 plus the clarifications listed below |
| Status | **Internal tests only.** Not a security audit, not formally analysed, not externally reviewed. |

## 1. Scope of this increment

| Crate | Contents |
|---|---|
| `qs-crypto` | Typed layer over aws-lc-rs 1.19.0: SHA-384, HMAC-SHA-384, HKDF-SHA-384 with `qs1 ` labels, AES-256-GCM chains, chunk keys and one-shot keys (no caller-supplied nonces), ML-KEM-768/1024 (+X25519), ML-DSA-65/87 with purpose-labelled `SigInput`, and startup self-tests. |
| `qs-wire` | A dependency-free, strict TLS-presentation-language codec (ADR-0002). |
| `qs-proto` | Sans-IO QSH handshake (session, `pairing_invite`, `pairing_manual`), IdentityDocument, DeviceId and fingerprints, the suite pinning rule, the key schedule, the record layer with Padmé, KeyUpdate, PQ rekey and orderly close. **Second increment:** pairing above the handshake (`pairing.rs`): the `QS1INV:` invitation payload, the inviter's invitation rules (10 minutes, single use, burned after 3 failures) and the `PairingDecision` exchange. |
| `qs-identity` | **Second increment.** KWK from Argon2id (passphrase path, strength gate) or a `SecretStore` (OS-keystore boundary, ADR-0003). KWK-sealed `identity.key` and `dsk.key`, the trust store with permanent tombstones sealed under `K_tbl("trust")`, atomic owner-only file writes. `qs-crypto` gained `StorageKey` (random-nonce AEAD for data at rest). |
| `qs-cli` | **Second increment.** The `qs` developer CLI: `init`, `show`, `invite`, `join`, `peers`, `revoke`, `listen`, `send` over a plain-TCP demo transport. `scripts/demo-loopback.sh` runs two installations on one machine. |
| `qs-fuzz`, `fuzz/` | **Second increment.** Four fuzz targets with oracles (decoders, invitation, handshake, session), a stable mutation runner, and the cargo-fuzz layout for libFuzzer. |
| `formal/` | **Second increment.** Draft Tamarin model of QSH (session and invitation pairing). Not yet run. |
| `.github/workflows/ci.yml` | **Second increment.** CI for Linux, macOS and Windows, plus a weekly libFuzzer job. Not yet run: there is no remote repository. |

Not in Stage 3: the transfer layer (§11, Stage 4), GKM (§12, Stage 6), the real network transport (Stage 4) and the OS-keystore adapter (ADR-0003, Stage 5).

## 2. Environment

macOS (Apple silicon), Rust 1.100.1 (pinned in `rust-toolchain.toml`), aws-lc-rs `=1.19.0`, debug build.

Independent test sources (dev-dependencies only):
- `wycheproof` 0.7.0, the C2SP/Wycheproof vectors.
- RustCrypto `ml-kem` 0.3.7 and `ml-dsa` 0.1.3.
- RustCrypto `hkdf` 0.13, `sha2` 0.11 and `aes-gcm` 0.11.

## 3. Results

`cargo test --workspace`: **160 passed, 0 failed** (119 in the first increment).
- `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets` is clean under the workspace lints: `unsafe_code = forbid`; `unwrap/expect/panic` denied in library code; the RSA types are disallowed.
- `scripts/check-policy.sh` passes.
- `cargo fmt --check` passes.
- Both RSA checks were confirmed to fire. A throwaway crate that used `aws_lc_rs::rsa::KeyPair` failed clippy (`disallowed_types`) and the policy script.

| Suite | Test binary | Tests |
|---|---|---|
| qs-crypto | unit (incl. Wycheproof, differential, proptest, `StorageKey`) | 39 |
| qs-wire | unit (incl. proptest) | 7 |
| qs-proto | unit (suite, identity, messages, schedule, record, pairing) | 29 |
| qs-proto | `tests/handshake.rs` | 8 |
| qs-proto | `tests/session.rs` | 14 |
| qs-proto | `tests/adversarial.rs` | 29 |
| qs-proto | `tests/pairing.rs` | 8 |
| qs-identity | unit (KWK, files, trust store, install) | 16 |
| qs-cli | `tests/loopback.rs` (real `qs` processes over loopback TCP) | 3 |
| qs-fuzz | `tests/smoke_seeds.rs`, `tests/stable_runner.rs` | 7 |

### 3.1 Known-answer and differential testing (`qs-crypto`)

| Primitive | Independent check |
|---|---|
| HKDF-SHA-384 | All Wycheproof `hkdf_sha384` vectors. `Expand-Label` checked against RustCrypto `hkdf` over the same encoded label. |
| HMAC-SHA-384 | All Wycheproof `hmac_sha384` vectors. RFC 4231 TC1. |
| AES-256-GCM | Wycheproof `aes_gcm`: every 256-bit-key, 96-bit-IV, 128-bit-tag group, in both directions. Checked against RustCrypto `aes-gcm`. |
| ML-KEM-768/1024 | Wycheproof `keygen_seed`: pairwise with the expanded dk, plus RustCrypto seed expansion equals `ek`. `semi_expanded_decaps`, including invalid keys. `encaps`: every invalid `ek` (modulus check) rejected, every valid one accepted. Seed-based decaps vectors via RustCrypto expansion. Differential encaps/decaps against RustCrypto. |
| X25519 | All Wycheproof `x25519` vectors. Every all-zero shared secret is rejected. |
| ML-DSA-65/87 | Wycheproof `verify`: every valid signature accepted and every invalid one rejected (non-empty FIPS 204 contexts skipped, since QS never uses them). `sign_seed`: our seeded keygen reproduces the vector public keys. Differential test against RustCrypto `ml-dsa` in both directions. |
| SHA-384 | FIPS 180-4 "abc". |

### 3.2 Threat-model coverage (QS-DOC-02 §6)

| Threat | Tests (`crates/qs-proto/tests/…`) |
|---|---|
| T-2 MITM at session setup | `adversarial::mitm_impersonating_responder_is_rejected`, `mitm_impersonating_initiator_is_rejected`, `substituted_kem_key_breaks_the_handshake`, `split_quic_termination_is_detected_by_channel_binding`, `pinned_key_change_rejected`, `reflection_to_self_rejected` |
| T-3 Modification, reordering, dropping, injection | `adversarial::any_modified_byte_aborts_the_handshake` (> 100 sampled single-byte flips across all three flights), `replayed_reordered_dropped_or_cross_session_records_are_fatal`, `injected_plaintext_after_server_hello_rejected`; `record` unit tests (header is AAD, all-zero inner plaintext) |
| T-4 Handshake replay | `adversarial::replayed_initiator_flight_fails_in_a_new_handshake` |
| T-5 Record replay | `adversarial::replayed_reordered_dropped_or_cross_session_records_are_fatal`; `qs-crypto` `aead::chain_roundtrip_and_ordering` |
| T-7 Downgrade | `adversarial::suite_downgrade_to_pq_only_is_rejected`, `suite_rewrite_is_caught_even_if_responder_would_accept_it`, `unknown_suite_and_version_rejected`, `disabled_suite_rejected`, `high_suite_requires_mldsa87_on_both_sides`, `mode_rewrite_from_session_to_manual_pairing_rejected` |
| T-9 MITM at pairing | `adversarial::pair_proof_without_the_invitation_secret_fails`, `invitation_mismatch_or_absent_rejected`, `joiner_rejects_a_responder_that_is_not_the_qr_device`, `manual_pairing_requires_an_open_lookup_code`; `pairing::invite_both_approve_yields_matching_outcomes`, `rejection_by_either_side_stores_nothing`, `manual_requires_fingerprint_confirmation`, `peer_claiming_a_different_pinned_suite_is_fatal`, `duplicate_or_malformed_decisions_are_fatal`, `high_profile_against_mldsa65_cannot_be_approved`; `pairing` unit `slot_rules` (expiry, single use, 3 failures) |
| T-12 Unsolicited connection | `adversarial::unknown_initiator_rejected` (no ConnectOffer means no session mode); `qs-cli loopback::a_different_paired_device_cannot_take_the_expected_peers_session` |
| T-13 Disk theft | `install::tampered_files_rejected` (any byte of any file), `files_cannot_be_swapped_between_installations`, `files_are_private` (0600 / 0700), `create_unlock_roundtrip_with_keystore` (nothing opens without the keystore entry); `aead::storage_key_roundtrip_fresh_nonces_and_tamper` |
| T-14 Offline passphrase guessing | `kwk::floor_is_enforced`, `strength_gate`, `install::weak_passphrase_refused_and_nothing_written`, `passphrase_path_and_trust_persistence` (wrong passphrase refused); `loopback::weak_passphrase_and_usage_errors` |
| T-15 Revoked device | `adversarial::revoked_peers_rejected_on_both_sides`; `trust::revocation_is_permanent_and_blocks_re_adding`; `loopback::pair_message_revoke_over_loopback` |
| T-18 Parser attacks | Fuzz targets (§3.4); `adversarial::truncated_and_oversized_input`, `wrong_key_share_sizes_rejected`, `invalid_mlkem_key_rejected`, `all_zero_and_low_order_x25519_rejected`, and three proptests feeding arbitrary bytes to the responder and to established sessions; `qs-wire` and `messages` proptests (decoders never panic) |
| T-20 Secrets in logs | By construction: secret types implement neither `Debug` nor `Display` and are zeroised on drop. Not tested dynamically. |
| T-22 Session-state theft | `session::pq_rekey_started_by_either_side_in_every_suite`, `repeated_rekeys`, `simultaneous_rekey_initiator_wins`, `bulk_marker_overtaking_control_waits_for_rekey`, `explicit_key_update_each_stream`, `automatic_key_update_on_record_limit` / `_byte_limit`, `receiver_enforces_its_own_limits` |

Every handshake failure test also asserts that the peer-visible code is the generic `QS_HANDSHAKE_FAILURE` (QS-DOC-03 §7.6).

### 3.3 Measured handshake sizes

| Suite | Measured (bytes on the wire) | QS-DOC-03 §7.7 estimate |
|---|---|---|
| `0x0101` Standard | 13 414 | ≈ 13 300 |
| `0x0102` PQ-only | 13 350 | ≈ 13 200 |
| `0x0103` High | 18 566 | ≈ 17 900 |

The difference is Padmé padding of the encrypted handshake records.

### 3.4 Fuzzing

Each target checks an oracle, not only "does not crash":

| Target | Oracle |
|---|---|
| `decoders` (ClientHello, ServerHello, IdentityDocument, IdentityVerify, KeyUpdate, RekeyShare, KwkHeader, WrappedFile, trust store, handshake framing) | Anything that decodes re-encodes to exactly the input (strict, canonical). |
| `invitation` | A parsed invitation re-encodes and re-parses to the same fields. |
| `handshake` (scripted bit flips and truncations of any flight) | Unmodified: both sides complete with one session ID. Any modified byte: the two sides never both complete. |
| `session` (scripted sends, KeyUpdates, rekeys including simultaneous ones, close, fragmentation, corruption, drops, wrong-stream delivery, injection) | Honest scripts: `feed` never fails, and every message arrives once, in order, per stream. A smoke test confirms the oracle is not vacuous: the honest seed script delivers 4 messages through 3 rekeys and closes. |

| Run | Result |
|---|---|
| Stable mutation runner, release build, `QS_FUZZ_ITERS=100000` (100 000 mutated inputs per target, 35 s) | No findings. |
| Same runner, first debug run | One finding, in the **harness**: two flips of the same bit cancelled out, yet the oracle counted the input as modified. The oracle now compares bytes. No protocol defect. |
| libFuzzer (`fuzz/`, coverage-guided) | **Not run.** It needs a nightly toolchain and `cargo-fuzz`, which are not installed here. The CI workflow has a weekly 1-hour-per-target job. |

### 3.5 End-to-end demo

`scripts/demo-loopback.sh` creates two passphrase-protected installations and pairs them with an invitation over loopback TCP. Each side shows the other's real fingerprint and asks for approval (`--yes` in the script). The script then opens a QSH session and delivers a message. Both sides print the same session ID. `qs-cli/tests/loopback.rs` automates this with real processes, adds revocation, and checks that a different paired device cannot take a session meant for another.

### 3.6 Not run in this environment

| Item | Status |
|---|---|
| Tamarin model (`formal/qsh.spthy`) | Drafted, **not run**. Tamarin is not installed. Until it runs, no lemma is claimed. |
| CI workflow | Written, **not run**. There is no remote repository. Linux and Windows have not been built. |
| `cargo-deny` / `cargo-audit` / `cargo-vet` | Configured (`deny.toml`) or planned, **not run**. |
| NIST ACVP vectors | **Not downloaded.** KATs come from Wycheproof (C2SP) and differential tests. |
| OS keystore | No adapter yet (ADR-0003). It was deliberately not exercised against this Mac's Keychain. |

## 4. Specification clarifications made while implementing

These are now in QS-DOC-03. Reviewers should check them.

1. **Encrypted handshake messages** use a new record content type, `handshake(4)`, with one message per record and Padmé padding (§7.1, §8.2).
2. **Control-record envelope** `uint16 msg_type ‖ body`. QSH reserves `0x0001` RekeyInit, `0x0002` RekeyResp and `0x0003` Close, and the application gets types `≥ 0x0100`. Content types are bound to streams (§8.2). `RTH` covers the encoded RekeyInit/RekeyResp structures (§9).
3. **Padmé cap.** Padding stops at `2^22 + 2^13 − 16` bytes of inner plaintext, so a near-maximum record cannot exceed the record limit (§8.5).
4. **Rekey across streams.** A bulk-stream `KeyUpdate{adopt}` can arrive before the control-stream `RekeyResp`. That chain then stops reading until the rekey completes, and at most two pending epochs may queue (§9).
5. **Early suite check.** In session mode, R checks the pinned suite against the ClientHello at once, because the authenticated ConnectOffer already named the peer (§7.2).
6. **Reflection.** Both sides reject a peer whose DeviceId equals their own (§7.4).
7. **aws-lc-rs limitation** (ADR-0001 addendum). `encapsulation_key()` fails for an imported raw ML-KEM dk. This has no effect on QS, because decapsulation keys are always generated in-process.
8. **Keys that are not HKDF secrets** (DSK, Argon2id output) go through `HKDF-Extract` (salt `0^48` unless named) before `Expand-Label` (§2.3, §14).
9. **Key-file formats** (§4.4). `identity.key` stores the 32-byte ML-DSA seed plus the identity document. Every KWK-sealed file's AAD includes the exact `kwk.header` bytes, so KDF parameters cannot be swapped or lowered. `kwk.header` is written last.
10. **`PairingDecision`** wire format and rules (§5.3): control type `0x0100`, one decision per side, approval only with a usable pinned suite (and the comparison tick in manual mode), and a fatal error on a mismatched suite or a second decision.
11. **Invitation text** (§5.1): canonical base32 only; version 0 is malformed; what counts as a failed attempt.
12. **New open item, §18 Q11: trust-store rollback.** The Stage 3 sealed `trust.db` cannot prove it is the latest. Restoring an older copy could undo a revocation on that device.

## 4a. Stage 3 exit criteria (QS-DOC-04) — where they stand

| Criterion | Status |
|---|---|
| All KATs and differential tests pass on all three OSes | macOS (Apple silicon) only. Linux and Windows wait for the first CI run. |
| Every adversarial test fails closed with the generic error | Met on macOS. |
| Fuzzers run 1 h each in CI without findings | **Not met.** Only the stable runner has run (100 000 inputs per target). |
| A reviewer can read `qs-proto` against DOC-03 line by line | Ready for review. Clarifications 1–12 are in DOC-03. |
| Tamarin model drafted with initial lemmas | Drafted. Not run. |

## 5. Limits of this evidence

- Correct behaviour on the inputs tested is not proof of security. The protocol still needs the Tamarin model and external review (QS-DOC-03 §18). The code needs fuzzing (Stage 3/4 fuzz targets) and an independent audit before any release claim.
- There is no side-channel testing. Constant-time behaviour relies on aws-lc-rs and on `ct_eq` for MAC comparisons.
- `cargo-deny`, `cargo-audit` and `cargo-vet` are configured or planned, but were not run in this increment.
- Timeouts and back-off belong to the caller (`qs-core` and signaling) and are not exercised. The invitation rules are implemented in `InvitationSlot`, and the CLI applies them.
- The developer CLI reads the passphrase from `QS_PASSPHRASE` or standard input, and its TCP transport has no outer channel to bind. Both are fine for a developer tool. Neither is how the product will work.
- Stage 3 stores trust records in one sealed file, which does not stop rollback (§18 Q11).
- Zeroisation covers QS-owned buffers (`zeroize`). HKDF PRKs and AEAD key schedules live inside aws-lc-rs objects, and their erasure depends on that library.
