# Stage 5 test record: secure file transfer (first increment)

| | |
|---|---|
| Date | 2026-12-10 |
| Stage | 5 (secure file transfer), first increment: the `qs-transfer` crate and QS-DOC-06 |
| Spec | QS-DOC-03 §11 and QS-DOC-06 Draft v0.1 |
| Status | **Internal tests only.** Not a security audit and not externally reviewed. |

## 1. Scope of this increment

| Item | Contents |
|---|---|
| `qs-transfer` | Pre-pass (`scan`: NFC names, symlinks and special files skipped and reported, leaves, Merkle roots, SHA-384); the signed manifest (ML-DSA, label `manifest`) and the pairwise offer checks; chunk keys and STREAM-style AEAD (`chunk`); control messages and bulk records (`messages`); the path sanitizer (`path`); quarantine, positional writes, no-clobber release with `name (n).ext`, OS quarantine attributes (`fsops`); and the per-peer `Engine`: offer, accept, decline, cancel, round-robin sending, need-list resume, leaf and chunk checks, release, `EntryComplete` and `Done`. |
| `qs-wire` | `Reader::peek_rest`, so the manifest signature is checked over exactly the bytes received. |
| `qs-fuzz`, `fuzz/` | A fifth fuzz target, `transfer`. |
| QS-DOC-06 | New: the file transfer protocol (messages, state, rules). §10 lists what this increment does not implement yet. |
| QS-DOC-03 §11 | `entries` vector widened to `<1..2^32-1>` (100 000 entries); chunk size range 64 KiB–2 MiB in QS1. |

Not in this increment (QS-DOC-06 §10): persistent transfer state sealed with the DSK and crash re-verification. Transfers survive disconnects while the app runs, not an app restart. The network transport that carries sessions between computers is Stage 4.

## 2. Environment

macOS (Apple silicon), Rust 1.100.1, debug build. Fuzzing: `rustc 1.102.0-nightly (3839a756d 2026-12-08)`, cargo-fuzz 0.13.2.

## 3. Results

`cargo test --workspace`: **194 passed, 0 failed** (163 before this increment). `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets` is clean. `scripts/check-policy.sh` passes.

### 3.1 End-to-end tests (`crates/qs-transfer/tests/transfer.rs`)

Two engines exchange records through a **real pair of QSH sessions** (handshake, record layer, both streams), with a hook that can drop, reorder, duplicate or rewrite any record.

| QS-DOC-03 §11.8 manipulation | Test | Detected by |
|---|---|---|
| Modified chunk | `modified_chunks_are_rejected_and_three_failures_cancel` | AEAD; at 3 failures the receiver cancels with `integrity` and tells the sender. Nothing is released and the quarantine folder is removed. |
| One bad chunk | `one_bad_chunk_is_dropped_and_recovered_by_resume` | AEAD; one failure is not fatal and the chunk is fetched again after reconnecting. |
| Reordered and duplicated chunks | `reordered_and_duplicated_chunks_are_harmless` | Positional writes and the per-entry bitmap. |
| Deleted chunk / truncated transfer | `a_truncated_transfer_never_completes` | The entry never completes, and no file appears under its real name. |
| Chunk spliced from another transfer | `chunks_spliced_from_another_transfer_or_entry_fail` | AEAD (`transfer_id`, entry and index are in the AAD and keys). |
| Edited manifest | `an_edited_manifest_is_rejected` | Manifest validation (size against chunk count). |
| Manifest signed by someone else | `an_offer_signed_by_anyone_but_the_session_peer_is_rejected` | ML-DSA signature against the session peer's pinned key. |
| Leaves that disagree with the signed root | `a_wrong_merkle_root_stops_the_entry_before_any_chunk_is_written` | Merkle root check before any chunk is accepted. |
| Path traversal and platform traps | `path_traversal_and_platform_traps_are_rejected` | `../`, absolute paths, `a/../b`, `CON`, backslashes, non-NFC names. Nothing is written. |
| Offer for another device; expired offer | `an_offer_for_someone_else_or_expired_is_rejected` | Recipient and lifetime checks. |
| Source changed after the pre-pass | `a_source_file_changed_after_the_pre_pass_is_caught` | The sender re-checks each chunk's leaf before sealing it (TOCTOU guard) and cancels with `source_changed`. |
| Replayed offer | `a_replayed_offer_is_not_offered_again` | Finished transfers are remembered; the receiver answers with `Done`, with no new prompt. |
| Stray records | `records_for_unknown_transfers_eventually_close_the_session` | More than 64 in one session ⇒ `PeerMisbehaving` (close the session). |

Behaviour tests: sizes 0 B, 1 B, chunk − 1, chunk, chunk + 1 and 3 chunks + 17 B arrive byte-identical with the right SHA-384; folders keep their structure, including empty folders; an existing file is never overwritten (`doc (1).txt`); two transfers share a session round-robin (the small one finishes first); a decline reaches the sender; after a disconnect, resume sends **only** the missing chunks.

### 3.2 Unit tests

`path` (traversal, reserved names, case-insensitive duplicates, file/folder clashes), `chunk` (Merkle tree against RFC 9162's split rule, seal/open, nonce and AAD binding), `messages` (round trips and strict decoding), `fsops` (no-clobber release).

### 3.3 Fuzzing

New target `transfer`. Oracles: control messages, `LeafHashes`, `Chunk` and signed manifests decode only canonical encodings; unknown control types are refused; a path that passes the sanitizer, or any path in a manifest that passes the offer checks, maps to a strict descendant of the destination through plain names only.

| Run | Inputs | Speed | Coverage | Result |
|---|---|---|---|---|
| Stable mutation runner (CI) | 10 000 | | | No findings |
| libFuzzer, 15 minutes (seeds from `gen_corpus`) | 9 608 827 | 10 664/s | cov 1560, ft 5850, corpus 1598 | No findings |

### 3.4 Not covered yet (Stage 5 test list in QS-DOC-04)

- 1 GB and ≥ 50 GB files (segment-key rollover is unit-tested in `qs-crypto`, not end to end).
- 10⁵ small files and deep trees; disk full.
- `kill -9` and resume (needs persistent state, QS-DOC-06 §10).
- Throughput against raw QUIC (needs the Stage 4 transport).
- Unpaired or revoked sender: enforced by the session layer (QSH pins the peer) and by the signature check above, but not tested end to end over a network yet.

## 4. Limits of this evidence

These are the developer's own tests on one machine. They show that each manipulation in QS-DOC-03 §11.8 is detected in this implementation. They do not show the absence of other bugs, and they are not an audit.
