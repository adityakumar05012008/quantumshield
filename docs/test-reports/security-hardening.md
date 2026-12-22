# Security hardening test record

| | |
|---|---|
| Date | 2026-12-10; §9 added 2026-12-11; §10 added 2026-12-22 |
| Branch | `stage7`. The suite was re-run on commit `bb1962b`, after every code change in this record. |
| Covers | Fixes and checks QS-VR-001 to QS-VR-007 of the [vulnerability register](../vulnerability-register.md); fuzzing of stored files; the Tamarin model of pairing by address; the supply-chain checks. §9: the V4 review's changes (QS-VR-009, QS-VR-019 to QS-VR-022) |
| Status | **Internal tests only, on one Mac.** Not audited. Linux and Windows were not tested locally. CI's first run on them failed (§7); its run on commit `8f56851` passed (§9). |

Every number below was measured on the date above, on the machine in §1. Nothing is estimated.

## 1. Environment

| | |
|---|---|
| Machine | Apple M5, 10 cores, 16 GiB, macOS 27.2.1 |
| Rust | 1.100.1 (stable); 1.102.0-nightly of 2026-12-08 for libFuzzer only |
| Tools | cargo-fuzz 0.13.2 · Tamarin 1.12.0 with Maude 3.5.1 · cargo-deny 0.22.3 · cargo-cyclonedx 0.5.10 · Node 26.7.0 · npm 11.19.0 |

## 2. Full suite

These are the checks CI runs, run locally on commit `bb1962b`:

| Check | Result |
|---|---|
| `cargo fmt --all --check`, workspace and desktop shell | Clean |
| `cargo clippy --all-targets` with `-D warnings`, workspace and desktop shell | Clean |
| `cargo test --workspace` | **261 passed, 0 failed**, 0 ignored; 14 s wall clock with the code already built |
| Desktop shell `cargo test` | 6 passed, 0 failed (5 unit tests, 1 IPC test) |
| `tsc --noEmit` (desktop web view) | Clean |
| `scripts/check-policy.sh` | Pass: no RSA, no `unsafe` allowance, every GitHub Action pinned to a commit SHA |

The policy check's new rule was also tested on a scratch workflow. It rejected `actions/checkout@v4` and accepted a SHA-pinned action and a local `./` action.

## 3. Tests for each fix

| Issue | Tests | Result |
|---|---|---|
| QS-VR-001 connection flood | 4 admission unit tests; `no_resumption_no_tickets_no_early_data`; the flood test (§4) | All pass |
| QS-VR-002 disk space | `space_rules`; `accepting_needs_room_on_the_disk` (two devices, 0.55 s) | All pass |
| QS-VR-003 auto-lock | 3 unit tests in `autolock`; the desktop IPC test (locks through the real command path) | All pass |
| QS-VR-004 secrets in logs | `planted_secrets_never_reach_logs_events_or_the_data_folders` (0.68 s); `no_secret_is_stored_in_the_clear`; the IPC test's passphrase check | All pass |
| QS-VR-005 apps and scripts | 4 unit tests in `kinds`; `offers_say_which_files_can_run_code` (0.53 s); the UI check below | All pass |
| QS-VR-006 history order | `records_out_of_order_are_refused`; the saved input `storage-history-order.bin` replayed by `smoke_seeds` | All pass |
| QS-VR-007 rekey | The Stage 3 regression tests, run as part of the workspace suite | All pass |

**UI check (QS-VR-005).** The desktop web view was run in a browser with the development mock (`mock.html`, fake data). An offer holding `Tools/Setup.app` and `Tools/install.command` shows the notice "This offer includes 2 apps or scripts: Tools/Setup.app, Tools/install.command." No real app or file was involved.

## 4. Bounded local flood (QS-VR-001)

`a_connection_flood_from_one_address_is_capped_and_the_device_keeps_working` starts a device on 127.0.0.1 with small admission limits: 4 connections per address, 16 in total, and a Retry above 8. It then:
1. opens 64 QUIC connections at once from one synthetic client;
2. measures how long until every attempt has returned, admitted or turned away;
3. closes them, starts a second device, and checks that it pairs and transfers a file normally.

All traffic stays on the loopback interface of the test machine.

| Run | Attempts | Admitted | Time until all were decided | Test process |
|---|---|---|---|---|
| Through `cargo test`, 5 runs | 64 | 4 every time | 24.9, 26.6, 26.8, 27.5, 28.2 ms | 0.87–0.93 s |
| Test binary under `/usr/bin/time -l`, 3 runs | 64 | 4 every time | 13.7, 13.9, 17.0 ms | 0.70–0.76 s wall, 0.26–0.27 s user CPU, 0.02–0.03 s system CPU, peak resident memory 95.8–96.1 MB |

The test process includes setting up both devices, the flood, a pairing and a transfer, so its CPU time and memory are upper bounds for the flood alone. The `cargo test` runs were made while the 15-minute libFuzzer run (§5) was using one core, which may explain why they were slower.

This is a small, bounded test on one machine. It shows the limits work as designed. It does not measure behaviour under many senders, over a real network, or for long.

## 5. Fuzzing the stored files (QS-VR-006)

A new target, `storage`, covers:
- the security log;
- the four sealed tables (trust store, history, pending transfers, log head);
- the `pending.db` and `history.db` plaintexts;
- saved transfer state.

Its oracles are described in `crates/qs-fuzz/src/lib.rs`.

| Run | Inputs | Time | Result |
|---|---|---|---|
| Stable runner, first run | 217 | under 1 s | **1 finding:** `history.db` accepted records out of order (QS-VR-006). Fixed. |
| Stable runner after the fix, `QS_FUZZ_ITERS=3000000`, release | 3,000,000 | 17 s | No finding |
| libFuzzer (`cargo +nightly fuzz run storage`), from 11 seeds, after the fix | 4,176,399 | 901 s; 4,635 inputs/s | **No crash, no oracle failure.** Coverage 1,076 → 1,540 edges; 1,776 new inputs; corpus 356 inputs (406 KB); peak memory 461 MB |
| Stable runner in the normal test suite (all targets, release) | 20,000 for `storage` | 0.16 s for all 8 runner tests | Pass |

Fifteen minutes is short. QS-DOC-04 asks for at least 24 hours per target before release. The CI job runs each target, `storage` included, for 1 hour when started by hand. It has not been run for `storage` yet.

## 6. Formal model: pairing by address

Tamarin 1.12.0 with Maude 3.5.1 was run on `formal/qsh.spthy`, one process per lemma, six at a time:
- **All 17 lemmas verified**, in 24–86 s each, wall clock.
- That includes the 4 new lemmas for pairing by address: executability, agreement for each side, and key secrecy.
- The 13 earlier lemmas were re-proven on the changed file.

**Negative check.** The comparison of fingerprints was removed from a scratch copy of the model. Tamarin then falsified both agreement lemmas for pairing by address in 19 s and 25 s, with 12-step traces in which a man in the middle pairs with each side.

Per-lemma results are in [`formal/README.md`](../../formal/README.md). The model is symbolic: it idealises the cryptography and is not a computational proof.

## 7. Supply chain and CI

| Check | Result |
|---|---|
| `cargo deny check`, workspace (189 packages) | advisories, bans, licences, sources: all ok |
| `cargo deny check advisories bans sources`, desktop shell (510 packages) | All ok. 19 crates appear in two versions: a warning only. |
| `cargo deny check licenses`, desktop shell | 6 crates outside the allow-list (MPL-2.0, Zlib), through Tauri; for the owner to decide ([dependency audit](../dependency-audit.md) §3) |
| `npm audit` (65 packages) and `npm audit --omit=dev` (6) | 0 vulnerabilities |
| Bills of materials | CycloneDX 1.5 files made locally: 286 components (desktop shell), 92 (`qs-cli`), 6 (npm) |
| Pinned actions | 6 actions pinned to SHAs; each SHA checked to be a real commit of its repository |

**CI on GitHub.** The workflow has run once, on push of commit `e1c1636` (before this work):

| Job | Result |
|---|---|
| Policy, format, dependencies | Passed |
| Desktop app (macOS) | Passed |
| Tests (macOS) | Passed |
| Tests (Linux) | **Failed:** `one_send_to_two_devices_makes_independent_transfers` timed out waiting for a confirmation |
| Tests (Windows) | **Failed:** `a_moved_source_or_a_missing_folder_drops_the_transfer_on_restart`: renaming the destination folder gave "Access is denied" |

The failures are recorded as QS-VR-018. Both causes were found and fixed after this record was first written:
- **Linux:** a race in the app's invitation bookkeeping, reproduced locally.
- **Windows:** a test that renamed a folder holding an open file. The receiver now also closes its files when a session ends.

None of the CI changes has run on GitHub yet, because nothing was pushed. That covers these fixes, the `sbom` job, the desktop `cargo deny` and the pins.

## 8. Not covered

- **Linux and Windows.** No local runs. CI passed there later (§9).
- **Long fuzzing.** None of at least 24 hours.
- **Load beyond the bounded flood.** No sustained or multi-sender load, network throughput or recovery test. Sustained and multi-sender floods on loopback were added on 2026-12-11 ([load tests](load-tests.md)); network throughput and recovery are still not tested.
- **The real keychain.** The OS keychain is not used (QS-VR-008), and tests do not touch it.
- **Signed or reproducible builds.** None exist (QS-VR-012).
- **External review.** None of any kind (QS-VR-011).

## 9. V4 review changes (2026-12-11)

Commit `01f04d0`, on the machine in §1. Each change and its checks are described in the register.

**Suite**, run on that commit:

| Check | Result |
|---|---|
| `cargo fmt --check`, workspace and desktop shell | Clean |
| `cargo clippy --all-targets` with `-D warnings`, workspace and desktop shell | Clean |
| `cargo test --workspace --no-fail-fast` | **273 passed, 0 failed**, 0 ignored; 60 s including the build |
| Desktop shell `cargo test` | 8 passed, 0 failed (7 unit tests, 1 IPC test) |
| `tsc --noEmit` (desktop web view) | Clean |
| `scripts/check-policy.sh` | Pass: also covers the new CodeQL workflow and the attestation step, both pinned to commit SHAs |
| `cargo deny check`, workspace; `advisories bans sources`, desktop shell | All ok |
| `npm audit` | 0 vulnerabilities |
| `qs-core` and its tests, `cargo check --target aarch64-linux-android` | Builds (the Linux and Android branch of the core-dump code) |

**Tests for each change:**

| Issue | Tests | Result |
|---|---|---|
| QS-VR-009 core dumps | `core_dumps_are_off_and_cannot_be_turned_back_on`: the limit reads 0/0 and cannot be raised | Pass (macOS) |
| QS-VR-019 text-direction characters | `rejects_text_direction_characters`; 2 tests in `qs_proto::text`; `new_labels_refuse_text_direction_characters_but_stored_ones_still_load`; `a_device_name_with_a_text_direction_character_is_refused`; `a_peer_name_with_a_text_direction_character_is_shown_neutralised` (two devices) | All pass |
| QS-VR-020 data folder | `the_identity_folder_is_owner_only` | Pass |
| QS-VR-021 navigation | `only_the_apps_own_pages_are_allowed`, `the_development_server_only_when_configured`; a debug build with the bundled interface started and logged no blocked navigation | All pass |

**The test can fail.** With the neutralising removed from `qs-core`, `a_peer_name_with_a_text_direction_character_is_shown_neutralised` failed: the name came back with U+202E in it. It passed again once the code was restored.

**On this Mac.** The desktop app's data folder was `drwxr-xr-x` before the change, with every file in it `-rw-------`. It and the folder set aside on 2026-12-10 were set to `drwx------` by hand.

**CI on GitHub.** Run 48597198411, push of commit `8f56851` (before this change): every job passed, including the tests on Linux, macOS and Windows (QS-VR-018). After the push of `bc5ce52` (2026-12-10): CodeQL ran, and its 25 warnings were read one by one, with none a secret in the code (QS-VR-022). The Linux tests passed, including the core-dump test. The Windows job failed on an unused import in that test's module, fixed in `b4025d1` (QS-VR-009). The attestation step runs from the next tag.

**Not covered:** core dumps on Windows (nothing is done there); the navigation guard against a real malicious page (there is no way to inject one, so only the predicate and a normal start were tested).

## 10. Sending to a device that is off (2026-12-22)

Commit `a3994d4`, on the machine in §1 (now with Xcode 27.3). It adds three choices, each off by default: saving what a chosen device sends without asking (QS-VR-027), staying unlocked while sent files wait, and staying reachable in the background on Android. It also repairs the Android scanner (QS-VR-028).

**Suite:**

| Check | Result |
|---|---|
| `cargo fmt --check` and `cargo clippy --all-targets` with `-D warnings`, workspace and app | Clean |
| The app's clippy for `aarch64-linux-android` and, library only, `aarch64-apple-ios` | Clean |
| `cargo test --workspace` | **376 passed, 0 failed** |
| App `cargo test` | 18 passed, 0 failed (16 unit tests, 2 IPC tests) |
| `cargo test --release -p qs-fuzz --test stable_runner` | 8 passed, 0 failed |
| [Load tests](load-tests.md), release build | The two floods of 20 s pass: 11 transfers during the connection flood all completed, and the paired device stayed visible in 40 of 40 samples of the beacon flood. The test with many senders does not run on macOS |
| `tsc --noEmit`, `npm audit --omit=dev`, `scripts/check-policy.sh` | Clean; 0 vulnerabilities; pass |
| `cargo deny check`, workspace; `advisories bans sources`, app | All ok |

**Tests for each change:**

| Change | Tests |
|---|---|
| Saving without asking | `a_chosen_device_saves_without_asking_and_the_others_still_ask`, `saving_without_asking_needs_more_room_on_the_disk` (two devices), `auto_accept_roundtrips_and_stays_strict`; the IPC test (the command, and its refusal for other windows) |
| Files that wait for a device | `everything_sent_to_a_device_while_it_was_off_arrives_by_itself` (two devices); four tests of the queue in `qs-transfer` |
| Staying unlocked | `only_the_users_own_waiting_sends_hold_it_off_and_only_if_chosen`; through the real commands, `a_file_that_waits_for_its_device_holds_off_the_lock_only_if_chosen` |
| Notifications and staying awake | six tests in `alerts`, among them `arrived_files_are_counted_for_each_device_without_naming_them` and `stays_awake_only_out_of_sight_and_only_while_something_moves` |
| The Android service, notifications and scanner themselves | By hand in the emulator ([record](android-emulator.md), §6). No automated test runs on Android |

**Not covered:** a real phone; what a taken-over device can do within the limits (QS-VR-027); the network traffic of the QR code reader.
