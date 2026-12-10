# Stage 4 test record: direct networking ("Stage 4-lite")

| | |
|---|---|
| Date | 2026-12-10 |
| Stage | 4 (networking), the part that needs no server: QUIC transport, direct connections, LAN presence, the service shared by the CLI and the desktop app |
| Spec | QS-DOC-05 Draft v0.1, QS-DOC-03 §3, §5, §6 |
| Status | **Internal tests only.** Not a security audit and not externally reviewed. |

## 1. Scope

| Item | Contents |
|---|---|
| `qs-net` (new) | QUIC endpoint (quinn), TLS 1.3 with **X25519MLKEM768 only**, ephemeral ECDSA P-256 certificate per process, SHA-384 certificate pinning, ALPN `qs1`, the stream preamble and close codes, the exporter channel binding. The signaling envelope (`K_dir`, seal/open, plaintext codec, freshness, counters, replay window). LAN presence sockets (multicast, or unicast to listed addresses). Invitation addresses (`InviteAddress`). |
| `qs-core` (new) | The service: unlock/create, the QUIC accept loop, session-mode identification by envelope, QSH sessions with the DOC-03 timers, one session per pair (tie-break), the K_sig ratchet with fallback to the previous key, invitation pairing with user decisions, presence (announce and listen), the transfer engine per peer, a transfer list, an activity/security log and an event stream. Used by `qs` and the desktop app. |
| `qs-cli` | Rewritten on `qs-core`: `init`, `show`, `peers`, `revoke`, `invite`, `join`, `send`, `receive`, `run` (interactive). The Stage 3 loopback-TCP transport and its message demo were removed. |
| `qs-fuzz`, `fuzz/` | A sixth fuzz target, `network`. |
| QS-DOC-05 | New: the network protocol as implemented, and what is still missing (§9). |

## 2. Environment

macOS 27.2.1 (Apple silicon), Rust 1.100.1, debug builds. quinn 0.11.12 (quinn-proto 0.11.19), rustls 0.23.48, rcgen 0.13.2, aws-lc-rs 1.19.0 (aws-lc-sys 0.47.0), tokio 1.54.1. Fuzzing: `rustc 1.102.0-nightly`, cargo-fuzz 0.13.2.

## 3. Results

`cargo test --workspace`: **214 passed, 0 failed** (194 after Stage 5). `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets` is clean. `scripts/check-policy.sh` passes.

**Dependencies.** cargo-deny is not installed locally (CI runs it), so the same rules were checked by hand:
- No `rsa`, `openssl`, `openssl-sys` or `native-tls` in the tree.
- Every licence is satisfiable from `deny.toml`'s allow list.
- `ring` appears in `Cargo.lock` only as quinn-proto's dependency on `wasm32-unknown-unknown`. It is not compiled for macOS, Windows or Linux: `cargo tree -i ring` is empty for the host. TLS and QUIC packet protection use aws-lc-rs.

### 3.1 Transport and signaling (`crates/qs-net`)

| Test | What it shows |
|---|---|
| `both_sides_derive_the_same_channel_binding_with_the_pinned_certificate` (loopback) | With the server's certificate pinned, client and server derive the same non-zero 48-byte `EXPORTER-QuantumShield-v1` value; the preamble (purpose and envelope) and both streams arrive intact. |
| `a_wrong_certificate_pin_fails_the_connection` | A client pinning another certificate's SHA-384 does not connect. |
| `different_connections_have_different_channel_bindings` | Two connections between the same endpoints have different exporter values, so an envelope bound to one is useless on the other. |
| `a_non_quantumshield_preamble_is_refused` | A stream that does not start with `QS1C` is refused. |
| `presence_beacons_round_trip_over_loopback_multicast` | **Skipped on this machine:** macOS Local Network privacy refuses multicast sends from the test process (`EHOSTUNREACH`, §4). The unicast mode of the same socket is exercised end to end in §3.2. |
| Unit tests in `signal.rs`, `invite.rs` | Seal/open round trip; an envelope does not open under the reverse direction's key or another pair's key; flipping any single bit, or truncating, is rejected; freshness is exactly ±5 minutes; counters strictly increase; the 64-entry replay window (duplicates, too old, out of order); `lan_tag` changes with the minute and the direction. Invitation addresses round-trip within 255 bytes; malformed URLs, more than 4 addresses, unspecified, multicast and broadcast addresses and port 0 are refused. |

### 3.2 Two and three real services (`crates/qs-core/tests/two_devices.rs`)

Each test starts real `Core` services, each with its own data folder, passphrase and QUIC endpoint on 127.0.0.1.

| Test | What it shows |
|---|---|
| `pair_then_transfer_both_ways_over_quic` | Invitation pairing over QUIC: each side is shown the other's real fingerprint, and both approve. Then B→A: a 3 MB file and a nested folder, byte-identical, with no quarantine left. Then A→B over a new or reused session. The log records the session and never contains the passphrase. |
| `unpaired_and_revoked_devices_are_refused` | A device paired with A but not with B cannot address B. After A revokes C, C's connection is refused with `UNKNOWN_PEER` and a security log entry, and nothing from C reaches A's transfer list. |
| `declining_and_a_wrong_invitation` | A declined pairing stores nothing on either side, and the joiner is told. Garbage invitations and a device's own invitation are refused before any network traffic. |
| `pairing_survives_a_restart_and_a_wrong_passphrase_is_refused` | A wrong passphrase does not unlock. After a restart on a new port, a transfer succeeds once B is given the new address. This covers the advanced K_sig on both sides. |
| `presence_finds_a_restarted_device_and_delivers_a_queued_transfer` | Presence over unicast loopback. After one session (K_sig advanced), A shuts down and B queues a file for it. A restarts on a different QUIC port. **Only A's beacons** tell B where it is. The queued offer reaches A, is accepted and arrives intact, and B shows A online at its new address. |

Repeated 8 times in a row with no failure (multi-threaded runtime).

### 3.3 The CLI (`crates/qs-cli/tests/loopback.rs`, `scripts/demo-loopback.sh`)

Separate `qs` processes:

| Test | What it shows |
|---|---|
| `pair_send_revoke_over_loopback` | A wrong passphrase is refused. Then `invite`/`join` with `--yes`: each side prints the other's fingerprint, and the invitation is single use. `receive --accept-from B --once` and `send` deliver a 2.5 MB file and a nested folder, byte-identical. After `revoke`, B's next `send` fails and A logs `[security] Refused a connection`, with no offer shown. |
| `only_the_named_device_is_accepted_automatically` | With `--accept-from B`, an offer from C is put to the user. With no answer, it is declined and C's `send` reports it. A device that is not paired cannot start a transfer at all. |
| `weak_passphrase_and_usage_errors` | Weak passphrases and unknown commands are refused, and `join` without an identity fails. |
| `scripts/demo-loopback.sh` (manual) | Pairing, then a 5 MB random file and a folder from Bob to Alice. `cmp` and `diff -r` confirm the copies. |

### 3.4 Fuzzing

The new target `network` selects among three inputs:
- a signaling plaintext (oracle: canonical encoding);
- an envelope opened under a fixed pairwise key: the path a presence datagram or a connection preamble takes (oracle: whatever opens re-seals and re-opens to the same plaintext);
- an invitation `server_url` (oracle: only addresses a device can listen on, and a round trip).

| Run | Executions | Rate | Coverage at end | Result |
|---|---|---|---|---|
| Stable mutation runner, 20 000 iterations (seed 0x0E75) | 20 000 | n/a | n/a | No findings |
| libFuzzer, 15 minutes (seeds from `gen_corpus`) | 9 526 112 | 10 572/s | cov 626, ft 1127, corpus 132 | No findings |

### 3.5 Problems found and fixed during this stage

| Found by | Problem | Fix |
|---|---|---|
| `presence_finds_a_restarted_device…` | A transfer queued while the peer was offline waited up to a minute after the peer reappeared. Its offer is only queued when a session starts, and the background tasks applied the once-a-minute re-offer rule to it. | A peer with new work is marked as wanting a connection, which skips the re-offer rule. Failed attempts back off (5 s, doubling, at most once a minute), and a beacon with a new address resets the backoff. A connection failure is logged once per run of failures, not every attempt. |
| The CLI tests | `qs send` to an unreachable or refusing device never returned. | `--wait SECS` (default 120): give up and cancel if the device is not reached. |
| Review | Invitation addresses accepted unspecified, multicast and broadcast IPs and port 0, so a crafted invitation could point the joiner's first packet anywhere. | Refused (`is_listen_address`). The certificate pin already stopped the connection itself. |
| Review | The sender counted folders as files. | `Prepared::files()`. |

## 4. Not covered by these tests

* **Two real computers.** Everything above ran on one machine, over loopback. LAN multicast between two machines, Wi-Fi networks that filter multicast, and firewalls have not been tried.
  - On macOS, sending to the local network needs the user's **Local Network** permission. The desktop app declares `NSLocalNetworkUsageDescription`, so macOS asks.
  - Without the permission, presence logs how to grant it, and a device that cannot be found can be given an address by hand.
* **Windows and Linux.** CI runs the whole suite on Linux, macOS and Windows, but CI has not yet run on this branch: pushing it needs the GitHub token's `workflow` scope (see the README).
* **Long-lived sessions.** The 30-minute PQ rekey, the 50-minute KeyUpdate, the 10-minute idle close and the 24-hour limit are scheduled by `qs-core`. The protocol steps themselves are tested in `qs-proto`, but no test here runs for 30 minutes.
* **NAT traversal, relays, the rendezvous server, IPv6.** Not implemented (QS-DOC-05 §9).
* **Denial of service.** Not tested. See QS-DOC-05 §7 for the unauthenticated work a stranger can cause.

## 5. Limits that matter to users

* Devices must be on the same network, or one must be reachable at a routable address (for example over a VPN). There is no internet relay yet.
* Pairing needs both devices online at the same time. An invitation lasts 10 minutes and is single use.
* Transfers are resumable while both apps keep running, not across an app restart (QS-DOC-06 §10).
