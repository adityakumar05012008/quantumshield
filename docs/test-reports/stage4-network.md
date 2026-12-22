# Stage 4 test record: direct networking ("Stage 4-lite")

| | |
|---|---|
| Date | 2026-12-10; stage N1 added 2026-12-18 (§6), stage N3 2026-12-19 (§7), reconnecting after a cut 2026-12-19 (§8), Tailscale support 2026-12-21 (§9) |
| Stage | 4 (networking), the part that needs no server: QUIC transport, direct connections, LAN presence, the service shared by the CLI and the desktop app |
| Spec | QS-DOC-05 Draft v0.1 (v0.2 for §6), QS-DOC-03 §3, §5, §6 |
| Status | **Internal tests only.** Not a security audit and not externally reviewed. |
| See also | Devices on different networks with nothing to set up, and the first tests between real networks: [lines](lines.md) (2026-12-22) |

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
* **NAT traversal, relays, the rendezvous server.** Not implemented (QS-DOC-05 §9). IPv6 was added in stage N1 and is tested on loopback only (§6).
* **Denial of service.** Not tested. See QS-DOC-05 §7 for the unauthenticated work a stranger can cause.

## 5. Limits that matter to users

* Devices must be on the same network, or one must be reachable at a routable address (for example over a VPN). There is no internet relay yet. (Stages N2 and N3 later added the coordination node and its relay: §7.)
* Pairing needs both devices online at the same time. An invitation lasts 10 minutes and is single use.
* Transfers are resumable while both apps keep running, not across an app restart (QS-DOC-06 §10).

## 6. Stage N1: IPv6, parallel attempts, path and migration (2026-12-18)

Stage N1 of the private network plan (ADR-0004): direct connections over IPv6 and IPv4, with the path and round-trip time for each device. No servers. Environment as in §2 (macOS 27.2.1 on Apple silicon, Rust 1.100.1, debug builds, quinn 0.11.12, rustls 0.23.48), plus socket2 0.6.5 and if-addrs 0.16.0.

### 6.1 Results

`cargo test --workspace`: **308 passed, 0 failed, 4 ignored** (the load tests, run separately below). `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets` is clean, and so are `cargo fmt --check`, `scripts/check-policy.sh`, the desktop app's Rust crate (`cargo clippy --all-targets`, 10 tests) and its UI (`npm run build`, which type-checks first). `two_devices.rs` ran 6 times in a row, and the `qs-net` loopback tests 4 times, with no failures. The load tests (`cargo test -p qs-core --test load -- --ignored`, 20-second floods) passed: 4 of 4.

| Test | What it shows |
|---|---|
| `the_handshake_negotiates_x25519mlkem768` (`qs-net`, `tls.rs`) | In memory, client and server both report X25519MLKEM768 (0x11EC) as the negotiated group. |
| `a_client_offering_only_x25519_is_refused`, `a_server_offering_only_x25519_is_refused` | A peer whose only group is X25519 fails with `NoKxGroupsInCommon`: there is no classical group to fall back to (F2). |
| `a_node_refuses_a_client_that_offers_only_x25519` (`qs-net` loopback) | The same over a real QUIC connection: the client gets TLS alert 40 (`handshake_failure`). |
| `a_connection_runs_over_ipv6_loopback` | A QUIC connection, the channel binding and the preamble over `[::1]`. |
| `a_dual_stack_node_serves_ipv4_and_ipv6_and_names_ipv4_peers_as_ipv4` | One `[::]` socket accepts connections from 127.0.0.1 and `::1`, and names the IPv4 peer `127.0.0.1`, not `::ffff:127.0.0.1`. |
| `a_transfer_carries_on_after_the_client_moves_to_a_new_socket` | 4 MiB, then the client moves to a new UDP socket (`Endpoint::rebind`), then 4 MiB more: every byte arrives in order, and the server sees the new address (F6). |
| `presence_beacons_reach_a_dual_stack_socket_over_ipv4_and_ipv6` | Beacons from IPv4, IPv6 and dual-stack senders reach a dual-stack socket, each with the right source family. |
| `presence_beacons_round_trip_over_ipv6_multicast` | A beacon sent to `ff12::5131` on the loopback interface reaches another socket that joined the group there. |
| `each_copy_of_a_beacon_gets_its_own_envelope` | A beacon for two addresses is sealed twice, and both copies arrive. |
| Unit tests in `invite.rs`, `signal.rs` | IPv6 addresses round-trip in invitations without their zone. Addresses that do not fit in 255 bytes are left out, and lists that do not fit are refused. A reserved block of counters passes the replay window in any order and is never handed out again. |
| Unit tests in `qs-core` (`addr.rs`, `race.rs`, `service.rs`) | Attempt order: IPv6 first, families taking turns, a zone-less link-local address tried on each interface, at most 8, no repeats. Typed addresses with and without a port; interface indexes embedded in macOS link-local addresses removed; this machine's own addresses (at most 4, no loopback, link-local without a zone). The race, on a paused clock: a slow first address does not hold up a quick second one, a failure starts the next attempt at once, every error is returned, and a final error ends the race. The losing connections are closed with `SUPERSEDED`. Known addresses are kept newest first, without repeats, IPv4-mapped ones as IPv4. |
| `devices_pair_and_transfer_over_ipv6_and_show_the_path_and_round_trip_time` (`two_devices.rs`) | Two services bound to `[::1]` pair and transfer a file. Each reports `direct_ipv6` and a round-trip time; after shutdown, no path is shown. |
| `a_dual_stack_device_names_ipv4_peers_as_ipv4` | Two services on `[::]` pair and transfer over 127.0.0.1. Both report `direct_ipv4` and an IPv4 address. |
| `a_session_comes_up_through_a_working_address_when_the_newest_one_is_silent` | The newest known address drops everything. The session comes up through the working address after about 260 ms instead of the 5 s timeout, and that address is tried first from then on. |
| `parallel_attempts_start_one_session_and_raise_no_alarm` | A relay slows one route (100 ms towards A, 5 ms back). The quick attempt wins. A receives the slow attempt's envelope after the quick one's, and is half-way through its QSH when B closes it. One session starts on each side; A raises no alert and B logs no warning. |
| `a_transfer_carries_on_when_the_sender_moves_to_a_new_socket` | A 64 MiB transfer. Once data is moving, the sending device moves to a new UDP socket. The transfer completes, byte-identical, in the same session; the receiver shows the sender's new address and logs the move. |

Checked against broken versions of the code: with envelope counters read from the clock, or without the quiet close for `SUPERSEDED`, `parallel_attempts_start_one_session_and_raise_no_alarm` failed 5 times out of 5. Without the initiator remembering the address that worked, the silent-address test failed.

On the macOS test machine, the IPv6 address `local_addrs` chose for invitations was the system's temporary address (RFC 8981), not its stable one, and its link-local address came without a zone.

The desktop app's device list was checked in the UI preview with made-up data, at desktop and phone widths: "Direct · IPv6 · 3.2 ms" under a connected device, and long IPv6 addresses wrapping under This device.

### 6.2 Problems found and fixed during this stage

| Found by | Problem | Fix |
|---|---|---|
| `parallel_attempts_start_one_session_and_raise_no_alarm` | Envelope counters follow the clock (1024 a millisecond) and the replay window holds 64. When a later attempt's envelope arrived first, the earlier one fell outside the window. The responder refused it as not from a paired device, raised an alert, and closed it with `UNKNOWN_PEER`; with the certificate pinned, that refusal could also end the whole race. | Each round of attempts takes its counters from one reserved block, and beacons and session envelopes have separate windows (QS-DOC-05 §4). |
| Review | Every copy of a beacon (IPv4 multicast, IPv6 on each interface, unicast) shared one envelope, so a receiver learned the address of the first copy only and dropped the rest as replays. | Each copy is sealed on its own, with counters from one block. |
| Review | `if-addrs` leaves out `fe80::` addresses unless its `link-local` feature is on, so no link-local address was ever offered. On Windows the feature also adds the 169.254 addresses of unplugged adapters. | The feature is on in `qs-core`, and 169.254 addresses are taken only from interfaces that are up. |
| The `network` fuzz target's oracle | An IPv6 address can be written in more than one way, so a list could fit in 255 bytes as written but not as re-encoded, and parsing then re-encoding an invitation disagreed. | `parse` accepts only lists whose canonical text fits. |
| The silent-address test | The device that opened a session did not move the address that worked to the front, so its next attempt started with the dead, newer one. | It does now. |
| Writing the slow-route test | The test's first relay forwarded each datagram from its own task, which can reorder datagrams sent together, and its timing left about 20 ms to spare. In about half the runs the slow attempt's QUIC handshake had not finished by 250 ms, so the test passed without exercising either fix. | The relay forwards in order, with uneven delays that leave at least 35 ms at each step. Broken versions of the code now fail every time (§6.1). |

### 6.3 Not covered

* **Hardware.** Nothing in this stage ran between two machines. Not done: transferring files on an IPv6-only network with NAT64 and on a dual-stack one, and a transfer that carries on after switching from Wi-Fi to wired (the plan's exit criteria for N1).
* **IPv6 multicast between machines.** Presence over `ff12::5131` was tested on the loopback interface only.
* **NAT64.** IPv4 addresses are not translated on an IPv6-only network (QS-DOC-05 §9).
* **Windows and Linux.** CI runs the suite there; the address selection (temporary addresses, LAN interfaces) was checked on macOS only.

## 7. Stage N3: NAT check, relay and strict mode (2026-12-19)

What was built: the node's probe port and relay (node protocol version 2), the device's NAT check, the `Paths` announcement, candidate pairs and their order, relayed sessions over a second QUIC endpoint, and strict mode (QS-DOC-05 §11). ADR-0005 (Proposed) compares the relay with TURN and iroh.

### 7.1 Results

All on the development Mac, over loopback. NATs are simulated by a socket that maps and filters as RFC 4787 describes (`crates/qs-core/tests/nat.rs`): the device's own address is a socket nobody reads, like a private address, and packets leave from "external" sockets on 127.0.0.1.

| Test | What it shows |
|---|---|
| `port_restricted_cone_nats_on_both_sides_connect_directly` | Endpoint-independent mapping with address- and port-dependent filtering on both sides: the simultaneous attempts get through, directly. 256 KiB one way, 64 KiB back. Nothing goes through the relay. |
| `a_full_cone_nat_and_a_symmetric_nat_connect_directly` | The device behind the symmetric NAT reaches the other directly; nothing goes through the relay. |
| `a_port_restricted_cone_nat_and_a_symmetric_nat_need_the_relay` | No direct path works; the session goes through the relay, shown as relayed on both sides. |
| `symmetric_nats_on_both_sides_need_the_relay` | Both NATs map each destination separately; the relay is tried first and carries the session. |
| `strict_mode_pauses_instead_of_using_the_relay` | Symmetric NATs, strict mode: nothing goes through the relay, the transfer waits, and the device says why. Relay allowed: the transfer completes through it. Strict mode switched on during the relayed session: it ends at once, and a new transfer waits with nothing sent through the relay. |
| `strict_mode_pauses_when_the_direct_path_is_cut` | Strict mode, direct path, 64 MiB transfer. One device's network is cut once data moves: the session ends at the idle timeout, the transfer pauses, and nothing goes through the relay. The network comes back: the transfer completes, byte for byte, directly. |
| every case above | The NAT check reports each device's mapping (independent or dependent) correctly. No packet on either device's network, or through the relay, contains the files' bytes (a known pattern) in the clear. Every relayed packet is a QUIC packet: 1 to 1500 bytes, and a long header names QUIC version 1. |
| `qs-core` `structure.rs`: five source-scan tests | Only one code path sends file data, and it goes through the session's sealing: the transfer engine and the crates it links have no network access; only `qs-core` uses the engine; the engine's output is taken in one place and each kind goes into the session's `send_*` methods; nothing else reads or encrypts file chunks with the engine's helpers; only `session.rs`, `pairing.rs` and `coord.rs` open or write network streams. Each test was shown to fail by planting a violation (a second `poll`, a second use of `Outgoing`, a new stream, a chunk helper in the desktop app, a socket in the engine) in a file the scan reads. |
| `qs-node`: `the_probe_port_sees_the_same_socket_at_the_same_address`, `version_1_devices_get_mailboxes_only`, `the_relay_carries_packets_between_two_devices`, `relay_slots_are_bound_to_their_token`, `relay_limits_hold`, `a_relay_stream_must_start_properly` | The node side: the second observation, backward compatibility, channel renumbering, slot ownership, every relay limit, and the relay stream's framing. |
| `qs-net`: frame and body tests | Every new frame and the `Paths` body round-trip, and malformed forms are refused. |
| `qs-cli`: `node_setting` | `qs node --relay on|off` is stored with the node setting and kept through changes to it. |
| fuzz target `network`, `storage` | New selectors: relay frames, version 2 node frames and `Paths` (through the signaling plaintext), and `network.db` version 2. |

The plan's four checks that file data cannot leave the tunnel (private network plan §8) are covered above: 1 (structure) by the source scan, and 2 (capture), 3 (strict mode with the path cut) and 4 (the relay carries only QUIC packets) on loopback. The source scan cannot show that no code reads a file some other way and sends it on an allowed stream; that is left to the protocol review (ADR-0004 N13).

The desktop app's changes (the relayed path, the reason a device cannot connect, the NAT check's result and the strict-mode switch) were type-checked and built (`tsc`, `vite build`); they were not tried by hand.

### 7.2 Problems found and fixed during this stage

| Found by | Problem | Fix |
|---|---|---|
| `paired_devices_find_each_other_through_a_node` hung | After the NAT check, the device announced its paths while still holding the lock on the node state (`if let Some(tx) = lock(..).out.clone() { announce(..) }` keeps the guard until the end of the block), and `announce` takes the same lock: every task touching the node state stopped. Found with `sample` on the hung test. | The value is read into a variable first. Other `if let` and `match` uses of these locks were checked. |
| Review | A device whose paired device had already connected directly to it could still try the relay a moment later, sending packets through the node for nothing. | Direct pairs get a 1 s head start before the relay, unless the relay goes first, and the relay attempt is skipped once a session is up. |
| Review | When a direct and a relayed connection completed at once, the one from the lower device ID was kept, which could be the relayed one. | A direct connection is kept over a relayed one (QS-DOC-05 §3.3). |
| The relay leak check | The test's first version required QUIC's fixed bit (0x40) in every relayed packet; quinn greases it (RFC 9287), so the test failed on genuine QUIC packets. The code was right. | The check looks for version 1 in long headers only. |

### 7.3 Not covered

* **Real networks.** Nothing in this stage ran between two machines, behind a real NAT, behind carrier-grade NAT, on a phone hotspot or with a node on a public server. The success rate across the NAT test matrix (the plan's target is 99%) is unmeasured.
* **Address-dependent behaviour.** Every simulated address is 127.0.0.1, so mapping or filtering that depends on the address but not the port is not simulated, and the NAT check cannot tell it from endpoint-independent mapping (QS-DOC-05 §11.1).
* **The `seen` check** (QS-VR-025): on loopback no address counts as an internet address, so it never runs in these tests.
* **Networks that block UDP**, loss and latency (`tc netem`), and relayed throughput on a real link.
* **Resuming after a dropped session** took up to 60 s after the session ended, even when the network was back sooner: the sender offered again only then (`REOFFER_AFTER_MS`, from earlier stages). Fixed on 2026-12-19 (§8).

## 8. Reconnecting after a cut (2026-12-19)

**The problem.** When a session dropped during a transfer, the sender did not try to reconnect until 60 s after the session ended, even if the network was back sooner. The cause was the re-offer rule from stage 4 (`REOFFER_AFTER_MS`): a device connects just to offer unfinished transfers again at most 60 s after the last session ended. The rule was meant for offers the other user has not answered yet, so that a device does not reconnect every few seconds to repeat them. It applied to a running transfer that was cut off as well.

**What changed** (QS-DOC-05 §3.6):
- **Prompt resume.** A session can end while this device is sending a file over it, after lasting at least 10 s. If so, a new round of attempts starts 1 s later, and then the usual backoff applies.
- **The 60 s rule stays** for a session that ends sooner, so a path that carries QSH and then fails cannot make two devices reconnect in a loop. It also stays for offers still waiting for an answer.
- **A device heard from again** ends the wait before the next round, once per return. "Heard from again" means a LAN beacon or an announcement through the node, after at least 20 s without hearing from it.
- **A reason to try at once is no longer lost** when it comes while a round is running: one more round follows at once if the running one fails. The reasons are a new address, certificate or relay slot, a `connect` signal, a change by the user, or a return as above.
- **The backoff now reaches once a minute**, as documented (§3.5). It stopped at 40 s before.
- **No new session starts** once the service is stopping.

### 8.1 Results

All on the development Mac, over loopback. `cargo test --workspace`: **362 passed, 0 failed, 4 ignored** (the load tests). `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all -- --check` and `scripts/check-policy.sh` are clean.

| Test | What it shows |
|---|---|
| `failed_attempts_back_off_to_once_a_minute` (`session.rs`) | The waits after 1 to 7 failed rounds: 5 s, 10 s, 20 s, 40 s, then 60 s. Also 60 s after `u32::MAX` failures. |
| `a_device_heard_from_again_after_a_while_ends_the_wait_once` (`service.rs`) | Beacons 3 s apart, or with a gap just under 20 s, leave the wait alone. One after 20 s out of sight ends it, and the beacons after that do not end it again. Back while a round runs: one more round is marked to follow. |
| `an_interrupted_transfer_waits_only_for_the_backoff` (`service.rs`) | A transfer that was cut off makes the device connect without the 60 s wait. The backoff and the need for a known path still apply. |
| `an_interrupted_transfer_resumes_within_seconds_once_the_network_is_back` (`two_devices.rs`) | B sends A 64 MiB. A's socket drops everything both ways once data moves, until B's session ends at the idle timeout. A's session, whose idle timer its keep-alives restart, can last a few seconds longer. The transfer resumed 1.0 s after the network came back (limit 5 s), over one new session that replaces A's old one. The file is byte-identical. |
| `resume_attempts_stay_bounded_while_a_device_is_unreachable` (`two_devices.rs`) | The same with LAN beacons, which A's cut also drops, and A stays cut off. B's rounds reached A's socket 0.96 s, 14.0 s and 34.0 s after B's session ended. There was no fourth 6 s after the third arrived, by which time the third had failed. That is a 5 s attempt each time, then 5 s and 10 s of backoff, rounded up to the next 5 s background check. Once A's beacons got through again, the transfer resumed 0.93 s later (limit 10 s), instead of waiting out about 20 s of backoff. |
| `strict_mode_pauses_when_the_direct_path_is_cut` (`nat.rs`, §7.1) | Now waits at most 10 s for the transfer to resume and 30 s more for it to complete. It resumed 2.0 s after the path came back, through the node's announcements, and completed 0.75 s later. The test takes 43 s; it took 96 s before and allowed 150 s. |

Checked against the old behaviour:
- Without the new round 1 s after the session ended, `an_interrupted_transfer_resumes_within_seconds_once_the_network_is_back` failed: the transfer had not resumed 30 s after the network came back.
- Without the end of the wait for a device heard from again, `resume_attempts_stay_bounded_while_a_device_is_unreachable` failed: the transfer resumed 22.0 s after the network came back, at the next round of the backoff.

### 8.2 Problems found and fixed

| Found by | Problem | Fix |
|---|---|---|
| The strict-mode cut test (§7.3) | A transfer cut off by an outage resumed only 60 s after the session ended. | As above. |
| Review | The backoff was documented as reaching once a minute (§3.5) but stopped at 40 s: the shift was capped at 3. | `backoff_ms` caps the shift at 4 and the wait at 60 s, with a unit test. |
| Review | A reason to try at once that came during a round was overwritten by the backoff when the round failed. | The `again` flag described above. |
| Writing the first two-device test | The receiver's session can end up to about 5 s after the sender's: its keep-alives restart its idle timer. A test that restored the network only once both sessions had ended let the sender's round, 1 s after its own session ended, run into the cut. The transfer then resumed at the next round, 9 s later. | The test restores the network as soon as the sender's session has ended, and the bounded test measures from that moment. QS-DOC-05 §3.6 states what happens when the network comes back later. |

### 8.3 Not covered

* **No beacons and no node.** Nothing tells the sender that the path is back. It resumes at its next round, which after a long outage can be up to a minute away.
* **The node link.** Without beacons, a device whose node connection also dropped hears from the other device only after that connection is back, and that has its own backoff (2 s, doubling to 60 s). That can add to the time to resume.
* **A session the receiver still holds.** If the receiver opened the old session and has the lower device ID, it keeps the old session when the sender's new one arrives (QS-DOC-05 §3.3). The new session ends at once and the sender waits 60 s. Not tested.
* **The receiver does not reconnect**: only the sender does, as before.
* **Real networks**, as in §7.3.

## 9. Tailscale support (2026-12-21)

**The problem.** Two devices on different networks could use a mesh VPN such as Tailscale only through **Set address…**, and three things got in the way:
- the device's own Tailscale address (100.64.0.0/10) was not listed under "Reachable at" or in invitations: only private (RFC 1918) and link-local IPv4 addresses were;
- beacons went to the LAN multicast groups only, which do not cross Tailscale, so a paired device never showed as online;
- known addresses were kept in memory only, so a restart forgot them.

**What changed** (QS-DOC-05 v0.5, §3.6, §5, §6):
- **Tailscale's address is listed.** It is the shared-range address on Tailscale's own interface. That interface is recognized by an address in `fd7a:115c:a1e0::/48`, or by a name containing "tailscale". It comes right after the system's source address. A carrier's 100.x address is left out.
- **Direct beacons.** While the device is in a tailnet, each paired device's beacons also go to its known 100.x addresses: at most 2, and none while a session with it is up.
- **Known addresses are kept** in `network.db` version 3, sealed. They are written within 5 s of a change and when the service stops, and read back at startup. A file that cannot be read is left alone until a network setting changes.

### 9.1 Results

| Test | What it shows |
|---|---|
| `tailscale_addresses_come_after_the_preferred_one` (`addr.rs`) | The shared range is exactly 100.64.0.0/10, and Tailscale's IPv6 prefix is exactly `fd7a:115c:a1e0::/48`. Order: the system's source address, Tailscale's, private, then link-local on an interface that is up. Loopback, public, down link-local and a carrier's shared address are left out. With an exit node, Tailscale's address comes first. With two IPv6 addresses ahead of it, it still fits in an invitation's four. |
| `settings_round_trip`, `known_addresses_round_trip_in_one_form` (`coord.rs`) | `network.db` version 3 round trips, and versions 1 and 2 still read. Addresses are kept in one form: by device ID, without zones, IPv4-mapped as IPv4, devices without addresses left out, at most 8. Unusable addresses, relay paths and repeats are dropped. Refused: devices out of order or repeated, zero or more than 8 addresses, an address twice, port 0, an unknown family, an IPv4-mapped address, a relay path, trailing bytes, a newer version. |
| `seeds_round_trip` (`fuzzing.rs`), fuzz target `storage` | The `network.db` seed now has two devices' addresses, one of them a Tailscale address, and settles under re-encoding. |
| `beacons_go_to_tailscale_addresses_only_from_inside_a_tailnet` (`presence.rs`) | Only shared-range IPv4 addresses (IPv4-mapped ones included) get direct beacons, at the presence port, newest first, each once, at most 2. None outside a tailnet. |
| `beacons_go_straight_to_listed_addresses_too` (`qs-net/tests/loopback.rs`) | Each direct copy is sealed on its own and arrives. A dual-stack socket reaches IPv4 and IPv6 targets; an IPv4 socket skips IPv6 ones. An empty list sends nothing and is no error. |
| `known_addresses_survive_a_restart` (`two_devices.rs`) | After pairing, A is given an address by hand (a 100.x address) and restarts. It lists that address first, and sends B a file at the address it saved, with no beacon and no Set address after the restart. |
| `an_unreadable_network_file_is_left_alone` (`two_devices.rs`) | With `network.db` replaced by junk, A starts, says so in its log, and learns B's address. Six seconds later, past the 5 s background check, and after shutting down, the junk is still there byte for byte. |

All on one machine, over loopback, without Tailscale.

### 9.2 Problems found and fixed

| Found by | Problem | Fix |
|---|---|---|
| Review | Listing every 100.64.0.0/10 address would have listed a phone's carrier-NAT address. Sending beacons to every known 100.x address could then reach a stranger on the same carrier. | Only the shared address on Tailscale's interface is listed. Direct beacons go only while this device is in a tailnet, where Tailscale carries them. |
| Review | Saving addresses would have written over a `network.db` that could not be read, for example one from a newer version after a downgrade. | It is left alone until the user changes a network setting (`an_unreadable_network_file_is_left_alone`). |
| Review | A background save of addresses and a node setting changed by the user at the same moment could have written back the old node setting. | Writers of `network.db` take turns, and the new setting is in place before the next one reads it. |
| CI on Windows: `a_port_restricted_cone_nat_and_a_symmetric_nat_need_the_relay` timed out | After a restart the device now also tries the address it kept from before, where nothing listens any more. Windows reports the ICMP "port unreachable" as an error on the socket's next receive (`WSAECONNRESET`), and the simulated NAT's receiver stopped at the first error, cutting the device off. quinn ignores that error, and so does a real NAT. | The simulated NAT carries on after it. The presence socket now skips it too: on Windows, a direct beacon to a paired device whose app is closed would otherwise pause discovery for 1 s each time. |

### 9.3 Not covered

* **Tailscale itself.** No test runs over a real tailnet. Whether Tailscale's interface is recognized has not been checked on real devices: `utun` on macOS and iOS, `tun0` on Android, `tailscale0` on Linux, "Tailscale" on Windows.
* **A tailnet with IPv6 turned off.** On macOS, iOS and Android its interface is then not recognized, so its address is not listed and no direct beacons go; **Set address…** still works. Not tested.
* **Other mesh VPNs** (ZeroTier, NetBird, Headscale with other prefixes) are not recognized; **Set address…** works as before.
* **Battery.** Phones send direct beacons every 3 s to each paired device they have no session with. The effect on battery is unmeasured.
* **Windows Firewall** on the network Tailscale uses: not tested.
