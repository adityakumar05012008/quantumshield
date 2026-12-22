# Test record: devices on different networks (lines)

| | |
|---|---|
| Date | 2026-12-22 |
| Scope | Paired devices that find each other on any network with nothing to set up: QS-DOC-05 §12, [ADR-0006](../adr/0006-lines-over-iroh.md) |
| Status | **Internal tests only.** Between real networks: four pairs of machines, for minutes at a time. Not tried between two people's own devices, on a real phone or on mobile data. Not audited |

## 1. Environment

* A Mac (Apple silicon, Rust 1.100.1) on a home network behind a router, and GitHub's machines for tests (Linux, Windows and macOS).
* The `qs` command-line client, release build. It runs the same code as the app from the service (`qs-core`) down.
* An Android emulator, for the app itself.
* iroh 1.7.0, with the four public relays that n0 runs. All four negotiated TLS 1.3 with X25519MLKEM768 and showed certificate chains without RSA.

## 2. Between real networks

Everything here started with devices that had never met, on networks that could not reach each other's local addresses. The only thing passed from one to the other was the invitation. Each file was compared by its SHA-256 at both ends, and all were identical.

| Devices | Path | Result |
|---|---|---|
| Linux and Windows machines at GitHub | Direct, IPv4 | Paired; 1 MB each way; 22 s in all, with a new program for each step |
| Linux and macOS machines at GitHub | Public relay: their networks allowed no direct path | Paired; 1 MB each way; 36 s in all, with a new program for each step |
| The Mac at home and a Linux machine at GitHub | Direct, IPv4 | Paired in 8 s; 1 MB each way; 17 to 21 s for each file, as a new program had to find the other device each time |
| The same, with programs that stay open (round trip 0.3 to 0.4 s) | Direct, IPv4 | See below |

With programs that stay open, as the app does:

| Step | Time |
|---|---|
| From entering the invitation until both devices see each other | 4.5 s |
| From confirming until paired | 0.8 s |
| First file, 1 MB, right after pairing (includes connecting) | 14.8 s |
| Second file, 1 MB | 3.5 s |
| 50 MB | Not quite complete after 90 s, which is about 4 Mbit/s. The test then stopped the program |
| Restarted: the devices find each other, and the 50 MB file completes from where it was | under 8 s |

The first two rows of the upper table are run by the workflow `two networks` (`scripts/two-networks.sh`), which can be started by hand. The other two used the same client from the Mac.

## 3. Through the public relays, both ends on one Mac

`cargo test --release -p qs-core --test lines -- --ignored --nocapture`. The devices know no address of each other, so only the relays bring them together.

| | Direct path | Relay only |
|---|---|---|
| Paired after | 4.5 s | 3.8 s |
| First file | 3.9 s | 4.6 s |
| Speed | 50 MiB in 0.6 s (no network in between) | 1 MiB in 11.2 s: 0.7 Mbit/s, with a round trip of 1.7 s |
| Found again after a restart | 3.0 s | 2.4 s |
| Stopped after | 1.1 s | |

The carrier alone, without QuantumShield on top, moved 4 MiB in 34 s through a relay: 1.0 Mbit/s. n0 [limits the speed](https://docs.iroh.computer/relays/rate-limiting) of these relays. Packets sent as datagrams were delayed by 4.0 s at most, against 28.8 s in a stream; this is why packets travel as datagrams.

## 4. The Android app

On the emulator, against a Mac that it could reach only over the internet, and an update of both from the version before: [Android test record](android-emulator.md), §7.

## 5. Automated tests

They use iroh's own relay server inside the test process and never leave the computer. CI runs them on Linux, macOS and Windows.

`crates/qs-line/tests/lines.rs`, the carrier alone:

| Test | Shows |
|---|---|
| `two_devices_find_each_other_and_get_a_direct_path` | Two ends that know only each other's identity meet at a relay and move to a direct path |
| `without_a_direct_path_the_relay_carries_every_size_that_must_get_through` | Packets of every size QUIC relies on arrive through a relay |
| `one_link_takes_over_from_another` | A new connection replaces an old one without a gap |
| `a_caller_with_another_identity_is_turned_away` | Only the expected identity gets in |
| `the_other_end_learns_at_once_that_a_line_was_closed_and_why`, `a_line_that_is_dropped_says_goodbye_as_well` | No waiting for a time-out when a device leaves |
| `a_first_message_that_is_too_long_or_missing_ends_the_line` | Limits on what an unproven caller may send |
| `relays_are_checked_and_must_offer_the_hybrid_key_exchange` | A relay without X25519MLKEM768 or with an unknown certificate is refused |
| `without_a_relay_or_the_other_device_a_call_fails_in_time` | Every call ends |

`crates/qs-core/tests/lines.rs`, whole devices whose listed addresses lead nowhere:

| Test | Shows |
|---|---|
| `devices_on_different_networks_pair_and_send_files_with_nothing_set_up` | Pairing with nothing but the invitation, and files both ways, over a direct path. Once that is there, the relay can go away |
| `without_a_direct_path_the_public_relay_carries_the_session` | A file through a relay, shown as such; strict mode and the switch each end it, the switch is kept across a restart, and turned on again the devices find each other |
| `whoever_is_in_the_middle_of_a_line_sees_only_sealed_packets` | Someone who even has the pair's signaling key and sits in the middle sees no file data, names or identities, and changed packets do no harm |
| `links_that_say_nothing_are_held_to_a_few` | A paired device that was taken over cannot pile up half-finished connections |
| `a_revoked_device_loses_its_line` | Revoking ends the line and the session |
| `no_relay_is_contacted_when_that_is_not_wanted_or_not_needed` | No contact with the switch off, in strict mode, or without a paired device or an invitation |
| `on_the_same_network_the_line_is_not_used` | On one network, sessions stay on it |
| `two_devices_that_send_at_once_share_one_session` | Two attempts from both sides end in one session |
| `a_line_that_comes_up_joins_the_attempt_that_is_running` | A new line is used at once |
| `a_session_outlasts_a_relay_that_restarts`, `a_session_outlasts_a_line_that_breaks_off` | Interruptions of the carrier do not end sessions |
| `an_app_that_was_killed_is_back_within_seconds` | No waiting for time-outs after a crash |
| `devices_whose_keys_are_one_step_apart_find_each_other` | A session that only one side counted does not lock the pair out |

Also: only `qs-line` uses iroh (`crates/qs-core/tests/structure.rs`); the packet formats and saved settings (`qs-net`, `qs-core`); fuzz seeds for the new message (`qs-fuzz`); and the switch in the CLI (`crates/qs-cli/tests/loopback.rs`).

## 6. Faults these tests found

All are fixed.

| Fault | Found by |
|---|---|
| Right after a start, the first attempt waited for old addresses to time out before it tried the line: 5.8 s lost | Timing the live tests; now `a_line_that_comes_up_joins_the_attempt_that_is_running` |
| A service that was stopped within milliseconds of its start never finished stopping, so locking the app right after unlocking could have hung it | CI on Linux, where `qs init` did not end; now `a_service_stopped_right_after_its_start_leaves_nothing_running` |
| Nothing limited how many connections a paired device that was taken over could leave half-finished on a line; each took up memory for 10 s | Reading the code again; now `links_that_say_nothing_are_held_to_a_few` |
| A link that had just been replaced could take one more packet and lose it. The session inside sends it again, so no data was at risk | CI, where `one_link_takes_over_from_another` failed now and then. On a busy computer 25 of 145 runs failed; after the fix, none of 1,248 |
| The iOS app could not be linked: its Xcode project did not list two of Apple's libraries that iroh uses | CI's iOS job |
| After `quit`, the command-line console waited for one more line of input (an old fault, not one of lines) | The measurement in §2; now `quit_ends_the_console_while_its_input_stays_open` |

## 7. Not tested

* Two people's own devices; a real phone; an iPhone (the iOS app is built with lines, but was not run with them).
* Mobile data, carrier-grade NAT, hotels and offices, networks that block UDP. The relays are reached over HTTPS, so the last should work, slowly.
* IPv6 between real networks: every direct path in §2 was IPv4.
* Hours and days: laptops that sleep, networks that change often, relays that go away for good.
* Battery use on phones.
* More than two devices at once over real networks.
* Attacks on the relays or on iroh itself.
