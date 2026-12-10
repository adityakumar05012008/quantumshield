# Test record: load tests (QS-VR-001, QS-VR-024)

| | |
|---|---|
| Date | 2026-12-11 |
| Tests | `crates/qs-core/tests/load.rs`; `qs-net` admission unit tests |
| Machine | Development Mac: Apple M5, 10 cores, 16 GB, macOS 27.2.1; Rust 1.100.1, release build |
| CI | The same tests, 20-second floods, on Linux, macOS and Windows in every CI run (§5) |
| Status | **Internal.** One machine, loopback only. Not a substitute for testing over a real network or by outside testers |

## 1. Why

An outside review of the project's status rated four things:
- resource exhaustion controls: partially verified;
- sustained DDoS resistance: not verified;
- distributed DDoS resistance: not verified;
- internet relay protection: not implemented.

This record covers the first three. The fourth is still true: there is no relay yet. Devices connect directly on a local network, so there is no internet-facing service to protect. A relay's protection will be designed with it.

## 2. Method

- **The devices.** Each test starts real QuantumShield services (`qs_core::Core`) on 127.0.0.1, with the default admission limits:
  - 128 connections at once, 8 per address;
  - a burst of 20 new connections per address, then 60 a minute;
  - a stateless Retry for every unproven address.
- **The flood** runs in a separate process: the same test binary, running `flood_helper`. The CPU time and memory measured are therefore those of the devices' process, not of the flood's.
  - That process also holds the second, paired device. Its numbers are upper bounds for the device under attack.
  - The flooding process has two worker threads, so it cannot take every core from the device.
- **Measurement.** CPU time and resident memory are sampled twice a second: `ps` on macOS, `/proc/self` on Linux. Windows runs the tests without these numbers.
- **The tests:**

| Test | Flood | Checked during the flood |
|---|---|---|
| `a_flood_of_discovery_beacons_is_dropped_and_the_paired_device_stays_visible` | Datagrams to the presence port, as fast as the socket takes them, three kinds in turn: random bytes; the beacon prefix with a random tag; and a real beacon from the paired device, captured earlier and replayed | No session is up, so the paired device is "online" only while its real beacons get through. It must be seen more than 10 seconds into the flood and at the end. Memory must level off. |
| `a_sustained_connection_flood_leaves_paired_devices_working` | 16 QUIC connection attempts at a time from one address, each closed as soon as it is admitted | A 64 KiB transfer between the paired devices every 2 seconds; each must complete. Memory must level off. |
| `many_senders_are_held_to_the_limits_and_paired_devices_keep_working` | 2 attempts at a time from each of 250 addresses (127.0.0.2 and up). First the admitted connections are held open without a word, then they are opened and closed as fast as possible | Every second: whether a new connection from another address gets in, and a transfer between the paired devices, which must complete. Memory must level off. |

"Memory must level off": at the end it may be at most 64 MiB above its level a quarter of the way in.

The many-sender test needs loopback addresses beyond 127.0.0.1. Linux and Windows have them; macOS does not, so it runs only in CI (§5).

Run them with:

```text
QS_LOAD_SECS=300 cargo test --release -p qs-core --test load -- --ignored --nocapture --test-threads=1
```

## 3. Results on the development Mac

### 3.1 Five-minute floods

| Test | Flood | Device during it | Device process |
|---|---|---|---|
| Beacons, 300 s | 96,026,048 datagrams, 320,087 a second, a third of each kind; none refused by the sending system | Paired device seen online in 599 of 599 samples | 235.0 s CPU in 300.4 s (78% of one core); memory 83.3 MiB throughout |
| Connections from one address, 300 s | 7,346,591 attempts, 24,489 a second; 313 completed the handshake, 7,346,276 turned away, 2 timed out | 150 transfers, all completed; the slowest took 8.2 ms | 195.2 s CPU in 300.6 s (65% of one core); memory 84.3 MiB at the start, 86.6 at most, then level (+1.1 MiB from a quarter of the way in to the end) |

In the connection flood, resident memory fell to about 24 MiB early on, as macOS compressed idle pages, and then stayed level. 313 handshakes in 300 seconds is what the limits allow one address: a burst of 20, then one a second.

### 3.2 Each kind of beacon on its own, 15 s each

| Datagrams | Rate | Device process | Paired device seen |
|---|---|---|---|
| Random bytes (dropped by the prefix check) | 332,369 a second | 76% of one core | 30 of 30 samples |
| Beacon prefix, unknown tag (dropped after one table lookup) | 330,837 a second | 77% of one core | 30 of 30 samples |
| A real beacon, replayed (decrypted, then refused by the replay check) | 336,777 a second | 80% of one core | 30 of 30 samples |

Each datagram costs the device about 2.3 µs of CPU whatever its kind. Most of that is receiving the datagram at all; decrypting a replayed beacon adds about 5%.

Beacons are received by one task, so a beacon flood can never take more than one core. When the device cannot keep up, the system drops datagrams before they reach it.

For scale: 320,000 datagrams of about 1,200 bytes a second is more than 3 Gbit/s. A gigabit network carries fewer than a third of that.

### 3.3 The admission controller with many addresses

`many_senders_keep_the_tables_bounded` (release build): the bucket table is full of 4096 addresses that have all just connected, and 20,000 new addresses follow.

| | Time per decision for a new address |
|---|---|
| Before the fix (every new address swept the whole table) | 5.4 µs |
| After the fix (at most one sweep every 100 ms) | 33–38 ns |

## 4. Weaknesses found and fixed: QS-VR-024

Writing these tests showed two weaknesses in the admission control of QS-VR-001; both are fixed:

1. **Forged addresses could hold a device's slots.** While fewer than 16 connections were active, an unproven address was admitted without a Retry. A forged packet could therefore hold a slot of the address it claimed for 10 seconds. About one packet a second was enough to keep a paired device's 8 slots full.
   - `forged_packets_cannot_take_a_real_devices_slots` failed before the fix.
   - Now every unproven address must answer a Retry first.
2. **A full table cost a sweep per new address** (§3.3). Now the table is swept at most every 100 ms.

The whole test suite (275 tests) passes with both changes. The numbers in §3.1 and §3.2 were measured with them.

## 5. Results in CI

Every CI run now has a "Load tests (20-second floods)" step on Linux, macOS and Windows; its log prints the numbers. The first runs' results are added here once they have run.

## 6. What this does not show

- **A real network.**
  - Everything ran over loopback: no network card, switch or Wi-Fi.
  - Loopback carries far higher packet rates than a real link, so the floods here are harsher in rate than one attacker on a home network could manage. They are also gentler in other ways: no packet loss, no interference.
- **Many machines.** The many-sender test uses up to 250 addresses of one machine. A real distributed flood, from many machines over a real network, has not been tested.
- **Forged source addresses on real sockets.** That needs raw sockets and administrator rights. The forged-address case is tested at the level of the admission controller only.
- **Every resource.** Each test watches CPU time, memory and whether paired devices keep working. Not watched: file handles, the system's socket buffers, or battery use on phones.
- **Windows numbers.** On Windows the tests run and check their results, but CPU time and memory are not read.
- **Outside testing.** No independent penetration test or load test has been done.
