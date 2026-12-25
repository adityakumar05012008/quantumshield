# QuantumShield

**File sharing built for the day RSA-2048 falls.** Pair two devices once, then send files straight from one to the other, end-to-end encrypted with the post-quantum standards ML-KEM and ML-DSA. No account, and no server that keeps your files. For macOS, Windows and Linux, with early Android and iOS apps.

[Website](https://adityakumar05012008.github.io/quantumshield/) · [User guide](docs/user-guide.md) · [Threat model](docs/02-threat-model.md) · [Test records](#documents) · [What it does not claim](#what-quantumshield-does-not-claim)

## The problem

Much of today's encryption still agrees its keys with RSA or elliptic curves. A large enough quantum computer would break both. Nobody has one yet, but anyone can record encrypted files now and open them once somebody does: *harvest now, decrypt later*. Medical records, contracts and ID documents may have to stay private for decades.

The estimated size of that computer keeps shrinking:

| Published | Physical qubits estimated to factor RSA-2048 | Paper |
|---|---|---|
| May 2019 | 20 million | [Gidney, Ekerå](https://arxiv.org/abs/1905.09749) |
| May 2025 | under 1 million | [Gidney](https://arxiv.org/abs/2505.15917) |
| February 2026 | under 100,000 | [Webster and others](https://arxiv.org/abs/2602.11457) |
| October 2026 | 22,593 "cat" qubits | [Alice & Bob](https://arxiv.org/abs/2610.37839) |

These are estimates for machines that do not exist, and they assume different kinds of hardware, so they do not compare one to one. **RSA-2048 has not been broken.** But moving to new cryptography takes years, and NIST ends the use of RSA and elliptic curves in its standards after 2035 ([research report §2.2](docs/01-research-report.md#22-nist-guidance-that-constrains-the-design)).

## How it works

```mermaid
flowchart LR
    A["Your device<br/>ML-DSA-65 identity"] <-->|"direct, where the networks allow it"| B["The other device<br/>ML-DSA-65 identity"]
    A <-.->|"sealed packets only"| R(["Relay<br/>not trusted"])
    R <-.->|"sealed packets only"| B
```

1. **Pair once.** Scan a QR code and compare fingerprints on both screens. From then on each device recognizes the other by its ML-DSA-65 key.
2. **Connect.** The connection is QUIC with TLS 1.3, and accepts nothing but the hybrid key exchange X25519MLKEM768. Inside it runs QSH, a second handshake with ML-KEM-768 and X25519, signed by both devices.
3. **Send.** Every file is encrypted again under a key of its own, in chunks, with AES-256-GCM. A signed manifest covers all of it, and nothing is handed to you before it has been verified. If the other device is off, the file waits on yours and goes out by itself later.

## What has been shown so far

| | Evidence |
|---|---|
| Devices on different networks pair and exchange files with nothing to set up | Four pairs of machines on real networks. With programs that stay open: about 5 seconds to pair, plus the time to compare fingerprints ([record](docs/test-reports/lines.md)) |
| Automated tests | 428 pass on Linux and on macOS, 425 on Windows, on 22 December 2026 ([CI](https://github.com/adityakumar05012008/quantumshield/actions/workflows/ci.yml)) |
| The handshake's logic | 17 lemmas verified with the Tamarin prover, in a symbolic model ([formal](formal/README.md)) |
| Behaviour under floods | Paired devices kept working through 5-minute floods, each time inside one machine, not over a network ([load tests](docs/test-reports/load-tests.md)) |

All of it is the project's own testing. Nobody outside has audited it.

## Built with

Rust. [aws-lc-rs](https://crates.io/crates/aws-lc-rs) for the cryptography, [argon2](https://crates.io/crates/argon2) for the passphrase, [rustls](https://crates.io/crates/rustls) and [quinn](https://crates.io/crates/quinn) for TLS and QUIC, [iroh](https://crates.io/crates/iroh) with n0's public relays between networks, [Tauri](https://tauri.app) and [React](https://react.dev) for the app, [Tamarin](https://tamarin-prover.com) for the model. Everything else is in the [dependency audit](docs/dependency-audit.md).

> **Status: development version 0.1. Not audited. Unsigned builds.**
>
> Two devices can pair (with an invitation, or on one network by address with fingerprint comparison) and send each other files and folders, on the same network or on different ones, with nothing to set up. Devices on different networks find each other through public relay servers of a third party (n0), which introduce them and carry their encrypted connection when no direct path works. The relays cannot read anything, but they see which addresses talk and when. One switch turns this off. This was tried between a few real networks ([test record](docs/test-reports/lines.md)), not yet widely. A **coordination node** that anyone can run (`qs-node`) or Tailscale can be used instead; neither has been tested between real networks. Unfinished transfers resume after a restart, and security events go to an encrypted, hash-chained log. Transport is QUIC with hybrid post-quantum TLS. QSH sessions use ML-KEM-768 + X25519 and ML-DSA identities. Every file is verified against a signed manifest. This works from the **desktop app** (Tauri; built and tested on macOS), from the `qs` command-line client, and from early **Android and iOS apps** (the same app with a phone layout and QR-code pairing; tried on the Android emulator and the iOS Simulator only). See the [user guide](docs/user-guide.md).
>
> **Not yet built:**
> - relay servers of the project's own: the ones used now are meant for development and hobby use ([ADR-0006](docs/adr/0006-lines-over-iroh.md), R4);
> - groups;
> - an external audit and signed releases.
>
> See [Known limitations](docs/known-limitations.md).
>
> **Assurance so far is internal only:** tests (run in CI on Linux, macOS and Windows), fuzzing (which found two bugs, both fixed: one in rekeying, one in reading the transfer-history file), and a symbolic Tamarin model of the handshake. None of this is an audit or a computational proof. The [V4 security assessment](docs/v4-assessment.md) gives the gate status: **not ready for production**.

## Status at a glance

Updated 2026-12-22. Every entry is the project's own assessment; nothing here has been checked by an outside reviewer.

| Area | Status | Evidence |
|---|---|---|
| Application code | **Working development version (0.1):** the `qs` command-line client, the desktop app (tested on macOS; Windows installers built by CI), an Android app (tried on the emulator only) and an iOS app (tried in the Simulator only) | [`crates/`](crates), [`apps/desktop`](apps/desktop), [test records](#documents) |
| Design and security documents | Design, threat model, cryptographic architecture, protocol specifications, decision records, user guide, known limitations | [Documents](#documents) |
| V4 security requirements | **Assessed one by one; the applicable ones are implemented and covered by tests and CI.** Internal verification only | [V4 assessment](docs/v4-assessment.md) |
| Automated security testing | **In place:** tests on Linux, macOS and Windows; clippy with warnings as errors; fuzzing (a short run in every CI run, 1-hour libFuzzer runs on demand); CodeQL code scanning; cargo-deny and npm audit for dependencies; Dependabot; a bill of materials per run | [CI workflows](.github/workflows), QS-VR-022 |
| Formal verification | **Symbolic only:** a Tamarin model of the QSH handshake, 17 lemmas verified. No computational proof | [formal/](formal/README.md) |
| Custom QSH protocol | Specified and symbolically verified. **Independent cryptographic review: not done** | QS-VR-011 |
| Resource exhaustion controls | **Built and tested locally.** Limits before any handshake: 128 connections at once, 8 per address, a rate per address, and a stateless Retry for every unproven address. Also: beacons from unknown senders dropped after one lookup; free-space checks while receiving; log-flood limits; invitations that close after 3 failed tries. Two weaknesses found by the load tests are fixed (QS-VR-024) | [Load tests](docs/test-reports/load-tests.md), [threat model](docs/02-threat-model.md) §6.4 (rows marked D) |
| Sustained flood resistance | **Tested over loopback, on the development Mac and in CI on Linux, macOS and Windows.** 5-minute floods of 230,000–320,000 beacons and 4,000–24,500 connection attempts a second. Paired devices kept working (every transfer completed) and the live heap stayed level. The device used 46–84% of one core. Not tested over a real network or by outside testers | [Load tests](docs/test-reports/load-tests.md) §3, §5 |
| Distributed flood resistance | **Partly tested:** 250 addresses at once for 5 minutes, on loopback, in CI on Linux and Windows. Paired devices' sessions kept working, and the live heap levelled off (at most 44 MiB). But while those addresses held connections open, new devices got in only 2–3% of the time. On Linux the memory the system reports rose to 229 MiB, because the allocator keeps freed memory. CPU use grows with the packet rate. No test with many real machines | [Load tests](docs/test-reports/load-tests.md) §5.1, QS-VR-001 |
| Devices on other networks | **Works with nothing to set up, tested between a few real networks.** Paired devices keep an encrypted line to each other, set up through n0's public relays with the iroh library, and connect directly where their networks allow it. Otherwise a relay carries the connection, at about 1 Mbit/s. The relays are free, meant for development and hobby use, and see metadata (QS-VR-030). Optional instead: Tailscale, or a coordination node (below), both tested on one machine only | [Test record](docs/test-reports/lines.md), [ADR-0006](docs/adr/0006-lines-over-iroh.md), [user guide](docs/user-guide.md) §6, [known limitations](docs/known-limitations.md) §2 |
| Protection of the coordination node's relay | **Built, tested on loopback only:** the coordination node relays devices' encrypted QUIC packets when no direct path works, with limits on slots, channels and relayed bytes per connection and in all; `--no-relay` turns it off, and strict mode keeps a device off it. It is open to anyone who knows the node's address, within those limits (QS-VR-026). The node itself has admission limits, per-address limits, mailbox and queue limits, and post rates (QS-DOC-05 §9.7, §11.4). While a device uses a node, it accepts connections from internet addresses only after a signal through it | [Known limitations](docs/known-limitations.md) §2, [node guide](docs/node-guide.md) |
| Endpoint protection | **Limited, by design.** Keys encrypted at rest under the passphrase (Argon2id), automatic lock, core dumps off, owner-only data folder. Not built: OS keystore (QS-VR-008), memory locking (QS-VR-023). Nothing can protect files from malware on the device itself | [Known limitations](docs/known-limitations.md) |
| Group security | Designed (QS-DOC-03 §12). **Not built** | [Known limitations](docs/known-limitations.md) |
| Vulnerability management | **Process in place:** a reporting policy, a public vulnerability register, dependency advisories checked in CI, Dependabot. No signed releases or automatic updates yet, so a fix reaches users only when they reinstall (QS-VR-012) | [SECURITY.md](SECURITY.md), [vulnerability register](docs/vulnerability-register.md) |
| Independent audit | **Not done** | QS-VR-011 |
| Independent penetration test | **Not done** | QS-VR-011 |
| Production readiness | **Not ready** | [V4 assessment](docs/v4-assessment.md) |

## Design in one paragraph

Each device has an **ML-DSA-65** identity (FIPS 204). Devices are paired by QR code or fingerprint comparison, always with explicit approval on both sides. Paired devices find each other on the local network, over the internet through **untrusted public relays** (iroh, ADR-0006), or through an **untrusted, self-hostable** coordination node, always with end-to-end-encrypted signaling. They connect directly where the networks allow, or through a relay, over **QUIC** with post-quantum TLS. Inside that connection they run **QSH**, a TLS-1.3-shaped handshake using ephemeral **ML-KEM-768** (FIPS 203), hybrid with X25519 by default or PQ-only by choice, and ML-DSA signatures over the transcript. Sessions use **AES-256-GCM** with **HKDF-SHA-384** key schedules, symmetric ratcheting and periodic PQ rekeys. Files are encrypted again per transfer: chunked authenticated encryption under a fresh key, a **signed manifest** with a SHA-384 Merkle root, and verification before anything is released to the user. Groups use owner-signed rosters with epoch keys that rotate on every membership change. No RSA anywhere in QuantumShield's cryptosystem.

## Documents

| # | Document | Status |
|---|---|---|
| QS-DOC-01 | [Research Report](docs/01-research-report.md) | Draft v0.1 |
| QS-DOC-02 | [Threat Model](docs/02-threat-model.md) | Draft v0.1 |
| QS-DOC-03 | [Cryptographic Architecture & Protocol Design](docs/03-cryptographic-architecture.md) | Draft v0.1 (handshake modelled in Tamarin; not externally reviewed) |
| QS-DOC-04 | [Development Roadmap](docs/04-development-roadmap.md) | Draft v0.1 |
| QS-DOC-05 | [Network Protocol](docs/05-network-protocol.md) | Draft v0.6 (direct connections, LAN presence, coordination node, lines between networks) |
| QS-DOC-06 | [File Transfer Protocol](docs/06-file-transfer-protocol.md) | Draft v0.1 |
| | [Installation and user guide](docs/user-guide.md) | 2026-12-22 |
| | [Known limitations](docs/known-limitations.md) | 2026-12-25 |
| | [Dependency audit and bill of materials](docs/dependency-audit.md) | 2026-12-10; §8 and §9 2026-12-22 |
| | [Vulnerability register](docs/vulnerability-register.md) | 2026-12-25 |
| | [V4 security assessment](docs/v4-assessment.md): what the V4 directive needs, what is done, gate status | 2026-12-11 |
| | [Private network plan](docs/private-network-plan.md): options, a staged plan and the owner's decisions (ADR-0004). Stages N1 to N3 built, tested on one computer only | 2026-12-19 |
| | [Incident response](docs/incident-response.md) | 2026-12-10 |
| | [Security policy: how to report a vulnerability](SECURITY.md) | 2026-12-10 |
| ADR-0001 | [aws-lc-rs API verification](docs/adr/0001-aws-lc-rs-api-verification.md) | Accepted |
| ADR-0002 | [Hand-written strict wire codec](docs/adr/0002-hand-written-wire-codec.md) | Accepted |
| ADR-0003 | [OS keystore access for the KWK](docs/adr/0003-os-keystore-adapter.md) | Proposed |
| ADR-0004 | [Private network approach](docs/adr/0004-private-network-approach.md) | Accepted, except N7 (open) |
| ADR-0005 | [NAT traversal and relay: coturn, the node's own relay, or iroh](docs/adr/0005-connectivity-relay-and-iroh.md) | Proposed; option B, the node's own relay, is built |
| ADR-0006 | [Devices on different networks with nothing to set up: lines over iroh](docs/adr/0006-lines-over-iroh.md) | Built at the owner's request; four consequences need the owner's approval |
| Formal | [Tamarin model of QSH](formal/README.md) | Run with Tamarin 1.12.0: all 17 lemmas verified (symbolic model) |
| Test record | [Stage 3 cryptographic prototype](docs/test-reports/stage3-crypto-prototype.md) | 2026-12-10 |
| Test record | [Stage 4 direct networking](docs/test-reports/stage4-network.md), with stages N1 and N3 | 2026-12-19 |
| Test record | [Devices on different networks (lines)](docs/test-reports/lines.md) | 2026-12-22 |
| Test record | [Stage 5 file transfer](docs/test-reports/stage5-file-transfer.md) | 2026-12-10 |
| Test record | [Stage 7 desktop app](docs/test-reports/stage7-desktop.md) | 2026-12-10 |
| Test record | [Android app on the emulator](docs/test-reports/android-emulator.md) | 2026-12-11; §6 and §7 2026-12-22 |
| Test record | [iOS app in the Simulator](docs/test-reports/ios-simulator.md) | 2026-12-11 |
| Test record | [Security hardening](docs/test-reports/security-hardening.md) | 2026-12-10; §9 2026-12-11 |
| Test record | [Load tests](docs/test-reports/load-tests.md) | 2026-12-11 |

The remaining required documents (key management, API, security testing report) are scheduled in QS-DOC-04 §6.

## Code

| Crate | Purpose |
|---|---|
| [`crates/qs-crypto`](crates/qs-crypto) | Typed primitives over aws-lc-rs: no caller-supplied nonces, labelled KDF and signatures, startup self-tests |
| [`crates/qs-wire`](crates/qs-wire) | Strict, dependency-free TLS-presentation-language codec |
| [`crates/qs-proto`](crates/qs-proto) | Sans-IO QSH handshake, identity documents, record layer, KeyUpdate, PQ rekey, close, pairing (invitations, `PairingDecision`) |
| [`crates/qs-identity`](crates/qs-identity) | KWK (OS keystore boundary or Argon2id passphrase), sealed key files, trust records and revocation tombstones |
| [`crates/qs-transfer`](crates/qs-transfer) | File transfer: signed manifests, chunk encryption, verification, quarantine and release, the per-peer engine |
| [`crates/qs-net`](crates/qs-net) | QUIC transport (X25519MLKEM768-only TLS 1.3, certificate pinning, channel binding), signaling envelopes, LAN presence, the coordination node protocol |
| [`crates/qs-line`](crates/qs-line) | Lines between devices on different networks: iroh connections that carry QuantumShield's own QUIC packets and are not trusted with anything |
| [`crates/qs-core`](crates/qs-core) | The service shared by the CLI and the desktop app: pairing, sessions, presence, transfers, events |
| [`crates/qs-cli`](crates/qs-cli) | `qs`, the command-line client |
| [`crates/qs-node`](crates/qs-node) | `qs-node`, the coordination node: passes sealed signals so paired devices on different networks find each other ([guide](docs/node-guide.md)) |
| [`apps/desktop`](apps/desktop) | The desktop, Android and iOS app: Tauri 2 shell (`src-tauri`, its own Cargo workspace; the Android and Xcode projects are in `src-tauri/gen/android` and `src-tauri/gen/apple`) and React UI (`src`) |
| [`crates/qs-fuzz`](crates/qs-fuzz), [`fuzz/`](fuzz) | Fuzz targets with oracles: a stable mutation runner, plus cargo-fuzz targets for libFuzzer |

Build and test (the Rust toolchain is pinned in `rust-toolchain.toml`):

```bash
cargo test --workspace
```

```bash
cargo clippy --workspace --all-targets && ./scripts/check-policy.sh
```

Build the desktop app (Node.js 20+; see the [user guide](docs/user-guide.md) for platform prerequisites). The app bundle and installer land in `apps/desktop/src-tauri/target/release/bundle/`:

```bash
cd apps/desktop && npm ci && npx tauri build
```

The Android app builds from the same folder (`npx tauri android build --apk --target aarch64`); the [user guide](docs/user-guide.md) §1.3 lists what it needs. So does the iOS app, for the Simulator (`npx tauri ios build --debug --target aarch64-sim`, on a Mac with Xcode); §1.4 lists what it needs, and what a real iPhone needs in addition.

Pair two local installations and send files between them (throwaway directories, demo passphrases, loopback only):

```bash
./scripts/demo-loopback.sh
```

### Using the command-line client on two computers

Build it with `cargo build --release --bin qs`. The binary is `target/release/qs`. `qs` reads the passphrase from the `QS_PASSPHRASE` environment variable (or, with `--passphrase-stdin`, from standard input). To keep it out of your shell history, read it without echo once per terminal:

```bash
read -rs QS_PASSPHRASE && export QS_PASSPHRASE
```

On each computer, create an identity (use four or more random words):

```bash
qs init --dir ~/.quantumshield --name "My laptop"
```

On the first computer, show an invitation. On the second, join with the text it prints. Both screens show the other device's fingerprint: compare them before you answer.

```bash
qs invite --dir ~/.quantumshield
```

```bash
qs join --dir ~/.quantumshield --invite 'QS1INV:…'
```

Then receive on one side and send from the other. `PEER` is the start of a device ID from `qs peers`.

```bash
qs receive --dir ~/.quantumshield
```

```bash
qs send --dir ~/.quantumshield PEER ~/Documents/report.pdf ~/Pictures/trip
```

`qs run --dir ~/.quantumshield` opens an interactive console that does all of this in one place (type `help`).

## What QuantumShield does not claim

It is not "quantum-proof" or "unbreakable". Internal tests are not an audit. It does not protect against a compromised endpoint, traffic analysis or denial of service. See [QS-DOC-02 §7](docs/02-threat-model.md#7-what-quantumshield-cannot-protect-against-non-goals) and [QS-DOC-03 §16](docs/03-cryptographic-architecture.md#16-security-properties).
