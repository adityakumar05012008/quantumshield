# QuantumShield

A post-quantum, end-to-end encrypted, peer-to-peer file-sharing application for macOS, Windows and Linux.

> **Status: Stage 3, cryptographic prototype (in progress).** Gate 0 decisions were approved on 2026-12-10. The crypto layer, wire codec, session protocol (QSH handshake, record layer, rekey), pairing and encrypted identity storage are implemented as sans-IO Rust crates. They have known-answer, differential, property, adversarial and fuzz tests. A developer CLI pairs two installations and exchanges messages over loopback TCP. The real network transport, file transfer, groups and the desktop app do not exist yet. Fuzzing found and fixed one protocol bug (a rekey liveness failure); the symbolic Tamarin model of the handshake verifies agreement and hybrid key secrecy for session mode and invitation pairing. None of this is an audit or a computational proof, and nothing has been externally reviewed.

## Design in one paragraph

Each device has an **ML-DSA-65** identity (FIPS 204). Devices are paired by QR code or fingerprint comparison, always with explicit approval on both sides. Paired devices find each other through an **untrusted, self-hostable signaling server** using end-to-end-encrypted signaling. They connect by ICE (direct, or relayed through **coturn**) over **QUIC** with post-quantum TLS. Inside that connection they run **QSH**, a TLS-1.3-shaped handshake using ephemeral **ML-KEM-768** (FIPS 203), hybrid with X25519 by default or PQ-only by choice, and ML-DSA signatures over the transcript. Sessions use **AES-256-GCM** with **HKDF-SHA-384** key schedules, symmetric ratcheting and periodic PQ rekeys. Files are encrypted again per transfer: chunked authenticated encryption under a fresh key, a **signed manifest** with a SHA-384 Merkle root, and verification before anything is released to the user. Groups use owner-signed rosters with epoch keys that rotate on every membership change. No RSA anywhere in QuantumShield's cryptosystem.

## Documents

| # | Document | Status |
|---|---|---|
| QS-DOC-01 | [Research Report](docs/01-research-report.md) | Draft v0.1 |
| QS-DOC-02 | [Threat Model](docs/02-threat-model.md) | Draft v0.1 |
| QS-DOC-03 | [Cryptographic Architecture & Protocol Design](docs/03-cryptographic-architecture.md) | Draft v0.1 (not yet formally analysed) |
| QS-DOC-04 | [Development Roadmap](docs/04-development-roadmap.md) | Draft v0.1 |

| ADR-0001 | [aws-lc-rs API verification](docs/adr/0001-aws-lc-rs-api-verification.md) | Accepted |
| ADR-0002 | [Hand-written strict wire codec](docs/adr/0002-hand-written-wire-codec.md) | Accepted |
| ADR-0003 | [OS keystore access for the KWK](docs/adr/0003-os-keystore-adapter.md) | Proposed |
| Formal | [Tamarin model of QSH](formal/README.md) | Run with Tamarin 1.12.0: all lemmas verified (symbolic model) |
| Test record | [Stage 3 cryptographic prototype](docs/test-reports/stage3-crypto-prototype.md) | 2026-12-10 |

The remaining required documents (network protocol, file-transfer protocol, key management, API, installation, security testing report, known limitations) are scheduled in QS-DOC-04 §6.

## Code

| Crate | Purpose |
|---|---|
| [`crates/qs-crypto`](crates/qs-crypto) | Typed primitives over aws-lc-rs: no caller-supplied nonces, labelled KDF and signatures, startup self-tests |
| [`crates/qs-wire`](crates/qs-wire) | Strict, dependency-free TLS-presentation-language codec |
| [`crates/qs-proto`](crates/qs-proto) | Sans-IO QSH handshake, identity documents, record layer, KeyUpdate, PQ rekey, close, pairing (invitations, `PairingDecision`) |
| [`crates/qs-identity`](crates/qs-identity) | KWK (OS keystore boundary or Argon2id passphrase), sealed key files, trust records and revocation tombstones |
| [`crates/qs-cli`](crates/qs-cli) | `qs`, a developer CLI: pair two installations and exchange messages over loopback TCP |
| [`crates/qs-fuzz`](crates/qs-fuzz), [`fuzz/`](fuzz) | Fuzz targets with oracles: a stable mutation runner, plus cargo-fuzz targets for libFuzzer |

Build and test (the Rust toolchain is pinned in `rust-toolchain.toml`):

```bash
cargo test --workspace
```

```bash
cargo clippy --workspace --all-targets && ./scripts/check-policy.sh
```

Pair two local installations and send a message (throwaway directories, demo passphrases):

```bash
./scripts/demo-loopback.sh
```

## What QuantumShield does not claim

It is not "quantum-proof" or "unbreakable". Internal tests are not an audit. It does not protect against a compromised endpoint, traffic analysis or denial of service. See [QS-DOC-02 §7](docs/02-threat-model.md#7-what-quantumshield-cannot-protect-against-non-goals) and [QS-DOC-03 §16](docs/03-cryptographic-architecture.md#16-security-properties).
