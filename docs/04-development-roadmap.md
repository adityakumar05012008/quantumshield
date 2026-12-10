# QuantumShield: Development Roadmap

| | |
|---|---|
| Document | QS-DOC-04 |
| Status | **Draft v0.1, for review** |
| Date | 2026-12-10; status updated 2026-12-11 |
| Depends on | QS-DOC-01, -02, -03 |

> The project moves through **gated stages**. Each stage has deliverables, exit criteria that can be checked, and a review gate. No stage starts until the previous gate is passed.
>
> **Where the project is (2026-12-11).** Stages 3, 5 and 7 have been built as development code, and Stage 4 for direct connections only (no signaling server, relay or NAT traversal). This went ahead under the owner's general instruction to proceed, not after a formal gate review. The Gate 0 decisions (§2) are implemented as recommended but have not been signed off one by one, and no gate has had an independent review. The [V4 security assessment](v4-assessment.md) maps the V4 security gates A–G onto these stages and states what each still needs.

---

## 1. Working rules

1. **Security before features.** A failing negative test (tamper, replay, downgrade, impersonation) blocks a merge as hard as a failing feature test.
2. **Crypto changes need a document change first.** Any change to key derivation, message formats or verification rules updates QS-DOC-03 (and the label registry) in the same change, and states which threats (T-n) and goals (G-n) it affects.
3. **Sans-IO protocol core.** Handshake, record layer, transfer and group logic are pure state machines with no sockets, files or clocks. They are tested deterministically in memory with an adversary that can tamper, drop, replay and reorder.
4. **`#![forbid(unsafe_code)]`** in every QuantumShield crate. Only vetted dependencies (aws-lc-rs) contain `unsafe`/FFI.
5. **No RSA, enforced by CI.** `clippy.toml` `disallowed-methods`/`disallowed-types` covers the aws-lc-rs RSA APIs. `cargo-deny` bans crates such as `rsa`/`openssl` in the dependency graph.
6. **Honest claims.** Release notes, UI and docs never say "quantum-proof" or "unbreakable", and never present internal tests as an audit.

---

## 2. Gate 0: decisions for sign-off

These are the choices that shape everything else. The recommended option is first. Changing one later is possible but costly in proportion to how far implementation has gone.

| # | Decision | Recommendation | Alternatives considered | Ref |
|---|---|---|---|---|
| D1 | Crypto provider | **aws-lc-rs ≥ 1.18** (sole provider) + RustCrypto `argon2` | RustCrypto PQ crates (unaudited), libcrux (pre-release, 2026 findings) | DOC-01 §3 |
| D2 | AEAD | **AES-256-GCM** with counter nonces and per-purpose keys | XChaCha20-Poly1305 (would add a second provider) | DOC-01 R5 |
| D3 | Default profile | **Standard = X25519 + ML-KEM-768 / ML-DSA-65.** PQ-only and High (ML-KEM-1024 / ML-DSA-87) are selectable. | PQ-only as default | DOC-03 §2.2 |
| D4 | Identity signatures | **Pure ML-DSA** (not composite with Ed25519) | Composite ML-DSA + Ed25519 | DOC-03 §2.2, Q2 |
| D5 | Session protocol | **QSH**: TLS-1.3-shaped SIGMA-I with ML-KEM + ML-DSA, inside QUIC, channel-bound | TLS 1.3 alone with ML-DSA certificates (unstable in rustls); Noise variants | DOC-01 §4.1 |
| D6 | Hybrid combiner | **Concatenation into a transcript-bound HKDF** (TLS hybrid design) | X-Wing | DOC-01 §4.2 |
| D7 | Groups | **Own GKM v1** (owner-signed roster, epochs, ≤ 32 devices). MLS later. | MLS now | DOC-03 §12 |
| D8 | Connectivity | **ICE/STUN/TURN (coturn) + QUIC (quinn)**, with a 1-week iroh 1.0 bake-off in Stage 4 | iroh only; libp2p | DOC-01 §5 |
| D9 | Identity backup | **None by default.** Optional encrypted trust-list backup. Opt-in identity restore, recovery-key only. | Always back up identity | DOC-03 §13.6 |
| D10 | Platforms (v1) | **macOS 12+ (Apple Silicon + Intel), Windows 10 22H2+/11 (x64), Ubuntu 22.04+/Fedora 40+ (x64)**. ARM Linux/Windows later. | Broader matrix from day one | §5 |

The architecture's open questions Q1–Q10 (QS-DOC-03 §18) are part of this review. Each one already has a stated current position. A position counts as accepted only when the owner approves it explicitly: silence is not approval.

---

## 3. Repository layout (target)

```
quantumshield/
├── Cargo.toml                 # workspace
├── crates/
│   ├── qs-crypto/             # typed wrappers over aws-lc-rs: no raw nonces, zeroize, KATs, RSA ban
│   ├── qs-wire/               # TLS-presentation-language encoding (tls_codec), strict limits
│   ├── qs-proto/              # sans-IO: QSH handshake, record layer, KeyUpdate, PQ rekey, pairing
│   ├── qs-identity/           # identity keys, keystore (KWK), encrypted files, trust DB, revocation
│   ├── qs-transfer/           # manifests, Merkle, chunk AEAD, resume state, path sanitizer, quarantine
│   ├── qs-group/              # roster commits, epochs, sealing, fork detection
│   ├── qs-net/                # signaling client, ICE, QUIC adapter, connection manager
│   ├── qs-core/               # orchestration daemon API consumed by the UI and CLI
│   └── qs-cli/                # headless CLI (testing, servers, power users)
├── apps/
│   ├── desktop/               # Tauri 2 + React + TypeScript
│   └── signal-server/         # rendezvous/signaling server (axum, WSS)
├── deploy/                    # docker-compose: signal-server + coturn; config templates
├── formal/                    # Tamarin / ProVerif models
├── fuzz/                      # cargo-fuzz targets (one per decoder and state machine)
├── tests/                     # cross-crate integration, NAT lab (netns/docker), adversarial suites
├── vectors/                   # pinned copies of ACVP / Wycheproof / C2SP vectors (with provenance)
└── docs/                      # QS-DOC-01 … and the remaining required documents
```

---

## 4. Stages

### Stage 2b: complete the specifications (runs alongside the start of Stage 3)

| | |
|---|---|
| Deliverables | **Network Protocol Specification** (signaling envelope bodies, mailbox API, ICE/QUIC setup, error codes). **File Transfer Protocol Specification** (all control messages, state machines, resume, flow control, scheduler). **Key Management Specification** (extracted and expanded from DOC-03 §13). API documentation skeleton (`qs-core` interface). |
| Exit criteria | Every message type has an encoding, size limits, a state-machine position and an error behaviour. The label registry is complete. |
| Size | S (1–2 engineer-weeks) |

### Stage 3: cryptographic prototype

| | |
|---|---|
| Goal | All cryptography and the session protocol working in memory, proven by tests, before any networking. |
| Week-1 spike (resolves DOC-01 §8) | Build aws-lc-rs 1.18 on macOS, Windows and Linux CI. Confirm ML-DSA seed/PKCS#8 import, the ML-KEM encapsulation-key check, and FIPS 204 `ctx` support. Evaluate `keyring` 3.x vs 4.x. Benchmark AES-GCM, ML-KEM and ML-DSA on each platform. Write an ADR for each finding. |
| Tasks | `qs-crypto` typed API: `SealingChain`/`OpeningChain` owning their counters, `TransferKey`, `IdentityKey`. Zeroize and no-`Debug` secrets. Startup self-tests. `qs-wire` codecs. `qs-proto`: QSH all modes, record layer, KeyUpdate, PQ rekey, close. `qs-identity`: KWK/keystore, encrypted key and DSK files, trust records, tombstones. Pairing (invite + manual) in memory. `qs-cli` demo: two processes pair and exchange messages over loopback. |
| Tests | **KATs:** NIST ACVP ML-KEM (keyGen/encap/decap incl. invalid keys) and ML-DSA (keyGen/sigGen/sigVer). Wycheproof AES-GCM and HKDF-SHA-384. C2SP ML-KEM accumulated vectors. **Differential:** aws-lc-rs vs RustCrypto `ml-kem`/`ml-dsa` on random inputs. **Property tests (proptest):** nonce uniqueness, key separation by label, KeyUpdate/rekey agreement. **Adversarial:** MITM key substitution, transcript tamper, replay, suite downgrade, revoked/unknown identity, bad PairProof, all-zero X25519, truncated/oversized messages. **Fuzz:** every decoder + handshake state machine. |
| Formal | Tamarin model of QSH (session + pairing) drafted, with initial lemmas (secrecy, agreement). |
| Exit criteria | All KATs and differential tests pass on all three OSes. Every adversarial test fails closed with the generic error. Fuzzers run 1 h each in CI without findings. A reviewer can read `qs-proto` against DOC-03 line by line. |
| Size | L (5–7 engineer-weeks) |

### Stage 4: network prototype

| | |
|---|---|
| Goal | Two computers on different networks establish a QSH session over the internet: direct where possible, TURN otherwise. |
| Tasks | `signal-server`: mailboxes, bearer-token registration, opaque forwarding, rate limits, TURN REST credentials, presence (opt-in), structured logs with no payloads. `deploy/`: docker-compose for signal-server + coturn (UDP 3478, TLS 443). `qs-net`: E2E-encrypted signaling (DOC-03 §6), ICE agent (webrtc-rs components), quinn `AsyncUdpSocket` adapter over the selected pair, ephemeral QUIC certs with fingerprint pinning, exporter channel binding, ICE restart on network change, consent freshness. **Bake-off** (time-boxed, 1 week) against iroh 1.0 under the same tests. ADR with the decision. |
| Tests | NAT lab on Linux network namespaces / docker: full-cone, address-restricted, port-restricted and symmetric NAT combinations. UDP blocked (TURN/TLS 443 only). Packet loss and latency via `tc netem` (1%, 5%, 300 ms). Mid-session network switch (Wi-Fi → wired). Server restart. Malicious-server suite (dropped, replayed and forged signals, injected candidates). Real-world test: two physical machines on different ISPs. |
| Exit criteria | Session success ≥ 99% across the NAT matrix (via relay where needed). The malicious-server suite cannot cause a session with the wrong peer. Signal server logs contain no identities or payloads. |
| Size | L (6–8 engineer-weeks) |
| Needs from you | A small VPS (any provider) with a domain name, for the signaling server and coturn. A second computer on a different network. |

### Stage 5: secure file transfer

| | |
|---|---|
| Tasks | `qs-transfer`: pre-pass hashing (leaves, Merkle, SHA-384), signed manifests, STREAM chunk AEAD with segment keys, TOCTOU guard, leaf-hash delivery, positional writes into quarantine, path sanitizer, atomic release, OS quarantine attributes, bitmap persistence, crash re-verification, pause/resume/cancel, retry with back-off, multi-transfer fair scheduler, Padmé padding, folders (recursive, symlinks skipped and reported). |
| Tests | Sizes: 0 B, 1 B, chunk−1, chunk, chunk+1, 1 GB, **≥ 50 GB** (sparse files; checks segment-key rollover). Many small files (10⁵). Deep folder trees. Corrupted chunk, duplicate chunk, reordered chunks, deleted chunk, truncated transfer, spliced chunk from another transfer, edited manifest, wrong signer. Kill -9 sender/receiver mid-transfer, then resume. Network drop mid-chunk. Disk full. Path-traversal corpus (Unix + Windows + Unicode confusables). Unauthorized (unpaired/revoked) sender. Fuzzing of manifest and chunk decoders. |
| Exit criteria | Every manipulation in DOC-03 §11.8 has a test that detects it. Resume after a crash yields byte-identical files (SHA-384 verified). No partial file is ever visible outside quarantine. Throughput reaches ≥ 80% of raw QUIC throughput on a 1 Gbps LAN. |
| Size | M–L (5–6 engineer-weeks) |

### Stage 6: multi-device and groups

| | |
|---|---|
| Tasks | Multi-recipient sends (pairwise fan-out). Trust management APIs (list, rename, verify, revoke, propagate, `same_owner`). Identity rotation. `qs-group`: roster commits, epoch secrets, confirmation, group-sealed TK, rotation triggers, grace windows, fork detection and freezing, ownership transfer. Group transfers to members the sender is paired with. *Stretch:* member-assisted forwarding (v1.1 otherwise). |
| Tests | 2/3/4/10/32-device simulations (in-memory, plus a 4-machine real test). Removal → the removed device cannot unwrap TK for the next epoch's transfers even with full ciphertext. Add → the newcomer cannot unwrap earlier TKs. Owner equivocation → fork detected and group frozen. Revocation propagation `same_owner` vs prompt. Rotation with bad or missing signatures. Formal model of the group protocol (ProVerif or Tamarin). |
| Exit criteria | Group properties G-10 and T-15/T-16 are demonstrated by tests and modelled. Group limitations are documented in the user guide. |
| Size | M (4–6 engineer-weeks) |

### Stage 7: desktop application

| | |
|---|---|
| Tasks | Tauri 2 shell. Strict CSP, no remote content, per-window capabilities, minimal IPC surface (display data only). Screens: **Dashboard** (identity, connected devices, status, active transfers, activity), **Devices** (add/pair via QR or link or manual, verify fingerprint, rename, revoke, info), **Share** (drag-and-drop, browse files/folders, choose devices or groups, progress, pause/resume/cancel, incoming-transfer approval), **Security** (profile, identity and fingerprint, session info, security log, backup/recovery, key rotation), **History** (completed/failed, timestamps, file info, SHA-384, sender verification). Onboarding flow. QR rendering and **QR scanning in Rust** (camera capture + decoder in the core, so the invitation is not decoded in JS). Accessibility (keyboard, screen readers, contrast). Plain-language copy reviewed against DOC-02 §9. |
| Tests | Component tests (Vitest + Testing Library). End-to-end (Tauri WebDriver) for pairing, send, receive, revoke and resume. IPC audit (no command returns secrets, with canary tests; done in Stage 7, see DOC-03 §14). UX review of pairing and approval dialogs (no default-approve). |
| Exit criteria | A non-technical user can complete the 10-step flow in the brief (§7 below) unaided, in usability tests with at least 3 people. |
| Size | L (6–8 engineer-weeks) |

### Stage 8: security hardening

| | |
|---|---|
| Tasks | Run the whole suite on all platforms. Finish the formal models (all lemmas proven or issues fixed). Long fuzzing campaigns (≥ 24 h per target, corpus kept). Timing tests (`dudect`-style) on secret-dependent paths in our code. Dependency review (`cargo-vet` for all crypto/network/parse crates, `cargo-deny`, `cargo-audit`, `npm audit`). Static analysis (clippy pedantic, Semgrep, CodeQL). Secret-scanning of logs and crash paths. Threat-model re-review. Internal red-team exercise against the NAT lab with a malicious server and relay. Optional own-signature verification after ML-DSA signing (fault countermeasure). **Audit package** for external reviewers: specs, models, threat model, test reports, build instructions. |
| Deliverable | **Security Testing Report**: every T-n mapped to tests and analysis, results, open issues. It explicitly states that it is not a formal audit. |
| External | **Independent cryptographic and code audit** by a third party. It needs a budget and typically takes 4–8 weeks of calendar time plus a fix cycle. |
| Exit criteria | No open high or critical findings. All medium findings fixed or accepted with written rationale. Audit report received (for a public 1.0). |
| Size | M (4–6 engineer-weeks) + external audit |

### Stage 9: release

| | |
|---|---|
| Tasks | Installers: macOS `.dmg` (signed + notarized), Windows `.msi`/NSIS (Authenticode), Linux `.deb`/`.rpm`/AppImage. Uninstallers that remove keystore items and offer to remove local data. **Release key ceremony** (offline SLH-DSA root, ML-DSA-87 release key, Tauri Ed25519 key) documented. Updater with dual-signature verification and anti-rollback. **Reproducible builds** (pinned toolchains, `SOURCE_DATE_EPOCH`, documented rebuild verification; Linux first, then Windows/macOS as far as platform signing allows). `qs-verify` CLI so users can check artifact hashes and signatures themselves. Self-hosting guide (signal-server + coturn). |
| Deliverables | Installation Guide. Self-Hosting Guide. Known Limitations & Future Roadmap. Final versions of all ten required documents. |
| Exit criteria | Clean install, pair, transfer, revoke and uninstall on fresh VMs of every supported OS. An independent rebuild of the Linux artifacts matches bit for bit. |
| Size | M (3–4 engineer-weeks) |
| Needs from you | Apple Developer Program membership (Developer ID + notarization). A Windows code-signing certificate. A domain for update hosting. |

---

## 5. Toolchain and CI

| Item | Choice |
|---|---|
| Rust | Stable via `rustup`, pinned in `rust-toolchain.toml`. *Not yet installed on this machine.* Installing it is the first Stage 3 action. |
| Node | v26 present on this machine. Package manager: `pnpm` (lockfile committed). |
| Desktop | Tauri 2 CLI. Linux deps: `webkit2gtk-4.1`, `libayatana-appindicator`. Windows: WebView2 runtime, MSVC build tools, NASM (for aws-lc-sys). |
| CI | GitHub Actions (or equivalent) matrix: macos-14 (arm64), macos-13 (x64), windows-2022, ubuntu-22.04. Jobs: fmt, clippy (with RSA ban), tests, KATs, differential, short fuzz, `cargo-deny`/`audit`/`vet`, UI tests, and a build of installers on tags. |
| Version control | The project folder is **not yet a git repository**. It should be initialised (with the docs as the first commit) before Stage 3. |

---

## 6. Required documents: schedule

| # | Document | Status | Final in |
|---|---|---|---|
| 1 | System Architecture Document | Covered by DOC-03 §3 + DOC-02 §1; standalone doc to be extracted | Stage 2b |
| 2 | Cryptographic Design Document | **DOC-03 (draft)** | Gate 0 → Stage 8 |
| 3 | Threat Model | **DOC-02 (draft)** | Gate 0, re-reviewed each stage |
| 4 | Network Protocol Specification | Planned | Stage 2b → Stage 4 |
| 5 | Key Management Specification | DOC-03 §13 (draft) | Stage 2b |
| 6 | File Transfer Protocol Specification | DOC-03 §11 crypto (draft); full spec planned | Stage 2b → Stage 5 |
| 7 | API Documentation | Planned (rustdoc + IPC reference) | Stage 7 |
| 8 | Installation Guide | Planned | Stage 9 |
| 9 | Security Testing Report | Planned | Stage 8 |
| 10 | Known Limitations & Future Roadmap | Seeded by DOC-02 §7, DOC-03 §12.7, §16 | Stage 9 |

---

## 7. Definition of done for v1.0

A user can, on any two (or more) supported computers:
1. install QuantumShield on Computer A, and
2. on Computer B;
3. pair them with a QR code, a link, or manual fingerprint comparison;
4. see and verify each other's identity (fingerprint, verified badge);
5. connect over the internet (direct or relayed, automatically);
6. select files and folders (drag-and-drop or browse);
7. send them end-to-end encrypted;
8. receive and decrypt them only after approval;
9. see verified integrity (SHA-384 + verified sender) in History;
10. disconnect, with the session closed and its keys erased,

and repeat with additional devices and groups. **Plus:** all Stage 8 exit criteria are met, the external audit is complete for a public release, and no document or UI claims more than QS-DOC-03 §16.

---

## 8. Indicative timeline

These are planning estimates, revisited at each gate.

```mermaid
gantt
  title QuantumShield indicative plan (one senior engineer, upper-end estimates)
  dateFormat YYYY-MM-DD
  axisFormat %b %Y
  section Design
  Gate 0 review                :g0, 2026-12-14, 1w
  Stage 2b specs               :s2b, after g0, 2w
  section Build
  Stage 3 crypto prototype     :s3, after g0, 7w
  Stage 4 network              :s4, after s3, 8w
  Stage 5 file transfer        :s5, after s4, 6w
  Stage 6 multi-device/groups  :s6, after s5, 5w
  Stage 7 desktop UI           :s7, after s6, 7w
  section Assure and ship
  Stage 8 hardening            :s8, after s7, 5w
  External audit (calendar)    :aud, after s8, 8w
  Stage 9 release prep         :s9, after s8, 4w
```

Engineering effort totals about **34–47 engineer-weeks** (the chart shows the upper end), plus the external audit. A public 1.0 ships only after the audit. AI-assisted implementation shortens the coding but not real-network testing, review, audit or the platform signing logistics.

---

## 9. After v1

| Item | Trigger |
|---|---|
| Member-assisted forwarding of group-sealed transfers | v1.1 |
| Device introductions ("A vouches for C") with approval on both sides | v1.1 |
| Asynchronous delivery to offline devices via an encrypted mailbox (PQ HPKE / X-Wing to a device's static KEM key) | When draft-ietf-hpke-pq reaches RFC |
| MLS (RFC 9420) group backend with PQ ciphersuites | When draft-ietf-mls-pq-ciphersuites reaches RFC and a vetted Rust implementation exists |
| Hardware-bound KWK (TPM 2.0 sealing, Secure Enclave wrapping) | v1.x |
| Co-admins for groups | v1.x |
| Mobile clients (iOS/Android) | v2 |
| Additional KEM (HQC) suite | When FIPS for HQC is final |
| App lock (re-authenticate on open) | v1.x |
