# QuantumShield: Stage 1 Research Report

| | |
|---|---|
| Document | QS-DOC-01 |
| Status | **Draft v0.1, for review** |
| Date | 2026-12-10 |
| Updated | 2026-12-18. The TLS key exchange is X25519MLKEM768 in every profile. The RFC 10024 and RFC 9954 citations are corrected. (ADR-0004) |
| Stage | 1 (Research) |
| Depends on | none |
| Feeds | QS-DOC-02 Threat Model, QS-DOC-03 Cryptographic Architecture, QS-DOC-04 Roadmap |

> **Scope.** This report covers the current standards, the library choices, the protocol building blocks and the implementation risks that shape QuantumShield's design. It records *why* each choice was made, so reviewers can challenge the reasoning and not only the result. Facts are dated to December 2026. Where this research could not confirm something, §8 says so, and the matching roadmap task verifies it in code before anything depends on it.

---

## 1. Findings and recommendations at a glance

| # | Area | Recommendation | Confidence |
|---|---|---|---|
| R1 | Primitive provider | **aws-lc-rs ≥ 1.18** as the single provider for ML-KEM, ML-DSA, AES-256-GCM, HKDF-SHA-384, SHA-384, X25519 and the CSPRNG. Add RustCrypto `argon2` only for password hashing. | High |
| R2 | KEM | **ML-KEM-768** default. **ML-KEM-1024** for the "High" profile. | High |
| R3 | Hybrid | **X25519 + ML-KEM-768** is the default ("Standard" profile). A **PQ-only** profile is available. Secrets are combined TLS-1.3-style (concatenation fed into a transcript-bound HKDF schedule), not with a new combiner. | High |
| R4 | Signatures | **ML-DSA-65** device identities (ML-DSA-87 in High profile). Pure ML-DSA, hedged signing, explicit domain-separation labels. SLH-DSA is reserved for the long-lived release-signing root. | High |
| R5 | AEAD | **AES-256-GCM**. All nonces are deterministic counters under single-purpose derived keys, with hard usage limits. | High |
| R6 | KDF | **HKDF-SHA-384** with a TLS-1.3-style `Expand-Label` scheme. **Argon2id** (RFC 9106) wherever a human secret is involved. | High |
| R7 | Session AKE | A **TLS-1.3-shaped SIGMA-I handshake** (ephemeral ML-KEM + ML-DSA signatures + HMAC Finished), run inside QUIC and **channel-bound** to the QUIC TLS exporter. It is not a novel AKE design, and it still needs a formal model before release (§4.1). | Medium-high |
| R8 | Transport | **QUIC (quinn + rustls/aws-lc-rs, X25519MLKEM768 only)** over an **ICE-selected path** (STUN/TURN via **coturn**). Run a time-boxed bake-off against **iroh 1.0** in Stage 4. | Medium |
| R9 | File encryption | **STREAM-style chunked AEAD** (as in *age* and Tink streaming AEAD): per-transfer key, per-segment subkeys, counter nonces, a final-chunk flag, and AAD that binds each chunk to its manifest. Uses a **signed manifest** with a SHA-384 Merkle root and a whole-file SHA-384. | High |
| R10 | Groups | v1: **admin-signed, hash-chained roster** with **epoch secrets** delivered over pairwise authenticated sessions, and rotation on every membership change. Re-evaluate **MLS (RFC 9420)** once PQ ciphersuites reach RFC and a vetted PQ MLS implementation exists. | Medium |
| R11 | Desktop | **Tauri 2 + React + TypeScript**. All cryptography stays in the Rust core, and no secret ever crosses the IPC boundary into the WebView. | High |
| R12 | Key storage | The OS keystore (Keychain / Credential Manager / Secret Service) holds only a 256-bit **key-wrapping key (KWK)**. All larger secrets are AEAD-encrypted on disk under it. An Argon2id passphrase fallback covers systems with no keystore. | High |
| R13 | Assurance | KATs from NIST ACVP and C2SP/Wycheproof, **differential testing** against an independent implementation (RustCrypto `ml-kem`/`ml-dsa`, dev-only), fuzzing of every parser, and a **Tamarin/ProVerif model** of the handshake before Stage 8. | High |

---

## 2. Standards landscape (December 2026)

### 2.1 NIST post-quantum standards

| Standard | Algorithm | Status | Use in QuantumShield |
|---|---|---|---|
| FIPS 203 | ML-KEM-512/768/1024 | Final (Aug 2024) | ML-KEM-768 (default), ML-KEM-1024 (High). 512 not offered. |
| FIPS 204 | ML-DSA-44/65/87 | Final (Aug 2024) | ML-DSA-65 (default), ML-DSA-87 (High). 44 not offered. |
| FIPS 205 | SLH-DSA (SPHINCS+) | Final (Aug 2024) | Reserved for the offline release-signing root (§6.2). Not used in the interactive protocol: its signatures are 8–50 KB and signing is slow. |
| FIPS 206 (draft) | FN-DSA (Falcon) | Draft | **Not used.** Signing needs floating-point Gaussian sampling, which is hard to make constant-time. Its smaller signatures are not needed here. |
| HQC | Code-based KEM | Selected Mar 2025 as backup KEM, standard not final | Not used. The suite registry leaves room to add it as an alternative if lattices weaken. |

**Added 2026-12-25: quantum algorithms for module lattices.** On 30 November 2026 Anthropic published quantum algorithms for some module-lattice problems, the family that ML-KEM and ML-DSA rest on. The Cryptography Incident Review Group found that they need far more computation than the best attacks known before on either standard. It advises to go on with the move to post-quantum cryptography, to be able to replace algorithms quickly, and to combine schemes that rest on different mathematics. → Nothing changes in QuantumShield today; [QS-VR-032](vulnerability-register.md) follows it.

### 2.2 NIST guidance that constrains the design

* **SP 800-227 (final, Sep 2025): *Recommendations for Key-Encapsulation Mechanisms*.** Covers KEM usage, key confirmation, and composite/hybrid KEMs (it gives X-Wing as an example). It notes that a hybrid's security depends on how the combination is built. → We use a combiner whose security argument is already established (TLS 1.3 hybrid design) and do not invent one.
* **NIST IR 8547 (final, published 27 Oct 2026): *Transition to PQC Standards*.** Quantum-vulnerable public-key algorithms (including X25519/Ed25519, P-256/P-384, RSA) are deprecated after 2030 and disallowed after 2035. Secondary reporting says hybrids pairing PQ with classical are accommodated. → **No QuantumShield security property may depend only on a classical primitive.** X25519 appears only as a hybrid add-on, and every security property must still hold if it is broken.
* **SP 800-56C / RFC 5869 (HKDF), SP 800-38D (GCM), FIPS 180-4 (SHA-2), RFC 9106 (Argon2)** remain current. NIST does not plan to replace AES or SHA-2.
* **CNSA 2.0** (NSA, for national security systems) names ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384. QuantumShield's **High** profile uses exactly this algorithm set. That is an alignment of algorithm choices, **not** a certification claim.

### 2.3 IETF work relevant to the protocol

| Document | Status (as found) | Relevance |
|---|---|---|
| RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3* | Proposed Standard RFC (August 2026); formerly `draft-ietf-tls-ecdhe-mlkem` | Defines the X25519MLKEM768 group (0x11EC) that the outer QUIC/TLS layer uses. Its construction follows RFC 9954: the shared secrets are concatenated and fed into the transcript-bound key schedule. QuantumShield's hybrid mode copies this pattern (§4.2). |
| RFC 9954, *Hybrid key exchange in TLS 1.3* | Informational RFC (July 2026); formerly `draft-ietf-tls-hybrid-design` | The general hybrid design. It lets a client that supports hybrid groups fall back to a classical one if it is willing to. QuantumShield never does: X25519MLKEM768 only (ADR-0004). |
| X25519MLKEM768 TLS group | RFC 10024; widely deployed | Used for the **outer QUIC/TLS layer in every profile**, and the only group offered or accepted (ADR-0004). Per Cloudflare's PQC support table it is on by default in rustls since 0.23.27. |
| ML-KEM-only TLS group (MLKEM768) | Draft, implemented in `rustls-post-quantum` | **Not used.** It was planned for the outer layer in the PQ-only profile. ADR-0004 keeps X25519MLKEM768 in every profile. |
| draft-connolly-cfrg-xwing-kem-11 (X-Wing) | Informational individual draft (Sep 2026), **not an RFC** | Considered for the hybrid KEM, deferred (§4.2). |
| draft-irtf-cfrg-hybrid-kems-11 | CFRG draft (May 2026) | Generic hybrid-KEM constructions. Reference material for the reviewers. |
| draft-ietf-hpke-pq-05 | WG draft (Jul 2026) | PQ HPKE. Candidate for future asynchronous (store-and-forward) delivery. |
| RFC 9420 (MLS) + draft-ietf-mls-pq-ciphersuites-06 | RFC + Standards-Track draft (Jul 2026) with ML-KEM and ML-DSA suites | The long-term candidate for group key management (§4.4). |
| RFC 8446 §7.5 / RFC 5705 (TLS exporters), RFC 9266 (channel bindings), RFC 9261 (Exported Authenticators) | RFCs | The basis for binding our application-layer handshake to the QUIC connection. |
| RFC 8445 (ICE), RFC 8489 (STUN), RFC 8656 (TURN), RFC 7675 (consent freshness) | RFCs | NAT traversal. |
| RFC 9000/9001 (QUIC) | RFCs | Transport. |

---

## 3. Cryptographic library evaluation

### 3.1 Candidates

| Library | PQ algorithms | Assurance evidence | Maturity / API | Concerns |
|---|---|---|---|---|
| **aws-lc-rs** (Rust bindings to AWS-LC) | ML-KEM-512/768/1024 (stable `kem` API), ML-DSA-44/65/87 (**stable since v1.18.0**, which moved to the AWS-LC FIPS 4.0 module) | AWS-LC FIPS 3.0 was the first open-source module to include ML-KEM in a FIPS 140-3 validation. The FIPS 4.0 module's CAVP entry lists ML-KEM and ML-DSA (first validated 21 Jan 2026). AWS-LC takes its PQ code from **mlkem-native / mldsa-native** (PQ Code Package), which carry machine-checked proofs (memory safety, and functional correctness for key parts). | Production use at AWS. rustls's default provider. LTS releases keep a stable ABI. | C/assembly under FFI (larger TCB than pure Rust). Build needs a C toolchain (and CMake/NASM for some targets/FIPS builds). Must confirm whether the API exposes **seed-based ML-DSA key import** and **ML-KEM encapsulation-key validation** (§8). |
| **RustCrypto** (`ml-kem` 0.3.x, `ml-dsa` 0.1.x, `slh-dsa`, `aes-gcm`, `hkdf`, `sha2`, `argon2`) | ML-KEM, ML-DSA, SLH-DSA | The crate READMEs state that the ML-KEM and ML-DSA implementations have **never been independently audited**. | Pure Rust, idiomatic, pre-1.0 for PQ. | Unaudited PQ code. Acceptable as an **independent second implementation for differential testing** and for `argon2`. Not acceptable as the primary PQ provider today. |
| **libcrux** (Cryspen) | ML-KEM, ML-DSA, X-Wing | Partially verified with hax/F\*. Cryspen states that guarantees cover only verified modules and do not cover side channels. All crates are < 0.1. **ePrint 2026/192 ("Verification Theatre")** reports 13 vulnerabilities in libcrux/hpke-rs, four of them inside verified specification/proof code. Cryspen acknowledged specification bugs in its response. | Pre-release. | Rejected as primary. The episode is a key lesson: *formal verification is evidence, not proof of correctness*. Test vectors and differential testing are still required. |
| **SymCrypt** (Microsoft) | ML-KEM, ML-DSA (Rust, verified with Aeneas/Lean) | Complete proofs for the Rust ML-KEM and SHA-3 code shipped in Windows builds (per Microsoft Research). | Windows-centric packaging. | Promising. Watch for cross-platform Rust crates. |
| **liboqs / `oqs` crate** | Very broad | The project itself recommends it for prototyping and research, not production. | Research. | Rejected. |
| **pqcrypto** (PQClean wrappers) | Broad | Reference-quality C. | Research packaging. | Rejected. |

### 3.2 Decision and rationale

**aws-lc-rs ≥ 1.18 is the only cryptographic primitive provider in the production build**, plus `argon2` (RustCrypto) for password hashing, which aws-lc-rs does not offer. The reasons:

1. **One provider for both layers.** rustls (outer QUIC/TLS) and our application protocol use the same audited code. That means one set of CVEs to track and one build to harden.
2. **The strongest available evidence:** FIPS 140-3 validated modules, plus PQ code from formally verified mldsa-native/mlkem-native, plus large-scale production use.
3. **Stable APIs** for every algorithm we need as of v1.18.
4. **Hardware-accelerated, constant-time AES-GCM** on x86-64 (AES-NI/CLMUL) and ARMv8 (Apple Silicon).

**Compensating controls for the FFI/C TCB:** pin exact versions with `cargo-vet` audits. Track AWS-LC security advisories. Run **differential tests** against RustCrypto `ml-kem`/`ml-dsa` on randomized inputs in CI: they must produce identical ciphertexts and shared secrets for derandomized ML-KEM, and must accept each other's signatures. Add a **CI lint that forbids RSA APIs** (`clippy::disallowed_methods` / `disallowed_types` on `aws_lc_rs::rsa` and the `RSA_*` signature algorithms) so "No RSA" is enforced by the build, not by convention.

**FIPS mode** (`aws-lc-rs` `fips` feature) is optional and offered as a build variant for environments that require it. QuantumShield **does not claim FIPS validation** of the application itself.

---

## 4. Protocol building blocks

### 4.1 Two-party authenticated key exchange (AKE)

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| (a) Plain TLS 1.3 with ML-DSA certificates (mutual auth) | Fully standard. | rustls ML-DSA certificate support exists only behind the `aws-lc-rs-unstable` feature of `rustls-post-quantum`. Certificate-path machinery is unnecessary for pinned peer keys. It also does not meet the brief's "application-level E2E in addition to TLS". | Use TLS 1.3 as the **outer** layer only. |
| (b) Noise / PQNoise | Elegant, small. | PQ Noise patterns are academic, not standardized. | Rejected. |
| (c) PQXDH / prekey-based | Built for asynchronous messaging. | Identity authentication still classical (X25519). Needs a prekey server. | Rejected for v1. |
| (d) **SIGMA-I with ephemeral ML-KEM, shaped like the TLS 1.3 handshake**, run inside QUIC and channel-bound to the QUIC exporter | The same structure as the analysed TLS 1.3 handshake (ephemeral key exchange → signature over the transcript → MAC "Finished"). Mutual auth with ML-DSA. PQ forward secrecy from ephemeral ML-KEM. Simple state machine. Identity of initiator hidden from passive observers. | A new *instantiation*, so it needs its own formal model and review (planned). | **Chosen.** |

The key design choices that keep (d) on well-trodden ground: the TLS 1.3 key schedule (`HKDF-Extract` / `Derive-Secret` / `Expand-Label`) with SHA-384. Signatures over the **full transcript hash**, including the peer identity and channel binding. Separate keys per direction and purpose. No 0-RTT. No PSK resumption.

### 4.2 Hybrid combiner: X-Wing vs. transcript-bound concatenation

* **X-Wing** is a clean, analysed standalone hybrid KEM. But it is still an Informational individual draft. It needs derandomized ML-KEM key generation from a seed (for conformance with its test vectors), which aws-lc-rs may not expose. And we do not need a *standalone* KEM, because the interactive handshake already hashes every public key and ciphertext into the transcript.
* **Transcript-bound concatenation (TLS 1.3 / RFC 10024 approach).** The IKM is `ss_MLKEM ‖ ss_X25519`, fed to `HKDF-Extract`, and every derived key is bound to a transcript hash covering both encapsulation keys and both ciphertexts. This is the construction deployed at Internet scale as X25519MLKEM768.

**Decision:** use transcript-bound concatenation inside the handshake. Revisit X-Wing (or the CFRG hybrid-KEM constructions) when QuantumShield adds a **non-interactive** mode, such as encrypting to an offline device's static key for store-and-forward delivery.

### 4.3 Streaming (chunked) file encryption

The **STREAM** construction (Hoang, Reyhanitabar, Rogaway, Vizár, CRYPTO 2015) gives nonce-based online AE for long messages split into segments. It detects reordering, duplication, truncation and modification. It is the basis of *age*'s payload format and Tink's streaming AEAD. QuantumShield uses it, with additions (QS-DOC-03 §11): per-segment subkeys to stay well inside AES-GCM data limits, and AAD that binds every chunk to the signed manifest hash, transfer ID and entry index.

### 4.4 Group key management

| Option | Pros | Cons |
|---|---|---|
| MLS (RFC 9420) with PQ ciphersuites | Standard, analysed, O(log n) updates, strong FS/PCS for groups. | PQ ciphersuites (with ML-DSA) are still a draft (-06). This research did not confirm a mature PQ-capable Rust MLS implementation (§8). Much more complexity than small device groups need. |
| **Admin-signed roster + epoch secrets distributed over pairwise QSH sessions** ("pairwise fan-out", the approach of Signal's early group design and of "sender keys" distribution) | Reuses the analysed two-party channel for confidentiality. Easy to reason about for small groups (target ≤ 32 devices). Every membership change triggers rotation. | O(n) distribution cost. Membership consistency must be designed explicitly (hash-chained, signed commits). Weaker post-compromise healing than MLS. |

**Decision for v1:** the admin-signed roster + epoch secrets design, specified in QS-DOC-03 §12, with its limits documented. **Migration to MLS** is a roadmap item, gated on the RFC for PQ ciphersuites and an audited implementation.

### 4.5 Ratcheting and rekeying

Deployed messengers (Apple iMessage PQ3, 2024; Signal's ML-KEM ratchet work, 2025) establish the pattern: a **symmetric ratchet** (forward secrecy within a session) plus a **periodic PQ KEM step** (post-compromise healing). For a live, synchronous file-transfer session, QuantumShield uses:
* **Symmetric:** TLS-1.3-style `KeyUpdate` per direction and stream (`secret' = Expand-Label(secret, "traffic upd")`), triggered by record count, byte count or time.
* **Asymmetric:** an in-session ML-KEM (+X25519 in hybrid) rekey every 30 minutes or 64 GiB, whichever comes first, mixing a fresh shared secret into the key schedule.

---

## 5. Networking

### 5.1 NAT traversal

The brief requires STUN, ICE and TURN. Standard ICE/STUN/TURN lets users self-host with **coturn**, a mature and ubiquitous TURN server, including TURN-over-TLS on port 443 for restrictive networks.

| Rust option | Notes (as found) |
|---|---|
| **webrtc-rs** (`webrtc` async crate / `rtc` sans-IO crate) | Full ICE including a TURN client and relay examples. Describes itself as under active development. UDP by default. |
| **str0m** | Mature sans-IO WebRTC. This research could not confirm a built-in TURN client. |
| **rtci** | Sans-IO ICE with a TURN client module. Newer, maturity unknown. |
| **librice** | Sans-IO ICE. TURN support still in progress. |
| **iroh 1.0** (n0, stable since mid-2026) | QUIC with hole punching plus self-hostable relays, keyed by public key. Very practical and stable wire format. But its relays are not TURN, it does not use ICE, and its node identity keys are classical (Ed25519). That is acceptable *only* because our layer above provides PQ authentication. |
| libp2p | Relay v2 + DCUtR hole punching. Heavyweight, not TURN. |

**Recommendation:** ICE (webrtc-rs components) gathers host, server-reflexive and relayed candidates against coturn, and selects a path. **QUIC (quinn) runs over the selected path** through a custom `AsyncUdpSocket` adapter. Because **nothing in the network layer is trusted** (QS-DOC-02), the connectivity component can be swapped without touching the cryptographic design. Stage 4 includes a **time-boxed (1 week) bake-off against iroh 1.0**. The decision criteria: NAT success rate in the test matrix, relay fallback behaviour, behaviour when the network changes, code size, and maintenance.

### 5.2 Outer transport security

* **QUIC/TLS 1.3 via rustls with the aws-lc-rs provider**: `X25519MLKEM768` in every profile, and no other group (ADR-0004). The TLS key exchange is post-quantum, so even metadata inside QUIC (record sizes aside) has PQ confidentiality against passive recording.
* QUIC certificates are **ephemeral per connection**. Their SHA-384 fingerprints are exchanged inside the **E2E-encrypted signaling messages** (the WebRTC "fingerprint in SDP" pattern), so the outer TLS layer is authenticated too. The application layer then binds to the QUIC **TLS exporter**, which defeats splicing between layers.
* Signaling: WebSocket over TLS 1.3 (rustls, X25519MLKEM768 only, with no classical fallback; ADR-0004) to a self-hostable server.

---

## 6. Desktop application and platform

### 6.1 Tauri 2 + React + TypeScript

* Rust core and a web UI in the OS WebView. Small installers, with built-in bundlers for `.dmg`/`.app`, `.msi`/NSIS, and `.deb`/`.rpm`/AppImage.
* Security model: per-window **capabilities** restrict which IPC commands the UI can call. A strict CSP is used, no remote content is loaded, and the isolation pattern is available.
* **Design rule:** the WebView never holds identity keys, storage keys, session secrets or transfer keys. It sends file *paths* and user decisions to the Rust core and receives progress, metadata and fingerprints for display. The one deliberate exception is the short-lived (10 min, single-use) **pairing invitation**: by design it is shown on screen as a QR code, or pasted as a link. QR *scanning* is decoded in Rust. Assume a WebView bug could expose everything the UI can see, and design the IPC surface accordingly.

### 6.2 Updates and code signing

* The Tauri updater verifies an **Ed25519 (minisign)** signature on update artifacts. That is classical but not RSA. QuantumShield **additionally requires** an **ML-DSA-87** signature over a release manifest (artifact hashes + version, SHA-384) before installing. An **SLH-DSA** release-root key, kept offline, certifies the ML-DSA release key. An update is accepted only if **both** the Ed25519 and the PQ chain verify, so a forged update requires breaking both.
* **Platform code signing** (Apple Developer ID + notarization, Windows Authenticode) uses whatever algorithms the OS vendors mandate, and those certificate chains commonly involve RSA. They are **outside QuantumShield's cryptosystem** and protect OS-level launch trust only. They are documented as a platform constraint, not used for any QuantumShield security decision.

### 6.3 Secure key storage

* `keyring` crate (v3.6 stable; a 4.x line exists and will be evaluated in Stage 3). Backends: macOS Keychain, Windows Credential Manager (DPAPI-backed), and Linux Secret Service (GNOME Keyring/KWallet) or kernel keyutils.
* **Constraint:** Windows Credential Manager blobs are limited to about 2.5 KB, smaller than an expanded ML-DSA-65 secret key (4,032 B). **Design response:** the keystore holds only a 32-byte **KWK**. Identity keys and the local data key are stored on disk under AES-256-GCM with the KWK.
* macOS: prefer `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (no iCloud sync), which may need the `security-framework` crate directly.
* Linux without a Secret Service (headless, minimal window managers): the KWK is derived from a **user passphrase via Argon2id**, and the user sees a warning that protection now depends on passphrase strength.
* Hardware-backed binding (TPM 2.0 sealing, Secure Enclave wrapping) is a post-v1 roadmap item.

---

## 7. Implementation risk register

| ID | Risk | Impact | Mitigation |
|---|---|---|---|
| IR-1 | **Wrong or partial ML-KEM input validation** (FIPS 203 encapsulation-key modulus check, ciphertext length) | Key-recovery or malleability edge cases | Check lengths in our parser. Confirm the library performs the FIPS 203 checks, using invalid-key test vectors (C2SP/Wycheproof ML-KEM). Reject on failure. |
| IR-2 | **Timing side channels in PQ code** (cf. *KyberSlash*, 2024: secret-dependent division in several Kyber implementations) | Key recovery | Use aws-lc (mlkem-native constant-time discipline). Run `dudect`-style timing tests in Stage 8. Never use unvetted PQ code paths. |
| IR-3 | **Nonce reuse in AES-GCM** | Catastrophic: loss of confidentiality and integrity | Counter nonces only, enforced by a type that owns the counter (no API to pass a nonce). Single-purpose derived keys. Hard limits that abort before the counter can wrap. Property tests. |
| IR-4 | **X25519 low-order / all-zero shared secret** (the same class of bug as one reported in hpke-rs, 2026) | Predictable keys in hybrid mode | Reject an all-zero X25519 output (constant-time check). Hybrid security never depends on X25519 alone. |
| IR-5 | **"Verified" code with specification bugs** (ePrint 2026/192) | False assurance | Treat proofs as one input. Add KATs, differential testing and fuzzing. Pin versions and review upgrades. |
| IR-6 | **ML-DSA signing faults / nonce issues** | Key leakage | Use hedged (randomized) signing as FIPS 204 recommends. Optionally verify our own signature before sending in Stage 8 hardening (the fault-attack countermeasure). |
| IR-7 | **Secrets lingering in memory** (Rust moves/copies, swap, core dumps) | Key exposure on compromise | `zeroize`/`secrecy` wrappers. Keys stay inside aws-lc objects (which cleanse on free). Core dumps disabled. Best-effort `mlock`. Documented as a residual risk. |
| IR-8 | **Large PQ messages and fragmentation** (ML-DSA-65 sig 3,309 B, pk 1,952 B) | Handshake failures across middleboxes | Handshake runs on a QUIC stream (QUIC handles fragmentation and MTU). No PQ objects in UDP datagrams directly. |
| IR-9 | **Path traversal and unsafe file writes** on receive | Arbitrary file overwrite | Strict path sanitizer, quarantine directory, atomic rename, no symlink following, no executable bits. |
| IR-10 | **Supply-chain compromise** | Total | `cargo-vet`, `cargo-deny` (licences, advisories, duplicate crates), `cargo-audit` in CI, pinned lockfile, reproducible builds, minimal dependency set, `npm audit` + lockfile for the UI. |
| IR-11 | **Linux keystore unavailability** | Weaker key protection | Argon2id passphrase fallback with an explicit warning. |
| IR-12 | **Windows build friction for aws-lc-sys** (C toolchain, NASM) | Delivery delay | Pin a CI image. Use prebuilt-NASM options. Verify in Stage 3 week 1. |
| IR-13 | **Protocol design flaw in a new composition** (handshake, groups) | Systemic | Formal model (Tamarin/ProVerif) before Stage 8. External cryptographic review before release. Keep the design TLS-shaped. |
| IR-14 | **Signaling server as metadata collector** | Privacy | Encrypted signaling payloads, rotating mailbox IDs, no accounts, self-hosting. Residual: timing and IP metadata (QS-DOC-02 §8). |

---

## 8. What this research did **not** confirm (verify before relying on it)

| Item | Why it matters | Where it gets verified |
|---|---|---|
| Whether aws-lc-rs exposes ML-DSA **seed** import/export, or only PKCS#8 | Key storage format (32-byte seed vs 4 KB expanded key) | Stage 3, week 1 spike |
| Whether aws-lc-rs ML-KEM `EncapsulationKey` parsing performs the FIPS 203 modulus check | IR-1 | Stage 3 KAT/negative-vector tests |
| Whether aws-lc-rs ML-DSA supports the FIPS 204 **context string** | We use in-message labels either way (QS-DOC-03 §2.3), so this is not blocking | Stage 3 |
| The rustls release that first offers a standalone `MLKEM768` group in the default provider (vs. only via `rustls-post-quantum`) | **Resolved 2026-12-18: not needed.** The outer layer uses X25519MLKEM768 in every profile (ADR-0004). | — |
| The exact scope of RFC 10024 vs. the separate ECDHE-MLKEM document | **Resolved 2026-12-18.** They are one document: RFC 10024 is the former `draft-ietf-tls-ecdhe-mlkem`. The general hybrid design is RFC 9954 (§2.3). Checked against the RFC Editor's records. | — |
| OpenMLS (or another Rust MLS) support for draft-ietf-mls-pq-ciphersuites with ML-DSA | MLS migration timing | Post-v1 review |
| webrtc-rs maintenance cadence and TURN-over-TLS support | Connectivity on restrictive networks | Stage 4 bake-off |
| Claims in ePrint 2026/192 and 2026/670 (author's own reporting) | Background only. We do not use libcrux. | n/a |
| `keyring` 4.x API and backend changes | Key storage | Stage 3 |

---

## 9. Sources

Standards and guidance
- NIST FIPS 203 / 204 / 205: <https://csrc.nist.gov/pubs/fips/203/final>, <https://csrc.nist.gov/pubs/fips/204/final>, <https://csrc.nist.gov/pubs/fips/205/final>
- NIST SP 800-227 (final): <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf>, announcement <https://csrc.nist.gov/news/2025/nist-publishes-sp-800-227>
- NIST IR 8547 (final, 2026): <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>
- CIRG, *Initial Assessment of Anthropic's Findings on Lattice Cryptography* (30 Nov 2026): <https://cirg.org/statements/1>
- RFC 10024: <https://www.rfc-editor.org/rfc/rfc10024>
- X-Wing draft: <https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/>
- Hybrid KEMs draft: <https://www.ietf.org/archive/id/draft-irtf-cfrg-hybrid-kems-11.html>
- PQ HPKE draft: <https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-hpke-pq-05.txt>
- MLS PQ ciphersuites draft: <https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-06>

Libraries
- aws-lc-rs ML-DSA stabilization (v1.18.0): <https://github.com/aws/aws-lc-rs/issues/964>, releases <https://github.com/aws/aws-lc-rs/releases>
- AWS-LC FIPS 3.0 with ML-KEM: <https://aws.amazon.com/blogs/security/aws-lc-fips-3-0-first-cryptographic-library-to-include-ml-kem-in-fips-140-3-validation>
- AWS-LC PQ updates, mlkem-native/mldsa-native: <https://aws.amazon.com/blogs/security/make-post-quantum-cryptography-updates-routine-with-aws-lc/>
- NIST CAVP entry, AWS-LC FIPS 4.0: <https://csrc.nist.gov/projects/Cryptographic-Algorithm-Validation-Program/details?product=20721>
- RustCrypto `ml-kem`: <https://docs.rs/crate/ml-kem/latest/>, `ml-dsa`: <https://docs.rs/crate/ml-dsa/latest>
- PQC-forum review of PQC in Rust: <https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/94RfGMmFqt0>
- Project Eleven, state of PQC in Rust: <https://www.projecteleven.com/blog/the-state-of-post-quantum-cryptography-in-rust-the-belt-is-vacant>
- Cryspen on limits of verification: <https://cryspen.com/post/strengths-and-limitations/>
- Kobeissi, "Verification Theatre", ePrint 2026/192: <https://eprint.iacr.org/2026/192>; follow-up ePrint 2026/670: <https://eprint.iacr.org/2026/670>
- Microsoft Research, verified Rust crypto in SymCrypt: <https://www.microsoft.com/en-us/research/blog/verifying-rust-cryptography-in-symcrypt-from-standards-to-code/>
- rustls-post-quantum: <https://docs.rs/rustls-post-quantum>; Cloudflare PQC support table: <https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/>
- keyring crate: <https://docs.rs/crate/keyring/3.6.3>, <https://docs.rs/crate/keyring/4.2.0>

Networking
- iroh 1.0: <https://iroh.computer/blog/v1>, <https://docs.rs/crate/iroh/latest>
- webrtc-rs examples: <https://docs.rs/crate/webrtc/0.20.0/source/examples/README.md>
- str0m: <https://docs.rs/crate/str0m/latest>; rtci: <https://docs.rs/crate/rtci/0.5.0>; librice: <https://github.com/ystreet/librice>

Desktop
- Tauri updater: <https://v2.tauri.app/plugin/updater/>; macOS signing: <https://v2.tauri.app/distribute/sign/macos/>

Academic
- Hoang, Reyhanitabar, Rogaway, Vizár, "Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance", CRYPTO 2015 (STREAM).
- Krawczyk, "SIGMA: the 'SIGn-and-MAc' approach to authenticated Diffie-Hellman", CRYPTO 2003.
