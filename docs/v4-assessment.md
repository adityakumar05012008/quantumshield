# QuantumShield: V4 Security Assessment

| | |
|---|---|
| Date | 2026-12-11 |
| Commits | Assessed at `8f56851` (branch `stage7`). Changes in `01f04d0` (code, tests, CI) and the commit that adds this document. Baseline for comparison: `7d0ff06`, the Gate 0 design documents. |
| Scope | The Rust crates, the `qs` CLI, the desktop app (Tauri 2 and React), CI and release workflows, and the documents. The Android work on branch `android` was paused for this review and is not covered. |
| Author | An AI coding agent working for the owner. **This is a self-assessment, not an independent review.** The V4 directive itself says repeated AI self-review does not replace human specialist review. |
| Decision | **Not ready for production.** Development builds only (§U). |

This document answers the "QuantumShield V4 master security directive" the owner gave on 2026-12-10. The owner asked to select what is necessary from it and make only those changes, then return to the mobile apps. It follows the directive's required final output (§40 there, items A–W) and points to the existing documents rather than repeating them.

## A. Commit and scope

See the table above. Not built, and therefore not assessed as code: the signaling server, TURN relays and NAT traversal; groups; identity rotation; recovery keys; an updater; the mobile apps (in progress on another branch).

## B. Architecture then and now

- **At the baseline (`7d0ff06`):** research, threat model and cryptographic design only; no code.
- **Now:**
  - Two devices on one network pair, by invitation or by address with fingerprint comparison. They then exchange files over QUIC with post-quantum hybrid TLS, plus QSH sessions inside it. Each transfer gets its own keys, a signed manifest and per-chunk verification. Transfers resume after a restart.
  - The CLI and the desktop app share one service, `qs-core`.
  - The design is in QS-DOC-03, -05 and -06; how it holds up is in QS-DOC-02 §6.

## C. Threat coverage

QS-DOC-02 §6 is the coverage matrix: entry point, STRIDE class, control, status and evidence for every threat, plus the threats that do not apply until something is built. This review added six rows and changed two. Two directive topics have no row because the features do not exist:
- multi-party group threats;
- server and relay floods.

## D. Confirmed vulnerabilities

None was demonstrated in this review. The register uses "Confirmed vulnerability" only after a demonstration. Having none confirmed does not show that none exists.

## E. Potential design risks

The open ones, all in the [vulnerability register](vulnerability-register.md):
- QS-VR-013: the passphrase in the web view's memory.
- QS-VR-014: restoring every log file at once is not detected.
- QS-VR-016: presence beacons.
- QS-VR-023: no memory locking. QS-DOC-03 claimed it; the claim was corrected in this review.

## F. What this review selected and changed

The directive has 40 sections. Each was sorted into one of five groups:
- **changed now:** necessary, possible in this stage, and no owner decision needed;
- **already in place:** with the evidence;
- **not applicable** until the feature exists;
- **owner:** a decision or account setting only the owner can make;
- **gap:** still open.

### Changed now

Each row gives the change, its check and what is left.

| Directive | Change (commit `01f04d0`) | Verification | Remaining limitation | Register |
|---|---|---|---|---|
| §14, §23 | Text-direction characters refused in received paths, new device names and labels; shown as U+FFFD from peers, storage and in the CLI | 6 tests, one of them shown to fail without the fix | Look-alike letters from other scripts | QS-VR-019 |
| §12, §18 | Data folder created 0700, tightened at unlock | `the_identity_folder_is_owner_only` | Windows relies on the profile's access control | QS-VR-020 |
| §12, §18 | Core dumps off at start-up (Unix limit 0/0; not dumpable on Linux and Android) | `core_dumps_are_off_and_cannot_be_turned_back_on` (macOS; Linux in CI run 48639716384) | Windows not covered | QS-VR-009 |
| §15, §17 | The window shows only the app's own pages | 2 unit tests; the app starts with the guard | Only the predicate is tested against bad URLs | QS-VR-021 |
| §20, §31 | CodeQL for Rust, TypeScript and workflows | Policy check (pinned SHAs). First run on `bc5ce52`: 25 warnings, each read; none was a secret in the code (16 in tests, 9 as specified) | Finds known patterns only | QS-VR-022 |
| §20, §21 | Signed build provenance for released Windows installers | Policy check | Runs from the next tag; not a publisher signature | QS-VR-012 |
| §34, §35 | Register, threat model, QS-DOC-03 §13.3, QS-DOC-06 §5, known limitations, test record and roadmap updated; this document | Read against the code | Register is human-readable only | — |

Two document claims were wrong and are corrected:
- QS-DOC-03 §13.3 said core dumps were disabled (they were not, until now) and that secrets were locked in memory (they are not).
- The roadmap said no code existed and that silence meant acceptance of open decisions.

### Already in place

Checked against the code in this review:

| Directive | What exists | Evidence |
|---|---|---|
| §5 Post-quantum | ML-KEM-768 + X25519 hybrid in both TLS and QSH, ML-DSA-65/87 identities, aws-lc-rs as sole provider | QS-DOC-03 §2; ADR-0001; KATs and Wycheproof vectors in `qs-crypto` |
| §6 Hashes | SHA-384 Merkle root and whole-file hash, HKDF-SHA-384. A source search found no SHA-1 or MD5. | QS-DOC-03 §11.4 |
| §7 AES-GCM nonces | Counter nonces, per-purpose keys, no caller-supplied nonces. On resume the sender re-checks each chunk against its leaf hash before encrypting it again, so a key and nonce never encrypt different data. | QS-DOC-03 §11.3; `qs-transfer` engine |
| §8 QSH | Handshake and both pairing modes modelled in Tamarin: 17 lemmas verified (symbolic) | `formal/README.md` |
| §9 Availability | Admission control on handshakes; limits on entries, sizes and incoming transfers per device; free-space checks | QS-VR-001, QS-VR-002 |
| §10, §11 | QUIC with hybrid-only TLS 1.3 and pinned keys; channel binding; pairing needs approval on both sides; revocation; Tauri commands allow-listed per window | QS-DOC-05; `tests/ipc.rs` |
| §14 File containment | Path rules, quarantine folder, no executable bits, OS quarantine marking, app-and-script notice | QS-DOC-06 §5–§6; QS-VR-005 |
| §16 Rust | `unsafe_code = "forbid"`; clippy denies `unwrap`, `expect` and `panic` outside tests; 7 fuzz targets | `Cargo.toml`; `fuzz/` |
| §17 Tauri | Strict CSP, frozen prototypes, no global Tauri object, per-command permissions | `tauri.conf.json`; `capabilities/` |
| §20 Supply chain | cargo-deny, npm audit, Dependabot configuration, actions pinned to SHAs, CycloneDX bill of materials, secret scanning and push protection | [Dependency audit](dependency-audit.md) |
| §26 Logging | Encrypted, MAC-chained security log; tests that planted secrets never reach logs | QS-VR-004 |
| §27 | Incident response | [incident-response.md](incident-response.md) |

### Not applicable until built

- §13 groups.
- §21 the updater.
- §25 infrastructure and cloud: there are no servers.
- §9 relay and server flood protection.
- §29 financial and enterprise security: QuantumShield handles no payments or enterprise accounts.

### For the owner

- The repository settings in QS-VR-017:
  - private vulnerability reporting, which SECURITY.md relies on;
  - Dependabot alerts and security updates;
  - branch protection on `main`.
- Signing certificates (QS-VR-012).
- The OS keychain for the key-wrapping key (QS-VR-008, ADR-0003).
- Memory locking (QS-VR-023).
- Six dependency licences (dependency audit §3).
- Explicit sign-off of the Gate 0 decisions (§T).

### Gaps that remain

- **Records:**
  - A machine-readable register (§34).
  - The per-finding commit, owner and approval fields that §34 asks for.
- **Missing standalone documents** (§R).
- **Not done yet:**
  - `cargo-vet` (QS-VR-010).
  - Timing tests on secret-dependent code (§24).
  - Fuzzing runs of 24 hours or more.
  - A disaster-recovery plan.

## G–N. Assessments by area

Short versions; the evidence is in §F and the register.

- **G. Post-quantum:** standard algorithms from a maintained library, hybrid by default, no custom primitives. Not independently reviewed (QS-VR-011).
- **H. Hashes:** SHA-384 throughout, domain-separated leaves. No weak hashes found.
- **I. AES-GCM and nonces:** nonce reuse is prevented by construction and re-checked on resume. Not independently reviewed.
- **J. Availability:** bounded for direct connections. Server and relay protection does not exist yet, because those parts do not exist.
- **K. Authentication and authorization:** pinned identities, approval at pairing, per-window command allow-lists. This review closed name-spoofing at pairing (QS-VR-019).
- **L. Network and groups:**
  - Network: see J and K.
  - Groups: not built.
- **M. Application and endpoint:** changes in §F, rows 1 to 4. Open: QS-VR-013, Windows core dumps, memory locking.
- **N. Dependencies and releases:**
  - Pinned and checked.
  - Releases are unsigned development builds; provenance starts with the next tag.

## O. Test evidence

[Security hardening test record §9](test-reports/security-hardening.md):
- **Workspace:** 273 tests passed, 0 failed.
- **Desktop shell:** 8 passed.
- **Other checks:** clippy, fmt, tsc, the policy check, cargo-deny and npm audit were all clean on commit `01f04d0`.
- **CI:** passed on Linux, macOS and Windows for `8f56851`.

The new CI jobs have not run.

## P. Formal verification

A symbolic Tamarin model covers the handshake and both pairing modes. Its assumptions are in `formal/README.md`. There is no computational proof, and the model does not cover rekeying.

## Q. Security requirements not implemented

See the register entries with status "Not implemented" or "Potential design risk":
- QS-VR-008, 010, 012, 013, 014, 016, 017 and 023;
- the Windows part of QS-VR-009.

## R. Independent review needed

Gate F needs all of these, and none has happened:
- an independent cryptographic assessment of QSH and the transfer protocol;
- an implementation audit;
- review of the formal model.

### The directive's 32 required documents

**In place:**

| # | Document | Where |
|---|---|---|
| 1 | Security policy | [SECURITY.md](../SECURITY.md) |
| 3 | Extended threat model | [QS-DOC-02](02-threat-model.md) |
| 4 | Cryptographic architecture | [QS-DOC-03](03-cryptographic-architecture.md) |
| 10 | Network protocol | [QS-DOC-05](05-network-protocol.md) |
| 14 | File transfer | [QS-DOC-06](06-file-transfer-protocol.md) |
| 18 | Supply chain report | [Dependency audit](dependency-audit.md) |
| 22 | Vulnerability register | [Register](vulnerability-register.md); human-readable only |
| 24 | Actual test results | [test-reports/](test-reports/) |
| 25 | Formal verification report | [formal/README.md](../formal/README.md) (symbolic) |
| 26 | Incident response | [incident-response.md](incident-response.md) |
| 28 | Known limitations | [known-limitations.md](known-limitations.md) |
| 29 | Disclosure policy | SECURITY.md (private reporting is off: QS-VR-017) |
| 30 | Production-readiness report | This document, §U |
| 31 | Architecture decision records | [adr/](adr/) (3) |
| 32 | Roadmap | [QS-DOC-04](04-development-roadmap.md) (status updated) |

**Partly covered, in sections of other documents:**

| # | Document | Where |
|---|---|---|
| 2 | System architecture | QS-DOC-03 §3, QS-DOC-02 §1 |
| 5 | Post-quantum review | QS-DOC-01, ADR-0001 (design rationale, not a review) |
| 6 | Hash review | QS-DOC-03 §2, §11.4 |
| 7 | AES-GCM review | QS-DOC-03 §8, §11.3 |
| 8 | QSH review | QS-DOC-03 §7 and the Tamarin model; no independent review |
| 9 | Availability architecture | QS-DOC-05, QS-VR-001; nothing for servers |
| 11 | Authentication and authorization | QS-DOC-03 §5, §7; `capabilities/` |
| 12 | Key management | QS-DOC-03 §13, ADR-0003 |
| 15 | Endpoint security | QS-DOC-02 §6 (EP-6, EP-7); known limitations |
| 16 | Storage and recovery | QS-DOC-03 §14, QS-DOC-06 §6 |
| 17 | Privacy model | Known limitations §5, QS-VR-016 |
| 21 | Requirements matrix | QS-DOC-02 §6 (threat, control, evidence); not machine-readable |
| 23 | Testing plan | QS-DOC-04 stage tasks |
| 27 | Disaster recovery | Incident response §2 (a lost device) only |

**Not written yet, because the feature does not exist:**

| # | Document | Status |
|---|---|---|
| 13 | Group security | QS-DOC-03 §12 is the design |
| 19 | Secure updates | No updater; QS-DOC-03 §15 plans it |
| 20 | Infrastructure security | No servers yet |

## S. Residual risk

The [vulnerability register](vulnerability-register.md) is the residual-risk register: each entry ends with its residual risk.

Nobody has formally accepted any residual risk. The directive requires explicit approval for that, and none has been given.

## T. Security gates

The directive's gates A–G, mapped to the roadmap's stages (QS-DOC-04 §4) without replacing them:

| V4 gate | Roadmap | State | What is missing |
|---|---|---|---|
| A Architecture | Gate 0, Stage 2b | **Not passed** | Explicit owner sign-off of D1–D10 and Q1–Q10. The roadmap treated silence as acceptance; that is now corrected. No server or relay availability design yet. |
| B Cryptography | Stage 3 | Met internally | Independent cryptographic assessment |
| C Network | Stage 4 | **Partly** | Direct QUIC only. No signaling, relay or NAT traversal to verify. |
| D File and storage | Stage 5 | Met internally | Independent review; QS-VR-023 decision |
| E Application and groups | Stages 6–7 | **Partly** | Groups not built. The desktop app has been tried by hand on macOS only. |
| F Independent assurance | Stage 8 | **Not passed** | Every item (§R) |
| G Production release | Stage 9 | **Not passed** | Signed releases, an updater, explicit production authorisation |

"Met internally" means the project's own tests pass; it does not satisfy a gate that requires independent review.

## U. Production-readiness decision

**Not ready for production.** Gates A, F and G are not passed. The builds are unsigned, and nothing has been reviewed independently.

The current builds are development versions, for people who have read the [known limitations](known-limitations.md). Nothing in this assessment, and no passing scanner or test suite, shows that QuantumShield is free of vulnerabilities.

## V. Roadmap from here

1. **Owner:** the settings and decisions in §F "For the owner".
2. **Now:** push this work so CI runs the new CodeQL job and the Linux core-dump test. Then resume the Android app, as the owner asked.
3. **Stage 8 (roadmap):**
   - `cargo-vet`;
   - long fuzzing;
   - timing tests;
   - a machine-readable register;
   - the standalone documents marked "partly covered" above;
   - the audit package.
4. **Stages 4 and 6:** signaling, relays and groups. Each brings its own threat rows and gate checks.

## W. Change summary

- **Code, tests and CI (commit `01f04d0`):**
  - `qs-proto` gains the `text` module.
  - `qs-transfer` refuses text-direction characters in paths and uses the shared list in `kinds`.
  - `qs-identity`: the data folder is 0700 and is tightened at unlock; labels with these characters are refused.
  - `qs-core`:
    - names are neutralised for display;
    - new device names with these characters are refused;
    - `disable_core_dumps`.
  - The `qs` CLI neutralises names and turns core dumps off.
  - Desktop app: core dumps off; the navigation guard.
  - CI:
    - `codeql.yml`;
    - attestations in `windows-installer.yml`.
- **Documents (this commit):**
  - this assessment;
  - vulnerability register: QS-VR-009, 012, 017 and 018 updated; 019 to 023 added;
  - QS-DOC-02 §6;
  - QS-DOC-03 §13.3;
  - QS-DOC-04 status and approval rule;
  - QS-DOC-06 §4.1 and §5;
  - known limitations;
  - the hardening test record §9;
  - README.
- **On the development Mac:** both QuantumShield data folders were set to owner-only.

### How the review was checked

The directive asks for six review passes. Each was done once, by the same agent:
1. **Threat coverage:** QS-DOC-02 §6 against the directive's sections (§C).
2. **Cryptography:** algorithms, hashes, nonces and resume (§F "Already in place").
3. **Network and availability:** limits and admission control (§J).
4. **Implementation:** each control traced to code. This found the two false document claims and the unneutralised stored label in `qs-core`, which was fixed.
5. **Evidence:** only tests that were actually run are cited, and the new CI jobs are marked as not run.
6. **Residual risk:** gates kept closed (§T, §U).
