# QuantumShield: Threat Model

| | |
|---|---|
| Document | QS-DOC-02 |
| Status | **Draft v0.1, for review** |
| Date | 2026-12-11; lines (EP-13, EP-14, §8) added 2026-12-22 |
| Stage | 1–2 |
| Depends on | QS-DOC-01 Research Report |
| Feeds | QS-DOC-03 Cryptographic Architecture, Security Testing Report (Stage 8) |

> This document says what QuantumShield protects, from whom, under which assumptions, and **what it does not protect against**. Every mitigation points to the mechanism in QS-DOC-03 that provides it. A threat with no mitigation is listed as a residual risk or a non-goal, never left implicit.
>
> **Reference convention:** in the "Mechanism" column of §5, section numbers refer to QS-DOC-03. Everywhere else, bare § numbers refer to this document, and references to the architecture are written "QS-DOC-03 §n".

---

## 1. System overview

```mermaid
flowchart LR
  subgraph DevA["Device A (trusted endpoint)"]
    UIa["UI (Tauri WebView)<br/>no secrets"] -- IPC --> COREa["Rust core<br/>crypto · protocol · storage"]
    COREa --- KSa[("OS keystore<br/>KWK only")]
    COREa --- DBa[("Encrypted state<br/>identity · trust · history")]
  end
  subgraph DevB["Device B (trusted endpoint)"]
    COREb["Rust core"] --- KSb[("OS keystore")]
  end
  SIG["Signaling server<br/>(untrusted)"]
  TURN["STUN/TURN relay<br/>(untrusted)"]
  NET(("Internet / LAN<br/>(hostile)"))
  COREa <-->|"WSS: E2E-encrypted signaling blobs"| SIG
  COREb <-->|"WSS"| SIG
  COREa <-->|"QUIC with PQ TLS 1.3, carrying the QSH E2E session, carrying chunk AEAD"| NET
  NET <--> COREb
  NET <-.-> TURN
```

**Trust boundaries:**

| Boundary | Inside (trusted) | Outside (untrusted) |
|---|---|---|
| TB-1 Endpoint | The QuantumShield Rust core process on a paired, non-revoked, uncompromised device | Everything else, including other local processes not running as the user's admin |
| TB-2 UI/IPC | Rust core | The WebView (treated as *semi-trusted*: it may be compromised by a rendering bug, so it never receives secrets) |
| TB-3 Network | none | All networks, routers, Wi-Fi, ISPs |
| TB-4 Infrastructure | none | Signaling server, STUN/TURN relays, DNS, update CDN |
| TB-5 Peer | A peer device, **only after** pairing and only for actions the protocol permits | Unpaired devices. Revoked devices. Group members beyond their group role. |
| TB-6 Supply chain | Reviewed, pinned, vetted dependencies and the reproducible build | Unreviewed dependency updates, the build machine, the update channel |

---

## 2. Assets

| ID | Asset | C | I | A | Notes |
|---|---|---|---|---|---|
| AS-1 | File contents (plaintext) | ●●● | ●●● | ●● | Primary asset |
| AS-2 | File metadata: names, paths, sizes, types, timestamps | ●● | ●●● | ● | Names are often sensitive |
| AS-3 | Device identity signing key (ML-DSA) | ●●● | ●●● | ●● | Compromise = impersonation until revoked |
| AS-4 | Key-wrapping key (KWK) and data storage key (DSK) | ●●● | ●●● | ●● | Protect AS-3 and the local DB at rest |
| AS-5 | Session secrets (handshake, traffic, rekey, exporter) | ●●● | ●●● | ● | Short-lived |
| AS-6 | Transfer keys (TK) and chunk keys | ●●● | ●●● | ● | Live until transfer completes or expires |
| AS-7 | Group epoch secrets | ●●● | ●●● | ●● | Shared within a group epoch |
| AS-8 | Trust database: paired devices, pinned keys, revocations, group rosters | ●● | ●●● | ●●● | Integrity is critical: a forged trust entry = MITM |
| AS-9 | Communication metadata: who pairs with whom, when, how much | ●● | ● | n/a | Only partially protectable (§8) |
| AS-10 | Backup / recovery material | ●●● | ●●● | ●● | Offline-attack target |
| AS-11 | Security log | ● | ●● | ● | Must not contain secrets |
| AS-12 | Application binaries and updates | n/a | ●●● | ●● | Compromise = total |

C/I/A = confidentiality / integrity / availability importance (●●● high).

---

## 3. Assumptions

| ID | Assumption | If violated |
|---|---|---|
| AA-1 | ML-KEM is IND-CCA2 and ML-DSA is EUF-CMA at their claimed NIST categories, including against quantum adversaries. | PQ guarantees fail. In the Standard profile, confidentiality still holds while X25519 is unbroken (no CRQC). |
| AA-2 | AES-256-GCM, SHA-384 and HKDF-SHA-384 are secure as standardized. | Everything fails. No mitigation beyond algorithm agility. |
| AA-3 | The OS CSPRNG (via AWS-LC) produces unpredictable output. | Everything fails. Mitigation: health checks at startup; abort on failure. |
| AA-4 | aws-lc-rs/AWS-LC correctly implement the primitives in constant time on supported CPUs. | Possible key recovery. Mitigation: KATs, differential tests, timing tests (QS-DOC-01 IR-2/5). |
| AA-5 | Endpoints running QuantumShield are not compromised **while** they handle secrets. | See §7 (non-goals). Post-compromise recovery is limited (§5, G-9). |
| AA-6 | The OS keystore enforces per-user access control and protects items at rest. | Disk-theft protection weakens to OS full-disk encryption. |
| AA-7 | The user performs the out-of-band pairing step honestly (scans the right QR code, or actually compares fingerprints). | MITM at pairing time possible (T-9). |
| AA-8 | The out-of-band channel used to convey a pairing invitation is confidential for its lifetime (≤ 10 min). | An attacker who sees the invitation can race to pair. Mitigated by explicit approval on both devices, which shows the joining device's name and fingerprint. |
| AA-9 | Device clocks are within ±5 minutes of real time. | Signaling replay windows and expiry checks may misfire (availability only. Security checks never rely on the clock alone). |

---

## 4. Adversaries

| ID | Adversary | Capabilities | Goal(s) |
|---|---|---|---|
| **AD-1** | Passive network observer (incl. "harvest now, decrypt later") | Records all traffic between any parties, indefinitely. Later gains a **cryptographically relevant quantum computer (CRQC)**. | Decrypt files and metadata years later |
| **AD-2** | Active network attacker (malicious Wi-Fi, ISP, compromised router, BGP hijack) | Read, drop, delay, reorder, replay, inject and modify packets. Redirect DNS. Present forged TLS certificates. | MITM, impersonation, tampering, downgrade, replay |
| **AD-3** | Malicious or compromised signaling server | Everything AD-2 can do on signaling traffic, plus: sees mailbox IDs, IPs and timing. Can drop, delay, replay or forge signaling messages. Can lie about presence. | Learn the social graph. Redirect connections. MITM. DoS. |
| **AD-4** | Malicious or compromised TURN relay | Sees and manipulates every relayed packet. Sees IPs and volumes. | Same as AD-2 on relayed paths |
| **AD-5** | Malicious peer: a paired device acting outside protocol, a group member, or a **revoked/removed** device keeping old state | Holds legitimately received keys and files. Can send malformed messages. | Read data it should no longer read. Forge content as another member. Exploit the receiver's parser. Path traversal. |
| **AD-6** | Unpaired device / impersonator | Knows a target's network address, mailbox ID and maybe its public key. | Get trusted. Get files. Inject files. |
| **AD-7** | Thief with physical access to a **powered-off or locked** device or its disk | Reads the disk offline. Unlimited offline guessing. | Extract keys, history, received files |
| **AD-8** | Temporary endpoint compromise | Reads process memory and disk at one point in time, then loses access | Decrypt past or future sessions. Impersonate. |
| **AD-9** | Social engineer | Tricks the user into scanning a wrong QR code, approving a wrong device, or opening a malicious received file | Get paired or trusted |
| **AD-10** | Supply-chain attacker | Compromises a dependency, the build pipeline or the update channel | Ship backdoored code |
| **AD-11** | Weak-password attacker | Offline brute force against backups or passphrase-protected key files | Recover KWK or backup keys |

---

## 5. Security goals

| ID | Goal | Against | Mechanism (QS-DOC-03) |
|---|---|---|---|
| G-1 | **Confidentiality** of file contents and metadata in transit, including against future quantum adversaries | AD-1..AD-4 | ML-KEM ephemeral key exchange in QSH (§7). AES-256-GCM record layer (§8). Chunk AEAD (§11). PQ outer TLS (§3). |
| G-2 | **Integrity**: any modification, reordering, duplication, truncation or deletion of protocol records or file chunks is detected | AD-2..AD-5 | AEAD with implicit sequence numbers (§8). STREAM chunk construction with indexed AAD and a final flag (§11). Signed manifest with Merkle root (§11.4). |
| G-3 | **Mutual authentication** of devices with PQ signatures, and no trust from network position alone | AD-2, AD-3, AD-6 | ML-DSA transcript signatures (§7.4). Pinned keys from pairing (§5). |
| G-4 | **Secure pairing**: a device becomes trusted only through an out-of-band step **and** explicit user approval on both devices | AD-2, AD-3, AD-6 | Invitation secret (QR) or fingerprint comparison, plus a two-sided approval (§5). |
| G-5 | **Replay protection** for handshakes, records, signaling and chunks | AD-2..AD-4 | Fresh ephemeral keys and nonces per handshake. Implicit sequence numbers. Signaling counters and time windows. Chunk bitmap (§6, §7, §8, §11). |
| G-6 | **Downgrade resistance**: no attacker-induced weaker suite, protocol version or "no-encryption" fallback | AD-2, AD-3 | Per-pair pinned suite. No negotiation fallback. Suite and version inside the signed transcript (§7.2). |
| G-7 | **Forward secrecy**: compromise of long-term identity keys does not reveal past session or file contents | AD-8, AD-1 | Ephemeral ML-KEM (+X25519) per handshake and rekey. Erasure of ephemeral and traffic secrets. TK erased after completion (§7, §9, §13). |
| G-8 | **Session isolation**: compromise of one session or transfer key reveals nothing about others | AD-5, AD-8 | Independent per-session, per-direction, per-stream and per-transfer keys via labelled HKDF (§2.3). |
| G-9 | **Post-compromise healing (limited)**: after a temporary compromise *of session state only*, security is restored after the next PQ rekey, if the attacker is passive at that moment | AD-8 | In-session KEM rekey (§9). **Does not** heal from identity-key theft: that needs revocation (G-10). |
| G-10 | **Revocation**: a revoked device cannot establish new sessions, and a device removed from a group cannot decrypt content created in later epochs | AD-5 | Trust tombstones (§13.5). Group epoch rotation (§12). |
| G-11 | **Untrusted infrastructure**: servers and relays never get plaintext, keys or session secrets, and cannot MITM | AD-3, AD-4 | E2E design. Encrypted signaling (§6). All authentication end-to-end. |
| G-12 | **Data at rest**: identity keys and local state are unreadable to an offline disk attacker without the user's OS login or passphrase | AD-7, AD-11 | KWK in OS keystore. AEAD-encrypted state. Argon2id fallback (§13, §14). |
| G-13 | **Safe receive path**: a malicious peer cannot write outside the chosen destination or expose unverified data | AD-5 | Path sanitizer, quarantine directory, verification before release (§11.6). |
| G-14 | **Update authenticity** | AD-10 | Dual signatures: Ed25519 (Tauri) + PQ chain (ML-DSA-87, SLH-DSA root) (§15). |
| G-15 | **No secret logging** | all | Logging policy and log redaction tests (§14). |

---

## 6. Threat analysis

STRIDE category in brackets: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege.

### 6.1 Network and infrastructure threats

| ID | Threat | Adversary | Mitigation | Residual risk |
|---|---|---|---|---|
| T-1 | [I] Harvest-now-decrypt-later of recorded transfers | AD-1 | Session keys come from **ephemeral ML-KEM** (PQ-only profile) or ML-KEM+X25519 (Standard). The outer QUIC layer also uses ML-KEM. No static-key encryption of data. | Depends on AA-1. If ML-KEM is later broken classically, the Standard profile falls back to X25519 strength (pre-CRQC only). |
| T-2 | [S/T] MITM during session setup | AD-2, AD-3, AD-4 | Peers' ML-DSA keys are **pinned at pairing**. Each side signs the full transcript (incl. channel binding). Finished MACs. Any key substitution fails verification. | Only if pairing itself was attacked (T-9). |
| T-3 | [T] Packet modification, reordering, dropping, injection | AD-2, AD-4 | QUIC/TLS integrity (outer). AEAD with implicit per-stream sequence numbers (inner): any deviation → fatal, authenticated session close. | DoS (non-goal). |
| T-4 | [T] Replay of old handshake messages | AD-2, AD-3 | A fresh ephemeral KEM key and 32-byte nonce from each side every time. A replayed ClientHello yields a handshake the replayer cannot complete (it lacks the signing key and decapsulation key). No 0-RTT data. | none |
| T-5 | [T] Replay of records within or across sessions | AD-2 | Implicit sequence numbers per (session, direction, stream, epoch) key. Keys never reused across sessions. | none |
| T-6 | [T] Replay or forgery of signaling messages (fake ICE candidates, fake "come online") | AD-3 | Signaling payloads are AEAD-encrypted under pairwise signaling keys (K_sig) with message IDs, counters and a ±5 min window. The server cannot forge or read them. | Server can drop or delay (DoS) and observe timing. |
| T-7 | [T/D] Downgrade to a weaker suite, older version, classical-only crypto or plaintext | AD-2, AD-3 | No in-band negotiation: the suite is **pinned per pair** at pairing. Version and suite are in the signed transcript. No code path exists for unencrypted transfer. Outer TLS is configured with PQ groups only. | A user could deliberately lower a pair's policy (both devices must confirm, and the change is logged). |
| T-8 | [I] Server learns the social graph and activity patterns | AD-3 | No accounts. Mailbox IDs derived per pair and changed after each session (QS-DOC-05 §9.3). Encrypted signaling. Presence is opt-in. Self-hostable server. | IPs, timing and mailbox linkage visible to the server (§8). **Accepted.** |
| T-9 | [S] MITM at **pairing** time | AD-2, AD-3 | Pairing needs either (a) a QR/invitation carrying the inviter's device ID (a hash of its ML-DSA key) **and** a 256-bit invitation secret, or (b) human comparison of ≥128-bit fingerprints per device. Both require explicit approval on both devices, showing the other device's name and fingerprint. | If the user skips comparison in mode (b), or scans an attacker's QR code (AD-9). UI design must make this hard (§9). |
| T-10 | [I] Relay (TURN) reads data | AD-4 | TURN only ever sees QUIC ciphertext. The E2E session keys never leave endpoints. | IPs and volume visible to the relay. |
| T-11 | [D] DoS on signaling, TURN or endpoints | AD-2..AD-4, AD-6 | Rate limits. ICE/QUIC only starts after an authenticated signaling message from a paired device. Cheap rejects before expensive crypto. | **Non-goal** to fully prevent (§7). |
| T-12 | [S] Attacker connects directly to a device's open QUIC port | AD-6 | No listening port accepts sessions without a preceding authenticated signal. QSH rejects any unpinned or revoked identity. Rate limiting. | Port scanning reveals that some software is listening (minor). |

### 6.2 Endpoint, peer and storage threats

| ID | Threat | Adversary | Mitigation | Residual risk |
|---|---|---|---|---|
| T-13 | [I] Disk theft reveals identity key or history | AD-7 | Identity key, DSK and state are encrypted under the KWK, which lives in the OS keystore (bound to the user's login). Received files sit in the user's chosen folder: rely on OS full-disk encryption (recommended in docs and onboarding). | Received files themselves are plaintext on disk by design (the user wanted them). Weak OS passwords weaken the keystore. |
| T-14 | [I] Offline brute force of backup or passphrase-protected key file | AD-11 | Argon2id (m=256 MiB, t=3, p=4 default, floor 64 MiB) plus a passphrase-strength gate. A generated 256-bit recovery key is the recommended option. | Users who pick weak passphrases and override warnings. |
| T-15 | [I] Revoked or removed device reads new content | AD-5 | Revocation tombstones block new sessions. Group removal triggers an immediate epoch rotation, and new epoch secrets go only to remaining members. | It keeps everything received before removal (documented, §7). |
| T-16 | [S] Group member forges a file as if sent by another member | AD-5 | Manifests are **ML-DSA signed by the sender**. Chunks are verified against the signed Merkle root. Pairwise session keys authenticate the direct sender. | none known. Review in the formal model. |
| T-17 | [E] Malicious file metadata: path traversal (`../`, absolute paths, Windows device names, ADS `:`), symlink tricks, huge sizes | AD-5 | Strict sanitizer. Receive into quarantine. Atomic rename into the chosen folder. No symlink following. No executable bits. Size and disk-space checks against the manifest. | none known |
| T-18 | [E] Malformed protocol messages exploit a parser | AD-2..AD-6 | Rust (memory safe). Strict length-checked decoding (TLS presentation language). Maximum sizes on every field. Fuzzing every decoder. No `unsafe` in protocol crates (enforced with `#![forbid(unsafe_code)]`). | Logic bugs: fuzzing and review. |
| T-19 | [I] Partial or unverified data exposed to the user | AD-5, AD-2 | Data is visible only after every chunk authenticates and the whole-file SHA-384 plus Merkle root match the signed manifest. | none |
| T-20 | [I] Secrets leak to logs, crash reports or the UI | all | Logging policy (no secrets, no plaintext, no full paths at default level). Secret types do not implement `Debug`/`Display`. No crash-report upload. WebView never gets secrets. Core dumps disabled. | A memory dump by AD-8 (non-goal). |
| T-21 | [S] Identity key theft (temporary compromise) → impersonation | AD-8 | Detect and **revoke** (G-10). Identity key rotation (QS-DOC-03 §13.4). Past sessions stay protected (G-7). | Impersonation works until peers revoke the device. Inherent to any signature-based identity. |
| T-22 | [I] Session-state theft → read future traffic | AD-8 | Symmetric ratchet (KeyUpdate) for forward secrecy. PQ rekey every ≤30 min heals against a passive attacker. Sessions are short-lived and idle-timeout after 10 min. | An attacker who stays active (MITM) after stealing state is not healed until a new session's ephemeral handshake. |
| T-23 | [R] Sender later denies having sent a file | n/a | Signed manifests let the receiver prove origin to itself (history verification). | QuantumShield offers **no deniability**. Signatures are transferable. Documented trade-off. |
| T-24 | [I] A malicious received file harms the receiver (malware, exploits in viewers) | AD-5 | Out of scope to scan. QuantumShield never auto-opens received files. Received files keep OS quarantine attributes where applicable (macOS `com.apple.quarantine`, Windows Mark-of-the-Web). | **Non-goal** (§7). |

### 6.3 Supply chain and update threats

| ID | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T-25 | Malicious dependency update | Pinned lockfile. `cargo-vet` audits for crypto, network and parsing crates. `cargo-deny`/`cargo-audit` in CI. Minimal dependencies. Review on bump. | Zero-day in a vetted dependency |
| T-26 | Compromised update channel or CDN | Ed25519 (Tauri) **and** ML-DSA-87 release signature, chained to an offline SLH-DSA root. Version monotonicity (no rollback). | Compromise of both signing keys. Keys are kept offline, with a documented ceremony. |
| T-27 | Compromised build machine | Reproducible builds (Stage 9). Independent rebuild verification. Signed provenance (SLSA-style attestations). | Partial until reproducibility is achieved on all three platforms |

### 6.4 STRIDE by entry point, with implementation status (updated 2026-12-22)

§6.1–§6.3 list threats as the design meets them. This section goes the other way. It takes each place where an attacker can reach QuantumShield, gives the STRIDE threats there, and says what is actually built:

| Mark | Meaning |
|---|---|
| ✓ | Built and tested locally |
| ◐ | Partly built |
| ✗ | Designed but not built |
| ? | Not assessed |
| — | Not applicable |

Evidence names a test, a document or an entry in the [vulnerability register](vulnerability-register.md) (QS-VR-n). Nothing here has been reviewed externally.

**Entry points**

| ID | Entry point | Who can reach it |
|---|---|---|
| EP-1 | QUIC listener, UDP 47801 | Anyone who can send packets to the device (TB-3) |
| EP-2 | Presence beacons, UDP 47802 (local multicast, and directly to paired devices' Tailscale addresses) | Anyone on the local network; over Tailscale, the devices of the tailnet |
| EP-3 | Pairing, by invitation or by address | Anyone on the network while a pairing window is open |
| EP-4 | Session with a paired device: handshake, records, rekey | Paired, non-revoked devices (TB-5), and the network between them |
| EP-5 | Offers and file data | Paired devices |
| EP-6 | IPC from the web view to the Rust core | The app's own web view (TB-2) |
| EP-7 | Stored state: identity, trust store, `history.db`, `pending.db`, `network.db` (node setting, strict mode, the switch for lines, paired devices' last known addresses), security log | Anyone with access to the disk (TB-1) |
| EP-8 | The received-files folder | The user and other programs |
| EP-9 | Dependencies, CI and builds | Upstream maintainers, GitHub, the build machine (TB-6) |
| EP-10 | The device's connection to a coordination node (QS-DOC-05 §9) | The node and whoever runs it (AD-3), and the network on the way |
| EP-11 | The coordination node's listener (`qs-node`), UDP 47810 | Anyone who can reach the node |
| EP-12 | Android: the background service, its alarm and the app's notifications | Whoever sees the phone's screen, locked or not. Other apps: none of it is exported to them |
| EP-13 | The device's connections to public relay servers (QS-DOC-05 §12) | n0, who runs them (AD-4), and the network on the way |
| EP-14 | The UDP ports of a device's lines (QS-DOC-05 §12) | Anyone who can send packets to the device (TB-3), and the relays |

**Threats and status**

| Entry | STRIDE | Threat | What is built | Status | Evidence |
|---|---|---|---|---|---|
| EP-1 | S | A stranger connects directly (T-12) | QSH accepts only pinned, non-revoked identities. While a coordination node is in use, connections from internet addresses are dropped before any handshake unless a paired device announced that address through the node, or was reached there before (F9, QS-DOC-05 §9.5). Without a node the port is open to anyone, as before; local, VPN and carrier-grade NAT addresses are never filtered. | ◐ | `qs-core` two-device and node tests (`internet_addresses`, `expected_addresses_expire`); QS-DOC-05 |
| EP-1 | T | Packets changed or injected (T-3) | QUIC with TLS 1.3, key exchange X25519MLKEM768 only; no session tickets, resumption or early data | ✓ | `no_resumption_no_tickets_no_early_data` |
| EP-1 | D | Connection flood makes the device run handshakes (T-11) | Admission before any handshake: 128 at once, 8 per address, a rate per address. Every unproven address must answer a stateless Retry first, so forged addresses get no slots | ✓ | QS-VR-001, QS-VR-024; flood test; [load tests](test-reports/load-tests.md) |
| EP-1 | D | Many real addresses at once (distributed flood) | Slots and the rate table are bounded, and the live heap levelled off in the load tests (at most 44 MiB). New devices can still be kept out until the flood ends (2–3% got in while 250 addresses held connections open), and CPU grows with the packet rate | ◐ | [load tests](test-reports/load-tests.md), loopback only; QS-VR-001 residual risk |
| EP-1 | E | A malformed message exploits a parser (T-18) | Memory-safe Rust with `unsafe_code = "forbid"` for the workspace; length-checked decoders | ✓ | fuzz targets `decoders`, `handshake`, `network` |
| EP-1 | I | A port scan shows something listens (T-12) | Nothing beyond the port | ◐ | accepted (minor) |
| EP-2 | S/T | Forged or replayed beacons | A beacon only says where to try; the session that follows must authenticate (EP-4) | ◐ | QS-DOC-05 |
| EP-2 | I | Beacons reveal that a device is there and roughly how many pairings it has | Tags change every minute and do not name the paired devices | ◐ | known limitations §5 |
| EP-2 | I | Direct beacons to a paired device's Tailscale address reach someone else (on a carrier's NAT, the same range is in use) | Sent only while this device is in a tailnet, recognized by Tailscale's interface, and at most 2 addresses per paired device; sealed like every beacon | ◐ | `beacons_go_to_tailscale_addresses_only_from_inside_a_tailnet`; QS-DOC-05 §5 |
| EP-2 | D | Beacon flood | A datagram with an unknown tag is dropped after one table lookup; a replayed real beacon after decryption and the replay check. The system drops what the device cannot take. In the load tests a flood cost the device 76–121% of one core | ✓ | `a_flood_of_discovery_beacons_is_dropped_and_the_paired_device_stays_visible` ([load tests](test-reports/load-tests.md)) |
| EP-3 | S | Man in the middle at pairing (T-9) | An invitation carries the inviter's device ID and a 256-bit secret. Without one, both users compare fingerprints, and the app refuses to approve without that confirmation. | ✓ | Tamarin: agreement both ways and key secrecy for both pairing modes, plus a negative check showing the attack without the comparison (`formal/README.md`); QS-VR-015 |
| EP-3 | S | The visual identicon of §9 item 2 | Not built: the full fingerprint is shown in groups instead | ✗ | (none) |
| EP-3 | S | A device name that reads like another one, using text-direction characters (CWE-451) | Refused in names and labels typed here; shown as U+FFFD when they come from a paired device or from storage | ✓ | QS-VR-019 |
| EP-3 | D | Guessing or tying up a pairing | An invitation is single-use, lasts 10 minutes and closes after 3 failures | ✓ | `qs-core` pairing tests |
| EP-3 | R | A pairing later denied | Pairings are recorded in the security log | ✓ | security log tests |
| EP-4 | S | Impersonation of a paired device (T-2, T-21) | Keys pinned at pairing; the transcript is signed and MAC'd | ✓ | Tamarin session agreement lemmas |
| EP-4 | T | Replay or reordering (T-4, T-5) | Fresh ephemerals and nonces; AEAD with implicit sequence numbers | ✓ | `qs-proto` adversarial tests; fuzz target `session` |
| EP-4 | I | Harvest now, decrypt later (T-1) | Hybrid ML-KEM-768 + X25519 for both TLS and QSH | ✓ | Tamarin: key secret if *either* holds |
| EP-4 | I | Stolen session state reads later traffic (T-22) | Rekey every 30 minutes | ◐ | Rekey not modelled in Tamarin |
| EP-4 | D | A session fails under load | A rekey liveness bug was found by fuzzing and fixed | ✓ | QS-VR-007 |
| EP-5 | S | A file forged as if from another device (T-16) | Manifests signed with the sender's ML-DSA key | ✓ | `qs-transfer` tests |
| EP-5 | T | Changed chunks or files (T-19) | Per-chunk AEAD, a Merkle root and a whole-file SHA-384 checked before release | ✓ | `qs-transfer` tests |
| EP-5 | D | An offer fills the disk | Free space checked at accept and every 5 s while receiving; at most 100 000 entries | ✓ | QS-VR-002 |
| EP-5 | E | Path traversal, links, device names (T-17) | Path sanitiser; links and special files skipped; files written 0644 into a quarantine folder, then renamed | ✓ | fuzz target `transfer`; `fsops` tests |
| EP-5 | E | A harmful app or script is received (T-24) | Never opened automatically. OS quarantine marking (macOS, Windows). The offer names its apps and scripts, and characters that reorder names are made visible. | ✓ | QS-VR-005 |
| EP-5 | S | A received file disguised by text-direction characters, such as `.exe` shown as `.pdf` (T-24) | An offer whose paths contain one is refused; the sender cannot send such a name either | ✓ | QS-VR-019 |
| EP-5 | E | A paired device that was taken over puts files on this one while nobody looks | Only from a device whose files the user chose to save without asking: off for every device until then, and a dialog says what it allows. All checks of an offer still apply. Files that can run code, by name, and offers that would leave less than 2 GB free are still asked about. Files go into one folder, are never opened and never executable. Removing the device ends it | ◐ | QS-VR-027; `a_chosen_device_saves_without_asking_and_the_others_still_ask`, `saving_without_asking_needs_more_room_on_the_disk` |
| EP-5 | E | A paired device keeps a transfer running, so that the app never locks itself | Accepting starts a transfer, so this needs the user, or a device whose files are saved without asking. Waiting files hold the lock off only if this device sends them, and only if the user chose that | ◐ | accepted; known limitations §6; `only_the_users_own_waiting_sends_hold_it_off_and_only_if_chosen` |
| EP-6 | E | A compromised web view calls what it should not | Commands allow-listed per window; strict CSP; no global Tauri object | ✓ | `tests/ipc.rs` |
| EP-6 | I | Secrets reach the web view (T-20) | No key crosses IPC; replies are checked for planted passphrases | ✓ | QS-VR-004 |
| EP-6 | I | The passphrase stays in the web view's memory | JavaScript strings cannot be wiped | ◐ | QS-VR-013 |
| EP-6 | S | The window is navigated to a remote page that imitates the app, for example to ask for the passphrase | The window may show only the app's own pages (navigation guard); CSP; commands only for the app's own pages | ✓ | QS-VR-021 |
| EP-7 | T | Stored files changed or swapped | Sealed tables bound to device, table and seal count; the security log is MAC-chained | ✓ | fuzz target `storage`; QS-VR-006 |
| EP-7 | R | Events denied or erased | Security log: changes, removals and reordering are detected. It is tamper-evident, not tamper-proof: restoring every log file together is not detected. | ◐ | known limitations §4 |
| EP-7 | I | Disk theft (T-13, T-14) | Everything encrypted under a key from the passphrase (Argon2id, 256 MiB, t=3, p=4), including where paired devices were last seen (`network.db`, since 2026-12-21). Folder 0700 and files 0600 on macOS and Linux. | ✓ | `no_secret_is_stored_in_the_clear`; `known_addresses_survive_a_restart` |
| EP-7 | I | Android's backup, or a move to a new phone, copies the key files and the copies of files being sent (T-13, T-14) | The app is left out of both. iOS: not yet | ◐ | QS-VR-029 |
| EP-7 | I | The KWK in the OS keystore (T-13) | Not built: the passphrase only | ✗ | QS-VR-008 |
| EP-7 | I | Keys written to disk in a core dump after a crash (T-20) | Core-file limit 0 (soft and hard) at start-up; not dumpable on Linux and Android. Not on Windows. | ◐ | QS-VR-009 |
| EP-7 | I | Other accounts on the computer list the data folder | Folder created 0700, and tightened at each unlock if an older build made it 0755 | ✓ | QS-VR-020 |
| EP-7 | I | Keys paged to swap | Not built: no memory locking (`mlock`) | ✗ | QS-VR-023 |
| EP-7 | I | Physical access to an unlocked app (§7) | Locks itself after a time without use (30 min by default), and by hand. Three choices of the user, each off by default, keep the keys in memory longer: **Never** lock, stay unlocked while sent files wait (at most 7 days), and stay reachable in the background on Android | ✓ | QS-VR-003 |
| EP-7 | D | Log flood fills the disk | 30 security events a minute, the rest summed up; about 2 MiB kept | ✓ | `floods_are_summed_up_and_files_rotate_without_breaking_the_chain` |
| EP-8 | I | Received files on disk (T-13) | Plaintext by design; full-disk encryption is the protection | — | known limitations §3 |
| EP-8 | I | Other apps on a phone read a transfer's partial data | Android: kept in a hidden folder inside Download/QuantumShield, where scoped storage keeps other apps out unless you gave them "All files access" (such apps can read every received file too). Android's shared storage has no Unix permissions. | ◐ | known limitations §7 |
| EP-9 | T | Malicious dependency update (T-25) | Lockfiles; cargo-deny (advisories, bans, sources; licences for the workspace); npm audit; Dependabot weekly; actions pinned to commit SHAs; a CycloneDX bill of materials per CI run | ◐ | [dependency audit](dependency-audit.md) |
| EP-9 | T | Unvetted crates | `cargo-vet` not set up | ✗ | QS-VR-010 |
| EP-9 | T | A vulnerable pattern merged unnoticed | CodeQL (Rust, TypeScript, workflows) on each push to `main` and `stage7`, each pull request and weekly; clippy with `-D warnings`; fuzzing | ◐ | QS-VR-022 (first run: 25 warnings, all read; none was a secret in the code) |
| EP-10 | S | A machine poses as the node | The node address carries the SHA-384 of the node's certificate, and the device refuses any other (ALPN `qs1-node`) | ✓ | `qs-node` test `devices_pin_the_node_and_the_node_speaks_only_its_protocol` |
| EP-10 | S/T | Forged, altered, replayed or misdirected signals (T-6) | Envelopes sealed under a key only the pair has, with the sender, a ±5 min window and a replay window checked. The certificate pin and QSH stop a connection to the wrong device whatever addresses arrive | ✓ | `a_dishonest_node_cannot_connect_a_device_to_the_wrong_device`; fuzz target `network` |
| EP-10 | T | The node reports a false address, so paired devices send connection attempts where it chooses | A few QUIC Initial packets per attempt, paced by the usual backoff; nothing is accepted from there | ◐ | QS-VR-025 |
| EP-10 | I | The node learns who uses it, when, and which devices belong together (T-8) | No identities reach the node. Mailboxes are derived per pair and direction and change with each session's new signaling key. Addresses and timing remain visible | ◐ | accepted; QS-DOC-05 §9.6 |
| EP-10 | D | The node drops or delays signals | Devices on one network, or with known addresses, still connect without it | ◐ | accepted |
| EP-11 | D | Floods of connections, claims or posts | Admission with a Retry for every unproven address; limits on connections per address, mailboxes, queued envelopes and bytes, post rate, and the time envelopes wait | ✓ | `qs-node` tests `limits_hold`, `envelopes_that_wait_too_long_are_dropped`; loopback only |
| EP-11 | S | Someone takes over another device's mailbox | A mailbox is bound to a hash of a token only the pair can derive; claims with another token are refused | ✓ | `qs-node` test `only_the_first_token_claims_a_mailbox_and_the_latest_holder_receives` |
| EP-11 | E | A malformed frame exploits a parser | Memory-safe Rust; length-checked decoders that accept one encoding only | ✓ | fuzz target `network` (node frames and addresses) |
| EP-11 | I | The node's key file is stolen | Encrypted under the operator's passphrase (Argon2id, AES-256-GCM), owner-only | ✓ | `qs-node` test `saved_keys_load_with_the_same_fingerprint_and_nothing_else` |
| EP-10 | I/T | The node's relay reads or changes relayed sessions (T-10) | Relayed packets are the devices' own QUIC packets: TLS with X25519MLKEM768 only, the certificate pin, the envelope bound to the connection and QSH, end to end. The node can drop, delay or count them | ✓ | `tests/nat.rs`: no relayed packet contains the files' bytes; every relayed packet is QUIC |
| EP-10 | S | The node, or a stranger who learns a slot, connects to a device through the relay | A relayed connection passes the same admission, envelope check and QSH as a direct one, and can only start a session, never a pairing | ✓ | by design; no test of its own (the envelope and QSH tests apply) |
| EP-10 | I | The relay learns which connections relay to each other, when and how much | Slots are random and announced only in sealed envelopes; no identities reach the node | ◐ | QS-VR-026; accepted |
| EP-10 | I | A user does not want the node to carry their sessions at all | Strict mode: direct paths only. Transfers wait instead, and the device says why; switched on, it ends relayed sessions at once | ✓ | `strict_mode_pauses_instead_of_using_the_relay`, `strict_mode_pauses_when_the_direct_path_is_cut` |
| EP-11 | D | Strangers use the relay, or fill its tables | Limits on slots, channels and relayed bytes, per connection and in all; drops instead of queueing; `--no-relay` | ◐ | `qs-node` test `relay_limits_hold`; QS-VR-026 |
| EP-11 | S | Someone takes over another device's relay slot | A slot is bound to SHA-384 of a random token only its device has | ✓ | `qs-node` test `relay_slots_are_bound_to_their_token` |
| EP-11 | E | A malformed relay frame exploits a parser | Memory-safe Rust; length-checked decoders that accept one encoding only | ✓ | fuzz target `network` (relay frames, version 2 node frames, Paths) |
| EP-12 | E | Another app starts or locks the service, or triggers its alarm | Neither is exported, and the notifications' intents cannot be changed by who holds them (`FLAG_IMMUTABLE`) | ✓ | `AndroidManifest.xml`, `Background.kt` (by review) |
| EP-12 | I | Notifications tell someone who sees the locked phone who sends files, and how many | They name the device and count files, never name a file. Android's settings can hide them on the lock screen | ◐ | accepted; `arrived_files_are_counted_for_each_device_without_naming_them` |
| EP-12 | I | The keys stay in memory while the user is elsewhere | Off by default. A notification shows as long as it lasts, with a Lock button. The app still locks itself, unless that is off too, and asks for the passphrase after Android stopped it or the phone restarted | ◐ | QS-VR-003 |
| EP-13 | I/T | A relay reads or changes what it carries (T-10) | It carries packets of a connection between the devices (TLS, X25519MLKEM768 only) that in turn carries their own QUIC, with the certificate pin, the envelope bound to the connection and QSH, end to end. A relay can drop, delay or count | ✓ | `whoever_is_in_the_middle_of_a_line_sees_only_sealed_packets` |
| EP-13 | S | A relay, or anyone else, poses as a paired device on a line | The other end must hold the line's identity and seal its first message, bound to this connection, under the pair's key. The certificate pin and QSH follow | ✓ | `a_caller_with_another_identity_is_turned_away`; the test above, where the one in the middle even has the pair's signaling key |
| EP-13 | I | The relays learn which connections belong together, when, from where and how much | Identities per pair that change with each session; nothing published; no contact without a paired device or an invitation, with the switch off, or in strict mode. Addresses and timing remain visible | ◐ | QS-VR-030; `no_relay_is_contacted_when_that_is_not_wanted_or_not_needed` |
| EP-13 | D | The relays are down, slow or closed | Devices on one network, over a VPN or with a node still connect. A session outlasts a relay's restart | ◐ | `a_session_outlasts_a_relay_that_restarts`; accepted, ADR-0006 R4 |
| EP-14 | D/E | Packets from strangers exploit or overload the library that makes the lines (iroh) | Rust; few features on; 8 handshakes at a time with a time limit, and proof of address from the fourth on | ◐ | QS-VR-031 |
| EP-14 | S | A stranger reaches pairing or a session through a line | Only the holder of the pair's key or of the open invitation gets a line. Pairing is accepted only on an invitation's line, sessions only on the lines of paired devices | ✓ | `a_revoked_device_loses_its_line`; that each kind of line takes only its own kind of connection is by design (`handle_relayed`), with no test of its own |
| EP-9 | S/T | Compromised build or update (T-26, T-27) | No signed releases, notarization, reproducible builds or updater yet. Released Windows installers get a build-provenance attestation (from the next tag on). | ✗ | QS-VR-012 |

**Designed, not applicable until built:**
- TURN and full ICE (T-10). The coordination node's own relay (ADR-0005) and lines through public relays (ADR-0006) are built instead and have their rows above (EP-10, EP-11, EP-13, EP-14).
- Groups (T-15).
- Identity rotation (T-21).
- Recovery keys (T-14).

None of them exists, so none of them can be attacked yet. Each needs its own row here when it is built.

---

## 7. What QuantumShield **cannot** protect against (non-goals)

| Non-goal | Why | What we do instead |
|---|---|---|
| **Malware on an endpoint**, compromised OS or kernel, malicious admin | Such code can read files before encryption or after decryption, read keys from memory, and drive the UI. | Minimize secret lifetime. Encourage OS updates and full-disk encryption. Revocation once detected. |
| **Keyloggers** | Capture passphrases and approvals. | Prefer OS keystore over passphrases. Offer generated recovery keys. |
| **Physical access to an unlocked device** | The user's session is the trust anchor. | The app locks itself after a time without use (30 minutes by default) and can be locked by hand; the passphrase is needed again. It does not lock when the screen locks. The user can choose to stay unlocked longer (§6.4, EP-7). |
| **Screen capture / shoulder surfing** | Displays are outside our control. | Fingerprints shown only on demand. Invitations expire in 10 min. |
| **User-authorized disclosure** (the recipient shares the file onward) | E2E ends at the recipient. | none (by definition) |
| **Traffic analysis**: who talks to whom, when, how much, and approximate file sizes | Padding and cover traffic are costly, and the server and relay see IPs and timing. | Final chunks and control messages are padded (Padmé, ≤ 12% overhead), so observers learn only approximate sizes. Mailbox IDs rotate. No accounts. Self-hosting. |
| **Denial of service** against servers, relays or peers | An on-path attacker can always drop packets. | Rate limits. Cheap early rejects. Multiple self-hostable servers. |
| **Anonymity** | Peers learn each other's IP addresses on direct paths. | Users can force relay-only mode (hides IP from peer, not from relay). Not built: the relay is used only when no direct path works, and strict mode is the opposite (direct only). |
| **Deniability** | Signed transcripts and manifests. | Documented (T-23). |
| **Recovery of files already delivered to a later-revoked device** | Data cannot be "un-sent". | Documented. Fast revocation. |
| **Side channels on shared hardware** (cache timing across VMs, power analysis, EM, fault injection) | Beyond a desktop app's control. | Constant-time library implementations. Hedged ML-DSA signing. |
| **Rubber-hose / legal coercion** | Out of scope. | none |
| **Cryptanalytic breaks of all included primitives at once** | Fundamental. | Hybrid default. Algorithm agility via suite IDs. |

---

## 8. Metadata exposure

| Observer | Learns | Does not learn |
|---|---|---|
| Passive network (AD-1) | IP addresses, timing, volume, that QUIC/WSS is used; TLS SNI of the signaling server | Device identities, file names, contents, sizes beyond ±chunk |
| Signaling server (AD-3) | IPs of connecting devices, mailbox IDs, which mailbox signals which (and when), signaling message sizes, presence (if enabled) | Identity keys, device names, signaling contents (ICE candidates, cert fingerprints), anything about files |
| TURN relay (AD-4) | Both peers' relayed IPs, timing, volume | Everything inside QUIC |
| Public relays (n0), unless turned off | Your devices' IPs, when they are online, which connections belong together, how much is sent through them | Device names, identity keys, file names, contents |
| Paired peer | Your IP (on direct paths), device name, identity key, what you send it | Your other peers (unless in a shared group roster) |
| Mesh VPN operator (Tailscale), if you use one | Which of your devices are online, which talk to each other and when; your devices' public IPs; when its relays carry the traffic, how much is sent | Device names, identity keys, file names, contents (inside both Tailscale's and QuantumShield's encryption) |
| Group member | The group roster (device names, IDs), group transfers' manifests | Your pairwise transfers with others |

---

## 9. Human factors and UI security requirements

The design is only as strong as pairing, so these are **requirements**, not suggestions:

1. **QR / invitation pairing is the default.** Manual fingerprint comparison is a fallback, and the UI says so.
2. The approval dialog on **both** devices shows the other device's chosen name, platform and a short visual fingerprint (identicon + first 8 digits), and needs a deliberate action (no default-focused "Approve" button, no Enter-to-approve).
3. Manual mode requires the user to confirm "I compared all digit groups". A device paired that way is recorded as *verified*. A device that skipped comparison cannot exist: no unverified pairing state is stored.
4. An unexpected identity change for a known device (key rotation) shows a blocking warning and needs re-verification.
5. Security-relevant events (pairing, revocation, policy change, identity rotation, verification failure) appear in the local **Security Log** in plain language.
6. Error messages to the user are specific enough to act on ("This device's identity changed") but never include secrets.
7. No default action leads to a weaker security setting. Lowering a pair's security profile requires confirmation on both devices.

---

## 10. Maintenance

This threat model is reviewed at the end of each stage, after any protocol change, and before any release. Each change to QS-DOC-03 must state which threats (T-n) and goals (G-n) it affects. The Stage 8 Security Testing Report maps every T-n to at least one test or analysis artifact. §6.4 and the [vulnerability register](vulnerability-register.md) are updated with every change that affects a threat; the latest local results are in [the security test record](test-reports/security-hardening.md).
