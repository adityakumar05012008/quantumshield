# QuantumShield: Cryptographic Architecture and Protocol Design

| | |
|---|---|
| Document | QS-DOC-03 |
| Status | **Draft v0.1, for review.** A symbolic Tamarin model of the handshake (session mode, invitation pairing, pairing by address) has been run (§18); not externally reviewed. |
| Date | 2026-12-10 |
| Stage | 2 (Architecture) |
| Depends on | QS-DOC-01 Research Report, QS-DOC-02 Threat Model |
| Protocol version | QS1 (`0x0001`) |

> **How to read this.** §1–3 set out principles, algorithms and layering. §4–10 specify device identity, pairing, signaling and the session protocol (QSH). §11 specifies file encryption, §12 group key management, and §13–15 key management, local storage and updates. §16 lists exactly which security properties are claimed and under which conditions. §18 lists the questions reviewers should challenge. Detailed wire formats for non-cryptographic control messages belong to the Network Protocol and File Transfer Protocol specifications (Stage 2 follow-ups, see QS-DOC-04). This document fixes everything those specifications must respect.

---

## 0. Conventions

* `‖` is concatenation. All integers are **big-endian**. `u8/u16/u32/u64` are unsigned integers of that width.
* Structures use the **TLS presentation language** (RFC 8446 §3): `opaque x<a..b>` is a variable-length vector with a length prefix just wide enough for `b`. Decoders **must** reject trailing bytes, out-of-range lengths, unknown enum values and over-long inputs **before** allocating.
* `H` = SHA-384 (48-byte output). `HMAC` = HMAC-SHA-384. `AEAD` = AES-256-GCM (32-byte key, 12-byte nonce, 16-byte tag).
* "random" always means the AWS-LC CSPRNG (via aws-lc-rs `rand::SystemRandom`).
* MUST / MUST NOT / SHOULD are used in the RFC 2119 sense.

---

## 1. Design principles

1. **Standard primitives only, from one vetted provider** (aws-lc-rs, plus `argon2`). No custom primitives. No new combiners. Protocol shapes copied from analysed designs (TLS 1.3 key schedule, SIGMA-I, STREAM). Since 2026-12-22 there is one exception below QSH: iroh, which carries connections between devices on different networks (QS-DOC-05 §12), signs with its own Ed25519 library. No claim of this document rests on it (ADR-0006, R2).
2. **Endpoints are the only trust anchors.** Servers, relays and networks are adversarial (QS-DOC-02 TB-3/TB-4).
3. **Defence in depth with independent layers:** outer QUIC/TLS (PQ), the E2E session (QSH, PQ), and per-transfer chunk encryption. Each layer keeps its guarantees if the outer one fails. **Every security claim in §16 rests on QSH and the chunk layer alone.**
4. **No negotiation, no fallback.** The suite is pinned per device pair at pairing time. No code path exists for weaker or unencrypted operation.
5. **Every key has exactly one purpose**, derived with a unique label (Appendix A). Nonces are deterministic counters owned by the key object, so no caller can supply a nonce.
6. **PQ for everything that must stay secret long-term.** Classical primitives (X25519 in the hybrid profile, Ed25519/ECDSA in outer layers) are additions only, and are never the sole protection of any asset.
7. **Fail closed.** Any authentication failure ends the session or transfer. Unverified data is never shown or released.
8. **Crypto-agility through versioned suite IDs,** never by ad-hoc negotiation.

---

## 2. Algorithms, profiles and conventions

### 2.1 Primitives

| Function | Algorithm | Standard | Sizes (bytes) | Provider |
|---|---|---|---|---|
| KEM (default) | ML-KEM-768 | FIPS 203 | ek 1184 · dk 2400 · ct 1088 · ss 32 | aws-lc-rs `kem` |
| KEM (High) | ML-KEM-1024 | FIPS 203 | ek 1568 · dk 3168 · ct 1568 · ss 32 | aws-lc-rs `kem` |
| Classical KEX (hybrid add-on) | X25519 | RFC 7748 | pk 32 · ss 32 | aws-lc-rs `agreement` |
| Signature (default) | ML-DSA-65 (pure, hedged) | FIPS 204 | pk 1952 · sk 4032 (seed 32) · sig 3309 | aws-lc-rs `signature` (≥ 1.18) |
| Signature (High) | ML-DSA-87 (pure, hedged) | FIPS 204 | pk 2592 · sk 4896 · sig 4627 | aws-lc-rs |
| Release root signature | SLH-DSA (SHAKE-256s parameter set, provisional) | FIPS 205 | pk 64 · sig 29792 | verify-only, implementation TBD (§18 Q9) |
| AEAD | AES-256-GCM | SP 800-38D | key 32 · nonce 12 · tag 16 | aws-lc-rs `aead` |
| Hash | SHA-384 | FIPS 180-4 | 48 | aws-lc-rs `digest` |
| KDF | HKDF-SHA-384 | RFC 5869 / SP 800-56C | PRK 48 | aws-lc-rs `hkdf` |
| MAC | HMAC-SHA-384 | FIPS 198-1 | tag 48 | aws-lc-rs `hmac` |
| Password KDF | Argon2id | RFC 9106 | out 32 | RustCrypto `argon2` |
| CSPRNG | AWS-LC DRBG (OS-seeded) | SP 800-90A | n/a | aws-lc-rs `rand` |

**Not used anywhere:** RSA, DSA, ECDSA for QuantumShield's own decisions, SHA-1, MD5, CBC, unauthenticated encryption, passwords as keys. A CI lint denies RSA APIs (QS-DOC-01 §3.2).

### 2.2 Security profiles and suite identifiers

The UI calls these **profiles**. The wire protocol calls them **suites**.

| Suite ID | Name | UI profile | Key exchange | AEAD / hash | Identity signature required |
|---|---|---|---|---|---|
| `0x0101` | `QS1_X25519MLKEM768_AES256GCM_SHA384` | **Standard** (default) | X25519 + ML-KEM-768 (hybrid) | AES-256-GCM / SHA-384 | ML-DSA-65 or ML-DSA-87 |
| `0x0102` | `QS1_MLKEM768_AES256GCM_SHA384` | **Post-quantum only** | ML-KEM-768 | AES-256-GCM / SHA-384 | ML-DSA-65 or ML-DSA-87 |
| `0x0103` | `QS1_MLKEM1024_AES256GCM_SHA384` | **High** (CNSA 2.0 algorithm set) | ML-KEM-1024 | AES-256-GCM / SHA-384 | **ML-DSA-87 on both devices** |

| SigAlg ID | Algorithm |
|---|---|
| `0x0001` | ML-DSA-65 |
| `0x0002` | ML-DSA-87 |
| `0x0F01` | SLH-DSA (release signing only, never in sessions) |

**Pinning rule.** At pairing (§5) both devices agree on exactly one suite for the pair: the stricter of the two devices' `profile_suite` values, where High > PQ-only > Standard **as a policy order**. That order is not a claim that PQ-only is stronger than hybrid in every respect (see §16, note 1). If the result is High but either identity is ML-DSA-65, pairing fails with a plain-language explanation ("the other device must also use the High profile"). Nothing is silently weakened. The pinned suite is stored in both trust records. Every later handshake MUST use exactly that suite. A change requires a `SuitePolicyUpdate` inside an authenticated session, confirmed by the user on **both** devices, and is logged.

**Why the identity signature is not hybrid.** Confidentiality faces "harvest now, decrypt later", so it uses hybrid key exchange by default. Authentication only has to resist the attacker *at handshake time*. If ML-DSA is ever weakened, suites and identities can be rotated before that weakness becomes practical. A composite ML-DSA + Ed25519 identity remains an open review question (§18 Q2).

### 2.3 Key-derivation and signing conventions

The TLS 1.3 scheme, with its own label prefix so no QuantumShield key can collide with a TLS key:

```
struct {
    uint16 length;
    opaque label<4..255>;      // "qs1 " ‖ Label
    opaque context<0..255>;
} QsHkdfLabel;

HKDF-Expand-Label(Secret, Label, Context, Length) = HKDF-Expand(Secret, QsHkdfLabel, Length)
Derive-Secret(Secret, Label, Messages)            = HKDF-Expand-Label(Secret, Label, TH(Messages), 48)
TH(Messages) = H(concatenation of the encoded messages)
```

**Signing input.** Every ML-DSA signature is over

```
SigInput(Label, Data) = "QS1-SIG" ‖ 0x00 ‖ u8(len(Label)) ‖ Label ‖ Data
```

with the FIPS 204 context string `ctx` set to **empty**. That keeps signatures portable across libraries that do or do not expose `ctx`. Signature labels are listed in Appendix A. A signature made for one purpose can never verify for another.

**Traffic keys from a traffic secret `S`:** `key = HKDF-Expand-Label(S, "key", "", 32)`, `iv = HKDF-Expand-Label(S, "iv", "", 12)`.

**Keys that are not HKDF secrets.** A key that did not come out of HKDF-SHA-384 (the 32-byte DSK, an Argon2id output, PS) is first turned into a PRK, `PRK = HKDF-Extract(salt, key)`, and labels are expanded from that PRK. The salt is `0^48` unless the derivation names one (§5.1 uses `invitation_id`, §13.3 the Argon2id salt).

### 2.4 Randomness and health checks

At startup the core draws from the CSPRNG and runs a KAT of each primitive (ML-KEM, ML-DSA, AES-GCM, SHA-384, HKDF). On any failure it refuses to run. Nothing is ever seeded from time, PIDs or user input.

---

## 3. Layered architecture

```mermaid
flowchart TB
  subgraph L3["L3 · Group key management (§12)"]
    G["Signed roster commits · epoch secrets · group-sealed transfer keys"]
  end
  subgraph L2["L2 · Transfer encryption (§11)"]
    F["Per-transfer key TK · STREAM-style chunk AEAD · signed manifest · Merkle root · SHA-384"]
  end
  subgraph L1["L1 · QSH session (§7–10): the E2E boundary"]
    S["ML-KEM(+X25519) ephemeral · ML-DSA mutual auth · TLS-1.3-style key schedule · 4 record chains · KeyUpdate · PQ rekey"]
  end
  subgraph L0["L0 · Transport (untrusted for security claims)"]
    Q["QUIC + TLS 1.3 (X25519MLKEM768 only) · cert fingerprints pinned via E2E signaling · ICE path (direct or TURN)"]
  end
  L3 --> L2 --> L1 --> L0
```

| Layer | Protects against | Independent of |
|---|---|---|
| L0 QUIC/TLS | Passive observers of metadata inside QUIC. Off-path injection. | none (convenience and defence in depth) |
| L1 QSH | Everything in QS-DOC-02 §6.1: MITM, replay, downgrade, HNDL | L0 (QSH is secure over a plaintext transport) |
| L2 Transfer | Tampered or forged chunks across sessions, resume and forwarding. Plaintext at rest in sender/receiver spools. Group fan-out. | L0 and L1 for integrity. L1 for confidentiality of TK in pairwise mode. |
| L3 Group | Removed members reading new group content. Membership forgery. | n/a |

**Channel binding.** L1 binds itself to the specific L0 connection: the first transcript element is the 48-byte QUIC/TLS exporter value (`EXPORTER-QuantumShield-v1`, empty context). An attacker who terminates QUIC on each side (with any certificate) produces different exporter values, so the signed transcripts do not match. This is RFC 9266 / RFC 9261 practice.

---

## 4. Device identity

### 4.1 Identity key and device ID

On first run each installation generates one **identity signing key pair** `(isk, ipk)`: ML-DSA-65 by default, ML-DSA-87 if the user picks the High profile at setup.

```
DeviceId    = H("qs1 device id" ‖ 0x00 ‖ u16(sig_alg) ‖ ipk)[0..32]       // 32 bytes
Fingerprint = H("qs1 fingerprint" ‖ 0x00 ‖ u16(sig_alg) ‖ ipk)            // 48 bytes
```

The DeviceId is a **commitment to the public key**. Nobody can claim a DeviceId without the matching key. A network address is never an identity.

### 4.2 Human-verifiable fingerprint

* **Display form:** the first 40 bytes of `Fingerprint` are split into 8 groups of 5 bytes. Each group, read as a u40 mod 100000, gives 5 decimal digits, for **40 digits (≈ 132.9 bits) per device**, shown as `12345 67890 …`. An identicon derived from the same bytes helps quick recognition but is never the only check.
* Why per-device codes and not one combined "pair code": a combined code lets a MITM search for *two* keys at once (a birthday-style attack). Separate per-device codes force a second-preimage search against each device's own code.
* **QR codes** carry the full 32-byte DeviceId (256 bits). No truncation.

### 4.3 Identity document

```
struct {
    uint16   version = 0x0001;
    opaque   device_id[32];
    uint16   sig_alg;
    opaque   sig_pk<1..2^16-1>;
    uint64   created_at;               // Unix seconds
    opaque   display_name<1..64>;      // UTF-8, NFC-normalised, control chars stripped
    uint8    platform;                 // 1 macOS, 2 Windows, 3 Linux
    uint16   profile_suite;            // the device's configured profile (§2.2)
    uint16   supported_suites<2..32>;
    uint32   doc_serial;               // increments on any change (e.g. rename)
} IdentityDocument;
```

An `IdentityDocument` carries **no self-signature**. It is always authenticated by an enclosing signature: `IdentityVerify` in a handshake (§7.4), a roster commit (§12) or a rotation statement (§13.4). Receivers MUST check `device_id == H(... sig_pk)[0..32]`.

### 4.4 Storage (summary, full detail in §13)

* **KWK** (32 random bytes) is stored in the OS keystore: macOS Keychain (`WhenUnlockedThisDeviceOnly`), Windows Credential Manager, or Linux Secret Service. With no keystore, the KWK comes from an Argon2id passphrase (§13.3).
* `identity.key` holds the ML-DSA **32-byte seed** (FIPS 204 ξ; the private key is re-expanded from it) and the identity document, sealed under the KWK.
* `dsk.key` holds the DSK, the data storage key for the local database (§14), sealed under the KWK.
* Private key bytes are decrypted into aws-lc key objects at startup and kept only in those objects (cleansed on drop). Plaintext key files never exist.

File formats (implemented in `qs-identity`):

```
kwk.header   (plaintext; its exact bytes are part of the AAD of every KWK-sealed file)
struct {
    uint16 version = 1;
    uint8  source;                                   // 1 = os_keystore, 2 = passphrase
    select (source) {
        case os_keystore: opaque account<1..64>;     // random per installation
        case passphrase:  opaque salt[16]; uint32 m_kib; uint32 t; uint32 p;
    };
} KwkHeader;

identity.key, dsk.key
struct { uint16 version = 1; opaque device_id[32]; opaque sealed<28..2^16-1>; } WrappedFile;
sealed = nonce[12] ‖ AES-256-GCM(KWK, nonce, plaintext, AAD)        // nonce random
AAD    = domain ‖ 0x00 ‖ device_id ‖ kwk.header                      // domain: "qs1 identity file" | "qs1 dsk file"

struct { uint16 sig_alg; opaque seed[32]; IdentityDocument doc; } IdentitySecret;   // identity.key plaintext
```

Binding `kwk.header` into the AAD means its Argon2id parameters or keystore account cannot be swapped or lowered without every file failing to open. On unlock, the seed must re-derive the stored document's public key and DeviceId; otherwise the files are refused as corrupt. `kwk.header` is written **last** and atomically, so an interrupted setup leaves no half-usable installation. On Unix, files are created `0600` in a `0700` directory and replaced by write-fsync-rename.

---

## 5. Pairing

**Goal (G-4):** device B becomes trusted by A, and A by B, only after (1) an out-of-band step that a network attacker cannot perform, and (2) explicit approval by the user on both devices. Knowing an address, mailbox ID or public key is never enough.

### 5.1 Method 1: invitation (QR code or link). Default.

**Invitation.** A (inviter) creates:

```
PS            = random(32)                 // invitation secret
invitation_id = random(16)
inv_prk       = HKDF-Extract(salt = invitation_id, IKM = PS)
inv_mailbox   = HKDF-Expand-Label(inv_prk, "invite mailbox",   "", 32)
K_inv_sig     = HKDF-Expand-Label(inv_prk, "invite signaling", "", 32)
line_seed_A   = HKDF-Expand-Label(inv_prk, "invite line key",  "inviter", 32)   // QS-DOC-05 §12
line_seed_B   = HKDF-Expand-Label(inv_prk, "invite line key",  "joiner",  32)

QR / link payload = "QS1INV:" ‖ base32( u8 1 ‖ A.device_id[32] ‖ invitation_id[16] ‖ PS[32]
                                        ‖ u32 expires_at ‖ server_url<0..255> )
```

* `server_url` names A's certificate and where A can be reached (QS-DOC-05 §6). It may list no address (`quic:///…`). B then reaches A only over the internet, through the line that both derive from the invitation. The line helps them find each other and proves nothing: pairing rests on QSH, the PairProof and the users' comparison, as on a local network.
* The base32 alphabet is RFC 4648 without padding. Decoding accepts either case, but leftover bits must be zero (one canonical encoding per payload). Version `0` is malformed; versions above `1` are reported as "needs a newer version".
* The invitation is valid for **10 minutes**, for a **single successful pairing**, and is burned after **3 failed attempts**. A failed attempt is a failed handshake (including a bad PairProof) or a rejection. A registers `inv_mailbox` with the signaling server for that period.
* The QR code is shown on A's screen. The link form is offered for devices without a camera, with a warning to send it only over a channel the user trusts.

**Protocol.**

```mermaid
sequenceDiagram
  autonumber
  participant B as Device B (joiner)
  participant S as Signaling server
  participant A as Device A (inviter)
  Note over A: shows QR: A.device_id, invitation_id, PS, expiry
  B->>B: scan QR → derive inv_mailbox, K_inv_sig
  B->>S: SignalEnvelope to inv_mailbox, AEAD(K_inv_sig, ConnectOffer)
  S->>A: forward (opaque)
  A->>S: AEAD(K_inv_sig, ConnectAnswer)
  S->>B: forward
  Note over A,B: ICE → QUIC (cert fingerprints from encrypted offer/answer)
  B->>A: QSH handshake, mode = pairing_invite (§7.5)
  Note over B: verifies A.ipk hashes to QR device_id
  Note over A: verifies B's PairProof = HMAC(f(PS), transcript)
  A-->>A: UI: "Pair with B? [name, platform, fingerprint]" (explicit approval)
  B-->>B: UI: "Pair with A? [name, platform, fingerprint]" (explicit approval)
  A->>B: PairingDecision(approve) [inside session]
  B->>A: PairingDecision(approve) [inside session]
  Note over A,B: both commit trust records only after both approvals
```

Why this resists each attack:
* **A network or server MITM** cannot make B accept a different A: A's key must hash to the DeviceId in the QR code. It also cannot make A accept a different B: the PairProof needs PS, which never crosses the network. PS is 256 bits, so there is no offline-guessing angle.
* **Someone who saw the QR code** (AA-8) could race B. A's approval dialog then shows the racer's device name and fingerprint, and the single-use rule means B's later attempt fails visibly.

### 5.2 Method 2: manual fingerprint comparison (fallback)

For cases where no QR code or link can be carried:

1. A shows a short **lookup code** (8 base32 characters, valid 10 minutes). It only locates A's temporary pairing mailbox on the server. It is **not** a secret and is not used in any key derivation.
2. B enters the code. ICE → QUIC → QSH in mode `pairing_manual` (§7.5). There is no PairProof.
3. Both devices show **both** fingerprints (40 digits each, §4.2). The user must compare all groups and tick "I compared every group of digits on both screens", then approve on both devices.
4. If the user cancels or rejects on either side, nothing is stored.

The security of this method rests on the user's comparison (AA-7). The UI labels it as the fallback.

**Implemented on a local network.** The rendezvous server does not exist yet, so step 1 shows A's network address (`ip`, or `ip:port` when the port is not 47801) instead of a lookup code, and B connects to it directly. The address is not a secret either. A's pairing window is open for 10 minutes, for one device, and closes after 3 attempts that do not pair. B's connection is not pinned to a certificate (it has nothing to pin), so the comparison in step 3 is the only defence against a device in between; both apps say so on the confirmation screen.

### 5.3 Pairing outputs

After both approvals, each device stores a **trust record** for the other (encrypted under the DSK):

| Field | Source |
|---|---|
| `device_id`, `sig_alg`, `sig_pk`, `display_name`, `platform` | Peer's authenticated IdentityDocument |
| `pinned_suite` | Stricter of the two profiles (§2.2) |
| `pairing_method`, `paired_at` | `invite` or `manual` |
| `same_owner` | User checkbox "This is one of my own devices" (affects revocation propagation, §13.5) |
| `peer_mailboxes` | Exchanged in `PairingDecision` |
| `K_sig` state | `K_sig_0 = HKDF-Expand-Label(EMS, "signaling key", "", 32)` from the pairing session (§6) |
| `status` | `trusted` (later `revoked` tombstone) |

**PairingDecision** is application control type `0x0100` (§8.2), allowed only in pairing sessions:

```
struct {
    uint8  decision;               // 0 = reject, 1 = approve
    uint16 pinned_suite;           // the suite this device computed (§2.2); 0 when rejecting for "no usable suite"
    opaque mailboxes<0..128>;      // up to 4 × 32-byte signaling mailbox IDs of the sender
} PairingDecision;
```

* A device can approve only if the pinning rule yields a suite (otherwise the UI explains, e.g. "the other device must also use the High profile") and, in `pairing_manual`, only after the user ticked the comparison box.
* Each side sends exactly one decision. A second decision, any other message type, or an approval naming a different `pinned_suite` is fatal (`QS_POLICY`).
* The initiator's handshake completes first, so it may send its decision right after `Finished_I`, and the responder can read both in one piece. A decision that arrives with the last handshake flight is processed like any later one, with the same checks. (Until this was fixed, such a decision was refused, and pairing failed whenever the joiner decided immediately, as the CLI's `--yes` does.)
* Trust is committed only when the local user approved **and** the peer's approval arrived. Either rejection ends the pairing with nothing stored. Once the outcome is final the device closes the pairing session.

The pairing session is then closed. PS, `inv_prk` and all invitation state are erased.

---

## 6. Signaling security

The signaling server relays messages between **mailboxes** (32-byte random IDs, rotatable, registered with a bearer token the server stores only as a hash). It never sees identities.

> **As built (stage N2, 2026-12-18).** The coordination node does not use random mailbox IDs. Each pair derives its mailboxes and their tokens from `K_dir`, so they need no exchange and change whenever `K_sig` advances (QS-DOC-05 §9.3). The `mailboxes` exchanged at pairing are kept in trust records but not used. This change is awaiting review.

**Pairwise signaling keys.** For each trusted pair and current signaling epoch `e`:

```
K_sig_e      : shared 32-byte secret (pairing: from pairing-session EMS; later: refreshed from each successful session's EMS)
K_dir(X→Y)   = HKDF-Expand-Label(K_sig_e, "sig dir", X.device_id ‖ Y.device_id, 32)
```

**Envelope.**

```
struct {
    opaque recipient_mailbox[32];        // visible to the server
    opaque nonce[12];                    // random
    opaque ciphertext<17..2^16-1>;       // AEAD(K_dir, nonce, SignalPlaintext, AAD = recipient_mailbox)
} SignalEnvelope;

struct {
    opaque sender_device_id[32];
    uint64 counter;                      // strictly increasing per (sender, recipient)
    uint64 timestamp_ms;
    SignalBody body;                     // ConnectOffer / ConnectAnswer / IceCandidate / Cancel / MailboxUpdate
} SignalPlaintext;
```

* The recipient tries its few active keys (current and previous epoch for each peer). Trial decryption costs microseconds and leaks nothing to the server. After decryption, `sender_device_id` MUST equal the peer that key belongs to.
* **Replay protection:** reject when `counter ≤` the stored high-water mark (64-message sliding window for out-of-order delivery), or when the timestamp is outside ±5 minutes.
* `ConnectOffer/Answer` carry ICE credentials and candidates, plus the **SHA-384 fingerprint of the sender's ephemeral QUIC certificate**. That makes L0 mutually authenticated against a server that injects its own candidates.
* **Key refresh:** after each successful QSH session the pair moves to `K_sig_{e+1} = HKDF-Expand-Label(EMS, "signaling key", "", 32)`. The previous epoch's key is kept until a message under the new one arrives, then erased.
* Random 96-bit nonces under one `K_dir` are capped at 2^20 messages per epoch (collision probability ≈ 2^-57). The epoch refreshes far sooner in practice.

Invitation signaling (§5.1) uses `K_inv_sig` the same way. Manual-mode signaling is unauthenticated, and its security comes entirely from the fingerprint comparison.

---

## 7. QSH: the QuantumShield session handshake

### 7.1 Overview

The initiator **I** (the device that wants to connect; ICE controlling agent; QUIC client) and the responder **R** run a 1.5-round-trip handshake on QUIC bidirectional stream 0, after QUIC itself is established:

```mermaid
sequenceDiagram
  autonumber
  participant I as Initiator
  participant R as Responder
  Note over I,R: CB = QUIC TLS exporter("EXPORTER-QuantumShield-v1", "", 48) is transcript element 0 (not sent)
  I->>R: ClientHello { version, suite, random_I, ek_I [, x25519_I], mode, pairing_ref }
  Note over R: check version and suite. (ct, ss_kem) = Encaps(ek_I). [ss_x = X25519(e_R, x25519_I)]
  R->>I: ServerHello { version, suite, random_R, ct [, x25519_R] }
  Note over I,R: HS = Extract(dES, ss_kem ‖ ss_x). Handshake keys from TH(CB..ServerHello)
  R->>I: {Identity_R} {IdentityVerify_R} {Finished_R}
  Note over I: verify pinned identity, signature, Finished
  I->>R: {Identity_I} {IdentityVerify_I} [{PairProof}] {Finished_I}
  Note over R: verify pinned identity (or pairing rule), signature, Finished
  Note over I,R: application secrets from TH(CB..Finished_I). Erase ephemerals.
```

`{…}` = encrypted under handshake traffic keys (§8 record format, sequence numbers start at 0). Each encrypted handshake message travels in its own record with content type `handshake(4)` and Padmé padding. ClientHello and ServerHello are sent as bare `Handshake` structures. After ServerHello, everything on stream 0 is a `QsRecord`.

### 7.2 Messages

```
enum { client_hello(1), server_hello(2), identity(3), identity_verify(4),
       finished(5), pair_proof(6), (255) } HandshakeType;

struct {
    HandshakeType msg_type;
    uint24        length;
    select (msg_type) { ... } body;
} Handshake;                                  // transcript hashes cover the full encoded Handshake

enum { session(0), pairing_invite(1), pairing_manual(2), (255) } HandshakeMode;

struct {
    uint16        version = 0x0001;
    uint16        suite;
    opaque        random[32];
    opaque        mlkem_ek<1..2^16-1>;        // exactly 1184 (768) or 1568 (1024) bytes
    opaque        x25519_pk<0..32>;           // exactly 32 iff suite 0x0101, else empty
    HandshakeMode mode;
    opaque        pairing_ref<0..16>;         // invitation_id (pairing_invite), else empty
} ClientHello;

struct {
    uint16 version;                           // MUST equal ClientHello.version
    uint16 suite;                             // MUST equal ClientHello.suite (no negotiation)
    opaque random[32];
    opaque mlkem_ct<1..2^16-1>;               // exactly 1088 or 1568 bytes
    opaque x25519_pk<0..32>;
} ServerHello;

struct { IdentityDocument doc; }  Identity;
struct { opaque signature<1..2^16-1>; } IdentityVerify;
struct { opaque verify_data[48]; } Finished;
struct { opaque proof[48]; } PairProof;
```

**Responder checks on ClientHello**, before any expensive work:
1. `version == 0x0001`. Otherwise fail. There is no version fallback.
2. `suite` is one this device has enabled. The per-peer pinned-suite check happens after I's identity is known (§7.4), because I's identity is hidden until then.
3. Exact vector lengths for the suite. ML-KEM `ek` passes the FIPS 203 encapsulation-key check (QS-DOC-01 IR-1).
4. `mode == session` requires that a valid authenticated `ConnectOffer` from a trusted peer preceded this QUIC connection (§6). That offer already names the expected peer, so R also checks `suite == pinned_suite` for that peer here, and checks that its own identity meets the suite's signature requirement. `pairing_ref` MUST be empty. Pairing modes require an active invitation or lookup code. `pairing_invite` requires `pairing_ref == invitation_id`. `pairing_manual` requires `pairing_ref` to be empty.

### 7.3 Key schedule

Exactly the TLS 1.3 schedule with PSK = 0, SHA-384 and the `qs1 ` label prefix:

```
ES   = HKDF-Extract(salt = 0^48, IKM = 0^48)
dES  = Derive-Secret(ES, "derived", "")
IKM  = ss_mlkem                      (suites 0x0102, 0x0103)
     = ss_mlkem ‖ ss_x25519          (suite 0x0101; ML-KEM first, as in X25519MLKEM768)
HS   = HKDF-Extract(salt = dES, IKM)

i_hs = Derive-Secret(HS, "i hs traffic", CB..ServerHello)
r_hs = Derive-Secret(HS, "r hs traffic", CB..ServerHello)
fk_I = HKDF-Expand-Label(i_hs, "finished", "", 48)
fk_R = HKDF-Expand-Label(r_hs, "finished", "", 48)

dHS  = Derive-Secret(HS, "derived", "")
MS   = HKDF-Extract(salt = dHS, IKM = 0^48)

TH_f     = TH(CB..Finished_I)
i_ctl_0  = HKDF-Expand-Label(MS, "i ctl traffic",  TH_f, 48)
r_ctl_0  = HKDF-Expand-Label(MS, "r ctl traffic",  TH_f, 48)
i_bulk_0 = HKDF-Expand-Label(MS, "i bulk traffic", TH_f, 48)
r_bulk_0 = HKDF-Expand-Label(MS, "r bulk traffic", TH_f, 48)
EMS      = HKDF-Expand-Label(MS, "exp master",     TH_f, 48)   // exporter master: session id, K_sig refresh, pairing outputs
RC_0     = HKDF-Expand-Label(MS, "rekey chain",    TH_f, 48)   // chaining value for PQ rekeys (§9)
session_id = HKDF-Expand-Label(EMS, "session id", "", 16)      // shown in the UI under Session info
```

**X25519 check:** an all-zero X25519 output MUST abort the handshake (constant-time comparison).
**Erasure:** as soon as `HS` is computed, `dk_I`, the X25519 private keys, `ss_*` and `IKM` are zeroised. `ES, dES, HS, dHS, MS, i_hs, r_hs, fk_*` are zeroised once the application secrets exist.

### 7.4 Authentication and verification rules

```
IdentityVerify_R = Sign(isk_R, SigInput("hs responder", TH(CB..Identity_R)))
Finished_R       = HMAC(fk_R, TH(CB..IdentityVerify_R))
IdentityVerify_I = Sign(isk_I, SigInput("hs initiator", TH(CB..Identity_I)))
PairProof        = HMAC(HKDF-Expand-Label(inv_prk, "pair proof", "", 48), TH(CB..IdentityVerify_I))   // pairing_invite only
Finished_I       = HMAC(fk_I, TH(CB..IdentityVerify_I [..PairProof]))
```

**The initiator accepts R only if all of these hold:**
1. (session) `Identity_R.device_id` equals the device I meant to reach, `sig_pk` equals the **pinned** key, and the record is not revoked. (pairing_invite) `device_id` equals the QR DeviceId. (pairing_manual) any key, subject to fingerprint comparison and approval.
2. `device_id == H("qs1 device id" ‖ …)[0..32]`.
3. `IdentityVerify_R` verifies under `sig_pk` with the right label.
4. `Finished_R` matches (constant-time).
5. (session) `suite == pinned_suite` for R.

**Both sides** also reject a peer whose `device_id` equals their own (reflection), in every mode.

**The responder accepts I only if** the symmetric checks hold, plus: (session) I is a trusted, non-revoked peer, **and is the same device whose authenticated `ConnectOffer` set up this QUIC connection** (matched by attempt ID and QUIC certificate fingerprint), whose pinned suite equals `suite`, and the signature algorithms meet the suite's requirement (`0x0103` requires ML-DSA-87 on both sides); (pairing_invite) `PairProof` is valid and the invitation is live. In pairing modes the signature requirement is enforced when the pinned suite is computed (§2.2), not during the pairing handshake.

**Properties this structure provides** (to be confirmed by the formal model, §18): mutual authentication with key confirmation; agreement on (`version`, `suite`, `mode`, both identities, both ephemeral keys, CB); **identity hiding for I** against passive attackers (I's identity is sent encrypted after R authenticates); R's identity is exposed to active probing by anyone able to send a ClientHello, which already requires a valid authenticated signal (§6); KCI resistance (authentication uses signatures, not static key agreement); UKS resistance (identities are inside the signed transcript).

### 7.5 Pairing modes

| | `pairing_invite` | `pairing_manual` |
|---|---|---|
| I knows R's key in advance | DeviceId from QR | no |
| R knows I's key in advance | no | no |
| Extra proof | `PairProof` (needs PS) | none |
| Required before trust | approval on both devices | full fingerprint comparison + approval on both devices |
| Suite during pairing | The initiator's `profile_suite`. R rejects it only if R has that suite disabled. The suite pinned for later sessions is computed afterwards (§2.2) and confirmed in `PairingDecision`. | same |

A pairing session carries only `PairingDecision` messages, then closes. No files can be sent in a pairing session.

### 7.6 Failure handling

* Any failed check, unexpected message, decode error, AEAD failure or timeout (30 s for the whole handshake) → close QUIC with the generic application error `QS_HANDSHAKE_FAILURE`. The peer is never told *which* check failed, so there is no oracle. The local security log records the specific reason.
* ML-KEM decapsulation of a tampered ciphertext produces an unrelated shared secret (FIPS 203 implicit rejection), which then fails at the first AEAD record. There is no distinct error path.
* Repeated failures from the same peer or address trigger exponential back-off in the signaling layer.

### 7.7 Size and cost budget

| Suite | ClientHello | R flight (SH + Identity + Verify + Finished) | I flight | Total | Signatures |
|---|---|---|---|---|---|
| `0x0101` Standard | ≈ 1.26 KB | ≈ 6.6 KB | ≈ 5.4 KB | **≈ 13.3 KB** | 2 × ML-DSA-65 |
| `0x0102` PQ-only | ≈ 1.23 KB | ≈ 6.6 KB | ≈ 5.4 KB | ≈ 13.2 KB | 2 × ML-DSA-65 |
| `0x0103` High | ≈ 1.61 KB | ≈ 8.9 KB | ≈ 7.4 KB | ≈ 17.9 KB | 2 × ML-DSA-87 |

Measured in the Stage 3 prototype, including Padmé padding of the encrypted handshake records: 13 414 B (Standard), 13 350 B (PQ-only), 18 566 B (High).

CPU cost is well under 10 ms per handshake on desktop hardware. QUIC carries these as stream data, so MTU and fragmentation are not a concern (QS-DOC-01 IR-8).

---

## 8. Record layer

### 8.1 Chains

After the handshake, data flows on two QUIC bidirectional streams opened by I: **control** (stream 0, continuing after the handshake) and **bulk** (stream 4). Each direction of each stream is an independent **chain** with its own secret, key, IV and sequence number:

| Chain | Initial secret | Carries |
|---|---|---|
| I→R control | `i_ctl_0` | Control messages: offers, acks, rekey, group, revocation… |
| R→I control | `r_ctl_0` | same |
| I→R bulk | `i_bulk_0` | Leaf hashes and chunk data |
| R→I bulk | `r_bulk_0` | same |

Separating control from bulk means cancel, pause and rekey messages are never stuck behind large chunks.

### 8.2 Record format

```
struct {
    uint8  record_version = 0x01;
    uint32 length;                        // ciphertext length incl. tag, ≤ 2^22 + 2^13
    opaque encrypted_record[length];
} QsRecord;

struct {
    opaque  content[...];
    uint8   content_type;                 // non-zero: 1 control, 2 chunk, 3 leaf_hashes, 4 handshake, 16 key_update, 17 close
    uint8   zeros[padding_length];        // Padmé padding (§8.5)
} QsInnerPlaintext;                       // TLS 1.3 style: type = last non-zero byte

nonce = iv XOR (0x00000000 ‖ u64(seq))    // 4 zero bytes ‖ 8-byte seq; seq = records already sent on this chain under the current secret
AAD   = record_version ‖ u32(length)
```

* Sequence numbers are **implicit**, never sent. QUIC streams are reliable and ordered, so any drop, reorder, replay or injection shows up as an AEAD failure, which is **fatal** for the whole session (§7.6 handling, error `QS_BAD_RECORD`).
* The AEAD key object owns its sequence counter. The record API takes no nonce argument, so nonce reuse cannot be expressed in code.
* Records are checked against the maximum length before any allocation.
* Content types are bound to streams: `control` only on stream 0, `chunk` and `leaf_hashes` only on stream 4, `handshake` only during the handshake, and `key_update` and `close` on either. Anything else is fatal (`QS_BAD_RECORD`).
* **Control-record content** is `uint16 msg_type ‖ body`. Types below `0x0100` belong to QSH: `0x0001 RekeyInit`, `0x0002 RekeyResp` (§9) and `0x0003 Close { uint16 reason; }` (§8.4). Unknown reserved types are fatal. Types `0x0100` and above belong to the application. The Network Protocol specification defines them.

### 8.3 Usage limits and KeyUpdate

| Limit, per chain, per secret | Action |
|---|---|
| 2^20 records **or** 2^34 bytes (16 GiB) of plaintext **or** 1 hour | Sender MUST send `key_update` and switch |
| Peer exceeds 2^24 records or 2^36 bytes on one secret | Receiver aborts (`QS_POLICY`) |
| `seq` would reach 2^32 | Abort (never reached under the limits above) |

These limits keep each AES-256-GCM key far inside published AEAD usage bounds: per-key data ≤ 2^30 blocks, versus the ~2^36-block level at which the confidentiality advantage reaches about 2^-57.

```
struct { uint8 kind; uint32 rekey_epoch; } KeyUpdate;   // kind: 0 = ratchet, 1 = adopt PQ rekey (§9)
ratchet:  S' = HKDF-Expand-Label(S, "traffic upd", "", 48)
```

`key_update` is the last record under the old key. The sender then zeroises `S`, derives the new key and IV, and resets `seq` to 0. The receiver does the same on receipt. Each chain updates on its own schedule, so no coordination is needed.

### 8.4 Session termination

* **Orderly:** either side sends `Close{reason}` on control, then a `close` record on each of its sending chains. On receiving `close` on both chains the peer replies in kind. Both sides zeroise every session secret, then close QUIC.
* **Idle timeout:** 10 minutes without application records (configurable). **Maximum session age:** 24 hours, then a fresh handshake.
* **Abrupt loss** (QUIC timeout, network change without recovery): secrets are zeroised immediately. Transfers become *interrupted* and resume in a new session (§11.7).

### 8.5 Length hiding

The final chunk of each entry, all control messages, leaf hashes and encrypted handshake messages are padded with **Padmé** (Nikitin et al., PETS 2019). Padding is capped so the inner plaintext never exceeds `2^22 + 2^13 − 16` bytes. Without the cap, a near-maximum record could pad past the record limit. Padmé limits size leakage to O(log log n) bits with at most 12% overhead. Full chunks are uniform already. QS-DOC-02 §7 records the remaining leakage.

---

## 9. PQ rekey (asymmetric ratchet step)

**Purpose:** mix fresh ML-KEM entropy into a running session, so that a passive attacker holding a stolen snapshot of session state loses access (G-9).

**Triggers:** every 30 minutes, or 2^36 bytes total since the last rekey, or on user request ("Refresh session keys"). Either side may start one. If both start in the same epoch, the one from I wins and R discards its own.

```
RekeyInit { uint32 rekey_epoch = n+1; opaque mlkem_ek<…>; opaque x25519_pk<0..32>; }   // fresh ephemeral, same suite
RekeyResp { uint32 rekey_epoch = n+1; opaque mlkem_ct<…>; opaque x25519_pk<0..32>; }

ss'      = ss_mlkem' [‖ ss_x25519']
RTH      = H(RekeyInit ‖ RekeyResp)
RS       = HKDF-Extract(salt = RC_n, IKM = ss')
<chain>' = HKDF-Expand-Label(RS, "<chain> traffic", RTH, 48)   for the four chains (i ctl, r ctl, i bulk, r bulk)
RC_{n+1} = HKDF-Expand-Label(RS, "rekey chain", RTH, 48)
EMS'     = HKDF-Expand-Label(RS, "exp master", RTH, 48)
```

`RekeyInit` and `RekeyResp` are carried as control messages (§8.2). `RTH` covers their encoded structures, without the `uint16` control type. Exact sizes per suite are checked, as in ClientHello and ServerHello.

The rekey responder sends `RekeyResp` under the old key, then derives the new secrets. The rekey initiator derives them on receiving `RekeyResp`. Each side then sends `KeyUpdate{kind=1, rekey_epoch=n+1}` as the last record under the old key on each of its two sending chains, and switches to the new secrets. The receiver switches each receiving chain when that chain's marker arrives. QUIC does not order streams relative to each other, so a bulk-stream marker can arrive before the `RekeyResp` that produces its secrets. That receiving chain then stops reading and keeps its input buffered until the rekey completes. The old key is never used after its marker. Old `RC_n` and chain secrets are zeroised.

**Settling.** A side is *settled* when each of its open receiving chains has received the peer's marker for the current epoch. Two local rules keep a slow stream from killing the session:

* A side **starts** a rekey only when settled. Otherwise the API reports "not ready" (not an error), and the timer retries later.
* A side that **receives** `RekeyInit` while not settled **defers** its `RekeyResp` until the missing marker arrives. The marker is already in flight: the peer sent it before its `RekeyInit` on the same connection.

With both rules, honest peers never hold more than one pending epoch per chain. A peer that makes a chain queue more than two, or sends a second `RekeyInit` while one is deferred, gets `QS_POLICY`. While a stream is stalled, the rekey waits. Traffic on the other stream continues under the current epoch, with KeyUpdate ratchets. (Found by the Stage 3 session fuzzer. Without these rules, three rekeys during a stalled bulk stream overflowed the queue.)

**Honest limits:** rekey messages are authenticated by the session itself. An attacker who has stolen session state **and actively stays in the path** can run the rekey in place of the peer and keep access. Healing from that, or from identity-key theft, needs revocation and a fresh handshake. This is inherent to every ratchet.

---

## 10. Session lifecycle summary

```mermaid
stateDiagram-v2
  [*] --> Signaling: authenticated ConnectOffer/Answer (§6)
  Signaling --> Transport: ICE path chosen, QUIC up, cert fingerprints verified
  Transport --> Handshake: ClientHello
  Handshake --> Established: Finished_I verified
  Handshake --> Failed: any check fails (generic error)
  Established --> Established: KeyUpdate / PQ rekey
  Established --> Closing: Close / idle / max age
  Established --> Interrupted: network loss (transfers resumable)
  Closing --> [*]: all secrets zeroised
  Interrupted --> [*]: all secrets zeroised
  Failed --> [*]
```

---

## 11. File transfer cryptography

### 11.1 Objects

* **Transfer:** one send action to one or more recipients. It contains one or more **entries** (files or directories) and has a random 32-byte `transfer_id` and a fresh **transfer key `TK`** (32 random bytes).
* **Entry:** one file or directory, split into `chunk_count = max(1, ⌈size / chunk_size⌉)` chunks. `chunk_size` is a power of two from 64 KiB to 4 MiB (2 MiB in QS1, see QS-DOC-06 §2), default **1 MiB**. A directory entry has no chunks.

### 11.2 Keys

```
PRK_T        = HKDF-Extract(salt = transfer_id, IKM = TK)
segment      = chunk_index / (2^34 / chunk_size)                       // ≤ 16 GiB per key
CK[e, s]     = HKDF-Expand-Label(PRK_T, "chunk key", u32(entry_index) ‖ u32(segment), 32)
```

Each `(entry, segment)` gets its own AES-256-GCM key. No key ever encrypts more than 16 GiB. Keys never repeat across entries or transfers.

### 11.3 Chunk encryption (STREAM-style)

```
final_i = 1 if chunk_index == chunk_count − 1 else 0
nonce_i = u8(final_i) ‖ 0x000000 ‖ u64(chunk_index)                    // unique per CK
AAD_i   = "qs1 chunk" ‖ transfer_id ‖ u32(entry_index) ‖ u64(chunk_index)
          ‖ u32(chunk_count) ‖ u8(final_i) ‖ MH                        // MH = H(encoded Manifest), §11.4
C_i     = AES-256-GCM-Encrypt(CK[e, s], nonce_i, P_i, AAD_i)
```

### 11.4 Manifest and Merkle commitment

```
struct {
    uint16 version = 0x0001;
    opaque transfer_id[32];
    opaque sender_device_id[32];
    opaque recipients<32..2^16-1>;          // DeviceIds
    opaque group_id<0..32>;                 // set for group transfers
    uint64 group_epoch;                     // 0 if not a group transfer
    uint64 created_at;
    uint64 expires_at;                      // default created_at + 7 days
    uint32 chunk_size;                      // 64 KiB .. 2 MiB in QS1 (QS-DOC-06 §2)
    Entry  entries<1..2^32-1>;              // ≤ 100 000 entries; encoded manifest ≤ 64 MiB (QS-DOC-06)
    opaque note<0..1024>;                   // optional message, UTF-8
} Manifest;

struct {
    uint32 entry_index;
    uint8  type;                            // 1 file, 2 directory
    opaque rel_path<1..4096>;               // '/'-separated, NFC, validated (§11.6)
    uint64 size;
    uint64 mtime;                           // informational
    uint32 chunk_count;
    opaque merkle_root[48];
    opaque sha384[48];                      // SHA-384 of the whole plaintext file
} Entry;

struct {
    Manifest manifest;
    uint16   sig_alg;
    opaque   signature<1..2^16-1>;          // Sign(isk_sender, SigInput("manifest", encode(manifest)))
} SignedManifest;

MH = H(encode(manifest))
```

**Merkle tree (per entry).** Built in the RFC 9162 style over **plaintext** chunk leaves:

```
leaf_i = H(0x00 ‖ u64(i) ‖ P_i)
node   = H(0x01 ‖ left ‖ right)            // RFC 9162 split rule for non-power-of-two counts
```

Leaves are over plaintext so the sender can compute them in a single hashing pre-pass (which also yields `sha384`) and encrypt on the fly while sending. The signature over the manifest gives every chunk **sender authenticity** even when the AEAD key is shared (group transfers, forwarding). `sha384` is the user-visible integrity identifier. It is **never** treated as proof of origin on its own. Proof of origin is the ML-DSA signature from a pinned key.

### 11.5 Delivery of TK

| Mode | How TK reaches a recipient |
|---|---|
| Pairwise | `TransferOffer { SignedManifest, TK }` on the control chain of the pairwise QSH session |
| Group-sealed (§12.4) | `TransferOffer { SignedManifest, GroupSealedKey }`, where `wrapped_TK = AEAD(WK, 0^96, TK, AAD = "qs1 tk wrap" ‖ group_id ‖ u64(epoch) ‖ transfer_id ‖ MH)` and `WK = HKDF-Expand-Label(GWK_e, "tk wrap", transfer_id, 32)`. Each WK encrypts exactly once (one random 256-bit `transfer_id` per TK), so a zero nonce is safe. `wrapped_TK` is computed once, stored, and re-sent as-is: it is never re-encrypted. |

### 11.6 Sending and receiving

**Sender:**
1. **Pre-pass:** for each file, compute leaves, the Merkle root and `sha384`, then build and sign the manifest. The UI shows "Preparing…".
2. Send `TransferOffer`. Wait for the recipient's `TransferAccept` (the receiving user approves, or chose earlier to save what this device sends without being asked: QS-DOC-06 §4.1).
3. Send `LeafHashes` for each entry, then the chunks, on the bulk chain. **TOCTOU guard:** while reading each chunk to encrypt it, recompute `leaf_i`. On a mismatch ("source file changed"), abort that entry.

**Receiver**, for each transfer:
1. Verify the manifest signature under the sender's **pinned** key, or the roster key for group transfers (§12). For a pairwise transfer, `sender_device_id` MUST be the authenticated peer of the session that delivered it. Check that this device is in `recipients`, that `expires_at` has not passed, and that the size limits and free disk space are sufficient.
2. **Path validation** for every `rel_path`: reject absolute paths, `..`, empty or `.` components, NUL and control characters, `\`, `:`, Windows reserved names (`CON`, `NUL`, `COM1`…), trailing dots or spaces, overlong components, and Unicode that is not NFC-normalised. Reject duplicate normalised paths (case-insensitive on macOS and Windows).
3. Receive `LeafHashes`, recompute the Merkle root, and compare it with `merkle_root` before accepting any chunk of that entry.
4. For each chunk: check the index range. If the chunk is already in the bitmap, it is a **duplicate**: drop it and count it. Otherwise decrypt with `CK[e,s]`, `nonce_i`, `AAD_i`. On failure, reject the chunk, and after 3 failures abort the transfer (`integrity failure`, security log). Check `H(0x00 ‖ u64(i) ‖ P_i) == leaf_i`. Write at offset `i × chunk_size` into a **quarantine** file (an app-private `.partial` directory on the destination volume, owner-only permissions). Set the bitmap bit.
5. Once all bits are set: stream-hash the quarantine file and compare with `sha384`. On a match, **atomically rename** into the destination (with collision-safe naming), apply the OS quarantine attribute (macOS `com.apple.quarantine`, Windows Mark-of-the-Web), and never set executable bits. Send `EntryComplete{ entry_index, sha384 }`.
6. The receiver never opens or executes received files on its own.

### 11.7 Resume and recovery

* The **sender** keeps the signed manifest, TK (encrypted under DSK) and per-recipient progress until every recipient completes, the transfer is cancelled, or `expires_at` passes. TK is then erased.
* The **receiver** keeps the manifest, TK (under DSK), leaf lists, bitmaps and quarantine files.
* **After a crash** the receiver re-verifies every chunk marked present against its leaf hash before trusting the bitmap, which defends against torn writes.
* **In a new session** the receiver sends `ResumeRequest{ transfer_id, per-entry run-length-encoded bitmaps }`, and the sender sends only the missing chunks. Pause, resume and cancel are control messages. Cancel erases TK and the quarantine files on both sides.

### 11.8 What detects what

| Manipulation | Detected by |
|---|---|
| Modified chunk | Session AEAD (L1) → chunk AEAD (L2) → leaf hash → whole-file SHA-384 |
| Reordered chunks | Index in nonce and AAD. Writes are positional, so order is harmless. L1 sequence numbers catch wire reordering. |
| Duplicated chunk | Bitmap (idempotent drop) |
| Deleted chunk / truncated file | `chunk_count` and `final` in AAD. Completion needs every bit. `sha384`. |
| Chunk spliced from another entry or transfer | `transfer_id`, `entry_index`, MH in AAD, and different keys |
| Swapped or edited manifest | ML-DSA signature. MH bound into every chunk. |
| Forged chunk by a co-recipient (group) | Leaf hash under the sender-signed Merkle root |
| Replayed old transfer | Fresh `transfer_id`/TK. Receiver keeps completed IDs until expiry and rejects repeats. |

---

## 12. Group key management (GKM)

> A two-party protocol does not automatically make a secure group protocol. This section adds what groups need: authenticated membership, agreement on that membership, forward secrecy at epoch granularity, and removal semantics.

### 12.1 Model (v1)

* A **group** has a 32-byte random `group_id`, a single **owner** device (the only device that may commit changes in v1), and a list of members.
* State advances in **epochs**. Each epoch has an admin-signed **roster commit** and a fresh 32-byte **epoch secret `ES_e`**.
* Target size: **≤ 32 devices**. Distribution cost is O(n) over pairwise QSH sessions.
* The owner must be **pairwise paired** with every member. Members do not need to be paired with each other: the signed roster gives each member the others' pinned keys for group purposes (verifying group manifests and epoch confirmations).

### 12.2 Roster commits

```
struct {
    opaque group_id[32];
    uint64 epoch;
    opaque prev_commit_hash[48];            // 0^48 at epoch 0
    opaque group_name<1..64>;
    Member members<1..2^16-1>;              // { device_id, sig_alg, sig_pk, role(owner|member) }
    uint8  reason;                          // create | add | remove | rotate | rename
    opaque committer_device_id[32];
    uint64 created_at;
} RosterCommit;

SignedRosterCommit = RosterCommit ‖ Sign(isk_owner, SigInput("roster commit", encode(RosterCommit)))
commit_hash        = H(encode(SignedRosterCommit))
```

Members accept commit `e+1` only if its signer is the owner listed in commit `e`, `prev_commit_hash` equals their stored hash for epoch `e`, and the epochs are consecutive. Ownership transfer is a commit whose `reason` and `members` name the new owner, and the current owner signs it.

### 12.3 Epoch secrets

```
ES_e          = random(32)                                              // generated by the owner per commit
GWK_e         = HKDF-Expand-Label(ES_e, "group wrap", group_id ‖ u64(e), 32)
GMK_e         = HKDF-Expand-Label(ES_e, "group meta", group_id ‖ u64(e), 32)   // group metadata (name, notes)
confirm_key_e = HKDF-Expand-Label(ES_e, "epoch confirm", commit_hash_e, 48)
EpochConfirm  = HMAC(confirm_key_e, commit_hash_e)
```

* **Distribution:** the owner sends `GroupEpoch{ SignedRosterCommit chain since the member's last epoch, ES_e }` to each member over that member's **pairwise QSH session**. ES never touches the server.
* **Confirmation:** each member replies `EpochConfirm`, which proves it holds the same secret for the same commit. Until a member confirms, the owner shows it as *pending*.
* **Offline members** get the epoch when they next connect to the owner. A non-owner member may forward a `GroupEpoch` only to a device listed in that epoch's signed roster with which it has a pairwise session. Forwarding never extends access, because the roster is owner-signed.

### 12.4 Group-sealed transfers

* The manifest carries `group_id`, `group_epoch = current e`, and `recipients` = the members of epoch `e`. It is signed by the **sender** (any member). TK is wrapped under `GWK_e` (§11.5).
* Recipients check: the sender is in roster `e`, the signature verifies under the **roster** key, and `group_epoch` is their current epoch. A grace window lets transfers started under `e−1` finish if they were begun ≤ 10 minutes before the switch.
* In v1, chunks still flow over pairwise QSH sessions from the sender to each recipient it is paired with. Group sealing is what will allow member-assisted forwarding (roadmap: v1.1) without new trust, because forwarders cannot alter the sender-signed Merkle root.

### 12.5 Rotation and removal

| Event | Action |
|---|---|
| Member **removed** (or revoked anywhere by the owner) | **Immediate** new epoch that excludes it. Pending group transfers to it are cancelled. New group transfers wait until the new epoch is distributed. |
| Member **added** | New epoch, so the newcomer cannot unwrap earlier TKs (backward secrecy) |
| Periodic | Every 30 days |
| Owner request / suspected compromise | New epoch |

Old epoch secrets are kept **7 days** (to finish in-flight transfers), then erased. After erasure a later compromise of a member device does not reveal TKs of transfers it has already deleted (forward secrecy at epoch granularity).

### 12.6 Consistency and fork detection

Every pairwise session between two devices that share a group exchanges `GroupHead{ group_id, epoch, commit_hash }`. Two different `commit_hash` values for the same epoch reveal an owner equivocation (or a bug). The group is then **frozen** (no transfers, no commits) and the user is alerted on every device that saw it.

### 12.7 Limitations (documented, accepted for v1)

* A removed device **keeps** everything it received or could decrypt while it was a member, including old epoch secrets until it deletes them. Nothing can recall data already shared.
* Only one owner may commit. If the owner device is lost, the group is frozen until it is recreated. This is simple and fork-free, but it is a single point of administration. Co-admins are a later feature.
* Distribution is O(n), and post-compromise healing is coarser than MLS. **MLS (RFC 9420) with PQ ciphersuites is the planned successor** once its PQ ciphersuites reach RFC and a vetted implementation exists.
* Group members learn the roster: device names and IDs.

---

## 13. Key management

### 13.1 Key inventory

| Key | Type | Created | Stored | Lifetime | Destroyed |
|---|---|---|---|---|---|
| `isk` identity signing key | ML-DSA-65/87 | First run | `identity.key`, AEAD under KWK | Until rotation or revocation | Crypto-erase on rotation or uninstall |
| `KWK` key-wrapping key | 256-bit | First run | OS keystore (or Argon2id from passphrase) | Install lifetime | Keystore delete on uninstall |
| `DSK` data storage key | 256-bit | First run | `dsk.key`, AEAD under KWK | Install lifetime (rotatable) | Uninstall / rotation |
| Ephemeral ML-KEM `dk`, X25519 private keys | ML-KEM / X25519 | Per handshake or rekey | Memory | < 1 handshake | Zeroised right after use |
| `HS`, `MS`, handshake secrets | 48 B | Per handshake | Memory | Handshake | Zeroised when app secrets exist |
| Chain secrets / keys / IVs | 48 B / 32 B / 12 B | Per session, update, rekey | Memory | ≤ 1 h / 16 GiB | Zeroised on update or close |
| `RC_n`, `EMS` | 48 B | Per session / rekey | Memory | Session | Zeroised on rekey or close |
| `K_sig_e` | 256-bit | Pairing, then each session | DB (under DSK) | Until next session | Previous epoch erased after first use of new |
| `PS`, `inv_prk` | 256-bit | Per invitation | Memory (and the QR on screen) | ≤ 10 min | On use, expiry or failure |
| `TK` | 256-bit | Per transfer | Memory + DB (under DSK) | Until completion, cancel or expiry (≤ 7 d) | Zeroised and row deleted |
| `CK[e,s]` | 256-bit | Derived on demand | Memory | Per chunk operation | Dropped |
| `ES_e` | 256-bit | Per group epoch (owner) | DB (under DSK) | Current epoch + 7 days | Erased after grace |
| Backup key `BK` | 256-bit | User-initiated | Not stored: from the recovery key or Argon2id | Backup lifetime | n/a |
| Log MAC key | 384-bit | Derived from DSK | Memory | Install | n/a |
| Release keys | SLH-DSA root, ML-DSA-87, Ed25519 | Offline ceremony | Offline HSM / air-gapped | Years | Per ceremony |

### 13.2 Generation

All keys come from the CSPRNG inside aws-lc (§2.4). Private keys are generated inside aws-lc key objects and serialised only for encrypted storage.

### 13.3 Storage, the passphrase fallback and erasure

* **OS keystore path (default):** `KWK` is the only secret handed to the OS keystore. That works around platform blob-size limits (Windows Credential Manager ≈ 2.5 KB) and keeps the format uniform across platforms.
* **Passphrase path** (no keystore available, mainly headless Linux): `KWK = HKDF-Expand-Label(HKDF-Extract(salt = s, IKM = Argon2id(passphrase, s, m = 256 MiB, t = 3, p = 4)), "kwk from passphrase", "", 32)`, with a 16-byte random salt `s`. Parameters are stored alongside and authenticated as AAD. The floor is RFC 9106's second recommended setting (64 MiB, t = 3, p = 4) for low-memory machines. A strength gate (zxcvbn score ≥ 3) is required, and a generated passphrase is offered.
* **Erasure:** secrets live in `zeroize`-on-drop wrappers or aws-lc objects. Secret types implement neither `Debug` nor `Display`. Core dumps are turned off at start-up on macOS, Linux and Android: the core-file limit is set to 0, soft and hard, and Linux and Android also mark the process not dumpable (`qs-core::disable_core_dumps`, QS-VR-009). Windows has no equivalent call in safe Rust; Windows Error Reporting writes local dumps only when configured to. **Not built:** locking long-lived secrets in memory (`mlock`), which would need `unsafe` code that the workspace forbids, or a dependency that wraps it (QS-VR-023). Residual risk (Rust copies, swap, hibernation) is documented in QS-DOC-02.

### 13.4 Identity rotation

```
struct {
    opaque           old_device_id[32];
    IdentityDocument new_identity;
    uint64           rotated_at;
    opaque           reason<0..256>;
} IdentityRotation;
// carried with two signatures:
//   Sign(isk_old, SigInput("identity rotation old", encode(rotation)))
//   Sign(isk_new, SigInput("identity rotation new", encode(rotation)))
```

It is sent over an established session authenticated with the **old** key. A peer accepts it only if the old key is pinned and not revoked and both signatures verify. The user is notified and the event is logged. A handshake that presents a different key **without** a valid rotation statement is a hard failure with a blocking warning (QS-DOC-02 §9 rule 4).

### 13.5 Revocation

* **Local revocation:** the trust record becomes a **tombstone** `{device_id, H(sig_pk), revoked_at, reason}`. Active sessions with that device close at once, its transfers are cancelled, and its `K_sig` is erased. In any group this device owns, the revoked device is removed and the epoch rotates. A tombstone is never cleared automatically. Re-adding the device requires a fresh pairing, preferably with a new identity key.
* **Propagation:**

```
RevocationNotice { revoked_device_id[32]; revoked_pk_hash[48]; uint64 revoked_at; uint8 reason; issuer_device_id[32]; }
  signed: Sign(isk_issuer, SigInput("revocation", encode(notice)))
```

  It is sent to every trusted peer. If the issuer is marked `same_owner`, the notice is applied automatically and the user is notified. Otherwise the user is asked. A device may also publish a **self-retirement** notice (on uninstall), which peers apply automatically: lowering trust never needs extra proof.
* **Effect (G-10):** the handshake rejects any tombstoned DeviceId or key hash (§7.4). This takes effect without any server involvement.

### 13.6 Backup and recovery

* **Default: no identity backup.** A lost device is handled by pairing a new device from any remaining trusted device and revoking the lost one.
* **Optional encrypted backup** contains the trust records, groups the device owns (including the current `ES`) and settings. It never contains TKs, session state or `K_sig`. It is encrypted with `BK`, derived from a generated **24-word (256-bit) recovery key** (recommended) or an Argon2id passphrase as in §13.3. The header (format version, KDF parameters, salt) is AAD.
* **Seamless identity restore (opt-in, recovery-key only):** the backup also holds `isk`. On restore the app immediately generates a new identity, sends an `IdentityRotation` signed by the old key, and destroys the old key. Peers see "Device X rotated its key". Trade-off: anyone holding both the backup file and the recovery key can impersonate the device until peers revoke it. That is why this option is off by default.

---

## 14. Local data protection and logging

* **Database:** SQLite. Columns containing names, paths, manifests, keys and fingerprints are encrypted with AES-256-GCM under `K_tbl = HKDF-Expand-Label(HKDF-Extract(0^48, DSK), "db table", table_name, 32)` (§2.3), using random 96-bit nonces and `AAD = table ‖ row_id ‖ column`. The number of encryptions per key is counted, and `DSK` rotates before 2^30. (SQLCipher is the alternative under review, §18 Q7.)
* **Security log:** append-only. Each entry is chained with `tag_n = HMAC(K_log, tag_{n−1} ‖ entry_n)`, where `K_log = HKDF-Expand-Label(HKDF-Extract(0^48, DSK), "log mac", "", 48)`. That makes tampering *evident*, though it cannot stop a fully compromised endpoint. Logged: pairing, approval and rejection, revocation, rotation, policy changes, handshake and integrity failures (with reason codes), and group events.
  - **As implemented.** `security.log` holds `magic ‖ file_id[16] ‖ u64 first_seq ‖ prev_tag[48] ‖ header_mac[48]`, then records `u32 len ‖ seal(entry ‖ tag_n)`, where `entry = u64 seq ‖ u64 time_ms ‖ u16 len ‖ message` and `tag_0 = 0^48`. Records are encrypted under `K_file = HKDF-Expand-Label(PRK_DSK, "log file", file_id, 32)` (AES-256-GCM, random nonce, `AAD = "qs1 security log" ‖ 0x00 ‖ file_id ‖ u64 seq`), so the log is unreadable without the DSK, like the tables. `header_mac = HMAC(K_log, "header" ‖ magic ‖ file_id ‖ first_seq ‖ prev_tag)` stops entries being cut from the start of a file. A file is rotated at 1 MiB: the new one continues the chain (`prev_tag`, `first_seq`) and one previous file is kept.
  - After the file is synced (every 5 seconds while it changes, and on shutdown), the last `(seq, tag_n)` is written to `security.head`, a table file under `K_tbl("security log head")` with AAD domain `qs1 security log head`, so entries cut from the end before that point show. On unlock the whole log is verified; if anything fails, the files are renamed `*.damaged`, a new chain starts after every sequence number seen, and its first entry records what was found. The desktop app re-checks the log on request (Activity).
  - At most 30 entries a minute are written; the rest are counted and recorded as one summary entry, so a flood of refused connections cannot fill the disk. Messages are cut at 2000 bytes.
  - Not detected: a rollback of all the log files and the head together to an earlier state, changes made while the app is unlocked by malware running as the user, and entries removed from the end after the last sync. Events before unlock (failed passphrase attempts) are not logged: the log key needs the DSK.
* **Stage 3 stand-in.** Until the SQLite store exists (Stage 5), the trust records and tombstones are one sealed file: `trust.db = struct { uint16 version = 1; uint64 seal_count; opaque sealed<28..2^32-1>; }`, sealed under `K_tbl("trust")` with `AAD = "qs1 trust store" ‖ 0x00 ‖ device_id ‖ version ‖ seal_count`. `seal_count` counts uses of the key for the 2^30 limit. It does **not** stop rollback: someone who can write the profile directory can restore an older `trust.db`, for example one from before a revocation (open item, §18 Q11).
  - The trust store's plaintext may end with the user's own names for paired devices: `struct { opaque device_id[32]; opaque label<1..64>; } labels<1..2^24-1>`, UTF-8, trimmed, without control characters, only for paired devices and each at most once. The list is left out when no device has a name, so stores without names keep their earlier encoding. Revoking a device drops its name.
  - After the names, it may end with the paired devices whose transfers are saved without asking (QS-DOC-06 §4.1): `opaque device_id[32] auto_accept<32..2^24-1>`, only paired devices and each at most once. When this list is there but no device has a name, the list of names is written empty in front of it. It is left out when no device is chosen, so other stores keep their earlier encoding. A version from before this list refuses a store that has one: turn the choice off for every device before going back to such a version. Revoking a device drops its choice.
  - The transfer history is a second file of the same layout, `history.db`, sealed under `K_tbl("history")` with AAD domain `qs1 history`. It holds the 500 most recent finished transfers: device, file names, sizes, note, outcome, and for received files their saved paths and SHA-384 hashes. It never holds file contents or keys. The two keys differ, so one file cannot be swapped for the other. The same rollback limit applies.
  - Unfinished transfers (§11.7) are a third file of the same layout, `pending.db`, sealed under `K_tbl("pending")` with AAD domain `qs1 pending transfers`. It is the only file that holds transfer keys (TK). Per paired device it keeps the signed manifests, TKs, the sender's source paths and leaves, the receiver's destination, leaves, chunk bitmaps and saved paths, and recent outcomes (completed, declined, cancelled) until their `expires_at`, so a replayed offer is still answered "done". It is rewritten at most every 10 seconds while transfers change, and on shutdown. Offers awaiting the user's decision are not kept. A rolled-back `pending.db` can at worst resume a transfer that already finished or was cancelled; the receiver still verifies every chunk and file, and an old offer for a finished transfer is answered from the kept outcomes while they last.
* **Never logged, at any level:** plaintext content, keys, secrets, PS or invitation payloads, passphrases, recovery words, full file paths (default level shows file names only, and only in the transfer history). CI runs canary tests that plant known values and fail the build if any leak:
  - `qs-core` `planted_secrets_never_reach_logs_events_or_the_data_folders` runs a full pair-and-send between two devices. Neither passphrase, the invitation, the file's contents nor its source folder may appear in any event, the activity log or anything the app gives its window. The activity log may not name the file or the destination folder either. None of these, nor a wrong passphrase tried afterwards, may be stored in the clear in either data folder. The delivered file is scanned too, as a check that the scan finds what it looks for.
  - `qs-identity` `no_secret_is_stored_in_the_clear` decrypts a real installation in the test and checks that no file holds the passphrase, the KWK, the identity seed or the DSK in the clear, and that a wrong passphrase is not echoed in the error.
  - The desktop IPC test checks every reply and error of every command it calls for either passphrase.
  - Panic messages are not scanned. Instead, `unwrap`, `expect` and `panic!` are denied outside tests (clippy), and secret types implement neither `Debug` nor `Display`.
* **UI boundary:** IPC commands return only display data (names, sizes, progress, fingerprint digits, session IDs). No command can return key material. The only secret that crosses IPC is the pairing invitation (§5.1): it goes out as a QR image to display, or comes in as a pasted link, because showing it is its purpose. It is single-use and expires in 10 minutes. Camera-based QR scanning is decoded in the Rust core.

---

## 15. Release signing and updates

```
ReleaseKeyCert { ml_dsa87_pk; uint64 valid_from; uint64 valid_to; uint32 serial; }
  signed by SLH-DSA release root (offline; public key embedded in the app)
ReleaseManifest { version; uint64 build_number; artifacts<…> = { platform, filename, size, sha384 }; min_supported_version; }
  signed by ML-DSA-87 release key: SigInput("release manifest", …)
Tauri updater: Ed25519 (minisign) signature per artifact
```

**Install rule:** the update is accepted only if the SLH-DSA → ML-DSA-87 chain verifies, the manifest signature verifies, `build_number` is greater than the installed one (anti-rollback), the artifact's SHA-384 matches, **and** the Tauri Ed25519 signature verifies. OS code signing (Apple, Authenticode) is a separate platform requirement and is not part of this trust decision (QS-DOC-01 §6.2).

---

## 16. Security properties

| Property | Status | Conditions / notes |
|---|---|---|
| Confidentiality of content and metadata in transit, against classical and quantum adversaries (incl. HNDL) | **Claimed** | AA-1, AA-2. Ephemeral ML-KEM in every session and rekey. |
| Integrity: modification, reordering, duplication, truncation, splicing detected | **Claimed** | §8, §11.8 |
| Mutual PQ authentication of paired devices | **Claimed** | ML-DSA EUF-CMA. Pairing performed per §5 (AA-7). |
| Replay protection | **Claimed** | §6, §7, §8, §11.8 |
| Downgrade resistance | **Claimed** | Pinned suites, no negotiation, signed transcript |
| Forward secrecy against later identity-key compromise, including against quantum adversaries | **Claimed as a design property, pending formal verification** | Requires ML-KEM IND-CCA2 and **reliable erasure** of ephemeral and chain secrets. Transfers: TK erased after completion. Groups: epoch granularity, after the 7-day grace. |
| Post-compromise healing | **Partial** | Only after session-state compromise, and only against an attacker who is passive at the next PQ rekey. Not after identity-key theft (needs revocation). |
| Session isolation | **Claimed** | Labelled, per-purpose derivation |
| Initiator identity hiding from passive observers | **Claimed** | Responder identity is visible to active probes that pass signaling authentication |
| Server and relay learn no content or keys | **Claimed** | §6, §3 |
| Metadata privacy against the server | **Not claimed** | QS-DOC-02 §8 |
| Deniability | **Not provided** | Signed transcripts and manifests |
| Anonymity | **Not provided** | |
| "Quantum-proof", "unbreakable" | **Never claimed** | |
| Formal post-quantum security proof of the composed protocol | **Not claimed** | A symbolic Tamarin model (`formal/qsh.spthy`) verifies injective agreement and hybrid key secrecy for session mode and invitation pairing, and agreement and key secrecy for pairing by address (§18). Symbolic means idealised primitives: it is not a computational proof. External review before release. |

**Note 1 (hybrid vs PQ-only).** The Standard (hybrid) profile stays confidential if *either* ML-KEM or X25519 holds (X25519 only until a CRQC exists). The PQ-only profile relies on ML-KEM alone. Its benefit is compliance with environments that disallow classical algorithms (NIST IR 8547 after 2035), not more strength. The policy order in §2.2 reflects administrative strictness.

---

## 17. Versioning and crypto-agility

* `version` (`0x0001`) changes only with incompatible changes to message formats or the key schedule. A device never falls back to an older version.
* New algorithms (for example HQC as an alternative KEM, or a composite signature) arrive as **new suite or SigAlg IDs**, pinned per pair through the authenticated `SuitePolicyUpdate` flow. They never arrive through runtime negotiation.
* Every label carries the `qs1` prefix. A future `qs2` uses disjoint labels, so keys cannot cross versions.

---

## 18. Formal analysis plan and open questions for reviewers

**Formal analysis (before Stage 8 sign-off):**
1. **Tamarin** model of QSH in `session` and both pairing modes, with KEM and signature as abstract primitives and dynamic compromise of identity keys, ephemerals and session state. Properties: secrecy of chain keys; injective agreement on (identities, suite, mode, transcript); forward secrecy; KCI; UKS; suite agreement (no downgrade); PCS across the rekey with a passive adversary; invitation single-use.
2. **ProVerif or Tamarin** model of signaling envelope replay protection and of group commit/epoch distribution (membership agreement, removal secrecy).
3. A written reduction sketch for the hybrid IKM (concatenation into `HKDF-Extract`, transcript-bound), referencing the TLS hybrid-design analysis. **External cryptographer review** of 1–3.

**Status after Stage 3** (`formal/README.md` has every lemma and its result). Item 1 is partly done. For `session` mode and `pairing_invite`, Tamarin 1.12.0 verifies: injective agreement in both directions on channel binding, ClientHello (with suite and mode) and ServerHello, and for the responder also the application key; secrecy of the session key if *either* ML-KEM or X25519 holds (the other may be fully broken), with forward secrecy and KCI resistance for identity keys; the joiner's agreement with the device that the QR code names; the inviter's agreement with the device that scanned the invitation, unless the invitation secret leaked; and pairing-key secrecy. The initiator's agreement is on the transcript only, because R's signature cannot name an initiator whose identity it has not yet seen (identity hiding, §7.4). Pairing by address (added 2026-12-10, `pairing_manual`): with the fingerprint comparison modelled as an authentic channel, each side agrees with the device whose fingerprint its user compared, and the pairing key stays secret; with the comparison removed, Tamarin finds a man-in-the-middle against both sides. Still to model: KeyUpdate and rekey (PCS), identity hiding (needs a diff model), multi-suite negotiation, session-state compromise.

**Open questions to resolve at the review gate:**

| # | Question | Current position |
|---|---|---|
| Q1 | Is double encryption (L1 session + L2 chunk) justified? | Yes: L2 is needed for resume across sessions, at-rest spools, group sealing and future forwarding. AES-GCM with AES-NI makes the cost negligible. |
| Q2 | Should identities be composite (ML-DSA + Ed25519)? | No for v1 (§2.2 rationale). Revisit if ML-DSA cryptanalysis advances. |
| Q3 | Transcript-bound concatenation vs X-Wing for hybrid | Concatenation (TLS approach) for the interactive handshake. X-Wing for any future non-interactive mode. |
| Q4 | Fingerprint length for manual mode (40 digits per device) | Keep. QR remains the recommended path. |
| Q5 | Own GKM vs MLS now | Own GKM for v1 (≤ 32 devices, single owner). MLS later. |
| Q6 | Plaintext-leaf Merkle commitments: does exposing leaf hashes to recipients leak anything a recipient doesn't already have? | Recipients get the full plaintext anyway, so no. Leaves are never visible to servers. |
| Q7 | App-level column encryption vs SQLCipher | App-level (single crypto provider). Decide in the Stage 3 spike. |
| Q8 | Seamless identity restore via backup: keep as opt-in? | Opt-in, recovery-key only, off by default |
| Q9 | SLH-DSA verifier implementation for release signing | Use aws-lc-rs if it offers SLH-DSA by Stage 9, else RustCrypto `slh-dsa` (verify-only) after review |
| Q10 | Chunk size default (1 MiB) vs 256 KiB | 1 MiB (throughput). Resume granularity is acceptable. |
| Q11 | Rollback of local trust state (found in Stage 3): a sealed `trust.db` cannot prove it is the latest, so restoring an old copy can undo a revocation | Keep a monotonic counter in the OS keystore next to the KWK, checked on unlock. Decide with the Stage 5 database. |

---

## Appendix A: label registry

All HKDF labels are prefixed `"qs1 "` on the wire (§2.3). Adding a label requires an update to this table.

| HKDF label | Secret | Purpose |
|---|---|---|
| `derived` | ES, HS | Key schedule chaining |
| `i hs traffic`, `r hs traffic` | HS | Handshake chains |
| `finished` | i_hs, r_hs | Finished MAC keys |
| `i ctl traffic`, `r ctl traffic`, `i bulk traffic`, `r bulk traffic` | MS, RS | Application chains |
| `exp master` | MS, RS | Exporter master |
| `rekey chain` | MS, RS | PQ rekey chaining value |
| `session id` | EMS | UI session identifier |
| `signaling key` | EMS | K_sig refresh, pairing output |
| `sig dir` | K_sig | Directional signaling keys |
| `lan tag`, `node mailbox`, `node token`, `line key` | HKDF-Extract("", K_dir) | Presence tags (QS-DOC-05 §5), mailboxes at a coordination node (QS-DOC-05 §9), identities of lines (QS-DOC-05 §12) |
| `key`, `iv` | any chain secret | AEAD key and IV |
| `traffic upd` | chain secret | Symmetric ratchet |
| `invite mailbox`, `invite signaling`, `invite line key`, `pair proof` | inv_prk | Invitation pairing |
| `chunk key` | PRK_T | Chunk AEAD keys |
| `tk wrap` | GWK_e | Group-sealed TK |
| `group wrap`, `group meta`, `epoch confirm` | ES_e | Group keys |
| `db table`, `log mac`, `log file` | DSK | Local storage, security log (§14) |
| `kwk from passphrase`, `backup key` | Argon2id output | Password-derived keys |

| Signature label | Signer | Signed object |
|---|---|---|
| `hs responder` / `hs initiator` | Device identity | Handshake transcript |
| `manifest` | Sender | Transfer manifest |
| `roster commit` | Group owner | Roster commit |
| `revocation` | Issuer | Revocation notice |
| `identity rotation old` / `identity rotation new` | Old / new identity | Rotation statement |
| `release manifest` | ML-DSA-87 release key | Release manifest |
| `release key cert` | SLH-DSA root | Release key certificate |

| Hash / AAD domain string | Use |
|---|---|
| `qs1 device id`, `qs1 fingerprint` | Identity derivations (§4.1) |
| `qs1 chunk` | Chunk AAD (§11.3) |
| `qs1 tk wrap` | TK wrap AAD (§11.5) |
| `qs1 identity file`, `qs1 dsk file` | KWK-sealed key file AAD (§4.4) |
| `qs1 trust store` | Stage 3 trust file AAD (§14) |
| `qs1 history` | Transfer history file AAD (§14) |
| `qs1 pending transfers` | Unfinished-transfers file AAD (§14) |
| `qs1 security log`, `qs1 security log head` | Security log records and head (§14) |
| `qs1 demo tcp transport` | Channel binding of the developer CLI's plain-TCP transport. Not used by the product. |
| `EXPORTER-QuantumShield-v1` | QUIC/TLS exporter label (§3) |
| `EXPORTER-line-binding` | TLS exporter label that binds the first messages on a line to its connection (QS-DOC-05 §12.3) |
