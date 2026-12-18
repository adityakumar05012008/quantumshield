# QuantumShield: Network Protocol Specification

| | |
|---|---|
| Document | QS-DOC-05 (required document #5) |
| Status | **Draft v0.3, "Stage 4-lite" and private network stages N1 and N2.** Implemented in `crates/qs-net`, `crates/qs-core` and `crates/qs-node`. Not externally reviewed. |
| Date | 2026-12-18 (v0.1: 2026-12-10). v0.2 adds IPv6, parallel connection attempts, the path and round-trip time, and connection migration. v0.3 adds the coordination node (§9). |
| Depends on | QS-DOC-03 §3 (layers), §5 (pairing), §6 (signaling security), §7–§10 (QSH), QS-DOC-06 (transfers) |

> This document fixes how two QuantumShield devices find each other and connect **directly**, over IPv6 or IPv4: on the same local network, at any address one of them can reach, or on different networks through a coordination node that passes sealed signals between them (§9). It covers the transport (L0), the connection layout around QSH, the signaling envelope, LAN presence and the coordination node. **It does not yet cover** full ICE/NAT traversal or TURN relays (QS-DOC-04 Stage 4, private network stage N3): devices behind networks that block direct connections cannot connect yet (§10).

---

## 1. Overview

```mermaid
sequenceDiagram
  autonumber
  participant I as Initiator (QUIC client)
  participant R as Responder (QUIC server)
  Note over I,R: LAN presence (§5) or the pairing connection told I where R listens, and R's certificate fingerprint
  I->>R: QUIC handshake, TLS 1.3, X25519MLKEM768, R's ephemeral certificate pinned
  Note over I,R: CB = TLS-Exporter("EXPORTER-QuantumShield-v1", "", 48)
  I->>R: stream 0: "QS1C" ‖ purpose ‖ [SignalEnvelope{DirectConnect{CB}} under K_dir(I→R)]
  I->>R: stream 4: "QS1B"
  Note over R: open the envelope with each paired device's key: names I; check CB, time, counter
  I->>R: QSH on stream 0 (DOC-03 §7), with expected_peer = I
  R->>I: QSH
  Note over I,R: session: control on stream 0, bulk on stream 4 (DOC-03 §8, DOC-06)
```

Every security claim rests on QSH (L1), as QS-DOC-03 §3 says: QSH authenticates both devices with their pinned ML-DSA identities and binds itself to this QUIC connection through `CB`. The QUIC/TLS layer adds confidentiality of metadata inside QUIC, resistance to off-path injection, and a post-quantum key exchange for that metadata.

## 2. Transport (L0)

| Item | Value |
|---|---|
| Protocol | QUIC v1 (RFC 9000) via quinn 0.11. One UDP socket per device for both roles: it listens, and every connection the device opens leaves from it. |
| Socket | **Dual-stack**: `[::]` with `IPV6_V6ONLY` off, so one socket serves IPv6 and IPv4. IPv4 peers reach it as IPv4-mapped addresses (`::ffff:a.b.c.d`), which QuantumShield turns back into IPv4 wherever it shows, stores or compares an address. A system without IPv6 gets an IPv4 socket on `0.0.0.0`. |
| Port | UDP **47801** by default; if it is taken, a random port on the same kind of socket |
| TLS | 1.3 only, rustls 0.23 with the aws-lc-rs provider |
| Key exchange | **X25519MLKEM768 only**: codepoint 0x11EC of RFC 10024, a hybrid in the sense of RFC 9954. Both ends are QuantumShield, so there is no classical group to fall back to. RFC 10024 does not forbid a fallback; refusing one is QuantumShield's own rule (ADR-0004, N8). Tests assert the negotiated group, and that a peer offering only X25519 is refused (§8). Devices authenticate each other with ML-DSA in QSH, not at this layer. |
| ALPN | `qs1` |
| Server certificate | Self-signed ECDSA P-256, generated at every start, never stored. SNI is `quantumshield.invalid` and is not checked. |
| Certificate pinning | The client pins `SHA-384(certificate DER)` when it knows it: from an invitation (§6) or a presence beacon (§5). With no known fingerprint (for example, an address entered by hand), any certificate is accepted at L0 and QSH's channel binding carries the security. |
| Client certificate | None. QSH authenticates the initiator. |
| Idle timeout / keep-alive | 30 s / 5 s |
| Flow control | 16 MiB per stream, 32 MiB per connection; at most 2 bidirectional streams, no unidirectional streams |
| Resumption / 0-RTT | None. The server sends no session tickets and keeps no session cache, the client never resumes, and TLS early data is off, so every connection runs a full handshake and the pin is checked every time. Nothing can be replayed as 0-RTT data. |
| Waiting connections | At most 256 not yet decided on, with 64 KiB of buffered packets each and 4 MiB in total (§2.1). |
| Migration | QUIC connection migration (RFC 9000 §9), quinn's default. If the device that opened a connection moves to another address or port, the other device validates the new path and follows it. QUIC does not let the other side move (§10). |

### 2.1 Admission (resource limits before any handshake)

Every incoming connection is decided on before its TLS handshake starts, from its source address alone (`qs-net::admission`, configurable in `qs_core::Config::admission`):

| Limit | Default | Over it |
|---|---|---|
| Connections handled at once | 128 | Retry if the address is unproven, otherwise refuse |
| At once from one IP address | 8 | Retry if unproven, otherwise refuse |
| New connections per address | burst 20, then 60 a minute | Retry if unproven, otherwise refuse |
| Unproven addresses | always (from 0 active) | Stateless Retry (RFC 9000 §8.1.2) before any other decision |

* A refusal is a QUIC `CONNECTION_REFUSED` sent without any handshake work. A Retry costs one small packet and no state.
* Every address is proven by Retry before it gets a slot or uses any of its allowance, so a forged source address cannot take a real device's slots or allowance. This costs a new connection one extra round trip. Until 2026-12-11 the Retry was asked only above 16 active connections, which let forged packets hold a device's 8 slots (QS-VR-024).
* QUIC's anti-amplification limit (at most three times the bytes received before the address is validated, RFC 9000 §8) is enforced by quinn.
* The rate table holds at most 4096 addresses. When it is full it is swept for idle entries at most every 100 ms, so new addresses cannot make every decision a sweep (QS-VR-024).
* Refusals are summed up in the security log at most once a minute, never one entry each.
* Tested with a bounded local flood: 64 simultaneous connections from one address against limits of 4 per address. 4 were admitted and the rest were turned away within 25 ms. The device then paired and transferred normally (`a_connection_flood_from_one_address_is_capped_and_the_device_keeps_working`).
* Load tests run in every CI run (`crates/qs-core/tests/load.rs`): a flood of discovery beacons, a sustained connection flood, and connections from many addresses at once, against a real device on loopback. Results: [load test record](test-reports/load-tests.md).
* **Not covered:** an attacker who saturates your network link, or many real addresses each staying under the per-address limit, can still make connections fail. A peer-to-peer app cannot prevent that by itself.

**Channel binding.** `CB = TLS-Exporter("EXPORTER-QuantumShield-v1", "", 48)` is QSH transcript element 0 on both sides (DOC-03 §3). An attacker who terminates QUIC towards each side has two different TLS sessions and therefore two different `CB` values, so the QSH transcripts differ and the handshake fails.

## 3. Connection layout

The client opens both bidirectional streams and writes a short preamble on each before anything else:

```text
stream 0 (control): "QS1C" ‖ uint8 purpose ‖ [uint16 length ‖ SignalEnvelope]  then QSH (DOC-03 §7)
stream 4 (bulk):    "QS1B"                                                  then the QSH bulk chain
purpose: 1 = session (with envelope), 2 = pairing_invite, 3 = pairing_manual
```

The server waits at most 10 s for both preambles. The envelope is at most 1024 bytes. Anything else closes the connection with `PROTOCOL`.

### 3.1 Close codes (QUIC application error codes)

| Code | Name | Meaning |
|---|---|---|
| 0x00 | `NORMAL` | QSH closed in an orderly way first (DOC-03 §8.4). |
| 0x51 | `UNKNOWN_PEER` | The session envelope did not open under any paired device's key. |
| 0x52 | `DUPLICATE` | A session with this device is already up (§3.3). |
| 0x53 | `NOT_ACCEPTING` | No live invitation, pairing by address not open, or shutting down. |
| 0x54 | `PROTOCOL` | Wrong preamble or stream layout. |
| 0x55 | `QSH_FAILED` | QSH failed or a fatal record-layer error. The reason goes to the local security log, not on the wire. |
| 0x56 | `SUPERSEDED` | Another attempt to reach the same device completed first (§3.6). Not a failure: neither side logs it. |

### 3.2 Session purpose

QSH's responder must know which paired device is connecting before the handshake starts (`expected_peer`, DOC-03 §6): a ConnectOffer authenticated with that device's signaling key names it. On a direct connection the ConnectOffer is the preamble envelope:

* **Initiator.** Seals `SignalPlaintext{ sender = I, counter, timestamp, DirectConnect{ CB } }` under `K_dir(I→R)`, derived from the pair's current `K_sig`. The envelope's tag is the first mailbox R gave during pairing (it is AAD only).
* **Responder.** For each paired, non-revoked device D and each of D's keys (current `K_sig`, then `K_sig_prev` if kept), it tries to open the envelope under `K_dir(D→R)`. It accepts the first that opens **and** has `sender = D`, `DirectConnect.CB = CB` of this connection (constant-time compare), a timestamp within ±5 minutes, and a counter not seen before (a 64-message window per sender, apart from that sender's beacons, §4). Otherwise it closes with `UNKNOWN_PEER` and logs a security event.
  - The `CB` check means a recorded envelope is useless on any other connection.
  - Trial decryption costs at most two AEAD attempts per paired device.
* **Key epochs.** After every successful QSH session both sides move to `K_sig_{e+1}` from the session's EMS (DOC-03 §6) and keep the previous key. A responder that opens an envelope under the *current* key erases the previous one. An initiator whose envelope is refused with `UNKNOWN_PEER` retries once with its previous key. That covers one side having moved to the next epoch while the other crashed first.
* QSH then runs in `session` mode with `expected_peer = D`, which checks D's pinned identity and suite (DOC-03 §7.4).

### 3.3 One session per pair

If two connections between the same pair complete QSH at the same time, both sides keep the one whose **initiator has the lower device ID** and close the other with `DUPLICATE`. A new connection from the same initiator replaces the old one (the old one is presumed dead, for example after the peer restarted). The transfer engine moves to the surviving session. QS-DOC-06's resume rules re-send whatever was in flight.

### 3.4 Pairing purpose

`pairing_invite` runs QSH in `pairing_invite` mode against the inviter's live invitation (DOC-03 §5.1: 10 minutes, single use, burned after 3 failures). At most one pairing attempt runs at a time. The decision exchange follows (DOC-03 §5.3). Each user sees the other device's name and fingerprint and must approve; nothing is stored unless both approve. A 5-minute limit applies to the decision.

`pairing_manual` (DOC-03 §5.2) runs QSH in `pairing_manual` mode, with no PairProof. The responder accepts it only while its user has opened pairing by address: 10 minutes, one attempt at a time, closed by a pairing or by 3 attempts that do not pair; otherwise it closes with `NOT_ACCEPTING`. The initiator connects to an address its user typed, without a certificate pin. The decision exchange is the same, and both devices mark the confirmation as manual: the user must confirm comparing every group of digits, and `fingerprints_compared` must be set for an approval to count. Trust records store `pairing_method = manual`.

### 3.5 Session lifecycle

| Rule | Value (DOC-03) |
|---|---|
| Idle close (no application records) | 10 minutes (§8.4) |
| Maximum session age | 24 hours (§8.4) |
| PQ rekey | every 30 minutes, started by the initiator; retried when `RekeyNotReady` (§9) |
| KeyUpdate on both sending chains | every 50 minutes (inside the 1-hour limit of §8.3; record and byte limits trigger it automatically) |
| Send queue | the engine is polled only while less than 8 MiB is queued for the network; reading never waits for writing |

### 3.6 Reaching a device

A paired device may be known at several addresses: from the invitation or the pairing connection, from its beacons (each address they arrive from), from where its sessions came from, and from the user. Each newly learned address goes first; at most 8 are kept.

* **Order.** The addresses are tried in turn, IPv6 first, the families taking turns (RFC 8305 §4), the most recently learned first within each family. A link-local IPv6 address without a zone (from an invitation, §6) is tried once on each of this device's LAN interfaces. An IPv4-only socket skips IPv6 addresses. At most 8 attempts.
* **Pace.** Each attempt starts 250 ms after the previous one, or as soon as the previous one fails (RFC 8305 §5). Earlier attempts keep running.
* **First to finish wins.** An attempt is ready when QUIC is up and QSH has reached the initiator's last flight. The initiator holds that flight back. The responder completes QSH only when the flight arrives, so only the winning attempt sends it, and the responder never completes a session the initiator then drops. The others are closed with `SUPERSEDED` (0x56): at once if they are connected, or as soon as they connect. A responder whose QSH ends with `SUPERSEDED` closes quietly.
* **Envelopes.** The attempts' envelopes can arrive in any order: a slow route can deliver an earlier envelope after a later one. Their counters come from one block (8 addresses × at most 2 keys, §3.2), which the responder's 64-message replay window accepts in any order (§4).
* **Refusals.** With the certificate pinned, `UNKNOWN_PEER` from one attempt ends them all: the device itself says it does not know this one. Without a pin, that address may now belong to another device, so the other addresses are still tried.
* **Pairing.** Joining by invitation tries the invitation's addresses in the same way, with QUIC only; pairing runs on the first connection that comes up.
* **Learning.** The address each session runs over, on either side, is remembered first. If it changes during the session (migration, §2), the new address is remembered too.

### 3.7 Path and round-trip time

For each connected device the service reports the path, `direct_ipv6` or `direct_ipv4` (from the session's current remote address; an IPv4-mapped address counts as IPv4), and QUIC's smoothed round-trip time (`quinn::Connection::rtt()`, RFC 9002 §5.3) in milliseconds, to 0.1 ms. The desktop app shows them in the device list, for example "Direct · IPv6 · 3.2 ms", and the CLI's `peers` prints them. There are no relayed paths yet (§10).

## 4. Signaling envelope

QS-DOC-03 §6, with one clarification:

```text
K_dir(X→Y) = HKDF-Expand-Label(HKDF-Extract(salt = "", IKM = K_sig_e), "sig dir", X.device_id ‖ Y.device_id, 32)

struct { opaque tag[32]; opaque nonce[12]; opaque ciphertext<17..2^16-1>; } SignalEnvelope;
    ciphertext = AES-256-GCM(K_dir, nonce, SignalPlaintext, AAD = tag); nonce random
struct { opaque sender_device_id[32]; uint64 counter; uint64 timestamp_ms;
         uint8 body_type; opaque body<0..2^16-1>; } SignalPlaintext;
body_type 0x10 Presence { uint16 port; opaque cert_fp[48]; }
body_type 0x11 DirectConnect { opaque channel_binding[48]; }
body_type 0x12 Candidates { opaque cert_fp[48]; uint8 flags; uint8 count; Address addrs[count]; }   (§9.4)
struct { uint8 family; opaque ip[4 or 16]; uint16 port; } Address;   family 4 or 6, no zone
```

* **Clarification.** DOC-03 §6 writes `HKDF-Expand-Label(K_sig_e, …)`. `K_sig` is 32 bytes and HKDF-SHA-384 expects a 48-byte PRK, so the implementation runs HKDF-Extract with an empty salt first (RFC 5869 §3.3).
* `tag` is DOC-03's `recipient_mailbox`: opaque routing data, authenticated as AAD.
* **Counter.** `max(previous + 1, now_ms × 1024)`. It increases strictly per sender across restarts without storage, as long as the clock does not jump back by more than the time since the last message.
* **Counter blocks.** Messages that can arrive in any order take their counters from one block of consecutive values, reserved at once: the copies of one beacon (§5) and the envelopes of one round of connection attempts (§3.6). Counters read from the clock a millisecond apart are 1024 apart, outside a 64-message window.
* **Replay windows.** A receiver keeps three 64-message windows per sender: one for beacons, one for session envelopes and one for envelopes through the coordination node (§9). A beacon sealed after an envelope can arrive before it, and in a shared window would push the envelope out.

## 5. LAN presence

Every 3 seconds each device sends, for each paired device and each of the pair's keys (current, and previous if kept), a beacon to each of:

* **239.255.81.49:47802**, organization-local IPv4 multicast, TTL 1;
* **[ff12::5131]:47802**, a transient link-local IPv6 multicast group, hop limit 1, once on each LAN interface (up, not loopback, not a point-to-point tunnel). The device joins the group on the same interfaces and checks them every round;
* any unicast addresses in `Config::presence_unicast` (used by tests).

Each copy is sealed on its own, with its own counter from one block (§4). A receiver drops an envelope it has seen, so copies that shared one envelope would tell it only the first address they reached it at.

```text
"QS1P" ‖ SignalEnvelope{ tag = lan_tag(K_dir(me→peer), minute), Presence{ port, cert_fp } }
lan_tag(K, m) = HKDF-Expand-Label(HKDF-Extract("", K), "lan tag", uint64 m, 32),   m = ⌊unix_ms / 60000⌋
```

* **Receiving.** A device computes the tags it expects: each paired device, each of its keys, minutes m−1, m and m+1. It opens only envelopes with a matching tag. It then checks `sender`, the timestamp and the beacons' replay window (§4).
* **Effect.** A valid beacon records the peer's address (the datagram's source IP and the announced port; a link-local IPv6 source keeps its zone, the interface it arrived on) and certificate fingerprint, and marks the peer online for 10 seconds. If the transfer engine has something for that peer, a session starts.
* **What observers learn.** A device on the same network sees random-looking 32-byte tags that change every minute, from which IP addresses, at a fixed interval. It can count how many pairings a device has (beacons per interval) and see that QuantumShield is in use. It cannot tell which devices are paired with which, or link tags across minutes, without `K_sig`.
* **Permissions.** On macOS 15 and later, sending multicast needs the user's "Local Network" permission. Without it, sends fail with `EHOSTUNREACH` and the app logs how to grant it. Without presence, a device can still connect to the address learned while pairing, or to an address entered by hand.

## 6. Invitations

The invitation's `server_url` (DOC-03 §5.1, at most 255 bytes) carries the inviter's direct addresses and certificate fingerprint:

```text
quic://<address>[,<address>…]/<SHA-384 of the inviter's certificate, 96 hex digits>
address = <ipv4>:<port> | [<ipv6>]:<port>        (at most 4; the whole server_url at most 255 bytes)
```

The invitation is secret and travels out of band, so the joiner pins the inviter's certificate from the first packet. The addresses take turns by family, IPv6 first:

* **IPv6.** The global or unique local address the system would send from (source address selection, RFC 6724), on an interface that leads to the local network: not loopback, not a VPN tunnel. Where the system uses temporary addresses (RFC 8981), that is the current temporary one, so an invitation does not carry a long-lived address of the device; on the macOS test machine it was. Then one link-local address (`fe80::/64`) **without its zone**: an interface index means nothing on another device. The joiner tries it on each of its own LAN interfaces (§3.6).
* **IPv4.** Private addresses (RFC 1918) first, then link-local ones (169.254/16) on interfaces that are up.

Addresses that do not fit in 255 bytes are left out, in order; four IPv6 addresses of the longest form do not all fit. A parser accepts only lists that fit, so what it reads re-encodes to the same text.

## 7. Security considerations

* **Unauthenticated work before QSH.**
  - A stranger who can reach the port can make a device run a QUIC/TLS handshake (one hybrid key exchange) and, for `session`, up to 2 AEAD trial decryptions per paired device. How many at once, and how often, is bounded by admission (§2.1).
  - QSH's expensive work (ML-KEM, ML-DSA) starts only after the envelope opened, so only paired devices can trigger it.
  - `pairing_invite` reaches QSH only while an invitation is open. An attacker without the invitation fails at `PairProof` and burns the invitation after 3 attempts (DOC-03 §5.1).
* **Replay.**
  - Envelopes are bound to their connection (`CB`), time-limited and counter-checked.
  - Presence beacons can be replayed within the window only to repeat a true statement (where the peer was), and the counter window rejects exact duplicates.
  - Beacons and session envelopes have separate windows, and messages that may arrive out of order take counters from one block (§4), so reordering does not turn a genuine message into a refusal.
* **Parallel attempts.** One connection attempt opens up to 8 QUIC connections to the same device, each with its own envelope, and keeps one. The responder's admission limits (§2.1) apply to each. Only the winner sends QSH's last flight, so at most one session results. A dropped attempt leaves the responder an unfinished QSH that ends at `SUPERSEDED` or at the handshake timeout.
* **Addresses.** Invitations and beacons now include IPv6 addresses. A global IPv6 address can say more about a device than a private IPv4 address, which is why the temporary address is used where the system has one. Invitations stay secret; beacons stay on the local link.
* **Downgrade.** The transport offers no classical key exchange. QSH has its own downgrade protection (DOC-03 §7).
* **Revocation.** A revoked device's keys are no longer tried (§3.2), so its connections end at `UNKNOWN_PEER` and it is told nothing more. Its node mailboxes are no longer claimed and it is sent no candidates (§9).
* **The coordination node** sees addresses and timing, not identities or contents, and cannot make a device connect to the wrong device. While a node is in use, connections from internet addresses are accepted only after a signal (F9). See §9.5 and §9.6.

## 8. Implementation status and tests

`crates/qs-net` (transport, envelope, presence) and `crates/qs-core` (identification, sessions, pairing, presence, the transfer engine per peer).

The test record is `docs/test-reports/stage4-network.md`. Tests cover:
- exporter equality and per-connection uniqueness;
- certificate-pin failure and foreign preambles;
- envelope tampering, direction and replay;
- two and three real services on loopback (pairing, transfers both ways, refusal of an unpaired and a revoked device, and a restart).

Stage N1 (2026-12-18) added tests for:
- the key exchange: X25519MLKEM768 (0x11EC) is negotiated, and a client or a server offering only X25519 is refused, in memory and over a real QUIC connection (TLS alert 40, `handshake_failure`);
- IPv6: pairing and a transfer over `[::1]`, with the path and round-trip time reported; a dual-stack socket serving IPv4 and IPv6 and naming IPv4 peers as IPv4;
- parallel attempts: a silent address does not hold up a working one; with a slow route and a quick one, one session results and the responder raises no alarm, although the envelopes arrive out of order and the slow attempt is dropped half-way through QSH;
- migration: a transfer carries on when the sending device moves to a new socket mid-transfer;
- presence over IPv6 multicast and to a dual-stack socket, with one envelope per copy;
- IPv6 addresses in invitations.

All of these ran on one machine, over loopback. Not yet tested: two real machines, an IPv6-only network with NAT64, and moving between Wi-Fi and wired during a transfer.

Stage N2 (2026-12-18) added tests for:
- the node protocol: frames, envelope sizes and node addresses (`crates/qs-net`), and a real node on loopback (`crates/qs-node/tests/node.rs`): delivery, envelopes waiting for a claim, token binding and the latest holder, release when a connection closes, every limit, the queue time limit, protocol errors, the certificate pin and ALPN, and the observed address after the device moves to a new socket;
- the node key file: encrypted, owner-only, never overwritten, refused with a wrong passphrase, a changed byte or weak parameters;
- two devices that know no address of each other after a restart, with LAN discovery off, finding each other through a real node and sending files both ways (`crates/qs-core/tests/node.rs`);
- a dishonest node that drops posts, injects random and altered envelopes, reports another device's address as each device's own, and delivers everything again after a device stopped: no session forms with the wrong device (the device at the false address is one both trust), nothing forged is accepted, a replay does not show a stopped device as online, and once the node is honest again the transfer completes;
- the node setting: sealed on disk (`network.db`), kept across restarts, set from the CLI (`qs node`).

These also ran on one machine. Not yet tested: a node on a public server, devices on two real networks, and NATs.

## 9. Coordination node (private network stage N2)

A coordination node lets paired devices on different networks find each other. It passes sealed signaling envelopes (§4) between them and tells each device the address it sees it at. It never carries files and holds no device keys: it cannot open, change or forge the envelopes. Anyone can run one (`qs-node`, `crates/qs-node`; see `docs/node-guide.md`). Devices that should reach each other set the same node.

### 9.1 Node address and key

```text
qsnode://HOST:PORT/FINGERPRINT
```

HOST is a DNS name or an IP address (IPv6 in brackets); PORT is usually 47810; FINGERPRINT is the SHA-384 of the node's TLS certificate, 96 hex digits. The device pins it: a node with another certificate is refused. The node keeps its certificate and key in an encrypted key file (Argon2id from a passphrase, then AES-256-GCM, the header authenticated; owner-only, never overwritten), so its address stays the same across restarts.

### 9.2 Transport and frames

QUIC as in §2, ALPN `qs1-node`, X25519MLKEM768 only, one bidirectional stream. The device connects from its own QUIC socket, the one it listens on, so the node sees the address and port that devices on other networks would reach it at, if its NAT keeps one mapping for all destinations (RFC 4787 §4.1). The device tries the node's IPv4 addresses first: over IPv4 the node sees the NAT's public address, which the device cannot learn otherwise; its global IPv6 address it knows from its interfaces.

```text
struct { uint8 type; uint16 length; opaque body[length]; } Frame;
```

| Type | Direction | Body |
|---|---|---|
| 0x01 Hello | device → node | `uint8 version` (1) |
| 0x02 Claim | device → node | `opaque mailbox[32]; opaque token[32]` |
| 0x03 Release | device → node | `opaque mailbox[32]` |
| 0x04 Post | device → node | a `SignalEnvelope` (§4), 63 to 1024 bytes; its tag is the mailbox |
| 0x81 Welcome | node → device | `uint8 version; Address observed` |
| 0x82 Deliver | node → device | a `SignalEnvelope` |
| 0x83 Claimed | node → device | `opaque mailbox[32]; uint8 status` (0 ok, 1 taken, 2 limit) |
| 0x84 Observed | node → device | `Address observed`, when it changes (a NAT rebinding, a new network) |

Anything else, an unknown version, or a Hello not within 10 s closes the connection.

### 9.3 Mailboxes

```text
mailbox(X→Y) = HKDF-Expand-Label(HKDF-Extract("", K_dir(X→Y)), "node mailbox", "", 32)
token(X→Y)   = HKDF-Expand-Label(HKDF-Extract("", K_dir(X→Y)), "node token",   "", 32)
```

* Y claims `mailbox(X→Y)` for every paired device X, under the current K_sig and the previous one while it is kept; X posts to it. Only X and Y can compute either value.
* The node stores SHA-384(token). The first claim binds the mailbox to the token. A claim with the same token takes over delivery (the latest holder receives: a device that reconnected); one with another token is refused (`taken`). Posting needs no token. Envelopes for a mailbox nobody holds wait up to 2 minutes.
* Mailboxes change whenever K_sig advances, after each session (QS-DOC-03 §6), which limits how long the node can link a pair's traffic by its mailbox.
* **Change from QS-DOC-03 §6, for review.** DOC-03 gives each device random mailbox IDs, exchanged at pairing. Derived mailboxes need no exchange, so devices paired before the node existed can use it, and they rotate with K_sig. The random IDs stored in trust records are not used.

### 9.4 Candidates, and a signal before every session

```text
body_type 0x12 Candidates { opaque cert_fp[48]; uint8 flags; uint8 count; Address addrs[count]; }
flags: bit 0 = connect (the sender is connecting now: connect back); other bits ignored
```

`count` is 1 to 8; no address may be unspecified, multicast or broadcast, or have port 0.

* **Announcements.** Every 8 seconds, while connected to the node, a device posts each paired device its candidates: the address the node sees first, then its own addresses ("Reachable at", without link-local ones).
* **Signal before every session (F9).** Before each connection attempt (§3.6) the device posts the device it connects to its candidates with `connect` set, at most once every 3 seconds per device. The other device then expects that address (§9.5) and connects back at the same time. Both sides sending first gets through many NATs ("simultaneous open"); the duplicate is resolved as in §3.3. A device connecting back sends no signal of its own.
* **Receiving.** The envelope is opened with the key of the mailbox it came to; the sender, the time (±5 minutes) and the node replay window (§4) are checked. Then, as for a LAN beacon (§5): the addresses are learned, the sender's first choice first; the certificate fingerprint is pinned; the device shows as online; and it is connected to if something waits for it or `connect` is set.

### 9.5 Admission from the internet (F9)

While a node is set and switched on, a connection from an internet address is accepted before any handshake only if a paired device announced that IP address in the last 2 minutes (§9.4), or a paired device was reached there before. Anything else is dropped without an answer. Loopback, private (RFC 1918), shared (100.64.0.0/10: carrier-grade NAT, Tailscale), link-local and IPv6 unique local addresses are not internet addresses and are never filtered. Without a node nothing changes.

So a device that does not use the same node cannot reach this one from the internet. Pairing over the internet is not possible while a node is in use; pair on one network (or over a VPN) first.

### 9.6 What the node sees and can do

* **Sees:** the addresses of the devices that connect to it and when, how many mailboxes each claims, and the size and timing of envelopes. From these it may guess which devices belong together. It does not see device IDs, names, keys or files.
* **Can:** drop, delay, reorder or replay envelopes; refuse service; report a false observed address.
* **Cannot:** read or forge envelopes (AES-256-GCM under keys only the pair has); connect a device to the wrong device (the certificate pin and QSH authenticate the device at the other end); make a device accept a session it would not accept otherwise.
* **A false observed address** makes the paired devices try an address the node chose: a few QUIC Initial packets of 1200 bytes per attempt, paced by the usual backoff (§3.6). Tested (§8).
* **Replay after a restart.** Replay windows are kept in memory. After a device restarts, a node can deliver an envelope from the last 5 minutes once more: it only repeats where the sender was.
* **Logs.** `qs-node` prints counts every 10 minutes. It logs no addresses, mailboxes or envelopes.

### 9.7 Node limits (defaults)

| Limit | Default |
|---|---|
| Connections: all, per IP address | 4096; 32 |
| New connections per IP address | 20 in a burst, 60 a minute; every unvalidated address must complete a QUIC Retry first (§2.1) |
| Mailboxes: per connection, in all | 256; 100 000 |
| Waiting envelopes: per mailbox, in all | 16 (the oldest goes first); 32 MiB |
| How long an envelope waits for a claim | 2 minutes |
| How long a mailbox stays bound to its token after its last claim | 24 hours |
| Posts per connection | 20 a second, 100 in a burst; more closes the connection |
| Idle connection | closed after 60 s (devices send keep-alives) |

## 10. Not yet implemented (QS-DOC-04 Stage 4)

| Item | Status |
|---|---|
| Rendezvous/signaling server (mailboxes) | **Implemented** as the coordination node (§9), over QUIC rather than WSS. Tested on loopback only; to be useful it needs a machine with a public address (the owner's, or a rented server). |
| ICE (NAT traversal) and TURN relay | Not started (stage N3). Through a node, devices try each other's addresses at the same time (§9.4), which gets through many NATs but not all: networks that change the port for each destination (symmetric NAT) or block unsolicited traffic stop it, and there is no relay yet. Without a node, devices must be on the same network or one must be reachable at a routable address (for example over a VPN). |
| Joining a network from an invitation | Not yet: the node address is entered on each device. Pairing through the node (DOC-03 `inv_mailbox`) is not implemented, so pairing still needs one network or a VPN. |
| IPv6 | **Implemented** (stage N1): dual-stack socket, invitations, presence, parallel attempts, path shown. Tested on loopback only (§8). On an IPv6-only network IPv4 addresses cannot be reached: QuantumShield does not form NAT64 addresses (RFC 6052) from them. Devices on such a network should reach each other over IPv6; not tested. |
| L0 mutual authentication (client certificate fingerprints in ConnectOffer) | Not yet: the client is authenticated by the envelope and QSH, not at L0. |
| Manual (fingerprint) pairing over the network | Implemented by address on a local network. The lookup code (DOC-03 §5.2) waits for the rendezvous server. |
| Connection migration on network change | The device that opened a session can move: the other device follows it (tested on loopback by moving to a new socket mid-transfer, §8). QUIC does not let the other side, the QUIC server, move: its session ends (within the 30 s idle timeout) and is opened again at a known or newly announced address. QuantumShield does not move its socket by itself when the network changes; with a socket bound to `[::]`, the system picks the new source address. Moving between Wi-Fi and wired has not been tested on hardware. |
