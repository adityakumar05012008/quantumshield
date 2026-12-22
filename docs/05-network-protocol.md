# QuantumShield: Network Protocol Specification

| | |
|---|---|
| Document | QS-DOC-05 (required document #5) |
| Status | **Draft v0.6, "Stage 4-lite", private network stages N1, N2 and N3, Tailscale support, and lines over the internet.** Implemented in `crates/qs-net`, `crates/qs-core`, `crates/qs-line` and `crates/qs-node`. Not externally reviewed. |
| Date | 2026-12-22 (v0.1: 2026-12-10). v0.2 adds IPv6, parallel connection attempts, the path and round-trip time, and connection migration. v0.3 adds the coordination node (§9). v0.4 adds the NAT check, candidate pairs, the node's relay and strict mode (§11); ADR-0005 (Proposed) compares this relay with TURN and iroh. v0.5 (2026-12-21) keeps known addresses across restarts (§3.6), lists a Tailscale address (§6) and sends beacons directly to paired devices' Tailscale addresses (§5). v0.6 (2026-12-22) adds lines: paired devices on different networks find each other through public relay servers, with nothing to set up (§12, ADR-0006). |
| Depends on | QS-DOC-03 §3 (layers), §5 (pairing), §6 (signaling security), §7–§10 (QSH), QS-DOC-06 (transfers) |

> This document fixes how two QuantumShield devices find each other and connect, over IPv6 or IPv4: directly on the same local network; at any address one of them can reach (including over a mesh VPN such as Tailscale, §5); or on different networks, by themselves over a **line** (§12), or through a coordination node of the user's own that passes sealed signals between them (§9). When no direct path works, the session's QUIC packets go through a relay, which cannot read them (§11, §12). It covers the transport (L0), the connection layout around QSH, the signaling envelope, LAN presence, the coordination node and its relay, and lines. **It does not cover** ICE as specified in RFC 8445, or TURN (§10). What has been tried on real networks, and what has not, is in §8.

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

If two connections between the same pair complete QSH at the same time, both sides keep the same one and close the other with `DUPLICATE`:
* a new connection from the same initiator replaces the old one (the old one is presumed dead, for example after the peer restarted);
* otherwise the one on the better path is kept: a **direct** connection first, then one over a line (§12), then one through a node's relay (§11.3);
* otherwise the one whose **initiator has the lower device ID** is kept.

The transfer engine moves to the surviving session. QS-DOC-06's resume rules re-send whatever was in flight.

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

* **Order.** The addresses are tried in turn, IPv6 first, the families taking turns (RFC 8305 §4), the most recently learned first within each family. A link-local IPv6 address without a zone (from an invitation, §6) is tried once on each of this device's LAN interfaces. An IPv4-only socket skips IPv6 addresses. At most 8 attempts. Through a coordination node, the address where a session last worked goes first, an address the node sees for a device behind a NAT that maps each destination separately goes last, and the relay may be added as one more attempt (§11.2). A line to the device (§12), if there is one, is always one more attempt.
* **Pace.** Each attempt starts 250 ms after the previous one, or as soon as the previous one fails (RFC 8305 §5). Earlier attempts keep running.
* **First to finish wins.** An attempt is ready when QUIC is up and QSH has reached the initiator's last flight. The initiator holds that flight back. The responder completes QSH only when the flight arrives, so only the winning attempt sends it, and the responder never completes a session the initiator then drops. The others are closed with `SUPERSEDED` (0x56): at once if they are connected, or as soon as they connect. A responder whose QSH ends with `SUPERSEDED` closes quietly.
* **Envelopes.** The attempts' envelopes can arrive in any order: a slow route can deliver an earlier envelope after a later one. Their counters come from one block (every path of the round and one that may join it, × at most 2 keys, §3.2), which the responder's 64-message replay window accepts in any order (§4).
* **A line that comes up joins.** Since 2026-12-22, a line to the device that comes up while a round is running is tried at once, as one more attempt of that round. A device that was just switched on is so reached without waiting for old addresses to time out.
* **Refusals.** With the certificate pinned, `UNKNOWN_PEER` from one attempt ends them all: the device itself says it does not know this one. Without a pin, that address may now belong to another device, so the other addresses are still tried.
* **Pairing.** Joining by invitation tries the invitation's addresses in the same way, with QUIC only, and from 1 s later the invitation's line (§12.4); pairing runs on the first connection that comes up.
* **Learning.** The address each session runs over, on either side, is remembered first. If it changes during the session (migration, §2), the new address is remembered too.
* **Kept across restarts.** Since 2026-12-21 the known addresses of each paired device are saved, newest first, in `network.db`, the file the node setting is in, sealed like every other table file of the install. They are written within 5 s of a change of what is known (a new order alone is no change, so that addresses taking turns in front do not mean a write every few seconds), and when the service stops (order included), and read back when it starts. Kept in one form: IPv6 without zone or flow label, IPv4-mapped addresses as IPv4, only addresses a device could listen at, never a relay path, at most 8 per device. Over a mesh VPN such as Tailscale (§5), or after **Set address**, no LAN beacon may ever say where a device is; before this, a restart forgot it.
* **When.** A device connects to a paired device when it has something new for it (for example a transfer queued while the device was away), when that device signals that it is connecting (`connect`, §9.4), when a transfer to it was cut off (Resuming, below), or when the user asks. Offers still waiting for the other user's answer are sent again only on a session that starts for another reason, or 60 s after the last session ended. One round of attempts runs at a time per device.
* **Backoff.** After a round fails, the device waits 5 s, then 10 s, 20 s, 40 s, and then 60 s between rounds until a session starts. These are the earliest times; background checks run every 5 s. The wait ends early when something suggests the device can be reached now: a new address, certificate or relay slot, a `connect` signal, a change the user makes, or the device heard from again (a beacon, §5, or an announcement through the node, §9.4) after at least 20 s without hearing from it. If a round is running when such a reason comes, one more round follows at once if it fails. Each reason ends one wait.
* **Resuming.** If a session ends while this device is sending a file over it, and the session lasted at least 10 s, the device starts a new round 1 s later; after that the backoff applies. So a transfer cut off by an outage resumes within seconds of the path coming back if the path is back when the session ends, or once the other device is heard from again; otherwise it resumes at the next round. A session that ends sooner falls under the 60 s rule, so a path that carries QSH and then fails cannot make two devices reconnect in a loop. Only the sender reconnects. Two limits remain:
  - Without beacons or a node, nothing tells the sender that the path is back. After a long outage the next round can be up to a minute away.
  - The other device may still hold the old session when the new one arrives: its idle timer restarts with its keep-alives, so its session can end up to about 5 s later. If the sender opened the old session, the new one replaces it (§3.3). If not, and the old one is kept, the new session ends at once and the sender waits 60 s.

### 3.7 Path and round-trip time

For each connected device the service reports the path, `direct_ipv6`, `direct_ipv4`, `public_relay` or `relayed` (from the session's current remote address; an IPv4-mapped address counts as IPv4, and a relay channel's virtual address, §11.3, as relayed; for a session over a line, §12, from where the line runs at that moment: directly to an address, or through a public relay), and QUIC's smoothed round-trip time (`quinn::Connection::rtt()`, RFC 9002 §5.3) in milliseconds, to 0.1 ms. A relayed session shows no address. The desktop app shows them in the device list, for example "Direct · IPv6 · 3.2 ms" or "Through the node's relay (still end-to-end encrypted) · 48 ms", or "Through a public relay, which is slow (still end-to-end encrypted) · 310 ms", and the CLI's `peers` prints them.

While a device is online but no session can start, the service says why if the path policy or the node is the reason (`PeerInfo.blocked`, §11.5).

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
body_type 0x13 Paths { … }                                                                          (§11.2)
body_type 0x14 Line { opaque link_binding[48]; opaque cert_fp[48]; }                                (§12.3)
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
* any unicast addresses in `Config::presence_unicast` (used by tests);
* **directly, to the paired device's Tailscale addresses**, while this device is in a tailnet and has no session with that device: its known addresses (§3.6) in the shared address space `100.64.0.0/10` (RFC 6598), at most 2, newest first, at port 47802. Tailscale numbers each device of a tailnet in that range and carries packets between them over any network, so these copies reach a paired device wherever it is, and multicast cannot cross it. "In a tailnet" means that this device has an address in `100.64.0.0/10` on Tailscale's interface: one that also has an address in Tailscale's IPv6 prefix `fd7a:115c:a1e0::/48`, or whose name contains "tailscale" (Linux, Windows). Otherwise none are sent: a phone on mobile data often has an address in the same range from its carrier's NAT, and there such a copy could reach a stranger. Sent from the IPv4 socket, so the receiver learns the sender's Tailscale address from where the copy came from.

Each copy is sealed on its own, with its own counter from one block (§4). A receiver drops an envelope it has seen, so copies that shared one envelope would tell it only the first address they reached it at.

```text
"QS1P" ‖ SignalEnvelope{ tag = lan_tag(K_dir(me→peer), minute), Presence{ port, cert_fp } }
lan_tag(K, m) = HKDF-Expand-Label(HKDF-Extract("", K), "lan tag", uint64 m, 32),   m = ⌊unix_ms / 60000⌋
```

* **Receiving.** A device computes the tags it expects: each paired device, each of its keys, minutes m−1, m and m+1. It opens only envelopes with a matching tag. It then checks `sender`, the timestamp and the beacons' replay window (§4).
* **Effect.** A valid beacon records the peer's address (the datagram's source IP and the announced port; a link-local IPv6 source keeps its zone, the interface it arrived on) and certificate fingerprint, and marks the peer online for 10 seconds. If the transfer engine has something for that peer, a session starts.
* **What observers learn.** A device on the same network sees random-looking 32-byte tags that change every minute, from which IP addresses, at a fixed interval. It can count how many pairings a device has (beacons per interval) and see that QuantumShield is in use. It cannot tell which devices are paired with which, or link tags across minutes, without `K_sig`. Direct copies over Tailscale travel inside Tailscale's own encryption (WireGuard); Tailscale's relays (DERP), when they carry them, see only that encrypted traffic, and the other devices of the tailnet see only copies sent to them.
* **Permissions.** On macOS 15 and later, sending multicast needs the user's "Local Network" permission. Without it, sends fail with `EHOSTUNREACH` and the app logs how to grant it. Without presence, a device can still connect to the address learned while pairing, or to an address entered by hand.

## 6. Invitations

The invitation's `server_url` (DOC-03 §5.1, at most 255 bytes) carries the inviter's direct addresses and certificate fingerprint:

```text
quic://[<address>[,<address>…]]/<SHA-384 of the inviter's certificate, 96 hex digits>
address = <ipv4>:<port> | [<ipv6>]:<port>        (at most 4; the whole server_url at most 255 bytes)
```

Since 2026-12-22 there may be no address (`quic:///<fingerprint>`), for a device that has none to give: the invitation's line (§12.4) is then the only way to it. Versions before that refuse such an invitation as malformed.

The invitation is secret and travels out of band, so the joiner pins the inviter's certificate from the first packet. The addresses take turns by family, IPv6 first:

* **IPv6.** The global or unique local address the system would send from (source address selection, RFC 6724), on an interface that leads to the local network: not loopback, not a VPN tunnel. Where the system uses temporary addresses (RFC 8981), that is the current temporary one, so an invitation does not carry a long-lived address of the device; on the macOS test machine it was. Then one link-local address (`fe80::/64`) **without its zone**: an interface index means nothing on another device. The joiner tries it on each of its own LAN interfaces (§3.6).
* **IPv4.** The address the system would send from first; then the device's Tailscale address (in `100.64.0.0/10` on Tailscale's interface, §5), since 2026-12-21, so that a second local network cannot crowd it out; then private addresses (RFC 1918), then link-local ones (169.254/16) on interfaces that are up. A carrier's address in `100.64.0.0/10` is left out: nothing outside the carrier's network can reach it. The "Reachable at" list shows the same addresses.

Addresses that do not fit in 255 bytes are left out, in order; four IPv6 addresses of the longest form do not all fit. A parser accepts only lists that fit, so what it reads re-encodes to the same text.

## 7. Security considerations

* **Unauthenticated work before QSH.**
  - A stranger who can reach the port can make a device run a QUIC/TLS handshake (one hybrid key exchange) and, for `session`, up to 2 AEAD trial decryptions per paired device. How many at once, and how often, is bounded by admission (§2.1). The ends of lines have a bound of their own (§12.6).
  - QSH's expensive work (ML-KEM, ML-DSA) starts only after the envelope opened, so only paired devices can trigger it.
  - `pairing_invite` reaches QSH only while an invitation is open. An attacker without the invitation fails at `PairProof` and burns the invitation after 3 attempts (DOC-03 §5.1).
* **Replay.**
  - Envelopes are bound to their connection (`CB`), time-limited and counter-checked.
  - Presence beacons can be replayed within the window only to repeat a true statement (where the peer was), and the counter window rejects exact duplicates.
  - Beacons and session envelopes have separate windows, and messages that may arrive out of order take counters from one block (§4), so reordering does not turn a genuine message into a refusal.
* **Parallel attempts.** One connection attempt opens up to 8 QUIC connections to the same device, each with its own envelope, and keeps one. The responder's admission limits (§2.1) apply to each. Only the winner sends QSH's last flight, so at most one session results. A dropped attempt leaves the responder an unfinished QSH that ends at `SUPERSEDED` or at the handshake timeout.
* **Retries.** Rounds of attempts to one device run one at a time, at most 8 connections each, and back off to once a minute (§3.6). A wait ends early only for one of the reasons in §3.6, and each reason ends one wait:
  - Messages from the paired device (beacons, node announcements) end a wait only when they bring something new, such as a new address, or after 20 s without one. They are authenticated and replay-checked (§4). A node or a host on the LAN can delay, drop or re-send them from another address, but cannot make more of them than the device sends (a beacon every 3 s, an announcement every 8 s).
  - A transfer cut off on a session that lasted at least 10 s adds one round, 1 s after the session ended.

  The responder's admission limits (§2.1) still apply to every connection.
* **Addresses.** Invitations and beacons now include IPv6 addresses. A global IPv6 address can say more about a device than a private IPv4 address, which is why the temporary address is used where the system has one. Invitations stay secret; beacons stay on the local link, except the direct copies to a paired device's Tailscale addresses (§5), which go only from inside a tailnet.
* **Addresses at rest.** Where paired devices were last seen is kept on disk (§3.6), sealed with the install's table key like the trust store, so it is as readable as the list of paired devices itself: not without the passphrase (or the key held by the OS keychain). A changed or damaged file, or one from a newer version, is refused when the service starts, which then starts without the node setting and the addresses, logs why, and leaves the file as it is until the user changes a network setting.
* **Mesh VPNs.** Over Tailscale the devices' QUIC, TLS with X25519MLKEM768, the certificate pin, the envelopes and QSH run exactly as on a LAN, inside Tailscale's WireGuard tunnel. Tailscale's coordination server and relays are a third party the user chooses: they learn which of the user's devices talk and when, not what is sent. They cannot pair a device of their own (pairing needs the invitation or the comparison on both screens) or open a session as a paired device (that needs its keys). Addresses in `100.64.0.0/10` count as private, not internet, for admission (§9.5).
* **Downgrade.** The transport offers no classical key exchange. QSH has its own downgrade protection (DOC-03 §7).
* **Revocation.** A revoked device's keys are no longer tried (§3.2), so its connections end at `UNKNOWN_PEER` and it is told nothing more. Its node mailboxes are no longer claimed and it is sent no candidates (§9).
* **The coordination node** sees addresses and timing, not identities or contents, and cannot make a device connect to the wrong device. While a node is in use, connections from internet addresses are accepted only after a signal (F9). See §9.5 and §9.6.
* **The relay** (§11.3) carries the devices' own QUIC packets: TLS with X25519MLKEM768, the certificate pin, the envelope bound to the connection and QSH run end to end through it, exactly as on a direct path. The node cannot read or change what it carries, only drop, delay or count it. A connection that arrives through the relay passes the same admission, envelope check and QSH as any other, and can only start a session, never a pairing. Anyone who can reach the node can use its relay within its limits (§11.4, QS-VR-026).
* **Lines** (§12) carry the devices' own QUIC packets in the same way, through relay servers that a third party runs, or directly. What those servers see and can do is in §12.7. Only a device that knows the pair's signaling key, or the open invitation, gets as far as a connection attempt over a line; the same admission, envelope check and QSH follow. The library that makes the lines (iroh) takes in packets from anyone before that, on UDP ports of its own (QS-VR-031).
* **Strict mode** (§11.5) keeps every session on a direct path. Under both policies file data travels only inside QSH sessions.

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
- two devices restarted on new ports, with LAN discovery off, so that no address either knows of the other works (since 2026-12-21 each keeps the other's old one, §3.6), finding each other through a real node and sending files both ways (`crates/qs-core/tests/node.rs`);
- a dishonest node that drops posts, injects random and altered envelopes, reports another device's address as each device's own, and delivers everything again after a device stopped: no session forms with the wrong device (the device at the false address is one both trust), nothing forged is accepted, a replay does not show a stopped device as online, and once the node is honest again the transfer completes;
- the node setting: sealed on disk (`network.db`), kept across restarts, set from the CLI (`qs node`).

These also ran on one machine. Not yet tested: a node on a public server, devices on two real networks, and NATs.

Stage N3 (2026-12-18) added tests for:
- the frames of node protocol version 2, the Paths body and the relay frames, including refusals of every malformed form (`crates/qs-net`); fuzz targets for the relay frames, the version 2 node frames, the Paths body and `network.db` version 2 (`crates/qs-fuzz`);
- a real node on loopback (`crates/qs-node/tests/node.rs`): the probe port sees the same socket at the same address; version 1 devices keep working with mailboxes only; the relay carries packets between two devices, renumbering channels; slots are bound to their token; every relay limit; a relay stream must start with `Start`;
- devices behind simulated NATs on loopback (`crates/qs-core/tests/nat.rs`), with a socket that maps and filters as RFC 4787 describes. Each case sends 256 KiB one way and 64 KiB back, and checks the path on both sides:

  | Device A | Device B | Path |
  |---|---|---|
  | port-restricted cone (endpoint-independent mapping, address- and port-dependent filtering) | port-restricted cone | direct |
  | full cone (endpoint-independent mapping and filtering) | symmetric (address- and port-dependent mapping and filtering) | direct |
  | port-restricted cone | symmetric | relayed |
  | symmetric | symmetric | relayed |

  In every case, the NAT check (§11.1) reports each device's mapping correctly; no packet on either device's network or through the relay contains the files' bytes in the clear; every relayed packet is a QUIC packet; and nothing goes through the relay on a direct path;
- strict mode, with symmetric NATs on both sides: nothing goes through the relay, the transfer waits and the device says why; once the relay is allowed the transfer completes through it; strict mode switched on during a relayed session ends it at once, and nothing more goes through the relay;
- strict mode when the direct path is cut during a 64 MiB transfer: the transfer pauses, nothing goes through the relay while it waits, and it completes once the path is back (the session ends at QUIC's 30 s idle timeout; since 2026-12-19 the transfer resumes within seconds of the path coming back, §3.6);
- the structure of the code (`crates/qs-core/tests/structure.rs`, a source scan). The transfer engine and the crates it links have no network access, and only `qs-core` uses the engine. In the device's code, the engine's output is taken in one place, and each kind goes into the session's sealing. Only three files open or write network streams. A second path fails the test.

All on one machine, over loopback, with simulated NATs. Not yet tested: real NATs, carrier-grade NAT on mobile data, a phone hotspot, networks that block UDP, a node on a public server, and throughput through a real relay.

Reconnect timing (2026-12-19) added tests for:
- the backoff (5 s, 10 s, 20 s, 40 s, then once a minute), the end of the wait when a device is heard from after 20 s out of sight (once per return), and the end of the wait for a transfer that was cut off (unit tests in `crates/qs-core`);
- a 64 MiB transfer whose receiver's network is cut until the sender's session ends: the transfer resumes within seconds, over one new session that replaces the receiver's old one;
- the same with LAN discovery on, while the receiver stays unreachable: the sender's attempts come 1 s after the session ended and then 5 s and 10 s apart after each 5 s attempt, no more; once the receiver's beacons arrive again, the transfer resumes within seconds instead of waiting out the backoff;
- the strict-mode cut test above, which now waits at most 10 s for the transfer to resume.

On one machine, over loopback.

Tailscale support (2026-12-21) added tests for:
- addresses: which IPv4 addresses are listed and in what order, with a Tailscale address kept within an invitation's four and a carrier's left out (unit tests in `crates/qs-core`);
- `network.db` version 3: the known addresses round trip in one form, versions 1 and 2 still read, and every malformed form is refused (unit tests; the fuzz target's seed now has addresses);
- which addresses get direct beacons, and only from inside a tailnet (unit test); a presence socket sending each direct copy with its own envelope, IPv4 from a dual-stack socket and IPv6 skipped by an IPv4 one (`crates/qs-net/tests/loopback.rs`);
- a device that restarts and then reaches its paired device at the address it saved, with the address set by hand still listed first (`crates/qs-core/tests/two_devices.rs`).

On one machine, over loopback. **Not yet tested over Tailscale itself**: two real devices in a tailnet, on different networks.

Lines (§12, 2026-12-22) added tests for:
- the carrier alone, against iroh's relay server in the test process (`crates/qs-line/tests/lines.rs`): finding each other by identity and moving to a direct path; packets of every size that QUIC relies on through a relay; one connection taking over from another; callers with another identity, and first messages that are too long or missing, turned away; relays with an unknown certificate or without X25519MLKEM768 refused; every call ending in time;
- whole devices whose listed addresses lead nowhere (`crates/qs-core/tests/lines.rs`): pairing and files both ways with nothing set up; a relay carrying the session; strict mode and the switch; no relay contacted without need; one session when both devices send at once; the devices' own sockets used on one network; sessions that outlast a relay's restart and a line that breaks off; an app that was killed; devices one signaling key apart; a revoked device; and someone in the middle of a line, with the pair's signaling key, who sees no file data, names or identities and can only lose or spoil packets;
- the packet formats, addresses, key derivations and `network.db` version 4 (unit tests), with fuzz seeds for the `Line` body and for an invitation without an address;
- the structure of the code: only `qs-line` uses iroh, and only `qs-core` uses `qs-line`.

These run on one machine. **Lines were also tried between real networks**, with files compared at both ends: between two pairs of machines at GitHub (one pair over a direct path, the other through a public relay), between a Mac on a home network and a machine at GitHub (direct), and with the Android app on the emulator. All direct paths between real networks were IPv4. Numbers, and what was not tried, are in `docs/test-reports/lines.md`.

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

**Version 2 (stage N3)** adds the probe port and the relay (§11). A device sends `Hello{2}`; the node answers with the lower of the two versions it supports and the device's, so a node of this version still serves version 1 devices with mailboxes only. Devices of this version need a node of this version. The version 2 frames:

| Type | Direction | Body |
|---|---|---|
| 0x81 Welcome | node → device | `uint8 version; Address observed; uint16 probe_port; uint8 services` (bit 0: the node relays; other bits 0). `probe_port` 0: no probe port. |
| 0x05 Listen | device → node | `opaque slot[32]; opaque token[32]` |
| 0x06 Open | device → node | `uint32 request; opaque slot[32]` |
| 0x07 Close | device → node | `uint32 channel` |
| 0x85 Listening | node → device | `opaque slot[32]; uint8 status` |
| 0x86 Opened | node → device | `uint32 request; uint32 channel; uint8 status`; `channel` is non-zero exactly when `status` is ok |
| 0x87 Closed | node → device | `uint32 channel` |

Relay status: 0 ok, 1 taken, 2 absent (nobody holds the slot), 3 limit, 4 off (the node does not relay). Relayed packets go on a second bidirectional stream (§11.3). On a version 1 connection, the frames only version 2 defines close the connection (`PROTOCOL`).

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

From stage N3 devices announce `Paths` (0x13, §11.2) instead, which adds the kind of each address, the NAT check's result and the relay slot. They still accept `Candidates` from older devices.

* **Announcements.** Every 8 seconds, while connected to the node, a device posts each paired device its candidates: the address the node sees first, then its own addresses ("Reachable at", without link-local ones).
* **Signal before every session (F9).** Before each connection attempt (§3.6) the device posts the device it connects to its candidates with `connect` set, at most once every 3 seconds per device. The other device then expects that address (§9.5) and connects back at the same time. Both sides sending first gets through many NATs ("simultaneous open"); the duplicate is resolved as in §3.3. A device connecting back sends no signal of its own.
* **Receiving.** The envelope is opened with the key of the mailbox it came to; the sender, the time (±5 minutes) and the node replay window (§4) are checked. Then, as for a LAN beacon (§5): the addresses are learned, the sender's first choice first; the certificate fingerprint is pinned; the device shows as online; and it is connected to if something waits for it or `connect` is set.

### 9.5 Admission from the internet (F9)

While a node is set and switched on, a connection from an internet address is accepted before any handshake only if a paired device announced that IP address in the last 2 minutes (§9.4), or a paired device was reached there before. Anything else is dropped without an answer. Loopback, private (RFC 1918), shared (100.64.0.0/10: carrier-grade NAT, Tailscale), link-local and IPv6 unique local addresses are not internet addresses and are never filtered. Without a node nothing changes.

So a device that does not use the same node cannot reach this one's main port from the internet. Lines (§12) are not affected: their packets do not come to that port. That is also how two devices on different networks pair while a node is in use (§12.4).

### 9.6 What the node sees and can do

* **Sees:** the addresses of the devices that connect to it and when, how many mailboxes each claims, and the size and timing of envelopes. From these it may guess which devices belong together. It does not see device IDs, names, keys or files.
* **Can:** drop, delay, reorder or replay envelopes; refuse service; report a false observed address.
* **Cannot:** read or forge envelopes (AES-256-GCM under keys only the pair has); connect a device to the wrong device (the certificate pin and QSH authenticate the device at the other end); make a device accept a session it would not accept otherwise.
* **A false observed address** makes the paired devices try an address the node chose: a few QUIC Initial packets of 1200 bytes per attempt. A new address is tried at once; after that, the usual backoff applies (§3.6). Tested (§8).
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
| ICE (NAT traversal) and TURN relay | **Partly, in another form** (stage N3, §11). The node checks how each device's NAT maps addresses, devices try candidate pairs in an order that uses it, and the node relays QUIC packets when no direct path works. Not built: ICE's paced connectivity checks and consent freshness (RFC 8445, 7675), port prediction, TURN (RFC 8656). ADR-0005 compares this relay with TURN and iroh. **Without a node**, lines (§12, since 2026-12-22) do the same by iroh's means: a relay that is also reached over HTTPS, and a move to a direct path once one works, also in the middle of a session. |
| Joining a network from an invitation | Not yet: the node address is entered on each device. Pairing through the node (DOC-03 `inv_mailbox`) is not implemented; devices on different networks pair over the invitation's line (§12.4). |
| IPv6 | **Implemented** (stage N1): dual-stack socket, invitations, presence, parallel attempts, path shown. Tested on loopback only (§8). On an IPv6-only network IPv4 addresses cannot be reached: QuantumShield does not form NAT64 addresses (RFC 6052) from them. Devices on such a network should reach each other over IPv6; not tested. |
| L0 mutual authentication (client certificate fingerprints in ConnectOffer) | Not yet: the client is authenticated by the envelope and QSH, not at L0. |
| Manual (fingerprint) pairing over the network | Implemented by address on a local network. The lookup code (DOC-03 §5.2) waits for the rendezvous server. |
| Connection migration on network change | The device that opened a session can move: the other device follows it (tested on loopback by moving to a new socket mid-transfer, §8). QUIC does not let the other side, the QUIC server, move: its session ends (within the 30 s idle timeout) and is opened again at a known or newly announced address. QuantumShield does not move its socket by itself when the network changes; with a socket bound to `[::]`, the system picks the new source address. Moving between Wi-Fi and wired has not been tested on hardware. |

## 11. NAT traversal and the relay (private network stage N3)

Through a node, devices first try each other's addresses at the same time (§9.4). That gets through NATs that keep one public port per socket, whatever the destination ("endpoint-independent mapping", RFC 4787 §4.1). It does not get through NATs that give each destination its own port ("symmetric" NAT, common with carrier-grade NAT on mobile data), at least not from both sides. Stage N3 adds three things: a check of how a device's NAT maps (§11.1), an order of attempts that uses it (§11.2), and a relay on the node for when nothing direct works (§11.3, §11.4). Strict mode turns the relay off (§11.5). ADR-0005 explains why this is the node's own protocol rather than TURN with coturn or iroh. All of this concerns devices whose user has set a node. Since 2026-12-22, devices on different networks connect without one (§12).

### 11.1 NAT check (probe port)

The node answers on a second UDP port, the **probe port** (default: the main port + 1, so 47811), with the same certificate and ALPN. Its Welcome (version 2) carries the port.

1. After the Welcome, the device connects to the probe port from the same socket, sends `Hello`, reads the Welcome's `observed` address and closes the connection. It gives up after 5 s.
2. It compares the two observations:

| Probe port sees | Result (`NodeInfo.nat`) | Meaning |
|---|---|---|
| the same address and port as the main port, one of the device's own addresses | `none` | no address translation |
| the same address and port, not the device's own | `independent` | the NAT keeps one public port for the socket: other devices can usually reach it |
| another port or address | `dependent` | the NAT gives each destination its own port: other devices usually cannot reach it directly |
| nothing within 5 s | `unknown` | |

3. The check runs again whenever the node reports a new observed address (0x84), and the result is announced to paired devices (§11.2).

**Limits of the check.**
* Both ports share one IP address, so a NAT whose mapping depends on the address only (RFC 4787 "address-dependent") looks endpoint-independent.
* Filtering is not checked: whether the NAT lets in packets from addresses the device has not sent to.
* A node that lies on both ports consistently is not caught. The `seen` check (§11.2) is the second opinion: a paired device on a direct session says where it sees this one (QS-VR-025).

### 11.2 Paths and the order of attempts

Devices announce their paths through the node in a sealed envelope (§4), every 8 seconds and before each connection attempt (§9.4):

```text
body_type 0x13 Paths {
    opaque cert_fp[48];
    uint8 flags;          // bit 0 connect, bit 1 a relay slot follows, bit 2 a seen address follows; others 0
    uint8 nat;            // 0 unknown, 1 none, 2 independent, 3 dependent (§11.1)
    uint8 count;          // 0 to 8; 0 only with a relay slot
    Candidate candidates[count];
    [opaque slot[32];]    // the sender's relay slot (§11.3)
    [Address seen;]       // where the sender sees the receiver
}
struct { uint8 kind; Address addr; } Candidate;   // kind 1 host (the device's own), 2 reflexive (as the node sees it)
```

Unknown flags, NAT values or kinds, and addresses nobody listens on (§9.4), are refused.

* **Candidates.** First, the address a paired device reported seeing this one at, if it differs from the node's (below); then the address the node sees (host if it is one of the device's own addresses, otherwise reflexive); then the device's own addresses. At most 8.
* **Seen.** On a direct session over IPv4 from an internet address, a device tells the other where it sees it. If that IP address is not the one the node reports, the receiver announces the seen address first, and tells its user once that the node may be misreporting its address (`NodeInfo.check`). The node's report is not dropped: a network can send from several public addresses.
* **Pairs.** A pair is this device's socket with one of the other device's addresses, or this device's relay connection with the other device's relay slot. The relay pair exists only if the path policy allows it (§11.5), this device holds a relay slot, and the other device announced one.
* **Order** (`crates/qs-core/src/paths.rs`):
  1. the address where a direct session last worked;
  2. the other addresses, in the order of §3.6;
  3. last among the direct pairs, a reflexive address of a device whose NAT is `dependent`: other devices almost never reach it there;
  4. the line to the device (§12), if it runs directly at the moment;
  5. the node's relay, started no earlier than 1 s after the attempt before it, and skipped if a session with the device came up in the meantime. It goes **first** when both devices' NATs are `dependent`, because then no direct path works;
  6. the line, if it runs through a public relay, which is slower than a node's.
* A line's attempt waits until 1 s after the round began, so that on a local network the short way wins.
* The pairs run in parallel as in §3.6: one attempt every 250 ms, the first to finish QSH wins. If a direct and a relayed session complete at the same time, the direct one is kept (§3.3).
* A relayed session stays relayed until it ends; it does not move to a direct path. The next session tries direct paths first again.

### 11.3 The relay

```mermaid
sequenceDiagram
  autonumber
  participant A as Device A
  participant N as Node
  participant B as Device B
  Note over A,B: both are connected to the node (QUIC, X25519MLKEM768, node certificate pinned)
  B->>N: relay stream: Start; control: Listen{slot_B, token_B}
  N->>B: Listening{slot_B, ok}
  B-->>A: Paths{..., slot_B} (sealed envelope through the node)
  A->>N: Open{request, slot_B}
  N->>A: Opened{request, channel 7, ok}
  A->>N: Data{7, QUIC Initial for B}
  N->>B: Data{3, same bytes}
  Note over A,B: QUIC (X25519MLKEM768, B's certificate pinned) → preamble with envelope (CB) → QSH, end to end
```

* **Slot.** Each device picks a random 32-byte slot and a random 32-byte token when the app starts, and keeps them in memory only. It opens a second bidirectional stream to the node, writes `Start` on it, and sends `Listen{slot, token}` on the control stream. The node keeps SHA-384(token): the first `Listen` binds the slot to the token, a later one with the same token takes over (the device reconnected), and one with another token is refused (`taken`). An unheld slot stays bound for 24 hours.
* **Announcing.** The slot goes only into sealed `Paths` envelopes to paired devices. The node knows it, but not whose it is beyond the connection that holds it.
* **Channels.** A device that knows a slot sends `Open{request, slot}`; the node answers `Opened` with a channel number for that device's connection, and tells the slot's holder nothing until packets arrive, under the holder's own channel number. Each side has its own numbers, so a channel number means nothing outside its connection.
* **Packets.** `Data{channel, packet}` frames on the relay stream, 1 to 1500 bytes of packet. The node copies each to the other end's relay stream under that end's channel number, and drops it if that stream's queue is full (1024 packets) or a byte limit is reached (§11.4), so the relayed QUIC connection sees loss and slows down, as on a congested path.
* **Closing.** `Close{channel}` closes both ends, and the other end hears `Closed`. A channel also closes when either device's connection to the node ends, and after 60 s without a packet.
* **On the device.** Each channel is a virtual address in the discard-only prefix `100::/64` (RFC 6666), `[100::L:L:C:C]:1`, from a number the device gives each of its connections to the node (L) and the channel (C). A second QUIC endpoint, with the same certificate, runs over a socket whose packets go to the relay stream (`qs_net::relay::RelaySocket`). A relayed session is an ordinary connection on that endpoint: same TLS (X25519MLKEM768 only), certificate pin, preamble envelope bound to the connection, QSH and transfer engine. When the node connection ends, its channels close, and sessions on them end within a second instead of waiting for QUIC's idle timeout.
* **Accepting through the relay.** Admission (§2.1) applies; the connection must start a session (pairing gets `NOT_ACCEPTING`); strict mode refuses it. F9's filter (§9.5) does not apply: the node is the only peer the device's socket sees.
* **The interface.** Sessions see only a QUIC endpoint and an address. Lines (§12) attach to the same socket, and TURN could as well (ADR-0005).

**What the node sees through the relay:** which of its connections exchange packets, when, and how many bytes; the addresses of those connections, as in §9.6. It cannot read the packets (they are the devices' QUIC packets, encrypted end to end), change them without the receiving device detecting it, or start a session with either device (it has no paired device's keys).

### 11.4 Relay limits (defaults)

| Limit | Default |
|---|---|
| Relay | on; `qs-node --no-relay` turns it off (Welcome says so, `Listen` and `Open` get `off`) |
| Slots: per connection, in all | 4; 16 384 |
| Channels: per connection, in all | 32; 4096 |
| Relayed bytes per connection | 8 MiB/s, 16 MiB in a burst |
| Relayed bytes in all | 32 MiB/s, 64 MiB in a burst |
| Packet size | 1 to 1500 bytes |
| Queue per relay stream | 1024 packets; more are dropped |
| Idle channel | closed after 60 s without packets |
| `Listen` and `Open` | count against the post rate (§9.7) |
| Flow control on a node connection | 2 bidirectional streams; 1 MiB per stream, 2 MiB per connection |

The counters (`qs-node` prints them every 10 minutes) include slots, channels, opened and refused channels, packets and bytes relayed, and packets dropped. They name no device, address or slot.

### 11.5 Strict mode (path policy)

| Policy | Shown as | What it does |
|---|---|---|
| `relay_allowed` (default, ADR-0004 N4) | — | direct paths first, the relay when none works; a relayed session is shown as such (§3.7) |
| `direct_only` | "Strict mode" | direct paths only |

Under strict mode the device:
* keeps no lines (§12): a line starts through a relay, even where it then runs directly;
* holds no relay slot (it opens no relay stream) and announces none;
* tries no relay pair;
* refuses connections that arrive through the relay;
* ends relayed sessions at once when strict mode is switched on.

Transfers to a device that cannot be reached directly wait (`waiting_for_peer`), and the device list says why. Changing the policy reconnects to the node. The policy is stored with the node setting, the switch for lines (§12.5) and the known addresses (§3.6) in `network.db` (sealed by the install):

```text
uint8 version = 4 ‖ uint8 has_node ‖ [opaque address<1..1024> ‖ uint8 enabled] ‖ uint8 policy ‖
uint8 internet ‖ uint16 devices ‖ devices × { opaque device_id[32] ‖ uint8 n ‖ n × Address }
policy: 0 relay allowed, 1 direct only        internet: 0 lines off, 1 on
version 1 (stage N2): ends before policy (relay allowed)      version 2: ends after policy
version 3: no internet byte (on)
```

Set it in the desktop app (**This device**, "Devices on other networks") or with `qs node --relay on|off`.

## 12. Lines: different networks, with nothing to set up

Since 2026-12-22, paired devices on different networks find each other and connect by themselves: no node, no account, no address to enter. Each device keeps a **line** to each of its paired devices: a connection made by the iroh library (1.7.0, `crates/qs-line`), which starts through a public relay server and moves to a direct path through both NATs where one can be made.

A line carries the QUIC packets of the devices' own connections, and nothing else. So a session over a line is the session of §1 to §3: TLS with X25519MLKEM768, the certificate pin, the preamble envelope bound to the connection, QSH, then the transfer engine. **No security claim rests on the line, on iroh or on the relays.** ADR-0006 says why iroh was chosen, what that costs, and what the owner is asked to approve.

```mermaid
sequenceDiagram
  autonumber
  participant A as Device A
  participant R as Public relay
  participant B as Device B
  Note over A,B: both derive both identities of the line from the pair's signaling key (§12.2)
  A->>R: HTTPS: proves that it holds A's identity
  B->>R: HTTPS: proves that it holds B's identity
  A->>B: iroh connection (QUIC, TLS 1.3, X25519MLKEM768), each end checks the other's identity
  A->>B: envelope Line{binding, A's certificate} under K_dir(A→B)
  B->>A: envelope Line{binding, B's certificate} under K_dir(B→A)
  Note over A,B: the line is up: each device shows the other as online
  Note over A,B: meanwhile iroh looks for a direct path, and moves to it if there is one
  A->>B: packets of a session (§3): QUIC, pin, preamble envelope (CB), QSH
```

The two devices may be connected to different relays: a call goes out through all of them at once.

### 12.1 Keeping lines

| Rule | Value |
|---|---|
| When | From the time a device is unlocked until it locks, for every paired device. With no paired device and no open invitation no relay is contacted. |
| How many | 8 lines. With more paired devices: those with a session or something to send first, then those that have a line, then those dealt with last. |
| Calls | Both devices call, each as soon as it is connected to a relay. If nobody answers: again after 5, 15 and 40 s, then every 5 minutes. At once when something is to be sent to the device (at least 3 s after the last call), when this device's network changes, and when it wakes. |
| Two calls that cross | The link called by the device with the lower device ID is kept, the other is closed with `SUPERSEDED`. A call that comes more than 20 s after the link was made, or from a device with a new certificate, says that the other device lost it, and replaces it. |
| A link that breaks off | Sessions on the line wait up to 15 s for a new link, and carry on over it if the other device's certificate is the same. |
| Change of network | Looked for every 3 s. iroh moves the link where it can. |
| Sleep | If more than 30 s passed between two looks, the device slept, and the other end has given the link up: everything is set up anew. |
| Shown to the user | `NodeInfo.internet`: `off`, `idle` (no paired device), `connecting`, `ready`, or `unreachable` with the reason, when no relay has answered for 20 s |

### 12.2 Identities and cryptography

```text
line_seed(X→Y) = HKDF-Expand-Label(HKDF-Extract("", K_dir(X→Y)), "line key", "", 32)
E(X→Y)         = the Ed25519 public key of that seed: X's identity on its line to Y
```

* Both devices of a pair can derive both seeds. So each knows the identity it must have and the only one it accepts, and nothing has to be exchanged, published or looked up.
* **They change.** `K_sig` advances with every session, and the identities with it. A link that is open keeps the ones it was made with. For the next one, a device waits for calls under its current key only, and calls under the current key first and then under the previous one, as in §3.2.
* **What they prove.** iroh checks the other end's identity in its TLS handshake (raw public keys, RFC 7250). As both devices know both seeds, that shows only that the other end knows `K_sig`, which is enough to keep strangers off. Which device it is, QSH establishes inside.
* **Algorithms**, for lines and for the connections to relays (`crates/qs-line/src/crypto.rs`): TLS 1.3 only, key exchange X25519MLKEM768 only (§2), signatures Ed25519 (iroh's identities) and ECDSA on P-256 and P-384 (the relays' certificates). RSA signatures are not accepted. All four public relays met this on 2026-12-22. A relay that no longer does is not used.
* **Libraries.** aws-lc-rs does all of TLS. iroh signs with its identities through `ed25519-dalek`, and uses `sha2` and `blake3`: an exception to decision D1 for the carrier only (ADR-0006, R2).

### 12.3 First messages and packets

The ALPN is `line/1`, and names neither the app nor the project, because relays and networks can read it. Each end opens one unidirectional stream and sends its first message on it, `uint16 length ‖ message` with at most 1024 bytes, within 10 s:

```text
binding      = TLS-Exporter("EXPORTER-line-binding", "", 48) of the iroh connection
message(X→Y) = SignalEnvelope{ tag = 32 zero bytes, Line{ link_binding = binding, cert_fp } } under K_dir(X→Y)
```

* **Checked:** that it opens under the pair's key, the sender, the binding (in constant time), and the time (±5 minutes). A replay window is not needed, because the binding is another one on every connection. If only the time is wrong, the log says once that the two clocks differ. A message that fails closes the link with `REFUSED`.
* **Effect:** as for a beacon (§5): the certificate fingerprint is pinned, the device shows as online while the line is up, and a session starts if something waits for it. No address is learned from it.
* **Packets.** After that, each QUIC packet of the devices' own connections travels in one datagram (RFC 9221) of the iroh connection. One that does not fit goes through the stream, as `uint16 length ‖ packet`, if it has at most 1200 bytes, which QUIC relies on (RFC 9000 §14); a larger one is a probe for the path's packet size and is dropped. At most 64 KiB of datagrams wait to be sent; then the oldest are dropped, so that sessions slow down on a slow path instead of queueing.
* **On the device,** a line is the virtual address `[100::L:L:0:0]:1` on the socket that also serves the node's relay (§11.3), with a number L of its own.
* **Close codes** of the iroh connection: 0 `NORMAL`, 1 `SUPERSEDED`, 2 `NOT_EXPECTED` (a caller with another identity), 3 `REFUSED`.

### 12.4 Pairing

```text
seed(role) = HKDF-Expand-Label(inv_prk, "invite line key", role, 32)        role = "inviter" | "joiner"
```

* While an invitation is open, the inviting device takes calls on a line with these identities, 3 links at a time at most. The joining device calls 1 s after it began to try the invitation's addresses, or at once if there are none.
* The first messages are empty. On this line only `pairing_invite` is accepted (§3.4), and on the lines between paired devices only sessions.
* From there on it is the pairing of DOC-03 §5.1: the inviter's certificate pinned from the invitation, QSH with the PairProof, both fingerprints on both screens, and an approval on each.
* Whoever holds the invitation can derive both identities, and could pair with it in any case. Nobody else gets as far as the pairing code this way.
* The line stays until the pairing is over. Pairing by address (`pairing_manual`) does not use lines.

### 12.5 The switch, and strict mode

* On from the start. Off: **This device**, "Devices on other networks", or `qs internet --off`. Sessions on lines are then ended, the lines closed, and no relay is contacted.
* Strict mode (§11.5) has the same effect.
* A device that is not to contact anyone else's servers at all is set to either.

### 12.6 What iroh does on the network, and what it is kept from

| | |
|---|---|
| To the relays | HTTPS on TCP port 443, held open while there are lines; UDP port 7842, to learn this device's public address (QUIC address discovery). Every 5 minutes, and after a change of network, it measures which relay is nearest. |
| Between the devices | UDP, from a port of its own for each line. The devices tell each other their addresses, local ones included, inside the encrypted connection. |
| Where UDP is blocked | The line stays on the relay, over HTTPS. Not tested on such a network. |
| Name lookups | The relays' names only, with the system's resolver. |
| Not used | Address lookup services (nothing is published), port mapping (UPnP, NAT-PMP, PCP), metrics, and the plain-HTTP request with which it can look for sign-in pages. |
| Limits | 8 handshakes at a time on each line's port, 10 s each; once 4 are under way, a caller has to prove its address first (Retry). After the handshake, at most 4 links at a time wait for the other device's first message (3 on the line of an invitation); more are closed with `REFUSED`. One stream each way. |

The list of relays is fixed in the source (`Relays::public`), so an environment variable that makes iroh use other servers has no effect. A test compares it with iroh's own.

### 12.7 What the relays and others see and can do

The public relays are run by number 0 (n0), who make iroh: two in North America, one in Europe, one in Asia.

* **They see** the devices' internet addresses, and when each is online; the lines' identities, which change with every session; which two identities talk through them, when, and how much; and, in the first packets of a line, its ALPN and the called identity.
* **They do not see** device names, device IDs, file names, or anything inside a line. Every packet they carry is encrypted twice from device to device: by the line and by the devices' own QUIC. File data is encrypted once more by QSH and per chunk (DOC-06).
* **They can** refuse service, drop, delay or count packets, and tell a device a false public address. Then no direct path is found, or the devices send a few small packets to an address the relay chose, as with a node (§9.6).
* **They cannot** read or change what they carry without the devices noticing, open a line to a device (that needs `K_sig`), or start a session (that needs a paired device's keys).
* **The network in between** sees connections to `*.relay.n0.iroh.link`: that something built with iroh is in use, not what.
* **A paired device** learns this device's current addresses, as it does in a session. Revoking it ends its line.
