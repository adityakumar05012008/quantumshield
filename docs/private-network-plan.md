# QuantumShield: Private Network Plan

| | |
|---|---|
| Document | Plan, with the owner's decisions recorded in [ADR-0004](adr/0004-private-network-approach.md). Not a specification. |
| Status | **Recommendations accepted by the owner on 2026-12-18, except N7, which stays open. Stages N1 to N3 are built and tested on one computer only, over loopback (2026-12-19); nothing is tested on a real network. On 2026-12-21 the owner chose Tailscale, with no server of their own, for devices on different networks; QuantumShield supports it (QS-DOC-05 v0.5, user guide §6.3), and the coordination node of N2 and N3 stays the alternative. On 2026-12-22 the owner asked for this to work inside the app, with nothing to set up: iroh and its public relays now do that ([ADR-0006](adr/0006-lines-over-iroh.md)), and Tailscale and the node are optional.** |
| Date | 2026-12-18; status updated 2026-12-22 |
| Depends on | QS-DOC-01 §5 (networking research), QS-DOC-02 (threat model), QS-DOC-03 §3, §6, §12, QS-DOC-04 Gate 0 (D2, D7, D8) and Stage 4, QS-DOC-05 §9, known limitations §2 and §4, vulnerability register (QS-VR-008, QS-VR-011), ADR-0003 |
| Author | An AI coding agent working for the owner. **This is not an independent review.** |

> **The request.** A built-in post-quantum private network:
> - devices in different countries on one private network, with Connect, Create network, Join network and QR pairing;
> - each device shows whether its path is direct or relayed, and its latency;
> - split tunnelling by default;
> - a strict mode: file data never leaves the authenticated tunnel, transfers pause when it drops, and nothing falls back silently.
>
> The owner's Mac mini is to be the first coordination node and an optional relay. It must never decrypt, and never hold keys or plaintext.
>
> **The recommendation, in short** (accepted by the owner on 2026-12-18; see §9).
> 1. Build the private network **inside QuantumShield's own connections first** (option A, §3.1). Add IPv6, a coordination service on the Mac mini, standard NAT traversal (ICE with STUN) and a standard relay (TURN). File data already travels only inside authenticated QSH sessions, so strict mode becomes a policy over paths, not a second tunnel.
> 2. **Wait on a system-wide VPN** (option B, §3.2: a virtual network interface for all apps) until option A works and there is a concrete need for other apps' traffic. It needs privileged components on every platform, and the paid Apple Developer Program on macOS and iOS.
> 3. Keep the existing decisions:
>    - AES-256-GCM only (D2);
>    - ICE/STUN/TURN with QUIC, and a time-boxed iroh comparison (D8);
>    - the hybrid group X25519MLKEM768 only in TLS, now standardised as RFC 10024.
> 4. Before building anything, find out whether the Mac mini can be reached from the internet at all (§5.1). If its connection is behind carrier-grade NAT and has no IPv6, a small rented server has to provide the reachable part.

---

## 1. The request against what exists

| Requested | Today | In this plan |
|---|---|---|
| Devices anywhere on one private network | Same network only, or an address one device can reach (for example over another VPN) | Option A: coordination, NAT traversal and relay (§4, stages N2–N3) |
| Connect, Create network, Join network, QR pairing | QR pairing by invitation, pairing by address on a local network, "Connect now" | "Join network" is an invitation that also names the coordination node (§4.6) |
| Direct or relay, and latency, for each device | Connected or not | Path type and round-trip time for each device (stage N1) |
| Order: direct IPv6, direct IPv4, hole punching, ICE, relay on an authorised device, optional self-hosted relay | Direct IPv4 only | Same order, with standard protocols (§4.1) |
| Modes: Direct, Private mesh, Strict serverless | Direct only | §4.3 |
| Split tunnel by default; strict tunnel mode | Only QuantumShield's own traffic is carried, inside QSH | Split by construction in option A; strict mode as a path policy (§4.4) |
| Mac mini as coordination and optional relay node | No servers | §5 |
| ML-KEM-768, ML-DSA-65, AES-256-GCM or XChaCha20-Poly1305, HKDF-SHA-384, Argon2id, no RSA | All of these except XChaCha20-Poly1305; no RSA in the protocol | Unchanged (§6, row 1) |
| Hybrid X25519MLKEM768 in TLS 1.3, never downgraded, negotiated algorithms verified | The only group offered and accepted; not asserted after the handshake | Add tests that assert it (§2.1, F2) |
| Device identities, key rotation and revocation; keys in OS secure storage | Identities and local revocation; no identity key rotation; the key-wrapping key comes from the passphrase only (QS-VR-008) | §6, rows 3 and 6 |
| File encryption kept separate from the tunnel | Per-transfer keys and signed manifests (layer L2) inside QSH sessions (L1) | Unchanged |
| macOS packet tunnel, Windows service with Wintun, Linux TUN | None | Option B only (§3.2) |
| Tests: different ISPs, hotspot, CGNAT, IPv6, test vectors, no leaks | Loopback and local-network tests; cryptographic test vectors | §8 |
| DHT discovery and bootstrap nodes | None | Investigated; not recommended now (§4.5) |

---

## 2. Review of what exists

### 2.1 Networking (`crates/qs-net`, `crates/qs-core`)

- **Transport.**
  - QUIC v1 (quinn 0.11) over one UDP socket per device, which both listens and connects (port 47801, or a random one if that is taken).
  - TLS 1.3 only (rustls 0.23 with the aws-lc-rs provider), with **X25519MLKEM768 as the only key exchange group**. No session tickets, no resumption, no 0-RTT data.
  - Each start generates a self-signed ECDSA P-256 certificate. Clients pin its SHA-384 fingerprint when they know it (from an invitation or a presence beacon).
- **Sessions.** QSH, the session handshake inside QUIC (ML-KEM, ML-DSA, HMAC Finished), authenticates both devices. It binds itself to the QUIC connection through the TLS exporter (`EXPORTER-QuantumShield-v1`). Every security claim rests on QSH, not on QUIC (QS-DOC-03 §3).
- **Finding a device.** Three ways:
  - sealed presence beacons to the IPv4 multicast group 239.255.81.49:47802 with a time-to-live of 1 (tags change every minute and come from pairwise keys);
  - an address typed by the user;
  - invitations, which carry up to four addresses and a certificate pin.
- **Before any handshake.** Admission limits apply per address and in total. An address must first prove it can receive replies, so a forged address cannot take another device's place (QS-DOC-05 §2.1).
- **Already designed for a server, but not yet used.**
  - Pairing records hold mailbox IDs and pairwise signalling keys with epochs (`K_sig`, `K_dir`).
  - QS-DOC-03 §6 specifies end-to-end-encrypted envelopes that carry ICE credentials, candidates and certificate fingerprints through an untrusted signalling server.
  - The threat model already treats that server and TURN relays as untrusted (QS-DOC-02 AD-3, AD-4, G-11).

Findings of this review:

| # | Finding | Effect | Suggested change |
|---|---|---|---|
| F1 | The endpoint binds `0.0.0.0` (IPv4 only). Invitations list only private and link-local IPv4 addresses. Presence uses IPv4 multicast only. | Direct IPv6, first in the requested order, cannot work. IPv6-only networks (NAT64) cannot be used. | A dual-stack socket, IPv6 addresses in invitations, and presence on IPv6 link-local multicast (stage N1) |
| F2 | The negotiated TLS group is not checked after the handshake | No downgrade is possible today: one group is offered and one accepted. But nothing would fail if a later change widened the list. | A test that a handshake negotiates X25519MLKEM768 (0x11EC), and one that a peer offering only X25519 is refused |
| F3 | `crates/qs-net/src/tls.rs` cites `draft-ietf-tls-ecdhe-mlkem`. QS-DOC-01 §8 lists the scope of RFC 10024 as unconfirmed. | Out of date | Cite **RFC 10024** (Proposed Standard, August 2026), the former ECDHE-MLKEM draft, which defines X25519MLKEM768 as 0x11EC. Cite **RFC 9954** (Informational, July 2026) for the hybrid design. RFC 10024 does not itself forbid falling back to a classical group: refusing to is QuantumShield's own rule. QS-DOC-01 is now corrected (ADR-0004). The code comment changes in stage N1. |
| F4 | QS-DOC-01 (R8, §5.2) says the PQ-only and High profiles would use MLKEM768 alone in TLS. The code uses X25519MLKEM768 in every profile. | The documents and the code disagree | Decided (§9, N8): X25519MLKEM768 only. QS-DOC-01 and QS-DOC-03 now say so. |
| F5 | The QUIC certificate is ECDSA P-256 | Authentication at the TLS layer is classical. That is acceptable only because QSH authenticates devices with ML-DSA and binds itself to the connection. | Describe the transport as "hybrid post-quantum key exchange, with device authentication by ML-DSA in QSH" |
| F6 | quinn supports connection migration (a device changing networks mid-transfer), but it is untested | Moving between Wi-Fi and mobile data may drop transfers | Test in stage N1 |
| F7 | One socket both listens and connects | Good for hole punching: the source port a NAT sees is the listening port | Keep |
| F8 | Keep-alive every 5 s, idle timeout 30 s | Keeps NAT mappings alive. RFC 4787 asks NATs to keep UDP mappings for at least two minutes, but not all comply. | Keep; measure the battery cost on phones |
| F9 | Anyone who can reach port 47801 can start a QUIC handshake (QS-DOC-02 EP-1). QS-DOC-02 T-12 expects an authenticated signal before any session once a server exists. | Exposure grows once devices can be reached from the internet | With the coordination service, accept sessions from the internet only after a signal (stage N2) |

### 2.2 Cryptography and keys (`crates/qs-crypto`, `crates/qs-identity`)

| Function | Implemented | Requested | |
|---|---|---|---|
| Key encapsulation | ML-KEM-768 (Standard) or ML-KEM-1024 (High), combined with X25519 in QSH's hybrid suite | ML-KEM-768 | Matches |
| Signatures | ML-DSA-65 (Standard) or ML-DSA-87 (High), each signature labelled with its purpose | ML-DSA-65 | Matches |
| AEAD | AES-256-GCM; nonces owned by the key types; usage limits | AES-256-GCM or XChaCha20-Poly1305 | Matches (AES-256-GCM) |
| Key derivation | HKDF-SHA-384 with labelled expansion | HKDF-SHA-384 | Matches |
| Passphrases | Argon2id (256 MiB, t=3, p=4) | Argon2id | Matches |
| TLS key exchange | X25519MLKEM768 only | Hybrid X25519MLKEM768, never downgraded | Matches; see F2 |
| RSA | Not used; CI rejects references to it in the source | None | Matches (platform code signing aside, which is outside the protocol) |

- **Providers.** aws-lc-rs provides everything except Argon2id, which comes from RustCrypto `argon2` (Gate 0 D1).
- **Keys at rest.** Identity and device keys are encrypted on disk under a key-wrapping key derived from the passphrase. The OS keystore is not used: QS-VR-008 is open, and offering it is the owner's decision.
- **Not built:** identity key rotation, recovery keys, groups (QS-DOC-03 §12). Revocation is local: it stops this device talking to the revoked one, and tells no other device.
- **Assurance.** Known-answer tests and fuzzing exist. The audit, penetration test and protocol review are all **Not done** (QS-VR-011).

---

## 3. Two ways to build it

### 3.1 Option A: extend QuantumShield's own connections

The devices form the private network at the application level. Each one knows how to reach the others: directly, through a punched NAT hole, or through a relay. QuantumShield's own sessions run over whichever path works. Nothing else on the computer uses this network.

- **Reuses** QUIC with the hybrid group, QSH, the signalling envelopes and the threat model as they are. The new parts are a coordination service, NAT traversal, a relay and IPv6. All of them are already planned as roadmap Stage 4.
- **Needs no privileges:** no drivers, no system extension, no administrator rights, no paid Apple account.
- **Split tunnelling is automatic,** because only QuantumShield's traffic is involved. Strict mode becomes a policy over paths (§4.4).
- **Does not give** a network that other apps can use (for example SSH or file sharing between the devices).

### 3.2 Option B: a system-wide VPN

A virtual network interface on each device, so that any app can reach the other devices at private addresses.

| Platform | What it needs |
|---|---|
| macOS | A Network Extension packet tunnel provider. Outside the Mac App Store it ships as a system extension that the user must allow in System Settings, with Developer ID signing and notarization. The Network Extensions capability needs the **paid Apple Developer Program**: the Personal Team that comes with a free Apple ID cannot use it. |
| iOS and iPadOS | A packet tunnel app extension, the same paid membership, and a tight memory limit for the extension |
| Windows | A TUN driver. Wintun is signed by its authors and redistributed as a DLL (its licence terms need checking). Creating an adapter needs administrator rights, so a Windows service would run the tunnel and the app would talk to it. A code-signing certificate for QuantumShield's own binaries is already planned for release. |
| Linux | `/dev/net/tun` and the `CAP_NET_ADMIN` capability: a helper that holds it, or a system service, packaged for each distribution. Sandboxed formats (Flatpak, Snap) make this harder. |
| Android | `VpnService`: a system consent dialog, and only one VPN app can be active at a time |

Option B also needs a tunnel protocol, and none should be invented. The candidates:

- **WireGuard with a post-quantum pre-shared key** (the approach of the Rosenpass project).
  - For: widely deployed.
  - Against: it encrypts data with ChaCha20-Poly1305 (against D2), and its handshake is classical unless the pre-shared key is used.
- **MASQUE CONNECT-IP** (RFC 9484) over HTTP/3, over QUIC with the hybrid group.
  - For: standard, and close to the existing stack.
  - Against: needs HTTP/3 and more code.
- **IP packets as QUIC datagrams** (RFC 9221) inside the existing QSH-authenticated connection.
  - For: reuses everything.
  - Against: the packet framing would be QuantumShield's own and would need review.

Option B also brings risks that option A does not have:
- DNS and IPv6 leaks;
- the need for a kill switch;
- routing conflicts with other VPNs;
- battery and background limits that differ per platform.

It is several times the work of option A.

### 3.3 Comparison

| | Option A | Option B |
|---|---|---|
| What it carries | QuantumShield's transfers | Any app's traffic |
| Privileges and accounts | None | Administrator rights or system approval on every platform; the paid Apple Developer Program |
| New cryptography | None (reuses QSH) | A tunnel protocol, its keys and their rotation |
| Strict mode | A path policy | A kill switch and routing |
| Size | Large: roadmap Stage 4 (6–8 engineer-weeks), plus IPv6 and the interface | Several times larger, on each platform |
| Depends on | Nothing new | Option A's coordination and traversal, which it would reuse |

**Recommendation: option A now. Option B only if, once A works, there is a concrete need for other apps' traffic.**

---

## 4. Option A in more detail

### 4.1 Connection order

Each device gathers its candidate paths and tries them in the requested order. It starts them a little apart rather than strictly one after another, as Happy Eyeballs does (RFC 8305), so a broken IPv6 route does not add a long wait.

| # | Path | Standard | Notes |
|---|---|---|---|
| 1 | Direct IPv6 | — | Global addresses. Prefer temporary addresses (RFC 8981), so that a device's address does not identify it for long. Needs F1. |
| 2 | Direct IPv4 | — | Same network, or a public or forwarded address |
| 3 | UDP hole punching | ICE (RFC 8445) with STUN (RFC 8489) | Each device learns its public address and port from STUN on the coordination node; both send at once so that their NATs open |
| 4 | ICE connectivity checks | ICE; consent freshness (RFC 7675) | Picks the pair that works, and starts again when a network changes |
| 5 | Relay on an authorised device | TURN (RFC 8656) | coturn on the owner's Mac mini. Only paired devices get credentials, and those expire (coturn's shared-secret mode). The relay sees only QUIC ciphertext. |
| 6 | Optional self-hosted relay | TURN | The same software on a rented server, possibly in several regions |

QUIC then runs over the chosen path, in one of two ways:
- through an adapter that hands quinn the socket ICE selected (roadmap Stage 4);
- with iroh, if the one-week comparison in D8 favours it.

Either way, QSH on top is unchanged. That is why the connectivity layer can be swapped (QS-DOC-01 §5.1).

When both devices are behind symmetric NATs (common on mobile networks with carrier-grade NAT), hole punching usually fails, and they need the relay.

### 4.2 Coordination

The coordination service is the signalling server of QS-DOC-03 §6:
- Devices register random mailbox IDs. The server forwards end-to-end-encrypted envelopes between mailboxes without knowing which devices they belong to. There are no accounts.
- Offers and answers carry ICE candidates and the sender's QUIC certificate fingerprint. So a server that injects its own candidates cannot bring about a session with the wrong device (QS-DOC-02 T-6).
- The server's own identity can be pinned the way device certificates are: the join invitation carries its address and key fingerprint. No certificate authority is needed, so no RSA certificate chain enters the design.

### 4.3 Modes

| Mode | Servers used | Paths allowed | When the path fails |
|---|---|---|---|
| Direct | None | Same network, known addresses, IPv6 | Transfers wait for a path |
| Private mesh | The owner's coordination node | All six (§4.1) | Another path is tried, and the device's row shows the new path |
| Strict serverless | None, and no relays | Same network and known addresses | Transfers pause; nothing else is tried |

### 4.4 Strict mode and split tunnelling

In option A, file data travels only inside a QSH session, in every mode. Chunks are sealed for the session, and they also carry their own per-transfer encryption (layer L2). No code path sends file data any other way; the tests in §8 are meant to show that.

So strict mode is a **path policy**:
- The user chooses which kinds of path are allowed, for example "direct only", or "direct or my own relay".
- If no allowed path is left, the transfer pauses and the device shows why.
- QuantumShield never moves to a path the policy does not allow, and every change of path is visible.

Split tunnelling is automatic: only QuantumShield's traffic is involved.

### 4.5 Discovery through a DHT

A public distributed hash table, such as BitTorrent's Mainline DHT, would let devices publish where they are without a server of the owner's.

- **For:** no server for the owner to run.
- **Against:**
  - It relies on public bootstrap nodes run by third parties.
  - Publishing records, even encrypted ones, shows other DHT participants when a device is online and from which IP address.
  - The records are signed with a second, classical kind of key.
  - It adds a component to review.

**Recommendation: not now.** Revisit it if the coordination node proves hard to keep running.

### 4.6 What the user sees

- **Create network:** set up the coordination node, or point the app at one, once. The app then makes invitations that carry the node's address and key fingerprint as well as the pairing secret.
- **Join network:** scan or paste that invitation. Pairing then works as it does today.
- **Connect:** go online through the node (Private mesh), or stay in Direct or Strict serverless mode.
- **Each device** shows:
  - its path: direct IPv6, direct IPv4, through a NAT, or relayed (and through which node);
  - its round-trip time, which quinn already measures.
- **Wording** stays factual: "hybrid post-quantum key exchange", "end-to-end encrypted", and no absolute claims.

Until device introductions or groups exist (stage N4), each pair of devices still pairs separately.

---

## 5. The Mac mini as coordination and relay node

### 5.1 First: can it be reached?

Find out before building anything (stage N0):

1. **Public IPv4, or carrier-grade NAT?** Compare the router's WAN address with the address an outside service reports for this connection. The connection is behind carrier-grade NAT if they differ, or if the WAN address is in 100.64.0.0/10 (the shared address space, RFC 6598). Then port forwarding cannot work, and the Mac mini cannot be reached over IPv4.
2. **IPv6?** Does the Mac mini have a global IPv6 address, and can the router allow incoming UDP to it?
3. **Does the address change?** Most home connections get a new address from time to time.

If there is no public IPv4 and no usable IPv6, a small rented server has to provide the reachable coordination and relay (the roadmap's original plan). The Mac mini can still act as a relay that connects out to it.

### 5.2 What it would run

| Service | Port (default) | Sees | Never sees |
|---|---|---|---|
| Coordination (signalling) | One UDP or TCP port of our choosing | IP addresses, mailbox IDs, timing, envelope sizes | Device identities, keys, file names, contents |
| STUN | UDP 3478 | IP addresses | Anything else |
| TURN relay (coturn) | UDP 3478; a range of relay ports (keep it narrow, for example 1,000 ports); TLS on 5349 or 443 for networks that block UDP | Both devices' IP addresses, timing, volume | Anything inside QUIC |

It never holds device keys or plaintext. Transfers do not have to pass through it: it relays only when no direct path works.

### 5.3 What it needs

- **Router:** forward the ports above to the Mac mini (IPv4), or allow them to its address (IPv6).
- **A stable name:** a domain name with dynamic DNS, or a static address from the ISP. Invitations should carry the name and the key fingerprint, not only an IP address.
- **Always on:**
  - keep it from sleeping, and have it start again after a power cut;
  - use a wired connection;
  - run the services from `launchd` under a separate account;
  - keep macOS updated, with FileVault on.
- **Bandwidth:** relayed transfers are limited by the home connection's upload speed, and may count against a data cap. A relay in one country adds a round trip for devices elsewhere, so direct paths matter most over long distances.

### 5.4 If it were compromised

An attacker who controls the Mac mini could see IP addresses, timing and volumes, and could drop or delay traffic. If the protocol and its implementation are sound (QS-DOC-02 AD-3, AD-4, G-11), it could not read files or pose as a device. That has not been independently reviewed.

---

## 6. Conflicts with existing decisions

| # | Topic | Existing decision | The request | Recommendation |
|---|---|---|---|---|
| 1 | AEAD | Gate 0 D2: AES-256-GCM only. XChaCha20-Poly1305 was rejected because it adds a second provider. | AES-256-GCM or XChaCha20-Poly1305 | Keep AES-256-GCM only. Option B with WireGuard would conflict with this. |
| 2 | Connectivity | D8: ICE/STUN/TURN (coturn) and QUIC, with a one-week iroh comparison. Stage 4 asks for a rented server and a domain. | The Mac mini as the first node; relay on an authorised device | Compatible: the Mac mini takes the rented server's place if it can be reached (§5.1) |
| 3 | Keys in OS storage | QS-DOC-01 R12 and ADR-0003 plan it. QS-VR-008 is open and was deferred by the owner. | Keys in OS secure storage | The owner's decision (§9, N7). Tests keep using a stand-in, never the real keychain. |
| 4 | TLS profiles | QS-DOC-01 says the PQ-only and High profiles would use MLKEM768 alone. The code uses the hybrid group everywhere. | Hybrid always | Make "X25519MLKEM768 only" the rule and correct the documents (F4). Done (ADR-0004). |
| 5 | Mobile | Roadmap: mobile in v2. The Android and iOS apps are in progress now. | The network on every device | Option A works the same way on phones. Option B on iOS needs the paid membership. |
| 6 | Groups | D7: QuantumShield's own group key management, not built | Device groups with key rotation and revocation | Pairwise first; device introductions next (listed for v1.1); groups later (stage N4) |
| 7 | Review | QS-VR-011: no independent review | — | Services reachable from the internet add attack surface: have them reviewed before relying on them for sensitive files |
| 8 | Exposure | QS-DOC-02 T-12 expects a signal before any session | Devices reachable from anywhere | Accept sessions from the internet only after an authenticated signal (F9) |

---

## 7. Staged plan

Each stage ends with its tests, and with the threat model, the known limitations and the vulnerability register brought up to date. No stage claims more than its tests show.

| Stage | What | Needs from the owner | Done when | Size |
|---|---|---|---|---|
| N0 | Decisions (§9). The Mac mini's reachability (§5.1). | Answers; the three facts in §5.1 | The decisions are recorded in an ADR. Done: ADR-0004 (2026-12-18). Still open: the three facts in §5.1, and N7. | — |
| N1 | Without servers: dual-stack IPv6 (endpoint, invitations, presence); candidate addresses tried in parallel; path type and round-trip time for each device; a connection migration test; negotiated-group tests (F2); updated citations (F3) | — | Two devices transfer files on an IPv6-only network (NAT64) and on a dual-stack one. A transfer carries on after switching from Wi-Fi to wired. | Small to medium |
| N2 | The coordination service (QS-DOC-03 §6) on the Mac mini or a rented server: mailboxes, rate limits, logs without identities or payloads, a pinned server key, a signal before every session (F9). Create network, Join network, Connect. | A reachable machine and a name (§5) | Two devices on different networks find each other through it. The malicious-server tests (dropped, replayed, forged and injected signals) cannot produce a session with the wrong device. | Medium |
| N3 | NAT traversal and relay: ICE with STUN, TURN (coturn) on the node, QUIC over the chosen path. The one-week iroh comparison, with an ADR. Strict mode as a path policy. | A second network for testing; a phone hotspot | Sessions succeed across the NAT test matrix, directly or relayed (the roadmap's target is 99%). The leak tests in §8 pass. | Large |
| N4 | Membership: device introductions, then groups (QS-DOC-03 §12), with epoch rotation and revocation that reaches the other devices | A protocol review of the additions | Joining once reaches all devices. A revoked device can no longer connect to any of them. | Large |
| N5 (optional) | System-wide VPN (option B) | The paid Apple Developer Program; Windows code signing; a decision on the tunnel protocol | Leak tests (DNS, IPv6, kill switch) pass on each platform | Several times N3 |

---

## 8. Tests

| Asked for | How |
|---|---|
| Different ISPs | Two machines on different ISPs (roadmap Stage 4); later, devices in other countries |
| Hotspot and carrier-grade NAT | A phone hotspot and mobile data. These usually sit behind carrier-grade NAT, often symmetric, so expect the relay. |
| IPv6 | An IPv6-only Wi-Fi network with NAT64 (macOS Internet Sharing can create one for testing), and a dual-stack network |
| NAT behaviour | A NAT lab on Linux network namespaces: full-cone, address-restricted, port-restricted and symmetric NATs in combination; UDP blocked, leaving only TURN over TLS; loss and latency with `tc netem` |
| Cryptographic test vectors | The existing known-answer tests, plus a handshake test that asserts X25519MLKEM768 (0x11EC) and one that a classical-only peer is refused (F2) |
| File data cannot leave the tunnel | Four checks (below) |
| Option B only | DNS leaks, IPv6 leaks, the kill switch, split-tunnel routes, and coexistence with other VPNs |

The four checks that file data cannot leave the tunnel:
1. **Structure:** only one code path sends file data, and it goes through the session's sealing. A test fails if another one appears.
2. **Capture:** send files containing unique, known byte patterns over direct and relayed paths. Capture traffic at both devices and on the relay. No pattern may appear.
3. **Strict mode:** cut the allowed path mid-transfer. The transfer must pause, and the capture must show nothing sent on a path the policy does not allow.
4. **Relay:** the relay's capture contains only QUIC packets.

Tests on real networks in several countries need devices there, or rented servers for a short time. That is the owner's call (§9, N12).

---

## 9. Decisions for the owner

**Status, 2026-12-18:**
- The owner accepted every recommendation below. [ADR-0004](adr/0004-private-network-approach.md) records them.
- N7 had no recommendation to accept, so it stays open.
- N2 waits for the reachability check in §5.1.
- N3: stage N3 built the node's own relay instead of TURN with coturn. [ADR-0005](adr/0005-connectivity-relay-and-iroh.md) proposes this change to D8; the owner has not decided (2026-12-19).

| # | Question | Recommendation | Why |
|---|---|---|---|
| N1 | Option A (inside QuantumShield) first, or option B (system-wide VPN)? | **A first**; B only for a concrete need | A reuses the existing stack and needs no privileges or paid accounts. B would build on A anyway. |
| N2 | Coordination node: the Mac mini, a rented server, or both? | **The Mac mini, if §5.1 shows it can be reached.** Otherwise a small rented server, with the Mac mini as a second relay. | Carrier-grade NAT without IPv6 makes a home machine unreachable |
| N3 | NAT traversal: keep D8 (ICE, STUN, TURN with coturn, and the one-week iroh comparison)? | **Keep D8** | Standard, maintained and self-hostable; nothing invented |
| N4 | By default, relay through your own node, or strict (direct only)? | **Allow your own relay by default, always shown.** Strict mode for each network. | Otherwise two devices behind symmetric NATs cannot connect |
| N5 | Membership: pairwise now, introductions next, groups later? | **Yes** | Groups need design work and a review first |
| N6 | AEAD: keep AES-256-GCM only (D2)? | **Keep** | One provider, and hardware AES on all supported platforms |
| N7 | Keys in the OS keystore (QS-VR-008)? | **Your decision.** If yes: opt-in, this device only, with tests on a stand-in. | It removes passphrase typing, and adds platform-specific code |
| N8 | TLS: X25519MLKEM768 only, in every profile? | **Yes**, and correct QS-DOC-01 | Matches the code and the request (hybrid always) |
| N9 | Join the paid Apple Developer Program? | **Not for option A.** It is needed for option B on Apple devices, and for signed releases anyway. | — |
| N10 | DHT discovery? | **Not now** (§4.5) | Third-party bootstrap nodes and metadata exposure |
| N11 | A domain name for the node? | **Yes**, with dynamic DNS if the address changes | Invitations stay valid when the address changes |
| N12 | Real-network tests in other countries? | Use devices of people you trust, or rented servers for a day | Cost and availability are yours to judge |
| N13 | An independent protocol review before relying on remote connections for sensitive files? | **Yes** | QS-VR-011 |

---

## 10. Not claimed

Stages N1 to N3 are built, and tested on one computer only, over loopback with simulated NATs (2026-12-19). No part of this plan has been tested on a real network. The audit, penetration test and protocol review are all **Not done**.

---

## 11. References

- QUIC and TLS: RFC 9000 (QUIC), RFC 9001 (using TLS to secure QUIC), RFC 9221 (QUIC datagrams), RFC 8446 (TLS 1.3).
- Hybrid key exchange:
  - RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3* (Proposed Standard, August 2026; formerly `draft-ietf-tls-ecdhe-mlkem`);
  - RFC 9954, *Hybrid key exchange in TLS 1.3* (Informational, July 2026; formerly `draft-ietf-tls-hybrid-design`).
- NAT traversal: RFC 8445 (ICE), RFC 8489 (STUN), RFC 8656 (TURN), RFC 7675 (consent freshness), RFC 8305 (Happy Eyeballs version 2).
- Addresses and NAT: RFC 4787 (NAT behaviour for unicast UDP), RFC 6598 (shared address space), RFC 8981 (IPv6 temporary addresses).
- Tunnelling: RFC 9484 (proxying IP in HTTP).
- Primitives: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), RFC 5869 (HKDF), RFC 9106 (Argon2).
- QuantumShield: QS-DOC-01 §5, QS-DOC-02, QS-DOC-03 §3, §6 and §12, QS-DOC-04 §2 and Stage 4, QS-DOC-05 §9, the known limitations, the vulnerability register, and ADR-0003.
