# ADR-0005: NAT traversal and relay: ICE with coturn, the node's own relay, or iroh

- **Status:** **Proposed.** The owner decides. Stage N3 built option B below, behind an interface, so that the decision can still go another way. The owner has not accepted any of it. **R2 (postpone iroh) is overtaken:** on 2026-12-22 the owner asked for devices on different networks to connect with nothing to set up, and iroh was built in for that ([ADR-0006](0006-lines-over-iroh.md)). R1, R3 and R4 stay open and are about the coordination node only.
- **Date:** 2026-12-18 (built as option B: 2026-12-19)
- **Context documents:** [ADR-0004](0004-private-network-approach.md) (N3, N4, N8), [private network plan](../private-network-plan.md) §4.1, §5.2, §8, QS-DOC-01 §5.1, QS-DOC-04 Gate 0 (D1, D8) and Stage 4, QS-DOC-05 §9 and §11, QS-VR-025, QS-VR-026

## Context

Stage N2 gave paired devices on different networks a way to find each other: a coordination node that passes sealed envelopes and tells each device the address it sees it at. Both devices then connect to each other at the same time, which gets through many NATs. It does not get through:

- networks that give each destination its own port ("symmetric NAT", common on mobile data with carrier-grade NAT);
- firewalls that block unsolicited UDP.

Stage N3 is meant to close that gap: NAT traversal, a relay, and strict mode as a path policy, with sessions succeeding across the NAT test matrix (the roadmap's target is 99%).

ADR-0004 (N3) kept Gate 0 decision D8: ICE with STUN, TURN with coturn, QUIC over the chosen path, and a time-boxed comparison with iroh. This record is that comparison. **It is a comparison on paper.** It rests on the projects' documents and release notes, read on 2026-12-18. No iroh or coturn code was built or run for it, and no option has been tested on real networks.

### Constraints

- **D1:** aws-lc-rs is the only provider of cryptographic primitives (Argon2id aside).
- **N8:** every TLS connection uses X25519MLKEM768 only, with no fallback to a classical group.
- No RSA, and no cryptography of the project's own design.
- **QSH carries the security claims.** Every session is authenticated end to end by QSH (ML-KEM, ML-DSA) and bound to its QUIC connection. A relay or node must never decrypt, and never hold device keys or plaintext.
- The owner's Mac mini, or a small rented server, runs the node.

## Options

### A. ICE, STUN and TURN with coturn (D8 as written)

An ICE agent (RFC 8445) gathers host, server-reflexive (STUN, RFC 8489) and relayed (TURN, RFC 8656) candidates and runs connectivity checks. quinn runs over the selected pair through an `AsyncUdpSocket` adapter. coturn runs on the node machine as a second server.

- **For:**
  - Standard protocols, widely deployed and reviewed.
  - TURN over TLS on TCP port 443 reaches networks that block UDP.
  - Consent freshness (RFC 7675) and ICE restarts are specified.
- **Against:**
  - **Authentication needs MD5.** coturn's long-term credentials derive the key as MD5(username:realm:password) and protect messages with HMAC-SHA1. Its own status file says RFC 8489's SHA-256 password algorithm and MESSAGE-INTEGRITY-SHA256 are not implemented. The shared-secret ("REST API") mode also uses HMAC-SHA1.
    - aws-lc-rs offers HMAC-SHA1 only as a legacy algorithm, and no MD5 at all.
    - A TURN client would need a second primitive provider, an exception to D1.
    - These keys only control who may use the relay: the relayed QUIC packets stay protected end to end.
  - **A second server in C** (coturn, with OpenSSL for TLS), with its own ports: 3478, 5349, and a relay port range (49152–65535 by default). Each is more for the owner to forward, update and watch.
  - **Integration is the largest of the three.** Rust ICE crates are WebRTC-shaped: webrtc-rs is "under active development", and the sans-IO ones have incomplete TURN clients (QS-DOC-01 §5.1). The roadmap sized Stage 4 at 6–8 engineer-weeks with this design.
  - CI tests on loopback would need coturn installed on every runner.

### B. The node's own relay and address checks (built in stage N3)

The coordination node from N2 gains two things:

- **A second observation.** A probe port, a second QUIC listener with the same pinned certificate, tells each device the address it sees there. If it differs from the main port's observation, the device's NAT gives each destination its own mapping (QS-DOC-05 §11.1).
- **A relay.** A device holds a random relay slot on the node and announces it in sealed envelopes to its paired devices only. A paired device opens a channel to that slot. The node then copies QUIC packets between the two devices' connections. Those connections are QUIC with X25519MLKEM768, pinned like every node connection. The relayed packets are the devices' own end-to-end QUIC packets, which the node cannot read (QS-DOC-05 §11.3).

On the device, a relayed session is an ordinary QUIC connection on a second endpoint, whose "socket" is the relay channel. QSH, the envelope check, pinning and the transfer engine are unchanged. The relay sits behind an interface (`qs_net::relay`), so a TURN client or iroh could replace it without touching sessions.

- **For:**
  - No new primitive, no MD5 or SHA-1, and X25519MLKEM768 on every hop (device to node, node to device, and end to end).
  - No second server: one process and one UDP port, plus the probe port.
  - The smallest change from N2: hole punching, F9 admission and the malicious-node tests all carry over.
  - Every test runs on loopback in CI, including a simulated symmetric NAT.
  - The relay never sees device identities, as with N2's mailboxes. Slots are random, picked anew each time the app starts, and announced only inside sealed envelopes.
- **Against:**
  - **A protocol of the project's own.** The framing is new: relay frames, slots and channels. The cryptography is not. It needs the independent review of ADR-0004 N13 before anyone relies on it.
  - **UDP only.** Networks that block UDP block the node too. A TCP and TLS fallback for the node connection could carry the same frames, but it is not built.
  - **Relay over a reliable stream.** Relayed QUIC packets travel inside a QUIC stream, as iroh's relays and Tailscale's DERP do over TCP. Loss on the node link shows up as delay rather than loss. The node drops packets when a device falls behind, so the inner QUIC connection's congestion control still works.
  - **No upgrade from relayed to direct within a session.** A relayed session stays relayed until it ends. The next session tries direct paths first again.
  - **Less refined hole punching than ICE.** There are no paced connectivity checks and no port prediction, only simultaneous QUIC attempts (N2) plus the NAT classification.
  - The node sees which connections relay to each other, and how much. That is metadata it could already infer from the envelopes' timing (QS-VR-025).

### C. iroh (n0)

iroh connects endpoints by public key. Its QUIC implementation, noq (a hard fork of quinn), adds QUIC multipath and NAT traversal. Relays (iroh-relay) carry packets over HTTPS with a WebSocket upgrade on TCP port 443. They also answer QUIC address discovery. Discovery uses DNS, pkarr records or a static map.

Facts checked on 2026-12-18:
- iroh 1.0 was released on 2026-06-15, and 1.7.0 on 2026-12-10.
- Since 1.7.0, iroh prefers X25519MLKEM768 in every build. An application can restrict TLS to that group by giving the endpoint its own rustls provider, and aws-lc-rs is supported.
- Endpoint identities are Ed25519 keys. n0 announced a 2.0 release whose only change is the identity (likely a hash of an Ed25519 key and an ML-DSA key). The form and the compatibility with 1.x were not decided.
- The repository carries MIT and Apache-2.0 licence files.
- n0 says about 95% of traffic flows directly between devices in practice. This is the vendor's figure; it was not verified here.

- **For:**
  - The most capable NAT traversal of the three. Paths are part of the QUIC connection, so a relayed session can move to a direct path once hole punching succeeds.
  - Relays over TCP port 443 reach networks that block UDP.
  - Maintained and released often, by a team whose product this is.
  - iroh-relay can be self-hosted.
- **Against:**
  - **It replaces the transport that N1 and N2 just built and tested**: the endpoint, certificate pinning by fingerprint, the exporter binding, parallel attempts, migration and the node client. QSH's binding to the connection would move to noq's exporter, which would need checking again.
  - **Device identities on the wire.** The relay and any discovery service see each device's long-lived Ed25519 EndpointId. That links a device across networks and sessions, unless the project rotated endpoint keys itself. Today the node sees no stable identifier at all.
  - **An identity change is coming** (2.0), with compatibility not decided. Adopting 1.x now risks a second migration within months.
  - **A large dependency tree** to review: noq, iroh, the relay client, DNS and pkarr. The project keeps a `cargo-vet` gap open already (QS-VR-010).
  - **Keeping X25519MLKEM768-only on every connection** needs a custom provider. Under N8, every relay and discovery server the devices use must then offer the group, as n0's own advice warns.
  - A WebSocket-blocking proxy stops iroh's relays (iroh documentation).

### Comparison

| | A. ICE + coturn | B. Node relay (N3) | C. iroh 1.7 |
|---|---|---|---|
| Standards | RFC 8445, 8489, 8656 | The project's own framing over QUIC (RFC 9000) | n0's protocols; NAT traversal as an informational draft |
| Cryptography | MD5 and HMAC-SHA1 for TURN credentials: an exception to D1 | Nothing new; X25519MLKEM768 on every hop | X25519MLKEM768 if restricted; Ed25519 identities in the clear to relays |
| On the node machine | coordination node + coturn (C, OpenSSL); 3 ports + a relay range | one process; 2 UDP ports | iroh-relay (TCP 443 + a QUIC port) + discovery, or the coordination node as discovery |
| Networks that block UDP | Yes (TURN over TLS on 443) | No (future: TCP fallback) | Yes (WebSocket on 443), unless a proxy blocks WebSocket |
| Relayed to direct within a session | Possible through the adapter, not trivial | No | Yes |
| What the relay learns | Addresses, timing, volume; usernames | Addresses, timing, volume; random slots | Addresses, timing, volume; long-lived EndpointIds |
| Effort from today | Largest (Stage 4 estimate: 6–8 engineer-weeks) | Smallest: built in this stage | Large: replaces N1/N2's transport |
| Tests in CI on loopback | Need coturn on each runner | Yes, pure Rust, built | Yes (relay in-process), not built |
| Review burden | coturn and ICE crates; MD5 exception | New framing (N13) | iroh + noq tree; identity migration |

## Recommendation

**B now, as built in stage N3.** Then decide with real-network measurements:

1. **Keep B** if the NAT test matrix on real networks reaches the target. That needs a second network and a phone hotspot (ADR-0004 N12).
2. **Add a TCP and TLS 1.3 fallback for the node connection** if tests show networks that block UDP. It would use X25519MLKEM768 and carry the same relay frames. This is preferred to coturn: no MD5, no second server.
3. **Revisit iroh** if direct connections fall short of the target and multipath upgrades would close the gap. Do it after iroh's 2.0 identity change has settled, with a real one-week bake-off against the same tests. The `qs_net::relay` interface and the unchanged QSH layer keep that option open.

**This departs from D8 and ADR-0004 N3** ("TURN with coturn"). It is the owner's decision. If the owner keeps D8, a TURN client can replace the node relay behind the same interface. The D1 exception for MD5 would then need its own decision.

## What the owner is asked to decide

| # | Question | Recommendation |
|---|---|---|
| R1 | Relay through the node's own protocol (B) instead of TURN with coturn (A)? | Yes, for now (above) |
| R2 | Postpone iroh until after its 2.0 identity change, and decide then on measurements? | Yes. *Overtaken on 2026-12-22 by [ADR-0006](0006-lines-over-iroh.md)* |
| R3 | Allow a TCP fallback for the node connection later, if real tests show networks that block UDP? | Yes, as a separate stage with its own review |
| R4 | Relay on by default on the node, with the limits in QS-DOC-05 §11.4? Anyone who knows the node address can relay through it, within those limits. | Yes for a node whose address you share only with your own devices; otherwise run it with `--no-relay`. An access key for the relay would be a later addition. |

## Consequences

- **If accepted:**
  - the relay protocol joins the independent review (N13, QS-VR-011);
  - QS-DOC-01 §5.1 and QS-DOC-04 D8 are updated to say the relay is the node's own;
  - the roadmap's coturn deployment is dropped.
- **If D8 is kept instead:** a TURN client is written behind `qs_net::relay`, and the MD5 exception to D1 is decided separately. The probe port, the path policy and the candidate order stay as built.
- **Either way,** nothing in QSH, the envelopes or the transfer engine changes, and strict mode works the same.

## Not claimed

- No option has been tested on a real network.
- The success-rate target is unmeasured.
- The relay protocol has not been independently reviewed.
- Nothing here says the private network is secure, or that it works on any particular network.

## Sources

Read on 2026-12-18.

- **coturn:**
  - [STATUS.md](https://github.com/coturn/coturn/blob/master/STATUS.md): RFC 8489 authentication additions not implemented;
  - [README.turnserver](https://github.com/coturn/coturn/blob/master/README.turnserver): REST API credentials, default ports and relay range;
  - latest release `4.19.2`, 2026-11-19 (GitHub releases).
- **iroh and noq:**
  - [iroh 1.7.0 release post](https://www.iroh.computer/blog/iroh-1-7-0): X25519MLKEM768 by default; restricting the groups through a crypto provider;
  - ["iroh, the NSA and PQC"](https://www.iroh.computer/blog/iroh-the-nsa-and-pqc): Ed25519 identities, planned 2.0 identity change;
  - [iroh releases](https://github.com/n0-computer/iroh/releases): 1.7.0 on 2026-12-10;
  - [heise, "Iroh 1.0 turns the internet into a secure localhost"](https://www.heise.de/en/news/Iroh-1-0-turns-the-internet-into-a-secure-localhost-11337046.html): the 1.0 release and n0's 95% figure;
  - [noq announcement](https://iroh.computer/blog/noq-announcement): the hard fork of quinn, with multipath and NAT traversal;
  - [draft-bruynooghe-n0-quic-nat-traversal-00](https://datatracker.ietf.org/doc/draft-bruynooghe-n0-quic-nat-traversal/00/): informational draft;
  - [iroh networking documentation](https://docs.iroh.computer/configuring-networks): relays over HTTPS and WebSocket on TCP 443; proxies that block WebSocket;
  - [iroh 0.91.0 post](https://www.iroh.computer/blog/iroh-0-91-0-the-last-relay-break): relays use WebSocket only.
- **aws-lc-rs 1.19.0** source: `hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY` exists, and no MD5 digest is offered.
- **RFCs:** 8445 (ICE), 8489 (STUN, §18.5 password algorithms), 8656 (TURN), 7675 (consent freshness), 4787 (NAT behaviour), 9000 (QUIC), 10024 (X25519MLKEM768 in TLS).
