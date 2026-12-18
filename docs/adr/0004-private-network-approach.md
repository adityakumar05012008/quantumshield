# ADR-0004: Private network approach

- **Status:** Accepted by the owner on 2026-12-18, except N7, which stays open. **Nothing is built.**
- **Date:** 2026-12-18
- **Context documents:** [Private network plan](../private-network-plan.md), QS-DOC-01 §5, QS-DOC-02 (AD-3, AD-4, G-11, T-12), QS-DOC-03 §6 and §12, QS-DOC-04 Gate 0 (D2, D7, D8) and Stage 4, QS-VR-008, QS-VR-011

## Context

The owner asked for a post-quantum private network:

- devices in different countries on one private network;
- for each device, whether its path is direct or relayed, and its latency;
- split tunnelling by default;
- a strict mode, in which file data never leaves the authenticated tunnel.

The owner's Mac mini is to be the first coordination node and an optional relay. It must never decrypt, and never hold keys or plaintext.

The [private network plan](../private-network-plan.md):

- reviews the current networking and cryptography;
- compares two ways to build the network: inside QuantumShield's own connections (option A), or as a system-wide VPN (option B);
- lists thirteen decisions, with a recommendation for each.

The owner accepted the recommendations.

## Decision

| # | Decision |
|---|---|
| N1 | Build the private network inside QuantumShield's own connections first (option A). Build a system-wide VPN (option B) only if, once A works, there is a concrete need for other apps' traffic. |
| N2 | The Mac mini is the coordination node and relay **if it can be reached from the internet** (plan §5.1). Otherwise a small rented server provides the reachable part, and the Mac mini becomes a second relay. **The reachability check has not been done yet.** |
| N3 | Keep Gate 0 D8: ICE with STUN, TURN with coturn, QUIC over the chosen path, and the one-week comparison with iroh. |
| N4 | Relaying through the owner's own node is allowed by default, and always shown. Strict mode can be chosen for each network. |
| N5 | Pairwise pairing now, device introductions next, groups later. Groups get a design review before they are built. |
| N6 | Keep Gate 0 D2: AES-256-GCM is the only AEAD. |
| N7 | **Open.** Whether to keep keys in the OS keystore is the owner's decision. Until then, QS-VR-008 stays deferred and ADR-0003 stays Proposed. |
| N8 | TLS uses X25519MLKEM768 only, in every profile, and never falls back to a classical group. This covers the QUIC connections between devices, which already work this way, and the connection to the coordination node once it is built (stage N2). QS-DOC-01 and QS-DOC-03 have been corrected to say so. |
| N9 | Option A does not need the paid Apple Developer Program. Option B on Apple devices needs it, and so do signed releases. |
| N10 | No DHT discovery for now. Revisit it if the coordination node proves hard to keep running. |
| N11 | The node gets a domain name, with dynamic DNS if its address changes. |
| N12 | Real-network tests in other countries use devices of people the owner trusts, or servers rented for a short time. The countries and the budget are settled when stage N3 starts. |
| N13 | Have the protocol independently reviewed before relying on remote connections for sensitive files. |

## Consequences

- **Scope of option A.** It adds no new cryptography and no privileged components. The new parts are roadmap Stage 4 plus the plan's stage N1: IPv6, a coordination service, ICE, and a TURN relay.
- **What comes next.**
  - Stage N1 needs nothing more from the owner. It covers IPv6, the path and latency for each device, and tests that assert the negotiated TLS group.
  - Stage N2 needs the reachability check (plan §5.1) and a domain name.
- **Review before relying on it.** Services reachable from the internet add attack surface. Sensitive files should not rely on them before the review in N13 (QS-VR-011).
- **What this record does not claim.** It makes no claim about security or connectivity. No part of the private network is built or tested. The audit, penetration test and protocol review are all **Not done**.
