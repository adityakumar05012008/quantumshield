# ADR-0006: Devices on different networks connect by themselves, through iroh and public relays

- **Status:** **Built at the owner's request; four consequences need the owner's approval** (R1 to R4 below).
- **Date:** 2026-12-22
- **Context documents:** [ADR-0004](0004-private-network-approach.md) (N3, N4, N8), [ADR-0005](0005-connectivity-relay-and-iroh.md) (whose R2, "postpone iroh", this overtakes), QS-DOC-04 Gate 0 (D1), QS-DOC-05 §12 (how it works), QS-VR-010, QS-VR-030, QS-VR-031

## Context

On 2026-12-22 the owner asked that two paired devices on different networks connect **within the app, with nothing extra for the user to do**, and left open how.

Until then there were two ways, and each asks something of the user:

- a coordination node (QS-DOC-05 §9): someone has to run a server with a public address, and its address has to be entered on every device;
- Tailscale (QS-DOC-05 §5): a second app and a sign-in on every device.

So the requirements are: no account, no sign-in, no address to type, no server of the user's or the owner's, and no cost. Everything else stays as it was: QSH carries every security claim, a relay can read nothing, X25519MLKEM768 only (N8), no RSA, no cryptography of the project's own, no secrets in the program.

Two devices behind home routers or on mobile data cannot find each other without help from some machine that both can reach. "No server of yours" therefore means "a server of somebody else's". The question is whose, and what it learns.

## Options

### A. Tailscale built into the app

Tailscale's [`tsnet`](https://tailscale.com/docs/features/tsnet) library puts a program into a tailnet without the Tailscale app. But each device still has to join one: the user signs in, or the program holds an auth key. A key built into the app would be a secret that anybody can take out of it, and every user's devices would then be in one tailnet that belongs to the key's owner. It would also bring a Go runtime into the app. **It cannot meet the requirement.**

### B. The project's own node on a rented server

This works without anything for the user to do once the app knows the node's address. But the owner would have to rent, pay for, update and watch a server, which they said they do not want. The node also speaks UDP only (ADR-0005).

### C. iroh with the public relays of its makers

iroh (n0) connects two endpoints by public key. Relay servers introduce them and carry their packets until a direct path through both NATs is found, or for good if none is. n0 runs four such relays that anyone may use, free and without an account. **Chosen.**

### D. ICE with public STUN servers

Public STUN servers exist, but they only tell a device its address. There is no free public TURN relay to fall back on, and the two devices would still need a server through which to exchange candidates.

## Decision

**iroh 1.7.0, as a carrier that is not trusted with anything**, in a crate of its own (`crates/qs-line`), on by default with a switch.

ADR-0005 had five objections to iroh. They were made against iroh **as the transport**. As a carrier underneath the existing one, most of them fall away:

| Objection in ADR-0005 | Now |
|---|---|
| It replaces the transport that N1 and N2 built and tested. | It replaces nothing. It carries the devices' own QUIC packets, as the node's relay does, behind the interface kept for that (`qs_net::relay`). TLS, certificate pin, channel binding, QSH and transfers are the same code as on a LAN. |
| A relay sees each device's long-lived identity. | There is none. A device has another identity on each line, derived from the pair's signaling key, and it changes after every session (QS-DOC-05 §12.2). Nothing is published or looked up. |
| An identity change is coming with iroh 2.0, compatibility undecided. | Both devices derive the identities, and only `qs-line` knows their form. Moving to 2.0 means that both devices need the new version of the app; pairings stay. |
| A large dependency tree to review. | **Still true** (R3 below, QS-VR-010). |
| Every relay must offer X25519MLKEM768. | Checked: all four do, with TLS 1.3 and certificates signed with ECDSA. `qs-line` allows nothing else, so a relay that stops doing so stops being used. |

Decided on the way:

1. **The app's own QUIC runs inside the line**, instead of QSH directly on iroh's connection. That costs some overhead (each packet is encrypted twice), and keeps one transport to review, one channel binding and one set of close codes.
2. **Packets travel as datagrams, not in a stream.** Measured through a public relay: in a stream, a queue of up to 29 seconds built up; as datagrams at most 4 seconds.
3. **No discovery service, port mapping or metrics** of iroh are used, and those of its features are not compiled in where they can be left out.
4. **Strict mode switches it off**, because it means "no relay" (N4). The user can also switch off this alone.
5. **Pairing works this way too** (QS-DOC-05 §12.4). Otherwise two devices that are never on one network could not be paired.

## Consequences

- **A third party now sees metadata by default.** Before, no server of anybody's was involved unless the user set one up. n0's relays see the devices' internet addresses, when they are online, which two endpoints talk and how much; never contents, names or device IDs (QS-DOC-05 §12.7, QS-VR-030). They are contacted only once a device is paired or an invitation is open.
- **The relays are not ours, and nobody promises anything about them.** n0 describes them as meant for ["development and hobby use only"](https://docs.iroh.computer/iroh-services/relays/public), and [limits their speed](https://docs.iroh.computer/relays/rate-limiting). If they are down, or n0 closes them, devices on different networks no longer find each other this way. Devices on one network, over a VPN or with a node are not affected.
- **Without a direct path it is slow:** about 1 Mbit/s was measured. A photo takes about half a minute, a gigabyte more than two hours.
- **More code that handles packets from the internet.** iroh and what it uses take in packets before anyone is authenticated. That belongs in the audit's scope (QS-VR-031).
- **Networks that block UDP** no longer stop two devices: iroh's relays are also reached over HTTPS on TCP port 443. The app was not tested on such a network.
- The coordination node and Tailscale keep working, and are optional.

## What the owner is asked to approve

| # | Question | As built |
|---|---|---|
| R1 | Contact n0's public relays by default, with the metadata they see? | Yes. The other way round (off until switched on) would be "something extra". The settings say who runs them and what they see. |
| R2 | An exception to **D1** ("aws-lc-rs is the only provider of cryptographic primitives") for the carrier? iroh signs with its endpoint keys using `ed25519-dalek` and `curve25519-dalek`, and uses `sha2` and `blake3`. | Yes, for the carrier only. TLS, there too, uses aws-lc-rs. No security claim depends on it, and a test keeps the rest of the code from using iroh. |
| R3 | Four new dependencies with licences that were not on the list: `foldhash` and `slotmap` (Zlib), `spez` (BSD-2-Clause), `webpki-roots` (CDLA-Permissive-2.0)? | Yes, each as an exception for that one crate. All four are permissive licences; none asks for more than keeping the notice. |
| R4 | Before the app goes to more than a few people: relays of our own, rented from n0 or self-hosted ([iroh-relay](https://github.com/n0-computer/iroh))? | Not built, but prepared: `Relays::custom`. The public ones are for development. |

If the owner says no to R1, one line changes the default (`stored_internet`); if no to R2 or R3, the crate and its use come out again, and everything else works as before.

## Not claimed

- No independent review of any of this has taken place.
- That a direct path is found in most cases is n0's experience, not a measurement of ours.
- Nothing here says that it works on every network. What has been tested is in QS-DOC-05 §8 and the [test record](../test-reports/lines.md).

## Sources

Read on 2026-12-22:

- [iroh: public relays](https://docs.iroh.computer/iroh-services/relays/public) and [rate limits](https://docs.iroh.computer/relays/rate-limiting);
- [iroh 1.7.0](https://www.iroh.computer/blog/iroh-1-7-0): the hybrid key exchange, and how to allow nothing else;
- ["iroh, the NSA and PQC"](https://www.iroh.computer/blog/iroh-the-nsa-and-pqc): the identity change planned for 2.0;
- [Tailscale: tsnet](https://tailscale.com/docs/features/tsnet);
- the source of iroh 1.7.0 and iroh-relay 1.7.0.
