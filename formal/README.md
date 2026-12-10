# Formal models

| File | Covers | Status |
|---|---|---|
| `qsh.spthy` | QSH v1 handshake: session mode, pairing by invitation, pairing by address with fingerprints compared (QS-DOC-03 §4–§5) | **Run 2026-12-10 with Tamarin 1.12.0 / Maude 3.5.1.** All 17 lemmas verified (table below). |
| `oracle.py` | Goal ordering for one helper lemma (`pair_proof_origin`) | Used by the command below |

**What "verified" means here.** Tamarin found no counterexample to the lemma in this
*symbolic* (Dolev-Yao) model, for unboundedly many sessions. The primitives are idealised:
signatures are perfect, the KEM is a perfect one-way function with no implicit rejection,
hashes and KDFs are free function symbols. That is evidence about the protocol's logic. It is
not a computational proof, says nothing about the implementation, and covers only what the
model contains (see the header of `qsh.spthy` for the abstractions and what is not modelled).
It does not replace external review (QS-DOC-03 §18).

## Results

Tamarin 1.12.0, Maude 3.5.1, final `qsh.spthy`, 2026-12-10, after pairing by address was
added. One process per lemma, six at a time on a 10-core Apple-silicon Mac; times are wall
clock and include about 20 s of loading and checks per run.

| Lemma | Property | Result |
|---|---|---|
| `executable_session` | Sanity: an honest session can complete with no reveals | Verified (exists-trace), 14 steps, 35 s |
| `executable_pairing` | Sanity: an honest invitation pairing can complete | Verified (exists-trace), 16 steps, 82 s |
| `session_initiator_agreement` | When I completes, R ran a matching session: injective agreement on channel binding, ClientHello (suite, mode) and ServerHello. Unless R's identity key leaked first | Verified, 20 steps, 24 s |
| `session_responder_agreement` [reuse] | When R completes, I ran a matching session with R, including the same application key: injective agreement. Unless I's identity key leaked first | Verified, 37 steps, 45 s |
| `session_key_secret_if_mlkem_holds` | I's session key stays secret even if **every X25519 secret** leaks (quantum attacker), as long as this session's ML-KEM key does not. Identity keys may leak afterwards (forward secrecy), and I's own at any time (KCI) | Verified, 36 steps, 58 s |
| `session_key_secret_if_x25519_holds` | I's session key stays secret even if **every ML-KEM key** leaks, as long as both X25519 ephemerals of this session do not. R's identity key may leak only afterwards | Verified, 60 steps, 40 s |
| `session_key_secret_responder_view` | R's session key stays secret if this session's ML-KEM key does not leak and I's identity key did not leak first (X25519 may be fully broken) | Verified, 12 steps, 30 s |
| `invitation_secret` (helper) | The invitation secret PS is known to the adversary only after it is revealed | Verified, 4 steps, 39 s |
| `pair_proof_secret` (helper) | The adversary knows a PairProof MAC only if the joiner computed it, or PS leaked | Verified, 9 steps, 38 s |
| `pair_proof_origin` (helper) | A PairProof the inviter accepts was computed by a joiner over the same transcript hash, unless PS leaked first | Verified with `oracle.py`, 13 steps, 40 s |
| `pairing_joiner_agreement` | The device the joiner pairs with holds the key the QR code commits to, and ran this exact handshake. Unless the inviter's identity key leaked first | Verified, 12 steps, 29 s |
| `pairing_inviter_agreement` | The key the inviter is about to trust belongs to the device that scanned this invitation, in this exact handshake. Unless PS leaked first; ephemerals and identity keys may leak | Verified, 6 steps, 27 s |
| `pairing_key_secret` | The pairing session key stays secret unless the inviter's identity key leaked first or an ML-KEM key leaked | Verified, 37 steps, 68 s |
| `executable_pairing_manual` | Sanity: an honest pairing by address can complete on both devices with no identity key revealed | Verified (exists-trace), 24 steps, 86 s |
| `pairing_manual_joiner_agreement` | Pairing by address, joiner's view: the device it pairs with is the one whose fingerprint its user compared, and that device ran this exact handshake (agreement on channel binding, ClientHello, ServerHello). Unless that device's identity key leaked first | Verified, 13 steps, 35 s |
| `pairing_manual_inviter_agreement` | Pairing by address, inviter's view: the key it is about to trust belongs to the device whose fingerprint its user compared, which ran this exact handshake and derived the same application key. Unless that device's identity key leaked first. Nothing else protects this side: there is no invitation secret | Verified, 30 steps, 46 s |
| `pairing_manual_key_secret` | The pairing-by-address session key stays secret unless the inviter's identity key leaked first or an ML-KEM key leaked | Verified, 37 steps, 50 s |

The three agreement lemmas for pairing by address are non-injective (they say a matching
run exists, not that it is matched only once). **Negative check:** with the comparison
removed from a scratch copy of the model (each approving rule accepts any key it receives),
Tamarin falsifies both `pairing_manual_joiner_agreement` and
`pairing_manual_inviter_agreement` with 12-step attack traces (19 s and 25 s): a
man-in-the-middle pairs with each side. So the comparison is what carries these
properties, which is why the app refuses to approve until the user confirms every group
matches (QS-DOC-02 §9, item 3).

The adversary controls the network and may additionally: reveal any identity key at any
time; reveal X25519 ephemerals (standing in for a quantum attacker); reveal ML-KEM
decapsulation keys (standing in for a break of ML-KEM); reveal an invitation secret
(a photographed QR code). Each lemma states which of these it excludes, and when.

## What the first run found

1. **A modelling error, not a protocol flaw.** The first `session_initiator_agreement`
   required the responder to have *expected this initiator* when it signed. Tamarin found a
   12-step trace where the responder signs for a different expected peer. In QSH that is
   intended: the initiator's identity is sent only after the responder authenticates, so
   the responder's signature cannot name it (identity hiding, QS-DOC-03 §7.4). The lemma
   now states agreement on the transcript (channel binding, ClientHello, ServerHello), and
   the responder's view of the initiator is covered by `session_responder_agreement`.
2. **Two lemmas did not finish** with the default proof search. Helper lemmas fixed that
   without changing the protocol rules: `session_responder_agreement` is reused for the
   responder's key-secrecy view; `invitation_secret`, `pair_proof_secret` and
   `pair_proof_origin` break inviter agreement into steps. `pair_proof_origin` still needed
   `oracle.py` to order its goals (the default heuristic and heuristics `C` and `i` ran 15 to
   30 minutes without finishing). The helpers are lemmas, proven like the rest; nothing is
   assumed.
3. **Tooling.** Tamarin's derivation checks time out at the default 5 s on this model, which
   prints a well-formedness warning; `--derivcheck-timeout=0` lets them finish (all pass).
   One rule had variable names that differed only in case, which Tamarin rejects.

## Running

Tamarin needs Maude. On macOS with Homebrew (Homebrew may ask you to trust the tap's
formulas first: `brew trust --formula tamarin-prover/tap/tamarin-prover`, and likewise for
`maude` and `libbuddy`):

```bash
brew install tamarin-prover/tap/tamarin-prover
```

Every lemma except `pair_proof_origin`, with the default heuristic:

```bash
tamarin-prover --derivcheck-timeout=0 --prove formal/qsh.spthy
```

`pair_proof_origin` with the oracle:

```bash
tamarin-prover --derivcheck-timeout=0 --heuristic=o --oraclename=formal/oracle.py --prove=pair_proof_origin formal/qsh.spthy
```

The numbers above come from one process per lemma (`--prove=<lemma>`, `+RTS -N1`), on an
Apple-silicon Mac.

## Planned (QS-DOC-03 §18)

- KeyUpdate and the PQ rekey: post-compromise security against a passive adversary.
- Identity hiding for the initiator. This needs an observational-equivalence (diff) model.
- Negotiation with several offered suites (no downgrade).
- Session-state compromise and erasure.
- Signaling envelopes. The group protocol is planned for Stage 6.
