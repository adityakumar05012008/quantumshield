# Formal models

| File | Covers | Status |
|---|---|---|
| `qsh.spthy` | QSH v1 handshake: session mode, pairing by invitation (QS-DOC-03 §4–§5) | **Draft, not yet run.** Not parsed or proven. |

**Status of the evidence.** No lemma in this folder has been proven. The model was written
alongside the Stage 3 prototype but has not been run, because Tamarin is not installed on the
development machine. Until it runs, it is a statement of the properties we intend to prove. It
is not evidence that they hold. Formal models also cover only what they abstract. See the
header of each file for the abstractions and what is not modelled.

## Running

Tamarin needs Maude. On macOS with Homebrew:

```bash
brew install tamarin-prover/tap/tamarin-prover
```

```bash
tamarin-prover --prove formal/qsh.spthy
```

Expect the first run to need fixes. Likely fixes are a sources lemma for the pattern-matched
encryptions and helper lemmas for the injective-agreement proofs.

## Planned (QS-DOC-03 §18)

- Manual-fingerprint pairing, with the comparison modelled as an authentic channel of
  fingerprints.
- KeyUpdate and the PQ rekey: post-compromise security against a passive adversary.
- Identity hiding for the initiator. This needs an observational-equivalence (diff) model.
- Negotiation with several offered suites (no downgrade).
- Session-state compromise and erasure.
- Signaling envelopes. The group protocol is planned for Stage 6.
