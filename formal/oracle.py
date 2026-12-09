#!/usr/bin/env python3
"""Goal-ranking oracle for the `pair_proof_origin` lemma in qsh.spthy.

Tamarin's default heuristic chases key derivations first and did not finish in 30 minutes.
This oracle settles protocol state first, then anything about the invitation secret PS and
the PairProof MAC (where `invitation_secret` and `pair_proof_secret` close the case), and
leaves key-derivation goals for last. An oracle only orders the search: it cannot make a
false lemma verify.

    tamarin-prover --heuristic=o --oraclename=formal/oracle.py \
        --prove=pair_proof_origin formal/qsh.spthy
"""
import sys

goals = []
for line in sys.stdin:
    num, sep, text = line.rstrip("\n").partition(":")
    if sep and num.strip().isdigit():
        goals.append((int(num), text))


def rank(text):
    ku = "KU(" in text
    if "▶" in text and not ku:
        return 0  # protocol state and fact premises
    if ku and ("'pair proof'" in text or "~ps" in text):
        return 1
    if "splitEqs" in text or "∥" in text or "Disj" in text or "KU( ~" in text:
        return 2  # case splits, fresh names
    if "KU( senc(" in text:
        return 3
    if ku and ("kdf(" in text or "^" in text or "sign(" in text or "mac(" in text):
        return 9
    return 5


for n, _ in sorted(goals, key=lambda g: (rank(g[1]), g[0])):
    print(n)
