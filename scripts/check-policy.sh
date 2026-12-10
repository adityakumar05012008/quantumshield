#!/bin/sh
# Fails if QuantumShield source code references RSA or disables the unsafe-code ban, or if a
# GitHub Action is not pinned to a commit SHA.
# Run from the repository root. Used by CI alongside clippy's disallowed-types list.
set -eu
status=0
if grep -RInE '\b(rsa|RSA_[A-Z0-9_]+|Rsa[A-Z][A-Za-z]+)\b' --include='*.rs' --exclude-dir=target --exclude-dir=node_modules crates apps fuzz 2>/dev/null \
   | grep -vE '^\S+:\s*[0-9]+:\s*//' ; then
  echo "policy: RSA reference found (QuantumShield forbids RSA)" >&2
  status=1
fi
if grep -RIn 'allow(unsafe_code)' --include='*.rs' --exclude-dir=target --exclude-dir=node_modules crates apps fuzz 2>/dev/null; then
  echo "policy: unsafe_code allowance found" >&2
  status=1
fi
# Every third-party GitHub Action is pinned to a full commit SHA (QS-DOC-02 T-25; a moved
# tag must not change what CI runs). Local actions (./...) are exempt.
if grep -RInE '^\s*(-\s*)?uses:' .github 2>/dev/null \
   | grep -vE 'uses:\s*\./' \
   | grep -vE 'uses:\s*[^@[:space:]]+@[0-9a-f]{40}(\s|$)'; then
  echo "policy: GitHub Action not pinned to a full commit SHA" >&2
  status=1
fi
exit $status
