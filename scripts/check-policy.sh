#!/bin/sh
# Fails if QuantumShield source code references RSA or disables the unsafe-code ban, if a program
# contains a second library for TLS, or if a GitHub Action is not pinned to a commit SHA.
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
# `ring` is in the lockfiles, because the relay server that the tests start uses it. Programs use
# aws-lc-rs only (ADR-0001 D1, ADR-0006).
for manifest in Cargo.toml apps/desktop/src-tauri/Cargo.toml; do
  for target in aarch64-apple-darwin aarch64-linux-android x86_64-unknown-linux-gnu x86_64-pc-windows-msvc; do
    packages=$(cargo tree --manifest-path "$manifest" --workspace --locked -e normal,build --target "$target" --prefix none)
    if echo "$packages" | grep -E '^(ring|openssl-sys|native-tls|rsa) '; then
      echo "policy: $manifest links a second cryptographic library on $target" >&2
      status=1
    fi
  done
done
# Every third-party GitHub Action is pinned to a full commit SHA (QS-DOC-02 T-25; a moved
# tag must not change what CI runs). Local actions (./...) are exempt.
if grep -RInE '^\s*(-\s*)?uses:' .github 2>/dev/null \
   | grep -vE 'uses:\s*\./' \
   | grep -vE 'uses:\s*[^@[:space:]]+@[0-9a-f]{40}(\s|$)'; then
  echo "policy: GitHub Action not pinned to a full commit SHA" >&2
  status=1
fi
exit $status
