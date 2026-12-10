# ADR-0001: aws-lc-rs API verification (Stage 3, week-1 spike)

* Status: **Accepted**
* Date: 2026-12-10
* Resolves: QS-DOC-01 §8 rows 1–3, IR-1, IR-4, IR-12 (macOS part)

## Context

QS-DOC-03 depends on behaviours of aws-lc-rs that QS-DOC-01 could not confirm from documentation alone. A throwaway spike program built aws-lc-rs on the development Mac (Apple Silicon, macOS, Rust 1.100.1) and tested each behaviour directly.

## Findings

| Question | Result | Consequence for the design |
|---|---|---|
| Version available | **aws-lc-rs 1.19.0** (≥ 1.18 as required). Builds with the Xcode command-line tools in ~13 s. **No cmake needed** for the default (non-FIPS) build on macOS. | Pin `aws-lc-rs = "=1.19.0"` in the workspace. Re-check the Windows/Linux builds when CI exists. |
| ML-DSA seed import/export | `PqdsaKeyPair::from_seed(alg, 32-byte seed)` is deterministic (same seed → same public key). `to_pkcs8v1()` serialises the **seed form** (54 bytes). | Identity keys are stored as the 32-byte FIPS 204 seed ξ, AEAD-encrypted under the KWK (DOC-03 §4.4). |
| ML-DSA signing mode | Two signatures of the same message differ → **hedged/randomised** signing (FIPS 204 default). | Matches DOC-03 §2.1. |
| ML-DSA context string | Not exposed by the API (`sign(msg)` only), so `ctx` is the empty string. | Matches DOC-03 §2.3: domain separation is carried inside the message via `SigInput`. No change. |
| ML-KEM encapsulation-key check (FIPS 203 §7.2) | A key with a coefficient ≥ q is **accepted by `EncapsulationKey::new` but rejected by `encapsulate()`**. | The responder MUST treat an encapsulation error as a handshake failure. That is already the generic failure path (DOC-03 §7.6). A unit test pins this behaviour. |
| ML-KEM implicit rejection | A tampered ciphertext decapsulates without error to a different secret. Wrong-length ciphertexts error. | As assumed in DOC-03 §7.6. |
| X25519 low-order peer keys | `agreement::agree` with an all-zero peer key **fails inside the library**. | QuantumShield keeps its own constant-time all-zero check as defence in depth (DOC-03 §7.3). |
| HKDF with raw secrets | `hkdf::Prk::new_less_safe` accepts a 48-byte derived secret. `expand` concatenates multiple `info` slices. | The TLS-1.3-style schedule can be built directly on aws-lc-rs HKDF, with no hand-written HKDF. |
| Constant-time comparison | `constant_time::verify_slices_are_equal`, plus `hmac::verify` | Used for Finished, PairProof and all MAC checks. |

## Measured performance (release build, Apple Silicon)

| Operation | Time / throughput |
|---|---|
| ML-KEM-768 keygen / encaps / decaps | ≈ 13 µs / 15 µs / 14 µs |
| ML-DSA-65 keygen from seed / sign / verify | ≈ 41 µs / 107 µs / 38 µs |
| AES-256-GCM seal | ≈ 5.1 GB/s |
| SHA-384 | ≈ 0.92 GB/s |

A full QSH handshake therefore costs **well under 1 ms of CPU** per side. The bulk-transfer bottleneck will be SHA-384 (Merkle leaves plus the whole-file hash: two passes of about 0.9 GB/s each), not encryption. This is noted for Stage 5 profiling. No design change.

## Decision

Proceed with aws-lc-rs 1.19.0 as the sole primitive provider, as approved in Gate 0 (D1).

## Addendum (Stage 3 implementation, 2026-12-10)

- `kem::DecapsulationKey::new(alg, raw_dk)` imports an expanded FIPS 203 decapsulation key, and
  `decapsulate` works on it, but `encapsulation_key()` returns `Unspecified` for such a key: aws-lc-rs
  only exposes the public half of keys it generated itself. QuantumShield is unaffected, because QSH
  decapsulation keys are always ephemeral and generated in-process (QS-DOC-03 §7.3). The Wycheproof
  key-generation vectors are therefore checked by behaviour (aws-lc encapsulates to the vector `ek`
  and must recover the secret with the vector `dk`), with the seed expansion cross-checked against
  the independent RustCrypto `ml-kem` implementation.
- RustCrypto `ml-dsa` 0.1.3 exposes `sign_deterministic` and an inherent `verifying_key()` on
  `ExpandedSigningKey`, not on `SigningKey`; the differential test uses `ExpandedSigningKey::from_seed`.
