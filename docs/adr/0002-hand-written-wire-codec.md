# ADR-0002: Hand-written strict wire codec (`qs-wire`)

- **Status:** Accepted (Stage 3)
- **Date:** 2026-12-10
- **Context documents:** QS-DOC-03 §0 (encoding conventions), QS-DOC-02 T-19 (parser attacks)

## Context

Every QuantumShield protocol message (QSH handshake, record-layer control messages, manifests,
roster commits) uses the TLS presentation language: big-endian integers, fixed arrays and
length-prefixed vectors `opaque x<a..b>`. Parsers are the main remote attack surface, and the
transcript hash and signatures depend on one canonical encoding.

Options considered:

1. `tls_codec` (used by OpenMLS): mature, with derive macros. But it adds a dependency and
   proc-macros to the trusted base, and it enforces vector bounds only partly (no `<min..max>`).
   Its encodings also allow non-minimal forms in some variable-length types.
2. `serde` + `bincode`/`postcard`: not the TLS format, no length bounds, and no clean way to
   reject trailing bytes per nested structure.
3. **A small hand-written codec** (chosen).

## Decision

`qs-wire` is a dependency-free crate of about 300 lines with:

- `Writer`: `u8/u16/u24/u32/u64`, `fixed`, `vec(prefix, bytes)`, and `nested(prefix, f)`. It
  returns `TooLong` instead of truncating.
- `Reader`: the same primitives, plus `vec(prefix, min, max)` and `vec_exact(prefix, n)`. Both
  check the declared length against the bounds **before** taking or allocating bytes. There is
  also `nested`, which returns a sub-reader, and `finish()`, which rejects trailing bytes.
- `Encode`/`Decode` traits. `Decode::from_bytes` requires the whole input to be consumed.
- `#![forbid(unsafe_code)]`, no panics (enforced by clippy `unwrap_used`/`expect_used`/`panic`
  and a property test that runs arbitrary read sequences over arbitrary input).

Each message type writes its own `encode`/`decode` by hand in `qs-proto`. There are no derive
macros, so the byte layout in the code reads side by side with QS-DOC-03.

## Consequences

- No third-party code in the parsing path. The parser can be audited in one sitting.
- Every field must be written out by hand. Round-trip and truncation property tests are needed
  per message (in `qs-proto`), and fuzz targets for each decoder follow in Stage 3/4.
- Encodings are canonical by construction: one writer path, exact lengths, no optional
  encodings. So re-encoding a decoded message gives the bytes that were hashed into the
  transcript.
