//! QuantumShield cryptographic primitives.
//!
//! A deliberately small, typed layer over **aws-lc-rs** (the sole primitive provider, ADR-0001).
//! It enforces the rules of QS-DOC-03 in the type system wherever possible:
//!
//! * **No caller-supplied nonces.** AEAD keys own their nonce construction: record chains own a
//!   sequence counter ([`aead::SealingChain`]), chunk keys derive the nonce from the chunk index
//!   ([`aead::ChunkKey`]), and single-use keys are consumed by use ([`aead::OneShotKey`]).
//! * **One purpose per key.** Every derivation goes through the labelled
//!   [`kdf::Prk::expand_label`] scheme (`"qs1 "` prefix), and every signature through
//!   [`sig::sig_input`] with a purpose label.
//! * **Secrets are zeroised on drop** and implement neither `Debug` nor `Display`.
//! * **No RSA, no SHA-1, no unauthenticated encryption** are reachable from this crate.
//!
//! Nothing here implements a cryptographic primitive; all primitives come from aws-lc-rs.

pub mod aead;
pub mod error;
pub mod hash;
pub mod kdf;
pub mod kex;
pub mod mac;
pub mod rand;
pub mod selftest;
pub mod sig;

pub use error::CryptoError;
