//! QuantumShield device identity at rest (QS-DOC-03 §4.4, §13, §14):
//!
//! * the **KWK** from the OS keystore or an Argon2id passphrase ([`kwk`]);
//! * the encrypted identity-key and DSK files and their formats ([`files`], [`install`]);
//! * **trust records** and permanent revocation **tombstones** ([`trust`]).
//!
//! Status: Stage 3 prototype. The SQLite-backed store with per-column encryption (§14) replaces
//! the single sealed trust file in Stage 5.

pub mod error;
pub mod files;
#[doc(hidden)]
pub mod fuzzing;
pub mod install;
pub mod kwk;
pub mod seclog;
pub mod trust;

pub use error::IdentityError;
pub use install::{Install, KwkSource, Unlock};
pub use kwk::{KdfParams, MemorySecretStore, SecretStore, passphrase_is_strong};
pub use seclog::{OpenedLog, SecurityEntry, SecurityLog};
pub use trust::{MAX_LABEL, NewTrustRecord, PairingMethod, RevocationReason, Tombstone, TrustRecord, TrustStore};

/// Lower-case hex (device IDs, account names). Not for secrets.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
