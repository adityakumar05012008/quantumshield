//! The key-wrapping key (KWK) and where it comes from (QS-DOC-03 §13.3).
//!
//! * **OS keystore (default):** 32 random bytes stored in the platform keystore under a random
//!   per-installation account name. It is the only secret the keystore holds.
//! * **Passphrase fallback:** `KWK = HKDF-Expand-Label(HKDF-Extract(salt = s,
//!   IKM = Argon2id(passphrase, s, m, t, p)), "kwk from passphrase", "", 32)`.

use crate::IdentityError;
use argon2::{Algorithm, Argon2, Params, Version};
use qs_crypto::kdf::Prk;
use std::{collections::HashMap, sync::Mutex};
use zeroize::Zeroizing;

/// KWK length.
pub const KWK_LEN: usize = 32;
/// Salt length for the passphrase path.
pub const SALT_LEN: usize = 16;

/// Argon2id parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KdfParams {
    /// Default: m = 256 MiB, t = 3, p = 4.
    pub const DEFAULT: Self = Self { m_kib: 256 * 1024, t: 3, p: 4 };
    /// Floor for low-memory machines, RFC 9106's second recommended setting: 64 MiB, t = 3, p = 4.
    pub const FLOOR: Self = Self { m_kib: 64 * 1024, t: 3, p: 4 };

    /// Whether these parameters are at least the floor (and sane).
    #[must_use]
    pub fn meets_floor(&self) -> bool {
        self.m_kib >= Self::FLOOR.m_kib
            && self.m_kib <= 4 * 1024 * 1024
            && (3..=16).contains(&self.t)
            && (1..=16).contains(&self.p)
    }
}

/// Derives the KWK from a passphrase.
///
/// # Errors
/// [`IdentityError::KdfParamsTooWeak`] below the floor; [`IdentityError::Crypto`] on failure.
pub fn kwk_from_passphrase(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KWK_LEN]>, IdentityError> {
    if !params.meets_floor() {
        return Err(IdentityError::KdfParamsTooWeak);
    }
    let argon_params =
        Params::new(params.m_kib, params.t, params.p, Some(KWK_LEN)).map_err(|_| IdentityError::KdfParamsTooWeak)?;
    let mut stretched = Zeroizing::new([0u8; KWK_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(passphrase, salt, stretched.as_mut())
        .map_err(|_| IdentityError::Crypto)?;
    Ok(Prk::extract(salt, stretched.as_ref()).expand_label_key::<KWK_LEN>("kwk from passphrase", b"")?)
}

/// The passphrase strength gate: zxcvbn score ≥ 3 (≥ 10^10 estimated guesses), also considering
/// words the user is likely to reuse (device name and the like).
#[must_use]
pub fn passphrase_is_strong(passphrase: &str, user_inputs: &[&str]) -> bool {
    zxcvbn::zxcvbn(passphrase, user_inputs).score() >= zxcvbn::Score::Three
}

/// A store for the KWK. The OS-keystore adapter lives in the application layer (ADR-0003);
/// [`MemorySecretStore`] serves tests and the in-memory demo.
pub trait SecretStore {
    /// Stores `secret` under `account`, replacing any previous value.
    ///
    /// # Errors
    /// [`IdentityError::Keystore`] on failure.
    fn put(&self, account: &str, secret: &[u8]) -> Result<(), IdentityError>;

    /// Reads the secret stored under `account`.
    ///
    /// # Errors
    /// [`IdentityError::Keystore`] if it is missing or the keystore fails.
    fn get(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, IdentityError>;

    /// Deletes the secret stored under `account`. Deleting a missing entry is not an error.
    ///
    /// # Errors
    /// [`IdentityError::Keystore`] on failure.
    fn delete(&self, account: &str) -> Result<(), IdentityError>;
}

type SecretMap = HashMap<String, Zeroizing<Vec<u8>>>;

/// An in-process [`SecretStore`] (tests, demos). Secrets are zeroised when removed or dropped.
#[derive(Default)]
pub struct MemorySecretStore(Mutex<SecretMap>);

impl MemorySecretStore {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, SecretMap>, IdentityError> {
        self.0.lock().map_err(|_| IdentityError::Keystore)
    }
}

impl SecretStore for MemorySecretStore {
    fn put(&self, account: &str, secret: &[u8]) -> Result<(), IdentityError> {
        self.lock()?.insert(account.to_owned(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn get(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        self.lock()?.get(account).cloned().ok_or(IdentityError::Keystore)
    }

    fn delete(&self, account: &str) -> Result<(), IdentityError> {
        self.lock()?.remove(account);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_kwk_is_deterministic_and_salted() {
        let salt = [1u8; SALT_LEN];
        let a = kwk_from_passphrase(b"correct horse battery staple", &salt, KdfParams::FLOOR).unwrap();
        let b = kwk_from_passphrase(b"correct horse battery staple", &salt, KdfParams::FLOOR).unwrap();
        let c = kwk_from_passphrase(b"correct horse battery staple", &[2u8; SALT_LEN], KdfParams::FLOOR).unwrap();
        let d = kwk_from_passphrase(b"correct horse battery stapler", &salt, KdfParams::FLOOR).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
        assert_ne!(*a, *d);
    }

    #[test]
    fn floor_is_enforced() {
        for weak in [
            KdfParams { m_kib: 64 * 1024 - 1, ..KdfParams::FLOOR },
            KdfParams { t: 2, ..KdfParams::FLOOR },
            KdfParams { p: 0, ..KdfParams::FLOOR },
        ] {
            assert_eq!(kwk_from_passphrase(b"x", &[0; SALT_LEN], weak).err(), Some(IdentityError::KdfParamsTooWeak));
        }
        assert!(KdfParams::DEFAULT.meets_floor());
    }

    #[test]
    fn strength_gate() {
        assert!(!passphrase_is_strong("password1", &[]));
        assert!(!passphrase_is_strong("Laptop2026!", &["Laptop"]));
        assert!(passphrase_is_strong("plinth quorum velvet gazebo tundra", &[]));
    }

    #[test]
    fn memory_store() {
        let s = MemorySecretStore::default();
        assert_eq!(s.get("a").err(), Some(IdentityError::Keystore));
        s.put("a", b"k").unwrap();
        assert_eq!(&s.get("a").unwrap()[..], b"k");
        s.delete("a").unwrap();
        s.delete("a").unwrap();
        assert!(s.get("a").is_err());
    }
}
