//! Randomness from the AWS-LC DRBG (OS-seeded). Never seeded from time or user input.

use crate::CryptoError;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

/// Fills `buf` with cryptographically secure random bytes.
///
/// # Errors
/// [`CryptoError::Internal`] if the RNG fails (callers must treat this as fatal).
pub fn fill(buf: &mut [u8]) -> Result<(), CryptoError> {
    SystemRandom::new().fill(buf).map_err(|_| CryptoError::Internal)
}

/// Returns `N` random bytes for non-secret values (nonces sent in clear, identifiers).
///
/// # Errors
/// [`CryptoError::Internal`] if the RNG fails.
pub fn array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// Returns `N` random bytes for secret values, zeroised on drop.
///
/// # Errors
/// [`CryptoError::Internal`] if the RNG fails.
pub fn secret_array<const N: usize>() -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut out = Zeroizing::new([0u8; N]);
    fill(out.as_mut())?;
    Ok(out)
}
