//! Error type. Deliberately coarse: callers must not branch on *why* verification failed,
//! and nothing secret is ever carried in an error.

use core::fmt;

/// Errors from QuantumShield cryptographic operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// A MAC, AEAD tag, signature or peer key did not verify.
    VerificationFailed,
    /// An input had the wrong length, encoding or range.
    InvalidInput,
    /// A usage limit (sequence counter, data volume) would be exceeded.
    LimitExceeded,
    /// The underlying library reported an internal failure (including RNG failure).
    Internal,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::VerificationFailed => "verification failed",
            Self::InvalidInput => "invalid input",
            Self::LimitExceeded => "usage limit exceeded",
            Self::Internal => "internal cryptographic error",
        })
    }
}

impl std::error::Error for CryptoError {}

impl From<aws_lc_rs::error::Unspecified> for CryptoError {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Self::Internal
    }
}
