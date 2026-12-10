//! Errors. None of them carries secret material.

use core::fmt;
use qs_crypto::CryptoError;
use qs_wire::WireError;

/// Errors from identity storage and the trust store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// A filesystem operation failed.
    Io(std::io::ErrorKind),
    /// The directory already holds an installation.
    AlreadyInitialised,
    /// The directory holds no installation.
    NotInitialised,
    /// A KWK-wrapped file did not authenticate: wrong passphrase, wrong keystore entry, or a
    /// modified file. These causes are deliberately indistinguishable.
    WrongPassphraseOrCorrupt,
    /// A file decrypted but its contents are malformed or inconsistent.
    Corrupt,
    /// The OS keystore failed or has no entry for this installation.
    Keystore,
    /// The passphrase does not meet the strength gate (zxcvbn score ≥ 3).
    WeakPassphrase,
    /// Argon2id parameters are below the floor (64 MiB, t = 3, p = 4).
    KdfParamsTooWeak,
    /// The device (or its key) is tombstoned. Re-adding needs a fresh pairing and a new key.
    Revoked,
    /// The device is already trusted.
    AlreadyTrusted,
    /// No trust record for this device.
    UnknownPeer,
    /// A device label is empty after trimming, too long, or holds control characters.
    InvalidLabel,
    /// A storage key reached its use limit and must be rotated.
    KeyRotationRequired,
    /// A local cryptographic failure (RNG, library).
    Crypto,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "file error: {kind}"),
            Self::AlreadyInitialised => f.write_str("this directory already holds a QuantumShield identity"),
            Self::NotInitialised => f.write_str("no QuantumShield identity in this directory"),
            Self::WrongPassphraseOrCorrupt => f.write_str("wrong passphrase, or the key files were modified"),
            Self::Corrupt => f.write_str("the identity files are damaged"),
            Self::Keystore => {
                f.write_str("the operating-system keystore is unavailable or has no key for this identity")
            }
            Self::WeakPassphrase => f.write_str("passphrase too weak: use a longer one, e.g. several random words"),
            Self::KdfParamsTooWeak => f.write_str("passphrase hashing parameters are below the minimum"),
            Self::Revoked => f.write_str("this device was revoked; pair it again with a new identity"),
            Self::AlreadyTrusted => f.write_str("this device is already paired"),
            Self::UnknownPeer => f.write_str("no paired device matches"),
            Self::InvalidLabel => {
                f.write_str("a device name must be 1 to 64 bytes of text without control or text-direction characters")
            }
            Self::KeyRotationRequired => f.write_str("storage key rotation required"),
            Self::Crypto => f.write_str("internal cryptographic error"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<std::io::Error> for IdentityError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind())
    }
}

impl From<CryptoError> for IdentityError {
    fn from(_: CryptoError) -> Self {
        Self::Crypto
    }
}

impl From<WireError> for IdentityError {
    fn from(_: WireError) -> Self {
        Self::Corrupt
    }
}
