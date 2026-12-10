//! QuantumShield file transfer (QS-DOC-03 §11, QS-DOC-06).
//!
//! * [`manifest`]: the signed manifest and the receiver's offer checks;
//! * [`path`]: path validation for received entries;
//! * [`chunk`]: chunk keys, AAD, Merkle leaves and roots;
//! * [`messages`]: control messages and bulk-record bodies;
//! * [`scan`]: the sender's pre-pass;
//! * [`engine`]: per-peer transfer state machines (sending and receiving), driven by a QSH
//!   session's events and producing records for it to send;
//! * [`fsops`]: quarantine files, atomic release and OS quarantine attributes.
//!
//! The engine does file I/O but no network I/O: the caller moves bytes between it and a
//! [`qs_proto::Session`].

pub mod chunk;
pub mod engine;
pub mod fsops;
#[doc(hidden)]
pub mod fuzzing;
pub mod kinds;
pub mod manifest;
pub mod messages;
pub mod path;
pub mod scan;

pub use engine::{Direction, Engine, EngineConfig, Notice, OfferSummary, Outgoing, Prepared};
pub use manifest::{Entry, EntryKind, Manifest, SignedManifest};
pub use messages::Reason;

/// A transfer error. Most are per transfer: the engine cancels that transfer and the session
/// continues (QS-DOC-06 §7).
#[derive(Debug)]
pub enum TransferError {
    /// Something the user asked for cannot be done (bad file name, nothing to send, …).
    Invalid(&'static str),
    /// A received offer failed a check (QS-DOC-06 §4.1).
    BadOffer(&'static str),
    /// The offer has expired.
    Expired,
    /// A message was malformed or out of order.
    Protocol(&'static str),
    /// A chunk failed authentication.
    ChunkAuth,
    /// Received data failed a Merkle or SHA-384 check.
    Integrity(&'static str),
    /// A local file operation failed.
    Io(&'static str, std::io::Error),
    /// A cryptographic library failure.
    Crypto,
    /// The peer keeps sending records for transfers that do not exist: close the session.
    PeerMisbehaving,
    /// No such transfer.
    Unknown,
}

impl TransferError {
    /// Adapter for `map_err`: an I/O error with context.
    pub fn io(what: &'static str) -> impl Fn(std::io::Error) -> Self {
        move |e| Self::Io(what, e)
    }
}

impl core::fmt::Display for TransferError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "{s}"),
            Self::BadOffer(s) => write!(f, "offer rejected: {s}"),
            Self::Expired => write!(f, "the offer expired"),
            Self::Protocol(s) => write!(f, "protocol error: {s}"),
            Self::ChunkAuth => write!(f, "a chunk failed authentication"),
            Self::Integrity(s) => write!(f, "integrity check failed: {s}"),
            Self::Io(s, e) => write!(f, "{s}: {e}"),
            Self::Crypto => write!(f, "cryptographic failure"),
            Self::PeerMisbehaving => write!(f, "the peer sent too many records for unknown transfers"),
            Self::Unknown => write!(f, "no such transfer"),
        }
    }
}

impl std::error::Error for TransferError {}

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
