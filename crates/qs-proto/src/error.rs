//! Protocol errors. The peer only ever learns the generic [`ErrorCode`] (sent as the QUIC
//! application error). The specific [`Reason`] is for the local security log, so a failed check
//! never becomes an oracle (QS-DOC-03 §7.6).

use core::fmt;
use qs_crypto::CryptoError;
use qs_wire::WireError;

/// Generic error class sent to the peer as a QUIC application error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// `QS_HANDSHAKE_FAILURE`: any failure before the session is established.
    HandshakeFailure,
    /// `QS_BAD_RECORD`: an established-session record failed to authenticate or parse.
    BadRecord,
    /// `QS_POLICY`: the peer broke a usage limit or protocol rule.
    Policy,
    /// `QS_INTERNAL`: a local failure (RNG, library), or misuse of this API.
    Internal,
}

impl ErrorCode {
    /// QUIC application error code. Provisional values, to be fixed in the Network Protocol
    /// specification (QS-DOC-04 Stage 2b).
    #[must_use]
    pub fn wire_code(self) -> u64 {
        match self {
            Self::HandshakeFailure => 0x5101,
            Self::BadRecord => 0x5102,
            Self::Policy => 0x5103,
            Self::Internal => 0x51FF,
        }
    }
}

/// The specific reason, for the local security log only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A message or record failed to decode.
    Decode,
    /// A message arrived that is not valid in the current state.
    UnexpectedMessage,
    /// `version != 0x0001`.
    UnsupportedVersion,
    /// The suite is not enabled on this device.
    SuiteNotEnabled,
    /// The suite differs from the pinned suite, or ServerHello changed it.
    SuiteMismatch,
    /// The handshake mode is not permitted right now (no ConnectOffer, invitation, or lookup code).
    ModeNotPermitted,
    /// `pairing_ref` does not match the live invitation, or is set when it must be empty.
    PairingRefMismatch,
    /// A key share has the wrong size for the suite.
    KeyShareSize,
    /// The key exchange failed (invalid ML-KEM key, low-order X25519 key).
    KeyExchange,
    /// The authenticated identity is not the expected device or key.
    PeerNotExpected,
    /// The peer is revoked.
    Revoked,
    /// The peer presented this device's own identity (reflection).
    SelfConnection,
    /// An identity's signature algorithm does not meet the suite's requirement.
    SigAlgNotPermitted,
    /// IdentityVerify did not verify.
    BadSignature,
    /// Finished did not verify.
    BadFinished,
    /// PairProof did not verify.
    BadPairProof,
    /// A record's declared length is out of range.
    RecordLength,
    /// A record failed AEAD authentication (tamper, replay, reorder, drop, or wrong key).
    RecordAuth,
    /// A record carried an unknown or misplaced content type.
    BadContentType,
    /// The peer exceeded a per-secret usage limit.
    LimitExceeded,
    /// A KeyUpdate was malformed or out of sequence.
    BadKeyUpdate,
    /// A rekey message was malformed or out of sequence.
    BadRekey,
    /// Not an error in the session: a rekey cannot start yet because the previous one has not
    /// settled on every stream (QS-DOC-03 §9). Retry later; the session stays usable.
    RekeyNotReady,
    /// Data arrived on a chain after its `close` record.
    AfterClose,
    /// The operation is not allowed in a pairing session.
    PairingSession,
    /// This API was used incorrectly (for example, sending after close).
    Usage,
    /// The endpoint already failed. Every call after the first error returns this.
    AlreadyFailed,
    /// A local cryptographic failure.
    Crypto,
}

/// A protocol failure. Any error is fatal for the handshake or session that returned it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolError {
    /// What the peer is told.
    pub code: ErrorCode,
    /// What the local security log records.
    pub reason: Reason,
}

impl ProtocolError {
    /// A handshake failure.
    #[must_use]
    pub fn handshake(reason: Reason) -> Self {
        let code = if reason == Reason::Crypto { ErrorCode::Internal } else { ErrorCode::HandshakeFailure };
        Self { code, reason }
    }

    /// A record-layer failure.
    #[must_use]
    pub fn record(reason: Reason) -> Self {
        Self { code: ErrorCode::BadRecord, reason }
    }

    /// A policy violation by the peer.
    #[must_use]
    pub fn policy(reason: Reason) -> Self {
        Self { code: ErrorCode::Policy, reason }
    }

    /// A local failure or API misuse.
    #[must_use]
    pub fn internal(reason: Reason) -> Self {
        Self { code: ErrorCode::Internal, reason }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} ({:?})", self.code, self.reason)
    }
}

impl std::error::Error for ProtocolError {}

/// Maps a local cryptographic failure. Verification failures are mapped by the caller to the
/// specific reason; this conversion is for library/RNG failures.
impl From<CryptoError> for ProtocolError {
    fn from(_: CryptoError) -> Self {
        Self::internal(Reason::Crypto)
    }
}

impl From<WireError> for Reason {
    fn from(_: WireError) -> Self {
        Self::Decode
    }
}
