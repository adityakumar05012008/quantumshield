//! QuantumShield session protocol (QS-DOC-03 §4–10): device identity, the QSH handshake,
//! the record layer, KeyUpdate, PQ rekey and orderly close.
//!
//! Everything here is **sans-IO**: no sockets, timers or threads. Callers move bytes between QUIC
//! streams and these state machines and enforce the timeouts (30 s handshake, idle and maximum
//! session age, the 1-hour KeyUpdate and 30-minute rekey timers).
//!
//! Status: Stage 3 prototype. Not yet formally analysed or externally reviewed.

pub mod error;
pub mod handshake;
pub mod identity;
pub mod messages;
pub mod pairing;
pub mod record;
pub mod schedule;
pub mod session;
pub mod suite;
pub mod text;

pub use error::{ErrorCode, ProtocolError, Reason};
pub use handshake::{Initiator, InitiatorConfig, Responder, ResponderConfig, Status, Target};
pub use identity::{IdentityDocument, IdentityFields, LocalIdentity, Platform, TrustedPeer};
pub use pairing::{Decision, InvitationPayload, InvitationSlot, Pairing, PairingOutcome, PairingStatus};
pub use record::Limits;
pub use schedule::Invitation;
pub use session::{Event, Role, Session, Stream};
pub use suite::Suite;
