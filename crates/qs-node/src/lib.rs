//! The QuantumShield coordination node (QS-DOC-05 §9).
//!
//! Paired devices on different networks cannot find each other by LAN presence. Each one keeps
//! a connection to a coordination node that the owner runs (on a home computer that can be
//! reached from the internet, or a small rented server), and posts sealed signaling envelopes
//! for its paired devices there: "I can be reached at these addresses". The node passes them on.
//!
//! * [`key`]: the node's long-term certificate, which devices pin, encrypted at rest.
//! * [`server`]: mailboxes, delivery, limits and counters.
//!
//! The node sees IP addresses, mailbox IDs, timing and sizes. It cannot read the envelopes,
//! cannot forge them, and cannot tell which devices own which mailboxes beyond what connection
//! metadata shows. A node that lies can delay or drop envelopes, or replay them (devices reject
//! replays), and that is all (QS-DOC-05 §9.4).

pub mod key;
pub mod server;

pub use key::{KeyError, NodeKey};
pub use server::{Limits, Server, Stats, StatsHandle};
