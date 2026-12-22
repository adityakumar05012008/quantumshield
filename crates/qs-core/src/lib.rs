//! The QuantumShield service: one running device.
//!
//! [`Core`] owns the unlocked identity and trust store, the QUIC endpoint, LAN presence, the
//! pairing flows and one transfer [`Engine`](qs_transfer::Engine) per paired device. The desktop
//! app and the CLI drive it through its methods and observe it through [`CoreEvent`]s. Nothing
//! it returns or emits contains key material.

mod addr;
mod coord;
#[doc(hidden)]
pub mod fuzzing;
mod history;
mod line;
mod pairing;
mod paths;
mod pending;
mod presence;
mod process;
mod race;
mod service;
mod session;

pub use addr::{local_addrs, parse_address};
pub use coord::{store_internet, store_node, store_path_policy, stored_internet, stored_node, stored_path_policy};
pub use process::disable_core_dumps;
pub use qs_line::{Relay, Relays};
pub use qs_net::invite::InviteAddress;
pub use service::Core;

use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;

use serde::Serialize;

/// How a [`Core`] runs.
#[derive(Debug, Clone)]
pub struct Config {
    /// Where the identity, keys and trust store live (owner-only files).
    pub data_dir: PathBuf,
    /// Default folder for received files.
    pub download_dir: PathBuf,
    /// UDP port for QUIC; 0 picks a free port. Default [`qs_net::quic::DEFAULT_PORT`], falling
    /// back to a free port if taken.
    pub port: Option<u16>,
    /// Bind address for QUIC. Default `::`: one dual-stack socket for IPv6 and IPv4, or IPv4 only
    /// where the system has no IPv6.
    pub bind_ip: IpAddr,
    /// LAN presence on/off, and its UDP port.
    pub presence: Option<u16>,
    /// Send presence beacons to these addresses instead of the multicast group, from a socket
    /// bound to `bind_ip` and the presence port. For networks that filter multicast, and tests.
    pub presence_unicast: Vec<std::net::SocketAddr>,
    /// Addresses written into invitations. Empty: this machine's local network addresses
    /// ([`local_addrs`]).
    pub advertise: Vec<IpAddr>,
    /// Argon2id at the floor parameters (64 MiB) instead of the default, for small machines.
    pub low_memory_kdf: bool,
    /// Limits on incoming connections (QS-DOC-05 §2.1).
    pub admission: qs_net::admission::Limits,
    /// Free space to leave on the disk a transfer is saved to. Accepting needs the rest of the
    /// transfer plus this much; a transfer still running stops when less than half is left.
    pub keep_free_bytes: u64,
    /// Free space to leave when a transfer is saved without asking ([`Core::set_auto_accept`]),
    /// counting what the transfers still arriving need. With less, the user is asked.
    pub keep_free_unasked_bytes: u64,
    /// The relay servers through which this device finds paired devices on other networks
    /// (QS-DOC-05 §12); `None`: it does not have that ability. The apps set
    /// [`Relays::public`]. Not the default, so that nothing that uses this crate contacts servers
    /// on the internet without having asked for it.
    pub internet: Option<Relays>,
    /// Makes the socket for QUIC instead of binding `bind_ip` and `port`: for tests that put a
    /// simulated NAT in front of a device.
    #[doc(hidden)]
    pub socket: Option<SocketFactory>,
}

/// Makes a socket for a device's QUIC endpoint ([`Config::socket`]).
#[doc(hidden)]
#[derive(Clone)]
pub struct SocketFactory(
    pub std::sync::Arc<dyn Fn() -> std::io::Result<std::sync::Arc<dyn quinn::AsyncUdpSocket>> + Send + Sync>,
);

impl core::fmt::Debug for SocketFactory {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SocketFactory")
    }
}

impl Config {
    /// Defaults for a data folder and a download folder.
    #[must_use]
    pub fn new(data_dir: PathBuf, download_dir: PathBuf) -> Self {
        Self {
            data_dir,
            download_dir,
            port: None,
            bind_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            presence: Some(qs_net::lan::PRESENCE_PORT),
            presence_unicast: Vec::new(),
            advertise: Vec::new(),
            low_memory_kdf: false,
            admission: qs_net::admission::Limits::default(),
            keep_free_bytes: 256 << 20,
            keep_free_unasked_bytes: 2_000_000_000,
            internet: None,
            socket: None,
        }
    }
}

/// An error from the service, phrased for the user. Never carries secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreError(pub String);

impl core::fmt::Display for CoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CoreError {}

impl CoreError {
    pub(crate) fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// This device.
#[derive(Debug, Clone, Serialize)]
pub struct MeInfo {
    /// Device ID, hex.
    pub device_id: String,
    /// Display name.
    pub name: String,
    /// Fingerprint, grouped for reading aloud.
    pub fingerprint: String,
    /// Security profile.
    pub profile: String,
    /// Signature algorithm.
    pub signature: String,
    /// QUIC listening address (the socket's own, possibly `[::]:port`).
    pub listen: String,
    /// Addresses other devices can use to reach this one (`ip:port`, IPv6 and IPv4 taking turns,
    /// IPv6 first; link-local IPv6 addresses without their zone).
    pub addresses: Vec<String>,
    /// Whether LAN presence is running.
    pub discovery: bool,
}

/// A paired device.
#[derive(Debug, Clone, Serialize)]
pub struct PeerInfo {
    /// Device ID, hex.
    pub device_id: String,
    /// The name to show: the user's label if set, otherwise the name it gave itself.
    pub name: String,
    /// The name it gave itself.
    pub own_name: String,
    /// The user's label for it, if any.
    pub label: Option<String>,
    /// Its platform.
    pub platform: String,
    /// Fingerprint, grouped.
    pub fingerprint: String,
    /// The pinned suite.
    pub suite: String,
    /// When it was paired (Unix seconds).
    pub paired_at: u64,
    /// Whether what it sends is saved without asking ([`Core::set_auto_accept`]).
    pub auto_accept: bool,
    /// A session or a line to it is up, or it announced itself in the last 10 seconds (on the
    /// local network, or through the coordination node).
    pub online: bool,
    /// A session is up.
    pub connected: bool,
    /// Where the session runs while one is up (`None`: through a relay), otherwise the newest
    /// address known.
    pub address: Option<String>,
    /// How the session reaches the device, while one is up.
    pub path: Option<PathKind>,
    /// The session's round-trip time in milliseconds (one decimal), while one is up.
    pub rtt_ms: Option<f64>,
    /// Why no session can be made although the device is online, when the path policy is the
    /// reason: transfers to it wait (QS-DOC-05 §11.5).
    pub blocked: Option<String>,
}

/// How a session reaches the other device (QS-DOC-05 §3.7, §11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    /// Straight to the device over IPv6.
    DirectIpv6,
    /// Straight to the device over IPv4.
    DirectIpv4,
    /// Through the coordination node's relay, which carries the session's QUIC packets and
    /// cannot read them.
    Relayed,
    /// Over a line that runs through a public relay server, which cannot read it either
    /// (QS-DOC-05 §12). Slow: the servers limit each connection to about 1 Mbit/s. A line that
    /// has a direct path counts as direct.
    PublicRelay,
}

/// Which paths sessions may take (QS-DOC-05 §11.5). File data travels only inside a QSH
/// session on every path; the policy decides which paths a session may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathPolicy {
    /// Direct paths first; a relay when none works, shown as such. The default (ADR-0004, N4).
    #[default]
    RelayAllowed,
    /// Direct paths only ("strict mode"). When none works, sessions are not made: transfers
    /// wait, and the device shows why. Nothing is sent through a relay, and no public relay server
    /// is contacted, so devices on other networks are not found by themselves (QS-DOC-05 §12.5).
    DirectOnly,
}

/// Where a transfer stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum TransferState {
    /// Waiting until the other device is reachable.
    WaitingForPeer,
    /// Offered; waiting for the recipient to accept.
    Offered,
    /// Incoming; waiting for this user to accept or decline.
    AwaitingDecision,
    /// Moving data.
    Running,
    /// Every file verified at the receiver.
    Completed,
    /// Stopped.
    Failed {
        /// Why, in plain language.
        reason: String,
    },
}

/// A file that arrived and verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReceivedFile {
    /// Where it was saved.
    pub path: String,
    /// Its SHA-384, hex.
    pub sha384: String,
}

/// One transfer, in either direction.
#[derive(Debug, Clone, Serialize)]
pub struct TransferInfo {
    /// Transfer ID, hex.
    pub id: String,
    /// The other device, hex.
    pub peer: String,
    /// The other device's name.
    pub peer_name: String,
    /// `"send"` or `"receive"`.
    pub direction: &'static str,
    /// State.
    pub state: TransferState,
    /// Top-level names (at most 50).
    pub names: Vec<String>,
    /// Number of files.
    pub files: u32,
    /// Total bytes.
    pub total_bytes: u64,
    /// Bytes done.
    pub done_bytes: u64,
    /// The sender's note.
    pub note: String,
    /// Destination folder (receiving).
    pub dest: Option<String>,
    /// Incoming: entries that can run code when opened (apps, installers, scripts), at most 20.
    pub runnable: Vec<String>,
    /// Incoming: how many entries can run code when opened.
    pub runnable_count: u32,
    /// Files received so far.
    pub received: Vec<ReceivedFile>,
    /// When the offer expires (ms since the Unix epoch).
    pub expires_at: u64,
    /// Created (ms since the Unix epoch).
    pub created_ms: u64,
    /// Last change (ms since the Unix epoch).
    pub updated_ms: u64,
}

/// A security or activity log line (kept in memory, newest last).
#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    /// Time (ms since the Unix epoch).
    pub time_ms: u64,
    /// `"info"`, `"warning"` or `"security"`.
    pub level: &'static str,
    /// What happened.
    pub message: String,
    /// Something the user did not do and should see straight away: a refused connection, a
    /// failed handshake, a security log changed on disk. The app shows it as an alert. The
    /// user's own actions (an invitation, a pairing, a revocation) are logged without one, as
    /// is anything the app already reports in its own way.
    pub alert: bool,
}

/// A live invitation.
#[derive(Debug, Clone, Serialize)]
pub struct InviteInfo {
    /// The `QS1INV:` text. Secret: share it only with the device being added.
    pub text: String,
    /// Expiry (Unix seconds).
    pub expires_at: u64,
}

/// The security log on disk (QS-DOC-03 §14).
#[derive(Debug, Clone, Serialize)]
pub struct SecurityLogInfo {
    /// Whether the log could be opened at all.
    pub available: bool,
    /// Entries recorded since the log began.
    pub recorded: u64,
    /// Entries still kept on disk (older files are dropped past about 2 MiB).
    pub kept: u64,
    /// What the check just now found wrong, if anything.
    pub problem: Option<String>,
    /// What was found wrong when the log was opened at unlock (a new log then started).
    pub earlier_problem: Option<String>,
}

/// An open window for pairing by address (fingerprint comparison, no invitation).
#[derive(Debug, Clone, Serialize)]
pub struct ManualPairingInfo {
    /// What to enter on the other device: this device's addresses (`ip`, or `ip:port` when
    /// the port is not the default).
    pub addresses: Vec<String>,
    /// Expiry (Unix seconds).
    pub expires_at: u64,
}

/// What the service tells the UI.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum CoreEvent {
    /// The list of paired devices or their status changed.
    PeersChanged,
    /// A pairing reached the confirmation step: show the other device's name and fingerprint,
    /// then call [`Core::decide_pairing`].
    PairingConfirm {
        /// Pass to [`Core::decide_pairing`].
        pairing_id: u64,
        /// The other device's name.
        peer_name: String,
        /// Its platform.
        platform: String,
        /// Its fingerprint, grouped.
        fingerprint: String,
        /// Its device ID, hex.
        device_id: String,
        /// Set when pairing cannot succeed (the user can only cancel).
        problem: Option<String>,
        /// Paired by address, without an invitation: comparing the fingerprints is the only
        /// check (QS-DOC-03 §5.2).
        manual: bool,
    },
    /// A pairing ended.
    PairingFinished {
        /// The pairing.
        pairing_id: u64,
        /// Whether a trust record was stored.
        ok: bool,
        /// What happened.
        message: String,
    },
    /// The invitation was used, expired or cancelled.
    InvitationClosed,
    /// The window for pairing by address was used, expired or cancelled.
    ManualPairingClosed,
    /// A transfer changed.
    Transfer(TransferInfo),
    /// A log line.
    Log(LogEntry),
    /// How this device reaches others on other networks changed: a setting, the connection to
    /// the coordination node, or the one to the relay servers.
    NodeChanged(NodeInfo),
}

/// How this device finds paired devices on other networks without a coordination node
/// (QS-DOC-05 §12), as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct InternetInfo {
    /// Whether this service has the ability ([`Config::internet`]).
    pub available: bool,
    /// Whether the user has it switched on. It is, until they switch it off.
    pub enabled: bool,
    /// `"off"` (also in strict mode), `"idle"` (no device is paired), `"connecting"`, `"ready"`
    /// (a relay server is connected, so paired devices can find this one) or `"unreachable"`.
    pub state: &'static str,
    /// The relay servers' host names. They see this device's internet address, and when it is on
    /// and how much it sends to which other address; never what.
    pub relays: Vec<String>,
    /// Why no relay server can be reached, if none can.
    pub problem: Option<String>,
}

/// The coordination node (QS-DOC-05 §9), as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeInfo {
    /// The node address (`qsnode://host:port/fingerprint`); `None` if no node is set.
    pub address: Option<String>,
    /// Whether this device uses it.
    pub enabled: bool,
    /// `"off"`, `"connecting"`, `"connected"` or `"unreachable"`.
    pub state: &'static str,
    /// This device's address as the node sees it, while connected.
    pub observed: Option<String>,
    /// Why the node cannot be reached, if it cannot.
    pub problem: Option<String>,
    /// What this device's NAT does, from the node's two ports (QS-DOC-05 §11.1): `"unknown"`,
    /// `"none"`, `"independent"` (other devices can usually reach it) or `"dependent"` (they
    /// usually cannot: sessions go through the relay).
    pub nat: &'static str,
    /// Whether the node relays for this device now: connected, the node offers it, and the path
    /// policy allows it.
    pub relay: bool,
    /// The path policy: whether sessions may go through the relay.
    pub relay_allowed: bool,
    /// Set when a paired device saw this one at another public address than the node reports
    /// (QS-VR-025).
    pub check: Option<String>,
    /// Paired devices on other networks without a coordination node.
    pub internet: InternetInfo,
}
