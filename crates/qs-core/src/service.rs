//! The service object and its public API.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use qs_crypto::sig::SigAlg;
use qs_identity::{
    IdentityError, Install, KdfParams, KwkSource, OpenedLog, RevocationReason, SecurityLog, Unlock, hex,
};
use qs_net::quic::{Node, Purpose, accept_streams, close_code};
use qs_net::signal::{Counter, ReplayWindow};
use qs_proto::identity::{DeviceId, fingerprint_display};
use qs_proto::{IdentityFields, InvitationPayload, InvitationSlot, LocalIdentity, Platform, Suite};
use qs_transfer::engine::{OfferSummary, RestoreReport, TransferSummary};
use qs_transfer::{Direction, Engine, EngineConfig, Notice, Prepared};
use tokio::sync::{Notify, broadcast, oneshot, watch};
use zeroize::Zeroizing;

use crate::addr::local_addrs;
use crate::paths::Pair;
use crate::{
    Config, CoreError, CoreEvent, InviteInfo, LogEntry, ManualPairingInfo, MeInfo, NodeInfo, PathKind, PathPolicy,
    PeerInfo, ReceivedFile, SecurityLogInfo, TransferInfo, TransferState,
};
use qs_net::invite::{InviteAddress, hex_decode};

/// How long a LAN beacon keeps a device "online".
const ONLINE_WINDOW_MS: u64 = 10_000;
/// A device heard from again after this long out of sight (no LAN beacon and no announcement
/// through the coordination node) is back: a path to it is likely there again, so the wait
/// before the next connection attempt ends (QS-DOC-05 §3.6). Twice the online window, so a late
/// or lost beacon or announcement does not count.
const BACK_AFTER_MS: u64 = 20_000;
/// Log lines kept in memory.
const MAX_LOG: usize = 1000;
/// At most one progress event per transfer per this many ms.
const PROGRESS_EVERY_MS: u64 = 250;
/// Wait this long after a session ended before reconnecting just to re-offer: offers still
/// waiting for the other user's answer, and transfers whose session ended within
/// [`RESUME_MIN_SESSION_MS`] of starting.
const REOFFER_AFTER_MS: u64 = 60_000;
/// A session that ends while a transfer to the device is running, after lasting at least
/// [`RESUME_MIN_SESSION_MS`], is followed by a new attempt this soon (QS-DOC-05 §3.6).
pub(crate) const RESUME_DELAY: Duration = Duration::from_secs(1);
/// See [`RESUME_DELAY`]. A session that ends sooner falls under the re-offer rule, so a path
/// that carries the handshake and then fails cannot make two devices reconnect in a loop.
pub(crate) const RESUME_MIN_SESSION_MS: u64 = 10_000;
/// How long the window for pairing by address stays open.
const MANUAL_WINDOW_S: u64 = 10 * 60;
/// Attempts that do not pair before that window closes.
pub(crate) const MANUAL_MAX_FAILURES: u32 = 3;
/// Save unfinished transfers at most this often while they change (and always on shutdown).
const PENDING_SAVE_EVERY_MS: u64 = 10_000;
/// Addresses remembered per paired device.
const MAX_KNOWN_ADDRS: usize = 8;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn now_s() -> u64 {
    qs_net::now_ms() / 1000
}

/// State shared between a peer's sessions and the API: the engine and which session owns it.
pub(crate) struct PeerShared {
    pub engine: Mutex<Engine>,
    /// The session ID currently driving the engine (0: none).
    pub current: AtomicU64,
}

pub(crate) struct SessionMeta {
    pub id: u64,
    pub initiator: DeviceId,
    pub stop: watch::Sender<bool>,
    pub wake: Arc<Notify>,
    /// The session's QUIC connection: where it runs now, and its round-trip time.
    pub conn: quinn::Connection,
}

pub(crate) struct PeerSlot {
    pub name: String,
    pub shared: Arc<PeerShared>,
    pub session: Option<SessionMeta>,
    /// Where the device has been reached or seen, newest first (at most [`MAX_KNOWN_ADDRS`]).
    pub addrs: Vec<SocketAddr>,
    pub cert_fp: Option<[u8; 48]>,
    pub last_seen_ms: u64,
    pub last_session_end_ms: u64,
    pub was_online: bool,
    pub connecting: bool,
    /// Something new for this device was queued while it was offline, or a transfer to it was
    /// cut off mid-way: connect as soon as it is reachable (the once-a-minute re-offer rule does
    /// not apply).
    pub want: bool,
    /// Failed connection attempts in a row, and when background attempts may try again.
    pub failures: u32,
    pub next_try_ms: u64,
    /// A reason to try at once came while an attempt was running ([`PeerSlot::try_now`]).
    pub again: bool,
    /// Where the running attempt takes one more way to the device ([`PeerSlot::try_also`]).
    pub late: Option<oneshot::Sender<Pair>>,
    /// Where a direct session with the device last worked.
    pub proven: Option<SocketAddr>,
    /// Which of `addrs` it announced as the address its node sees.
    pub reflexive: Vec<SocketAddr>,
    /// What its NAT does, as it announced (QS-DOC-05 §11.1).
    pub nat: qs_net::signal::NatMapping,
    /// Its relay slot on the coordination node, as it announced.
    pub relay_slot: Option<qs_net::node::Slot>,
    /// The line to it, if there is one ([`crate::line`]).
    pub line: Option<crate::line::LineUp>,
    /// Asks for a call on the line now, if it is down.
    pub line_wanted: Arc<Notify>,
}

/// Puts `addr` first in `addrs`, keeping at most [`MAX_KNOWN_ADDRS`]. IPv4-mapped addresses
/// count as IPv4, and an IPv6 flow label is not part of an address (its zone is). True if `addr`
/// was not there before.
fn remember(addrs: &mut Vec<SocketAddr>, addr: SocketAddr) -> bool {
    let addr = match qs_net::canonical(addr) {
        SocketAddr::V6(a) => SocketAddr::V6(std::net::SocketAddrV6::new(*a.ip(), a.port(), 0, a.scope_id())),
        a => a,
    };
    let known = addrs.iter().position(|a| *a == addr).map(|i| addrs.remove(i)).is_some();
    addrs.insert(0, addr);
    addrs.truncate(MAX_KNOWN_ADDRS);
    !known
}

/// Whether `a` and `b` hold the same devices with the same addresses, in whatever order.
fn same_places(a: &crate::coord::KnownAddrs, b: &crate::coord::KnownAddrs) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|((ia, la), (ib, lb))| ia == ib && la.len() == lb.len() && la.iter().all(|x| lb.contains(x)))
}

impl PeerSlot {
    fn new(cfg: &Config, me: DeviceId, peer: qs_proto::IdentityDocument) -> Self {
        let _ = cfg;
        let name = shown(peer.display_name());
        Self {
            name,
            shared: Arc::new(PeerShared {
                engine: Mutex::new(Engine::new(EngineConfig::new(me), peer)),
                current: AtomicU64::new(0),
            }),
            session: None,
            addrs: Vec::new(),
            cert_fp: None,
            last_seen_ms: 0,
            last_session_end_ms: 0,
            was_online: false,
            connecting: false,
            want: false,
            failures: 0,
            next_try_ms: 0,
            again: false,
            late: None,
            proven: None,
            reflexive: Vec::new(),
            nat: qs_net::signal::NatMapping::Unknown,
            relay_slot: None,
            line: None,
            line_wanted: Arc::new(Notify::new()),
        }
    }

    /// Whether any path to the device is known: an address, a relay slot, or a line.
    pub(crate) fn has_path(&self) -> bool {
        !self.addrs.is_empty() || self.relay_slot.is_some() || self.line_up().is_some()
    }

    /// The line to the device, while it carries packets.
    pub(crate) fn line_up(&self) -> Option<&crate::line::LineUp> {
        self.line.as_ref().filter(|l| l.up)
    }

    /// Remembers `addr` as the device's newest address. True if it was not known before.
    pub(crate) fn learn(&mut self, addr: SocketAddr) -> bool {
        remember(&mut self.addrs, addr)
    }

    /// Ends the wait before the next attempt: something suggests the device can be reached now.
    /// If an attempt is running, it began before this reason came, so its failure is followed by
    /// another attempt at once instead of the backoff.
    pub(crate) fn try_now(&mut self) {
        self.next_try_ms = 0;
        self.again = self.connecting;
        self.line_wanted.notify_one();
    }

    /// A new way to the device: the attempt that is running, if one is, takes it along, so that
    /// it does not have to wait until addresses where nobody answers have timed out.
    pub(crate) fn try_also(&mut self, pair: Pair) {
        if let Some(late) = self.late.take() {
            let _ = late.send(pair);
        }
    }

    /// The device was heard from at `now`: a LAN beacon, or an announcement through the
    /// coordination node. After [`BACK_AFTER_MS`] out of sight it is back, and the wait before the
    /// next attempt ends (once per return).
    pub(crate) fn heard(&mut self, now: u64) {
        if self.session.is_none() && now.saturating_sub(self.last_seen_ms) >= BACK_AFTER_MS {
            self.try_now();
        }
        self.last_seen_ms = now;
    }

    /// Whether a background task should start a connection now.
    pub(crate) fn should_connect(&self, now: u64) -> bool {
        if self.session.is_some() || self.connecting || !self.has_path() || now < self.next_try_ms {
            return false;
        }
        if self.want {
            return true;
        }
        let e = lock(&self.shared.engine);
        e.has_output() || (e.active_sends() > 0 && now.saturating_sub(self.last_session_end_ms) >= REOFFER_AFTER_MS)
    }

    /// Whether something for the device is queued, or was sent and not answered yet.
    pub(crate) fn waits(&self) -> bool {
        self.want || {
            let e = lock(&self.shared.engine);
            e.has_output() || e.active_sends() > 0
        }
    }

    pub(crate) fn online(&self, now: u64) -> bool {
        self.session.is_some() || self.line_up().is_some() || now.saturating_sub(self.last_seen_ms) < ONLINE_WINDOW_MS
    }
}

pub(crate) struct InviteState {
    /// Tells this invitation apart from any created after it: an attempt that ends late
    /// updates only the invitation it began under (`pairing::end_invite_attempt`).
    pub id: u64,
    pub slot: InvitationSlot,
    pub busy: bool,
}

/// The window for pairing by address (QS-DOC-03 §5.2): open until `until` (Unix seconds), one
/// attempt at a time, closed by a pairing or by [`MANUAL_MAX_FAILURES`] attempts that fail.
pub(crate) struct ManualState {
    /// As [`InviteState::id`], for a window opened after this one.
    pub id: u64,
    pub until: u64,
    pub busy: bool,
    pub failures: u32,
}

pub(crate) struct Inner {
    pub cfg: Config,
    pub identity: Arc<LocalIdentity>,
    pub me: DeviceId,
    pub install: Mutex<Install>,
    /// The tamper-evident security log (None if it could not be opened).
    pub seclog: Mutex<Option<SecurityLog>>,
    /// What was wrong with the log when it was opened at unlock.
    pub seclog_problem: Option<String>,
    seclog_failed: AtomicBool,
    /// Bounds incoming connections before any handshake work.
    pub admission: qs_net::admission::Admission,
    pub node: Node,
    pub events: broadcast::Sender<CoreEvent>,
    pub peers: Mutex<HashMap<DeviceId, PeerSlot>>,
    pub invitation: Mutex<Option<InviteState>>,
    pub manual: Mutex<Option<ManualState>>,
    pub pairings: Mutex<HashMap<u64, oneshot::Sender<bool>>>,
    pub transfers: Mutex<BTreeMap<[u8; 32], (TransferInfo, u64)>>,
    pub log: Mutex<VecDeque<LogEntry>>,
    /// Counters for this device's signaling messages: beacons and the envelopes that open
    /// sessions.
    pub counter: Counter,
    /// Replay windows for other devices' beacons.
    pub replay: Mutex<HashMap<DeviceId, ReplayWindow>>,
    /// Replay windows for other devices' session envelopes. Apart from the beacons' windows: a
    /// beacon sealed after an envelope can arrive before it, and would push it out of a window
    /// they shared.
    pub session_replay: Mutex<HashMap<DeviceId, ReplayWindow>>,
    /// Replay windows for other devices' envelopes through the coordination node.
    pub node_replay: Mutex<HashMap<DeviceId, ReplayWindow>>,
    /// The coordination node: the setting and the connection (QS-DOC-05 §9).
    pub coord: Mutex<crate::coord::NodeState>,
    /// This process's relay slot and the token that holds it (QS-DOC-05 §11.3): random, told
    /// only to paired devices, in sealed envelopes.
    pub relay_slot: qs_net::node::Slot,
    pub relay_token: Zeroizing<[u8; 32]>,
    /// Bumped when the node setting changes, so the connection follows it.
    pub coord_changed: watch::Sender<u64>,
    /// Lines to paired devices on other networks: the setting and how they do (QS-DOC-05 §12).
    pub lines: Mutex<crate::line::LineState>,
    /// Bumped when that setting or the paired devices change, so the lines follow.
    pub lines_changed: watch::Sender<u64>,
    /// Ends the lines. Apart from `shutdown`, because sessions on them end first.
    pub lines_stop: watch::Sender<bool>,
    /// Keeps the lines ([`crate::line::run`]); awaited when the service stops.
    pub lines_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub shutdown: watch::Sender<bool>,
    pub next_id: AtomicU64,
    pub discovery: AtomicBool,
    /// Unfinished transfers changed since `pending.db` was last written.
    pub pending_dirty: AtomicBool,
    pub pending_saved_ms: AtomicU64,
    /// Paired devices' known addresses as `network.db` last kept them
    /// ([`Inner::save_known_addrs`]); `None` if that file could not be read at startup (damaged,
    /// or from a newer version), so that it is not written over until the user changes a network
    /// setting. Held while `network.db` is written, so writers take turns and none saves an old
    /// node setting.
    pub addrs_saved: Mutex<Option<crate::coord::KnownAddrs>>,
}

impl Inner {
    /// Where other devices can reach this one: the advertised IPs (or this machine's local
    /// network addresses, [`local_addrs`], or the address it is bound to) with the QUIC port.
    pub(crate) fn reachable_at(&self) -> Vec<SocketAddr> {
        let Ok(local) = self.node.local_addr() else { return Vec::new() };
        let ips = if !self.cfg.advertise.is_empty() {
            self.cfg.advertise.clone()
        } else if !self.cfg.bind_ip.is_unspecified() {
            vec![self.cfg.bind_ip]
        } else {
            local_addrs(local.is_ipv6())
        };
        ips.into_iter().map(|ip| SocketAddr::new(ip, local.port())).collect()
    }

    pub(crate) fn emit(&self, e: CoreEvent) {
        let _ = self.events.send(e);
    }

    pub(crate) fn log(&self, level: &'static str, message: impl Into<String>) {
        self.push(LogEntry { time_ms: qs_net::now_ms(), level, message: message.into(), alert: false });
    }

    /// A security event the user did not cause, shown to them straight away ([`LogEntry::alert`]).
    pub(crate) fn alert(&self, message: impl Into<String>) {
        self.push(LogEntry { time_ms: qs_net::now_ms(), level: "security", message: message.into(), alert: true });
    }

    fn push(&self, entry: LogEntry) {
        if entry.level == "security" {
            self.record(&entry);
        }
        {
            let mut log = lock(&self.log);
            if log.len() >= MAX_LOG {
                log.pop_front();
            }
            log.push_back(entry.clone());
        }
        self.emit(CoreEvent::Log(entry));
    }

    /// Appends a security event to the log on disk.
    fn record(&self, entry: &LogEntry) {
        let failed = lock(&self.seclog).as_mut().is_some_and(|l| l.append(entry.time_ms, &entry.message).is_err());
        if failed && !self.seclog_failed.swap(true, Ordering::Relaxed) {
            let warn = LogEntry {
                time_ms: entry.time_ms,
                level: "warning",
                message:
                    "Could not write to the security log on disk (is the disk full?). Events are still shown here."
                        .to_owned(),
                alert: true,
            };
            lock(&self.log).push_back(warn.clone());
            self.emit(CoreEvent::Log(warn));
        }
    }

    /// Syncs the security log and records its last entry (off the async runtime).
    pub(crate) fn flush_seclog(&self, closing: bool) {
        if let Some(l) = lock(&self.seclog).as_mut()
            && (closing || l.needs_flush())
        {
            let _ = l.flush(qs_net::now_ms(), closing);
        }
    }

    pub(crate) fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// How this device reaches others on other networks, as the user interface shows it.
    pub(crate) fn node_info(&self) -> NodeInfo {
        let info = lock(&self.coord).info();
        NodeInfo { internet: crate::line::info(self), ..info }
    }

    /// Has the lines follow a change: of the setting, or of the paired devices.
    pub(crate) fn lines_follow(&self) {
        self.lines_changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub(crate) fn peer_name(&self, peer: &DeviceId) -> String {
        lock(&self.peers).get(peer).map_or_else(|| short(peer), |s| s.name.clone())
    }

    /// Adds a paired device to the running service, with its addresses (newest first).
    pub(crate) fn add_peer(&self, doc: qs_proto::IdentityDocument, addrs: &[SocketAddr], cert_fp: Option<[u8; 48]>) {
        let id = *doc.device_id();
        let mut slot = PeerSlot::new(&self.cfg, self.me, doc);
        for a in addrs.iter().rev() {
            slot.learn(*a);
        }
        slot.cert_fp = cert_fp;
        lock(&self.peers).insert(id, slot);
        self.lines_follow();
        self.emit(CoreEvent::PeersChanged);
    }

    /// Seals the finished transfers into `history.db`.
    pub(crate) fn save_history(&self) {
        let records: Vec<TransferInfo> = lock(&self.transfers)
            .values()
            .filter(|(t, _)| crate::history::is_final(&t.state))
            .map(|(t, _)| t.clone())
            .collect();
        let saved = crate::history::encode(&records)
            .map_err(|e| e.to_string())
            .and_then(|b| lock(&self.install).save_history(&b).map_err(|e| e.to_string()));
        if let Err(e) = saved {
            self.log("warning", format!("Could not save the transfer history: {e}"));
        }
    }

    /// Seals every paired device's unfinished transfers into `pending.db`, so they resume after
    /// a restart. Blocking: it flushes partly received files and writes the file.
    pub(crate) fn save_pending(&self) {
        self.pending_dirty.store(false, Ordering::Relaxed);
        self.pending_saved_ms.store(qs_net::now_ms(), Ordering::Relaxed);
        let shared: Vec<(DeviceId, Arc<PeerShared>)> =
            lock(&self.peers).iter().map(|(id, s)| (*id, s.shared.clone())).collect();
        let engines: Vec<crate::pending::Saved> =
            shared.iter().map(|(id, sh)| (*id, lock(&sh.engine).save())).collect();
        let saved = crate::pending::encode(&engines)
            .map_err(|e| e.to_string())
            .and_then(|b| lock(&self.install).save_pending(&b).map_err(|e| e.to_string()));
        if let Err(e) = saved {
            self.log("warning", format!("Could not save unfinished transfers: {e}"));
        }
    }

    /// Each paired device's known addresses, in the form `network.db` keeps them.
    pub(crate) fn known_addrs(&self) -> crate::coord::KnownAddrs {
        let peers = lock(&self.peers);
        crate::coord::known_addrs(peers.iter().map(|(id, s)| (*id, s.addrs.clone())))
    }

    /// Whether a paired device gained or lost a known address since `network.db` was last
    /// written. A new order alone does not count.
    pub(crate) fn known_addrs_changed(&self) -> bool {
        let saved = lock(&self.addrs_saved);
        saved.as_ref().is_some_and(|before| !same_places(before, &self.known_addrs()))
    }

    /// Writes `network.db` again, with the node setting and path policy as they are, if a paired
    /// device's known addresses changed (QS-DOC-05 §3.6); with `order_too`, also if only their
    /// order did (once, when the service stops: addresses that take turns in front would otherwise
    /// mean a write every few seconds). Blocking: it seals and writes the file.
    pub(crate) fn save_known_addrs(&self, order_too: bool) {
        let mut saved = lock(&self.addrs_saved);
        let addrs = self.known_addrs();
        let unchanged = |before: &crate::coord::KnownAddrs| {
            if order_too { *before == addrs } else { same_places(before, &addrs) }
        };
        if saved.as_ref().is_none_or(unchanged) {
            return;
        }
        let internet = lock(&self.lines).on;
        let stored = {
            let st = lock(&self.coord);
            crate::coord::Stored { node: st.settings.clone(), policy: st.policy, internet, addrs }
        };
        let result = lock(&self.install).save_network(&crate::coord::encode(&stored));
        // Not tried again until the addresses change again: one warning per change at most.
        *saved = Some(stored.addrs);
        drop(saved);
        if let Err(e) = result {
            self.log("warning", format!("Could not save where paired devices can be reached: {e}"));
        }
    }

    /// Saves the trust store (after K_sig changes or pairing).
    pub(crate) fn save_trust(&self, install: &mut Install) {
        if let Err(e) = install.save_trust() {
            self.log("warning", format!("Could not save the trust store: {e}"));
        }
    }

    /// Records engine notices for `peer` as transfer updates and log lines.
    pub(crate) fn handle_notices(&self, peer: &DeviceId, notices: Vec<Notice>) {
        if notices.is_empty() {
            return;
        }
        self.pending_dirty.store(true, Ordering::Relaxed);
        let name = self.peer_name(peer);
        let mut held = 0;
        for n in notices {
            match n {
                Notice::OfferReceived(s) => {
                    let now = qs_net::now_ms();
                    // Decided first, so that nobody is asked about a transfer that needs no answer.
                    let unasked = self.save_unasked(peer, &name, &s);
                    let info = TransferInfo {
                        id: hex(&s.transfer_id),
                        peer: hex(peer),
                        peer_name: name.clone(),
                        direction: "receive",
                        state: if unasked.is_some() { TransferState::Running } else { TransferState::AwaitingDecision },
                        names: s.names.clone(),
                        files: s.files,
                        total_bytes: s.total_bytes,
                        done_bytes: 0,
                        note: s.note.clone(),
                        dest: unasked.clone(),
                        runnable: s.runnable.clone(),
                        runnable_count: s.runnable_count,
                        received: Vec::new(),
                        expires_at: s.expires_at,
                        created_ms: now,
                        updated_ms: now,
                    };
                    self.log(
                        "info",
                        format!(
                            "\"{name}\" {} {} file(s), {}{}",
                            if unasked.is_some() { "sends" } else { "offers" },
                            s.files,
                            crate::service::human_bytes(s.total_bytes),
                            if unasked.is_some() { ": saving without asking" } else { "" }
                        ),
                    );
                    lock(&self.transfers).insert(s.transfer_id, (info.clone(), now));
                    self.emit(CoreEvent::Transfer(info));
                    if unasked.is_some()
                        && let Some(m) = lock(&self.peers).get(peer).and_then(|p| p.session.as_ref())
                    {
                        // The answer is queued in the engine: have the session send it.
                        m.wake.notify_one();
                    }
                }
                Notice::OfferHeld { .. } => held += 1,
                Notice::OfferRejected { transfer_id, detail } => {
                    self.log(
                        "security",
                        format!("Refused an offer from \"{name}\" ({}): {detail}", short(&transfer_id)),
                    );
                }
                Notice::Accepted { transfer_id } => {
                    self.update_transfer(&transfer_id, true, |t| t.state = TransferState::Running);
                }
                Notice::Progress { transfer_id, done, total, .. } => {
                    self.update_transfer(&transfer_id, false, |t| {
                        t.done_bytes = done;
                        t.total_bytes = total;
                        if matches!(t.state, TransferState::Offered | TransferState::WaitingForPeer) {
                            t.state = TransferState::Running;
                        }
                    });
                }
                Notice::FileReceived { transfer_id, path, sha384 } => {
                    let f = ReceivedFile { path: path.display().to_string(), sha384: hex(&sha384) };
                    self.update_transfer(&transfer_id, true, |t| t.received.push(f));
                }
                Notice::Completed { transfer_id, direction } => {
                    self.update_transfer(&transfer_id, true, |t| {
                        t.state = TransferState::Completed;
                        t.done_bytes = t.total_bytes;
                    });
                    let verb = if direction == Direction::Send { "Sent to" } else { "Received from" };
                    self.log(
                        "info",
                        format!("{verb} \"{name}\": transfer {} complete, every file verified", short(&transfer_id)),
                    );
                }
                Notice::Failed { transfer_id, reason, detail, .. } => {
                    let text = reason.describe().to_owned();
                    self.update_transfer(&transfer_id, true, |t| {
                        t.state = TransferState::Failed { reason: text.clone() }
                    });
                    let level = match reason {
                        qs_transfer::Reason::Integrity
                        | qs_transfer::Reason::BadOffer
                        | qs_transfer::Reason::SourceChanged => "security",
                        _ => "info",
                    };
                    self.log(
                        level,
                        format!("Transfer {} with \"{name}\" stopped: {text} ({detail})", short(&transfer_id)),
                    );
                }
            }
        }
        if held > 0 {
            self.log(
                "info",
                format!("\"{name}\" offers more transfers than this device takes at a time: {held} follow later."),
            );
        }
    }

    /// Accepts an offer without asking, if the user chose that for the device that sent it
    /// ([`Core::set_auto_accept`]), and returns the folder it is saved in. `None`: the user is
    /// asked, as for any other device.
    fn save_unasked(&self, peer: &DeviceId, name: &str, s: &OfferSummary) -> Option<String> {
        if !lock(&self.install).trust().auto_accepts(peer) {
            return None;
        }
        match self.try_save_unasked(peer, s) {
            Ok(dest) => Some(dest),
            Err(why) => {
                self.log("info", format!("Asking before saving what \"{name}\" sends: {why}."));
                None
            }
        }
    }

    fn try_save_unasked(&self, peer: &DeviceId, s: &OfferSummary) -> Result<String, String> {
        if s.runnable_count > 0 {
            return Err("it includes something that can run code when opened".into());
        }
        let dest = &self.cfg.download_dir;
        std::fs::create_dir_all(dest).map_err(|e| format!("the folder for received files cannot be used ({e})"))?;
        // The transfers still arriving need their room as well.
        let needed = lock(&self.transfers)
            .values()
            .filter(|(t, _)| t.direction == "receive")
            .filter(|(t, _)| matches!(t.state, TransferState::Running | TransferState::WaitingForPeer))
            .map(|(t, _)| t.total_bytes.saturating_sub(t.done_bytes))
            .fold(s.total_bytes, u64::saturating_add);
        let keep = self.cfg.keep_free_unasked_bytes;
        let free = fs4::available_space(dest).map_err(|e| format!("the free space cannot be read ({e})"))?;
        if free < needed.saturating_add(keep) {
            return Err(format!("it would leave less than {} free", size_text(keep)));
        }
        let shared = lock(&self.peers).get(peer).map(|p| p.shared.clone());
        let shared = shared.ok_or_else(|| "the device is no longer paired".to_owned())?;
        lock(&shared.engine).accept(&s.transfer_id, dest).map_err(|e| e.to_string())?;
        Ok(dest.display().to_string())
    }

    pub(crate) fn update_transfer(&self, id: &[u8; 32], force: bool, f: impl FnOnce(&mut TransferInfo)) {
        let now = qs_net::now_ms();
        let (emit, finished) = {
            let mut map = lock(&self.transfers);
            let Some((t, last)) = map.get_mut(id) else { return };
            let before = t.state.clone();
            f(t);
            t.updated_ms = now;
            let finished = !crate::history::is_final(&before) && crate::history::is_final(&t.state);
            if force || t.state != before || now.saturating_sub(*last) >= PROGRESS_EVERY_MS {
                *last = now;
                (Some(t.clone()), finished)
            } else {
                (None, finished)
            }
        };
        if let Some(t) = emit {
            self.emit(CoreEvent::Transfer(t));
        }
        if finished {
            self.save_history();
        }
    }

    /// Whether a transfer to `peer` is running: the other device has accepted it (or resumed it on
    /// the current session), so data moves.
    pub(crate) fn sending_to(&self, peer: &DeviceId) -> bool {
        let p = hex(peer);
        lock(&self.transfers)
            .values()
            .any(|(t, _)| t.peer == p && t.direction == "send" && t.state == TransferState::Running)
    }

    /// Marks unfinished transfers with `peer` as waiting after its session ended.
    pub(crate) fn transfers_interrupted(&self, peer: &DeviceId) {
        let p = hex(peer);
        let ids: Vec<[u8; 32]> = lock(&self.transfers)
            .iter()
            .filter(|(_, (t, _))| t.peer == p && matches!(t.state, TransferState::Running | TransferState::Offered))
            .map(|(k, _)| *k)
            .collect();
        for id in ids {
            self.update_transfer(&id, true, |t| t.state = TransferState::WaitingForPeer);
        }
    }

    /// After an API call changed a peer's engine: handle its notices, then wake its session or
    /// start one if the engine has something to send.
    pub(crate) fn after_engine_call(self: &Arc<Self>, peer: &DeviceId) {
        let Some(shared) = lock(&self.peers).get(peer).map(|s| s.shared.clone()) else { return };
        let (notices, wants) = {
            let mut e = lock(&shared.engine);
            (e.take_notices(), e.has_output() || e.active_sends() > 0)
        };
        self.pending_dirty.store(true, Ordering::Relaxed);
        self.handle_notices(peer, notices);
        let wake = {
            let mut peers = lock(&self.peers);
            let Some(s) = peers.get_mut(peer) else { return };
            if s.session.is_none() && wants {
                // A user action: try now, whatever the backoff says.
                s.want = true;
                s.try_now();
            }
            s.session.as_ref().map(|m| m.wake.clone())
        };
        match wake {
            Some(w) => w.notify_one(),
            None if wants => crate::session::ensure_session(self.clone(), *peer),
            None => {}
        }
    }
}

pub(crate) fn short(id: &[u8]) -> String {
    hex(&id[..id.len().min(4)])
}

pub(crate) fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u < UNITS.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS[u]) }
}

/// Sizes for messages: "512 KB", "3.4 GB".
fn size_text(n: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u + 1 < UNITS.len() {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 { format!("{n} bytes") } else { format!("{v:.1} {}", UNITS[u]) }
}

/// Whether `free` bytes are enough to receive `needed` more while keeping `keep` free.
pub(crate) fn space_problem(free: u64, needed: u64, keep: u64) -> Option<String> {
    (free < needed.saturating_add(keep)).then(|| {
        format!(
            "the transfer needs {} more, and {} is free (QuantumShield leaves {} free for the system).",
            size_text(needed),
            size_text(free),
            size_text(keep)
        )
    })
}

/// Whether a transfer being received should stop because the disk is nearly full.
pub(crate) fn space_low(free: u64, keep: u64) -> bool {
    free < keep / 2
}

/// Stops transfers being received onto a disk that is nearly full (other programs may have
/// filled it since the transfer was accepted).
fn guard_free_space(inner: &Arc<Inner>) {
    let running: Vec<([u8; 32], String, String)> = lock(&inner.transfers)
        .iter()
        .filter(|(_, (t, _))| t.direction == "receive" && t.state == TransferState::Running)
        .filter_map(|(id, (t, _))| Some((*id, t.peer.clone(), t.dest.clone()?)))
        .collect();
    let keep = inner.cfg.keep_free_bytes;
    let mut checked: HashMap<String, bool> = HashMap::new();
    for (id, peer, dest) in running {
        let low = *checked
            .entry(dest.clone())
            .or_insert_with(|| fs4::available_space(&dest).is_ok_and(|free| space_low(free, keep)));
        if !low {
            continue;
        }
        let Some(peer) = hex_decode(&peer).and_then(|v| <DeviceId>::try_from(v).ok()) else { continue };
        let Some(shared) = lock(&inner.peers).get(&peer).map(|s| s.shared.clone()) else { continue };
        let detail = format!("stopped: less than {} free on the disk", size_text(keep / 2));
        lock(&shared.engine).stop_for_space(&id, &detail);
        // The log names no full paths (DOC-03 §14); the transfer list shows the folder.
        let folder = Path::new(&dest).file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        inner.log("warning", format!("A transfer into the folder \"{folder}\" was {detail}."));
        inner.after_engine_call(&peer);
    }
}

pub(crate) fn platform_name(p: Platform) -> &'static str {
    match p {
        Platform::MacOs => "macOS",
        Platform::Windows => "Windows",
        Platform::Linux => "Linux",
    }
}

pub(crate) fn suite_name(s: Suite) -> &'static str {
    match s {
        Suite::Standard => "Standard (X25519 + ML-KEM-768, ML-DSA)",
        Suite::PqOnly => "PQ-only (ML-KEM-768, ML-DSA)",
        Suite::High => "High (ML-KEM-1024, ML-DSA-87)",
    }
}

fn this_platform() -> Platform {
    if cfg!(target_os = "macos") {
        Platform::MacOs
    } else if cfg!(target_os = "windows") {
        Platform::Windows
    } else {
        Platform::Linux
    }
}

fn identity_error(e: &IdentityError) -> CoreError {
    CoreError::new(match e {
        IdentityError::WrongPassphraseOrCorrupt => "Wrong passphrase (or the key files were modified).".to_owned(),
        IdentityError::WeakPassphrase => {
            "That passphrase is too easy to guess. Use four or more random words, or 14+ mixed characters.".to_owned()
        }
        IdentityError::AlreadyInitialised => "This folder already holds a QuantumShield identity.".to_owned(),
        IdentityError::NotInitialised => "No QuantumShield identity here yet.".to_owned(),
        IdentityError::InvalidLabel => format!(
            "Use at most {} bytes for a device name (fewer characters for accented or non-Latin text), without control or text-direction characters.",
            qs_identity::MAX_LABEL
        ),
        other => other.to_string(),
    })
}

/// A device name as the interface and the logs show it: text-direction characters, which could
/// make one name look like another, appear as U+FFFD (qs_proto::text).
pub(crate) fn shown(name: &str) -> String {
    qs_proto::text::neutralize_bidi(name).into_owned()
}

/// A running device.
#[derive(Clone)]
pub struct Core {
    inner: Arc<Inner>,
}

impl Core {
    /// Whether `data_dir` holds an identity.
    #[must_use]
    pub fn exists(data_dir: &Path) -> bool {
        Install::exists(data_dir)
    }

    /// Creates an identity protected by `passphrase` and starts the service. `high` selects the
    /// High profile (ML-DSA-87, ML-KEM-1024): it can only pair with other High devices.
    ///
    /// # Errors
    /// [`CoreError`] for a weak passphrase, an existing identity, or a setup failure.
    pub async fn create(cfg: Config, name: &str, passphrase: Zeroizing<String>, high: bool) -> Result<Self, CoreError> {
        let name = name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 64 {
            return Err(CoreError::new("Choose a device name of 1 to 64 characters."));
        }
        if qs_proto::text::has_bidi_control(&name) {
            return Err(CoreError::new("Choose a device name without text-direction characters."));
        }
        qs_crypto::selftest::run().map_err(|_| CoreError::new("Cryptographic self-test failed; refusing to run."))?;
        let (alg, profile) = if high { (SigAlg::MlDsa87, Suite::High) } else { (SigAlg::MlDsa65, Suite::Standard) };
        let params = if cfg.low_memory_kdf { KdfParams::FLOOR } else { KdfParams::DEFAULT };
        let fields = IdentityFields {
            created_at: now_s(),
            display_name: name,
            platform: this_platform(),
            profile_suite: profile,
            supported_suites: Suite::ALL.to_vec(),
            doc_serial: 1,
        };
        let dir = cfg.data_dir.clone();
        let install = tokio::task::spawn_blocking(move || {
            // Install::create makes the folder itself, owner-only (QS-VR-020).
            Install::create(&dir, KwkSource::Passphrase { passphrase: &passphrase, params }, alg, fields)
                .map_err(|e| identity_error(&e))
        })
        .await
        .map_err(|_| CoreError::new("internal error"))??;
        Self::start(cfg, install).await
    }

    /// Unlocks an existing identity and starts the service.
    ///
    /// # Errors
    /// [`CoreError`] for a wrong passphrase or a setup failure.
    pub async fn unlock(cfg: Config, passphrase: Zeroizing<String>) -> Result<Self, CoreError> {
        qs_crypto::selftest::run().map_err(|_| CoreError::new("Cryptographic self-test failed; refusing to run."))?;
        let dir = cfg.data_dir.clone();
        let install = tokio::task::spawn_blocking(move || {
            Install::unlock(&dir, Unlock::Passphrase(&passphrase)).map_err(|e| identity_error(&e))
        })
        .await
        .map_err(|_| CoreError::new("internal error"))??;
        Self::start(cfg, install).await
    }

    async fn start(cfg: Config, mut install: Install) -> Result<Self, CoreError> {
        std::fs::create_dir_all(&cfg.download_dir)
            .map_err(|e| CoreError::new(format!("Cannot create {}: {e}", cfg.download_dir.display())))?;
        // On the IPv6 wildcard address: one dual-stack socket, or IPv4 only where the system has
        // no IPv6 (QS-DOC-05 §2).
        let dual = cfg.bind_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let node = match (&cfg.socket, cfg.port) {
            (Some(make), _) => {
                (make.0)().map_err(|e| qs_net::NetError::Io(e.to_string())).and_then(Node::with_abstract_socket)
            }
            (None, None) if dual => Node::bind_default(),
            (None, Some(p)) if dual => Node::bind_any(p),
            (None, None) => Node::bind(SocketAddr::new(cfg.bind_ip, qs_net::quic::DEFAULT_PORT))
                .or_else(|_| Node::bind(SocketAddr::new(cfg.bind_ip, 0))),
            (None, Some(p)) => Node::bind(SocketAddr::new(cfg.bind_ip, p)),
        }
        .map_err(|e| CoreError::new(format!("Cannot open the network port: {e}")))?;
        let relay_slot = qs_crypto::rand::array::<32>().map_err(|_| CoreError::new("The random generator failed."))?;
        let relay_token =
            qs_crypto::rand::secret_array::<32>().map_err(|_| CoreError::new("The random generator failed."))?;
        let identity = install.identity().clone();
        let me = *identity.doc().device_id();
        let mut peers = HashMap::new();
        for r in install.trust().records() {
            if !install.trust().is_revoked(r.device_id(), r.peer().sig_pk()) {
                let mut slot = PeerSlot::new(&cfg, me, r.peer().clone());
                if let Some(l) = install.trust().label(r.device_id()) {
                    slot.name = shown(l);
                }
                peers.insert(*r.device_id(), slot);
            }
        }
        let (history, history_problem) = match install
            .load_history()
            .map_err(|e| e.to_string())
            .and_then(|b| crate::history::decode(&b).map_err(|e| e.to_string()))
        {
            Ok(h) => (h, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        let mut transfers: BTreeMap<[u8; 32], (TransferInfo, u64)> = history
            .into_iter()
            .filter_map(|t| {
                let key = hex_decode(&t.id).and_then(|v| <[u8; 32]>::try_from(v).ok())?;
                Some((key, (t, 0)))
            })
            .collect();

        // Unfinished transfers from the last run. Restoring re-reads partly received files to
        // check them, so it runs off the async runtime.
        let (pending, pending_problem) = match install
            .load_pending()
            .map_err(|e| e.to_string())
            .and_then(|b| crate::pending::decode(&b).map_err(|e| e.to_string()))
        {
            Ok(p) => (p, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        let (mut peers, restored) = tokio::task::spawn_blocking(move || {
            let now = qs_net::now_ms();
            let mut restored: Vec<(DeviceId, Result<RestoreReport, String>)> = Vec::new();
            for (peer, bytes) in pending {
                if let Some(slot) = peers.get(&peer) {
                    restored.push((peer, lock(&slot.shared.engine).restore(&bytes, now).map_err(|e| e.to_string())));
                }
            }
            (peers, restored)
        })
        .await
        .map_err(|_| CoreError::new("internal error"))?;
        let now = qs_net::now_ms();
        let mut keep = std::collections::HashSet::new();
        let (mut resumed, mut dropped, mut unreadable) = (0usize, Vec::new(), pending_problem.is_some());
        for (peer, report) in &restored {
            let Ok(report) = report else {
                unreadable = true;
                continue;
            };
            let name = peers.get(peer).map_or_else(|| short(peer), |s| s.name.clone());
            for s in &report.resumed {
                if s.direction == Direction::Receive {
                    keep.insert(hex(&s.transfer_id));
                }
                resumed += 1;
                transfers.insert(s.transfer_id, (restored_info(peer, &name, s, TransferState::WaitingForPeer, now), 0));
            }
            for (s, why) in &report.dropped {
                let state = TransferState::Failed { reason: format!("could not resume after a restart: {why}") };
                transfers.insert(s.transfer_id, (restored_info(peer, &name, s, state, now), 0));
                dropped.push(format!("Transfer {} with \"{name}\" cannot resume: {why}.", short(&s.transfer_id)));
            }
        }
        let removed = remove_stale_quarantine(&cfg.download_dir, &keep);
        let (network, node_problem) =
            match install.load_network().map_err(|e| e.to_string()).and_then(|b| crate::coord::decode(&b)) {
                Ok(s) => (s, None),
                // Strict mode may have been on, so no relay is contacted until the user decides.
                Err(e) => (crate::coord::Stored { internet: false, ..Default::default() }, Some(e)),
            };
        // Where paired devices were last known to be: over a mesh VPN, or after Set address, no
        // beacon may ever say it (QS-DOC-05 §3.6).
        for (id, addrs) in &network.addrs {
            if let Some(slot) = peers.get_mut(id) {
                for a in addrs.iter().rev() {
                    slot.learn(*a);
                }
            }
        }
        let (seclog, opened, seclog_error) = match install.open_security_log() {
            Ok((l, o)) => (Some(l), o, None),
            Err(e) => (None, OpenedLog::default(), Some(e.to_string())),
        };
        let (events, _) = broadcast::channel(4096);
        let (shutdown, _) = watch::channel(false);
        // Earlier sessions' security events, so Activity shows them after a restart.
        let earlier: VecDeque<LogEntry> = opened.entries[opened.entries.len().saturating_sub(MAX_LOG / 2)..]
            .iter()
            .map(|e| LogEntry { time_ms: e.time_ms, level: "security", message: e.message.clone(), alert: false })
            .collect();
        let admission = qs_net::admission::Admission::new(cfg.admission);
        let inner = Arc::new(Inner {
            cfg,
            identity,
            me,
            install: Mutex::new(install),
            seclog: Mutex::new(seclog),
            seclog_problem: opened.problem.clone(),
            seclog_failed: AtomicBool::new(false),
            admission,
            node,
            events,
            peers: Mutex::new(peers),
            invitation: Mutex::new(None),
            manual: Mutex::new(None),
            pairings: Mutex::new(HashMap::new()),
            transfers: Mutex::new(transfers),
            log: Mutex::new(earlier),
            counter: Counter::default(),
            replay: Mutex::new(HashMap::new()),
            session_replay: Mutex::new(HashMap::new()),
            node_replay: Mutex::new(HashMap::new()),
            coord: Mutex::new(crate::coord::NodeState {
                settings: network.node,
                policy: network.policy,
                ..Default::default()
            }),
            relay_slot,
            relay_token,
            coord_changed: watch::channel(0).0,
            lines: Mutex::new(crate::line::LineState::new(network.internet)),
            lines_changed: watch::channel(0).0,
            lines_stop: watch::channel(false).0,
            lines_task: Mutex::new(None),
            shutdown,
            next_id: AtomicU64::new(1),
            discovery: AtomicBool::new(false),
            pending_dirty: AtomicBool::new(false),
            pending_saved_ms: AtomicU64::new(0),
            addrs_saved: Mutex::new(node_problem.is_none().then_some(network.addrs)),
        });
        let listening = match inner.node.local_addr() {
            Ok(a) if a.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) => format!("UDP port {}, IPv6 and IPv4", a.port()),
            Ok(a) => format!("UDP {a}"),
            Err(_) => "UDP".to_owned(),
        };
        inner.log("info", format!("Started. Listening on {listening} (QUIC, TLS 1.3 with X25519MLKEM768)."));
        if let Some(why) = &opened.problem {
            inner.alert(format!(
                "The security log was changed outside QuantumShield: {why}. The files found were kept with the \
                     extension .damaged, and a new log starts here."
            ));
        }
        if opened.repaired {
            inner.log(
                "info",
                "An incomplete last entry of the security log was removed (the app stopped while writing it).",
            );
        }
        if let Some(e) = seclog_error {
            inner.log(
                "warning",
                format!("The security log could not be opened ({e}). Security events are shown but not kept."),
            );
        }
        if let Some(e) = node_problem {
            inner.log(
                "warning",
                format!(
                    "The network settings could not be read ({e}): the coordination node setting, strict mode, whether \
                     devices are found over the internet, and where paired devices were last seen. Until you set them \
                     again, no relay is used, and only devices on this network are found. The file is left as it is \
                     until then."
                ),
            );
        }
        if let Some(e) = history_problem {
            inner.log(
                "warning",
                format!("The transfer history could not be read ({e}). A new one is kept from now on."),
            );
        }
        if removed > 0 {
            inner.log(
                "info",
                format!("Removed {removed} partial download(s) left from an earlier run that cannot resume."),
            );
        }
        if unreadable {
            inner.log("warning", "Unfinished transfers from the last run could not be read; they were not resumed.");
        }
        if resumed > 0 {
            inner.log(
                "info",
                format!("Resuming {resumed} unfinished transfer(s) from the last run. They continue when the other device is reachable."),
            );
        }
        for line in &dropped {
            inner.log("info", line.clone());
        }
        if !dropped.is_empty() {
            inner.save_history();
        }
        // Files whose last chunk arrived just before the restart finished while restoring.
        for (peer, _) in &restored {
            let notices =
                lock(&inner.peers).get(peer).map(|s| s.shared.clone()).map(|sh| lock(&sh.engine).take_notices());
            if let Some(n) = notices {
                inner.handle_notices(peer, n);
            }
        }
        if inner.cfg.socket.is_some() {
            inner.log("warning", "Running on a test socket (a simulated network).");
        }
        if lock(&inner.coord).policy == PathPolicy::DirectOnly {
            inner.log("info", "Strict mode: sessions use direct paths only, and no relay is contacted.");
        }
        tokio::spawn(accept_loop(inner.clone()));
        tokio::spawn(relay_accept_loop(inner.clone()));
        tokio::spawn(housekeeping(inner.clone()));
        if let Some(port) = inner.cfg.presence {
            tokio::spawn(crate::presence::run(inner.clone(), port));
        }
        tokio::spawn(crate::coord::run(inner.clone()));
        if inner.cfg.internet.is_some() {
            *lock(&inner.lines_task) = Some(tokio::spawn(crate::line::run(inner.clone())));
        }
        Ok(Self { inner })
    }

    /// Events from the service. A slow receiver can lag; on `Lagged`, re-read the state.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.inner.events.subscribe()
    }

    /// This device.
    #[must_use]
    pub fn me(&self) -> MeInfo {
        let doc = self.inner.identity.doc();
        MeInfo {
            device_id: hex(doc.device_id()),
            name: shown(doc.display_name()),
            fingerprint: fingerprint_display(&doc.fingerprint()),
            profile: suite_name(doc.profile_suite()).to_owned(),
            signature: match doc.sig_alg() {
                SigAlg::MlDsa65 => "ML-DSA-65".to_owned(),
                SigAlg::MlDsa87 => "ML-DSA-87".to_owned(),
            },
            listen: self.inner.node.local_addr().map(|a| a.to_string()).unwrap_or_default(),
            addresses: self.reachable_at().iter().map(SocketAddr::to_string).collect(),
            discovery: self.inner.discovery.load(Ordering::Relaxed),
        }
    }

    fn reachable_at(&self) -> Vec<SocketAddr> {
        self.inner.reachable_at()
    }

    /// The QUIC listening address.
    ///
    /// # Errors
    /// If the socket is gone.
    pub fn local_addr(&self) -> Result<SocketAddr, CoreError> {
        self.inner.node.local_addr().map_err(|e| CoreError::new(e.to_string()))
    }

    /// Paired devices.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerInfo> {
        let now = qs_net::now_ms();
        let (policy, relay_on, node_up) = {
            let st = lock(&self.inner.coord);
            (st.policy, st.relay_link.is_some(), st.state == crate::coord::LinkState::Connected)
        };
        let install = lock(&self.inner.install);
        let peers = lock(&self.inner.peers);
        let mut v: Vec<PeerInfo> = install
            .trust()
            .records()
            .iter()
            .filter_map(|r| {
                let slot = peers.get(r.device_id())?;
                let label = install.trust().label(r.device_id()).map(shown);
                let own_name = shown(r.peer().display_name());
                // While a session is up: where it runs now (QUIC may have moved it) and its
                // round-trip time. Otherwise the newest address known.
                let (path, rtt_ms, address) = match &slot.session {
                    Some(m) => {
                        let a = qs_net::quic::remote_address(&m.conn);
                        // On a line, what counts is where the line itself runs. A virtual address
                        // is not one to show.
                        let direct = if qs_net::relay::line_of(a).is_some() {
                            slot.line.as_ref().filter(|l| l.addr == a).and_then(crate::line::LineUp::direct)
                        } else {
                            (!qs_net::relay::is_virtual(a)).then_some(a)
                        };
                        let kind = match direct {
                            Some(d) if d.is_ipv6() => PathKind::DirectIpv6,
                            Some(_) => PathKind::DirectIpv4,
                            None if qs_net::relay::line_of(a).is_some() => PathKind::PublicRelay,
                            None => PathKind::Relayed,
                        };
                        let rtt = (m.conn.rtt().as_secs_f64() * 10_000.0).round() / 10.0;
                        (Some(kind), Some(rtt), direct)
                    }
                    None => (None, None, slot.addrs.first().copied()),
                };
                // Online, attempts fail, and the policy or the node is why no relay is tried.
                let blocked = (slot.session.is_none() && slot.failures > 0 && slot.online(now) && node_up)
                    .then(|| match policy {
                        PathPolicy::DirectOnly => Some(
                            "No direct path to this device works, and strict mode does not allow the relay. Transfers \
                             wait for a direct path."
                                .to_owned(),
                        ),
                        PathPolicy::RelayAllowed if !relay_on => Some(
                            "No direct path to this device works, and the coordination node does not relay. Transfers \
                             wait for a direct path."
                                .to_owned(),
                        ),
                        PathPolicy::RelayAllowed => None,
                    })
                    .flatten();
                Some(PeerInfo {
                    device_id: hex(r.device_id()),
                    name: label.clone().unwrap_or_else(|| own_name.clone()),
                    own_name,
                    label,
                    platform: platform_name(r.peer().platform()).to_owned(),
                    fingerprint: r.fingerprint_display(),
                    suite: suite_name(r.pinned_suite()).to_owned(),
                    paired_at: r.paired_at(),
                    auto_accept: install.trust().auto_accepts(r.device_id()),
                    online: slot.online(now),
                    connected: slot.session.is_some(),
                    address: address.map(|a| a.to_string()),
                    path,
                    rtt_ms,
                    blocked,
                })
            })
            .collect();
        v.sort_by_key(|a| a.name.to_lowercase());
        v
    }

    fn resolve(&self, peer: &str) -> Result<DeviceId, CoreError> {
        let peer = peer.trim().to_lowercase();
        if peer.len() < 4 {
            return Err(CoreError::new("Give at least 4 hex digits of the device ID."));
        }
        let peers = lock(&self.inner.peers);
        let matches: Vec<DeviceId> = peers.keys().filter(|id| hex(&id[..]).starts_with(&peer)).copied().collect();
        match matches.as_slice() {
            [one] => Ok(*one),
            [] => Err(CoreError::new("No paired device with that ID.")),
            _ => Err(CoreError::new("That prefix matches several devices; give more digits.")),
        }
    }

    /// Creates an invitation (valid 10 minutes, one use, burned after 3 failed attempts),
    /// replacing any previous one. Share its text with the other device only. The other device
    /// can be on this network or, unless that is switched off ([`Core::set_internet`]), on any
    /// other. Must be called inside a Tokio runtime.
    ///
    /// # Errors
    /// If this machine has no usable network address, and devices on other networks are not
    /// looked for either.
    pub fn invite(&self) -> Result<InviteInfo, CoreError> {
        let relays = crate::line::relays(&self.inner);
        let addrs: Vec<SocketAddr> = self
            .reachable_at()
            .into_iter()
            .filter(qs_net::invite::is_listen_address)
            .take(qs_net::invite::MAX_INVITE_ADDRS)
            .collect();
        if addrs.is_empty() && relays.is_none() {
            return Err(CoreError::new("This computer has no local network address. Connect to a network first."));
        }
        let addr = InviteAddress { addrs, cert_fp: *self.inner.node.cert_fingerprint() };
        let slot = InvitationSlot::new(self.inner.me, now_s())
            .map_err(|_| CoreError::new("Could not create an invitation."))?;
        let payload = slot.payload(&addr.to_url());
        let text = payload.to_text().map_err(|_| CoreError::new("Could not encode the invitation."))?;
        let info = InviteInfo { text: text.to_string(), expires_at: u64::from(payload.expires_at) };
        let id = self.inner.next_id();
        let line = relays.zip(slot.line_seeds().ok());
        *lock(&self.inner.invitation) = Some(InviteState { id, slot, busy: false });
        if let Some((relays, seeds)) = line {
            tokio::spawn(crate::line::host(self.inner.clone(), id, seeds, relays));
        }
        self.inner.log("security", "Created an invitation (valid 10 minutes, single use).");
        Ok(info)
    }

    /// Cancels the live invitation.
    pub fn cancel_invite(&self) {
        if lock(&self.inner.invitation).take().is_some() {
            self.inner.emit(CoreEvent::InvitationClosed);
        }
    }

    /// Opens this device to pairing by address for 10 minutes: another device can then enter
    /// one of the returned addresses, and both users compare fingerprints (QS-DOC-03 §5.2). The
    /// fallback when no invitation can be passed: comparing is the only protection, so the
    /// invitation remains the recommended way.
    ///
    /// # Errors
    /// If this computer has no network address.
    pub fn open_manual_pairing(&self) -> Result<ManualPairingInfo, CoreError> {
        let mut addrs: Vec<SocketAddr> =
            self.reachable_at().into_iter().filter(qs_net::invite::is_listen_address).take(4).collect();
        // These are typed by hand: IPv4 is easier to read and type, so it comes first.
        addrs.sort_by_key(SocketAddr::is_ipv6);
        if addrs.is_empty() {
            return Err(CoreError::new("This computer has no local network address. Connect to a network first."));
        }
        let addresses = addrs
            .iter()
            .map(|a| if a.port() == qs_net::quic::DEFAULT_PORT { a.ip().to_string() } else { a.to_string() })
            .collect();
        let until = now_s() + MANUAL_WINDOW_S;
        *lock(&self.inner.manual) = Some(ManualState { id: self.inner.next_id(), until, busy: false, failures: 0 });
        self.inner.log("security", "Opened pairing by address for 10 minutes (fingerprint comparison).");
        Ok(ManualPairingInfo { addresses, expires_at: until })
    }

    /// Closes the window for pairing by address.
    pub fn cancel_manual_pairing(&self) {
        if lock(&self.inner.manual).take().is_some() {
            self.inner.emit(CoreEvent::ManualPairingClosed);
        }
    }

    /// Pairs with the device at `address` (`ip`, `ip:port` or a host name such as
    /// `name.local`), which must have opened pairing by address. Returns the pairing ID; the
    /// rest arrives as [`CoreEvent::PairingConfirm`] (with `manual` set) and
    /// [`CoreEvent::PairingFinished`].
    ///
    /// # Errors
    /// If the address cannot be read or found.
    pub async fn pair_with_address(&self, address: &str) -> Result<u64, CoreError> {
        let address = address.trim();
        let bad = || CoreError::new("Enter the address the other device shows, for example 192.168.1.20.");
        if address.is_empty() || address.len() > 255 {
            return Err(bad());
        }
        let addrs: Vec<SocketAddr> = if let Some(a) = crate::addr::parse_address(address) {
            vec![a]
        } else {
            let (host, port) = match address.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), p.parse::<u16>().map_err(|_| bad())?),
                None => (address.to_owned(), qs_net::quic::DEFAULT_PORT),
            };
            let found = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host.as_str(), port)))
                .await
                .map_err(|_| CoreError::new(format!("Could not find {host} on the network.")))?
                .map_err(|_| CoreError::new(format!("Could not find {host} on the network.")))?;
            found.collect()
        };
        if addrs.is_empty() {
            return Err(bad());
        }
        if let Ok(mine) = self.inner.node.local_addr() {
            let own = |a: &SocketAddr| {
                a.port() == mine.port()
                    && (a.ip().is_loopback() || self.reachable_at().iter().any(|r| r.ip() == a.ip()))
            };
            if addrs.iter().all(own) {
                return Err(CoreError::new("That is this device's own address. Enter it on the other device."));
            }
        }
        let pid = self.inner.next_id();
        tokio::spawn(crate::pairing::join_manual(self.inner.clone(), addrs, pid));
        Ok(pid)
    }

    /// Joins with an invitation from another device. Returns the pairing ID; the rest arrives
    /// as [`CoreEvent::PairingConfirm`] and [`CoreEvent::PairingFinished`].
    ///
    /// # Errors
    /// If the text is not a valid, current invitation.
    pub fn join(&self, text: &str) -> Result<u64, CoreError> {
        use qs_proto::pairing::InvitationError;
        let payload = InvitationPayload::parse(text.trim(), now_s()).map_err(|e| {
            CoreError::new(match e {
                InvitationError::Expired => "That invitation has expired. Ask for a new one.",
                InvitationError::UnsupportedVersion => "That invitation needs a newer version of QuantumShield.",
                InvitationError::Malformed => "That is not a valid QuantumShield invitation.",
            })
        })?;
        if payload.inviter == self.inner.me {
            return Err(CoreError::new("That invitation was created on this device. Open it on the other device."));
        }
        if lock(&self.inner.peers).contains_key(&payload.inviter) {
            return Err(CoreError::new("This device is already paired with that one."));
        }
        let addr = InviteAddress::parse(&payload.server_url)
            .ok_or_else(|| CoreError::new("The invitation carries no address this version can use."))?;
        let pid = self.inner.next_id();
        tokio::spawn(crate::pairing::join(self.inner.clone(), payload, addr, pid));
        Ok(pid)
    }

    /// Answers a [`CoreEvent::PairingConfirm`]. Approve only after checking the other device's
    /// name and fingerprint on its own screen.
    ///
    /// # Errors
    /// If that pairing is no longer waiting.
    pub fn decide_pairing(&self, pairing_id: u64, approve: bool) -> Result<(), CoreError> {
        let tx =
            lock(&self.inner.pairings).remove(&pairing_id).ok_or_else(|| CoreError::new("That pairing has ended."))?;
        tx.send(approve).map_err(|_| CoreError::new("That pairing has ended."))
    }

    /// Sends files and folders to one paired device. Returns the transfer ID.
    ///
    /// # Errors
    /// Unknown device, nothing to send, unreadable files or a manifest that cannot be built.
    pub async fn send(&self, peer: &str, paths: Vec<PathBuf>, note: String) -> Result<String, CoreError> {
        let ids = self.send_to(&[peer.to_owned()], paths, note).await?;
        ids.into_iter().next().ok_or_else(|| CoreError::new("internal error"))
    }

    /// Sends the same files and folders to several paired devices. The files are hashed once;
    /// each device then gets a transfer of its own (a manifest signed for it alone and its own
    /// transfer key), so one device's answer or failure does not affect the others. Returns the
    /// transfer IDs in the order of `peers` (duplicates removed).
    ///
    /// # Errors
    /// No device, an unknown device, nothing to send, unreadable files or a manifest that cannot
    /// be built. Nothing is queued unless every device is known.
    pub async fn send_to(&self, peers: &[String], paths: Vec<PathBuf>, note: String) -> Result<Vec<String>, CoreError> {
        if peers.is_empty() {
            return Err(CoreError::new("Choose at least one device."));
        }
        if paths.is_empty() {
            return Err(CoreError::new("Choose at least one file or folder."));
        }
        let mut targets: Vec<(DeviceId, Arc<PeerShared>)> = Vec::new();
        for p in peers {
            let id = self.resolve(p)?;
            if targets.iter().any(|(t, _)| *t == id) {
                continue;
            }
            let shared = lock(&self.inner.peers)
                .get(&id)
                .map(|s| s.shared.clone())
                .ok_or_else(|| CoreError::new("Unknown device."))?;
            targets.push((id, shared));
        }
        let chunk_size = qs_transfer::manifest::DEFAULT_CHUNK_SIZE;
        let prepared = tokio::task::spawn_blocking(move || Prepared::new(&paths, &note, chunk_size))
            .await
            .map_err(|_| CoreError::new("internal error"))?
            .map_err(|e| CoreError::new(e.to_string()))?;
        if prepared.entries() == 0 {
            return Err(CoreError::new("Nothing to send (only links or special files were selected)."));
        }
        let (total, count) = (prepared.total_bytes(), prepared.files());
        let identity = self.inner.identity.clone();
        let mut ids = Vec::with_capacity(targets.len());
        let mut skipped_all = Vec::new();
        for (peer, shared) in targets {
            let (id, skipped, note, names) = {
                let mut e = lock(&shared.engine);
                let (id, skipped) =
                    e.send_prepared(&identity, prepared.clone()).map_err(|e| CoreError::new(e.to_string()))?;
                let (note, names) = e.outgoing_summary(&id).unwrap_or_default();
                (id, skipped, note, names)
            };
            if skipped_all.is_empty() {
                skipped_all = skipped;
            }
            let connected = lock(&self.inner.peers).get(&peer).is_some_and(|s| s.session.is_some());
            let now = qs_net::now_ms();
            let info = TransferInfo {
                id: hex(&id),
                peer: hex(&peer),
                peer_name: self.inner.peer_name(&peer),
                direction: "send",
                state: if connected { TransferState::Offered } else { TransferState::WaitingForPeer },
                names,
                files: u32::try_from(count).unwrap_or(u32::MAX),
                total_bytes: total,
                done_bytes: 0,
                note,
                dest: None,
                runnable: Vec::new(),
                runnable_count: 0,
                received: Vec::new(),
                expires_at: now + qs_transfer::manifest::DEFAULT_LIFETIME_MS,
                created_ms: now,
                updated_ms: now,
            };
            lock(&self.inner.transfers).insert(id, (info.clone(), now));
            self.inner.emit(CoreEvent::Transfer(info));
            self.inner.after_engine_call(&peer);
            ids.push(hex(&id));
        }
        for s in skipped_all {
            let name = s.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            self.inner.log("warning", format!("Skipped \"{name}\" (links and special files are not sent)."));
        }
        Ok(ids)
    }

    fn transfer(&self, id: &str) -> Result<([u8; 32], DeviceId), CoreError> {
        let tid: [u8; 32] = hex_decode(id.trim())
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| CoreError::new("Not a transfer ID."))?;
        let map = lock(&self.inner.transfers);
        let (t, _) = map.get(&tid).ok_or_else(|| CoreError::new("Unknown transfer."))?;
        let peer: DeviceId =
            hex_decode(&t.peer).and_then(|v| v.try_into().ok()).ok_or_else(|| CoreError::new("Unknown transfer."))?;
        Ok((tid, peer))
    }

    fn engine(&self, peer: &DeviceId) -> Result<Arc<PeerShared>, CoreError> {
        lock(&self.inner.peers)
            .get(peer)
            .map(|s| s.shared.clone())
            .ok_or_else(|| CoreError::new("That device is no longer paired."))
    }

    /// Accepts an incoming transfer, saving into `dest` (default: the download folder).
    ///
    /// # Errors
    /// Unknown or already-decided transfer, or the folder cannot be used.
    pub fn accept(&self, transfer_id: &str, dest: Option<PathBuf>) -> Result<(), CoreError> {
        let (tid, peer) = self.transfer(transfer_id)?;
        let dest = dest.unwrap_or_else(|| self.inner.cfg.download_dir.clone());
        std::fs::create_dir_all(&dest).map_err(|e| CoreError::new(format!("Cannot use {}: {e}", dest.display())))?;
        let remaining =
            lock(&self.inner.transfers).get(&tid).map_or(0, |(t, _)| t.total_bytes.saturating_sub(t.done_bytes));
        // If the free space cannot be read, accept: a full disk still stops the transfer cleanly.
        if let Ok(free) = fs4::available_space(&dest)
            && let Some(problem) = space_problem(free, remaining, self.inner.cfg.keep_free_bytes)
        {
            return Err(CoreError::new(format!("Not enough free space in {}: {problem}", dest.display())));
        }
        let shared = self.engine(&peer)?;
        lock(&shared.engine).accept(&tid, &dest).map_err(|e| CoreError::new(e.to_string()))?;
        let d = dest.display().to_string();
        self.inner.update_transfer(&tid, true, |t| {
            t.state = TransferState::Running;
            t.dest = Some(d);
        });
        self.inner.after_engine_call(&peer);
        Ok(())
    }

    /// Declines an incoming transfer.
    ///
    /// # Errors
    /// Unknown transfer.
    pub fn decline(&self, transfer_id: &str) -> Result<(), CoreError> {
        let (tid, peer) = self.transfer(transfer_id)?;
        lock(&self.engine(&peer)?.engine).decline(&tid);
        self.inner.update_transfer(&tid, true, |t| t.state = TransferState::Failed { reason: "declined".into() });
        self.inner.after_engine_call(&peer);
        Ok(())
    }

    /// Cancels a transfer in either direction.
    ///
    /// # Errors
    /// Unknown transfer.
    pub fn cancel(&self, transfer_id: &str) -> Result<(), CoreError> {
        let (tid, peer) = self.transfer(transfer_id)?;
        lock(&self.engine(&peer)?.engine).cancel(&tid);
        self.inner.after_engine_call(&peer);
        Ok(())
    }

    /// Transfers: those of this run, plus the finished ones kept in the encrypted history; newest
    /// first.
    #[must_use]
    pub fn transfers(&self) -> Vec<TransferInfo> {
        let mut v: Vec<TransferInfo> = lock(&self.inner.transfers).values().map(|(t, _)| t.clone()).collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.created_ms));
        v
    }

    /// Forgets every finished transfer, here and in the history file. Unfinished transfers stay.
    ///
    /// # Errors
    /// The history file cannot be written.
    pub fn clear_history(&self) -> Result<(), CoreError> {
        lock(&self.inner.transfers).retain(|_, (t, _)| !crate::history::is_final(&t.state));
        let empty = crate::history::encode(&[]).map_err(|e| CoreError::new(e.to_string()))?;
        lock(&self.inner.install).save_history(&empty).map_err(|e| CoreError::new(e.to_string()))?;
        self.inner.log("info", "Cleared the transfer history.");
        Ok(())
    }

    /// The activity and security log, oldest first.
    #[must_use]
    pub fn log(&self) -> Vec<LogEntry> {
        lock(&self.inner.log).iter().cloned().collect()
    }

    /// Records a security event from the app around the service (kept in the security log).
    pub fn security_event(&self, message: impl Into<String>) {
        self.inner.log("security", message);
    }

    /// Revokes a paired device: permanent; it can only come back by pairing a new identity.
    ///
    /// # Errors
    /// Unknown device or the trust store cannot be saved.
    pub fn revoke(&self, peer: &str, reason: RevocationReason) -> Result<(), CoreError> {
        let id = self.resolve(peer)?;
        {
            let mut install = lock(&self.inner.install);
            install.trust_mut().revoke(&id, reason, now_s()).map_err(|e| CoreError::new(e.to_string()))?;
            install.save_trust().map_err(|e| CoreError::new(e.to_string()))?;
        }
        let slot = lock(&self.inner.peers).remove(&id);
        if let Some(slot) = slot {
            if let Some(m) = slot.session {
                let _ = m.stop.send(true);
            }
            self.inner.log("security", format!("Revoked \"{}\". It can no longer connect to this device.", slot.name));
        }
        let p = hex(&id);
        let ids: Vec<[u8; 32]> = lock(&self.inner.transfers)
            .iter()
            .filter(|(_, (t, _))| {
                t.peer == p && !matches!(t.state, TransferState::Completed | TransferState::Failed { .. })
            })
            .map(|(k, _)| *k)
            .collect();
        for tid in ids {
            self.inner
                .update_transfer(&tid, true, |t| t.state = TransferState::Failed { reason: "device revoked".into() });
        }
        self.inner.lines_follow();
        self.inner.emit(CoreEvent::PeersChanged);
        Ok(())
    }

    /// Gives a paired device a name of your own (stored in the encrypted trust store); blank text
    /// goes back to the name the device gave itself. Transfers with it show the new name.
    ///
    /// # Errors
    /// Unknown device, a name that is too long or holds control characters, or the trust store
    /// cannot be saved.
    pub fn rename_peer(&self, peer: &str, label: &str) -> Result<(), CoreError> {
        let id = self.resolve(peer)?;
        let shown = {
            let mut install = lock(&self.inner.install);
            install.trust_mut().set_label(&id, Some(label)).map_err(|e| identity_error(&e))?;
            install.save_trust().map_err(|e| CoreError::new(e.to_string()))?;
            let t = install.trust();
            t.label(&id).map(shown).or_else(|| t.get(&id).map(|r| shown(r.peer().display_name()))).unwrap_or_default()
        };
        if let Some(s) = lock(&self.inner.peers).get_mut(&id) {
            s.name.clone_from(&shown);
        }
        let p = hex(&id);
        for (t, _) in lock(&self.inner.transfers).values_mut() {
            if t.peer == p {
                t.peer_name.clone_from(&shown);
            }
        }
        self.inner.save_history();
        self.inner.emit(CoreEvent::PeersChanged);
        Ok(())
    }

    /// Saves what a paired device sends without asking, into the download folder, or asks again
    /// (QS-DOC-06 §4.1; the choice is stored in the encrypted trust store). It applies to
    /// transfers offered from now on. The user is still asked about anything that can run code
    /// when opened, and when less than [`Config::keep_free_unasked_bytes`] would be left free.
    ///
    /// # Errors
    /// Unknown device, or the trust store cannot be saved (the choice is then unchanged).
    pub fn set_auto_accept(&self, peer: &str, on: bool) -> Result<(), CoreError> {
        let id = self.resolve(peer)?;
        {
            let mut install = lock(&self.inner.install);
            let before = install.trust().auto_accepts(&id);
            if before == on {
                return Ok(());
            }
            install.trust_mut().set_auto_accept(&id, on).map_err(|e| identity_error(&e))?;
            if let Err(e) = install.save_trust() {
                let _ = install.trust_mut().set_auto_accept(&id, before);
                return Err(CoreError::new(e.to_string()));
            }
        }
        let name = self.inner.peer_name(&id);
        self.inner.log(
            "security",
            if on {
                format!("Files from \"{name}\" are now saved without asking (apps and scripts are still asked about).")
            } else {
                format!("Files from \"{name}\" are asked about again before they are saved.")
            },
        );
        self.inner.emit(CoreEvent::PeersChanged);
        Ok(())
    }

    /// Tells the service where a paired device can be reached (when LAN discovery cannot see it).
    ///
    /// # Errors
    /// Unknown device.
    pub fn set_peer_address(&self, peer: &str, addr: SocketAddr) -> Result<(), CoreError> {
        let id = self.resolve(peer)?;
        if let Some(s) = lock(&self.inner.peers).get_mut(&id) {
            s.learn(addr);
            s.cert_fp = None;
            s.try_now();
        }
        self.inner.emit(CoreEvent::PeersChanged);
        self.inner.after_engine_call(&id);
        Ok(())
    }

    /// Moves the QUIC socket to a new one bound to `addr` (port 0: any free port), as after a
    /// change of network, and returns its address. Sessions carry on over it: the other device
    /// sees this one's address change and QUIC migrates the connection (RFC 9000 §9). For tests;
    /// the apps do not call it.
    ///
    /// # Errors
    /// If the socket cannot be bound (the old one then stays).
    #[doc(hidden)]
    pub fn rebind(&self, addr: SocketAddr) -> Result<SocketAddr, CoreError> {
        self.inner.node.rebind(addr).map_err(|e| CoreError::new(format!("Cannot open the network port: {e}")))?;
        self.local_addr()
    }

    /// How this device reaches others on other networks: the coordination node setting and the
    /// connection to it (QS-DOC-05 §9), and the same for lines through public relays (§12).
    #[must_use]
    pub fn node_info(&self) -> NodeInfo {
        self.inner.node_info()
    }

    /// Switches lines to paired devices on other networks on or off (QS-DOC-05 §12). Saved. Off:
    /// no public relay is contacted, sessions on a line end, and invitations work on the same
    /// network only.
    ///
    /// # Errors
    /// This service has no relays to use ([`Config::internet`]); the setting cannot be saved.
    pub fn set_internet(&self, on: bool) -> Result<NodeInfo, CoreError> {
        if self.inner.cfg.internet.is_none() {
            return Err(CoreError::new("This version cannot find devices over the internet by itself."));
        }
        let (node, policy) = {
            let st = lock(&self.inner.coord);
            (st.settings.clone(), st.policy)
        };
        self.save_network(node, policy, on)?;
        for p in lock(&self.inner.peers).values_mut() {
            p.try_now();
        }
        self.inner.log(
            "info",
            if on {
                "Finding paired devices over the internet is on."
            } else {
                "Finding paired devices over the internet is off: no public relay is contacted."
            },
        );
        self.inner.emit(CoreEvent::PeersChanged);
        Ok(self.inner.node_info())
    }

    /// Uses the coordination node at `address` (`qsnode://host:port/fingerprint`, from whoever
    /// runs it) from now on, switched on; `None` or an empty text: no node. Saved.
    ///
    /// # Errors
    /// A malformed address; the setting cannot be saved.
    pub fn set_node(&self, address: Option<&str>) -> Result<NodeInfo, CoreError> {
        let settings = match address.map(str::trim).filter(|a| !a.is_empty()) {
            None => None,
            Some(a) => Some(crate::coord::NodeSettings {
                address: qs_net::node::NodeAddress::parse(a)
                    .ok_or_else(|| CoreError::new(crate::coord::BAD_ADDRESS))?,
                enabled: true,
            }),
        };
        let message = match &settings {
            Some(s) => format!("Coordination node set: {}.", s.address.host_port()),
            None => "Coordination node removed.".to_owned(),
        };
        let info = self.save_node(settings)?;
        self.inner.log("info", message);
        Ok(info)
    }

    /// Switches the coordination node on or off, keeping its address. Saved.
    ///
    /// # Errors
    /// No node is set; the setting cannot be saved.
    pub fn set_node_enabled(&self, enabled: bool) -> Result<NodeInfo, CoreError> {
        let Some(mut s) = lock(&self.inner.coord).settings.clone() else {
            return Err(CoreError::new("No coordination node is set."));
        };
        s.enabled = enabled;
        let info = self.save_node(Some(s))?;
        self.inner
            .log("info", if enabled { "Coordination node switched on." } else { "Coordination node switched off." });
        Ok(info)
    }

    fn save_node(&self, settings: Option<crate::coord::NodeSettings>) -> Result<NodeInfo, CoreError> {
        let policy = lock(&self.inner.coord).policy;
        let internet = lock(&self.inner.lines).on;
        self.save_network(settings, policy, internet)
    }

    /// Saves the node setting, the path policy and whether lines are on, with paired devices'
    /// known addresses as they are now.
    fn save_network(
        &self,
        node: Option<crate::coord::NodeSettings>,
        policy: PathPolicy,
        internet: bool,
    ) -> Result<NodeInfo, CoreError> {
        // One writer at a time (`addrs_saved`), and the new setting in place before the next one
        // reads it.
        let mut saved = lock(&self.inner.addrs_saved);
        let stored = crate::coord::Stored { node, policy, internet, addrs: self.inner.known_addrs() };
        let bytes = crate::coord::encode(&stored);
        lock(&self.inner.install)
            .save_network(&bytes)
            .map_err(|e| CoreError::new(format!("Cannot save the setting: {e}")))?;
        *saved = Some(stored.addrs);
        {
            let mut st = lock(&self.inner.coord);
            st.settings = stored.node;
            st.policy = stored.policy;
        }
        lock(&self.inner.lines).on = stored.internet;
        drop(saved);
        self.inner.coord_changed.send_modify(|n| *n = n.wrapping_add(1));
        self.inner.lines_follow();
        let info = self.inner.node_info();
        self.inner.emit(CoreEvent::NodeChanged(info.clone()));
        Ok(info)
    }

    /// The path policy: whether sessions may go through a relay (QS-DOC-05 §11.5).
    #[must_use]
    pub fn path_policy(&self) -> PathPolicy {
        lock(&self.inner.coord).policy
    }

    /// Sets the path policy. Saved. With [`PathPolicy::DirectOnly`], sessions that run through
    /// a relay or a line end at once, and transfers on them wait for a direct path.
    ///
    /// # Errors
    /// The setting cannot be saved.
    pub fn set_path_policy(&self, policy: PathPolicy) -> Result<NodeInfo, CoreError> {
        let node = lock(&self.inner.coord).settings.clone();
        let internet = lock(&self.inner.lines).on;
        let info = self.save_network(node, policy, internet)?;
        // Try again at once, with the paths now allowed.
        for p in lock(&self.inner.peers).values_mut() {
            p.try_now();
        }
        if policy == PathPolicy::DirectOnly {
            let relayed: Vec<watch::Sender<bool>> = lock(&self.inner.peers)
                .values()
                .filter_map(|s| s.session.as_ref())
                .filter(|m| qs_net::relay::is_virtual(m.conn.remote_address()))
                .map(|m| m.stop.clone())
                .collect();
            for s in relayed {
                let _ = s.send(true);
            }
        }
        self.inner.log(
            "info",
            match policy {
                PathPolicy::DirectOnly => {
                    "Strict mode on: direct paths only, and no relay is contacted. Sessions through a relay were ended."
                }
                PathPolicy::RelayAllowed => {
                    "Strict mode off: sessions may go through a relay, which cannot read them, when no direct path works."
                }
            },
        );
        self.inner.emit(CoreEvent::PeersChanged);
        Ok(info)
    }

    /// Connects to a paired device now (if it is reachable).
    ///
    /// # Errors
    /// Unknown device.
    pub fn connect(&self, peer: &str) -> Result<(), CoreError> {
        let id = self.resolve(peer)?;
        if let Some(s) = lock(&self.inner.peers).get_mut(&id) {
            s.try_now();
        }
        crate::session::ensure_session(self.inner.clone(), id);
        Ok(())
    }

    /// Closes sessions in an orderly way and stops the service.
    pub async fn shutdown(&self) {
        // Kept for tasks that listen only from now on: some may not have had their first turn yet.
        self.inner.shutdown.send_replace(true);
        let stops: Vec<watch::Sender<bool>> =
            lock(&self.inner.peers).values().filter_map(|s| s.session.as_ref().map(|m| m.stop.clone())).collect();
        for s in &stops {
            let _ = s.send(true);
        }
        for _ in 0..40 {
            if lock(&self.inner.peers).values().all(|s| s.session.is_none()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The lines close while the rest is saved.
        self.inner.lines_stop.send_replace(true);
        // Unfinished transfers resume after a restart. Offers still waiting for this user's
        // decision come again from the sender; anything else that cannot be saved is recorded as
        // stopped.
        let inner = self.inner.clone();
        let _ = tokio::task::spawn_blocking(move || {
            inner.save_pending();
            inner.save_known_addrs(true);
        })
        .await;
        let engines: HashMap<String, Arc<PeerShared>> =
            lock(&self.inner.peers).iter().map(|(id, s)| (hex(id), s.shared.clone())).collect();
        let open: Vec<([u8; 32], String)> = lock(&self.inner.transfers)
            .iter()
            .filter(|(_, (t, _))| !crate::history::is_final(&t.state) && t.state != TransferState::AwaitingDecision)
            .map(|(id, (t, _))| (*id, t.peer.clone()))
            .collect();
        let lost: Vec<[u8; 32]> = open
            .into_iter()
            .filter(|(id, peer)| !engines.get(peer).is_some_and(|sh| lock(&sh.engine).resumable(id)))
            .map(|(id, _)| id)
            .collect();
        let now = qs_net::now_ms();
        {
            let mut map = lock(&self.inner.transfers);
            for id in &lost {
                if let Some((t, _)) = map.get_mut(id) {
                    t.state = TransferState::Failed { reason: "QuantumShield was closed before it finished".into() };
                    t.updated_ms = now;
                }
            }
        }
        self.inner.save_history();
        let inner = self.inner.clone();
        let _ = tokio::task::spawn_blocking(move || inner.flush_seclog(true)).await;
        self.inner.node.close();
        let lines = lock(&self.inner.lines_task).take();
        if let Some(lines) = lines {
            let _ = lines.await;
        }
    }

    /// Checks the security log on disk again: how many entries it keeps and whether it still
    /// verifies, plus anything found when it was opened at unlock.
    pub async fn security_log(&self) -> SecurityLogInfo {
        let inner = self.inner.clone();
        let earlier_problem = inner.seclog_problem.clone();
        let failed = |why: &str| SecurityLogInfo {
            available: false,
            recorded: 0,
            kept: 0,
            problem: Some(why.to_owned()),
            earlier_problem: None,
        };
        tokio::task::spawn_blocking(move || {
            let guard = lock(&inner.seclog);
            let Some(l) = guard.as_ref() else {
                return failed("The security log could not be opened.");
            };
            let (kept, problem) = match l.verify() {
                Ok(n) => (n, None),
                Err(e) => (0, Some(e)),
            };
            SecurityLogInfo { available: true, recorded: l.recorded(), kept, problem, earlier_problem }
        })
        .await
        .unwrap_or_else(|_| failed("The check could not run."))
    }
}

/// Waits for the signal to stop ([`Inner::shutdown`], [`Inner::lines_stop`]). One that was given
/// before the caller listened counts as well.
pub(crate) async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

async fn accept_loop(inner: Arc<Inner>) {
    let mut stop = inner.shutdown.subscribe();
    loop {
        tokio::select! {
            inc = inner.node.accept() => {
                let Some(inc) = inc else { break };
                use qs_net::admission::Decision;
                let from = inc.remote_address();
                if !crate::coord::admits(&inner, from.ip()) {
                    // F9: from the internet, only after a signal (QS-DOC-05 §9.4).
                    inc.ignore();
                    continue;
                }
                let (decision, permit) =
                    inner.admission.decide(from.ip(), inc.remote_address_validated(), inc.may_retry(), qs_net::now_ms());
                match (decision, permit) {
                    (Decision::Accept, Some(permit)) => {
                        let i = inner.clone();
                        tokio::spawn(async move {
                            handle_incoming(i, inc).await;
                            drop(permit);
                        });
                    }
                    (Decision::Retry, _) => {
                        if let Err(e) = inc.retry() {
                            e.into_incoming().refuse();
                        }
                    }
                    _ => inc.refuse(),
                }
            }
            () = stopped(&mut stop) => break,
        }
    }
}

/// Connections through the coordination node's relay (QS-DOC-05 §11.3) or a line (§12). Only
/// paired devices learn this device's relay slot, in sealed envelopes, and only they or whoever
/// holds the open invitation can have a line to it, so F9 has nothing to add here; QSH decides as
/// on any path.
async fn relay_accept_loop(inner: Arc<Inner>) {
    let mut stop = inner.shutdown.subscribe();
    loop {
        tokio::select! {
            inc = inner.node.accept_relayed() => {
                let Some(inc) = inc else { break };
                let from = inc.remote_address();
                if lock(&inner.coord).policy == PathPolicy::DirectOnly {
                    inc.refuse();
                    crate::coord::close_channel(&inner, from);
                    continue;
                }
                use qs_net::admission::Decision;
                let (decision, permit) = inner.admission.decide(from.ip(), true, false, qs_net::now_ms());
                match (decision, permit) {
                    (Decision::Accept, Some(permit)) => {
                        let i = inner.clone();
                        tokio::spawn(async move {
                            handle_relayed(i, inc).await;
                            drop(permit);
                        });
                    }
                    _ => {
                        inc.refuse();
                        crate::coord::close_channel(&inner, from);
                    }
                }
            }
            () = stopped(&mut stop) => break,
        }
    }
}

/// Only sessions come through the node's relay and the lines to paired devices, and only pairing
/// with the invitation on an invitation's line.
async fn handle_relayed(inner: Arc<Inner>, inc: quinn::Incoming) {
    let from = inc.remote_address();
    let pairing = crate::line::pairing_at(&inner, from);
    let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(10), inc).await else {
        crate::coord::close_channel(&inner, from);
        return;
    };
    crate::coord::close_channel_when_closed(&inner, &conn);
    match (accept_streams(&conn).await, &pairing) {
        (Ok((Purpose::Session(env), streams)), None) => crate::session::accept(inner, conn, streams, env).await,
        (Ok((Purpose::PairingInvite, streams)), Some(_)) => crate::pairing::accept_invite(inner, conn, streams).await,
        (Ok(_), _) => conn.close(close_code::NOT_ACCEPTING.into(), b""),
        (Err(_), _) => conn.close(close_code::PROTOCOL.into(), b""),
    }
}

async fn handle_incoming(inner: Arc<Inner>, inc: quinn::Incoming) {
    let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(10), inc).await else { return };
    let (purpose, streams) = match accept_streams(&conn).await {
        Ok(x) => x,
        Err(_) => {
            conn.close(close_code::PROTOCOL.into(), b"");
            return;
        }
    };
    match purpose {
        Purpose::Session(env) => crate::session::accept(inner, conn, streams, env).await,
        Purpose::PairingInvite => crate::pairing::accept_invite(inner, conn, streams).await,
        Purpose::PairingManual => crate::pairing::accept_manual(inner, conn, streams).await,
    }
}

async fn housekeeping(inner: Arc<Inner>) {
    let mut stop = inner.shutdown.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut admission_summary_ms = qs_net::now_ms();
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            () = stopped(&mut stop) => break,
        }
        let now = qs_net::now_ms();
        // Connections turned away, summed up at most once a minute (never one entry each).
        if now.saturating_sub(admission_summary_ms) >= 60_000 {
            admission_summary_ms = now;
            let (refused, retried) = inner.admission.take_counts();
            if refused > 0 {
                inner.log(
                    "security",
                    format!(
                        "Refused {refused} incoming connection(s) in the last minute: too many at once or too fast \
                         from one address ({retried} more were asked to prove their address first)."
                    ),
                );
            }
        }
        let mut changed = false;
        let mut retry = Vec::new();
        {
            let mut peers = lock(&inner.peers);
            for (id, s) in peers.iter_mut() {
                let online = s.online(now);
                if online != s.was_online {
                    s.was_online = online;
                    changed = true;
                }
                if s.should_connect(now) {
                    retry.push(*id);
                }
            }
        }
        if changed {
            inner.emit(CoreEvent::PeersChanged);
        }
        if inner.pending_dirty.load(Ordering::Relaxed)
            && now.saturating_sub(inner.pending_saved_ms.load(Ordering::Relaxed)) >= PENDING_SAVE_EVERY_MS
        {
            let i = inner.clone();
            let _ = tokio::task::spawn_blocking(move || i.save_pending()).await;
        }
        if inner.known_addrs_changed() {
            let i = inner.clone();
            let _ = tokio::task::spawn_blocking(move || i.save_known_addrs(false)).await;
        }
        let i = inner.clone();
        let _ = tokio::task::spawn_blocking(move || i.flush_seclog(false)).await;
        guard_free_space(&inner);
        for id in retry {
            crate::session::ensure_session(inner.clone(), id);
        }
        let expired = {
            let mut inv = lock(&inner.invitation);
            let dead = inv.as_ref().is_some_and(|s| !s.busy && s.slot.for_attempt(now_s()).is_none());
            if dead {
                *inv = None;
            }
            dead
        };
        let manual_expired = {
            let mut m = lock(&inner.manual);
            let dead = m.as_ref().is_some_and(|s| !s.busy && now_s() >= s.until);
            if dead {
                *m = None;
            }
            dead
        };
        if expired {
            inner.emit(CoreEvent::InvitationClosed);
        }
        if manual_expired {
            inner.emit(CoreEvent::ManualPairingClosed);
        }
    }
}

/// Removes `<download>/.qs-partial/<transfer id>` folders left by a previous run. Only folders
/// named like transfer IDs (64 hex digits) are touched.
/// How a transfer restored after a restart (or one that could not be) appears in the list.
fn restored_info(peer: &DeviceId, name: &str, s: &TransferSummary, state: TransferState, now: u64) -> TransferInfo {
    TransferInfo {
        id: hex(&s.transfer_id),
        peer: hex(peer),
        peer_name: name.to_owned(),
        direction: if s.direction == Direction::Send { "send" } else { "receive" },
        state,
        names: s.names.clone(),
        files: s.files,
        total_bytes: s.total_bytes,
        done_bytes: s.done_bytes,
        note: s.note.clone(),
        dest: s.dest.as_ref().map(|d| d.display().to_string()),
        runnable: Vec::new(),
        runnable_count: 0,
        received: s
            .received
            .iter()
            .map(|(p, h)| ReceivedFile { path: p.display().to_string(), sha384: hex(h) })
            .collect(),
        expires_at: s.expires_at,
        created_ms: s.created_at.min(now),
        updated_ms: now,
    }
}

/// Removes partial downloads in the download folder, except those of transfers that resume.
fn remove_stale_quarantine(download: &Path, keep: &std::collections::HashSet<String>) -> usize {
    let q = download.join(qs_transfer::fsops::PARTIAL_DIR);
    let Ok(rd) = std::fs::read_dir(&q) else { return 0 };
    let mut n = 0;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.len() == 64
            && name.bytes().all(|b| b.is_ascii_hexdigit())
            && !keep.contains(&name)
            && std::fs::remove_dir_all(e.path()).is_ok()
        {
            n += 1;
        }
    }
    let _ = std::fs::remove_dir(&q);
    n
}

#[cfg(test)]
mod space_tests {
    use super::*;

    #[test]
    fn addresses_are_kept_newest_first_without_repeats() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let mut v = Vec::new();
        assert!(remember(&mut v, a("192.168.1.20:47801")));
        assert!(remember(&mut v, a("[2001:db8::7]:47801")));
        // Seen again in IPv4-mapped form (from a dual-stack socket): the same address, now newest.
        assert!(!remember(&mut v, a("[::ffff:192.168.1.20]:47801")));
        assert_eq!(v, [a("192.168.1.20:47801"), a("[2001:db8::7]:47801")]);
        let labelled = SocketAddr::V6(std::net::SocketAddrV6::new("2001:db8::7".parse().unwrap(), 47801, 9, 0));
        assert!(!remember(&mut v, labelled));
        assert_eq!(v[0], a("[2001:db8::7]:47801"));
        // The same link-local address on two interfaces is two addresses.
        assert!(remember(&mut v, a("[fe80::1%2]:47801")));
        assert!(remember(&mut v, a("[fe80::1%3]:47801")));
        assert_eq!(v.len(), 4);
        for port in 1..=20 {
            remember(&mut v, SocketAddr::from(([10, 0, 0, 1], port)));
        }
        assert_eq!(v.len(), MAX_KNOWN_ADDRS);
        assert_eq!(v[0], SocketAddr::from(([10, 0, 0, 1], 20)));
    }

    #[test]
    fn space_rules() {
        let mib = 1 << 20;
        assert!(space_problem(1000 * mib, 500 * mib, 256 * mib).is_none());
        let p = space_problem(600 * mib, 500 * mib, 256 * mib).unwrap();
        assert!(p.contains("524.3 MB more") && p.contains("629.1 MB is free"), "{p}");
        assert!(space_problem(u64::MAX - 1, u64::MAX, 1).is_some(), "saturates instead of overflowing");
        assert!(!space_low(200 * mib, 256 * mib));
        assert!(space_low(100 * mib, 256 * mib));
        assert_eq!(size_text(999), "999 bytes");
        assert_eq!(size_text(1_500_000), "1.5 MB");
    }
}

#[cfg(test)]
mod reconnect_tests {
    use super::*;

    /// A paired device's slot, known at one address.
    fn slot() -> PeerSlot {
        let (kp, _) = qs_crypto::sig::IdentityKeyPair::generate(SigAlg::MlDsa65).unwrap();
        let fields = IdentityFields {
            created_at: 1,
            display_name: "Peer".to_owned(),
            platform: Platform::Linux,
            profile_suite: Suite::Standard,
            supported_suites: Suite::ALL.to_vec(),
            doc_serial: 1,
        };
        let peer = LocalIdentity::new(kp, fields).unwrap().doc().clone();
        let cfg = Config::new(PathBuf::from("data"), PathBuf::from("downloads"));
        let mut s = PeerSlot::new(&cfg, [1; 32], peer);
        s.learn(SocketAddr::from(([192, 168, 1, 20], 47801)));
        s
    }

    #[test]
    fn a_device_heard_from_again_after_a_while_ends_the_wait_once() {
        const T: u64 = 1_000_000;
        let mut s = slot();
        s.heard(T);
        // Attempts failed: the next one waits.
        s.next_try_ms = T + 40_000;
        // Beacons every few seconds, or a lost one or two: nothing changes.
        s.heard(T + 3_000);
        s.heard(T + 3_000 + BACK_AFTER_MS - 1);
        assert_eq!(s.next_try_ms, T + 40_000);
        // Out of sight for BACK_AFTER_MS, then heard again: back, and the wait ends.
        let back = T + 3_000 + 2 * BACK_AFTER_MS;
        s.heard(back);
        assert_eq!(s.next_try_ms, 0);
        assert!(!s.again, "no attempt was running");
        // Once per return: the beacons after it change nothing.
        s.next_try_ms = back + 40_000;
        s.heard(back + 3_000);
        assert_eq!(s.next_try_ms, back + 40_000);
        // Back while an attempt runs: its failure is followed by another attempt at once.
        s.connecting = true;
        s.heard(back + 3_000 + BACK_AFTER_MS);
        assert!(s.again && s.next_try_ms == 0);
    }

    #[test]
    fn an_interrupted_transfer_waits_only_for_the_backoff() {
        const T: u64 = 1_000_000;
        let mut s = slot();
        // A session ended at T with a transfer cut off (session::established sets `want`).
        s.last_session_end_ms = T;
        s.want = true;
        assert!(s.should_connect(T), "no re-offer wait");
        // An attempt failed: the backoff still applies.
        s.next_try_ms = T + 5_000;
        assert!(!s.should_connect(T + 4_999));
        assert!(s.should_connect(T + 5_000));
        // Without `want`, and nothing for the device: no attempt.
        s.want = false;
        assert!(!s.should_connect(T + REOFFER_AFTER_MS));
        // No path known: no attempt.
        s.want = true;
        s.addrs.clear();
        assert!(!s.should_connect(T + REOFFER_AFTER_MS));
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;

    /// Stopped before its tasks had their first turn, a service must still end, and nothing of it
    /// may go on: a locked app would keep its keys in memory and still answer other devices.
    #[tokio::test]
    async fn a_service_stopped_right_after_its_start_leaves_nothing_running() {
        let dir = std::env::temp_dir().join(format!("qs-stop-{}-{}", std::process::id(), qs_net::now_ms()));
        let mut cfg = Config::new(dir.join("data"), dir.join("downloads"));
        cfg.bind_ip = std::net::Ipv4Addr::LOCALHOST.into();
        cfg.port = Some(0);
        cfg.presence = Some(47_899);
        cfg.low_memory_kdf = true;
        // No relay is contacted: no device is paired, and no invitation is open.
        cfg.internet = Some(qs_line::Relays::public());
        let pass = Zeroizing::new("plinth quorum velvet gazebo tundra".to_owned());
        let core = Core::create(cfg, "T", pass, false).await.unwrap();
        // On this single-threaded runtime, none of the tasks has run yet.
        tokio::time::timeout(Duration::from_secs(10), core.shutdown()).await.expect("it ends");
        let holders = || Arc::strong_count(&core.inner) - 1;
        for _ in 0..100 {
            if holders() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(holders(), 0, "tasks that still run");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
