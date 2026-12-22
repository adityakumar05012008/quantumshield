//! Paired devices on other networks, with nothing to set up (QS-DOC-05 §12, ADR-0006).
//!
//! While this is switched on, the device keeps a **line** ([`qs_line`]) to each of the paired
//! devices it dealt with last ([`MAX_LINES`]). Both ends derive who they are on it from the pair's
//! signaling key ([`DirKey::line_seed`]), so nothing is exchanged, looked up or typed. Lines are
//! set up through public relay servers and move to a direct path where the networks allow one.
//!
//! **To the rest of the service a line is a path**, like an address. Its packets pass through
//! the device's packet socket ([`qs_net::relay::RelaySocket`]) under a virtual address, so a
//! session on it ([`crate::paths::Pair::Line`]) is an ordinary one: the same pinned certificate,
//! channel binding and QSH as anywhere else. The address stays when a line breaks off and comes
//! back within [`LINGER`], and sessions carry on.
//!
//! **Who calls.** Both devices take calls all the time. A device calls when it starts, when the
//! line breaks off, when its network changes, when something is to be sent, and otherwise every
//! few minutes ([`Calls`]). So whichever of the two comes up last finds the other one waiting.
//! If both call at once, both keep the same one of the two links ([`Keeper::take`]).
//!
//! **Keys.** A device takes calls under the pair's current signaling key only. It calls with
//! that one, then with the previous one, as for sessions, because the two devices can be one key
//! apart (QS-DOC-03 §6). A link that is open when the key changes stays open; next to it, the
//! device already listens under the new key.
//!
//! **Pairing.** Whoever holds an invitation can derive a line from it in the same way
//! ([`host`], [`visit`]), so two devices can also be paired while they are on different networks.
//!
//! **Strict mode** ([`PathPolicy::DirectOnly`]) switches all of this off: no relay is contacted.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use qs_line::{Greeted, Line, LineError, Link, LinkPath, Packets, Relays, close_code};
use qs_net::relay::line_addr;
use qs_net::signal::{DirKey, SignalBody, SignalPlaintext, check_fresh, k_dir};
use qs_proto::identity::DeviceId;
use tokio::sync::{Notify, watch};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::paths::Pair;
use crate::service::{Inner, lock, stopped};
use crate::{CoreEvent, InternetInfo, PathPolicy};

/// Most devices a line is kept to: those dealt with last.
const MAX_LINES: usize = 8;
/// How often the set of lines and this device's network are looked at.
/// Android wakes a sleeping phone for 15 seconds at a time (`Background.kt`), in which it has to
/// notice that, find a relay and call.
const LOOK_EVERY: Duration = Duration::from_secs(3);
/// How often one line looks at its own state.
const TICK: Duration = Duration::from_secs(2);
/// If more time than this passed between two looks, the device slept or the system had stopped
/// the app, for longer than the other end of a line waits (iroh's idle timeout, 30 seconds).
const SLEPT: Duration = Duration::from_secs(30);
/// Waits after calls that nobody answered; after these, [`CALL_EVERY`].
const CALL_AGAIN: [Duration; 3] = [Duration::from_secs(5), Duration::from_secs(15), Duration::from_secs(40)];
const CALL_EVERY: Duration = Duration::from_secs(5 * 60);
/// Shortest pause between two calls.
const CALL_PAUSE: Duration = Duration::from_secs(3);
/// A link that ended sooner than this never really worked, and counts as an unanswered call.
const WORKED: Duration = Duration::from_secs(10);
/// Two links that came up within this time of each other were called at the same time.
const CROSSED: Duration = Duration::from_secs(20);
/// Links at a time that the other device made and has not said anything on yet.
const MAX_ANSWERED: usize = 4;
/// How long sessions on a line that broke off wait for it to come back.
const LINGER: Duration = Duration::from_secs(15);
/// A line that was down for this long is worth a word in the log.
const LONG_GONE: Duration = Duration::from_secs(60);
/// How long a relay has to answer before a call with the previous key, or for pairing.
const READY_TIMEOUT: Duration = Duration::from_secs(8);
/// Wait before this device's end is set up again after that failed.
const OPEN_AGAIN: Duration = Duration::from_secs(15);
/// A line without a relay for this long is shown as not connected, and if that is true of all
/// lines for [`OFFLINE_AFTER`], the user is told.
const UNREADY_AFTER: Duration = Duration::from_secs(5);
const OFFLINE_AFTER: Duration = Duration::from_secs(20);
/// How long a session has to end before its line is closed.
const SESSION_END: Duration = Duration::from_secs(2);
/// How long a line stays after a pairing on it is over, for the last packets.
const PAIRING_END: Duration = Duration::from_secs(2);
/// Links at a time on the line of one invitation.
const MAX_VISITS: usize = 3;

/// The two ends' secret seeds on a line.
pub(crate) type Seeds = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// The setting, and how the lines are doing.
#[derive(Default)]
pub(crate) struct LineState {
    /// Switched on (kept in `network.db`).
    pub on: bool,
    /// Each line kept, and whether it is connected to a relay (so the other device can call).
    ready: HashMap<DeviceId, bool>,
    /// Since when none of them is.
    offline_since: Option<Instant>,
    /// Why no line can be set up, if none can.
    problem: Option<String>,
    /// What the user interface was last told.
    told: Option<InternetInfo>,
    /// The lines on which pairing is possible now, with how many pairings use each.
    pairing: HashMap<SocketAddr, Arc<AtomicUsize>>,
}

impl LineState {
    pub(crate) fn new(on: bool) -> Self {
        Self { on, ..Self::default() }
    }
}

/// The line to a paired device, as the rest of the service sees it
/// ([`crate::service::PeerSlot::line`]).
pub(crate) struct LineUp {
    /// The virtual address that stands for it.
    pub addr: SocketAddr,
    /// The other device's certificate, from its first message on the line.
    pub cert_fp: [u8; 48],
    /// Whether it carries packets now. If not, it broke off less than [`LINGER`] ago.
    pub up: bool,
    link: Link,
}

impl LineUp {
    /// Where the line runs directly to, if it does. `None`: through a public relay.
    pub(crate) fn direct(&self) -> Option<SocketAddr> {
        match self.link.path()? {
            LinkPath::Direct(a) => Some(a),
            LinkPath::Relay => None,
        }
    }
}

/// The relays to use while lines are in use: this build has them, the user has them switched
/// on, and there is no strict mode.
pub(crate) fn relays(inner: &Inner) -> Option<Relays> {
    let relays = inner.cfg.internet.clone()?;
    let allowed = lock(&inner.coord).policy == PathPolicy::RelayAllowed;
    (allowed && lock(&inner.lines).on).then_some(relays)
}

/// What the user interface shows.
pub(crate) fn info(inner: &Inner) -> InternetInfo {
    let used = relays(inner).is_some();
    let st = lock(&inner.lines);
    let state = if !used {
        "off"
    } else if st.ready.is_empty() {
        "idle"
    } else if st.ready.values().any(|r| *r) {
        "ready"
    } else if st.problem.is_some() || st.offline_since.is_some_and(over(OFFLINE_AFTER)) {
        "unreachable"
    } else {
        "connecting"
    };
    InternetInfo {
        available: inner.cfg.internet.is_some(),
        enabled: st.on,
        state,
        relays: inner.cfg.internet.as_ref().map(Relays::hosts).unwrap_or_default(),
        problem: (state == "unreachable").then(|| {
            st.problem.clone().unwrap_or_else(|| {
                "No relay server answers. Check that this device is connected to the internet. Some company and \
                 school networks block it."
                    .to_owned()
            })
        }),
    }
}

/// Tells the user interface if [`info`] changed.
pub(crate) fn tell(inner: &Inner) {
    let now = info(inner);
    {
        let mut st = lock(&inner.lines);
        if st.told.as_ref() == Some(&now) {
            return;
        }
        st.told = Some(now);
    }
    inner.emit(CoreEvent::NodeChanged(inner.node_info()));
}

/// Records whether the line to `peer` is connected to a relay; `None`: there is none any more.
fn set_ready(inner: &Inner, peer: DeviceId, ready: Option<bool>) {
    {
        let mut st = lock(&inner.lines);
        let first = st.ready.is_empty();
        match ready {
            Some(r) => st.ready.insert(peer, r),
            None => st.ready.remove(&peer),
        };
        if st.ready.values().any(|r| *r) {
            st.offline_since = None;
            st.problem = None;
        } else if first || st.offline_since.is_none() {
            st.offline_since = Some(Instant::now());
        }
    }
    tell(inner);
}

/// How a path is called in the log: an address, or what a virtual one stands for.
pub(crate) fn place(addr: SocketAddr) -> String {
    if qs_net::relay::line_of(addr).is_some() {
        "another network".to_owned()
    } else if qs_net::relay::is_virtual(addr) {
        "the coordination node's relay".to_owned()
    } else {
        addr.to_string()
    }
}

/// A line being kept.
struct Kept {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Keeps the lines until the service stops ([`Inner::lines_stop`]).
pub(crate) async fn run(inner: Arc<Inner>) {
    let mut stop = inner.lines_stop.subscribe();
    let mut changed = inner.lines_changed.subscribe();
    let mut kept: HashMap<DeviceId, Kept> = HashMap::new();
    let (network, _) = watch::channel(Changes::default());
    let mut here = Network::now();
    let mut look = tokio::time::interval(LOOK_EVERY);
    look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        kept.retain(|_, k| !k.task.is_finished());
        let relays = relays(&inner);
        let want = if relays.is_some() { choose(&kept, &devices(&inner)) } else { Vec::new() };
        for (_, k) in kept.iter().filter(|(id, _)| !want.contains(id)) {
            let _ = k.stop.send(true);
        }
        if let Some(relays) = &relays {
            for peer in want {
                // One that is still stopping is started again once it has ended.
                if !kept.contains_key(&peer)
                    && let Some(k) = Keeper::new(&inner, peer, relays)
                {
                    let (stop, stopped) = watch::channel(false);
                    let task = tokio::spawn(k.run(stopped, network.subscribe()));
                    kept.insert(peer, Kept { stop, task });
                }
            }
        }
        tell(&inner);
        let stopping = kept.values().any(|k| *k.stop.borrow());
        tokio::select! {
            _ = look.tick() => match here.look_again() {
                Change::None => {}
                Change::Moved => network.send_modify(|c| c.moves += 1),
                Change::Slept => network.send_modify(|c| c.sleeps += 1),
            },
            r = changed.changed() => if r.is_err() { break },
            () = stopped(&mut stop) => break,
            () = tokio::time::sleep(Duration::from_millis(200)), if stopping => {}
        }
    }
    for k in kept.values() {
        let _ = k.stop.send(true);
    }
    let all = async {
        for (_, k) in kept {
            let _ = k.task.await;
        }
    };
    let _ = tokio::time::timeout(SESSION_END + Duration::from_secs(4), all).await;
}

/// A paired device, for deciding which ones get a line.
struct Device {
    id: DeviceId,
    /// A session with it is up, or something waits to be sent.
    busy: bool,
    /// When it was last dealt with (ms since the Unix epoch).
    last_ms: u64,
}

fn devices(inner: &Inner) -> Vec<Device> {
    let paired: HashMap<DeviceId, u64> =
        lock(&inner.install).trust().records().iter().map(|r| (*r.device_id(), r.paired_at() * 1000)).collect();
    // After a restart, the transfers are what is known about the time before it.
    let mut transfers: HashMap<String, u64> = HashMap::new();
    for (t, _) in lock(&inner.transfers).values() {
        let last = transfers.entry(t.peer.clone()).or_default();
        *last = (*last).max(t.updated_ms);
    }
    let peers = lock(&inner.peers);
    let device = |(id, s): (&DeviceId, &crate::service::PeerSlot)| Device {
        id: *id,
        busy: s.session.is_some() || s.waits(),
        last_ms: [
            s.last_seen_ms,
            s.last_session_end_ms,
            paired.get(id).copied().unwrap_or(0),
            transfers.get(&qs_identity::hex(id)).copied().unwrap_or(0),
        ]
        .into_iter()
        .max()
        .unwrap_or(0),
    };
    peers.iter().map(device).collect()
}

/// The devices to keep a line to: those that are busy, then those that have a line, then those
/// dealt with last. So with more devices than lines, one loses its line only to a busy one, and
/// not each time another one is heard from.
fn choose<T>(kept: &HashMap<DeviceId, T>, devices: &[Device]) -> Vec<DeviceId> {
    let mut v: Vec<(bool, bool, u64, DeviceId)> =
        devices.iter().map(|d| (d.busy, kept.contains_key(&d.id), d.last_ms, d.id)).collect();
    v.sort_unstable_by(|a, b| b.cmp(a));
    v.into_iter().take(MAX_LINES).map(|(.., id)| id).collect()
}

/// This device's place in the network, as far as it can tell.
struct Network {
    addrs: BTreeSet<IpAddr>,
    looked_ms: u64,
}

/// What may have happened between two looks at the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    None,
    /// The device has other addresses.
    Moved,
    /// It slept for longer than [`SLEPT`].
    Slept,
}

/// How often the network changed, and how often the device slept, since the service started.
#[derive(Debug, Clone, Copy, Default)]
struct Changes {
    moves: u64,
    sleeps: u64,
}

impl Network {
    fn now() -> Self {
        Self { addrs: crate::addr::interface_addrs(), looked_ms: qs_net::now_ms() }
    }

    fn look_again(&mut self) -> Change {
        let before = std::mem::replace(self, Self::now());
        // The clock on the wall goes on while the device sleeps; the timers may not.
        if u128::from(self.looked_ms.saturating_sub(before.looked_ms)) > SLEPT.as_millis() {
            Change::Slept
        } else if self.addrs != before.addrs {
            Change::Moved
        } else {
            Change::None
        }
    }
}

/// When to call the other device, while there is no line to it.
struct Calls {
    at: Instant,
    /// Calls in a row that nobody answered, and when the last of them ended.
    unanswered: usize,
    last: Option<Instant>,
}

impl Calls {
    fn new() -> Self {
        Self { at: Instant::now(), unanswered: 0, last: None }
    }

    /// Something changed: start over.
    fn restart(&mut self) {
        self.unanswered = 0;
        self.at = Instant::now();
    }

    /// Something is to be sent: now, if the last call was not just a moment ago.
    fn now(&mut self) {
        let soonest = self.last.map_or_else(Instant::now, |t| t + CALL_PAUSE);
        self.at = self.at.min(soonest.max(Instant::now()));
    }

    /// Nobody answered a call.
    fn unanswered(&mut self) {
        let wait = CALL_AGAIN.get(self.unanswered).copied().unwrap_or(CALL_EVERY);
        self.unanswered = self.unanswered.saturating_add(1);
        self.last = Some(Instant::now());
        self.at = Instant::now() + wait;
    }

    /// The line ended after `lived`, for the reason the other device gave (`None`: it broke
    /// off).
    fn ended(&mut self, reason: Option<u32>, lived: Duration) {
        let superseded = reason == Some(close_code::SUPERSEDED);
        if lived < WORKED && !superseded {
            return self.unanswered();
        }
        self.restart();
        match reason {
            None => {}
            // The other link between the two devices is about to come up here too.
            Some(_) if superseded => self.at += CALL_AGAIN[0],
            // The other device stops. It calls when it is back.
            Some(_) => self.at += LONG_GONE,
        }
    }
}

/// This device's end of the line to one device, under one signaling key. It closes itself when
/// nothing uses it any more ([`Line`]).
struct End {
    line: Line,
    k_sig: Zeroizing<[u8; 32]>,
    mine: DirKey,
    theirs: DirKey,
}

/// Why nothing came of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unmet {
    /// Nobody answered, or the line broke, or it was not the device.
    NoAnswer,
    /// It was the device, but its clock and this one's are too far apart ([`check_fresh`]).
    Clock,
}

impl End {
    async fn open(inner: &Inner, peer: &DeviceId, k_sig: Zeroizing<[u8; 32]>, relays: &Relays) -> Result<Self, String> {
        let text = |e: qs_net::NetError| e.to_string();
        let mine = k_dir(&k_sig, &inner.me, peer).map_err(text)?;
        let theirs = k_dir(&k_sig, peer, &inner.me).map_err(text)?;
        let (me, them) = (mine.line_seed().map_err(text)?, theirs.line_seed().map_err(text)?);
        let line = Line::open(&me, &them, relays).await.map_err(|e| match e {
            LineError::Setup(why) => why,
            e => e.to_string(),
        })?;
        Ok(Self { line, k_sig, mine, theirs })
    }

    /// Whether this end's key is still the pair's current one.
    fn is_current(&self, inner: &Inner, peer: &DeviceId) -> bool {
        lock(&inner.install).trust().get(peer).is_some_and(|r| *r.k_sig() == *self.k_sig)
    }

    /// This device's first message on `link`: "this is me, on this very connection, and this is
    /// my certificate", sealed for the other device.
    fn greeting(&self, inner: &Inner, link: &Link) -> Option<Vec<u8>> {
        let pt = SignalPlaintext {
            sender: inner.me,
            counter: inner.counter.next(),
            timestamp_ms: qs_net::now_ms(),
            body: SignalBody::Line { link_binding: link.binding().ok()?, cert_fp: *inner.node.cert_fingerprint() },
        };
        self.mine.seal(&[0; 32], &pt).ok()
    }

    /// The other device's certificate, if `message` is its first message on `link`. No replay
    /// window is needed: the binding is different on every connection.
    fn check(&self, peer: &DeviceId, link: &Link, message: &[u8]) -> Result<[u8; 48], Unmet> {
        let pt = self.theirs.open(message).map_err(|_| Unmet::NoAnswer)?;
        let SignalBody::Line { link_binding, cert_fp } = pt.body else { return Err(Unmet::NoAnswer) };
        let here = link.binding().map_err(|_| Unmet::NoAnswer)?;
        if pt.sender != *peer || !qs_crypto::mac::ct_eq(&link_binding, &here) {
            return Err(Unmet::NoAnswer);
        }
        if check_fresh(pt.timestamp_ms, qs_net::now_ms()) { Ok(cert_fp) } else { Err(Unmet::Clock) }
    }
}

/// A link on which the other device has shown that it is the right one.
struct Met {
    link: Link,
    streams: Greeted,
    cert_fp: [u8; 48],
    end: Arc<End>,
}

/// Exchanges first messages on `link`.
async fn meet(inner: Arc<Inner>, peer: DeviceId, end: Arc<End>, link: Link) -> Result<Met, Unmet> {
    let met = async {
        let greeting = end.greeting(&inner, &link).ok_or(Unmet::NoAnswer)?;
        let (message, streams) = link.greet(&greeting).await.map_err(|_| Unmet::NoAnswer)?;
        Ok((end.check(&peer, &link, &message)?, streams))
    }
    .await;
    match met {
        Ok((cert_fp, streams)) => Ok(Met { link, streams, cert_fp, end }),
        Err(why) => {
            link.close(close_code::REFUSED);
            Err(why)
        }
    }
}

/// Calls the other device under the current key, then under the previous one if there is one.
async fn call(inner: Arc<Inner>, peer: DeviceId, end: Arc<End>, relays: Relays) -> Result<Met, Unmet> {
    if let Ok(link) = end.line.dial().await {
        return meet(inner, peer, end, link).await;
    }
    let previous = lock(&inner.install).trust().get(&peer).and_then(|r| r.k_sig_prev().map(|k| Zeroizing::new(*k)));
    let previous = previous.ok_or(Unmet::NoAnswer)?;
    let end = End::open(&inner, &peer, previous, &relays).await.map_err(|_| Unmet::NoAnswer)?;
    tokio::time::timeout(READY_TIMEOUT, end.line.ready()).await.map_err(|_| Unmet::NoAnswer)?;
    let link = end.line.dial().await.map_err(|_| Unmet::NoAnswer)?;
    meet(inner, peer, Arc::new(end), link).await
}

/// The link that carries the line now.
struct Up {
    link: Link,
    since: Instant,
    cert_fp: [u8; 48],
    /// The end it was made on, which it keeps open.
    end: Arc<End>,
    /// Moves the packets; stops when this is dropped.
    _carrying: JoinSet<()>,
}

/// The line's place in the packet socket, which outlives a link that breaks off.
struct Carried {
    number: u32,
    outgoing: Packets,
    cert_fp: [u8; 48],
    down_since: Option<Instant>,
}

/// Keeps the line to one device.
struct Keeper {
    inner: Arc<Inner>,
    peer: DeviceId,
    relays: Relays,
    /// Something is to be sent to the device ([`crate::service::PeerSlot::try_now`]).
    wanted: Arc<Notify>,
    /// This device's end under the pair's current key, which takes and makes calls.
    end: Option<Arc<End>>,
    /// When to set it up, while there is none.
    open_at: Instant,
    /// Whether it is connected to a relay, and since when it has been so or not.
    ready: bool,
    ready_since: Instant,
    calls: Calls,
    up: Option<Up>,
    carried: Option<Carried>,
    down_since: Option<Instant>,
    /// Whether the log says that the device can be reached this way.
    logged: bool,
    /// Whether the log says that the clocks differ.
    clock_logged: bool,
    /// Whether the line was direct when the user interface last heard of it.
    was_direct: bool,
}

impl Keeper {
    /// `None` if `peer` is not paired (any more).
    fn new(inner: &Arc<Inner>, peer: DeviceId, relays: &Relays) -> Option<Self> {
        let wanted = lock(&inner.peers).get(&peer)?.line_wanted.clone();
        let now = Instant::now();
        Some(Self {
            inner: inner.clone(),
            peer,
            relays: relays.clone(),
            wanted,
            end: None,
            open_at: now,
            ready: false,
            ready_since: now,
            calls: Calls::new(),
            up: None,
            carried: None,
            down_since: None,
            logged: false,
            clock_logged: false,
            was_direct: false,
        })
    }

    /// Keeps the line until `stop`.
    async fn run(mut self, mut stop: watch::Receiver<bool>, mut network: watch::Receiver<Changes>) {
        let mut sleeps = network.borrow_and_update().sleeps;
        let mut answered: JoinSet<Result<Met, Unmet>> = JoinSet::new();
        let mut calling: JoinSet<Result<Met, Unmet>> = JoinSet::new();
        let mut tick = tokio::time::interval(TICK);
        set_ready(&self.inner, self.peer, Some(false));
        while !*stop.borrow() {
            if self.end.is_none() && Instant::now() >= self.open_at {
                self.open().await;
            }
            let end = self.end.clone();
            let link = self.up.as_ref().map(|u| u.link.clone());
            let idle = calling.is_empty() && answered.is_empty();
            tokio::select! {
                _ = stop.changed() => break,
                l = maybe(end.as_ref().map(|e| e.line.accept())) => match (l, end) {
                    (Some(l), Some(_)) if answered.len() >= MAX_ANSWERED => l.close(close_code::REFUSED),
                    (Some(l), Some(e)) => {
                        answered.spawn(meet(self.inner.clone(), self.peer, e, l));
                    }
                    // It broke; so did everything on it.
                    _ => self.renew(OPEN_AGAIN),
                },
                Some(r) = answered.join_next() => {
                    self.met(r);
                }
                Some(r) = calling.join_next() => if !self.met(r) {
                    self.calls.unanswered();
                },
                () = tokio::time::sleep_until(self.calls.at), if self.ready && link.is_none() && idle => {
                    if let Some(e) = end {
                        calling.spawn(call(self.inner.clone(), self.peer, e, self.relays.clone()));
                    }
                }
                () = maybe(link.as_ref().map(Link::closed)) => self.lost(),
                () = self.wanted.notified() => self.calls.now(),
                () = maybe(end.as_ref().filter(|_| !self.ready).map(|e| e.line.ready())) => {
                    (self.ready, self.ready_since) = (true, Instant::now());
                    set_ready(&self.inner, self.peer, Some(true));
                    self.calls.restart();
                }
                r = network.changed() => {
                    if r.is_err() {
                        break;
                    }
                    let now = network.borrow_and_update().sleeps;
                    if std::mem::replace(&mut sleeps, now) == now {
                        self.moved().await;
                    } else {
                        // Whatever was going on is over.
                        (answered, calling) = (JoinSet::new(), JoinSet::new());
                        self.woke();
                    }
                }
                _ = tick.tick() => {
                    self.look();
                    if idle && self.end.as_ref().is_some_and(|e| !e.is_current(&self.inner, &self.peer)) {
                        self.renew(Duration::ZERO);
                    }
                }
            }
        }
        self.finish().await;
    }

    /// Sets this device's end up under the pair's current key.
    async fn open(&mut self) {
        self.open_at = Instant::now() + OPEN_AGAIN;
        let key = lock(&self.inner.install).trust().get(&self.peer).map(|r| Zeroizing::new(*r.k_sig()));
        // Not paired any more: this is about to be stopped.
        let Some(key) = key else { return };
        match End::open(&self.inner, &self.peer, key, &self.relays).await {
            Ok(e) => {
                self.end = Some(Arc::new(e));
                self.calls.restart();
            }
            Err(why) => {
                let text = format!("This device cannot look for devices on other networks: {why}.");
                let first = lock(&self.inner.lines).problem.replace(text.clone()).is_none();
                if first {
                    self.inner.log("warning", text);
                }
                tell(&self.inner);
            }
        }
    }

    /// Sets the end up again after `wait`: the pair has a new key, or the end broke. A link that
    /// is open keeps the end it was made on.
    fn renew(&mut self, wait: Duration) {
        self.end = None;
        self.open_at = Instant::now() + wait;
        (self.ready, self.ready_since) = (false, Instant::now());
    }

    /// Takes the result of a call, made or answered. False: nothing came of it.
    fn met(&mut self, r: Result<Result<Met, Unmet>, JoinError>) -> bool {
        match r {
            Ok(Ok(m)) => {
                self.take(m);
                true
            }
            Ok(Err(Unmet::Clock)) => {
                if !std::mem::replace(&mut self.clock_logged, true) {
                    let name = self.inner.peer_name(&self.peer);
                    self.inner.log(
                        "warning",
                        format!(
                            "\"{name}\" answered from another network, but its clock and this device's differ by more \
                             than 5 minutes. Set the right time on both, then they can connect."
                        ),
                    );
                }
                false
            }
            Ok(Err(Unmet::NoAnswer)) | Err(_) => false,
        }
    }

    /// Carries the line over `m` from now on, unless the link it has is the one to keep.
    fn take(&mut self, m: Met) {
        let inner = self.inner.clone();
        if let Some(u) = self.up.take_if(|u| !u.link.is_closed()) {
            // Both devices decide the same way. A device calls only while it has no line, so a
            // call that comes well after this link was made says that the other device lost it,
            // and a new certificate that its app was restarted. Of two calls that crossed, the
            // one made by the device with the lower ID stays.
            let by_lower = m.link.dialed() == (inner.me < self.peer);
            let new =
                m.cert_fp != u.cert_fp || m.link.dialed() == u.link.dialed() || u.since.elapsed() > CROSSED || by_lower;
            if !new {
                self.up = Some(u);
                m.link.close(close_code::SUPERSEDED);
                return;
            }
            u.link.close(close_code::SUPERSEDED);
        }
        self.up = None;
        // Sessions with an app that was restarted are gone.
        if self.carried.as_ref().is_some_and(|c| c.cert_fp != m.cert_fp) {
            self.detach();
        }
        let relay = inner.node.relay().clone();
        let c = self.carried.get_or_insert_with(|| {
            let c = relay.attach_line();
            let outgoing = Arc::new(tokio::sync::Mutex::new(c.outgoing));
            Carried { number: c.link, outgoing, cert_fp: m.cert_fp, down_since: None }
        });
        c.down_since = None;
        let (addr, number, outgoing) = (line_addr(c.number), c.number, c.outgoing.clone());
        let mut carrying = JoinSet::new();
        let link = m.link.clone();
        carrying.spawn(async move {
            link.carry(m.streams, outgoing, move |p| relay.deliver(number, 0, p)).await;
        });
        // The other device has the current key: the previous one is of no use any more.
        if m.end.is_current(&inner, &self.peer) {
            let mut install = lock(&inner.install);
            let had = install.trust_mut().get_mut(&self.peer).filter(|r| r.k_sig_prev().is_some());
            if let Some(r) = had {
                r.drop_previous_k_sig();
                inner.save_trust(&mut install);
            }
        }
        let now = qs_net::now_ms();
        let connect = {
            let mut peers = lock(&inner.peers);
            peers.get_mut(&self.peer).is_some_and(|s| {
                s.line = Some(LineUp { addr, cert_fp: m.cert_fp, up: true, link: m.link.clone() });
                s.cert_fp = Some(m.cert_fp);
                // Attempts that failed before say nothing about this path.
                s.try_now();
                s.try_also(Pair::Line(addr));
                s.heard(now);
                s.should_connect(now)
            })
        };
        let link = m.link;
        self.up = Some(Up { link, since: Instant::now(), cert_fp: m.cert_fp, end: m.end, _carrying: carrying });
        self.down_since = None;
        inner.emit(CoreEvent::PeersChanged);
        if !std::mem::replace(&mut self.logged, true) {
            let name = inner.peer_name(&self.peer);
            inner.log("info", format!("Found \"{name}\" over the internet."));
        }
        if connect {
            crate::session::ensure_session(inner, self.peer);
        }
    }

    /// The link ended.
    fn lost(&mut self) {
        let Some(u) = self.up.take() else { return };
        let reason = u.link.closed_by_peer();
        u.link.close(close_code::NORMAL);
        self.calls.ended(reason, u.since.elapsed());
        self.down_since = Some(Instant::now());
        if reason == Some(close_code::NORMAL) {
            // It said goodbye, so no session waits for the line to come back.
            self.detach();
        } else {
            if let Some(c) = &mut self.carried {
                c.down_since = Some(Instant::now());
            }
            if let Some(s) = lock(&self.inner.peers).get_mut(&self.peer) {
                // It was there until now.
                s.last_seen_ms = qs_net::now_ms();
                if let Some(l) = s.line.as_mut() {
                    l.up = false;
                }
            }
        }
        self.inner.emit(CoreEvent::PeersChanged);
    }

    /// This device has other addresses. iroh notices by itself on computers, but not on phones.
    async fn moved(&mut self) {
        let on = self.up.as_ref().map(|u| u.end.clone());
        for e in self.end.iter().chain(on.iter()) {
            e.line.network_changed().await;
        }
        self.calls.restart();
    }

    /// This device slept: the other one has given the line up by now, and the network may be
    /// another one, so everything starts anew.
    fn woke(&mut self) {
        if let Some(u) = self.up.take() {
            u.link.close(close_code::SUPERSEDED);
            self.down_since = Some(Instant::now());
        }
        self.detach();
        self.renew(Duration::ZERO);
        self.inner.emit(CoreEvent::PeersChanged);
    }

    /// What has to be looked at from time to time.
    fn look(&mut self) {
        if self.ready && !self.end.as_ref().is_some_and(|e| e.line.is_ready()) {
            (self.ready, self.ready_since) = (false, Instant::now());
        }
        // A new end needs a moment; that is not worth showing.
        if !self.ready && self.ready_since.elapsed() >= UNREADY_AFTER {
            set_ready(&self.inner, self.peer, Some(false));
        }
        if self.carried.as_ref().is_some_and(|c| c.down_since.is_some_and(over(LINGER))) {
            self.detach();
        }
        if self.logged && self.up.is_none() && self.down_since.is_some_and(over(LONG_GONE)) {
            self.logged = false;
            let name = self.inner.peer_name(&self.peer);
            self.inner.log("info", format!("\"{name}\" can no longer be reached over the internet."));
        }
        // A line that moves to a direct path, or back, is shown as such.
        let direct = self.up.as_ref().is_some_and(|u| matches!(u.link.path(), Some(LinkPath::Direct(_))));
        if direct != self.was_direct {
            self.was_direct = direct;
            self.inner.emit(CoreEvent::PeersChanged);
        }
    }

    /// Takes the line's address back: sessions on it end.
    fn detach(&mut self) {
        let Some(c) = self.carried.take() else { return };
        self.inner.node.relay().detach(c.number);
        let addr = line_addr(c.number);
        if let Some(s) = lock(&self.inner.peers).get_mut(&self.peer)
            && s.line.as_ref().is_some_and(|l| l.addr == addr)
        {
            s.line = None;
        }
    }

    /// Ends the line: first the session on it, in an orderly way, then the line itself.
    async fn finish(mut self) {
        if let (Some(c), Some(_)) = (&self.carried, &self.up) {
            end_session(&self.inner, &self.peer, line_addr(c.number)).await;
        }
        let mut closing = JoinSet::new();
        let mut close = |e: Arc<End>| {
            closing.spawn(async move { e.line.close().await });
        };
        if let Some(u) = self.up.take() {
            u.link.close(close_code::NORMAL);
            if self.end.as_ref().is_none_or(|e| !Arc::ptr_eq(e, &u.end)) {
                close(u.end);
            }
        }
        if let Some(e) = self.end.take() {
            close(e);
        }
        self.detach();
        set_ready(&self.inner, self.peer, None);
        self.inner.emit(CoreEvent::PeersChanged);
        while closing.join_next().await.is_some() {}
    }
}

/// What `f` gives, or nothing ever without one.
async fn maybe<T>(f: Option<impl Future<Output = T>>) -> T {
    match f {
        Some(f) => f.await,
        None => std::future::pending().await,
    }
}

fn over(limit: Duration) -> impl Fn(Instant) -> bool {
    move |t| t.elapsed() >= limit
}

/// Asks the session with `peer` at `addr` to end, and waits a moment for it.
async fn end_session(inner: &Inner, peer: &DeviceId, addr: SocketAddr) {
    // Whether that session is there; `None`: the device was just revoked, and its session told
    // to stop.
    let there = |stop: bool| {
        let peers = lock(&inner.peers);
        let session = peers.get(peer)?.session.as_ref().filter(|m| m.conn.remote_address() == addr);
        if stop && let Some(m) = session {
            let _ = m.stop.send(true);
        }
        Some(session.is_some())
    };
    let started = Instant::now();
    let mut state = there(true);
    while state != Some(false) && started.elapsed() < SESSION_END {
        tokio::time::sleep(Duration::from_millis(50)).await;
        state = there(false);
        if state.is_none() && started.elapsed() > SESSION_END / 4 {
            break;
        }
    }
}

// --- Pairing -----------------------------------------------------------------------------------

/// A pairing that uses a line ([`pairing_at`]): the line stays while this exists.
pub(crate) struct Pairing(Arc<AtomicUsize>);

impl Drop for Pairing {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// If `addr` is the line of an open invitation: a pairing may use it.
pub(crate) fn pairing_at(inner: &Inner, addr: SocketAddr) -> Option<Pairing> {
    let users = lock(&inner.lines).pairing.get(&addr)?.clone();
    users.fetch_add(1, Ordering::SeqCst);
    Some(Pairing(users))
}

/// The inviting device: takes calls on the line of invitation `id` until the invitation is used
/// or closed. `seeds`: the inviter's, then the joiner's.
pub(crate) async fn host(inner: Arc<Inner>, id: u64, seeds: Seeds, relays: Relays) {
    let line = match Line::open(&seeds.0, &seeds.1, &relays).await {
        Ok(l) => l,
        Err(e) => {
            inner.log("warning", format!("The invitation can be used on this network only: {e}."));
            return;
        }
    };
    let mut stop = inner.lines_stop.subscribe();
    let users = Arc::new(AtomicUsize::new(0));
    let mut visits = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let mut over_since: Option<Instant> = None;
    loop {
        tokio::select! {
            l = line.accept() => match l {
                Some(l) if visits.len() < MAX_VISITS => {
                    visits.spawn(receive(inner.clone(), l, users.clone()));
                }
                Some(l) => l.close(close_code::REFUSED),
                None => break,
            },
            Some(_) = visits.join_next() => {}
            () = stopped(&mut stop) => break,
            _ = tick.tick() => {
                let open = self::relays(&inner).is_some()
                    && lock(&inner.invitation).as_ref().is_some_and(|i| i.id == id);
                if open || users.load(Ordering::SeqCst) > 0 {
                    over_since = None;
                } else if over_since.get_or_insert_with(Instant::now).elapsed() >= PAIRING_END {
                    break;
                }
            }
        }
    }
    visits.shutdown().await;
    line.close().await;
}

/// One call to the line of an invitation, until it ends.
async fn receive(inner: Arc<Inner>, link: Link, users: Arc<AtomicUsize>) {
    let Ok((_, streams)) = link.greet(b"").await else { return };
    let at = Attached::new(&inner);
    lock(&inner.lines).pairing.insert(at.addr(), users);
    at.carry(&link, streams).await;
}

/// The joining device's line to the inviter, for one pairing. Dropping it closes it.
pub(crate) struct Visit {
    /// The virtual address to connect to.
    pub addr: SocketAddr,
    line: Line,
    _carrying: JoinSet<()>,
}

/// Calls the device that made an invitation. `seeds`: the inviter's, then the joiner's.
pub(crate) async fn visit(inner: &Arc<Inner>, seeds: &Seeds, relays: &Relays) -> Option<Visit> {
    let line = Line::open(&seeds.1, &seeds.0, relays).await.ok()?;
    tokio::time::timeout(READY_TIMEOUT, line.ready()).await.ok()?;
    let link = line.dial().await.ok()?;
    let (_, streams) = link.greet(b"").await.ok()?;
    let at = Attached::new(inner);
    let addr = at.addr();
    let mut carrying = JoinSet::new();
    carrying.spawn(async move { at.carry(&link, streams).await });
    Some(Visit { addr, line, _carrying: carrying })
}

impl Visit {
    /// Ends the line once the last packets are through.
    pub(crate) async fn close(self) {
        tokio::time::sleep(PAIRING_END).await;
        self.line.close().await;
    }
}

/// A place in the packet socket for one link, given back when this is dropped.
struct Attached {
    inner: Arc<Inner>,
    number: u32,
    outgoing: Packets,
}

impl Attached {
    fn new(inner: &Arc<Inner>) -> Self {
        let c = inner.node.relay().attach_line();
        Self { inner: inner.clone(), number: c.link, outgoing: Arc::new(tokio::sync::Mutex::new(c.outgoing)) }
    }

    fn addr(&self) -> SocketAddr {
        line_addr(self.number)
    }

    async fn carry(&self, link: &Link, streams: Greeted) {
        let (relay, number) = (self.inner.node.relay().clone(), self.number);
        link.carry(streams, self.outgoing.clone(), move |p| relay.deliver(number, 0, p)).await;
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        lock(&self.inner.lines).pairing.remove(&self.addr());
        self.inner.node.relay().detach(self.number);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn device(id: u8, busy: bool, last_ms: u64) -> Device {
        Device { id: [id; 32], busy, last_ms }
    }

    fn ids(v: &[DeviceId]) -> Vec<u8> {
        v.iter().map(|d| d[0]).collect()
    }

    #[test]
    fn lines_go_to_the_devices_dealt_with_last_and_stay_with_them() {
        let none: HashMap<DeviceId, ()> = HashMap::new();
        let mut d: Vec<Device> = (1..=10).map(|i| device(i, false, u64::from(i))).collect();
        assert_eq!(ids(&choose(&none, &d)), [10, 9, 8, 7, 6, 5, 4, 3]);
        // Device 1 is heard from: nothing changes while the others have their lines.
        let kept: HashMap<DeviceId, ()> = choose(&none, &d).into_iter().map(|id| (id, ())).collect();
        d[0].last_ms = 100;
        assert_eq!(ids(&choose(&kept, &d)), [10, 9, 8, 7, 6, 5, 4, 3]);
        // Something is to be sent to it: it takes the place of the one dealt with longest ago.
        d[0].busy = true;
        assert_eq!(ids(&choose(&kept, &d)), [1, 10, 9, 8, 7, 6, 5, 4]);
        // Few devices: all of them.
        assert_eq!(ids(&choose(&none, &d[1..3])), [3, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn calls_get_rarer_and_start_over_when_something_changes() {
        let mut c = Calls::new();
        let due = |c: &Calls| c.at.saturating_duration_since(Instant::now()).as_secs();
        assert_eq!(due(&c), 0);
        let mut waits = Vec::new();
        for _ in 0..5 {
            c.unanswered();
            waits.push(due(&c));
        }
        assert_eq!(waits, [5, 15, 40, 300, 300]);
        // Something is to be sent: soon, but not again right after a call.
        c.now();
        assert_eq!(due(&c), 3);
        tokio::time::advance(Duration::from_secs(10)).await;
        c.now();
        assert_eq!(due(&c), 0);
        c.restart();
        c.unanswered();
        assert_eq!(due(&c), 5);
        // The line broke off: at once. The other device keeps another link: in a moment. It
        // stopped: it calls when it is back.
        let long = Duration::from_secs(60);
        for (reason, wait) in [(None, 0), (Some(close_code::SUPERSEDED), 5), (Some(close_code::NORMAL), 60)] {
            c.ended(reason, long);
            assert_eq!(due(&c), wait);
        }
        // Links that break right away do not make the two devices call without a pause.
        let short = Duration::from_secs(1);
        c.restart();
        let mut waits = Vec::new();
        for reason in [None, Some(close_code::REFUSED), None, None] {
            c.ended(reason, short);
            waits.push(due(&c));
        }
        assert_eq!(waits, [5, 15, 40, 300]);
        // Something is to be sent while a call waits for its first turn: no later than that.
        let mut c = Calls::new();
        c.now();
        assert_eq!(due(&c), 0);
    }

    #[test]
    fn a_long_pause_or_other_addresses_are_noticed() {
        let mut n = Network::now();
        assert_eq!(n.look_again(), Change::None);
        n.addrs.insert("192.0.2.77".parse().unwrap());
        assert_eq!(n.look_again(), Change::Moved);
        assert_eq!(n.look_again(), Change::None);
        n.addrs.insert("192.0.2.77".parse().unwrap());
        n.looked_ms -= 60_000;
        assert_eq!(n.look_again(), Change::Slept, "whether or not the addresses changed too");
        assert_eq!(n.look_again(), Change::None);
        // A clock set back is no sleep.
        n.looked_ms += 60_000;
        assert_eq!(n.look_again(), Change::None);
    }

    #[test]
    fn virtual_addresses_are_not_shown_as_places() {
        assert_eq!(place(line_addr(3)), "another network");
        assert_eq!(place(qs_net::relay::virtual_addr(3, 1)), "the coordination node's relay");
        assert_eq!(place("192.0.2.7:47801".parse().unwrap()), "192.0.2.7:47801");
    }
}
