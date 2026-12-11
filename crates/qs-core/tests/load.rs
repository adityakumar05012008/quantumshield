//! Load tests (QS-VR-001, QS-VR-024): a flood of discovery beacons, a sustained connection flood,
//! and connections from many addresses at once, each against a real device on loopback.
//!
//! The flood runs in a child process (this test binary, running `flood_helper`), so the CPU time
//! and memory measured here are the devices' own. They take a while and print measurements, so
//! they are ignored by default:
//!
//! ```text
//! cargo test --release -p qs-core --test load -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `QS_LOAD_SECS` sets how long each flood lasts (default 20 seconds) and `QS_LOAD_SENDERS` how
//! many addresses the many-sender test uses (default 250). `QS_LOAD_BEACON_KINDS` limits the
//! beacon flood to some kinds of datagram: `0` random, `1` unknown tag, `2` replayed (default
//! `012`, all three in turn).
//!
//! The live heap is counted on every system, and it must level off during each flood. CPU time
//! and resident memory are read on Linux and macOS only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stderr)] // test code

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use qs_core::{Config, Core, CoreEvent, TransferState};
use tokio::sync::broadcast::Receiver;
use zeroize::Zeroizing;

const PASS: &str = "violet anchor quartz meadow 1987";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn load_secs() -> u64 {
    std::env::var("QS_LOAD_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(20)
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("qs-load-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cfg(base: &Path, who: &str) -> Config {
    let mut c = Config::new(base.join(who).join("data"), base.join(who).join("downloads"));
    c.port = Some(0);
    c.bind_ip = LOOPBACK;
    c.presence = None;
    c.advertise = vec![LOOPBACK];
    c.low_memory_kdf = true;
    c
}

async fn create(c: Config, name: &str) -> Core {
    Core::create(c, name, Zeroizing::new(PASS.to_owned()), false).await.unwrap()
}

async fn wait_for<T>(rx: &mut Receiver<CoreEvent>, what: &str, mut f: impl FnMut(&CoreEvent) -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let ev = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
            .unwrap_or_else(|e| panic!("event stream ended waiting for {what}: {e}"));
        if let Some(t) = f(&ev) {
            return t;
        }
    }
}

/// Pairs `a` (inviter) and `b` (joiner); both approve.
async fn pair(a: &Core, b: &Core) {
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let inv = a.invite().unwrap();
    b.join(&inv.text).unwrap();
    let mut ids = Vec::new();
    for rx in [&mut ea, &mut eb] {
        ids.push(
            wait_for(rx, "fingerprints to compare", |e| match e {
                CoreEvent::PairingConfirm { pairing_id, problem: None, .. } => Some(*pairing_id),
                _ => None,
            })
            .await,
        );
    }
    a.decide_pairing(ids[0], true).unwrap();
    b.decide_pairing(ids[1], true).unwrap();
    for rx in [&mut ea, &mut eb] {
        let ok = wait_for(rx, "pairing finished", |e| match e {
            CoreEvent::PairingFinished { ok, .. } => Some(*ok),
            _ => None,
        })
        .await;
        assert!(ok, "pairing failed");
    }
}

/// Sends a new 64 KiB file from `from` to `to`, which accepts it; waits until both are done.
async fn send_one(from: &Core, to: &Core, dir: &Path, n: usize) -> Duration {
    let started = Instant::now();
    let f = dir.join(format!("file-{n}.bin"));
    std::fs::write(&f, vec![n as u8; 64 << 10]).unwrap();
    let (mut et, mut ef) = (to.subscribe(), from.subscribe());
    let id = from.send(&to.me().device_id, vec![f], String::new()).await.unwrap();
    wait_for(&mut et, "offer", |e| match e {
        CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::AwaitingDecision => Some(()),
        _ => None,
    })
    .await;
    to.accept(&id, None).unwrap();
    for (rx, side) in [(&mut et, "receiver"), (&mut ef, "sender")] {
        wait_for(rx, side, |e| match e {
            CoreEvent::Transfer(t) if t.id == id && t.state == TransferState::Completed => Some(()),
            CoreEvent::Transfer(t) if t.id == id && matches!(t.state, TransferState::Failed { .. }) => {
                panic!("transfer {n} failed on the {side}: {t:?}")
            }
            _ => None,
        })
        .await;
    }
    started.elapsed()
}

fn can_bind(ip: IpAddr) -> bool {
    UdpSocket::bind((ip, 0)).is_ok()
}

// ---------------------------------------------------------------------------------------------
// Measuring this process

/// CPU seconds this process has used, and its resident memory in MiB.
#[cfg(target_os = "linux")]
fn usage() -> Option<(f64, f64)> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // After the command name (in parentheses) come fields 3, 4, …; utime and stime are 14 and 15,
    // in clock ticks of 1/100 s (USER_HZ).
    let f: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let ticks = f.get(11)?.parse::<f64>().ok()? + f.get(12)?.parse::<f64>().ok()?;
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kib: f64 =
        status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?.trim().trim_end_matches("kB").trim().parse().ok()?;
    Some((ticks / 100.0, kib / 1024.0))
}

/// CPU seconds this process has used, and its resident memory in MiB.
#[cfg(all(unix, not(target_os = "linux")))]
fn usage() -> Option<(f64, f64)> {
    let pid = std::process::id().to_string();
    let out = Command::new("ps").args(["-o", "time=", "-o", "rss=", "-p", &pid]).output().ok()?;
    let s = String::from_utf8(out.stdout).ok()?;
    let mut it = s.split_whitespace();
    // [[hh:]mm:]ss.cc
    let cpu = it.next()?.split(':').try_fold(0.0, |acc, p| p.parse::<f64>().ok().map(|v| acc * 60.0 + v))?;
    let kib: f64 = it.next()?.parse().ok()?;
    Some((cpu, kib / 1024.0))
}

#[cfg(not(unix))]
fn usage() -> Option<(f64, f64)> {
    None
}

/// Live heap bytes, counted on every allocation: the test of a leak. Resident memory (above) also
/// counts memory the allocator keeps after it is freed, which glibc on Linux rarely gives back,
/// and it leaves out memory that macOS has compressed.
#[global_allocator]
static HEAP: cap::Cap<std::alloc::System> = cap::Cap::new(std::alloc::System, usize::MAX);

fn heap_mib() -> f64 {
    HEAP.allocated() as f64 / (1024.0 * 1024.0)
}

/// One sample: seconds since the start, live heap in MiB, and CPU seconds and resident MiB where
/// the platform tells.
type Sample = (f64, f64, Option<(f64, f64)>);

/// Samples this process's heap, CPU time and memory twice a second while a flood runs.
struct Meter {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<Vec<Sample>>,
}

impl Meter {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let thread = std::thread::spawn(move || {
            let t0 = Instant::now();
            let mut v = Vec::new();
            loop {
                v.push((t0.elapsed().as_secs_f64(), heap_mib(), usage()));
                if s.load(Ordering::Relaxed) {
                    break v;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        });
        Self { stop, thread }
    }

    fn finish(self) -> Usage {
        self.stop.store(true, Ordering::Relaxed);
        let v = self.thread.join().unwrap();
        let (first, last) = (v[0], v[v.len() - 1]);
        let wall = last.0 - first.0;
        // Growth from a quarter of the way in (after start-up) to the end.
        let quarter = v.iter().find(|s| s.0 - first.0 >= wall / 4.0).copied().unwrap_or(first);
        let max = |f: fn(&Sample) -> Option<f64>| v.iter().filter_map(f).fold(0.0, f64::max);
        let system = match (first.2, last.2, quarter.2) {
            (Some(a), Some(b), Some(q)) => Some(System {
                cpu: b.0 - a.0,
                rss_start: a.1,
                rss_max: max(|s| s.2.map(|u| u.1)),
                rss_end: b.1,
                rss_growth: b.1 - q.1,
            }),
            _ => None,
        };
        Usage {
            wall,
            heap_start: first.1,
            heap_max: max(|s| Some(s.1)),
            heap_end: last.1,
            heap_growth: last.1 - quarter.1,
            system,
        }
    }
}

#[derive(Debug)]
struct Usage {
    wall: f64,
    heap_start: f64,
    heap_max: f64,
    heap_end: f64,
    heap_growth: f64,
    system: Option<System>,
}

#[derive(Debug)]
struct System {
    cpu: f64,
    rss_start: f64,
    rss_max: f64,
    rss_end: f64,
    rss_growth: f64,
}

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "live heap {:.1} MiB at the start, {:.1} at most, {:.1} at the end ({:+.1} MiB from a quarter of the way in)",
            self.heap_start, self.heap_max, self.heap_end, self.heap_growth
        )?;
        match &self.system {
            None => write!(f, "; CPU time and resident memory not read on this platform"),
            Some(s) => write!(
                f,
                "; {:.1} s CPU in {:.1} s ({:.0}% of one core); resident memory {:.1} MiB at the start, {:.1} at most, \
                 {:.1} at the end ({:+.1} MiB from a quarter of the way in)",
                s.cpu,
                self.wall,
                100.0 * s.cpu / self.wall.max(0.001),
                s.rss_start,
                s.rss_max,
                s.rss_end,
                s.rss_growth
            ),
        }
    }
}

impl Usage {
    /// The live heap must level off: a leak per connection or datagram would keep it growing.
    fn assert_bounded(&self) {
        assert!(self.heap_growth < 16.0, "the heap kept growing during the flood: {self}");
    }
}

// ---------------------------------------------------------------------------------------------
// The flooding side, in a child process

/// A flood running in a child process. Killed if the test ends early.
struct Flood {
    child: Child,
    out: PathBuf,
}

impl Flood {
    fn start(dir: &Path, name: &str, mode: &str, target: SocketAddr, secs: u64, vars: &[(&str, String)]) -> Self {
        let out = dir.join(format!("flood-{name}.txt"));
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["flood_helper", "--exact", "--ignored", "--nocapture", "--test-threads=1"])
            .env("QS_FLOOD_MODE", mode)
            .env("QS_FLOOD_TARGET", target.to_string())
            .env("QS_FLOOD_SECS", secs.to_string())
            .env("QS_FLOOD_OUT", &out)
            .stdout(Stdio::null());
        for (k, v) in vars {
            c.env(k, v);
        }
        Self { child: c.spawn().unwrap(), out }
    }

    fn running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Waits for the flood to end and returns what it counted.
    async fn report(mut self) -> HashMap<String, u64> {
        while self.running() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(self.child.wait().unwrap().success(), "the flood process failed");
        std::fs::read_to_string(&self.out)
            .unwrap()
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.parse().unwrap()))
            .collect()
    }
}

impl Drop for Flood {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The flooding side, started by the tests below in a child process. Run directly, it does
/// nothing.
#[test]
#[ignore = "started by the load tests in a child process"]
fn flood_helper() {
    let Ok(mode) = std::env::var("QS_FLOOD_MODE") else { return };
    let var = |k: &str| std::env::var(k).unwrap();
    let target: SocketAddr = var("QS_FLOOD_TARGET").parse().unwrap();
    let secs: u64 = var("QS_FLOOD_SECS").parse().unwrap();
    let report = match mode.as_str() {
        "beacons" => {
            let kinds: Vec<usize> = var("QS_FLOOD_KINDS").bytes().map(|b| usize::from(b - b'0')).collect();
            flood_beacons(target, secs, &std::fs::read(var("QS_FLOOD_REPLAY")).unwrap(), &kinds)
        }
        "connections" => {
            let sources = var("QS_FLOOD_FROM").split(',').map(|s| s.parse().unwrap()).collect();
            let per_source = var("QS_FLOOD_PER_SOURCE").parse().unwrap();
            let hold = var("QS_FLOOD_HOLD") == "1";
            // Two threads, so the flood cannot take every core from the device being measured.
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap()
                .block_on(flood_connections(target, secs, sources, per_source, hold))
        }
        other => panic!("unknown flood {other}"),
    };
    std::fs::write(var("QS_FLOOD_OUT"), report).unwrap();
}

/// Sends datagrams to a presence port as fast as the socket takes them, these kinds in turn:
/// `0` random bytes; `1` the beacon prefix with a random tag; `2` a real beacon, captured
/// earlier, replayed.
fn flood_beacons(target: SocketAddr, secs: u64, captured: &[u8], kinds: &[usize]) -> String {
    let sock = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    let mut x = 0x9E37_79B9_7F4A_7C15_u64;
    let mut buf = [0u8; 1200];
    let (mut sent, mut errors) = ([0u64; 3], 0u64);
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut i = 0usize;
    while Instant::now() < deadline {
        for _ in 0..64 {
            let kind = kinds[i % kinds.len()];
            i += 1;
            for b in buf.iter_mut().take(48) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8;
            }
            let d: &[u8] = match kind {
                0 => &buf,
                1 => {
                    buf[..4].copy_from_slice(&captured[..4]);
                    &buf
                }
                _ => captured,
            };
            match sock.send_to(d, target) {
                Ok(_) => sent[kind] += 1,
                Err(_) => errors += 1,
            }
        }
    }
    format!("random={}\nunknown_tag={}\nreplayed={}\nsend_errors={errors}\n", sent[0], sent[1], sent[2])
}

/// Opens QUIC connections to `target` as fast as they are answered, `per_source` at a time
/// from each source address. `hold`: keep each admitted connection open without saying
/// anything (until the device closes it); otherwise close it as soon as the handshake is done.
async fn flood_connections(
    target: SocketAddr,
    secs: u64,
    sources: Vec<IpAddr>,
    per_source: usize,
    hold: bool,
) -> String {
    // attempts, admitted (handshake completed), turned away, timed out
    let n = Arc::new([AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    let mut tasks = Vec::new();
    for ip in &sources {
        let node = Arc::new(qs_net::quic::Node::bind(SocketAddr::new(*ip, 0)).unwrap());
        for _ in 0..per_source {
            let (node, n) = (node.clone(), n.clone());
            tasks.push(tokio::spawn(async move {
                let mut held: Vec<quinn::Connection> = Vec::new();
                while tokio::time::Instant::now() < deadline {
                    n[0].fetch_add(1, Ordering::Relaxed);
                    match tokio::time::timeout(Duration::from_secs(5), node.connect(target, None)).await {
                        Ok(Ok(conn)) => {
                            n[1].fetch_add(1, Ordering::Relaxed);
                            if hold {
                                held.push(conn);
                            } else {
                                conn.close(0u32.into(), b"");
                            }
                        }
                        Ok(Err(_)) => {
                            n[2].fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            n[3].fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    held.retain(|c| c.close_reason().is_none());
                }
                for c in held {
                    c.close(0u32.into(), b"");
                }
            }));
        }
    }
    for t in tasks {
        t.await.unwrap();
    }
    let g = |i: usize| n[i].load(Ordering::Relaxed);
    format!(
        "sources={}\nattempts={}\nadmitted={}\nturned_away={}\ntimed_out={}\n",
        sources.len(),
        g(0),
        g(1),
        g(2),
        g(3)
    )
}

// ---------------------------------------------------------------------------------------------
// The tests

/// Beacons from unknown senders are dropped after one table lookup (QS-DOC-05 §2.2); replayed
/// real ones after decryption and the replay check. A flood of both must not stop the device
/// seeing its paired device's real beacons, or keep its CPU busy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load test: see the top of this file"]
async fn a_flood_of_discovery_beacons_is_dropped_and_the_paired_device_stays_visible() {
    let d = Dir::new("beacons");
    let free = || UdpSocket::bind((LOOPBACK, 0)).unwrap().local_addr().unwrap().port();
    let (pa, pb) = (free(), free());
    // B also beacons to a socket of the test's, to capture a real beacon for the replay.
    let sniffer = UdpSocket::bind((LOOPBACK, 0)).unwrap();
    sniffer.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut ca = cfg(&d.0, "a");
    ca.presence = Some(pa);
    ca.presence_unicast = vec![SocketAddr::new(LOOPBACK, pb)];
    let mut cb = cfg(&d.0, "b");
    cb.presence = Some(pb);
    cb.presence_unicast = vec![SocketAddr::new(LOOPBACK, pa), sniffer.local_addr().unwrap()];
    let a = create(ca, "Alice").await;
    let b = create(cb, "Bob").await;
    pair(&a, &b).await;

    // No session is up: A sees B only through B's beacons.
    let t = Instant::now();
    while !a.peers()[0].online {
        assert!(t.elapsed() < Duration::from_secs(15), "A never saw B's beacons");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(!a.peers()[0].connected);
    let captured = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 1500];
        loop {
            let (n, from) = sniffer.recv_from(&mut buf).unwrap();
            if from.port() == pb {
                break buf[..n].to_vec();
            }
        }
    })
    .await
    .unwrap();
    let replay = d.0.join("beacon.bin");
    std::fs::write(&replay, &captured).unwrap();

    // At least 15 s, so B's beacons must get through during the flood for A to keep seeing it.
    let secs = load_secs().max(15);
    let kinds = std::env::var("QS_LOAD_BEACON_KINDS").unwrap_or_else(|_| "012".into());
    let meter = Meter::start();
    let started = Instant::now();
    let mut flood = Flood::start(
        &d.0,
        "beacons",
        "beacons",
        SocketAddr::new(LOOPBACK, pa),
        secs,
        &[("QS_FLOOD_REPLAY", replay.display().to_string()), ("QS_FLOOD_KINDS", kinds.clone())],
    );
    let (mut samples, mut online, mut seen_late) = (0u32, 0u32, false);
    while flood.running() {
        let p = a.peers();
        samples += 1;
        if p[0].online {
            online += 1;
            // More than the 10-second window after the flood began: a beacon got through.
            seen_late |= started.elapsed() > Duration::from_secs(11);
        }
        assert!(!p[0].connected, "a session would hide what the beacons do");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let usage = meter.finish();
    let r = flood.report().await;
    let total = r["random"] + r["unknown_tag"] + r["replayed"];
    eprintln!(
        "beacon flood ({kinds}), {secs} s: {total} datagrams sent ({:.0} a second; {} random, {} with an unknown tag, {} replayed; \
         {} sends refused by the sender's system); B seen online in {online} of {samples} samples; device process: {usage}",
        total as f64 / secs as f64,
        r["random"],
        r["unknown_tag"],
        r["replayed"],
        r["send_errors"],
    );
    assert!(seen_late, "no beacon from B was accepted during the flood");
    assert!(a.peers()[0].online, "B is still seen after the flood");
    usage.assert_bounded();
    a.shutdown().await;
    b.shutdown().await;
}

/// A connection flood from one address for `QS_LOAD_SECS`: transfers between paired devices go
/// on throughout, and the device's memory levels off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load test: see the top of this file"]
async fn a_sustained_connection_flood_leaves_paired_devices_working() {
    let d = Dir::new("sustained");
    let a = create(cfg(&d.0, "a"), "Alice").await;
    let b = create(cfg(&d.0, "b"), "Bob").await;
    pair(&a, &b).await;
    send_one(&b, &a, &d.0, 0).await; // a session is up before the flood
    // Another address where the system has one; otherwise B's own (macOS), which is harsher.
    let from = if can_bind(IpAddr::from([127, 0, 0, 2])) { "127.0.0.2" } else { "127.0.0.1" };
    let secs = load_secs();
    let meter = Meter::start();
    let mut flood = Flood::start(
        &d.0,
        "sustained",
        "connections",
        a.local_addr().unwrap(),
        secs,
        &[("QS_FLOOD_FROM", from.into()), ("QS_FLOOD_PER_SOURCE", "16".into()), ("QS_FLOOD_HOLD", "0".into())],
    );
    let mut times = Vec::new();
    while flood.running() {
        times.push(send_one(&b, &a, &d.0, times.len() + 1).await);
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let usage = meter.finish();
    let r = flood.report().await;
    let slowest = times.iter().max().copied().unwrap_or_default();
    eprintln!(
        "sustained flood, {secs} s from {from}: {} connection attempts ({:.0} a second), {} completed the handshake, \
         {} turned away, {} timed out; {} transfers between the paired devices during it, all completed, slowest {:?}; \
         device processes: {usage}",
        r["attempts"],
        r["attempts"] as f64 / secs as f64,
        r["admitted"],
        r["turned_away"],
        r["timed_out"],
        times.len(),
        slowest,
    );
    assert!(!times.is_empty());
    usage.assert_bounded();
    // And afterwards, as before.
    send_one(&a, &b, &d.0, 9999).await;
    a.shutdown().await;
    b.shutdown().await;
}

/// Connections from many addresses at once (`QS_LOAD_SENDERS`), first held open without a
/// word, then opened and closed as fast as possible. Needs loopback addresses beyond 127.0.0.1
/// (Linux and Windows have them; macOS does not, and the test says so and stops).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load test: see the top of this file"]
async fn many_senders_are_held_to_the_limits_and_paired_devices_keep_working() {
    if !can_bind(IpAddr::from([127, 0, 0, 2])) {
        eprintln!("many senders: not run, this system has no loopback addresses beyond 127.0.0.1");
        return;
    }
    let senders: u32 = std::env::var("QS_LOAD_SENDERS").ok().and_then(|s| s.parse().ok()).unwrap_or(250);
    let sources: Vec<String> =
        (0..senders).map(|i| Ipv4Addr::from(u32::from(Ipv4Addr::new(127, 0, 0, 2)) + i).to_string()).collect();
    let d = Dir::new("many");
    let a = create(cfg(&d.0, "a"), "Alice").await;
    let b = create(cfg(&d.0, "b"), "Bob").await;
    pair(&a, &b).await;
    send_one(&b, &a, &d.0, 0).await;
    let target = a.local_addr().unwrap();
    let secs = (load_secs() / 2).max(5);
    let mut n = 1;
    for (name, hold) in [("held open", "1"), ("open and close", "0")] {
        let meter = Meter::start();
        let mut flood = Flood::start(
            &d.0,
            hold,
            "connections",
            target,
            secs,
            &[
                ("QS_FLOOD_FROM", sources.join(",")),
                ("QS_FLOOD_PER_SOURCE", "2".into()),
                ("QS_FLOOD_HOLD", hold.into()),
            ],
        );
        let (mut probes, mut probes_ok, mut transfers) = (0u32, 0u32, 0u32);
        while flood.running() {
            // A newcomer from another address: does it get a connection?
            let node = qs_net::quic::Node::bind(SocketAddr::new(LOOPBACK, 0)).unwrap();
            probes += 1;
            if let Ok(Ok(c)) = tokio::time::timeout(Duration::from_secs(5), node.connect(target, None)).await {
                probes_ok += 1;
                c.close(0u32.into(), b"");
            }
            node.close();
            // The paired device, over its session.
            send_one(&b, &a, &d.0, n).await;
            n += 1;
            transfers += 1;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let usage = meter.finish();
        let r = flood.report().await;
        eprintln!(
            "many senders ({name}), {secs} s from {senders} addresses: {} attempts, {} completed the handshake \
             ({:.0} a second), {} turned away, {} timed out; a new connection from another address got through \
             {probes_ok} of {probes} times; {transfers} transfers between the paired devices, all completed; \
             device processes: {usage}",
            r["attempts"],
            r["admitted"],
            r["admitted"] as f64 / secs as f64,
            r["turned_away"],
            r["timed_out"],
        );
        usage.assert_bounded();
    }
    a.shutdown().await;
    b.shutdown().await;
}
