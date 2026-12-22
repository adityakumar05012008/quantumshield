//! LAN presence (QS-DOC-05 §5): announce this device to each paired device, and learn where
//! paired devices are.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use qs_net::lan::{BEACON_INTERVAL, PresenceSocket, minute};
use qs_net::signal::{DirKey, SignalBody, SignalPlaintext, TAG_LEN, check_fresh, envelope_tag, k_dir};
use qs_proto::identity::DeviceId;

use crate::CoreEvent;
use crate::service::{Inner, lock, stopped};

/// How long the table of expected tags stays valid.
const TAG_TABLE_TTL: Duration = Duration::from_secs(10);

/// Most addresses one paired device's beacons go to directly ([`direct_targets`]).
const MAX_DIRECT_BEACONS: usize = 2;

/// What to check when beacons cannot be sent.
#[cfg(target_os = "ios")]
const LOCAL_NETWORK_HINT: &str = "Allow \"Local Network\" access for QuantumShield in Settings > Privacy & Security. \
     A build without Apple's multicast permission cannot announce itself at all: on the other device, use \
     Set address with this one's address.";
#[cfg(not(target_os = "ios"))]
const LOCAL_NETWORK_HINT: &str =
    "On macOS, allow \"Local Network\" access for QuantumShield in System Settings > Privacy & Security.";

pub(crate) async fn run(inner: Arc<Inner>, port: u16) {
    let bound = if inner.cfg.presence_unicast.is_empty() {
        PresenceSocket::bind(port, inner.node.is_ipv6())
    } else {
        PresenceSocket::bind_unicast(SocketAddr::new(inner.cfg.bind_ip, port), inner.cfg.presence_unicast.clone())
    };
    let sock = match bound {
        Ok(s) => Arc::new(s),
        Err(e) => {
            inner.log(
                "warning",
                format!("LAN discovery is unavailable ({e}). Paired devices can still connect at the address learned while pairing."),
            );
            return;
        }
    };
    inner.discovery.store(true, Ordering::Relaxed);
    tokio::spawn(send_loop(inner.clone(), sock.clone(), port));
    let mut stop = inner.shutdown.subscribe();
    let mut table: HashMap<[u8; TAG_LEN], (DeviceId, Arc<DirKey>)> = HashMap::new();
    let mut built = Instant::now().checked_sub(TAG_TABLE_TTL * 2).unwrap_or_else(Instant::now);
    loop {
        let (env, from) = tokio::select! {
            r = sock.recv() => match r {
                Ok(x) => x,
                Err(_) => { tokio::time::sleep(Duration::from_secs(1)).await; continue; }
            },
            () = stopped(&mut stop) => return,
        };
        if built.elapsed() > TAG_TABLE_TTL {
            table = expected_tags(&inner);
            built = Instant::now();
        }
        let Some(tag) = envelope_tag(&env) else { continue };
        let Some((peer, key)) = table.get(&tag) else { continue };
        let Ok(pt) = key.open(&env) else { continue };
        let SignalBody::Presence { port, cert_fp } = pt.body else { continue };
        if pt.sender != *peer || !check_fresh(pt.timestamp_ms, qs_net::now_ms()) {
            continue;
        }
        if !lock(&inner.replay).entry(*peer).or_default().accept(pt.counter) {
            continue;
        }
        // The beacon's source with the QUIC port; a link-local source keeps its zone.
        let mut at = from;
        at.set_port(port);
        seen(&inner, *peer, at, cert_fp);
    }
}

fn seen(inner: &Arc<Inner>, peer: DeviceId, addr: SocketAddr, cert_fp: [u8; 48]) {
    let (became_online, wants) = {
        let mut peers = lock(&inner.peers);
        let Some(s) = peers.get_mut(&peer) else { return };
        let now = qs_net::now_ms();
        let new_addr = s.learn(addr);
        if new_addr || s.cert_fp != Some(cert_fp) {
            // New information: failed attempts at the old addresses say nothing about this one.
            s.try_now();
        }
        s.cert_fp = Some(cert_fp);
        s.heard(now);
        let became = !s.was_online;
        s.was_online = true;
        (became, s.should_connect(now))
    };
    if became_online {
        inner.emit(CoreEvent::PeersChanged);
    }
    if wants {
        crate::session::ensure_session(inner.clone(), peer);
    }
}

/// Tags this device should accept now: every paired device, current and previous signaling
/// key, this minute ± 1.
fn expected_tags(inner: &Inner) -> HashMap<[u8; TAG_LEN], (DeviceId, Arc<DirKey>)> {
    let mut map = HashMap::new();
    let m = minute(qs_net::now_ms());
    let install = lock(&inner.install);
    let trust = install.trust();
    for r in trust.records() {
        if trust.is_revoked(r.device_id(), r.peer().sig_pk()) {
            continue;
        }
        let keys = std::iter::once(r.k_sig()).chain(r.k_sig_prev());
        for k in keys {
            let Ok(dk) = k_dir(k, r.device_id(), &inner.me) else { continue };
            let dk = Arc::new(dk);
            for mm in [m.saturating_sub(1), m, m + 1] {
                if let Ok(t) = dk.lan_tag(mm) {
                    map.insert(t, (*r.device_id(), dk.clone()));
                }
            }
        }
    }
    map
}

/// Where a paired device's beacons go besides the multicast groups (QS-DOC-05 §5): its known
/// addresses in the shared address space, Tailscale's, newest first, at the presence `port`; at
/// most [`MAX_DIRECT_BEACONS`]. None unless this device is in a tailnet (`in_tailnet`): then
/// Tailscale carries them, where otherwise one could reach a stranger behind a carrier's NAT.
pub(crate) fn direct_targets(known: &[SocketAddr], in_tailnet: bool, port: u16) -> Vec<SocketAddr> {
    if !in_tailnet {
        return Vec::new();
    }
    let mut v: Vec<SocketAddr> = Vec::new();
    for a in known.iter().map(|a| qs_net::canonical(*a)) {
        if let SocketAddr::V4(v4) = a
            && crate::addr::is_shared(*v4.ip())
        {
            let to = SocketAddr::new(a.ip(), port);
            if !v.contains(&to) {
                v.push(to);
            }
        }
    }
    v.truncate(MAX_DIRECT_BEACONS);
    v
}

async fn send_loop(inner: Arc<Inner>, sock: Arc<PresenceSocket>, port: u16) {
    let mut stop = inner.shutdown.subscribe();
    let mut tick = tokio::time::interval(BEACON_INTERVAL);
    let (mut warned, mut warned_direct) = (false, false);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            () = stopped(&mut stop) => return,
        }
        let Ok(local) = inner.node.local_addr() else { continue };
        // Interfaces come and go (Wi-Fi joins, a cable is plugged in, Tailscale connects): follow
        // them.
        sock.set_ipv6_interfaces(&crate::addr::link_local_scopes());
        let tailnet = crate::addr::in_tailnet();
        // Not to a device with a session up: the session already shows it is there, and a phone's
        // radio can rest.
        let direct: HashMap<DeviceId, Vec<SocketAddr>> = lock(&inner.peers)
            .iter()
            .filter(|(_, s)| s.session.is_none())
            .map(|(id, s)| (*id, direct_targets(&s.addrs, tailnet, port)))
            .filter(|(_, v)| !v.is_empty())
            .collect();
        let fp = *inner.node.cert_fingerprint();
        let keys: Vec<(DeviceId, zeroize::Zeroizing<[u8; 32]>)> = {
            let install = lock(&inner.install);
            let trust = install.trust();
            trust
                .records()
                .iter()
                .filter(|r| !trust.is_revoked(r.device_id(), r.peer().sig_pk()))
                .flat_map(|r| {
                    std::iter::once(r.k_sig())
                        .chain(r.k_sig_prev())
                        .map(|k| (*r.device_id(), zeroize::Zeroizing::new(*k)))
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        let m = minute(qs_net::now_ms());
        for (peer, k) in keys {
            let Ok(dk) = k_dir(&k, &inner.me, &peer) else { continue };
            let Ok(tag) = dk.lan_tag(m) else { continue };
            // A fresh envelope for each copy of the beacon, so each address it reaches the device
            // at counts; the copies' counters come from one block, so they can arrive in any order.
            let targets: &[SocketAddr] = direct.get(&peer).map_or(&[], Vec::as_slice);
            let copies = (sock.copies() + targets.len()) as u64;
            let block = inner.counter.reserve(copies);
            let mut n = 0;
            let mut seal = || {
                let counter = if n < copies { block + n } else { inner.counter.next() };
                n += 1;
                let pt = SignalPlaintext {
                    sender: inner.me,
                    counter,
                    timestamp_ms: qs_net::now_ms(),
                    body: SignalBody::Presence { port: local.port(), cert_fp: fp },
                };
                dk.seal(&tag, &pt)
            };
            if let Err(e) = sock.send(&mut seal).await
                && !warned
            {
                {
                    warned = true;
                    inner.log(
                        "warning",
                        format!("Cannot announce this device on the local network ({e}). {LOCAL_NETWORK_HINT}"),
                    );
                }
            }
            if let Err(e) = sock.send_to(targets, &mut seal).await
                && !warned_direct
            {
                warned_direct = true;
                inner.log("warning", format!("Cannot announce this device over Tailscale ({e})."));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacons_go_to_tailscale_addresses_only_from_inside_a_tailnet() {
        let a = |s: &str| -> SocketAddr { s.parse().unwrap() };
        let known = [
            a("192.168.1.20:47801"),
            a("[::ffff:100.101.102.103]:47801"),
            a("[2001:db8::7]:47801"),
            a("100.101.102.103:47801"),
            a("100.64.0.9:47801"),
            a("100.70.0.1:47801"),
        ];
        assert_eq!(
            direct_targets(&known, true, 47802),
            [a("100.101.102.103:47802"), a("100.64.0.9:47802")],
            "shared addresses only, at the presence port, newest first, each once, at most two"
        );
        assert!(direct_targets(&known, false, 47802).is_empty(), "not in a tailnet");
        assert!(direct_targets(&[a("10.0.0.5:47801")], true, 47802).is_empty());
    }
}
