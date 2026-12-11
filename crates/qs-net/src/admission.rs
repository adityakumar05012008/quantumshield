//! Admission control for incoming QUIC connections (QS-DOC-05 §3.5).
//!
//! Every accepted connection costs a TLS handshake with a post-quantum key exchange before the
//! QuantumShield preamble can be checked, so the number handled at once and the rate per address
//! are bounded here, before any of that work starts:
//!
//! * At most [`Limits::max_active`] connections are being handled at once, and at most
//!   [`Limits::max_active_per_ip`] from one address. Over either limit: refused (a short QUIC
//!   `CONNECTION_REFUSED`, no handshake).
//! * Each address has a token bucket ([`Limits::burst_per_ip`], refilled at
//!   [`Limits::per_ip_per_minute`]).
//! * An address that has not proved it can receive packets (QUIC address validation, RFC 9000
//!   §8.1) is sent a stateless Retry before anything else: it gets no slot, uses none of the
//!   address's allowance and is never refused until it has answered. A forged source address
//!   therefore cannot take a real device's slots or allowance (QS-VR-024). The Retry costs one
//!   small packet and the client one round trip. QUIC's anti-amplification
//!   limit (three times the bytes received, RFC 9000 §8) is enforced by quinn itself.
//!
//! Nothing here decides who may use QuantumShield; that is the preamble and QSH. This only keeps
//! one sender from taking all of the CPU, memory and connection slots.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// Admission limits. The defaults suit a desktop on a home or office network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connections handled at once (handshakes and sessions together).
    pub max_active: usize,
    /// Connections handled at once from one IP address.
    pub max_active_per_ip: usize,
    /// From this many active connections on, unvalidated addresses must complete a Retry
    /// first. The default, 0, asks it of every one: an unproven connection admitted without it
    /// would hold a slot of the address it claims (QS-VR-024).
    pub retry_above: usize,
    /// New connections one address may open in a burst.
    pub burst_per_ip: u32,
    /// Sustained new connections per address per minute.
    pub per_ip_per_minute: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_active: 128, max_active_per_ip: 8, retry_above: 0, burst_per_ip: 20, per_ip_per_minute: 60 }
    }
}

/// What to do with an incoming connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Handle it (keep the [`Permit`] for as long as it is handled).
    Accept,
    /// Ask the client to prove its address with a stateless Retry.
    Retry,
    /// Refuse it without a handshake.
    Refuse,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at_ms: u64,
}

#[derive(Debug, Default)]
struct State {
    active: usize,
    per_ip: HashMap<IpAddr, usize>,
    buckets: HashMap<IpAddr, Bucket>,
    refused: u64,
    retried: u64,
    /// When the bucket table was last swept for idle entries.
    swept_at_ms: Option<u64>,
}

/// Shared admission state.
#[derive(Debug, Clone)]
pub struct Admission {
    limits: Limits,
    state: Arc<Mutex<State>>,
}

/// Held while a connection is handled; releases its slot when dropped.
#[derive(Debug)]
pub struct Permit {
    ip: IpAddr,
    state: Arc<Mutex<State>>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        s.active = s.active.saturating_sub(1);
        if let Some(n) = s.per_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                s.per_ip.remove(&self.ip);
            }
        }
    }
}

/// Buckets kept at most; idle full ones are dropped first.
const MAX_BUCKETS: usize = 4096;

/// A full table is swept for idle buckets at most this often. A sweep reads every bucket, so
/// without this a stream of new addresses would make every decision a sweep (QS-VR-024).
const SWEEP_EVERY_MS: u64 = 100;

impl Admission {
    /// New admission state with these limits.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self { limits, state: Arc::new(Mutex::new(State::default())) }
    }

    /// The limits in force.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Decides on a connection from `ip`. `validated`: the address is proven (it returned a
    /// Retry token). `may_retry`: a Retry can still be sent for this attempt.
    pub fn decide(&self, ip: IpAddr, validated: bool, may_retry: bool, now_ms: u64) -> (Decision, Option<Permit>) {
        let l = self.limits;
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let retry = |s: &mut State| {
            if may_retry && !validated {
                s.retried += 1;
                (Decision::Retry, None)
            } else {
                s.refused += 1;
                (Decision::Refuse, None)
            }
        };
        let per_ip = s.per_ip.get(&ip).copied().unwrap_or(0);
        if s.active >= l.max_active {
            return retry(&mut s);
        }
        if per_ip >= l.max_active_per_ip {
            return retry(&mut s);
        }
        if !validated && may_retry && s.active >= l.retry_above {
            s.retried += 1;
            return (Decision::Retry, None);
        }
        // Rate: only addresses that can receive count against an address's allowance, so
        // forged packets cannot use up a real device's tokens.
        let rate = f64::from(l.per_ip_per_minute) / 60_000.0;
        let burst = f64::from(l.burst_per_ip);
        if s.buckets.len() >= MAX_BUCKETS && !s.buckets.contains_key(&ip) {
            // Also when the clock has gone back.
            if s.swept_at_ms.is_none_or(|t| now_ms.abs_diff(t) >= SWEEP_EVERY_MS) {
                s.swept_at_ms = Some(now_ms);
                s.buckets.retain(|_, b| b.tokens + now_ms.saturating_sub(b.at_ms) as f64 * rate < burst);
            }
            if s.buckets.len() >= MAX_BUCKETS {
                return retry(&mut s);
            }
        }
        let b = s.buckets.entry(ip).or_insert(Bucket { tokens: burst, at_ms: now_ms });
        b.tokens = (b.tokens + now_ms.saturating_sub(b.at_ms) as f64 * rate).min(burst);
        b.at_ms = now_ms;
        if b.tokens < 1.0 {
            if !validated && may_retry {
                s.retried += 1;
                return (Decision::Retry, None);
            }
            s.refused += 1;
            return (Decision::Refuse, None);
        }
        b.tokens -= 1.0;
        s.active += 1;
        *s.per_ip.entry(ip).or_insert(0) += 1;
        (Decision::Accept, Some(Permit { ip, state: self.state.clone() }))
    }

    /// Connections being handled now.
    #[must_use]
    pub fn active(&self) -> usize {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).active
    }

    /// Refusals and Retries since the last call (for a periodic summary).
    pub fn take_counts(&self) -> (u64, u64) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        (std::mem::take(&mut s.refused), std::mem::take(&mut s.retried))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 168, 1, n])
    }
    fn small() -> Limits {
        Limits { max_active: 4, max_active_per_ip: 2, retry_above: 2, burst_per_ip: 3, per_ip_per_minute: 60 }
    }

    #[test]
    fn caps_per_address_and_in_total_and_releases_on_drop() {
        let a = Admission::new(small());
        let p1 = a.decide(ip(1), true, false, 0);
        let p2 = a.decide(ip(1), true, false, 0);
        assert_eq!((p1.0, p2.0), (Decision::Accept, Decision::Accept));
        assert_eq!(a.decide(ip(1), true, false, 0).0, Decision::Refuse, "per address");
        let p3 = a.decide(ip(2), true, false, 0);
        let p4 = a.decide(ip(3), true, false, 0);
        assert_eq!((p3.0, p4.0), (Decision::Accept, Decision::Accept));
        assert_eq!(a.decide(ip(4), true, false, 0).0, Decision::Refuse, "in total");
        assert_eq!(a.active(), 4);
        drop((p1, p2, p3, p4));
        assert_eq!(a.active(), 0);
        assert_eq!(a.decide(ip(4), true, false, 0).0, Decision::Accept);
        assert_eq!(a.take_counts(), (2, 0));
    }

    #[test]
    fn unvalidated_addresses_get_a_retry_when_busy_never_a_refusal() {
        let a = Admission::new(small());
        let _k1 = a.decide(ip(1), false, true, 0);
        let _k2 = a.decide(ip(2), false, true, 0);
        // Two active: from now on unproven addresses must complete a Retry.
        assert_eq!(a.decide(ip(3), false, true, 0).0, Decision::Retry);
        // After the Retry the address is validated and is admitted.
        let (d, _k3) = a.decide(ip(3), true, false, 0);
        assert_eq!(d, Decision::Accept);
        assert_eq!(a.take_counts(), (0, 1));
    }

    #[test]
    fn the_rate_refills_over_time_and_forged_addresses_cannot_drain_it() {
        let l = Limits {
            max_active: 100,
            max_active_per_ip: 100,
            retry_above: 100,
            burst_per_ip: 3,
            per_ip_per_minute: 60,
        };
        let a = Admission::new(l);
        for _ in 0..3 {
            assert_eq!(a.decide(ip(1), true, false, 0).0, Decision::Accept);
        }
        assert_eq!(a.decide(ip(1), true, false, 0).0, Decision::Refuse, "burst used");
        assert_eq!(a.decide(ip(1), false, true, 0).0, Decision::Retry, "unproven: retry, not refuse");
        assert_eq!(a.decide(ip(1), true, false, 1_000).0, Decision::Accept, "one token a second");
        // Another address is unaffected.
        assert_eq!(a.decide(ip(9), true, false, 1_000).0, Decision::Accept);
    }

    #[test]
    fn the_bucket_table_stays_bounded() {
        let l = Limits { max_active: usize::MAX, max_active_per_ip: 1, retry_above: usize::MAX, ..Limits::default() };
        let a = Admission::new(l);
        let mut kept = Vec::new();
        for n in 0..(MAX_BUCKETS as u32 + 10) {
            let addr = IpAddr::from(n.to_be_bytes());
            let (_, p) = a.decide(addr, true, false, 0);
            kept.push(p);
        }
        assert!(a.state.lock().unwrap().buckets.len() <= MAX_BUCKETS);
    }

    /// Packets with a forged source address (QS-VR-024): they never return a Retry, so they
    /// must not take the slots or the allowance of the device whose address they carry.
    #[test]
    fn forged_packets_cannot_take_a_real_devices_slots() {
        let a = Admission::new(Limits::default());
        let victim = ip(7);
        let mut held = Vec::new();
        for _ in 0..100 {
            let (d, p) = a.decide(victim, false, true, 0);
            assert_eq!(d, Decision::Retry, "an unproven address must prove itself first");
            held.push(p);
        }
        assert_eq!(a.active(), 0);
        // The real device answers its Retry and is admitted.
        assert_eq!(a.decide(victim, true, false, 0).0, Decision::Accept);
    }

    /// Many senders at once (QS-VR-024): the worst case for the bucket table is one full of
    /// addresses that have all just connected, so none can be dropped, followed by a stream of
    /// new addresses. Each is turned away without a sweep of the table each time, the tables stay
    /// bounded, and once the buckets are idle again a new address gets in. The time per decision
    /// is printed (`--nocapture`).
    #[test]
    fn many_senders_keep_the_tables_bounded() {
        let a = Admission::new(Limits::default());
        let addr = |n: u32| IpAddr::from((0x0A00_0000 + n).to_be_bytes());
        for n in 0..MAX_BUCKETS as u32 {
            let (d, p) = a.decide(addr(n), true, false, 0);
            assert_eq!(d, Decision::Accept);
            drop(p);
        }
        let new = 20_000;
        let started = std::time::Instant::now();
        for n in 0..new {
            let (d, _) = a.decide(addr(MAX_BUCKETS as u32 + n), true, false, 0);
            assert_eq!(d, Decision::Refuse);
        }
        eprintln!("{:?} per decision for a new address with the table full", started.elapsed() / new);
        {
            let s = a.state.lock().unwrap();
            assert_eq!((s.buckets.len(), s.per_ip.len(), s.active), (MAX_BUCKETS, 0, 0));
        }
        // Within the sweep interval: still no room. A second later the buckets are full again
        // (idle), and the next sweep makes room.
        assert_eq!(a.decide(addr(1_000_000), true, false, SWEEP_EVERY_MS - 1).0, Decision::Refuse);
        assert_eq!(a.decide(addr(1_000_001), true, false, 1_000).0, Decision::Accept);
        assert_eq!(a.state.lock().unwrap().buckets.len(), 1);
    }
}
