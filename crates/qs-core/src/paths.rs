//! Candidate pairs and the order they are tried in (QS-DOC-05 §11.2).
//!
//! A device has one UDP socket, perhaps a line to the other device ([`crate::line`]), and, while
//! its coordination node relays, one relay slot. A pair is therefore the socket with one of the
//! other device's addresses ([`Pair::Direct`]), the line ([`Pair::Line`]), or this device's relay
//! connection with the other device's slot ([`Pair::Relay`]). The pairs are tried in parallel, a
//! new one every 250 ms ([`crate::race`]), in this order:
//!
//! 1. the address where a direct session with the device last worked;
//! 2. the device's other addresses, IPv6 and IPv4 taking turns (RFC 8305), newest first: what it
//!    announced through the node (its own addresses and the one the node sees), what its LAN
//!    beacons and the invitation said, and what the user typed;
//! 3. last among the direct pairs, the address the node sees for a device whose NAT gives each
//!    destination its own mapping: other devices almost never reach it there;
//! 4. the line, if it is up and has found a direct path of its own (QS-DOC-05 §12);
//! 5. the node's relay, so it is used only when no direct path answers. It goes first when both
//!    devices' NATs give each destination its own mapping, as then no direct path works;
//! 6. the line, if it runs through a public relay, which is slow.
//!
//! The relay pair exists only if the path policy allows it ([`crate::PathPolicy`]), this
//! device's node relays, and the other device announced a slot.

use std::fmt;
use std::net::SocketAddr;

use qs_net::node::Slot;
use qs_net::signal::NatMapping;

use crate::addr::attempt_order;

/// A way to reach another device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pair {
    /// From this device's socket to one of the device's addresses.
    Direct(SocketAddr),
    /// Over the line to it, for which this virtual address stands.
    Line(SocketAddr),
    /// Through the coordination node's relay, to the device's slot.
    Relay(Slot),
}

impl fmt::Display for Pair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct(a) => write!(f, "{a}"),
            Self::Line(_) => f.write_str("the connection over the internet"),
            Self::Relay(_) => f.write_str("the coordination node's relay"),
        }
    }
}

/// What this device knows about another device's paths.
pub(crate) struct Known<'a> {
    /// Its addresses, newest first.
    pub addrs: &'a [SocketAddr],
    /// Which of them it announced as the address the node sees.
    pub reflexive: &'a [SocketAddr],
    /// Where a direct session with it last worked.
    pub proven: Option<SocketAddr>,
    /// What its NAT does, as it announced.
    pub nat: NatMapping,
    /// Its relay slot, when a relay path is allowed and available.
    pub relay: Option<Slot>,
    /// The line to it, if it is up: its virtual address, and whether it runs on a direct path.
    pub line: Option<(SocketAddr, bool)>,
}

/// The pairs to try for `known`, in order. `my_nat`: what this device's NAT does; `scopes` and
/// `ipv6` as for [`attempt_order`].
pub(crate) fn order(known: &Known<'_>, my_nat: NatMapping, scopes: &[u32], ipv6: bool) -> Vec<Pair> {
    let class = |a: &SocketAddr| {
        if known.proven.is_some_and(|p| qs_net::canonical(p) == *a) {
            0
        } else if known.nat == NatMapping::Dependent && known.reflexive.iter().any(|r| qs_net::canonical(*r) == *a) {
            2
        } else {
            1
        }
    };
    let mut direct = attempt_order(known.addrs, scopes, ipv6);
    // Stable: within a class the order of attempt_order stays.
    direct.sort_by_key(class);
    let mut pairs: Vec<Pair> = direct.into_iter().map(Pair::Direct).collect();
    let line = |direct: bool| known.line.filter(|(_, d)| *d == direct).map(|(a, _)| Pair::Line(a));
    pairs.extend(line(true));
    if let Some(slot) = known.relay {
        if my_nat == NatMapping::Dependent && known.nat == NatMapping::Dependent {
            pairs.insert(0, Pair::Relay(slot));
        } else {
            pairs.push(Pair::Relay(slot));
        }
    }
    pairs.extend(line(false));
    pairs
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_order_of_pairs() {
        let addrs = [a("192.168.1.5:47801"), a("203.0.113.7:40000"), a("[2001:db8::5]:47801"), a("10.0.0.5:47801")];
        let reflexive = [a("203.0.113.7:40000")];
        let mut k = Known {
            addrs: &addrs,
            reflexive: &reflexive,
            proven: None,
            nat: NatMapping::Independent,
            relay: None,
            line: None,
        };
        let direct = |p: &[Pair]| -> Vec<SocketAddr> {
            p.iter()
                .filter_map(|p| match p {
                    Pair::Direct(a) => Some(*a),
                    Pair::Line(_) | Pair::Relay(_) => None,
                })
                .collect()
        };
        // IPv6 first, then the families take turns, newest first.
        let p = order(&k, NatMapping::None, &[], true);
        assert_eq!(direct(&p), [addrs[2], addrs[0], addrs[1], addrs[3]]);
        // Where a session last worked goes first.
        k.proven = Some(addrs[3]);
        let p = order(&k, NatMapping::None, &[], true);
        assert_eq!(direct(&p)[0], addrs[3]);
        // The address the node sees, behind a NAT that maps each destination apart: last.
        k.nat = NatMapping::Dependent;
        let p = order(&k, NatMapping::None, &[], true);
        assert_eq!(direct(&p).last(), Some(&addrs[1]));
        // An IPv4-only socket leaves IPv6 out.
        assert!(!direct(&order(&k, NatMapping::None, &[], false)).iter().any(SocketAddr::is_ipv6));
    }

    #[test]
    fn the_relay_comes_last_unless_no_direct_path_can_work() {
        let addrs = [a("203.0.113.7:40000")];
        let mut k = Known {
            addrs: &addrs,
            reflexive: &addrs,
            proven: None,
            nat: NatMapping::Dependent,
            relay: Some([1; 32]),
            line: None,
        };
        assert_eq!(order(&k, NatMapping::Independent, &[], true), [Pair::Direct(addrs[0]), Pair::Relay([1; 32])]);
        assert_eq!(order(&k, NatMapping::Dependent, &[], true), [Pair::Relay([1; 32]), Pair::Direct(addrs[0])]);
        k.relay = None;
        assert_eq!(order(&k, NatMapping::Dependent, &[], true), [Pair::Direct(addrs[0])]);
        // Only a slot: the relay alone.
        let none: [SocketAddr; 0] = [];
        let k = Known {
            addrs: &none,
            reflexive: &none,
            proven: None,
            nat: NatMapping::Unknown,
            relay: Some([2; 32]),
            line: None,
        };
        assert_eq!(order(&k, NatMapping::Unknown, &[], true), [Pair::Relay([2; 32])]);
    }

    #[test]
    fn a_direct_line_goes_before_the_nodes_relay_and_one_through_a_public_relay_goes_last() {
        let addrs = [a("192.168.1.5:47801")];
        let at = qs_net::relay::line_addr(4);
        let (socket, line, relay) = (Pair::Direct(addrs[0]), Pair::Line(at), Pair::Relay([1; 32]));
        let mut k = Known {
            addrs: &addrs,
            reflexive: &[],
            proven: None,
            nat: NatMapping::Dependent,
            relay: Some([1; 32]),
            line: Some((at, true)),
        };
        assert_eq!(order(&k, NatMapping::None, &[], true), [socket, line, relay]);
        k.line = Some((at, false));
        assert_eq!(order(&k, NatMapping::None, &[], true), [socket, relay, line]);
        assert_eq!(order(&k, NatMapping::Dependent, &[], true), [relay, socket, line]);
        // Only a line.
        (k.relay, k.addrs) = (None, &[]);
        assert_eq!(order(&k, NatMapping::Dependent, &[], true), [line]);
    }
}
