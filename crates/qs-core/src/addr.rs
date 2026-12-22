//! This machine's addresses, and the order to try another device's addresses in
//! (QS-DOC-05 §6).
//!
//! An IPv6 link-local address (`fe80::/10`) means something only together with a network
//! interface, its zone (`fe80::1%en0`), and a zone means nothing on another device. Invitations
//! and the "Reachable at" list therefore carry link-local addresses without one, and a device
//! that reads one tries it on each of its own network interfaces. An address learned from a
//! presence beacon keeps the zone the beacon arrived on.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};

use if_addrs::Interface;
use qs_net::invite::MAX_INVITE_ADDRS;

/// Most connection attempts made to one device at a time: its known addresses, with a
/// link-local address that has no zone counted once per interface.
pub(crate) const MAX_ATTEMPTS: usize = 8;

/// Documentation addresses (RFC 3849, RFC 5737). They are only used to ask the system which
/// source address it would use: connecting a UDP socket sends nothing.
const PROBE_V6: SocketAddr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9, 0, 0));
const PROBE_V4: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9));

/// This machine's addresses for invitations and the "Reachable at" list: at most
/// [`MAX_INVITE_ADDRS`], IPv6 and IPv4 taking turns, IPv6 first. `ipv6`: whether the QUIC socket
/// can use IPv6 at all.
///
/// * IPv6, from network interfaces that lead to the local network (not VPN tunnels): the global
///   or unique local address the system itself would send from (RFC 6724 source address
///   selection). With IPv6 privacy addresses on, that is a temporary address (RFC 8981), so an
///   invitation does not give out a long-lived one. Then a link-local address, without zone, of
///   the same interface.
/// * IPv4: the one the system would send from first, then Tailscale's address (in the shared
///   address space, `100.64.0.0/10`, on Tailscale's interface), then private (RFC 1918) ones, then
///   link-local ones ([`order_ipv4`]).
#[must_use]
pub fn local_addrs(ipv6: bool) -> Vec<IpAddr> {
    let ifs = if_addrs::get_if_addrs().unwrap_or_default();
    let v4 = ipv4s(&ifs);
    let v6 = if ipv6 { ipv6s(&ifs, v4.first().copied()) } else { Vec::new() };
    let mut v = interleave(v6, v4.into_iter().map(IpAddr::V4).collect());
    v.truncate(MAX_INVITE_ADDRS);
    v
}

/// Every address this machine has on a network, except link-local ones: if they change, it may be
/// on another network.
#[must_use]
pub(crate) fn interface_addrs() -> std::collections::BTreeSet<IpAddr> {
    let link_local = |ip: &IpAddr| match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.is_unicast_link_local(),
    };
    let ifs = if_addrs::get_if_addrs().unwrap_or_default();
    ifs.iter().map(Interface::ip).filter(|ip| !ip.is_loopback() && !link_local(ip)).collect()
}

/// The interface indexes where IPv6 presence beacons go, and the zones a link-local address
/// without one is tried in: interfaces that lead to the local network ([`lan`]) and have an IPv6
/// link-local address, in the order the system lists them.
#[must_use]
pub(crate) fn link_local_scopes() -> Vec<u32> {
    let ifs = if_addrs::get_if_addrs().unwrap_or_default();
    let mut v = Vec::new();
    for i in lan(&ifs) {
        if let (IpAddr::V6(a), Some(index)) = (i.ip(), i.index)
            && a.is_unicast_link_local()
            && !v.contains(&index)
        {
            v.push(index);
        }
    }
    v
}

/// The order to try a device's `known` addresses (newest first) in: IPv6 and IPv4 taking turns,
/// IPv6 first (RFC 8305 §4), newest first within each. A link-local address without zone is tried
/// in each zone of `scopes`. Without `ipv6` (an IPv4-only socket), IPv6 addresses are left out.
/// At most [`MAX_ATTEMPTS`].
#[must_use]
pub(crate) fn attempt_order(known: &[SocketAddr], scopes: &[u32], ipv6: bool) -> Vec<SocketAddr> {
    let (mut v6, mut v4) = (Vec::new(), Vec::new());
    for a in known.iter().map(|a| qs_net::canonical(*a)) {
        match a {
            SocketAddr::V4(_) => v4.push(a),
            SocketAddr::V6(_) if !ipv6 => {}
            SocketAddr::V6(s) if s.ip().is_unicast_link_local() && s.scope_id() == 0 => {
                v6.extend(scopes.iter().map(|&z| SocketAddr::V6(SocketAddrV6::new(*s.ip(), s.port(), 0, z))));
            }
            SocketAddr::V6(_) => v6.push(a),
        }
    }
    let mut out: Vec<SocketAddr> = Vec::new();
    for a in interleave(v6, v4) {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out.truncate(MAX_ATTEMPTS);
    out
}

/// Reads an address typed by the user: `IP`, `IP:port`, `[IPv6]`, `[IPv6]:port`, or an IPv6
/// link-local address with its zone as a number (`fe80::1%4`). Without a port, the default one.
#[must_use]
pub fn parse_address(text: &str) -> Option<SocketAddr> {
    let t = text.trim();
    let port = qs_net::quic::DEFAULT_PORT;
    if t.is_empty() || t.len() > 100 {
        return None;
    }
    [t.to_owned(), format!("{t}:{port}"), format!("[{t}]:{port}")].iter().find_map(|c| c.parse().ok())
}

/// Whether `a` is in the shared address space, `100.64.0.0/10` (RFC 6598). Carrier-grade NAT uses
/// it inside a provider's network, and Tailscale gives each device of a tailnet an address in it,
/// reachable from that tailnet's other devices wherever they are.
#[must_use]
pub(crate) fn is_shared(a: Ipv4Addr) -> bool {
    let [x, y, ..] = a.octets();
    x == 100 && (64..128).contains(&y)
}

/// Whether `a` is in Tailscale's IPv6 prefix, `fd7a:115c:a1e0::/48`: each device of a tailnet has
/// an address in it, unless the tailnet turned IPv6 off.
fn is_tailscale_v6(a: &Ipv6Addr) -> bool {
    a.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0]
}

/// Whether the interface `name` is Tailscale's: it has an address in Tailscale's IPv6 prefix
/// (`utun` on macOS and iOS, `tun0` on Android), or it is named after it (`tailscale0` on Linux,
/// "Tailscale" on Windows). Telling it apart matters because a phone on a mobile network often has
/// an address in the same range from its carrier, which no other device can reach.
fn is_tailnet(ifs: &[Interface], name: &str) -> bool {
    name.to_ascii_lowercase().contains("tailscale")
        || ifs.iter().any(|i| i.name == name && matches!(i.ip(), IpAddr::V6(a) if is_tailscale_v6(&a)))
}

/// Whether this machine is in a tailnet now: it has a shared address ([`is_shared`]) on
/// Tailscale's interface. Only then do presence beacons go to paired devices' shared addresses
/// (QS-DOC-05 §5): Tailscale carries them there, where otherwise one could reach a stranger
/// behind the same carrier's NAT.
#[must_use]
pub(crate) fn in_tailnet() -> bool {
    let ifs = if_addrs::get_if_addrs().unwrap_or_default();
    ifs.iter().any(|i| matches!(i.ip(), IpAddr::V4(a) if is_shared(a)) && is_tailnet(&ifs, &i.name))
}

/// An IPv4 address of this machine, as [`order_ipv4`] weighs it.
#[derive(Debug, Clone, Copy)]
struct Found {
    addr: Ipv4Addr,
    /// Its interface is up.
    up: bool,
    /// Its interface is Tailscale's ([`is_tailnet`]).
    tailnet: bool,
}

/// This machine's IPv4 addresses for [`local_addrs`] ([`order_ipv4`]).
fn ipv4s(ifs: &[Interface]) -> Vec<Ipv4Addr> {
    let found: Vec<Found> = ifs
        .iter()
        .filter_map(|i| match i.ip() {
            IpAddr::V4(addr) => Some(Found { addr, up: i.is_oper_up(), tailnet: is_tailnet(ifs, &i.name) }),
            IpAddr::V6(_) => None,
        })
        .collect();
    order_ipv4(&found, preferred_source(PROBE_V4))
}

/// Which IPv4 addresses another device may reach this one at, in order: `preferred` (the system's
/// source address towards the internet) first, then Tailscale's (a shared address on its
/// interface, which a second local network must not crowd out of an invitation), then private
/// (RFC 1918) ones, then link-local ones. A shared address elsewhere, a carrier's, is left out:
/// nothing outside the carrier's network can reach it.
fn order_ipv4(found: &[Found], preferred: Option<IpAddr>) -> Vec<Ipv4Addr> {
    let rank = |f: &Found| {
        if is_shared(f.addr) {
            0
        } else if f.addr.is_private() {
            1
        } else {
            2
        }
    };
    let mut v: Vec<&Found> = found
        .iter()
        .filter(|f| {
            !f.addr.is_loopback()
                && (f.addr.is_private()
                    || (is_shared(f.addr) && f.tailnet)
                    // 169.254.x.x only on an interface that is up: Windows gives one to each
                    // unplugged adapter.
                    || (f.addr.is_link_local() && f.up))
        })
        .collect();
    v.sort_by_key(|f| (preferred != Some(IpAddr::V4(f.addr)), rank(f), f.addr));
    let mut v: Vec<Ipv4Addr> = v.into_iter().map(|f| f.addr).collect();
    v.dedup();
    v
}

/// One global or unique local IPv6 address and one link-local address (without zone), both of
/// interfaces that lead to the local network.
fn ipv6s(ifs: &[Interface], v4: Option<Ipv4Addr>) -> Vec<IpAddr> {
    let lan = lan(ifs);
    let on_lan = |ip: IpAddr| lan.iter().find(|i| i.ip() == ip).copied();
    // The address the system would send from towards the internet, or else towards one of this
    // machine's own IPv6 networks (a network with unique local addresses only has no default
    // route). One on a VPN tunnel is skipped: devices on this network cannot reach it.
    let networks = lan.iter().filter_map(|i| match i.ip() {
        IpAddr::V6(a) if is_routable(&a) => {
            let s = a.segments();
            Some(SocketAddr::from((Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 1), 9)))
        }
        _ => None,
    });
    let routable = std::iter::once(PROBE_V6).chain(networks).filter_map(preferred_source).find_map(|ip| match ip {
        IpAddr::V6(a) if is_routable(&a) => on_lan(ip),
        _ => None,
    });
    let v4_iface = v4.and_then(|a| ifs.iter().find(|i| i.ip() == IpAddr::V4(a))).map(|i| i.name.as_str());
    let routable_iface = routable.map(|i| i.name.as_str());
    let link_local = lan
        .iter()
        .filter_map(|i| match i.ip() {
            IpAddr::V6(a) if a.is_unicast_link_local() => Some((i.name.as_str(), a)),
            _ => None,
        })
        .min_by_key(|(name, _)| (Some(*name) != routable_iface, Some(*name) != v4_iface))
        .map(|(_, a)| plain_link_local(a));
    routable.map(Interface::ip).into_iter().chain(link_local.map(IpAddr::V6)).collect()
}

/// Interfaces that may lead to other devices on the local network: up, not loopback, not a
/// point-to-point tunnel (VPNs), and with an address that is not IPv6 link-local. The last rule
/// leaves out interfaces that serve a single system feature, such as Apple's peer-to-peer Wi-Fi
/// (`awdl0`, `llw0`). Every address of such an interface is returned.
fn lan(ifs: &[Interface]) -> Vec<&Interface> {
    let wanted = |name: &str| {
        ifs.iter().any(|i| {
            i.name == name
                && i.is_oper_up()
                && !i.is_loopback()
                && !i.is_p2p()
                && !matches!(i.ip(), IpAddr::V6(a) if a.is_unicast_link_local())
        })
    };
    ifs.iter().filter(|i| wanted(&i.name)).collect()
}

/// The source address the system would choose to reach `probe` (RFC 6724), or `None` without a
/// route there. Connecting a UDP socket sends nothing.
fn preferred_source(probe: SocketAddr) -> Option<IpAddr> {
    let any: SocketAddr =
        if probe.is_ipv6() { (Ipv6Addr::UNSPECIFIED, 0).into() } else { (Ipv4Addr::UNSPECIFIED, 0).into() };
    let s = UdpSocket::bind(any).ok()?;
    s.connect(probe).ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

/// A unicast IPv6 address that reaches beyond the link: global or unique local.
fn is_routable(a: &Ipv6Addr) -> bool {
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_multicast()
        || a.is_unicast_link_local()
        || a.to_ipv4_mapped().is_some())
}

/// A link-local address in its standard `fe80::/64` form: some systems (KAME) keep the interface
/// index in bits 16–31, which mean nothing on another device.
fn plain_link_local(a: Ipv6Addr) -> Ipv6Addr {
    let s = a.segments();
    Ipv6Addr::new(0xfe80, 0, 0, 0, s[4], s[5], s[6], s[7])
}

/// `a[0], b[0], a[1], b[1], …`, then the rest of the longer one.
fn interleave<T>(a: Vec<T>, b: Vec<T>) -> Vec<T> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut a, mut b) = (a.into_iter(), b.into_iter());
    loop {
        match (a.next(), b.next()) {
            (None, None) => return out,
            (x, y) => out.extend(x.into_iter().chain(y)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ipv6_goes_first_and_the_families_take_turns() {
        let known = [sa("192.168.1.20:47801"), sa("[2001:db8::7]:47801"), sa("10.0.0.5:47801"), sa("[fd00::7]:47801")];
        assert_eq!(
            attempt_order(&known, &[], true),
            [sa("[2001:db8::7]:47801"), sa("192.168.1.20:47801"), sa("[fd00::7]:47801"), sa("10.0.0.5:47801")]
        );
    }

    #[test]
    fn a_link_local_address_without_zone_is_tried_on_each_interface() {
        let known = [sa("[fe80::1c2d:3e4f:5a6b:7c8d]:47801"), sa("[fe80::99%9]:47801")];
        assert_eq!(
            attempt_order(&known, &[4, 9], true),
            [
                sa("[fe80::1c2d:3e4f:5a6b:7c8d%4]:47801"),
                sa("[fe80::1c2d:3e4f:5a6b:7c8d%9]:47801"),
                sa("[fe80::99%9]:47801")
            ]
        );
        // No interface to try it on: left out.
        assert!(attempt_order(&known[..1], &[], true).is_empty());
    }

    #[test]
    fn an_ipv4_only_socket_skips_ipv6_and_ipv4_mapped_addresses_count_as_ipv4() {
        let known = [sa("[2001:db8::7]:47801"), sa("[::ffff:192.168.1.20]:47801"), sa("192.168.1.20:47801")];
        assert_eq!(attempt_order(&known, &[4], false), [sa("192.168.1.20:47801")]);
    }

    #[test]
    fn attempts_are_unique_and_capped() {
        let known: Vec<SocketAddr> = (1..=20u8).map(|i| SocketAddr::from(([10, 0, 0, i], 47801))).collect();
        let mut doubled = known.clone();
        doubled.extend_from_slice(&known);
        let order = attempt_order(&doubled, &[], true);
        assert_eq!(order, known[..MAX_ATTEMPTS]);
    }

    #[test]
    fn typed_addresses() {
        assert_eq!(parse_address(" 192.168.1.20 "), Some(sa("192.168.1.20:47801")));
        assert_eq!(parse_address("192.168.1.20:5000"), Some(sa("192.168.1.20:5000")));
        assert_eq!(parse_address("2001:db8::7"), Some(sa("[2001:db8::7]:47801")));
        assert_eq!(parse_address("[2001:db8::7]"), Some(sa("[2001:db8::7]:47801")));
        assert_eq!(parse_address("[2001:db8::7]:5000"), Some(sa("[2001:db8::7]:5000")));
        assert_eq!(parse_address("fe80::1%4"), Some(sa("[fe80::1%4]:47801")));
        // Without brackets, the last group is part of the IPv6 address, not a port.
        assert_eq!(parse_address("2001:db8::7:5000"), Some(sa("[2001:db8::7:5000]:47801")));
        for bad in ["", "printer.local", "192.168.1.300", "[2001:db8::7", "1.2.3.4:99999"] {
            assert_eq!(parse_address(bad), None, "{bad}");
        }
    }

    #[test]
    fn link_local_addresses_lose_an_embedded_interface_index() {
        let kame: Ipv6Addr = "fe80:4::1c2d:3e4f:5a6b:7c8d".parse().unwrap();
        assert_eq!(plain_link_local(kame), "fe80::1c2d:3e4f:5a6b:7c8d".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn tailscale_addresses_come_after_the_preferred_one() {
        let v4 = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        for (a, shared) in [
            ("100.64.0.0", true),
            ("100.101.102.103", true),
            ("100.127.255.255", true),
            ("100.63.255.255", false),
            ("100.128.0.0", false),
            ("10.0.0.1", false),
            ("192.168.1.5", false),
        ] {
            assert_eq!(is_shared(v4(a)), shared, "{a}");
        }
        assert!(is_tailscale_v6(&"fd7a:115c:a1e0::1234:5678".parse().unwrap()));
        assert!(!is_tailscale_v6(&"fd7a:115c:a1e1::1".parse().unwrap()));
        let f = |a: &str, up: bool, tailnet: bool| Found { addr: v4(a), up, tailnet };
        let found = [
            f("169.254.7.7", true, false),
            f("192.168.1.5", true, false),
            f("100.101.102.103", true, true),
            f("10.0.0.9", true, false),
            f("127.0.0.1", true, false),
            f("203.0.113.9", true, false),
            f("169.254.8.8", false, false),
            // A carrier's shared address: no other device can reach it.
            f("100.80.1.2", true, false),
        ];
        // The system's own source first; then Tailscale's address, before a second local network.
        let preferred = Some(IpAddr::V4(v4("192.168.1.5")));
        assert_eq!(
            order_ipv4(&found, preferred),
            [v4("192.168.1.5"), v4("100.101.102.103"), v4("10.0.0.9"), v4("169.254.7.7")]
        );
        // With an exit node, Tailscale's address is the source.
        let preferred = Some(IpAddr::V4(v4("100.101.102.103")));
        assert_eq!(order_ipv4(&found, preferred)[..2], [v4("100.101.102.103"), v4("10.0.0.9")]);
        // An invitation keeps it: IPv6 and IPv4 take turns within four addresses.
        let v6: Vec<IpAddr> = vec!["2001:db8::5".parse().unwrap(), "fe80::5".parse().unwrap()];
        let v4s = order_ipv4(&found, Some(IpAddr::V4(v4("192.168.1.5"))));
        let mut all = interleave(v6, v4s.into_iter().map(IpAddr::V4).collect());
        all.truncate(MAX_INVITE_ADDRS);
        assert!(all.contains(&IpAddr::V4(v4("100.101.102.103"))), "{all:?}");
    }

    #[test]
    fn interleaving() {
        assert_eq!(interleave(vec![1, 3], vec![2, 4, 5, 6]), [1, 2, 3, 4, 5, 6]);
        assert_eq!(interleave(vec![1, 2], Vec::new()), [1, 2]);
    }

    #[test]
    fn this_machines_addresses_are_usable_by_another_device() {
        // Whatever network this runs on: at most four, never loopback, link-local ones without
        // an interface index, and no IPv6 for an IPv4-only socket.
        let all = local_addrs(true);
        assert!(all.len() <= MAX_INVITE_ADDRS);
        for ip in &all {
            assert!(!ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(), "{ip}");
            if let IpAddr::V6(a) = ip
                && a.is_unicast_link_local()
            {
                assert_eq!(*a, plain_link_local(*a));
            }
        }
        assert!(local_addrs(false).iter().all(IpAddr::is_ipv4));
    }
}
