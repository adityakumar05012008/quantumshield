//! Addresses carried in invitations (QS-DOC-05 §6).
//!
//! The invitation's `server_url` field (QS-DOC-03 §5.1, at most 255 bytes) carries where the
//! inviter listens and its current certificate fingerprint:
//!
//! ```text
//! quic://[<addr>:<port>[,<addr>:<port>…]]/<SHA-384 of the certificate, 96 hex digits>
//! addr: an IPv4 address, or an IPv6 address in brackets ([2001:db8::7])
//! ```
//!
//! Without any address, the inviter can only be reached over the line that both devices derive
//! from the invitation (QS-DOC-05 §12.4).
//!
//! The invitation is secret and travels out of band, so the joiner can pin the inviter's
//! certificate from the first packet.
//!
//! **Link-local IPv6 addresses carry no zone.** The zone (`%4` in `[fe80::1%4]`) numbers a
//! network interface of the device that wrote it and means nothing on another device. It is
//! dropped when the URL is written and when it is read; the joiner tries such an address on each
//! of its own network interfaces (`qs-core`).

use std::net::{IpAddr, SocketAddr, SocketAddrV6};

/// Most addresses in one invitation.
pub const MAX_INVITE_ADDRS: usize = 4;
/// Longest `server_url` (QS-DOC-03 §5.1).
pub const MAX_URL_LEN: usize = 255;

/// The inviter's addresses and certificate pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteAddress {
    /// Where to connect, in order of preference; empty if only over a line.
    pub addrs: Vec<SocketAddr>,
    /// The certificate fingerprint to pin.
    pub cert_fp: [u8; 48],
}

impl InviteAddress {
    /// The `server_url` text: the first [`MAX_INVITE_ADDRS`] addresses, in order, as written by
    /// [`portable`], leaving out any that would take the text past [`MAX_URL_LEN`] bytes.
    #[must_use]
    pub fn to_url(&self) -> String {
        let fp = hex(&self.cert_fp);
        let mut used = "quic://".len() + 1 + fp.len();
        let mut addrs: Vec<String> = Vec::new();
        for a in self.addrs.iter().take(MAX_INVITE_ADDRS) {
            let text = portable(*a).to_string();
            let extra = text.len() + usize::from(!addrs.is_empty());
            if used + extra <= MAX_URL_LEN {
                used += extra;
                addrs.push(text);
            }
        }
        format!("quic://{}/{fp}", addrs.join(","))
    }

    /// Parses a `server_url`; `None` if it is not in this format, or names an address a device
    /// cannot listen on (unspecified, multicast, broadcast, port 0). Addresses come back as
    /// [`portable`] writes them. Only what [`InviteAddress::to_url`] writes back in full is
    /// accepted, so a parsed address list round-trips.
    #[must_use]
    pub fn parse(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("quic://")?;
        let (hosts, fp) = rest.split_once('/')?;
        let fp: [u8; 48] = hex_decode(fp)?.try_into().ok()?;
        let addrs: Vec<SocketAddr> = if hosts.is_empty() {
            Vec::new()
        } else {
            hosts.split(',').map(|h| h.parse().map(portable)).collect::<Result<_, _>>().ok()?
        };
        if addrs.len() > MAX_INVITE_ADDRS || !addrs.iter().all(is_listen_address) {
            return None;
        }
        let parsed = Self { addrs, cert_fp: fp };
        (parsed.full_len() <= MAX_URL_LEN).then_some(parsed)
    }

    /// The length of the URL with every address in it.
    fn full_len(&self) -> usize {
        let addrs: usize = self.addrs.iter().map(|a| portable(*a).to_string().len()).sum();
        "quic://".len() + addrs + self.addrs.len().saturating_sub(1) + 1 + 2 * self.cert_fp.len()
    }
}

/// An address as another device should see it: an IPv4-mapped IPv6 address as IPv4
/// ([`crate::canonical`]), and an IPv6 address without its zone or flow label.
#[must_use]
pub fn portable(a: SocketAddr) -> SocketAddr {
    match crate::canonical(a) {
        SocketAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0)),
        v4 => v4,
    }
}

/// Whether a device could be listening at `a`.
#[must_use]
pub fn is_listen_address(a: &SocketAddr) -> bool {
    let ip_ok = match a.ip() {
        IpAddr::V4(v) => !v.is_unspecified() && !v.is_multicast() && !v.is_broadcast(),
        IpAddr::V6(v) => !v.is_unspecified() && !v.is_multicast(),
    };
    ip_ok && a.port() != 0
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Lower-case or upper-case hex to bytes.
#[must_use]
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    s.as_bytes().as_chunks::<2>().0.iter().map(|[h, l]| Some(digit(*h)? << 4 | digit(*l)?)).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn invite_url_round_trip_fits_the_field() {
        let a = InviteAddress {
            addrs: (0..4).map(|i| SocketAddr::from(([192, 168, 100, 200 + i], 47801))).collect(),
            cert_fp: [0xAB; 48],
        };
        let url = a.to_url();
        assert!(url.len() <= 255, "{}", url.len());
        assert_eq!(InviteAddress::parse(&url).unwrap(), a);
    }

    #[test]
    fn ipv6_addresses_round_trip_without_their_zone() {
        let global: SocketAddr = "[2001:db8:85a3:8d3:1319:8a2e:370:7348]:47801".parse().unwrap();
        let link_local: SocketAddr = "[fe80::1c2d:3e4f:5a6b:7c8d%7]:47801".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.168.1.20]:47801".parse().unwrap();
        let a =
            InviteAddress { addrs: vec![global, "192.168.1.20:47801".parse().unwrap(), link_local], cert_fp: [7; 48] };
        let url = a.to_url();
        assert!(url.starts_with("quic://[2001:db8:85a3:8d3:1319:8a2e:370:7348]:47801,192.168.1.20:47801,[fe80::"));
        assert!(!url.contains('%'), "no zone in {url}");
        let back = InviteAddress::parse(&url).unwrap();
        assert_eq!(back.addrs[2], "[fe80::1c2d:3e4f:5a6b:7c8d]:47801".parse::<SocketAddr>().unwrap());
        assert_eq!(back.addrs[..2], a.addrs[..2]);
        // A zone or an IPv4-mapped address in a URL is read the way it would have been written.
        let fp = "07".repeat(48);
        let odd = InviteAddress::parse(&format!("quic://[fe80::9%3]:5,[::ffff:192.168.1.20]:47801/{fp}")).unwrap();
        assert_eq!(odd.addrs, vec!["[fe80::9]:5".parse().unwrap(), portable(mapped)]);
        assert_eq!(odd.addrs[1], "192.168.1.20:47801".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn addresses_that_do_not_fit_are_left_out() {
        // Four of the longest IPv6 addresses take 191 bytes; with the fingerprint that is more
        // than the field holds, so the last one is left out and the rest stay in order.
        let long =
            |i: u16| SocketAddr::from(([0x2001, 0xdb8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xfff0 + i], 65535));
        let a = InviteAddress { addrs: (0..4).map(long).collect(), cert_fp: [1; 48] };
        let url = a.to_url();
        assert!(url.len() <= MAX_URL_LEN, "{}", url.len());
        let back = InviteAddress::parse(&url).unwrap();
        assert_eq!(back.addrs, a.addrs[..3]);
        // The mix qs-core writes at most (two IPv6, two IPv4, every one of them as long as it
        // can be) fits.
        let mix = InviteAddress {
            addrs: vec![
                long(0),
                "255.255.255.254:65535".parse().unwrap(),
                "[fe80::ffff:ffff:ffff:ffff]:65535".parse().unwrap(),
                "192.168.255.255:65535".parse().unwrap(),
            ],
            cert_fp: [1; 48],
        };
        assert_eq!(InviteAddress::parse(&mix.to_url()).unwrap(), mix);
        // A URL whose addresses would not all fit when written again is refused, so whatever
        // parses also round-trips.
        let fp = "01".repeat(48);
        let four = (0..4).map(|i| long(i).to_string()).collect::<Vec<_>>().join(",");
        assert!(InviteAddress::parse(&format!("quic://{four}/{fp}")).is_none());
    }

    #[test]
    fn an_invitation_can_have_no_address() {
        let a = InviteAddress { addrs: Vec::new(), cert_fp: [0xAB; 48] };
        let url = a.to_url();
        assert_eq!(url, format!("quic:///{}", "ab".repeat(48)));
        assert_eq!(InviteAddress::parse(&url).unwrap(), a);
    }

    #[test]
    fn bad_urls_are_refused() {
        let fp = "ab".repeat(48);
        for bad in [
            format!("tcp://1.2.3.4:5/{fp}"),
            format!("quic://1.2.3.4/{fp}"),
            "quic://1.2.3.4:5/abcd".to_owned(),
            format!("quic://,/{fp}"),
            format!("quic://1.2.3.4:5,/{fp}"),
            format!("quic://{fp}"),
            format!("quic://1.1.1.1:1,1.1.1.1:2,1.1.1.1:3,1.1.1.1:4,1.1.1.1:5/{fp}"),
            format!("quic://1.2.3.4:5/{}", "zz".repeat(48)),
            format!("quic://0.0.0.0:47801/{fp}"),
            format!("quic://239.255.81.49:47801/{fp}"),
            format!("quic://255.255.255.255:47801/{fp}"),
            format!("quic://192.168.1.2:0/{fp}"),
            format!("quic://[::]:47801/{fp}"),
        ] {
            assert!(InviteAddress::parse(&bad).is_none(), "{bad}");
        }
    }
}
