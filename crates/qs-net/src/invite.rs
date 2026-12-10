//! Addresses carried in invitations (QS-DOC-05 §6).
//!
//! The invitation's `server_url` field (QS-DOC-03 §5.1, at most 255 bytes) carries where the
//! inviter listens and its current certificate fingerprint:
//!
//! ```text
//! quic://<ip>:<port>[,<ip>:<port>…]/<SHA-384 of the certificate, 96 hex digits>
//! ```
//!
//! The invitation is secret and travels out of band, so the joiner can pin the inviter's
//! certificate from the first packet.

use std::net::{IpAddr, SocketAddr};

/// Most addresses in one invitation.
pub const MAX_INVITE_ADDRS: usize = 4;

/// The inviter's addresses and certificate pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteAddress {
    /// Where to connect, in order of preference.
    pub addrs: Vec<SocketAddr>,
    /// The certificate fingerprint to pin.
    pub cert_fp: [u8; 48],
}

impl InviteAddress {
    /// The `server_url` text.
    #[must_use]
    pub fn to_url(&self) -> String {
        let addrs: Vec<String> = self.addrs.iter().take(MAX_INVITE_ADDRS).map(SocketAddr::to_string).collect();
        format!("quic://{}/{}", addrs.join(","), hex(&self.cert_fp))
    }

    /// Parses a `server_url`; `None` if it is not in this format, or names an address a device
    /// cannot listen on (unspecified, multicast, broadcast, port 0).
    #[must_use]
    pub fn parse(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("quic://")?;
        let (hosts, fp) = rest.split_once('/')?;
        let fp: [u8; 48] = hex_decode(fp)?.try_into().ok()?;
        let addrs: Vec<SocketAddr> = hosts.split(',').map(str::parse).collect::<Result<_, _>>().ok()?;
        if addrs.is_empty() || addrs.len() > MAX_INVITE_ADDRS || !addrs.iter().all(is_listen_address) {
            return None;
        }
        Some(Self { addrs, cert_fp: fp })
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

fn hex(b: &[u8]) -> String {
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
    fn bad_urls_are_refused() {
        let fp = "ab".repeat(48);
        for bad in [
            format!("tcp://1.2.3.4:5/{fp}"),
            format!("quic://1.2.3.4/{fp}"),
            "quic://1.2.3.4:5/abcd".to_owned(),
            format!("quic:///{fp}"),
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
