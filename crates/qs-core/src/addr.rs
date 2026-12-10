//! This machine's addresses for invitations (QS-DOC-05 §6).

use std::net::IpAddr;

use qs_net::invite::MAX_INVITE_ADDRS;

/// This machine's private (RFC 1918) and link-local IPv4 addresses, private ones first, at most
/// [`MAX_INVITE_ADDRS`].
#[must_use]
pub fn local_ipv4s() -> Vec<IpAddr> {
    let mut v: Vec<std::net::Ipv4Addr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.ip() {
            IpAddr::V4(a) if !a.is_loopback() && (a.is_private() || a.is_link_local()) => Some(a),
            _ => None,
        })
        .collect();
    v.sort_by_key(|a| (!a.is_private(), *a));
    v.dedup();
    v.into_iter().take(MAX_INVITE_ADDRS).map(IpAddr::V4).collect()
}
