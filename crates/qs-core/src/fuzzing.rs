//! Entry points for the fuzz targets in `qs-fuzz`: the plaintext formats sealed in
//! `pending.db`, `history.db` and `network.db`. Not part of the API.

/// Decodes `bytes` as `network.db`'s plaintext and encodes the result again.
#[must_use]
pub fn network_settings(bytes: &[u8]) -> Option<Vec<u8>> {
    crate::coord::decode(bytes).ok().map(|s| crate::coord::encode(&s))
}

/// A genuine `network.db` plaintext for seeds: a node, switched on, strict mode, and two paired
/// devices' known addresses (one of them a Tailscale address).
#[must_use]
pub fn network_settings_seed() -> Vec<u8> {
    let address = qs_net::node::NodeAddress::parse(&format!("qsnode://node.example:47810/{}", "cd".repeat(48)));
    let a = |s: &str| s.parse::<std::net::SocketAddr>().ok();
    crate::coord::encode(&crate::coord::Stored {
        node: address.map(|address| crate::coord::NodeSettings { address, enabled: true }),
        policy: crate::PathPolicy::DirectOnly,
        internet: false,
        addrs: vec![
            ([3; 32], [a("[2001:db8::5]:47801"), a("192.168.1.20:47801")].into_iter().flatten().collect()),
            ([7; 32], [a("100.101.102.103:47801"), a("[fe80::1]:47801")].into_iter().flatten().collect()),
        ],
    })
}

/// Decodes `bytes` as `pending.db`'s plaintext and encodes the result again.
#[must_use]
pub fn pending(bytes: &[u8]) -> Option<Vec<u8>> {
    let saved = crate::pending::decode(bytes).ok()?;
    crate::pending::encode(&saved).ok().map(|b| b.to_vec())
}

/// Decodes `bytes` as `history.db`'s plaintext and encodes the result again.
#[must_use]
pub fn history(bytes: &[u8]) -> Option<Vec<u8>> {
    let records = crate::history::decode(bytes).ok()?;
    crate::history::encode(&records).ok()
}

/// A genuine `pending.db` plaintext for seeds.
#[must_use]
pub fn pending_seed() -> Vec<u8> {
    let saved = vec![
        ([1u8; 32], zeroize::Zeroizing::new(b"engine one".to_vec())),
        ([2u8; 32], zeroize::Zeroizing::new(Vec::new())),
    ];
    crate::pending::encode(&saved).map(|b| b.to_vec()).unwrap_or_default()
}

/// A genuine `history.db` plaintext for seeds.
#[must_use]
pub fn history_seed() -> Vec<u8> {
    use crate::{ReceivedFile, TransferInfo, TransferState};
    let record = |n: u8, state: TransferState, direction: &'static str| TransferInfo {
        id: qs_identity::hex(&[n; 32]),
        peer: qs_identity::hex(&[n.wrapping_add(1); 32]),
        peer_name: format!("Peer {n}"),
        direction,
        state,
        names: vec!["Holiday".into(), "notes.txt".into()],
        files: 3,
        total_bytes: 1_000_000,
        done_bytes: 1_000_000,
        note: "a note".into(),
        dest: (direction == "receive").then(|| "/Users/me/Downloads/QuantumShield".to_owned()),
        runnable: Vec::new(),
        runnable_count: 0,
        received: if direction == "receive" {
            vec![ReceivedFile {
                path: "/Users/me/Downloads/QuantumShield/notes.txt".into(),
                sha384: qs_identity::hex(&[7; 48]),
            }]
        } else {
            Vec::new()
        },
        expires_at: 0,
        created_ms: 1_000 * u64::from(n),
        updated_ms: 2_000 * u64::from(n),
    };
    let records = [
        record(1, TransferState::Completed, "send"),
        record(2, TransferState::Failed { reason: "declined".into() }, "receive"),
        record(3, TransferState::Completed, "receive"),
    ];
    crate::history::encode(&records).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_round_trip() {
        let p = pending_seed();
        assert!(!p.is_empty());
        assert_eq!(pending(&p), Some(p));
        let h = history_seed();
        assert!(!h.is_empty());
        assert_eq!(history(&h), Some(h));
        let n = network_settings_seed();
        assert!(n.len() > 100, "the seed has a node");
        assert_eq!(network_settings(&n), Some(n));
    }
}
