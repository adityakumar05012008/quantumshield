//! Entry points for the fuzz targets in `qs-fuzz`: the plaintext formats sealed in
//! `pending.db` and `history.db`. Not part of the API.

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
    }
}
