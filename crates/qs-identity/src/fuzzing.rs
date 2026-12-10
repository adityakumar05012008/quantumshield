//! Entry points for the fuzz targets in `qs-fuzz`, over files on disk that an attacker with
//! write access could change: sealed tables and the security log. Not part of the API.
//!
//! Every input is made and read with one fixed key ([`DSK`]), so a fuzz target can check that
//! no change to genuine bytes, made without that key, is accepted as something else.

use crate::install::{HISTORY_DOMAIN, PENDING_DOMAIN, TRUST_DOMAIN, log_keys, open_table, seal_table, table_key};
use crate::seclog::{HEAD_DOMAIN, SecurityEntry, SecurityLog, verify_file};
use qs_proto::identity::DeviceId;

/// The device secret key every fuzz input is sealed with.
pub const DSK: [u8; 32] = [0x5A; 32];
/// The device every fuzz input belongs to.
pub const DEVICE_ID: DeviceId = [0xA5; 32];

/// Each sealed table: the name its key is derived under and its AAD domain.
pub const TABLES: [(&str, &str); 4] = [
    ("trust", TRUST_DOMAIN),
    ("history", HISTORY_DOMAIN),
    ("pending", PENDING_DOMAIN),
    ("security log head", HEAD_DOMAIN),
];

/// Opens `bytes` as table `i`'s file (`i % 4`): its seal count and plaintext.
#[must_use]
pub fn open(i: usize, bytes: &[u8]) -> Option<(u64, Vec<u8>)> {
    let (name, domain) = TABLES[i % TABLES.len()];
    let key = table_key(&DSK, name).ok()?;
    open_table(bytes, &key, domain, &DEVICE_ID).ok().map(|(n, pt)| (n, pt.to_vec()))
}

/// The bytes of table `i`'s file holding `pt` as seal number `seals`.
///
/// # Panics
/// If sealing fails (fuzz setup only).
#[must_use]
#[allow(clippy::expect_used)] // fuzz setup
pub fn seal(i: usize, seals: u64, pt: &[u8]) -> Vec<u8> {
    let (name, domain) = TABLES[i % TABLES.len()];
    let key = table_key(&DSK, name).expect("table key");
    seal_table(&key, domain, &DEVICE_ID, seals, pt).expect("seal")
}

/// Verifies `bytes` as a security log file: the entries that verified, and why it failed if it
/// did.
///
/// # Panics
/// If the log keys cannot be derived (fuzz setup only).
#[must_use]
#[allow(clippy::expect_used)] // fuzz setup
pub fn security_log(bytes: &[u8]) -> (Vec<SecurityEntry>, Option<String>) {
    verify_file(&log_keys(&DSK).expect("log keys"), bytes)
}

/// A genuine security log file holding `messages`, the n-th (from 1) recorded at `n * 1000` ms.
///
/// # Panics
/// On file errors (fuzz setup only).
#[must_use]
#[allow(clippy::expect_used)] // fuzz setup
pub fn security_log_file(messages: &[&str]) -> Vec<u8> {
    let dir = std::env::temp_dir()
        .join(format!("qs-fuzz-seclog-{}", crate::hex(&qs_crypto::rand::array::<8>().expect("random"))));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (mut log, _) = SecurityLog::open(&dir, DEVICE_ID, log_keys(&DSK).expect("log keys")).expect("open");
    for (n, m) in (1u64..).zip(messages) {
        log.append(n * 1000, m).expect("append");
    }
    log.flush(u64::MAX / 2, true).expect("flush");
    drop(log);
    let bytes = std::fs::read(dir.join("security.log")).expect("read");
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genuine_inputs_open_and_only_under_their_own_table() {
        let f = seal(1, 3, b"history");
        assert_eq!(open(1, &f), Some((3, b"history".to_vec())));
        for other in [0, 2, 3] {
            assert_eq!(open(other, &f), None, "table {other}");
        }
        let log = security_log_file(&["one", "two"]);
        let (entries, problem) = security_log(&log);
        assert_eq!(problem, None);
        assert_eq!(
            entries.iter().map(|e| (e.seq, e.time_ms, e.message.as_str())).collect::<Vec<_>>(),
            [(1, 1000, "one"), (2, 2000, "two")]
        );
    }
}
