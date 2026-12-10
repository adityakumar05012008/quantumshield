//! The security log (QS-DOC-03 §14): append-only, hash-chained and encrypted at rest.
//!
//! ```text
//! <dir>/security.log     the current file
//! <dir>/security.log.1   the previous file (one is kept; a file is rotated at 1 MiB)
//! <dir>/security.head    TableFile under K_tbl("security log head"): the last entry recorded
//!
//! K_log  = HKDF-Expand-Label(PRK_DSK, "log mac", "", 48)
//! K_file = HKDF-Expand-Label(PRK_DSK, "log file", file_id, 32)
//!
//! file   = magic ‖ file_id[16] ‖ u64 first_seq ‖ prev_tag[48] ‖ header_mac[48] ‖ record*
//! header_mac = HMAC(K_log, "header" ‖ magic ‖ file_id ‖ u64 first_seq ‖ prev_tag)
//! record = u32 len ‖ seal_K_file(entry ‖ tag), AAD = "qs1 security log" ‖ 0x00 ‖ file_id ‖ u64 seq
//! entry  = u64 seq ‖ u64 time_ms ‖ u16 len ‖ message (UTF-8)
//! tag_n  = HMAC(K_log, tag_{n−1} ‖ entry_n)     (tag_0 = 0^48; sequence numbers start at 1)
//! head   = u64 seq ‖ tag                         (written on flush, after the log file is synced)
//! ```
//!
//! What this shows: a changed, removed, reordered or inserted entry (the chain and the AEAD
//! fail), entries cut from the start of a file (the header is MAC'd), and entries cut from the
//! end up to the last flush (the head). What it cannot show: a rollback of every file together
//! to an earlier state, or anything done by malware running as this user while the app is
//! unlocked. It makes tampering evident; it cannot prevent it.
//!
//! Each file has its own key, and a file holds at most a few tens of thousands of records, far
//! below the random-nonce limit, so no seal counter is needed. A flood of events (for example
//! refused connections) is limited to [`MAX_PER_MINUTE`] entries a minute plus one summary.

use crate::{IdentityError, files::write_private};
use qs_crypto::{
    aead::StorageKey,
    kdf::{Prk, Secret48},
    mac::{MAC_LEN, ct_eq, hmac_sha384, verify_hmac_sha384},
};
use qs_proto::identity::DeviceId;
use qs_wire::{Prefix, Reader, Writer};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"QSLOG\x00\x00\x01";
const AAD_DOMAIN: &str = "qs1 security log";
pub(crate) const HEAD_DOMAIN: &str = "qs1 security log head";
const HEADER_LEN: usize = 8 + 16 + 8 + MAC_LEN + MAC_LEN;
/// A file is rotated when it would grow past this.
const MAX_FILE: u64 = 1 << 20;
/// Longest message kept (longer ones are cut at a character boundary).
const MAX_MESSAGE: usize = 2000;
const MAX_RECORD: usize = 4 + 28 + 18 + MAX_MESSAGE + MAC_LEN;
/// Entries recorded per minute before the rest are only counted.
pub const MAX_PER_MINUTE: u32 = 30;

/// One verified entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEntry {
    /// Position in the log, from 1.
    pub seq: u64,
    /// When it was recorded (Unix milliseconds).
    pub time_ms: u64,
    /// What happened, in plain language.
    pub message: String,
}

/// What opening the log found.
#[derive(Debug, Default)]
pub struct OpenedLog {
    /// Every entry that verified, oldest first (both files).
    pub entries: Vec<SecurityEntry>,
    /// Set when the log was changed outside QuantumShield. The damaged files were renamed to
    /// `*.damaged` and a new chain started; the caller should record this as the first event.
    pub problem: Option<String>,
    /// Set when an incomplete last entry was dropped (the app stopped while writing it).
    pub repaired: bool,
}

/// Keys derived from the DSK at unlock.
pub(crate) struct LogKeys {
    pub prk: Prk,
    pub mac: Secret48,
    pub head: StorageKey,
}

struct Parsed {
    file_id: [u8; 16],
    first_seq: u64,
    prev_tag: [u8; MAC_LEN],
    entries: Vec<SecurityEntry>,
    tags: Vec<[u8; MAC_LEN]>,
    last_tag: [u8; MAC_LEN],
    /// Length of the part that verified.
    good_len: usize,
    torn: bool,
}

impl Parsed {
    fn next_seq(&self) -> u64 {
        self.first_seq + self.entries.len() as u64
    }
}

/// The open security log. Not internally synchronised: keep it behind a lock.
pub struct SecurityLog {
    path: PathBuf,
    prev_path: PathBuf,
    head_path: PathBuf,
    device_id: DeviceId,
    keys: LogKeys,
    file: fs::File,
    file_id: [u8; 16],
    file_key: StorageKey,
    file_len: u64,
    next_seq: u64,
    last_tag: [u8; MAC_LEN],
    head_seals: u64,
    unsynced: bool,
    window_start_ms: u64,
    window_count: u32,
    suppressed: u32,
}

fn record_aad(file_id: &[u8; 16], seq: u64) -> Vec<u8> {
    [AAD_DOMAIN.as_bytes(), &[0x00], file_id, &seq.to_be_bytes()].concat()
}

fn header_mac(mac: &Secret48, file_id: &[u8; 16], first_seq: u64, prev_tag: &[u8; MAC_LEN]) -> [u8; MAC_LEN] {
    hmac_sha384(mac.expose(), &[b"header", MAGIC, file_id, &first_seq.to_be_bytes(), prev_tag])
}

fn file_key(prk: &Prk, file_id: &[u8; 16]) -> Result<StorageKey, IdentityError> {
    Ok(StorageKey::new(&prk.expand_label_key::<32>("log file", file_id)?)?)
}

fn encode_entry(seq: u64, time_ms: u64, message: &str) -> Vec<u8> {
    let mut w = Writer::with_capacity(18 + message.len());
    w.u64(seq).u64(time_ms);
    // The message was cut to MAX_MESSAGE, so the u16 prefix cannot fail.
    let _ = w.vec(Prefix::U16, message.as_bytes());
    w.into_bytes()
}

fn cut(message: &str) -> &str {
    if message.len() <= MAX_MESSAGE {
        return message;
    }
    let mut end = MAX_MESSAGE;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    &message[..end]
}

/// Verifies one file's bytes (for the fuzz targets): the entries that verified, and the reason
/// it failed, if it did.
pub(crate) fn verify_file(keys: &LogKeys, bytes: &[u8]) -> (Vec<SecurityEntry>, Option<String>) {
    match parse(keys, bytes) {
        Ok(p) => (p.entries, None),
        Err((why, entries)) => (entries, Some(why)),
    }
}

/// Verifies one file. On a failure, returns the reason and what verified before it.
fn parse(keys: &LogKeys, bytes: &[u8]) -> Result<Parsed, (String, Vec<SecurityEntry>)> {
    let fail = |why: &str| (why.to_owned(), Vec::new());
    let mut r = Reader::new(bytes);
    let header = r.bytes(HEADER_LEN).map_err(|_| fail("its header is missing"))?;
    let mut h = Reader::new(header);
    let magic: [u8; 8] = h.fixed().map_err(|_| fail("its header is damaged"))?;
    if &magic != MAGIC {
        return Err(fail("it is not a QuantumShield security log"));
    }
    let file_id: [u8; 16] = h.fixed().map_err(|_| fail("its header is damaged"))?;
    let first_seq = h.u64().map_err(|_| fail("its header is damaged"))?;
    let prev_tag: [u8; MAC_LEN] = h.fixed().map_err(|_| fail("its header is damaged"))?;
    let mac: [u8; MAC_LEN] = h.fixed().map_err(|_| fail("its header is damaged"))?;
    let expected = header_mac(&keys.mac, &file_id, first_seq, &prev_tag);
    if first_seq == 0 || !ct_eq(&expected, &mac) {
        return Err(fail("its header was changed"));
    }
    let key = file_key(&keys.prk, &file_id).map_err(|_| fail("its key could not be derived"))?;
    let mut p = Parsed {
        file_id,
        first_seq,
        prev_tag,
        entries: Vec::new(),
        tags: Vec::new(),
        last_tag: prev_tag,
        good_len: HEADER_LEN,
        torn: false,
    };
    loop {
        let rest = r.remaining();
        if rest == 0 {
            break;
        }
        let Ok(len) = r.u32() else {
            p.torn = true;
            break;
        };
        let len = len as usize;
        if len > MAX_RECORD {
            return Err((format!("entry {} is damaged", p.next_seq()), p.entries));
        }
        let Ok(sealed) = r.bytes(len) else {
            p.torn = true;
            break;
        };
        let seq = p.next_seq();
        let Ok(pt) = key.open(&record_aad(&file_id, seq), sealed) else {
            return Err((format!("entry {seq} was changed, removed or moved"), p.entries));
        };
        let Some((entry, tag)) = pt.split_last_chunk::<MAC_LEN>() else {
            return Err((format!("entry {seq} is damaged"), p.entries));
        };
        if verify_hmac_sha384(keys.mac.expose(), &[&p.last_tag, entry], tag).is_err() {
            return Err((format!("entry {seq} does not follow the one before it"), p.entries));
        }
        let mut e = Reader::new(entry);
        let decoded = (|| {
            let s = e.u64().ok()?;
            let t = e.u64().ok()?;
            let m = e.vec(Prefix::U16, 0, MAX_MESSAGE).ok()?;
            e.finish().ok()?;
            Some((s, t, String::from_utf8(m.to_vec()).ok()?))
        })();
        let Some((s, time_ms, message)) = decoded.filter(|(s, ..)| *s == seq) else {
            return Err((format!("entry {seq} is damaged"), p.entries));
        };
        p.entries.push(SecurityEntry { seq: s, time_ms, message });
        p.tags.push(*tag);
        p.last_tag = *tag;
        p.good_len = bytes.len() - r.remaining();
    }
    Ok(p)
}

fn read_file(path: &Path) -> Result<Option<Vec<u8>>, IdentityError> {
    match fs::metadata(path) {
        Ok(m) if m.len() > 4 * MAX_FILE => Ok(Some(Vec::new())),
        Ok(_) => Ok(Some(fs::read(path)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn damaged(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".damaged");
    PathBuf::from(s)
}

impl SecurityLog {
    /// Opens (or starts) the log in `dir` and verifies everything in it.
    pub(crate) fn open(dir: &Path, device_id: DeviceId, keys: LogKeys) -> Result<(Self, OpenedLog), IdentityError> {
        let path = dir.join("security.log");
        let prev_path = dir.join("security.log.1");
        let head_path = dir.join("security.head");
        let mut problem: Option<String> = None;
        let mut head_seals = 0;
        let head = if head_path.exists() {
            match crate::install::read_table(&head_path, &keys.head, HEAD_DOMAIN, &device_id) {
                Ok((seals, pt)) => {
                    head_seals = seals;
                    let mut r = Reader::new(&pt);
                    match (r.u64(), r.fixed::<MAC_LEN>(), r.finish()) {
                        (Ok(s), Ok(t), Ok(())) => Some((s, t)),
                        _ => {
                            problem = Some("its record of the last entry is damaged".into());
                            None
                        }
                    }
                }
                Err(_) => {
                    problem = Some("its record of the last entry was changed".into());
                    None
                }
            }
        } else {
            None
        };

        let load = |p: &Path, label: &str| match read_file(p) {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) => {
                parse(&keys, &bytes).map(Some).map_err(|(why, before)| (format!("in the {label}, {why}"), before))
            }
            Err(e) => Err((format!("the {label} could not be read ({e})"), Vec::new())),
        };
        let mut entries = Vec::new();
        let mut settle = |r: Result<Option<Parsed>, (String, Vec<SecurityEntry>)>| match r {
            Ok(f) => {
                if let Some(f) = &f {
                    entries.extend(f.entries.iter().cloned());
                }
                f
            }
            Err((why, before)) => {
                entries.extend(before);
                problem.get_or_insert(why);
                None
            }
        };
        let prev = settle(load(&prev_path, "previous log file"));
        let cur = settle(load(&path, "log file"));

        if let (Some(p), Some(c)) = (&prev, &cur)
            && (c.first_seq != p.next_seq() || !ct_eq(&c.prev_tag, &p.last_tag))
        {
            problem.get_or_insert_with(|| "the two log files do not connect: entries between them were removed".into());
        }
        let next_seq = cur.as_ref().or(prev.as_ref()).map_or(1, Parsed::next_seq);
        if problem.is_none()
            && let Some((hseq, htag)) = head
        {
            if prev.is_none() && cur.is_none() {
                problem = Some("the log files were deleted".into());
            } else if hseq >= next_seq {
                let n = hseq + 1 - next_seq;
                problem = Some(if n == 1 {
                    "the last entry was removed".to_owned()
                } else {
                    format!("the last {n} entries were removed")
                });
            } else if let Some(f) = [&prev, &cur].into_iter().flatten().find(|f| hseq >= f.first_seq) {
                // The head is in a file still kept (an older one has been dropped).
                let f = [&prev, &cur].into_iter().flatten().rfind(|g| hseq >= g.first_seq).unwrap_or(f);
                let at = usize::try_from(hseq - f.first_seq).unwrap_or(usize::MAX);
                if !f.tags.get(at).is_some_and(|t| ct_eq(t, &htag)) {
                    problem = Some(format!("entry {hseq} does not match the one recorded"));
                }
            }
        }

        if let Some(why) = problem {
            // Keep what was there for inspection, then start a new chain after every sequence
            // number seen, so none is reused.
            for p in [&prev_path, &path] {
                if p.exists() {
                    fs::rename(p, damaged(p))?;
                }
            }
            let seen = [head.map_or(0, |(s, _)| s), next_seq - 1, entries.last().map_or(0, |e| e.seq)]
                .into_iter()
                .max()
                .unwrap_or(0);
            let mut log = Self::start(path, prev_path, head_path, device_id, keys, seen + 1, [0; MAC_LEN], head_seals)?;
            log.unsynced = true;
            return Ok((log, OpenedLog { entries, problem: Some(why), repaired: false }));
        }

        let Some(c) = cur else {
            // No current file: a new installation, or a rotation that stopped halfway.
            let (seq, tag) = prev.as_ref().map_or((1, [0; MAC_LEN]), |p| (p.next_seq(), p.last_tag));
            let repaired = prev.as_ref().is_some_and(|p| p.torn);
            let log = Self::start(path, prev_path, head_path, device_id, keys, seq, tag, head_seals)?;
            return Ok((log, OpenedLog { entries, problem: None, repaired }));
        };
        if c.torn {
            let f = fs::OpenOptions::new().write(true).open(&path)?;
            f.set_len(c.good_len as u64)?;
            f.sync_all()?;
        }
        let file = fs::OpenOptions::new().append(true).open(&path)?;
        let file_key = file_key(&keys.prk, &c.file_id)?;
        let log = Self {
            path,
            prev_path,
            head_path,
            device_id,
            keys,
            file,
            file_id: c.file_id,
            file_key,
            file_len: c.good_len as u64,
            next_seq: c.next_seq(),
            last_tag: c.last_tag,
            head_seals,
            unsynced: false,
            window_start_ms: 0,
            window_count: 0,
            suppressed: 0,
        };
        Ok((log, OpenedLog { entries, problem: None, repaired: c.torn }))
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        path: PathBuf,
        prev_path: PathBuf,
        head_path: PathBuf,
        device_id: DeviceId,
        keys: LogKeys,
        first_seq: u64,
        prev_tag: [u8; MAC_LEN],
        head_seals: u64,
    ) -> Result<Self, IdentityError> {
        let file_id: [u8; 16] = qs_crypto::rand::array()?;
        let mac = header_mac(&keys.mac, &file_id, first_seq, &prev_tag);
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.extend_from_slice(&file_id);
        header.extend_from_slice(&first_seq.to_be_bytes());
        header.extend_from_slice(&prev_tag);
        header.extend_from_slice(&mac);
        write_private(&path, &header)?;
        let file = fs::OpenOptions::new().append(true).open(&path)?;
        let file_key = file_key(&keys.prk, &file_id)?;
        Ok(Self {
            path,
            prev_path,
            head_path,
            device_id,
            keys,
            file,
            file_id,
            file_key,
            file_len: HEADER_LEN as u64,
            next_seq: first_seq,
            last_tag: prev_tag,
            head_seals,
            unsynced: false,
            window_start_ms: 0,
            window_count: 0,
            suppressed: 0,
        })
    }

    /// Records an event. At most [`MAX_PER_MINUTE`] a minute are written; the rest are counted
    /// and summed up in one entry when the minute ends (or on [`Self::flush`]).
    ///
    /// # Errors
    /// File errors (the entry is then lost; the chain stays valid).
    pub fn append(&mut self, time_ms: u64, message: &str) -> Result<(), IdentityError> {
        if time_ms >= self.window_start_ms.saturating_add(60_000) || time_ms < self.window_start_ms {
            self.write_summary(time_ms)?;
            self.window_start_ms = time_ms;
            self.window_count = 0;
        }
        if self.window_count >= MAX_PER_MINUTE {
            self.suppressed = self.suppressed.saturating_add(1);
            return Ok(());
        }
        self.window_count += 1;
        self.write(time_ms, message)
    }

    fn write_summary(&mut self, time_ms: u64) -> Result<(), IdentityError> {
        if self.suppressed == 0 {
            return Ok(());
        }
        let n = std::mem::take(&mut self.suppressed);
        self.write(
            time_ms,
            &format!(
                "{n} more security event{} in one minute were not recorded (more than {MAX_PER_MINUTE} a minute).",
                if n == 1 { "" } else { "s" }
            ),
        )
    }

    fn write(&mut self, time_ms: u64, message: &str) -> Result<(), IdentityError> {
        let seq = self.next_seq;
        let entry = encode_entry(seq, time_ms, cut(message));
        let tag = hmac_sha384(self.keys.mac.expose(), &[&self.last_tag, &entry]);
        let mut pt = Zeroizing::new(entry);
        pt.extend_from_slice(&tag);
        // length prefix, nonce, ciphertext, AEAD tag
        if self.file_len + (4 + 12 + 16 + pt.len()) as u64 > MAX_FILE {
            self.rotate()?;
        }
        let sealed = self.file_key.seal(&record_aad(&self.file_id, seq), &pt)?;
        let len = u32::try_from(sealed.len()).map_err(|_| IdentityError::Corrupt)?;
        let mut rec = Vec::with_capacity(4 + sealed.len());
        rec.extend_from_slice(&len.to_be_bytes());
        rec.extend_from_slice(&sealed);
        self.file.write_all(&rec)?;
        self.file_len += rec.len() as u64;
        self.next_seq += 1;
        self.last_tag = tag;
        self.unsynced = true;
        Ok(())
    }

    /// Starts a new file that continues the chain; the current one becomes the previous one.
    fn rotate(&mut self) -> Result<(), IdentityError> {
        self.file.sync_all()?;
        fs::rename(&self.path, &self.prev_path)?;
        let file_id: [u8; 16] = qs_crypto::rand::array()?;
        let mac = header_mac(&self.keys.mac, &file_id, self.next_seq, &self.last_tag);
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.extend_from_slice(&file_id);
        header.extend_from_slice(&self.next_seq.to_be_bytes());
        header.extend_from_slice(&self.last_tag);
        header.extend_from_slice(&mac);
        write_private(&self.path, &header)?;
        self.file = fs::OpenOptions::new().append(true).open(&self.path)?;
        self.file_key = file_key(&self.keys.prk, &file_id)?;
        self.file_id = file_id;
        self.file_len = HEADER_LEN as u64;
        Ok(())
    }

    /// Writes a pending summary if its minute is over (always when `closing`), syncs the file
    /// and records the last entry in the head.
    ///
    /// # Errors
    /// File errors, or a storage key at its use limit.
    pub fn flush(&mut self, now_ms: u64, closing: bool) -> Result<(), IdentityError> {
        if closing || now_ms >= self.window_start_ms.saturating_add(60_000) {
            self.write_summary(now_ms)?;
        }
        if !self.unsynced {
            return Ok(());
        }
        self.file.sync_data()?;
        let mut w = Writer::with_capacity(8 + MAC_LEN);
        w.u64(self.next_seq - 1).fixed(&self.last_tag);
        self.head_seals = crate::install::write_table(
            &self.head_path,
            &self.keys.head,
            HEAD_DOMAIN,
            &self.device_id,
            self.head_seals,
            &w.into_bytes(),
        )?;
        self.unsynced = false;
        Ok(())
    }

    /// Whether [`Self::flush`] has something to do.
    #[must_use]
    pub fn needs_flush(&self) -> bool {
        self.unsynced || self.suppressed > 0
    }

    /// Entries recorded since the log began (including ones in files no longer kept).
    #[must_use]
    pub fn recorded(&self) -> u64 {
        self.next_seq - 1
    }

    /// Reads the files again and checks them against what this process wrote. Returns the
    /// number of entries kept, or what is wrong.
    ///
    /// # Errors
    /// A description of the change found.
    pub fn verify(&self) -> Result<u64, String> {
        let read = |p: &Path| read_file(p).map_err(|e| format!("a log file could not be read ({e})"));
        let cur = read(&self.path)?.ok_or("the log file was deleted")?;
        let cur = parse(&self.keys, &cur).map_err(|(why, _)| format!("in the log file, {why}"))?;
        if cur.file_id != self.file_id {
            return Err("the log file was replaced".into());
        }
        if cur.next_seq() != self.next_seq || !ct_eq(&cur.last_tag, &self.last_tag) {
            return Err("entries at the end were removed".into());
        }
        let mut kept = cur.entries.len() as u64;
        if let Some(bytes) = read(&self.prev_path)? {
            let prev = parse(&self.keys, &bytes).map_err(|(why, _)| format!("in the previous log file, {why}"))?;
            if cur.first_seq != prev.next_seq() || !ct_eq(&cur.prev_tag, &prev.last_tag) {
                return Err("the two log files do not connect: entries between them were removed".into());
            }
            kept += prev.entries.len() as u64;
        }
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qs_crypto::kdf::Prk;

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn dir(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("qs-seclog-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
    fn keys(dsk: &[u8; 32]) -> LogKeys {
        let prk = Prk::extract(&[0u8; 48], dsk);
        let mac = prk.expand_label_secret("log mac", b"").unwrap();
        let head = crate::install::table_key(dsk, "security log head").unwrap();
        LogKeys { prk, mac, head }
    }
    const DSK: [u8; 32] = [7; 32];
    const ID: DeviceId = [9; 32];
    fn open(d: &Dir) -> (SecurityLog, OpenedLog) {
        SecurityLog::open(&d.0, ID, keys(&DSK)).unwrap()
    }
    fn messages(o: &OpenedLog) -> Vec<&str> {
        o.entries.iter().map(|e| e.message.as_str()).collect()
    }

    #[test]
    fn entries_survive_a_reopen_and_the_chain_continues() {
        let d = dir("reopen");
        let (mut log, o) = open(&d);
        assert!(o.entries.is_empty() && o.problem.is_none());
        log.append(1_000, "paired with A").unwrap();
        log.append(2_000, "revoked B").unwrap();
        log.flush(2_000, true).unwrap();
        assert_eq!(log.verify(), Ok(2));
        drop(log);
        let (mut log, o) = open(&d);
        assert_eq!(o.problem, None);
        assert_eq!(messages(&o), ["paired with A", "revoked B"]);
        assert_eq!((o.entries[0].seq, o.entries[1].time_ms), (1, 2_000));
        log.append(3_000, "third").unwrap();
        log.flush(3_000, true).unwrap();
        drop(log);
        let (_, o) = open(&d);
        assert_eq!(messages(&o), ["paired with A", "revoked B", "third"]);
        // Nothing readable on disk.
        let raw = fs::read(d.0.join("security.log")).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"third"));
    }

    #[test]
    fn a_changed_or_removed_entry_is_evident() {
        for case in ["flip", "drop-middle", "truncate-end", "wrong-key", "swap-head"] {
            let d = dir(case);
            let (mut log, _) = open(&d);
            for i in 0..5 {
                log.append(1_000 + i, &format!("event {i}")).unwrap();
            }
            log.flush(2_000, true).unwrap();
            drop(log);
            let p = d.0.join("security.log");
            let mut raw = fs::read(&p).unwrap();
            let rec_start = |raw: &[u8], n: usize| {
                let mut at = HEADER_LEN;
                for _ in 0..n {
                    at += 4 + u32::from_be_bytes(raw[at..at + 4].try_into().unwrap()) as usize;
                }
                at
            };
            let keys_for = if case == "wrong-key" { [8; 32] } else { DSK };
            match case {
                "flip" => {
                    let at = rec_start(&raw, 2) + 10;
                    raw[at] ^= 1;
                }
                "drop-middle" => {
                    let (a, b) = (rec_start(&raw, 2), rec_start(&raw, 3));
                    raw.drain(a..b);
                }
                "truncate-end" => raw.truncate(rec_start(&raw, 4)),
                "swap-head" => {
                    // Cut the first two entries and forge a header that starts at entry 3.
                    let (a, b) = (HEADER_LEN, rec_start(&raw, 2));
                    raw.drain(a..b);
                    raw[24..32].copy_from_slice(&3u64.to_be_bytes());
                }
                _ => {}
            }
            fs::write(&p, &raw).unwrap();
            let (mut log, o) = SecurityLog::open(&d.0, ID, keys(&keys_for)).unwrap();
            let problem = o.problem.unwrap_or_else(|| panic!("{case}: not detected"));
            assert!(!problem.is_empty(), "{case}");
            assert!(d.0.join("security.log.damaged").exists(), "{case}: damaged copy kept");
            // A new chain starts after every number seen, and verifies.
            log.append(5_000, "after").unwrap();
            log.flush(5_000, true).unwrap();
            // Files from another device reveal nothing, so only then can numbering restart.
            if case != "wrong-key" {
                assert!(log.recorded() >= 6, "{case}: numbers are not reused");
            }
            assert!(log.verify().is_ok(), "{case}");
            drop(log);
            let (_, o) = SecurityLog::open(&d.0, ID, keys(&keys_for)).unwrap();
            assert_eq!(o.problem, None, "{case}");
            assert_eq!(messages(&o), ["after"], "{case}");
        }
    }

    #[test]
    fn a_deleted_log_is_evident_and_verify_sees_changes_while_open() {
        let d = dir("deleted");
        let (mut log, _) = open(&d);
        log.append(1, "one").unwrap();
        log.flush(1, true).unwrap();
        fs::remove_file(d.0.join("security.log")).unwrap();
        assert!(log.verify().is_err());
        drop(log);
        let (_, o) = open(&d);
        assert!(o.problem.is_some(), "the head remembers entry 1");
    }

    #[test]
    fn an_incomplete_last_entry_is_dropped_quietly() {
        let d = dir("torn");
        let (mut log, _) = open(&d);
        log.append(1, "one").unwrap();
        log.append(2, "two").unwrap();
        log.flush(2, true).unwrap();
        log.append(3, "three, never synced").unwrap();
        drop(log);
        let p = d.0.join("security.log");
        let raw = fs::read(&p).unwrap();
        fs::write(&p, &raw[..raw.len() - 5]).unwrap();
        let (mut log, o) = open(&d);
        assert_eq!((o.problem.as_deref(), o.repaired), (None, true));
        assert_eq!(messages(&o), ["one", "two"]);
        log.append(4, "four").unwrap();
        assert_eq!(log.verify(), Ok(3));
    }

    #[test]
    fn floods_are_summed_up_and_files_rotate_without_breaking_the_chain() {
        let d = dir("flood");
        let (mut log, _) = open(&d);
        for i in 0..100 {
            log.append(10_000 + i, "refused a connection").unwrap();
        }
        log.append(80_000, "next minute").unwrap();
        log.flush(80_000, true).unwrap();
        drop(log);
        let (mut log, o) = open(&d);
        assert_eq!(o.entries.len(), MAX_PER_MINUTE as usize + 2);
        assert!(o.entries[MAX_PER_MINUTE as usize].message.starts_with("70 more security events"));
        // Fill past two rotations: one previous file is kept and still connects.
        let long = "x".repeat(1500);
        let mut t = 100_000;
        for _ in 0..1600 {
            t += 2_100;
            log.append(t, &long).unwrap();
        }
        log.flush(t, true).unwrap();
        assert!(d.0.join("security.log.1").exists());
        assert!(log.verify().is_ok());
        let recorded = log.recorded();
        drop(log);
        let (log, o) = open(&d);
        assert_eq!(o.problem, None);
        assert_eq!(log.recorded(), recorded);
        assert_eq!(o.entries.last().unwrap().seq, recorded);
        assert!(o.entries.first().unwrap().seq > 1, "the oldest file was dropped");
    }

    #[test]
    fn messages_are_cut_at_a_character_boundary() {
        let s = "é".repeat(MAX_MESSAGE);
        let c = cut(&s);
        assert!(c.len() <= MAX_MESSAGE && c.is_char_boundary(c.len()));
    }
}
