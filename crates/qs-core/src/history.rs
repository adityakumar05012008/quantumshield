//! Transfer history at rest: finished transfers, encoded here and sealed by `qs-identity`
//! (`history.db` under `K_tbl("history")`, AES-256-GCM).
//!
//! ```text
//! struct { uint16 version = 1; uint32 count; Record records[count]; }   // oldest first
//! struct {
//!   opaque transfer_id[32]; opaque peer[32]; Text peer_name;
//!   uint8 direction;                  // 0 send, 1 receive
//!   uint8 outcome;                    // 0 completed, 1 failed
//!   Text reason;                      // empty when completed
//!   uint16 n; Text names[n];          // top-level names, at most MAX_NAMES
//!   uint32 files; uint64 total_bytes; uint64 done_bytes;
//!   Text note;
//!   uint8 has_dest; Text dest;        // dest present only when has_dest = 1
//!   uint16 m; { Text path; opaque sha384[48]; } received[m];   // at most MAX_RECEIVED
//!   uint64 created_ms; uint64 updated_ms;
//! }
//! Text = opaque<0..2^16-1>, UTF-8
//! ```
//!
//! Decoding is strict: any trailing byte, bad UTF-8, out-of-range count, unknown code or record
//! out of order (records are kept sorted by `(updated_ms, created_ms)`) fails the whole history
//! (the caller then starts a new one and says so).

use crate::{ReceivedFile, TransferInfo, TransferState};
use qs_net::invite::hex_decode;
use qs_wire::{Prefix, Reader, WireError, Writer};

const VERSION: u16 = 1;
/// Records kept (the newest).
pub(crate) const MAX_RECORDS: usize = 500;
/// Top-level names kept per record (the live view also shows at most 50).
const MAX_NAMES: usize = 50;
/// Received-file entries kept per record. The file count is kept in full.
pub(crate) const MAX_RECEIVED: usize = 200;
const MAX_TEXT: usize = u16::MAX as usize;

/// Whether a transfer has reached an outcome that belongs in the history.
pub(crate) fn is_final(state: &TransferState) -> bool {
    matches!(state, TransferState::Completed | TransferState::Failed { .. })
}

fn text(w: &mut Writer, s: &str) -> Result<(), WireError> {
    // Cut at a character boundary if a field is ever longer than a prefix can say.
    let mut end = s.len().min(MAX_TEXT);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    w.vec(Prefix::U16, &s.as_bytes()[..end])?;
    Ok(())
}

fn read_text(r: &mut Reader<'_>) -> Result<String, WireError> {
    let b = r.vec(Prefix::U16, 0, MAX_TEXT)?;
    String::from_utf8(b.to_vec()).map_err(|_| WireError::InvalidValue)
}

fn id32(hex: &str) -> Result<[u8; 32], WireError> {
    hex_decode(hex).and_then(|v| <[u8; 32]>::try_from(v).ok()).ok_or(WireError::InvalidValue)
}

fn sha48(hex: &str) -> Result<[u8; 48], WireError> {
    hex_decode(hex).and_then(|v| <[u8; 48]>::try_from(v).ok()).ok_or(WireError::InvalidValue)
}

/// Encodes finished transfers, oldest first. Unfinished ones are skipped; at most the newest
/// [`MAX_RECORDS`] are kept.
pub(crate) fn encode(records: &[TransferInfo]) -> Result<Vec<u8>, WireError> {
    let mut done: Vec<&TransferInfo> = records.iter().filter(|t| is_final(&t.state)).collect();
    done.sort_by_key(|t| (t.updated_ms, t.created_ms));
    let skip = done.len().saturating_sub(MAX_RECORDS);
    let done = &done[skip..];

    let mut w = Writer::new();
    w.u16(VERSION).u32(u32::try_from(done.len()).map_err(|_| WireError::InvalidValue)?);
    for t in done {
        w.fixed(&id32(&t.id)?).fixed(&id32(&t.peer)?);
        text(&mut w, &t.peer_name)?;
        w.u8(u8::from(t.direction == "receive"));
        match &t.state {
            TransferState::Failed { reason } => {
                w.u8(1);
                text(&mut w, reason)?;
            }
            _ => {
                w.u8(0);
                text(&mut w, "")?;
            }
        }
        let names = &t.names[..t.names.len().min(MAX_NAMES)];
        w.u16(u16::try_from(names.len()).map_err(|_| WireError::InvalidValue)?);
        for n in names {
            text(&mut w, n)?;
        }
        w.u32(t.files).u64(t.total_bytes).u64(t.done_bytes);
        text(&mut w, &t.note)?;
        match &t.dest {
            Some(d) => {
                w.u8(1);
                text(&mut w, d)?;
            }
            None => {
                w.u8(0);
            }
        }
        let rec = &t.received[..t.received.len().min(MAX_RECEIVED)];
        w.u16(u16::try_from(rec.len()).map_err(|_| WireError::InvalidValue)?);
        for f in rec {
            text(&mut w, &f.path)?;
            w.fixed(&sha48(&f.sha384)?);
        }
        w.u64(t.created_ms).u64(t.updated_ms);
    }
    Ok(w.into_bytes())
}

/// Decodes a history. Empty input is an empty history.
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<TransferInfo>, WireError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut r = Reader::new(bytes);
    if r.u16()? != VERSION {
        return Err(WireError::InvalidValue);
    }
    let count = r.u32()? as usize;
    if count > MAX_RECORDS {
        return Err(WireError::InvalidValue);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let id = r.fixed::<32>()?;
        let peer = r.fixed::<32>()?;
        let peer_name = read_text(&mut r)?;
        let direction = match r.u8()? {
            0 => "send",
            1 => "receive",
            _ => return Err(WireError::InvalidValue),
        };
        let outcome = r.u8()?;
        let reason = read_text(&mut r)?;
        let state = match outcome {
            0 if reason.is_empty() => TransferState::Completed,
            1 => TransferState::Failed { reason },
            _ => return Err(WireError::InvalidValue),
        };
        let n = usize::from(r.u16()?);
        if n > MAX_NAMES {
            return Err(WireError::InvalidValue);
        }
        let names = (0..n).map(|_| read_text(&mut r)).collect::<Result<Vec<_>, _>>()?;
        let files = r.u32()?;
        let total_bytes = r.u64()?;
        let done_bytes = r.u64()?;
        let note = read_text(&mut r)?;
        let dest = match r.u8()? {
            0 => None,
            1 => Some(read_text(&mut r)?),
            _ => return Err(WireError::InvalidValue),
        };
        let m = usize::from(r.u16()?);
        if m > MAX_RECEIVED {
            return Err(WireError::InvalidValue);
        }
        let mut received = Vec::with_capacity(m);
        for _ in 0..m {
            let path = read_text(&mut r)?;
            let sha = r.fixed::<48>()?;
            received.push(ReceivedFile { path, sha384: qs_identity::hex(&sha) });
        }
        let created_ms = r.u64()?;
        let updated_ms = r.u64()?;
        // Encoding sorts by these; a history in another order was not written here.
        if out.last().is_some_and(|p: &TransferInfo| (p.updated_ms, p.created_ms) > (updated_ms, created_ms)) {
            return Err(WireError::InvalidValue);
        }
        out.push(TransferInfo {
            id: qs_identity::hex(&id),
            peer: qs_identity::hex(&peer),
            peer_name,
            direction,
            state,
            names,
            files,
            total_bytes,
            done_bytes,
            note,
            dest,
            runnable: Vec::new(),
            runnable_count: 0,
            received,
            expires_at: 0,
            created_ms,
            updated_ms,
        });
    }
    r.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn info(n: u8, state: TransferState) -> TransferInfo {
        TransferInfo {
            id: qs_identity::hex(&[n; 32]),
            peer: qs_identity::hex(&[0xA0; 32]),
            peer_name: "Travel laptop — ünïcode".into(),
            direction: if n.is_multiple_of(2) { "send" } else { "receive" },
            state,
            names: vec!["Holiday 2026".into(), "itinerary.pdf".into()],
            files: 3,
            total_bytes: 48_000_000,
            done_bytes: 48_000_000,
            note: "Photos from the trip".into(),
            dest: (!n.is_multiple_of(2)).then(|| "/Users/me/Downloads/QuantumShield".to_owned()),
            runnable: Vec::new(),
            runnable_count: 0,
            received: vec![ReceivedFile {
                path: "/Users/me/Downloads/QuantumShield/itinerary.pdf".into(),
                sha384: qs_identity::hex(&[7; 48]),
            }],
            expires_at: 0,
            created_ms: 1_000 + u64::from(n),
            updated_ms: 2_000 + u64::from(n),
        }
    }

    #[test]
    fn roundtrip_keeps_finished_transfers_only() {
        let records = vec![
            info(1, TransferState::Completed),
            info(2, TransferState::Failed { reason: "declined".into() }),
            info(3, TransferState::Running),
            info(4, TransferState::AwaitingDecision),
        ];
        let back = decode(&encode(&records).unwrap()).unwrap();
        assert_eq!(back.len(), 2);
        for (a, b) in back.iter().zip(&records[..2]) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.peer, b.peer);
            assert_eq!(a.peer_name, b.peer_name);
            assert_eq!(a.direction, b.direction);
            assert_eq!(a.state, b.state);
            assert_eq!(a.names, b.names);
            assert_eq!((a.files, a.total_bytes, a.done_bytes), (b.files, b.total_bytes, b.done_bytes));
            assert_eq!(a.note, b.note);
            assert_eq!(a.dest, b.dest);
            assert_eq!(a.received, b.received);
            assert_eq!((a.created_ms, a.updated_ms), (b.created_ms, b.updated_ms));
        }
        assert!(decode(&[]).unwrap().is_empty());
    }

    #[test]
    fn keeps_the_newest_records_and_caps_lists() {
        let mut many: Vec<TransferInfo> =
            (0..MAX_RECORDS + 20).map(|i| info((i % 250) as u8, TransferState::Completed)).collect();
        for (i, t) in many.iter_mut().enumerate() {
            t.updated_ms = i as u64;
        }
        many[0].received = (0..MAX_RECEIVED + 5).map(|_| many[0].received[0].clone()).collect();
        many[0].updated_ms = u64::MAX; // newest, so it is kept
        let back = decode(&encode(&many).unwrap()).unwrap();
        assert_eq!(back.len(), MAX_RECORDS);
        assert_eq!(back.last().unwrap().updated_ms, u64::MAX);
        assert_eq!(back.last().unwrap().received.len(), MAX_RECEIVED);
        assert!(back.iter().all(|t| t.updated_ms >= 20 || t.updated_ms == u64::MAX));
    }

    #[test]
    fn strict_decoding() {
        let good = encode(&[info(1, TransferState::Completed)]).unwrap();
        assert!(decode(&good).is_ok());
        // Every truncation fails; so does a trailing byte.
        for cut in 1..good.len() {
            assert!(decode(&good[..cut]).is_err(), "cut at {cut}");
        }
        let mut extra = good.clone();
        extra.push(0);
        assert!(decode(&extra).is_err());
        // Unknown version, direction and outcome codes.
        let mut v = good.clone();
        v[1] = 2;
        assert!(decode(&v).is_err());
        let dir_at = 2 + 4 + 32 + 32 + 2 + "Travel laptop — ünïcode".len();
        let mut d = good.clone();
        d[dir_at] = 2;
        assert!(decode(&d).is_err());
        let mut o = good.clone();
        o[dir_at + 1] = 9;
        assert!(decode(&o).is_err());
        // A count above the limit is refused before reading further.
        let mut c = good;
        c[2..6].copy_from_slice(&u32::try_from(MAX_RECORDS + 1).unwrap().to_be_bytes());
        assert!(decode(&c).is_err());
    }

    /// Found by the `storage` fuzz target: records out of order decoded, then encoded
    /// differently. Encoding always sorts, so a history out of order was not written here.
    #[test]
    fn records_out_of_order_are_refused() {
        let (a, b) = (info(1, TransferState::Completed), info(2, TransferState::Completed));
        let one = |t: &TransferInfo| encode(std::slice::from_ref(t)).unwrap()[6..].to_vec();
        let swapped = [&[0, 1, 0, 0, 0, 2][..], &one(&b), &one(&a)].concat();
        assert!(decode(&swapped).is_err());
        let sorted = [&[0, 1, 0, 0, 0, 2][..], &one(&a), &one(&b)].concat();
        assert_eq!(decode(&sorted).unwrap().len(), 2);
        assert_eq!(encode(&decode(&sorted).unwrap()).unwrap(), sorted, "canonical");
    }
}
