//! Unfinished transfers at rest, so they resume after a restart (QS-DOC-03 §11.7): each paired
//! device's engine state (`qs_transfer::Engine::save`), sealed by `qs-identity` in `pending.db`
//! under `K_tbl("pending")` (AES-256-GCM). It holds transfer keys, so it never leaves that seal.
//!
//! ```text
//! struct { uint16 version = 1; uint32 n; { opaque peer[32]; opaque engine<0..2^32-1>; } engines[n]; }
//! ```

use qs_proto::identity::DeviceId;
use qs_wire::{Prefix, Reader, WireError, Writer};
use zeroize::Zeroizing;

const VERSION: u16 = 1;
/// Paired devices kept (far more than anyone pairs).
const MAX_PEERS: usize = 4096;

/// One paired device's saved engine state.
pub(crate) type Saved = (DeviceId, Zeroizing<Vec<u8>>);

pub(crate) fn encode(engines: &[Saved]) -> Result<Zeroizing<Vec<u8>>, WireError> {
    let mut w = Writer::with_capacity(engines.iter().map(|(_, b)| b.len() + 40).sum::<usize>() + 8);
    w.u16(VERSION).u32(u32::try_from(engines.len()).map_err(|_| WireError::InvalidValue)?);
    for (peer, bytes) in engines {
        w.fixed(peer);
        w.vec(Prefix::U32, bytes)?;
    }
    Ok(Zeroizing::new(w.into_bytes()))
}

/// Strict: an unknown version, a trailing byte or a repeated device fails the whole file.
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<Saved>, WireError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut r = Reader::new(bytes);
    if r.u16()? != VERSION {
        return Err(WireError::InvalidValue);
    }
    let n = r.u32()? as usize;
    if n > MAX_PEERS {
        return Err(WireError::InvalidValue);
    }
    let mut out: Vec<Saved> = Vec::with_capacity(n);
    for _ in 0..n {
        let peer = r.fixed::<32>()?;
        if out.iter().any(|(p, _)| *p == peer) {
            return Err(WireError::InvalidValue);
        }
        out.push((peer, Zeroizing::new(r.vec(Prefix::U32, 0, u32::MAX as usize)?.to_vec())));
    }
    r.finish()?;
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_strict() {
        let list = vec![([1u8; 32], Zeroizing::new(b"one".to_vec())), ([2u8; 32], Zeroizing::new(Vec::new()))];
        let b = encode(&list).unwrap();
        let back = decode(&b).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!((back[0].0, back[0].1.as_slice()), ([1u8; 32], &b"one"[..]));
        assert!(decode(&[]).unwrap().is_empty());
        let mut trailing = b.to_vec();
        trailing.push(0);
        assert!(decode(&trailing).is_err());
        let twice = encode(&[list[0].clone(), list[0].clone()]).unwrap();
        assert!(decode(&twice).is_err());
        let mut v2 = b.to_vec();
        v2[1] = 2;
        assert!(decode(&v2).is_err());
    }
}
