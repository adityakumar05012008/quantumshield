//! SHA-384 (FIPS 180-4), the only hash used by QuantumShield (QS-DOC-03 §2.1).

use aws_lc_rs::digest;

/// Output length of SHA-384 in bytes.
pub const HASH_LEN: usize = 48;

/// A SHA-384 digest.
pub type Digest = [u8; HASH_LEN];

fn to_array(d: &digest::Digest) -> Digest {
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(d.as_ref());
    out
}

/// SHA-384 of `data`.
#[must_use]
pub fn sha384(data: &[u8]) -> Digest {
    to_array(&digest::digest(&digest::SHA384, data))
}

/// SHA-384 of the concatenation of `parts` (no separators are added).
#[must_use]
pub fn sha384_parts(parts: &[&[u8]]) -> Digest {
    let mut h = Sha384::new();
    for p in parts {
        h.update(p);
    }
    h.finish()
}

/// Incremental SHA-384. Cloning gives an independent copy of the state, which is how
/// handshake transcripts take snapshots ([`Sha384::snapshot`]).
#[derive(Clone)]
pub struct Sha384(digest::Context);

impl Default for Sha384 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha384 {
    /// A fresh SHA-384 state.
    #[must_use]
    pub fn new() -> Self {
        Self(digest::Context::new(&digest::SHA384))
    }

    /// Absorbs `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finishes and returns the digest.
    #[must_use]
    pub fn finish(self) -> Digest {
        to_array(&self.0.finish())
    }

    /// Digest of everything absorbed so far, leaving `self` usable.
    #[must_use]
    pub fn snapshot(&self) -> Digest {
        self.clone().finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha384_abc_fips180_example() {
        assert_eq!(
            hex::encode(sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn incremental_and_snapshot_match_one_shot() {
        let mut h = Sha384::new();
        h.update(b"ab");
        let snap = h.snapshot();
        assert_eq!(snap, sha384(b"ab"));
        h.update(b"c");
        assert_eq!(h.finish(), sha384(b"abc"));
        assert_eq!(sha384_parts(&[b"a", b"", b"bc"]), sha384(b"abc"));
    }
}
