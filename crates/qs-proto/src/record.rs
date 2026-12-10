//! The QSH record layer (QS-DOC-03 §8.2): framing, inner content types, Padmé padding and
//! per-secret usage accounting. Nonces are owned by the underlying `qs_crypto` chains.
//!
//! ```text
//! struct { uint8 record_version = 0x01; uint32 length; opaque encrypted_record[length]; } QsRecord;
//! struct { opaque content[..]; uint8 content_type; uint8 zeros[padding]; } QsInnerPlaintext;
//! AAD = record_version ‖ u32(length)
//! ```

use crate::error::{ProtocolError, Reason};
use qs_crypto::{
    aead::{OpeningChain, SealingChain, TAG_LEN, next_traffic_secret},
    kdf::Secret48,
};

/// `QsRecord.record_version`.
pub const RECORD_VERSION: u8 = 0x01;
/// Record header length (version + u32 length).
pub const HEADER_LEN: usize = 5;
/// Largest record content (the payload before content type and padding).
pub const MAX_CONTENT: usize = 1 << 22;
/// Largest `QsRecord.length` (ciphertext including tag): 2^22 + 2^13.
pub const MAX_CIPHERTEXT: usize = (1 << 22) + (1 << 13);
/// Largest inner plaintext. Padmé padding is capped here so no padded record exceeds
/// [`MAX_CIPHERTEXT`] (a content of exactly 2^22 bytes would otherwise pad past it).
const MAX_INNER: usize = MAX_CIPHERTEXT - TAG_LEN;

/// Inner content types (QS-DOC-03 §8.2). `Handshake` (4) carries the encrypted QSH handshake
/// messages, one complete message per record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    /// 1: control message (`u16 msg_type ‖ body`), control stream only.
    Control,
    /// 2: file chunk, bulk stream only.
    Chunk,
    /// 3: Merkle leaf hashes, bulk stream only.
    LeafHashes,
    /// 4: encrypted handshake message, handshake phase only.
    Handshake,
    /// 16: KeyUpdate, last record under the old secret.
    KeyUpdate,
    /// 17: close, last record on the chain.
    Close,
}

impl ContentType {
    fn code(self) -> u8 {
        match self {
            Self::Control => 1,
            Self::Chunk => 2,
            Self::LeafHashes => 3,
            Self::Handshake => 4,
            Self::KeyUpdate => 16,
            Self::Close => 17,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Self::Control),
            2 => Some(Self::Chunk),
            3 => Some(Self::LeafHashes),
            4 => Some(Self::Handshake),
            16 => Some(Self::KeyUpdate),
            17 => Some(Self::Close),
            _ => None,
        }
    }
}

/// Padmé (Nikitin et al., PETS 2019): rounds `len` up so that at most O(log log len) bits of the
/// length remain, with at most about 12% overhead.
#[must_use]
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = 63 - len.leading_zeros(); // floor(log2 len)
    let s = 32 - e.leading_zeros(); // floor(log2 e) + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    (len + mask) & !mask
}

/// Per-secret usage limits (QS-DOC-03 §8.3). The defaults are the specification values;
/// tests use smaller ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Sender switches secret (KeyUpdate) after this many records.
    pub send_records: u64,
    /// Sender switches secret after this many plaintext bytes.
    pub send_bytes: u64,
    /// Receiver aborts if the peer exceeds this many records on one secret.
    pub recv_records: u64,
    /// Receiver aborts if the peer exceeds this many plaintext bytes on one secret.
    pub recv_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { send_records: 1 << 20, send_bytes: 1 << 34, recv_records: 1 << 24, recv_bytes: 1 << 36 }
    }
}

/// Total length of the record at the start of `buf` if it has fully arrived. The declared
/// length is checked before waiting for (or buffering) the body.
///
/// # Errors
/// [`Reason::RecordLength`] for a wrong version byte or an out-of-range length.
pub fn record_len(buf: &[u8]) -> Result<Option<usize>, ProtocolError> {
    let Some(header) = buf.get(..HEADER_LEN) else { return Ok(None) };
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let len = usize::try_from(len).map_err(|_| ProtocolError::record(Reason::RecordLength))?;
    if header[0] != RECORD_VERSION || !(TAG_LEN + 1..=MAX_CIPHERTEXT).contains(&len) {
        return Err(ProtocolError::record(Reason::RecordLength));
    }
    Ok((buf.len() >= HEADER_LEN + len).then_some(HEADER_LEN + len))
}

/// The sending side of one chain under its current secret.
pub(crate) struct RecordWriter {
    secret: Secret48,
    chain: SealingChain,
    bytes: u64,
}

impl RecordWriter {
    pub(crate) fn new(secret: Secret48) -> Result<Self, ProtocolError> {
        let chain = SealingChain::new(&secret)?;
        Ok(Self { secret, chain, bytes: 0 })
    }

    /// Seals one record. `pad` applies Padmé to the inner plaintext.
    pub(crate) fn seal(&mut self, ty: ContentType, content: &[u8], pad: bool) -> Result<Vec<u8>, ProtocolError> {
        if content.len() > MAX_CONTENT {
            return Err(ProtocolError::internal(Reason::Usage));
        }
        let inner_len = content.len() + 1;
        let padded =
            if pad { usize::try_from(padme(inner_len as u64)).unwrap_or(MAX_INNER).min(MAX_INNER) } else { inner_len };
        let ct_len = padded + TAG_LEN;
        let length = u32::try_from(ct_len).map_err(|_| ProtocolError::internal(Reason::Usage))?;
        let mut header = [0u8; HEADER_LEN];
        header[0] = RECORD_VERSION;
        header[1..].copy_from_slice(&length.to_be_bytes());

        let mut body = Vec::with_capacity(HEADER_LEN + ct_len);
        body.extend_from_slice(content);
        body.push(ty.code());
        body.resize(padded, 0);
        self.chain.seal(&header, &mut body)?;
        self.bytes += padded as u64;

        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub(crate) fn records(&self) -> u64 {
        self.chain.records()
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Symmetric ratchet: `S' = Expand-Label(S, "traffic upd")`. The old secret is zeroised.
    pub(crate) fn ratchet(&mut self) -> Result<(), ProtocolError> {
        *self = Self::new(next_traffic_secret(&self.secret)?)?;
        Ok(())
    }
}

/// The receiving side of one chain under its current secret.
pub(crate) struct RecordReader {
    secret: Secret48,
    chain: OpeningChain,
    bytes: u64,
}

impl RecordReader {
    pub(crate) fn new(secret: Secret48) -> Result<Self, ProtocolError> {
        let chain = OpeningChain::new(&secret)?;
        Ok(Self { secret, chain, bytes: 0 })
    }

    /// Opens one complete record frame (as delimited by [`record_len`]).
    pub(crate) fn open(&mut self, frame: &[u8], limits: &Limits) -> Result<(ContentType, Vec<u8>), ProtocolError> {
        let (header, ct) = frame.split_at_checked(HEADER_LEN).ok_or(ProtocolError::record(Reason::RecordLength))?;
        let mut buf = ct.to_vec();
        let inner = self.chain.open(header, &mut buf).map_err(|_| ProtocolError::record(Reason::RecordAuth))?;
        self.bytes += inner.len() as u64;
        if self.chain.records() > limits.recv_records || self.bytes > limits.recv_bytes {
            return Err(ProtocolError::policy(Reason::LimitExceeded));
        }
        let type_at = inner.iter().rposition(|b| *b != 0).ok_or(ProtocolError::record(Reason::BadContentType))?;
        let ty = ContentType::from_code(inner[type_at]).ok_or(ProtocolError::record(Reason::BadContentType))?;
        let content = inner[..type_at].to_vec();
        Ok((ty, content))
    }

    /// Symmetric ratchet, mirroring [`RecordWriter::ratchet`].
    pub(crate) fn ratchet(&mut self) -> Result<(), ProtocolError> {
        *self = Self::new(next_traffic_secret(&self.secret)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (RecordWriter, RecordReader) {
        let s = || Secret48::from_slice(&[3; 48]).unwrap();
        (RecordWriter::new(s()).unwrap(), RecordReader::new(s()).unwrap())
    }

    #[test]
    fn padme_known_values() {
        // Values from the Padmé paper's definition.
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
        assert_eq!(padme(9), 10);
        assert_eq!(padme(100), 104);
        assert_eq!(padme(1000), 1024);
        assert_eq!(padme(1 << 20), 1 << 20);
        for n in 2..20_000u64 {
            let p = padme(n);
            assert!(p >= n && (p - n) * 100 <= n * 12 + 100, "n={n} p={p}");
        }
    }

    #[test]
    fn roundtrip_with_and_without_padding() {
        let (mut w, mut r) = pair();
        let lim = Limits::default();
        for (content, pad) in [(&b""[..], false), (b"hello", true), (&[0u8; 1000][..], true), (&[0u8; 3][..], false)] {
            let rec = w.seal(ContentType::Control, content, pad).unwrap();
            assert_eq!(record_len(&rec).unwrap(), Some(rec.len()));
            let (ty, got) = r.open(&rec, &lim).unwrap();
            assert_eq!(ty, ContentType::Control);
            assert_eq!(got, content, "trailing zero content bytes must survive padding removal");
        }
    }

    #[test]
    fn padded_lengths_hide_exact_size() {
        let (mut w, _) = pair();
        let a = w.seal(ContentType::Control, &[1; 1000], true).unwrap();
        let b = w.seal(ContentType::Control, &[1; 1010], true).unwrap();
        assert_eq!(a.len(), b.len());
    }

    #[test]
    fn largest_content_fits_with_capped_padding() {
        let (mut w, mut r) = pair();
        let big = vec![0xAB; MAX_CONTENT];
        let rec = w.seal(ContentType::Chunk, &big, true).unwrap();
        assert!(rec.len() - HEADER_LEN <= MAX_CIPHERTEXT);
        assert_eq!(r.open(&rec, &Limits::default()).unwrap().1, big);
        assert!(w.seal(ContentType::Chunk, &vec![0; MAX_CONTENT + 1], false).is_err());
    }

    #[test]
    fn header_checks_before_buffering() {
        assert_eq!(record_len(&[1, 0, 0]).unwrap(), None);
        assert!(record_len(&[2, 0, 0, 0, 20]).is_err(), "wrong version");
        assert!(record_len(&[1, 0, 0, 0, 16]).is_err(), "shorter than tag + type");
        assert!(record_len(&[1, 0xFF, 0xFF, 0xFF, 0xFF]).is_err(), "4 GiB declared");
        assert_eq!(record_len(&[1, 0, 0, 0, 17]).unwrap(), None);
    }

    #[test]
    fn header_is_authenticated() {
        let (mut w, mut r) = pair();
        let mut rec = w.seal(ContentType::Control, b"x", false).unwrap();
        rec[0] = 2; // tampered version: AAD differs
        assert_eq!(r.open(&rec, &Limits::default()).err(), Some(ProtocolError::record(Reason::RecordAuth)));
    }

    #[test]
    fn receive_limits_enforced() {
        let (mut w, mut r) = pair();
        let lim = Limits { recv_records: 2, ..Limits::default() };
        for _ in 0..2 {
            r.open(&w.seal(ContentType::Control, b"x", false).unwrap(), &lim).unwrap();
        }
        let third = w.seal(ContentType::Control, b"x", false).unwrap();
        assert_eq!(r.open(&third, &lim).err(), Some(ProtocolError::policy(Reason::LimitExceeded)));
    }

    #[test]
    fn ratchet_in_lockstep() {
        let (mut w, mut r) = pair();
        w.ratchet().unwrap();
        let rec = w.seal(ContentType::Control, b"after", false).unwrap();
        assert!(
            RecordReader::new(Secret48::from_slice(&[3; 48]).unwrap()).unwrap().open(&rec, &Limits::default()).is_err()
        );
        r.ratchet().unwrap();
        assert_eq!(r.open(&rec, &Limits::default()).unwrap().1, b"after");
    }

    #[test]
    fn all_zero_inner_plaintext_rejected() {
        // A record whose inner plaintext has no non-zero byte has no content type.
        let s = Secret48::from_slice(&[3; 48]).unwrap();
        let mut chain = SealingChain::new(&s).unwrap();
        let header = [1, 0, 0, 0, 20];
        let mut body = vec![0u8; 4];
        chain.seal(&header, &mut body).unwrap();
        let frame = [&header[..], &body].concat();
        let mut r = RecordReader::new(s).unwrap();
        assert_eq!(r.open(&frame, &Limits::default()).err(), Some(ProtocolError::record(Reason::BadContentType)));
    }
}
