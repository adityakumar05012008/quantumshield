//! Strict binary encoding in the style of the TLS presentation language (RFC 8446 §3), as
//! required by QS-DOC-03 §0:
//!
//! * integers are big-endian; `opaque x<a..b>` vectors carry a length prefix just wide enough
//!   for `b` (1, 2, 3 or 4 bytes);
//! * decoders check every length against its declared bounds **before** reading or allocating,
//!   and [`Reader::finish`] rejects trailing bytes;
//! * nothing here panics on any input (property-tested and fuzzed).
//!
//! Hand-written and dependency-free so the whole parser can be audited in one sitting
//! (ADR-0002).

#![forbid(unsafe_code)]

use core::fmt;

/// Encoding/decoding errors. Callers map all of these to a generic protocol `decode_error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Input ended before the structure did.
    Truncated,
    /// Bytes remained after a complete structure.
    TrailingBytes,
    /// A vector length was outside its declared bounds.
    LengthOutOfRange,
    /// A value was not one of the permitted values (enum, flag, fixed field).
    InvalidValue,
    /// A value is too long to encode with its length prefix.
    TooLong,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated input",
            Self::TrailingBytes => "trailing bytes",
            Self::LengthOutOfRange => "length out of range",
            Self::InvalidValue => "invalid value",
            Self::TooLong => "value too long to encode",
        })
    }
}

impl std::error::Error for WireError {}

/// Result alias.
pub type Result<T> = core::result::Result<T, WireError>;

/// Width of a vector length prefix in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prefix {
    /// `<..2^8-1>`
    U8,
    /// `<..2^16-1>`
    U16,
    /// `<..2^24-1>`
    U24,
    /// `<..2^32-1>`
    U32,
}

impl Prefix {
    fn max(self) -> usize {
        match self {
            Self::U8 => 0xFF,
            Self::U16 => 0xFFFF,
            Self::U24 => 0xFF_FFFF,
            Self::U32 => 0xFFFF_FFFF,
        }
    }
}

/// Appends encoded values to a buffer.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty writer with reserved capacity.
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        Self { buf: Vec::with_capacity(n) }
    }

    /// Bytes written so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether nothing has been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consumes the writer.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// `uint8`.
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    /// `uint16`.
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// `uint24`.
    ///
    /// # Errors
    /// [`WireError::TooLong`] if `v` ≥ 2²⁴.
    pub fn u24(&mut self, v: u32) -> Result<&mut Self> {
        if v > 0xFF_FFFF {
            return Err(WireError::TooLong);
        }
        self.buf.extend_from_slice(&v.to_be_bytes()[1..]);
        Ok(self)
    }

    /// `uint32`.
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// `uint64`.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// A fixed-length field (`opaque x[N]`); no prefix.
    pub fn fixed(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    fn put_len(&mut self, prefix: Prefix, len: usize) -> Result<()> {
        if len > prefix.max() {
            return Err(WireError::TooLong);
        }
        let be = (len as u64).to_be_bytes();
        let width = match prefix {
            Prefix::U8 => 1,
            Prefix::U16 => 2,
            Prefix::U24 => 3,
            Prefix::U32 => 4,
        };
        self.buf.extend_from_slice(&be[8 - width..]);
        Ok(())
    }

    /// A variable-length vector with the given prefix width.
    ///
    /// # Errors
    /// [`WireError::TooLong`] if `bytes` does not fit the prefix.
    pub fn vec(&mut self, prefix: Prefix, bytes: &[u8]) -> Result<&mut Self> {
        self.put_len(prefix, bytes.len())?;
        self.buf.extend_from_slice(bytes);
        Ok(self)
    }

    /// A vector whose contents are produced by `f` (for nested structures).
    ///
    /// # Errors
    /// [`WireError::TooLong`] if the produced contents do not fit the prefix, or any error
    /// returned by `f`.
    pub fn nested(&mut self, prefix: Prefix, f: impl FnOnce(&mut Writer) -> Result<()>) -> Result<&mut Self> {
        let mut inner = Writer::new();
        f(&mut inner)?;
        self.vec(prefix, &inner.buf)
    }
}

/// Reads encoded values from a borrowed buffer, front to back.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `data`.
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Bytes not yet consumed.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.data.len()
    }

    /// The bytes not yet consumed, without consuming them (to keep the exact encoding of a
    /// value that is about to be decoded, for example a signed structure).
    #[must_use]
    pub fn peek_rest(&self) -> &'a [u8] {
        self.data
    }

    /// Whether all input has been consumed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Succeeds only if all input has been consumed.
    ///
    /// # Errors
    /// [`WireError::TrailingBytes`] otherwise.
    pub fn finish(&self) -> Result<()> {
        if self.data.is_empty() { Ok(()) } else { Err(WireError::TrailingBytes) }
    }

    /// Takes exactly `n` bytes.
    ///
    /// # Errors
    /// [`WireError::Truncated`] if fewer remain.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.data.len() {
            return Err(WireError::Truncated);
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }

    /// A fixed-length field.
    ///
    /// # Errors
    /// [`WireError::Truncated`] if fewer than `N` bytes remain.
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    /// `uint8`.
    ///
    /// # Errors
    /// [`WireError::Truncated`].
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.fixed::<1>()?[0])
    }

    /// `uint16`.
    ///
    /// # Errors
    /// [`WireError::Truncated`].
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.fixed()?))
    }

    /// `uint24`.
    ///
    /// # Errors
    /// [`WireError::Truncated`].
    pub fn u24(&mut self) -> Result<u32> {
        let b: [u8; 3] = self.fixed()?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }

    /// `uint32`.
    ///
    /// # Errors
    /// [`WireError::Truncated`].
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }

    /// `uint64`.
    ///
    /// # Errors
    /// [`WireError::Truncated`].
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }

    fn len(&mut self, prefix: Prefix) -> Result<usize> {
        let n = match prefix {
            Prefix::U8 => u64::from(self.u8()?),
            Prefix::U16 => u64::from(self.u16()?),
            Prefix::U24 => u64::from(self.u24()?),
            Prefix::U32 => u64::from(self.u32()?),
        };
        usize::try_from(n).map_err(|_| WireError::LengthOutOfRange)
    }

    /// A variable-length vector `<min..max>`. The length is checked against the bounds before
    /// any bytes are taken.
    ///
    /// # Errors
    /// [`WireError::LengthOutOfRange`] if outside `min..=max`; [`WireError::Truncated`] if the
    /// declared length exceeds the remaining input.
    pub fn vec(&mut self, prefix: Prefix, min: usize, max: usize) -> Result<&'a [u8]> {
        let n = self.len(prefix)?;
        if n < min || n > max || n > prefix.max() {
            return Err(WireError::LengthOutOfRange);
        }
        self.bytes(n)
    }

    /// A variable-length vector `<min..max>` whose length must also be exactly `exact` (used
    /// for keys and ciphertexts whose size is fixed by the negotiated suite).
    ///
    /// # Errors
    /// As [`Reader::vec`], plus [`WireError::LengthOutOfRange`] if the length is not `exact`.
    pub fn vec_exact(&mut self, prefix: Prefix, exact: usize) -> Result<&'a [u8]> {
        self.vec(prefix, exact, exact)
    }

    /// A nested structure inside a `<min..max>` vector, returned as its own reader.
    /// The caller must call [`Reader::finish`] on it.
    ///
    /// # Errors
    /// As [`Reader::vec`].
    pub fn nested(&mut self, prefix: Prefix, min: usize, max: usize) -> Result<Reader<'a>> {
        Ok(Reader::new(self.vec(prefix, min, max)?))
    }
}

/// A type with a canonical encoding.
pub trait Encode {
    /// Appends the encoding.
    ///
    /// # Errors
    /// [`WireError::TooLong`] if a field exceeds its encodable length.
    fn encode(&self, w: &mut Writer) -> Result<()>;

    /// The encoding as a fresh buffer.
    ///
    /// # Errors
    /// As [`Encode::encode`].
    fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        self.encode(&mut w)?;
        Ok(w.into_bytes())
    }
}

/// A type that can be decoded strictly.
pub trait Decode<'a>: Sized {
    /// Decodes one value from the front of `r`.
    ///
    /// # Errors
    /// Any [`WireError`].
    fn decode(r: &mut Reader<'a>) -> Result<Self>;

    /// Decodes exactly one value occupying all of `bytes`.
    ///
    /// # Errors
    /// Any [`WireError`], including [`WireError::TrailingBytes`].
    fn from_bytes(bytes: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let v = Self::decode(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn integers_are_big_endian() {
        let mut w = Writer::new();
        w.u8(1).u16(0x0203).u32(0x0405_0607).u64(0x0809_0A0B_0C0D_0E0F);
        w.u24(0x10_1112).unwrap();
        assert_eq!(w.into_bytes(), (1u8..=0x12).collect::<Vec<_>>());
    }

    #[test]
    fn vectors_roundtrip_and_check_bounds() {
        let mut w = Writer::new();
        w.vec(Prefix::U8, b"ab").unwrap().vec(Prefix::U16, b"").unwrap().vec(Prefix::U24, b"xyz").unwrap();
        let bytes = w.into_bytes();
        assert_eq!(bytes, [&[2u8][..], b"ab", &[0, 0], &[0, 0, 3], b"xyz"].concat());
        let mut r = Reader::new(&bytes);
        assert_eq!(r.vec(Prefix::U8, 1, 2).unwrap(), b"ab");
        assert_eq!(r.vec(Prefix::U16, 0, 0).unwrap(), b"");
        assert_eq!(r.vec(Prefix::U24, 3, 3).unwrap(), b"xyz");
        r.finish().unwrap();

        assert_eq!(Reader::new(&[3, b'a', b'b', b'c']).vec(Prefix::U8, 0, 2), Err(WireError::LengthOutOfRange));
        assert_eq!(Reader::new(&[1, b'a']).vec(Prefix::U8, 2, 5), Err(WireError::LengthOutOfRange));
        assert_eq!(Reader::new(&[5, b'a']).vec(Prefix::U8, 0, 9), Err(WireError::Truncated));
        assert_eq!(Writer::new().vec(Prefix::U8, &[0; 256]).err(), Some(WireError::TooLong));
        assert_eq!(Writer::new().u24(1 << 24).err(), Some(WireError::TooLong));
    }

    #[test]
    fn huge_declared_length_is_rejected_without_allocation() {
        // A 4 GiB declared length on a 5-byte input must fail fast.
        assert_eq!(
            Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0]).vec(Prefix::U32, 0, 1 << 22),
            Err(WireError::LengthOutOfRange)
        );
        assert_eq!(
            Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0]).vec(Prefix::U32, 0, usize::MAX),
            Err(WireError::Truncated)
        );
    }

    #[test]
    fn trailing_bytes_rejected() {
        struct One(u8);
        impl<'a> Decode<'a> for One {
            fn decode(r: &mut Reader<'a>) -> Result<Self> {
                Ok(Self(r.u8()?))
            }
        }
        assert_eq!(One::from_bytes(&[7]).unwrap().0, 7);
        assert_eq!(One::from_bytes(&[7, 8]).err(), Some(WireError::TrailingBytes));
        assert_eq!(One::from_bytes(&[]).err(), Some(WireError::Truncated));
    }

    #[test]
    fn nested_roundtrip() {
        let mut w = Writer::new();
        w.nested(Prefix::U16, |inner| {
            inner.u8(1).vec(Prefix::U8, b"hi")?;
            Ok(())
        })
        .unwrap();
        let bytes = w.into_bytes();
        let mut r = Reader::new(&bytes);
        let mut inner = r.nested(Prefix::U16, 0, 100).unwrap();
        assert_eq!(inner.u8().unwrap(), 1);
        assert_eq!(inner.vec(Prefix::U8, 0, 2).unwrap(), b"hi");
        inner.finish().unwrap();
        r.finish().unwrap();
    }

    proptest! {
        /// No input makes the reader panic, whatever sequence of reads is attempted.
        #[test]
        fn reader_never_panics(data in proptest::collection::vec(any::<u8>(), 0..64), ops in proptest::collection::vec(0u8..8, 0..16)) {
            let mut r = Reader::new(&data);
            for op in ops {
                let _ = match op {
                    0 => r.u8().map(|_| ()),
                    1 => r.u16().map(|_| ()),
                    2 => r.u24().map(|_| ()),
                    3 => r.u64().map(|_| ()),
                    4 => r.vec(Prefix::U8, 0, 255).map(|_| ()),
                    5 => r.vec(Prefix::U16, 1, 10).map(|_| ()),
                    6 => r.vec(Prefix::U32, 0, 1 << 30).map(|_| ()),
                    _ => r.nested(Prefix::U24, 0, 1000).map(|_| ()),
                };
            }
        }

        #[test]
        fn vec_roundtrip(a in proptest::collection::vec(any::<u8>(), 0..300), b in proptest::collection::vec(any::<u8>(), 0..255)) {
            let mut w = Writer::new();
            w.vec(Prefix::U16, &a).unwrap().vec(Prefix::U8, &b).unwrap();
            let bytes = w.into_bytes();
            let mut r = Reader::new(&bytes);
            prop_assert_eq!(r.vec(Prefix::U16, 0, 0xFFFF).unwrap(), &a[..]);
            prop_assert_eq!(r.vec(Prefix::U8, 0, 255).unwrap(), &b[..]);
            prop_assert!(r.finish().is_ok());
        }
    }
}
