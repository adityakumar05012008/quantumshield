//! QSH handshake messages (QS-DOC-03 §7.2) and the session-owned control messages
//! (KeyUpdate §8.3, RekeyInit/RekeyResp §9, Close §8.4).
//!
//! Decoders are strict: exact lengths, known enum values, no trailing bytes. Suite-dependent
//! lengths (ML-KEM key and ciphertext, X25519 presence) are checked by [`check_key_share`]
//! as soon as the suite is known.

use crate::{identity::IdentityDocument, suite::Suite};
use qs_crypto::{hash::HASH_LEN, kex::X25519_LEN};
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};

/// Protocol version QS1.
pub const PROTOCOL_VERSION: u16 = 0x0001;
/// Largest handshake message body accepted (the largest real one is ≈ 4.7 KB).
pub const MAX_HANDSHAKE_BODY: usize = 1 << 16;

/// Handshake message types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeType {
    /// 1
    ClientHello,
    /// 2
    ServerHello,
    /// 3
    Identity,
    /// 4
    IdentityVerify,
    /// 5
    Finished,
    /// 6
    PairProof,
}

impl HandshakeType {
    /// Wire code.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::ClientHello => 1,
            Self::ServerHello => 2,
            Self::Identity => 3,
            Self::IdentityVerify => 4,
            Self::Finished => 5,
            Self::PairProof => 6,
        }
    }

    /// Parses a wire code.
    #[must_use]
    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Self::ClientHello),
            2 => Some(Self::ServerHello),
            3 => Some(Self::Identity),
            4 => Some(Self::IdentityVerify),
            5 => Some(Self::Finished),
            6 => Some(Self::PairProof),
            _ => None,
        }
    }
}

/// Handshake mode (QS-DOC-03 §7.2, §7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeMode {
    /// 0: a session between paired devices.
    Session,
    /// 1: pairing with an invitation (QR code or link).
    PairingInvite,
    /// 2: pairing by manual fingerprint comparison.
    PairingManual,
}

impl HandshakeMode {
    fn code(self) -> u8 {
        match self {
            Self::Session => 0,
            Self::PairingInvite => 1,
            Self::PairingManual => 2,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        match c {
            0 => Some(Self::Session),
            1 => Some(Self::PairingInvite),
            2 => Some(Self::PairingManual),
            _ => None,
        }
    }
}

/// `Handshake { HandshakeType msg_type; uint24 length; body }`: the transcript covers this
/// whole encoding.
///
/// # Errors
/// [`WireError::TooLong`] if the body exceeds [`MAX_HANDSHAKE_BODY`].
pub fn frame_handshake(ty: HandshakeType, body: &[u8]) -> Result<Vec<u8>, WireError> {
    if body.len() > MAX_HANDSHAKE_BODY {
        return Err(WireError::TooLong);
    }
    let mut w = Writer::with_capacity(4 + body.len());
    w.u8(ty.code());
    w.u24(u32::try_from(body.len()).map_err(|_| WireError::TooLong)?)?;
    w.fixed(body);
    Ok(w.into_bytes())
}

/// Length of the complete handshake frame at the start of `buf`, if all of it has arrived.
/// The declared length is checked against [`MAX_HANDSHAKE_BODY`] before waiting for more input.
///
/// # Errors
/// [`WireError::InvalidValue`] for an unknown type; [`WireError::LengthOutOfRange`] if too long.
pub fn handshake_frame_len(buf: &[u8]) -> Result<Option<usize>, WireError> {
    let Some(header) = buf.get(..4) else { return Ok(None) };
    HandshakeType::from_code(header[0]).ok_or(WireError::InvalidValue)?;
    let len = usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
    if len > MAX_HANDSHAKE_BODY {
        return Err(WireError::LengthOutOfRange);
    }
    Ok((buf.len() >= 4 + len).then_some(4 + len))
}

/// Splits one complete handshake frame into its type and body.
///
/// # Errors
/// [`WireError`] if the frame is malformed or has trailing bytes.
pub fn parse_handshake(frame: &[u8]) -> Result<(HandshakeType, &[u8]), WireError> {
    let mut r = Reader::new(frame);
    let ty = HandshakeType::from_code(r.u8()?).ok_or(WireError::InvalidValue)?;
    let len = usize::try_from(r.u24()?).map_err(|_| WireError::LengthOutOfRange)?;
    if len > MAX_HANDSHAKE_BODY {
        return Err(WireError::LengthOutOfRange);
    }
    let body = r.bytes(len)?;
    r.finish()?;
    Ok((ty, body))
}

/// `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// MUST be [`PROTOCOL_VERSION`] (checked by the responder, not the decoder, so it can log it).
    pub version: u16,
    /// Raw suite identifier (checked by the responder).
    pub suite: u16,
    /// 32 random bytes.
    pub random: [u8; 32],
    /// ML-KEM encapsulation key.
    pub mlkem_ek: Vec<u8>,
    /// X25519 public key: 32 bytes for suite 0x0101, else empty.
    pub x25519_pk: Vec<u8>,
    /// Handshake mode.
    pub mode: HandshakeMode,
    /// `invitation_id` for pairing_invite, else empty.
    pub pairing_ref: Vec<u8>,
}

impl Encode for ClientHello {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u16(self.version).u16(self.suite).fixed(&self.random);
        w.vec(Prefix::U16, &self.mlkem_ek)?.vec(Prefix::U8, &self.x25519_pk)?;
        w.u8(self.mode.code()).vec(Prefix::U8, &self.pairing_ref)?;
        Ok(())
    }
}

impl<'a> Decode<'a> for ClientHello {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        Ok(Self {
            version: r.u16()?,
            suite: r.u16()?,
            random: r.fixed()?,
            mlkem_ek: r.vec(Prefix::U16, 1, 0xFFFF)?.to_vec(),
            x25519_pk: r.vec(Prefix::U8, 0, X25519_LEN)?.to_vec(),
            mode: HandshakeMode::from_code(r.u8()?).ok_or(WireError::InvalidValue)?,
            pairing_ref: r.vec(Prefix::U8, 0, 16)?.to_vec(),
        })
    }
}

/// `ServerHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    /// MUST equal `ClientHello.version`.
    pub version: u16,
    /// MUST equal `ClientHello.suite`.
    pub suite: u16,
    /// 32 random bytes.
    pub random: [u8; 32],
    /// ML-KEM ciphertext.
    pub mlkem_ct: Vec<u8>,
    /// X25519 public key: 32 bytes for suite 0x0101, else empty.
    pub x25519_pk: Vec<u8>,
}

impl Encode for ServerHello {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u16(self.version).u16(self.suite).fixed(&self.random);
        w.vec(Prefix::U16, &self.mlkem_ct)?.vec(Prefix::U8, &self.x25519_pk)?;
        Ok(())
    }
}

impl<'a> Decode<'a> for ServerHello {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        Ok(Self {
            version: r.u16()?,
            suite: r.u16()?,
            random: r.fixed()?,
            mlkem_ct: r.vec(Prefix::U16, 1, 0xFFFF)?.to_vec(),
            x25519_pk: r.vec(Prefix::U8, 0, X25519_LEN)?.to_vec(),
        })
    }
}

/// Checks the suite-dependent sizes of a key share: the ML-KEM field must have exactly
/// `mlkem_len` bytes, and X25519 must be present (32 bytes) iff the suite is hybrid.
#[must_use]
pub fn check_key_share(suite: Suite, mlkem: &[u8], mlkem_len: usize, x25519: &[u8]) -> bool {
    let x_ok = if suite.kex().uses_x25519() { x25519.len() == X25519_LEN } else { x25519.is_empty() };
    mlkem.len() == mlkem_len && x_ok
}

/// `Identity { IdentityDocument doc; }`.
pub type Identity = IdentityDocument;

/// `IdentityVerify { opaque signature<1..2^16-1>; }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityVerify {
    /// ML-DSA signature over `SigInput("hs responder"/"hs initiator", TH)`.
    pub signature: Vec<u8>,
}

impl Encode for IdentityVerify {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.vec(Prefix::U16, &self.signature)?;
        Ok(())
    }
}

impl<'a> Decode<'a> for IdentityVerify {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        Ok(Self { signature: r.vec(Prefix::U16, 1, 0xFFFF)?.to_vec() })
    }
}

/// `Finished { opaque verify_data[48]; }` and `PairProof { opaque proof[48]; }` share this shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mac48(pub [u8; HASH_LEN]);

impl Encode for Mac48 {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.fixed(&self.0);
        Ok(())
    }
}

impl<'a> Decode<'a> for Mac48 {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        Ok(Self(r.fixed()?))
    }
}

/// `KeyUpdate { uint8 kind; uint32 rekey_epoch; }` (QS-DOC-03 §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUpdate {
    /// What the next records on this chain are protected with.
    pub kind: KeyUpdateKind,
    /// The rekey epoch the sender's chain is in (`Ratchet`) or moves to (`AdoptRekey`).
    pub rekey_epoch: u32,
}

/// `KeyUpdate.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUpdateKind {
    /// 0: symmetric ratchet, `S' = Expand-Label(S, "traffic upd")`.
    Ratchet,
    /// 1: adopt the secrets of a completed PQ rekey.
    AdoptRekey,
}

impl Encode for KeyUpdate {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u8(match self.kind {
            KeyUpdateKind::Ratchet => 0,
            KeyUpdateKind::AdoptRekey => 1,
        })
        .u32(self.rekey_epoch);
        Ok(())
    }
}

impl<'a> Decode<'a> for KeyUpdate {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        let kind = match r.u8()? {
            0 => KeyUpdateKind::Ratchet,
            1 => KeyUpdateKind::AdoptRekey,
            _ => return Err(WireError::InvalidValue),
        };
        Ok(Self { kind, rekey_epoch: r.u32()? })
    }
}

/// Control-message types owned by the session layer. Every control record's content is
/// `uint16 msg_type ‖ body`. Types below [`FIRST_APP_CONTROL_TYPE`] are reserved for QSH; the
/// rest are delivered to the application (their formats belong to the Network Protocol spec).
pub mod control_type {
    /// `RekeyInit` (§9).
    pub const REKEY_INIT: u16 = 0x0001;
    /// `RekeyResp` (§9).
    pub const REKEY_RESP: u16 = 0x0002;
    /// `Close { uint16 reason; }` (§8.4).
    pub const CLOSE: u16 = 0x0003;
}

/// First control type available to the application layer.
pub const FIRST_APP_CONTROL_TYPE: u16 = 0x0100;

/// `RekeyInit { uint32 rekey_epoch; opaque mlkem_ek<1..2^16-1>; opaque x25519_pk<0..32>; }` and
/// `RekeyResp` (same layout with the ML-KEM ciphertext). Sizes are checked with
/// [`check_key_share`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyShare {
    /// The epoch being established (`n + 1`).
    pub rekey_epoch: u32,
    /// ML-KEM encapsulation key (init) or ciphertext (resp).
    pub mlkem: Vec<u8>,
    /// X25519 public key (hybrid suite only).
    pub x25519_pk: Vec<u8>,
}

impl Encode for RekeyShare {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u32(self.rekey_epoch).vec(Prefix::U16, &self.mlkem)?.vec(Prefix::U8, &self.x25519_pk)?;
        Ok(())
    }
}

impl<'a> Decode<'a> for RekeyShare {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        Ok(Self {
            rekey_epoch: r.u32()?,
            mlkem: r.vec(Prefix::U16, 1, 0xFFFF)?.to_vec(),
            x25519_pk: r.vec(Prefix::U8, 0, X25519_LEN)?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ch() -> ClientHello {
        ClientHello {
            version: PROTOCOL_VERSION,
            suite: 0x0101,
            random: [7; 32],
            mlkem_ek: vec![1; 1184],
            x25519_pk: vec![2; 32],
            mode: HandshakeMode::PairingInvite,
            pairing_ref: vec![3; 16],
        }
    }

    #[test]
    fn client_hello_roundtrip_and_strictness() {
        let bytes = ch().to_bytes().unwrap();
        assert_eq!(ClientHello::from_bytes(&bytes).unwrap(), ch());
        for n in 0..bytes.len() {
            assert!(ClientHello::from_bytes(&bytes[..n]).is_err());
        }
        assert_eq!(ClientHello::from_bytes(&[bytes.clone(), vec![0]].concat()).err(), Some(WireError::TrailingBytes));
        // Unknown mode.
        let mut bad = bytes.clone();
        let mode_at = bytes.len() - 1 - 16 - 1;
        bad[mode_at] = 3;
        assert_eq!(ClientHello::from_bytes(&bad).err(), Some(WireError::InvalidValue));
        // Oversized X25519 field.
        let mut big = ch();
        big.x25519_pk = vec![0; 33];
        assert!(ClientHello::from_bytes(&big.to_bytes().unwrap()).is_err());
    }

    #[test]
    fn key_share_sizes() {
        assert!(check_key_share(Suite::Standard, &[0; 1184], 1184, &[0; 32]));
        assert!(!check_key_share(Suite::Standard, &[0; 1184], 1184, &[]));
        assert!(check_key_share(Suite::PqOnly, &[0; 1184], 1184, &[]));
        assert!(!check_key_share(Suite::PqOnly, &[0; 1184], 1184, &[0; 32]));
        assert!(!check_key_share(Suite::High, &[0; 1184], 1568, &[]));
    }

    #[test]
    fn handshake_framing() {
        let f = frame_handshake(HandshakeType::Finished, &[9; 48]).unwrap();
        assert_eq!(&f[..4], &[5, 0, 0, 48]);
        assert_eq!(handshake_frame_len(&f[..3]), Ok(None));
        assert_eq!(handshake_frame_len(&f[..51]), Ok(None));
        assert_eq!(handshake_frame_len(&f), Ok(Some(52)));
        assert_eq!(parse_handshake(&f).unwrap(), (HandshakeType::Finished, &[9u8; 48][..]));
        assert_eq!(handshake_frame_len(&[9, 0, 0, 0]), Err(WireError::InvalidValue));
        // A 16 MiB declared length is rejected from the 4-byte header alone.
        assert_eq!(handshake_frame_len(&[1, 0xFF, 0xFF, 0xFF]), Err(WireError::LengthOutOfRange));
    }

    #[test]
    fn key_update_strict() {
        let ku = KeyUpdate { kind: KeyUpdateKind::AdoptRekey, rekey_epoch: 7 };
        let b = ku.to_bytes().unwrap();
        assert_eq!(b, [1, 0, 0, 0, 7]);
        assert_eq!(KeyUpdate::from_bytes(&b).unwrap(), ku);
        assert!(KeyUpdate::from_bytes(&[2, 0, 0, 0, 7]).is_err());
        assert!(KeyUpdate::from_bytes(&[0, 0, 0, 7]).is_err());
    }

    proptest! {
        #[test]
        fn decoders_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = ClientHello::from_bytes(&data);
            let _ = ServerHello::from_bytes(&data);
            let _ = IdentityDocument::from_bytes(&data);
            let _ = IdentityVerify::from_bytes(&data);
            let _ = RekeyShare::from_bytes(&data);
            let _ = KeyUpdate::from_bytes(&data);
            let _ = handshake_frame_len(&data);
            let _ = parse_handshake(&data);
        }

        #[test]
        fn rekey_share_roundtrip(epoch in any::<u32>(), m in proptest::collection::vec(any::<u8>(), 1..2000), x in proptest::collection::vec(any::<u8>(), 0..=32)) {
            let s = RekeyShare { rekey_epoch: epoch, mlkem: m, x25519_pk: x };
            prop_assert_eq!(RekeyShare::from_bytes(&s.to_bytes().unwrap()).unwrap(), s);
        }
    }
}
