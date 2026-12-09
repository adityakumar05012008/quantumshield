//! Device identity: DeviceId, fingerprints and the IdentityDocument (QS-DOC-03 §4).

use crate::suite::Suite;
use qs_crypto::{
    CryptoError,
    hash::{Digest, sha384_parts},
    sig::{IdentityKeyPair, SigAlg},
};
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};

/// A 32-byte device identifier: a commitment to the identity public key.
pub type DeviceId = [u8; 32];

/// IdentityDocument version.
pub const IDENTITY_DOC_VERSION: u16 = 0x0001;
/// Maximum display-name length in bytes.
pub const MAX_DISPLAY_NAME: usize = 64;

fn id_hash(domain: &[u8], alg: SigAlg, public_key: &[u8]) -> Digest {
    sha384_parts(&[domain, &[0x00], &alg.id().to_be_bytes(), public_key])
}

/// `DeviceId = H("qs1 device id" ‖ 0x00 ‖ u16(sig_alg) ‖ ipk)[0..32]`.
#[must_use]
pub fn device_id(alg: SigAlg, public_key: &[u8]) -> DeviceId {
    let h = id_hash(b"qs1 device id", alg, public_key);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

/// `Fingerprint = H("qs1 fingerprint" ‖ 0x00 ‖ u16(sig_alg) ‖ ipk)` (48 bytes).
#[must_use]
pub fn fingerprint(alg: SigAlg, public_key: &[u8]) -> Digest {
    id_hash(b"qs1 fingerprint", alg, public_key)
}

/// Display form of a fingerprint (QS-DOC-03 §4.2): the first 40 bytes as 8 groups of 5 bytes,
/// each read as a big-endian u40 reduced mod 100000 and shown as 5 decimal digits.
/// That gives 40 digits (≈ 132.9 bits), for example `"01234 56789 …"`.
#[must_use]
pub fn fingerprint_display(fp: &Digest) -> String {
    let (groups, _) = fp[..40].as_chunks::<5>();
    let groups: Vec<String> = groups
        .iter()
        .map(|g| {
            let v = g.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            format!("{:05}", v % 100_000)
        })
        .collect();
    groups.join(" ")
}

/// Platform code in the IdentityDocument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// 1
    MacOs,
    /// 2
    Windows,
    /// 3
    Linux,
}

impl Platform {
    fn code(self) -> u8 {
        match self {
            Self::MacOs => 1,
            Self::Windows => 2,
            Self::Linux => 3,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Self::MacOs),
            2 => Some(Self::Windows),
            3 => Some(Self::Linux),
            _ => None,
        }
    }
}

/// A device's public identity (QS-DOC-03 §4.3). It carries no self-signature: it is always
/// authenticated by an enclosing signature (IdentityVerify, roster commit, rotation statement).
///
/// Construction and decoding both enforce `device_id == DeviceId(sig_alg, sig_pk)`, so a value of
/// this type is always internally consistent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityDocument {
    device_id: DeviceId,
    sig_alg: SigAlg,
    sig_pk: Vec<u8>,
    created_at: u64,
    display_name: String,
    platform: Platform,
    profile_suite: Suite,
    supported_suites: Vec<Suite>,
    doc_serial: u32,
}

/// Fields for building an [`IdentityDocument`].
#[derive(Debug, Clone)]
pub struct IdentityFields {
    /// Unix seconds.
    pub created_at: u64,
    /// UTF-8 display name, 1..=64 bytes, no control characters. Callers NFC-normalise it first.
    pub display_name: String,
    /// The device's platform.
    pub platform: Platform,
    /// The device's configured profile.
    pub profile_suite: Suite,
    /// Suites the device supports (must include `profile_suite`, no duplicates).
    pub supported_suites: Vec<Suite>,
    /// Increments on any change.
    pub doc_serial: u32,
}

fn valid_display_name(name: &str) -> bool {
    (1..=MAX_DISPLAY_NAME).contains(&name.len()) && !name.chars().any(char::is_control)
}

fn valid_suites(profile: Suite, supported: &[Suite]) -> bool {
    let unique = supported.iter().enumerate().all(|(i, s)| !supported[..i].contains(s));
    !supported.is_empty() && supported.len() <= 16 && unique && supported.contains(&profile)
}

impl IdentityDocument {
    /// Builds the document for a public key.
    ///
    /// # Errors
    /// [`WireError::InvalidValue`] if any field is out of range or inconsistent.
    pub fn new(sig_alg: SigAlg, sig_pk: &[u8], fields: IdentityFields) -> Result<Self, WireError> {
        if sig_pk.len() != sig_alg.public_key_len()
            || !valid_display_name(&fields.display_name)
            || !valid_suites(fields.profile_suite, &fields.supported_suites)
            || !fields.profile_suite.permits(sig_alg)
        {
            return Err(WireError::InvalidValue);
        }
        Ok(Self {
            device_id: device_id(sig_alg, sig_pk),
            sig_alg,
            sig_pk: sig_pk.to_vec(),
            created_at: fields.created_at,
            display_name: fields.display_name,
            platform: fields.platform,
            profile_suite: fields.profile_suite,
            supported_suites: fields.supported_suites,
            doc_serial: fields.doc_serial,
        })
    }

    /// The device ID.
    #[must_use]
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
    /// The identity signature algorithm.
    #[must_use]
    pub fn sig_alg(&self) -> SigAlg {
        self.sig_alg
    }
    /// The identity public key.
    #[must_use]
    pub fn sig_pk(&self) -> &[u8] {
        &self.sig_pk
    }
    /// Creation time (Unix seconds).
    #[must_use]
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    /// The display name. Untrusted text from the peer: render it as plain text only.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }
    /// The platform.
    #[must_use]
    pub fn platform(&self) -> Platform {
        self.platform
    }
    /// The configured profile.
    #[must_use]
    pub fn profile_suite(&self) -> Suite {
        self.profile_suite
    }
    /// The supported suites.
    #[must_use]
    pub fn supported_suites(&self) -> &[Suite] {
        &self.supported_suites
    }
    /// The document serial number.
    #[must_use]
    pub fn doc_serial(&self) -> u32 {
        self.doc_serial
    }
    /// The 48-byte fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Digest {
        fingerprint(self.sig_alg, &self.sig_pk)
    }
}

impl Encode for IdentityDocument {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u16(IDENTITY_DOC_VERSION).fixed(&self.device_id).u16(self.sig_alg.id());
        w.vec(Prefix::U16, &self.sig_pk)?;
        w.u64(self.created_at);
        w.vec(Prefix::U8, self.display_name.as_bytes())?;
        w.u8(self.platform.code()).u16(self.profile_suite.id());
        w.nested(Prefix::U8, |inner| {
            for s in &self.supported_suites {
                inner.u16(s.id());
            }
            Ok(())
        })?;
        w.u32(self.doc_serial);
        Ok(())
    }
}

impl<'a> Decode<'a> for IdentityDocument {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        if r.u16()? != IDENTITY_DOC_VERSION {
            return Err(WireError::InvalidValue);
        }
        let claimed_id: DeviceId = r.fixed()?;
        let sig_alg = SigAlg::from_id(r.u16()?).ok_or(WireError::InvalidValue)?;
        let sig_pk = r.vec_exact(Prefix::U16, sig_alg.public_key_len())?;
        let created_at = r.u64()?;
        let name = r.vec(Prefix::U8, 1, MAX_DISPLAY_NAME)?;
        let display_name = core::str::from_utf8(name).map_err(|_| WireError::InvalidValue)?.to_owned();
        let platform = Platform::from_code(r.u8()?).ok_or(WireError::InvalidValue)?;
        let profile_suite = Suite::from_id(r.u16()?).ok_or(WireError::InvalidValue)?;
        let mut list = r.nested(Prefix::U8, 2, 32)?;
        let mut supported_suites = Vec::new();
        while !list.is_empty() {
            supported_suites.push(Suite::from_id(list.u16()?).ok_or(WireError::InvalidValue)?);
        }
        let doc_serial = r.u32()?;
        let doc = Self::new(
            sig_alg,
            sig_pk,
            IdentityFields { created_at, display_name, platform, profile_suite, supported_suites, doc_serial },
        )?;
        // The document is a commitment: the claimed DeviceId must be the hash of the key.
        if doc.device_id != claimed_id {
            return Err(WireError::InvalidValue);
        }
        Ok(doc)
    }
}

/// This device's identity: the signing key and its public document.
pub struct LocalIdentity {
    keypair: IdentityKeyPair,
    doc: IdentityDocument,
}

impl LocalIdentity {
    /// Binds a key pair to a freshly built document.
    ///
    /// # Errors
    /// [`WireError::InvalidValue`] if the fields are invalid, for example a High profile with an
    /// ML-DSA-65 key.
    pub fn new(keypair: IdentityKeyPair, fields: IdentityFields) -> Result<Self, WireError> {
        let doc = IdentityDocument::new(keypair.alg(), keypair.public_key(), fields)?;
        Ok(Self { keypair, doc })
    }

    /// The public document.
    #[must_use]
    pub fn doc(&self) -> &IdentityDocument {
        &self.doc
    }

    /// Signs `SigInput(label, data)`.
    ///
    /// # Errors
    /// Any [`CryptoError`] from signing.
    pub fn sign(&self, label: &str, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.keypair.sign(label, data)
    }
}

/// A paired peer as stored in the local trust record (QS-DOC-03 §5.3), reduced to what the
/// handshake needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedPeer {
    /// The peer's device ID.
    pub device_id: DeviceId,
    /// The peer's identity algorithm.
    pub sig_alg: SigAlg,
    /// The peer's pinned identity public key.
    pub sig_pk: Vec<u8>,
    /// The suite pinned for this pair.
    pub pinned_suite: Suite,
    /// Revocation tombstone. Revoked peers are always rejected.
    pub revoked: bool,
}

impl TrustedPeer {
    /// Whether `doc` is exactly this trusted, non-revoked peer.
    #[must_use]
    pub fn matches(&self, doc: &IdentityDocument) -> bool {
        !self.revoked && doc.device_id == self.device_id && doc.sig_alg == self.sig_alg && doc.sig_pk == self.sig_pk
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fields(name: &str, profile: Suite) -> IdentityFields {
        IdentityFields {
            created_at: 1_765_000_000,
            display_name: name.to_owned(),
            platform: Platform::Linux,
            profile_suite: profile,
            supported_suites: Suite::ALL.to_vec(),
            doc_serial: 1,
        }
    }

    #[test]
    fn document_roundtrip_and_device_id_commitment() {
        let (kp, _) = IdentityKeyPair::generate(SigAlg::MlDsa65).unwrap();
        let me = LocalIdentity::new(kp, fields("Laptop", Suite::Standard)).unwrap();
        let bytes = me.doc().to_bytes().unwrap();
        let back = IdentityDocument::from_bytes(&bytes).unwrap();
        assert_eq!(&back, me.doc());
        assert_eq!(back.device_id(), &device_id(SigAlg::MlDsa65, me.doc().sig_pk()));

        // Claiming someone else's DeviceId (byte 2..34) is rejected.
        let mut forged = bytes.clone();
        forged[2] ^= 1;
        assert_eq!(IdentityDocument::from_bytes(&forged), Err(WireError::InvalidValue));
        // Trailing bytes are rejected.
        assert_eq!(IdentityDocument::from_bytes(&[bytes.clone(), vec![0]].concat()), Err(WireError::TrailingBytes));
        // Every truncation is rejected without panicking.
        for n in 0..bytes.len() {
            assert!(IdentityDocument::from_bytes(&bytes[..n]).is_err());
        }
    }

    #[test]
    fn rejects_invalid_fields() {
        let (kp65, _) = IdentityKeyPair::generate(SigAlg::MlDsa65).unwrap();
        let pk = kp65.public_key().to_vec();
        let ok = |f: IdentityFields| IdentityDocument::new(SigAlg::MlDsa65, &pk, f).is_ok();
        assert!(ok(fields("a", Suite::Standard)));
        assert!(!ok(fields("", Suite::Standard)));
        assert!(!ok(fields(&"x".repeat(65), Suite::Standard)));
        assert!(!ok(fields("bad\u{7}name", Suite::Standard)));
        assert!(!ok(fields("high", Suite::High)), "High profile needs ML-DSA-87");
        let mut dup = fields("a", Suite::Standard);
        dup.supported_suites = vec![Suite::Standard, Suite::Standard];
        assert!(!ok(dup));
        let mut missing = fields("a", Suite::PqOnly);
        missing.supported_suites = vec![Suite::Standard];
        assert!(!ok(missing));
        assert!(IdentityDocument::new(SigAlg::MlDsa87, &pk, fields("a", Suite::Standard)).is_err());
    }

    #[test]
    fn fingerprint_display_format() {
        let mut fp = [0u8; 48];
        fp[4] = 0x01; // first group = 1
        fp[5..10].copy_from_slice(&[0xFF; 5]); // 2^40 - 1 = 1099511627775 → 27775
        let s = fingerprint_display(&fp);
        assert_eq!(s.len(), 8 * 5 + 7);
        assert!(s.starts_with("00001 27775 00000"));
    }
}
