//! On-disk formats (QS-DOC-03 §4.4, §13.3) and private, atomic file writes.
//!
//! ```text
//! kwk.header (plaintext; its exact bytes are AAD of every KWK-wrapped file)
//! struct {
//!     uint16 version = 1;
//!     uint8  source;                       // 1 = os_keystore, 2 = passphrase
//!     select (source) {
//!         case os_keystore: opaque account<1..64>;
//!         case passphrase:  opaque salt[16]; uint32 m_kib; uint32 t; uint32 p;
//!     };
//! } KwkHeader;
//!
//! identity.key, dsk.key
//! struct {
//!     uint16 version = 1;
//!     opaque device_id[32];
//!     opaque sealed<28..2^16-1>;           // StorageKey(KWK): nonce ‖ ciphertext ‖ tag
//! } WrappedFile;
//! AAD = domain ‖ 0x00 ‖ device_id ‖ kwk.header    (domain = "qs1 identity file" | "qs1 dsk file")
//! ```

use crate::{
    IdentityError,
    kwk::{KdfParams, SALT_LEN},
};
use qs_proto::identity::DeviceId;
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const FORMAT_VERSION: u16 = 1;

/// Where the KWK comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KwkHeader {
    /// The KWK is stored in the OS keystore under this account name.
    OsKeystore {
        /// Random per-installation account name.
        account: String,
    },
    /// The KWK is derived from a passphrase.
    Passphrase {
        /// Random Argon2id salt.
        salt: [u8; SALT_LEN],
        /// Argon2id parameters.
        params: KdfParams,
    },
}

impl Encode for KwkHeader {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u16(FORMAT_VERSION);
        match self {
            Self::OsKeystore { account } => {
                w.u8(1).vec(Prefix::U8, account.as_bytes())?;
            }
            Self::Passphrase { salt, params } => {
                w.u8(2).fixed(salt).u32(params.m_kib).u32(params.t).u32(params.p);
            }
        }
        Ok(())
    }
}

impl<'a> Decode<'a> for KwkHeader {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        if r.u16()? != FORMAT_VERSION {
            return Err(WireError::InvalidValue);
        }
        match r.u8()? {
            1 => {
                let account = core::str::from_utf8(r.vec(Prefix::U8, 1, 64)?).map_err(|_| WireError::InvalidValue)?;
                Ok(Self::OsKeystore { account: account.to_owned() })
            }
            2 => Ok(Self::Passphrase {
                salt: r.fixed()?,
                params: KdfParams { m_kib: r.u32()?, t: r.u32()?, p: r.u32()? },
            }),
            _ => Err(WireError::InvalidValue),
        }
    }
}

/// A file sealed under the KWK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedFile {
    /// The installation's device ID (also bound into the AAD).
    pub device_id: DeviceId,
    /// `nonce ‖ ciphertext ‖ tag`.
    pub sealed: Vec<u8>,
}

impl Encode for WrappedFile {
    fn encode(&self, w: &mut Writer) -> qs_wire::Result<()> {
        w.u16(FORMAT_VERSION).fixed(&self.device_id).vec(Prefix::U16, &self.sealed)?;
        Ok(())
    }
}

impl<'a> Decode<'a> for WrappedFile {
    fn decode(r: &mut Reader<'a>) -> qs_wire::Result<Self> {
        if r.u16()? != FORMAT_VERSION {
            return Err(WireError::InvalidValue);
        }
        Ok(Self { device_id: r.fixed()?, sealed: r.vec(Prefix::U16, 28, 0xFFFF)?.to_vec() })
    }
}

/// AAD for a KWK-wrapped file.
#[must_use]
pub fn wrapped_aad(domain: &str, device_id: &DeviceId, header_bytes: &[u8]) -> Vec<u8> {
    [domain.as_bytes(), &[0x00], device_id, header_bytes].concat()
}

/// File names inside an installation directory.
pub(crate) struct Paths {
    pub header: PathBuf,
    pub identity: PathBuf,
    pub dsk: PathBuf,
    pub trust: PathBuf,
    pub history: PathBuf,
    pub pending: PathBuf,
    pub network: PathBuf,
}

impl Paths {
    pub(crate) fn new(dir: &Path) -> Self {
        Self {
            header: dir.join("kwk.header"),
            identity: dir.join("identity.key"),
            dsk: dir.join("dsk.key"),
            trust: dir.join("trust.db"),
            history: dir.join("history.db"),
            pending: dir.join("pending.db"),
            network: dir.join("network.db"),
        }
    }
}

/// Creates the directory, readable only by the owner on Unix, and makes an existing one private
/// too (another program, or an older version, may have created it with the default permissions).
pub(crate) fn create_private_dir(dir: &Path) -> Result<(), IdentityError> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)?;
    make_dir_private(dir);
    Ok(())
}

/// Sets the directory to owner-only (0700) on Unix. Best effort: the files inside are owner-only
/// already, so a folder on a disk without Unix permissions still works; it only lists names.
/// On Windows the folder inherits the per-user profile directory's ACL.
pub(crate) fn make_dir_private(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::metadata(dir)
            && m.is_dir()
            && m.permissions().mode() & 0o077 != 0
        {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Writes `bytes` to `path` atomically (temporary file, fsync, rename), readable only by the
/// owner on Unix. On Windows the file inherits the per-user profile directory's ACL.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), IdentityError> {
    let tmp = path.with_extension("partial");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Largest file this crate reads (the trust store holds at most a few thousand records).
const MAX_FILE: u64 = 64 << 20;

/// Reads a file, refusing anything implausibly large before allocating.
pub(crate) fn read_bounded(path: &Path) -> Result<Vec<u8>, IdentityError> {
    if fs::metadata(path)?.len() > MAX_FILE {
        return Err(IdentityError::Corrupt);
    }
    Ok(fs::read(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_and_strictness() {
        for h in [
            KwkHeader::OsKeystore { account: "qs1-kwk-0011".into() },
            KwkHeader::Passphrase { salt: [9; SALT_LEN], params: KdfParams::DEFAULT },
        ] {
            let b = h.to_bytes().unwrap();
            assert_eq!(KwkHeader::from_bytes(&b).unwrap(), h);
            for n in 0..b.len() {
                assert!(KwkHeader::from_bytes(&b[..n]).is_err());
            }
            assert!(KwkHeader::from_bytes(&[b.clone(), vec![0]].concat()).is_err());
        }
        assert!(KwkHeader::from_bytes(&[0, 1, 3]).is_err());
        assert!(KwkHeader::from_bytes(&[0, 2, 1, 0]).is_err());
    }

    #[test]
    fn wrapped_file_roundtrip() {
        let w = WrappedFile { device_id: [3; 32], sealed: vec![1; 60] };
        assert_eq!(WrappedFile::from_bytes(&w.to_bytes().unwrap()).unwrap(), w);
        let short = WrappedFile { device_id: [3; 32], sealed: vec![1; 27] };
        assert!(WrappedFile::from_bytes(&short.to_bytes().unwrap()).is_err());
    }
}
