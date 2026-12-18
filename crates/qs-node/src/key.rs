//! The node's certificate and private key, kept in one file encrypted under a passphrase
//! (QS-DOC-05 §9.5). The certificate stays the same for as long as the node runs, because
//! devices pin its fingerprint.
//!
//! ```text
//! file   = "QSNODEK1" ‖ uint32 m_kib ‖ uint32 t ‖ uint32 p ‖ opaque salt[16] ‖ sealed
//! sealed = AES-256-GCM(KWK, random nonce, uint16 cert_len ‖ cert ‖ uint16 key_len ‖ key,
//!                      AAD = everything before sealed)
//! KWK    = Argon2id(passphrase, salt, m_kib, t, p), at least the floor of QS-DOC-03 §13.3
//! ```
//!
//! `cert` is the self-signed ECDSA P-256 certificate (DER) and `key` its PKCS#8 private key.
//! The private key is never written in the clear.

use core::fmt;
use std::io::Write;
use std::path::Path;

use qs_crypto::aead::StorageKey;
use qs_identity::kwk::{KdfParams, SALT_LEN, kwk_from_passphrase};
use qs_net::tls::{CertFingerprint, LocalCert};
use qs_wire::{Prefix, Reader, Writer};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"QSNODEK1";
const HEADER_LEN: usize = MAGIC.len() + 12 + SALT_LEN;
/// Largest Argon2id cost accepted from a file (4 GiB, 16 passes, 16 lanes), so a damaged file
/// cannot make loading take all the memory before its authentication fails.
const MAX_PARAMS: KdfParams = KdfParams { m_kib: 4 << 20, t: 16, p: 16 };

/// Why the key file could not be written or read.
#[derive(Debug)]
pub enum KeyError {
    /// A file system error.
    Io(String),
    /// The passphrase is wrong, or the file was changed or damaged.
    WrongPassphraseOrCorrupt,
    /// Key generation or encryption failed.
    Crypto(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::WrongPassphraseOrCorrupt => f.write_str("wrong passphrase, or the key file was changed or damaged"),
            Self::Crypto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// The node's long-term certificate and key.
pub struct NodeKey {
    cert: LocalCert,
}

impl NodeKey {
    /// A new certificate and key.
    ///
    /// # Errors
    /// [`KeyError::Crypto`] if generation fails.
    pub fn generate() -> Result<Self, KeyError> {
        Ok(Self { cert: LocalCert::generate().map_err(|e| KeyError::Crypto(e.to_string()))? })
    }

    /// The SHA-384 fingerprint devices pin.
    #[must_use]
    pub fn fingerprint(&self) -> &CertFingerprint {
        self.cert.fingerprint()
    }

    /// The certificate and key, for the server.
    #[must_use]
    pub fn cert(&self) -> &LocalCert {
        &self.cert
    }

    /// Encrypts the key under `passphrase` and writes it to a new file at `path`, readable only
    /// by its owner (on Unix). An existing file is never replaced.
    ///
    /// # Errors
    /// [`KeyError::Io`] if the file exists or cannot be written; [`KeyError::Crypto`] if the
    /// parameters are below the floor or encryption fails.
    pub fn save_new(&self, path: &Path, passphrase: &[u8], params: KdfParams) -> Result<(), KeyError> {
        let salt: [u8; SALT_LEN] = qs_crypto::rand::array().map_err(|e| KeyError::Crypto(e.to_string()))?;
        let mut header = Writer::new();
        header.fixed(MAGIC).u32(params.m_kib).u32(params.t).u32(params.p).fixed(&salt);
        let header = header.into_bytes();
        let (cert, key) = self.cert.parts();
        let mut pt = Writer::new();
        pt.vec(Prefix::U16, cert).map_err(|e| KeyError::Crypto(e.to_string()))?;
        pt.vec(Prefix::U16, key).map_err(|e| KeyError::Crypto(e.to_string()))?;
        let pt = Zeroizing::new(pt.into_bytes());
        let kwk = kwk_from_passphrase(passphrase, &salt, params).map_err(|e| KeyError::Crypto(e.to_string()))?;
        let sealed =
            StorageKey::new(&kwk).and_then(|k| k.seal(&header, &pt)).map_err(|e| KeyError::Crypto(e.to_string()))?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = options.open(path).map_err(|e| KeyError::Io(format!("{}: {e}", path.display())))?;
        f.write_all(&header)
            .and_then(|()| f.write_all(&sealed))
            .and_then(|()| f.sync_all())
            .map_err(|e| KeyError::Io(format!("{}: {e}", path.display())))
    }

    /// Reads and decrypts the key at `path`.
    ///
    /// # Errors
    /// [`KeyError::WrongPassphraseOrCorrupt`] for a wrong passphrase or a changed file;
    /// [`KeyError::Io`] if it cannot be read.
    pub fn load(path: &Path, passphrase: &[u8]) -> Result<Self, KeyError> {
        let bytes = std::fs::read(path).map_err(|e| KeyError::Io(format!("{}: {e}", path.display())))?;
        let corrupt = |_| KeyError::WrongPassphraseOrCorrupt;
        if bytes.len() <= HEADER_LEN || &bytes[..MAGIC.len()] != MAGIC {
            return Err(KeyError::WrongPassphraseOrCorrupt);
        }
        let (header, sealed) = bytes.split_at(HEADER_LEN);
        let mut r = Reader::new(&header[MAGIC.len()..]);
        let params =
            KdfParams { m_kib: r.u32().map_err(corrupt)?, t: r.u32().map_err(corrupt)?, p: r.u32().map_err(corrupt)? };
        let salt: [u8; SALT_LEN] = r.fixed().map_err(corrupt)?;
        if params.m_kib > MAX_PARAMS.m_kib || params.t > MAX_PARAMS.t || params.p > MAX_PARAMS.p {
            return Err(KeyError::WrongPassphraseOrCorrupt);
        }
        let kwk = kwk_from_passphrase(passphrase, &salt, params).map_err(|_| KeyError::WrongPassphraseOrCorrupt)?;
        let pt = StorageKey::new(&kwk)
            .map_err(|e| KeyError::Crypto(e.to_string()))?
            .open(header, sealed)
            .map_err(|_| KeyError::WrongPassphraseOrCorrupt)?;
        let mut r = Reader::new(&pt);
        let cert = r.vec(Prefix::U16, 1, 0xFFFF).map_err(corrupt)?.to_vec();
        let key = Zeroizing::new(r.vec(Prefix::U16, 1, 0xFFFF).map_err(corrupt)?.to_vec());
        r.finish().map_err(corrupt)?;
        let cert = LocalCert::from_parts(cert, key).map_err(|_| KeyError::WrongPassphraseOrCorrupt)?;
        Ok(Self { cert })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const PASS: &[u8] = b"node test passphrase, not a real one";

    fn dir(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("qs-node-key-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn saved_keys_load_with_the_same_fingerprint_and_nothing_else() {
        let d = dir("round-trip");
        let path = d.join("node.key");
        let k = NodeKey::generate().unwrap();
        k.save_new(&path, PASS, KdfParams::FLOOR).unwrap();
        assert_eq!(NodeKey::load(&path, PASS).unwrap().fingerprint(), k.fingerprint());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // The private key is not in the file in the clear.
        let file = std::fs::read(&path).unwrap();
        let key = k.cert().parts().1;
        assert!(!file.windows(key.len()).any(|w| w == key.as_slice()));

        assert!(matches!(NodeKey::load(&path, b"another passphrase"), Err(KeyError::WrongPassphraseOrCorrupt)));
        for i in [0, 9, HEADER_LEN - 1, HEADER_LEN, file.len() - 1] {
            let mut bad = file.clone();
            bad[i] ^= 1;
            let p = d.join(format!("bad-{i}"));
            std::fs::write(&p, &bad).unwrap();
            assert!(NodeKey::load(&p, PASS).is_err(), "byte {i}");
        }
        assert!(k.save_new(&path, PASS, KdfParams::FLOOR).is_err(), "an existing file is not replaced");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn weak_parameters_are_refused() {
        let d = dir("weak");
        let weak = KdfParams { m_kib: 1024, t: 1, p: 1 };
        assert!(NodeKey::generate().unwrap().save_new(&d.join("k"), PASS, weak).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
