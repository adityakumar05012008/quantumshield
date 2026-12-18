//! One QuantumShield installation on disk: create, unlock, and persist the trust store.
//!
//! ```text
//! <dir>/kwk.header    where the KWK comes from (plaintext, authenticated as AAD)
//! <dir>/identity.key  WrappedFile: IdentitySecret under the KWK
//! <dir>/dsk.key       WrappedFile: DSK (32 bytes) under the KWK
//! <dir>/trust.db      TableFile: TrustDb under K_tbl("trust")
//! <dir>/history.db    TableFile: transfer history (opaque to this crate) under K_tbl("history");
//!                     absent until the first save
//! <dir>/pending.db    TableFile: unfinished transfers under K_tbl("pending")
//! <dir>/network.db    TableFile: network settings (the coordination node) under K_tbl("network");
//!                     absent until the first save
//! <dir>/security.*    the security log (see crate::seclog)
//!
//! struct { uint16 sig_alg; opaque seed[32]; IdentityDocument doc; } IdentitySecret;
//!
//! PRK_DSK = HKDF-Extract(0^48, DSK)
//! K_tbl   = HKDF-Expand-Label(PRK_DSK, "db table", table_name, 32)
//! struct { uint16 version = 1; uint64 seal_count; opaque sealed<28..2^32-1>; } TableFile;
//! AAD     = domain ‖ 0x00 ‖ device_id ‖ u16 version ‖ u64 seal_count
//!           (domain "qs1 trust store" or "qs1 history")
//! ```
//!
//! `kwk.header` is written last, so an interrupted `create` leaves no usable half-installation.

use crate::{
    IdentityError,
    files::{
        KwkHeader, Paths, WrappedFile, create_private_dir, make_dir_private, read_bounded, wrapped_aad, write_private,
    },
    kwk::{KWK_LEN, KdfParams, SALT_LEN, SecretStore, kwk_from_passphrase, passphrase_is_strong},
    seclog::{LogKeys, OpenedLog, SecurityLog},
    trust::TrustStore,
};
use qs_crypto::{
    aead::{MAX_STORAGE_SEALS, StorageKey},
    kdf::Prk,
    sig::{IdentityKeyPair, IdentitySeed, SEED_LEN, SigAlg},
};
use qs_proto::{IdentityDocument, IdentityFields, LocalIdentity, identity::DeviceId};
use qs_wire::{Decode, Encode, Prefix, Reader, WireError, Writer};
use std::{path::Path, sync::Arc};
use zeroize::Zeroizing;

const IDENTITY_DOMAIN: &str = "qs1 identity file";
const DSK_DOMAIN: &str = "qs1 dsk file";
pub(crate) const TRUST_DOMAIN: &str = "qs1 trust store";
pub(crate) const HISTORY_DOMAIN: &str = "qs1 history";
pub(crate) const PENDING_DOMAIN: &str = "qs1 pending transfers";
pub(crate) const NETWORK_DOMAIN: &str = "qs1 network settings";
const TABLE_VERSION: u16 = 1;
const DSK_LEN: usize = 32;
/// OS keystore service name.
pub const KEYSTORE_SERVICE: &str = "QuantumShield";

/// How a new installation protects its KWK.
pub enum KwkSource<'a> {
    /// A random KWK stored in the OS keystore (default).
    OsKeystore(&'a dyn SecretStore),
    /// A KWK derived from a passphrase (no keystore available).
    Passphrase {
        /// The passphrase. Must pass the strength gate.
        passphrase: &'a str,
        /// Argon2id parameters (at least [`KdfParams::FLOOR`]).
        params: KdfParams,
    },
}

/// How to unlock an existing installation.
pub enum Unlock<'a> {
    /// Read the KWK from the OS keystore.
    OsKeystore(&'a dyn SecretStore),
    /// Derive the KWK from the passphrase.
    Passphrase(&'a str),
}

/// An unlocked installation.
pub struct Install {
    paths: Paths,
    identity: Arc<LocalIdentity>,
    trust_key: StorageKey,
    trust_seals: u64,
    trust: TrustStore,
    history_key: StorageKey,
    history_seals: u64,
    pending_key: StorageKey,
    pending_seals: u64,
    network_key: StorageKey,
    network_seals: u64,
    log_keys: Option<LogKeys>,
}

pub(crate) fn log_keys(dsk: &[u8]) -> Result<LogKeys, IdentityError> {
    let prk = Prk::extract(&[0u8; 48], dsk);
    let mac = prk.expand_label_secret("log mac", b"")?;
    Ok(LogKeys { prk, mac, head: table_key(dsk, "security log head")? })
}

pub(crate) fn table_key(dsk: &[u8], table: &str) -> Result<StorageKey, IdentityError> {
    let prk = Prk::extract(&[0u8; 48], dsk);
    Ok(StorageKey::new(&prk.expand_label_key::<32>("db table", table.as_bytes())?)?)
}

fn encode_identity_secret(
    alg: SigAlg,
    seed: &IdentitySeed,
    doc: &IdentityDocument,
) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
    let mut w = Writer::new();
    w.u16(alg.id()).fixed(seed.expose());
    doc.encode(&mut w)?;
    Ok(Zeroizing::new(w.into_bytes()))
}

fn decode_identity_secret(bytes: &[u8]) -> Result<(IdentityKeyPair, IdentityDocument), IdentityError> {
    let mut r = Reader::new(bytes);
    let alg = SigAlg::from_id(r.u16()?).ok_or(IdentityError::Corrupt)?;
    let seed = IdentitySeed::from_slice(r.bytes(SEED_LEN)?).map_err(|_| IdentityError::Corrupt)?;
    let doc = IdentityDocument::decode(&mut r)?;
    r.finish()?;
    let kp = IdentityKeyPair::from_seed(alg, &seed)?;
    if kp.public_key() != doc.sig_pk() || doc.sig_alg() != alg {
        return Err(IdentityError::Corrupt);
    }
    Ok((kp, doc))
}

fn fields_of(doc: &IdentityDocument) -> IdentityFields {
    IdentityFields {
        created_at: doc.created_at(),
        display_name: doc.display_name().to_owned(),
        platform: doc.platform(),
        profile_suite: doc.profile_suite(),
        supported_suites: doc.supported_suites().to_vec(),
        doc_serial: doc.doc_serial(),
    }
}

fn wrap(
    kwk: &StorageKey,
    domain: &str,
    device_id: &DeviceId,
    header: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, IdentityError> {
    let sealed = kwk.seal(&wrapped_aad(domain, device_id, header), pt)?;
    Ok(WrappedFile { device_id: *device_id, sealed }.to_bytes()?)
}

fn unwrap(
    kwk: &StorageKey,
    domain: &str,
    header: &[u8],
    file: &[u8],
) -> Result<(DeviceId, Zeroizing<Vec<u8>>), IdentityError> {
    let w = WrappedFile::from_bytes(file)?;
    let pt = kwk
        .open(&wrapped_aad(domain, &w.device_id, header), &w.sealed)
        .map_err(|_| IdentityError::WrongPassphraseOrCorrupt)?;
    Ok((w.device_id, pt))
}

fn table_aad(domain: &str, device_id: &DeviceId, seals: u64) -> Vec<u8> {
    [domain.as_bytes(), &[0x00], device_id, &TABLE_VERSION.to_be_bytes(), &seals.to_be_bytes()].concat()
}

/// Reads and opens a `TableFile`: its seal count and plaintext.
pub(crate) fn read_table(
    path: &Path,
    key: &StorageKey,
    domain: &str,
    device_id: &DeviceId,
) -> Result<(u64, Zeroizing<Vec<u8>>), IdentityError> {
    open_table(&read_bounded(path)?, key, domain, device_id)
}

/// Opens the bytes of a `TableFile`: its seal count and plaintext.
pub(crate) fn open_table(
    bytes: &[u8],
    key: &StorageKey,
    domain: &str,
    device_id: &DeviceId,
) -> Result<(u64, Zeroizing<Vec<u8>>), IdentityError> {
    let mut r = Reader::new(bytes);
    if r.u16()? != TABLE_VERSION {
        return Err(IdentityError::Corrupt);
    }
    let seals = r.u64()?;
    let sealed = r.vec(Prefix::U32, 28, usize::MAX)?;
    r.finish()?;
    let pt =
        key.open(&table_aad(domain, device_id, seals), sealed).map_err(|_| IdentityError::WrongPassphraseOrCorrupt)?;
    Ok((seals, pt))
}

/// Seals `pt` as the next `TableFile` after `seals` and writes it; returns the new seal count.
pub(crate) fn write_table(
    path: &Path,
    key: &StorageKey,
    domain: &str,
    device_id: &DeviceId,
    seals: u64,
    pt: &[u8],
) -> Result<u64, IdentityError> {
    let seals = seals.checked_add(1).filter(|n| *n < MAX_STORAGE_SEALS).ok_or(IdentityError::KeyRotationRequired)?;
    write_private(path, &seal_table(key, domain, device_id, seals, pt)?)?;
    Ok(seals)
}

/// The bytes of a `TableFile` holding `pt` as seal number `seals`.
pub(crate) fn seal_table(
    key: &StorageKey,
    domain: &str,
    device_id: &DeviceId,
    seals: u64,
    pt: &[u8],
) -> Result<Vec<u8>, IdentityError> {
    let sealed = key.seal(&table_aad(domain, device_id, seals), pt)?;
    let mut w = Writer::with_capacity(sealed.len() + 14);
    w.u16(TABLE_VERSION).u64(seals).vec(Prefix::U32, &sealed).map_err(|_: WireError| IdentityError::Corrupt)?;
    Ok(w.into_bytes())
}

fn hex_account() -> Result<String, IdentityError> {
    Ok(format!("qs1-kwk-{}", crate::hex(&qs_crypto::rand::array::<16>()?)))
}

impl Install {
    /// Whether `dir` holds an installation.
    #[must_use]
    pub fn exists(dir: &Path) -> bool {
        Paths::new(dir).header.exists()
    }

    /// Creates a new installation: a fresh identity key, KWK, DSK and an empty trust store.
    ///
    /// # Errors
    /// [`IdentityError::AlreadyInitialised`], [`IdentityError::WeakPassphrase`],
    /// [`IdentityError::KdfParamsTooWeak`], invalid `fields` ([`IdentityError::Corrupt`]),
    /// keystore or file errors.
    pub fn create(
        dir: &Path,
        source: KwkSource<'_>,
        alg: SigAlg,
        fields: IdentityFields,
    ) -> Result<Self, IdentityError> {
        if Self::exists(dir) {
            return Err(IdentityError::AlreadyInitialised);
        }
        let (kp, seed) = IdentityKeyPair::generate(alg)?;
        let identity = LocalIdentity::new(kp, fields).map_err(|_| IdentityError::Corrupt)?;
        let doc = identity.doc().clone();

        let (header, kwk): (KwkHeader, Zeroizing<[u8; KWK_LEN]>) = match source {
            KwkSource::OsKeystore(store) => {
                let account = hex_account()?;
                let kwk = qs_crypto::rand::secret_array::<KWK_LEN>()?;
                store.put(&account, kwk.as_ref())?;
                (KwkHeader::OsKeystore { account }, kwk)
            }
            KwkSource::Passphrase { passphrase, params } => {
                if !passphrase_is_strong(passphrase, &[doc.display_name()]) {
                    return Err(IdentityError::WeakPassphrase);
                }
                let salt = qs_crypto::rand::array::<SALT_LEN>()?;
                let kwk = kwk_from_passphrase(passphrase.as_bytes(), &salt, params)?;
                (KwkHeader::Passphrase { salt, params }, kwk)
            }
        };
        let header_bytes = header.to_bytes()?;
        let kwk = StorageKey::new(&kwk)?;
        let dsk = qs_crypto::rand::secret_array::<DSK_LEN>()?;
        let device_id = *doc.device_id();

        create_private_dir(dir)?;
        let paths = Paths::new(dir);
        let secret = encode_identity_secret(alg, &seed, &doc)?;
        write_private(&paths.identity, &wrap(&kwk, IDENTITY_DOMAIN, &device_id, &header_bytes, &secret)?)?;
        write_private(&paths.dsk, &wrap(&kwk, DSK_DOMAIN, &device_id, &header_bytes, dsk.as_ref())?)?;
        let mut install = Self {
            paths,
            identity: Arc::new(identity),
            trust_key: table_key(dsk.as_ref(), "trust")?,
            trust_seals: 0,
            trust: TrustStore::default(),
            history_key: table_key(dsk.as_ref(), "history")?,
            history_seals: 0,
            pending_key: table_key(dsk.as_ref(), "pending")?,
            pending_seals: 0,
            network_key: table_key(dsk.as_ref(), "network")?,
            network_seals: 0,
            log_keys: Some(log_keys(dsk.as_ref())?),
        };
        install.save_trust()?;
        write_private(&install.paths.header, &header_bytes)?;
        Ok(install)
    }

    /// Unlocks an existing installation.
    ///
    /// # Errors
    /// [`IdentityError::NotInitialised`]; [`IdentityError::WrongPassphraseOrCorrupt`] for a wrong
    /// passphrase/keystore entry or modified files; [`IdentityError::Corrupt`] for inconsistent
    /// contents; [`IdentityError::Keystore`] if the OS keystore has no entry.
    pub fn unlock(dir: &Path, unlock: Unlock<'_>) -> Result<Self, IdentityError> {
        let paths = Paths::new(dir);
        if !paths.header.exists() {
            return Err(IdentityError::NotInitialised);
        }
        // Folders made by earlier builds could be listed by other accounts (QS-VR-020).
        make_dir_private(dir);
        let header_bytes = read_bounded(&paths.header)?;
        let header = KwkHeader::from_bytes(&header_bytes)?;
        let kwk: Zeroizing<[u8; KWK_LEN]> = match (&header, unlock) {
            (KwkHeader::OsKeystore { account }, Unlock::OsKeystore(store)) => {
                let secret = store.get(account)?;
                Zeroizing::new(secret.as_slice().try_into().map_err(|_| IdentityError::Keystore)?)
            }
            (KwkHeader::Passphrase { salt, params }, Unlock::Passphrase(passphrase)) => {
                kwk_from_passphrase(passphrase.as_bytes(), salt, *params)?
            }
            (KwkHeader::OsKeystore { .. }, Unlock::Passphrase(_)) => return Err(IdentityError::Keystore),
            (KwkHeader::Passphrase { .. }, Unlock::OsKeystore(_)) => {
                return Err(IdentityError::WrongPassphraseOrCorrupt);
            }
        };
        let kwk = StorageKey::new(&kwk)?;

        let (device_id, secret) = unwrap(&kwk, IDENTITY_DOMAIN, &header_bytes, &read_bounded(&paths.identity)?)?;
        let (kp, doc) = decode_identity_secret(&secret)?;
        drop(secret);
        if doc.device_id() != &device_id {
            return Err(IdentityError::Corrupt);
        }
        let identity = LocalIdentity::new(kp, fields_of(&doc)).map_err(|_| IdentityError::Corrupt)?;
        if identity.doc() != &doc {
            return Err(IdentityError::Corrupt);
        }

        let (dsk_owner, dsk) = unwrap(&kwk, DSK_DOMAIN, &header_bytes, &read_bounded(&paths.dsk)?)?;
        if dsk_owner != device_id || dsk.len() != DSK_LEN {
            return Err(IdentityError::Corrupt);
        }
        let trust_key = table_key(&dsk, "trust")?;
        let history_key = table_key(&dsk, "history")?;
        let pending_key = table_key(&dsk, "pending")?;
        let network_key = table_key(&dsk, "network")?;
        let log_keys = Some(log_keys(&dsk)?);
        drop(dsk);

        let (trust_seals, pt) = read_table(&paths.trust, &trust_key, TRUST_DOMAIN, &device_id)?;
        let trust = TrustStore::decode(&pt)?;
        Ok(Self {
            paths,
            identity: Arc::new(identity),
            trust_key,
            trust_seals,
            trust,
            history_key,
            history_seals: 0,
            pending_key,
            pending_seals: 0,
            network_key,
            network_seals: 0,
            log_keys,
        })
    }

    /// Encrypts and writes the trust store.
    ///
    /// # Errors
    /// [`IdentityError::KeyRotationRequired`] at the storage-key use limit; file errors.
    pub fn save_trust(&mut self) -> Result<(), IdentityError> {
        let pt = self.trust.encode()?;
        let id = *self.identity.doc().device_id();
        self.trust_seals = write_table(&self.paths.trust, &self.trust_key, TRUST_DOMAIN, &id, self.trust_seals, &pt)?;
        Ok(())
    }

    /// Reads the saved transfer history (its encoding belongs to the caller). Empty if none has
    /// been saved yet.
    ///
    /// # Errors
    /// [`IdentityError::WrongPassphraseOrCorrupt`] if the file was modified or swapped in from
    /// another table or device; file errors.
    pub fn load_history(&mut self) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        if !self.paths.history.exists() {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let id = *self.identity.doc().device_id();
        let (seals, pt) = read_table(&self.paths.history, &self.history_key, HISTORY_DOMAIN, &id)?;
        self.history_seals = self.history_seals.max(seals);
        Ok(pt)
    }

    /// Encrypts and writes the transfer history, replacing the previous one.
    ///
    /// # Errors
    /// [`IdentityError::KeyRotationRequired`] at the storage-key use limit; file errors.
    pub fn save_history(&mut self, pt: &[u8]) -> Result<(), IdentityError> {
        let id = *self.identity.doc().device_id();
        self.history_seals =
            write_table(&self.paths.history, &self.history_key, HISTORY_DOMAIN, &id, self.history_seals, pt)?;
        Ok(())
    }

    /// Reads the saved state of unfinished transfers (its encoding belongs to the caller; it
    /// holds transfer keys). Empty if none has been saved.
    ///
    /// # Errors
    /// [`IdentityError::WrongPassphraseOrCorrupt`] if the file was modified or swapped in from
    /// another table or device; file errors.
    pub fn load_pending(&mut self) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        if !self.paths.pending.exists() {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let id = *self.identity.doc().device_id();
        let (seals, pt) = read_table(&self.paths.pending, &self.pending_key, PENDING_DOMAIN, &id)?;
        self.pending_seals = self.pending_seals.max(seals);
        Ok(pt)
    }

    /// Encrypts and writes the state of unfinished transfers, replacing the previous one.
    ///
    /// # Errors
    /// [`IdentityError::KeyRotationRequired`] at the storage-key use limit; file errors.
    pub fn save_pending(&mut self, pt: &[u8]) -> Result<(), IdentityError> {
        let id = *self.identity.doc().device_id();
        self.pending_seals =
            write_table(&self.paths.pending, &self.pending_key, PENDING_DOMAIN, &id, self.pending_seals, pt)?;
        Ok(())
    }

    /// Reads the saved network settings (their encoding belongs to the caller). Empty if none
    /// have been saved.
    ///
    /// # Errors
    /// [`IdentityError::WrongPassphraseOrCorrupt`] if the file was modified or swapped in from
    /// another table or device; file errors.
    pub fn load_network(&mut self) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        if !self.paths.network.exists() {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let id = *self.identity.doc().device_id();
        let (seals, pt) = read_table(&self.paths.network, &self.network_key, NETWORK_DOMAIN, &id)?;
        self.network_seals = self.network_seals.max(seals);
        Ok(pt)
    }

    /// Encrypts and writes the network settings, replacing the previous ones.
    ///
    /// # Errors
    /// [`IdentityError::KeyRotationRequired`] at the storage-key use limit; file errors.
    pub fn save_network(&mut self, pt: &[u8]) -> Result<(), IdentityError> {
        let id = *self.identity.doc().device_id();
        self.network_seals =
            write_table(&self.paths.network, &self.network_key, NETWORK_DOMAIN, &id, self.network_seals, pt)?;
        Ok(())
    }

    /// Opens the security log and verifies it. Once per unlock: the log's keys move into the
    /// returned [`SecurityLog`], so it can be used without this `Install`.
    ///
    /// # Errors
    /// If it was already opened; file errors.
    pub fn open_security_log(&mut self) -> Result<(SecurityLog, OpenedLog), IdentityError> {
        let keys = self.log_keys.take().ok_or(IdentityError::Corrupt)?;
        let dir = self.paths.trust.parent().ok_or(IdentityError::Corrupt)?.to_owned();
        SecurityLog::open(&dir, *self.identity.doc().device_id(), keys)
    }

    /// This device's identity.
    #[must_use]
    pub fn identity(&self) -> &Arc<LocalIdentity> {
        &self.identity
    }

    /// The trust store.
    #[must_use]
    pub fn trust(&self) -> &TrustStore {
        &self.trust
    }

    /// The trust store, for changes. Call [`Install::save_trust`] afterwards.
    pub fn trust_mut(&mut self) -> &mut TrustStore {
        &mut self.trust
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        kwk::MemorySecretStore,
        trust::{RevocationReason, tests::record},
    };
    use qs_proto::{Platform, Suite};
    use std::path::PathBuf;

    const PASS: &str = "plinth quorum velvet gazebo tundra";

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("qs-identity-test-{tag}-{}", crate::hex(&qs_crypto::rand::array::<8>().unwrap())));
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fields(name: &str) -> IdentityFields {
        IdentityFields {
            created_at: 1_765_000_000,
            display_name: name.into(),
            platform: Platform::MacOs,
            profile_suite: Suite::Standard,
            supported_suites: Suite::ALL.to_vec(),
            doc_serial: 1,
        }
    }

    fn pass_source() -> KwkSource<'static> {
        KwkSource::Passphrase { passphrase: PASS, params: KdfParams::FLOOR }
    }

    #[test]
    fn create_unlock_roundtrip_with_keystore() {
        let d = TempDir::new("ks");
        let store = MemorySecretStore::default();
        let created = Install::create(&d.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("Mac")).unwrap();
        let doc = created.identity().doc().clone();
        drop(created);
        let opened = Install::unlock(&d.0, Unlock::OsKeystore(&store)).unwrap();
        assert_eq!(opened.identity().doc(), &doc);
        // The unlocked key signs as the stored identity.
        let sig = opened.identity().sign("manifest", b"x").unwrap();
        qs_crypto::sig::verify(doc.sig_alg(), doc.sig_pk(), "manifest", b"x", &sig).unwrap();
        // Without the keystore entry nothing opens.
        assert_eq!(
            Install::unlock(&d.0, Unlock::OsKeystore(&MemorySecretStore::default())).err().map(|e| e.to_string()),
            Some(IdentityError::Keystore.to_string())
        );
        assert!(Install::create(&d.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("Mac")).is_err());
    }

    #[test]
    fn passphrase_path_and_trust_persistence() {
        let d = TempDir::new("pw");
        let mut inst = Install::create(
            &d.0,
            pass_source(),
            SigAlg::MlDsa87,
            IdentityFields { profile_suite: Suite::High, ..fields("Linux box") },
        )
        .unwrap();
        let rec = record("Phone");
        let id = *rec.device_id();
        inst.trust_mut().add(rec).unwrap();
        inst.save_trust().unwrap();
        let other = record("Old tablet");
        let other_id = *other.device_id();
        inst.trust_mut().add(other).unwrap();
        inst.trust_mut().revoke(&other_id, RevocationReason::LostOrStolen, 7).unwrap();
        inst.save_trust().unwrap();
        drop(inst);

        let opened = Install::unlock(&d.0, Unlock::Passphrase(PASS)).unwrap();
        assert_eq!(opened.identity().doc().sig_alg(), SigAlg::MlDsa87);
        assert!(opened.trust().get(&id).is_some());
        assert_eq!(opened.trust().tombstones().len(), 1);
        assert!(opened.trust().trusted_peer(&other_id).is_none());

        assert_eq!(
            Install::unlock(&d.0, Unlock::Passphrase("plinth quorum velvet gazebo tundrA"))
                .err()
                .map(|e| e.to_string()),
            Some(IdentityError::WrongPassphraseOrCorrupt.to_string())
        );
    }

    #[test]
    fn weak_passphrase_refused_and_nothing_written() {
        let d = TempDir::new("weak");
        let r = Install::create(
            &d.0,
            KwkSource::Passphrase { passphrase: "hunter22", params: KdfParams::FLOOR },
            SigAlg::MlDsa65,
            fields("A"),
        );
        assert_eq!(r.err().map(|e| e.to_string()), Some(IdentityError::WeakPassphrase.to_string()));
        assert!(!Install::exists(&d.0));
    }

    #[test]
    fn tampered_files_rejected() {
        let d = TempDir::new("tamper");
        let store = MemorySecretStore::default();
        drop(Install::create(&d.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("A")).unwrap());
        let paths = Paths::new(&d.0);
        for path in [&paths.identity, &paths.dsk, &paths.trust, &paths.header] {
            let original = std::fs::read(path).unwrap();
            for pos in [original.len() / 2, original.len() - 1] {
                let mut t = original.clone();
                t[pos] ^= 0x01;
                std::fs::write(path, &t).unwrap();
                assert!(Install::unlock(&d.0, Unlock::OsKeystore(&store)).is_err(), "{path:?} byte {pos}");
            }
            std::fs::write(path, &original).unwrap();
        }
        Install::unlock(&d.0, Unlock::OsKeystore(&store)).unwrap();
    }

    #[test]
    fn history_is_sealed_and_survives_unlock() {
        let d = TempDir::new("hist");
        let store = MemorySecretStore::default();
        let mut inst = Install::create(&d.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("A")).unwrap();
        // None saved yet (also the state of installations made before history existed).
        assert!(inst.load_history().unwrap().is_empty());
        assert!(!Paths::new(&d.0).history.exists());
        inst.save_history(b"first").unwrap();
        inst.save_history(b"second record set").unwrap();
        drop(inst);

        let mut opened = Install::unlock(&d.0, Unlock::OsKeystore(&store)).unwrap();
        assert_eq!(opened.load_history().unwrap().as_slice(), b"second record set");
        // The plaintext is not on disk.
        let raw = std::fs::read(Paths::new(&d.0).history).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"second"));
        // Saving after a load continues the seal count.
        opened.save_history(b"third").unwrap();
        drop(opened);
        let mut again = Install::unlock(&d.0, Unlock::OsKeystore(&store)).unwrap();
        assert_eq!(again.load_history().unwrap().as_slice(), b"third");
        assert_eq!(again.history_seals, 3);
    }

    #[test]
    fn network_settings_are_sealed_apart_from_other_tables() {
        let d = TempDir::new("network");
        let store = MemorySecretStore::default();
        let mut inst = Install::create(&d.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("A")).unwrap();
        assert!(inst.load_network().unwrap().is_empty());
        inst.save_network(b"node settings").unwrap();
        inst.save_pending(b"transfer keys").unwrap();
        let p = Paths::new(&d.0);
        let mut opened = Install::unlock(&d.0, Unlock::OsKeystore(&store)).unwrap();
        assert_eq!(opened.load_network().unwrap().as_slice(), b"node settings");
        // A table of another kind put in its place does not open as network settings.
        std::fs::copy(&p.pending, &p.network).unwrap();
        assert!(opened.load_network().is_err());
    }

    #[test]
    fn pending_transfers_are_sealed_apart_from_the_history() {
        let d = TempDir::new("pending");
        let store = MemorySecretStore::default();
        let mut inst = Install::create(&d.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("A")).unwrap();
        assert!(inst.load_pending().unwrap().is_empty());
        inst.save_pending(b"transfer keys").unwrap();
        inst.save_history(b"records").unwrap();
        drop(inst);
        let p = Paths::new(&d.0);
        let raw = std::fs::read(&p.pending).unwrap();
        assert!(!raw.windows(8).any(|w| w == b"transfer"));
        let mut opened = Install::unlock(&d.0, Unlock::OsKeystore(&store)).unwrap();
        assert_eq!(opened.load_pending().unwrap().as_slice(), b"transfer keys");
        // A history file put in its place does not open as pending transfers.
        std::fs::copy(&p.history, &p.pending).unwrap();
        assert!(matches!(opened.load_pending(), Err(IdentityError::WrongPassphraseOrCorrupt)));
    }

    #[test]
    fn history_rejects_tampering_and_tables_cannot_be_swapped() {
        let d = TempDir::new("hist-tamper");
        let store = MemorySecretStore::default();
        let mut inst = Install::create(&d.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("A")).unwrap();
        inst.save_history(b"records").unwrap();
        let paths = Paths::new(&d.0);
        let original = std::fs::read(&paths.history).unwrap();
        for pos in [0, 9, original.len() / 2, original.len() - 1] {
            let mut t = original.clone();
            t[pos] ^= 0x01;
            std::fs::write(&paths.history, &t).unwrap();
            assert!(inst.load_history().is_err(), "byte {pos}");
        }
        // The trust store in the history's place: same format, different key and domain.
        std::fs::copy(&paths.trust, &paths.history).unwrap();
        assert!(inst.load_history().is_err());
        // Another installation's history (same keystore) does not open either.
        let other = TempDir::new("hist-other");
        let mut b = Install::create(&other.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("B")).unwrap();
        b.save_history(b"records").unwrap();
        std::fs::copy(Paths::new(&other.0).history, &paths.history).unwrap();
        assert!(inst.load_history().is_err());
        std::fs::write(&paths.history, &original).unwrap();
        assert_eq!(inst.load_history().unwrap().as_slice(), b"records");
    }

    #[test]
    fn files_cannot_be_swapped_between_installations() {
        // Same keystore, two installations: A's DSK file must not open as B's.
        let (a, b) = (TempDir::new("a"), TempDir::new("b"));
        let store = MemorySecretStore::default();
        drop(Install::create(&a.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("A")).unwrap());
        drop(Install::create(&b.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("B")).unwrap());
        std::fs::copy(Paths::new(&a.0).dsk, Paths::new(&b.0).dsk).unwrap();
        assert!(Install::unlock(&b.0, Unlock::OsKeystore(&store)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = TempDir::new("perm");
        let store = MemorySecretStore::default();
        drop(Install::create(&d.0, KwkSource::OsKeystore(&store), SigAlg::MlDsa65, fields("A")).unwrap());
        let paths = Paths::new(&d.0);
        for p in [&paths.identity, &paths.dsk, &paths.trust, &paths.header] {
            assert_eq!(std::fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600, "{p:?}");
        }
        assert_eq!(std::fs::metadata(&d.0).unwrap().permissions().mode() & 0o777, 0o700);
    }

    /// Canary check: after creating, using and reopening an installation, no file in it holds
    /// the passphrase, the key-wrapping key, the identity seed or the DSK in the clear, and a
    /// wrong passphrase is not echoed in the error.
    /// QS-VR-020: the identity folder is owner-only, also when something created it beforehand
    /// with the default permissions, and an existing readable one is tightened at unlock.
    #[cfg(unix)]
    #[test]
    fn the_identity_folder_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let d = TempDir::new("perm");
        std::fs::create_dir_all(&d.0).unwrap();
        std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o755)).unwrap();
        drop(Install::create(&d.0, pass_source(), SigAlg::MlDsa65, fields("Mac")).unwrap());
        assert_eq!(mode(&d.0), 0o700, "created");
        for f in std::fs::read_dir(&d.0).unwrap() {
            let p = f.unwrap().path();
            assert_eq!(mode(&p) & 0o077, 0, "{} is owner-only", p.display());
        }
        std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o755)).unwrap();
        drop(Install::unlock(&d.0, Unlock::Passphrase(PASS)).unwrap());
        assert_eq!(mode(&d.0), 0o700, "tightened at unlock");
    }

    #[test]
    fn no_secret_is_stored_in_the_clear() {
        let d = TempDir::new("canary");
        let mut i = Install::create(&d.0, pass_source(), SigAlg::MlDsa65, fields("Mac")).unwrap();
        i.save_history(b"history entry").unwrap();
        drop(i);
        let paths = Paths::new(&d.0);
        let header_bytes = std::fs::read(&paths.header).unwrap();
        let KwkHeader::Passphrase { salt, params } = KwkHeader::from_bytes(&header_bytes).unwrap() else {
            panic!("passphrase header expected")
        };
        let kwk_bytes = kwk_from_passphrase(PASS.as_bytes(), &salt, params).unwrap();
        let kwk = StorageKey::new(&kwk_bytes).unwrap();
        let (_, secret) =
            unwrap(&kwk, IDENTITY_DOMAIN, &header_bytes, &std::fs::read(&paths.identity).unwrap()).unwrap();
        let seed = secret[2..2 + 32].to_vec();
        let (_, dsk) = unwrap(&kwk, DSK_DOMAIN, &header_bytes, &std::fs::read(&paths.dsk).unwrap()).unwrap();
        let wrong = "canary QSCANARYwrongpass velvet 9911";
        let err = Install::unlock(&d.0, Unlock::Passphrase(wrong)).err().unwrap().to_string();
        assert!(!err.contains("QSCANARY"), "{err}");

        let canaries: [(&str, &[u8]); 5] = [
            ("passphrase", PASS.as_bytes()),
            ("wrong passphrase", wrong.as_bytes()),
            ("KWK", kwk_bytes.as_ref()),
            ("identity seed", &seed),
            ("DSK", &dsk),
        ];
        let mut files = 0;
        for entry in std::fs::read_dir(&d.0).unwrap() {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            files += 1;
            for (what, c) in canaries {
                assert!(!bytes.windows(c.len()).any(|w| w == c), "{what} found in {}", path.display());
            }
        }
        assert!(files >= 5, "identity, dsk, header, trust and history were scanned");
        // The scan itself works: the decrypted seed does contain what was looked for.
        assert!(secret.windows(seed.len()).any(|w| w == seed.as_slice()));
    }
}
