//! Receiver-side file operations (QS-DOC-06 §6): quarantine files, positional writes, the
//! final hash check, atomic release under a free name, and the OS quarantine attribute.

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use qs_crypto::hash::{Digest, Sha384};

use crate::TransferError;
use crate::scan::read_full;

/// Name of the per-destination quarantine folder.
pub const PARTIAL_DIR: &str = ".qs-partial";

/// `<dest>/.qs-partial/<transfer_id hex>`.
#[must_use]
pub fn quarantine_dir(dest: &Path, transfer_id: &[u8; 32]) -> PathBuf {
    dest.join(PARTIAL_DIR).join(hex(transfer_id))
}

fn hex(b: &[u8]) -> String {
    use core::fmt::Write as _;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Creates a folder (and parents) that only the owner can open.
///
/// # Errors
/// [`TransferError::Io`].
pub fn create_private_dir(p: &Path) -> Result<(), TransferError> {
    fs::create_dir_all(p).map_err(TransferError::io("cannot create quarantine folder"))?;
    #[cfg(unix)]
    set_mode(p, 0o700).map_err(TransferError::io("cannot protect quarantine folder"))?;
    Ok(())
}

/// Sets a file's or folder's Unix permissions.
///
/// Android's shared storage (the Download folder) has no Unix permissions: it refuses to change
/// them, and Android itself decides which apps may open each file. There, a refusal is not an
/// error. Other accounts on the phone have storage of their own, which is what owner-only
/// permissions achieve on a computer (QS-DOC-06 §6).
#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match fs::set_permissions(p, fs::Permissions::from_mode(mode)) {
        #[cfg(target_os = "android")]
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        r => r,
    }
}

/// Opens (creating if needed) an owner-only quarantine file of `size` bytes.
///
/// # Errors
/// [`TransferError::Io`].
pub fn open_quarantine_file(p: &Path, size: u64) -> Result<File, TransferError> {
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let f = o.open(p).map_err(TransferError::io("cannot open quarantine file"))?;
    if f.metadata().map_err(TransferError::io("cannot read quarantine file"))?.len() != size {
        f.set_len(size).map_err(TransferError::io("cannot size quarantine file"))?;
    }
    Ok(f)
}

/// Writes `data` at `offset`.
///
/// # Errors
/// [`TransferError::Io`].
pub fn write_at(f: &mut File, offset: u64, data: &[u8]) -> Result<(), TransferError> {
    f.seek(SeekFrom::Start(offset)).map_err(TransferError::io("cannot seek"))?;
    f.write_all(data).map_err(TransferError::io("cannot write"))
}

/// Reads `buf.len()` bytes at `offset` (fewer at the end of the file).
///
/// # Errors
/// [`TransferError::Io`].
pub fn read_at(f: &mut File, offset: u64, buf: &mut [u8]) -> Result<usize, TransferError> {
    f.seek(SeekFrom::Start(offset)).map_err(TransferError::io("cannot seek"))?;
    read_full(f, buf).map_err(TransferError::io("cannot read"))
}

/// SHA-384 of a whole file.
///
/// # Errors
/// [`TransferError::Io`].
pub fn sha384_file(p: &Path) -> Result<Digest, TransferError> {
    let mut f = File::open(p).map_err(TransferError::io("cannot open"))?;
    let mut h = Sha384::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = read_full(&mut f, &mut buf).map_err(TransferError::io("cannot read"))?;
        h.update(&buf[..n]);
        if n < buf.len() {
            return Ok(h.finish());
        }
    }
}

/// Moves a verified file from quarantine to `target`, never replacing an existing file: if the
/// name is taken it tries `name (1).ext`, `name (2).ext`, …. Returns the final path.
///
/// # Errors
/// [`TransferError::Io`].
pub fn release(from: &Path, target: &Path) -> Result<PathBuf, TransferError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(TransferError::io("cannot create folder"))?;
    }
    for n in 0..10_000u32 {
        let candidate = if n == 0 { target.to_path_buf() } else { numbered(target, n) };
        // A hard link fails if the name exists, so this never replaces a file, even when two
        // writers race. Some file systems (FAT, exFAT, some network shares) have no hard links;
        // there, fall back to "check, then rename".
        match fs::hard_link(from, &candidate) {
            Ok(()) => {
                fs::remove_file(from).map_err(TransferError::io("cannot remove quarantine file"))?;
                finish_permissions(&candidate)?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => {
                if fs::symlink_metadata(&candidate).is_ok() {
                    continue;
                }
                fs::rename(from, &candidate).map_err(TransferError::io("cannot move file into place"))?;
                finish_permissions(&candidate)?;
                return Ok(candidate);
            }
        }
    }
    Err(TransferError::Invalid("no free file name"))
}

fn numbered(target: &Path, n: u32) -> PathBuf {
    let stem = target.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let name = match target.extension() {
        Some(ext) => format!("{stem} ({n}).{}", ext.to_string_lossy()),
        None => format!("{stem} ({n})"),
    };
    target.with_file_name(name)
}

/// Received files are readable and writable by the owner, readable by others, and never
/// executable.
fn finish_permissions(p: &Path) -> Result<(), TransferError> {
    #[cfg(unix)]
    set_mode(p, 0o644).map_err(TransferError::io("cannot set permissions"))?;
    #[cfg(not(unix))]
    let _ = p;
    Ok(())
}

/// Marks a received file as downloaded from elsewhere, so the OS warns before running it
/// (macOS `com.apple.quarantine`, Windows `Zone.Identifier`). Best effort: a failure is not an
/// error, because the file is already verified and in place.
pub fn mark_downloaded(p: &Path) {
    #[cfg(target_os = "macos")]
    {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let value = format!("0081;{secs:08x};QuantumShield;");
        let _ = xattr::set(p, "com.apple.quarantine", value.as_bytes());
    }
    #[cfg(windows)]
    {
        let mut ads = p.as_os_str().to_owned();
        ads.push(":Zone.Identifier");
        let _ = fs::write(PathBuf::from(ads), b"[ZoneTransfer]\r\nZoneId=3\r\n");
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = p;
}

/// Removes a transfer's quarantine folder (cancel, or after completion).
pub fn remove_quarantine(dest: &Path, transfer_id: &[u8; 32]) {
    let dir = quarantine_dir(dest, transfer_id);
    let _ = fs::remove_dir_all(&dir);
    // Leave `.qs-partial` itself unless it is now empty.
    let _ = fs::remove_dir(dest.join(PARTIAL_DIR));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn release_never_replaces_existing_files() {
        let d = std::env::temp_dir().join(format!("qs-fsops-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("a.txt"), b"existing").unwrap();
        for content in [&b"one"[..], b"two"] {
            let q = d.join("q");
            fs::write(&q, content).unwrap();
            release(&q, &d.join("a.txt")).unwrap();
        }
        assert_eq!(fs::read(d.join("a.txt")).unwrap(), b"existing");
        assert_eq!(fs::read(d.join("a (1).txt")).unwrap(), b"one");
        assert_eq!(fs::read(d.join("a (2).txt")).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(d.join("a (1).txt")).unwrap().permissions().mode() & 0o777, 0o644);
        }
        let _ = fs::remove_dir_all(&d);
    }
}
