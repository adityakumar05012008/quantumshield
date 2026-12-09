//! The sender's pre-pass (QS-DOC-03 §11.6 step 1): walk the chosen files and folders, hash
//! every file once (leaves, Merkle root, SHA-384) and build the manifest entries.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use qs_crypto::hash::{Digest, HASH_LEN, Sha384};
use unicode_normalization::UnicodeNormalization;

use crate::TransferError;
use crate::chunk::{leaf, merkle_root};
use crate::manifest::{Entry, EntryKind, MAX_ENTRIES, chunk_count};
use crate::path::check_paths;

/// One scanned entry: the manifest entry plus where it lives and its leaves.
#[derive(Debug, Clone)]
pub struct Source {
    /// The manifest entry.
    pub entry: Entry,
    /// Absolute path of the file or folder on this device.
    pub path: PathBuf,
    /// Leaf hashes (files only).
    pub leaves: Vec<Digest>,
}

/// The result of a pre-pass.
#[derive(Debug, Clone, Default)]
pub struct Scan {
    /// Entries in manifest order.
    pub sources: Vec<Source>,
    /// Symbolic links and other special files that were skipped (QS-DOC-03 §11.6).
    pub skipped: Vec<PathBuf>,
    /// Total bytes of all files.
    pub total_bytes: u64,
}

/// Walks `roots` (files or folders). Each root appears under its own name; folders are
/// walked recursively in name order.
///
/// # Errors
/// [`TransferError::Io`] on read errors; [`TransferError::Invalid`] if a name cannot be sent
/// (for example a name that is not valid UTF-8, or one the receiver would reject).
pub fn scan(roots: &[PathBuf], chunk_size: u32) -> Result<Scan, TransferError> {
    let mut s = Scan::default();
    for root in roots {
        let meta = fs::symlink_metadata(root).map_err(TransferError::io("cannot read"))?;
        let name = root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(TransferError::Invalid("a file name is not valid Unicode"))?;
        let rel: String = name.nfc().collect();
        walk(root, &meta, rel, chunk_size, &mut s)?;
    }
    if s.sources.is_empty() {
        return Err(TransferError::Invalid("nothing to send"));
    }
    check_paths(s.sources.iter().map(|x| (x.entry.rel_path.as_str(), x.entry.kind == EntryKind::Directory)))
        .map_err(TransferError::Invalid)?;
    Ok(s)
}

fn walk(path: &Path, meta: &fs::Metadata, rel: String, chunk_size: u32, s: &mut Scan) -> Result<(), TransferError> {
    if s.sources.len() >= MAX_ENTRIES {
        return Err(TransferError::Invalid("too many files in one transfer (limit 100 000)"));
    }
    let ft = meta.file_type();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let index = u32::try_from(s.sources.len()).map_err(|_| TransferError::Invalid("too many files"))?;
    if ft.is_dir() {
        s.sources.push(Source {
            entry: Entry {
                entry_index: index,
                kind: EntryKind::Directory,
                rel_path: rel.clone(),
                size: 0,
                mtime,
                chunk_count: 0,
                merkle_root: [0; HASH_LEN],
                sha384: [0; HASH_LEN],
            },
            path: path.to_path_buf(),
            leaves: Vec::new(),
        });
        let mut children: Vec<_> = fs::read_dir(path)
            .map_err(TransferError::io("cannot list folder"))?
            .collect::<Result<_, _>>()
            .map_err(TransferError::io("cannot list folder"))?;
        children.sort_by_key(std::fs::DirEntry::file_name);
        for c in children {
            let cm = fs::symlink_metadata(c.path()).map_err(TransferError::io("cannot read"))?;
            let name = c.file_name();
            let name = name.to_str().ok_or(TransferError::Invalid("a file name is not valid Unicode"))?;
            let child_rel = format!("{rel}/{}", name.nfc().collect::<String>());
            walk(&c.path(), &cm, child_rel, chunk_size, s)?;
        }
        Ok(())
    } else if ft.is_file() {
        let (leaves, sha, size) = hash_file(path, chunk_size)?;
        let count = chunk_count(size, chunk_size).ok_or(TransferError::Invalid("file too large"))?;
        s.total_bytes = s.total_bytes.saturating_add(size);
        s.sources.push(Source {
            entry: Entry {
                entry_index: index,
                kind: EntryKind::File,
                rel_path: rel,
                size,
                mtime,
                chunk_count: count,
                merkle_root: merkle_root(&leaves),
                sha384: sha,
            },
            path: path.to_path_buf(),
            leaves,
        });
        Ok(())
    } else {
        s.skipped.push(path.to_path_buf());
        Ok(())
    }
}

/// Reads a file once: leaves, SHA-384 and size.
///
/// # Errors
/// [`TransferError::Io`].
pub fn hash_file(path: &Path, chunk_size: u32) -> Result<(Vec<Digest>, Digest, u64), TransferError> {
    let mut f = File::open(path).map_err(TransferError::io("cannot open"))?;
    let mut whole = Sha384::new();
    let mut leaves = Vec::new();
    let mut buf = vec![0u8; chunk_size as usize];
    let mut size = 0u64;
    loop {
        let n = read_full(&mut f, &mut buf).map_err(TransferError::io("cannot read"))?;
        if n == 0 && !leaves.is_empty() {
            break;
        }
        whole.update(&buf[..n]);
        leaves.push(leaf(leaves.len() as u64, &buf[..n]));
        size += n as u64;
        if n < buf.len() {
            break;
        }
    }
    Ok((leaves, whole.finish(), size))
}

/// Reads until `buf` is full or the file ends.
pub(crate) fn read_full(f: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}
