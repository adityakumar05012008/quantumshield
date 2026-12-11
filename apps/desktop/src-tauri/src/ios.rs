//! iOS: files chosen in the document picker. The picker copies them into the app's temporary
//! folder, which iOS may empty while an offer still waits for the other device. So they are moved
//! into the app's own storage (`outgoing/<unique>/` next to the keys, in Application Support, which
//! the Files app does not show) and kept for [`KEEP_DAYS`] days, so an interrupted transfer can
//! resume, then removed when the app starts: as on Android (`QuantumShieldPlugin.kt`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long copies of sent files are kept: as long as an offer can wait.
const KEEP_DAYS: u64 = 7;

fn outgoing(data_dir: &Path) -> PathBuf {
    data_dir.join("outgoing")
}

/// Moves the picker's copies into a new folder under `outgoing` and returns their new paths.
pub fn keep(data_dir: &Path, picked: Vec<PathBuf>) -> Result<Vec<PathBuf>, String> {
    if picked.is_empty() {
        return Ok(Vec::new());
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = outgoing(data_dir).join(format!("{stamp:x}-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).map_err(|e| format!("Could not keep the chosen files: {e}"))?;
    let mut kept = Vec::with_capacity(picked.len());
    for from in picked {
        let name = from.file_name().ok_or("A chosen file has no name.")?.to_owned();
        let mut to = dir.join(&name);
        let mut n = 1;
        while to.exists() {
            to = dir.join(numbered(&name, n));
            n += 1;
        }
        // Both are in the app's container, so this is a rename; a copy where it is not.
        if std::fs::rename(&from, &to).is_err() {
            std::fs::copy(&from, &to).map_err(|e| format!("Could not keep {}: {e}", name.to_string_lossy()))?;
            let _ = std::fs::remove_file(&from);
        }
        kept.push(to);
    }
    Ok(kept)
}

/// `name (n).ext` for a second file of the same name.
fn numbered(name: &std::ffi::OsStr, n: u32) -> OsString {
    let p = Path::new(name);
    let mut out = p.file_stem().unwrap_or(name).to_owned();
    out.push(format!(" ({n})"));
    if let Some(ext) = p.extension() {
        out.push(".");
        out.push(ext);
    }
    out
}

/// Removes the folders of copies older than [`KEEP_DAYS`] days (when the app starts).
pub fn remove_old(data_dir: &Path) {
    remove_older_than(data_dir, Duration::from_secs(KEEP_DAYS * 24 * 3600));
}

fn remove_older_than(data_dir: &Path, age: Duration) {
    let Ok(entries) = std::fs::read_dir(outgoing(data_dir)) else { return };
    let Some(cutoff) = SystemTime::now().checked_sub(age) else { return };
    for e in entries.flatten() {
        if e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t < cutoff) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qs-ios-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn chosen_files_move_into_the_apps_storage() {
        let d = scratch("keep");
        let inbox = d.join("tmp").join("Inbox");
        std::fs::create_dir_all(inbox.join("b")).unwrap();
        let (one, two) = (inbox.join("photo.jpg"), inbox.join("b").join("photo.jpg"));
        std::fs::write(&one, b"first").unwrap();
        std::fs::write(&two, b"second").unwrap();
        let data = d.join("data");

        let kept = keep(&data, vec![one.clone(), two.clone()]).unwrap();
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().all(|p| p.starts_with(outgoing(&data))), "{kept:?}");
        assert_eq!(kept[0].file_name().unwrap(), "photo.jpg");
        assert_eq!(kept[1].file_name().unwrap(), "photo (1).jpg");
        assert_eq!(std::fs::read(&kept[0]).unwrap(), b"first");
        assert_eq!(std::fs::read(&kept[1]).unwrap(), b"second");
        assert!(!one.exists() && !two.exists(), "moved, not copied");
        // A second pick gets its own folder.
        std::fs::write(&one, b"again").unwrap();
        let again = keep(&data, vec![one]).unwrap();
        assert_ne!(again[0].parent(), kept[0].parent());
        assert!(keep(&data, Vec::new()).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn old_copies_are_removed_and_recent_ones_kept() {
        let d = scratch("old");
        let f = d.join("a.txt");
        std::fs::write(&f, b"x").unwrap();
        let kept = keep(&d, vec![f]).unwrap();
        let folder = kept[0].parent().unwrap().to_owned();

        remove_old(&d);
        assert!(folder.exists(), "a new copy is kept");
        remove_older_than(&d, Duration::ZERO);
        assert!(!folder.exists(), "an old one is removed");
        // No outgoing folder at all: nothing to do.
        remove_old(&d.join("missing"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
