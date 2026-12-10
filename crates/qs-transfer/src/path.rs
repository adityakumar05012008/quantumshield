//! Path validation for received entries (QS-DOC-03 §11.6 step 2, QS-DOC-06 §5).
//!
//! A sender controls every `rel_path` it offers. These rules make sure that whatever it sends,
//! the receiver only ever writes inside the folder the user chose, under names that every
//! supported OS can store and that look like what they are.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use unicode_normalization::is_nfc;

/// Longest path, in bytes.
pub const MAX_PATH_BYTES: usize = 4096;
/// Longest component, in bytes.
pub const MAX_COMPONENT_BYTES: usize = 255;
/// Most components in one path.
pub const MAX_COMPONENTS: usize = 64;

const FORBIDDEN: &[char] = &['\\', ':', '*', '?', '"', '<', '>', '|'];
const INVISIBLE: &[char] =
    &['\u{00AD}', '\u{034F}', '\u{180E}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}'];
const RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2",
    "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Checks one relative path. Returns the reason on failure.
///
/// # Errors
/// A short, user-safe description of the first rule broken.
pub fn validate_rel_path(p: &str) -> Result<(), &'static str> {
    if p.is_empty() || p.len() > MAX_PATH_BYTES {
        return Err("path empty or too long");
    }
    if !is_nfc(p) {
        return Err("path is not NFC-normalised");
    }
    let mut n = 0;
    for c in p.split('/') {
        n += 1;
        if n > MAX_COMPONENTS {
            return Err("path too deep");
        }
        validate_component(c)?;
    }
    Ok(())
}

fn validate_component(c: &str) -> Result<(), &'static str> {
    if c.is_empty() {
        return Err("empty path component");
    }
    if c == "." || c == ".." {
        return Err("'.' or '..' in path");
    }
    if c.len() > MAX_COMPONENT_BYTES {
        return Err("path component too long");
    }
    if c.chars().any(|ch| ch.is_control() || FORBIDDEN.contains(&ch)) {
        return Err("forbidden character in path");
    }
    // A right-to-left override can make `x.exe` display as `exe.x` (qs_proto::text).
    if qs_proto::text::has_bidi_control(c) {
        return Err("text-direction character in path");
    }
    if c.ends_with('.') || c.ends_with(' ') {
        return Err("path component ends in '.' or space");
    }
    if c.chars().all(|ch| INVISIBLE.contains(&ch) || ch.is_whitespace()) {
        return Err("path component is invisible");
    }
    let stem = c.split('.').next().unwrap_or(c).to_lowercase();
    if RESERVED.contains(&stem.as_str()) {
        return Err("reserved device name in path");
    }
    Ok(())
}

/// Checks every path of a transfer: each one alone, then duplicates (after lowercasing) and
/// files that would also have to be a directory (`a` a file, `a/b` present).
/// Items are `(rel_path, is_directory)`.
///
/// # Errors
/// The first rule broken.
pub fn check_paths<'a>(paths: impl Iterator<Item = (&'a str, bool)>) -> Result<(), &'static str> {
    let mut all = HashSet::new();
    let mut files = HashSet::new();
    let mut lowered = Vec::new();
    for (p, is_dir) in paths {
        validate_rel_path(p)?;
        let l = p.to_lowercase();
        if !all.insert(l.clone()) {
            return Err("duplicate path");
        }
        if !is_dir {
            files.insert(l.clone());
        }
        lowered.push(l);
    }
    for l in &lowered {
        let mut prefix = String::new();
        let comps: Vec<&str> = l.split('/').collect();
        for c in &comps[..comps.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(c);
            if files.contains(&prefix) {
                return Err("a file is also used as a folder");
            }
        }
    }
    Ok(())
}

/// Joins a validated `rel_path` under `dest`, component by component.
#[must_use]
pub fn local_path(dest: &Path, rel: &str) -> PathBuf {
    let mut p = dest.to_path_buf();
    for c in rel.split('/') {
        p.push(c);
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_paths() {
        for p in ["a.txt", "photos/2026/IMG_0001.HEIC", "Résumé.pdf", "日本語/ファイル.txt", ".hidden", "a b/c d.txt"]
        {
            assert_eq!(validate_rel_path(p), Ok(()), "{p}");
        }
    }

    #[test]
    fn rejects_traversal_and_platform_traps() {
        for p in [
            "",
            "/etc/passwd",
            "a//b",
            "a/",
            "../x",
            "a/../../x",
            "./a",
            "a/.",
            "C:/x",
            "c:x",
            "a\\..\\b",
            "con",
            "CON.txt",
            "lpt9.log",
            "nul.tar.gz",
            "a/aux/b",
            "trailing.",
            "trailing ",
            "nul\u{0}byte",
            "tab\there",
            "esc\u{1b}[31m",
            "\u{200B}",
            "a/\u{FEFF}\u{200D}/b",
            "q?",
            "pipe|",
            "star*",
            "quote\"",
            "<lt",
            "gt>",
        ] {
            assert!(validate_rel_path(p).is_err(), "{p:?} should be rejected");
        }
        assert!(validate_rel_path(&"a".repeat(256)).is_err());
        assert!(validate_rel_path(&["a"; 65].join("/")).is_err());
        assert!(validate_rel_path(&format!("{}/x", "b".repeat(255))).is_ok());
    }

    #[test]
    fn rejects_text_direction_characters() {
        // U+202E makes this `.exe` display as "invoiceexe.pdf".
        assert_eq!(validate_rel_path("invoice\u{202E}fdp.exe"), Err("text-direction character in path"));
        assert!(validate_rel_path("docs/\u{2067}a\u{2069}/b.txt").is_err());
        for &c in qs_proto::text::BIDI_CONTROLS {
            assert!(validate_rel_path(&format!("a{c}b.txt")).is_err(), "U+{:04X}", c as u32);
        }
        // Right-to-left scripts are still fine.
        assert!(validate_rel_path("تقارير/تقرير.pdf").is_ok());
        assert!(validate_rel_path("מסמכים/דוח.pdf").is_ok());
    }

    #[test]
    fn rejects_non_nfc() {
        // "é" as e + combining acute (NFD).
        assert!(validate_rel_path("Re\u{0301}sume\u{0301}.pdf").is_err());
    }

    #[test]
    fn rejects_case_duplicates_and_file_folder_clashes() {
        assert!(check_paths([("A.txt", false), ("a.TXT", false)].into_iter()).is_err());
        assert!(check_paths([("a", false), ("a/b", false)].into_iter()).is_err());
        assert!(check_paths([("A", false), ("a/b", false)].into_iter()).is_err());
        assert!(check_paths([("a", true), ("a/b", false)].into_iter()).is_ok());
        assert!(check_paths([("a/b", false), ("a/c", false)].into_iter()).is_ok());
    }
}
