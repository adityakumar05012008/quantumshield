//! Which received files can run code when opened (apps, installers, scripts, disk images,
//! documents with macros), so the receiver can be warned before accepting.
//!
//! This is a list of names, not a check of contents: a file can be harmful under any name, and
//! most files on this list are harmless. It exists so that a program arriving where the user
//! expected a document is noticed. Received files are also never executable and are marked as
//! downloaded (`fsops`), so the operating system asks before running them.

/// Extensions (lower case, without the dot) of files that run code or install something when
/// opened, on macOS, Windows, Linux, Android or iOS.
const RUNNABLE: &[&str] = &[
    // macOS
    "app",
    "command",
    "tool",
    "pkg",
    "mpkg",
    "dmg",
    "workflow",
    "action",
    "scpt",
    "scptd",
    "applescript",
    "terminal",
    "prefpane",
    "kext",
    "dylib",
    "bundle",
    "plugin",
    "saver",
    "mobileconfig",
    "shortcut",
    "webloc",
    "inetloc",
    // Windows
    "exe",
    "com",
    "scr",
    "msi",
    "msix",
    "msp",
    "appx",
    "appxbundle",
    "cpl",
    "dll",
    "hta",
    "lnk",
    "pif",
    "reg",
    "inf",
    "url",
    "application",
    "gadget",
    "chm",
    "xll",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "library-ms",
    "settingcontent-ms",
    // Linux
    "deb",
    "rpm",
    "appimage",
    "run",
    "bin",
    "desktop",
    "snap",
    "flatpak",
    "so",
    // Scripts
    "sh",
    "bash",
    "zsh",
    "csh",
    "ksh",
    "fish",
    "py",
    "pyw",
    "pyc",
    "rb",
    "pl",
    "php",
    "js",
    "mjs",
    "jse",
    "vbs",
    "vbe",
    "vb",
    "wsf",
    "wsh",
    "ws",
    "ps1",
    "psm1",
    "psd1",
    "bat",
    "cmd",
    "lua",
    "tcl",
    "jar",
    "jnlp",
    // Android and iOS: app packages and the split-package bundles side-loading tools install
    "apk",
    "apks",
    "apkm",
    "xapk",
    "ipa",
    // Office documents that carry macros
    "docm",
    "dotm",
    "xlsm",
    "xltm",
    "xlam",
    "pptm",
    "potm",
    "ppam",
    "sldm",
];

/// Characters that change how a name is displayed without being visible (right-to-left
/// overrides and the like), used to make "invoice\u{202E}fdp.exe" look like "invoiceexe.pdf".
/// Received paths refuse them already (`path`); this covers names checked before that.
fn hides_order(c: char) -> bool {
    qs_proto::text::is_bidi_control(c)
}

fn flagged(part: &str) -> bool {
    part.chars().any(hides_order)
        || part
            .rsplit_once('.')
            .is_some_and(|(stem, ext)| !stem.is_empty() && RUNNABLE.iter().any(|r| r.eq_ignore_ascii_case(ext)))
}

/// The part of a received entry's path (manifest path, `/`-separated) that can run code when
/// opened: up to the first file or folder with a runnable extension (an `.app` is a folder), or
/// whose name hides its real order. `None` for an ordinary entry.
#[must_use]
pub fn runnable_part(rel_path: &str) -> Option<&str> {
    let mut end = 0;
    for part in rel_path.split('/') {
        end += part.len();
        if flagged(part) {
            return rel_path.get(..end);
        }
        end += 1;
    }
    None
}

/// Whether a received entry can run code when opened ([`runnable_part`]).
#[must_use]
pub fn may_run_code(rel_path: &str) -> bool {
    runnable_part(rel_path).is_some()
}

/// The name as it should be shown: order-changing characters made visible.
#[must_use]
pub fn visible(rel_path: &str) -> String {
    qs_proto::text::neutralize_bidi(rel_path).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_scripts_and_installers_are_flagged() {
        for p in [
            "setup.exe",
            "Install.PKG",
            "tool.command",
            "run.sh",
            "Photos.app/Contents/MacOS/Photos",
            "Photos.app",
            "docs/report.docm",
            "image.dmg",
            "profile.mobileconfig",
            "deploy.ps1",
            "Download/game.APK",
            "bundle.xapk",
            "App.ipa",
        ] {
            assert!(may_run_code(p), "{p}");
        }
    }

    #[test]
    fn ordinary_files_are_not() {
        for p in
            ["report.pdf", "photo.jpeg", "notes.txt", "archive.tar.gz", "README", ".bashrc", "app", "a.application.pdf"]
        {
            assert!(!may_run_code(p), "{p}");
        }
    }

    #[test]
    fn the_runnable_part_is_the_bundle_not_the_file_inside() {
        assert_eq!(runnable_part("x/Photos.app/Contents/MacOS/Photos"), Some("x/Photos.app"));
        assert_eq!(runnable_part("x/y/run.sh"), Some("x/y/run.sh"));
        assert_eq!(runnable_part("x/y/notes.txt"), None);
    }

    #[test]
    fn hidden_order_is_flagged_and_made_visible() {
        let disguised = "invoice\u{202E}fdp.exe";
        assert!(may_run_code(disguised));
        assert!(may_run_code("photo\u{202E}gpj.txt"), "any order override, whatever the extension");
        assert_eq!(visible(disguised), "invoice\u{FFFD}fdp.exe");
    }
}
