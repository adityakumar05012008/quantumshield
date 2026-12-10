//! Names shown to people must look like what they are.
//!
//! Unicode's bidirectional formatting characters (UAX #9) change the order in which the characters
//! around them are displayed. A file named `invoice` U+202E `fdp.exe` is an `.exe` file that Finder,
//! Explorer and this app's own interface show as `invoiceexe.pdf` (CWE-451, "right-to-left
//! override"). The same trick can make a device name read like another one.
//!
//! QuantumShield therefore refuses these characters in received file and folder names and in
//! names the user types, and shows any that come from a paired device or from storage as U+FFFD,
//! so they can neither reorder the name nor pass unnoticed.

use std::borrow::Cow;

/// The bidirectional formatting characters: ALM, LRM, RLM, LRE, RLE, PDF, LRO, RLO, LRI, RLI, FSI
/// and PDI.
pub const BIDI_CONTROLS: &[char] = &[
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}',
    '\u{2067}', '\u{2068}', '\u{2069}',
];

/// Whether `c` is a bidirectional formatting character.
#[must_use]
pub fn is_bidi_control(c: char) -> bool {
    BIDI_CONTROLS.contains(&c)
}

/// Whether `s` contains a bidirectional formatting character.
#[must_use]
pub fn has_bidi_control(s: &str) -> bool {
    s.chars().any(is_bidi_control)
}

/// `s` with every bidirectional formatting character replaced by U+FFFD; borrowed when it has none.
#[must_use]
pub fn neutralize_bidi(s: &str) -> Cow<'_, str> {
    if has_bidi_control(s) {
        Cow::Owned(s.chars().map(|c| if is_bidi_control(c) { '\u{FFFD}' } else { c }).collect())
    } else {
        Cow::Borrowed(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_bidi_control_is_found_and_ordinary_text_is_not() {
        for &c in BIDI_CONTROLS {
            assert!(has_bidi_control(&format!("a{c}b")), "U+{:04X}", c as u32);
        }
        // Right-to-left scripts themselves are fine: only the formatting characters are refused.
        for s in ["report.pdf", "Studio iMac", "تقرير.pdf", "דוח.pdf", "履歴書.docx", "café"] {
            assert!(!has_bidi_control(s), "{s}");
            assert!(matches!(neutralize_bidi(s), Cow::Borrowed(_)));
        }
    }

    #[test]
    fn an_override_is_shown_as_a_replacement_character() {
        assert_eq!(neutralize_bidi("invoice\u{202E}fdp.exe"), "invoice\u{FFFD}fdp.exe");
        assert_eq!(neutralize_bidi("\u{2067}Laptop\u{2069}"), "\u{FFFD}Laptop\u{FFFD}");
    }
}
