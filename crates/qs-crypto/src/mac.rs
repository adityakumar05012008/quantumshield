//! HMAC-SHA-384 and constant-time comparison.

use crate::CryptoError;
use aws_lc_rs::{constant_time, hmac};

/// HMAC-SHA-384 tag length.
pub const MAC_LEN: usize = 48;

/// HMAC-SHA-384 over the concatenation of `parts`.
#[must_use]
pub fn hmac_sha384(key: &[u8], parts: &[&[u8]]) -> [u8; MAC_LEN] {
    let k = hmac::Key::new(hmac::HMAC_SHA384, key);
    let mut ctx = hmac::Context::with_key(&k);
    for p in parts {
        ctx.update(p);
    }
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

/// Verifies an HMAC-SHA-384 tag in constant time.
///
/// # Errors
/// [`CryptoError::VerificationFailed`] if the tag does not match (or has the wrong length).
pub fn verify_hmac_sha384(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> Result<(), CryptoError> {
    let expected = hmac_sha384(key, parts);
    if ct_eq(&expected, tag) { Ok(()) } else { Err(CryptoError::VerificationFailed) }
}

/// Constant-time equality for equal-length inputs. Different lengths compare unequal
/// (lengths are public in every QuantumShield use).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wycheproof::{
        TestResult,
        mac::{TestName, TestSet},
    };

    #[test]
    fn rfc4231_test_case_1() {
        let tag = hmac_sha384(&[0x0b; 20], &[b"Hi There"]);
        assert_eq!(
            hex::encode(tag),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        );
    }

    #[test]
    fn wycheproof_hmac_sha384() {
        let set = TestSet::load(TestName::HmacSha384).unwrap();
        let mut checked = 0;
        for group in &set.test_groups {
            let tag_bytes = group.tag_size / 8;
            for t in &group.tests {
                let full = hmac_sha384(&t.key, &[&t.msg]);
                let matches = t.tag.len() == tag_bytes && ct_eq(&full[..tag_bytes], &t.tag);
                match t.result {
                    TestResult::Valid => assert!(matches, "tcId {}", t.tc_id),
                    TestResult::Invalid => assert!(!matches, "tcId {}", t.tc_id),
                    TestResult::Acceptable => {}
                }
                if tag_bytes == MAC_LEN && t.result == TestResult::Valid {
                    verify_hmac_sha384(&t.key, &[&t.msg], &t.tag).unwrap();
                }
                checked += 1;
            }
        }
        assert!(checked > 50, "too few vectors: {checked}");
    }

    #[test]
    fn verify_rejects_modified_and_truncated_tags() {
        let tag = hmac_sha384(b"k", &[b"a", b"b"]);
        verify_hmac_sha384(b"k", &[b"ab"], &tag).unwrap();
        let mut bad = tag;
        bad[47] ^= 1;
        assert!(verify_hmac_sha384(b"k", &[b"ab"], &bad).is_err());
        assert!(verify_hmac_sha384(b"k", &[b"ab"], &tag[..47]).is_err());
        assert!(verify_hmac_sha384(b"other", &[b"ab"], &tag).is_err());
    }
}
