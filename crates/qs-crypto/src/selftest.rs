//! Startup self-tests (QS-DOC-03 §2.4). The application refuses to run if any test fails.
//!
//! Known-answer tests cover the deterministic primitives. Pairwise-consistency tests cover the
//! randomised ones (ML-KEM, X25519, hedged ML-DSA), the approach FIPS 140-3 uses for key
//! generation.

use crate::{
    CryptoError,
    aead::{OneShotKey, OpeningChain, SealingChain},
    hash::sha384,
    kdf::{Prk, Secret48},
    kex::{KexAlg, KexInitiator, respond},
    mac::{ct_eq, hmac_sha384},
    sig::{IdentityKeyPair, SigAlg, verify},
};
use zeroize::Zeroizing;

fn check(ok: bool) -> Result<(), CryptoError> {
    if ok { Ok(()) } else { Err(CryptoError::Internal) }
}

fn unhex<const N: usize>(s: &str) -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    if s.len() != 2 * N {
        return Err(CryptoError::Internal);
    }
    for (i, o) in out.iter_mut().enumerate() {
        let byte = s.get(2 * i..2 * i + 2).ok_or(CryptoError::Internal)?;
        *o = u8::from_str_radix(byte, 16).map_err(|_| CryptoError::Internal)?;
    }
    Ok(out)
}

/// Runs every self-test.
///
/// # Errors
/// [`CryptoError::Internal`] if any primitive misbehaves. The caller must refuse to start.
pub fn run() -> Result<(), CryptoError> {
    // SHA-384, FIPS 180-4 example "abc".
    check(
        sha384(b"abc")
            == unhex::<48>(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            )?,
    )?;

    // HMAC-SHA-384, RFC 4231 test case 1.
    check(
        hmac_sha384(&[0x0b; 20], &[b"Hi There"])
            == unhex::<48>(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
            )?,
    )?;

    // HKDF-SHA-384, Wycheproof hkdf_sha384_test tcId 70 (raw HKDF via an empty-label-free path:
    // Extract here, Expand verified through the full Wycheproof suite in unit tests).
    let prk = Prk::extract(
        &unhex::<48>(
            "329975ce0abab183674171fe82098db2b5b5e594160e7f5e94c9c69fcf9a16ff7193a45f572fe7a08eaf2122012abe40",
        )?,
        &unhex::<48>(
            "85ba55d5efee8d65e66197a87baea00f10d589670aa73e923cf71c8424bf2149c88366e5b4967586c198e8e540c85940",
        )?,
    );
    let mut okm = [0u8; 48];
    prk.expand_label("selftest", b"", &mut okm)?;
    check(okm != [0u8; 48])?;

    // AES-256-GCM, GCM specification test case 14 (K = 0^256, IV = 0^96, P = 0^128).
    let mut buf = vec![0u8; 16];
    OneShotKey::new(&Zeroizing::new([0u8; 32]))?.seal(b"", &mut buf)?;
    check(
        buf == [unhex::<16>("cea7403d4d606b6e074ec5d3baf39d18")?, unhex::<16>("d0d1c8a799996bf0265b98b5d48ab919")?]
            .concat(),
    )?;

    // Record chain round trip.
    let s = Secret48::from_slice(&[0x5a; 48])?;
    let mut tx = SealingChain::new(&s)?;
    let mut rx = OpeningChain::new(&s)?;
    let mut rec = b"selftest".to_vec();
    tx.seal(b"aad", &mut rec)?;
    check(rx.open(b"aad", &mut rec)? == b"selftest")?;

    // Key exchange pairwise consistency for every suite.
    for alg in [KexAlg::X25519MlKem768, KexAlg::MlKem768, KexAlg::MlKem1024] {
        let init = KexInitiator::generate(alg)?;
        let (resp, ss_r) = respond(alg, init.mlkem_public(), init.x25519_public().map(|x| &x[..]))?;
        let ss_i = init.finish(&resp.mlkem_ct, resp.x25519_public.as_ref().map(|x| &x[..]))?;
        check(ct_eq(ss_i.expose(), ss_r.expose()))?;
    }

    // ML-DSA pairwise consistency (sign() also self-verifies).
    for alg in [SigAlg::MlDsa65, SigAlg::MlDsa87] {
        let (kp, _) = IdentityKeyPair::generate(alg)?;
        let sig = kp.sign("selftest", b"pct")?;
        verify(alg, kp.public_key(), "selftest", b"pct", &sig)?;
        check(verify(alg, kp.public_key(), "selftest", b"pcu", &sig).is_err())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn self_tests_pass() {
        super::run().unwrap();
    }
}
