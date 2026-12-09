//! Suites (UI: profiles) and the pairing-time pinning rule (QS-DOC-03 §2.2).

use qs_crypto::{kex::KexAlg, sig::SigAlg};

/// A QSH cipher suite. There is no negotiation: each device pair is pinned to one suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    /// `0x0101` `QS1_X25519MLKEM768_AES256GCM_SHA384`. UI profile "Standard" (default).
    Standard,
    /// `0x0102` `QS1_MLKEM768_AES256GCM_SHA384`. UI profile "Post-quantum only".
    PqOnly,
    /// `0x0103` `QS1_MLKEM1024_AES256GCM_SHA384`. UI profile "High". Requires ML-DSA-87 on both devices.
    High,
}

impl Suite {
    /// All suites, in policy order (weakest policy first).
    pub const ALL: [Suite; 3] = [Suite::Standard, Suite::PqOnly, Suite::High];

    /// Wire identifier.
    #[must_use]
    pub fn id(self) -> u16 {
        match self {
            Self::Standard => 0x0101,
            Self::PqOnly => 0x0102,
            Self::High => 0x0103,
        }
    }

    /// Parses a wire identifier. Unknown identifiers are rejected (no fallback).
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0101 => Some(Self::Standard),
            0x0102 => Some(Self::PqOnly),
            0x0103 => Some(Self::High),
            _ => None,
        }
    }

    /// The suite's key exchange.
    #[must_use]
    pub fn kex(self) -> KexAlg {
        match self {
            Self::Standard => KexAlg::X25519MlKem768,
            Self::PqOnly => KexAlg::MlKem768,
            Self::High => KexAlg::MlKem1024,
        }
    }

    /// Policy order used by the pinning rule: High > PQ-only > Standard. This is a policy
    /// order, not a claim that PQ-only is stronger than hybrid in every respect (QS-DOC-03 §16).
    fn policy_rank(self) -> u8 {
        match self {
            Self::Standard => 0,
            Self::PqOnly => 1,
            Self::High => 2,
        }
    }

    /// Whether an identity using `alg` may take part in a session under this suite.
    #[must_use]
    pub fn permits(self, alg: SigAlg) -> bool {
        match self {
            Self::High => alg == SigAlg::MlDsa87,
            Self::Standard | Self::PqOnly => true,
        }
    }
}

/// Why two devices cannot be pinned to a common suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinError {
    /// The stricter profile is High but at least one identity is ML-DSA-65.
    /// UI text: "the other device must also use the High profile".
    HighRequiresMlDsa87,
    /// One device does not support the suite the pinning rule selects.
    Unsupported,
}

/// One device's inputs to the pinning rule.
#[derive(Debug, Clone, Copy)]
pub struct PinInput<'a> {
    /// The device's configured profile.
    pub profile: Suite,
    /// The device's identity signature algorithm.
    pub sig_alg: SigAlg,
    /// Suites the device supports.
    pub supported: &'a [Suite],
}

/// The pairing-time pinning rule: the stricter of the two profiles, which both devices must
/// support and whose signature requirement both identities must meet. Nothing is silently
/// weakened: if the stricter profile cannot be used, pairing fails.
///
/// # Errors
/// [`PinError`] if the stricter profile is unusable by either device.
pub fn pin_suite(a: PinInput<'_>, b: PinInput<'_>) -> Result<Suite, PinError> {
    let suite = if a.profile.policy_rank() >= b.profile.policy_rank() { a.profile } else { b.profile };
    if !suite.permits(a.sig_alg) || !suite.permits(b.sig_alg) {
        return Err(PinError::HighRequiresMlDsa87);
    }
    if !a.supported.contains(&suite) || !b.supported.contains(&suite) {
        return Err(PinError::Unsupported);
    }
    Ok(suite)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(profile: Suite, sig_alg: SigAlg) -> PinInput<'static> {
        PinInput { profile, sig_alg, supported: &Suite::ALL }
    }

    #[test]
    fn ids_roundtrip_and_unknown_rejected() {
        for s in Suite::ALL {
            assert_eq!(Suite::from_id(s.id()), Some(s));
        }
        assert_eq!(Suite::from_id(0x0100), None);
        assert_eq!(Suite::from_id(0x0104), None);
    }

    #[test]
    fn pinning_takes_the_stricter_profile() {
        use SigAlg::{MlDsa65 as D65, MlDsa87 as D87};
        assert_eq!(pin_suite(input(Suite::Standard, D65), input(Suite::Standard, D65)), Ok(Suite::Standard));
        assert_eq!(pin_suite(input(Suite::Standard, D65), input(Suite::PqOnly, D65)), Ok(Suite::PqOnly));
        assert_eq!(pin_suite(input(Suite::PqOnly, D65), input(Suite::Standard, D87)), Ok(Suite::PqOnly));
        assert_eq!(pin_suite(input(Suite::High, D87), input(Suite::Standard, D87)), Ok(Suite::High));
        assert_eq!(pin_suite(input(Suite::High, D87), input(Suite::Standard, D65)), Err(PinError::HighRequiresMlDsa87));
        let only_standard = [Suite::Standard];
        let limited = PinInput { profile: Suite::Standard, sig_alg: D65, supported: &only_standard };
        assert_eq!(pin_suite(input(Suite::PqOnly, D65), limited), Err(PinError::Unsupported));
    }
}
