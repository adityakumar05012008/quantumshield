//! The QSH key schedule (QS-DOC-03 §7.3): TLS 1.3 with PSK = 0, SHA-384 and the `qs1 ` labels.
//! Also the PQ-rekey derivation (§9) and pairing-invitation keys (§5.1).

use qs_crypto::{
    CryptoError,
    hash::{Digest, sha384},
    kdf::{Prk, SECRET_LEN, Secret48},
    kex::SharedSecret,
    mac::{hmac_sha384, verify_hmac_sha384},
};
use zeroize::Zeroizing;

/// `TH("")`, the transcript hash of no messages, used by `Derive-Secret(X, "derived", "")`.
fn empty_hash() -> Digest {
    sha384(b"")
}

/// Handshake-phase secrets: the handshake traffic secrets, the Finished keys, and the master
/// secret. Everything is zeroised on drop. (The PRK bytes live inside aws-lc.)
pub struct HandshakeSecrets {
    /// `i_hs`: protects I's encrypted handshake records.
    pub i_hs: Secret48,
    /// `r_hs`: protects R's encrypted handshake records.
    pub r_hs: Secret48,
    fk_i: Secret48,
    fk_r: Secret48,
    ms: Prk,
}

/// Derives everything from the KEM output and `TH(CB..ServerHello)`.
/// The caller drops `ikm` right after this call, which zeroises it (§7.3 erasure).
///
/// # Errors
/// [`CryptoError`] on library failure.
pub fn handshake_secrets(ikm: &SharedSecret, th_sh: &Digest) -> Result<HandshakeSecrets, CryptoError> {
    let zero = Secret48::zero();
    let es = Prk::extract(zero.expose(), zero.expose());
    let des = es.derive_secret("derived", &empty_hash())?;
    let hs = Prk::extract(des.expose(), ikm.expose());
    let i_hs = hs.derive_secret("i hs traffic", th_sh)?;
    let r_hs = hs.derive_secret("r hs traffic", th_sh)?;
    let fk_i = Prk::from_secret(&i_hs).expand_label_secret("finished", b"")?;
    let fk_r = Prk::from_secret(&r_hs).expand_label_secret("finished", b"")?;
    let dhs = hs.derive_secret("derived", &empty_hash())?;
    let ms = Prk::extract(dhs.expose(), zero.expose());
    Ok(HandshakeSecrets { i_hs, r_hs, fk_i, fk_r, ms })
}

/// Which side's Finished key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The initiator, I.
    Initiator,
    /// The responder, R.
    Responder,
}

impl HandshakeSecrets {
    fn fk(&self, side: Side) -> &Secret48 {
        match side {
            Side::Initiator => &self.fk_i,
            Side::Responder => &self.fk_r,
        }
    }

    /// `Finished = HMAC(fk_side, TH)`.
    #[must_use]
    pub fn finished(&self, side: Side, th: &Digest) -> [u8; 48] {
        hmac_sha384(self.fk(side).expose(), &[th])
    }

    /// Verifies a received Finished in constant time.
    ///
    /// # Errors
    /// [`CryptoError::VerificationFailed`] on mismatch.
    pub fn verify_finished(&self, side: Side, th: &Digest, tag: &[u8]) -> Result<(), CryptoError> {
        verify_hmac_sha384(self.fk(side).expose(), &[th], tag)
    }

    /// Application secrets from `TH_f = TH(CB..Finished_I)`. Consumes the handshake secrets.
    ///
    /// # Errors
    /// [`CryptoError`] on library failure.
    pub fn into_app_secrets(self, th_f: &Digest) -> Result<AppSecrets, CryptoError> {
        AppSecrets::derive(&self.ms, th_f)
    }
}

/// The secrets of one key epoch: four chain secrets, the exporter master and the rekey chaining
/// value. Epoch 0 comes from the handshake (§7.3), epoch n+1 from a PQ rekey (§9).
pub struct AppSecrets {
    /// I→R control chain.
    pub i_ctl: Secret48,
    /// R→I control chain.
    pub r_ctl: Secret48,
    /// I→R bulk chain.
    pub i_bulk: Secret48,
    /// R→I bulk chain.
    pub r_bulk: Secret48,
    /// Exporter master secret (`exp master`).
    pub ems: Secret48,
    /// PQ-rekey chaining value (`rekey chain`).
    pub rc: Secret48,
}

impl AppSecrets {
    fn derive(prk: &Prk, th: &Digest) -> Result<Self, CryptoError> {
        Ok(Self {
            i_ctl: prk.expand_label_secret("i ctl traffic", th)?,
            r_ctl: prk.expand_label_secret("r ctl traffic", th)?,
            i_bulk: prk.expand_label_secret("i bulk traffic", th)?,
            r_bulk: prk.expand_label_secret("r bulk traffic", th)?,
            ems: prk.expand_label_secret("exp master", th)?,
            rc: prk.expand_label_secret("rekey chain", th)?,
        })
    }

    /// PQ rekey (§9): `RS = Extract(salt = RC_n, IKM = ss')`, every secret expanded from `RS`
    /// with `RTH = H(RekeyInit ‖ RekeyResp)` as context.
    ///
    /// # Errors
    /// [`CryptoError`] on library failure.
    pub fn rekey(rc: &Secret48, ss: &SharedSecret, rth: &Digest) -> Result<Self, CryptoError> {
        Self::derive(&Prk::extract(rc.expose(), ss.expose()), rth)
    }
}

/// `session_id = HKDF-Expand-Label(EMS, "session id", "", 16)`.
///
/// # Errors
/// [`CryptoError`] on library failure.
pub fn session_id(ems: &Secret48) -> Result<[u8; 16], CryptoError> {
    Ok(*Prk::from_secret(ems).expand_label_key::<16>("session id", b"")?)
}

/// `K_sig = HKDF-Expand-Label(EMS, "signaling key", "", 32)` (§5.3, §6).
///
/// # Errors
/// [`CryptoError`] on library failure.
pub fn signaling_key(ems: &Secret48) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    Prk::from_secret(ems).expand_label_key::<32>("signaling key", b"")
}

/// An invitation (QS-DOC-03 §5.1): the 32-byte secret PS from the QR code and its
/// 16-byte invitation ID. Held by the inviter while the invitation is live, and by the joiner
/// after scanning it. Zeroised on drop.
pub struct Invitation {
    invitation_id: [u8; 16],
    ps: Zeroizing<[u8; 32]>,
}

impl Invitation {
    /// Creates a fresh invitation (inviter side).
    ///
    /// # Errors
    /// [`CryptoError::Internal`] if the RNG fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self { invitation_id: qs_crypto::rand::array()?, ps: qs_crypto::rand::secret_array()? })
    }

    /// Rebuilds an invitation from a scanned QR payload (joiner side).
    #[must_use]
    pub fn from_parts(invitation_id: [u8; 16], ps: Zeroizing<[u8; 32]>) -> Self {
        Self { invitation_id, ps }
    }

    /// A second handle to the same invitation (the inviter hands one to each attempt).
    pub(crate) fn duplicate(&self) -> Self {
        Self { invitation_id: self.invitation_id, ps: Zeroizing::new(*self.ps) }
    }

    /// The invitation ID (sent in `ClientHello.pairing_ref`).
    #[must_use]
    pub fn id(&self) -> &[u8; 16] {
        &self.invitation_id
    }

    /// The invitation secret, for building the QR payload only.
    #[must_use]
    pub fn secret(&self) -> &[u8; 32] {
        &self.ps
    }

    fn prk(&self) -> Prk {
        Prk::extract(&self.invitation_id, self.ps.as_ref())
    }

    /// `inv_mailbox = HKDF-Expand-Label(inv_prk, "invite mailbox", "", 32)`.
    ///
    /// # Errors
    /// [`CryptoError`] on library failure.
    pub fn mailbox(&self) -> Result<[u8; 32], CryptoError> {
        Ok(*self.prk().expand_label_key::<32>("invite mailbox", b"")?)
    }

    /// `K_inv_sig = HKDF-Expand-Label(inv_prk, "invite signaling", "", 32)`.
    ///
    /// # Errors
    /// [`CryptoError`] on library failure.
    pub fn signaling_key(&self) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        self.prk().expand_label_key::<32>("invite signaling", b"")
    }

    /// The two identities on the line for pairing across networks (QS-DOC-05 §12.4), the
    /// inviter's and then the joiner's, as Ed25519 seeds:
    ///
    /// ```text
    /// HKDF-Expand-Label(inv_prk, "invite line key", "inviter" | "joiner", 32)
    /// ```
    ///
    /// Whoever holds the invitation can derive both, and nobody else either: they let the two
    /// devices find each other. Pairing itself is protected by QSH and the PairProof, as on the
    /// local network.
    ///
    /// # Errors
    /// [`CryptoError`] on library failure.
    #[allow(clippy::type_complexity)]
    pub fn line_seeds(&self) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), CryptoError> {
        let seed = |role: &[u8]| self.prk().expand_label_key::<32>("invite line key", role);
        Ok((seed(b"inviter")?, seed(b"joiner")?))
    }

    /// `PairProof = HMAC(HKDF-Expand-Label(inv_prk, "pair proof", "", 48), TH(CB..IdentityVerify_I))`.
    ///
    /// # Errors
    /// [`CryptoError`] on library failure.
    pub fn pair_proof(&self, th: &Digest) -> Result<[u8; 48], CryptoError> {
        let key = self.prk().expand_label_key::<SECRET_LEN>("pair proof", b"")?;
        Ok(hmac_sha384(key.as_ref(), &[th]))
    }

    /// Verifies a received PairProof in constant time.
    ///
    /// # Errors
    /// [`CryptoError::VerificationFailed`] on mismatch.
    pub fn verify_pair_proof(&self, th: &Digest, proof: &[u8]) -> Result<(), CryptoError> {
        let key = self.prk().expand_label_key::<SECRET_LEN>("pair proof", b"")?;
        verify_hmac_sha384(key.as_ref(), &[th], proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qs_crypto::kex::{KexAlg, KexInitiator, respond};

    fn shared() -> (SharedSecret, SharedSecret) {
        let i = KexInitiator::generate(KexAlg::MlKem768).unwrap();
        let (resp, ss_r) = respond(KexAlg::MlKem768, i.mlkem_public(), None).unwrap();
        (i.finish(&resp.mlkem_ct, None).unwrap(), ss_r)
    }

    #[test]
    fn both_sides_agree_and_transcripts_separate() {
        let (a, b) = shared();
        let th = sha384(b"transcript");
        let ha = handshake_secrets(&a, &th).unwrap();
        let hb = handshake_secrets(&b, &th).unwrap();
        assert_eq!(ha.i_hs.expose(), hb.i_hs.expose());
        assert_ne!(ha.i_hs.expose(), ha.r_hs.expose());
        let fin = ha.finished(Side::Responder, &th);
        hb.verify_finished(Side::Responder, &th, &fin).unwrap();
        assert!(hb.verify_finished(Side::Initiator, &th, &fin).is_err());

        let other = handshake_secrets(&a, &sha384(b"other")).unwrap();
        assert_ne!(other.i_hs.expose(), ha.i_hs.expose());

        let th_f = sha384(b"finished");
        let sa = ha.into_app_secrets(&th_f).unwrap();
        let sb = hb.into_app_secrets(&th_f).unwrap();
        assert_eq!(sa.i_ctl.expose(), sb.i_ctl.expose());
        let all = [&sa.i_ctl, &sa.r_ctl, &sa.i_bulk, &sa.r_bulk, &sa.ems, &sa.rc];
        for (x, s) in all.iter().enumerate() {
            for t in &all[x + 1..] {
                assert_ne!(s.expose(), t.expose(), "all epoch secrets must differ");
            }
        }
        assert_eq!(session_id(&sa.ems).unwrap(), session_id(&sb.ems).unwrap());
    }

    #[test]
    fn rekey_depends_on_chain_value_and_fresh_secret() {
        let (a, b) = shared();
        let rc = Secret48::from_slice(&[1; 48]).unwrap();
        let rth = sha384(b"rth");
        let x = AppSecrets::rekey(&rc, &a, &rth).unwrap();
        let y = AppSecrets::rekey(&rc, &b, &rth).unwrap();
        assert_eq!(x.i_bulk.expose(), y.i_bulk.expose());
        let z = AppSecrets::rekey(&Secret48::from_slice(&[2; 48]).unwrap(), &a, &rth).unwrap();
        assert_ne!(x.i_bulk.expose(), z.i_bulk.expose());
        let (c, _) = shared();
        assert_ne!(x.rc.expose(), AppSecrets::rekey(&rc, &c, &rth).unwrap().rc.expose());
    }

    #[test]
    fn invitation_keys() {
        let inv = Invitation::generate().unwrap();
        let joiner = Invitation::from_parts(*inv.id(), Zeroizing::new(*inv.secret()));
        assert_eq!(inv.mailbox().unwrap(), joiner.mailbox().unwrap());
        assert_eq!(*inv.signaling_key().unwrap(), *joiner.signaling_key().unwrap());
        let th = sha384(b"t");
        inv.verify_pair_proof(&th, &joiner.pair_proof(&th).unwrap()).unwrap();
        let wrong = Invitation::from_parts(*inv.id(), Zeroizing::new([0; 32]));
        assert!(inv.verify_pair_proof(&th, &wrong.pair_proof(&th).unwrap()).is_err());
        assert_ne!(inv.mailbox().unwrap(), *inv.signaling_key().unwrap());
    }

    #[test]
    fn both_devices_derive_the_same_two_line_identities_from_an_invitation() {
        let inv = Invitation::generate().unwrap();
        let joiner = Invitation::from_parts(*inv.id(), Zeroizing::new(*inv.secret()));
        let (a, b) = inv.line_seeds().unwrap();
        assert_eq!((*a, *b), joiner.line_seeds().map(|(a, b)| (*a, *b)).unwrap());
        // Different for each role, and no other key of the invitation.
        assert_ne!(*a, *b);
        for seed in [*a, *b] {
            assert!(seed != inv.mailbox().unwrap() && seed != *inv.signaling_key().unwrap() && seed != *inv.secret());
        }
        // Another secret under the same ID gives others: the ID alone is of no use.
        let guess = Invitation::from_parts(*inv.id(), Zeroizing::new([0; 32]));
        assert_ne!(*guess.line_seeds().unwrap().0, *a);
    }
}
