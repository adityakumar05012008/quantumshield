//! Shared harness: identities, configurations, and an in-memory "network" that shuttles bytes
//! between two sans-IO endpoints.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use qs_crypto::sig::{IdentityKeyPair, SigAlg};
use qs_proto::{
    Event, IdentityFields, Initiator, InitiatorConfig, Invitation, Limits, LocalIdentity, Platform, ProtocolError,
    Responder, ResponderConfig, Session, Status, Stream, Suite, Target, TrustedPeer,
};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const CB: [u8; 48] = [0xCB; 48];

pub fn device(name: &str, alg: SigAlg, profile: Suite) -> Arc<LocalIdentity> {
    let (kp, _seed) = IdentityKeyPair::generate(alg).unwrap();
    let fields = IdentityFields {
        created_at: 1_765_000_000,
        display_name: name.to_owned(),
        platform: Platform::MacOs,
        profile_suite: profile,
        supported_suites: Suite::ALL.to_vec(),
        doc_serial: 1,
    };
    Arc::new(LocalIdentity::new(kp, fields).unwrap())
}

pub fn std_device(name: &str) -> Arc<LocalIdentity> {
    device(name, SigAlg::MlDsa65, Suite::Standard)
}

pub fn trusted(of: &LocalIdentity, suite: Suite) -> TrustedPeer {
    TrustedPeer {
        device_id: *of.doc().device_id(),
        sig_alg: of.doc().sig_alg(),
        sig_pk: of.doc().sig_pk().to_vec(),
        pinned_suite: suite,
        revoked: false,
    }
}

pub fn copy_invitation(inv: &Invitation) -> Invitation {
    Invitation::from_parts(*inv.id(), Zeroizing::new(*inv.secret()))
}

pub fn initiator_cfg(me: &Arc<LocalIdentity>, target: Target) -> InitiatorConfig {
    InitiatorConfig { identity: me.clone(), target, channel_binding: CB, limits: Limits::default() }
}

pub fn responder_cfg(me: &Arc<LocalIdentity>, expected: Option<TrustedPeer>) -> ResponderConfig {
    ResponderConfig {
        identity: me.clone(),
        channel_binding: CB,
        enabled_suites: Suite::ALL.to_vec(),
        expected_peer: expected,
        invitation: None,
        manual_pairing_open: false,
        limits: Limits::default(),
    }
}

/// Which endpoint failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    I,
    R,
}

/// A recorded handshake: every flight in order.
#[derive(Default, Debug)]
pub struct Wire {
    pub i_to_r: Vec<Vec<u8>>,
    pub r_to_i: Vec<Vec<u8>>,
}

/// Shuttles bytes until both sides stop producing output. `tamper` may rewrite each flight.
pub fn run_with(
    i: &mut Initiator,
    r: &mut Responder,
    mut tamper: impl FnMut(Who, usize, &mut Vec<u8>),
) -> Result<Wire, (Who, ProtocolError)> {
    let mut wire = Wire::default();
    loop {
        let mut out_i = i.take_output();
        let mut out_r = r.take_output();
        if out_i.is_empty() && out_r.is_empty() {
            return Ok(wire);
        }
        if !out_i.is_empty() {
            tamper(Who::I, wire.i_to_r.len(), &mut out_i);
            wire.i_to_r.push(out_i.clone());
            r.feed(&out_i).map_err(|e| (Who::R, e))?;
        }
        if !out_r.is_empty() {
            tamper(Who::R, wire.r_to_i.len(), &mut out_r);
            wire.r_to_i.push(out_r.clone());
            i.feed(&out_r).map_err(|e| (Who::I, e))?;
        }
    }
}

/// Runs a full handshake and returns both sessions, or the first failure.
pub fn handshake(
    i_cfg: InitiatorConfig,
    r_cfg: ResponderConfig,
    tamper: impl FnMut(Who, usize, &mut Vec<u8>),
) -> Result<(Session, Session), (Who, ProtocolError)> {
    let mut i = Initiator::start(i_cfg).map_err(|e| (Who::I, e))?;
    let mut r = Responder::new(r_cfg);
    run_with(&mut i, &mut r, tamper)?;
    let si = i.finish().map_err(|e| (Who::I, e))?.0;
    let sr = r.finish().map_err(|e| (Who::R, e))?.0;
    Ok((si, sr))
}

/// Feeds `i`/`r` statuses for tests that need them.
pub fn complete(status: Status) -> bool {
    status == Status::Complete
}

/// Two paired Standard devices with an established session.
pub fn session_pair(suite: Suite, alg: SigAlg, limits: Limits) -> (Session, Session) {
    let a = device("Alice laptop", alg, suite);
    let b = device("Bob desktop", alg, suite);
    let mut i_cfg = initiator_cfg(&a, Target::Session(trusted(&b, suite)));
    i_cfg.limits = limits;
    let mut r_cfg = responder_cfg(&b, Some(trusted(&a, suite)));
    r_cfg.limits = limits;
    handshake(i_cfg, r_cfg, |_, _, _| {}).unwrap()
}

/// Moves all pending output between two sessions until quiet. Returns (events at a, events at b).
pub fn pump(a: &mut Session, b: &mut Session) -> Result<(Vec<Event>, Vec<Event>), ProtocolError> {
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    loop {
        let mut moved = false;
        for s in [Stream::Control, Stream::Bulk] {
            let out = a.take_output(s);
            if !out.is_empty() {
                moved = true;
                eb.extend(b.feed(s, &out)?);
            }
            let out = b.take_output(s);
            if !out.is_empty() {
                moved = true;
                ea.extend(a.feed(s, &out)?);
            }
        }
        if !moved {
            return Ok((ea, eb));
        }
    }
}
