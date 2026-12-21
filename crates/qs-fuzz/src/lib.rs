//! Fuzz targets for every decoder and state machine that sees peer- or disk-controlled bytes.
//!
//! Each target takes arbitrary bytes, must never panic on its own account, and checks an
//! **oracle** with `assert!` (a failed assertion is a finding):
//!
//! | Target | Input | Oracle |
//! |---|---|---|
//! | [`decoders`] | selector byte + encoding | a successful decode re-encodes to exactly the input (canonical, strict) |
//! | [`invitation`] | invitation text | a parsed invitation re-encodes and re-parses to the same fields |
//! | [`handshake`] | mutation script | unmutated ⇒ both sides complete with one session ID; any mutated byte ⇒ not both complete |
//! | [`session`] | operation script | honest operations only ⇒ `feed` never fails and messages arrive in order |
//! | [`transfer`] | selector byte + encoding | transfer messages decode canonically; an accepted path never leaves the destination |
//! | [`network`] | selector byte + input | signaling plaintexts decode canonically; an envelope that opens re-seals to the same plaintext; invitation addresses round-trip and are listenable; coordination node frames both ways decode canonically; node addresses round-trip |
//! | [`storage`] | selector byte + file bytes | files on disk: a changed security log never verifies as anything but what was written; a sealed table opens only as the table and contents it was sealed with; `pending.db` and `history.db` plaintexts decode canonically; saved transfer state decodes without panicking or touching files |
//!
//! The same functions run under libFuzzer (`fuzz/`, nightly + cargo-fuzz) and under the stable
//! mutation runner in `tests/`.

use qs_crypto::sig::{IdentityKeyPair, SigAlg};
use qs_identity::{
    TrustStore,
    files::{KwkHeader, WrappedFile},
};
use qs_proto::{
    Event, IdentityDocument, IdentityFields, Initiator, InitiatorConfig, InvitationPayload, Limits, LocalIdentity,
    Platform, ProtocolError, Responder, ResponderConfig, Session, Stream, Suite, Target, TrustedPeer,
    messages::{
        ClientHello, IdentityVerify, KeyUpdate, RekeyShare, ServerHello, frame_handshake, handshake_frame_len,
        parse_handshake,
    },
};
use qs_wire::{Decode, Encode};
use std::sync::{Arc, OnceLock};

// ----------------------------------------------------------------------------------------------
// decoders
// ----------------------------------------------------------------------------------------------

fn roundtrip<T: for<'a> Decode<'a> + Encode>(input: &[u8]) {
    if let Ok(v) = T::from_bytes(input) {
        assert_eq!(v.to_bytes().ok().as_deref(), Some(input), "decode accepted a non-canonical encoding");
    }
}

/// Number of decoders [`decoders`] selects among.
pub const DECODER_COUNT: u8 = 10;

/// `data[0] % DECODER_COUNT` picks the decoder; the rest is its input.
pub fn decoders(data: &[u8]) {
    let Some((&sel, input)) = data.split_first() else { return };
    match sel % DECODER_COUNT {
        0 => roundtrip::<ClientHello>(input),
        1 => roundtrip::<ServerHello>(input),
        2 => roundtrip::<IdentityDocument>(input),
        3 => roundtrip::<IdentityVerify>(input),
        4 => roundtrip::<KeyUpdate>(input),
        5 => roundtrip::<RekeyShare>(input),
        6 => roundtrip::<KwkHeader>(input),
        7 => roundtrip::<WrappedFile>(input),
        8 => {
            if let Ok(store) = TrustStore::decode(input) {
                assert_eq!(store.encode().ok().as_deref().map(Vec::as_slice), Some(input), "trust store not canonical");
            }
        }
        _ => {
            if let Ok(Some(n)) = handshake_frame_len(input) {
                assert!(n <= input.len());
                let (ty, body) = parse_handshake(&input[..n]).unwrap_or_else(|e| unreachable(e));
                assert_eq!(frame_handshake(ty, body).ok().as_deref(), Some(&input[..n]));
            } else {
                // If the length helper refuses, the parser must refuse too.
                assert!(handshake_frame_len(input).is_err() || parse_handshake(input).is_err());
            }
        }
    }
}

#[allow(clippy::panic)] // a fuzz oracle failure
fn unreachable<E: core::fmt::Debug>(e: E) -> ! {
    panic!("frame length accepted but frame rejected: {e:?}")
}

// ----------------------------------------------------------------------------------------------
// invitation
// ----------------------------------------------------------------------------------------------

/// Invitation text. An even first byte prefixes `QS1INV:` so the base32 body is reached.
pub fn invitation(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else { return };
    let body = String::from_utf8_lossy(rest);
    let text = if first % 2 == 0 { format!("QS1INV:{body}") } else { body.into_owned() };
    let Ok(p) = InvitationPayload::parse(&text, 0) else { return };
    let Ok(again) = p.to_text() else { return };
    let q = InvitationPayload::parse(&again, 0);
    assert!(q.is_ok(), "re-encoded invitation did not parse");
    if let Ok(q) = q {
        assert_eq!(q.inviter, p.inviter);
        assert_eq!(q.invitation.id(), p.invitation.id());
        assert_eq!(q.invitation.secret(), p.invitation.secret());
        assert_eq!((q.expires_at, &q.server_url), (p.expires_at, &p.server_url));
    }
}

// ----------------------------------------------------------------------------------------------
// shared identities
// ----------------------------------------------------------------------------------------------

/// Two Standard-profile identities, generated once per process.
#[must_use]
pub fn devices() -> &'static (Arc<LocalIdentity>, Arc<LocalIdentity>) {
    static DEVICES: OnceLock<(Arc<LocalIdentity>, Arc<LocalIdentity>)> = OnceLock::new();
    DEVICES.get_or_init(|| (make_device("Fuzz A"), make_device("Fuzz B")))
}

#[allow(clippy::panic)] // setup failure in a fuzz harness
fn make_device(name: &str) -> Arc<LocalIdentity> {
    let fields = IdentityFields {
        created_at: 1_765_000_000,
        display_name: name.to_owned(),
        platform: Platform::Linux,
        profile_suite: Suite::Standard,
        supported_suites: Suite::ALL.to_vec(),
        doc_serial: 1,
    };
    match IdentityKeyPair::generate(SigAlg::MlDsa65).ok().and_then(|(kp, _)| LocalIdentity::new(kp, fields).ok()) {
        Some(d) => Arc::new(d),
        None => panic!("fuzz setup: identity generation failed"),
    }
}

fn pin(of: &LocalIdentity) -> TrustedPeer {
    TrustedPeer {
        device_id: *of.doc().device_id(),
        sig_alg: of.doc().sig_alg(),
        sig_pk: of.doc().sig_pk().to_vec(),
        pinned_suite: Suite::Standard,
        revoked: false,
    }
}

const CB: [u8; 48] = [0x5A; 48];

fn configs() -> (InitiatorConfig, ResponderConfig) {
    let (a, b) = devices();
    let i = InitiatorConfig {
        identity: a.clone(),
        target: Target::Session(pin(b)),
        channel_binding: CB,
        limits: Limits::default(),
    };
    let r = ResponderConfig {
        identity: b.clone(),
        channel_binding: CB,
        enabled_suites: Suite::ALL.to_vec(),
        expected_peer: Some(pin(a)),
        invitation: None,
        manual_pairing_open: false,
        limits: Limits::default(),
    };
    (i, r)
}

// ----------------------------------------------------------------------------------------------
// handshake
// ----------------------------------------------------------------------------------------------

struct Mutation {
    from_initiator: bool,
    flight: usize,
    pos: usize,
    mask: u8,
    truncate: bool,
}

fn mutations(data: &[u8]) -> Vec<Mutation> {
    data.as_chunks::<5>()
        .0
        .iter()
        .map(|c| Mutation {
            from_initiator: c[0] & 1 == 0,
            flight: usize::from((c[0] >> 1) & 3),
            pos: usize::from(u16::from_be_bytes([c[1], c[2]])),
            mask: c[3] | 1,
            truncate: c[4] & 0x0F == 0,
        })
        .collect()
}

/// A full QSH handshake in which the script may flip bits in, or truncate, any flight.
pub fn handshake(data: &[u8]) {
    let muts = mutations(data);
    let (icfg, rcfg) = configs();
    let Ok(mut i) = Initiator::start(icfg) else { return };
    let mut r = Responder::new(rcfg);
    let (mut flights_i, mut flights_r, mut mutated) = (0usize, 0usize, false);
    let mut apply = |from_initiator: bool, idx: usize, buf: &mut Vec<u8>| {
        let original = buf.clone();
        for m in muts.iter().filter(|m| m.from_initiator == from_initiator && m.flight == idx) {
            if buf.is_empty() {
                continue;
            }
            let p = m.pos % buf.len();
            if m.truncate {
                buf.truncate(p);
            } else {
                buf[p] ^= m.mask;
            }
        }
        // Two flips of the same bit cancel: only a real difference counts.
        mutated |= *buf != original;
    };
    let mut ok = true;
    for _ in 0..8 {
        let mut out_i = i.take_output();
        let mut out_r = r.take_output();
        if out_i.is_empty() && out_r.is_empty() {
            break;
        }
        if !out_i.is_empty() {
            apply(true, flights_i, &mut out_i);
            flights_i += 1;
            if r.feed(&out_i).is_err() {
                ok = false;
                break;
            }
        }
        if !out_r.is_empty() {
            apply(false, flights_r, &mut out_r);
            flights_r += 1;
            if i.feed(&out_r).is_err() {
                ok = false;
                break;
            }
        }
    }
    let si = i.finish().ok().map(|(s, _)| *s.session_id());
    let sr = r.finish().ok().map(|(s, _)| *s.session_id());
    if mutated {
        assert!(!(si.is_some() && sr.is_some()), "a modified handshake completed on both sides");
    } else {
        assert!(ok && si.is_some() && si == sr, "honest handshake failed");
    }
}

// ----------------------------------------------------------------------------------------------
// session
// ----------------------------------------------------------------------------------------------

/// An established honest session pair, or `None` if setup failed.
#[must_use]
pub fn session_pair() -> Option<(Session, Session)> {
    let (icfg, rcfg) = configs();
    let mut i = Initiator::start(icfg).ok()?;
    let mut r = Responder::new(rcfg);
    for _ in 0..8 {
        let out_i = i.take_output();
        if !out_i.is_empty() {
            r.feed(&out_i).ok()?;
        }
        let out_r = r.take_output();
        if !out_r.is_empty() {
            i.feed(&out_r).ok()?;
        }
        if out_i.is_empty() && out_r.is_empty() {
            break;
        }
    }
    Some((i.finish().ok()?.0, r.finish().ok()?.0))
}

struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let n = self.byte().map_or(0, usize::from) % (max + 1);
        let n = n.min(self.0.len());
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head.to_vec()
    }
}

fn stream_of(b: u8) -> Stream {
    if b & 1 == 0 { Stream::Control } else { Stream::Bulk }
}

/// What one side has sent and the other must receive, in order.
#[derive(Default)]
struct Expect {
    sent: Vec<Event>,
    got: Vec<Event>,
}

fn record(e: &Event) -> Option<Event> {
    matches!(e, Event::Control { .. } | Event::Chunk(_) | Event::LeafHashes(_)).then(|| e.clone())
}

/// Events in order, per stream (the two streams are independent).
fn per_stream(events: &[Event]) -> (Vec<&Event>, Vec<&Event>) {
    events.iter().partition(|e| matches!(e, Event::Control { .. }))
}

/// What a [`session`] run did (lets tests check the oracle is not vacuous).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SessionReport {
    /// Data events delivered (both directions).
    pub delivered: usize,
    /// Rekey epoch reached by each side.
    pub epochs: [u32; 2],
    /// Whether the script corrupted, dropped or injected traffic.
    pub mutated: bool,
    /// Whether both sides ended closed.
    pub closed: bool,
}

/// Drives an honest session pair with a script of operations and optional corruptions.
pub fn session(data: &[u8]) {
    let _ = session_report(data);
}

/// [`session`], returning what happened.
pub fn session_report(data: &[u8]) -> SessionReport {
    let Some((a, b)) = session_pair() else { return SessionReport::default() };
    let mut sides = [a, b];
    let mut expect = [Expect::default(), Expect::default()]; // [to b, to a]
    let mut mutated = false;
    let mut c = Cursor(data);
    let mut steps = 0;
    while let Some(op) = c.byte() {
        steps += 1;
        if steps > 64 {
            break;
        }
        let who = usize::from(op >> 7); // 0 = a, 1 = b
        let other = 1 - who;
        let res: Result<(), ProtocolError> = match op & 0x0F {
            0 => {
                let ty = 0x0100 + u16::from(c.byte().unwrap_or(0));
                let body = c.bytes(64);
                if sides[who].send_control(ty, &body).is_ok() {
                    expect[who].sent.push(Event::Control { msg_type: ty, body });
                }
                Ok(())
            }
            1 => {
                let body = c.bytes(200);
                let pad = c.byte().unwrap_or(0) & 1 == 1;
                if !body.is_empty() && sides[who].send_chunk(&body, pad).is_ok() {
                    expect[who].sent.push(Event::Chunk(body));
                }
                Ok(())
            }
            2 => {
                let body = c.bytes(96);
                if !body.is_empty() && sides[who].send_leaf_hashes(&body).is_ok() {
                    expect[who].sent.push(Event::LeafHashes(body));
                }
                Ok(())
            }
            3 => {
                let _ = sides[who].key_update(stream_of(c.byte().unwrap_or(0)));
                Ok(())
            }
            4 => {
                let _ = sides[who].start_rekey();
                Ok(())
            }
            5 => {
                let _ = sides[who].close(0);
                Ok(())
            }
            6..=8 => deliver_all(&mut sides, &mut expect),
            9 => {
                // Deliver one stream's pending bytes in two pieces (honest fragmentation).
                let s = stream_of(c.byte().unwrap_or(0));
                let out = sides[who].take_output(s);
                let cut = usize::from(c.byte().unwrap_or(0)).min(out.len());
                let r1 = feed(&mut sides[other], s, &out[..cut], &mut expect[who].got);
                r1.and_then(|()| feed(&mut sides[other], s, &out[cut..], &mut expect[who].got))
            }
            10 => {
                // Corrupt one byte of pending output.
                let s = stream_of(c.byte().unwrap_or(0));
                let mut out = sides[who].take_output(s);
                if !out.is_empty() {
                    let p = usize::from(c.byte().unwrap_or(0)) % out.len();
                    out[p] ^= c.byte().unwrap_or(1) | 1;
                    mutated = true;
                }
                let _ = feed(&mut sides[other], s, &out, &mut expect[who].got);
                Ok(())
            }
            11 => {
                // Drop pending output (lost data).
                let s = stream_of(c.byte().unwrap_or(0));
                mutated |= !sides[who].take_output(s).is_empty();
                Ok(())
            }
            12 => {
                // Deliver on the wrong stream.
                let s = stream_of(c.byte().unwrap_or(0));
                let out = sides[who].take_output(s);
                mutated |= !out.is_empty();
                let wrong = if s == Stream::Control { Stream::Bulk } else { Stream::Control };
                let _ = feed(&mut sides[other], wrong, &out, &mut expect[who].got);
                Ok(())
            }
            13 => {
                // Inject garbage.
                let s = stream_of(c.byte().unwrap_or(0));
                let junk = c.bytes(64);
                mutated |= !junk.is_empty();
                let _ = feed(&mut sides[other], s, &junk, &mut expect[who].got);
                Ok(())
            }
            _ => Ok(()),
        };
        if let Err(e) = res {
            assert!(mutated, "an honest session failed at step {steps} (op {op:#04x}): {e:?}");
            return SessionReport { mutated, ..SessionReport::default() };
        }
    }
    if !mutated && deliver_all(&mut sides, &mut expect).is_ok() {
        for e in &expect {
            assert!(per_stream(&e.got) == per_stream(&e.sent), "messages lost, duplicated or reordered");
        }
    } else {
        let last = deliver_all(&mut sides, &mut expect);
        assert!(mutated || last.is_ok(), "an honest session failed in the final delivery: {last:?}");
    }
    SessionReport {
        delivered: expect.iter().map(|e| e.got.len()).sum(),
        epochs: [sides[0].rekey_epoch(), sides[1].rekey_epoch()],
        mutated,
        closed: sides.iter().all(Session::is_closed),
    }
}

fn feed(s: &mut Session, stream: Stream, bytes: &[u8], got: &mut Vec<Event>) -> Result<(), ProtocolError> {
    if bytes.is_empty() {
        return Ok(());
    }
    let events = s.feed(stream, bytes)?;
    got.extend(events.iter().filter_map(record));
    // Closing is answered, as an application would.
    if events.iter().any(|e| matches!(e, Event::PeerClosing { .. })) {
        let _ = s.close(0);
    }
    Ok(())
}

fn deliver_all(sides: &mut [Session; 2], expect: &mut [Expect; 2]) -> Result<(), ProtocolError> {
    for _ in 0..16 {
        let mut moved = false;
        for who in 0..2 {
            for s in [Stream::Control, Stream::Bulk] {
                let out = sides[who].take_output(s);
                if !out.is_empty() {
                    moved = true;
                    feed(&mut sides[1 - who], s, &out, &mut expect[who].got)?;
                }
            }
        }
        if !moved {
            return Ok(());
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------------------------------
// transfer
// ----------------------------------------------------------------------------------------------

/// Number of decoders [`transfer`] selects among.
pub const TRANSFER_DECODER_COUNT: u8 = 5;

/// Folder that [`transfer`]'s path oracle pretends to save into.
const FUZZ_DEST: &str = "/qs-fuzz-dest";

/// `data[0] % TRANSFER_DECODER_COUNT` picks what the rest is: a transfer control message (first
/// byte picks the type, 0x0200..=0x0207, the last of which must be refused), a `LeafHashes` or
/// `Chunk` record, a signed manifest, or a relative path from a manifest.
pub fn transfer(data: &[u8]) {
    use qs_transfer::manifest::validate_pairwise;
    use qs_transfer::messages::{Chunk, Control, LeafHashes};
    use qs_transfer::path::validate_rel_path;

    let Some((&sel, input)) = data.split_first() else { return };
    match sel % TRANSFER_DECODER_COUNT {
        0 => {
            let Some((&t, body)) = input.split_first() else { return };
            let msg_type = 0x0200 + u16::from(t % 8);
            if let Ok(m) = Control::decode(msg_type, body) {
                assert!(msg_type <= 0x0206, "unknown transfer control type accepted");
                assert_eq!(m.encode().ok(), Some((msg_type, body.to_vec())), "control message not canonical");
            }
        }
        1 => roundtrip::<LeafHashes>(input),
        2 => roundtrip::<Chunk>(input),
        3 => {
            let Ok(sm) = qs_transfer::SignedManifest::from_bytes(input) else { return };
            assert_eq!(sm.to_bytes().ok().as_deref(), Some(input), "signed manifest not canonical");
            let (a, b) = devices();
            let _ = sm.verify(a.doc());
            let m = sm.manifest();
            if validate_pairwise(m, b.doc().device_id(), &m.transfer_id, m.created_at).is_ok() {
                for e in &m.entries {
                    path_stays_inside(&e.rel_path);
                }
            }
        }
        _ => {
            let p = String::from_utf8_lossy(input);
            if validate_rel_path(&p).is_ok() {
                path_stays_inside(&p);
            }
        }
    }
}

/// Oracle: an accepted relative path maps to a strict descendant of the destination, through
/// plain names only.
fn path_stays_inside(rel: &str) {
    use std::path::{Component, Path};
    let dest = Path::new(FUZZ_DEST);
    let local = qs_transfer::path::local_path(dest, rel);
    let below = local.strip_prefix(dest).ok();
    assert!(
        below.is_some_and(|b| b.components().count() > 0 && b.components().all(|c| matches!(c, Component::Normal(_)))),
        "accepted path {rel:?} maps outside the destination: {}",
        local.display()
    );
}

// ----------------------------------------------------------------------------------------------
// network
// ----------------------------------------------------------------------------------------------

/// Number of inputs [`network`] selects among.
pub const NETWORK_SELECTOR_COUNT: u8 = 7;

/// The pairwise key [`network`] opens envelopes with; the seeds are sealed under it.
#[allow(clippy::panic)] // fuzz setup cannot continue without it
pub fn network_key() -> &'static qs_net::signal::DirKey {
    static KEY: OnceLock<qs_net::signal::DirKey> = OnceLock::new();
    KEY.get_or_init(|| match qs_net::signal::k_dir(&[0x5A; 32], &[1; 32], &[2; 32]) {
        Ok(k) => k,
        Err(e) => panic!("fuzz setup: k_dir failed: {e}"),
    })
}

/// `data[0] % NETWORK_SELECTOR_COUNT` picks what the rest is: a signaling plaintext, a signaling
/// envelope (presence beacon or connection preamble) opened under [`network_key`], an
/// invitation's `server_url`, a coordination node frame from a device or from a node
/// (`type ‖ body`), a node address, or a relay stream frame (`type ‖ body`).
#[allow(clippy::panic)] // a failed oracle is a finding
pub fn network(data: &[u8]) {
    use qs_net::invite::{InviteAddress, is_listen_address};
    use qs_net::signal::{SignalPlaintext, envelope_tag};

    let Some((&sel, input)) = data.split_first() else { return };
    match sel % NETWORK_SELECTOR_COUNT {
        0 => roundtrip::<SignalPlaintext>(input),
        1 => {
            let k = network_key();
            let tag = envelope_tag(input);
            if let Ok(pt) = k.open(input) {
                // Oracle: what opens has a tag, and re-sealing it under that tag opens to the same plaintext.
                let Some(tag) = tag else { panic!("an envelope that opens has no tag") };
                let Ok(again) = k.seal(&tag, &pt) else { panic!("an opened plaintext does not re-seal") };
                assert_eq!(k.open(&again).ok(), Some(pt), "envelope does not round-trip");
            }
        }
        2 => {
            let s = String::from_utf8_lossy(input);
            if let Some(a) = InviteAddress::parse(&s) {
                assert!(a.addrs.iter().all(is_listen_address), "accepted an address nobody listens on");
                assert_eq!(InviteAddress::parse(&a.to_url()).as_ref(), Some(&a), "invite address does not round-trip");
            }
        }
        3 | 4 => {
            use qs_net::node::{FromNode, ToNode};
            let Some((&ty, body)) = input.split_first() else { return };
            let Ok(len) = u16::try_from(body.len()) else { return };
            let frame = [&[ty][..], &len.to_be_bytes(), body].concat();
            // Oracle: a frame that decodes encodes to exactly the same bytes.
            let again = if sel % NETWORK_SELECTOR_COUNT == 3 {
                ToNode::decode(ty, body).ok().map(|m| m.encode())
            } else {
                FromNode::decode(ty, body).ok().map(|m| m.encode())
            };
            if let Some(again) = again {
                assert_eq!(again.ok(), Some(frame), "node frame decode is not canonical");
            }
        }
        5 => {
            use qs_net::node::NodeAddress;
            let s = String::from_utf8_lossy(input);
            if let Some(a) = NodeAddress::parse(&s) {
                assert_eq!(NodeAddress::parse(&a.to_string()), Some(a), "node address does not round-trip");
            }
        }
        _ => {
            use qs_net::node::{MAX_RELAY_PACKET, RelayFrame};
            let Some((&ty, body)) = input.split_first() else { return };
            let Ok(len) = u16::try_from(body.len()) else { return };
            if let Ok(f) = RelayFrame::decode(ty, body) {
                if let RelayFrame::Data { packet, .. } = &f {
                    assert!((1..=MAX_RELAY_PACKET).contains(&packet.len()), "relayed packet size not enforced");
                }
                // Oracle: a frame that decodes encodes to exactly the same bytes.
                let frame = [&[ty][..], &len.to_be_bytes(), body].concat();
                assert_eq!(f.encode().ok(), Some(frame), "relay frame decode is not canonical");
            }
        }
    }
}

// ----------------------------------------------------------------------------------------------
// storage
// ----------------------------------------------------------------------------------------------

/// Number of inputs [`storage`] selects among.
pub const STORAGE_SELECTOR_COUNT: u8 = 6;

/// What every genuine security log made for fuzzing holds: entry `n` (from 1) is
/// `LOG_MESSAGES[n - 1]`, recorded at `n * 1000` ms
/// ([`qs_identity::fuzzing::security_log_file`]).
pub const LOG_MESSAGES: [&str; 4] = [
    "Paired with \"Travel laptop\" (fingerprints compared).",
    "Refused a connection from 192.0.2.7: it is not from a paired device.",
    "Invitation created; it expires in 10 minutes.",
    "Locked automatically after 30 minutes without use.",
];

/// Every table file made for fuzzing: (table, seal count, plaintext)
/// ([`qs_identity::fuzzing::seal`]).
pub const TABLE_CONTENTS: [(usize, u64, &[u8]); 4] =
    [(0, 1, b"trust store"), (1, 7, b"history"), (2, 2, b""), (3, 40, b"head: seq and tag")];

/// `data[0] % STORAGE_SELECTOR_COUNT` picks what the rest is: a security log file, a sealed
/// table file, `pending.db`'s plaintext, `history.db`'s plaintext, one device's saved transfer
/// state, or `network.db`'s plaintext (the node, the path policy and paired devices' known addresses). Files on disk can be changed by anything running as the user; these checks
/// say such changes are detected or refused, never misread.
pub fn storage(data: &[u8]) {
    let Some((&sel, input)) = data.split_first() else { return };
    match sel % STORAGE_SELECTOR_COUNT {
        0 => {
            let (entries, problem) = qs_identity::fuzzing::security_log(input);
            for e in &entries {
                let genuine =
                    usize::try_from(e.seq).ok().and_then(|s| s.checked_sub(1)).and_then(|i| LOG_MESSAGES.get(i));
                assert!(
                    genuine.is_some_and(|m| *m == e.message) && e.time_ms == e.seq.saturating_mul(1000),
                    "a changed security log verified as something not written: {e:?}"
                );
            }
            assert_eq!(
                qs_identity::fuzzing::security_log(input),
                (entries, problem),
                "verification is not deterministic"
            );
        }
        1 => {
            let opened: Vec<_> = (0..qs_identity::fuzzing::TABLES.len())
                .filter_map(|i| qs_identity::fuzzing::open(i, input).map(|o| (i, o)))
                .collect();
            assert!(opened.len() <= 1, "one file opened as two different tables");
            for (i, (seals, pt)) in opened {
                assert!(
                    TABLE_CONTENTS.iter().any(|&(t, n, p)| t == i && n == seals && p == pt.as_slice()),
                    "a changed table file opened: table {i}, seal {seals}"
                );
            }
        }
        2 if !input.is_empty() => {
            if let Some(again) = qs_core::fuzzing::pending(input) {
                assert_eq!(again, input, "pending.db plaintext not canonical");
            }
        }
        3 if !input.is_empty() => {
            if let Some(again) = qs_core::fuzzing::history(input) {
                assert_eq!(again, input, "history.db plaintext not canonical");
            }
        }
        4 => {
            let _ = qs_transfer::fuzzing::saved_engine_state(input);
        }
        _ => {
            // Oracle: what decodes re-encodes to a fixed point (version 1 and 2 files become
            // version 3, a node address is written the one way it is printed, and addresses the
            // one way they are kept).
            if let Some(again) = qs_core::fuzzing::network_settings(input) {
                assert_eq!(
                    qs_core::fuzzing::network_settings(&again).as_ref(),
                    Some(&again),
                    "network.db plaintext does not settle"
                );
            }
        }
    }
}
