//! Valid seed inputs for each fuzz target (also written out as the cargo-fuzz corpus by
//! `cargo run -p qs-fuzz --example gen_corpus`).
#![allow(dead_code)]

use qs_identity::{
    KdfParams, NewTrustRecord, PairingMethod, RevocationReason, TrustRecord, TrustStore,
    files::{KwkHeader, WrappedFile},
};
use qs_proto::{
    Initiator, InitiatorConfig, InvitationSlot, Limits, Responder, ResponderConfig, Suite, Target, TrustedPeer,
    messages::{IdentityVerify, KeyUpdate, KeyUpdateKind, RekeyShare, handshake_frame_len, parse_handshake},
};
use qs_wire::Encode;
use zeroize::Zeroizing;

fn tagged(sel: u8, body: Vec<u8>) -> Vec<u8> {
    [vec![sel], body].concat()
}

fn pin(of: &qs_proto::LocalIdentity) -> TrustedPeer {
    TrustedPeer {
        device_id: *of.doc().device_id(),
        sig_alg: of.doc().sig_alg(),
        sig_pk: of.doc().sig_pk().to_vec(),
        pinned_suite: Suite::Standard,
        revoked: false,
    }
}

/// The ClientHello and ServerHello frames of a real handshake.
fn hellos() -> (Vec<u8>, Vec<u8>) {
    let (a, b) = qs_fuzz::devices();
    let mut i = Initiator::start(InitiatorConfig {
        identity: a.clone(),
        target: Target::Session(pin(b)),
        channel_binding: [0x5A; 48],
        limits: Limits::default(),
    })
    .unwrap();
    let mut r = Responder::new(ResponderConfig {
        identity: b.clone(),
        channel_binding: [0x5A; 48],
        enabled_suites: Suite::ALL.to_vec(),
        expected_peer: Some(pin(a)),
        invitation: None,
        manual_pairing_open: false,
        limits: Limits::default(),
    });
    let ch = i.take_output();
    r.feed(&ch).unwrap();
    let flight = r.take_output();
    let n = handshake_frame_len(&flight).unwrap().unwrap();
    (ch, flight[..n].to_vec())
}

pub fn decoders() -> Vec<Vec<u8>> {
    let (a, b) = qs_fuzz::devices();
    let (ch, sh) = hellos();
    let body = |f: &[u8]| parse_handshake(f).unwrap().1.to_vec();
    let mut store = TrustStore::default();
    let rec = |doc: &qs_proto::IdentityDocument| {
        TrustRecord::new(NewTrustRecord {
            peer: doc.clone(),
            pinned_suite: Suite::Standard,
            method: PairingMethod::Invite,
            paired_at: 1_765_000_000,
            same_owner: true,
            mailboxes: vec![[7; 32]],
            k_sig: Zeroizing::new([9; 32]),
        })
        .unwrap()
    };
    store.add(rec(a.doc())).unwrap();
    store.add(rec(b.doc())).unwrap();
    store.revoke(b.doc().device_id(), RevocationReason::LostOrStolen, 5).unwrap();
    let plain = store.encode().unwrap().to_vec();
    store.set_auto_accept(a.doc().device_id(), true).unwrap();
    let auto_accept = store.encode().unwrap().to_vec();
    store.set_label(a.doc().device_id(), Some("Studio Mac")).unwrap();
    vec![
        tagged(0, body(&ch)),
        tagged(1, body(&sh)),
        tagged(2, a.doc().to_bytes().unwrap()),
        tagged(3, IdentityVerify { signature: a.sign("hs initiator", b"th").unwrap() }.to_bytes().unwrap()),
        tagged(4, KeyUpdate { kind: KeyUpdateKind::Ratchet, rekey_epoch: 0 }.to_bytes().unwrap()),
        tagged(4, KeyUpdate { kind: KeyUpdateKind::AdoptRekey, rekey_epoch: 3 }.to_bytes().unwrap()),
        tagged(
            5,
            RekeyShare { rekey_epoch: 1, mlkem: vec![0xAB; 1184], x25519_pk: vec![0xCD; 32] }.to_bytes().unwrap(),
        ),
        tagged(6, KwkHeader::OsKeystore { account: "qs1-kwk-00112233".into() }.to_bytes().unwrap()),
        tagged(6, KwkHeader::Passphrase { salt: [1; 16], params: KdfParams::DEFAULT }.to_bytes().unwrap()),
        tagged(7, WrappedFile { device_id: [3; 32], sealed: vec![0xEE; 80] }.to_bytes().unwrap()),
        tagged(8, plain),
        tagged(8, auto_accept),
        tagged(8, store.encode().unwrap().to_vec()),
        tagged(9, ch),
        tagged(9, sh),
    ]
}

pub fn invitation() -> Vec<Vec<u8>> {
    let slot = InvitationSlot::new([5; 32], 1_000).unwrap();
    let text = slot.payload("tcp://127.0.0.1:4000").to_text().unwrap();
    let empty_url = slot.payload("").to_text().unwrap();
    vec![
        tagged(0, text.strip_prefix("QS1INV:").unwrap().as_bytes().to_vec()),
        tagged(1, text.as_bytes().to_vec()),
        tagged(0, empty_url.strip_prefix("QS1INV:").unwrap().to_lowercase().into_bytes()),
    ]
}

pub fn handshake() -> Vec<Vec<u8>> {
    vec![
        vec![],
        vec![0, 0, 10, 0x01, 0xFF],      // flip a bit in ClientHello
        vec![1, 0, 40, 0x80, 0xFF],      // flip a bit in ServerHello
        vec![1, 0x0F, 0xA0, 0x01, 0xFF], // flip a bit deep in the responder's encrypted flight
        vec![2, 0, 60, 0x10, 0xFF],      // flip a bit in the initiator's final flight
        vec![2, 0x01, 0x00, 0x01, 0x00], // truncate the initiator's final flight
    ]
}

/// Ops: high bit = side (0 = a, 1 = b); low nibble = operation (see `qs_fuzz::session`).
pub fn honest_session_script() -> Vec<u8> {
    vec![
        0x00, 0x01, 5, b'h', b'e', b'l', b'l', b'o', // a: control 0x0101 "hello"
        0x81, 3, 1, 2, 3, 1,    // b: chunk [1,2,3], padded
        0x06, // deliver
        0x04, // a: start rekey
        0x03, 0x01, // a: key update on bulk
        0x84, // b: start rekey (simultaneous)
        0x01, 4, 9, 9, 9, 9, 0,    // a: chunk
        0x06, // deliver
        0x82, 2, 7, 7, // b: leaf hashes
        0x09, 0x00, 3, // a→b: deliver control in two pieces
        0x89, 0x01, 1, // b→a: deliver bulk in two pieces
        0x06, 0x04, 0x06, 0x04, 0x06, // two sequential rekeys
        0x83, 0x00, 0x06, // b: key update on control
        0x05, // a: close
        0x06,
    ]
}

pub fn session() -> Vec<Vec<u8>> {
    let honest = honest_session_script();
    let corrupt = [&honest[..19], &[0x0A, 0x00, 7, 0x40][..], &honest[19..]].concat(); // after b starts its rekey
    vec![
        vec![],
        honest,
        corrupt,
        vec![0x00, 0x05, 2, 1, 2, 0x0B, 0x00, 0x06], // dropped control output
        vec![0x01, 3, 1, 2, 3, 0, 0x0C, 0x01, 0x06], // chunk delivered on the control stream
        vec![0x0D, 0x00, 5, 0, 0, 0, 5, 1, 0x06],    // injected garbage
    ]
}

/// A valid signed manifest from device A to device B: one folder and one 3-byte file.
pub fn transfer_manifest() -> Vec<u8> {
    use qs_transfer::chunk::{leaf, merkle_root};
    use qs_transfer::{Entry, EntryKind, Manifest, SignedManifest};
    let (a, b) = qs_fuzz::devices();
    let data = b"abc";
    let m = Manifest {
        transfer_id: [0x7A; 32],
        sender: *a.doc().device_id(),
        recipients: vec![*b.doc().device_id()],
        group_id: Vec::new(),
        group_epoch: 0,
        created_at: 1_765_000_000_000,
        expires_at: 1_765_000_000_000 + 86_400_000,
        chunk_size: 1 << 20,
        entries: vec![
            Entry {
                entry_index: 0,
                kind: EntryKind::Directory,
                rel_path: "photos".into(),
                size: 0,
                mtime: 0,
                chunk_count: 0,
                merkle_root: [0; 48],
                sha384: [0; 48],
            },
            Entry {
                entry_index: 1,
                kind: EntryKind::File,
                rel_path: "photos/a.txt".into(),
                size: 3,
                mtime: 1_765_000_000_000,
                chunk_count: 1,
                merkle_root: merkle_root(&[leaf(0, data)]),
                sha384: qs_crypto::hash::sha384(data),
            },
        ],
        note: "for you".into(),
    };
    SignedManifest::sign(m, a).unwrap().to_bytes().unwrap()
}

pub fn transfer() -> Vec<Vec<u8>> {
    use qs_transfer::Reason;
    use qs_transfer::messages::{Chunk, ChunkRange, Control, EntryNeed, LeafHashes};
    let id = [0x7A; 32];
    let ctl = |m: Control| {
        let (t, body) = m.encode().unwrap();
        [vec![0, (t - 0x0200) as u8], body].concat()
    };
    vec![
        ctl(Control::Offer {
            transfer_id: id,
            part_index: 0,
            part_count: 1,
            tk: vec![9; 32],
            part: transfer_manifest(),
        }),
        ctl(Control::Offer { transfer_id: id, part_index: 1, part_count: 2, tk: vec![], part: vec![1, 2, 3] }),
        ctl(Control::Accept {
            transfer_id: id,
            need: vec![EntryNeed {
                entry_index: 1,
                ranges: vec![ChunkRange { first: 0, count: 1 }, ChunkRange { first: 4, count: 2 }],
            }],
        }),
        ctl(Control::Decline { transfer_id: id, reason: Reason::Declined }),
        ctl(Control::Cancel { transfer_id: id, reason: Reason::Other(77) }),
        ctl(Control::EntryComplete { transfer_id: id, entry_index: 1, sha384: [3; 48] }),
        ctl(Control::Done { transfer_id: id }),
        ctl(Control::Pause { transfer_id: id }),
        tagged(
            1,
            LeafHashes { transfer_id: id, entry_index: 1, first_leaf: 0, leaves: vec![5; 96] }.to_bytes().unwrap(),
        ),
        tagged(
            2,
            Chunk { transfer_id: id, entry_index: 1, chunk_index: 0, ciphertext: vec![6; 19] }.to_bytes().unwrap(),
        ),
        tagged(3, transfer_manifest()),
        tagged(4, b"photos/2026/beach.jpg".to_vec()),
        tagged(4, b"../escape".to_vec()),
        tagged(4, "caf\u{e9}/r\u{e9}sum\u{e9}.pdf".as_bytes().to_vec()),
    ]
}

pub fn network() -> Vec<Vec<u8>> {
    use qs_net::node::{ClaimStatus, FromNode, Offers, RelayFrame, RelayStatus, ToNode};
    use qs_net::signal::{Candidate, CandidateKind, NatMapping, SignalBody, SignalPlaintext};
    let presence = SignalPlaintext {
        sender: [1; 32],
        counter: 1_796_852_449_000 * 1024,
        timestamp_ms: 1_796_852_449_000,
        body: SignalBody::Presence { port: 47801, cert_fp: [0xC3; 48] },
    };
    let direct = SignalPlaintext {
        sender: [1; 32],
        counter: 1_796_852_449_001 * 1024,
        timestamp_ms: 1_796_852_449_001,
        body: SignalBody::DirectConnect { channel_binding: [0x7E; 48] },
    };
    let candidates = SignalPlaintext {
        sender: [1; 32],
        counter: 1_796_852_449_002 * 1024,
        timestamp_ms: 1_796_852_449_002,
        body: SignalBody::Candidates {
            cert_fp: [0xC3; 48],
            addrs: vec!["203.0.113.7:47801".parse().unwrap(), "[2001:db8::7]:47801".parse().unwrap()],
            connect: true,
        },
    };
    let paths = SignalPlaintext {
        sender: [1; 32],
        counter: 1_796_852_449_003 * 1024,
        timestamp_ms: 1_796_852_449_003,
        body: SignalBody::Paths {
            cert_fp: [0xC3; 48],
            candidates: vec![
                Candidate { kind: CandidateKind::Reflexive, addr: "203.0.113.7:40000".parse().unwrap() },
                Candidate { kind: CandidateKind::Host, addr: "192.168.1.20:47801".parse().unwrap() },
            ],
            connect: true,
            nat: NatMapping::Dependent,
            relay: Some([0x66; 32]),
            seen: Some("198.51.100.4:41000".parse().unwrap()),
        },
    };
    let line = SignalPlaintext {
        sender: [1; 32],
        counter: 1_796_852_449_004 * 1024,
        timestamp_ms: 1_796_852_449_004,
        body: SignalBody::Line { link_binding: [0x4C; 48], cert_fp: [0xC3; 48] },
    };
    let k = qs_fuzz::network_key();
    let fp = "c3".repeat(48);
    vec![
        tagged(0, presence.to_bytes().unwrap()),
        tagged(0, direct.to_bytes().unwrap()),
        tagged(1, k.seal(&[0x11; 32], &presence).unwrap()),
        tagged(1, k.seal(&[0x22; 32], &direct).unwrap()),
        tagged(2, format!("quic://192.168.1.20:47801,10.0.0.5:47801/{fp}").into_bytes()),
        tagged(2, format!("quic://[fe80::1]:47801,169.254.10.2:5000/{fp}").into_bytes()),
        tagged(0, candidates.to_bytes().unwrap()),
        tagged(1, k.seal(&[0x33; 32], &candidates).unwrap()),
        tagged(3, node_frame((ToNode::Claim { mailbox: [0x44; 32], token: [0x55; 32] }).encode().unwrap())),
        tagged(3, node_frame((ToNode::Post { envelope: k.seal(&[0x33; 32], &candidates).unwrap() }).encode().unwrap())),
        tagged(
            4,
            node_frame(
                (FromNode::Welcome {
                    version: 1,
                    observed: "203.0.113.7:47801".parse().unwrap(),
                    offers: Offers::default(),
                })
                .encode()
                .unwrap(),
            ),
        ),
        tagged(
            4,
            node_frame((FromNode::Claimed { mailbox: [0x44; 32], status: ClaimStatus::Taken }).encode().unwrap()),
        ),
        tagged(5, format!("qsnode://node.example.org:47810/{fp}").into_bytes()),
        tagged(5, format!("qsnode://[2001:db8::1]:47810/{fp}").into_bytes()),
        // Stage N3: the Paths signal, relay and probe frames, and version 2 of the node protocol.
        tagged(0, paths.to_bytes().unwrap()),
        tagged(1, k.seal(&[0x44; 32], &paths).unwrap()),
        tagged(3, node_frame((ToNode::Listen { slot: [0x66; 32], token: [0x77; 32] }).encode().unwrap())),
        tagged(3, node_frame((ToNode::Open { request: 9, slot: [0x66; 32] }).encode().unwrap())),
        tagged(3, node_frame((ToNode::Close { channel: 3 }).encode().unwrap())),
        tagged(
            4,
            node_frame(
                (FromNode::Welcome {
                    version: 2,
                    observed: "[2001:db8::7]:40000".parse().unwrap(),
                    offers: Offers { probe_port: 47811, relay: true },
                })
                .encode()
                .unwrap(),
            ),
        ),
        tagged(4, node_frame((FromNode::Listening { slot: [0x66; 32], status: RelayStatus::Ok }).encode().unwrap())),
        tagged(4, node_frame((FromNode::Opened { request: 9, channel: 4, status: RelayStatus::Ok }).encode().unwrap())),
        tagged(
            4,
            node_frame((FromNode::Opened { request: 9, channel: 0, status: RelayStatus::Absent }).encode().unwrap()),
        ),
        tagged(4, node_frame((FromNode::Closed { channel: 4 }).encode().unwrap())),
        tagged(6, node_frame(RelayFrame::Start.encode().unwrap())),
        tagged(6, node_frame((RelayFrame::Data { channel: 4, packet: vec![0xC0; 1200] }).encode().unwrap())),
        // Lines (QS-DOC-05 §12): the first message on one, and an invitation without an address.
        tagged(0, line.to_bytes().unwrap()),
        tagged(1, k.seal(&[0; 32], &line).unwrap()),
        tagged(2, format!("quic:///{fp}").into_bytes()),
    ]
}

/// A node frame as the fuzz target takes it: `type ‖ body`, without the length.
fn node_frame(frame: Vec<u8>) -> Vec<u8> {
    [&frame[..1], &frame[3..]].concat()
}

/// Files on disk: genuine ones made with the fuzz key, plus cut and damaged copies.
pub fn storage() -> Vec<Vec<u8>> {
    use qs_identity::fuzzing as idf;
    use qs_wire::{Prefix, Writer};
    let with = |sel: u8, b: &[u8]| [vec![sel], b.to_vec()].concat();
    let log = idf::security_log_file(&qs_fuzz::LOG_MESSAGES);
    let mut out = vec![with(0, &log), with(0, &log[..log.len() - 5]), with(0, &log[..100])];
    for (t, n, p) in qs_fuzz::TABLE_CONTENTS {
        out.push(with(1, &idf::seal(t, n, p)));
    }
    out.push(with(2, &qs_core::fuzzing::pending_seed()));
    out.push(with(3, &qs_core::fuzzing::history_seed()));
    // Saved state of one engine: a transfer being sent, one being received, one finished.
    let offer = transfer_manifest();
    let mut w = Writer::new();
    w.u16(1).u32(1);
    w.vec(Prefix::U32, &offer).unwrap();
    w.fixed(&[3; 32]).u32(1);
    w.vec(Prefix::U16, b"/Users/me/photos/a.txt").unwrap();
    w.vec(Prefix::U32, &[1, 2, 3]).unwrap();
    w.u32(1);
    w.vec(Prefix::U32, &offer).unwrap();
    w.fixed(&[4; 32]);
    w.vec(Prefix::U16, b"/Users/me/Downloads/QuantumShield").unwrap();
    w.u32(2);
    for (done, saved_as) in [(1u8, &b""[..]), (0, b"photos/a.txt")] {
        w.u8(done);
        w.vec(Prefix::U16, saved_as).unwrap();
        w.vec(Prefix::U32, &[]).unwrap();
        w.vec(Prefix::U32, &[]).unwrap();
    }
    w.u32(1).fixed(&[5; 32]).u8(0).u64(1_765_000_000_000);
    out.push(with(4, &w.into_bytes()));
    out.push(with(5, &qs_core::fuzzing::network_settings_seed()));
    out.push(with(5, &[1, 0]));
    out
}
