//! End-to-end transfer tests over real QSH sessions (QS-DOC-03 §11.8, QS-DOC-06).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: failing loudly is the point

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use qs_crypto::sig::{IdentityKeyPair, SigAlg};
use qs_proto::{
    Event, IdentityFields, Initiator, InitiatorConfig, Limits, LocalIdentity, Platform, Responder, ResponderConfig,
    Session, Stream, Suite, Target, TrustedPeer,
};
use qs_transfer::engine::RestoreReport;
use qs_transfer::manifest::{Manifest, SignedManifest};
use qs_transfer::messages::{Chunk, Control, control_type};
use qs_transfer::{Direction, Engine, EngineConfig, Notice, Outgoing, Reason};
use qs_wire::{Decode, Encode};

const CS: u32 = 1 << 16; // smallest chunk size, so small files have several chunks

fn device(name: &str) -> Arc<LocalIdentity> {
    let (kp, _) = IdentityKeyPair::generate(SigAlg::MlDsa65).unwrap();
    let fields = IdentityFields {
        created_at: 1_765_000_000,
        display_name: name.to_owned(),
        platform: Platform::MacOs,
        profile_suite: Suite::Standard,
        supported_suites: Suite::ALL.to_vec(),
        doc_serial: 1,
    };
    Arc::new(LocalIdentity::new(kp, fields).unwrap())
}

fn trusted(of: &LocalIdentity) -> TrustedPeer {
    TrustedPeer {
        device_id: *of.doc().device_id(),
        sig_alg: of.doc().sig_alg(),
        sig_pk: of.doc().sig_pk().to_vec(),
        pinned_suite: Suite::Standard,
        revoked: false,
    }
}

fn sessions(a: &Arc<LocalIdentity>, b: &Arc<LocalIdentity>) -> (Session, Session) {
    let i_cfg = InitiatorConfig {
        identity: a.clone(),
        target: Target::Session(trusted(b)),
        channel_binding: [0xCB; 48],
        limits: Limits::default(),
    };
    let r_cfg = ResponderConfig {
        identity: b.clone(),
        channel_binding: [0xCB; 48],
        enabled_suites: Suite::ALL.to_vec(),
        expected_peer: Some(trusted(a)),
        invitation: None,
        manual_pairing_open: false,
        limits: Limits::default(),
    };
    let mut i = Initiator::start(i_cfg).unwrap();
    let mut r = Responder::new(r_cfg);
    loop {
        let (oi, or) = (i.take_output(), r.take_output());
        if oi.is_empty() && or.is_empty() {
            break;
        }
        if !oi.is_empty() {
            r.feed(&oi).unwrap();
        }
        if !or.is_empty() {
            i.feed(&or).unwrap();
        }
    }
    (i.finish().unwrap().0, r.finish().unwrap().0)
}

struct Side {
    id: Arc<LocalIdentity>,
    engine: Engine,
    session: Session,
    notices: Vec<Notice>,
}

/// Two paired devices with a live session and one engine each.
struct World {
    a: Side,
    b: Side,
    dir: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum From {
    A,
    B,
}

impl World {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("qs-transfer-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("dst")).unwrap();
        let (ia, ib) = (device("Alice"), device("Bob"));
        let (sa, sb) = sessions(&ia, &ib);
        let mut ca = EngineConfig::new(*ia.doc().device_id());
        ca.chunk_size = CS;
        let mut cb = EngineConfig::new(*ib.doc().device_id());
        cb.chunk_size = CS;
        let mut ea = Engine::new(ca, ib.doc().clone());
        let mut eb = Engine::new(cb, ia.doc().clone());
        ea.session_started();
        eb.session_started();
        Self {
            a: Side { id: ia, engine: ea, session: sa, notices: Vec::new() },
            b: Side { id: ib, engine: eb, session: sb, notices: Vec::new() },
            dir,
        }
    }

    fn src(&self, rel: &str, content: &[u8]) -> PathBuf {
        let p = self.dir.join("src").join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        p
    }

    fn dst(&self) -> PathBuf {
        self.dir.join("dst")
    }

    /// Moves everything until quiet. `tamper` sees each record an engine produces before it
    /// enters the session and returns what to send instead.
    fn run(&mut self, mut tamper: impl FnMut(From, Outgoing) -> Vec<Outgoing>) {
        for _ in 0..100_000 {
            let mut moved = false;
            for from in [From::A, From::B] {
                let side = if from == From::A { &mut self.a } else { &mut self.b };
                for o in side.engine.poll(8) {
                    moved = true;
                    for o in tamper(from, o) {
                        match o {
                            Outgoing::Control { msg_type, body } => side.session.send_control(msg_type, &body).unwrap(),
                            Outgoing::LeafHashes(b) => side.session.send_leaf_hashes(&b).unwrap(),
                            Outgoing::Chunk { body, pad } => side.session.send_chunk(&body, pad).unwrap(),
                        }
                    }
                }
            }
            for s in [Stream::Control, Stream::Bulk] {
                let out = self.a.session.take_output(s);
                if !out.is_empty() {
                    moved = true;
                    let ev = self.b.session.feed(s, &out).unwrap();
                    dispatch(&mut self.b.engine, ev);
                }
                let out = self.b.session.take_output(s);
                if !out.is_empty() {
                    moved = true;
                    let ev = self.a.session.feed(s, &out).unwrap();
                    dispatch(&mut self.a.engine, ev);
                }
            }
            self.a.notices.extend(self.a.engine.take_notices());
            self.b.notices.extend(self.b.engine.take_notices());
            if !moved {
                return;
            }
        }
        panic!("did not settle");
    }

    fn quiet(&mut self) {
        self.run(|_, o| vec![o]);
    }

    fn offer_id(&self) -> [u8; 32] {
        self.b
            .notices
            .iter()
            .find_map(|n| match n {
                Notice::OfferReceived(s) => Some(s.transfer_id),
                _ => None,
            })
            .expect("an offer")
    }

    fn send_and_accept(&mut self, roots: &[PathBuf]) -> [u8; 32] {
        let (id, _) = self.a.engine.send(&self.a.id, roots, "hello").unwrap();
        self.quiet();
        assert_eq!(self.offer_id(), id);
        let dst = self.dst();
        self.b.engine.accept(&id, &dst).unwrap();
        id
    }

    fn completed(&self, id: &[u8; 32]) -> bool {
        let done = |n: &Vec<Notice>, d| {
            n.iter().any(
                |x| matches!(x, Notice::Completed { transfer_id, direction } if transfer_id == id && *direction == d),
            )
        };
        done(&self.a.notices, Direction::Send) && done(&self.b.notices, Direction::Receive)
    }

    fn failed(&self, side: From) -> Option<Reason> {
        let n = if side == From::A { &self.a.notices } else { &self.b.notices };
        n.iter().find_map(|x| match x {
            Notice::Failed { reason, .. } => Some(*reason),
            _ => None,
        })
    }

    /// Both devices quit and start again: each engine is saved, a fresh one restores it, and a
    /// new session starts.
    fn restart(&mut self) -> (RestoreReport, RestoreReport) {
        self.restart_with(|_| {})
    }

    /// As [`World::restart`], running `while_quit` on the test folder after both engines are
    /// gone and before the new ones start, as for a change made while the app is not running.
    /// The old engines' files are closed by then, which Windows needs before a folder holding
    /// them can be renamed.
    fn restart_with(&mut self, while_quit: impl FnOnce(&Path)) -> (RestoreReport, RestoreReport) {
        self.a.engine.session_ended();
        self.b.engine.session_ended();
        let (sa, sb) = (self.a.engine.save(), self.b.engine.save());
        let fresh = |me: &LocalIdentity, peer: &LocalIdentity| {
            let mut c = EngineConfig::new(*me.doc().device_id());
            c.chunk_size = CS;
            Engine::new(c, peer.doc().clone())
        };
        // Replacing the engines drops the old ones, closing every file they held.
        self.a.engine = fresh(&self.a.id, &self.b.id);
        self.b.engine = fresh(&self.b.id, &self.a.id);
        while_quit(&self.dir);
        let ra = self.a.engine.restore(&sa, qs_transfer::now_ms()).unwrap();
        let rb = self.b.engine.restore(&sb, qs_transfer::now_ms()).unwrap();
        let (s1, s2) = sessions(&self.a.id, &self.b.id);
        self.a.session = s1;
        self.b.session = s2;
        self.a.engine.session_started();
        self.b.engine.session_started();
        (ra, rb)
    }

    fn reconnect(&mut self) {
        self.a.engine.session_ended();
        self.b.engine.session_ended();
        let (sa, sb) = sessions(&self.a.id, &self.b.id);
        self.a.session = sa;
        self.b.session = sb;
        self.a.engine.session_started();
        self.b.engine.session_started();
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn dispatch(e: &mut Engine, events: Vec<Event>) {
    for ev in events {
        match ev {
            Event::Control { msg_type, body } if control_type::is_transfer(msg_type) => {
                e.on_control(msg_type, &body).unwrap()
            }
            Event::LeafHashes(b) => e.on_leaf_hashes(&b).unwrap(),
            Event::Chunk(b) => e.on_chunk(&b).unwrap(),
            _ => {}
        }
    }
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn no_partial_files(dst: &Path) -> bool {
    !dst.join(".qs-partial").exists()
}

#[test]
fn files_of_every_edge_size_arrive_byte_identical() {
    let cs = CS as usize;
    for (k, size) in [0, 1, cs - 1, cs, cs + 1, 3 * cs + 17].into_iter().enumerate() {
        let mut w = World::new(&format!("sizes{k}"));
        let data = pattern(size, k as u8);
        let p = w.src("f.bin", &data);
        let id = w.send_and_accept(&[p]);
        w.quiet();
        assert!(w.completed(&id), "size {size}");
        assert_eq!(fs::read(w.dst().join("f.bin")).unwrap(), data, "size {size}");
        assert!(no_partial_files(&w.dst()));
        // The receiver reported the file with its SHA-384.
        assert!(w.b.notices.iter().any(|n| matches!(n, Notice::FileReceived { sha384, .. }
            if *sha384 == qs_crypto::hash::sha384(&data))));
    }
}

#[test]
fn folders_keep_their_structure_and_empty_folders() {
    let mut w = World::new("folders");
    w.src("album/a.jpg", &pattern(100_000, 1));
    w.src("album/sub/b.txt", b"bee");
    fs::create_dir_all(w.dir.join("src/album/empty")).unwrap();
    let id = w.send_and_accept(&[w.dir.join("src/album")]);
    w.quiet();
    assert!(w.completed(&id));
    assert_eq!(fs::read(w.dst().join("album/a.jpg")).unwrap(), pattern(100_000, 1));
    assert_eq!(fs::read(w.dst().join("album/sub/b.txt")).unwrap(), b"bee");
    assert!(w.dst().join("album/empty").is_dir());
}

#[test]
fn existing_files_are_never_overwritten() {
    let mut w = World::new("collide");
    fs::write(w.dst().join("doc.txt"), b"mine").unwrap();
    let p = w.src("doc.txt", b"theirs");
    let id = w.send_and_accept(&[p]);
    w.quiet();
    assert!(w.completed(&id));
    assert_eq!(fs::read(w.dst().join("doc.txt")).unwrap(), b"mine");
    assert_eq!(fs::read(w.dst().join("doc (1).txt")).unwrap(), b"theirs");
}

#[test]
fn several_transfers_share_the_session_round_robin() {
    let mut w = World::new("rr");
    let big = w.src("big.bin", &pattern(20 * CS as usize, 3));
    let small = w.src("small.txt", b"small");
    let (id1, _) = w.a.engine.send(&w.a.id, &[big], "").unwrap();
    let (id2, _) = w.a.engine.send(&w.a.id, &[small], "").unwrap();
    w.quiet();
    let dst = w.dst();
    w.b.engine.accept(&id1, &dst).unwrap();
    w.b.engine.accept(&id2, &dst).unwrap();
    w.quiet();
    assert!(w.completed(&id1) && w.completed(&id2));
    // The small transfer finished before the big one.
    let pos = |id: &[u8; 32]| {
        w.b.notices
            .iter()
            .position(|n| matches!(n, Notice::Completed { transfer_id, .. } if transfer_id == id))
            .unwrap()
    };
    assert!(pos(&id2) < pos(&id1));
}

/// Runs until quiet, accepting every open offer as it arrives. Returns those offers in order.
fn accept_all(w: &mut World) -> Vec<[u8; 32]> {
    let dst = w.dst();
    let mut accepted = Vec::new();
    loop {
        w.quiet();
        let offers = w.b.notices.iter().filter_map(|n| match n {
            Notice::OfferReceived(s) => Some(s.transfer_id),
            _ => None,
        });
        let new: Vec<[u8; 32]> = offers.filter(|id| !accepted.contains(id) && !w.completed(id)).collect();
        if new.is_empty() {
            return accepted;
        }
        for id in new {
            w.b.engine.accept(&id, &dst).unwrap();
            accepted.push(id);
        }
    }
}

/// Queues `n` transfers of one small file each while the devices are apart.
fn queue_while_apart(w: &mut World, n: usize) -> Vec<[u8; 32]> {
    w.a.engine.session_ended();
    w.b.engine.session_ended();
    (0..n)
        .map(|i| {
            let p = w.src(&format!("f{i}.txt"), format!("file {i}").as_bytes());
            w.a.engine.send(&w.a.id, &[p], "").unwrap().0
        })
        .collect()
}

#[test]
fn more_transfers_than_a_receiver_takes_at_once_all_arrive_oldest_first() {
    let mut w = World::new("queue");
    let ids = queue_while_apart(&mut w, 40);
    w.reconnect();
    w.quiet();
    assert_eq!(w.b.engine.active_receives(), 16, "as many as a receiver keeps");
    assert_eq!(accept_all(&mut w), ids, "offered in the order they were sent");
    assert_eq!((w.failed(From::A), w.failed(From::B)), (None, None));
    for (i, id) in ids.iter().enumerate() {
        assert!(w.completed(id), "transfer {i}");
        assert_eq!(fs::read(w.dst().join(format!("f{i}.txt"))).unwrap(), format!("file {i}").as_bytes());
    }
}

#[test]
fn a_transfer_that_ends_lets_the_next_one_be_offered() {
    let mut w = World::new("queue-end");
    let ids = queue_while_apart(&mut w, 19);
    w.reconnect();
    w.quiet();
    let offered = |w: &World, id: &[u8; 32]| {
        w.b.notices.iter().any(|n| matches!(n, Notice::OfferReceived(s) if s.transfer_id == *id))
    };
    assert!(offered(&w, &ids[15]) && !offered(&w, &ids[16]));
    // Declined by the receiver, cancelled by the sender, or completed: the next one goes out.
    w.b.engine.decline(&ids[3]);
    w.quiet();
    assert!(offered(&w, &ids[16]) && !offered(&w, &ids[17]));
    w.a.engine.cancel(&ids[0]);
    w.quiet();
    assert!(offered(&w, &ids[17]) && !offered(&w, &ids[18]));
    let dst = w.dst();
    w.b.engine.accept(&ids[7], &dst).unwrap();
    w.quiet();
    assert!(w.completed(&ids[7]) && offered(&w, &ids[18]));
    // One cancelled before its turn never goes out.
    let late = queue_one(&mut w, "late.txt");
    w.quiet();
    assert!(!offered(&w, &late));
    w.a.engine.cancel(&late);
    w.b.engine.decline(&ids[1]);
    w.quiet();
    assert!(!offered(&w, &late));
}

fn queue_one(w: &mut World, name: &str) -> [u8; 32] {
    let p = w.src(name, name.as_bytes());
    w.a.engine.send(&w.a.id, &[p], "").unwrap().0
}

#[test]
fn waiting_transfers_keep_their_order_across_a_restart() {
    let mut w = World::new("queue-restart");
    let ids = queue_while_apart(&mut w, 40);
    w.restart();
    assert_eq!(accept_all(&mut w), ids);
    assert!(ids.iter().all(|id| w.completed(id)));
}

#[test]
fn offers_beyond_the_limit_are_left_for_the_next_session_not_declined() {
    // Earlier versions offer everything at once.
    let mut w = World::new("queue-old-sender");
    let mut c = EngineConfig::new(*w.a.id.doc().device_id());
    (c.chunk_size, c.max_outgoing) = (CS, usize::MAX);
    w.a.engine = Engine::new(c, w.b.id.doc().clone());
    let mut waiting = queue_while_apart(&mut w, 40);
    let all = waiting.clone();
    for session in 0..3 {
        w.reconnect();
        w.quiet();
        assert_eq!(w.b.engine.active_receives(), waiting.len().min(16), "session {session}");
        accept_all(&mut w);
        assert_eq!((w.failed(From::A), w.failed(From::B)), (None, None), "nothing is refused");
        waiting.retain(|id| !w.completed(id));
    }
    assert!(waiting.is_empty(), "{} left", waiting.len());
    assert!(w.b.notices.iter().any(|n| matches!(n, Notice::OfferHeld { .. })));
    assert_eq!(fs::read_dir(w.dst()).unwrap().count(), all.len());
}

#[test]
fn declining_tells_the_sender() {
    let mut w = World::new("decline");
    let p = w.src("x", b"x");
    let (id, _) = w.a.engine.send(&w.a.id, &[p], "").unwrap();
    w.quiet();
    w.b.engine.decline(&id);
    w.quiet();
    assert_eq!(w.failed(From::A), Some(Reason::Declined));
    assert_eq!(w.a.engine.active_sends(), 0);
}

#[test]
fn resume_after_disconnect_sends_only_missing_chunks() {
    let mut w = World::new("resume");
    let data = pattern(10 * CS as usize, 7);
    let p = w.src("v.bin", &data);
    let id = w.send_and_accept(&[p]);
    // Let 4 chunks through, then drop the connection.
    let mut chunks = 0;
    w.run(|from, o| {
        if from == From::A && matches!(o, Outgoing::Chunk { .. }) {
            chunks += 1;
            if chunks > 4 {
                return vec![];
            }
        }
        vec![o]
    });
    assert!(!w.completed(&id));
    w.reconnect();
    let mut resent = Vec::new();
    w.run(|from, o| {
        if let (From::A, Outgoing::Chunk { body, .. }) = (from, &o) {
            resent.push(Chunk::from_bytes(body).unwrap().chunk_index);
        }
        vec![o]
    });
    assert!(w.completed(&id));
    assert_eq!(resent, (4..10).collect::<Vec<u64>>(), "only the missing chunks");
    assert_eq!(fs::read(w.dst().join("v.bin")).unwrap(), data);
}

/// Sends `data` as v.bin and lets `n` chunks through before the connection drops.
fn partly_sent(w: &mut World, data: &[u8], n: usize) -> [u8; 32] {
    let p = w.src("v.bin", data);
    let id = w.send_and_accept(&[p]);
    let mut chunks = 0;
    w.run(|from, o| {
        if from == From::A && matches!(o, Outgoing::Chunk { .. }) {
            chunks += 1;
            if chunks > n {
                return vec![];
            }
        }
        vec![o]
    });
    assert!(!w.completed(&id));
    id
}

/// Finishes the transfer, returning the chunk indexes the sender sent.
fn finish(w: &mut World) -> Vec<u64> {
    let mut sent = Vec::new();
    w.run(|from, o| {
        if let (From::A, Outgoing::Chunk { body, .. }) = (from, &o) {
            sent.push(Chunk::from_bytes(body).unwrap().chunk_index);
        }
        vec![o]
    });
    sent
}

#[test]
fn a_transfer_resumes_after_both_devices_restart() {
    let mut w = World::new("restart");
    let data = pattern(10 * CS as usize, 3);
    let id = partly_sent(&mut w, &data, 4);
    let (ra, rb) = w.restart();
    assert_eq!(ra.resumed.len(), 1);
    assert_eq!(ra.resumed[0].direction, Direction::Send);
    assert_eq!(rb.resumed[0].done_bytes, 4 * u64::from(CS), "the receiver re-verified 4 chunks");
    assert!(ra.dropped.is_empty() && rb.dropped.is_empty());
    // No new prompt: the receiver answers the re-offer with what it still needs.
    w.a.notices.clear();
    w.b.notices.clear();
    assert_eq!(finish(&mut w), (4..10).collect::<Vec<u64>>(), "only the missing chunks");
    assert!(!w.b.notices.iter().any(|n| matches!(n, Notice::OfferReceived(_))));
    assert!(w.completed(&id));
    // The sender's progress starts from what the receiver already had.
    let first = w.a.notices.iter().find_map(|n| match n {
        Notice::Progress { done, direction: Direction::Send, .. } => Some(*done),
        _ => None,
    });
    assert_eq!(first, Some(5 * u64::from(CS)));
    assert_eq!(fs::read(w.dst().join("v.bin")).unwrap(), data);
    assert!(no_partial_files(&w.dst()));
}

#[test]
fn a_chunk_damaged_on_disk_before_a_restart_is_sent_again() {
    let mut w = World::new("restart-torn");
    let data = pattern(10 * CS as usize, 5);
    let id = partly_sent(&mut w, &data, 4);
    // A torn write: chunk 2 on disk no longer matches its leaf.
    let q = w.dst().join(".qs-partial").join(id.iter().map(|b| format!("{b:02x}")).collect::<String>()).join("0");
    let mut bytes = fs::read(&q).unwrap();
    bytes[2 * CS as usize + 10] ^= 0xFF;
    fs::write(&q, &bytes).unwrap();
    let (_, rb) = w.restart();
    assert_eq!(rb.resumed[0].done_bytes, 3 * u64::from(CS));
    assert_eq!(finish(&mut w), vec![2, 4, 5, 6, 7, 8, 9]);
    assert!(w.completed(&id));
    assert_eq!(fs::read(w.dst().join("v.bin")).unwrap(), data);
}

#[test]
fn a_finished_transfer_is_not_offered_again_after_a_restart() {
    let mut w = World::new("restart-done");
    let p = w.src("x.txt", b"x");
    let id = w.send_and_accept(&[p]);
    // The receiver finishes, but the sender never hears "done" before both quit.
    w.run(|from, o| {
        if from == From::B && matches!(o, Outgoing::Control { msg_type: control_type::DONE, .. }) {
            vec![]
        } else {
            vec![o]
        }
    });
    let (ra, rb) = w.restart();
    assert_eq!(ra.resumed.len(), 1, "the sender still has it");
    assert!(rb.resumed.is_empty(), "the receiver finished it");
    w.b.notices.clear();
    w.a.notices.clear();
    w.quiet();
    assert!(!w.b.notices.iter().any(|n| matches!(n, Notice::OfferReceived(_))), "no second prompt");
    assert!(w.a.notices.iter().any(|n| matches!(n, Notice::Completed { transfer_id, .. } if *transfer_id == id)));
}

#[test]
fn a_moved_source_or_a_missing_folder_drops_the_transfer_on_restart() {
    let mut w = World::new("restart-moved");
    let data = pattern(3 * CS as usize, 9);
    partly_sent(&mut w, &data, 1);
    fs::remove_file(w.dir.join("src").join("v.bin")).unwrap();
    let (ra, _) = w.restart();
    assert!(ra.resumed.is_empty());
    assert!(ra.dropped[0].1.contains("v.bin"), "{}", ra.dropped[0].1);

    // The destination folder is moved away while the apps are not running.
    let mut w = World::new("restart-nofolder");
    partly_sent(&mut w, &data, 1);
    let (_, rb) = w.restart_with(|dir| fs::rename(dir.join("dst"), dir.join("parked")).unwrap());
    assert!(rb.resumed.is_empty());
    assert_eq!(rb.dropped[0].1, "the folder it was saving to is missing");
    assert!(!w.dst().exists(), "the folder is not created again");
}

/// Losing the session closes the receiver's partly written files; data that arrives later is
/// written into the same files, and the transfer completes intact.
#[test]
fn a_dropped_session_closes_partial_files_and_the_transfer_still_completes() {
    let mut w = World::new("session-closes-files");
    let data = pattern(5 * CS as usize, 4);
    let id = partly_sent(&mut w, &data, 2);
    w.a.engine.session_ended();
    w.b.engine.session_ended();
    // With the files closed, the folder they are in can be renamed, on Windows as well.
    let moved = w.dir.join("dst-moved");
    fs::rename(w.dst(), &moved).unwrap();
    fs::rename(&moved, w.dst()).unwrap();
    w.reconnect();
    w.quiet();
    assert!(w.completed(&id));
    assert_eq!(fs::read(w.dst().join("v.bin")).unwrap(), data);
}

#[test]
fn saved_state_that_does_not_decode_restores_nothing() {
    let a = device("Alice");
    let b = device("Bob");
    let mut e = Engine::new(EngineConfig::new(*a.doc().device_id()), b.doc().clone());
    assert!(e.restore(b"not saved state", qs_transfer::now_ms()).is_err());
    assert!(e.restore(&[], qs_transfer::now_ms()).unwrap().resumed.is_empty());
    assert_eq!(e.active_sends(), 0);
}

// ---- DOC-03 §11.8: what detects what -------------------------------------------------

fn corrupt_chunks(w: &mut World, which: impl Fn(u64) -> bool) {
    w.run(|from, o| match o {
        Outgoing::Chunk { body, pad } if from == From::A => {
            let mut c = Chunk::from_bytes(&body).unwrap();
            if which(c.chunk_index) {
                c.ciphertext[0] ^= 1;
            }
            vec![Outgoing::Chunk { body: c.to_bytes().unwrap(), pad }]
        }
        o => vec![o],
    });
}

#[test]
fn modified_chunks_are_rejected_and_three_failures_cancel() {
    let mut w = World::new("modified");
    let p = w.src("m.bin", &pattern(5 * CS as usize, 1));
    let id = w.send_and_accept(&[p]);
    corrupt_chunks(&mut w, |_| true);
    assert!(!w.completed(&id));
    assert_eq!(w.failed(From::B), Some(Reason::Integrity));
    assert_eq!(w.failed(From::A), Some(Reason::Integrity), "the sender is told");
    assert!(!w.dst().join("m.bin").exists());
    assert!(no_partial_files(&w.dst()));
}

#[test]
fn one_bad_chunk_is_dropped_and_recovered_by_resume() {
    let mut w = World::new("onebad");
    let data = pattern(4 * CS as usize, 2);
    let p = w.src("o.bin", &data);
    let id = w.send_and_accept(&[p]);
    corrupt_chunks(&mut w, |i| i == 2);
    assert!(!w.completed(&id), "chunk 2 is missing");
    assert_eq!(w.failed(From::B), None, "one failure is not fatal");
    w.reconnect();
    w.quiet();
    assert!(w.completed(&id));
    assert_eq!(fs::read(w.dst().join("o.bin")).unwrap(), data);
}

#[test]
fn reordered_and_duplicated_chunks_are_harmless() {
    let mut w = World::new("reorder");
    let data = pattern(6 * CS as usize, 4);
    let p = w.src("r.bin", &data);
    let id = w.send_and_accept(&[p]);
    let mut held: Vec<Outgoing> = Vec::new();
    w.run(|from, o| match &o {
        Outgoing::Chunk { .. } if from == From::A => {
            held.push(o.clone());
            if held.len() == 6 {
                // Send all six in reverse order, each twice.
                let mut v: Vec<Outgoing> = held.drain(..).rev().collect();
                let dup = v.clone();
                v.extend(dup);
                v
            } else {
                vec![]
            }
        }
        _ => vec![o],
    });
    assert!(w.completed(&id));
    assert_eq!(fs::read(w.dst().join("r.bin")).unwrap(), data);
}

#[test]
fn a_truncated_transfer_never_completes() {
    let mut w = World::new("truncated");
    let p = w.src("t.bin", &pattern(3 * CS as usize, 5));
    let id = w.send_and_accept(&[p]);
    w.run(|from, o| match &o {
        Outgoing::Chunk { body, .. } if from == From::A && Chunk::from_bytes(body).unwrap().chunk_index == 2 => vec![],
        _ => vec![o],
    });
    assert!(!w.completed(&id));
    assert!(!w.dst().join("t.bin").exists(), "nothing partial is visible");
}

#[test]
fn chunks_spliced_from_another_transfer_or_entry_fail() {
    let mut w = World::new("splice");
    let p1 = w.src("one.bin", &pattern(4 * CS as usize, 6));
    let p2 = w.src("two.bin", &pattern(4 * CS as usize, 6)); // same content, different transfer
    let (id1, _) = w.a.engine.send(&w.a.id, &[p1], "").unwrap();
    let (id2, _) = w.a.engine.send(&w.a.id, &[p2], "").unwrap();
    w.quiet();
    let dst = w.dst();
    w.b.engine.accept(&id1, &dst).unwrap();
    w.b.engine.accept(&id2, &dst).unwrap();
    // Relabel every chunk of transfer 2 as transfer 1 (and drop transfer 1's own chunks).
    w.run(|from, o| match o {
        Outgoing::Chunk { body, pad } if from == From::A => {
            let mut c = Chunk::from_bytes(&body).unwrap();
            if c.transfer_id == id1 {
                return vec![];
            }
            c.transfer_id = id1;
            vec![Outgoing::Chunk { body: c.to_bytes().unwrap(), pad }]
        }
        o => vec![o],
    });
    assert!(!w.completed(&id1));
    assert!(w.b.notices.iter().any(|n| matches!(n, Notice::Failed { transfer_id, reason: Reason::Integrity, .. }
        if *transfer_id == id1)));
}

fn tamper_offer(w: &mut World, edit: impl Fn(&mut Manifest), signer: &LocalIdentity) -> Vec<Notice> {
    let p = w.src("e.txt", b"payload");
    w.a.engine.send(&w.a.id, &[p], "").unwrap();
    w.run(|from, o| match o {
        Outgoing::Control { msg_type, body } if from == From::A && msg_type == control_type::OFFER => {
            let Control::Offer { transfer_id, part_index, part_count, tk, part } =
                Control::decode(msg_type, &body).unwrap()
            else {
                unreachable!()
            };
            let sm = SignedManifest::from_bytes(&part).unwrap();
            let mut m = sm.manifest().clone();
            edit(&mut m);
            let resigned = SignedManifest::sign(m, signer).unwrap().to_bytes().unwrap();
            let (t, b) = Control::Offer { transfer_id, part_index, part_count, tk, part: resigned }.encode().unwrap();
            vec![Outgoing::Control { msg_type: t, body: b }]
        }
        o => vec![o],
    });
    w.b.notices.clone()
}

fn rejected(n: &[Notice]) -> bool {
    n.iter().any(|x| matches!(x, Notice::OfferRejected { .. }))
        && !n.iter().any(|x| matches!(x, Notice::OfferReceived(_)))
}

#[test]
fn an_offer_signed_by_anyone_but_the_session_peer_is_rejected() {
    let mut w = World::new("wrongsigner");
    let mallory = device("Mallory");
    let n = tamper_offer(&mut w, |_| {}, &mallory);
    assert!(rejected(&n));
    assert_eq!(w.failed(From::A), Some(Reason::BadOffer));
}

#[test]
fn an_edited_manifest_is_rejected() {
    // Re-signing by the real sender but with an inconsistent entry (size vs chunk count).
    let mut w = World::new("edited");
    let alice = w.a.id.clone();
    let n = tamper_offer(&mut w, |m| m.entries[0].size += 1_000_000, &alice);
    assert!(rejected(&n));
}

#[test]
fn path_traversal_and_platform_traps_are_rejected() {
    for (k, path) in
        ["../../etc/passwd", "/abs", "a/../b", "CON", "x\\..\\y", "Re\u{301}sume\u{301}"].into_iter().enumerate()
    {
        let mut w = World::new(&format!("traversal{k}"));
        let alice = w.a.id.clone();
        let n = tamper_offer(&mut w, |m| m.entries[0].rel_path = path.to_owned(), &alice);
        assert!(rejected(&n), "{path:?}");
        assert!(fs::read_dir(w.dst()).unwrap().next().is_none(), "nothing written for {path:?}");
    }
}

#[test]
fn an_offer_for_someone_else_or_expired_is_rejected() {
    let mut w = World::new("notme");
    let alice = w.a.id.clone();
    let n = tamper_offer(&mut w, |m| m.recipients = vec![[9; 32]], &alice);
    assert!(rejected(&n));
    let mut w = World::new("expired");
    let alice = w.a.id.clone();
    let n = tamper_offer(
        &mut w,
        |m| {
            m.created_at -= 10 * 24 * 3600 * 1000;
            m.expires_at = m.created_at + 1;
        },
        &alice,
    );
    assert!(rejected(&n));
}

#[test]
fn a_wrong_merkle_root_stops_the_entry_before_any_chunk_is_written() {
    let mut w = World::new("merkle");
    let alice = w.a.id.clone();
    let p = w.src("e.txt", &pattern(3 * CS as usize, 9));
    let (id, _) = w.a.engine.send(&alice, &[p], "").unwrap();
    // The sender's leaves disagree with the root it signed: change one leaf in transit.
    w.quiet();
    let dst = w.dst();
    w.b.engine.accept(&id, &dst).unwrap();
    w.run(|from, o| match o {
        Outgoing::LeafHashes(mut b) if from == From::A => {
            let n = b.len();
            b[n - 1] ^= 1;
            vec![Outgoing::LeafHashes(b)]
        }
        o => vec![o],
    });
    assert_eq!(w.failed(From::B), Some(Reason::Integrity));
    assert!(!w.dst().join("e.txt").exists());
}

#[test]
fn a_source_file_changed_after_the_pre_pass_is_caught() {
    let mut w = World::new("toctou");
    let p = w.src("live.log", &pattern(3 * CS as usize, 1));
    let id = w.send_and_accept(std::slice::from_ref(&p));
    fs::write(&p, pattern(3 * CS as usize, 2)).unwrap(); // same size, new content
    w.quiet();
    assert!(!w.completed(&id));
    assert_eq!(w.failed(From::A), Some(Reason::SourceChanged));
    assert_eq!(w.failed(From::B), Some(Reason::SourceChanged), "the receiver is told why");
}

#[test]
fn a_replayed_offer_is_not_offered_again() {
    let mut w = World::new("replay");
    let p = w.src("x.txt", b"x");
    let mut offers = Vec::new();
    let (id, _) = w.a.engine.send(&w.a.id, &[p], "").unwrap();
    w.run(|from, o| {
        if let (From::A, Outgoing::Control { msg_type: control_type::OFFER, .. }) = (from, &o) {
            offers.push(o.clone());
        }
        vec![o]
    });
    let dst = w.dst();
    w.b.engine.accept(&id, &dst).unwrap();
    w.quiet();
    assert!(w.completed(&id));
    // Replay the old offer in the same session: the receiver answers "done", no new prompt.
    let before = w.b.notices.iter().filter(|n| matches!(n, Notice::OfferReceived(_))).count();
    for o in offers {
        if let Outgoing::Control { msg_type, body } = o {
            w.a.session.send_control(msg_type, &body).unwrap();
        }
    }
    w.quiet();
    let after = w.b.notices.iter().filter(|n| matches!(n, Notice::OfferReceived(_))).count();
    assert_eq!(before, after);
}

#[test]
fn records_for_unknown_transfers_eventually_close_the_session() {
    let mut w = World::new("stray");
    let body =
        Chunk { transfer_id: [7; 32], entry_index: 0, chunk_index: 0, ciphertext: vec![0; 16] }.to_bytes().unwrap();
    let mut res = Ok(());
    for _ in 0..70 {
        res = res.and(w.b.engine.on_chunk(&body));
    }
    assert!(matches!(res, Err(qs_transfer::TransferError::PeerMisbehaving)));
}
