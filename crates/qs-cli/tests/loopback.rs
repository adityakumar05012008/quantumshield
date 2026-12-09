//! Two real `qs` processes on loopback: init, pair with an invitation, exchange a message,
//! revoke. Each process has its own installation directory and passphrase.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::{
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const PASS_A: &str = "plinth quorum velvet gazebo tundra";
const PASS_B: &str = "saffron lagoon trellis anvil mosaic";

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tempdir(tag: &str) -> Dir {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    Dir(std::env::temp_dir().join(format!("qs-cli-{tag}-{}-{nanos}", std::process::id())))
}

fn qs(dir: &Path, pass: &str, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_qs"));
    c.arg(args[0]).args(["--dir", dir.to_str().unwrap()]).args(&args[1..]).env("QS_PASSPHRASE", pass);
    c
}

fn run_ok(dir: &Path, pass: &str, args: &[&str]) -> String {
    let out: Output = qs(dir, pass, args).output().unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "qs {args:?} failed\nstdout:\n{stdout}\nstderr:\n{stderr}");
    stdout.into_owned()
}

fn field<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines().find_map(|l| l.strip_prefix(key)).map(str::trim).unwrap_or_else(|| panic!("no {key} in\n{text}"))
}

/// Starts a long-running `qs` command and reads its stdout until `want` lines are seen.
struct Running {
    child: Child,
    lines: mpsc::Receiver<String>,
    seen: Vec<String>,
}

impl Running {
    fn spawn(mut cmd: Command) -> Self {
        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let stdout: ChildStdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line.unwrap_or_default()).is_err() {
                    break;
                }
            }
        });
        Self { child, lines, seen: Vec::new() }
    }

    fn wait_line(&mut self, starts_with: &str) -> String {
        loop {
            let l = self
                .lines
                .recv_timeout(Duration::from_secs(60))
                .unwrap_or_else(|_| panic!("no line {starts_with:?}; saw {:#?}", self.seen));
            self.seen.push(l.clone());
            if l.starts_with(starts_with) {
                return l;
            }
        }
    }

    fn finish(mut self) -> (bool, String) {
        let status = self.child.wait().unwrap();
        while let Ok(l) = self.lines.recv_timeout(Duration::from_secs(5)) {
            self.seen.push(l);
        }
        let mut err = String::new();
        if let Some(mut e) = self.child.stderr.take() {
            e.read_to_string(&mut err).unwrap();
        }
        (status.success(), format!("{}\n--- stderr ---\n{err}", self.seen.join("\n")))
    }
}

#[test]
fn pair_message_revoke_over_loopback() {
    let (a, b) = (tempdir("a"), tempdir("b"));
    let init_a = run_ok(&a.0, PASS_A, &["init", "--name", "Alice Mac", "--low-memory"]);
    let init_b = run_ok(&b.0, PASS_B, &["init", "--name", "Bob PC", "--low-memory"]);
    let (id_a, id_b) = (field(&init_a, "device id:").to_owned(), field(&init_b, "device id:").to_owned());
    let (fp_a, fp_b) = (field(&init_a, "fingerprint:").to_owned(), field(&init_b, "fingerprint:").to_owned());

    // Wrong passphrase: nothing opens.
    let bad = qs(&a.0, PASS_B, &["show"]).output().unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("wrong passphrase"));

    // Pair: A invites, B joins with the text A shows.
    let mut inviter = Running::spawn(qs(&a.0, PASS_A, &["invite", "--yes"]));
    inviter.wait_line("invitation");
    let invite = inviter.wait_line("QS1INV:");
    let join = run_ok(&b.0, PASS_B, &["join", "--invite", &invite, "--yes"]);
    let (ok, inviter_out) = inviter.finish();
    assert!(ok, "inviter failed:\n{inviter_out}");
    // Each side saw the other's real fingerprint.
    assert_eq!(field(&join, "fingerprint:"), fp_a);
    assert!(inviter_out.contains(&format!("fingerprint: {fp_b}")), "{inviter_out}");
    assert!(join.contains("paired with \"Alice Mac\""));
    assert!(inviter_out.contains("paired with \"Bob PC\""));

    // The invitation was single use: a second join fails (nothing is listening any more).
    let again = qs(&b.0, PASS_B, &["join", "--invite", &invite, "--yes"]).output().unwrap();
    assert!(!again.status.success());

    assert!(run_ok(&a.0, PASS_A, &["peers"]).contains(&id_b));
    assert!(run_ok(&b.0, PASS_B, &["peers"]).contains(&id_a));

    // Message: A listens for B; B sends.
    let mut listener = Running::spawn(qs(&a.0, PASS_A, &["listen", "--peer", &id_b[..12]]));
    let addr = listener.wait_line("listening on ").trim_start_matches("listening on ").to_owned();
    let sent =
        run_ok(&b.0, PASS_B, &["send", "--peer", &id_a[..12], "--connect", &addr, "--message", "hello from Bob"]);
    assert!(sent.contains("sent"));
    let (ok, listen_out) = listener.finish();
    assert!(ok, "listener failed:\n{listen_out}");
    assert!(listen_out.contains("message from \"Bob PC\": hello from Bob"), "{listen_out}");
    // Both printed the same session ID.
    let sid = field(&sent, "session").split_whitespace().next().unwrap().to_owned();
    assert!(listen_out.contains(&format!("session {sid}")), "{listen_out}");

    // Revoke B on A: B can no longer be expected, and the tombstone is listed.
    run_ok(&a.0, PASS_A, &["revoke", &id_b[..12], "--reason", "lost"]);
    let peers = run_ok(&a.0, PASS_A, &["peers"]);
    assert!(peers.contains(&format!("revoked {id_b}")), "{peers}");
    let refused = qs(&a.0, PASS_A, &["listen", "--peer", &id_b[..12]]).output().unwrap();
    assert!(!refused.status.success());
}

fn pair(inviter_dir: &Path, inviter_pass: &str, joiner_dir: &Path, joiner_pass: &str) {
    let mut inviter = Running::spawn(qs(inviter_dir, inviter_pass, &["invite", "--yes"]));
    let invite = inviter.wait_line("QS1INV:");
    run_ok(joiner_dir, joiner_pass, &["join", "--invite", &invite, "--yes"]);
    let (ok, out) = inviter.finish();
    assert!(ok, "{out}");
}

#[test]
fn a_different_paired_device_cannot_take_the_expected_peers_session() {
    let (a, b, c) = (tempdir("ua"), tempdir("ub"), tempdir("uc"));
    let id_a = field(&run_ok(&a.0, PASS_A, &["init", "--name", "A", "--low-memory"]), "device id:").to_owned();
    let id_b = field(&run_ok(&b.0, PASS_B, &["init", "--name", "B", "--low-memory"]), "device id:").to_owned();
    run_ok(&c.0, PASS_B, &["init", "--name", "C", "--low-memory"]);
    pair(&a.0, PASS_A, &b.0, PASS_B);
    pair(&a.0, PASS_A, &c.0, PASS_B);

    // A waits for B; C (also paired with A, but not the expected peer) connects instead.
    let mut listener = Running::spawn(qs(&a.0, PASS_A, &["listen", "--peer", &id_b[..12]]));
    let addr = listener.wait_line("listening on ").trim_start_matches("listening on ").to_owned();
    let c_send =
        qs(&c.0, PASS_B, &["send", "--peer", &id_a[..12], "--connect", &addr, "--message", "x"]).output().unwrap();
    assert!(!c_send.status.success(), "C must not get a session meant for B");
    let (ok, out) = listener.finish();
    assert!(!ok, "A must refuse C:\n{out}");
    assert!(!out.contains("message from"), "{out}");

    // A device with no pin for A cannot start at all.
    let d = tempdir("ud");
    run_ok(&d.0, PASS_B, &["init", "--name", "D", "--low-memory"]);
    let d_send =
        qs(&d.0, PASS_B, &["send", "--peer", &id_a[..12], "--connect", &addr, "--message", "x"]).output().unwrap();
    assert!(String::from_utf8_lossy(&d_send.stderr).contains("no paired device"));
}

#[test]
fn weak_passphrase_and_usage_errors() {
    let d = tempdir("weak");
    let out = qs(&d.0, "password123", &["init", "--name", "X", "--low-memory"]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("too weak"));
    let out = Command::new(env!("CARGO_BIN_EXE_qs")).arg("frobnicate").output().unwrap();
    assert!(!out.status.success());
    let out = qs(&d.0, PASS_A, &["join", "--invite", "QS1INV:AAAA", "--yes"]).output().unwrap();
    assert!(!out.status.success(), "no identity yet");
}
