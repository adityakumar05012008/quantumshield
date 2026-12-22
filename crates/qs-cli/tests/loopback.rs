//! Real `qs` processes on loopback: init, pair with an invitation, send files, auto-accept only
//! from the named device, revoke. Each process has its own installation directory and
//! passphrase; LAN discovery is off and everything binds to 127.0.0.1.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const PASS_A: &str = "plinth quorum velvet gazebo tundra";
const PASS_B: &str = "saffron lagoon trellis anvil mosaic";
const NET: [&str; 5] = ["--bind", "127.0.0.1", "--port", "0", "--no-discovery"];

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tempdir(tag: &str) -> Dir {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let p = std::env::temp_dir().join(format!("qs-cli-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    Dir(p)
}

/// `qs <cmd> --dir DIR [network options for network commands] <rest>`.
fn qs(dir: &Path, pass: &str, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_qs"));
    c.arg(args[0]).args(["--dir", dir.join("qs").to_str().unwrap()]);
    if matches!(args[0], "invite" | "join" | "send" | "receive" | "run") {
        c.args(NET);
    }
    c.args(&args[1..]).env("QS_PASSPHRASE", pass).stdin(Stdio::null());
    c
}

/// The longest any one `qs` command may run. Past it the command is stopped and the test fails
/// with what it printed, instead of hanging the whole test run.
const LIMIT: Duration = Duration::from_secs(120);

trait Limited {
    /// `output()`, but stopped after [`LIMIT`].
    fn limited(&mut self) -> Output;
}

impl Limited for Command {
    fn limited(&mut self) -> Output {
        fn drain(mut r: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
            thread::spawn(move || {
                let mut v = Vec::new();
                let _ = r.read_to_end(&mut v);
                v
            })
        }
        let mut child = self.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let (out, err) = (drain(child.stdout.take().unwrap()), drain(child.stderr.take().unwrap()));
        let start = std::time::Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if start.elapsed() > LIMIT {
                let _ = child.kill();
                let _ = child.wait();
                let text = |h: thread::JoinHandle<Vec<u8>>| String::from_utf8_lossy(&h.join().unwrap()).into_owned();
                panic!(
                    "{self:?} still running after {} s\nstdout:\n{}\nstderr:\n{}",
                    LIMIT.as_secs(),
                    text(out),
                    text(err)
                );
            }
            thread::sleep(Duration::from_millis(50));
        };
        Output { status, stdout: out.join().unwrap(), stderr: err.join().unwrap() }
    }
}

fn run_ok(dir: &Path, pass: &str, args: &[&str]) -> String {
    let out: Output = qs(dir, pass, args).limited();
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "qs {args:?} failed\nstdout:\n{stdout}\nstderr:\n{stderr}");
    stdout.into_owned()
}

fn field<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines().find_map(|l| l.strip_prefix(key)).map(str::trim).unwrap_or_else(|| panic!("no {key} in\n{text}"))
}

/// A long-running `qs` command whose stdout is read line by line.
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
            if l.trim_start().starts_with(starts_with) {
                return l;
            }
        }
    }

    /// Waits for the process to end; stops it after [`LIMIT`].
    fn finish(self) -> (bool, String) {
        self.finish_within(LIMIT)
    }

    /// Waits for the process to end; stops it if it is still running after `limit`.
    fn finish_within(mut self, limit: Duration) -> (bool, String) {
        let start = std::time::Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return self.collect(status.success());
            }
            if start.elapsed() > limit {
                let out = self.kill();
                return (false, format!("{out}\n(still running after {} s: stopped)", limit.as_secs()));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn kill(mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.collect(false).1
    }

    fn collect(&mut self, ok: bool) -> (bool, String) {
        while let Ok(l) = self.lines.recv_timeout(Duration::from_secs(5)) {
            self.seen.push(l);
        }
        let mut err = String::new();
        if let Some(mut e) = self.child.stderr.take() {
            e.read_to_string(&mut err).unwrap();
        }
        (ok, format!("{}\n--- stderr ---\n{err}", self.seen.join("\n")))
    }
}

fn init(dir: &Path, pass: &str, name: &str) -> String {
    run_ok(dir, pass, &["init", "--name", name, "--low-memory"])
}

fn pair(inviter_dir: &Path, inviter_pass: &str, joiner_dir: &Path, joiner_pass: &str) -> (String, String) {
    let mut inviter = Running::spawn(qs(inviter_dir, inviter_pass, &["invite", "--yes"]));
    let invite = inviter.wait_line("QS1INV:");
    let join: Output = qs(joiner_dir, joiner_pass, &["join", "--invite", &invite, "--yes"]).limited();
    let joined = join.status.success();
    let join =
        format!("{}\n--- stderr ---\n{}", String::from_utf8_lossy(&join.stdout), String::from_utf8_lossy(&join.stderr));
    // Both sides' output on failure: the joiner alone cannot tell why the inviter ended.
    let (ok, out) = inviter.finish_within(Duration::from_secs(20));
    assert!(joined && ok, "pairing failed\n=== joiner ===\n{join}\n=== inviter ===\n{out}");
    (invite, format!("{join}\n=== inviter ===\n{out}"))
}

/// Starts `receive` on `dir` and returns it with the address it listens on.
fn receiver(dir: &Path, pass: &str, extra: &[&str]) -> (Running, String) {
    let mut args = vec!["receive"];
    args.extend_from_slice(extra);
    let mut r = Running::spawn(qs(dir, pass, &args));
    let addr = r.wait_line("listening on ").trim_start_matches("listening on ").to_owned();
    (r, addr)
}

#[test]
fn pair_send_revoke_over_loopback() {
    let (a, b) = (tempdir("a"), tempdir("b"));
    let init_a = init(&a.0, PASS_A, "Alice Mac");
    let init_b = init(&b.0, PASS_B, "Bob PC");
    let (id_a, id_b) = (field(&init_a, "device id:").to_owned(), field(&init_b, "device id:").to_owned());
    let (fp_a, fp_b) = (field(&init_a, "fingerprint:").to_owned(), field(&init_b, "fingerprint:").to_owned());

    // Wrong passphrase: nothing opens.
    let bad = qs(&a.0, PASS_B, &["show"]).limited();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("wrong passphrase"));

    // Pair: A invites, B joins with the text A shows. Each side saw the other's fingerprint.
    let (invite, out) = pair(&a.0, PASS_A, &b.0, PASS_B);
    let (join, inviter) = out.split_once("=== inviter ===").unwrap();
    assert_eq!(field(join, "fingerprint:"), fp_a);
    assert!(inviter.contains(&format!("fingerprint:  {fp_b}")), "{inviter}");
    assert!(join.contains("Paired with \"Alice Mac\""), "{join}");
    assert!(inviter.contains("Paired with \"Bob PC\""), "{inviter}");

    // The invitation was single use: a second join fails (nothing is listening any more).
    let again = qs(&b.0, PASS_B, &["join", "--invite", &invite, "--yes"]).limited();
    assert!(!again.status.success());
    assert!(run_ok(&a.0, PASS_A, &["peers"]).contains(&id_b));
    assert!(run_ok(&b.0, PASS_B, &["peers"]).contains(&id_a));

    // Transfer: A receives, accepting from B; B sends a file and a folder.
    let src = b.0.join("outbox");
    std::fs::create_dir_all(src.join("docs/inner")).unwrap();
    let big: Vec<u8> = (0..2_500_000u32).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(src.join("big.bin"), &big).unwrap();
    std::fs::write(src.join("docs/inner/n.txt"), b"nested").unwrap();
    let (recv, addr) = receiver(&a.0, PASS_A, &["--accept-from", &id_b[..12], "--once"]);
    let sent = run_ok(
        &b.0,
        PASS_B,
        &[
            "send",
            &id_a[..12],
            src.join("big.bin").to_str().unwrap(),
            src.join("docs").to_str().unwrap(),
            "--connect",
            &addr,
        ],
    );
    assert!(sent.contains("complete, every file verified"), "{sent}");
    let (ok, out) = recv.finish();
    assert!(ok, "receiver failed:\n{out}");
    assert!(out.contains("accepted automatically"), "{out}");
    let dl = a.0.join("qs/downloads");
    assert_eq!(std::fs::read(dl.join("big.bin")).unwrap(), big);
    assert_eq!(std::fs::read(dl.join("docs/inner/n.txt")).unwrap(), b"nested");

    // A local name for B shows in `peers`; no name goes back to B's own.
    run_ok(&a.0, PASS_A, &["rename", &id_b[..12], "Bob's", "laptop"]);
    assert!(run_ok(&a.0, PASS_A, &["peers"]).contains("\"Bob's laptop\" (calls itself"));
    run_ok(&a.0, PASS_A, &["rename", &id_b[..12]]);
    assert!(!run_ok(&a.0, PASS_A, &["peers"]).contains("calls itself"));

    // Revoke B on A: the tombstone is listed, and B's next connection is refused.
    run_ok(&a.0, PASS_A, &["revoke", &id_b[..12], "--reason", "lost"]);
    let peers = run_ok(&a.0, PASS_A, &["peers"]);
    assert!(peers.contains(&format!("revoked {id_b}")), "{peers}");
    let (recv, addr) = receiver(&a.0, PASS_A, &[]);
    let refused = qs(
        &b.0,
        PASS_B,
        &["send", &id_a[..12], src.join("big.bin").to_str().unwrap(), "--connect", &addr, "--wait", "6"],
    )
    .limited();
    assert!(!refused.status.success());
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(err.contains("did not recognise this one") || err.contains("not reached"), "{err}");
    let out = recv.kill();
    assert!(out.contains("[security] Refused a connection"), "{out}");
    assert!(!out.contains("offers"), "{out}");
}

#[test]
fn only_the_named_device_is_accepted_automatically() {
    let (a, b, c) = (tempdir("ua"), tempdir("ub"), tempdir("uc"));
    let id_a = field(&init(&a.0, PASS_A, "A"), "device id:").to_owned();
    let id_b = field(&init(&b.0, PASS_B, "B"), "device id:").to_owned();
    init(&c.0, PASS_B, "C");
    pair(&a.0, PASS_A, &b.0, PASS_B);
    pair(&a.0, PASS_A, &c.0, PASS_B);
    let f = c.0.join("from-c.txt");
    std::fs::write(&f, b"c").unwrap();

    // A auto-accepts from B only. C's offer is put to the user; with no answer (stdin closed)
    // it is declined, and C's send reports that.
    let (recv, addr) = receiver(&a.0, PASS_A, &["--accept-from", &id_b[..12], "--once"]);
    let out = qs(&c.0, PASS_B, &["send", &id_a[..12], f.to_str().unwrap(), "--connect", &addr]).limited();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("declined"), "{}", String::from_utf8_lossy(&out.stderr));
    let (_, log) = recv.finish();
    assert!(log.contains("accept 1 B (C)?"), "{log}");
    assert!(!a.0.join("qs/downloads/from-c.txt").exists());

    // A device that is not paired with A cannot even start.
    let d = tempdir("ud");
    init(&d.0, PASS_B, "D");
    let out = qs(&d.0, PASS_B, &["send", &id_a[..12], f.to_str().unwrap(), "--connect", &addr]).limited();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("paired"), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn weak_passphrase_and_usage_errors() {
    let d = tempdir("weak");
    let out = qs(&d.0, "password123", &["init", "--name", "X", "--low-memory"]).limited();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("too easy to guess"));
    let out = Command::new(env!("CARGO_BIN_EXE_qs")).arg("frobnicate").limited();
    assert!(!out.status.success());
    let out = qs(&d.0, PASS_A, &["join", "--invite", "QS1INV:AAAA", "--yes"]).limited();
    assert!(!out.status.success(), "no identity yet");
}

/// As in a terminal: nobody closes the input or presses Enter once more.
#[test]
fn quit_ends_the_console_while_its_input_stays_open() {
    let d = tempdir("quit");
    init(&d.0, PASS_A, "Alice");
    let mut cmd = qs(&d.0, PASS_A, &["run"]);
    cmd.stdin(Stdio::piped());
    let mut run = Running::spawn(cmd);
    let mut input = run.child.stdin.take().unwrap();
    run.wait_line("type `help`");
    writeln!(input, "quit").unwrap();
    let (ok, log) = run.finish_within(Duration::from_secs(20));
    assert!(ok, "{log}");
    drop(input);
}

#[test]
fn node_setting() {
    let d = tempdir("node");
    init(&d.0, PASS_A, "Alice");
    assert!(run_ok(&d.0, PASS_A, &["node"]).contains("no coordination node"));
    let fp = "0f".repeat(48);
    let address = format!("qsnode://node.example.org:47810/{fp}");
    let out = run_ok(&d.0, PASS_A, &["node", &address]);
    assert!(out.contains(&format!("coordination node: {address} (on)")), "{out}");
    assert!(run_ok(&d.0, PASS_A, &["node", "--off"]).contains("(off)"));
    assert!(run_ok(&d.0, PASS_A, &["node"]).contains(&format!("{address} (off)")));
    assert!(run_ok(&d.0, PASS_A, &["node", "--on"]).contains("(on)"));
    // Strict mode: kept with the node setting, and through changes to it.
    assert!(run_ok(&d.0, PASS_A, &["node"]).contains("relay: allowed"));
    assert!(run_ok(&d.0, PASS_A, &["node", "--relay", "off"]).contains("strict mode"));
    let out = run_ok(&d.0, PASS_A, &["node", "--off"]);
    assert!(out.contains("(off)") && out.contains("strict mode"), "{out}");
    assert!(run_ok(&d.0, PASS_A, &["node", "--on", "--relay", "on"]).contains("relay: allowed"));
    for bad in [
        &["node", "qsnode://node.example.org:47810/abc"][..],
        &["node", "--on", "--off"],
        &["node", "--relay", "maybe"],
    ] {
        let out = qs(&d.0, PASS_A, bad).limited();
        assert!(!out.status.success(), "{bad:?}");
    }
    assert!(run_ok(&d.0, PASS_A, &["node", "--remove"]).contains("no coordination node"));
    // Devices on other networks with nothing to set up: on from the start, off in strict mode.
    assert!(run_ok(&d.0, PASS_A, &["internet"]).contains("found through public relay servers"));
    assert!(run_ok(&d.0, PASS_A, &["node", "--relay", "off"]).contains("no relay is contacted"));
    assert!(run_ok(&d.0, PASS_A, &["internet"]).contains("strict mode is on"));
    assert!(run_ok(&d.0, PASS_A, &["internet", "--off"]).contains("no public relay server is contacted"));
    assert!(run_ok(&d.0, PASS_A, &["node", "--relay", "on"]).contains("relay: allowed"));
    assert!(run_ok(&d.0, PASS_A, &["internet"]).contains("not looked for"), "kept");
    assert!(run_ok(&d.0, PASS_A, &["internet", "--on"]).contains("found through public relay servers"));
    assert!(!qs(&d.0, PASS_A, &["internet", "--on", "--off"]).limited().status.success());
    let out = qs(&d.0, PASS_A, &["node", "--on"]).limited();
    assert!(!out.status.success(), "nothing to switch on");
}
