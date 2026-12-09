//! `qs`: the QuantumShield developer CLI (Stage 3). It pairs two installations over loopback
//! TCP with an invitation and exchanges text messages over QSH sessions.
//!
//! The passphrase comes from the `QS_PASSPHRASE` environment variable or, with
//! `--passphrase-stdin`, from the first line of standard input. The OS-keystore path is not wired
//! into the CLI yet (ADR-0003). This is a developer tool, not the product.
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI's job is to print

mod net;

use net::Conn;
use qs_crypto::sig::SigAlg;
use qs_identity::{
    Install, KdfParams, KwkSource, NewTrustRecord, PairingMethod, RevocationReason, TrustRecord, Unlock, hex,
};
use qs_proto::{
    Decision, Event, IdentityFields, InitiatorConfig, InvitationPayload, InvitationSlot, Limits, Pairing,
    PairingStatus, Platform, ResponderConfig, Suite, Target, identity::fingerprint_display, pairing::InvitationError,
};
use std::{
    io::{BufRead, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// Application control type for a demo text message.
const DEMO_TEXT: u16 = 0x0200;
const MAX_TEXT: usize = 16 * 1024;

const USAGE: &str = "\
usage: qs <command> --dir DIR [options]

  init    --name NAME [--high] [--low-memory]   create an identity (passphrase-protected)
  show                                          print this device's ID and fingerprint
  invite  [--addr 127.0.0.1:0] [--yes]          show an invitation and wait for one device to join
  join    --invite TEXT [--connect ADDR] [--yes]  join with an invitation
  peers                                         list paired devices and revocations
  revoke  PEER [--reason lost|compromised|removed]  revoke a paired device (permanent)
  listen  --peer PEER [--addr 127.0.0.1:0]      accept one session from PEER and print its messages
  send    --peer PEER --connect ADDR --message TEXT  open a session to PEER and send TEXT

PEER is a device-ID prefix (at least 4 hex digits) from `qs peers`.
Passphrase: QS_PASSPHRASE, or --passphrase-stdin.";

struct Args {
    cmd: String,
    positional: Vec<String>,
    opts: Vec<(String, Option<String>)>,
}

const FLAGS: &[&str] = &["--high", "--low-memory", "--yes", "--passphrase-stdin"];

impl Args {
    fn parse() -> Result<Self, String> {
        let mut it = std::env::args().skip(1);
        let cmd = it.next().ok_or_else(|| USAGE.to_owned())?;
        let (mut positional, mut opts) = (Vec::new(), Vec::new());
        while let Some(a) = it.next() {
            if FLAGS.contains(&a.as_str()) {
                opts.push((a, None));
            } else if a.starts_with("--") {
                let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
                opts.push((a, Some(v)));
            } else {
                positional.push(a);
            }
        }
        Ok(Self { cmd, positional, opts })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.opts.iter().find(|(k, _)| k == name).and_then(|(_, v)| v.as_deref())
    }

    fn need(&self, name: &str) -> Result<&str, String> {
        self.get(name).ok_or_else(|| format!("missing {name}\n\n{USAGE}"))
    }

    fn flag(&self, name: &str) -> bool {
        self.opts.iter().any(|(k, _)| k == name)
    }

    fn dir(&self) -> Result<PathBuf, String> {
        Ok(PathBuf::from(self.need("--dir")?))
    }

    fn passphrase(&self) -> Result<Zeroizing<String>, String> {
        if self.flag("--passphrase-stdin") {
            let mut line = Zeroizing::new(String::new());
            std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
            return Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned()));
        }
        std::env::var("QS_PASSPHRASE")
            .map(Zeroizing::new)
            .map_err(|_| "set QS_PASSPHRASE or pass --passphrase-stdin".to_owned())
    }

    fn unlock(&self) -> Result<Install, String> {
        let pass = self.passphrase()?;
        Install::unlock(&self.dir()?, Unlock::Passphrase(&pass)).map_err(|e| e.to_string())
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn suite_name(s: Suite) -> &'static str {
    match s {
        Suite::Standard => "Standard (X25519 + ML-KEM-768, ML-DSA)",
        Suite::PqOnly => "PQ-only (ML-KEM-768, ML-DSA)",
        Suite::High => "High (ML-KEM-1024, ML-DSA-87)",
    }
}

fn alg_name(a: SigAlg) -> &'static str {
    match a {
        SigAlg::MlDsa65 => "ML-DSA-65",
        SigAlg::MlDsa87 => "ML-DSA-87",
    }
}

fn this_platform() -> Platform {
    if cfg!(target_os = "macos") {
        Platform::MacOs
    } else if cfg!(target_os = "windows") {
        Platform::Windows
    } else {
        Platform::Linux
    }
}

fn confirm(prompt: &str, yes: bool) -> Result<bool, String> {
    if yes {
        println!("{prompt} yes (--yes)");
        return Ok(true);
    }
    print!("{prompt} [y/N] ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

fn cmd_init(args: &Args) -> Result<(), String> {
    let name = args.need("--name")?;
    let (alg, profile) =
        if args.flag("--high") { (SigAlg::MlDsa87, Suite::High) } else { (SigAlg::MlDsa65, Suite::Standard) };
    let params = if args.flag("--low-memory") { KdfParams::FLOOR } else { KdfParams::DEFAULT };
    let pass = args.passphrase()?;
    let fields = IdentityFields {
        created_at: now(),
        display_name: name.to_owned(),
        platform: this_platform(),
        profile_suite: profile,
        supported_suites: Suite::ALL.to_vec(),
        doc_serial: 1,
    };
    let install = Install::create(&args.dir()?, KwkSource::Passphrase { passphrase: &pass, params }, alg, fields)
        .map_err(|e| e.to_string())?;
    println!("created identity for \"{name}\"");
    print_identity(&install);
    Ok(())
}

fn print_identity(install: &Install) {
    let doc = install.identity().doc();
    println!("device id:   {}", hex(doc.device_id()));
    println!("name:        {}", doc.display_name());
    println!("fingerprint: {}", fingerprint_display(&doc.fingerprint()));
    println!("signature:   {}", alg_name(doc.sig_alg()));
    println!("profile:     {}", suite_name(doc.profile_suite()));
}

fn decide_and_store(conn: &mut Conn, mut pairing: Pairing, install: &mut Install, yes: bool) -> Result<bool, String> {
    let peer = pairing.peer().clone();
    println!("peer:        \"{}\" ({:?})", peer.display_name(), peer.platform());
    println!("peer id:     {}", hex(peer.device_id()));
    println!("fingerprint: {}", fingerprint_display(&peer.fingerprint()));
    let approve = match pairing.pinned_suite() {
        Ok(s) => {
            println!("pinned:      {}", suite_name(s));
            confirm("pair with this device?", yes)?
        }
        Err(e) => {
            println!("cannot pair: {e:?} (the other device must also use the High profile)");
            false
        }
    };
    let decision = Decision {
        approve,
        fingerprints_compared: approve,
        same_owner: false,
        mailboxes: vec![qs_crypto::rand::array::<32>().map_err(|e| e.to_string())?],
    };
    pairing.decide(decision).map_err(|e| e.to_string())?;
    match net::run_pairing(conn, &mut pairing)? {
        PairingStatus::Approved => {}
        PairingStatus::Rejected { by_peer: true } => return Err("the other device declined".into()),
        _ => return Err("pairing declined".into()),
    }
    let outcome = pairing.outcome().ok_or("pairing incomplete")?;
    let method = PairingMethod::Invite;
    let record = TrustRecord::new(NewTrustRecord {
        peer: outcome.peer,
        pinned_suite: outcome.pinned_suite,
        method,
        paired_at: now(),
        same_owner: outcome.same_owner,
        mailboxes: outcome.peer_mailboxes,
        k_sig: outcome.k_sig,
    })
    .map_err(|e| e.to_string())?;
    install.trust_mut().add(record).map_err(|e| e.to_string())?;
    install.save_trust().map_err(|e| e.to_string())?;
    println!("paired with \"{}\"", peer.display_name());
    Ok(true)
}

fn bind(args: &Args) -> Result<TcpListener, String> {
    let addr = args.get("--addr").unwrap_or("127.0.0.1:0");
    let l = TcpListener::bind(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    let local = l.local_addr().map_err(|e| e.to_string())?;
    println!("listening on {local}");
    Ok(l)
}

fn cmd_invite(args: &Args) -> Result<(), String> {
    let mut install = args.unlock()?;
    let listener = bind(args)?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let mut slot = InvitationSlot::new(*install.identity().doc().device_id(), now()).map_err(|e| e.to_string())?;
    let text = slot.payload(&format!("tcp://{addr}")).to_text().map_err(|e| e.to_string())?;
    println!("invitation (secret, valid 10 minutes, single use):");
    println!("{}", text.as_str());
    loop {
        let Some(invitation) = slot.for_attempt(now()) else {
            return Err("invitation expired or burned after failed attempts".into());
        };
        let (stream, from) = listener.accept().map_err(|e| e.to_string())?;
        println!("connection from {from}");
        let cfg = ResponderConfig {
            identity: install.identity().clone(),
            channel_binding: net::channel_binding(),
            enabled_suites: Suite::ALL.to_vec(),
            expected_peer: None,
            invitation: Some(invitation),
            manual_pairing_open: false,
            limits: Limits::default(),
        };
        let result = Conn::new(stream).and_then(|mut conn| {
            let (session, _) = net::respond(&mut conn, cfg)?;
            let pairing = Pairing::new(session, install.identity().doc()).map_err(|e| e.to_string())?;
            decide_and_store(&mut conn, pairing, &mut install, args.flag("--yes"))
        });
        match result {
            Ok(_) => {
                slot.consume();
                return Ok(());
            }
            Err(e) => {
                eprintln!("pairing attempt failed: {e}");
                slot.record_failure();
            }
        }
    }
}

fn cmd_join(args: &Args) -> Result<(), String> {
    let mut install = args.unlock()?;
    let payload = InvitationPayload::parse(args.need("--invite")?, now()).map_err(|e| match e {
        InvitationError::Expired => "the invitation has expired; ask for a new one".to_owned(),
        InvitationError::UnsupportedVersion => "the invitation needs a newer version of QuantumShield".to_owned(),
        InvitationError::Malformed => "that is not a valid QuantumShield invitation".to_owned(),
    })?;
    let addr = match args.get("--connect") {
        Some(a) => a.to_owned(),
        None => payload
            .server_url
            .strip_prefix("tcp://")
            .ok_or("the invitation carries no address; use --connect")?
            .to_owned(),
    };
    let mut conn = Conn::new(TcpStream::connect(&addr).map_err(|e| format!("cannot connect to {addr}: {e}"))?)?;
    let cfg = InitiatorConfig {
        identity: install.identity().clone(),
        target: Target::PairingInvite { inviter: payload.inviter, invitation: payload.invitation },
        channel_binding: net::channel_binding(),
        limits: Limits::default(),
    };
    let (session, _) = net::initiate(&mut conn, cfg)?;
    let pairing = Pairing::new(session, install.identity().doc()).map_err(|e| e.to_string())?;
    decide_and_store(&mut conn, pairing, &mut install, args.flag("--yes")).map(|_| ())
}

fn cmd_peers(args: &Args) -> Result<(), String> {
    let install = args.unlock()?;
    let trust = install.trust();
    if trust.records().is_empty() {
        println!("no paired devices");
    }
    for r in trust.records() {
        println!(
            "{}  \"{}\"  {}  paired {}",
            hex(r.device_id()),
            r.peer().display_name(),
            suite_name(r.pinned_suite()),
            r.paired_at()
        );
        println!("    fingerprint {}", r.fingerprint_display());
    }
    for t in trust.tombstones() {
        println!("revoked {}  {:?} at {}", hex(&t.device_id), t.reason, t.revoked_at);
    }
    Ok(())
}

fn cmd_revoke(args: &Args) -> Result<(), String> {
    let mut install = args.unlock()?;
    let prefix = args.positional.first().ok_or_else(|| format!("revoke needs a PEER\n\n{USAGE}"))?;
    let reason = match args.get("--reason").unwrap_or("removed") {
        "lost" => RevocationReason::LostOrStolen,
        "compromised" => RevocationReason::Compromised,
        "removed" => RevocationReason::Removed,
        other => return Err(format!("unknown reason {other}")),
    };
    let id = *install.trust().find_by_hex_prefix(prefix).map_err(|e| e.to_string())?.device_id();
    install.trust_mut().revoke(&id, reason, now()).map_err(|e| e.to_string())?;
    install.save_trust().map_err(|e| e.to_string())?;
    println!("revoked {}; it can only be added again by pairing with a new identity", hex(&id));
    Ok(())
}

/// After a successful session both sides move to the session's signaling key (QS-DOC-03 §6).
fn advance_k_sig(install: &mut Install, peer: &qs_proto::identity::DeviceId, k_sig: &[u8; 32]) -> Result<(), String> {
    if let Some(r) = install.trust_mut().get_mut(peer) {
        r.advance_k_sig(Zeroizing::new(*k_sig));
    }
    install.save_trust().map_err(|e| e.to_string())
}

fn peer_pin(install: &Install, prefix: &str) -> Result<qs_proto::TrustedPeer, String> {
    let id = *install.trust().find_by_hex_prefix(prefix).map_err(|e| e.to_string())?.device_id();
    install.trust().trusted_peer(&id).filter(|p| !p.revoked).ok_or_else(|| "that device is revoked".to_owned())
}

fn cmd_listen(args: &Args) -> Result<(), String> {
    let mut install = args.unlock()?;
    let pin = peer_pin(&install, args.need("--peer")?)?;
    let listener = bind(args)?;
    let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
    let mut conn = Conn::new(stream)?;
    let cfg = ResponderConfig {
        identity: install.identity().clone(),
        channel_binding: net::channel_binding(),
        enabled_suites: Suite::ALL.to_vec(),
        expected_peer: Some(pin.clone()),
        invitation: None,
        manual_pairing_open: false,
        limits: Limits::default(),
    };
    let (mut session, early) = net::respond(&mut conn, cfg)?;
    let name = session.peer().display_name().to_owned();
    println!("session {} with \"{name}\" ({})", hex(session.session_id()), suite_name(session.suite()));
    for e in net::receive_until_closed(&mut conn, &mut session, early)? {
        if let Event::Control { msg_type: DEMO_TEXT, body } = e {
            let text = String::from_utf8_lossy(&body[..body.len().min(MAX_TEXT)]).into_owned();
            println!("message from \"{name}\": {text}");
        }
    }
    let k_sig = *session.signaling_key();
    advance_k_sig(&mut install, &pin.device_id, &k_sig)?;
    println!("session closed");
    Ok(())
}

fn cmd_send(args: &Args) -> Result<(), String> {
    let mut install = args.unlock()?;
    let pin = peer_pin(&install, args.need("--peer")?)?;
    let message = args.need("--message")?;
    if message.len() > MAX_TEXT {
        return Err("message too long".into());
    }
    let addr = args.need("--connect")?;
    let mut conn = Conn::new(TcpStream::connect(addr).map_err(|e| format!("cannot connect to {addr}: {e}"))?)?;
    let device_id = pin.device_id;
    let cfg = InitiatorConfig {
        identity: install.identity().clone(),
        target: Target::Session(pin),
        channel_binding: net::channel_binding(),
        limits: Limits::default(),
    };
    let (mut session, _) = net::initiate(&mut conn, cfg)?;
    println!("session {} ({})", hex(session.session_id()), suite_name(session.suite()));
    net::send_and_close(&mut conn, &mut session, DEMO_TEXT, &[message.as_bytes()])?;
    let k_sig = *session.signaling_key();
    advance_k_sig(&mut install, &device_id, &k_sig)?;
    println!("sent");
    Ok(())
}

fn run() -> Result<(), String> {
    let args = Args::parse()?;
    qs_crypto::selftest::run().map_err(|_| "cryptographic self-test failed; refusing to run".to_owned())?;
    match args.cmd.as_str() {
        "init" => cmd_init(&args),
        "show" => args.unlock().map(|i| print_identity(&i)),
        "invite" => cmd_invite(&args),
        "join" => cmd_join(&args),
        "peers" => cmd_peers(&args),
        "revoke" => cmd_revoke(&args),
        "listen" => cmd_listen(&args),
        "send" => cmd_send(&args),
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qs: {e}");
            ExitCode::FAILURE
        }
    }
}
