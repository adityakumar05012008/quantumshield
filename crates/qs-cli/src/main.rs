//! `qs`: the QuantumShield command-line client.
//!
//! It runs the same service as the desktop app (`qs-core`): QUIC with hybrid post-quantum TLS,
//! QSH sessions, invitation pairing and verified file transfers.
//!
//! The passphrase comes from the `QS_PASSPHRASE` environment variable or, with
//! `--passphrase-stdin`, from the first line of standard input. Nothing is written to the OS
//! keystore (ADR-0003).
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI's job is to print

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use qs_core::{Config, Core, CoreEvent, PathKind, PathPolicy, Relays, TransferInfo, TransferState};
use qs_crypto::sig::SigAlg;
use qs_identity::{Install, RevocationReason, Unlock, hex};
use qs_proto::Suite;
use qs_proto::identity::fingerprint_display;
use qs_proto::text::neutralize_bidi;
use tokio::sync::{broadcast, mpsc};
use zeroize::Zeroizing;

const USAGE: &str = "\
usage: qs <command> --dir DIR [options]

  init     --name NAME [--high] [--low-memory]       create an identity (passphrase-protected)
  show                                               this device's ID and fingerprint
  peers                                              paired devices and revocations
  rename   PEER [NAME...]                            your own name for a paired device
                                                     (no NAME: back to the name it gave itself)
  revoke   PEER [--reason lost|compromised|removed]  revoke a paired device (permanent)
  internet [--on | --off]                            whether paired devices on other networks are
                                                     found, through public relay servers, which
                                                     cannot read anything; on from the start
  node     [ADDRESS | --on | --off | --remove]       not needed for that: also use the
           [--relay on|off]                          coordination node at ADDRESS
                                                     (qsnode://HOST:PORT/FINGERPRINT), switch
                                                     it on or off, or remove it; alone, show it.
                                                     --relay off: strict mode, direct paths
                                                     only; no relay of any kind is contacted

  invite   [--yes]                                   show an invitation; pair with one device
  invite   --by-address [--yes]                      fallback without an invitation: wait 10
                                                     minutes for a device that enters this
                                                     one's address; compare fingerprints
  join     --invite TEXT [--yes]                     pair using another device's invitation
  join     --address HOST[:PORT] [--yes]             pair with a device that ran
                                                     `invite --by-address`
  send     PEER PATH... [--note TEXT] [--connect IP[:PORT]] [--wait SECS]
                                                     send files/folders; waits until verified
                                                     (gives up if the device is not reached
                                                     within SECS, default 120; 0 = no limit)
  receive  [--accept-from PEER] [--once]             wait for transfers (asks, unless from PEER)
  run                                                interactive console (type `help`)

Network options: --port N (default 47801), --bind IP (default all interfaces; 127.0.0.1 for
a same-machine demo, without relay servers), --no-discovery, --download DIR (default
DIR/downloads).
PEER is a device-ID prefix (at least 4 hex digits) from `qs peers`.
Passphrase: QS_PASSPHRASE, or --passphrase-stdin.";

struct Args {
    cmd: String,
    positional: Vec<String>,
    opts: Vec<(String, Option<String>)>,
}

const FLAGS: &[&str] = &[
    "--high",
    "--low-memory",
    "--yes",
    "--passphrase-stdin",
    "--once",
    "--no-discovery",
    "--by-address",
    "--on",
    "--off",
    "--remove",
];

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
            std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
            return Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned()));
        }
        std::env::var("QS_PASSPHRASE")
            .map(Zeroizing::new)
            .map_err(|_| "set QS_PASSPHRASE or pass --passphrase-stdin".to_owned())
    }

    fn unlock_files(&self) -> Result<Install, String> {
        let pass = self.passphrase()?;
        Install::unlock(&self.dir()?, Unlock::Passphrase(&pass)).map_err(|e| e.to_string())
    }

    fn config(&self) -> Result<Config, String> {
        let dir = self.dir()?;
        let download = self.get("--download").map_or_else(|| dir.join("downloads"), PathBuf::from);
        let mut cfg = Config::new(dir, download);
        if let Some(p) = self.get("--port") {
            cfg.port = Some(p.parse().map_err(|_| "--port needs a number")?);
        }
        if let Some(ip) = self.get("--bind") {
            cfg.bind_ip = ip.parse::<IpAddr>().map_err(|_| "--bind needs an IP address")?;
        }
        if self.flag("--no-discovery") {
            cfg.presence = None;
        }
        // Bound to this machine alone, it is not to be found from other networks either.
        if !cfg.bind_ip.is_loopback() {
            cfg.internet = Some(Relays::public());
        }
        cfg.low_memory_kdf = self.flag("--low-memory");
        Ok(cfg)
    }

    async fn start(&self) -> Result<Core, String> {
        let cfg = self.config()?;
        let pass = self.passphrase()?;
        Core::unlock(cfg, pass).await.map_err(|e| e.to_string())
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn confirm(prompt: &str, yes: bool) -> Result<bool, String> {
    if yes {
        println!("{prompt} yes (--yes)");
        return Ok(true);
    }
    print!("{prompt} [y/N] ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

fn size(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let (mut v, mut i) = (n as f64, 0);
    while v >= 1000.0 && i < 4 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", U[i]) }
}

// ------------------------------------------------------------------------------------------------
// Offline commands (identity files only, no network)
// ------------------------------------------------------------------------------------------------

fn cmd_init(args: &Args) -> Result<(), String> {
    let name = args.need("--name")?;
    let pass = args.passphrase()?;
    let mut cfg = args.config()?;
    cfg.presence = None;
    let rt = runtime()?;
    rt.block_on(async {
        let core = Core::create(cfg, name, pass, args.flag("--high")).await.map_err(|e| e.to_string())?;
        println!("created identity for \"{name}\"");
        print_me(&core);
        core.shutdown().await;
        Ok(())
    })
}

fn print_me(core: &Core) {
    let me = core.me();
    println!("device id:   {}", me.device_id);
    println!("name:        {}", me.name);
    println!("fingerprint: {}", me.fingerprint);
    println!("signature:   {}", me.signature);
    println!("profile:     {}", me.profile);
}

fn cmd_show(args: &Args) -> Result<(), String> {
    let install = args.unlock_files()?;
    let doc = install.identity().doc();
    println!("device id:   {}", hex(doc.device_id()));
    println!("name:        {}", neutralize_bidi(doc.display_name()));
    println!("fingerprint: {}", fingerprint_display(&doc.fingerprint()));
    println!("signature:   {}", if doc.sig_alg() == SigAlg::MlDsa87 { "ML-DSA-87" } else { "ML-DSA-65" });
    println!("profile:     {}", if doc.profile_suite() == Suite::High { "High" } else { "Standard" });
    Ok(())
}

fn cmd_peers(args: &Args) -> Result<(), String> {
    let install = args.unlock_files()?;
    let trust = install.trust();
    if trust.records().is_empty() {
        println!("no paired devices");
    }
    for r in trust.records() {
        // Text-direction characters would reorder the line in the terminal (qs_proto::text).
        let own = neutralize_bidi(r.peer().display_name());
        match trust.label(r.device_id()).map(neutralize_bidi) {
            Some(l) => println!("{}  \"{l}\" (calls itself \"{own}\")  paired {}", hex(r.device_id()), r.paired_at()),
            None => println!("{}  \"{own}\"  paired {}", hex(r.device_id()), r.paired_at()),
        }
        println!("    fingerprint {}", r.fingerprint_display());
    }
    for t in trust.tombstones() {
        println!("revoked {}  {:?} at {}", hex(&t.device_id), t.reason, t.revoked_at);
    }
    Ok(())
}

fn cmd_rename(args: &Args) -> Result<(), String> {
    let mut install = args.unlock_files()?;
    let (prefix, name) = args.positional.split_first().ok_or_else(|| format!("rename needs a PEER\n\n{USAGE}"))?;
    let name = name.join(" ");
    let id = *install.trust().find_by_hex_prefix(prefix).map_err(|e| e.to_string())?.device_id();
    install.trust_mut().set_label(&id, Some(&name)).map_err(|e| e.to_string())?;
    install.save_trust().map_err(|e| e.to_string())?;
    match install.trust().label(&id).map(neutralize_bidi) {
        Some(l) => println!("{} is now called \"{l}\" on this device", hex(&id)),
        None => println!("{} uses the name it gave itself again", hex(&id)),
    }
    Ok(())
}

fn cmd_internet(args: &Args) -> Result<(), String> {
    let (on, off) = (args.flag("--on"), args.flag("--off"));
    if (on && off) || !args.positional.is_empty() {
        return Err(format!("internet takes --on or --off\n\n{USAGE}"));
    }
    let mut install = args.unlock_files()?;
    if on || off {
        qs_core::store_internet(&mut install, on).map_err(|e| e.0)?;
    }
    let strict = qs_core::stored_path_policy(&mut install).map_err(|e| e.0)? == PathPolicy::DirectOnly;
    let what = "paired devices on other networks";
    match qs_core::stored_internet(&mut install).map_err(|e| e.0)? {
        true if strict => println!("{what}: not looked for, as strict mode is on (`qs node --relay on` ends it)"),
        true => {
            println!("{what}: found through public relay servers, which cannot read anything:");
            println!("  {}", Relays::public().hosts().join(", "));
        }
        false => println!("{what}: not looked for; no public relay server is contacted"),
    }
    if on || off {
        println!("used from the next start of `qs send`, `qs receive` or `qs run`");
    }
    Ok(())
}

fn cmd_node(args: &Args) -> Result<(), String> {
    let relay = match args.get("--relay") {
        None => None,
        Some("on") => Some(PathPolicy::RelayAllowed),
        Some("off") => Some(PathPolicy::DirectOnly),
        Some(other) => return Err(format!("--relay takes on or off, not {other}")),
    };
    let mut install = args.unlock_files()?;
    let current = qs_core::stored_node(&mut install).map_err(|e| e.0)?;
    let (on, off, remove) = (args.flag("--on"), args.flag("--off"), args.flag("--remove"));
    let changes = usize::from(on) + usize::from(off) + usize::from(remove) + args.positional.len();
    if changes > 1 {
        return Err(format!("node takes one of ADDRESS, --on, --off or --remove\n\n{USAGE}"));
    }
    if let Some(policy) = relay {
        qs_core::store_path_policy(&mut install, policy).map_err(|e| e.0)?;
    }
    let change = |install: &mut Install, address: Option<&str>, enabled: bool| {
        qs_core::store_node(install, address, enabled).map_err(|e| e.0)
    };
    match (args.positional.first(), current) {
        (Some(address), _) => change(&mut install, Some(address.trim()), true)?,
        (None, None) if on || off => return Err("no coordination node is set".into()),
        (None, Some((address, _))) if on || off => change(&mut install, Some(&address), on)?,
        (None, _) if remove => change(&mut install, None, false)?,
        (None, _) => {}
    }
    match qs_core::stored_node(&mut install).map_err(|e| e.0)? {
        None => println!("no coordination node"),
        Some((address, true)) => println!("coordination node: {address} (on)"),
        Some((address, false)) => println!("coordination node: {address} (off)"),
    }
    match qs_core::stored_path_policy(&mut install).map_err(|e| e.0)? {
        PathPolicy::RelayAllowed => {
            println!("relay: allowed when no direct path works (it carries encrypted packets it cannot read)")
        }
        PathPolicy::DirectOnly => {
            println!("relay: off (strict mode): direct paths only, and no relay is contacted; transfers wait for one")
        }
    }
    if changes > 0 || relay.is_some() {
        println!("used from the next start of `qs send`, `qs receive` or `qs run`");
    }
    Ok(())
}

fn cmd_revoke(args: &Args) -> Result<(), String> {
    let mut install = args.unlock_files()?;
    let prefix = args.positional.first().ok_or_else(|| format!("revoke needs a PEER\n\n{USAGE}"))?;
    let reason = parse_reason(args.get("--reason").unwrap_or("removed"))?;
    let id = *install.trust().find_by_hex_prefix(prefix).map_err(|e| e.to_string())?.device_id();
    install.trust_mut().revoke(&id, reason, now()).map_err(|e| e.to_string())?;
    install.save_trust().map_err(|e| e.to_string())?;
    println!("revoked {}; it can only be added again by pairing with a new identity", hex(&id));
    Ok(())
}

fn parse_reason(r: &str) -> Result<RevocationReason, String> {
    match r {
        "lost" => Ok(RevocationReason::LostOrStolen),
        "compromised" => Ok(RevocationReason::Compromised),
        "removed" => Ok(RevocationReason::Removed),
        other => Err(format!("unknown reason {other}")),
    }
}

// ------------------------------------------------------------------------------------------------
// Network commands
// ------------------------------------------------------------------------------------------------

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())
}

async fn next(rx: &mut broadcast::Receiver<CoreEvent>) -> Result<CoreEvent, String> {
    loop {
        match rx.recv().await {
            Ok(e) => return Ok(e),
            Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => return Err("service stopped".into()),
        }
    }
}

/// Shows a pairing confirmation and sends the user's answer.
async fn confirm_pairing(core: &Core, ev: &CoreEvent, yes: bool) -> Result<(), String> {
    let CoreEvent::PairingConfirm { pairing_id, peer_name, platform, fingerprint, device_id, problem, manual } = ev
    else {
        return Ok(());
    };
    println!("other device: \"{peer_name}\" ({platform})");
    println!("device id:    {device_id}");
    println!("fingerprint:  {fingerprint}");
    println!("this device:  {}", core.me().fingerprint);
    println!("Check that the other device shows the same fingerprint for this one, and that this");
    println!("is the fingerprint shown on the other device's own screen.");
    if *manual {
        println!("No invitation was used: comparing every group of digits is the only protection.");
    }
    let approve = match problem {
        Some(p) => {
            println!("cannot pair: {p}");
            false
        }
        None => tokio::task::spawn_blocking(move || confirm("pair with this device?", yes))
            .await
            .map_err(|e| e.to_string())??,
    };
    core.decide_pairing(*pairing_id, approve).map_err(|e| e.to_string())
}

async fn cmd_invite(args: &Args) -> Result<(), String> {
    let core = args.start().await?;
    let mut rx = core.subscribe();
    println!("listening on {}", core.local_addr().map_err(|e| e.to_string())?);
    if args.flag("--by-address") {
        let m = core.open_manual_pairing().map_err(|e| e.to_string())?;
        println!("pairing by address is open for 10 minutes. On the other device run:");
        for a in &m.addresses {
            println!("  qs join --address {a}");
        }
        println!("this device's fingerprint: {}", core.me().fingerprint);
    } else {
        let inv = core.invite().map_err(|e| e.to_string())?;
        println!("invitation (secret, valid 10 minutes, single use):");
        println!("{}", inv.text);
    }
    loop {
        match next(&mut rx).await? {
            ev @ CoreEvent::PairingConfirm { .. } => confirm_pairing(&core, &ev, args.flag("--yes")).await?,
            CoreEvent::PairingFinished { ok, message, .. } => {
                println!("{message}");
                core.shutdown().await;
                return if ok { Ok(()) } else { Err("not paired".into()) };
            }
            CoreEvent::InvitationClosed | CoreEvent::ManualPairingClosed => {
                core.shutdown().await;
                return Err("the invitation (or pairing by address) expired or was used up by failed attempts".into());
            }
            _ => {}
        }
    }
}

async fn cmd_join(args: &Args) -> Result<(), String> {
    let core = args.start().await?;
    let mut rx = core.subscribe();
    let pid = match args.get("--address") {
        Some(a) => core.pair_with_address(a).await.map_err(|e| e.to_string())?,
        None => core.join(args.need("--invite")?).map_err(|e| e.to_string())?,
    };
    loop {
        match next(&mut rx).await? {
            ev @ CoreEvent::PairingConfirm { pairing_id, .. } if pairing_id == pid => {
                confirm_pairing(&core, &ev, args.flag("--yes")).await?;
            }
            CoreEvent::PairingFinished { pairing_id, ok, message } if pairing_id == pid => {
                println!("{message}");
                core.shutdown().await;
                return if ok { Ok(()) } else { Err("not paired".into()) };
            }
            _ => {}
        }
    }
}

fn describe(t: &TransferInfo) -> String {
    let state = match &t.state {
        TransferState::WaitingForPeer => "waiting for the device".to_owned(),
        TransferState::Offered => "offered".to_owned(),
        TransferState::AwaitingDecision => "waiting for your decision".to_owned(),
        TransferState::Running => format!("{} of {}", size(t.done_bytes), size(t.total_bytes)),
        TransferState::Completed => "complete, every file verified".to_owned(),
        TransferState::Failed { reason } => format!("stopped: {reason}"),
    };
    let dir = if t.direction == "send" { "to" } else { "from" };
    format!("{} {dir} \"{}\" ({} file(s)): {state}", &t.id[..8], t.peer_name, t.files)
}

fn describe_path(path: PathKind) -> &'static str {
    match path {
        PathKind::DirectIpv6 => "direct, IPv6",
        PathKind::DirectIpv4 => "direct, IPv4",
        PathKind::Relayed => "through the node's relay, which cannot read it",
        PathKind::PublicRelay => "through a public relay, which cannot read it",
    }
}

async fn cmd_send(args: &Args) -> Result<(), String> {
    let peer = args.positional.first().ok_or_else(|| format!("send needs a PEER\n\n{USAGE}"))?.clone();
    let paths: Vec<PathBuf> = args.positional[1..].iter().map(PathBuf::from).collect();
    if paths.is_empty() {
        return Err(format!("send needs at least one PATH\n\n{USAGE}"));
    }
    let core = args.start().await?;
    let mut rx = core.subscribe();
    if let Some(a) = args.get("--connect") {
        let addr: SocketAddr = qs_core::parse_address(a).ok_or("--connect needs IP or IP:PORT")?;
        core.set_peer_address(&peer, addr).map_err(|e| e.to_string())?;
    }
    let wait: u64 = args.get("--wait").unwrap_or("120").parse().map_err(|_| "--wait needs a number of seconds")?;
    println!("preparing (hashing every file)…");
    let id = core.send(&peer, paths, args.get("--note").unwrap_or("").to_owned()).await.map_err(|e| e.to_string())?;
    let mut last = String::new();
    let mut reached = false;
    let give_up = tokio::time::sleep(Duration::from_secs(if wait == 0 { u64::MAX / 4 } else { wait }));
    tokio::pin!(give_up);
    loop {
        let ev = tokio::select! {
            e = next(&mut rx) => e?,
            () = &mut give_up, if !reached => {
                let _ = core.cancel(&id);
                core.shutdown().await;
                return Err(format!("the device was not reached within {wait} s (is it running, and are both devices online?)"));
            }
        };
        match ev {
            CoreEvent::Transfer(t) if t.id == id => {
                reached |= t.state != TransferState::WaitingForPeer;
                let line = describe(&t);
                if line != last {
                    println!("{line}");
                    last = line;
                }
                match t.state {
                    TransferState::Completed => {
                        if let Some(path) = core.peers().iter().find(|p| p.device_id == t.peer).and_then(|p| p.path) {
                            println!("connection: {}", describe_path(path));
                        }
                        break;
                    }
                    TransferState::Failed { reason } => {
                        core.shutdown().await;
                        return Err(reason);
                    }
                    _ => {}
                }
            }
            CoreEvent::Log(l) if l.level != "info" => eprintln!("[{}] {}", l.level, l.message),
            _ => {}
        }
    }
    core.shutdown().await;
    Ok(())
}

async fn cmd_receive(args: &Args) -> Result<(), String> {
    let core = args.start().await?;
    let mut rx = core.subscribe();
    let auto = match args.get("--accept-from") {
        Some(p) => Some(
            core.peers()
                .into_iter()
                .find(|x| x.device_id.starts_with(&p.to_lowercase()))
                .ok_or("--accept-from: no such paired device")?
                .device_id,
        ),
        None => None,
    };
    println!("listening on {}", core.local_addr().map_err(|e| e.to_string())?);
    println!("waiting for transfers (Ctrl-C to stop)");
    let mut last = std::collections::HashMap::new();
    loop {
        let ev = tokio::select! {
            e = next(&mut rx) => e?,
            _ = tokio::signal::ctrl_c() => break,
        };
        match ev {
            CoreEvent::Transfer(t) if t.direction == "receive" => {
                let line = describe(&t);
                if last.get(&t.id) != Some(&line) {
                    println!("{line}");
                    last.insert(t.id.clone(), line);
                }
                match &t.state {
                    TransferState::AwaitingDecision => {
                        println!("  files: {}", t.names.join(", "));
                        if !t.note.is_empty() {
                            println!("  note: {}", t.note);
                        }
                        let accept = if auto.as_deref() == Some(t.peer.as_str()) {
                            println!("  accepted automatically (--accept-from)");
                            true
                        } else {
                            let prompt = format!("accept {} ({})?", size(t.total_bytes), t.peer_name);
                            tokio::task::spawn_blocking(move || confirm(&prompt, false))
                                .await
                                .map_err(|e| e.to_string())??
                        };
                        let r = if accept { core.accept(&t.id, None) } else { core.decline(&t.id) };
                        r.map_err(|e| e.to_string())?;
                    }
                    TransferState::Completed => {
                        for f in &t.received {
                            println!("  saved {}  sha384 {}…", f.path, &f.sha384[..16]);
                        }
                        if args.flag("--once") {
                            break;
                        }
                    }
                    TransferState::Failed { .. } if args.flag("--once") => break,
                    _ => {}
                }
            }
            CoreEvent::Log(l) if l.level != "info" => eprintln!("[{}] {}", l.level, l.message),
            _ => {}
        }
    }
    core.shutdown().await;
    Ok(())
}

const RUN_HELP: &str = "\
commands:
  me                         this device
  peers                      paired devices and their status
  invite                     create an invitation (share its text with the other device only)
  join TEXT                  pair using an invitation
  invite-address             without an invitation: let a device pair by entering this one's
                             address (10 minutes; compare every group of the fingerprints)
  join-address HOST[:PORT]   pair with a device that ran invite-address
  yes ID | no ID             answer a pairing confirmation
  send PEER PATH...          send files or folders
  accept ID [DIR] | decline ID | cancel ID
  transfers                  all transfers
  internet [on|off]          whether paired devices on other networks are found
  address PEER IP[:PORT]     where to reach a device that is not found by itself
  rename PEER [NAME...]      your own name for a device (no NAME: its own name again)
  revoke PEER                revoke a device (permanent)
  log                        activity and security log
  quit";

async fn cmd_run(args: &Args) -> Result<(), String> {
    let core = args.start().await?;
    let mut rx = core.subscribe();
    let (tx, mut lines) = mpsc::unbounded_channel::<String>();
    // On a thread of its own: tokio's would keep the program from ending until the next line comes.
    std::thread::spawn(move || {
        for l in std::io::stdin().lines() {
            let Ok(l) = l else { break };
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    print_me(&core);
    println!("listening on {}\ntype `help` for commands", core.local_addr().map_err(|e| e.to_string())?);
    loop {
        tokio::select! {
            ev = next(&mut rx) => match ev? {
                CoreEvent::PairingConfirm { pairing_id, peer_name, fingerprint, problem, manual, .. } => {
                    println!("\npairing request from \"{peer_name}\"\n  fingerprint {fingerprint}");
                    if manual {
                        println!("  no invitation was used: compare every group of digits on both screens");
                    }
                    match problem {
                        Some(p) => println!("  cannot pair: {p}  (answer: no {pairing_id})"),
                        None => println!("  compare it with the other screen, then answer: yes {pairing_id}  or  no {pairing_id}"),
                    }
                }
                CoreEvent::PairingFinished { message, .. } => println!("{message}"),
                CoreEvent::InvitationClosed => println!("the invitation is closed"),
                CoreEvent::ManualPairingClosed => println!("pairing by address is closed"),
                CoreEvent::Transfer(t) => {
                    if t.state == TransferState::AwaitingDecision {
                        println!("\nincoming {}: {}\n  files: {}\n  answer: accept {} [DIR]  or  decline {}", &t.id[..8], describe(&t), t.names.join(", "), &t.id[..8], &t.id[..8]);
                    } else if t.state != TransferState::Running {
                        println!("{}", describe(&t));
                    }
                }
                CoreEvent::Log(l) if l.level != "info" => println!("[{}] {}", l.level, l.message),
                _ => {}
            },
            l = lines.recv() => {
                let Some(l) = l else { break };
                let words: Vec<&str> = l.split_whitespace().collect();
                if words.first() == Some(&"quit") {
                    break;
                }
                if let Err(e) = run_command(&core, &words).await {
                    println!("error: {e}");
                }
            }
        }
    }
    core.shutdown().await;
    Ok(())
}

fn print_internet(info: &qs_core::NodeInfo) {
    let i = &info.internet;
    let state = match i.state {
        "ready" => "on; paired devices can find this one",
        "idle" => "on; starts when a device is paired",
        "connecting" => "on; connecting to a relay server",
        "unreachable" => "on, but no relay server can be reached",
        _ if !i.available => "not with --bind 127.0.0.1",
        _ if i.enabled => "off, as strict mode is on",
        _ => "off",
    };
    println!("devices on other networks: {state}");
    if let Some(p) = &i.problem {
        println!("  {p}");
    }
}

fn full_id(core: &Core, prefix: &str) -> Result<String, String> {
    let p = prefix.to_lowercase();
    let v: Vec<String> = core.transfers().into_iter().map(|t| t.id).filter(|id| id.starts_with(&p)).collect();
    match v.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err("no such transfer".into()),
        _ => Err("ambiguous transfer ID".into()),
    }
}

async fn run_command(core: &Core, w: &[&str]) -> Result<(), String> {
    let e = |x: qs_core::CoreError| x.to_string();
    match w {
        [] => {}
        ["help"] => println!("{RUN_HELP}"),
        ["me"] => {
            print_me(core);
            println!("listening:   {}", core.me().listen);
        }
        ["peers"] => {
            let peers = core.peers();
            if peers.is_empty() {
                println!("no paired devices");
            }
            for p in peers {
                let status = match (p.connected, p.path, p.rtt_ms) {
                    (true, Some(path), Some(rtt)) => format!("connected ({}, {rtt:.1} ms)", describe_path(path)),
                    (true, ..) => "connected".to_owned(),
                    _ if p.online => match &p.blocked {
                        Some(why) => format!("online; {why}"),
                        None => "online".to_owned(),
                    },
                    _ => "not seen".to_owned(),
                };
                println!(
                    "{}  \"{}\" ({})  {status}  {}",
                    &p.device_id[..12],
                    p.name,
                    p.platform,
                    p.address.unwrap_or_default()
                );
            }
        }
        ["invite"] => {
            let i = core.invite().map_err(e)?;
            println!("invitation (secret, valid 10 minutes, single use):\n{}", i.text);
        }
        ["join", text] => {
            core.join(text).map_err(e)?;
            println!("connecting…");
        }
        ["invite-address"] => {
            let m = core.open_manual_pairing().map_err(e)?;
            println!(
                "pairing by address is open for 10 minutes; on the other device: join-address {}",
                m.addresses.join("  or  ")
            );
            println!("this device's fingerprint: {}", core.me().fingerprint);
        }
        ["join-address", addr] => {
            core.pair_with_address(addr).await.map_err(e)?;
            println!("connecting…");
        }
        ["yes", id] | ["no", id] => {
            let id: u64 = id.parse().map_err(|_| "pairing ID is a number")?;
            core.decide_pairing(id, w[0] == "yes").map_err(e)?;
        }
        ["send", peer, paths @ ..] if !paths.is_empty() => {
            println!("preparing…");
            let id = core.send(peer, paths.iter().map(PathBuf::from).collect(), String::new()).await.map_err(e)?;
            println!("transfer {} created", &id[..8]);
        }
        ["accept", id] => core.accept(&full_id(core, id)?, None).map_err(e)?,
        ["accept", id, dir] => core.accept(&full_id(core, id)?, Some(PathBuf::from(dir))).map_err(e)?,
        ["decline", id] => core.decline(&full_id(core, id)?).map_err(e)?,
        ["cancel", id] => core.cancel(&full_id(core, id)?).map_err(e)?,
        ["transfers"] => {
            for t in core.transfers() {
                println!("{}", describe(&t));
            }
        }
        ["internet"] => print_internet(&core.node_info()),
        ["internet", what @ ("on" | "off")] => print_internet(&core.set_internet(*what == "on").map_err(e)?),
        ["address", peer, addr] => {
            core.set_peer_address(peer, qs_core::parse_address(addr).ok_or("need IP or IP:PORT")?).map_err(e)?;
        }
        ["rename", peer, name @ ..] => core.rename_peer(peer, &name.join(" ")).map_err(e)?,
        ["revoke", peer] => core.revoke(peer, RevocationReason::Removed).map_err(e)?,
        ["log"] => {
            for l in core.log() {
                println!("[{}] {}", l.level, l.message);
            }
        }
        _ => println!("unknown command; type `help`"),
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args = Args::parse()?;
    qs_crypto::selftest::run().map_err(|_| "cryptographic self-test failed; refusing to run".to_owned())?;
    match args.cmd.as_str() {
        "init" => cmd_init(&args),
        "show" => cmd_show(&args),
        "peers" => cmd_peers(&args),
        "rename" => cmd_rename(&args),
        "revoke" => cmd_revoke(&args),
        "internet" => cmd_internet(&args),
        "node" => cmd_node(&args),
        "invite" => runtime()?.block_on(cmd_invite(&args)),
        "join" => runtime()?.block_on(cmd_join(&args)),
        "send" => runtime()?.block_on(cmd_send(&args)),
        "receive" => runtime()?.block_on(cmd_receive(&args)),
        "run" => runtime()?.block_on(cmd_run(&args)),
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    // An unlocked identity must not end up in a core file (QS-VR-009).
    if let Err(e) = qs_core::disable_core_dumps() {
        eprintln!("qs: warning: {e}; a crash could write memory to disk");
    }
    let code = match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qs: {e}");
            ExitCode::FAILURE
        }
    };
    // Give the runtime's background tasks no chance to keep the process alive.
    std::thread::sleep(Duration::from_millis(10));
    code
}
