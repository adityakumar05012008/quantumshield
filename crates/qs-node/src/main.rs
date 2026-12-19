//! `qs-node`: runs a QuantumShield coordination node (QS-DOC-05 §9).
//!
//! The passphrase that protects the node's key comes from the `QS_NODE_PASSPHRASE`
//! environment variable or, with `--passphrase-stdin`, from the first line of standard input.
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool's job is to print

use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use qs_identity::kwk::{KdfParams, passphrase_is_strong};
use qs_net::node::{DEFAULT_PORT, NodeAddress};
use qs_node::{Limits, NodeKey, Server};
use zeroize::Zeroizing;

const USAGE: &str = "\
qs-node: a QuantumShield coordination node

  init  --key FILE [--low-memory]                  create the node's certificate and key
  show  --key FILE --host NAME [--port N]          print the node address for the apps
  run   --key FILE [--listen ADDR] [--host NAME]   serve until stopped (Ctrl-C or SIGTERM)
        [--probe-port N] [--no-relay]

  --key FILE        the node's key file, encrypted under the passphrase
  --host NAME       the DNS name or public IP address devices reach this node at
  --port N          the port devices reach it at (default 47810)
  --listen ADDR     where to listen (default [::]:47810, IPv6 and IPv4)
  --probe-port N    the second UDP port, on which devices check their NAT (default: the
                    listening port + 1, so 47811; 0: none). Forward it like the first.
  --no-relay        do not relay packets for devices that cannot reach each other directly

Passphrase: QS_NODE_PASSPHRASE, or --passphrase-stdin.";

struct Args {
    cmd: String,
    opts: Vec<(String, Option<String>)>,
}

const FLAGS: &[&str] = &["--low-memory", "--passphrase-stdin", "--no-relay"];

impl Args {
    fn parse() -> Result<Self, String> {
        let mut it = std::env::args().skip(1);
        let cmd = it.next().ok_or_else(|| USAGE.to_owned())?;
        let mut opts = Vec::new();
        while let Some(a) = it.next() {
            if !a.starts_with("--") {
                return Err(format!("unexpected argument {a}\n\n{USAGE}"));
            }
            if FLAGS.contains(&a.as_str()) {
                opts.push((a, None));
            } else {
                let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
                opts.push((a, Some(v)));
            }
        }
        Ok(Self { cmd, opts })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.opts.iter().rev().find(|(k, _)| k == name).and_then(|(_, v)| v.as_deref())
    }

    fn flag(&self, name: &str) -> bool {
        self.opts.iter().any(|(k, v)| k == name && v.is_none())
    }

    fn key(&self) -> Result<PathBuf, String> {
        self.get("--key").map(PathBuf::from).ok_or_else(|| "--key FILE is needed".to_owned())
    }

    fn passphrase(&self) -> Result<Zeroizing<String>, String> {
        if self.flag("--passphrase-stdin") {
            let mut line = Zeroizing::new(String::new());
            std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
            let trimmed = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned());
            return Ok(trimmed);
        }
        std::env::var("QS_NODE_PASSPHRASE")
            .map(Zeroizing::new)
            .map_err(|_| "set QS_NODE_PASSPHRASE or pass --passphrase-stdin".to_owned())
    }

    fn port(&self) -> Result<u16, String> {
        match self.get("--port") {
            None => Ok(DEFAULT_PORT),
            Some(p) => p.parse().ok().filter(|p| *p != 0).ok_or_else(|| format!("bad port {p}")),
        }
    }

    /// The node address for the apps, if `--host` was given.
    fn address(&self, key: &NodeKey) -> Result<Option<NodeAddress>, String> {
        let Some(host) = self.get("--host") else { return Ok(None) };
        let port = self.port()?;
        let text = format!(
            "qsnode://{}:{port}/{}",
            if host.contains(':') { format!("[{host}]") } else { host.to_owned() },
            key.fingerprint().iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        NodeAddress::parse(&text).map(Some).ok_or_else(|| format!("{host} is not a host name or IP address"))
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn cmd_init(args: &Args) -> Result<(), String> {
    let path = args.key()?;
    let pass = args.passphrase()?;
    if !passphrase_is_strong(&pass, &["quantumshield", "node"]) {
        return Err("the passphrase is too easy to guess: use four or more random words".into());
    }
    let params = if args.flag("--low-memory") { KdfParams::FLOOR } else { KdfParams::DEFAULT };
    let key = NodeKey::generate().map_err(|e| e.to_string())?;
    key.save_new(&path, pass.as_bytes(), params).map_err(|e| e.to_string())?;
    println!("created {}", path.display());
    println!("certificate fingerprint: {}", hex(key.fingerprint()));
    println!("next: qs-node show --key {} --host <this node's name or public address>", path.display());
    Ok(())
}

fn cmd_show(args: &Args) -> Result<(), String> {
    let pass = args.passphrase()?;
    let key = NodeKey::load(&args.key()?, pass.as_bytes()).map_err(|e| e.to_string())?;
    println!("certificate fingerprint: {}", hex(key.fingerprint()));
    match args.address(&key)? {
        Some(a) => println!("node address: {a}"),
        None => println!("pass --host NAME to print the node address for the apps"),
    }
    Ok(())
}

fn summary(s: &qs_node::Stats) -> String {
    format!(
        "connections: {} open, {} accepted, {} refused; mailboxes: {}; claims: {} granted, {} refused; \
         envelopes: {} posted, {} delivered, {} waiting, {} dropped; probes: {}; relay: {} slots, {} channels \
         open, {} opened, {} refused, {} packets ({} bytes) relayed, {} dropped",
        s.open,
        s.accepted,
        s.refused,
        s.mailboxes,
        s.claims,
        s.claims_refused,
        s.posted,
        s.delivered,
        s.waiting,
        s.dropped,
        s.probes,
        s.relay_slots,
        s.relay_channels,
        s.relay_opened,
        s.relay_refused,
        s.relayed_packets,
        s.relayed_bytes,
        s.relay_dropped
    )
}

async fn stopped() {
    #[cfg(unix)]
    {
        if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn cmd_run(args: &Args) -> Result<(), String> {
    let pass = args.passphrase()?;
    let key = NodeKey::load(&args.key()?, pass.as_bytes()).map_err(|e| e.to_string())?;
    drop(pass);
    let listen: SocketAddr = match args.get("--listen") {
        Some(l) => l.parse().map_err(|_| format!("bad --listen address {l}"))?,
        None => SocketAddr::from((Ipv6Addr::UNSPECIFIED, DEFAULT_PORT)),
    };
    let address = args.address(&key)?;
    let probe = match args.get("--probe-port") {
        None => qs_node::probe_port_for(listen.port()),
        Some("0") => None,
        Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| format!("bad --probe-port {p}"))?),
    };
    let limits = Limits { relay: !args.flag("--no-relay"), ..Limits::default() };
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let server = Server::bind_with_probe(&key, listen, probe, limits).map_err(|e| e.to_string())?;
        println!("listening on {}", server.local_addr().map_err(|e| e.to_string())?);
        match server.probe_addr() {
            Some(p) => println!("probe port: {} (forward it like the listening port)", p.port()),
            None => println!("no probe port: devices cannot check their NAT"),
        }
        println!("relay: {}", if limits.relay { "on" } else { "off" });
        println!("certificate fingerprint: {}", hex(key.fingerprint()));
        if let Some(a) = address {
            println!("node address: {a}");
        }
        let stats = server.stats_handle();
        let reporter = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(600));
            tick.tick().await;
            loop {
                tick.tick().await;
                println!("{}", summary(&stats.get()));
            }
        });
        let stats = server.stats_handle();
        server.run(stopped()).await;
        reporter.abort();
        println!("stopped; {}", summary(&stats.get()));
        Ok(())
    })
}

fn main() {
    let r = Args::parse().and_then(|args| match args.cmd.as_str() {
        "init" => cmd_init(&args),
        "show" => cmd_show(&args),
        "run" => cmd_run(&args),
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    });
    if let Err(e) = r {
        eprintln!("qs-node: {e}");
        std::process::exit(1);
    }
}
