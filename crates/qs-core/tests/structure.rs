//! Private network plan §8, leak check 1: only one code path sends file data, and it goes
//! through the session's sealing. These tests read the source code, so a second path makes
//! them fail until someone looks at it and changes the test on purpose.
//!
//! Only the transfer engine (`qs-transfer`) reads files to send them. It hands their data out
//! only as `Outgoing`, from `Engine::poll`. The tests pin:
//! 1. the engine and the workspace crates it links have no network access;
//! 2. only `qs-core` uses the engine (and the fuzz harness, which no app links);
//! 3. in the device's code (`qs-core`, `qs-cli`, the desktop app), the engine's output is taken
//!    in one place, and each kind of it goes into the session's `send_*` methods, which seal it
//!    (QSH, QS-DOC-03);
//! 4. that code does not read or encrypt file chunks through the engine's own helpers;
//! 5. only `session.rs` (sessions), `pairing.rs` (pairing) and `coord.rs` (the node link and
//!    its relay stream) open or write network streams, and `qs-line` (lines), which gets nothing
//!    but the QUIC packets of the device's packet socket and knows neither files nor sessions;
//! 6. only `qs-line` uses iroh, and only `qs-core` uses `qs-line`.
//!
//! A source scan cannot show that no code reads a file some other way and sends it on an
//! allowed stream. That is for the protocol review (ADR-0004 N13).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The device's own code: everything that runs in the app or the CLI around `qs-core`, and what
/// carries its packets to other networks.
const DEVICE: [&str; 4] =
    ["crates/qs-core/src", "crates/qs-line/src", "crates/qs-cli/src", "apps/desktop/src-tauri/src"];

fn root() -> PathBuf {
    std::fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

/// Every `.rs` file under `dir`, as (path from the repository root, trimmed code lines without
/// comment lines), in a stable order.
fn sources(dir: &str) -> Vec<(String, Vec<String>)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let base = root();
    let mut files = Vec::new();
    walk(&base.join(dir), &mut files);
    files.sort();
    assert!(!files.is_empty(), "no source files in {dir}");
    files
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            let name = p.strip_prefix(&base).unwrap().to_string_lossy().replace('\\', "/");
            let code = text.lines().map(str::trim).filter(|l| !l.starts_with("//")).map(String::from).collect();
            (name, code)
        })
        .collect()
}

/// The keys a Cargo manifest names: `quinn` in `quinn = "0.11"`, `quinn.workspace = true`
/// and `[dependencies.quinn]`.
fn manifest_keys(path: &str) -> BTreeSet<String> {
    let text = std::fs::read_to_string(root().join(path)).unwrap();
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| match l.strip_prefix('[') {
            Some(header) => header.trim_end_matches(']').rsplit('.').next().map(String::from),
            None => l.split(['=', '.']).next().map(|k| k.trim().to_owned()),
        })
        .collect()
}

#[test]
fn the_transfer_engine_has_no_network_access() {
    const NETWORK_CRATES: [&str; 9] =
        ["qs-net", "quinn", "quinn-udp", "tokio", "mio", "socket2", "rustls", "hyper", "reqwest"];
    // The engine and every workspace crate it links.
    for krate in ["qs-transfer", "qs-proto", "qs-crypto", "qs-wire"] {
        let keys = manifest_keys(&format!("crates/{krate}/Cargo.toml"));
        for net in NETWORK_CRATES {
            assert!(!keys.contains(net), "{krate} must not depend on {net}: it would give the engine a way out");
        }
        for (file, code) in sources(&format!("crates/{krate}/src")) {
            for line in &code {
                for net in ["std::net", "UdpSocket", "TcpStream", "TcpListener", "quinn", "tokio"] {
                    assert!(!line.contains(net), "{file}: network code where file data is handled: {line}");
                }
            }
        }
    }
}

#[test]
fn only_qs_core_uses_the_transfer_engine() {
    let mut users = Vec::new();
    let mut fuzz_users = Vec::new();
    for m in &manifests() {
        let keys = manifest_keys(m);
        let own = |name: &str| m == &format!("crates/{name}/Cargo.toml");
        if keys.contains("qs-transfer") && !own("qs-transfer") {
            users.push(m.clone());
        }
        if keys.contains("qs-fuzz") && !own("qs-fuzz") {
            fuzz_users.push(m.clone());
        }
    }
    assert_eq!(users, ["crates/qs-core/Cargo.toml", "crates/qs-fuzz/Cargo.toml"], "who links the transfer engine");
    assert!(fuzz_users.is_empty(), "the fuzz harness drives the engine in memory; no app may link it: {fuzz_users:?}");
}

#[test]
fn file_data_reaches_the_network_only_through_the_sessions_sealing() {
    let mut polls = Vec::new();
    let mut outgoing = Vec::new();
    let mut batch = Vec::new();
    for dir in DEVICE {
        for (file, code) in sources(dir) {
            for line in code {
                let at = format!("{file}: {line}");
                // Futures are polled with a context; the engine with a count.
                if line.contains(".poll(") && !line.contains("cx)") {
                    polls.push(at.clone());
                }
                if line.contains("Outgoing") {
                    outgoing.push(at.clone());
                }
                if file == "crates/qs-core/src/session.rs"
                    && line.split(|c: char| !c.is_alphanumeric()).any(|w| w == "batch")
                {
                    batch.push(at);
                }
            }
        }
    }
    let session = "crates/qs-core/src/session.rs";
    assert_eq!(polls, [format!("{session}: let batch = e.poll(8);")], "the engine's output is taken in one place");
    assert_eq!(
        batch,
        [
            format!("{session}: let batch = e.poll(8);"),
            format!("{session}: if batch.is_empty() {{"),
            format!("{session}: for o in batch {{"),
        ],
        "the engine's output goes nowhere but the loop below"
    );
    assert_eq!(
        outgoing,
        [
            format!("{session}: use qs_transfer::Outgoing;"),
            format!("{session}: Outgoing::Control {{ msg_type, body }} => session.send_control(msg_type, &body),"),
            format!("{session}: Outgoing::LeafHashes(b) => session.send_leaf_hashes(&b),"),
            format!("{session}: Outgoing::Chunk {{ body, pad }} => session.send_chunk(&body, pad),"),
        ],
        "each kind of output is sealed by the session, and nothing else names it"
    );
}

#[test]
fn file_chunks_are_read_and_encrypted_only_inside_the_engine() {
    for dir in DEVICE {
        for (file, code) in sources(dir) {
            for line in &code {
                for helper in ["chunk::", "TransferKeys", "read_at("] {
                    assert!(!line.contains(helper), "{file}: file data handled outside the engine: {line}");
                }
            }
        }
    }
}

#[test]
fn network_streams_are_written_in_four_files_only() {
    const STREAMS: [&str; 7] =
        ["open_bi(", "open_uni(", "send_datagram(", "SendStream", "write_frame(", "write_chunk(", "write_all_chunks("];
    let mut writers = BTreeSet::new();
    for dir in DEVICE {
        for (file, code) in sources(dir) {
            let streams = code.iter().any(|l| STREAMS.iter().any(|p| l.contains(p)));
            // In qs-core, `write_all` is only ever used on streams; the apps also write files with it.
            let core_write = file.starts_with("crates/qs-core/") && code.iter().any(|l| l.contains("write_all("));
            if streams || core_write {
                writers.insert(file);
            }
        }
    }
    let expected: BTreeSet<String> =
        ["qs-core/src/coord", "qs-core/src/pairing", "qs-core/src/session", "qs-line/src/lib"]
            .iter()
            .map(|f| format!("crates/{f}.rs"))
            .collect();
    assert_eq!(writers, expected, "files that open or write network streams");
}

/// The manifests of every crate and of the desktop app.
fn manifests() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|e| format!("crates/{}/Cargo.toml", e.unwrap().file_name().to_string_lossy()))
        .filter(|m| root().join(m).is_file())
        .collect();
    v.sort();
    v.push("apps/desktop/src-tauri/Cargo.toml".into());
    v
}

#[test]
fn a_line_carries_packets_and_knows_nothing_else() {
    // iroh's cryptography is not QuantumShield's (ADR-0006): nothing else may come to rely on it.
    let users = |krate: &str| -> Vec<String> {
        let own = format!("crates/{krate}/Cargo.toml");
        manifests().into_iter().filter(|m| *m != own && manifest_keys(m).contains(krate)).collect()
    };
    assert_eq!(users("iroh"), ["crates/qs-line/Cargo.toml"], "who links iroh");
    assert_eq!(users("qs-line"), ["crates/qs-core/Cargo.toml"], "who opens lines");
    // It links no other crate of the project, so it cannot name a file, a key or a session.
    let own: Vec<String> =
        manifest_keys("crates/qs-line/Cargo.toml").into_iter().filter(|k| k.starts_with("qs-")).collect();
    assert!(own.is_empty(), "qs-line must stay on its own: {own:?}");
    for (file, code) in sources("crates/qs-line/src") {
        for line in &code {
            assert!(!line.contains("std::fs") && !line.contains("tokio::fs"), "{file}: a line reads no files: {line}");
        }
    }
}
