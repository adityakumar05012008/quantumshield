//! The web view's path into the app: real command handlers, the real capability file and ACL
//! (generated from `tauri.conf.json`, `build.rs` and `capabilities/`), JSON arguments as the
//! JavaScript side sends them (camelCase), and a real `qs-core` service behind them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use quantumshield_desktop_lib::{Dirs, app_builder, context, lock_if_idle};
use serde_json::{Value, json};
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};

const PASS: &str = "harbor cobalt lantern epoch 2611";

fn call(w: &WebviewWindow<MockRuntime>, cmd: &str, args: Value) -> Result<Value, Value> {
    let req = InvokeRequest {
        cmd: cmd.into(),
        callback: CallbackFn(0),
        error: CallbackFn(1),
        url: "tauri://localhost".parse().unwrap(),
        body: InvokeBody::Json(args),
        headers: Default::default(),
        invoke_key: INVOKE_KEY.to_string(),
    };
    let r = get_ipc_response(w, req).map(|b| b.deserialize::<Value>().unwrap());
    // Canary (QS-DOC-03 §14): no reply or error carries a passphrase back to the window.
    let text = match &r {
        Ok(v) | Err(v) => v.to_string(),
    };
    for secret in [PASS, WRONG] {
        assert!(!text.contains(secret), "{cmd} returned a passphrase: {text}");
    }
    r
}

const WRONG: &str = "not the passphrase at all";

/// Folders under `base`, and a relay where nothing answers and nothing leaves: port 9 on loopback.
fn dirs(base: &std::path::Path) -> Dirs {
    let nowhere = qs_core::Relay { url: "https://127.0.0.1:9".into(), address_port: None };
    Dirs {
        data_dir: base.join("data"),
        download_dir: base.join("dl"),
        low_memory_kdf: true,
        internet: qs_core::Relays::custom(vec![nowhere], Vec::new()),
    }
}

#[test]
fn commands_work_through_the_capability_and_refuse_other_windows() {
    let base = std::env::temp_dir().join(format!("qs-desktop-ipc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let app = app_builder(mock_builder(), Some(dirs(&base))).build(context()).unwrap();
    let main = WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();

    let s = call(&main, "status", json!({})).unwrap();
    assert_eq!(s["exists"], false);
    assert_eq!(s["unlocked"], false);
    assert_eq!(call(&main, "passphrase_ok", json!({ "passphrase": "password1", "name": "x" })).unwrap(), false);
    assert_eq!(call(&main, "passphrase_ok", json!({ "passphrase": PASS, "name": "x" })).unwrap(), true);
    // Locked: commands that need the service say so.
    assert!(call(&main, "peers", json!({})).unwrap_err().as_str().unwrap().contains("locked"));

    let weak = call(&main, "create", json!({ "name": "Test Mac", "passphrase": "password1", "high": false }));
    assert!(weak.unwrap_err().as_str().unwrap().contains("too easy"));
    let me = call(&main, "create", json!({ "name": "Test Mac", "passphrase": PASS, "high": false })).unwrap();
    assert_eq!(me["name"], "Test Mac");
    assert_eq!(me["fingerprint"].as_str().unwrap().split(' ').count(), 8);
    assert_eq!(call(&main, "status", json!({})).unwrap()["unlocked"], true);

    let inv = call(&main, "invite", json!({})).unwrap();
    assert!(inv["text"].as_str().unwrap().starts_with("QS1INV:"));
    call(&main, "cancel_invite", json!({})).unwrap();
    let manual = call(&main, "open_manual_pairing", json!({})).unwrap();
    assert!(!manual["addresses"].as_array().unwrap().is_empty());
    assert!(manual["expires_at"].as_u64().is_some());
    call(&main, "cancel_manual_pairing", json!({})).unwrap();
    assert!(call(&main, "pair_with_address", json!({ "address": "not an address" })).is_err());
    assert_eq!(call(&main, "peers", json!({})).unwrap(), json!([]));
    assert_eq!(call(&main, "transfers", json!({})).unwrap(), json!([]));
    assert_eq!(call(&main, "clear_history", json!({})).unwrap(), json!(null));
    assert!(!call(&main, "log", json!({})).unwrap().as_array().unwrap().is_empty());
    let seclog = call(&main, "security_log", json!({})).unwrap();
    assert_eq!((seclog["available"].as_bool(), seclog["problem"].is_null()), (Some(true), true));
    assert!(seclog["recorded"].as_u64().unwrap() >= 1, "creating the invitation was recorded: {seclog}");
    // The coordination node and strict mode. Port 9 on loopback: nothing answers, nothing leaves.
    let node = call(&main, "node_info", json!({})).unwrap();
    assert_eq!((node["address"].is_null(), node["state"].as_str()), (true, Some("off")));
    assert_eq!(node["relay_allowed"], true);
    assert!(call(&main, "set_node", json!({ "address": "qsnode://node.example:47810/abc" })).is_err());
    assert!(call(&main, "set_node_enabled", json!({ "enabled": true })).is_err(), "no node to switch on");
    let address = format!("qsnode://127.0.0.1:9/{}", "ab".repeat(48));
    let node = call(&main, "set_node", json!({ "address": address })).unwrap();
    assert_eq!((node["address"].as_str(), node["enabled"].as_bool()), (Some(address.as_str()), Some(true)));
    assert_eq!(call(&main, "set_node_enabled", json!({ "enabled": false })).unwrap()["enabled"], false);
    assert_eq!(call(&main, "set_relay_allowed", json!({ "allowed": false })).unwrap()["relay_allowed"], false);
    assert_eq!(call(&main, "set_relay_allowed", json!({ "allowed": true })).unwrap()["relay_allowed"], true);
    assert!(call(&main, "set_node", json!({ "address": null })).unwrap()["address"].is_null());
    // Devices on other networks with nothing to set up: on from the start, idle without a device.
    let internet = |v: Value| (v["internet"]["enabled"].clone(), v["internet"]["state"].clone());
    assert_eq!(internet(call(&main, "node_info", json!({})).unwrap()), (json!(true), json!("idle")));
    assert_eq!(internet(call(&main, "set_internet", json!({ "on": false })).unwrap()), (json!(false), json!("off")));
    assert_eq!(internet(call(&main, "set_internet", json!({ "on": true })).unwrap()), (json!(true), json!("idle")));
    // camelCase arguments reach the handlers; unknown IDs are errors, not panics.
    assert!(call(&main, "decide_pairing", json!({ "pairingId": 12345, "approve": true })).is_err());
    assert!(call(&main, "set_peer_address", json!({ "peer": "abcd", "address": "nonsense" })).is_err());
    assert!(call(&main, "set_auto_accept", json!({ "peer": "abcd", "on": true })).is_err());
    assert!(call(&main, "accept", json!({ "id": "00", "dest": null })).is_err());
    assert!(call(&main, "join", json!({ "text": "QS1INV:AAAA" })).is_err());
    assert!(call(&main, "send", json!({ "peers": ["abcd"], "paths": [], "note": "" })).is_err());
    assert!(call(&main, "send", json!({ "peers": [], "paths": ["/tmp"], "note": "" })).is_err());
    assert!(call(&main, "send", json!({ "peers": ["abcd"], "paths": ["/tmp"], "note": "" })).is_err());

    call(&main, "lock", json!({})).unwrap();
    let s = call(&main, "status", json!({})).unwrap();
    assert_eq!((s["exists"].as_bool(), s["unlocked"].as_bool()), (Some(true), Some(false)));
    let wrong = call(&main, "unlock", json!({ "passphrase": WRONG }));
    assert!(wrong.unwrap_err().as_str().unwrap().contains("Wrong passphrase"));
    // The settings can only be changed while unlocked.
    assert!(call(&main, "set_auto_lock", json!({ "minutes": 5 })).is_err());
    assert!(call(&main, "set_wait_for_sends", json!({ "on": true })).is_err());
    let again = call(&main, "unlock", json!({ "passphrase": PASS })).unwrap();
    assert_eq!(again["device_id"], me["device_id"]);

    // Locking after a time without use: default 30 minutes, one of the offered choices only.
    let defaults = json!({ "auto_lock_minutes": 30, "wait_for_sends": false, "background": false });
    assert_eq!(call(&main, "settings", json!({})).unwrap(), defaults);
    assert!(call(&main, "set_auto_lock", json!({ "minutes": 7 })).is_err());
    call(&main, "set_auto_lock", json!({ "minutes": 5 })).unwrap();
    assert_eq!(call(&main, "settings", json!({})).unwrap()["auto_lock_minutes"], 5);
    // Staying reachable after leaving the app is for Android only: elsewhere nothing is saved.
    for cmd in ["reach", "set_background"] {
        let refused = call(&main, cmd, json!({ "on": true })).unwrap_err();
        assert!(refused.as_str().unwrap().contains("Android"), "{cmd}: {refused}");
    }
    assert_eq!(call(&main, "settings", json!({})).unwrap()["background"], false);
    assert_eq!(call(&main, "missed", json!({})).unwrap(), json!({ "pairings": [], "show_transfers": false }));
    call(&main, "note_activity", json!({})).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let h = app.handle().clone();
    assert!(!tauri::async_runtime::block_on(lock_if_idle(&h, now + 4 * 60_000)), "not yet");
    assert!(tauri::async_runtime::block_on(lock_if_idle(&h, now + 6 * 60_000)), "locks after 5 minutes");
    assert_eq!(call(&main, "status", json!({})).unwrap()["unlocked"], false);
    call(&main, "unlock", json!({ "passphrase": PASS })).unwrap();
    let kept = call(&main, "log", json!({})).unwrap();
    assert!(
        kept.as_array()
            .unwrap()
            .iter()
            .any(|e| e["message"].as_str().unwrap().contains("Locked automatically after 5")),
        "the automatic lock is in the security log: {kept}"
    );
    // Locked: nothing to lock; "never" never locks.
    call(&main, "set_auto_lock", json!({ "minutes": 0 })).unwrap();
    assert!(!tauri::async_runtime::block_on(lock_if_idle(&h, u64::MAX)));

    // The capability names the "main" window only: another window gets nothing.
    let other = WebviewWindowBuilder::new(&app, "other", Default::default()).build().unwrap();
    for cmd in [
        "status",
        "me",
        "invite",
        "unlock",
        "clear_history",
        "rename_peer",
        "pair_with_address",
        "set_auto_lock",
        "set_auto_accept",
        "set_background",
        "missed",
        "leave",
    ] {
        let r = call(&other, cmd, json!({ "passphrase": PASS }));
        assert!(r.is_err(), "{cmd} must be refused for a window without the capability");
    }
    // A command that does not exist is refused.
    assert!(call(&main, "frobnicate", json!({})).is_err());

    call(&main, "lock", json!({})).unwrap();
    let _ = std::fs::remove_dir_all(&base);
}

/// A second device, without a window.
async fn other_device(base: &std::path::Path) -> qs_core::Core {
    let mut c = qs_core::Config::new(base.join("other"), base.join("other-dl"));
    c.low_memory_kdf = true;
    c.port = Some(0);
    c.presence = None;
    qs_core::Core::create(c, "Other", zeroize::Zeroizing::new(PASS.to_owned()), false).await.unwrap()
}

/// Calls `f` until it returns something, for up to 20 seconds.
fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..400 {
        if let Some(v) = f() {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("timed out waiting for {what}");
}

#[test]
fn a_file_that_waits_for_its_device_holds_off_the_lock_only_if_chosen() {
    use tauri::async_runtime::block_on;
    let base = std::env::temp_dir().join(format!("qs-desktop-wait-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let app = app_builder(mock_builder(), Some(dirs(&base))).build(context()).unwrap();
    let main = WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();
    call(&main, "create", json!({ "name": "Test Mac", "passphrase": PASS, "high": false })).unwrap();

    // Pair with a second device, which then goes away.
    let other = block_on(other_device(&base));
    let mut events = other.subscribe();
    let invitation = call(&main, "invite", json!({})).unwrap()["text"].as_str().unwrap().to_owned();
    block_on(async { other.join(&invitation) }).unwrap();
    let theirs = wait_for("the other device's pairing request", || match events.try_recv() {
        Ok(qs_core::CoreEvent::PairingConfirm { pairing_id, .. }) => Some(pairing_id),
        _ => None,
    });
    other.decide_pairing(theirs, true).unwrap();
    // A window that opens later still learns of the request, until it is answered.
    let mine = wait_for("this device's pairing request", || {
        call(&main, "missed", json!({})).unwrap()["pairings"].get(0).cloned()
    });
    assert_eq!((mine["type"].as_str(), mine["peer_name"].as_str()), (Some("pairing_confirm"), Some("Other")));
    call(&main, "decide_pairing", json!({ "pairingId": mine["pairing_id"], "approve": true })).unwrap();
    assert_eq!(call(&main, "missed", json!({})).unwrap()["pairings"], json!([]));
    let peer = wait_for("the pairing", || {
        call(&main, "peers", json!({})).unwrap().get(0).map(|p| p["device_id"].as_str().unwrap().to_owned())
    });
    assert_eq!(call(&main, "peers", json!({})).unwrap()[0]["auto_accept"], false);
    call(&main, "set_auto_accept", json!({ "peer": peer, "on": true })).unwrap();
    assert_eq!(call(&main, "peers", json!({})).unwrap()[0]["auto_accept"], true);
    block_on(other.shutdown());
    drop(other);
    wait_for("the other device to be gone", || {
        (call(&main, "peers", json!({})).unwrap()[0]["connected"] == false).then_some(())
    });

    let file = base.join("note.txt");
    std::fs::write(&file, b"for later").unwrap();
    let args = json!({ "peers": [peer], "paths": [file], "note": "" });
    let id = call(&main, "send", args).unwrap()[0].as_str().unwrap().to_owned();
    let state = || call(&main, "transfers", json!({})).unwrap()[0]["state"]["kind"].clone();
    assert_eq!(state(), "waiting_for_peer");
    let h = app.handle().clone();
    let day = 24 * 3600 * 1000;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;

    call(&main, "set_wait_for_sends", json!({ "on": true })).unwrap();
    assert!(!block_on(lock_if_idle(&h, now + 6 * day)), "it waits for the file");
    // Cancelled: nothing holds the lock off any more.
    call(&main, "cancel", json!({ "id": id })).unwrap();
    assert!(block_on(lock_if_idle(&h, now + 6 * day)));

    call(&main, "unlock", json!({ "passphrase": PASS })).unwrap();
    assert_eq!(call(&main, "settings", json!({})).unwrap()["wait_for_sends"], true, "kept");
    let args = json!({ "peers": [peer], "paths": [file], "note": "" });
    call(&main, "send", args).unwrap();
    assert!(!block_on(lock_if_idle(&h, now + 6 * day)));
    assert!(block_on(lock_if_idle(&h, now + 8 * day)), "expired files hold nothing off");
    // Switched off (the default): a waiting file does not matter, and it is still there afterwards.
    call(&main, "unlock", json!({ "passphrase": PASS })).unwrap();
    call(&main, "set_wait_for_sends", json!({ "on": false })).unwrap();
    assert_eq!(state(), "waiting_for_peer");
    assert!(block_on(lock_if_idle(&h, now + day)));
    call(&main, "unlock", json!({ "passphrase": PASS })).unwrap();
    assert_eq!(state(), "waiting_for_peer");

    call(&main, "lock", json!({})).unwrap();
    let _ = std::fs::remove_dir_all(&base);
}
