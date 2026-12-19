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

#[test]
fn commands_work_through_the_capability_and_refuse_other_windows() {
    let base = std::env::temp_dir().join(format!("qs-desktop-ipc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let dirs = Dirs { data_dir: base.join("data"), download_dir: base.join("dl"), low_memory_kdf: true };
    let app = app_builder(mock_builder(), Some(dirs)).build(context()).unwrap();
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
    // camelCase arguments reach the handlers; unknown IDs are errors, not panics.
    assert!(call(&main, "decide_pairing", json!({ "pairingId": 12345, "approve": true })).is_err());
    assert!(call(&main, "set_peer_address", json!({ "peer": "abcd", "address": "nonsense" })).is_err());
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
    // The auto-lock setting can only be changed while unlocked.
    assert!(call(&main, "set_auto_lock", json!({ "minutes": 5 })).is_err());
    let again = call(&main, "unlock", json!({ "passphrase": PASS })).unwrap();
    assert_eq!(again["device_id"], me["device_id"]);

    // Locking after a time without use: default 30 minutes, one of the offered choices only.
    assert_eq!(call(&main, "auto_lock", json!({})).unwrap(), 30);
    assert!(call(&main, "set_auto_lock", json!({ "minutes": 7 })).is_err());
    call(&main, "set_auto_lock", json!({ "minutes": 5 })).unwrap();
    assert_eq!(call(&main, "auto_lock", json!({})).unwrap(), 5);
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
    for cmd in
        ["status", "me", "invite", "unlock", "clear_history", "rename_peer", "pair_with_address", "set_auto_lock"]
    {
        let r = call(&other, cmd, json!({ "passphrase": PASS }));
        assert!(r.is_err(), "{cmd} must be refused for a window without the capability");
    }
    // A command that does not exist is refused.
    assert!(call(&main, "frobnicate", json!({})).is_err());

    call(&main, "lock", json!({})).unwrap();
    let _ = std::fs::remove_dir_all(&base);
}
