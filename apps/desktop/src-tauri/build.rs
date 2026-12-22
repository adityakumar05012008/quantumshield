fn main() {
    // The app's own commands. Declaring them means each needs a permission, granted in
    // capabilities/default.json through the `allow-app-commands` set (permissions/app.toml).
    let commands = &[
        "status",
        "passphrase_ok",
        "create",
        "unlock",
        "lock",
        "settings",
        "set_auto_lock",
        "set_wait_for_sends",
        "note_activity",
        "me",
        "peers",
        "transfers",
        "clear_history",
        "log",
        "security_log",
        "invite",
        "cancel_invite",
        "open_manual_pairing",
        "cancel_manual_pairing",
        "pair_with_address",
        "join",
        "decide_pairing",
        "send",
        "accept",
        "decline",
        "cancel",
        "revoke",
        "set_peer_address",
        "rename_peer",
        "set_auto_accept",
        "connect",
        "node_info",
        "set_node",
        "set_node_enabled",
        "set_relay_allowed",
        "pick_files",
    ];
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(commands)),
    )
    .unwrap_or_else(|e| panic!("tauri build: {e:#}"));
}
