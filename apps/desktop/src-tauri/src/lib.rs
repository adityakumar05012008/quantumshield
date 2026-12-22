//! QuantumShield desktop app: a thin Tauri shell around `qs-core`.
//!
//! The web view gets only the commands below (listed in `build.rs`, granted in
//! `capabilities/default.json`) and one event channel, `qs://event`, carrying `qs_core::CoreEvent`.
//! It never sees key material: passphrases go in, and only public data (names, fingerprints,
//! addresses, transfer state, log lines) comes out.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicBool, Ordering};

use qs_core::{
    Config, Core, CoreEvent, InviteInfo, LogEntry, ManualPairingInfo, MeInfo, NodeInfo, PathPolicy, PeerInfo, Relays,
    SecurityLogInfo, TransferInfo, TransferState,
};
use qs_identity::RevocationReason;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Builder, Emitter, Manager, RunEvent, Runtime, State};
use tokio::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

#[cfg(any(target_os = "android", test))]
mod alerts;
#[cfg(target_os = "android")]
mod android;
mod autolock;
mod background;
#[cfg(any(target_os = "ios", test))]
mod ios;
mod navigation;
mod settings;

#[doc(hidden)]
pub use autolock::lock_if_idle;

/// Event channel to the web view.
const EVENT: &str = "qs://event";

struct AppState {
    core: Mutex<Option<Core>>,
    /// Pairing requests (`CoreEvent::PairingConfirm`) that the user has not answered.
    pairings: std::sync::Mutex<Vec<CoreEvent>>,
    /// The user opened a notification about files: the window shows Transfers next.
    show_transfers: AtomicBool,
    data_dir: PathBuf,
    download_dir: PathBuf,
    low_memory_kdf: bool,
    internet: Relays,
    autolock: autolock::AutoLock,
    settings: settings::Settings,
}

/// Where the app keeps its identity and saves received files, and what tests set differently.
#[derive(Clone, Debug)]
pub struct Dirs {
    /// Identity, keys and trust store.
    pub data_dir: PathBuf,
    /// Default folder for received files.
    pub download_dir: PathBuf,
    /// Argon2id at the floor parameters (tests only).
    pub low_memory_kdf: bool,
    /// The relay servers through which paired devices on other networks are found: the public
    /// ones (QS-DOC-05 §12), which tests must not contact.
    pub internet: Relays,
}

type CmdResult<T> = Result<T, String>;

impl AppState {
    fn new(d: Dirs) -> Self {
        Self {
            core: Mutex::new(None),
            pairings: std::sync::Mutex::default(),
            show_transfers: AtomicBool::new(false),
            autolock: autolock::AutoLock::new(),
            settings: settings::Settings::load(&d.data_dir),
            data_dir: d.data_dir,
            download_dir: d.download_dir,
            low_memory_kdf: d.low_memory_kdf,
            internet: d.internet,
        }
    }

    async fn core(&self) -> CmdResult<Core> {
        self.core.lock().await.clone().ok_or_else(|| "QuantumShield is locked.".to_owned())
    }

    fn pairings(&self) -> std::sync::MutexGuard<'_, Vec<CoreEvent>> {
        self.pairings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A pairing was answered, or is over.
    fn forget_pairing(&self, id: u64) {
        self.pairings().retain(|p| !matches!(p, CoreEvent::PairingConfirm { pairing_id, .. } if *pairing_id == id));
    }

    fn config(&self) -> Config {
        let mut c = Config::new(self.data_dir.clone(), self.download_dir.clone());
        c.low_memory_kdf = self.low_memory_kdf;
        c.internet = Some(self.internet.clone());
        c
    }
}

#[derive(Serialize)]
struct Status {
    /// An identity exists in the data folder.
    exists: bool,
    /// It is unlocked and the service is running.
    unlocked: bool,
    /// Where received files go by default.
    download_dir: String,
    /// The operating system: "macos", "windows", "linux", "android" or "ios". The interface adapts
    /// to it (file pickers, folder choices, layout).
    platform: &'static str,
}

#[tauri::command]
async fn status(state: State<'_, AppState>) -> CmdResult<Status> {
    Ok(Status {
        exists: Core::exists(&state.data_dir),
        unlocked: state.core.lock().await.is_some(),
        download_dir: state.download_dir.display().to_string(),
        platform: std::env::consts::OS,
    })
}

/// Live feedback while the user types a new passphrase. The final check is in `create`.
#[tauri::command]
fn passphrase_ok(passphrase: String, name: String) -> bool {
    let passphrase = Zeroizing::new(passphrase);
    qs_identity::passphrase_is_strong(&passphrase, &[name.as_str(), "quantumshield"])
}

/// Forwards service events to the web view until the service stops. Also keeps what shows outside
/// the window current (menu bar, notifications), and brings the window back for each new decision
/// (pairing request or incoming offer), since those expire.
fn forward_events<R: Runtime>(app: &AppHandle<R>, core: &Core) {
    let mut rx = core.subscribe();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        use tokio::sync::broadcast::error::RecvError;
        let mut decisions: HashSet<String> = HashSet::new();
        let state = app.state::<AppState>();
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    match &ev {
                        CoreEvent::PairingConfirm { .. } => state.pairings().push(ev.clone()),
                        CoreEvent::PairingFinished { pairing_id, .. } => state.forget_pairing(*pairing_id),
                        _ => {}
                    }
                    let _ = app.emit(EVENT, &ev);
                    #[cfg(target_os = "android")]
                    android::event(&app, &ev);
                    if background::needs_decision(&ev).is_some_and(|key| decisions.insert(key)) {
                        background::show_main(&app, false);
                    }
                    // Progress ticks and log lines change nothing there.
                    let progress = matches!(&ev, CoreEvent::Transfer(t) if t.state == TransferState::Running);
                    if !progress && !matches!(ev, CoreEvent::Log(_)) {
                        let waiting = state.pairings().len();
                        background::refresh(&app, waiting).await;
                    }
                }
                // Missed events: the UI reloads everything.
                Err(RecvError::Lagged(_)) => {
                    let _ = app.emit(EVENT, serde_json::json!({ "type": "resync" }));
                }
                Err(RecvError::Closed) => break,
            }
        }
    });
}

#[tauri::command]
async fn create<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    name: String,
    passphrase: String,
    high: bool,
) -> CmdResult<MeInfo> {
    let passphrase = Zeroizing::new(passphrase);
    let slot = state.core.lock().await;
    if slot.is_some() {
        return Err("Already unlocked.".into());
    }
    let core = Core::create(state.config(), name.trim(), passphrase, high).await.map_err(|e| e.0)?;
    let me = core.me();
    started(&app, slot, core).await;
    Ok(me)
}

#[tauri::command]
async fn unlock<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, passphrase: String) -> CmdResult<MeInfo> {
    let passphrase = Zeroizing::new(passphrase);
    let slot = state.core.lock().await;
    if let Some(c) = slot.as_ref() {
        return Ok(c.me());
    }
    let core = Core::unlock(state.config(), passphrase).await.map_err(|e| e.0)?;
    let me = core.me();
    started(&app, slot, core).await;
    Ok(me)
}

/// The service runs: puts it in its place, and starts what goes with it.
async fn started<R: Runtime>(app: &AppHandle<R>, mut slot: MutexGuard<'_, Option<Core>>, core: Core) {
    app.state::<AppState>().pairings().clear();
    forward_events(app, &core);
    autolock::watch(app);
    *slot = Some(core);
    drop(slot);
    background::refresh(app, 0).await;
}

/// Stops the service and forgets the unlocked keys.
#[tauri::command]
async fn lock<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>) -> CmdResult<()> {
    let core = state.core.lock().await.take();
    if let Some(c) = core {
        c.shutdown().await;
    }
    background::refresh(&app, 0).await;
    Ok(())
}

/// The app's settings, as saved.
#[tauri::command]
fn settings(state: State<'_, AppState>) -> settings::Values {
    state.settings.get()
}

/// Changes a setting. Unlocked only: who finds the app locked cannot make it stay unlocked for
/// longer next time.
async fn change_setting(state: &AppState, f: impl FnOnce(&mut settings::Values)) -> CmdResult<()> {
    if state.core.lock().await.is_none() {
        return Err("QuantumShield is locked.".into());
    }
    state.settings.change(f)?;
    state.autolock.touch();
    Ok(())
}

/// Changes the minutes without use before the app locks itself (one of the offered choices; 0 is
/// never).
#[tauri::command]
async fn set_auto_lock(state: State<'_, AppState>, minutes: u32) -> CmdResult<()> {
    change_setting(&state, |v| v.auto_lock_minutes = minutes).await
}

/// Whether the app stays unlocked while something the user sent waits for its device.
#[tauri::command]
async fn set_wait_for_sends(state: State<'_, AppState>, on: bool) -> CmdResult<()> {
    change_setting(&state, |v| v.wait_for_sends = on).await
}

/// Android: what staying reachable after leaving the app depends on, besides the setting.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Reach {
    /// Android shows the app's notifications.
    notifications: bool,
    /// Android does not limit the app in the background to save battery.
    unrestricted: bool,
}

/// Calls [`android::reach`] off the async runtime: it waits for Android, or for the user.
async fn read_reach<R: Runtime>(app: AppHandle<R>, ask: bool) -> CmdResult<Reach> {
    #[cfg(target_os = "android")]
    {
        tauri::async_runtime::spawn_blocking(move || android::reach(&app, ask))
            .await
            .map_err(|e| format!("Android's settings cannot be read: {e}"))?
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, ask);
        Err("Only the Android app has this setting.".into())
    }
}

#[tauri::command]
async fn reach<R: Runtime>(app: AppHandle<R>) -> CmdResult<Reach> {
    read_reach(app, false).await
}

/// Android: whether the app stays reachable after the user leaves it. Turning it on asks to allow
/// notifications: one shows as long as the app is reachable, others say what arrived.
#[tauri::command]
async fn set_background<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, on: bool) -> CmdResult<()> {
    if !cfg!(target_os = "android") {
        return Err("Only the Android app has this setting.".into());
    }
    change_setting(&state, |v| v.background = on).await?;
    if on {
        read_reach(app.clone(), true).await?;
    }
    background::refresh(&app, 0).await;
    Ok(())
}

/// Phones: the user went back with nothing left to close. The app goes to the background if it
/// stays reachable there. Otherwise it quits, which locks it.
#[tauri::command]
fn leave<R: Runtime>(app: AppHandle<R>) {
    #[cfg(target_os = "android")]
    if background::keeps_running(&app) {
        android::to_back();
        return;
    }
    app.exit(0);
}

/// The user is working in the window (sent at most every 15 seconds).
#[tauri::command]
fn note_activity(state: State<'_, AppState>) {
    state.autolock.touch();
}

#[tauri::command]
async fn me(state: State<'_, AppState>) -> CmdResult<MeInfo> {
    Ok(state.core().await?.me())
}

#[tauri::command]
async fn peers(state: State<'_, AppState>) -> CmdResult<Vec<PeerInfo>> {
    Ok(state.core().await?.peers())
}

#[tauri::command]
async fn transfers(state: State<'_, AppState>) -> CmdResult<Vec<TransferInfo>> {
    Ok(state.core().await?.transfers())
}

#[tauri::command]
async fn clear_history(state: State<'_, AppState>) -> CmdResult<()> {
    state.core().await?.clear_history().map_err(|e| e.0)
}

#[tauri::command]
async fn log(state: State<'_, AppState>) -> CmdResult<Vec<LogEntry>> {
    Ok(state.core().await?.log())
}

/// An invitation, with its QR code as a square of modules for the web view to draw.
#[derive(Serialize)]
struct InviteView {
    /// The `QS1INV:` text. Secret, like the code.
    text: String,
    /// Expiry (Unix seconds).
    expires_at: u64,
    /// Modules per side.
    qr_size: usize,
    /// `qr_size × qr_size` modules, row by row: 1 dark, 0 light.
    qr: Vec<u8>,
}

#[tauri::command]
async fn invite(state: State<'_, AppState>) -> CmdResult<InviteView> {
    let InviteInfo { text, expires_at } = state.core().await?.invite().map_err(|e| e.0)?;
    // The text is upper-case base32 after "QS1INV:", all in the QR alphanumeric set: a small code.
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)
        .map_err(|e| format!("Could not draw the QR code: {e}"))?;
    let qr = code.to_colors().into_iter().map(|c| u8::from(c == qrcode::Color::Dark)).collect();
    Ok(InviteView { text, expires_at, qr_size: code.width(), qr })
}

/// Phones: the system file picker. The chosen files are copied into the app's own storage and the
/// copies' paths returned for `send`. On Android the Kotlin plugin copies them (Android gives apps
/// content links, not paths); on iOS the dialog plugin's picker opens them as copies, which are
/// then moved out of the temporary folder (`ios.rs`). Computers use the dialog plugin from the web
/// view instead.
#[tauri::command]
async fn pick_files<R: Runtime>(app: AppHandle<R>) -> CmdResult<Vec<String>> {
    #[cfg(target_os = "android")]
    {
        tauri::async_runtime::spawn_blocking(move || android::pick_files(&app))
            .await
            .map_err(|e| format!("The file picker failed: {e}"))?
    }
    #[cfg(target_os = "ios")]
    {
        use tauri_plugin_dialog::{DialogExt, FileAccessMode};
        let data_dir = app.state::<AppState>().data_dir.clone();
        let picked = tauri::async_runtime::spawn_blocking(move || {
            app.dialog().file().set_file_access_mode(FileAccessMode::Copy).blocking_pick_files()
        })
        .await
        .map_err(|e| format!("The file picker failed: {e}"))?;
        let paths = picked
            .unwrap_or_default()
            .into_iter()
            .map(|f| f.into_path().map_err(|e| format!("Could not read the chosen files: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        let kept = tauri::async_runtime::spawn_blocking(move || ios::keep(&data_dir, paths))
            .await
            .map_err(|e| format!("Could not keep the chosen files: {e}"))??;
        Ok(kept.into_iter().map(|p| p.display().to_string()).collect())
    }
    #[cfg(not(mobile))]
    {
        let _ = app;
        Err("Choose files with the file dialog on this platform.".into())
    }
}

#[tauri::command]
async fn cancel_invite(state: State<'_, AppState>) -> CmdResult<()> {
    state.core().await?.cancel_invite();
    Ok(())
}

#[tauri::command]
async fn join(state: State<'_, AppState>, text: String) -> CmdResult<u64> {
    state.core().await?.join(text.trim()).map_err(|e| e.0)
}

#[tauri::command]
async fn security_log(state: State<'_, AppState>) -> CmdResult<SecurityLogInfo> {
    Ok(state.core().await?.security_log().await)
}

#[tauri::command]
async fn open_manual_pairing(state: State<'_, AppState>) -> CmdResult<ManualPairingInfo> {
    state.core().await?.open_manual_pairing().map_err(|e| e.0)
}

#[tauri::command]
async fn cancel_manual_pairing(state: State<'_, AppState>) -> CmdResult<()> {
    state.core().await?.cancel_manual_pairing();
    Ok(())
}

#[tauri::command]
async fn pair_with_address(state: State<'_, AppState>, address: String) -> CmdResult<u64> {
    state.core().await?.pair_with_address(&address).await.map_err(|e| e.0)
}

/// What a window that has just opened, or come back into sight, cannot know.
#[derive(Serialize)]
struct Missed {
    /// Pairing requests that wait for the user's answer.
    pairings: Vec<CoreEvent>,
    /// The user came through a notification about files.
    show_transfers: bool,
}

#[tauri::command]
fn missed(state: State<'_, AppState>) -> Missed {
    Missed { pairings: state.pairings().clone(), show_transfers: state.show_transfers.swap(false, Ordering::Relaxed) }
}

#[tauri::command]
async fn decide_pairing(state: State<'_, AppState>, pairing_id: u64, approve: bool) -> CmdResult<()> {
    state.core().await?.decide_pairing(pairing_id, approve).map_err(|e| e.0)?;
    state.forget_pairing(pairing_id);
    Ok(())
}

#[tauri::command]
async fn send(
    state: State<'_, AppState>,
    peers: Vec<String>,
    paths: Vec<String>,
    note: String,
) -> CmdResult<Vec<String>> {
    if paths.is_empty() {
        return Err("Choose at least one file or folder.".into());
    }
    let paths = paths.into_iter().map(PathBuf::from).collect();
    state.core().await?.send_to(&peers, paths, note).await.map_err(|e| e.0)
}

#[tauri::command]
async fn accept(state: State<'_, AppState>, id: String, dest: Option<String>) -> CmdResult<()> {
    state.core().await?.accept(&id, dest.map(PathBuf::from)).map_err(|e| e.0)
}

#[tauri::command]
async fn decline(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.core().await?.decline(&id).map_err(|e| e.0)
}

#[tauri::command]
async fn cancel(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.core().await?.cancel(&id).map_err(|e| e.0)
}

#[tauri::command]
async fn revoke(state: State<'_, AppState>, peer: String, reason: String) -> CmdResult<()> {
    let reason = match reason.as_str() {
        "lost" => RevocationReason::LostOrStolen,
        "compromised" => RevocationReason::Compromised,
        _ => RevocationReason::Removed,
    };
    state.core().await?.revoke(&peer, reason).map_err(|e| e.0)
}

#[tauri::command]
async fn set_peer_address(state: State<'_, AppState>, peer: String, address: String) -> CmdResult<()> {
    let addr: SocketAddr = qs_core::parse_address(&address)
        .ok_or_else(|| "Enter an IP address, with a port if it is not 47801, for example 192.168.1.20.".to_owned())?;
    state.core().await?.set_peer_address(&peer, addr).map_err(|e| e.0)
}

#[tauri::command]
async fn rename_peer(state: State<'_, AppState>, peer: String, name: String) -> CmdResult<()> {
    state.core().await?.rename_peer(&peer, &name).map_err(|e| e.0)
}

/// `on`: save what this device sends without asking. Apps and scripts are asked about either way.
#[tauri::command]
async fn set_auto_accept(state: State<'_, AppState>, peer: String, on: bool) -> CmdResult<()> {
    state.core().await?.set_auto_accept(&peer, on).map_err(|e| e.0)
}

#[tauri::command]
async fn connect(state: State<'_, AppState>, peer: String) -> CmdResult<()> {
    state.core().await?.connect(&peer).map_err(|e| e.0)
}

#[tauri::command]
async fn node_info(state: State<'_, AppState>) -> CmdResult<NodeInfo> {
    Ok(state.core().await?.node_info())
}

/// `address`: the node's address, or `None` to stop using one.
#[tauri::command]
async fn set_node(state: State<'_, AppState>, address: Option<String>) -> CmdResult<NodeInfo> {
    state.core().await?.set_node(address.as_deref()).map_err(|e| e.0)
}

#[tauri::command]
async fn set_node_enabled(state: State<'_, AppState>, enabled: bool) -> CmdResult<NodeInfo> {
    state.core().await?.set_node_enabled(enabled).map_err(|e| e.0)
}

/// `allowed`: false for strict mode, where sessions take direct paths only.
#[tauri::command]
async fn set_relay_allowed(state: State<'_, AppState>, allowed: bool) -> CmdResult<NodeInfo> {
    let policy = if allowed { PathPolicy::RelayAllowed } else { PathPolicy::DirectOnly };
    state.core().await?.set_path_policy(policy).map_err(|e| e.0)
}

/// Whether paired devices on other networks are found through the public relay servers.
#[tauri::command]
async fn set_internet(state: State<'_, AppState>, on: bool) -> CmdResult<NodeInfo> {
    state.core().await?.set_internet(on).map_err(|e| e.0)
}

/// Development builds only: `QS_DATA_DIR` keeps the identity (and received files) in another
/// folder, so a second copy can run beside an installed one without touching its identity.
/// Release builds ignore it.
fn dev_data_dir() -> Option<PathBuf> {
    if cfg!(debug_assertions) { std::env::var_os("QS_DATA_DIR").map(PathBuf::from) } else { None }
}

/// Where received files go by default: a QuantumShield folder in the user's Downloads. On Android
/// that is the shared Download folder, which the Files app shows; Tauri's download folder there is
/// the app's private one (`Android/data/…`), which people cannot browse to. On iOS it is the app's
/// Documents folder, which the Files app shows as On My iPhone › QuantumShield (`UIFileSharingEnabled`
/// in Info.plist); the keys stay in Library, which it does not show.
fn received_files_dir<R: Runtime>(app: &AppHandle<R>, data_dir: &std::path::Path) -> PathBuf {
    #[cfg(target_os = "android")]
    if let Ok(shared) = app.path().home_dir() {
        return shared.join("Download").join("QuantumShield");
    }
    #[cfg(target_os = "ios")]
    if let Ok(docs) = app.path().document_dir() {
        return docs;
    }
    app.path().download_dir().unwrap_or_else(|_| data_dir.join("Downloads")).join("QuantumShield")
}

/// The app without its window system: plugins, state and commands. `dirs` overrides the
/// platform folders (tests).
pub fn app_builder<R: Runtime>(builder: Builder<R>, dirs: Option<Dirs>) -> Builder<R> {
    let builder =
        builder.plugin(navigation::guard()).plugin(tauri_plugin_dialog::init()).plugin(tauri_plugin_opener::init());
    #[cfg(mobile)]
    let builder = builder.plugin(tauri_plugin_barcode_scanner::init());
    #[cfg(target_os = "android")]
    let builder = builder.plugin(android::init());
    let builder = match dirs {
        Some(d) => builder.manage(AppState::new(d)),
        None => builder.setup(|app| {
            let (data_dir, download_dir) = match dev_data_dir() {
                Some(data_dir) => (data_dir.clone(), data_dir.join("Downloads")),
                None => {
                    let data_dir = app.path().app_data_dir()?;
                    let download_dir = received_files_dir(app.handle(), &data_dir);
                    (data_dir, download_dir)
                }
            };
            let dirs = Dirs { data_dir, download_dir, low_memory_kdf: false, internet: Relays::public() };
            #[cfg(target_os = "ios")]
            {
                let data_dir = dirs.data_dir.clone();
                std::thread::spawn(move || ios::remove_old(&data_dir));
            }
            app.manage(AppState::new(dirs));
            Ok(())
        }),
    };
    builder.invoke_handler(tauri::generate_handler![
        status,
        passphrase_ok,
        create,
        unlock,
        lock,
        settings,
        set_auto_lock,
        set_wait_for_sends,
        reach,
        set_background,
        leave,
        note_activity,
        me,
        peers,
        transfers,
        clear_history,
        log,
        security_log,
        invite,
        cancel_invite,
        open_manual_pairing,
        cancel_manual_pairing,
        pair_with_address,
        join,
        missed,
        decide_pairing,
        send,
        accept,
        decline,
        cancel,
        revoke,
        set_peer_address,
        rename_peer,
        set_auto_accept,
        connect,
        node_info,
        set_node,
        set_node_enabled,
        set_relay_allowed,
        set_internet,
        pick_files,
    ])
}

/// The app's configuration, assets and permissions, compiled in from `tauri.conf.json` and
/// `capabilities/`.
#[must_use]
pub fn context<R: Runtime>() -> tauri::Context<R> {
    tauri::generate_context!()
}

/// Stops the service, if it runs: closes sessions in an orderly way and stops announcing this
/// device.
fn shutdown<R: Runtime>(handle: &AppHandle<R>) {
    let state = handle.state::<AppState>();
    tauri::async_runtime::block_on(async {
        let core = state.core.lock().await.take();
        if let Some(c) = core {
            c.shutdown().await;
        }
    });
}

/// Builds and runs the app.
///
/// # Panics
/// If the window system cannot start (nothing useful can be done then).
#[allow(clippy::expect_used)]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Unlocked keys must not end up in a core file (QS-VR-009).
    if let Err(e) = qs_core::disable_core_dumps() {
        eprintln!("QuantumShield: {e}; a crash could write memory to disk.");
    }
    // Refuse to run on a machine where the primitives give wrong answers.
    if qs_crypto::selftest::run().is_err() {
        eprintln!("QuantumShield: cryptographic self-test failed; refusing to run.");
        std::process::exit(1);
    }
    let app = app_builder(tauri::Builder::default(), None)
        // While the service runs, closing the window hides it: transfers, pairing requests and
        // offers keep arriving. Quit from the menu bar (or Cmd+Q). Locked, closing quits.
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event
                && window.label() == "main"
                && background::keeps_running(window.app_handle())
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(context())
        .expect("QuantumShield could not start its window");
    if let Err(e) = background::install(app.handle()) {
        eprintln!("QuantumShield: no menu-bar icon ({e}); closing the window will quit.");
    }
    app.run(|handle, event| match event {
        RunEvent::Exit => shutdown(handle),
        // Clicking the Dock icon brings a hidden window back.
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => background::show_main(handle, true),
        // The user swiped the app away, and with it its only window.
        #[cfg(target_os = "android")]
        RunEvent::ExitRequested { code: None, api, .. } if background::keeps_running(handle) => api.prevent_exit(),
        // They opened it again.
        #[cfg(target_os = "android")]
        RunEvent::ActivityRequested { activity_id, .. } => android::new_window(handle, activity_id),
        _ => {}
    });
}
