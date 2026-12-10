//! Android only: the platform services the web view cannot reach, through a small Kotlin plugin
//! (`gen/android/app/src/main/java/app/quantumshield/desktop/QuantumShieldPlugin.kt`).
//!
//! - `pickFiles`: the system document picker. Android hands apps `content://` links, not paths, so
//!   the plugin copies each chosen file into the app's private storage and returns the copies'
//!   paths; the transfer engine reads those like any other file.
//! - `multicast`: a Wi-Fi multicast lock. Without one, Android drops multicast packets and other
//!   devices' announcements never arrive.
//! - `scanFiles`: adds received files to Android's media index, so the file picker, the Files
//!   app's Downloads view and gallery apps list them.

use serde::{Deserialize, Serialize};
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use tauri::{AppHandle, Manager, Runtime};

/// The Kotlin plugin's handle.
struct Platform<R: Runtime>(PluginHandle<R>);

/// Registers the Kotlin plugin. It has no commands of its own in the web view: the app's commands
/// call it.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("qs-android")
        .setup(|app, api| {
            let handle = api.register_android_plugin("app.quantumshield.desktop", "QuantumShieldPlugin")?;
            app.manage(Platform(handle));
            Ok(())
        })
        .build()
}

#[derive(Deserialize)]
struct Picked {
    paths: Vec<String>,
}

/// Opens the document picker and waits for the user: blocking, so run it off the async runtime.
/// No files chosen is an empty list.
pub fn pick_files<R: Runtime>(app: &AppHandle<R>) -> Result<Vec<String>, String> {
    let platform = app.try_state::<Platform<R>>().ok_or("The file picker is not available.")?;
    platform
        .0
        .run_mobile_plugin::<Picked>("pickFiles", ())
        .map(|p| p.paths)
        .map_err(|e| format!("Could not read the chosen files: {e}"))
}

#[derive(Serialize)]
struct MulticastArgs {
    on: bool,
}

/// Takes or releases the Wi-Fi multicast lock. A failure only costs automatic discovery
/// (pairing and connecting by address still work), so it is not an error.
pub fn multicast<R: Runtime>(app: &AppHandle<R>, on: bool) {
    if let Some(platform) = app.try_state::<Platform<R>>()
        && let Err(e) = platform.0.run_mobile_plugin::<serde_json::Value>("multicast", MulticastArgs { on })
    {
        eprintln!("QuantumShield: multicast lock {}: {e}", if on { "not taken" } else { "not released" });
    }
}

#[derive(Serialize)]
struct ScanArgs {
    paths: Vec<String>,
}

/// Adds received files to Android's media index. Best effort: the files are saved either way, and
/// the Files app still finds them by browsing to Download/QuantumShield.
pub fn media_scan<R: Runtime>(app: &AppHandle<R>, paths: Vec<String>) {
    if let Some(platform) = app.try_state::<Platform<R>>()
        && let Err(e) = platform.0.run_mobile_plugin::<serde_json::Value>("scanFiles", ScanArgs { paths })
    {
        eprintln!("QuantumShield: received files not added to the media index: {e}");
    }
}
