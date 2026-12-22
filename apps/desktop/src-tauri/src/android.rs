//! Android only: the platform services the web view cannot reach, in two Kotlin files
//! (`gen/android/app/src/main/java/app/quantumshield/desktop/`).
//!
//! `QuantumShieldPlugin.kt` is a Tauri plugin, for what needs the app's window:
//! - `pickFiles`: the system document picker. Android hands apps `content://` links, not paths, so
//!   the plugin copies each chosen file into the app's private storage and returns the copies'
//!   paths; the transfer engine reads those like any other file.
//! - `reach` and `askNotifications`: what staying reachable in the background depends on.
//!
//! `Background.kt` does the rest ([`Task`]): the background service, notifications, not sleeping,
//! hearing other devices' announcements, and Android's media index. It works without a window, which
//! the user can swipe away while the app stays reachable. Tauri has no way to call Kotlin then, so
//! this calls the object through JNI, on Android's main thread, with what Tauri itself uses.

use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use qs_core::{Core, CoreEvent};
use serde::{Deserialize, Serialize};
use tauri::ipc::Channel;
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use tauri::wry::prelude::{GlobalRef, JNIEnv, JObject, dispatch, find_class, jni};
use tauri::{AppHandle, Manager, Runtime, WebviewWindowBuilder};

use crate::alerts::{Phone, Task};
use crate::autolock::now_ms;
use crate::{AppState, background};

struct Platform<R: Runtime> {
    plugin: PluginHandle<R>,
    phone: Mutex<Phone>,
}

/// What `Background.kt` reports.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Report {
    /// The app is on the screen.
    Shown,
    /// It is not.
    Hidden,
    /// The user opened it from a notification about files.
    Files,
    /// The user chose Lock in the notification.
    Lock,
}

#[derive(Serialize)]
struct ListenArgs {
    events: Channel,
}

/// Registers the Kotlin plugin. It has no commands of its own in the web view: the app's commands
/// call it.
pub(crate) fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("qs-android")
        .setup(|app, api| {
            let plugin = api.register_android_plugin("app.quantumshield.desktop", "QuantumShieldPlugin")?;
            app.manage(Platform { plugin, phone: Mutex::default() });
            let to = app.clone();
            let events = Channel::new(move |body| {
                reported(&to, body.deserialize()?);
                Ok(())
            });
            let app = app.clone();
            tauri::async_runtime::spawn_blocking(move || {
                let plugin = &app.state::<Platform<R>>().plugin;
                if let Err(e) = plugin.run_mobile_plugin::<serde_json::Value>("listen", ListenArgs { events }) {
                    eprintln!("QuantumShield: no reports from the background part: {e}");
                }
            });
            Ok(())
        })
        .build()
}

fn reported<R: Runtime>(app: &AppHandle<R>, report: Report) {
    match report {
        Report::Shown | Report::Hidden => {
            if let Some(mut phone) = phone(app.try_state::<Platform<R>>().as_deref()) {
                phone.shown(matches!(report, Report::Shown));
            }
        }
        Report::Files => {
            if let Some(state) = app.try_state::<AppState>() {
                state.show_transfers.store(true, Ordering::Relaxed);
            }
        }
        Report::Lock => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { background::lock_service(&app).await });
        }
    }
}

fn phone<R: Runtime>(platform: Option<&Platform<R>>) -> Option<MutexGuard<'_, Phone>> {
    platform.map(|p| p.phone.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Runs what `decide` returns. In the order decided: the lock is held until the tasks are queued.
fn tell<R: Runtime>(app: &AppHandle<R>, decide: impl FnOnce(&mut Phone) -> Vec<Task>) {
    if let Some(mut phone) = phone(app.try_state::<Platform<R>>().as_deref()) {
        for task in decide(&mut phone) {
            run(&task);
        }
    }
}

/// The service's state changed: `core` is the running service, `None` when locked.
pub(crate) fn refresh<R: Runtime>(app: &AppHandle<R>, core: Option<&Core>) {
    let stay = app.state::<AppState>().settings.get().background;
    let connected = core.map_or(0, |c| c.peers().iter().filter(|p| p.connected).count());
    tell(app, |phone| phone.state(core.is_some(), stay, connected, now_ms()));
}

pub(crate) fn event<R: Runtime>(app: &AppHandle<R>, ev: &CoreEvent) {
    tell(app, |phone| phone.event(ev, now_ms()));
}

/// The app locked itself after `minutes` without use.
pub(crate) fn locked_itself<R: Runtime>(app: &AppHandle<R>, minutes: u32) {
    tell(app, |phone| phone.locked_itself(minutes).into_iter().collect());
}

/// The Kotlin object `Background`. Its class can only be found through a window, so it is kept
/// from the first time there is one.
static BACKGROUND: OnceLock<GlobalRef> = OnceLock::new();

/// Queues `task` for Android's main thread. A failure is logged and costs only that task: files
/// still arrive, and are saved.
fn run(task: &Task) {
    let Ok(json) = serde_json::to_string(task) else { return };
    dispatch(move |env, activity, _| {
        // The frame frees the references made here; this thread never returns to Java by itself.
        if let Err(e) = env.with_local_frame(8, |env| command(env, activity, &json)) {
            // A Java exception left behind would end the app at the next call.
            let _ = env.exception_clear();
            eprintln!("QuantumShield: background task failed: {e}");
        }
    });
}

fn command(env: &mut JNIEnv, activity: &JObject, json: &str) -> jni::errors::Result<()> {
    let background = match BACKGROUND.get() {
        Some(b) => b,
        None if activity.is_null() => return Err(jni::errors::Error::NullPtr("no window yet")),
        None => {
            let class = find_class(env, activity, "app/quantumshield/desktop/Background".into())?;
            let object = env.get_static_field(class, "INSTANCE", "Lapp/quantumshield/desktop/Background;")?.l()?;
            let object = env.new_global_ref(object)?;
            BACKGROUND.get_or_init(|| object)
        }
    };
    let json = env.new_string(json)?;
    env.call_method(background, "command", "(Ljava/lang/String;)V", &[(&json).into()])?;
    Ok(())
}

/// Puts the app in the background, as the Home button does.
pub(crate) fn to_back() {
    dispatch(|env, activity, _| {
        if !activity.is_null() && env.call_method(activity, "moveTaskToBack", "(Z)Z", &[true.into()]).is_err() {
            let _ = env.exception_clear();
        }
    });
}

/// The app was opened again after its window was swiped away: gives the new one its content.
pub(crate) fn new_window<R: Runtime>(app: &AppHandle<R>, activity_id: i32) {
    let Some(config) = app.config().app.windows.first() else { return };
    let built = WebviewWindowBuilder::from_config(app, config).and_then(|b| b.activity_id(activity_id).build());
    if let Err(e) = built {
        eprintln!("QuantumShield: the window could not be opened again: {e}");
    }
}

#[derive(Deserialize)]
struct Picked {
    paths: Vec<String>,
}

/// Opens the document picker and waits for the user: blocking, so run it off the async runtime.
/// No files chosen is an empty list.
pub(crate) fn pick_files<R: Runtime>(app: &AppHandle<R>) -> Result<Vec<String>, String> {
    let platform = app.try_state::<Platform<R>>().ok_or("The file picker is not available.")?;
    platform
        .plugin
        .run_mobile_plugin::<Picked>("pickFiles", ())
        .map(|p| p.paths)
        .map_err(|e| format!("Could not read the chosen files: {e}"))
}

/// What staying reachable in the background depends on. With `ask`, first asks the user to allow
/// notifications, unless they are on. Blocking, as above.
pub(crate) fn reach<R: Runtime>(app: &AppHandle<R>, ask: bool) -> Result<crate::Reach, String> {
    let platform = app.try_state::<Platform<R>>().ok_or("Android's settings cannot be read.")?;
    platform
        .plugin
        .run_mobile_plugin(if ask { "askNotifications" } else { "reach" }, ())
        .map_err(|e| format!("Android's settings cannot be read: {e}"))
}
