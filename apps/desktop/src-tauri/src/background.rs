//! Running in the background. macOS: the menu-bar icon, and a window that hides instead of
//! quitting while the service runs. Android, if the user chose it: a service with a permanent
//! notification (`android.rs`), so the app goes on when they leave it or swipe it away. On every
//! platform: drawing attention to decisions that cannot wait (pairing requests and incoming
//! transfer offers both expire).
//!
//! Windows and Linux keep the old behaviour (closing the window quits) until they get a tested
//! tray: GNOME hides tray icons by default, the Linux tray library is loaded at run time and
//! aborts the app if missing, and a second launch there would start a second copy.

use qs_core::{CoreEvent, TransferState};
#[cfg(desktop)]
use tauri::UserAttentionType;
use tauri::{AppHandle, Runtime};
#[cfg(any(desktop, target_os = "android"))]
use tauri::{Emitter, Manager};

#[cfg(any(target_os = "macos", target_os = "android"))]
use crate::{AppState, EVENT};

#[cfg(target_os = "macos")]
pub(crate) use tray::{install, keeps_running, refresh};

/// The first line of the menu.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn status_line(unlocked: bool, connected: usize, waiting: usize) -> String {
    if !unlocked {
        return "Locked".to_owned();
    }
    let mut s = match connected {
        0 => "No device connected".to_owned(),
        1 => "1 device connected".to_owned(),
        n => format!("{n} devices connected"),
    };
    if waiting > 0 {
        s.push_str(&format!(" · {waiting} waiting for you"));
    }
    s
}

/// A decision the user must make soon, keyed so each one draws attention only once.
pub(crate) fn needs_decision(ev: &CoreEvent) -> Option<String> {
    match ev {
        CoreEvent::PairingConfirm { pairing_id, .. } => Some(format!("pairing {pairing_id}")),
        CoreEvent::Transfer(t) if t.direction == "receive" && t.state == TransferState::AwaitingDecision => {
            Some(format!("transfer {}", t.id))
        }
        _ => None,
    }
}

/// Brings the main window back. `focus`: also make it the active window (the user asked for it);
/// otherwise only ask for attention (Dock bounce, taskbar flash). On a phone the app has no window
/// to raise: the decision waits on its screen.
pub(crate) fn show_main<R: Runtime>(app: &AppHandle<R>, focus: bool) {
    #[cfg(mobile)]
    let _ = (app, focus);
    #[cfg(desktop)]
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        if focus {
            let _ = w.set_focus();
        } else {
            let _ = w.request_user_attention(Some(UserAttentionType::Informational));
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn install<R: Runtime>(_app: &AppHandle<R>) -> tauri::Result<()> {
    Ok(())
}

/// Without a tray, closing the window quits.
#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub(crate) fn keeps_running<R: Runtime>(_app: &AppHandle<R>) -> bool {
    false
}

/// Whether the app goes on without its window: while the service runs (or is starting), if the
/// user chose to stay reachable.
#[cfg(target_os = "android")]
pub(crate) fn keeps_running<R: Runtime>(app: &AppHandle<R>) -> bool {
    app.try_state::<AppState>()
        .is_some_and(|s| s.settings.get().background && s.core.try_lock().map_or(true, |c| c.is_some()))
}

/// Brings what shows outside the window in line with the service: called when it starts, stops, or
/// something in it changes. `pairings_waiting`: pairing requests the user has not answered.
#[cfg(not(any(target_os = "macos", target_os = "android")))]
pub(crate) async fn refresh<R: Runtime>(_app: &AppHandle<R>, _pairings_waiting: usize) {}

/// As above. Holds the service's place meanwhile, so that Android hears of an unlock and a lock in
/// the order they happened.
#[cfg(target_os = "android")]
pub(crate) async fn refresh<R: Runtime>(app: &AppHandle<R>, _pairings_waiting: usize) {
    let state = app.state::<AppState>();
    let core = state.core.lock().await;
    crate::android::refresh(app, core.as_ref());
}

/// Stops the service from outside the window (the menu bar, the phone's notification) and tells the
/// window to show the unlock screen.
#[cfg(any(target_os = "macos", target_os = "android"))]
pub(crate) async fn lock_service<R: Runtime>(app: &AppHandle<R>) {
    let Some(state) = app.try_state::<AppState>() else { return };
    let core = state.core.lock().await.take();
    if let Some(c) = core {
        c.shutdown().await;
    }
    let _ = app.emit(EVENT, serde_json::json!({ "type": "locked" }));
    refresh(app, 0).await;
}

#[cfg(target_os = "macos")]
mod tray {
    use qs_core::{Core, TransferState};
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::TrayIconBuilder;
    use tauri::{AppHandle, Manager, Runtime};

    use super::{lock_service, show_main, status_line};
    use crate::AppState;

    const TRAY_ID: &str = "main";

    /// The menu items whose text or state changes.
    struct TrayMenu<R: Runtime> {
        status: MenuItem<R>,
        lock: MenuItem<R>,
    }

    /// Incoming offers that wait for the user.
    fn offers_waiting(core: &Core) -> usize {
        core.transfers()
            .iter()
            .filter(|t| t.direction == "receive" && t.state == TransferState::AwaitingDecision)
            .count()
    }

    /// Adds the menu-bar icon. Called once, by the real app (not the IPC tests).
    ///
    /// # Errors
    /// If the menu or the icon cannot be created.
    pub(crate) fn install<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
        let status = MenuItem::with_id(app, "status", status_line(false, 0, 0), false, None::<&str>)?;
        let open = MenuItem::with_id(app, "open", "Open QuantumShield", true, None::<&str>)?;
        let lock = MenuItem::with_id(app, "lock", "Lock", false, None::<&str>)?;
        let quit = MenuItem::with_id(app, "quit", "Quit QuantumShield", true, None::<&str>)?;
        let sep = || PredefinedMenuItem::separator(app);
        let menu = Menu::with_items(app, &[&status, &sep()?, &open, &lock, &sep()?, &quit])?;
        // A black "template" image, which macOS recolours for light and dark menu bars.
        TrayIconBuilder::with_id(TRAY_ID)
            .icon_templated(tauri::include_image!("icons/tray-template.png"))
            .tooltip("QuantumShield")
            .menu(&menu)
            .show_menu_on_left_click(true)
            .on_menu_event(|app, event| match event.id().as_ref() {
                "open" => show_main(app, true),
                "lock" => {
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move { lock_service(&app).await });
                }
                "quit" => app.exit(0),
                _ => {}
            })
            .build(app)?;
        app.manage(TrayMenu { status, lock });
        Ok(())
    }

    /// Whether closing the window should hide it: yes while the service runs (or is starting),
    /// and only if the menu-bar icon exists to bring it back and to quit.
    pub(crate) fn keeps_running<R: Runtime>(app: &AppHandle<R>) -> bool {
        app.tray_by_id(TRAY_ID).is_some()
            && app.try_state::<AppState>().is_some_and(|s| s.core.try_lock().map_or(true, |c| c.is_some()))
    }

    /// Updates the menu's status line, its Lock item, and the number next to the icon.
    pub(crate) async fn refresh<R: Runtime>(app: &AppHandle<R>, pairings_waiting: usize) {
        let core = app.state::<AppState>().core.lock().await.clone();
        let (unlocked, connected, waiting) = match &core {
            None => (false, 0, 0),
            Some(c) => (true, c.peers().iter().filter(|p| p.connected).count(), offers_waiting(c) + pairings_waiting),
        };
        if let Some(m) = app.try_state::<TrayMenu<R>>() {
            let _ = m.status.set_text(status_line(unlocked, connected, waiting));
            let _ = m.lock.set_enabled(unlocked);
        }
        if let Some(t) = app.tray_by_id(TRAY_ID) {
            let _ = t.set_title(if waiting > 0 { Some(waiting.to_string()) } else { None });
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use qs_core::TransferInfo;

    #[test]
    fn status_lines() {
        assert_eq!(status_line(false, 3, 2), "Locked");
        assert_eq!(status_line(true, 0, 0), "No device connected");
        assert_eq!(status_line(true, 1, 0), "1 device connected");
        assert_eq!(status_line(true, 2, 1), "2 devices connected · 1 waiting for you");
    }

    pub(crate) fn transfer(direction: &'static str, state: TransferState) -> TransferInfo {
        TransferInfo {
            id: "ab12".into(),
            peer: "cd34".into(),
            peer_name: "Laptop".into(),
            direction,
            state,
            names: vec![],
            files: 1,
            total_bytes: 1,
            done_bytes: 0,
            note: String::new(),
            dest: None,
            runnable: Vec::new(),
            runnable_count: 0,
            received: vec![],
            expires_at: 0,
            created_ms: 0,
            updated_ms: 0,
        }
    }

    #[test]
    fn only_offers_and_pairing_requests_need_a_decision() {
        let event = |direction, state| CoreEvent::Transfer(transfer(direction, state));
        assert_eq!(
            needs_decision(&event("receive", TransferState::AwaitingDecision)).as_deref(),
            Some("transfer ab12")
        );
        assert_eq!(needs_decision(&event("send", TransferState::AwaitingDecision)), None);
        assert_eq!(needs_decision(&event("receive", TransferState::Running)), None);
        assert_eq!(needs_decision(&CoreEvent::PeersChanged), None);
        assert_eq!(needs_decision(&CoreEvent::InvitationClosed), None);
    }
}
