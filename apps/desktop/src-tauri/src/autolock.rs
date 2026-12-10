//! Locks the service after a time without use.
//!
//! "Use" is the user working in the window (the web view reports it, at most every 15 seconds)
//! or unlocking. A transfer that is running holds the lock off; offers and pairing requests
//! that wait do not, so a waiting offer cannot keep the keys in memory for days. Locking is the
//! same as choosing Lock: the service stops and the unlocked keys are forgotten.
//!
//! The time is measured with the wall clock, so time asleep counts: a laptop that slept past the
//! limit locks as soon as it wakes.

use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qs_core::TransferState;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Runtime};

use crate::{AppState, EVENT, background};

/// The choices offered, in minutes; 0 is never.
pub(crate) const CHOICES: [u32; 6] = [0, 5, 15, 30, 60, 240];
/// Used when nothing (or something unreadable) is saved.
pub(crate) const DEFAULT_MINUTES: u32 = 30;
/// Not secret; kept with the identity, owner-only.
const FILE: &str = "app-settings.json";
const CHECK_EVERY: Duration = Duration::from_secs(10);

#[derive(Serialize, Deserialize)]
struct Saved {
    auto_lock_minutes: u32,
}

/// The setting and the time of last use.
pub(crate) struct AutoLock {
    minutes: AtomicU32,
    last_use_ms: AtomicU64,
    watching: AtomicBool,
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Whether to lock now.
pub(crate) fn due(minutes: u32, idle_ms: u64, transfer_running: bool) -> bool {
    minutes != 0 && !transfer_running && idle_ms >= u64::from(minutes) * 60_000
}

impl AutoLock {
    /// The saved setting, or the default if none can be read.
    pub(crate) fn load(data_dir: &Path) -> Self {
        let minutes = std::fs::read(data_dir.join(FILE))
            .ok()
            .and_then(|b| serde_json::from_slice::<Saved>(&b).ok())
            .map(|s| s.auto_lock_minutes)
            .filter(|m| CHOICES.contains(m))
            .unwrap_or(DEFAULT_MINUTES);
        Self {
            minutes: AtomicU32::new(minutes),
            last_use_ms: AtomicU64::new(now_ms()),
            watching: AtomicBool::new(false),
        }
    }

    pub(crate) fn minutes(&self) -> u32 {
        self.minutes.load(Ordering::Relaxed)
    }

    /// The user did something.
    pub(crate) fn touch(&self) {
        self.last_use_ms.store(now_ms(), Ordering::Relaxed);
    }

    /// Changes and saves the setting.
    pub(crate) fn set(&self, data_dir: &Path, minutes: u32) -> Result<(), String> {
        if !CHOICES.contains(&minutes) {
            return Err("Not one of the choices.".into());
        }
        save(data_dir, minutes).map_err(|e| format!("Cannot save the setting: {e}"))?;
        self.minutes.store(minutes, Ordering::Relaxed);
        self.touch();
        Ok(())
    }

    fn due_at(&self, now_ms: u64, transfer_running: bool) -> bool {
        due(self.minutes(), now_ms.saturating_sub(self.last_use_ms.load(Ordering::Relaxed)), transfer_running)
    }
}

fn save(dir: &Path, minutes: u32) -> std::io::Result<()> {
    let tmp = dir.join(format!("{FILE}.tmp"));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(&serde_json::to_vec(&Saved { auto_lock_minutes: minutes }).map_err(std::io::Error::other)?)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dir.join(FILE))
}

/// Starts checking (once per app run; it then runs until the app quits).
pub(crate) fn watch<R: Runtime>(app: &AppHandle<R>) {
    let Some(state) = app.try_state::<AppState>() else { return };
    state.autolock.touch();
    if state.autolock.watching.swap(true, Ordering::Relaxed) {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(CHECK_EVERY);
        loop {
            tick.tick().await;
            lock_if_idle(&app, now_ms()).await;
        }
    });
}

/// Locks the service if it has not been used for the chosen time. Returns whether it locked.
/// Public for the app's tests, which pass a time in the future.
#[doc(hidden)]
pub async fn lock_if_idle<R: Runtime>(app: &AppHandle<R>, now_ms: u64) -> bool {
    let Some(state) = app.try_state::<AppState>() else { return false };
    let core = {
        let mut slot = state.core.lock().await;
        let Some(core) = slot.as_ref() else { return false };
        let running = core.transfers().iter().any(|t| t.state == TransferState::Running);
        if !state.autolock.due_at(now_ms, running) {
            return false;
        }
        core.security_event(format!("Locked automatically after {} minutes without use.", state.autolock.minutes()));
        slot.take()
    };
    if let Some(c) = core {
        c.shutdown().await;
    }
    let _ = app.emit(EVENT, serde_json::json!({ "type": "locked" }));
    background::refresh(app, None, 0);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_only_after_the_time_and_never_during_a_transfer() {
        assert!(!due(0, u64::MAX, false), "never");
        assert!(!due(15, 15 * 60_000 - 1, false));
        assert!(due(15, 15 * 60_000, false));
        assert!(!due(15, 60 * 60_000, true), "a transfer is running");
    }

    #[test]
    fn the_setting_is_saved_owner_only_and_bad_files_give_the_default() {
        let dir = std::env::temp_dir().join(format!("qs-autolock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(AutoLock::load(&dir).minutes(), DEFAULT_MINUTES, "nothing saved");
        let a = AutoLock::load(&dir);
        assert!(a.set(&dir, 7).is_err(), "not a choice");
        a.set(&dir, 5).unwrap();
        assert_eq!(AutoLock::load(&dir).minutes(), 5);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(dir.join(FILE), br#"{"auto_lock_minutes": 999999}"#).unwrap();
        assert_eq!(AutoLock::load(&dir).minutes(), DEFAULT_MINUTES, "out of range");
        std::fs::write(dir.join(FILE), b"not json").unwrap();
        assert_eq!(AutoLock::load(&dir).minutes(), DEFAULT_MINUTES, "unreadable");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn use_resets_the_clock() {
        let dir = std::env::temp_dir().join(format!("qs-autolock-touch-{}", std::process::id()));
        let a = AutoLock::load(&dir);
        let start = now_ms();
        assert!(a.due_at(start + 31 * 60_000, false));
        a.touch();
        assert!(!a.due_at(now_ms() + 29 * 60_000, false));
    }
}
