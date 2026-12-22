//! Locks the service after a time without use.
//!
//! "Use" is the user working in the window (the web view reports it, at most every 15 seconds)
//! or unlocking. A transfer that is running holds the lock off. If the user chose so, something
//! they sent that still waits for its device does too, until it is delivered, cancelled or
//! expires (7 days). Nothing that another device starts and that has not begun to move can hold it
//! off: a waiting offer or pairing request cannot keep the keys in memory. Locking is the same as
//! choosing Lock: the service stops and the unlocked keys are forgotten.
//!
//! The time is measured with the wall clock, so time asleep counts: a laptop that slept past the
//! limit locks as soon as it wakes.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qs_core::{TransferInfo, TransferState};
use tauri::{AppHandle, Emitter, Manager, Runtime};

use crate::{AppState, EVENT, background};

const CHECK_EVERY: Duration = Duration::from_secs(10);

/// The time of last use.
pub(crate) struct AutoLock {
    last_use_ms: AtomicU64,
    watching: AtomicBool,
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Whether to lock now.
fn due(minutes: u32, idle_ms: u64, held: bool) -> bool {
    minutes != 0 && !held && idle_ms >= u64::from(minutes) * 60_000
}

/// Whether a transfer holds the lock off: one that is running, or with `wait_for_sends` one this
/// user sent that has not reached its device and still can.
fn holds(t: &TransferInfo, wait_for_sends: bool, now_ms: u64) -> bool {
    match t.state {
        TransferState::Running => true,
        TransferState::WaitingForPeer | TransferState::Offered => {
            wait_for_sends && t.direction == "send" && now_ms < t.expires_at
        }
        _ => false,
    }
}

impl AutoLock {
    pub(crate) fn new() -> Self {
        Self { last_use_ms: AtomicU64::new(now_ms()), watching: AtomicBool::new(false) }
    }

    /// The user did something.
    pub(crate) fn touch(&self) {
        self.last_use_ms.store(now_ms(), Ordering::Relaxed);
    }

    fn due_at(&self, minutes: u32, now_ms: u64, held: bool) -> bool {
        due(minutes, now_ms.saturating_sub(self.last_use_ms.load(Ordering::Relaxed)), held)
    }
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
        let chosen = state.settings.get();
        let held = core.transfers().iter().any(|t| holds(t, chosen.wait_for_sends, now_ms));
        if !state.autolock.due_at(chosen.auto_lock_minutes, now_ms, held) {
            return false;
        }
        core.security_event(format!("Locked automatically after {} minutes without use.", chosen.auto_lock_minutes));
        slot.take()
    };
    if let Some(c) = core {
        c.shutdown().await;
    }
    let _ = app.emit(EVENT, serde_json::json!({ "type": "locked" }));
    #[cfg(target_os = "android")]
    crate::android::locked_itself(app, state.settings.get().auto_lock_minutes);
    background::refresh(app, 0).await;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::background::tests::transfer;

    #[test]
    fn locks_only_after_the_time_and_never_while_held() {
        assert!(!due(0, u64::MAX, false), "never");
        assert!(!due(15, 15 * 60_000 - 1, false));
        assert!(due(15, 15 * 60_000, false));
        assert!(!due(15, 60 * 60_000, true), "a transfer is running");
    }

    #[test]
    fn only_the_users_own_waiting_sends_hold_it_off_and_only_if_chosen() {
        let t = |direction, state| TransferInfo { expires_at: 1000, ..transfer(direction, state) };
        for chosen in [false, true] {
            assert!(holds(&t("send", TransferState::Running), chosen, 0));
            assert!(holds(&t("receive", TransferState::Running), chosen, 0));
            for state in [TransferState::WaitingForPeer, TransferState::Offered] {
                assert_eq!(holds(&t("send", state.clone()), chosen, 999), chosen);
                assert!(!holds(&t("send", state.clone()), chosen, 1000), "it has expired");
                assert!(!holds(&t("receive", state), chosen, 0), "another device's doing");
            }
            assert!(!holds(&t("receive", TransferState::AwaitingDecision), chosen, 0));
            assert!(!holds(&t("send", TransferState::Completed), chosen, 0));
            assert!(!holds(&t("send", TransferState::Failed { reason: "x".into() }), chosen, 0));
        }
    }

    #[test]
    fn use_resets_the_clock() {
        let a = AutoLock::new();
        let start = now_ms();
        assert!(a.due_at(30, start + 31 * 60_000, false));
        a.touch();
        assert!(!a.due_at(30, now_ms() + 29 * 60_000, false));
    }
}
