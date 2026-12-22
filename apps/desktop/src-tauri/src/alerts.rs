//! Android, while the app is not on the screen: what its notifications say, and when the phone must
//! not fall asleep. Only the decisions, so that the tests on a computer cover them; `android.rs`
//! hands the [`Task`]s to the Kotlin side.
//!
//! Notifications name a device and count files. They never name a file: a notification can be read
//! on a locked phone, and Android keeps a history of them.

use std::collections::{HashMap, HashSet};

use qs_core::{CoreEvent, TransferInfo, TransferState};
use serde::Serialize;

/// Files that arrive one after the other from one device make one sound, not one each.
const SOUND_EVERY_MS: u64 = 60_000;
/// How often to ask for the phone to stay awake while data moves. Each time lasts longer than
/// this (`BUSY_MS` in Background.kt).
const BUSY_EVERY_MS: u64 = 10_000;

/// Something for the Kotlin side to do (`Background.command`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub(crate) enum Task {
    /// Whether devices can connect, and whether to stay reachable after the user leaves the app.
    Run { unlocked: bool, stay: bool },
    /// Something is moving: do not sleep for a while.
    Busy,
    /// Show a notification, in place of an earlier one with the same tag. `again`: with a sound,
    /// also if that one still shows. `files`: it opens the app at Transfers.
    Alert { tag: String, title: String, text: String, again: bool, files: bool },
    /// Take a notification back.
    Clear { tag: String },
    /// Add received files to Android's media index.
    Scan { paths: Vec<String> },
}

/// What arrived from one device since the app was last on the screen.
#[derive(Default)]
struct Arrived {
    transfers: HashSet<String>,
    files: u64,
    sounded_ms: Option<u64>,
}

/// What the app knows about the phone, and told it last.
#[derive(Default)]
pub(crate) struct Phone {
    /// The app is on the screen.
    visible: bool,
    unlocked: bool,
    stay: bool,
    /// Devices with a session.
    connected: usize,
    /// When it last asked to stay awake.
    busy_ms: Option<u64>,
    /// By device ID.
    arrived: HashMap<String, Arrived>,
}

fn files(n: u64) -> String {
    if n == 1 { "a file".to_owned() } else { format!("{n} files") }
}

impl Phone {
    /// The app came to the screen or left it. What the notifications were about is in the app, so
    /// counting starts again.
    pub(crate) fn shown(&mut self, visible: bool) {
        self.visible = visible;
        self.arrived.clear();
        self.busy_ms = None;
    }

    /// The app is out of sight and has something to stay awake for.
    fn hidden(&self) -> bool {
        self.unlocked && self.stay && !self.visible
    }

    fn busy(&mut self, now_ms: u64) -> Option<Task> {
        let recent = self.busy_ms.is_some_and(|t| now_ms.saturating_sub(t) < BUSY_EVERY_MS);
        if recent || !self.hidden() {
            return None;
        }
        self.busy_ms = Some(now_ms);
        Some(Task::Busy)
    }

    /// The service's state: whether it runs (unlocked), the user's choice to stay reachable, and
    /// the number of devices with a session.
    pub(crate) fn state(&mut self, unlocked: bool, stay: bool, connected: usize, now_ms: u64) -> Vec<Task> {
        let mut tasks = Vec::new();
        if (self.unlocked, self.stay) != (unlocked, stay) {
            (self.unlocked, self.stay) = (unlocked, stay);
            tasks.push(Task::Run { unlocked, stay });
        }
        // A new session usually brings an offer. Not on every change: the computers around coming
        // and going must not keep the phone awake.
        if connected > self.connected {
            tasks.extend(self.busy(now_ms));
        }
        self.connected = connected;
        tasks
    }

    pub(crate) fn event(&mut self, ev: &CoreEvent, now_ms: u64) -> Vec<Task> {
        match ev {
            CoreEvent::Transfer(t) => self.transfer(t, now_ms),
            CoreEvent::PairingConfirm { pairing_id, peer_name, .. } if !self.visible => vec![Task::Alert {
                tag: format!("pairing {pairing_id}"),
                title: format!("{peer_name} wants to pair"),
                text: "Open QuantumShield to compare the fingerprints and answer.".into(),
                again: false,
                files: false,
            }],
            CoreEvent::PairingFinished { pairing_id, .. } if !self.visible => {
                vec![Task::Clear { tag: format!("pairing {pairing_id}") }]
            }
            _ => Vec::new(),
        }
    }

    fn transfer(&mut self, t: &TransferInfo, now_ms: u64) -> Vec<Task> {
        let mut tasks = Vec::new();
        let incoming = t.direction == "receive";
        let over = matches!(t.state, TransferState::Completed | TransferState::Failed { .. });
        // One that failed may still have delivered some of its files.
        if incoming && over && !t.received.is_empty() {
            tasks.push(Task::Scan { paths: t.received.iter().map(|f| f.path.clone()).collect() });
        }
        if matches!(t.state, TransferState::Running | TransferState::AwaitingDecision) {
            tasks.extend(self.busy(now_ms));
        }
        if !incoming || self.visible {
            return tasks;
        }
        let tag = format!("transfer {}", t.id);
        match t.state {
            TransferState::AwaitingDecision => tasks.push(Task::Alert {
                tag,
                title: format!("{} wants to send you {}", t.peer_name, files(t.files.into())),
                text: "Open QuantumShield to accept or decline.".into(),
                again: false,
                files: true,
            }),
            // Taken back or expired: nothing to answer any more.
            TransferState::Failed { .. } => tasks.push(Task::Clear { tag }),
            TransferState::Completed => tasks.extend(self.arrived(t, now_ms)),
            _ => {}
        }
        tasks
    }

    /// One notification for each device, which counts.
    fn arrived(&mut self, t: &TransferInfo, now_ms: u64) -> Option<Task> {
        let a = self.arrived.entry(t.peer.clone()).or_default();
        if !a.transfers.insert(t.id.clone()) {
            return None;
        }
        a.files += u64::from(t.files);
        let again = a.sounded_ms.is_none_or(|at| now_ms.saturating_sub(at) >= SOUND_EVERY_MS);
        if again {
            a.sounded_ms = Some(now_ms);
        }
        Some(Task::Alert {
            tag: format!("from {}", t.peer),
            title: format!("{} sent you {}", t.peer_name, files(a.files)),
            text: "Saved in Download/QuantumShield.".into(),
            again,
            files: true,
        })
    }

    /// The app locked itself after a time without use.
    pub(crate) fn locked_itself(&self, minutes: u32) -> Option<Task> {
        (self.stay && !self.visible).then(|| Task::Alert {
            tag: "locked".into(),
            title: "QuantumShield locked itself".into(),
            text: format!("It was not used for {minutes} minutes. Open and unlock it to receive files again."),
            again: false,
            files: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::background::tests::transfer;
    use qs_core::ReceivedFile;

    /// Unlocked, reachable in the background, and out of sight.
    fn hidden() -> Phone {
        let mut p = Phone::default();
        assert_eq!(p.state(true, true, 0, 0), [Task::Run { unlocked: true, stay: true }]);
        p
    }

    fn event(p: &mut Phone, t: TransferInfo, now_ms: u64) -> Vec<Task> {
        p.event(&CoreEvent::Transfer(t), now_ms)
    }

    fn title(tasks: &[Task]) -> (&str, bool) {
        match tasks {
            [Task::Alert { title, again, .. }] => (title, *again),
            other => panic!("not one notification: {other:?}"),
        }
    }

    #[test]
    fn tasks_are_what_the_kotlin_side_reads() {
        let json = |t: Task| serde_json::to_value(t).unwrap();
        assert_eq!(
            json(Task::Run { unlocked: true, stay: false }),
            serde_json::json!({ "do": "run", "unlocked": true, "stay": false })
        );
        assert_eq!(json(Task::Busy), serde_json::json!({ "do": "busy" }));
        assert_eq!(
            json(Task::Alert { tag: "t".into(), title: "a".into(), text: "b".into(), again: true, files: false }),
            serde_json::json!({ "do": "alert", "tag": "t", "title": "a", "text": "b", "again": true, "files": false })
        );
        assert_eq!(json(Task::Clear { tag: "t".into() }), serde_json::json!({ "do": "clear", "tag": "t" }));
        assert_eq!(json(Task::Scan { paths: vec!["/x".into()] }), serde_json::json!({ "do": "scan", "paths": ["/x"] }));
    }

    #[test]
    fn arrived_files_are_counted_for_each_device_without_naming_them() {
        let mut p = hidden();
        let arrived = |id: &str, peer: &str, files| TransferInfo {
            id: id.into(),
            peer: peer.into(),
            peer_name: peer.to_uppercase(),
            files,
            names: vec!["secret.pdf".into()],
            ..transfer("receive", TransferState::Completed)
        };
        let first = event(&mut p, arrived("1", "laptop", 1), 1_000);
        assert_eq!(title(&first), ("LAPTOP sent you a file", true));
        assert!(!format!("{first:?}").contains("secret"));
        assert_eq!(
            title(&event(&mut p, arrived("2", "laptop", 3), 2_000)),
            ("LAPTOP sent you 4 files", false),
            "quiet"
        );
        assert_eq!(title(&event(&mut p, arrived("3", "desktop", 2), 3_000)), ("DESKTOP sent you 2 files", true));
        assert_eq!(event(&mut p, arrived("2", "laptop", 3), 4_000), [], "counted once");
        assert_eq!(
            title(&event(&mut p, arrived("4", "laptop", 1), 90_000)),
            ("LAPTOP sent you 5 files", true),
            "later"
        );
        // The user has seen them.
        p.shown(true);
        assert_eq!(event(&mut p, arrived("5", "laptop", 1), 91_000), [], "they are looking at it");
        p.shown(false);
        assert_eq!(title(&event(&mut p, arrived("6", "laptop", 1), 92_000)), ("LAPTOP sent you a file", true));
    }

    #[test]
    fn questions_are_asked_and_taken_back() {
        let mut p = hidden();
        let offer = event(&mut p, TransferInfo { files: 2, ..transfer("receive", TransferState::AwaitingDecision) }, 0);
        assert_eq!(offer[0], Task::Busy);
        assert_eq!(title(&offer[1..]), ("Laptop wants to send you 2 files", false));
        let gone = event(&mut p, transfer("receive", TransferState::Failed { reason: "cancelled".into() }), 1);
        assert_eq!(gone, [Task::Clear { tag: "transfer ab12".into() }]);
        let finished = |p: &mut Phone| {
            p.event(&CoreEvent::PairingFinished { pairing_id: 7, ok: false, message: String::new() }, 2)
        };
        assert_eq!(finished(&mut p), [Task::Clear { tag: "pairing 7".into() }]);
        p.shown(true);
        assert_eq!(finished(&mut p), []);
        // The user's own transfers ask nothing.
        p.shown(false);
        assert_eq!(event(&mut p, transfer("send", TransferState::Completed), 3), []);
        assert_eq!(event(&mut p, transfer("send", TransferState::Offered), 3), []);
    }

    #[test]
    fn received_files_are_indexed_also_when_the_rest_failed() {
        let received = vec![ReceivedFile { path: "/dl/a.jpg".into(), sha384: String::new() }];
        let scan = Task::Scan { paths: vec!["/dl/a.jpg".into()] };
        let mut p = Phone::default();
        p.shown(true);
        for state in [TransferState::Completed, TransferState::Failed { reason: "x".into() }] {
            let t = TransferInfo { received: received.clone(), ..transfer("receive", state) };
            assert_eq!(event(&mut p, t, 0), std::slice::from_ref(&scan));
        }
        let t = TransferInfo { received, ..transfer("receive", TransferState::Running) };
        assert_eq!(event(&mut p, t, 0), [], "not yet");
    }

    #[test]
    fn stays_awake_only_out_of_sight_and_only_while_something_moves() {
        let mut p = hidden();
        let running = || transfer("receive", TransferState::Running);
        assert_eq!(event(&mut p, running(), 0), [Task::Busy]);
        assert_eq!(event(&mut p, running(), 9_999), [], "asked a moment ago");
        assert_eq!(event(&mut p, running(), 10_000), [Task::Busy]);
        assert_eq!(event(&mut p, transfer("send", TransferState::WaitingForPeer), 60_000), []);
        // On the screen the phone is awake; leaving it asks at once.
        p.shown(true);
        assert_eq!(event(&mut p, running(), 60_000), []);
        p.shown(false);
        assert_eq!(event(&mut p, running(), 60_001), [Task::Busy]);
        // A device that connects may bring something; one that leaves does not.
        assert_eq!(p.state(true, true, 1, 80_000), [Task::Busy]);
        assert_eq!(p.state(true, true, 1, 100_000), []);
        assert_eq!(p.state(true, true, 0, 120_000), []);
        // Turned off, or locked: never.
        assert_eq!(p.state(true, false, 1, 140_000), [Task::Run { unlocked: true, stay: false }]);
        assert_eq!(event(&mut p, running(), 160_000), []);
        assert_eq!(p.locked_itself(30), None);
    }

    #[test]
    fn says_that_it_locked_itself_only_if_it_was_reachable() {
        let mut p = hidden();
        let said = p.locked_itself(30).unwrap();
        assert_eq!(title(&[said]), ("QuantumShield locked itself", false));
        p.shown(true);
        assert_eq!(p.locked_itself(30), None);
    }
}
