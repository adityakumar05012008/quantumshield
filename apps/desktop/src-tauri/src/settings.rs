//! The app's own settings: not secret, kept with the identity in `app-settings.json`, owner-only.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

/// The choices offered for locking after a time without use, in minutes; 0 is never.
const AUTO_LOCK_CHOICES: [u32; 6] = [0, 5, 15, 30, 60, 240];
/// Used when nothing (or something unreadable) is saved.
const DEFAULT_AUTO_LOCK: u32 = 30;
const FILE: &str = "app-settings.json";

/// The settings themselves. The switches that keep the keys in memory for longer are off unless
/// the user turns them on, also after an update from a version that did not have them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Values {
    /// Lock after this many minutes without use; 0 is never.
    pub(crate) auto_lock_minutes: u32,
    /// Do not lock while something the user sent waits for its device.
    #[serde(default)]
    pub(crate) wait_for_sends: bool,
    /// Android: stay reachable after the user leaves the app, behind a permanent notification.
    #[serde(default)]
    pub(crate) background: bool,
}

impl Default for Values {
    fn default() -> Self {
        Self { auto_lock_minutes: DEFAULT_AUTO_LOCK, wait_for_sends: false, background: false }
    }
}

pub(crate) struct Settings {
    path: PathBuf,
    values: Mutex<Values>,
}

impl Settings {
    /// The saved settings, or the defaults if none can be read.
    pub(crate) fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(FILE);
        let values = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Values>(&b).ok())
            .filter(|v| AUTO_LOCK_CHOICES.contains(&v.auto_lock_minutes))
            .unwrap_or_default();
        Self { path, values: Mutex::new(values) }
    }

    pub(crate) fn get(&self) -> Values {
        *self.values.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes and saves the settings. If they cannot be saved, nothing changes.
    pub(crate) fn change(&self, f: impl FnOnce(&mut Values)) -> Result<(), String> {
        let mut values = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        let mut new = *values;
        f(&mut new);
        if !AUTO_LOCK_CHOICES.contains(&new.auto_lock_minutes) {
            return Err("Not one of the choices.".into());
        }
        save(&self.path, &new).map_err(|e| format!("Cannot save the setting: {e}"))?;
        *values = new;
        Ok(())
    }
}

fn save(path: &Path, values: &Values) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(&serde_json::to_vec(values).map_err(std::io::Error::other)?)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_saved_owner_only_and_bad_files_give_the_defaults() {
        let dir = std::env::temp_dir().join(format!("qs-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Settings::load(&dir);
        assert_eq!(s.get(), Values::default(), "nothing saved");
        assert!(!s.get().wait_for_sends && !s.get().background, "off until turned on");
        assert!(s.change(|v| v.auto_lock_minutes = 7).is_err(), "not a choice");
        assert_eq!(s.get(), Values::default());
        s.change(|v| v.auto_lock_minutes = 5).unwrap();
        s.change(|v| v.wait_for_sends = true).unwrap();
        let saved = Settings::load(&dir).get();
        assert_eq!(saved, Values { auto_lock_minutes: 5, wait_for_sends: true, background: false });
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Saved by a version without the switches: they are off.
        std::fs::write(dir.join(FILE), br#"{"auto_lock_minutes": 0}"#).unwrap();
        assert_eq!(Settings::load(&dir).get(), Values { auto_lock_minutes: 0, ..Values::default() });
        std::fs::write(dir.join(FILE), br#"{"auto_lock_minutes": 999999, "background": true}"#).unwrap();
        assert_eq!(Settings::load(&dir).get(), Values::default(), "out of range");
        std::fs::write(dir.join(FILE), b"not json").unwrap();
        assert_eq!(Settings::load(&dir).get(), Values::default(), "unreadable");
        std::fs::remove_dir_all(&dir).unwrap();
        // Nowhere to save: the change is refused, not kept until the next start only.
        assert!(s.change(|v| v.background = true).is_err());
        assert!(!s.get().background);
    }
}
