# Test record: Android app (emulator)

| | |
|---|---|
| Date | 2026-12-11; §6 and §7 added 2026-12-22 |
| Scope | The desktop app built for Android with Tauri 2, with a phone layout, QR-code pairing and Android file handling. §6: staying reachable in the background, and the repaired scanner. §7: devices on different networks |
| Status | **Internal tests on the Android emulator only.** Not tried on a real phone. Not audited. Not signed with a release key. |

## 1. What is specific to Android (as of 2026-12-22)

| Item | Contents |
|---|---|
| Layout | Below 700 px wide: a bottom tab bar, dialogs as bottom sheets, one-column forms, touch targets of at least 44 px. Fingerprints are compared one above the other. Edge-to-edge (required from Android 15): the window is padded for the status bar, navigation bar, display cutout and keyboard (`MainActivity.kt`). |
| Pairing | The invitation is shown as a QR code (rendered by the `qrcode` crate in Rust, drawn as SVG), with the text under "Show the invitation as text". A phone scans another device's code with the camera (`tauri-plugin-barcode-scanner`, QR only, with Google's ML Kit reader built into the app and its reports to Google left out, QS-VR-028), or pastes the text. |
| Files out | Android gives apps `content://` links, not paths. The system document picker's choices are copied into the app's private storage (`files/outgoing/<random>/`), and those copies are sent; they are deleted 7 days later, when the app starts. No folders. |
| Files in | Saved to the shared `Download/QuantumShield` folder, which the Files app shows, then added to Android's media index so the file picker and gallery apps list them. Partial data stays in the hidden `.qs-partial` folder until verified, as on computers. Android's shared storage has no Unix permissions: a refused `chmod` is not an error there (Android only), and Android's scoped storage keeps other apps out. |
| Back | Closes the camera or the open dialog, then returns to Devices; on Devices it closes the app, which locks it, or puts it in the background if **Stay reachable** is on. A dialog that needs an answer (pairing confirmation) ignores Back. |
| Background | **Stay reachable** (off by default): a foreground service of the type for connected devices, with a permanent notification and a Lock button, keeps the app running and unlocked out of sight. Notifications name the device and count files, never name them. The phone is kept awake 30 s at a time while something moves, 15 s when it joins a network, and 15 s at an alarm every 15 minutes, which Android may delay to about 26 (`Background.kt`; what to say and when: `alerts.rs`). |
| Network | A Wi-Fi multicast lock, which lets discovery announcements arrive, is held while the app is unlocked and on the screen, for a minute after, and in the short times awake above. Not longer: each announcement wakes the phone. |
| Permissions | Internet, network and Wi-Fi state, Wi-Fi multicast; for the background, a foreground service, staying awake, and notifications (asked when **Stay reachable** is turned on); and, from the scanner plugin, camera (asked at first scan) and vibration. No storage permission: saving into Download needs none, and files to send come through the system picker. `capabilities/mobile.json` grants the web view the scanner commands and the back-button listener, on Android and iOS only. |
| Process | Core dumps off and the process not dumpable, as on Linux (QS-VR-009). |

## 2. Environment

macOS (Apple silicon) host. Android emulator, system image `sdk_gphone64_arm64`, Android 16 (API 36). Rust 1.100.1 with the `aarch64-linux-android` target, NDK 29.0.14206865, JDK 17, Gradle 9.9.2, Android Gradle Plugin 9.5.2, Tauri 2.13.0, `tauri-plugin-barcode-scanner` 2 (JS package 2.5.3). The other device was the `qs` CLI on the Mac, with its own throwaway identity. The emulator reaches the Mac through its NAT, but not the other way round, so the Mac's address was entered on the phone ("Set address") and discovery could not be tried.

## 3. Results

| Check | Result |
|---|---|
| Debug APK (`--debug`, arm64) | Builds and runs |
| Release APK (arm64, LTO) | About 18 MB. Signed for testing with the Android SDK's debug key; `apksigner verify` passes |
| Set up | Identity created (Standard profile) with the real Argon2id parameters; unlock after a restart works |
| Invitation QR code | Decoded by a separate decoder (macOS CoreImage) to the invitation text |
| Pairing by invitation with the Mac | Both screens showed both fingerprints and they matched; paired |
| Mac → phone, 2 files (32 B and 3 MB) | Complete, every file verified; SHA-256 of the saved files matches the originals; `.qs-partial` removed afterwards |
| Phone → Mac, a file chosen in the system picker | Complete, verified on the Mac; SHA-256 matches |
| Mac → phone again, an image and a text file, sent twice | Saved as `screenshot.png` and `screenshot (1).png` (never replaced); listed in Android's media index |
| An unfinished transfer after the sender restarted | Offered again by the Mac and completed |
| Replacing the debug build by the release build | Identity and pairing kept |
| Back | Closes a dialog; returns from Transfers to Devices; on Devices closes the app, which then asks for the passphrase |
| Typing in dialogs with the Android keyboard | The address field gets focus when the dialog opens; the whole address is entered; the dialog stays above the keyboard |
| `cargo clippy --target aarch64-linux-android --all-targets -D warnings` (app) | Clean |
| Workspace tests, desktop tests (including `tests/ipc.rs`), `tsc --noEmit` | Pass |

## 4. Problems found and fixed

1. **Accepting failed on Android:** "cannot protect quarantine folder: Permission denied". Android's shared storage refuses `chmod`. On Android only, that refusal is now ignored (see §1, and threat model EP-8).
2. **Received files were invisible to the file picker** (and would have been to gallery apps): files moved out of the hidden folder are not indexed by Android. They are now added to the media index when a transfer finishes.
3. **The fingerprint comparison was cut off** on a phone: the two fingerprints are now one above the other on narrow screens.
4. **The offer's expiry showed only a time of day** (all platforms), so a 7-day offer looked already expired. It now shows the date when it is not today.
5. **Dialogs took focus back from their fields** (all platforms): each time the screen updated, for example on a status refresh, focus left the field being typed in, and on a phone the keyboard closed. Fields with `autoFocus` also lost focus when the dialog opened. A dialog now takes focus once, when it opens, and only if none of its fields did.
6. **"Save and connect" did not connect** (all platforms): it only stored the address. It now connects as well.
7. **Back quit the app from any screen.** It now steps back as in §1.
8. **Texts written for computers** (menu bar, "this computer", "Accept to folder…", "Add a folder…"): phones get their own wording or do not show them.

## 5. Not tested

* A real phone, other Android versions, tablets and landscape.
* Scanning a QR code with a real camera.
* Wi-Fi discovery between a phone and a computer.
* Long transfers, Android stopping the app during a transfer, and resuming afterwards on the phone.
* iOS: see the separate [iOS Simulator test record](ios-simulator.md).

## 6. In the background, and scanning (2026-12-22)

Same kind of emulator (Android 16, arm64), started afresh with a throwaway identity. The other device was again the `qs` CLI on the Mac, set on the phone to save without asking. A port forward let the Mac connect to the phone. "Asleep" means the screen off and Android's deepest sleep state (Doze) forced with `dumpsys deviceidle`, which an emulator does not enter by itself. Most checks used a debug build; those marked **R** were done, or repeated, with the release build.

### 6.1 Staying reachable

| Check | Result |
|---|---|
| Turning **Stay reachable** on | Android asks to allow notifications; the permanent notification appears (**R**). Refused: the app says what is missing, **Open app settings** leads there, and the hint goes once notifications are allowed |
| App swiped away (**R**) | It keeps running, unlocked. Three photos, and in the release build one, were saved without asking, each announced ("Mac sent you a file") |
| Asleep, session open | A file arrived |
| Asleep, no session | The Mac connected and delivered a photo and a 30 MB video; SHA-256 of the video equal |
| Phone → Mac, 30 MB, app swiped away right after Send | Complete, verified on the Mac |
| A photo chosen in the file picker, to the Mac (**R**) | Complete; SHA-256 equal |
| The app updated in the middle of a session | After it was unlocked again, two photos sent meanwhile arrived by themselves, about a minute later |
| Tapping the notification about files (**R**) | Opens Transfers, whether the window was hidden or gone. The app's icon opens the last screen used. Opening the app clears the notifications |
| **Lock** in the notification, window gone (**R**) | Service, alarm, wake lock and multicast lock are gone; opening the app asks for the passphrase |
| Automatic lock after 30 minutes (clock moved on) | As above, with a notification saying so |
| The process ended by force (**R**) | "QuantumShield was stopped" is shown |
| Joining a network, asleep | The app woke within about 2 s and let the phone sleep again after about 15 s |
| The alarm | Set only while reachable; wakes the app for 15 s and is set again |
| Switch off: swiped away, or Back on Devices | The process ends |
| The window opened again, or rebuilt after a change of text size | Still unlocked; the file picker and Back work; one web page exists, not one more each time |

### 6.2 Scanning

The emulator's camera looks into a 3D room. A picture on its wall showed the code.

| Check | Result |
|---|---|
| First scan | Android asks for the camera (**R**). Refused: the app says so and how to change it |
| The camera's picture | With the frame, a hint and **Cancel** on top; taps on it no longer reach the hidden buttons |
| **Cancel** and Back | Close the camera, also while it is still starting |
| An invitation from the CLI (**R**) | Read within about 10 s; both screens showed both fingerprints, they matched, and the pairing completed |
| Reports to Google | The log shows each being dropped ("Transport backend 'cct' is not registered"). The network traffic was not captured |

### 6.3 Problems found and fixed

1. **Scanning had never worked.** Nothing asked for the camera permission, so each scan ended in "Something went wrong."
2. **In a release build the app ended as soon as the camera looked for a code** (`NoSuchMethodException` for ML Kit's `ComponentRegistrar` classes): since Android Gradle Plugin 9 the library's shrinker rule no longer keeps their constructors. The debug build does not show this. The app now has a rule of its own.
3. **Without Google Play services, or before they had downloaded the reader, no code was found, and nothing said so.** The reader is built in.
4. **The camera could not be closed:** Back closed the dialog behind it, and a camera still starting ignored the request to stop.
5. **Old pages stayed alive** after the window was closed and opened again: two or three ran at once. The old one is destroyed now.
6. **The permanent notification did not come back** when notifications were allowed later.
7. **Android's backup took the app's private files** (QS-VR-029), with the keys and the copies of files being sent. Tested with `bmgr backupnow` and Android's local test transport, set once to an encrypted cloud backup and once to a move to a new phone. Before: both stored three key files and two sent photos. After (**R**): neither stored anything, and the log shows Android reading the rules and leaving out all nine places an app can keep files in. Android's own script for a real move between two phones was not run.

### 6.4 Not tested

* A real phone, above all one that sleeps for hours, and phones whose makers limit background apps more than Google does.
* Battery use.
* Finding a phone by its announcements or after a change of address (the emulator's network carries no multicast to the Mac), and Tailscale.
* A real camera.

## 7. Devices on different networks (2026-12-22)

Lines (QS-DOC-05 §12) in the app itself: a release build (arm64, 34.8 MB, signed with the development key) on the emulator (Android 16), and the `qs` CLI on the Mac. The invitation came from the phone. It listed only addresses inside the emulator, which the Mac cannot reach, and no address was entered anywhere: the two could meet only through the public relays.

| Check | Result |
|---|---|
| Pairing | The devices were connected about 6 s after the Mac had the invitation; both screens showed the same fingerprints; paired |
| Mac → phone, 3 MB; phone → Mac, 2 MB, chosen in the system picker | Complete, SHA-256 equal. The card said "Direct · IPv6 · 1.5 ms" |
| The program on the Mac started again | It saw the phone after 4 s |
| Wi-Fi off, so that the phone moved to mobile data, while a photo was sent | The photo arrived by itself 13.9 s after the change |
| Wi-Fi on again | No interruption |
| **Stay reachable** on, the app swiped away, screen off, deep sleep (Doze) forced | A photo arrived in 0.2 s while a session was open |
| The app frozen for 62 s, like a phone whose processor sleeps | The Mac noticed after about 45 s and kept the photo. It arrived 6.6 s after the app went on; Android gives the app 15 s at such times (§6) |
| **Lock** | The Mac saw the phone leave within 1 s |
| Log and memory | No crash; about 102 MB |

**Updating from the version before** (commit `5256f41`, which has no lines). The phone and the CLI, both on the old version, were paired on one network. Then both were updated in place, the app by installing the new package over the old one, and the program on the Mac got another port, so that the address the phone remembered led nowhere.

| Check | Result |
|---|---|
| Identity, paired device and settings | Kept; the app asked for the same passphrase |
| Finding each other, with nothing set up | 7.4 s after unlocking the app. The card said "Direct · IPv6" |
| Mac → phone, 3 MB, twice (asked about, then saved without asking) | 0.6 s after **Accept**, and 0.4 s; SHA-256 equal |
| Locked and unlocked, twice | Back 6.0 s and 6.8 s after unlocking. The Mac saw the first lock after 0.5 s, the second after 11 s: a device is shown as online for 10 s after it appeared, and this one was locked 2 s after |
| Log | No crash |

Not tested: a real phone and real mobile data (the emulator's goes through the Mac as well), hours of sleep, battery use, two phones, and a network that blocks UDP.
