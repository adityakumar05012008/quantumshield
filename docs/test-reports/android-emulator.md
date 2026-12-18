# Test record: Android app (first version, emulator)

| | |
|---|---|
| Date | 2026-12-11 |
| Scope | The desktop app built for Android with Tauri 2, with a phone layout, QR-code pairing and Android file handling |
| Status | **Internal tests on the Android emulator only.** Not tried on a real phone. Not audited. Not signed with a release key. |

## 1. What is specific to Android

| Item | Contents |
|---|---|
| Layout | Below 700 px wide: a bottom tab bar, dialogs as bottom sheets, one-column forms, touch targets of at least 44 px. Fingerprints are compared one above the other. Edge-to-edge (required from Android 15): the window is padded for the status bar, navigation bar, display cutout and keyboard (`MainActivity.kt`). |
| Pairing | The invitation is shown as a QR code (rendered by the `qrcode` crate in Rust, drawn as SVG), with the text under "Show the invitation as text". A phone scans another device's code with the camera (`tauri-plugin-barcode-scanner`, QR only), or pastes the text. |
| Files out | Android gives apps `content://` links, not paths. The system document picker's choices are copied into the app's private storage (`files/outgoing/<random>/`), and those copies are sent; they are deleted 7 days later, when the app starts. No folders. |
| Files in | Saved to the shared `Download/QuantumShield` folder, which the Files app shows, then added to Android's media index so the file picker and gallery apps list them. Partial data stays in the hidden `.qs-partial` folder until verified, as on computers. Android's shared storage has no Unix permissions: a refused `chmod` is not an error there (Android only), and Android's scoped storage keeps other apps out. |
| Back | Closes the open dialog, then returns to Devices; on Devices it closes the app, which locks it. A dialog that needs an answer (pairing confirmation) ignores Back. |
| Network | A Wi-Fi multicast lock is held while the service runs, so discovery announcements arrive. |
| Permissions | Internet, network and Wi-Fi state, Wi-Fi multicast, and, from the scanner plugin, camera (asked at first scan) and vibration. No storage permission: saving into Download needs none, and files to send come through the system picker. `capabilities/mobile.json` grants the web view the scanner commands and the back-button listener, on Android and iOS only. |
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
* Long transfers, the app in the background, Android stopping the app during a transfer, and resuming afterwards on the phone.
* iOS: see the separate [iOS Simulator test record](ios-simulator.md).
