# Stage 7 test record: desktop app (first version)

| | |
|---|---|
| Date | 2026-12-10 |
| Stage | 7 (desktop app), first version: Tauri 2 + React, on the `qs-core` service |
| Status | **Internal tests only.** Not audited; the build is not code-signed. |

## 1. Scope

| Item | Contents |
|---|---|
| `apps/desktop/src-tauri` | A thin Tauri 2 shell around `qs-core`. Twenty commands; one event channel (`qs://event`) carrying `CoreEvent`; the dialog plugin (file and folder pickers) and the opener plugin (reveal a received file only). Its own Cargo workspace, so the main workspace's CI needs no WebKit. |
| `apps/desktop/src` | React 19 + TypeScript UI. No UI framework: six runtime npm packages (React, React DOM and its scheduler, the Tauri API and two plugin packages). `npm audit` reports 0 known vulnerabilities, build tools included. Screens: set up, unlock, Devices (add, confirm fingerprints, set address, connect, remove), Send (pick or drop files and folders, note), Transfers (decide, progress, cancel, saved files with SHA-384), Activity (security filter), This device (fingerprint, reachable addresses, discovery, lock). |
| Hardening | **Command allow-list:** the commands are declared in `build.rs`, so each needs a permission. `capabilities/default.json` grants exactly that set, plus event listen/unlisten, `dialog:allow-open` and `opener:allow-reveal-item-in-dir`, to the `main` window only. **CSP:** `default-src 'self'; script-src 'self'; style-src 'self'; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, with `freezePrototype` on and no global Tauri object. **Keys:** none ever cross IPC; passphrases go in (wrapped in `Zeroizing` on arrival) and only public data comes out. **Startup:** the cryptographic self-test runs before the window opens. **Shutdown:** quitting closes sessions in an orderly way. **macOS:** `NSLocalNetworkUsageDescription` is declared, so macOS asks for Local Network access. |

## 2. Environment

macOS 27.2.1 (Apple silicon), Rust 1.100.1, Node 26.7, Tauri 2.13.0 (crate) / `@tauri-apps/cli` 2.13.0, tauri-plugin-dialog 2.9.0, tauri-plugin-opener 2.7.3, React 19.3.1, Vite 8.4.2, TypeScript 5.9.3.

## 3. Results

| Check | Result |
|---|---|
| `cargo clippy --all-targets` (desktop crate, `-D warnings`) | Clean |
| `tsc --noEmit` (strict, `noUncheckedIndexedAccess`) and `vite build` | Clean |
| `tests/ipc.rs`: the web view's path into the app (below) | Pass |
| UI walk-through with fake data (below) | Every screen renders in light and dark mode; no console errors |
| Production bundle under the production CSP (below) | Boots; no CSP violations |
| `npx tauri build` (release, LTO) | `QuantumShield.app` (11.7 MiB) and `QuantumShield_0.1.0_aarch64.dmg` (5.2 MiB); `hdiutil verify` valid. Ad-hoc signature only (not code-signed). |
| Launch of the built app | Started, opened its window, kept running, and quit cleanly on request. It wrote nothing until an identity is created. |
| Workspace (`cargo test --workspace`) after the change | 214 passed, 0 failed |

### 3.1 IPC test (`apps/desktop/src-tauri/tests/ipc.rs`)

Tauri's mock runtime with the app's **real** `tauri.conf.json`, capabilities and command manifest, and a real `qs-core` service in a temporary folder. Requests are sent as JSON exactly as the JavaScript side sends them (camelCase arguments). Covered:
- status before and after creating an identity;
- the passphrase strength check, and a weak passphrase refused by `create`;
- an identity created, with an 8-group fingerprint;
- invite, then cancel;
- peers, transfers and log;
- unknown pairing IDs, a bad address, unknown transfers, a garbage invitation and an empty send, each answered with an error, not a panic;
- lock, a wrong passphrase refused, and unlock to the same device ID.

**A window without the capability gets nothing:** `status`, `me`, `invite` and `unlock` are all refused for a second window. A command that does not exist is refused.

### 3.2 UI walk-through (`apps/desktop/mock.html`, development only)

The real React UI ran in a browser with Tauri's IPC mocks and fake data: two devices, four transfers (awaiting a decision, running, completed, failed), and log lines at info, warning and security level. The window size matched the app's (1120×760). Checked:
- set-up form with the live strength hint and the profile choice;
- the device list with status dots, and the transfer list with a pending offer, a running transfer with progress bar, a completed one and a failed one;
- the send screen and the Activity log;
- This device, with fingerprint and reachable addresses;
- the invitation dialog with copy and countdown;
- the pairing confirmation, where **Pair stays disabled until the comparison box is ticked**.

`mock.html` and `src/dev/` are not part of the production bundle: Vite's only build entry is `index.html`.

### 3.3 CSP

`dist/` was served with the production CSP header (`connect-src` adjusted to the test server's origin) and opened in a browser. The bundle loaded, React rendered, and the stylesheet applied, with no CSP violation reported. It stopped at the expected "no IPC bridge" message, since there was no Tauri there. The production `index.html` has no inline script or style.

## 4. Not covered

* **The built app's window was not inspected by eye.** The screen was not available during the run. The same production bundle was checked in a browser (§3.3), and the app was checked through the IPC test (§3.1).
* **Two real computers using the GUI.** The app wraps the same `qs-core` service whose pairing, transfers, refusal of revoked devices and rediscovery are tested end to end (Stage 4 record). The GUI itself was checked with fake data and through the IPC test, not by pairing two machines.
* **Windows and Linux builds** of the desktop app: not built or run.
* **macOS Local Network permission with an unsigned build:** the prompt and its behaviour after a rebuild (the permission is tied to the code signature) have not been observed.
* **Accessibility** beyond labels, focus outlines and keyboard-reachable controls: no screen-reader pass.
