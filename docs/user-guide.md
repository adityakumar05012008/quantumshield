# QuantumShield: Installation and User Guide

| | |
|---|---|
| Document | Installation guide and user guide (required documents, QS-DOC-04 §6) |
| Date | 2026-12-22 |
| Applies to | Version 0.1 (development): the desktop app, the Android and iOS apps (in development) and the `qs` command-line client |

> **Before you rely on it.** QuantumShield 0.1 has not been audited, and its builds are not code-signed. Read [Known limitations](known-limitations.md) first. Devices on different networks find each other through free public relay servers, which the project does not run and nobody promises to keep running (section 6.1). Those servers see your devices' internet addresses, never your files.

## 1. Install

There are no signed release downloads yet. Build from source, or use a build someone you trust made for you.

### 1.1 Prerequisites

| | macOS 11+ | Windows 10/11 | Linux |
|---|---|---|---|
| Rust | [rustup](https://rustup.rs); the repository pins 1.100.1 and rustup installs it on first build | same | same |
| Node.js | 20 or later, for the desktop app only | same | same |
| System | Xcode Command Line Tools (`xcode-select --install`) | Microsoft C++ Build Tools, WebView2 (preinstalled on Windows 11); the crypto library (aws-lc-rs) may also need CMake and NASM, see its build documentation | `libwebkit2gtk-4.1-dev`, `build-essential`, `libssl-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev` (Debian/Ubuntu names) |

Windows and Linux builds of the desktop app have not been tried yet (see Known limitations).

### 1.2 Build the desktop app

From the repository root:

```bash
cd apps/desktop && npm ci && npx tauri build
```

If macOS asks to let your terminal control Finder, that is the step that lays out the disk image window. Allow it, or build with `CI=true npx tauri build`, which skips that step.

The result is in `apps/desktop/src-tauri/target/release/bundle/`:
- macOS: `macos/QuantumShield.app` and `dmg/QuantumShield_0.1.0_*.dmg`;
- Windows: an `.msi` and an `.exe` installer;
- Linux: `.deb`, `.rpm` and `.AppImage`.

**macOS: opening an unsigned app.**
1. An app you built yourself opens normally. A copy that was downloaded or sent to you is refused the first time ("not opened" or "cannot be verified"): it is signed ad hoc, not with an Apple Developer ID, so Apple has not checked it. Open it only if you trust whoever built it:
   - Check that the dmg is the one they built. Ask them for its SHA-256, run `shasum -a 256 QuantumShield_0.1.0_universal.dmg` in Terminal, and compare the two.
   - Drag QuantumShield into Applications and open it once. macOS refuses; choose **Done**.
   - Go to System Settings → Privacy & Security. Under Security, choose **Open Anyway** next to the QuantumShield message, and enter your Mac's password. The button stays there for about an hour after the refusal.
   - From then on it opens normally, until you install a new copy.
2. When QuantumShield first looks for your devices, macOS asks to let it **find devices on your local network**. Choose **Allow**: without it, QuantumShield cannot reach your other computers.

**Windows: the simplest way.** Open the repository's **Releases** page on GitHub, download the file ending in `_x64-setup.exe` from the newest pre-release, and open it; then follow steps 4 and 5 below. No GitHub account is needed.

**Windows: a build from GitHub Actions.** The `windows installer` workflow also builds both Windows installers after each change to the app, and keeps them for 14 days (sign-in needed).
1. On GitHub, open the repository's **Actions** tab, choose **windows installer**, then the newest run with a green tick.
2. Under **Artifacts**, download **QuantumShield-windows-x64** and unzip it. It holds `QuantumShield_0.1.0_x64-setup.exe`, an `.msi`, and `SHA256SUMS.txt`.
3. Check the installer: in PowerShell, `Get-FileHash .\QuantumShield_0.1.0_x64-setup.exe` must match its line in `SHA256SUMS.txt`, ignoring upper and lower case.
4. Run the `.exe`. The installer is not signed, so Windows shows "Windows protected your PC": choose **More info → Run anyway**, only for a build you trust.
5. When Windows Firewall asks, allow QuantumShield on **Private networks**, or your other devices cannot reach this one.

On Windows, closing the window quits the app: other devices can reach this one only while it is open.

### 1.3 Build the Android app (development)

The Android app is the same app as the desktop one, with a phone layout. It needs Android 11 or later. There is no store release.

Prerequisites, in addition to 1.1: JDK 17, the Android SDK with build tools and NDK, and the Rust target (`rustup target add aarch64-linux-android`). Set `JAVA_HOME`, `ANDROID_HOME` and `NDK_HOME`. Then:

```bash
cd apps/desktop && npm ci && npx tauri android build --apk --target aarch64
```

The APK is under `apps/desktop/src-tauri/gen/android/app/build/outputs/apk/`. A release APK must be signed before Android installs it: put your own keystore's details in `src-tauri/gen/android/keystore.properties` (never commit it). A debug build (`--debug`) is signed with the SDK's debug key and is for testing only.

**Installing on a phone.** Copy the APK to the phone and open it. Android asks you to allow installing apps from the app you opened it with (Files, a browser); allow it for that install only, then turn it off again. Google Play Protect may warn that it does not know the app. Install only an APK you built yourself or got from someone you trust.

**A new phone** is a new device: nothing of the app moves along from the old one, so set it up and pair it again. Files you received are in the phone's Download folder.

### 1.4 Build the iOS app (development)

The iOS app is the same app with the phone layout. It needs iOS 15 or later, on an iPhone or iPad. There is no App Store or TestFlight release, and no signed build: so far it has been tried only in the iOS Simulator.

Prerequisites, in addition to 1.1, on a Mac: Xcode with the iOS platform, and the Rust targets (`rustup target add aarch64-apple-ios aarch64-apple-ios-sim`). The Xcode project is in the repository (`apps/desktop/src-tauri/gen/apple`); only regenerating it (`npx tauri ios init`) also needs XcodeGen and CocoaPods (`brew install xcodegen cocoapods`).

**In the Simulator** (no signing needed):

```bash
cd apps/desktop && npm ci && npx tauri ios build --debug --target aarch64-sim
```

The app is `apps/desktop/src-tauri/gen/apple/build/arm64-sim/QuantumShield.app`. Install it with `xcrun simctl install booted <path to the app>`, or drag it onto the Simulator window. `scripts/ios-sim-test.sh` runs the engine's tests inside the Simulator.

**On your own iPhone or iPad.** iOS installs only apps signed by an Apple Developer team. A free Apple ID gives you a Personal Team, which is enough for your own devices; the paid Apple Developer Program is needed only for TestFlight, the App Store, or apps that keep working for more than 7 days. This has not been tried on a real device yet.

Once:

1. Sign in to Xcode with your Apple ID: Xcode → Settings → Accounts → **+** → Apple Account.
2. Connect the iPhone or iPad to the Mac by cable, unlock it, and tap **Trust**.
3. On the device, turn on **Developer Mode** (Settings → Privacy & Security → Developer Mode; it is listed once the device has been connected to the Mac) and let it restart.

Then, from the repository:

```bash
scripts/ios-device-install.sh
```

It finds the connected device and the team signed in to Xcode, builds the app (release) signed by that team, installs it and starts it. With more than one device or team, name the device as an argument or set `APPLE_DEVELOPMENT_TEAM` to the team ID; the script lists them. Run it from Terminal rather than building in Xcode's window: the build runs `npm` and `cargo`, which Xcode usually cannot find on its own.

The first time, iOS will not open the app until you trust your certificate on the device: Settings → General → VPN & Device Management → your Apple ID → **Trust**. With a Personal Team, the app stops opening after 7 days; run the script again to reinstall it. Installing over the app keeps its data (identity, paired devices, received files).

Finding other devices over Wi-Fi needs Apple's multicast networking entitlement, which Apple grants only to paid developer accounts, on request. Without it, devices are not found automatically: on a device's card, use **Set address…** with the address shown under the other device's **This device → Reachable at** (§6).

When QuantumShield first looks for your devices, iOS asks to let it **find devices on your local network**. Choose **Allow**. If you declined, turn on QuantumShield in Settings → Privacy & Security → Local Network.

### 1.5 Build the command-line client

```bash
cargo build --release --bin qs
```

The binary is `target/release/qs`. See the README for commands, or run `qs help`.

## 2. First start

1. **Name this device.** Other devices see this name when you pair.
2. **Choose a passphrase.**
   - Four or more random words work well. The app refuses passphrases that are easy to guess.
   - It encrypts this device's keys (Argon2id, then AES-256-GCM).
   - **There is no recovery.** If you forget it, create a new identity and pair your devices again.
3. **Choose a security profile.**
   - **Standard** suits almost everyone: hybrid ML-KEM-768 + X25519, ML-DSA-65 signatures.
   - **High** uses ML-KEM-1024 and ML-DSA-87, post-quantum only. It pairs only with devices that also chose High. It cannot be changed later.

Creating the keys takes a few seconds. After that, the app asks for the passphrase at each start.

**On macOS, closing the window does not quit.** While the app is unlocked, closing its window leaves it running behind a shield icon in the menu bar, so your devices can still reach this one. The icon's menu shows how many devices are connected and how many offers or pairing requests wait for you; that number also appears next to the icon. An incoming offer or pairing request brings the window back. The menu has **Open QuantumShield**, **Lock** and **Quit QuantumShield**, and clicking the Dock icon also reopens the window. When the app is locked, closing the window quits it. On Windows and Linux, closing the window quits the app.

**The app locks itself after 30 minutes without use.** Use means working in its window; a transfer that is running holds the lock off, and time the computer spends asleep counts. Choose another time, or **Never**, under **This device → Lock automatically**. While the app is locked your devices cannot reach this one and offers cannot arrive, so if you rely on receiving files while you are away, choose a longer time. Each automatic lock is recorded in the security log. Files you sent that still wait for their device do not hold the lock off, unless you choose so (section 4.1).

## 3. Pair two devices

Both devices need QuantumShield, open and unlocked. They can be on the same network or on different ones: if both are connected to the internet, an invitation works anywhere (section 6.1).

1. On device A: **Devices → Add a device → Invite from this device.** A one-time invitation appears as a QR code, and as text (`QS1INV:…`) under **Show the invitation as text**. It is valid for 10 minutes.
2. **If device B is a phone:** on the phone, choose **Devices → Add a device → Scan an invitation**, and point the camera at A's QR code. The first time, allow QuantumShield to use the camera. It connects as soon as it reads the code.
3. **Otherwise:** get the text to device B in a way you trust: a note to yourself, a message to your own account, or typing it in. On device B, choose **Devices → Add a device → Enter an invitation** (**Paste an invitation** on a phone), paste the text, and choose **Connect**.

   Either way, **treat the invitation as secret**: anyone who sees the code or the text while it is valid can try to pair with A. Do not show it where others can see or photograph it. They would still need your approval after comparing fingerprints.
4. Both devices now show **Confirm the other device**, with both fingerprints. **Compare the fingerprints on the two screens**: side by side, or read them aloud. Each device must show the other's own fingerprint (under This device). If anything differs, choose **Decline**.
5. Tick the box and choose **Pair** on both devices.

The CLI equivalent: `qs invite` on A, `qs join --invite 'QS1INV:…'` on B. It shows the same fingerprints and asks the same question.

### 3.1 Without an invitation (pair by address)

Use this only when you cannot get the invitation text from one device to the other. Both devices must be on the same network (or both on a VPN). Nothing secret is exchanged, so **comparing the fingerprints is the only protection**: another device on the same network could answer in place of yours, and only the fingerprints would show it.

1. On device A: **Devices → Add a device → No way to pass an invitation? → Let a device find this one.** A shows its address (for example `192.168.1.20`) for 10 minutes.
2. On device B: **Devices → Add a device → No way to pass an invitation? → Enter the other device's address**, type A's address, and choose **Connect**.
3. Both devices show **Confirm the other device**. Compare **every group of digits** of both fingerprints, not just the first and last. If any group differs, choose **Decline**.
4. Tick the box and choose **Pair** on both devices.

A's window closes after one device pairs, after 10 minutes, or after 3 attempts that do not pair. The CLI equivalent: `qs invite --by-address` on A, `qs join --address 192.168.1.20` on B.

## 4. Send and receive files

* **Send.** Choose **Send** or a device's **Send files**. Tick one or more devices, then add files and folders (or drop them on the window), add a note if you like, and choose **Send**. On a phone, **Add files…** opens the system file picker; folders cannot be sent from a phone yet.
  - Sending to several devices hashes the files once, then gives each device a transfer of its own, signed for it alone. Each device accepts or declines on its own.
  - QuantumShield first hashes every file and signs a list of them.
  - If the other device is off, locked or out of reach, send anyway: the files go out by themselves once both devices are on and unlocked (section 4.1).
* **Receive.** An incoming offer appears under **Transfers → Needs your decision**, with the sender, file names, size and note. Choose **Accept** (saves to `Downloads/QuantumShield`; on Android, `Download/QuantumShield`, which the Files app shows; on iOS, the Files app's On My iPhone › QuantumShield), **Accept to folder…** (computers only), or **Decline**. Nothing is saved without your approval, unless you chose to save what a device sends without being asked (section 4.1).
  - If the offer includes apps, installers, scripts or other files that can run programs when opened, it says so and names them. Accept only if you expected them from that device: a paired device can still send something harmful if it has been taken over. Received files are never made executable, and macOS asks before opening anything downloaded.
* **Verification.**
  - Every chunk is authenticated as it arrives, and every file is checked against the sender's signed hash before it appears under its real name.
  - Partial data is kept in a hidden `.qs-partial` folder until then.
  - A transfer that fails verification is stopped and its partial data removed.
* **Interruptions.** If the connection drops, the transfer resumes when the devices reconnect. It also resumes after either app quits, locks or crashes: once both are running again, the sender offers it again and the receiver asks only for what it is missing, without a second prompt. Data received before the restart is checked again first. Transfers expire 7 days after they were sent. A transfer cannot resume if the files being sent were moved, changed or deleted, or the folder it was saving to is gone; the transfer list then says why.

### 4.1 Sending to a device that is off

You can send at any time. No server keeps your files: they wait on the device that sends them, and arrive once both devices are on, unlocked and on the same network or connected to the internet. Waiting survives quitting and restarting the app, and ends after 7 days. On a computer, leave the files where they are until then.

Three settings let that happen while nobody is at either device. All are off until you turn them on.

1. **On the device that receives: Devices → the sender's card → Save files from this device without asking.** Its files then go straight into the QuantumShield folder and show up under **Transfers**.
   - You are still asked about apps, installers, scripts and other files that can run programs, and when less than 2 GB would be left free.
   - Turn it on only for a device you control. If that device is ever hacked or stolen, it can put files on this one until you remove it.
   - Files arrive over whatever network the device is on. On a phone that includes mobile data.
2. **On the device that sends: This device → Lock automatically → Stay unlocked while files you sent wait for their device.** Otherwise the app locks itself after its usual time, and the files wait until you unlock it. The keys stay in memory for as long as it waits, at most 7 days, so use this only on a device nobody else can get to.
3. **On an Android phone: This device → When you leave the app → Stay reachable.** The app then keeps running, unlocked, when you use other apps, swipe it away or turn off the screen.
   - A small notification shows as long as your devices can reach the phone. **Lock** on it stops that. Other notifications say when files arrive or something needs your answer; they name the device, never the files.
   - Below the switch, the app lists what would still get in the way: that it locks itself after 30 minutes without use (choose **Never lock automatically** to rely on it), notifications that are off, and Android's battery saving (set the app's battery use to **Unrestricted**).
   - It costs battery: the phone keeps a connection to each of your paired devices that is on. How much has not been measured. The keys stay in memory the whole time. Use it on a phone with a screen lock.
   - After the phone restarts, or if Android stopped the app, open and unlock it once. If Android stopped it, a notification says so.

| The other device | When the files arrive |
|---|---|
| On and unlocked, within reach | At once |
| A computer that was off, asleep or locked | Within about a minute after the app is unlocked there |
| An Android phone with **Stay reachable** on, app closed or screen off | On the same network, within about a minute. On another network, at once while the phone keeps its connection. If Android has put it to sleep, when it next wakes by itself: after up to about half an hour, or when it joins a network or you open the app |
| An Android phone without it, or any iPhone or iPad | Within about a minute after the app is opened and unlocked there. iOS does not let apps like this one run in the background |

These times come from how often the app tries (once a minute at most) and from tests on the Android emulator; a real phone that sleeps for hours has not been tested yet.

## 5. Rename or remove a device

**Devices → Rename…** gives a paired device a name of your own, for example to tell two "MacBook"s apart.
- The name stays on this device, in its encrypted trust store. The other device is not told, and its fingerprint does not change.
- The card still shows the name the device gave itself. Clear the field to go back to it.
- From the command line: `qs rename PEER Upstairs MacBook`, or `qs rename PEER` to clear it.

**Devices → Remove…** revokes a paired device: this device refuses it from then on, permanently.
- Choose "lost or stolen" or "compromised" when that is the reason.
- Remove it on your other devices too. Revocation is per device.

## 6. When devices cannot find each other

1. Check that the app is open and unlocked on both, and that both are on the same network or connected to the internet.
2. On macOS, check System Settings → Privacy & Security → **Local Network**, and allow QuantumShield. On iOS, the same switch is in Settings → Privacy & Security → **Local Network**.
3. Allow QuantumShield through any firewall: UDP 47801 (connections) and UDP 47802 (discovery).
4. Some networks block discovery: guest Wi-Fi, "client isolation", some mesh systems. Use **Set address…** on the device card. Enter the other computer's address shown under its **This device → Reachable at**, for example `192.168.1.20:47801`.
5. Over a VPN (for example WireGuard), use **Set address…** with the other device's VPN address. It is remembered, also after a restart.
6. On different networks (home and work, or mobile data): see section 6.1. Points 2 to 5 are about devices on one network.

**Activity** lists connection attempts, refusals and verification results, and **Security events only** filters them. What you did not do yourself, such as a refused connection or pairing request, a failed handshake, or a security log changed on disk, appears at once as a red alert. Security events are also kept on disk in the security log, so they are still listed after a restart. The **Security log** box at the top checks that the log on disk has not been changed; if it has, it says what was changed.

### 6.1 Devices on other networks

**There is nothing to set up.** Paired devices find each other wherever they are: at home, at work, on mobile data. Pairing works from anywhere, too (section 3). Both devices need a connection to the internet, QuantumShield from 2026-12-22 or later (install it over the old version: your identity and your paired devices stay), and the app open and unlocked.

**This device → Devices on other networks** shows how it stands:

| It says | Meaning |
|---|---|
| "On. Your paired devices can find this one from any network." | All is well |
| "Connecting…" | Give it a few seconds |
| "No relay server answers." | Check this device's internet connection. Some company and school networks block it; try mobile data |

The card of a connected device says how its connection runs:

| It says | Meaning |
|---|---|
| "Direct" | Straight from one device to the other, as fast as the two networks allow |
| "Through a public relay, which is slow" | The two networks allow no direct path, as is common between two mobile networks or behind strict company firewalls. A relay server passes the encrypted packets on, at about 1 Mbit/s: a photo takes about half a minute, 100 MB about a quarter of an hour, 1 GB more than two hours. For large files, put one of the devices on another network, for example on Wi-Fi |

What to know:

* **Who runs the relay servers.** They are public and free, and run by n0, who make the iroh network library that QuantumShield uses for this. They introduce your devices to each other, and carry their connection where no direct path works. They are meant for development and hobby use, and nobody promises that they work. If they are down, devices on one network still find each other, and sections 6.2 and 6.3 still work.
* **What they see:** your devices' internet addresses, when they are online, which connections belong together, and how much is sent. **They cannot read your files or messages,** change them unnoticed, or pass as one of your devices.
* **When they are used:** from the moment a device is paired or an invitation is open. To do without them, turn off **Connect to my paired devices on any network, over the internet** (CLI: `qs internet --off`), or use strict mode (section 6.2).
* **How many devices:** connections are kept to 8 paired devices at a time, those you used last.
* **What was tested:** pairing and files in both directions between machines on different networks ([test record](test-reports/lines.md)). Not every network behaves like those.

### 6.2 With a coordination node of your own

You do not need this. It is for those who would rather not rely on public relay servers, or want a faster relay. A coordination node is a small server that passes sealed messages between your paired devices, so that they learn where to connect when they are on different networks. Files still go straight from one device to the other. Someone you trust runs it: you, on a computer or server with a public address ([Running a coordination node](node-guide.md)), or a friend.

1. Pair the devices first (section 3). The node takes no part in pairing.
2. Get the node's address from whoever runs it. It looks like `qsnode://node.example.org:47810/` followed by 96 letters and digits.
3. On **each** device: **This device → Devices on other networks → Use a coordination node of your own**, paste the address and choose **Join**. It shows **Connected to the node** when it reaches it, and the address the node sees the device at. CLI: `qs node 'qsnode://…'` (then `qs node` shows it, `qs node --off` and `--on` switch it, `qs node --remove` removes it).
4. That is all: your paired devices on that node now show as online wherever they are, and sending works as usual.

What to know:

* **The node cannot read your files or messages, or pass as one of your devices.** It does see your devices' internet addresses, when they are online, and roughly how often they talk. Use a node run by someone you trust with that.
* **When no direct path works**, for example when both networks give each connection a different port (common on mobile networks), the devices connect **through the node's relay**. The device list then says "Through the node's relay (still end-to-end encrypted)". This relay goes before the public ones. The node copies the encrypted packets and cannot read them; it does see how much is sent and when. A relayed connection may be slower.
* **Strict mode** (This device → Devices on other networks → "Strict mode: direct connections only"; CLI: `qs node --relay off`) keeps every session off every relay, and contacts no public relay server (section 6.1) either. Devices that cannot reach each other directly then do not connect: transfers wait, and the device list says why.
* **To use only your node,** and no public relay server, turn off **Connect to my paired devices on any network, over the internet**.
* **Networks that block UDP** cannot reach a node, which uses UDP only. The public relays are also reached the way web pages are.
* **The node and the devices must be up to date together:** devices of this version need a node of this version.
* **While a node is on**, this device accepts connections to its own port from the internet only from your devices on the same node. Devices on your own network, on a VPN such as Tailscale, or as in section 6.1 connect as before.
* **Turn off** keeps the address; **Remove node** forgets it.

### 6.3 With Tailscale

You do not need this either. If you use Tailscale anyway, or section 6.1 does not work between your networks, QuantumShield works over it. [Tailscale](https://tailscale.com) is a separate service, free for personal use, that joins your own devices into one private network (a "tailnet") wherever each one is: home Wi-Fi, work, mobile data. Your files still travel end to end encrypted by QuantumShield, inside Tailscale's own encryption.

1. Install Tailscale on each device (from tailscale.com/download, the App Store or Google Play) and sign in to **the same Tailscale account** on each. Leave it connected.
2. Open QuantumShield. **This device → Reachable at** now also lists the device's Tailscale address, which starts with `100.`.
3. Pair as usual (section 3). With Tailscale on both, the devices need not be on the same network: get the invitation text to the other device in a way you trust and paste it there, and it connects over Tailscale. Or pair by address (section 3.1) with the `100.` address.

   Paired before you installed Tailscale? Once, on one of the devices, choose **Set address…** on the other device's card and enter that device's `100.` address.
4. That is all. Paired devices on the same tailnet show as online wherever they are, and sending works as usual. Each device remembers where the others were, also after a restart.

What to know:

* **Tailscale is a third party.** Its coordination service learns which of your devices are online and which talk to each other, and when. When no direct path works, its relays carry the traffic, still encrypted. It cannot read your files, pair a device of its own with yours, or pass as one of your devices: that needs QuantumShield's keys and the fingerprint comparison.
* **Speed** depends on the path Tailscale finds: directly between the devices, or through its relays, which can be slower. The Tailscale app shows which.
* **Networks that block UDP:** Tailscale can still get through over its relays, where a coordination node cannot.
* **Android** allows one VPN at a time, and Tailscale is one. On iOS and Android, keep Tailscale connected.
* **Windows:** if other devices cannot reach this one over Tailscale, check that QuantumShield is allowed through Windows Firewall (Windows Security → Firewall & network protection → Allow an app through firewall).
* **Strict mode** (section 6.2) is about the relays that QuantumShield uses itself. Tailscale chooses its own paths.
* **Not yet tested** between two real devices on different networks.

## 7. Where things are

| | macOS | Windows | Linux | Android | iOS |
|---|---|---|---|---|---|
| Identity, keys, paired devices | `~/Library/Application Support/app.quantumshield.desktop/` | `%APPDATA%\app.quantumshield.desktop\` | `~/.local/share/app.quantumshield.desktop/` | the app's private storage (other apps and the Files app cannot open it) | the app's `Library/Application Support` (the Files app does not show it) |
| Received files (default) | `~/Downloads/QuantumShield/` | `Downloads\QuantumShield\` | `~/Downloads/QuantumShield/` | `Download/QuantumShield` (Files app → Downloads) | the app's Documents (Files app → On My iPhone › QuantumShield) |

* The key files are encrypted under your passphrase. The trust store (paired devices) is encrypted and authenticated with a storage key, which is itself kept encrypted under your passphrase.
* The transfer history (`history.db`) is encrypted the same way. It holds the last 500 finished transfers: device names, file names, sizes, notes, where received files were saved and their SHA-384 hashes. **Transfers → Clear history…** empties it.
* Unfinished transfers (`pending.db`) are encrypted the same way, with their own key. They include the keys of those transfers, the paths of the files being sent, and which parts have arrived. Partly received files stay in a hidden `.qs-partial` folder inside the destination folder until they finish.
* The network settings (`network.db`) are encrypted the same way: whether devices on other networks are looked for over the internet, the coordination node, if you set one, strict mode, and the addresses where your paired devices were last seen (at most 8 each), so that they can be found again after a restart.
* The security log (`security.log`, `security.log.1` and `security.head`) is encrypted the same way, and each entry is chained to the one before it with a MAC. It holds pairings, refusals, revocations and failed checks, with device names and network addresses, never keys. It keeps about the last 2 MiB of entries.
* Nothing else is stored. The rest of the activity log stays in memory only.
* To remove QuantumShield completely, delete the app and the identity folder. Deleting the identity is permanent: you would pair again with a new one.

## 8. Good practice

* Compare fingerprints every time you pair. It is the step that stops an attacker who can intercept the connection.
* On a phone, **Back** closes what is open, then returns to Devices; Back on Devices closes the app, which locks it. On Android with **Stay reachable** on (section 4.1), the app keeps running unlocked instead: to lock it, choose **Lock** in its notification or under This device.
* Keep the passphrase strong and unique. Lock the app (This device → Lock, or Lock in the menu-bar icon's menu) or quit it when you step away. On macOS, closing the window is not enough: the app keeps running with its keys unlocked until it locks itself (30 minutes without use by default). Locking stops the service, closes connections and releases the unlocked keys; the passphrase is needed again.
* Keep your operating system updated. QuantumShield cannot protect files from malware on the computer itself.
