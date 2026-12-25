# QuantumShield: Known Limitations

| | |
|---|---|
| Document | Known limitations (required document, QS-DOC-04 §6) |
| Date | 2026-12-25 |
| Applies to | Version 0.1 (development): `qs` CLI, the desktop app, and the Android and iOS apps (in development) |

This list is meant to be complete and plain. If something is not here and you think it should be, it is a documentation bug.

## 1. Assurance

* **Not audited.** No external cryptographic or security review has taken place (QS-DOC-04 Stage 8).
  - All evidence so far is internal: known-answer, differential, property, adversarial and end-to-end tests, fuzzing, and a symbolic Tamarin model of the handshake.
  - Internal testing is not an audit.
* **The formal model is symbolic.**
  - Tamarin verifies agreement and hybrid key secrecy for QSH session mode, invitation pairing and pairing by address, under perfect-cryptography assumptions.
  - It says nothing about implementation bugs, side channels or computational security.
  - Rekeying, transfers and the network layer are not modelled.
* **Not "quantum-proof".** The design uses NIST's post-quantum standards (ML-KEM, ML-DSA) in hybrid with X25519, so an attacker must break both. That is the claim, and the only one.
  - A large quantum computer would break X25519, so against one the protection rests on ML-KEM and ML-DSA alone, and both rest on module lattices. The quantum algorithms published for such lattices in November 2026 do not reach the sizes used here (QS-VR-032). There is no suite without lattices yet.
* **Unsigned builds.**
  - Release binaries are not signed with a developer certificate or notarized (QS-DOC-04 Stage 9 needs Apple and Windows signing certificates). macOS builds are signed ad hoc, which keeps the bundle intact and lets **Open Anyway** work, but proves nothing about who built it.
  - macOS Gatekeeper and Windows SmartScreen will warn. Verify what you run, for example by building from source.

## 2. Connectivity

* **Devices on different networks depend on relay servers that are not ours.** Since 2026-12-22 paired devices find each other over the internet by themselves (user guide §6.1, QS-DOC-05 §12), through four public relays run by n0, the makers of the iroh library.
  - n0 describes these relays as meant for "development and hobby use only". Nobody promises that they work, stay free or stay open. Without them, devices on different networks need a node or Tailscale (below), or a new version of the app with other relays.
  - **They see metadata:** the devices' internet addresses, when they are online, which connections belong together, and how much is sent. Not contents, names or device IDs (QS-VR-030). They are contacted as soon as a device is paired or an invitation is open, unless the user turns this off.
  - **Where the two networks allow no direct path, it is slow:** about 1 Mbit/s was measured through the public relays, so 1 GB takes more than two hours. That is common between two mobile networks and behind strict firewalls. A session moves to a direct path by itself if one becomes possible.
  - Both devices must be running and unlocked. Connections are kept to at most 8 paired devices at a time, those dealt with last or with something to send.
  - The clocks of the two devices may differ by at most 5 minutes; the activity log says so if they do.
  - Both devices need a version from 2026-12-22 or later. A coming version 2.0 of iroh changes its protocol: from then on, both devices will have to be updated together.
  - iroh and what it brings (266 more packages in the workspace's lockfile and 131 in the desktop app's, which also list those for other systems and for tests) process packets from the internet before anyone is authenticated. None of it has been reviewed for this project (QS-VR-010, QS-VR-031).
  - What was tested on real networks, and how, is in the [test record](test-reports/lines.md). Not tested: mobile data, carrier-grade NAT, networks that block UDP, two phones, and use over days.
* **A coordination node and Tailscale are optional, and neither has been tested between real networks.**
  - **Tailscale** (user guide §6.3) needs no server of your own: each device lists its Tailscale address, invitations carry it, beacons go to paired devices' Tailscale addresses, and known addresses are kept across restarts (QS-DOC-05 §3.6, §5). This was tested on one computer, over loopback, without Tailscale itself. Tailscale is a third party: its coordination service sees which devices talk and when (not what they send), and the devices depend on it being up. Tailscale must be installed and signed in to one account on every device. A tailnet with IPv6 turned off still works through **Set address…**, but its devices may not find each other by themselves on macOS, iOS and Android, where Tailscale's interface is recognized by its IPv6 address.
  - A coordination node (QS-DOC-05 §9, §11, [node guide](node-guide.md)) tells paired devices on different networks where to connect, checks how each device's NAT behaves, and relays their encrypted connection when no direct path works.
  - With a node, they try each other directly first, and use the node's relay when that fails (for example when both networks change the port for each destination, as mobile networks often do). A relayed connection is still encrypted end to end, but may be slower, and it counts against the node's limits.
  - **Networks that block UDP** cannot reach a node, which speaks QUIC over UDP only.
  - The NAT check and the relay were tested on one computer, over loopback, with simulated NATs (QS-DOC-05 §8). They have not been run on a public server, between real networks, behind carrier-grade NAT or on a phone hotspot. How often connections succeed on real networks is unmeasured.
  - A session through a node's relay stays there until it ends; it does not switch to a direct path that starts working later.
  - The relay protocol is the project's own framing over QUIC (ADR-0005) and has not been reviewed independently.
  - **Strict mode** (direct paths only) keeps sessions off every relay, the public ones included. Then devices that cannot reach each other directly do not connect; transfers wait and the device list says why.
  - Someone has to run the node on a machine with a public address. The node sees devices' addresses and when they are online (QS-DOC-05 §9.6), and, for relayed sessions, how much they send and when (§11.3). Anyone who knows the node's address can use its relay within its limits, unless it runs with `--no-relay` (QS-VR-026).
  - Devices of this version need a node of this version (node protocol version 2).
  - While a node is in use, connections from internet addresses to the app's main port are accepted only from devices that announced themselves through it (F9).
  - The node address is entered on each device; invitations do not carry it yet.
* **IPv6 is new, and tested on one computer only.** Devices connect over IPv6 or IPv4, whichever answers first, and the device list shows which, with the round-trip time. This was tested over loopback on one computer: not yet between two computers, or on a real IPv6 network.
  - On an IPv6-only network (one with NAT64), IPv4 addresses cannot be reached: QuantumShield does not translate them. Devices on the same such network should still reach each other over IPv6; that is untested.
  - A session survives the device that opened it moving to another address, but not the other device moving, unless it runs over the internet (a line, QS-DOC-05 §12). Moving between Wi-Fi and wired during a transfer has not been tried. If the session breaks, the transfer carries on when the devices reconnect.
* **LAN discovery uses multicast.**
  - Some Wi-Fi networks (guest networks, "client isolation", some mesh systems) block multicast or traffic between devices. Then devices are not found automatically.
  - In that case, give the other device's address by hand: the CLI's `--connect` and `address`, or the desktop app's "Set address".
* **macOS Local Network permission.**
  - On macOS 15 and later, the app must be allowed to use the local network (System Settings → Privacy & Security → Local Network).
  - Without it, discovery and direct connections to other computers fail. Connections on the same machine still work.
* **Floods can still make connections fail.** Incoming connections are limited per address and in total before any handshake, and an address must first prove it can receive replies. So one sender cannot use up the CPU, and forged addresses cannot take another device's place. Many senders, or a flood that fills your network link, can still stop devices connecting until it ends. A peer-to-peer app cannot prevent that by itself.
  - Floods of discovery beacons and connections were tested over loopback only, on one machine at a time ([load test record](test-reports/load-tests.md)). Nothing has been tested over a real network, with many machines, or by outside testers.
  - On Linux, the memory the system reports for the app grew to about 230 MiB during 15 minutes of floods and was not given back afterwards. The app's own data went back down; the allocator keeps freed memory for reuse.
* **Firewalls.** The app listens on UDP port 47801 (QUIC) and 47802 (presence). A host firewall may need to allow them. On Windows, the system asks the first time.
* **Pairing needs both devices at once.** An invitation is valid for 10 minutes, single use, and closes after 3 failed attempts.
* **Pairing by address relies on you.** Without an invitation nothing secret is exchanged, so the fingerprint comparison is the only protection against another device on the network answering in place of yours. Pairing by address works on a local network only; the short lookup code of the design is not built.
* **The model of pairing by address assumes you compared.** Tamarin verifies pairing by address only on the assumption that both people really compared every group of the fingerprint. With that comparison left out, it finds an attack on both devices (`formal/README.md`).

## 3. Transfers

* **Files for a device that is off wait on the sending device.** No server holds them, so they arrive only when both devices are on, unlocked and able to reach each other at the same moment. If you send from a laptop and close it, the other device gets nothing until the laptop is on again. The three settings that make this work unattended are in the user guide (§4.1), all off by default.
* **Saving without asking trusts the other device.** For a device where you turned it on, everything it sends is saved until you turn it off or remove the device; only files that can run programs, by name, are still asked about, and offers that would leave less than 2 GB free. A device that was taken over can use this to put files on yours. The app does not check which network it is on: on a phone the files may arrive over mobile data.
* **Resuming after a restart has limits.** Unfinished transfers continue after either app restarts, until they expire (7 days after they were sent). They do not resume if the files being sent were moved, changed or deleted, or if the folder they were saving to is gone; the transfer list says why. An offer still waiting for your decision is not kept: the sender offers it again when the devices reconnect. Progress is saved every 10 seconds and on quit, so after a crash the last few seconds of data are sent again.
* **Most of the activity log is not kept.** Security events are kept in the security log on disk and listed again after a restart; other entries (connections, progress) live in memory and are gone after a restart. The transfer history is kept, encrypted, and holds the last 500 finished transfers (with up to 200 saved files listed per transfer).
* **Clearing history does not scrub the disk.** **Clear history…** replaces the encrypted file. Old copies of encrypted blocks may remain on the disk until overwritten; they cannot be read without this device's keys.
* **Large transfers.**
  - At most 100 000 entries per transfer.
  - Hashing happens before sending, so a very large selection takes a while to prepare.
  - Free space is checked when you accept and every 5 seconds while receiving. The check counts only this transfer: several large transfers accepted together can each pass alone and still not all fit. The one that runs out stops cleanly and its partial data is removed.
* **Symbolic links and special files are skipped**, and the sender is told which ones.
* **The app-and-script warning goes by name only.** An offer names its apps, installers and scripts from their extensions, not by looking inside them: a harmful file under an ordinary name is not flagged, and most flagged files are harmless. QuantumShield does not scan for malware.
* **Some file names cannot be sent.** Names containing characters that reorder how text displays (used to make an `.exe` look like a `.pdf`) are refused, both when sending and when receiving. Rename the file first. Letters of right-to-left scripts such as Arabic and Hebrew are fine.
* **File metadata.** Received files get their names and contents only. The sender's modification time is carried in the signed manifest but not applied. Permissions, owners, extended attributes and resource forks are not carried. On macOS, received files get the "downloaded from the internet" quarantine marking.

## 4. Identity and keys

* **Passphrase only on desktop.**
  - The key-wrapping key comes from your passphrase (Argon2id).
  - Storing it in the OS keychain (ADR-0003) is not offered yet, so you type the passphrase at each start.
* **No recovery.** If you forget the passphrase, the identity cannot be opened. Create a new one and pair your devices again. This is deliberate: there is no back door.
* **No backup or multi-device identity.** Each installation is its own device with its own keys. On Android nothing of the app goes into Google's backup or along to a new phone. Builds from before 2026-12-22 did not prevent that, and the iOS app does not yet (QS-VR-029).
* **Revocation is local.** Revoking a device stops your device from talking to it. The revoked device is not told, and devices that are paired with it but not with you are not affected.
* **Groups are not implemented** (QS-DOC-03 §12).
* **The security log shows tampering; it cannot prevent it.**
  - A changed, removed or reordered entry is detected, and so are entries cut from the end, up to the last few seconds before the app last saved the log.
  - Not detected: restoring all the log files together to an earlier copy, or changes made by malware running as you while the app is unlocked.
  - Failed passphrase attempts are not logged: the log can only be written once the keys are unlocked.
  - At most 30 events a minute are recorded one by one; the rest are counted in one entry.

## 5. Privacy

* **Metadata on the local network.**
  - Presence beacons reveal that a QuantumShield device is at an IP address, and roughly how many pairings it has (for each paired device, every 3 seconds, one beacon over IPv4 and one over IPv6 on each network interface).
  - Tags change every minute and do not identify the paired devices.
* **Addresses in invitations.** An invitation lists this device's addresses: private IPv4 addresses and, where the network has IPv6, an IPv6 address that may be reachable from the internet. Where the system uses temporary IPv6 addresses (RFC 8981), it is the current temporary one. Share an invitation only with the person you are pairing with.
* **Traffic analysis.** File sizes are padded only to the chunk size, and timing is not hidden. A relay that carries a session, a node's or a public one, sees its volume and timing.
* **The public relays learn about your devices** (section 2, QS-VR-030), unless you turn them off. Whoever watches the network sees that a device talks to them, and so that it runs something built with iroh.
* **The Android app reads QR codes with Google's code.** The reader (ML Kit) is closed source and runs inside the app. According to Google the pictures stay on the phone, but it is built to report its use, with device and app information ([Google's description](https://developers.google.com/ml-kit/android-data-disclosure)). Since 2026-12-22, when scanning first worked, the app leaves out the part that says where to send those reports, so they are dropped. Pasting the invitation instead of scanning it does not use the reader (QS-VR-028).
* **Compromised endpoints.** Malware on your computer can read your files before encryption and after decryption, and can capture your passphrase. No protocol can prevent that (QS-DOC-02 §7).

## 6. Desktop app

* **The passphrase passes through the web view.** You type it into the app's page, which hands it to the Rust side over IPC. The Rust side wipes its copy after use, but JavaScript strings cannot be wiped, so a copy may stay in the web view's memory until it is reused.
* **Running in the background keeps the keys unlocked (macOS).** Closing the window hides it and leaves the service running with its keys in memory, until you lock or quit from the menu-bar icon, or it locks itself after a time without use (30 minutes by default; a running transfer holds it off). Choosing **Never** keeps the keys unlocked for as long as the app runs.
* **Locking is a trade-off with receiving.** A locked device cannot be reached, so offers cannot arrive. The app does not lock when the screen locks; that needs operating-system hooks not built yet. A paired device that keeps a transfer running can keep the app from locking itself; one whose files you save without asking can start such a transfer by itself.
* **Staying unlocked for waiting files keeps the keys in memory longer.** With **Stay unlocked while files you sent wait for their device** on, the app does not lock itself until the files are delivered, cancelled or expire: up to 7 days if the other device stays away. Only files you sent count, not anything another device does.
* **Background mode is macOS-only.** On Windows and Linux, closing the window quits the app, and transfers and discovery stop until you open it again. A tray icon there needs more work: GNOME hides tray icons by default, the Linux tray library is loaded at run time and stops the app if it is missing, and launching the app a second time would start a second copy instead of showing the first.
* **No start at login.** After a restart, open the app and unlock it yourself; until then other devices cannot reach this one.
* **No automatic updates.** Install new versions yourself.
* **Computers show QR codes but cannot scan them.** Two computers pair by copying the invitation as text.
* **Core dumps are off on macOS and Linux only.** On Windows, a crash while unlocked could leave the keys in a crash dump if Windows Error Reporting has been set up to keep local dumps (QS-VR-009).
* **Keys are not locked in memory.** The operating system can write them to swap or a hibernation file; full-disk encryption protects those (QS-VR-023).

## 7. Platforms

* **Tested platforms.**
  - Developed and tested on macOS (Apple silicon).
  - CI runs the whole test suite on Linux, macOS and Windows, and passed on commit `8f56851` (QS-VR-018).
  - Windows installers are built by CI and published as development pre-releases. The project has not tried the desktop app by hand on Windows or Linux.
* **The Android app is new and lightly tested.**
  - The project's own tests used only the Android emulator (Android 16, arm64): creating an identity, pairing with a Mac by invitation, sending and receiving files in both directions, and staying reachable in the background. Not tested: a real phone, other Android versions, and Wi-Fi discovery (the emulator's network cannot carry it).
  - Scanning an invitation's QR code was tried with the emulator's camera, which looks into a 3D room with the code on a wall, not with a real one. The QR codes the app shows were checked with a separate decoder.
  - Builds are for arm64 phones only (nearly all current phones). There is no store release, and no build signed with a release key: a build signed with a development key cannot be updated by one signed with another key.
  - Out of the box, Android pauses the app soon after you leave it: keep it open while sending or receiving, or turn on **Stay reachable** (user guide §4.1). With that on:
    - The app runs, unlocked, with its keys in memory, until it is locked or stopped. Android can still stop it, some makers' versions sooner than others; then a notification says so, and it must be opened and unlocked by hand, as after a restart of the phone.
    - While the screen is off, the phone does not listen for other devices all the time, which would drain the battery. They reach it at the address where they last saw it, trying at most once a minute. If its address changed meanwhile, or they are on another network and the connection to the phone broke off while it slept, it looks for them when it joins a network and otherwise every 15 to about 26 minutes, for 15 seconds.
    - The battery use has not been measured. The app keeps a line over the internet to each paired device that is on, with a message every 5 seconds, and this keeps waking the phone. Tailscale and a coordination node do the same. Turning off **Connect to my paired devices on any network** avoids it.
    - How well it works on a real phone that sleeps for hours has not been tested.
  - Other devices list an Android phone as "Linux": the identity format has no code for Android yet, and adding one would stop the phone pairing with builds already installed.
  - Received files go to the shared Download/QuantumShield folder. Android's shared storage has no Unix permissions, so the partial data of a transfer in progress (in the hidden `.qs-partial` folder) is protected by Android's own rules instead: other apps cannot open it unless you gave them "All files access", and such apps can read every received file anyway.
  - Files you send are first copied into the app's private storage (Android gives apps links, not files). The copies are deleted 7 days later, when the app starts.
* **An address set by hand is forgotten when the app restarts** (all platforms). Set it again, or rely on discovery where the network allows it.
* **The iOS app is new and has been tried only in the iOS Simulator.**
  - It works only while it is open on the screen: iOS does not let apps like this one keep running in the background. Files for an iPhone wait until the app is opened and unlocked there.
  - What was tried (iPhone 17, iOS 27.2): creating an identity, pairing with a Mac by invitation, and sending and receiving files in both directions. The core's tests also pass inside the Simulator. It has not been tried on a real iPhone or iPad, on other iOS versions, or with Wi-Fi discovery (the test connected by addresses set by hand).
  - There is no signed build, no App Store or TestFlight release, and no build for real devices in CI. To install it on your own iPhone, `scripts/ios-device-install.sh` builds it signed by your Apple Developer team (a free Personal Team works, but its apps stop opening after 7 days until reinstalled; user guide §1.4). This has not been tried on a device yet. Wi-Fi discovery on a real iPhone also needs Apple's multicast networking entitlement (`com.apple.developer.networking.multicast`), which Apple grants on request; without it, devices find each other only through an address set by hand.
  - Scanning an invitation's QR code has not been tried with a real camera, and not since the scanner was repaired on 2026-12-22. The iOS app uses Apple's own reader, not Google's.
  - iOS may pause the app in the background, and there is no background mode: keep the app open while sending or receiving.
  - Other devices list an iPhone as "Linux", for the same reason as Android phones.
  - Received files are saved in the app's Documents folder, which the Files app shows as On My iPhone › QuantumShield. Files you send are copied into the app's own storage (Application Support, which the Files app does not show) and deleted 7 days later, when the app starts.
  - The passphrase-protected keys are kept in the app's Library folder, as on other platforms; they are not in the iOS keychain (QS-VR-008).
