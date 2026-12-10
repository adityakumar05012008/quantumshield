# QuantumShield: Incident Response

| | |
|---|---|
| Date | 2026-12-10 |
| Applies to | Version 0.1 (development): the desktop app and the `qs` command-line client |
| Audience | §2–§6: people using QuantumShield. §7–§9: the maintainer. |

This guide uses only what QuantumShield can do today. Where a step needs something not built yet, it says so. Read it together with the [known limitations](known-limitations.md).

## 1. What every response is made of

| Step | What it means here |
|---|---|
| **Detect** | Notice that something is wrong. Signs include an unexpected pairing or refusal in **Activity → Security events only**; the **Security log** box reporting a changed log; a transfer that fails verification; an offer you did not expect; a device lost or stolen. |
| **Contain** | Stop further harm. **Lock** (This device → Lock, or the menu-bar icon) or quit the app. Disconnect the computer from the network if malware is suspected. |
| **Revoke** | **Devices → Remove…** on *every* device that is paired with the affected one, choosing "lost or stolen" or "compromised". Revocation is permanent and per device. The revoked device is not told. |
| **Recover** | Make a clean state. That can mean a new identity (§3), re-pairing with fingerprints compared, or a fresh operating-system install. |
| **Notify** | Tell the people whose devices were paired with the affected one, so they revoke it too. Tell the maintainer if QuantumShield itself failed (§7). |
| **Record** | Write down what happened and when. The security log keeps pairings, refusals, revocations and failed checks. It is encrypted on the device, so read it in the app before anything is wiped. |

## 2. A device is lost or stolen

1. **Contain.** If you can still reach it (remote lock, remote wipe from your operating system or device management), lock or wipe it.
2. **Revoke.** On each of your other devices, and on each device of other people who paired with it, use Devices → Remove… with "lost or stolen".
3. **Judge the exposure.**
   - **If the app was locked or quit, and the disk is encrypted** (FileVault, BitLocker, LUKS), the identity's keys are encrypted under the passphrase. An attacker must still guess it, and each guess costs an Argon2id computation.
   - **If the app was unlocked when the device was taken**, assume the identity key is known to the thief (§3).
   - **Received files** sit in the received-files folder as ordinary files. Without disk encryption, they are exposed.
4. **Recover.** Pair your new device as a new device, comparing fingerprints. There is no backup or transfer of an identity; that is deliberate.

## 3. The identity key may be compromised

This means malware ran on the device, someone used it while unlocked, or the passphrase leaked together with a copy of the identity folder. With the identity key, an attacker can act as that device toward every device paired with it, until they revoke it.

1. **Contain.** Quit QuantumShield on the affected device. If malware is suspected, take the device off the network.
2. **Revoke.** Every paired device removes the affected one with "compromised". Do this first: it is what stops impersonation.
3. **Clean the device.** QuantumShield cannot make a compromised computer trustworthy again. Follow your operating system's guidance, which usually means reinstalling.
4. **New identity.** On the cleaned device:
   - Quit the app.
   - Delete the identity folder (listed in the [user guide](user-guide.md), §7).
   - Create a new identity with a new passphrase.
   - Pair again, comparing every fingerprint group.

   There is no key rotation yet (QS-DOC-03 §13.4 is not built), so a new identity is the only way.
5. **What stays protected.** Sessions use fresh ephemeral keys, so recorded past traffic cannot be decrypted with the identity key alone (forward secrecy; QS-DOC-03, Tamarin lemmas in `formal/README.md`). Files already received by any device stay wherever they were saved.

## 4. Files or file names were exposed

1. **Find the source.** Check which device received the files, and whether its received-files folder is backed up, synced to a cloud service or shared. The transfer history lists each transfer's files, the folder they were saved to and their SHA-384 hashes.
2. **Contain.** Delete or move the exposed copies; stop syncing that folder. Only delete the transfer history if you no longer need it, because it is your record.
3. **Decide who to tell.**
   - QuantumShield cannot take back a file once it was delivered: it ends end-to-end encryption at the recipient.
   - If the files hold other people's personal data, you may have a legal duty to report the exposure to a regulator or to the people affected. Check what applies to you.
4. **If you think QuantumShield sent something it should not have**, report it as a vulnerability (§7). Examples: the wrong file, the wrong device, readable data on the network.

## 5. Floods: devices cannot connect

1. **Recognise it.** Activity shows refused connections, and refusals are summed up in the security log once a minute. Devices fail to connect although both are unlocked.
2. **Contain.** QuantumShield already limits incoming connections per address and in total before any handshake (QS-DOC-05 §2.1). If the flood comes from one address on your network, block it in the router or host firewall. If it fills your link, only the network can stop it; QuantumShield cannot (known limitations §2).
3. **Recover.** Nothing to clean up: when the flood ends, devices connect again. Unfinished transfers resume.
4. **Report** if a small amount of traffic makes the app slow, use a lot of memory, or crash: that is a bug, not a flood.

## 6. Something not built yet

| Incident | Why it does not apply yet | What to do now |
|---|---|---|
| **Compromised update** | There are no releases and no automatic updates. | Build from source at a commit you have checked. Compare any binary you are given with your own build. When signed releases and updates exist (QS-DOC-02 T-26), this section will say how to check signatures and refuse a rollback. |
| **Unauthorised group access** | Groups are not implemented (QS-DOC-03 §12). Every pairing is between two devices. | An unexpected paired device is handled as in §3: remove it on every device it is paired with. |

## 7. For the maintainer: a vulnerability report

1. **Acknowledge** the report privately (SECURITY.md).
2. **Reproduce** it with synthetic data on your own machines. Never test against the reporter's or anyone else's devices.
3. **Record** it in the [vulnerability register](vulnerability-register.md) with the next free `QS-VR` ID. Give it a severity with a justification and the status "Confirmed vulnerability" only once reproduced; until then, use "Potential design risk".
4. **Fix** it on a private branch or in a GitHub security advisory's temporary private fork. Add a test that fails without the fix. Run the full CI.
5. **Release** the fix: merge it into `main`, then publish the GitHub security advisory. Credit the reporter if they want it. Request a CVE through the advisory when users of a release are affected (none exist yet).
6. **Update** the register to "Mitigation implemented" with the commit, then to "Verification passed" with the test that shows it.

## 8. For the maintainer: a vulnerable dependency

1. Dependabot alerts, `cargo deny check` and `npm audit` in CI report it. So does an upstream advisory you read.
2. **Assess.**
   - Is the affected code compiled into QuantumShield? Check `cargo tree -i <crate>` for the workspace and for `apps/desktop/src-tauri`.
   - Is it reachable from untrusted input?
   - Record the answer in the register, even when it is "not reachable".
3. **Fix** by updating the crate or package and its lockfile. Read the changelog of any crypto, network or parsing crate before merging. If there is no fixed version, decide whether to stop using the dependency or accept the risk, and write the decision in the register.
4. Do not silence an advisory in `deny.toml` without a written reason and a date to look at it again.

## 9. For the maintainer: a compromised account, key or CI

These apply to the GitHub account, a signing key once releases exist, or the CI.

1. **Contain.**
   - Revoke the exposed credential: GitHub token, SSH key, or signing key.
   - Turn on or check two-factor authentication.
   - Check the repository's recent commits, tags, Actions runs, deploy keys and webhooks for changes you did not make.
2. **Recover.**
   - Rotate every secret the CI can read.
   - Rebuild from a commit you have checked.
   - For a leaked signing key, publish the revocation and sign again with a new key; the plan for this is QS-DOC-02 T-26.
3. **Notify.** Publish an advisory that says which commits or builds are affected and how to tell.
