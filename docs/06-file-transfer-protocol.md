# QuantumShield: File Transfer Protocol Specification

| | |
|---|---|
| Document | QS-DOC-06 (required document #6) |
| Status | **Draft v0.1.** Implemented in `crates/qs-transfer` (Stage 5), except where §10 says otherwise. Not externally reviewed. |
| Date | 2026-12-11 |
| Depends on | QS-DOC-03 §8 (record layer), §11 (file transfer cryptography), §13 (key storage) |
| Protocol version | QS1 transfer `0x0001` |

> QS-DOC-03 §11 fixes the cryptography: transfer key TK, chunk keys, STREAM nonces, the signed manifest, Merkle leaves and what each check detects. This document fixes the messages that carry it inside a QSH session, the state each side keeps, and the rules for accepting, resuming and finishing a transfer. Where the two disagree, DOC-03 wins and this document is a bug.

---

## 1. Scope

v1 covers **pairwise** transfers: one sender, one recipient, over a QSH `session`-mode session between paired devices. Sending to several devices is one transfer per recipient, each with its own `transfer_id` and TK (fan-out). Group-sealed transfers (DOC-03 §11.5, §12.4) reuse the same messages and are specified with groups (Stage 6).

## 2. Carriage

| What | Where | Record type |
|---|---|---|
| Offers, decisions, progress, cancel | Control chain | `control` (application type, §3) |
| Merkle leaf hashes | Bulk chain | `leaf_hashes` |
| Encrypted chunks | Bulk chain | `chunk` (Padmé only on the final chunk of an entry, DOC-03 §8.5) |

Every message is encoded with the strict codec of `qs-wire` (ADR-0002): big-endian integers, length-prefixed vectors, no trailing bytes. A message that does not decode, or decodes with a field out of range, is a **protocol error** for that transfer (§7), not for the session.

**Chunk size.** `chunk_size` is a power of two from 64 KiB to **2 MiB** (default 1 MiB). DOC-03 §11.1 allows up to 4 MiB, but a QSH record carries at most 4 MiB of content (DOC-03 §8.2), and a 4 MiB chunk plus its header and tag would not fit. QS1 therefore caps it at 2 MiB.

**Manifest size.** At most 100 000 entries and 64 MiB encoded. DOC-03 §11.4 originally gave `entries` a 24-bit length (16 MiB), which 100 000 files with ordinary path lengths exceed; it now has a 32-bit length.

## 3. Control messages

Application control types `0x0200`–`0x02FF` are reserved for transfers. (`0x0100` is `PairingDecision`, used only in pairing sessions.)

```
struct { uint64 first; uint64 count; } ChunkRange;          // count ≥ 1

struct {
    uint32     entry_index;
    ChunkRange ranges<0..2^24-1>;                             // ascending, non-overlapping
} EntryNeed;

0x0200  TransferOffer {
    opaque transfer_id[32];
    uint32 part_index;                                        // 0 .. part_count−1
    uint32 part_count;                                        // 1 .. 32
    opaque tk<0..32>;                                         // 32 bytes in part 0, empty otherwise
    opaque signed_manifest_part<1..2^21>;                     // consecutive slices of encode(SignedManifest)
}

0x0201  TransferAccept {
    opaque   transfer_id[32];
    EntryNeed need<0..2^24-1>;                                // chunks the receiver still needs
}

0x0202  TransferDecline  { opaque transfer_id[32]; uint16 reason; }
0x0203  TransferCancel   { opaque transfer_id[32]; uint16 reason; }
0x0204  EntryComplete    { opaque transfer_id[32]; uint32 entry_index; opaque sha384[48]; }
0x0205  TransferDone     { opaque transfer_id[32]; }
0x0206  TransferPause    { opaque transfer_id[32]; }
```

* **Offer in parts.** A manifest for many files can exceed one record, so the encoded `SignedManifest` is split into at most 32 parts of at most 2 MiB (64 MiB in all). The receiver assembles the parts in order and processes the offer only when all have arrived. Parts with a different `part_count`, out of order, or a second copy of a part are a protocol error.
* **Accept is also resume.** `need` lists, per entry, the chunk ranges still missing. The first accept lists every chunk of every file entry. An entry that is not listed is complete (or a directory). An accept with an empty `need` means "I have everything" (the sender then waits for `TransferDone`). The receiver sends a new accept whenever it wants the sender to (re)start, for example in a new session after a disconnect.
* **Pause** asks the sender to stop sending chunks for this transfer after the current one. A later `TransferAccept` resumes it.

### 3.1 Reason codes

| Code | Name | Sent by | Meaning |
|---|---|---|---|
| 1 | `declined` | receiver | The user declined. |
| 2 | `expired` | either | `expires_at` passed. |
| 3 | `too_large` | receiver | Over the receiver's limits or free space. |
| 4 | `integrity` | receiver | Three chunk failures, a Merkle-root mismatch or a final SHA-384 mismatch (DOC-03 §11.6). |
| 5 | `source_changed` | sender | A file changed after the pre-pass (TOCTOU guard). |
| 6 | `bad_offer` | receiver | The manifest failed to verify or validate (§4.1). |
| 7 | `cancelled` | either | The user cancelled. |
| 8 | `internal` | either | A local error (disk, I/O). |

Codes are informational and shown to the user in plain words. Unknown codes are shown as "cancelled".

## 4. Bulk records

```
LeafHashes (record type leaf_hashes) {
    opaque transfer_id[32];
    uint32 entry_index;
    uint32 first_leaf;
    opaque leaves<48..2^24-1>;                                // n × 48 bytes, 1 ≤ n ≤ 65 536
}

Chunk (record type chunk) {
    opaque transfer_id[32];
    uint32 entry_index;
    uint64 chunk_index;
    opaque ciphertext<16..2^24-1>;                            // AES-256-GCM output with tag (DOC-03 §11.3)
}
```

* Before the first chunk of an entry in a session, the sender sends that entry's leaves in order, in pieces of at most 65 536 leaves. The receiver rebuilds the Merkle root (DOC-03 §11.4) once it has all `chunk_count` leaves and compares it with the manifest. Until then, chunks of that entry are a protocol error. On a later session the sender sends the leaves again; the receiver checks that they equal the ones it stored.
* A chunk's plaintext length is `chunk_size`, except the final chunk, whose length is `size − (chunk_count − 1) × chunk_size` (0 for an empty file).

### 4.1 Receiving an offer

The receiver checks, in this order, and declines with `bad_offer` (or the more specific code) on the first failure:

1. `SignedManifest` decodes strictly and `version == 0x0001`.
2. The signature verifies under the **session peer's pinned identity key**, with `sig_alg` that peer's algorithm, and `sender_device_id` equals the session peer's DeviceId.
3. This device's DeviceId is in `recipients`. `group_id` is empty and `group_epoch == 0` (pairwise).
4. `transfer_id` in the manifest equals the offer's. The transfer is not one this device already completed, declined or cancelled (kept until `expires_at`).
5. `created_at ≤ now + 5 min` and `now < expires_at ≤ created_at + 30 days`.
6. `chunk_size` is allowed (§2). For each entry: `entry_index` equals its position; type 1 or 2; a directory has `size == 0`, `chunk_count == 0` and all-zero hashes; a file has `chunk_count == max(1, ⌈size / chunk_size⌉)`.
7. Every `rel_path` passes path validation (DOC-03 §11.6 step 2, §5 below). No path is a prefix-directory clash with a file (`a` as a file and `a/b` both present).
8. Limits: at most 100 000 entries, total size at most the receiver's limit (default 1 TiB).

Free space is checked when the user accepts, because that is when the destination folder is chosen. Accepting needs the rest of the transfer plus a reserve (default 256 MiB, `Config::keep_free_bytes`) free on that volume, or the app says how much is missing and the offer stays open. While the transfer runs, the free space is checked every 5 seconds: below half the reserve, the receiver stops it with `too_large` and removes the partial files, so other programs filling the disk cannot make QuantumShield fill it completely. A write that fails because the disk is full also ends the transfer with `too_large` ("the disk is full"). If the free space cannot be read (an unusual file system), accepting proceeds and only the last of these applies.

Only then does the user see the offer: sender's name and fingerprint, file names, sizes, total, and the note.

**Saving without asking.** For each paired device, the user can choose to have what it sends accepted without being asked (`TrustStore::set_auto_accept`, `Core::set_auto_accept`). It is off until the user turns it on, and off again for a device that is paired anew. All the checks above still apply, and the transfer is saved in the default folder. The user is asked as usual when:
- an entry can run code when opened (below);
- accepting would leave less than 2 GB free (`Config::keep_free_unasked_bytes`), counting what every running transfer still has to bring; or
- the free space cannot be read.

Only new offers are accepted this way, not one that was already waiting for the user's decision when they turned it on. The sender is not told whether a person accepted.

**Apps and scripts.** The receiver also lists the entries that can run code when opened, by name (`qs-transfer::kinds`): a runnable extension on the file or on any folder it is in (an `.app` bundle is listed once, not file by file), covering apps, installers, disk images, scripts, shortcuts, configuration profiles and Office documents with macros on macOS, Windows and Linux, and app packages for Android and iOS (`.apk` and its bundles, `.ipa`). A name containing characters that reorder how it is displayed (U+200E/F, U+061C, U+202A–U+202E, U+2066–U+2069) is listed too, whatever its extension, because they are used to disguise `.exe` as `.pdf`. Those characters are shown as U+FFFD in every name the user sees. The offer shows a warning naming them (at most 20, with the total). This warning is advice for the user, not a check: nothing is refused for its extension or contents. Since QS-VR-019, the path rules below also refuse those reordering characters outright, so an offer containing one is refused as malformed, and the sender's scan refuses to send such a name. Received files are never executable (mode `0644`) and are marked as downloaded (§6), so the operating system also asks before opening them.

## 5. Path validation

A `rel_path` is accepted only if all of these hold:

* Valid UTF-8, already in Unicode NFC, at most 4096 bytes. Components separated by `/`. At most 64 components.
* No empty component (so no leading, trailing or double `/`), and no `.` or `..` component.
* No component longer than 255 bytes. No control characters (U+0000–U+001F, U+007F–U+009F), no `\`, `:`, `*`, `?`, `"`, `<`, `>`, `|`.
* No bidirectional formatting characters (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069; `qs_proto::text`), which can make a name display in a different order than it is stored (QS-VR-019). Letters of right-to-left scripts are allowed.
* No component that ends in `.` or space. No component whose name before the first `.` is a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, any case).
* No component made only of characters that render as nothing (zero-width spaces, joiners, BOM).
* No two entries whose paths are equal after Unicode lowercasing (Rust `str::to_lowercase`), on every platform, so a transfer saves the same way everywhere.

Files are written under the destination folder the user chose. Symbolic links are never created; the sender skips symlinks and reports them (DOC-03 §11.6).

## 6. State and storage

Both sides keep transfer state in the app data folder, sealed with the device storage key (DSK, `StorageKey`, DOC-03 §13.3):

| Side | Kept | Until |
|---|---|---|
| Sender | Signed manifest, TK (sealed), source paths, per-entry "sent" status | Done, cancelled or `expires_at` |
| Receiver | Signed manifest, TK (sealed), leaves, per-entry chunk bitmaps, the quarantine files, destination folder | Done (TK erased, record kept as history), cancelled or `expires_at` |

**Quarantine.** Chunks are written at offset `chunk_index × chunk_size` into `<destination>/.qs-partial/<transfer_id hex>/<entry_index>` with owner-only permissions. (Android's shared storage, where the Android app saves by default, has no Unix permissions; there Android's scoped storage decides which apps may open files, and keeps other accounts' storage apart.) Nothing is visible under its real name until the whole file verifies (DOC-03 §11.6 step 5). Then it is renamed into place atomically, under a free name (`name (1).ext` …) if the target exists, with no executable bits, and with the OS quarantine attribute (macOS `com.apple.quarantine`, Windows `Zone.Identifier`).

**Crash recovery.** On restart the receiver re-reads every chunk marked present, recomputes its leaf hash, and clears the bit on a mismatch, before trusting the bitmap (DOC-03 §11.7).

## 7. Rules and errors

* All transfer errors are **per transfer**: the side that detects one sends `TransferCancel` with the reason and erases that transfer's TK and quarantine files. The session continues.
* A chunk that fails AEAD or its leaf check is dropped and counted. At three failures the receiver cancels with `integrity` and records it in the security log.
* A duplicate chunk (bit already set) is dropped silently and counted.
* A chunk or leaf record for an unknown, finished or cancelled `transfer_id` is dropped. More than 64 such records in one session closes the session (`QS_POLICY`): a peer that keeps sending them is misbehaving.
* The sender never sends chunks of a transfer before a `TransferAccept` for it in the current session, and only the ranges it lists.
* **Scheduling.** A sender with several accepted transfers to the same peer sends their chunks round-robin, one chunk at a time, so a small transfer is not stuck behind a large one.
* **Fan-in.** A receiver keeps at most 16 incoming transfers per peer (pending or running). A sender therefore has at most 16 offered or running per peer, and offers the next one, oldest first, when one ends. A receiver that is offered more all the same leaves the extra offers unanswered; the sender offers them again in the next session. (Before 2026-12-22 the receiver declined them with `too_large`, which ended them for good.)

## 8. Example

```
Sender                                              Receiver
  pre-pass: leaves, roots, sha384; sign manifest
  TransferOffer{id, part 0/1, TK, manifest}  ──ctl──▶  verify (§4.1), ask the user
                                            ◀──ctl──  TransferAccept{id, need: all}
  LeafHashes{id, entry 0, 0, leaves}         ──bulk─▶  rebuild root, compare
  Chunk{id, 0, 0, C0} … Chunk{id, 0, n−1, …} ──bulk─▶  decrypt, leaf check, write to quarantine
                                            ◀──ctl──  EntryComplete{id, 0, sha384}
                                            ◀──ctl──  TransferDone{id}
  erase TK, mark done                                  erase TK, keep history
```

## 9. Open points

* Directory metadata (permissions, timestamps) beyond `mtime` is not transferred. `mtime` is applied when the platform allows.
* Extended attributes, resource forks and alternate data streams are not transferred.
* Sending to a group (Stage 6) and forwarding by members (v1.1) reuse these messages with a `GroupSealedKey` in place of `tk`.

## 10. Implementation status (Stage 5; last two rows added 2026-12-22)

| Item | Status |
|---|---|
| Messages, offer checks (§3, §4.1), path rules (§5), quarantine and no-clobber release (§6), rules (§7) | Implemented and tested (`crates/qs-transfer/tests/transfer.rs`). |
| Resume across sessions (need lists, §3) | Implemented: transfers survive disconnects while the app runs. |
| Persistent state sealed with the DSK (§6 table) | Implemented: `pending.db` under `K_tbl("pending")` (DOC-03 §14), written at most every 10 s while transfers change and on shutdown. The sender keeps no per-entry "sent" status: after a restart the receiver's need list says what is missing. Offers awaiting the user's decision are not kept; the sender offers them again. A transfer whose sources moved or changed, or whose destination folder is gone, is dropped at restart with the reason shown. Tested in `crates/qs-transfer/tests/transfer.rs` and `crates/qs-core/tests/two_devices.rs`. |
| Crash re-verification (§6) | Implemented: every chunk marked present is re-read and checked against its leaf before the bitmap is trusted; leaves are checked against the signed Merkle root. |
| `mtime` (§9) | Carried in the manifest, not applied to received files yet. |
| Padmé padding of final chunks | Requested (`pad = true`) for the last chunk of each file. |
| Saving without asking (§4.1) | Implemented, off for every device until the user turns it on. Tested with real devices in `crates/qs-core/tests/two_devices.rs`: `a_chosen_device_saves_without_asking_and_the_others_still_ask`, `saving_without_asking_needs_more_room_on_the_disk`. How the choice is stored: `auto_accept_roundtrips_and_stays_strict` (`qs-identity`). |
| More transfers than a receiver takes at once (§7) | Implemented: the sender holds back what is beyond the limit and offers the oldest first as places come free. Before, the rest were declined and lost. Tested in `crates/qs-transfer/tests/transfer.rs` (four tests: all arrive in order, one that ends lets the next one through, the rest waits for the next session, and the order survives a restart) and end to end in `everything_sent_to_a_device_while_it_was_off_arrives_by_itself`. |
