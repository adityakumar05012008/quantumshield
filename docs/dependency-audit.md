# QuantumShield: Dependency Audit

| | |
|---|---|
| Date | 2026-12-10; §8 and §9 added 2026-12-22 |
| Covers | The Rust workspace, the desktop app's Rust shell, its web view (npm), the libFuzzer harness, and the GitHub Actions the CI uses |
| Status | **Automated checks only.** No dependency has been reviewed by hand for this document, and nothing here is an audit of a dependency's code. |

## 1. What is checked, and where

The numbers in §1 and §2 are those of 2026-12-10. For the packages since iroh came in, see §9.

| Lockfile | Packages | Checked by |
|---|---|---|
| `Cargo.lock` (workspace: `qs-*` crates, the command-line client) | 189 | `cargo deny check` in CI (advisories, bans, licences, sources) |
| `apps/desktop/src-tauri/Cargo.lock` (Tauri shell) | 510 | `cargo deny check advisories bans sources` in CI; licences not yet (§3) |
| `apps/desktop/package-lock.json` (web view) | 65: 6 at run time, 59 for building only | `npm audit --omit=dev` in CI |
| `fuzz/Cargo.lock` (libFuzzer harness, never shipped) | built from the workspace crates plus `libfuzzer-sys` | not checked by cargo-deny; updated by Dependabot |

The six npm packages the app runs are React, React DOM, its scheduler, `@tauri-apps/api` and the dialog and opener plugins.

**Policy** (`deny.toml`, applied to both Rust lockfiles):
- **Banned crates:** `rsa`, `openssl`, `openssl-sys` and `native-tls`. These would bring RSA or a second TLS or crypto stack.
- **A second TLS or crypto library in a program:** since 2026-12-22 `scripts/check-policy.sh` fails if the command-line client or the desktop app links `ring`, `openssl-sys`, `native-tls` or `rsa` on macOS, Android, Linux or Windows.
- **Yanked crates:** refused.
- **Licences:** only MIT, Apache-2.0 (with or without the LLVM exception), BSD-3-Clause, ISC, Unicode-3.0 and OpenSSL are allowed, and since 2026-12-22 four single crates with other permissive licences (§9). The project's own unpublished crates are skipped, because the owner has not chosen the project's licence yet.

## 2. Results on 2026-12-10

These ran on the developer's Mac with cargo-deny 0.22.3, which fetched the RustSec advisory database at run time, and npm 11.19.0.

| Check | Result |
|---|---|
| `cargo deny check` (workspace) | advisories ok, bans ok, licences ok, sources ok |
| `cargo deny check advisories bans sources` (desktop shell) | advisories ok, bans ok, sources ok. 19 crates appear in two versions; this is a warning, not an error (Tauri and its platform crates pull them in). |
| `cargo deny check licenses` (desktop shell) | **6 crates outside the allow-list** (§3) |
| `npm audit --omit=dev` and `npm audit` (all 65 packages) | 0 vulnerabilities |

"advisories ok" means no crate in the lockfile matches a RustSec advisory known on that day. It says nothing about flaws nobody has reported yet.

## 3. Open item: six licences in the desktop shell

All six come in through Tauri: `tauri-utils` uses `dom_query`, which uses Servo's CSS crates.

| Crate | Licence |
|---|---|
| `cssparser` 0.38.0 | MPL-2.0 |
| `cssparser-macros` 0.7.1 | MPL-2.0 |
| `dtoa-short` 0.3.5 | MPL-2.0 |
| `selectors` 0.41.0 | MPL-2.0 |
| `option-ext` 0.2.0 | MPL-2.0 |
| `foldhash` 0.2.0 | Zlib |

Whether to allow MPL-2.0 (file-level copyleft) and Zlib is the owner's decision, and it goes together with choosing the project's own licence. It is a licensing question, not a security one, so it is not in the vulnerability register. Until it is decided, CI checks the desktop lockfile for advisories, bans and sources, but not licences.

## 4. Keeping dependencies current: Dependabot

`.github/dependabot.yml` opens update pull requests once a week. It covers:
- cargo at `/`, `/apps/desktop/src-tauri` and `/fuzz`;
- npm at `/apps/desktop`;
- the GitHub Actions in `.github/workflows`.

Two things this file cannot do:
- **It does not turn on security alerts.** The owner must turn on "Dependabot alerts" and "Dependabot security updates" in the repository's Settings → Code security.
- **It only takes effect from the default branch** (`main`).

Every update pull request runs the full CI. Merging one is a review decision: a new version of a crypto, network or parsing crate needs its changelog read, not just a green CI.

## 5. GitHub Actions are pinned

Every third-party action in `.github/workflows/ci.yml` is pinned to a full commit SHA, with the version in a comment. A moved tag therefore cannot change what CI runs. The policy check (`scripts/check-policy.sh`, the first CI job) fails if an action is referenced by a tag or branch instead. Each pin is the newest release of the major version the workflow already used, and each SHA was checked to be a real commit of that repository on 2026-12-10.

| Action | Version | Commit |
|---|---|---|
| `actions/checkout` | v4.4.0 | `11d5960a326750d5838078e36cf38b85af677262` |
| `actions/setup-node` | v4.4.0 | `49933ea5288caeca8642d1e84afbd3f7d6820020` |
| `actions/upload-artifact` | v4.6.2 | `ea165f8d65b6e75b540449e92b4886f43607fa02` |
| `Swatinem/rust-cache` | v2.9.3 | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` |
| `EmbarkStudios/cargo-deny-action` | v2.1.5 | `bb119f768ea239e765aeaef5769558d4f21213aa` |
| `ilammy/setup-nasm` | v1.5.2 | `72793074d3c8cdda771dba85f6deafe00623038b` |

Newer major versions exist (for example `actions/checkout` v7). Moving to them is left to Dependabot's pull requests, so each one gets its own review.

## 6. Bill of materials (SBOM)

The `sbom` job in CI builds [CycloneDX](https://cyclonedx.org/) 1.5 JSON files on every push and pull request, and uploads them as the artifact `sbom-cyclonedx`:

| File | Made by | Contents |
|---|---|---|
| `qs-*.cdx.json` | `cargo cyclonedx` 0.5.10 (installed with `--locked` at that version) | One file per workspace crate: its dependencies, versions, licences and package URLs. Build-only dependencies are left out. |
| `quantumshield-desktop.cdx.json` | the same, for `apps/desktop/src-tauri` | The desktop shell, Tauri included |
| `desktop-web.cdx.json` | `npm sbom --sbom-format cyclonedx --omit dev --package-lock-only` | The web view's run-time npm packages |

**Local run on 2026-12-10:**
- `quantumshield-desktop.cdx.json` listed 286 components.
- `qs-cli.cdx.json` listed 92; 85 of them carry licence data.
- `desktop-web.cdx.json` listed 6.

To make the files locally:

```bash
cargo install cargo-cyclonedx --locked --version 0.5.10
```

```bash
cargo cyclonedx --format json --spec-version 1.5 --no-build-deps
```

```bash
cargo cyclonedx --format json --spec-version 1.5 --no-build-deps --manifest-path apps/desktop/src-tauri/Cargo.toml
```

```bash
cd apps/desktop && npm sbom --sbom-format cyclonedx --omit dev --package-lock-only > desktop-web.cdx.json
```

The files land next to each `Cargo.toml`. They are ignored by git (`*.cdx.json`), so a local run cannot be committed by mistake.

**What the bill of materials is not:**
- It is not signed. It is not attached to a release, because there are no releases yet.
- It lists what the lockfiles resolve to, not what a particular binary was built from.

Signed SBOMs and build provenance belong with reproducible, signed releases (QS-DOC-02 T-26, T-27), which are not built yet.

## 7. Not done yet

- **`cargo-vet`.** QS-DOC-02 T-25 plans `cargo-vet` audits of the crypto, network and parsing crates. They do not exist yet: there is no `supply-chain/` folder (QS-VR-010).
- **No hand review of dependency code.** The crypto comes from `aws-lc-rs` 1.19.0 (Rust bindings to AWS-LC), built without its FIPS feature. The project relies on AWS-LC's own testing and review, not on a review of its own.
- **`fuzz/Cargo.lock` is not checked by cargo-deny.** The harness is never shipped, so this is low risk; Dependabot still updates it.

## 8. The Android app's libraries (2026-12-22)

The Android app also contains Java and Kotlin libraries that Gradle fetches from Google's Maven repository and Maven Central: AndroidX (with CameraX 1.5.1), Material Components, the Kotlin libraries, and parts of Google Play services and ML Kit. A release build resolves 108 of them (`./gradlew :app:dependencies`). Most come with Tauri and its scanner plugin.

**None of the checks above covers them.** The direct ones have fixed versions in `gen/android/app/build.gradle.kts` and in the plugins, but there is no lockfile with hashes, no check against known vulnerabilities, and they are missing from the bill of materials.

**One is closed source:** the QR code reader, Google's ML Kit (`com.google.mlkit:barcode-scanning` 17.3.0). It is part of the app since 2026-12-22; before, Google Play services supplied one at run time, in whatever version Google served. It adds about 6 MB, a native library included, and is under Google's terms, not an open-source licence. What it reports to Google, and how that is stopped: QS-VR-028. An open-source reader would remove it; that has not been looked into.

## 9. iroh (2026-12-22)

Devices on different networks connect through [iroh](https://www.iroh.computer) 1.7.0 (MIT or Apache-2.0), an open-source networking library by n0 (ADR-0006). It is by far the largest addition so far:

| Lockfile | Packages before | Now |
|---|---|---|
| `Cargo.lock` (workspace) | 205 | 471 |
| `apps/desktop/src-tauri/Cargo.lock` | 525 | 656 |
| `fuzz/Cargo.lock` (never shipped) | 152 | 412 |

The lockfiles also list packages for other systems, and the workspace's has those of the relay server that only tests use. No package that was there before changed its version. `cargo deny check` was clean on 2026-12-22 for the workspace (advisories, bans, licences, sources) and the desktop app (advisories, bans, sources).

**Features.** iroh is built without its defaults (metrics, port mapping and others), with TLS from rustls and aws-lc-rs, as everywhere else in QuantumShield.

**Cryptography outside aws-lc-rs.** For its own identities, iroh uses `ed25519-dalek`, `curve25519-dalek`, `sha2` and `blake3`. That is an exception to decision D1, for the carrier only: every security claim rests on QSH and the device's own TLS inside it. `ring` is in the workspace's lockfile through the test relay, and in no program.

**Four licences that were not on the list,** each allowed in `deny.toml` for one crate. All are permissive. The owner's approval is asked for in ADR-0006 (R3).

| Crate | Licence |
|---|---|
| `foldhash`, `slotmap` | Zlib |
| `spez` | BSD-2-Clause |
| `webpki-roots` | CDLA-Permissive-2.0 (a licence for data: Mozilla's list of certificate authorities) |

The desktop app gets `slotmap`, `spez` and `webpki-roots` as well, next to the six crates in §3.

**Not done:** none of this code has been reviewed for this project (QS-VR-010, QS-VR-031).
