# ADR-0003: OS keystore access for the KWK

- **Status:** Proposed (Stage 3). The adapter is not written yet.
- **Date:** 2026-12-10
- **Context documents:** QS-DOC-03 §4.4 and §13.3, QS-DOC-02 T-13 and T-14

## Context

The key-wrapping key (KWK, 32 random bytes) is the only secret QuantumShield hands to the
operating system's keystore:

- macOS: the Keychain, with `WhenUnlockedThisDeviceOnly`.
- Windows: Credential Manager.
- Linux: the Secret Service (GNOME Keyring or KWallet).

Everything else (the identity seed, the DSK, the trust records) is sealed under the KWK in
ordinary files (QS-DOC-03 §4.4).

`qs-identity` must stay testable without touching a real keystore. The developer's own
keychain must not be written by automated tests.

## Decision

1. **`qs-identity` defines the boundary, not the platform code.** The trait
   `SecretStore { put, get, delete }` takes an account name and a byte string. `Install::create`
   and `Install::unlock` accept any implementation. `MemorySecretStore` serves tests and demos.
2. **The platform adapter lives in the application layer** (`qs-core`, Stage 5). It uses the
   `keyring` crate, major version 4. That line splits each platform store into its own crate,
   so the build pulls in only the backends a target needs. It also avoids the optional OpenSSL
   features of the 3.x line, which the dependency policy bans (`deny.toml`). The exact version
   is pinned, and every backend crate is reviewed (`cargo-vet`) when the adapter is written.
3. **The service name is `QuantumShield`. The account is `qs1-kwk-<32 random hex>`**, recorded
   in `kwk.header`. A random account name means two installations on one machine never collide.
   It also reveals nothing about the device's identity.
4. **Testing policy.**
   - Automated tests (local and CI) never write to a real OS keystore. They use
     `MemorySecretStore`.
   - The real adapter gets a manual test checklist on each OS: create, unlock, lock screen,
     reboot, delete and a missing entry. Run it on a disposable user account or a CI VM.
   - On a developer's own machine, run it only with the owner's explicit agreement.
5. **Fallback.** With no usable keystore (for example headless Linux), the passphrase path
   applies (Argon2id, QS-DOC-03 §13.3). The developer CLI `qs` currently uses only this path.

## Consequences

- The KWK's protection at rest is exactly the platform keystore's. On Linux it depends on the
  Secret Service's configuration. This is documented as a residual risk in QS-DOC-02.
- Moving a profile directory to another machine without its keystore entry makes it unreadable.
  This is intended (`ThisDeviceOnly`).
- A deleted or reset keystore entry is unrecoverable without a backup (QS-DOC-03 §13.6). The UI
  must say so.
