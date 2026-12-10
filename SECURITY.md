# Security policy

QuantumShield is development software (version 0.1):
- **It has not been audited**, and its builds are not code-signed.
- **There are no releases**, and no build is supported for real use.
- Its design and its limits are written down. Read them before relying on it:
  - [threat model](docs/02-threat-model.md)
  - [known limitations](docs/known-limitations.md)
  - [vulnerability register](docs/vulnerability-register.md)

## Supported versions

There are no releases yet. Only the latest commit on `main` is supported, and fixes land there.

## Reporting a vulnerability

**Please report privately, not in a public issue, pull request or discussion.**

1. Open the repository's **Security** tab and choose **Report a vulnerability**. This is GitHub's private vulnerability reporting: only the maintainer sees the report.
2. If that button is missing, private reporting is not switched on yet. Open an issue titled "Security contact request" and leave out every detail of the problem; the maintainer will set up a private channel.

A useful report says:
- the commit or version;
- the part affected (a crate, the desktop app, the protocol design, the formal model, CI);
- the steps to reproduce, and what an attacker gains.

Make any proof of concept with synthetic data on your own devices.

## What happens next

QuantumShield has one maintainer. There is no security team, no bug bounty and no guaranteed response time. A report is handled like this:
1. It is acknowledged and assessed.
2. It is recorded in the [vulnerability register](docs/vulnerability-register.md) with a severity, using the register's scale.
3. It is fixed on `main`, with a test that fails without the fix where that is possible.
4. Once the fix is out, it is published as a GitHub security advisory, crediting you if you wish.

Please give the maintainer time to fix the problem before you publish it. By default that is 90 days from your report, or until the fix is out if that comes sooner. If you need a different timeline, say so in the report.

## Rules for testing

- Test only devices and networks that you own, or that you have written permission to test.
- Use synthetic files and test identities, never other people's data. If you come across real personal data, stop, and report it without keeping a copy.
- Do not attack anyone else's devices, GitHub, or any network infrastructure. Floods and other denial-of-service tests stay on your own machines and are kept short.

## Scope

**In scope:**
- the Rust crates (`crates/`);
- the desktop app (`apps/desktop/`);
- the protocol and file-format design (`docs/03`, `docs/05`, `docs/06`);
- the formal model (`formal/`);
- this repository's CI and supply-chain set-up.

**Out of scope:**
- **Attacks that need a compromised computer.** This covers malware running as the user, a compromised operating system, and physical access to an unlocked session. QuantumShield does not claim to resist them (threat model §7). A way to *raise* such access, for example from another local user, is in scope.
- **Flooding a network link.** Saturating a network link stops any peer-to-peer app. A way to make a device do disproportionate work, for example a cheap message that triggers expensive cryptography before any check, is in scope.
- **Unexploited scanner output.** Reports from automated scanners with no impact shown on QuantumShield.
- **Problems in dependencies.** Report those upstream. Do tell us if QuantumShield is affected.

## What QuantumShield does and does not claim

QuantumShield uses NIST's post-quantum standards in hybrid with classical cryptography:
- ML-KEM-768 with X25519;
- ML-DSA-65 signatures.

An attacker must break both parts. That is the claim, and the only one. QuantumShield is not "quantum-proof" or "unhackable", and the internal tests, fuzzing and symbolic Tamarin model are not an audit.

The [vulnerability register](docs/vulnerability-register.md) lists what is still open, and the [incident-response guide](docs/incident-response.md) says what to do if something goes wrong.
