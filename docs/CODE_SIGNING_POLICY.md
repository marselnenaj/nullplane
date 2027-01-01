# Nullplane Code Signing Policy

Windows Authenticode code signing is prepared for SignPath Foundation open-source enrollment (`SignPath.io` / `SignPath Foundation`). While SignPath enrollment is in progress, Windows artifacts are verified via canonical `SHA256SUMS` and Sigstore / GitHub Actions build provenance attestations (`gh attestation verify`). macOS Apple Silicon (`.app` / `.dmg`) Developer ID signing and notarization activate automatically in `.github/workflows/release.yml` when Apple signing secrets are configured.

---

## 1. Purpose & License Scope

This policy governs how official Windows release binaries for **Nullplane** (`https://github.com/marselnenaj/nullplane`) are built, verified, and cryptographically signed.

- **License Scope:** Nullplane Open Core and Nullplane Desktop are open-source software licensed under the **Apache License, Version 2.0 (`Apache-2.0`)** (see [`LICENSE`](../LICENSE), [`NOTICE`](../NOTICE), and [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)).
- **Zero-Crate Core:** The Rust firewall binary (`nullplane`) compiles strictly offline with `#![forbid(unsafe_code)]` and zero third-party Rust crate dependencies in `Cargo.lock`.

---

## 2. Project Team Roles & Governance

Nullplane is an independent single-maintainer open-source project governed transparently on GitHub:

| SignPath Role | Assigned Maintainer | Responsibilities & Controls |
| :--- | :--- | :--- |
| **Committer** | **Marsel Nenaj** (`@marselnenaj`) | Authors code changes, prepares release tags (`v*`), and maintains CI/CD workflow definitions in `.github/workflows/release.yml`. |
| **Reviewer** | **Marsel Nenaj** (`@marselnenaj`) | Reviews commits, dependency-free gate checks, automated test suites, and third-party license attribution parity prior to tagging a release. |
| **Approver** | **Marsel Nenaj** (`@marselnenaj`) | Explicitly approves SignPath Foundation signing requests for tagged GitHub Actions release builds after verifying build logs, checksums, and provenance attestations. |

### Pipeline Integrity & Security Controls

- **Reproducible CI-Only Builds & Isolated Signing Jobs:** Release binaries are produced exclusively inside clean, ephemeral GitHub Actions runners from public release tags (`v*`) in `github.com/marselnenaj/nullplane` (`.github/workflows/release.yml`), with all workflow actions pinned to full 40-character commit SHAs. macOS Developer ID signing and notarization run inside a dedicated `sign-desktop-macos` job scoped to the protected `release` environment with zero third-party build actions (`install-qt-action` / `brew`) present in the signing runner. Binaries compiled on developer workstations are never submitted for SignPath Foundation signing.
- **Account Hardening:** Hardware-backed multi-factor authentication (MFA) is enforced on GitHub and SignPath accounts with commit/tag signing enabled.
- **Cryptographic Attestation & SBOMs:** Every tagged release runs an offline `Cargo.lock` zero-crate check and full release test suite pre-flight, publishes canonical `SHA256SUMS`, generates CycloneDX 1.6 and SPDX 2.3 SBOMs (`nullplane sbom`), and attaches Sigstore/GitHub build provenance attestations (`actions/attest-build-provenance@v2`).

---

## 3. Signed Artifact Scope

Once SignPath Foundation open-source enrollment is active, Windows Authenticode signing will apply strictly to the following Nullplane-authored release artifacts:

1. **`nullplane-windows-x86_64.exe`** (standalone Windows x64 CLI firewall binary, also staged as `bin\nullplane.exe` inside the Desktop installer).
2. **`nullplane-desktop.exe`** (Nullplane Desktop Qt 6 companion executable, signed prior to Inno Setup packaging).
3. **`Nullplane-Setup-*-x64.exe`** (final Windows x64 Inno Setup installer wrapping the signed CLI and Desktop binaries together with license notices).

Until SignPath Foundation enrollment is completed, Windows artifacts ship unsigned with reproducible CI-built `SHA256SUMS` and Sigstore / GitHub build provenance attestations.

### Explicit Exclusions

- **Upstream Third-Party Runtime Libraries:** Dynamically linked Qt 6.8.2 LGPLv3 DLLs deployed from official Qt releases by `windeployqt` remain unmodified to preserve LGPLv3 Section 4(d)(1) user relinking compliance and are not re-signed with the SignPath Foundation certificate.
- **Non-Windows Artifacts:** Linux static musl binaries and container images are verified via `SHA256SUMS` and GitHub build provenance attestations (`gh attestation verify`). macOS Apple Silicon (`.app` / `.dmg`) releases support Apple Developer ID signing and notarization when repository signing secrets are configured in `.github/workflows/release.yml`.

---

## 4. Privacy & Zero-Telemetry Commitment

Nullplane executes 100% locally and will not transfer user data, prompts, configurations, audit logs, or analytics to external servers without explicit user action.

- Full Privacy Policy: [https://nullplane.dev/privacy.html](https://nullplane.dev/privacy.html)
- Desktop Egress Enforcement: Nullplane Desktop installs a fail-closed `QQmlNetworkAccessManagerFactory` in C++ that aborts all outbound QML network requests (`0 B` cloud egress).

---

## 5. Security Contact & Certificate Revocation

To report a suspected compromised release artifact, signing irregularity, or security vulnerability, follow [`SECURITY.md`](../SECURITY.md) or contact [security@nullplane.dev](mailto:security@nullplane.dev) immediately.
