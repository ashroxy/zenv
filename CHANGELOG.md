# Changelog

All notable changes to ZenV will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Reproducible WASM Check:** `npm run verify:reproducible-wasm` builds `zenv-wasm` twice and compares the SHA-256 of both files, also in CI. `docs/reproducible-wasm.md` explains what changes the file and how to check the hosted one (#78).
- **Caller-supplied lease keys:** the `issue_lease` RPC accepts an optional `subject_public_key_hex` and then returns no private key (#95).

---

## [1.1.0] - 2027-01-01

### Added
- **Attenuated Capability Leases:** Chainable caveat delegation with read-only enforcement, plan-hash binding, and epoch revocation in `zenv-core` and `agentd`.
- **Signed Merkle-DAG Receipts:** Ed25519 + BLAKE3 receipt event logging and offline verification via Rust/WASM.
- **Access Console Web UI:** New landing page and interactive console wired to `window.__zenvCore` for pass issuance, QR export, revocation, and receipt verification.
- **Release SHA-256 Checksums:** Automated `SHA256SUMS.txt` generation and verification in `.github/workflows/release.yml` (#71).
- **Documentation & Verification:** Added threat model (`docs/threat-model.md`, #70), test vectors (`docs/test-vectors.md`, #55), Android install guide (`docs/android-install.md`, #56), recovery/backup guide (`docs/recovery-and-backups.md`, #57), `agentd` CLI guide (#42), and opt-in Playwright console smoke test (#38).
- **Tests:** Added unit tests for `zenvBridge` on the real WASM core (#69), `useAutoLock` lifecycle (#66), `agentd` HTTP daemon boundaries (#44), and schema/limit validation (#53).

### Fixed
- **Recovery & Backups:** Protected real vault recipes instead of placeholder capsules (#68) and preserved `profileId` during `.cvx` backup export/restore (#67).
- **Console & Vault UX:** Added `Ctrl/Cmd+K` search shortcut (#39), wrapped Master Key input in a form (#40), improved QR modal focus management/dialog semantics (#43), and cleaned up ESLint overrides plus ratchet script sync (#41).
- **Cursor Reticle & Read-Only Enforcement:** Replaced opaque hover cursor fill with a transparent hairline reticle, fixed inverted `readOnly` action blocking, escaped dynamic HTML interpolation, and corrected countdown ring CSS class collision.
- **Documentation Accuracy:** Corrected stale PBKDF2/character-pool references (#65), aligned `README.md` positioning to human-controlled offline credential authority for AI agents, and replaced absolute security claims with verifiable statements.

### Changed
- **Workspace & Version:** Consolidated Rust crates into a workspace `Cargo.toml`/`Cargo.lock` (#54) and bumped version to `1.1.0` (Android `versionCode 4`).

---

## [1.0.2] - 2026-10-20

### Changed
- Bumped version to `1.0.2` and switched Android release signing to CI-driven keystore secrets.
- Bumped CI Node.js version to 22 for Capacitor CLI compatibility.

---

## [1.0.1] - 2026-10-15

### Fixed
- **Memory Leak in Vault:** Added `cancelAll()` to the `revealedPasswords` timer cleanup effect when switching profiles.
- **UI Overlay:** Increased Vault bottom padding to `pb-40` to resolve scroll-blocking issues caused by floating toast notifications.

### Changed
- Bumped Android `versionCode` to 2 and `versionName` to `1.0.1`.
- Sanitized release keystore configuration in `build.gradle` to load credentials via environment variables.

---

## [1.0.0] - 2026-10-01

### Added
- **Deterministic Password Generator:** Zero-storage credential derivation using PBKDF2-HMAC-SHA512 (600,000 iterations by default in v2; 100,000 in legacy v1), with uniform rejection sampling in v2.
- **Vault Storage at Rest:** AES-256-GCM encrypted local storage for account metadata (service, username, counter).
- **Airgap OS Enforcements:** Complete removal of `android.permission.INTERNET` from release Android manifests; strict `connect-src 'none'` Content Security Policy.
- **Offline Fonts & Assets:** Self-hosted Inter and JetBrains Mono fonts; zero external CDNs or analytics SDKs.
- **Verification Suite:** Automated gates checking TypeScript types, ESLint rules, Vitest suites (69 tests), bundle secret leakage, and Android manifest permissions.
- **Signed Android APK:** Release distribution build with native splash screens, launcher icons, and AGPL-3.0 licensing.
