# Changelog

All notable changes to ZenV will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Attenuated Capability Leases:** Chainable caveat delegation with read-only enforcement, plan-hash binding, and epoch revocation in `zenv-core` and `agentd`.
- **Signed Merkle-DAG Receipts:** Ed25519 + BLAKE3 receipt event logging and offline verification via Rust/WASM.
- **Access Console Web UI:** New landing page and interactive console wired to `window.__zenvCore` for pass issuance, QR export, revocation, and receipt verification.

### Fixed
- **Cursor Reticle & Read-Only Enforcement:** Replaced opaque hover cursor fill with a transparent hairline reticle, fixed inverted `readOnly` action blocking, escaped dynamic HTML interpolation, and corrected countdown ring CSS class collision.
- **CSP & Hygiene:** Kept `connect-src 'self'` for local WASM fetches, updated `.gitignore` for local tool directories and archives, and removed stale doc references.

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
