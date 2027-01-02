# ZenV

**Human-controlled offline credential authority for AI agents.**

Derive passwords and cryptographic keys locally. Grant AI agents short-lived, scoped SSH access under human control, without relying on a cloud vault or distributing permanent credentials.

[![CI](https://github.com/ashroxy/zenv/actions/workflows/ci.yml/badge.svg)](https://github.com/ashroxy/zenv/actions/workflows/ci.yml)
[![Deploy Pages](https://github.com/ashroxy/zenv/actions/workflows/deploy-pages.yml/badge.svg)](https://github.com/ashroxy/zenv/actions/workflows/deploy-pages.yml)
[![Release](https://img.shields.io/github/v/release/ashroxy/zenv?style=flat-square)](https://github.com/ashroxy/zenv/releases/latest)
[![Stars](https://img.shields.io/github/stars/ashroxy/zenv?style=flat-square)](https://github.com/ashroxy/zenv/stargazers)
[![Forks](https://img.shields.io/github/forks/ashroxy/zenv?style=flat-square)](https://github.com/ashroxy/zenv/forks)
[![License](https://img.shields.io/badge/license-AGPL--3.0-white?style=flat-square)](LICENSE)
[![Network](https://img.shields.io/badge/Android%20INTERNET-ABSENT-4ade80?style=flat-square)](#android-network-isolation--verification)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-1d76db?style=flat-square)](CONTRIBUTING.md)

* **Live Web App:** [ashroxy.github.io/zenv](https://ashroxy.github.io/zenv/)
* **Android APK:** [GitHub Releases](https://github.com/ashroxy/zenv/releases/latest)
* **Local Run:** `git clone https://github.com/ashroxy/zenv.git && cd zenv && npm install && npm run dev`

---

![ZenV Overview: Passwords, Identity Tree, and 15-Minute SSH Leases](assets/zenv-overview.gif)

---

## Why ZenV?

Giving local AI coding agents or scripts standing SSH keys and long-lived `.env` tokens widens the blast radius if an agent is steered by prompt injection, runs an unintended command, or leaks local files.

**ZenV separates credential authority from the agent's workspace:**

1. **Short-lived, scoped SSH access (`Auth -> Leases` & `agentd`).** Instead of handing an agent a permanent SSH key, issue a time-limited (`5m` / `15m` / `1h` / `24h`) `ssh-ed25519-cert-v01@openssh.com` certificate with optional `force-command` restrictions. OpenSSH (`sshd`) enforces expiry and command scope at authentication.
2. **Local key and password derivation.** A single master passphrase derives website passwords, OpenSSH Ed25519 keypairs, Age X25519 identities, and RFC 6238 TOTP codes locally (`Argon2id` / `PBKDF2` + `HKDF`) — no cloud vault is required.
3. **Verifiable Android network isolation.** The Android release APK omits `android.permission.INTERNET`, so Android blocks direct network sockets opened by the app.

**Who is ZenV for?** Individual developers, homelab owners, and security-minded builders who run AI coding agents against personal or staging hosts and want explicit, time-limited authorization instead of standing keys.

---

## Core Capabilities

* **Short-Lived SSH Leases for Agents (`Auth -> Leases`)**
  Issue expiring (`5m` / `15m` / `1h` / `24h`) `ssh-ed25519-cert-v01@openssh.com` certificates with optional `force-command` restrictions, plus signed Merkle-DAG receipt logs verified by `agentd`.
* **Developer Keys (`Auth -> Identity`)**
  Derive deterministic **OpenSSH Ed25519** keypairs, **Age X25519** (`age1...`) encryption identities, and **RFC 6238 TOTP** 2FA codes from one `Argon2id` root in Rust/WASM.
* **Website & App Passwords (`Vault` & `Gen`)**
  Secondary capability: derive unique passwords with per-site rules (length, symbols, numbers, rotation counter). Revealed passwords auto-hide after **30 seconds**, and copied passwords schedule best-effort clipboard clearing after **60 seconds**.
* **Multi-Device Backup & Recovery (`Auth -> Recovery`)**
  Generate **2-of-3 Ed25519-signed recovery shares** wrapping a random recovery key (`GF(256)` Shamir Secret Sharing) to protect saved vault recipes without splitting the raw `Argon2id` root.

---

## How ZenV Compares

| Feature | **ZenV (v1.1)** | **LessPass** | **KeePassDX** | **Bitwarden** |
| :--- | :--- | :--- | :--- | :--- |
| **Internet / Cloud Server** | None (`INTERNET` omitted in release) | Optional Python sync server | None (local `.kdbx` file) | Cloud or self-hosted server |
| **Password Core** | `Argon2id` (`zenv-core`) + `600k PBKDF2-SHA512` (`Vault`) | `100k PBKDF2-SHA256` | `Argon2id` / `AES-KDF` | `PBKDF2` / `Argon2id` |
| **SSH / Age / TOTP Keys** | Derived from one `HKDF` identity tree | Passwords only | Stored in `.kdbx` | Stored in cloud vault |
| **Time-Limited Agent SSH Certs** | **15m `ssh-ed25519-cert` + `force-command`** | No | No | SSH agent (long-lived keys) |
| **Multi-Device Conflicts** | Signed Merkle-DAG **keeps conflicts visible** | Overwrites on sync | File-level conflict copy | Server last-writer-wins |
| **Threshold Recovery** | **2-of-3 signed `GF(256)` wrapping shares** | Master + memorized rules | Master key / keyfile | Master + recovery code |

> **Honest note on state:** If you customize a site's length, symbol rules, or rotation epoch, those *non-secret parameters* are stored locally in an encrypted capsule (or `.cvx` backup). ZenV only works purely from memory when using default parameters; if you customize rules, keep an encrypted backup or recovery shares.

Lost a device? See [Recovery and backups](docs/recovery-and-backups.md).

---

## Release & Security Status

- **Latest release vs. `main`:** Preparing **`v1.1.0`** (previous downloadable release: [`v1.0.2`](https://github.com/ashroxy/zenv/releases/latest)).
- **Trust boundaries by component:**
  - **Android release APK:** Omits `android.permission.INTERNET` so Android blocks direct network access by the app. The device and other apps can still be online.
  - **Hosted web app (GitHub Pages):** Runs inside a browser and trusts the page origin/CDN serving it, even though production CSP sets `connect-src 'self'` for local WASM loading.
  - **`agentd` local daemon:** Runs on your workstation's loopback interface and trusts the local OS, user account, and SSH configuration.
- **Persistent state:** Custom per-site recipe settings (length, charset, rotation counter) and encrypted `.cvx` backups are stored locally inside an encrypted vault/file.
- **Audit status:** ZenV has automated unit, Rust, Clippy, and manifest tests, but has **not yet undergone an independent third-party security audit**. Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
- **Test vectors:** Inputs, parameters and outputs of the password and key derivation are in [docs/test-vectors.md](docs/test-vectors.md), each with the command that checks it.
- **Threat model:** See [ZenV's threat model](docs/threat-model.md) for what each distribution protects, SSH certificate expiry limits (expiry does not kill an already-open session), and residual risks.

---

## Android Network Isolation & Verification

For a step-by-step walkthrough, see the [Android APK installation and verification guide](docs/android-install.md).

![ZenV Overview: Android INTERNET Permission Absent and Recovery](assets/zenv-airgap.gif)

ZenV applies local isolation and verification across four layers (see [docs/threat-model.md](docs/threat-model.md) for remaining risks):

| Layer | How It Works | Verification |
| :--- | :--- | :--- |
| **Android OS Manifest** | `android.permission.INTERNET` is absent from the compiled release APK. | `aapt2 dump permissions app-release.apk` / `npm run verify:android-manifests` |
| **Android Hardware Keystore** | `ZenvKeystore` wraps the local AES-256-GCM device key in StrongBox (TEE fallback). | [`ZenvKeystore.java`](android/app/src/main/java/com/zenv/app/ZenvKeystore.java) |
| **Web Content Security Policy** | Production CSP sets `connect-src 'self'` for local WASM loading (zero external origins) and bundles fonts locally (`Inter`, `JetBrains Mono`). | [`vite.config.ts`](vite.config.ts) / `npm run verify:no-remote-assets` |
| **Rust Memory Safety** | `zenv-core` (`Argon2id`, `XChaCha20-Poly1305`, `Ed25519`) clears keys on drop via `zeroize`. | [`core/src/kdf.rs`](core/src/kdf.rs) / `cargo test` |

---

## Architecture Overview

```mermaid
flowchart LR
    Master["Master Passphrase + Optional Device Factor"] --> Argon["Argon2id Root (zenv-core)"]
    Argon --> HKDF["Domain-Separated HKDF Tree"]
    HKDF --> PW["Site Passwords"]
    HKDF --> SSH["OpenSSH Ed25519 & Age X25519"]
    HKDF --> TOTP["RFC 6238 TOTP"]
    HKDF --> CA["15m SSH Cert Authority"]
    CA --> Agent["Local CLI / AI Agent (sshd enforces scope & expiry)"]
```

---

## Repository Layout

```text
zenv/
├── core/                  # Pure-Rust cryptographic core (Argon2id, HKDF, leases, CRDT log, GF(256) recovery)
├── core-wasm/             # Minimal linear-memory WASM bridge for Web/PWA
├── core-jni/              # Android NDK JNI bridge for native execution
├── agentd/                # Local Rust CLI daemon for verifying and enforcing leased capabilities
├── android/               # Capacitor + native Java (ZenvKeystore, ZenvAutofillService, ZenvCoreBridge)
├── components/            # React OLED UI (Vault, Generator, Authority, Settings)
├── services/              # TypeScript WASM bridge, storage encryption, clipboard timer
├── hooks/                 # Auto-lock & session lifecycle hooks
├── src/ratchet/           # Landing page and access-console frontend (HTML, CSS, JS)
├── public/ratchet/        # CSP-safe runtime scripts loaded by the web shell
└── scripts/               # Build-time security assertions (no secrets, no remote assets, manifests)
```


## agentd CLI and local daemon

See the [agentd CLI and local daemon guide](agentd/README.md) for subcommands, flags, exit behavior, and the loopback HTTP API.

For common WASM build and agentd setup issues, see the [Troubleshooting FAQ](docs/troubleshooting.md).

For an end-to-end walkthrough of issuing 15-minute OpenSSH certificates, configuring `sshd`, and verifying leases with `agentd`, see the [AI agent SSH lease quickstart](docs/ai-agent-ssh-quickstart.md).
---

## Build & Verify

### Web & WASM
```bash
npm install
npm run verify      # typecheck + eslint + 80 vitest tests + production build + security checks
```

#### Reproducible WASM Build
With Rust installed, build `zenv_wasm.wasm` twice and compare the SHA-256 of both files. The [guide](docs/reproducible-wasm.md) shows how to check the hosted file too.
```bash
npm run verify:reproducible-wasm
```

#### Opt-in Playwright E2E Smoke Test
Playwright is kept out of `package.json` dependencies so Android and F-Droid builds never pull browser binaries. To run the Console smoke test against `vite preview` (desktop `1440x900` and mobile `390x844`):
```bash
npm install --no-save playwright && npx playwright install chromium
npm run build && npm run test:e2e
```

### Rust Core (`zenv-core`)
```bash
cd core
cargo test
cargo clippy --all-targets -- -D warnings
```

### Android Manifest & Native Check
```bash
npm run verify:android
npm run verify:android-manifests
```

---

## License

Licensed under **AGPL-3.0-or-later** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
