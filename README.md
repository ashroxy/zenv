# ZenV

**Offline password, key, and capability authority for Android and Web.**

[![CI](https://github.com/ashroxy/zenv/actions/workflows/ci.yml/badge.svg)](https://github.com/ashroxy/zenv/actions/workflows/ci.yml)
[![Deploy Pages](https://github.com/ashroxy/zenv/actions/workflows/deploy-pages.yml/badge.svg)](https://github.com/ashroxy/zenv/actions/workflows/deploy-pages.yml)
[![Release](https://img.shields.io/github/v/release/ashroxy/zenv?style=flat-square)](https://github.com/ashroxy/zenv/releases/latest)
[![Stars](https://img.shields.io/github/stars/ashroxy/zenv?style=flat-square)](https://github.com/ashroxy/zenv/stargazers)
[![Forks](https://img.shields.io/github/forks/ashroxy/zenv?style=flat-square)](https://github.com/ashroxy/zenv/forks)
[![License](https://img.shields.io/badge/license-AGPL--3.0-white?style=flat-square)](LICENSE)
[![Network](https://img.shields.io/badge/Android%20INTERNET-ABSENT-4ade80?style=flat-square)](#offline--airgap-proof)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-1d76db?style=flat-square)](CONTRIBUTING.md)

* **Live Web App:** [ashroxy.github.io/zenv](https://ashroxy.github.io/zenv/)
* **Android APK:** [GitHub Releases](https://github.com/ashroxy/zenv/releases/latest)
* **Local Run:** `git clone https://github.com/ashroxy/zenv.git && cd zenv && npm install && npm run dev`

---

![ZenV Overview: Passwords, Identity Tree, and 15-Minute SSH Leases](assets/zenv-overview.gif)

---

## What Is ZenV (In Plain English)?

Most password managers work like a locked filing cabinet: they store all your passwords in one file and sync that file to a server. If you use AI coding tools or scripts on your laptop, you also end up pasting long-lived SSH keys and `.env` tokens onto your hard drive.

**ZenV flips that model:**

1. **You remember one master passphrase.** ZenV uses math (`Argon2id` / `PBKDF2` + `HKDF`) to calculate your website passwords, SSH keys, Age encryption keys, and 2FA codes on demand—so plaintext passwords never sit on disk.
2. **Your phone acts as a temporary pass issuer.** Instead of giving a local AI agent or CLI script a permanent SSH key, ZenV issues a **15-minute OpenSSH certificate** locked to a single command. Your main authority key never leaves the vault.
3. **Zero cloud, zero internet permission.** The Android release build omits `android.permission.INTERNET` completely, so the operating system blocks any network socket at the kernel level.

---

## Everyday Uses

* **Everyday Website & App Logins (`Vault` & `Gen`)**
  Generate unique passwords with per-site rules (length, symbols, numbers, rotation counter). Revealed passwords auto-hide after **30 seconds**, and copied passwords wipe from the clipboard after **60 seconds**.
* **Developer Keys (`Auth -> Identity`)**
  Derive deterministic **OpenSSH Ed25519** keypairs, **Age X25519** (`age1...`) encryption identities, and **RFC 6238 TOTP** 2FA codes from one `Argon2id` root in Rust/WASM.
* **Safe Access for Local AI Agents & Scripts (`Auth -> Leases`)**
  Issue short-lived (`5m` / `15m` / `1h` / `24h`) `ssh-ed25519-cert-v01@openssh.com` certificates with optional `force-command` restrictions. OpenSSH (`sshd`) enforces expiry and command scope automatically.
* **Family / Multi-Device Backup (`Auth -> Recovery`)**
  Generate **2-of-3 Ed25519-signed recovery shares** wrapping a random recovery key (`GF(256)` Shamir Secret Sharing). Any 2 shares recover your policy capsule—without ever splitting your raw `Argon2id` root.

---

## How ZenV Compares

| Feature | **ZenV (v2)** | **LessPass** | **KeePassDX** | **Bitwarden** |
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

- **Latest release vs. `main`:** The latest downloadable Android APK is **[`v1.0.2`](https://github.com/ashroxy/zenv/releases/latest)**. Newer capability-lease, Merkle-DAG receipt, `agentd` CLI, and Access Console updates are currently on `main` ahead of the next tagged release.
- **Hosted web vs. Android APK:** The Android release APK omits `android.permission.INTERNET` at the OS level. The hosted web app on GitHub Pages runs inside a browser and trusts the page origin/CDN serving it, even though production CSP blocks third-party connections (`connect-src 'self'`).
- **Audit status:** ZenV has automated unit, Rust, Clippy, and manifest tests, but has **not yet undergone an independent third-party security audit**. Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
- **Threat model:** See [ZenV's threat model](docs/threat-model.md) for what each distribution protects and where those protections end.
- **Test vectors:** Inputs, parameters and outputs of the password and key derivation are in [docs/test-vectors.md](docs/test-vectors.md), each with the command that checks it.

---

## Offline & Airgap Proof

For a step-by-step walkthrough, see the [Android APK installation and verification guide](docs/android-install.md).

![ZenV Airgap Proof: Zero INTERNET Permission and Recovery](assets/zenv-airgap.gif)

ZenV enforces offline operation across four independent layers:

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

---

## Build & Verify

### Web & WASM
```bash
npm install
npm run verify      # typecheck + eslint + 80 vitest tests + production build + security checks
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
