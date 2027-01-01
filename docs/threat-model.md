# ZenV threat model

ZenV protects a master passphrase, the secrets it derives (passwords, SSH and
Age keys, and 2FA secrets), and local vault data and backups. Secrets are
derived on the device. ZenV stores custom recipe settings in an encrypted local
vault, and backup exports are encrypted with a backup passphrase.

## Trust boundaries

| Distribution | What you trust |
| --- | --- |
| Hosted web app | Trust the GitHub Pages origin and its delivery infrastructure to serve the intended code, and trust the browser and its extensions while using ZenV. The production [content security policy](../vite.config.ts) restricts connections to the same origin, which is needed to load WASM. It cannot establish that code served by that origin is trustworthy. |
| Android release APK | Trust the APK source and signer, Android, and the system WebView. The app bundles its web assets and the [release manifest](../android/app/src/main/AndroidManifest.xml) omits `android.permission.INTERNET`, so Android blocks direct network access by the app. The device and other apps can still be online. The [debug manifest](../android/app/src/debug/AndroidManifest.xml) grants network access for live reload. |
| `agentd` local daemon | Runs on the developer's workstation and exposes a loopback HTTP API (`agentd/README.md`). Trust the local OS, filesystem, and SSH configuration. `agentd` verifies lease signatures, scopes, and epochs locally; it does not isolate a compromised workstation user or OS. |

## Limits

- **Offline guessing.** A weak master passphrase remains guessable offline if
  someone can check guesses against stolen vault data or a known derived
  credential. Key derivation makes each guess more expensive. Use a strong,
  unique master passphrase and protect backup files and their passphrases.
- **Screen, clipboard, and OS.** Revealed or copied secrets are exposed to the
  environment where you use them. The Android activity uses `FLAG_SECURE` to
  block ordinary screen capture, and clipboard clearing is best effort. Neither
  can undo a copy already captured or protect against a compromised device.
  Browser extensions, keyboards, clipboard history, and nearby people may see
  secrets depending on what you reveal or copy.
- **SSH certificate expiry vs. revocation.** A server configured to trust the
  issuing CA checks validity at authentication. Expiry blocks new
  authentication with that certificate, but it does not terminate an SSH
  session that already authenticated. Earlier invalidation requires stopping
  the session separately, rotating/removing the trusted CA, or checking
  current revocation state on the verifier.
- **Audit status.** ZenV has automated checks and has yet to undergo an
  independent third-party security audit. Report suspected vulnerabilities
  privately through [SECURITY.md](../SECURITY.md).
