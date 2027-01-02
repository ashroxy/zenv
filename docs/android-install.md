# Android: Install and verify the release APK

Use a fresh Android device (Android 7.0/API 24 or newer) or a test profile with no existing ZenV installation. Android Autofill requires Android 8.0/API 26 or newer. Use test credentials while following this guide.

## 1. Download and inspect the APK

1. On a computer, download the `.apk` asset from [ZenV's official GitHub Releases](https://github.com/ashroxy/zenv/releases/latest), not a source archive or debug build.
2. Download `SHA256SUMS.txt` from the same release. In the directory containing both files, run:

   ```bash
   sha256sum --check SHA256SUMS.txt
   ```

   Confirm that the downloaded APK is listed with `OK` before continuing.

3. Install Android SDK Build-Tools with the Android Studio SDK Manager. Run `aapt2` from the installed build-tools version (add its directory to `PATH`, or use the full executable path).
4. Replace the example filename with the one you downloaded and inspect it:

   ```bash
   aapt2 dump permissions zenv-v1.1.0.apk
   ```

   The package should be `com.zenv.app`. Look through the permission list: `android.permission.INTERNET` must be **absent** for a release APK. `READ_EXTERNAL_STORAGE` and `WRITE_EXTERNAL_STORAGE` are intentionally retained for backup export/import; Android may restrict storage access depending on its version. Other library permissions may also appear. If the dump fails or INTERNET is present, do not treat the APK as a verified offline release.

The absence of INTERNET is an Android OS-level restriction on the app's direct network access. It does not authenticate the APK's provenance, prove every security property, or apply to the hosted web version running in a browser.

## 2. Install on a fresh device

1. Transfer the inspected APK to the device and open it from the Downloads or Files app. If Android blocks installation, allow **Install unknown apps** for the app opening the APK (on older Android versions the setting may be called Unknown sources). Only allow this for the trusted APK installation, then disable it again.
2. Confirm the installation and launch `zenv`.
3. Set up a disposable test vault using a test passphrase. To smoke-test offline operation, enable airplane mode, ensure Wi-Fi is off, then open the app and derive a test credential. This functional check supplements, but does not replace, inspecting the APK's permissions.

## 3. Enable Android Autofill

1. On Android 8.0 or newer, open Settings and search for **Autofill service** or **Passwords, passkeys and autofill**. The exact location varies by Android version and device manufacturer.
2. Select `zenv` as the preferred Autofill service and confirm the system prompt if shown. The service is declared as `com.zenv.app.ZenvAutofillService` in the [Android manifest](../android/app/src/main/AndroidManifest.xml).
3. In a test app with username or password autofill hints, focus a login field. The current [ZenvAutofillService](../android/app/src/main/java/com/zenv/app/ZenvAutofillService.java) requests authentication, presenting **Unlock ZenV Authority** and opening `MainActivity` when selected. It does not silently return a cached plaintext password; its save callback does not store raw credentials. Check that the unlock prompt is available. Do not assume every app or browser exposes compatible hints or that this check demonstrates a completed credential fill.

### Device Keystore

[ZenvKeystore](../android/app/src/main/java/com/zenv/app/ZenvKeystore.java) creates or reuses the local AES-256-GCM device key in Android Keystore (`zenv_device_root_v2`). On Android 9/API 28 or later it requests StrongBox when the device advertises support; otherwise it uses the normal Android Keystore path (typically TEE-backed hardware when available). This is the intended TEE fallback on devices without StrongBox, not a guarantee that every device has hardware-backed keys. The current code does not retry with a TEE key if StrongBox key generation itself fails. Enabling Autofill alone is not evidence that a particular device has created a hardware-backed key.

## 4. Verify the merged manifests from source (for contributors)

Checking the source manifest alone is insufficient because dependency manifests can contribute permissions during the Gradle build. To verify a source checkout, use Node.js 22+, JDK 21 and Android SDK (compile SDK 36), and Rust with the `wasm32-unknown-unknown` target, as used by CI.

From the repository root:

```bash
cargo build --manifest-path core-wasm/Cargo.toml --target wasm32-unknown-unknown --release
cp core-wasm/target/wasm32-unknown-unknown/release/zenv_wasm.wasm public/zenv_wasm.wasm
npm ci
npm run build
npx cap sync android
```

Generate both merged manifests. On macOS/Linux:

```bash
(cd android && bash ./gradlew :app:processReleaseMainManifest :app:processDebugMainManifest)
```

On Windows, from the repository root:

```powershell
npm run verify:android
```

Then, from the repository root on either platform:

```bash
npm run verify:android-manifests
```

Expected results include `debug INTERNET=granted`, `release INTERNET=absent`, and `verify:android-manifests: OK - 2 variant(s) checked.` Debug permits INTERNET for live reload; release intentionally does not. The verifier also checks the merged manifests for Google Services references and the storage permissions used by backups. A skipped variant (including the script's `SKIPPED` result when no manifests exist) is **not** a passing verification of that variant; generate its merged manifest and rerun the command before drawing conclusions. This verifies a local source checkout, so repeat step 1 on any downloaded APK rather than assuming it was built from that checkout.
