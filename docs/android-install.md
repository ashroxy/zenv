# Android fresh-device install and manifest verification

This guide installs a local `zenv` APK on a fresh Android device or emulator and checks the permissions that were packaged into each build variant. The Android application id is `com.zenv.app` and the current version in Gradle is `1.0.2`.

## Prerequisites

- Node.js and npm
- Android SDK with `adb`, Android Build Tools (`aapt2`), and a platform matching this project
- A USB-connected device with Developer options and USB debugging enabled, or an Android emulator
- A Java runtime supported by the Android Gradle Plugin used by this repository

From the repository root, install the JavaScript dependencies first.

```bash
npm install
```

## Build an APK

The Capacitor project uses `dist` as its web bundle. Build it and synchronize the Android project before invoking Gradle.

```bash
npm run build
npx cap sync android
```

Build a debug APK for a device or emulator.

```bash
cd android
./gradlew.bat assembleDebug
cd ..
```

On PowerShell, the equivalent command is `android\\gradlew.bat assembleDebug`. The debug APK is normally written to `android/app/build/outputs/apk/debug/app-debug.apk`.

A release build is also available. Configure the repository's release signing environment first if a signed release is required.

```bash
cd android
./gradlew.bat assembleRelease
cd ..
```

The release output is normally `android/app/build/outputs/apk/release/app-release.apk`. Use the actual file path printed by Gradle if the build variant or output name differs.

## Inspect packaged permissions before installing

Run `aapt2 dump permissions` against the APK you intend to install. `aapt2` is in the Android SDK Build Tools directory, or can be used directly when that directory is on `PATH`.

```bash
aapt2 dump permissions android/app/build/outputs/apk/debug/app-debug.apk
aapt2 dump permissions android/app/build/outputs/apk/release/app-release.apk
```

The release APK must not list `android.permission.INTERNET`. The debug APK is expected to list it because Capacitor live reload serves the development bundle from the dev machine. Both variants should retain the storage permissions declared by the main manifest. Do not infer the release result from the debug APK.

The repository also checks the merged manifests. Generate them and run the assertion script from the repository root.

```bash
npm run verify:android
npm run verify:android-manifests
```

`verify:android-manifests` checks the debug/release INTERNET split, required storage permissions, and the absence of Google Services entries. If merged manifests do not exist yet, run `npm run verify:android` first.

## Install on a fresh device

Confirm that the device is visible, then install the APK. Replace the path when using a release build.

```bash
adb devices
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

Launch `zenv` from the device launcher. A fresh install has no existing app state. If you need to remove state between attempts, uninstall first and then install again.

```bash
adb uninstall com.zenv.app
adb install android/app/build/outputs/apk/debug/app-debug.apk
```

## Enable the autofill service

Android exposes the service through the system Autofill settings. The exact menu label varies by Android version and device vendor. Open **Settings**, search for **Autofill service** (or **Autofill**), choose `zenv`, and confirm the selection. The service is declared as `ZenvAutofillService` with the platform `BIND_AUTOFILL_SERVICE` permission.

When a compatible form exposes `username` or `password` autofill hints, Android can show the `zenv` autofill entry. Selecting it opens the app for explicit user authentication before a fill response is returned. The service does not silently return plaintext secrets and does not save raw credentials in `onSaveRequest`.

## Device-keystore behavior

The native `ZenvKeystore` creates the local AES-256-GCM device key in `AndroidKeyStore`. On Android 9 (API 28) and newer devices that advertise the StrongBox feature, it requests a StrongBox-backed key. Devices without that feature use the regular Android Keystore hardware-backed path (TEE where provided). A device may reject StrongBox key generation for hardware-specific reasons, so test on the target device and treat the device's keystore result as authoritative.

The release manifest deliberately omits `android.permission.INTERNET`. Keep that permission in `android/app/src/debug/AndroidManifest.xml` only for live reload and do not move it into the main manifest without a corresponding security review.

## Verification checklist

- `aapt2 dump permissions` shows no INTERNET permission in the release APK.
- `npm run verify:android-manifests` passes after merged manifests are generated.
- `adb install` succeeds on the target device or emulator.
- Android Autofill settings show `zenv` and the service can be enabled.
- A username/password test form triggers the explicit `zenv` authentication flow.
- No assumptions about StrongBox availability are made until the target device is tested.
