# ANDROID BUILD (verified 2026-11-30 — APKs built, installed, login E2E green)

## Prereqs (all verified on this machine)
- Android SDK at `D:\sdk` (platforms 30/33/34/35, build-tools 36.1, `adb`, emulator + `wasender_test` AVD).
- Android NDK r28.2.13676358 (`ANDROID_NDK_ROOT=D:\sdk\ndk\28.2.13676358`).
- JDK 17 (`JAVA_HOME=D:\tools\jdk-17.0.11+9`; Slint warns against newer JDKs).
- Rust targets: `aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`.
- `cargo install cargo-apk` (v0.10 used). `JAVA_HOME`/NDK env must be visible to it.

## Build
```powershell
$env:ANDROID_NDK_ROOT='D:\sdk\ndk\28.2.13676358'; $env:ANDROID_HOME='D:\sdk'; $env:JAVA_HOME='D:\tools\jdk-17.0.11+9'
$env:AG_API_BASE='http://10.0.2.2:18095'                       # emulator -> host
$env:AG_AUTOLOGIN_EMAIL='dev@acme.id'; $env:AG_AUTOLOGIN_PASSWORD='DevTest123'  # debug E2E hook only
cargo apk build --target x86_64-linux-android --lib   # or aarch64-linux-android
python scripts/fix_apk_libcxx.py target\debug\apk\ag_android[-x86_64].apk <arch> <out.apk>
```
Artifacts: `target/debug/apk/ag_android-{arm64,x86_64}-fixed.apk` (~250MB debug; release ~25MB).

## Three real build defects found & fixed (documented so nobody re-learns them)
1. **Missing libc++ symbol**: Skia prebuilts reference `std::__ndk1::__hash_memory`,
   which NDK 28's libc++ no longer exports → `UnsatisfiedLinkError` at launch.
   Fix: locally-defined FNV-1a shim (`apps/android/src/lib.rs`, android-only)
   + forced `DT_NEEDED libc++_shared` via build.rs `--no-as-needed` link args
   (cargo-apk overrides RUSTFLAGS, so build.rs is the reliable channel).
2. **No INTERNET permission**: cargo-apk emits no `uses-permission`; Android then
   silently blocks ALL app networking. Fix: `[package.metadata.android.uses_permission]`
   in `apps/android/Cargo.toml` (verified via `dumpsys`).
3. **Cleartext HTTP blocked (API 28+)**: dev backend is plain HTTP.
   Fix: `[package.metadata.android.application] uses_cleartext_traffic = true`
   (DEV ONLY — release builds must use HTTPS and drop it).

## Emulator verification (x86_64 AVD, 6GB RAM — 2GB gets LMK-killed)
- `adb install`, `am start` → process runs, Slint renders (red-screen test + real UI mapped).
- Login E2E (debug autologin hook): result file `OK user=employee #43` + server `login_attempts` row 200.
- **Manual touchscreen login on RELEASE build**: tap field → type → tap field → type →
  tap Login → server recorded `dev@acme.id | success=1`. Same reqwest path, no test hooks.
- Typed-text input works (screenshot glyph analysis). GPS real-device path WIRED:
  framework LocationManager via JNI (`apps/android/src/location.rs`), mock-flag
  screening on, no-fix => honest error. Emulator quirk found: GNSS HAL idles
  (`last location=null`) until an update request exists — the app registers a
  fire-and-forget PendingIntent broadcast request then polls the cache.
  E2E verified: `CHECKIN_OK id=2797 state=CheckedIn risk=0 lat=-6.20000 lon=106.80000`
  on-device + matching server row (DEV-001, risk 0).
- Session token: memory + AndroidKeyStore AES/GCM backup (`apps/android/src/keystore.rs`,
  TEE-bound key, IV+ciphertext in app-private `session.bin`; roundtrip marker
  `keystore_result.txt` on login). Verified on-device: `KEYSTORE_OK roundtrip`. Camera native
  bindings remain BLOCKED (explicit in-app gating, no fake data).
- Release APKs: `target/release/apk/ag_android-{arm64,x86_64}-release.apk` (~12MB each,
  signed with local debug keystore `C:\k6run\ag-debug.keystore`, never committed).
- Release needs a production keystore + HTTPS backend + Play signing (not done here).
