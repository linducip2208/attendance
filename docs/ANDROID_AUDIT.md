# ANDROID AUDIT

- **Architecture kept**: Rust core (`apps/android/src/lib.rs`: online-gate, screen routing —
  offline never reports success) + Slint UI (`ui/app.slint`: login/home/check-in/out) +
  platform contracts (`bridge.rs`: attestation + GPS prechecks, tested).
- **Verified here**: `cargo check -p ag-android` green (rustc 1.99.0); 6 Rust unit tests pass
  (offline gate, routing, attestation/GPS prechecks, Slint instantiate).
- **BLOCKED_BY_ENVIRONMENT RESOLVED 2026-11-30**: full SDK/NDK/JDK toolchain found
  (`D:\sdk`, NDK 28, JDK 17). APKs built for arm64-v8a + x86_64, installed on the
  `wasender_test` emulator, launched without crash, Slint renders, and a REAL login
  against the MySQL API succeeded end-to-end (`OK user=employee #43` + server-side
  200 row). Marker files (`stage_00`–`05`, autologin result) + screenshot analysis
  as evidence. See `docs/ANDROID_BUILD.md` for the 3 real defects fixed
  (libc++ shim, INTERNET permission, cleartext dev rule).
- Still open (honest): release signing with production keys, Play Console upload,
  biometric/GPS/Keystore NATIVE bindings (gated in-app, never faked), physical-device run.
