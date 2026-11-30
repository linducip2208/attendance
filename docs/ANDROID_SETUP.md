# ANDROID SETUP

Rust target: rustup target add aarch64-linux-android; cargo install cargo-ndk. Logic: apps/android (online gate + routing, tested). Slint UI screens map 1:1 to spec section 19; JNI bridge minimal; Keystore via android-security-keystore; cameraX + Fused Location; Play Integrity API, verdict verified server-side (device_attestations). APK: cargo ndk -t arm64-v8a build + gradle assembleDebug (needs Android SDK; BLOCKED_EXTERNAL in this env).
