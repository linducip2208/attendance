fn main() {
    // On Android, force DT_NEEDED libc++_shared.so: statically-linked C++
    // objects (via Slint) reference NDK libc++ symbols; without the explicit
    // dependency the loader falls back to the device's old system libc++
    // and dies with "cannot locate symbol". The matching libc++_shared.so is
    // injected into the APK by scripts/fix_apk_libcxx.py.
    // (cargo-apk overrides RUSTFLAGS, so a build-script link-arg is the only
    // reliable channel.)
    if std::env::var("TARGET")
        .unwrap_or_default()
        .contains("android")
    {
        // Force DT_NEEDED libc++_shared.so (defeats --as-needed dropping):
        // statically-linked C++ objects (Skia via Slint) reference NDK libc++
        // symbols; without the explicit dependency the loader falls back to
        // the device's old system libc++ and dies with "cannot locate symbol".
        // The matching libc++_shared.so is injected into the APK by
        // scripts/fix_apk_libcxx.py.
        // (cargo-apk overrides RUSTFLAGS, so a build-script link-arg is the
        // only reliable channel.)
        println!("cargo:rustc-link-arg=-Wl,--no-as-needed");
        println!("cargo:rustc-link-arg=-lc++_shared");
        println!("cargo:rustc-link-arg=-Wl,--as-needed");
        if std::env::var("AG_TRACE_LINK").as_deref() == Ok("1") {
            println!("cargo:rustc-link-arg=-Wl,--trace-symbol=_ZNSt6__ndk113__hash_memoryEPKvm");
        }
    }
    let ok = slint_build::compile("ui/app.slint");
    if let Err(e) = ok {
        panic!("Slint UI failed to compile: {e}");
    }
}
