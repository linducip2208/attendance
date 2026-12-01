//! Real GPS acquisition via framework LocationManager (no Play Services).
//!
//! Flow: fast path `getLastKnownLocation`; if the cache is empty (emulator
//! GNSS HAL idles with no active request — dumpsys: `last location=null`),
//! register a fire-and-forget update request through a PendingIntent broadcast
//! (no Java code needed) and poll the cache. The broadcast target is a dummy
//! action; the side effect (GNSS start + cached fix) is what we use.
//! `isFromMockProvider` screening stays on: injected mocks are rejected.
//! No fix => honest error (never fabricated).
//! Runtime permission (ACCESS_FINE_LOCATION) must be granted — on the test
//! device via `adb shell pm grant`; production needs the system dialog.
use crate::bridge::GpsSample;

/// Unique idempotency key per check-in attempt (host-testable pure fn).
pub fn checkin_idempotency_key(now_ms: u64) -> String {
    format!("android:{now_ms}")
}

#[cfg(target_os = "android")]
pub fn last_known_location() -> Result<GpsSample, String> {
    use jni::objects::{JObject, JValue};
    let ctx = ndk_context::android_context();
    if ctx.vm().is_null() || ctx.context().is_null() {
        return Err("no android context (not running on device?)".to_string());
    }
    let vm =
        unsafe { jni::JavaVM::from_raw(ctx.vm().cast()) }.map_err(|e| format!("vm handle: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("attach: {e}"))?;
    let activity = unsafe { JObject::from_raw(ctx.context().cast()) };
    let svc_name: JObject = env
        .get_static_field(
            "android/content/Context",
            "LOCATION_SERVICE",
            "Ljava/lang/String;",
        )
        .map_err(|e| format!("LOCATION_SERVICE: {e}"))?
        .l()
        .map_err(|e| format!("LOCATION_SERVICE str: {e}"))?;
    let lm = env
        .call_method(
            &activity,
            "getSystemService",
            "(Ljava/lang/String;)Ljava/lang/Object;",
            &[JValue::Object(&svc_name)],
        )
        .map_err(|e| format!("getSystemService: {e}"))?
        .l()
        .map_err(|e| format!("location service: {e}"))?;
    // Fast path: cached fix (covers devices with always-on providers).
    if let Some(s) = read_fix(&mut env, &lm)? {
        return Ok(s);
    }
    // Slow path: kick GNSS with a broadcast PendingIntent, then poll.
    let trigger = env
        .new_string("id.attendance.guard.LOCATION_TRIGGER")
        .map_err(|e| format!("action str: {e}"))?;
    let intent = env
        .new_object(
            "android/content/Intent",
            "(Ljava/lang/String;)V",
            &[JValue::Object(&JObject::from(trigger))],
        )
        .map_err(|e| format!("intent: {e}"))?;
    let immutable: i32 = env
        .get_static_field("android/app/PendingIntent", "FLAG_IMMUTABLE", "I")
        .map_err(|e| format!("FLAG_IMMUTABLE: {e}"))?
        .i()
        .map_err(|e| format!("flag: {e}"))?;
    let pi = env
        .call_static_method(
            "android/app/PendingIntent",
            "getBroadcast",
            "(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;",
            &[
                JValue::Object(&activity),
                JValue::Int(0),
                JValue::Object(&intent),
                JValue::Int(immutable),
            ],
        )
        .map_err(|e| format!("pending intent: {e}"))?
        .l()
        .map_err(|e| format!("pending intent obj: {e}"))?;
    let gps = env
        .new_string("gps")
        .map_err(|e| format!("provider str: {e}"))?;
    if let Err(e) = env.call_method(
        &lm,
        "requestLocationUpdates",
        "(Ljava/lang/String;JFLandroid/app/PendingIntent;)V",
        &[
            JValue::Object(&JObject::from(gps)),
            JValue::Long(0),
            JValue::Float(0.0),
            JValue::Object(&pi),
        ],
    ) {
        let _ = env.exception_clear();
        return Err(format!("requestLocationUpdates: {e}"));
    }
    for _ in 0..25 {
        std::thread::sleep(std::time::Duration::from_secs(1));
        match read_fix(&mut env, &lm)? {
            Some(s) => {
                let _ = env.call_method(
                    &lm,
                    "removeUpdates",
                    "(Landroid/app/PendingIntent;)V",
                    &[JValue::Object(&pi)],
                );
                let _ = env.exception_clear();
                return Ok(s);
            }
            None => continue,
        }
    }
    let _ = env.call_method(
        &lm,
        "removeUpdates",
        "(Landroid/app/PendingIntent;)V",
        &[JValue::Object(&pi)],
    );
    let _ = env.exception_clear();
    Err("no GPS fix yet — set location (emulator: geo fix) and retry".to_string())
}

/// Single cache read across providers. Ok(None) when nothing is cached.
/// A pending Java exception is cleared and surfaced as Err (never swallowed).
#[cfg(target_os = "android")]
fn read_fix(
    env: &mut jni::JNIEnv,
    lm: &jni::objects::JObject,
) -> Result<Option<GpsSample>, String> {
    use jni::objects::{JObject, JValue};
    for provider in ["gps", "network"] {
        let pname = env
            .new_string(provider)
            .map_err(|e| format!("provider str: {e}"))?;
        let loc = match env.call_method(
            lm,
            "getLastKnownLocation",
            "(Ljava/lang/String;)Landroid/location/Location;",
            &[JValue::Object(&JObject::from(pname))],
        ) {
            Ok(v) => v.l().map_err(|e| format!("location obj: {e}"))?,
            Err(e) => {
                let _ = env.exception_clear();
                return Err(format!("getLastKnownLocation: {e}"));
            }
        };
        if loc.is_null() {
            continue;
        }
        let lat: f64 = env
            .call_method(&loc, "getLatitude", "()D", &[])
            .map_err(|e| format!("getLatitude: {e}"))?
            .d()
            .map_err(|e| format!("lat: {e}"))?;
        let lon: f64 = env
            .call_method(&loc, "getLongitude", "()D", &[])
            .map_err(|e| format!("getLongitude: {e}"))?
            .d()
            .map_err(|e| format!("lon: {e}"))?;
        let acc: f32 = env
            .call_method(&loc, "getAccuracy", "()F", &[])
            .map_err(|e| format!("getAccuracy: {e}"))?
            .f()
            .map_err(|e| format!("acc: {e}"))?;
        let et_nanos: i64 = env
            .call_method(&loc, "getElapsedRealtimeNanos", "()J", &[])
            .map_err(|e| format!("getElapsedRealtimeNanos: {e}"))?
            .j()
            .map_err(|e| format!("elapsed: {e}"))?;
        let mock: bool = env
            .call_method(&loc, "isFromMockProvider", "()Z", &[])
            .map_err(|e| format!("isFromMockProvider: {e}"))?
            .z()
            .map_err(|e| format!("mock flag: {e}"))?;
        return Ok(Some(GpsSample {
            lat,
            lon,
            accuracy_m: acc as f64,
            is_mock: mock,
            elapsed_realtime_ms: (et_nanos / 1_000_000).max(0) as u64,
        }));
    }
    Ok(None)
}

#[cfg(not(target_os = "android"))]
pub fn last_known_location() -> Result<GpsSample, String> {
    Err("location is device-only (not on Android)".to_string())
}

/// Monotonic clock matching Location timestamps (android-only).
#[cfg(target_os = "android")]
pub fn elapsed_realtime_ms() -> Result<u64, String> {
    let ctx = ndk_context::android_context();
    if ctx.vm().is_null() {
        return Err("no android context".to_string());
    }
    let vm =
        unsafe { jni::JavaVM::from_raw(ctx.vm().cast()) }.map_err(|e| format!("vm handle: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("attach: {e}"))?;
    let ms: i64 = env
        .call_static_method("android/os/SystemClock", "elapsedRealtime", "()J", &[])
        .map_err(|e| format!("elapsedRealtime: {e}"))?
        .j()
        .map_err(|e| format!("clock: {e}"))?;
    Ok(ms.max(0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idempotency_key_unique_per_ms() {
        assert_eq!(checkin_idempotency_key(7), "android:7");
        assert_ne!(checkin_idempotency_key(1), checkin_idempotency_key(2));
    }
    #[test]
    fn non_android_location_errors_honestly() {
        #[cfg(not(target_os = "android"))]
        assert!(last_known_location().is_err());
    }
}
