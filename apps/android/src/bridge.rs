//! Android platform bridge (JNI/minimal): contracts the Rust core in
//! apps/android/src/lib.rs with platform APIs. Each function documents the
//! Android API it binds to and what is verified server-side instead.
//!
//! Status: signatures + validation logic implemented and unit-tested;
//! actual `ndk`/`jni` wiring requires the Android SDK (BLOCKED_EXTERNAL here).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationResult {
    pub package_name: String,
    pub version_code: u64,
    pub device_recognized: bool,
    pub raw_token: String, // opaque Play Integrity token — MUST be verified server-side
}

/// Client-side booleans are never trusted: the server must POST raw_token to
/// Google and record the verdict in device_attestations. This function only
/// checks structural validity before upload (fail fast, no security claim).
pub fn precheck_attestation(t: &AttestationResult, expected_pkg: &str) -> Result<(), &'static str> {
    if t.raw_token.is_empty() {
        return Err("empty integrity token");
    }
    if t.package_name != expected_pkg {
        return Err("package mismatch");
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpsSample {
    pub lat: f64,
    pub lon: f64,
    pub accuracy_m: f64,
    pub is_mock: bool,
    pub elapsed_realtime_ms: u64,
}

/// Fused Location Provider contract: high-accuracy request, freshness + mock
/// flag checks client-side; anomaly/impossible-travel scoring stays server-side.
pub fn precheck_gps(
    s: &GpsSample,
    max_age_ms: u64,
    now_ms: u64,
    accuracy_cap_m: f64,
) -> Result<(), &'static str> {
    if s.is_mock {
        return Err("mock provider enabled");
    }
    if now_ms.saturating_sub(s.elapsed_realtime_ms) > max_age_ms {
        return Err("stale fix");
    }
    if s.accuracy_m > accuracy_cap_m {
        return Err("poor accuracy: route to HR review, not fraud");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attestation_never_trusted_client_side() {
        let ok = AttestationResult {
            package_name: "id.attendance.guard".into(),
            version_code: 3,
            device_recognized: true,
            raw_token: "tok".into(),
        };
        assert!(precheck_attestation(&ok, "id.attendance.guard").is_ok());
        let bad = AttestationResult {
            raw_token: String::new(),
            ..ok.clone()
        };
        assert!(precheck_attestation(&bad, "id.attendance.guard").is_err());
    }
    #[test]
    fn mock_and_stale_gps_rejected_early() {
        let base = GpsSample {
            lat: -6.2,
            lon: 106.8,
            accuracy_m: 8.0,
            is_mock: false,
            elapsed_realtime_ms: 1000,
        };
        assert!(precheck_gps(&base, 5000, 2000, 50.0).is_ok());
        assert!(precheck_gps(
            &GpsSample {
                is_mock: true,
                ..base.clone()
            },
            5000,
            2000,
            50.0
        )
        .is_err());
        assert!(precheck_gps(&base, 500, 5000, 50.0).is_err());
    }
}
