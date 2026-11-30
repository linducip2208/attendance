//! Android business logic (Rust core for Slint UI + JNI bridge).
//! Online-only enforcement lives HERE and server-side: never mark success offline.
pub mod bridge;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Screen {
    Splash, Onboarding, Login, DeviceEnrollment, FaceEnrollment,
    Home, CheckIn, GpsVerify, FaceVerify, Liveness, Result, History, Profile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppState {
    pub screen: Screen,
    pub online: bool,
    pub employee_name: String,
    pub attendance_status: String,
}

impl Default for AppState {
    fn default() -> Self {
        Self { screen: Screen::Splash, online: false, employee_name: String::new(), attendance_status: "Not checked in".into() }
    }
}

/// MUST be called before showing any success UI. Offline => hard fail.
pub fn gate_online(online: bool) -> Result<(), &'static str> {
    if online { Ok(()) } else { Err("OFFLINE: attendance not recorded. Reconnect and retry — nothing was saved locally.") }
}

pub fn next_after_login(enrolled_device: bool, enrolled_face: bool) -> Screen {
    if !enrolled_device { Screen::DeviceEnrollment } else if !enrolled_face { Screen::FaceEnrollment } else { Screen::Home }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_never_succeeds() {
        assert!(gate_online(false).is_err());
        assert!(gate_online(true).is_ok());
    }
    #[test]
    fn login_routing() {
        assert_eq!(next_after_login(false, false), Screen::DeviceEnrollment);
        assert_eq!(next_after_login(true, false), Screen::FaceEnrollment);
        assert_eq!(next_after_login(true, true), Screen::Home);
    }
}
