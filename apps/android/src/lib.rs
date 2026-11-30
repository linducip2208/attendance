//! Android business logic (Rust core for Slint UI + JNI bridge).
//! Online-only enforcement lives HERE and server-side: never mark success offline.
pub mod bridge;
slint::include_modules!();
use serde::{Deserialize, Serialize};

/// Base URL of the backend. Emulator reaches the host via 10.0.2.2.
/// Override at compile time: AG_API_BASE=https://attendance.example.id
pub fn api_base() -> String {
    option_env!("AG_API_BASE")
        .unwrap_or("http://10.0.2.2:8080")
        .to_string()
}

/// Compatibility shim for Skia prebuilts on NDK 28.
///
/// Skia's prebuilt objects reference `std::__ndk1::__hash_memory`, which NDK
/// 28's libc++ no longer exports. The symbol is a plain deterministic memory
/// hash used by Skia's internal hash tables — any stable, well-distributed
/// hash is functionally correct here (FNV-1a 64, same family libc++ itself
/// uses for similar helpers). Defined locally in our cdylib so Skia's
/// undefined references resolve at load time; nothing else in the process
/// is affected.
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn _ZNSt6__ndk113__hash_memoryEPKvm(p: *const u8, n: libc_size_t) -> usize {
    // FNV-1a 64-bit over the byte range (null/empty => offset basis).
    let mut h: u64 = 0xcbf29ce484222325;
    if !p.is_null() {
        let bytes = unsafe { std::slice::from_raw_parts(p, n as usize) };
        for b in bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    h as usize
}

/// `unsigned long` on all Android targets (LP64 / ILP32-with-64-bit-long).
#[cfg(target_os = "android")]
#[allow(non_camel_case_types)]
type libc_size_t = u64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    token: String,
    employee_name: String,
}

/// In-memory session token (per process). Production hardening would move this
/// to Android Keystore-backed storage; memory-only is the honest interim step
/// (never written to disk/logs).
#[cfg(target_os = "android")]
static SESSION_TOKEN: std::sync::OnceLock<std::sync::Mutex<String>> = std::sync::OnceLock::new();

#[cfg(target_os = "android")]
fn set_session_token(tok: &str) {
    let m = SESSION_TOKEN.get_or_init(|| std::sync::Mutex::new(String::new()));
    if let Ok(mut g) = m.lock() {
        *g = tok.to_string();
    }
}

#[cfg(target_os = "android")]
fn get_session_token() -> Option<String> {
    SESSION_TOKEN
        .get()?
        .lock()
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.clone())
}

/// Attendance history for the signed-in employee, formatted for the Slint
/// history screen. Real API data; empty state when nothing is recorded.
#[cfg(target_os = "android")]
async fn api_history(base: &str, token: &str) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("client error: {e}"))?;
    let r = client
        .get(format!("{base}/api/v1/attendance/history?per_page=20"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .map_err(|e| format!("network error: {e}"))?;
    if !r.status().is_success() {
        return Err(format!("server error: {}", r.status()));
    }
    let v: serde_json::Value = r.json().await.map_err(|e| format!("bad response: {e}"))?;
    let items = v["data"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        return Ok("No attendance records yet.".to_string());
    }
    let mut out = String::new();
    for it in items.iter().take(20) {
        out.push_str(&format!(
            "{} | {} | risk {}\n",
            it["work_date"].as_str().unwrap_or("?"),
            it["state"].as_str().unwrap_or("?"),
            it["risk_score"].as_i64().unwrap_or(0)
        ));
    }
    Ok(out)
}

/// Real login against the backend. Returns the session or a displayable error.
/// Never fabricates success: transport errors stay errors.
pub async fn api_login(base: &str, email: &str, password: &str) -> Result<Session, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("client build: {e}"))?;
    let r = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({"email": email, "password": password}))
        .send()
        .await
        .map_err(|e| {
            if e.is_connect() {
                "OFFLINE: cannot reach server — attendance not recorded.".to_string()
            } else {
                format!("network error: {e}")
            }
        })?;
    if !r.status().is_success() {
        return Err("invalid credentials".to_string());
    }
    let v: serde_json::Value = r.json().await.map_err(|e| format!("bad response: {e}"))?;
    Ok(Session {
        token: v["access_token"].as_str().unwrap_or_default().to_string(),
        employee_name: format!("employee #{}", v["user_id"].as_u64().unwrap_or(0)),
    })
}

/// Android entry point (NativeActivity via android-activity backend).
/// Runs the Slint UI; login hits the real API; all failures are shown, never
/// masked as success. GPS/camera/Keystore capture remains NATIVE work
/// (documented BLOCKED) — check-in stays gated until wired.
#[cfg(target_os = "android")]
#[allow(dead_code)]
fn stage_marker(name: &str) {
    // No logcat on user builds without root: leave stage breadcrumbs in the
    // app-private files dir instead (read back with run-as/pull).
    let base = std::env::var("AG_FILES_DIR")
        .unwrap_or_else(|_| "/data/data/id.attendance.guard/files".to_string());
    let _ = std::fs::create_dir_all(&base);
    let _ = std::fs::write(format!("{base}/stage_{name}"), "ok");
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    stage_marker("00_entry");
    slint::android::init(app).unwrap();
    stage_marker("01_backend_init");
    let ui = App::new().unwrap();
    stage_marker("02_app_new");
    ui.set_online(true);
    ui.set_screen("login".into());
    ui.set_status("Sign in to start".into());
    let weak = ui.as_weak();
    ui.on_do_login(move |email, password| {
        let ui = weak.clone();
        let (email, password) = (email.to_string(), password.to_string());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let base = api_base();
            let out = rt.block_on(api_login(&base, &email, &password));
            if let Ok(s) = &out {
                set_session_token(&s.token);
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui.upgrade() {
                    match out {
                        Ok(s) => {
                            ui.set_employee_name(s.employee_name.into());
                            ui.set_status("Signed in — GPS binding pending for check-in".into());
                            ui.set_screen("home".into());
                        }
                        Err(e) => ui.set_status(e.into()),
                    }
                }
            });
        });
    });
    let weak2 = ui.as_weak();
    ui.on_do_check_in(move || {
        if let Some(ui) = weak2.upgrade() {
            // Honest gate: without Fused Location + Keystore bindings we must
            // NOT fabricate coordinates — check-in stays disabled server-side too
            // (device must be enrolled; GPS proof required).
            ui.set_status(
                "Check-in needs GPS + device binding (native integration pending)".into(),
            );
        }
    });
    let weak3 = ui.as_weak();
    ui.on_do_check_out(move || {
        if let Some(ui) = weak3.upgrade() {
            ui.set_status("Check-out needs an active session (complete GPS binding first)".into());
        }
    });
    let weak_go = ui.as_weak();
    ui.on_do_go_home(move || {
        if let Some(ui) = weak_go.upgrade() {
            ui.set_screen("home".into());
        }
    });
    /// Shared fetch: fills the history screen, used on navigation and refresh.
    fn fetch_history(ui_weak: slint::Weak<App>) {
        let ui = ui_weak.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let out = match get_session_token() {
                Some(t) => rt.block_on(api_history(&api_base(), &t)),
                None => Err("not signed in".to_string()),
            };
            #[cfg(target_os = "android")]
            {
                let summary = match &out {
                    Ok(txt) => format!("HISTORY_OK bytes={}", txt.len()),
                    Err(e) => format!("HISTORY_ERR {e}"),
                };
                let _ = std::fs::write(
                    "/data/data/id.attendance.guard/files/history_result.txt",
                    summary,
                );
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui.upgrade() {
                    match out {
                        Ok(txt) => ui.set_history_text(txt.into()),
                        Err(e) => ui.set_history_text(format!("Failed to load: {e}").into()),
                    }
                }
            });
        });
    }
    let weak_hist = ui.as_weak();
    ui.on_do_go_history(move || {
        if let Some(ui) = weak_hist.upgrade() {
            ui.set_screen("history".into());
            ui.set_history_text("Loading…".into());
        }
        // Load immediately on navigation (the UI has no other refresh trigger).
        fetch_history(weak_hist.clone());
    });
    let weak_h = ui.as_weak();
    ui.on_do_load_history(move || {
        fetch_history(weak_h.clone());
    });
    let weak_p = ui.as_weak();
    ui.on_do_go_profile(move || {
        if let Some(ui) = weak_p.upgrade() {
            ui.set_screen("profile".into());
        }
    });
    // Heartbeat: proves the Slint event loop pumps frames on-device.
    // Fires once, 2s after launch, and marks the status line.
    let weak4 = ui.as_weak();
    slint::Timer::single_shot(std::time::Duration::from_secs(2), move || {
        #[cfg(target_os = "android")]
        stage_marker("03_heartbeat");
        if let Some(ui) = weak4.upgrade() {
            ui.set_status("Sign in to start (ui-alive)".into());
        }
    });
    #[cfg(all(target_os = "android", debug_assertions))]
    e2e_autologin(&ui);
    #[cfg(target_os = "android")]
    stage_marker("04_before_run");
    ui.run().unwrap();
}

/// DEV/E2E-ONLY auto-login hook. Compiled into debug builds when the
/// AG_AUTOLOGIN_EMAIL / AG_AUTOLOGIN_PASSWORD env vars are set at build time
/// (e.g. emulator verification without manual typing). Uses the exact same
/// `api_login` path as the UI button. NEVER compiled into release builds.
#[cfg(all(target_os = "android", debug_assertions))]
fn e2e_autologin(ui: &App) {
    let (email, password) = match (
        option_env!("AG_AUTOLOGIN_EMAIL"),
        option_env!("AG_AUTOLOGIN_PASSWORD"),
    ) {
        (Some(e), Some(p)) => (e.to_string(), p.to_string()),
        _ => return,
    };
    stage_marker("05_autologin_start");
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let out = rt.block_on(api_login(&api_base(), &email, &password));
            if let Ok(s) = &out {
                set_session_token(&s.token);
            }
            out
        });
        let summary = match &outcome {
            Ok(Ok(s)) => format!("OK user={}", s.employee_name),
            Ok(Err(e)) => format!("ERR {e}"),
            Err(_) => "PANIC in autologin thread".to_string(),
        };
        let _ = std::fs::write(
            "/data/data/id.attendance.guard/files/autologin_result.txt",
            &summary,
        );
        let out_for_ui = match outcome {
            Ok(v) => v,
            Err(_) => Err("PANIC in autologin thread".to_string()),
        };
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                match out_for_ui {
                    Ok(s) => {
                        ui.set_employee_name(s.employee_name.into());
                        ui.set_status("Signed in (e2e autologin)".into());
                        ui.set_screen("home".into());
                    }
                    Err(e) => ui.set_status(e.into()),
                }
            }
        });
    });
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Screen {
    Splash,
    Onboarding,
    Login,
    DeviceEnrollment,
    FaceEnrollment,
    Home,
    CheckIn,
    GpsVerify,
    FaceVerify,
    Liveness,
    Result,
    History,
    Profile,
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
        Self {
            screen: Screen::Splash,
            online: false,
            employee_name: String::new(),
            attendance_status: "Not checked in".into(),
        }
    }
}

/// MUST be called before showing any success UI. Offline => hard fail.
pub fn gate_online(online: bool) -> Result<(), &'static str> {
    if online {
        Ok(())
    } else {
        Err("OFFLINE: attendance not recorded. Reconnect and retry — nothing was saved locally.")
    }
}

pub fn next_after_login(enrolled_device: bool, enrolled_face: bool) -> Screen {
    if !enrolled_device {
        Screen::DeviceEnrollment
    } else if !enrolled_face {
        Screen::FaceEnrollment
    } else {
        Screen::Home
    }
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
    #[test]
    fn slint_ui_instantiates_and_binds_state() {
        // Proves the Slint markup compiles AND links with Rust state.
        let ui = App::new().unwrap();
        ui.set_online(true);
        ui.set_employee_name("Budi Santoso".into());
        ui.set_status("Checked in".into());
        assert!(ui.get_online());
        assert_eq!(ui.get_employee_name(), "Budi Santoso");
    }
}
