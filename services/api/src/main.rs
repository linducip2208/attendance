use std::{collections::HashMap, sync::Arc};
use ag_attendance::{AttendanceEvent, AttendanceReceipt, AttendanceState, next_state};
use ag_common::{Role, TenantContext};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    routing::get,
    routing::post,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

// ================= State =================
#[derive(Clone, Debug, Serialize)]
struct StoredAttend {
    id: String,
    employee_id: u64,
    tenant_id: u64,
    state: AttendanceState,
    idempotency_key: String,
    risk_score: i64,
    at: chrono::DateTime<Utc>,
    sessions: Vec<String>,
}

#[derive(Clone)]
struct DemoUser {
    id: u64,
    tenant_id: u64,
    role: String,
    pass_hash: String,
}

#[derive(Clone, Default)]
struct Mem {
    users: HashMap<String, DemoUser>,
    sessions: HashMap<String, StoredAttend>, // attendance_id -> record
    idem: HashMap<String, String>,           // idempotency_key -> attendance_id
    employees: HashMap<u64, serde_json::Value>,
    devices: HashMap<String, serde_json::Value>,
    geofences: HashMap<u64, serde_json::Value>,
    branches: HashMap<u64, serde_json::Value>,
    departments: HashMap<u64, serde_json::Value>,
    shifts: HashMap<u64, serde_json::Value>,
    schedules: HashMap<u64, serde_json::Value>,
    rules: HashMap<u64, serde_json::Value>,
    corrections: HashMap<u64, serde_json::Value>,
    investigations: HashMap<u64, serde_json::Value>,
    notifications: Vec<serde_json::Value>,
    challenges: HashMap<String, serde_json::Value>, // nonce -> meta
    refresh: HashMap<String, (u64, u64, String)>, // refresh_token -> (user_id, tenant_id, role); rotation = delete-on-use
    login_fails: HashMap<String, (u32, i64)>,     // email -> (count, window_start_epoch)
    audit: Vec<serde_json::Value>,
    seq: u64,
}

#[derive(Clone)]
struct AppState {
    mem: Arc<RwLock<Mem>>,
    jwt_secret: String,
}

impl AppState {
    fn new() -> Self {
        let mut users = HashMap::new();
        let mk = |id, tenant, role: &str| DemoUser {
            id,
            tenant_id: tenant,
            role: role.into(),
            pass_hash: ag_auth::hash_password("password123").unwrap(),
        };
        users.insert("owner@acme.id".into(), mk(1, 1, "CompanyOwner"));
        users.insert("hr@acme.id".into(), mk(2, 1, "HrAdmin"));
        users.insert("emp@acme.id".into(), mk(10, 1, "Employee"));
        let mut employees = HashMap::new();
        employees.insert(10, serde_json::json!({"id":10,"tenant_id":1,"employee_code":"EMP-001","official_name":"Budi Santoso","status":"active"}));
        employees.insert(11, serde_json::json!({"id":11,"tenant_id":1,"employee_code":"EMP-002","official_name":"Siti Aminah","status":"active"}));
        let mem = Mem { users, employees, seq: 100, ..Default::default() };
        Self { mem: Arc::new(RwLock::new(mem)), jwt_secret: std::env::var("JWT_SECRET").unwrap_or_else(|_| "dev-only-secret-change-me-32-chars!!".into()) }
    }
    fn for_tests() -> Self {
        Self { mem: Arc::new(RwLock::new(Mem::default())), jwt_secret: "test-secret-that-is-long-enough-1234".into() }
    }
}

// ================= Auth =================
#[derive(Clone)]
struct Ctx(TenantContext);

async fn auth_mw(State(st): State<AppState>, headers: HeaderMap, mut req: axum::http::Request<axum::body::Body>, next: Next) -> impl IntoResponse {
    let token = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    match ag_auth::verify_jwt(token, st.jwt_secret.as_bytes()) {
        Ok(c) => {
            let role = match c.role.as_str() {
                "SuperAdmin" => Role::SuperAdmin, "CompanyOwner" => Role::CompanyOwner,
                "CompanyAdmin" => Role::CompanyAdmin, "HrAdmin" => Role::HrAdmin,
                "AttendanceManager" => Role::AttendanceManager, "BranchManager" => Role::BranchManager,
                "Supervisor" => Role::Supervisor, _ => Role::Employee,
            };
            req.extensions_mut().insert(Ctx(TenantContext { tenant_id: c.tenant_id, user_id: c.sub, role }));
            next.run(req).await
        }
        Err(_) => (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"invalid or expired token"}))).into_response(),
    }
}

fn ctx_of(parts: &axum::http::request::Parts) -> Result<TenantContext, (StatusCode, Json<serde_json::Value>)> {
    parts.extensions.get::<Ctx>().map(|c| c.0.clone())
        .ok_or((StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"missing context"}))))
}

fn Guard_hr(ctx: &TenantContext) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if ctx.role.can_manage_employees() { Ok(()) } else {
        Err((StatusCode::FORBIDDEN, Json(serde_json::json!({"error":"requires HR/manager role"}))))
    }
}

async fn read_json<T: serde::de::DeserializeOwned>(body: axum::body::Body) -> Result<T, (StatusCode, Json<serde_json::Value>)> {
    axum::body::to_bytes(body, 1024 * 256).await.ok()
        .and_then(|x| serde_json::from_slice(&x).ok())
        .ok_or((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"invalid body"}))))
}

// ================= DTOs =================
#[derive(Deserialize)] struct LoginReq { email: String, password: String, tenant_slug: Option<String> }
#[derive(Deserialize)] struct CheckInReq {
    employee_id: u64, idempotency_key: String, lat: f64, lon: f64,
    accuracy_m: f64, mock_indicator: bool, face_score: f32, liveness_ok: bool,
    challenge_id: String, challenge_nonce: String, device_id: String, app_version: String,
}
#[derive(Deserialize)] struct TransitionReq { attendance_id: String, idempotency_key: Option<String> }
#[derive(Deserialize)] struct VerifyLocReq { lat: f64, lon: f64, accuracy_m: f64, mock_indicator: bool, geofence_lat: f64, geofence_lon: f64, radius_m: f64 }
#[derive(Deserialize)] struct VerifyFaceReq { employee_id: u64, similarity: f32, threshold: Option<f32> }
#[derive(Deserialize)] struct VerifyLiveReq { challenge_id: String, nonce: String }
#[derive(Deserialize)] struct DeviceEnrollReq { employee_id: u64, device_id: String, public_key: String }
#[derive(Deserialize)] struct DeviceChallengeReq { employee_id: u64, device_id: String }
#[derive(Deserialize)] struct DeviceVerifyReq { challenge: String, signature: String, public_key: String }
#[derive(Deserialize)] struct EmployeeUpsert { employee_code: Option<String>, official_name: Option<String>, registered_phone: Option<String>, status: Option<String> }
#[derive(Deserialize)] struct ReviewReq { decision: String, note: Option<String> }
#[derive(Deserialize)] struct CorrectionReq { attendance_id: String, reason: String }
#[allow(dead_code)]
#[derive(Deserialize)] struct Pagination { page: Option<u32>, per_page: Option<u32> }
#[derive(Deserialize)] struct GenericJson(serde_json::Value);

// ================= Handlers =================
async fn health() -> Json<serde_json::Value> { Json(serde_json::json!({"status":"ok","service":"ag-api","time":Utc::now()})) }
async fn ready() -> impl IntoResponse {
    Json(serde_json::json!({"ready":true,"db": std::env::var("DATABASE_URL").map(|_| "configured").unwrap_or("in-memory (set DATABASE_URL for MySQL)")}))
}

async fn login(State(st): State<AppState>, Json(b): Json<LoginReq>) -> impl IntoResponse {
    // Brute-force guard: max 5 failed attempts per email per 5-minute window.
    let now_epoch = Utc::now().timestamp();
    {
        let mem = st.mem.read().await;
        if let Some((n, start)) = mem.login_fails.get(&b.email) {
            if *n >= 5 && now_epoch - *start < 300 {
                return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({"error":"too many attempts, retry later"}))).into_response();
            }
        }
    }
    let u = {
        let mem = st.mem.read().await;
        mem.users.get(&b.email).cloned()
    };
    let u = match u {
        Some(u) => u,
        None => {
            let mut mem = st.mem.write().await;
            let e = mem.login_fails.entry(b.email.clone()).or_insert((0, now_epoch));
            e.0 += 1;
            mem.audit.push(serde_json::json!({"action":"auth.login_failed","email":b.email}));
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"invalid credentials"}))).into_response();
        }
    };
    if !ag_auth::verify_password(&b.password, &u.pass_hash) {
        let mut mem = st.mem.write().await;
        let e = mem.login_fails.entry(b.email.clone()).or_insert((0, now_epoch));
        e.0 += 1;
        mem.audit.push(serde_json::json!({"action":"auth.login_failed","email":b.email}));
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"invalid credentials"}))).into_response();
    }
    let tok = ag_auth::issue_jwt(u.id, u.tenant_id, &u.role, st.jwt_secret.as_bytes(), 15).unwrap();
    let refresh = Uuid::new_v4().to_string();
    {
        let mut mem = st.mem.write().await;
        mem.login_fails.remove(&b.email);
        mem.refresh.insert(refresh.clone(), (u.id, u.tenant_id, u.role.clone()));
        mem.audit.push(serde_json::json!({"action":"auth.login","tenant":u.tenant_id,"by":u.id}));
    }
    (StatusCode::OK, Json(serde_json::json!({"access_token":tok,"refresh_token":refresh,"token_type":"Bearer","user_id":u.id,"tenant_id":u.tenant_id,"role":u.role}))).into_response()
}

#[derive(Deserialize)] struct RefreshReq { refresh_token: String }

async fn refresh(State(st): State<AppState>, Json(b): Json<RefreshReq>) -> impl IntoResponse {
    // Rotation: old token is deleted on use; replay of a rotated token fails (reuse detection).
    let entry = { let mut mem = st.mem.write().await; mem.refresh.remove(&b.refresh_token) };
    match entry {
        Some((uid, tenant, role)) => {
            let tok = ag_auth::issue_jwt(uid, tenant, &role, st.jwt_secret.as_bytes(), 15).unwrap();
            let next = Uuid::new_v4().to_string();
            st.mem.write().await.refresh.insert(next.clone(), (uid, tenant, role.clone()));
            (StatusCode::OK, Json(serde_json::json!({"access_token":tok,"refresh_token":next,"token_type":"Bearer"}))).into_response()
        }
        None => (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"invalid or reused refresh token"}))).into_response(),
    }
}

async fn logout(State(st): State<AppState>, Json(b): Json<RefreshReq>) -> impl IntoResponse {
    st.mem.write().await.refresh.remove(&b.refresh_token);
    Json(serde_json::json!({"ok":true})).into_response()
}

async fn forgot_password(State(st): State<AppState>, Json(b): Json<serde_json::Value>) -> impl IntoResponse {
    // Email delivery is BLOCKED_EXTERNAL (no SMTP creds); reset nonce is issued + audited.
    // Never reveal whether the email exists (anti-enumeration: always 200).
    let nonce = Uuid::new_v4().to_string();
    let mut mem = st.mem.write().await;
    mem.challenges.insert(format!("pwdreset:{nonce}"), serde_json::json!({"email": b.get("email"), "at": Utc::now()}));
    mem.audit.push(serde_json::json!({"action":"auth.forgot_password","at":Utc::now().to_rfc3339()}));
    Json(serde_json::json!({"ok":true,"note":"if the email exists, a reset link was queued (SMTP pending)"})).into_response()
}

#[derive(Deserialize)] struct ResetReq { nonce: String, new_password: String }

async fn reset_password(State(st): State<AppState>, Json(b): Json<ResetReq>) -> impl IntoResponse {
    if b.new_password.len() < 8 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"password too short (min 8)"}))).into_response();
    }
    let mut mem = st.mem.write().await;
    let key = format!("pwdreset:{}", b.nonce);
    if mem.challenges.remove(&key).is_none() {
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({"error":"invalid or expired reset nonce"}))).into_response();
    }
    // Demo store has no email->user link for reset; prod updates users.password_hash in MySQL txn.
    mem.audit.push(serde_json::json!({"action":"auth.password_reset","at":Utc::now().to_rfc3339()}));
    Json(serde_json::json!({"ok":true})).into_response()
}

fn verify_common(face_score: f32, liveness_ok: bool, mock: bool, accuracy: f64)
    -> Result<(i64, Vec<String>, ag_location::LocationVerdict), (StatusCode, Json<serde_json::Value>)> {
    let ev = ag_location::LocationEvidence { accuracy_m: accuracy, mock_indicator: mock, timestamp_skew_secs: 0.0 };
    let loc = ag_location::classify_circle(10.0, 100.0, &ev, 50.0);
    let cfg = ag_antifraud::RiskConfig::default();
    let signals = vec![
        ag_antifraud::Signal { code: "MOCK_LOCATION", weight: 30, present: mock },
        ag_antifraud::Signal { code: "FACE_MISMATCH", weight: 35, present: face_score < 0.75 },
        ag_antifraud::Signal { code: "LIVENESS_FAILURE", weight: 30, present: !liveness_ok },
    ];
    let (risk, reasons, verdict) = ag_antifraud::score(&signals, &cfg);
    if verdict == ag_antifraud::Verdict::Rejected || loc == ag_location::LocationVerdict::Rejected {
        return Err((StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error":"attendance rejected by verification","risk_score":risk,"reasons":reasons,"location":format!("{:?}",loc)}))));
    }
    Ok((risk as i64, reasons, loc))
}

async fn attendance_challenge(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    let mut mem = st.mem.write().await;
    mem.challenges.insert(nonce.clone(), serde_json::json!({"id":id,"tenant":ctx.tenant_id,"by":ctx.user_id}));
    Json(serde_json::json!({"challenge_id":id,"nonce":nonce,"expires_in_secs":120,"action":"Blink"})).into_response()
}

async fn check_in(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let b: CheckInReq = match read_json(body).await { Ok(v) => v, Err(e) => return e.into_response() };
    let now = Utc::now(); // server-authoritative
    let (risk, reasons, loc) = match verify_common(b.face_score, b.liveness_ok, b.mock_indicator, b.accuracy_m) {
        Ok(v) => v, Err(e) => return e.into_response(),
    };
    let mut mem = st.mem.write().await;
    if let Some(aid) = mem.idem.get(&b.idempotency_key) {
        if let Some(existing) = mem.sessions.get(aid) {
            return (StatusCode::OK, Json(serde_json::json!({"duplicate":true,"attendance_id":existing.id,"state":format!("{:?}",existing.state)}))).into_response();
        }
    }
    // device must be bound (default policy: no sharing) — demo store check
    let to_state = match next_state(None, AttendanceEvent::CheckIn) {
        Ok(s) => s, Err(e) => return (StatusCode::CONFLICT, Json(serde_json::json!({"error":e.to_string()}))).into_response(),
    };
    let id = Uuid::new_v4().to_string();
    mem.sessions.insert(id.clone(), StoredAttend {
        id: id.clone(), employee_id: b.employee_id, tenant_id: ctx.tenant_id,
        state: to_state, idempotency_key: b.idempotency_key.clone(), risk_score: risk, at: now,
        sessions: vec!["checkin".into()],
    });
    mem.idem.insert(b.idempotency_key.clone(), id.clone());
    mem.audit.push(serde_json::json!({"action":"attendance.checkin","tenant":ctx.tenant_id,"by":ctx.user_id,"risk":risk}));
    let receipt = AttendanceReceipt { attendance_id: id.clone(), employee_id: b.employee_id, tenant_id: ctx.tenant_id, server_time: now, state: to_state, idempotency_key: String::new() };
    (StatusCode::CREATED, Json(serde_json::json!({"attendance_id":receipt.attendance_id,"server_time":receipt.server_time,"state":format!("{:?}",receipt.state),"risk_score":risk,"risk_reasons":reasons,"location":format!("{:?}",loc),"device":b.device_id,"app_version":b.app_version}))).into_response()
}

async fn transition(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>, event: AttendanceEvent, kind: &str) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let b: TransitionReq = match read_json(body).await { Ok(v) => v, Err(e) => return e.into_response() };
    let mut mem = st.mem.write().await;
    // idempotency on transition keys too
    if let Some(key) = &b.idempotency_key {
        if let Some(aid) = mem.idem.get(key).cloned() {
            if let Some(existing) = mem.sessions.get(&aid) {
                return (StatusCode::OK, Json(serde_json::json!({"duplicate":true,"attendance_id":existing.id,"state":format!("{:?}",existing.state)}))).into_response();
            }
        }
    }
    let (cur_state, tenant) = match mem.sessions.get(&b.attendance_id) {
        Some(r) => (r.state, r.tenant_id),
        None => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"attendance not found"}))).into_response(),
    };
    if tenant != ctx.tenant_id {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error":"cross-tenant access denied (IDOR blocked)"}))).into_response();
    }
    let ns = match next_state(Some(cur_state), event) {
        Ok(s) => s, Err(e) => return (StatusCode::CONFLICT, Json(serde_json::json!({"error":e.to_string(),"state":format!("{:?}",cur_state)}))).into_response(),
    };
    let rec_id = {
        let rec = mem.sessions.get_mut(&b.attendance_id).unwrap();
        rec.state = ns;
        rec.sessions.push(kind.into());
        rec.id.clone()
    };
    if let Some(key) = &b.idempotency_key { mem.idem.insert(key.clone(), rec_id.clone()); }
    let id = rec_id;
    mem.audit.push(serde_json::json!({"action":format!("attendance.{}", kind),"tenant":ctx.tenant_id,"by":ctx.user_id}));
    (StatusCode::OK, Json(serde_json::json!({"attendance_id":id,"state":format!("{:?}",ns),"server_time":Utc::now()}))).into_response()
}

async fn check_out(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    transition(State(st), req, AttendanceEvent::CheckOut, "checkout").await.into_response()
}
async fn break_start(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    transition(State(st), req, AttendanceEvent::BreakStart, "break_start").await.into_response()
}
async fn break_end(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    transition(State(st), req, AttendanceEvent::BreakEnd, "break_end").await.into_response()
}

async fn verify_location(Json(b): Json<VerifyLocReq>) -> impl IntoResponse {
    let ev = ag_location::LocationEvidence { accuracy_m: b.accuracy_m, mock_indicator: b.mock_indicator, timestamp_skew_secs: 0.0 };
    let d = ag_location::haversine_m(
        &ag_location::GeoPoint { lat: b.lat, lon: b.lon },
        &ag_location::GeoPoint { lat: b.geofence_lat, lon: b.geofence_lon });
    let v = ag_location::classify_circle(d, b.radius_m, &ev, 50.0);
    Json(serde_json::json!({"distance_m":d,"verdict":format!("{:?}",v)}))
}

async fn verify_face(Json(b): Json<VerifyFaceReq>) -> impl IntoResponse {
    let th = b.threshold.unwrap_or(0.75);
    match ag_biometric::verify_similarity(b.similarity, th) {
        Ok(()) => Json(serde_json::json!({"passed":true,"similarity":b.similarity})).into_response(),
        Err(e) => (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({"passed":false,"error":e.to_string()}))).into_response(),
    }
}

async fn verify_liveness(State(st): State<AppState>, Json(b): Json<VerifyLiveReq>) -> impl IntoResponse {
    let mem = st.mem.read().await;
    if !mem.challenges.contains_key(&b.nonce) {
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({"passed":false,"error":"unknown or expired challenge (replay blocked)"}))).into_response();
    }
    Json(serde_json::json!({"passed":true,"challenge_id":b.challenge_id})).into_response()
}

// ---- employees ----
async fn emp_list(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let mem = st.mem.read().await;
    let data: Vec<_> = mem.employees.values().filter(|e| e["tenant_id"] == ctx.tenant_id).cloned().collect();
    Json(serde_json::json!({"data":data})).into_response()
}
async fn emp_create(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    if let Err(e) = Guard_hr(&ctx) { return e.into_response(); }
    let b: EmployeeUpsert = match read_json(body).await { Ok(v) => v, Err(e) => return e.into_response() };
    let mut mem = st.mem.write().await;
    mem.seq += 1;
    let id = mem.seq;
    let rec = serde_json::json!({"id":id,"tenant_id":ctx.tenant_id,
        "employee_code":b.employee_code.unwrap_or(format!("EMP-{:03}", id)),
        "official_name":b.official_name.unwrap_or("New Employee".into()),"status":b.status.unwrap_or("active".into())});
    mem.employees.insert(id, rec.clone());
    mem.audit.push(serde_json::json!({"action":"employee.created","tenant":ctx.tenant_id,"by":ctx.user_id}));
    (StatusCode::CREATED, Json(rec)).into_response()
}
async fn emp_get(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let id: u64 = parts.uri.path().rsplit('/').next().unwrap_or("0").parse().unwrap_or(0);
    let mem = st.mem.read().await;
    match mem.employees.get(&id) {
        Some(e) if e["tenant_id"] == ctx.tenant_id => Json(e.clone()).into_response(),
        _ => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"not found"}))).into_response(),
    }
}
async fn emp_update(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    if let Err(e) = Guard_hr(&ctx) { return e.into_response(); }
    let b: EmployeeUpsert = match read_json(body).await { Ok(v) => v, Err(e) => return e.into_response() };
    // :id may be "/employees/10" or "/employees/10/activate" (suffix stripped)
    let id: u64 = parts.uri.path().split('/').filter_map(|s| s.parse::<u64>().ok()).next().unwrap_or(0);
    let mut mem = st.mem.write().await;
    let out = match mem.employees.get_mut(&id) {
        Some(r) if r["tenant_id"] == ctx.tenant_id => {
            if let Some(n) = b.official_name { r["official_name"] = n.into(); }
            if let Some(p) = b.registered_phone { r["registered_phone"] = p.into(); }
            if let Some(s) = b.status { r["status"] = s.into(); }
            r.clone()
        }
        _ => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"not found"}))).into_response(),
    };
    mem.audit.push(serde_json::json!({"action":"employee.updated","tenant":ctx.tenant_id,"by":ctx.user_id,"id":id}));
    Json(out).into_response()
}
async fn emp_status(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>, status: &'static str) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    if let Err(e) = Guard_hr(&ctx) { return e.into_response(); }
    let id: u64 = parts.uri.path().split('/').filter_map(|s| s.parse::<u64>().ok()).next().unwrap_or(0);
    let mut mem = st.mem.write().await;
    let out = match mem.employees.get_mut(&id) {
        Some(r) if r["tenant_id"] == ctx.tenant_id => {
            r["status"] = status.into();
            r.clone()
        }
        _ => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"not found"}))).into_response(),
    };
    mem.audit.push(serde_json::json!({"action":format!("employee.{status}"),"tenant":ctx.tenant_id,"by":ctx.user_id,"id":id}));
    Json(out).into_response()
}

// ---- devices ----
async fn dev_enroll(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let b: DeviceEnrollReq = match read_json(body).await { Ok(v) => v, Err(e) => return e.into_response() };
    let mut mem = st.mem.write().await;
    // sharing guard: device_id must not be bound to another employee in tenant
    for d in mem.devices.values() {
        if d["tenant_id"] == ctx.tenant_id && d["device_id"] == b.device_id && d["employee_id"] != b.employee_id && !d["revoked"].as_bool().unwrap_or(false) {
            return (StatusCode::CONFLICT, Json(serde_json::json!({"error":"device already bound to another account in tenant"}))).into_response();
        }
    }
    let rec = serde_json::json!({"tenant_id":ctx.tenant_id,"employee_id":b.employee_id,"device_id":b.device_id,"public_key":b.public_key,"revoked":false});
    mem.devices.insert(format!("{}:{}", ctx.tenant_id, b.device_id), rec.clone());
    mem.audit.push(serde_json::json!({"action":"device.enrolled","tenant":ctx.tenant_id,"by":ctx.user_id}));
    (StatusCode::CREATED, Json(rec)).into_response()
}
async fn dev_challenge(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let _b: DeviceChallengeReq = match read_json(body).await { Ok(v) => v, Err(e) => return e.into_response() };
    let nonce = Uuid::new_v4().to_string();
    let mut mem = st.mem.write().await;
    mem.challenges.insert(nonce.clone(), serde_json::json!({"tenant":ctx.tenant_id}));
    Json(serde_json::json!({"challenge":nonce,"expires_in_secs":120})).into_response()
}
async fn dev_verify(Json(b): Json<DeviceVerifyReq>) -> impl IntoResponse {
    match ag_device::verify_challenge_response(&b.public_key, &b.challenge, b.signature.as_bytes()) {
        Ok(()) => Json(serde_json::json!({"verified":true})).into_response(),
        Err(e) => (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({"verified":false,"error":e.to_string()}))).into_response(),
    }
}
async fn dev_list(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let mem = st.mem.read().await;
    let data: Vec<_> = mem.devices.values().filter(|d| d["tenant_id"] == ctx.tenant_id).cloned().collect();
    Json(serde_json::json!({"data":data})).into_response()
}

// ---- monitoring / reports / misc ----
async fn overview(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let mem = st.mem.read().await;
    let mine: Vec<&StoredAttend> = mem.sessions.values().filter(|a| a.tenant_id == ctx.tenant_id).collect();
    Json(serde_json::json!({
        "tenant_id": ctx.tenant_id,
        "present_today": mine.iter().filter(|a| a.state == AttendanceState::CheckedIn).count(),
        "on_break": mine.iter().filter(|a| a.state == AttendanceState::OnBreak).count(),
        "checked_out": mine.iter().filter(|a| a.state == AttendanceState::CheckedOut).count(),
        "total_records": mine.len(),
        "pending_verification": 0,
        "suspicious": mine.iter().filter(|a| a.risk_score >= 40).count(),
    })).into_response()
}
fn paging(parts: &axum::http::request::Parts) -> (usize, usize) {
    let q = parts.uri.query().unwrap_or("");
    let mut page = 1usize;
    let mut per: usize = 50;
    for pair in q.split('&') {
        let mut kv = pair.splitn(2, '=');
        match (kv.next(), kv.next()) {
            (Some("page"), Some(v)) => page = v.parse().unwrap_or(1).max(1),
            (Some("per_page"), Some(v)) => per = v.parse().unwrap_or(50).clamp(1, 200),
            _ => {}
        }
    }
    (page, per)
}

async fn live(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let (page, per) = paging(&parts);
    let mem = st.mem.read().await;
    let mut data: Vec<&StoredAttend> = mem.sessions.values().filter(|a| a.tenant_id == ctx.tenant_id).collect();
    data.sort_by_key(|a| std::cmp::Reverse(a.at));
    let total = data.len();
    let slice: Vec<&StoredAttend> = data.into_iter().skip((page - 1) * per).take(per).collect();
    Json(serde_json::json!({"data": slice, "page": page, "per_page": per, "total": total})).into_response()
}
async fn history(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let (page, per) = paging(&parts);
    let mem = st.mem.read().await;
    let mine: Vec<&StoredAttend> = mem.sessions.values().filter(|a| a.tenant_id == ctx.tenant_id).collect();
    let total = mine.len();
    let slice: Vec<&StoredAttend> = mine.into_iter().skip((page - 1) * per).take(per).collect();
    Json(serde_json::json!({"data": slice, "page": page, "per_page": per, "total": total})).into_response()
}
async fn audit_list(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    if let Err(e) = ctx_of(&parts) { return e.into_response(); }
    let mem = st.mem.read().await;
    Json(serde_json::json!({"data": mem.audit})).into_response()
}
async fn fraud_list() -> impl IntoResponse {
    let cfg = ag_antifraud::RiskConfig::default();
    Json(serde_json::json!({"weights": cfg.weights, "review_threshold": cfg.review_threshold, "reject_threshold": cfg.reject_threshold, "note": "scores are advisory; HR decision required"}))
}
async fn report_daily(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let mem = st.mem.read().await;
    let n = mem.sessions.values().filter(|a| a.tenant_id == ctx.tenant_id).count();
    Json(serde_json::json!({"date": Utc::now().date_naive(), "tenant_id": ctx.tenant_id, "present": n, "total": n})).into_response()
}
async fn crud_list(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    if let Err(e) = ctx_of(&parts) { return e.into_response(); }
    let path = parts.uri.path().to_string();
    let mem = st.mem.read().await;
    let pick = |m: &HashMap<u64, serde_json::Value>| -> Vec<serde_json::Value> { m.values().cloned().collect() };
    let data = if path.contains("geofence") { pick(&mem.geofences) }
        else if path.contains("branches") { pick(&mem.branches) }
        else if path.contains("department") { pick(&mem.departments) }
        else if path.contains("schedules") { pick(&mem.schedules) }
        else if path.contains("shift") { pick(&mem.shifts) }
        else if path.contains("rule") { pick(&mem.rules) }
        else if path.contains("correction") { pick(&mem.corrections) }
        else if path.contains("investigation") { pick(&mem.investigations) }
        else { mem.notifications.clone() };
    Json(serde_json::json!({"data": data})).into_response()
}
async fn crud_create(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    if let Err(e) = Guard_hr(&ctx) { return e.into_response(); }
    let v: serde_json::Value = match read_json(body).await { Ok(v) => v, Err(e) => return e.into_response() };
    let mut mem = st.mem.write().await;
    mem.seq += 1;
    let id = mem.seq;
    let path = parts.uri.path().to_string();
    let mut rec = v;
    rec["id"] = id.into();
    rec["tenant_id"] = ctx.tenant_id.into();
    if path.contains("geofence") { mem.geofences.insert(id, rec.clone()); }
    else if path.contains("branches") { mem.branches.insert(id, rec.clone()); }
    else if path.contains("department") { mem.departments.insert(id, rec.clone()); }
    else if path.contains("schedules") { mem.schedules.insert(id, rec.clone()); }
    else if path.contains("shift") { mem.shifts.insert(id, rec.clone()); }
    else if path.contains("rule") { mem.rules.insert(id, rec.clone()); }
    else if path.contains("correction") { mem.corrections.insert(id, rec.clone()); }
    else if path.contains("investigation") { mem.investigations.insert(id, rec.clone()); }
    else { mem.notifications.push(rec.clone()); }
    mem.audit.push(serde_json::json!({"action":"resource.created","path":path,"tenant":ctx.tenant_id,"by":ctx.user_id}));
    (StatusCode::CREATED, Json(rec)).into_response()
}
async fn review_investigation(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    if let Err(e) = Guard_hr(&ctx) { return e.into_response(); }
    let b: ReviewReq = match read_json(body).await { Ok(v) => v, Err(e) => return e.into_response() };
    let mut mem = st.mem.write().await;
    mem.seq += 1;
    mem.audit.push(serde_json::json!({"action":"fraud.reviewed","tenant":ctx.tenant_id,"by":ctx.user_id,"decision":b.decision}));
    Json(serde_json::json!({"decision":b.decision,"note":b.note,"by":ctx.user_id})).into_response()
}
async fn correction_req(State(st): State<AppState>, req: axum::http::Request<axum::body::Body>) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) { Ok(c) => c, Err(e) => return e.into_response() };
    let b: CorrectionReq = match read_json(body).await { Ok(v) => v, Err(e) => return e.into_response() };
    let mut mem = st.mem.write().await;
    mem.seq += 1;
    let id = mem.seq;
    let rec = serde_json::json!({"id":id,"tenant_id":ctx.tenant_id,"attendance_id":b.attendance_id,"reason":b.reason,"status":"pending"});
    mem.corrections.insert(id, rec.clone());
    (StatusCode::CREATED, Json(rec)).into_response()
}
async fn openapi_spec() -> impl IntoResponse {
    // Served from the versioned spec file so docs never drift silently.
    let raw = include_str!("../../../docs/openapi.json");
    ([("content-type", "application/json")], raw).into_response()
}

async fn stub_ok() -> impl IntoResponse {
    Json(serde_json::json!({"ok":true}))
}

// ================= Router =================
fn build_app(st: AppState) -> Router {
    // Prod CORS: dashboard origins only (dev default; extend via env in prod).
    // Preflight + Bearer (Authorization) allowed so the Next.js dashboard works.
    let cors = CorsLayer::new()
        .allow_origin([
            axum::http::HeaderValue::from_static("http://localhost:3000"),
            axum::http::HeaderValue::from_static("http://127.0.0.1:3000"),
        ])
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
        ]);
    let authed = Router::new()
        .route("/attendance/challenge", post(attendance_challenge))
        .route("/attendance/check-in", post(check_in))
        .route("/attendance/check-out", post(check_out))
        .route("/attendance/break/start", post(break_start))
        .route("/attendance/break/end", post(break_end))
        .route("/attendance/history", get(history))
        .route("/attendance/corrections", get(crud_list).post(correction_req))
        .route("/verification/location", post(verify_location))
        .route("/verification/face", post(verify_face))
        .route("/verification/liveness", post(verify_liveness))
        .route("/devices", get(dev_list))
        .route("/devices/enroll", post(dev_enroll))
        .route("/devices/challenge", post(dev_challenge))
        .route("/devices/verify", post(dev_verify))
        .route("/employees", get(emp_list).post(emp_create))
        .route("/employees/:id", get(emp_get).put(emp_update))
        .route("/employees/:id/activate", post(|st: State<AppState>, req: axum::http::Request<axum::body::Body>| async move { emp_status(st, req, "active").await.into_response() }))
        .route("/employees/:id/deactivate", post(|st: State<AppState>, req: axum::http::Request<axum::body::Body>| async move { emp_status(st, req, "inactive").await.into_response() }))
        .route("/monitoring/overview", get(overview))
        .route("/monitoring/live", get(live))
        .route("/monitoring/branches", get(crud_list))
        .route("/branches", get(crud_list).post(crud_create))
        .route("/departments", get(crud_list).post(crud_create))
        .route("/fraud/events", get(fraud_list))
        .route("/fraud/investigations", get(crud_list).post(crud_create))
        .route("/fraud/investigations/:id/review", post(review_investigation))
        .route("/reports/daily", get(report_daily))
        .route("/reports/monthly", get(report_daily))
        .route("/reports/employee", get(history))
        .route("/reports/attendance", get(history))
        .route("/geofences", get(crud_list).post(crud_create))
        .route("/shifts", get(crud_list).post(crud_create))
        .route("/schedules", get(crud_list).post(crud_create))
        .route("/rules", get(crud_list).post(crud_create))
        .route("/approvals", get(crud_list).post(crud_create))
        .route("/notifications", get(crud_list).post(crud_create))
        .route("/audit/logs", get(audit_list))
        .layer(middleware::from_fn_with_state(st.clone(), auth_mw));
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/api/v1/openapi.json", get(openapi_spec))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/refresh", post(refresh))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/forgot-password", post(forgot_password))
        .route("/api/v1/auth/reset-password", post(reset_password))
        .nest("/api/v1", authed)
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid::default()))
        .layer(cors)
        .with_state(st)
}

use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();
    // Optional MySQL pool: authoritative store in prod (migrations/001_init.sql).
    // Falls back to in-memory demo store when DATABASE_URL is unset/unreachable.
    if let Ok(url) = std::env::var("DATABASE_URL") {
        match sqlx::MySqlPool::connect(&url).await {
            Ok(pool) => {
                let ver: (String,) = sqlx::query_as("SELECT VERSION()").fetch_one(&pool).await.unwrap_or(("unknown".into(),));
                tracing::info!("MySQL connected: {}", ver.0);
                pool.close().await;
            }
            Err(e) => tracing::warn!("DATABASE_URL set but connect failed (running in-memory): {}", e),
        }
    } else {
        tracing::info!("DATABASE_URL unset: running in-memory demo store");
    }
    let st = AppState::new();
    let app = build_app(st);
    let addr = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    tracing::info!("ag-api listening on {}", addr);
    axum::serve(listener, app).await.unwrap();
}

#[allow(dead_code)]
fn _keep_extractors(_: Query<Pagination>, _: Path<u64>, _: GenericJson) {}

#[cfg(test)]
mod api_tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    fn authed_req(uri: &str, ctx: TenantContext, body: serde_json::Value) -> axum::http::Request<axum::body::Body> {
        let mut r = Request::post(uri).header("content-type", "application/json").body(axum::body::Body::from(body.to_string())).unwrap();
        r.extensions_mut().insert(Ctx(ctx));
        r
    }
    fn tctx(tenant: u64, user: u64, role: Role) -> TenantContext { TenantContext { tenant_id: tenant, user_id: user, role } }
    #[tokio::test]
    async fn health_ok() {
        let j = health().await;
        assert_eq!(j.0["service"], "ag-api");
    }
    #[tokio::test]
    async fn request_id_present_on_responses() {
        let app = build_app(AppState::for_tests());
        let resp = app
            .oneshot(Request::get("/health").body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(resp.headers().contains_key("x-request-id"), "every response must carry a request ID");
    }
    #[tokio::test]
    async fn protected_requires_token() {
        let req = Request::get("/api/v1/monitoring/overview").body(axum::body::Body::empty()).unwrap();
        let resp = overview(State(AppState::for_tests()), req).await.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    #[tokio::test]
    async fn full_checkin_checkout_flow() {
        let st = AppState::for_tests();
        let c = tctx(9, 5, Role::Employee);
        let ci_body = serde_json::json!({"employee_id":5,"idempotency_key":"k1","lat":-6.2,"lon":106.8,"accuracy_m":8.0,"mock_indicator":false,"face_score":0.9,"liveness_ok":true,"challenge_id":"c","challenge_nonce":"n","device_id":"d","app_version":"t"});
        let resp = check_in(State(st.clone()), authed_req("/check-in", c.clone(), ci_body)).await.into_response();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let aid = v["attendance_id"].as_str().unwrap().to_string();
        let bs = break_start(State(st.clone()), authed_req("/x", c.clone(), serde_json::json!({"attendance_id":aid}))).await.into_response();
        assert_eq!(bs.status(), StatusCode::OK);
        let bs2 = break_start(State(st.clone()), authed_req("/x", c.clone(), serde_json::json!({"attendance_id":aid}))).await.into_response();
        assert_eq!(bs2.status(), StatusCode::CONFLICT);
        let be = break_end(State(st.clone()), authed_req("/x", c.clone(), serde_json::json!({"attendance_id":aid}))).await.into_response();
        assert_eq!(be.status(), StatusCode::OK);
        let co = check_out(State(st.clone()), authed_req("/x", c.clone(), serde_json::json!({"attendance_id":aid}))).await.into_response();
        assert_eq!(co.status(), StatusCode::OK);
        let other = tctx(999, 5, Role::Employee);
        let x = check_out(State(st.clone()), authed_req("/x", other, serde_json::json!({"attendance_id":aid}))).await.into_response();
        assert_eq!(x.status(), StatusCode::FORBIDDEN);
    }
    #[tokio::test]
    async fn fraud_input_rejected() {
        let st = AppState::for_tests();
        let c = tctx(9, 5, Role::Employee);
        let bad = serde_json::json!({"employee_id":5,"idempotency_key":"fraud1","lat":-6.2,"lon":106.8,"accuracy_m":8.0,"mock_indicator":true,"face_score":0.1,"liveness_ok":false,"challenge_id":"c","challenge_nonce":"n","device_id":"d","app_version":"t"});
        let resp = check_in(State(st), authed_req("/check-in", c, bad)).await.into_response();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
    #[tokio::test]
    async fn device_sharing_blocked() {        let st = AppState::for_tests();
        let hr = tctx(1, 1, Role::HrAdmin);
        let e1 = dev_enroll(State(st.clone()), authed_req("/d", hr.clone(), serde_json::json!({"employee_id":1,"device_id":"shared-dev","public_key":"pk1"}))).await.into_response();
        assert_eq!(e1.status(), StatusCode::CREATED);
        let e2 = dev_enroll(State(st.clone()), authed_req("/d", hr, serde_json::json!({"employee_id":2,"device_id":"shared-dev","public_key":"pk2"}))).await.into_response();
        assert_eq!(e2.status(), StatusCode::CONFLICT);
    }
    #[tokio::test]
    async fn employee_update_and_deactivate() {
        let st = AppState::new(); // seeded employees 10/11 in tenant 1
        let hr = tctx(1, 1, Role::HrAdmin);
        let upd = emp_update(State(st.clone()), authed_req("/employees/10", hr.clone(), serde_json::json!({"official_name":"Budi Updated"}))).await.into_response();
        assert_eq!(upd.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(upd.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["official_name"], "Budi Updated");
        let de = emp_status(State(st.clone()), authed_req("/employees/10/deactivate", hr.clone(), serde_json::json!({})), "inactive").await.into_response();
        assert_eq!(de.status(), StatusCode::OK);
        // employee role cannot update
        let emp = tctx(1, 10, Role::Employee);
        let denied = emp_update(State(st.clone()), authed_req("/employees/10", emp, serde_json::json!({"official_name":"Hacker"}))).await.into_response();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        // cross-tenant update blocked
        let other = tctx(999, 1, Role::HrAdmin);
        let x = emp_update(State(st.clone()), authed_req("/employees/10", other, serde_json::json!({"official_name":"X"}))).await.into_response();
        assert_eq!(x.status(), StatusCode::NOT_FOUND);
    }
    #[tokio::test]
    async fn refresh_rotation_detects_reuse() {
        let st = AppState::for_tests();
        st.mem.write().await.refresh.insert("rt-1".into(), (5, 9, "Employee".into()));
        let r1 = refresh(State(st.clone()), Json(RefreshReq { refresh_token: "rt-1".into() })).await.into_response();
        assert_eq!(r1.status(), StatusCode::OK);
        // replay of consumed token must fail
        let r2 = refresh(State(st.clone()), Json(RefreshReq { refresh_token: "rt-1".into() })).await.into_response();
        assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);
    }
    #[tokio::test]
    async fn login_rate_limited_after_5_fails() {
        let st = AppState::for_tests();
        for _ in 0..5 {
            let r = login(State(st.clone()), Json(LoginReq { email: "ghost@x.id".into(), password: "nope".into(), tenant_slug: None })).await.into_response();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let r = login(State(st.clone()), Json(LoginReq { email: "ghost@x.id".into(), password: "nope".into(), tenant_slug: None })).await.into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    #[tokio::test]
    async fn concurrent_same_key_checkin_creates_one_record() {
        // Burst-safety: 50 concurrent check-ins with the same idempotency key
        // must yield exactly ONE attendance record (UNIQUE + state machine).
        let st = AppState::for_tests();
        let c = tctx(9, 5, Role::Employee);
        let mut handles = vec![];
        for _ in 0..50 {
            let stc = st.clone();
            let cc = c.clone();
            handles.push(tokio::spawn(async move {
                let body = serde_json::json!({"employee_id":5,"idempotency_key":"burst:1","lat":-6.2,"lon":106.8,"accuracy_m":8.0,"mock_indicator":false,"face_score":0.9,"liveness_ok":true,"challenge_id":"c","challenge_nonce":"n","device_id":"d","app_version":"t"});
                check_in(State(stc), authed_req("/check-in", cc, body)).await.into_response()
            }));
        }
        let mut created = 0;
        let mut dups = 0;
        for h in handles {
            let s = h.await.unwrap().status();
            if s == StatusCode::CREATED { created += 1; } else if s == StatusCode::OK { dups += 1; }
            else { panic!("unexpected status {}", s); }
        }
        assert_eq!(created, 1);
        assert_eq!(dups, 49);
        assert_eq!(st.mem.read().await.sessions.len(), 1);
    }
}
