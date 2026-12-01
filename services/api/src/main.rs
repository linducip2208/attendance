use std::net::SocketAddr;
use std::time::Duration;

use ag_attendance::AttendanceEvent;
use ag_common::{Role, TenantContext};
use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use chrono::{Datelike, Utc};
use serde::Deserialize;
use sqlx::MySqlPool;
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    timeout::TimeoutLayer,
};
use uuid::Uuid;

// ================= State =================
#[derive(Clone)]
struct AppState {
    pool: MySqlPool,
    jwt_secret: String,
}

// ================= Auth middleware =================
#[derive(Clone)]
struct Ctx(TenantContext);

async fn auth_mw(
    State(st): State<AppState>,
    headers: HeaderMap,
    mut req: axum::http::Request<axum::body::Body>,
    next: Next,
) -> impl IntoResponse {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    match ag_auth::verify_jwt(token, st.jwt_secret.as_bytes()) {
        Ok(c) => match Role::parse(&c.role) {
            // Unknown roles are rejected outright: never silently downgrade.
            Some(role) => {
                req.extensions_mut().insert(Ctx(TenantContext {
                    tenant_id: c.tenant_id,
                    user_id: c.sub,
                    role,
                }));
                next.run(req).await
            }
            None => (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error":"unknown role in token"})),
            )
                .into_response(),
        },
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"invalid or expired token"})),
        )
            .into_response(),
    }
}

fn ctx_of(
    parts: &axum::http::request::Parts,
) -> Result<TenantContext, (StatusCode, Json<serde_json::Value>)> {
    parts.extensions.get::<Ctx>().map(|c| c.0.clone()).ok_or((
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"error":"missing context"})),
    ))
}

fn guard_hr(ctx: &TenantContext) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if ctx.role.can_manage_employees() {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":"requires HR/manager role"})),
        ))
    }
}

fn rid(parts: &axum::http::request::Parts) -> Option<String> {
    parts
        .headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

/// Security headers on every response (defense in depth; HSTS is honored
/// once TLS terminates in front of this service).
async fn sec_headers(req: axum::http::Request<axum::body::Body>, next: Next) -> impl IntoResponse {
    let mut res = next.run(req).await.into_response();
    let h = res.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(self)"),
    );
    h.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    res
}

/// Password policy: minimum 8 chars with at least one letter and one digit.
/// Applies to employee creation, change, and reset (bootstrap demands 12+).
fn check_password_policy(pw: &str) -> Result<(), String> {
    if pw.len() < 8 {
        return Err("password too short (min 8)".into());
    }
    if pw.len() > 128 {
        return Err("password too long (max 128)".into());
    }
    let has_letter = pw.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    if !(has_letter && has_digit) {
        return Err("password must contain a letter and a digit".into());
    }
    Ok(())
}

/// Timing-attack mitigation: unknown emails cost the same Argon2 verification
/// as real ones, so response time reveals nothing about account existence.
/// The dummy hash is computed once per process.
fn dummy_verify(password: &str) {
    use std::sync::OnceLock;
    static DUMMY: OnceLock<String> = OnceLock::new();
    let h = DUMMY
        .get_or_init(|| ag_auth::hash_password("dummy-timing-mitigation-only").unwrap_or_default());
    if !h.is_empty() {
        let _ = ag_auth::verify_password(password, h);
    }
}

async fn read_json<T: serde::de::DeserializeOwned>(
    body: axum::body::Body,
) -> Result<T, (StatusCode, Json<serde_json::Value>)> {
    axum::body::to_bytes(body, 1024 * 256)
        .await
        .ok()
        .and_then(|x| serde_json::from_slice(&x).ok())
        .ok_or((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":"invalid body"})),
        ))
}

fn db_err(e: ag_db::DbError) -> (StatusCode, Json<serde_json::Value>) {
    match e {
        ag_db::DbError::NotFound => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error":"not found"})),
        ),
        ag_db::DbError::Conflict(m) => (StatusCode::CONFLICT, Json(serde_json::json!({"error":m}))),
        ag_db::DbError::Forbidden(m) => {
            (StatusCode::FORBIDDEN, Json(serde_json::json!({"error":m})))
        }
        ag_db::DbError::Validation(m) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":m})),
        ),
        ag_db::DbError::Unprocessable(m) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error":m})),
        ),
        ag_db::DbError::RateLimited(m) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"error":m})),
        ),
        ag_db::DbError::Sqlx(e) => {
            tracing::error!("db error: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"internal error"})),
            )
        }
    }
}

/// Identity ownership root (Phase D): the employee a caller may act as.
/// - HR/manager roles may target any employee IN THEIR TENANT (audited).
/// - Everyone else may act ONLY on the employee linked to their own user.
/// - tenant_id always comes from the JWT, never from the request body.
async fn authorize_employee(
    pool: &MySqlPool,
    ctx: &TenantContext,
    requested: Option<u64>,
) -> Result<u64, (StatusCode, Json<serde_json::Value>)> {
    if ctx.role.can_manage_employees() {
        if let Some(e) = requested {
            ag_db::org::emp_get(pool, ctx.tenant_id, e)
                .await
                .map_err(db_err)?;
            return Ok(e);
        }
    }
    let own = ag_db::org::emp_by_user(pool, ctx.tenant_id, ctx.user_id).await;
    match (requested, own) {
        (Some(e), Ok(o)) if e == o.id => Ok(e),
        (Some(_), _) => Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":"cannot act on another employee"})),
        )),
        (None, Ok(o)) => Ok(o.id),
        (None, Err(_)) => Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":"no employee linked to this account"})),
        )),
    }
}

// ================= DTOs =================
#[derive(Deserialize)]
struct LoginReq {
    email: String,
    password: String,
    tenant_slug: Option<String>,
}
#[derive(Deserialize)]
struct RefreshReq {
    refresh_token: String,
}
#[derive(Deserialize)]
struct ChangePwReq {
    old_password: String,
    new_password: String,
}
#[derive(Deserialize)]
struct ForgotReq {
    email: String,
    tenant_slug: Option<String>,
}
#[derive(Deserialize)]
struct ResetReq {
    token: String,
    new_password: String,
}
#[derive(Deserialize)]
struct ChallengeReq {
    employee_id: Option<u64>,
}
#[derive(Deserialize)]
struct CheckInReq {
    employee_id: Option<u64>,
    idempotency_key: String,
    lat: f64,
    lon: f64,
    accuracy_m: f64,
    mock_indicator: bool,
    face_score: f32,
    /// Informational only: NEVER trusted. Proof is the one-time liveness nonce.
    #[allow(dead_code)]
    liveness_ok: Option<bool>,
    /// One-time liveness nonce consumed atomically by check-in.
    challenge_nonce: String,
    device_id: String,
    app_version: String,
    client_fix_age_secs: Option<i64>,
    selfie_object_key: Option<String>,
    selfie_sha256: Option<String>,
}
#[derive(Deserialize)]
struct TransitionReq {
    attendance_id: u64,
    idempotency_key: Option<String>,
}
#[derive(Deserialize)]
struct VerifyLocReq {
    lat: f64,
    lon: f64,
    accuracy_m: f64,
    mock_indicator: bool,
    geofence_lat: f64,
    geofence_lon: f64,
    radius_m: f64,
}
#[derive(Deserialize)]
struct VerifyFaceReq {
    similarity: f32,
    threshold: Option<f32>,
}
#[derive(Deserialize)]
struct VerifyLiveReq {
    employee_id: Option<u64>,
    nonce: String,
}
#[derive(Deserialize)]
struct DeviceEnrollReq {
    employee_id: Option<u64>,
    device_id: String,
    public_key: String,
}
#[derive(Deserialize)]
struct DeviceChallengeReq {
    employee_id: Option<u64>,
    device_id: String,
}
#[derive(Deserialize)]
struct DeviceVerifyReq {
    employee_id: Option<u64>,
    device_id: String,
    challenge: String,
    /// base64 DER ECDSA signature over the challenge bytes
    signature: String,
}
#[derive(Deserialize)]
struct AttestReq {
    employee_id: Option<u64>,
    device_id: String,
    verdict: String,
    evidence: Option<serde_json::Value>,
}
#[derive(Deserialize)]
struct EmpCreateReq {
    email: String,
    password: Option<String>,
    employee_code: Option<String>,
    official_name: String,
    registered_phone: Option<String>,
    department_id: Option<u64>,
}
#[derive(Deserialize)]
struct EmpUpdateReq {
    official_name: Option<String>,
    registered_phone: Option<String>,
    status: Option<String>,
    #[serde(default)]
    department_id: Option<Option<u64>>,
}
#[derive(Deserialize)]
struct PhoneReq {
    new_phone: String,
}
#[derive(Deserialize)]
struct PhoneVerifyReq {
    request_id: u64,
    code: String,
}
#[derive(Deserialize)]
struct InvestReviewReq {
    decision: String,
    note: Option<String>,
}
#[derive(Deserialize)]
struct ShiftAssignReq {
    employee_id: u64,
    shift_id: u64,
    work_date: String,
}
#[derive(Deserialize)]
struct IdentityChangeReq {
    employee_id: Option<u64>,
    field_name: String,
    new_value: String,
}
#[derive(Deserialize)]
struct BioEnrollReq {
    employee_id: Option<u64>,
    template_ref: String,
    consent: bool,
}
#[derive(Deserialize)]
struct ShiftAssignItem {
    employee_id: u64,
    shift_id: u64,
    work_date: String,
}
#[derive(Deserialize)]
struct ShiftAssignBulkReq {
    items: Vec<ShiftAssignItem>,
}
#[derive(Deserialize)]
struct DeviceChangeReq {
    employee_id: Option<u64>,
    old_device_id: Option<String>,
    new_device_id: String,
}
#[derive(Deserialize)]
struct CorrectionReq {
    attendance_id: u64,
    reason: String,
}
#[derive(Deserialize)]
struct CorrectionReviewReq {
    approve: bool,
    note: Option<String>,
}

// ================= Handlers =================
async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status":"ok","service":"ag-api","time":Utc::now()}))
}
async fn ready(State(st): State<AppState>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").execute(&st.pool).await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({"ready":true}))).into_response(),
        Err(e) => {
            tracing::error!("readiness db ping failed: {}", e);
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"ready":false,"db":"unreachable"})),
            )
                .into_response()
        }
    }
}

/// Prometheus-text operational metrics (public, like /health and /ready:
/// uptime, build version, DB pool gauges — no tenant data).
async fn metrics(State(st): State<AppState>) -> impl IntoResponse {
    use std::sync::OnceLock;
    use std::time::Instant;
    static T0: OnceLock<Instant> = OnceLock::new();
    let up = T0.get_or_init(Instant::now).elapsed().as_secs();
    let body = format!(
        "# HELP ag_uptime_seconds Seconds since process start.\n\
         # TYPE ag_uptime_seconds counter\n\
         ag_uptime_seconds {up}\n\
         # HELP ag_version_info Build version (value is always 1).\n\
         # TYPE ag_version_info gauge\n\
         ag_version_info{{version=\"0.7.4\"}} 1\n\
         # HELP ag_db_pool_size Configured max DB connections.\n\
         # TYPE ag_db_pool_size gauge\n\
         ag_db_pool_size {}\n\
         # HELP ag_db_pool_idle Currently idle DB connections.\n\
         # TYPE ag_db_pool_idle gauge\n\
         ag_db_pool_idle {}\n",
        st.pool.options().get_max_connections(),
        st.pool.num_idle(),
    );
    ([("content-type", "text/plain; version=0.0.4")], body).into_response()
}

async fn login(
    State(st): State<AppState>,
    ip: Option<ConnectInfo<SocketAddr>>,
    Json(b): Json<LoginReq>,
) -> impl IntoResponse {
    let ip = ip
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "unknown".into());
    let user = ag_db::users::find_by_email(&st.pool, &b.email, b.tenant_slug.as_deref())
        .await
        .ok();
    // Unknown emails get the same throttle as known ones (counted by email),
    // without revealing existence: 401 while under the threshold, 429 after.
    let known = user.is_some();
    if !known {
        // Same-cost Argon2 work as the known-user path: no timing oracle.
        dummy_verify(&b.password);
        let _ = ag_db::users::record_login_attempt(&st.pool, &b.email, &ip, false).await;
        let window = (Utc::now() - chrono::Duration::minutes(15)).naive_utc();
        let fails = ag_db::users::recent_failures(&st.pool, &b.email, window)
            .await
            .unwrap_or(0);
        if fails >= 5 {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({"error":"too many attempts, retry later"})),
            )
                .into_response();
        }
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"invalid credentials"})),
        )
            .into_response();
    }
    let user = user.unwrap();
    if !user.is_active {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"invalid credentials"})),
        )
            .into_response();
    }
    if user
        .locked_until
        .map(|t| t > Utc::now().naive_utc())
        .unwrap_or(false)
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"error":"account locked, retry later"})),
        )
            .into_response();
    }
    if !ag_auth::verify_password(&b.password, &user.password_hash) {
        let _ = ag_db::users::record_login_attempt(&st.pool, &b.email, &ip, false).await;
        let window = (Utc::now() - chrono::Duration::minutes(15)).naive_utc();
        let fails = ag_db::users::recent_failures(&st.pool, &b.email, window)
            .await
            .unwrap_or(0);
        if fails >= 5 {
            let until = (Utc::now() + chrono::Duration::minutes(15)).naive_utc();
            let _ = ag_db::users::set_locked_until(&st.pool, user.id, Some(until)).await;
            let _ = ag_db::audit::append(
                &st.pool,
                user.tenant_id,
                user.id,
                "auth.locked",
                "user",
                &user.id.to_string(),
                serde_json::json!({"fails": fails}),
                None,
            )
            .await;
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({"error":"account locked, retry later"})),
            )
                .into_response();
        }
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"invalid credentials"})),
        )
            .into_response();
    }
    let _ = ag_db::users::record_login_attempt(&st.pool, &b.email, &ip, true).await;
    let _ = ag_db::users::set_locked_until(&st.pool, user.id, None).await;
    let tok = ag_auth::issue_jwt(
        user.id,
        user.tenant_id,
        &user.role,
        st.jwt_secret.as_bytes(),
        15,
    )
    .unwrap();
    let refresh = ag_db::tokens::new_raw_token();
    if ag_db::tokens::refresh_store(&st.pool, user.id, &refresh, 4320)
        .await
        .is_err()
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error":"internal error"})),
        )
            .into_response();
    }
    let _ = ag_db::audit::append(
        &st.pool,
        user.tenant_id,
        user.id,
        "auth.login",
        "user",
        &user.id.to_string(),
        serde_json::json!({}),
        None,
    )
    .await;
    (StatusCode::OK, Json(serde_json::json!({"access_token":tok,"refresh_token":refresh,"token_type":"Bearer","user_id":user.id,"tenant_id":user.tenant_id,"role":user.role}))).into_response()
}

async fn refresh(State(st): State<AppState>, Json(b): Json<RefreshReq>) -> impl IntoResponse {
    let uid = match ag_db::tokens::refresh_consume(&st.pool, &b.refresh_token).await {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error":"invalid or reused refresh token"})),
            )
                .into_response()
        }
    };
    let user = match sqlx_get_user_by_id(&st.pool, uid).await {
        Some(u) if u.is_active => u,
        _ => {
            let _ = ag_db::tokens::refresh_revoke_all_for_user(&st.pool, uid).await;
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error":"account unavailable"})),
            )
                .into_response();
        }
    };
    let tok = ag_auth::issue_jwt(
        user.id,
        user.tenant_id,
        &user.role,
        st.jwt_secret.as_bytes(),
        15,
    )
    .unwrap();
    let next = ag_db::tokens::new_raw_token();
    let _ = ag_db::tokens::refresh_store(&st.pool, user.id, &next, 4320).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({"access_token":tok,"refresh_token":next,"token_type":"Bearer"})),
    )
        .into_response()
}

async fn sqlx_get_user_by_id(pool: &MySqlPool, uid: u64) -> Option<ag_db::users::UserRow> {
    // tenant resolved from the row itself (refresh token is bound to the user).
    let r: Option<(u64,)> = sqlx::query_as("SELECT tenant_id FROM users WHERE id = ?")
        .bind(uid)
        .fetch_optional(pool)
        .await
        .ok()?;
    ag_db::users::get(pool, r?.0, uid).await.ok()
}

async fn logout(State(st): State<AppState>, Json(b): Json<RefreshReq>) -> impl IntoResponse {
    let _ = ag_db::tokens::refresh_revoke(&st.pool, &b.refresh_token).await;
    Json(serde_json::json!({"ok": true})).into_response()
}

/// Revokes ALL refresh tokens of the caller (all devices/sessions).
async fn logout_all(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let _ = ag_db::tokens::refresh_revoke_all_for_user(&st.pool, ctx.user_id).await;
    let _ = ag_db::audit::append(
        &st.pool,
        ctx.tenant_id,
        ctx.user_id,
        "auth.logout_all",
        "user",
        &ctx.user_id.to_string(),
        serde_json::json!({}),
        rid(&parts).as_deref(),
    )
    .await;
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn subscription(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match ag_db::org::subscription_of(&st.pool, ctx.tenant_id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn change_password(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: ChangePwReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    if let Err(m) = check_password_policy(&b.new_password) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":m})),
        )
            .into_response();
    }
    let user = match ag_db::users::get(&st.pool, ctx.tenant_id, ctx.user_id).await {
        Ok(u) => u,
        Err(e) => return db_err(e).into_response(),
    };
    if !ag_auth::verify_password(&b.old_password, &user.password_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"invalid credentials"})),
        )
            .into_response();
    }
    let hash = ag_auth::hash_password(&b.new_password)
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"internal"})),
            )
        })
        .unwrap();
    if ag_db::users::update_password(&st.pool, user.id, &hash)
        .await
        .is_err()
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error":"internal error"})),
        )
            .into_response();
    }
    let _ = ag_db::tokens::refresh_revoke_all_for_user(&st.pool, user.id).await;
    let _ = ag_db::audit::append(
        &st.pool,
        ctx.tenant_id,
        ctx.user_id,
        "auth.password_changed",
        "user",
        &ctx.user_id.to_string(),
        serde_json::json!({}),
        rid(&parts).as_deref(),
    )
    .await;
    Json(serde_json::json!({"ok":true})).into_response()
}

async fn forgot_password(
    State(st): State<AppState>,
    Json(b): Json<ForgotReq>,
) -> impl IntoResponse {
    // Anti-enumeration: always 200. Token is delivered via SMTP when configured
    // (BLOCKED_EXTERNAL here); RESET_DEBUG=1 exposes it for dev/test only.
    if let Ok(u) = ag_db::users::find_by_email(&st.pool, &b.email, b.tenant_slug.as_deref()).await {
        let raw = ag_db::tokens::new_raw_token();
        let _ = ag_db::tokens::reset_issue(&st.pool, u.id, &raw).await;
        let _ = ag_db::audit::append(
            &st.pool,
            u.tenant_id,
            u.id,
            "auth.forgot_password",
            "user",
            &u.id.to_string(),
            serde_json::json!({}),
            None,
        )
        .await;
        if std::env::var("RESET_DEBUG").as_deref() == Ok("1") {
            return Json(serde_json::json!({"ok":true,"debug_token":raw})).into_response();
        }
    }
    Json(serde_json::json!({"ok":true,"note":"if the email exists, a reset was queued (SMTP pending)"})).into_response()
}

async fn reset_password(State(st): State<AppState>, Json(b): Json<ResetReq>) -> impl IntoResponse {
    if let Err(m) = check_password_policy(&b.new_password) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":m})),
        )
            .into_response();
    }
    let uid = match ag_db::tokens::reset_consume(&st.pool, &b.token).await {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"error":"invalid or expired reset token"})),
            )
                .into_response()
        }
    };
    let hash = ag_auth::hash_password(&b.new_password)
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"internal"})),
            )
        })
        .unwrap();
    let _ = ag_db::users::update_password(&st.pool, uid, &hash).await;
    let _ = ag_db::tokens::refresh_revoke_all_for_user(&st.pool, uid).await;
    Json(serde_json::json!({"ok":true})).into_response()
}

// ---------- attendance ----------
async fn attendance_challenge(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: ChallengeReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let emp = match authorize_employee(&st.pool, &ctx, b.employee_id).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    match ag_db::tokens::challenge_issue(&st.pool, "liveness_challenges", ctx.tenant_id, emp, Some("Blink"), 2).await {
        Ok((id, nonce)) => Json(serde_json::json!({"challenge_id":id,"nonce":nonce,"expires_in_secs":120,"action":"Blink"})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn check_in(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: CheckInReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let emp = match authorize_employee(&st.pool, &ctx, b.employee_id).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let inp = ag_db::attendance::CheckInInput {
        tenant_id: ctx.tenant_id,
        employee_id: emp,
        actor_id: ctx.user_id,
        idempotency_key: b.idempotency_key,
        lat: b.lat,
        lon: b.lon,
        accuracy_m: b.accuracy_m,
        mock_indicator: b.mock_indicator,
        client_fix_age_secs: b.client_fix_age_secs,
        face_score: b.face_score,
        liveness_nonce: Some(b.challenge_nonce),
        device_id: b.device_id,
        app_version: b.app_version,
        selfie_object_key: b.selfie_object_key,
        selfie_sha256: b.selfie_sha256,
        request_id: rid(&parts),
    };
    match ag_db::attendance::check_in(&st.pool, inp).await {
        Ok(o) => {
            let status = if o.duplicate {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (
                status,
                Json(serde_json::json!({
                "attendance_id": o.attendance_id, "server_time": o.server_time, "state": o.state,
                "risk_score": o.risk_score, "risk_reasons": o.risk_reasons, "location": o.location,
                "duplicate": o.duplicate})),
            )
                .into_response()
        }
        Err(ag_db::DbError::Validation(m)) if m.starts_with("attendance rejected") => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": m})),
        )
            .into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn transition(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
    event: AttendanceEvent,
    kind: &str,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: TransitionReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    // Ownership: non-HR callers may only transition their own records.
    if !ctx.role.can_manage_employees() {
        match ag_db::attendance::owner_of(&st.pool, ctx.tenant_id, b.attendance_id).await {
            Ok(Some(owner)) => {
                let own = ag_db::org::emp_by_user(&st.pool, ctx.tenant_id, ctx.user_id)
                    .await
                    .map_err(db_err);
                let own = match own {
                    Ok(o) => o,
                    Err(e) => return e.into_response(),
                };
                if owner != own.id {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({"error":"cannot act on another employee"})),
                    )
                        .into_response();
                }
            }
            _ => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error":"not found"})),
                )
                    .into_response()
            }
        }
    }
    match ag_db::attendance::transition(&st.pool, ctx.tenant_id, ctx.user_id, b.attendance_id, event, kind, rid(&parts).as_deref(), b.idempotency_key.as_deref()).await {
        Ok(s) => (StatusCode::OK, Json(serde_json::json!({"attendance_id": b.attendance_id, "state": s, "server_time": Utc::now()}))).into_response(),
        Err(ag_db::DbError::Validation(m)) =>
            (StatusCode::CONFLICT, Json(serde_json::json!({"error": m}))).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn check_out(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    transition(State(st), req, AttendanceEvent::CheckOut, "checkout")
        .await
        .into_response()
}
async fn break_start(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    transition(State(st), req, AttendanceEvent::BreakStart, "break_start")
        .await
        .into_response()
}
async fn break_end(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    transition(State(st), req, AttendanceEvent::BreakEnd, "break_end")
        .await
        .into_response()
}

async fn verify_location(Json(b): Json<VerifyLocReq>) -> impl IntoResponse {
    let ev = ag_location::LocationEvidence {
        accuracy_m: b.accuracy_m,
        mock_indicator: b.mock_indicator,
        timestamp_skew_secs: 0.0,
    };
    let d = ag_location::haversine_m(
        &ag_location::GeoPoint {
            lat: b.lat,
            lon: b.lon,
        },
        &ag_location::GeoPoint {
            lat: b.geofence_lat,
            lon: b.geofence_lon,
        },
    );
    let v = ag_location::classify_circle(d, b.radius_m, &ev, 50.0);
    Json(serde_json::json!({"distance_m":d,"verdict":format!("{:?}",v)}))
}

async fn verify_face(Json(b): Json<VerifyFaceReq>) -> impl IntoResponse {
    // Server-side threshold gate on the presented score. Limitation (honest):
    // without an integrated biometric model the score itself is a client
    // claim; the gate + audit trail is enforced, the model is BLOCKED_EXTERNAL.
    let th = b.threshold.unwrap_or(0.75);
    match ag_biometric::verify_similarity(b.similarity, th) {
        Ok(()) => {
            Json(serde_json::json!({"passed":true,"similarity":b.similarity})).into_response()
        }
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"passed":false,"error":e.to_string()})),
        )
            .into_response(),
    }
}

async fn verify_liveness(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    // Pre-check only (does NOT consume): the authoritative consume happens
    // atomically inside check-in. Prevents silent replay acceptance.
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: VerifyLiveReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let emp = match authorize_employee(&st.pool, &ctx, b.employee_id).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let r: Option<(String, chrono::NaiveDateTime, i8)> = sqlx::query_as(
        "SELECT id, expires_at, used FROM liveness_challenges WHERE nonce = ? AND tenant_id = ? AND employee_id = ?")
        .bind(&b.nonce).bind(ctx.tenant_id).bind(emp).fetch_optional(&st.pool).await
        .map_err(|e| { tracing::error!("db: {}", e); }).unwrap_or(None);
    match r {
        Some((_, exp, 0)) if exp > Utc::now().naive_utc() =>
            Json(serde_json::json!({"passed":true})).into_response(),
        _ => (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({"passed":false,"error":"unknown, expired or used challenge (replay blocked)"}))).into_response(),
    }
}

// ---------- employees ----------
fn paging(parts: &axum::http::request::Parts) -> (i64, i64) {
    let q = parts.uri.query().unwrap_or("");
    let mut page = 1i64;
    let mut per = 50i64;
    for pair in q.split('&') {
        let mut kv = pair.splitn(2, '=');
        match (kv.next(), kv.next()) {
            (Some("page"), Some(v)) => page = v.parse().unwrap_or(1).max(1),
            (Some("per_page"), Some(v)) => per = v.parse().unwrap_or(50).clamp(1, 200),
            _ => {}
        }
    }
    ((page - 1) * per, per)
}

async fn emp_list(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let (offset, limit) = paging(&parts);
    if ctx.role.can_manage_employees() {
        match ag_db::org::emp_list(&st.pool, ctx.tenant_id, limit, offset).await {
            Ok((data, total)) => {
                Json(serde_json::json!({"data": data, "total": total})).into_response()
            }
            Err(e) => db_err(e).into_response(),
        }
    } else {
        // Privacy: non-HR callers see only their own linked record.
        match ag_db::org::emp_by_user(&st.pool, ctx.tenant_id, ctx.user_id).await {
            Ok(e) => Json(serde_json::json!({"data": [serde_json::json!({"id": e.id, "employee_code": e.code, "official_name": e.name, "status": e.status})], "total": 1})).into_response(),
            Err(e) => db_err(e).into_response(),
        }
    }
}

async fn emp_create(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let b: EmpCreateReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    if b.official_name.trim().is_empty() || b.email.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":"email and official_name required"})),
        )
            .into_response();
    }
    // Create login user first, then linked employee; clean up on partial failure.
    let temp_pw = match b.password.clone() {
        Some(p) => p,
        None => {
            // Auto-generate until policy-compliant (uuid hex is almost always compliant).
            let mut cand = String::new();
            for _ in 0..10 {
                cand = Uuid::new_v4().to_string().replace('-', "")[..12].to_string();
                if check_password_policy(&cand).is_ok() {
                    break;
                }
            }
            cand
        }
    };
    if let Err(m) = check_password_policy(&temp_pw) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":m})),
        )
            .into_response();
    }
    let hash = match ag_auth::hash_password(&temp_pw) {
        Ok(h) => h,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"internal"})),
            )
                .into_response()
        }
    };
    let uid = match ag_db::users::create(&st.pool, ctx.tenant_id, &b.email, &hash, "Employee").await
    {
        Ok(u) => u,
        Err(e) => return db_err(e).into_response(),
    };
    let code = b
        .employee_code
        .clone()
        .unwrap_or_else(|| format!("EMP-{}", uid));
    match ag_db::org::emp_create(
        &st.pool,
        ctx.tenant_id,
        &code,
        &b.official_name,
        b.registered_phone.as_deref(),
        Some(uid),
        b.department_id,
    )
    .await
    {
        Ok(eid) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "employee.created",
                "employee",
                &eid.to_string(),
                serde_json::json!({"by": ctx.user_id}),
                rid(&parts).as_deref(),
            )
            .await;
            let mut rec = serde_json::json!({"id": eid, "user_id": uid, "employee_code": code, "official_name": b.official_name, "status": "active"});
            if b.password.is_none() {
                rec["temp_password_one_time"] = serde_json::json!(temp_pw);
            }
            (StatusCode::CREATED, Json(rec)).into_response()
        }
        Err(e) => {
            let _ = sqlx::query("DELETE FROM users WHERE id = ? AND tenant_id = ?")
                .bind(uid)
                .bind(ctx.tenant_id)
                .execute(&st.pool)
                .await;
            db_err(e).into_response()
        }
    }
}

fn path_id(parts: &axum::http::request::Parts) -> u64 {
    parts
        .uri
        .path()
        .split('/')
        .filter_map(|s| s.parse::<u64>().ok())
        .next()
        .unwrap_or(0)
}

async fn emp_get(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let id = path_id(&parts);
    // Non-HR callers may only view their own record (Phase D).
    if !ctx.role.can_manage_employees() {
        match ag_db::org::emp_by_user(&st.pool, ctx.tenant_id, ctx.user_id).await {
            Ok(o) if o.id == id => {}
            _ => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({"error":"cannot view another employee"})),
                )
                    .into_response()
            }
        }
    }
    match ag_db::org::emp_get(&st.pool, ctx.tenant_id, id).await {
        Ok(e) => Json(serde_json::json!({"id": e.id, "employee_code": e.code, "official_name": e.name, "registered_phone": e.phone, "status": e.status, "department_id": e.department_id})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn emp_update(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let b: EmpUpdateReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match ag_db::org::emp_update(
        &st.pool,
        ctx.tenant_id,
        path_id(&parts),
        b.official_name.as_deref(),
        b.registered_phone.as_deref(),
        b.status.as_deref(),
        b.department_id,
    )
    .await
    {
        Ok(e) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "employee.updated",
                "employee",
                &e.id.to_string(),
                serde_json::json!({}),
                rid(&parts).as_deref(),
            )
            .await;
            Json(serde_json::json!({"id": e.id, "employee_code": e.code, "official_name": e.name, "status": e.status})).into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn emp_status(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
    status: &'static str,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    match ag_db::org::emp_update(
        &st.pool,
        ctx.tenant_id,
        path_id(&parts),
        None,
        None,
        Some(status),
        None,
    )
    .await
    {
        Ok(e) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                &format!("employee.{status}"),
                "employee",
                &e.id.to_string(),
                serde_json::json!({}),
                rid(&parts).as_deref(),
            )
            .await;
            Json(serde_json::json!({"id": e.id, "status": e.status})).into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

// ---------- phone change (OTP, hash-stored) ----------
async fn phone_request(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: PhoneReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    // Path may carry :id (/employees/:id/phone/request) or not; absent id
    // means "self". Non-HR callers can only ever resolve to themselves.
    let raw = path_id(&parts);
    let emp =
        match authorize_employee(&st.pool, &ctx, if raw == 0 { None } else { Some(raw) }).await {
            Ok(e) => e,
            Err(e) => return e.into_response(),
        };
    let req_id =
        match ag_db::tokens::phone_request_create(&st.pool, ctx.tenant_id, emp, &b.new_phone).await
        {
            Ok(id) => id,
            Err(e) => return db_err(e).into_response(),
        };
    let code = ag_db::tokens::new_otp();
    let _ = ag_db::tokens::phone_otp_issue(&st.pool, req_id, &code, 10).await;
    let _ = ag_db::audit::append(
        &st.pool,
        ctx.tenant_id,
        ctx.user_id,
        "phone.requested",
        "employee",
        &emp.to_string(),
        serde_json::json!({"request_id": req_id}),
        rid(&parts).as_deref(),
    )
    .await;
    // SMS provider is BLOCKED_EXTERNAL: OTP_DEBUG=1 exposes the code for dev/test only.
    if std::env::var("OTP_DEBUG").as_deref() == Ok("1") {
        return Json(serde_json::json!({"ok": true, "request_id": req_id, "debug_code": code, "expires_in_secs": 600})).into_response();
    }
    Json(serde_json::json!({"ok": true, "request_id": req_id, "expires_in_secs": 600, "note": "OTP sent via SMS provider (pending configuration)"})).into_response()
}

async fn phone_verify(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: PhoneVerifyReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match ag_db::tokens::phone_otp_verify(&st.pool, b.request_id, ctx.tenant_id, &b.code).await {
        Ok(()) => match ag_db::tokens::phone_apply_verified(
            &st.pool,
            ctx.tenant_id,
            b.request_id,
            ctx.user_id,
        )
        .await
        {
            Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
            Err(e) => db_err(e).into_response(),
        },
        Err(e) => db_err(e).into_response(),
    }
}

// ---------- devices ----------
async fn dev_enroll(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: DeviceEnrollReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    // Self-enrollment allowed for own account; HR may enroll for others.
    let emp = if ctx.role.can_manage_employees() {
        match b.employee_id {
            Some(e) => match ag_db::org::emp_get(&st.pool, ctx.tenant_id, e).await {
                Ok(x) => x.id,
                Err(e) => return db_err(e).into_response(),
            },
            None => match authorize_employee(&st.pool, &ctx, None).await {
                Ok(e) => e,
                Err(e) => return e.into_response(),
            },
        }
    } else {
        match authorize_employee(&st.pool, &ctx, b.employee_id).await {
            Ok(e) => e,
            Err(e) => return e.into_response(),
        }
    };
    match ag_db::devices::enroll(&st.pool, ctx.tenant_id, emp, &b.device_id, &b.public_key).await {
        Ok(row) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "device.enrolled",
                "device",
                &b.device_id,
                serde_json::json!({"employee_id": emp}),
                rid(&parts).as_deref(),
            )
            .await;
            (StatusCode::CREATED, Json(serde_json::json!({"device_id": b.device_id, "employee_id": emp, "row_id": row}))).into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn dev_challenge(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: DeviceChallengeReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let emp = match authorize_employee(&st.pool, &ctx, b.employee_id).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    // Bind the challenge to an enrolled, non-revoked device (no nonce farming).
    if ag_db::devices::get_pubkey(&st.pool, ctx.tenant_id, emp, &b.device_id)
        .await
        .is_err()
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "device not enrolled or revoked"})),
        )
            .into_response();
    }
    match ag_db::tokens::challenge_issue(
        &st.pool,
        "attendance_challenges",
        ctx.tenant_id,
        emp,
        None,
        2,
    )
    .await
    {
        Ok((_, nonce)) => {
            Json(serde_json::json!({"challenge": nonce, "expires_in_secs": 120})).into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn dev_verify(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    use base64::Engine;
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: DeviceVerifyReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let emp = match authorize_employee(&st.pool, &ctx, b.employee_id.or(Some(0))).await {
        Ok(e) => e,
        Err(_) => match authorize_employee(&st.pool, &ctx, None).await {
            Ok(e) => e,
            Err(e) => return e.into_response(),
        },
    };
    // The challenge must be a live server-issued nonce bound to this employee.
    if ag_db::tokens::challenge_consume(
        &st.pool,
        "attendance_challenges",
        ctx.tenant_id,
        emp,
        &b.challenge,
    )
    .await
    .is_err()
    {
        let _ = ag_db::audit::append(
            &st.pool,
            ctx.tenant_id,
            ctx.user_id,
            "device.verify_rejected",
            "device",
            &b.device_id,
            serde_json::json!({"reason": "bad challenge"}),
            rid(&parts).as_deref(),
        )
        .await;
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({"verified": false, "error": "invalid challenge (replay blocked)"}))).into_response();
    }
    // Signature checked against the REGISTERED key — never a client-supplied key.
    let stored = match ag_db::devices::get_pubkey(&st.pool, ctx.tenant_id, emp, &b.device_id).await
    {
        Ok(k) => k,
        Err(e) => return db_err(e).into_response(),
    };
    let sig =
        match base64::engine::general_purpose::STANDARD.decode(b.signature.trim()) {
            Ok(s) => s,
            Err(_) => return (
                StatusCode::BAD_REQUEST,
                Json(
                    serde_json::json!({"verified": false, "error": "signature must be base64 DER"}),
                ),
            )
                .into_response(),
        };
    match ag_device::verify_challenge_response(&stored, &b.challenge, &sig) {
        Ok(()) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "device.verified",
                "device",
                &b.device_id,
                serde_json::json!({}),
                rid(&parts).as_deref(),
            )
            .await;
            Json(serde_json::json!({"verified": true})).into_response()
        }
        Err(e) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "device.verify_rejected",
                "device",
                &b.device_id,
                serde_json::json!({"reason": e.to_string()}),
                rid(&parts).as_deref(),
            )
            .await;
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"verified": false, "error": e.to_string()})),
            )
                .into_response()
        }
    }
}

async fn dev_list(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match ag_db::devices::list(&st.pool, ctx.tenant_id, 200).await {
        Ok(all) => {
            let data = if ctx.role.can_manage_employees() {
                all
            } else {
                match ag_db::org::emp_by_user(&st.pool, ctx.tenant_id, ctx.user_id).await {
                    Ok(o) => all
                        .into_iter()
                        .filter(|d| d["employee_id"] == o.id)
                        .collect(),
                    Err(_) => vec![],
                }
            };
            Json(serde_json::json!({"data": data})).into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn dev_revoke(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    match ag_db::devices::revoke(&st.pool, ctx.tenant_id, path_id(&parts)).await {
        Ok(()) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "device.revoked",
                "device",
                &path_id(&parts).to_string(),
                serde_json::json!({}),
                rid(&parts).as_deref(),
            )
            .await;
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn dev_attest(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: AttestReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let emp = match authorize_employee(&st.pool, &ctx, b.employee_id).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    // Client booleans/tokens are recorded as EVIDENCE; the verdict stored here
    // is the client's claim flagged as unverified unless server validation ran.
    // Honest boundary: Play Integrity server verification requires the Google
    // decode key (BLOCKED_EXTERNAL) — until then verdicts stay "warning".
    let verdict = if b.verdict == "fail" {
        "fail"
    } else {
        "warning"
    };
    let ev = b
        .evidence
        .unwrap_or(serde_json::json!({"note": "client claim; server Play verification pending"}));
    match ag_db::devices::record_attestation(
        &st.pool,
        ctx.tenant_id,
        emp,
        &b.device_id,
        verdict,
        &ev,
    )
    .await
    {
        Ok(()) => Json(serde_json::json!({"recorded": true, "verdict": verdict})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

// ---------- monitoring / reports ----------
async fn overview(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match ag_db::attendance::overview_counts(&st.pool, ctx.tenant_id, Utc::now().date_naive()).await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn live(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let (offset, limit) = paging(&parts);
    match ag_db::attendance::history(&st.pool, ctx.tenant_id, limit, offset).await {
        Ok((data, total)) => {
            let page = offset / limit + 1;
            Json(serde_json::json!({"data": data, "page": page, "per_page": limit, "total": total}))
                .into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn history(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let (offset, limit) = paging(&parts);
    // Optional filters: ?employee_id=&state=&from=YYYY-MM-DD&to=YYYY-MM-DD.
    // Non-HR callers are pinned to their own employee regardless of the query.
    let mut emp: Option<u64> = None;
    let mut state: Option<String> = None;
    let mut from: Option<chrono::NaiveDate> = None;
    let mut to: Option<chrono::NaiveDate> = None;
    if let Some(q) = parts.uri.query() {
        for p in q.split('&') {
            let mut kv = p.splitn(2, '=');
            match (kv.next(), kv.next()) {
                (Some("employee_id"), Some(v)) => emp = v.parse().ok(),
                (Some("state"), Some(v)) => state = Some(v.to_string()),
                (Some("from"), Some(v)) => {
                    from = chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").ok()
                }
                (Some("to"), Some(v)) => to = chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").ok(),
                _ => {}
            }
        }
    }
    let emp = match authorize_employee(&st.pool, &ctx, emp).await {
        Ok(e) => Some(e),
        Err(_) => {
            // HR with no explicit filter and no linked employee: tenant-wide.
            if ctx.role.can_manage_employees()
                && parts
                    .uri
                    .query()
                    .map(|q| !q.contains("employee_id"))
                    .unwrap_or(true)
            {
                None
            } else {
                // Non-HR callers are pinned to their own record, never error-leaked.
                return Json(serde_json::json!({"data": [], "total": 0})).into_response();
            }
        }
    };
    // HR with an explicit employee_id filter stays scoped to it.
    let emp = if ctx.role.can_manage_employees()
        && parts
            .uri
            .query()
            .map(|q| !q.contains("employee_id"))
            .unwrap_or(true)
    {
        None
    } else {
        emp
    };
    match ag_db::attendance::history_filtered(
        &st.pool,
        ctx.tenant_id,
        emp,
        state.as_deref(),
        from,
        to,
        limit,
        offset,
    )
    .await
    {
        Ok((data, total)) => {
            let page = offset / limit + 1;
            Json(serde_json::json!({"data": data, "page": page, "per_page": limit, "total": total}))
                .into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn attendance_detail(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let id = path_id(&parts);
    // Ownership: non-HR callers may only view their own records.
    if !ctx.role.can_manage_employees() {
        match ag_db::attendance::owner_of(&st.pool, ctx.tenant_id, id).await {
            Ok(Some(owner)) => {
                match ag_db::org::emp_by_user(&st.pool, ctx.tenant_id, ctx.user_id).await {
                    Ok(o) if o.id == owner => {}
                    _ => {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({"error": "cannot view another employee"})),
                        )
                            .into_response()
                    }
                }
            }
            _ => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error": "not found"})),
                )
                    .into_response()
            }
        }
    }
    match ag_db::attendance::detail(&st.pool, ctx.tenant_id, id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn audit_list(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    if let Err(e) = ctx_of(&parts) {
        return e.into_response();
    }
    let ctx = ctx_of(&parts).unwrap();
    match ag_db::audit::list(&st.pool, ctx.tenant_id, 200).await {
        Ok(data) => Json(serde_json::json!({"data": data})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn audit_verify(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    match ag_db::audit::verify_chain(&st.pool, ctx.tenant_id).await {
        Ok((n, None)) => {
            Json(serde_json::json!({"valid": true, "events_checked": n})).into_response()
        }
        Ok((n, Some(bad))) => (
            StatusCode::OK,
            Json(serde_json::json!({"valid": false, "events_checked": n, "first_bad_id": bad})),
        )
            .into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn fraud_list(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let weights = ag_db::fraud::weights(&st.pool, ctx.tenant_id)
        .await
        .unwrap_or(serde_json::json!({}));
    let events = ag_db::fraud::events_recent(&st.pool, ctx.tenant_id, 100)
        .await
        .unwrap_or_default();
    Json(serde_json::json!({"weights": weights, "events": events, "note": "scores are advisory; HR decision required"})).into_response()
}

async fn report_daily(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    // Optional ?date=YYYY-MM-DD (WIB input accepted, stored/queried as UTC date).
    let day = parts
        .uri
        .query()
        .and_then(|q| {
            q.split('&').find_map(|p| {
                let mut kv = p.splitn(2, '=');
                match (kv.next(), kv.next()) {
                    (Some("date"), Some(v)) => {
                        chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").ok()
                    }
                    _ => None,
                }
            })
        })
        .unwrap_or_else(|| Utc::now().date_naive());
    match ag_db::attendance::report_daily(&st.pool, ctx.tenant_id, day).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn report_monthly(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let now = Utc::now().date_naive();
    let (y, m) = parts
        .uri
        .query()
        .map(|q| {
            let mut y = now.year();
            let mut m = now.month();
            for p in q.split('&') {
                let mut kv = p.splitn(2, '=');
                match (kv.next(), kv.next()) {
                    (Some("year"), Some(v)) => y = v.parse().unwrap_or(y),
                    (Some("month"), Some(v)) => m = v.parse().unwrap_or(m).clamp(1, 12),
                    _ => {}
                }
            }
            (y, m)
        })
        .unwrap_or((now.year(), now.month()));
    match ag_db::attendance::report_monthly(&st.pool, ctx.tenant_id, y, m).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn report_employee(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let mut emp: Option<u64> = None;
    let mut from = Utc::now().date_naive() - chrono::Duration::days(30);
    let mut to = Utc::now().date_naive();
    if let Some(q) = parts.uri.query() {
        for p in q.split('&') {
            let mut kv = p.splitn(2, '=');
            match (kv.next(), kv.next()) {
                (Some("employee_id"), Some(v)) => emp = v.parse().ok(),
                (Some("from"), Some(v)) => {
                    if let Ok(d) = chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d") {
                        from = d;
                    }
                }
                (Some("to"), Some(v)) => {
                    if let Ok(d) = chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d") {
                        to = d;
                    }
                }
                _ => {}
            }
        }
    }
    let emp = match authorize_employee(&st.pool, &ctx, emp).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    match ag_db::attendance::report_employee(&st.pool, ctx.tenant_id, emp, from, to).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn crud_list(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    if let Err(e) = ctx_of(&parts) {
        return e.into_response();
    }
    let ctx = ctx_of(&parts).unwrap();
    let path = parts.uri.path().to_string();
    let out = if path.contains("geofence") {
        ag_db::org::geofence_list(&st.pool, ctx.tenant_id).await
            .map(|g| g.into_iter().map(|x| serde_json::json!({"id": x.id, "branch_id": x.branch_id, "name": x.name, "kind": x.kind, "center_lat": x.center_lat, "center_lon": x.center_lon, "radius_m": x.radius_m})).collect())
            .map_err(db_err)
    } else if path.contains("branches") {
        ag_db::org::named_list(&st.pool, ctx.tenant_id, "branches")
            .await
            .map_err(db_err)
    } else if path.contains("department") {
        ag_db::org::named_list(&st.pool, ctx.tenant_id, "departments")
            .await
            .map_err(db_err)
    } else if path.contains("schedules") {
        ag_db::org::named_list(&st.pool, ctx.tenant_id, "work_schedules")
            .await
            .map_err(db_err)
    } else if path.contains("shift") {
        ag_db::org::named_list(&st.pool, ctx.tenant_id, "shifts")
            .await
            .map_err(db_err)
    } else if path.contains("rule") {
        ag_db::org::named_list(&st.pool, ctx.tenant_id, "attendance_rules")
            .await
            .map_err(db_err)
    } else if path.contains("correction") {
        ag_db::attendance::correction_list(&st.pool, ctx.tenant_id, 200)
            .await
            .map_err(db_err)
    } else if path.contains("investigation") {
        ag_db::fraud::investigations_list(&st.pool, ctx.tenant_id, 200)
            .await
            .map_err(db_err)
    } else {
        ag_db::notify::list(&st.pool, ctx.tenant_id, ctx.user_id, 200)
            .await
            .map_err(db_err)
    };
    match out {
        Ok(data) => Json(serde_json::json!({"data": data})).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn crud_create(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let v: serde_json::Value = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let path = parts.uri.path().to_string();
    let name = v.get("name").and_then(|n| n.as_str()).unwrap_or("");
    let out = if path.contains("geofence") {
        let kind = v.get("kind").and_then(|k| k.as_str()).unwrap_or("circle");
        ag_db::org::geofence_create(
            &st.pool,
            ctx.tenant_id,
            v.get("branch_id").and_then(|x| x.as_u64()),
            name,
            kind,
            v.get("center_lat").and_then(|x| x.as_f64()),
            v.get("center_lon").and_then(|x| x.as_f64()),
            v.get("radius_m").and_then(|x| x.as_i64()).map(|x| x as i32),
            v.get("polygon"),
        )
        .await
        .map(|id| serde_json::json!({"id": id, "name": name}))
        .map_err(db_err)
    } else if path.contains("branches") {
        ag_db::org::named_create(&st.pool, ctx.tenant_id, "branches", name, &v)
            .await
            .map_err(db_err)
    } else if path.contains("department") {
        ag_db::org::named_create(&st.pool, ctx.tenant_id, "departments", name, &v)
            .await
            .map_err(db_err)
    } else if path.contains("schedules") {
        ag_db::org::named_create(&st.pool, ctx.tenant_id, "work_schedules", name, &v)
            .await
            .map_err(db_err)
    } else if path.contains("shift") {
        ag_db::org::named_create(&st.pool, ctx.tenant_id, "shifts", name, &v)
            .await
            .map_err(db_err)
    } else if path.contains("rule") {
        ag_db::org::named_create(&st.pool, ctx.tenant_id, "attendance_rules", name, &v)
            .await
            .map_err(db_err)
    } else if path.contains("investigation") {
        let aid = v.get("attendance_id").and_then(|x| x.as_u64()).unwrap_or(0);
        ag_db::fraud::investigation_create(
            &st.pool,
            ctx.tenant_id,
            aid,
            v.get("title").and_then(|x| x.as_str()),
        )
        .await
        .map(|id| serde_json::json!({"id": id}))
        .map_err(db_err)
    } else {
        let uid = v
            .get("user_id")
            .and_then(|x| x.as_u64())
            .unwrap_or(ctx.user_id);
        let title = v.get("title").and_then(|x| x.as_str()).unwrap_or("");
        ag_db::notify::create(
            &st.pool,
            ctx.tenant_id,
            uid,
            title,
            v.get("body").and_then(|x| x.as_str()),
        )
        .await
        .map(|id| serde_json::json!({"id": id}))
        .map_err(db_err)
    };
    match out {
        Ok(rec) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "resource.created",
                "resource",
                &path,
                serde_json::json!({}),
                rid(&parts).as_deref(),
            )
            .await;
            (StatusCode::CREATED, Json(rec)).into_response()
        }
        Err(e) => e.into_response(),
    }
}

async fn review_investigation(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let b: InvestReviewReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match ag_db::fraud::investigation_review(
        &st.pool,
        ctx.tenant_id,
        ctx.user_id,
        path_id(&parts),
        &b.decision,
        b.note.as_deref().unwrap_or(""),
    )
    .await
    {
        Ok(s) => Json(serde_json::json!({"decision": s, "by": ctx.user_id})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn approvals(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let corrections = ag_db::attendance::correction_list(&st.pool, ctx.tenant_id, 200)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c["status"] == "pending")
        .collect::<Vec<_>>();
    let phones = ag_db::tokens::phone_pending(&st.pool, ctx.tenant_id, 200)
        .await
        .unwrap_or_default();
    let devices = ag_db::devices::change_requests_pending(&st.pool, ctx.tenant_id, 200)
        .await
        .unwrap_or_default();
    let identity = ag_db::org::identity_requests_pending(&st.pool, ctx.tenant_id, 200)
        .await
        .unwrap_or_default();
    Json(serde_json::json!({"pending_corrections": corrections, "pending_phone_changes": phones, "pending_device_changes": devices, "pending_identity_changes": identity})).into_response()
}

async fn correction_req(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: CorrectionReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    // Ownership: callers may only file corrections for their own records (HR exempt).
    if !ctx.role.can_manage_employees() {
        match ag_db::attendance::owner_of(&st.pool, ctx.tenant_id, b.attendance_id).await {
            Ok(Some(owner)) => {
                let own = match ag_db::org::emp_by_user(&st.pool, ctx.tenant_id, ctx.user_id).await
                {
                    Ok(o) => o,
                    Err(e) => return db_err(e).into_response(),
                };
                if owner != own.id {
                    return (StatusCode::FORBIDDEN, Json(serde_json::json!({"error":"cannot file correction for another employee"}))).into_response();
                }
            }
            _ => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error":"not found"})),
                )
                    .into_response()
            }
        }
    }
    match ag_db::attendance::correction_create(
        &st.pool,
        ctx.tenant_id,
        ctx.user_id,
        b.attendance_id,
        &b.reason,
    )
    .await
    {
        Ok(id) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"id": id, "status": "pending"})),
        )
            .into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn correction_review(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let b: CorrectionReviewReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match ag_db::attendance::correction_review(
        &st.pool,
        ctx.tenant_id,
        ctx.user_id,
        path_id(&parts),
        b.approve,
        b.note.as_deref().unwrap_or(""),
    )
    .await
    {
        Ok(s) => Json(serde_json::json!({"decision": s, "by": ctx.user_id})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn notif_read(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match ag_db::notify::mark_read(&st.pool, ctx.tenant_id, ctx.user_id, path_id(&parts)).await {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn shift_assign(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let b: ShiftAssignReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let day = match chrono::NaiveDate::parse_from_str(&b.work_date, "%Y-%m-%d") {
        Ok(d) => d,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "work_date must be YYYY-MM-DD"})),
            )
                .into_response()
        }
    };
    match ag_db::org::shift_assign(&st.pool, ctx.tenant_id, b.employee_id, b.shift_id, day).await {
        Ok(id) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "shift.assigned",
                "shift",
                &id.to_string(),
                serde_json::json!({"employee_id": b.employee_id}),
                rid(&parts).as_deref(),
            )
            .await;
            (StatusCode::CREATED, Json(serde_json::json!({"id": id}))).into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn emp_shifts(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let id = path_id(&parts);
    // HR or the employee themselves.
    if !ctx.role.can_manage_employees() {
        match ag_db::org::emp_by_user(&st.pool, ctx.tenant_id, ctx.user_id).await {
            Ok(o) if o.id == id => {}
            _ => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({"error": "cannot view another employee"})),
                )
                    .into_response()
            }
        }
    }
    match ag_db::org::shifts_for_employee(&st.pool, ctx.tenant_id, id, 100).await {
        Ok(data) => Json(serde_json::json!({"data": data})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn openapi_spec() -> impl IntoResponse {
    let raw = include_str!("../../../docs/openapi.json");
    ([("content-type", "application/json")], raw).into_response()
}

async fn identity_request(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: IdentityChangeReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    // Self-service by default; HR may file for a managed employee.
    let emp = match authorize_employee(&st.pool, &ctx, b.employee_id).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    match ag_db::org::identity_request_create(
        &st.pool,
        ctx.tenant_id,
        ctx.user_id,
        emp,
        &b.field_name,
        &b.new_value,
    )
    .await
    {
        Ok(id) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "identity.requested",
                "identity",
                &emp.to_string(),
                serde_json::json!({"field": b.field_name}),
                rid(&parts).as_deref(),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({"id": id, "status": "pending"})),
            )
                .into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn identity_review(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let b: CorrectionReviewReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match ag_db::org::identity_request_review(
        &st.pool,
        ctx.tenant_id,
        ctx.user_id,
        path_id(&parts),
        b.approve,
    )
    .await
    {
        Ok(s) => Json(serde_json::json!({"decision": s})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn bio_enroll(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: BioEnrollReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    // Self-enrollment by default; HR may enroll for a managed employee.
    let emp = match authorize_employee(&st.pool, &ctx, b.employee_id).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    match ag_db::biometric::enroll(&st.pool, ctx.tenant_id, emp, &b.template_ref, b.consent).await {
        Ok(id) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "biometric.enrolled",
                "employee",
                &emp.to_string(),
                serde_json::json!({"enrollment_id": id}),
                rid(&parts).as_deref(),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({"id": id, "employee_id": emp})),
            )
                .into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn bio_list(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, _) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    // HR sees the tenant registry; others see only their own enrollment.
    let scope = if ctx.role.can_manage_employees() {
        None
    } else {
        match ag_db::org::emp_by_user(&st.pool, ctx.tenant_id, ctx.user_id).await {
            Ok(o) => Some(o.id),
            Err(_) => return Json(serde_json::json!({"data": []})).into_response(),
        }
    };
    match ag_db::biometric::list(&st.pool, ctx.tenant_id, scope, 200).await {
        Ok(data) => Json(serde_json::json!({"data": data})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

async fn shift_assign_bulk(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let b: ShiftAssignBulkReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let mut items = Vec::with_capacity(b.items.len());
    for it in &b.items {
        match chrono::NaiveDate::parse_from_str(&it.work_date, "%Y-%m-%d") {
            Ok(d) => items.push((it.employee_id, it.shift_id, d)),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "work_date must be YYYY-MM-DD"})),
                )
                    .into_response()
            }
        }
    }
    match ag_db::org::shift_assign_bulk(&st.pool, ctx.tenant_id, &items).await {
        Ok(n) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "shift.bulk_assigned",
                "shift",
                &format!("{n} rows"),
                serde_json::json!({}),
                rid(&parts).as_deref(),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({"inserted": n})),
            )
                .into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn dev_change_request(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let b: DeviceChangeReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    // Self-service by default; HR may file for a managed employee (audited).
    let emp = match authorize_employee(&st.pool, &ctx, b.employee_id).await {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    match ag_db::devices::change_request(
        &st.pool,
        ctx.tenant_id,
        emp,
        b.old_device_id.as_deref(),
        &b.new_device_id,
    )
    .await
    {
        Ok(id) => {
            let _ = ag_db::audit::append(
                &st.pool,
                ctx.tenant_id,
                ctx.user_id,
                "device_change.requested",
                "device_change",
                &id.to_string(),
                serde_json::json!({}),
                rid(&parts).as_deref(),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({"id": id, "status": "pending"})),
            )
                .into_response()
        }
        Err(e) => db_err(e).into_response(),
    }
}

async fn dev_change_review(
    State(st): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> impl IntoResponse {
    let (parts, body) = req.into_parts();
    let ctx = match ctx_of(&parts) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = guard_hr(&ctx) {
        return e.into_response();
    }
    let b: CorrectionReviewReq = match read_json(body).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match ag_db::devices::change_review(
        &st.pool,
        ctx.tenant_id,
        ctx.user_id,
        path_id(&parts),
        b.approve,
    )
    .await
    {
        Ok(s) => Json(serde_json::json!({"decision": s})).into_response(),
        Err(e) => db_err(e).into_response(),
    }
}

// ================= Router =================
fn build_app(st: AppState) -> Router {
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
        .route("/attendance/:id", get(attendance_detail))
        .route(
            "/attendance/corrections",
            get(crud_list).post(correction_req),
        )
        .route(
            "/attendance/corrections/:id/review",
            post(correction_review),
        )
        .route("/verification/location", post(verify_location))
        .route("/verification/face", post(verify_face))
        .route("/verification/liveness", post(verify_liveness))
        .route("/devices", get(dev_list))
        .route("/devices/enroll", post(dev_enroll))
        .route("/devices/challenge", post(dev_challenge))
        .route("/devices/verify", post(dev_verify))
        .route("/devices/attest", post(dev_attest))
        .route("/devices/:id/revoke", post(dev_revoke))
        .route("/employees", get(emp_list).post(emp_create))
        .route("/employees/:id", get(emp_get).put(emp_update))
        .route(
            "/employees/:id/activate",
            post(
                |st: State<AppState>, req: axum::http::Request<axum::body::Body>| async move {
                    emp_status(st, req, "active").await.into_response()
                },
            ),
        )
        .route(
            "/employees/:id/deactivate",
            post(
                |st: State<AppState>, req: axum::http::Request<axum::body::Body>| async move {
                    emp_status(st, req, "inactive").await.into_response()
                },
            ),
        )
        .route("/employees/:id/phone/request", post(phone_request))
        .route("/employees/phone/verify", post(phone_verify))
        .route("/identity-changes", post(identity_request))
        .route("/identity-changes/:id/review", post(identity_review))
        .route("/biometric/enroll", post(bio_enroll))
        .route("/biometric/enrollments", get(bio_list))
        .route("/monitoring/overview", get(overview))
        .route("/monitoring/live", get(live))
        .route("/monitoring/branches", get(crud_list))
        .route("/branches", get(crud_list).post(crud_create))
        .route("/departments", get(crud_list).post(crud_create))
        .route("/fraud/events", get(fraud_list))
        .route("/fraud/investigations", get(crud_list).post(crud_create))
        .route(
            "/fraud/investigations/:id/review",
            post(review_investigation),
        )
        .route("/reports/daily", get(report_daily))
        .route("/reports/monthly", get(report_monthly))
        .route("/reports/employee", get(report_employee))
        .route("/reports/attendance", get(history))
        .route("/geofences", get(crud_list).post(crud_create))
        .route("/shifts", get(crud_list).post(crud_create))
        .route("/shifts/assign", post(shift_assign))
        .route("/shifts/assign/bulk", post(shift_assign_bulk))
        .route("/devices/change-request", post(dev_change_request))
        .route(
            "/devices/change-requests/:id/review",
            post(dev_change_review),
        )
        .route("/employees/:id/shifts", get(emp_shifts))
        .route("/schedules", get(crud_list).post(crud_create))
        .route("/rules", get(crud_list).post(crud_create))
        .route("/approvals", get(approvals))
        .route("/notifications", get(crud_list).post(crud_create))
        .route("/notifications/:id/read", post(notif_read))
        .route("/audit/logs", get(audit_list))
        .route("/audit/verify", get(audit_verify))
        .route("/auth/change-password", post(change_password))
        .route("/auth/logout/all", post(logout_all))
        .route("/subscription", get(subscription))
        .layer(middleware::from_fn_with_state(st.clone(), auth_mw))
        .layer(TimeoutLayer::new(Duration::from_secs(30)));
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics))
        .route("/api/v1/openapi.json", get(openapi_spec))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/refresh", post(refresh))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/forgot-password", post(forgot_password))
        .route("/api/v1/auth/reset-password", post(reset_password))
        .nest("/api/v1", authed)
        .fallback(|uri: axum::http::Uri| async move {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "not found", "path": uri.path().to_string()})),
            )
        })
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .layer(middleware::from_fn(sec_headers))
        .layer(cors)
        .with_state(st)
}

fn require_env(name: &str, min_len: usize) -> String {
    let v = std::env::var(name).unwrap_or_default();
    if v.len() < min_len {
        eprintln!("FATAL: {name} must be set (>= {min_len} chars). Refusing to start.");
        std::process::exit(1);
    }
    v
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();
    // Production has no in-memory fallback: missing/unreachable DB is fatal.
    let jwt_secret = require_env("JWT_SECRET", 32);
    let db_url = require_env("DATABASE_URL", 10);
    let pool_max: u32 = std::env::var("POOL_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let pool = ag_db::connect_with(&db_url, pool_max)
        .await
        .unwrap_or_else(|e| {
            eprintln!("FATAL: cannot connect to MySQL: {e}");
            std::process::exit(1);
        });
    let (v,): (String,) = sqlx::query_as("SELECT VERSION()")
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| {
            eprintln!("FATAL: MySQL ping failed: {e}");
            std::process::exit(1);
        });
    tracing::info!("MySQL connected: {}", v);
    let n = ag_db::apply_migrations(&pool).await.unwrap_or_else(|e| {
        eprintln!("FATAL: migration failed: {e}");
        std::process::exit(1);
    });
    tracing::info!("migrations applied/verified: {} statements", n);
    // One-time first-install bootstrap (refuses when users already exist).
    if let (Ok(slug), Ok(tname), Ok(email), Ok(pw)) = (
        std::env::var("BOOTSTRAP_TENANT_SLUG"),
        std::env::var("BOOTSTRAP_TENANT_NAME"),
        std::env::var("BOOTSTRAP_ADMIN_EMAIL"),
        std::env::var("BOOTSTRAP_ADMIN_PASSWORD"),
    ) {
        if pw.len() < 12 {
            eprintln!("FATAL: BOOTSTRAP_ADMIN_PASSWORD must be >= 12 chars.");
            std::process::exit(1);
        }
        match ag_db::users::bootstrap_first_owner(
            &pool,
            &slug,
            &tname,
            &email,
            &ag_auth::hash_password(&pw).unwrap_or_else(|e| {
                eprintln!("FATAL: hash: {e}");
                std::process::exit(1);
            }),
        )
        .await
        {
            Ok((tid, uid)) => tracing::info!("bootstrap: tenant {} owner {} created", tid, uid),
            Err(e) => tracing::info!("bootstrap skipped: {}", e),
        }
    }
    let st = AppState { pool, jwt_secret };
    let app = build_app(st);
    let addr = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    tracing::info!("ag-api listening on {}", addr);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutdown signal received");
        })
        .await
        .unwrap();
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    /// Integration tests REQUIRE MySQL (fail loudly otherwise — never skip).
    /// Migrations run ONCE per test process (serialized): parallel tests share
    /// one sandbox and concurrent DDL would deadlock.
    static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    async fn test_pool() -> MySqlPool {
        let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();
        let admin_url = std::env::var("MYSQL_ADMIN_URL")
            .unwrap_or_else(|_| "mysql://root@127.0.0.1:3306/mysql".into());
        let admin = sqlx::MySqlPool::connect(&admin_url)
            .await
            .expect("MySQL required for api_tests (set MYSQL_ADMIN_URL)");
        sqlx::query("CREATE DATABASE IF NOT EXISTS attendance_guard_apitest CHARACTER SET utf8mb4")
            .execute(&admin)
            .await
            .expect("create apitest db");
        admin.close().await;
        let url = match admin_url.rsplit_once('/') {
            Some((h, _)) => format!("{h}/attendance_guard_apitest"),
            None => admin_url,
        };
        let pool = ag_db::connect_with(&url, 30)
            .await
            .expect("connect apitest db");
        let p2 = pool.clone();
        MIGRATED
            .get_or_init(|| async move {
                ag_db::apply_migrations(&p2).await.expect("migrations");
            })
            .await;
        pool
    }

    struct Fixture {
        tenant: u64,
        employee: u64,
        emp_user: u64,
        emp_email: String,
    }

    impl Fixture {
        async fn ctx_emp(&self) -> TenantContext {
            TenantContext {
                tenant_id: self.tenant,
                user_id: self.emp_user,
                role: Role::Employee,
            }
        }
    }

    async fn fixture(pool: &MySqlPool, tag: &str) -> Fixture {
        let uniq = &Uuid::new_v4().to_string()[..8];
        let slug = format!("t-{tag}-{uniq}");
        let tid =
            ag_db::users::create_tenant(pool, &slug, &format!("Tenant {tag}"), "Asia/Jakarta")
                .await
                .unwrap();
        let oh = ag_auth::hash_password("OwnerPass123!").unwrap();
        let owner_email = format!("owner-{tag}-{uniq}@x.id");
        let _owner = ag_db::users::create(pool, tid, &owner_email, &oh, "CompanyOwner")
            .await
            .unwrap();
        let eh = ag_auth::hash_password("EmpPass123!").unwrap();
        let emp_email = format!("emp-{tag}-{uniq}@x.id");
        let emp_user = ag_db::users::create(pool, tid, &emp_email, &eh, "Employee")
            .await
            .unwrap();
        let employee = ag_db::org::emp_create(
            pool,
            tid,
            &format!("E-{tag}"),
            "Test Employee",
            Some("+628000000001"),
            Some(emp_user),
            None,
        )
        .await
        .unwrap();
        Fixture {
            tenant: tid,
            employee,
            emp_user,
            emp_email,
        }
    }

    fn authed_req(
        uri: &str,
        ctx: TenantContext,
        body: serde_json::Value,
    ) -> axum::http::Request<axum::body::Body> {
        let mut r = Request::post(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        r.extensions_mut().insert(Ctx(ctx));
        r
    }
    fn secret() -> String {
        "test-secret-that-is-long-enough-1234".into()
    }

    #[tokio::test]
    async fn health_ok() {
        assert_eq!(health().await.0["service"], "ag-api");
    }

    #[tokio::test]
    async fn request_id_present_on_responses() {
        let pool = test_pool().await;
        let app = build_app(AppState {
            pool,
            jwt_secret: secret(),
        });
        let resp = app
            .oneshot(
                Request::get("/health")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(resp.headers().contains_key("x-request-id"));
    }

    #[tokio::test]
    async fn security_headers_present_on_responses() {
        let pool = test_pool().await;
        let app = build_app(AppState {
            pool,
            jwt_secret: secret(),
        });
        for uri in ["/health", "/api/v1/does-not-exist"] {
            let resp = app
                .clone()
                .oneshot(Request::get(uri).body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            let h = resp.headers();
            assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
            assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
            assert!(h.contains_key("permissions-policy"));
            assert!(h.contains_key("strict-transport-security"));
        }
    }

    #[tokio::test]
    async fn metrics_exposes_prometheus_gauges() {
        let pool = test_pool().await;
        let app = build_app(AppState {
            pool,
            jwt_secret: secret(),
        });
        let resp = app
            .oneshot(
                Request::get("/metrics")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain"));
        let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let txt = String::from_utf8(bytes.to_vec()).unwrap();
        for key in [
            "ag_uptime_seconds",
            "ag_version_info",
            "ag_db_pool_size",
            "ag_db_pool_idle",
        ] {
            assert!(txt.contains(key), "missing {key}:\n{txt}");
        }
    }

    #[tokio::test]
    async fn unknown_routes_return_json_404() {
        let pool = test_pool().await;
        let app = build_app(AppState {
            pool,
            jwt_secret: secret(),
        });
        let resp = app
            .oneshot(
                Request::get("/api/v1/does-not-exist")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(resp.headers().contains_key("x-request-id"));
        let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], "not found");
    }

    #[tokio::test]
    async fn full_checkin_break_checkout_flow() {
        let pool = test_pool().await;
        let f = fixture(&pool, "flow").await;
        // enroll device + issue liveness nonce first (real prerequisites)
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-flow", "pk")
            .await
            .unwrap();
        // store a real P-256 key for the device so dev_verify path is covered elsewhere;
        // here check-in only needs the binding row to exist.
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let (_cid, nonce) = ag_db::tokens::challenge_issue(
            &pool,
            "liveness_challenges",
            f.tenant,
            f.employee,
            Some("Blink"),
            5,
        )
        .await
        .unwrap();
        let c = f.ctx_emp().await;
        let ci = check_in(State(st.clone()), authed_req("/x", c.clone(), serde_json::json!({
            "employee_id": f.employee, "idempotency_key": format!("k-flow-{}", Uuid::new_v4()),
            "lat": -6.2, "lon": 106.8, "accuracy_m": 8.0, "mock_indicator": false,
            "face_score": 0.9, "challenge_nonce": nonce, "device_id": "dev-flow", "app_version": "t"}))).await.into_response();
        assert_eq!(ci.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(ci.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let aid = v["attendance_id"].as_u64().unwrap();
        let bs = break_start(
            State(st.clone()),
            authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(bs.status(), StatusCode::OK);
        let bs2 = break_start(
            State(st.clone()),
            authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(bs2.status(), StatusCode::CONFLICT);
        let be = break_end(
            State(st.clone()),
            authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(be.status(), StatusCode::OK);
        let co = check_out(
            State(st.clone()),
            authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(co.status(), StatusCode::OK);
        // cross-employee blocked: second fixture's employee cannot touch aid
        let f2 = fixture(&pool, "flow2").await;
        let x = check_out(
            State(st.clone()),
            authed_req(
                "/x",
                f2.ctx_emp().await,
                serde_json::json!({"attendance_id": aid}),
            ),
        )
        .await
        .into_response();
        assert!(x.status() == StatusCode::FORBIDDEN || x.status() == StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn fraud_input_rejected_and_recorded() {
        let pool = test_pool().await;
        let f = fixture(&pool, "fraud").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-fraud", "pk")
            .await
            .unwrap();
        let (_cid, nonce) = ag_db::tokens::challenge_issue(
            &pool,
            "liveness_challenges",
            f.tenant,
            f.employee,
            Some("Blink"),
            5,
        )
        .await
        .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let r = check_in(State(st), authed_req("/x", f.ctx_emp().await, serde_json::json!({
            "employee_id": f.employee, "idempotency_key": format!("k-fraud-{}", Uuid::new_v4()),
            "lat": -6.2, "lon": 106.8, "accuracy_m": 8.0, "mock_indicator": true,
            "face_score": 0.1, "challenge_nonce": nonce, "device_id": "dev-fraud", "app_version": "t"}))).await.into_response();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let ev = ag_db::fraud::events_recent(&pool, f.tenant, 10)
            .await
            .unwrap();
        assert!(!ev.is_empty(), "rejected attempt must leave fraud evidence");
    }

    #[tokio::test]
    async fn employee_cannot_act_on_other_employee() {
        let pool = test_pool().await;
        let f = fixture(&pool, "idem").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-idem", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        // employee B (second account in same tenant) tries to check in AS employee A
        let eh = ag_auth::hash_password("EmpPass123!").unwrap();
        let b_user = ag_db::users::create(&pool, f.tenant, "b-idem@x.id", &eh, "Employee")
            .await
            .unwrap();
        let _b = ag_db::org::emp_create(&pool, f.tenant, "E-IDEM-B", "B", None, Some(b_user), None)
            .await
            .unwrap();
        let bad_ctx = TenantContext {
            tenant_id: f.tenant,
            user_id: b_user,
            role: Role::Employee,
        };
        let (_cid, nonce) = ag_db::tokens::challenge_issue(
            &pool,
            "liveness_challenges",
            f.tenant,
            f.employee,
            Some("Blink"),
            5,
        )
        .await
        .unwrap();
        let r = check_in(State(st), authed_req("/x", bad_ctx, serde_json::json!({
            "employee_id": f.employee, "idempotency_key": format!("k-idem-{}", Uuid::new_v4()),
            "lat": -6.2, "lon": 106.8, "accuracy_m": 8.0, "mock_indicator": false,
            "face_score": 0.9, "challenge_nonce": nonce, "device_id": "dev-idem", "app_version": "t"}))).await.into_response();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let _ = c;
    }

    #[tokio::test]
    async fn device_challenge_verify_crypto() {
        use base64::Engine;
        use p256::ecdsa::{signature::Signer, SigningKey};
        use p256::pkcs8::EncodePublicKey;
        let pool = test_pool().await;
        let f = fixture(&pool, "devc").await;
        let sk = SigningKey::random(&mut rand_core::OsRng);
        let pem = sk
            .verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap();
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-crypto", &pem)
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        let ch = dev_challenge(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({"employee_id": f.employee, "device_id": "dev-crypto"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(ch.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(ch.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let nonce = v["challenge"].as_str().unwrap().to_string();
        let sig: p256::ecdsa::Signature = sk.sign(nonce.as_bytes());
        let der_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes());
        let ok = dev_verify(State(st.clone()), authed_req("/x", c.clone(), serde_json::json!({
            "employee_id": f.employee, "device_id": "dev-crypto", "challenge": nonce, "signature": der_b64}))).await.into_response();
        assert_eq!(ok.status(), StatusCode::OK);
        // replay of the same nonce fails
        let replay = dev_verify(State(st.clone()), authed_req("/x", c.clone(), serde_json::json!({
            "employee_id": f.employee, "device_id": "dev-crypto", "challenge": nonce, "signature": der_b64}))).await.into_response();
        assert_eq!(replay.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn audit_chain_verifies() {
        let pool = test_pool().await;
        let f = fixture(&pool, "audit").await;
        for i in 0..3 {
            ag_db::audit::append(
                &pool,
                f.tenant,
                999,
                "test.event",
                "test",
                &format!("e{i}"),
                serde_json::json!({}),
                None,
            )
            .await
            .unwrap();
        }
        let (n, bad) = ag_db::audit::verify_chain(&pool, f.tenant).await.unwrap();
        assert_eq!(bad, None);
        assert!(n >= 3);
    }

    #[tokio::test]
    async fn refresh_rotation_and_login_lockout() {
        let pool = test_pool().await;
        let f = fixture(&pool, "tok").await;
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        // login via handler (generic error, sets attempt rows)
        let login_body = serde_json::json!({"email": f.emp_email, "password": "EmpPass123!"});
        let r = login(
            State(st.clone()),
            None,
            Json(serde_json::from_value(login_body).unwrap()),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(r.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let rt = v["refresh_token"].as_str().unwrap().to_string();
        let r1 = refresh(
            State(st.clone()),
            Json(RefreshReq {
                refresh_token: rt.clone(),
            }),
        )
        .await
        .into_response();
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = refresh(State(st.clone()), Json(RefreshReq { refresh_token: rt }))
            .await
            .into_response();
        assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);
        // brute force on unknown account -> 429 after 5 fails
        let mut last = StatusCode::OK;
        for _ in 0..7 {
            let bad = serde_json::json!({"email": "ghost-tok@x.id", "password": "nope"});
            let r = login(
                State(st.clone()),
                None,
                Json(serde_json::from_value(bad).unwrap()),
            )
            .await
            .into_response();
            last = r.status();
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
        let _ = f;
    }

    #[tokio::test]
    async fn concurrent_same_key_checkin_creates_one_record() {
        // REAL race against MySQL: 25 concurrent check-ins, distinct liveness
        // nonces, SAME idempotency key -> exactly one attendance row.
        let pool = test_pool().await;
        let f = fixture(&pool, "burst").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-burst", "pk")
            .await
            .unwrap();
        let key = format!("burst-{}", Uuid::new_v4());
        let mut nonces = Vec::new();
        for _ in 0..25 {
            let (_, n) = ag_db::tokens::challenge_issue(
                &pool,
                "liveness_challenges",
                f.tenant,
                f.employee,
                Some("Blink"),
                5,
            )
            .await
            .unwrap();
            nonces.push(n);
        }
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let mut handles = vec![];
        for nonce in nonces {
            let (sc, cc, kc, ff, nn) = (
                st.clone(),
                f.ctx_emp().await,
                key.clone(),
                f.employee,
                nonce,
            );
            handles.push(tokio::spawn(async move {
                let body = serde_json::json!({
                    "employee_id": ff, "idempotency_key": kc,
                    "lat": -6.2, "lon": 106.8, "accuracy_m": 8.0, "mock_indicator": false,
                    "face_score": 0.9, "challenge_nonce": nn, "device_id": "dev-burst", "app_version": "t"});
                check_in(State(sc), authed_req("/x", cc, body)).await.into_response()
            }));
        }
        let mut created = 0;
        let mut dups = 0;
        for h in handles {
            match h.await.unwrap().status() {
                StatusCode::CREATED => created += 1,
                // Losers of the UNIQUE race either see the committed row (200)
                // or hit the constraint first (409). Both prove no-double.
                StatusCode::OK | StatusCode::CONFLICT => dups += 1,
                s => panic!("unexpected status {s}"),
            }
        }
        assert_eq!(created, 1, "exactly one winner");
        assert_eq!(dups, 24, "the rest are idempotent duplicates");
        let (n,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM attendance WHERE tenant_id = ? AND idempotency_key = ?",
        )
        .bind(f.tenant)
        .bind(&key)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, 1);
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_checkin(
        st: &AppState,
        ctx: TenantContext,
        emp: u64,
        key: &str,
        lat: f64,
        lon: f64,
        pool: &MySqlPool,
        tenant: u64,
        device: &str,
    ) -> axum::response::Response {
        let (_, nonce) = ag_db::tokens::challenge_issue(
            pool,
            "liveness_challenges",
            tenant,
            emp,
            Some("Blink"),
            5,
        )
        .await
        .unwrap();
        let body = serde_json::json!({
            "employee_id": emp, "idempotency_key": key,
            "lat": lat, "lon": lon, "accuracy_m": 8.0, "mock_indicator": false,
            "face_score": 0.9, "challenge_nonce": nonce, "device_id": device, "app_version": "t"});
        check_in(State(st.clone()), authed_req("/x", ctx, body))
            .await
            .into_response()
    }

    #[tokio::test]
    async fn open_session_blocks_second_checkin() {
        let pool = test_pool().await;
        let f = fixture(&pool, "dbl").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-dbl", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        let r1 = do_checkin(
            &st,
            c.clone(),
            f.employee,
            "k-dbl-1",
            -6.2,
            106.8,
            &pool,
            f.tenant,
            "dev-dbl",
        )
        .await;
        assert_eq!(r1.status(), StatusCode::CREATED);
        // Second check-in while the first session is still open -> 409, no new row.
        let r2 = do_checkin(
            &st,
            c.clone(),
            f.employee,
            "k-dbl-2",
            -6.2,
            106.8,
            &pool,
            f.tenant,
            "dev-dbl",
        )
        .await;
        assert_eq!(r2.status(), StatusCode::CONFLICT);
        let (n,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM attendance WHERE tenant_id = ? AND employee_id = ?",
        )
        .bind(f.tenant)
        .bind(f.employee)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, 1);
        // After checkout, a new session is allowed again.
        let (aid,): (u64,) =
            sqlx::query_as("SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ?")
                .bind(f.tenant)
                .bind(f.employee)
                .fetch_one(&pool)
                .await
                .unwrap();
        let co = check_out(
            State(st.clone()),
            authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(co.status(), StatusCode::OK);
        let r3 = do_checkin(
            &st,
            c.clone(),
            f.employee,
            "k-dbl-3",
            -6.2,
            106.8,
            &pool,
            f.tenant,
            "dev-dbl",
        )
        .await;
        assert_eq!(r3.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn impossible_travel_scores_but_stays_advisory() {
        let pool = test_pool().await;
        let f = fixture(&pool, "trav").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-travel", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        // Jakarta fix, closed session.
        let r1 = do_checkin(
            &st,
            c.clone(),
            f.employee,
            "k-trav-1",
            -6.2,
            106.8,
            &pool,
            f.tenant,
            "dev-travel",
        )
        .await;
        assert_eq!(r1.status(), StatusCode::CREATED);
        let (aid,): (u64,) =
            sqlx::query_as("SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ?")
                .bind(f.tenant)
                .bind(f.employee)
                .fetch_one(&pool)
                .await
                .unwrap();
        let co = check_out(
            State(st.clone()),
            authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(co.status(), StatusCode::OK);
        // Tokyo seconds later: physically impossible -> risk 25 + reason, still recorded.
        let r2 = do_checkin(
            &st,
            c.clone(),
            f.employee,
            "k-trav-2",
            35.68,
            139.69,
            &pool,
            f.tenant,
            "dev-travel",
        )
        .await;
        assert_eq!(r2.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(r2.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["risk_score"], 25);
        assert!(v["risk_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "IMPOSSIBLE_TRAVEL"));
        assert_eq!(v["location"], "ReviewRequired");
    }

    #[tokio::test]
    async fn shift_assign_conflict_and_list() {
        let pool = test_pool().await;
        let f = fixture(&pool, "shf").await;
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let hr = TenantContext {
            tenant_id: f.tenant,
            user_id: 9999,
            role: Role::CompanyOwner,
        };
        // NOTE: CompanyOwner without linked employee can still manage (authorize path uses emp_get for target).
        let sid: u64 = {
            let r = ag_db::org::named_create(
                &pool,
                f.tenant,
                "shifts",
                "Pagi",
                &serde_json::json!({"start_min": 480, "end_min": 1024}),
            )
            .await
            .unwrap();
            r["id"].as_u64().unwrap()
        };
        let a1 = shift_assign(State(st.clone()), authed_req("/x", hr.clone(),
            serde_json::json!({"employee_id": f.employee, "shift_id": sid, "work_date": "2026-12-01"}))).await.into_response();
        assert_eq!(a1.status(), StatusCode::CREATED);
        let a2 = shift_assign(State(st.clone()), authed_req("/x", hr.clone(),
            serde_json::json!({"employee_id": f.employee, "shift_id": sid, "work_date": "2026-12-01"}))).await.into_response();
        assert_eq!(a2.status(), StatusCode::CONFLICT);
        let uri = format!("/employees/{}/shifts", f.employee);
        let l = emp_shifts(
            State(st.clone()),
            authed_req(&uri, hr, serde_json::json!({})),
        )
        .await
        .into_response();
        assert_eq!(l.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(l.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["data"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn shift_bulk_is_all_or_nothing() {
        let pool = test_pool().await;
        let f = fixture(&pool, "bulk").await;
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let hr = TenantContext {
            tenant_id: f.tenant,
            user_id: 9999,
            role: Role::CompanyOwner,
        };
        let sid: u64 = ag_db::org::named_create(
            &pool,
            f.tenant,
            "shifts",
            "Malam",
            &serde_json::json!({"start_min": 1320, "end_min": 1800}),
        )
        .await
        .unwrap()["id"]
            .as_u64()
            .unwrap();
        // Pre-book 2026-12-03, then send a batch containing that conflict.
        ag_db::org::shift_assign(
            &pool,
            f.tenant,
            f.employee,
            sid,
            chrono::NaiveDate::from_ymd_opt(2026, 12, 3).unwrap(),
        )
        .await
        .unwrap();
        let bad = shift_assign_bulk(
            State(st.clone()),
            authed_req(
                "/x",
                hr.clone(),
                serde_json::json!({"items": [
                    {"employee_id": f.employee, "shift_id": sid, "work_date": "2026-12-04"},
                    {"employee_id": f.employee, "shift_id": sid, "work_date": "2026-12-03"},
                ]}),
            ),
        )
        .await
        .into_response();
        assert_eq!(bad.status(), StatusCode::CONFLICT);
        // The non-conflicting row must NOT have been inserted (atomic batch).
        let list = ag_db::org::shifts_for_employee(&pool, f.tenant, f.employee, 10)
            .await
            .unwrap();
        assert_eq!(list.len(), 1);
        // Clean batch succeeds.
        let good = shift_assign_bulk(
            State(st.clone()),
            authed_req(
                "/x",
                hr,
                serde_json::json!({"items": [
                    {"employee_id": f.employee, "shift_id": sid, "work_date": "2026-12-05"},
                    {"employee_id": f.employee, "shift_id": sid, "work_date": "2026-12-06"},
                ]}),
            ),
        )
        .await
        .into_response();
        assert_eq!(good.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn device_change_request_flow() {
        let pool = test_pool().await;
        let f = fixture(&pool, "dcr").await;
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-old", "pk-old")
            .await
            .unwrap();
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-new", "pk-new")
            .await
            .unwrap();
        // Self-service request.
        let r = dev_change_request(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({
            "old_device_id": "dev-old", "new_device_id": "dev-new"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(r.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let rid = v["id"].as_u64().unwrap();
        // Requesting a swap to an UNENROLLED device is rejected.
        let bad = dev_change_request(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({
            "new_device_id": "dev-ghost"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        // HR approves: old binding revoked, new stays active.
        let hr = TenantContext {
            tenant_id: f.tenant,
            user_id: 9999,
            role: Role::CompanyOwner,
        };
        let uri = format!("/devices/change-requests/{rid}/review");
        let ok = dev_change_review(
            State(st.clone()),
            authed_req(
                &uri,
                hr,
                serde_json::json!({"approve": true, "note": "verified"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(ok.status(), StatusCode::OK);
        let old_key = ag_db::devices::get_pubkey(&pool, f.tenant, f.employee, "dev-old").await;
        assert!(old_key.is_err(), "old device must be revoked");
        assert!(
            ag_db::devices::get_pubkey(&pool, f.tenant, f.employee, "dev-new")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn history_filters_are_tenant_scoped() {
        let pool = test_pool().await;
        let f = fixture(&pool, "flt").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-flt", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        let (_, nonce) = ag_db::tokens::challenge_issue(
            &pool,
            "liveness_challenges",
            f.tenant,
            f.employee,
            Some("Blink"),
            5,
        )
        .await
        .unwrap();
        let ci = check_in(State(st.clone()), authed_req("/x", c.clone(), serde_json::json!({
            "employee_id": f.employee, "idempotency_key": "k-flt-1",
            "lat": -6.2, "lon": 106.8, "accuracy_m": 8.0, "mock_indicator": false,
            "face_score": 0.9, "challenge_nonce": nonce, "device_id": "dev-flt", "app_version": "t"}))).await.into_response();
        assert_eq!(ci.status(), StatusCode::CREATED);
        // state filter hit
        // state filter hit (request URI carries the query; authed_req posts to /x).
        let mut rq = axum::http::Request::get("/api/v1/attendance/history?state=CheckedIn")
            .body(axum::body::Body::empty())
            .unwrap();
        rq.extensions_mut().insert(Ctx(c.clone()));
        let h1 = history(State(st.clone()), rq).await.into_response();
        assert_eq!(h1.status(), StatusCode::OK);
        let b = axum::body::to_bytes(h1.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["total"], 1);
        // bogus state rejected (allow-list, no SQLi surface)
        let mut rq2 =
            axum::http::Request::get("/api/v1/attendance/history?state=%27%20OR%20%271%27%3D%271")
                .body(axum::body::Body::empty())
                .unwrap();
        rq2.extensions_mut().insert(Ctx(c.clone()));
        let h2 = history(State(st.clone()), rq2).await.into_response();
        assert_eq!(h2.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn correction_parks_and_restores_state() {
        let pool = test_pool().await;
        let f = fixture(&pool, "park").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-park", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        let (_, nonce) = ag_db::tokens::challenge_issue(
            &pool,
            "liveness_challenges",
            f.tenant,
            f.employee,
            Some("Blink"),
            5,
        )
        .await
        .unwrap();
        let ci = check_in(State(st.clone()), authed_req("/x", c.clone(), serde_json::json!({
            "employee_id": f.employee, "idempotency_key": "k-park-1",
            "lat": -6.2, "lon": 106.8, "accuracy_m": 8.0, "mock_indicator": false,
            "face_score": 0.9, "challenge_nonce": nonce, "device_id": "dev-park", "app_version": "t"}))).await.into_response();
        assert_eq!(ci.status(), StatusCode::CREATED);
        let (aid,): (u64,) =
            sqlx::query_as("SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ?")
                .bind(f.tenant)
                .bind(f.employee)
                .fetch_one(&pool)
                .await
                .unwrap();
        let co = check_out(
            State(st.clone()),
            authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(co.status(), StatusCode::OK);
        // File a correction on the terminal record -> state parks in PendingCorrection.
        let cr = correction_req(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({
            "attendance_id": aid, "reason": "wrong checkout time recorded"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(cr.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(cr.into_body(), 65536).await.unwrap();
        let cv: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let cid = cv["id"].as_u64().unwrap();
        let (state, prev): (String, Option<String>) =
            sqlx::query_as("SELECT state, prev_state FROM attendance WHERE id = ?")
                .bind(aid)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(state, "PendingCorrection");
        assert_eq!(prev.as_deref(), Some("CheckedOut"));
        // No attendance action is legal while parked.
        let co2 = check_out(
            State(st.clone()),
            authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(co2.status(), StatusCode::CONFLICT);
        // HR approves via the review route -> original state restored.
        let hr = TenantContext {
            tenant_id: f.tenant,
            user_id: 9999,
            role: Role::CompanyOwner,
        };
        let uri = format!("/attendance/corrections/{cid}/review");
        let rv = correction_review(
            State(st.clone()),
            authed_req(
                &uri,
                hr,
                serde_json::json!({"approve": true, "note": "verified"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(rv.status(), StatusCode::OK);
        let (restored, flag): (String, i8) =
            sqlx::query_as("SELECT state, has_pending_correction FROM attendance WHERE id = ?")
                .bind(aid)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(restored, "CheckedOut");
        assert_eq!(flag, 0);
    }

    #[tokio::test]
    async fn identity_change_self_request_hr_review() {
        let pool = test_pool().await;
        let f = fixture(&pool, "idc").await;
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        // Employee requests their own name change (never applies directly).
        let r = identity_request(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({
            "field_name": "official_name", "new_value": "Budi Updated"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(r.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let rid = v["id"].as_u64().unwrap();
        // Name unchanged before approval.
        let before = ag_db::org::emp_get(&pool, f.tenant, f.employee)
            .await
            .unwrap();
        assert_eq!(before.name, "Test Employee");
        // Forbidden field rejected.
        let bad = identity_request(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({
            "field_name": "role", "new_value": "CompanyOwner"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        // HR approves via proper path id.
        let hr = TenantContext {
            tenant_id: f.tenant,
            user_id: 9999,
            role: Role::CompanyOwner,
        };
        let uri = format!("/identity-changes/{rid}/review");
        let ok = identity_review(
            State(st.clone()),
            authed_req(
                &uri,
                hr,
                serde_json::json!({"approve": true, "note": "KTP verified"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(ok.status(), StatusCode::OK);
        let after = ag_db::org::emp_get(&pool, f.tenant, f.employee)
            .await
            .unwrap();
        assert_eq!(after.name, "Budi Updated");
    }

    #[tokio::test]
    async fn phone_otp_flow_end_to_end() {
        let pool = test_pool().await;
        let f = fixture(&pool, "otp").await;
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        // Request a change to a new number.
        let r = phone_request(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({"new_phone": "+628000000099"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(r.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let req_id = v["request_id"].as_u64().unwrap();
        // Wrong code is rejected and counted.
        let bad = phone_verify(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({"request_id": req_id, "code": "000000"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        // Correct code (issued directly at repo level for determinism).
        ag_db::tokens::phone_otp_issue(&pool, req_id, "123456", 10)
            .await
            .unwrap();
        let ok = phone_verify(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({"request_id": req_id, "code": "123456"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(ok.status(), StatusCode::OK);
        let after = ag_db::org::emp_get(&pool, f.tenant, f.employee)
            .await
            .unwrap();
        assert_eq!(after.phone.as_deref(), Some("+628000000099"));
        // Reuse of the same code fails (one-time).
        let replay = phone_verify(
            State(st.clone()),
            authed_req(
                "/x",
                c,
                serde_json::json!({"request_id": req_id, "code": "123456"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn reports_reflect_checkins() {
        let pool = test_pool().await;
        let f = fixture(&pool, "rep").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-rep", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        let r = do_checkin(
            &st,
            c.clone(),
            f.employee,
            "k-rep-1",
            -6.2,
            106.8,
            &pool,
            f.tenant,
            "dev-rep",
        )
        .await;
        assert_eq!(r.status(), StatusCode::CREATED);
        let today = chrono::Utc::now().date_naive().to_string();
        let mut rq = axum::http::Request::get(format!("/api/v1/reports/daily?date={today}"))
            .body(axum::body::Body::empty())
            .unwrap();
        rq.extensions_mut().insert(Ctx(c.clone()));
        let d = report_daily(State(st.clone()), rq).await.into_response();
        assert_eq!(d.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(d.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["total"], 1);
        let mut rq2 = axum::http::Request::get(format!(
            "/api/v1/reports/employee?employee_id={}&from={}&to={}",
            f.employee, today, today
        ))
        .body(axum::body::Body::empty())
        .unwrap();
        rq2.extensions_mut().insert(Ctx(c));
        let e = report_employee(State(st.clone()), rq2)
            .await
            .into_response();
        assert_eq!(e.status(), StatusCode::OK);
        let now = chrono::Utc::now().date_naive();
        let mut rq3 = axum::http::Request::get(format!(
            "/api/v1/reports/monthly?year={}&month={}",
            now.year(),
            now.month()
        ))
        .body(axum::body::Body::empty())
        .unwrap();
        rq3.extensions_mut().insert(Ctx(f.ctx_emp().await));
        let m = report_monthly(State(st), rq3).await.into_response();
        assert_eq!(m.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn notifications_crud_and_digest() {
        let pool = test_pool().await;
        let f = fixture(&pool, "ntf").await;
        // HR creates a notification for the employee.
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let n = ag_db::notify::create(&pool, f.tenant, f.emp_user, "Jadwal", Some("Shift pagi"))
            .await
            .unwrap();
        // Employee lists and reads it.
        let c = f.ctx_emp().await;
        let mine = ag_db::notify::list(&pool, f.tenant, f.emp_user, 50)
            .await
            .unwrap();
        assert!(mine.iter().any(|m| m["id"] == n));
        let r = notif_read(
            State(st.clone()),
            authed_req(
                &format!("/notifications/{n}/read"),
                c,
                serde_json::json!({}),
            ),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::OK);
        // Open investigation auto-created by a ReviewRequired check-in gets
        // pushed to HR inboxes by the digest, exactly once.
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-ntf", "pk")
            .await
            .unwrap();
        let c2 = f.ctx_emp().await;
        let r1 = do_checkin(
            &st,
            c2.clone(),
            f.employee,
            "k-ntf-1",
            -6.2,
            106.8,
            &pool,
            f.tenant,
            "dev-ntf",
        )
        .await;
        assert_eq!(r1.status(), StatusCode::CREATED);
        let (aid,): (u64,) =
            sqlx::query_as("SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ?")
                .bind(f.tenant)
                .bind(f.employee)
                .fetch_one(&pool)
                .await
                .unwrap();
        let co = check_out(
            State(st.clone()),
            authed_req("/x", c2.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(co.status(), StatusCode::OK);
        // Second session from Tokyo with a weak face score: impossible travel
        // (25) + face mismatch (35) = 60 -> ReviewRequired -> investigation.
        let (_, nonce2) = ag_db::tokens::challenge_issue(
            &pool,
            "liveness_challenges",
            f.tenant,
            f.employee,
            Some("Blink"),
            5,
        )
        .await
        .unwrap();
        let body = serde_json::json!({
            "employee_id": f.employee, "idempotency_key": "k-ntf-2",
            "lat": 35.68, "lon": 139.69, "accuracy_m": 8.0, "mock_indicator": false,
            "face_score": 0.5, "challenge_nonce": nonce2, "device_id": "dev-ntf", "app_version": "t"});
        let ci = check_in(State(st.clone()), authed_req("/x", f.ctx_emp().await, body))
            .await
            .into_response();
        assert_eq!(ci.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(ci.into_body(), 65536).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["risk_score"],
            60
        );
        let n1 = ag_db::notify::digest_open_investigations(&pool)
            .await
            .unwrap();
        assert!(n1 >= 1, "HR must be notified about the open investigation");
        let n2 = ag_db::notify::digest_open_investigations(&pool)
            .await
            .unwrap();
        assert_eq!(n2, 0, "digest is idempotent");
    }

    #[tokio::test]
    async fn biometric_enroll_requires_consent_and_valid_key() {
        let pool = test_pool().await;
        let f = fixture(&pool, "bio").await;
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        // No consent -> 400, nothing stored.
        let r = bio_enroll(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({
            "template_ref": "t1/e1/face.jpg", "consent": false}),
            ),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        // Path traversal / unsafe key -> 400.
        let r = bio_enroll(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({
            "template_ref": "../../etc/passwd", "consent": true}),
            ),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        // Valid enrollment with consent.
        let r = bio_enroll(
            State(st.clone()),
            authed_req(
                "/x",
                c.clone(),
                serde_json::json!({
            "template_ref": "t1/e1/face.jpg", "consent": true}),
            ),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::CREATED);
        // Employee sees only their own enrollment; HR sees all.
        let mine = bio_list(
            State(st.clone()),
            authed_req("/x", c, serde_json::json!({})),
        )
        .await
        .into_response();
        assert_eq!(mine.status(), StatusCode::OK);
        let hr = TenantContext {
            tenant_id: f.tenant,
            user_id: 9999,
            role: Role::CompanyOwner,
        };
        let all = bio_list(
            State(st.clone()),
            authed_req("/x", hr, serde_json::json!({})),
        )
        .await
        .into_response();
        assert_eq!(all.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(all.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["template_ref"] == "t1/e1/face.jpg"));
    }

    #[tokio::test]
    async fn checkin_rate_limit_blocks_abuse() {
        let pool = test_pool().await;
        let f = fixture(&pool, "rl").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-rl", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        // Burn through 31 rapid NEW sessions (checkout in between to satisfy
        // the no-overlap rule); the 31st must trip the 30/min guard.
        let mut limited = false;
        for i in 0..35 {
            let (_, nonce) = ag_db::tokens::challenge_issue(
                &pool,
                "liveness_challenges",
                f.tenant,
                f.employee,
                Some("Blink"),
                5,
            )
            .await
            .unwrap();
            let body = serde_json::json!({
                "employee_id": f.employee, "idempotency_key": format!("k-rl-{i}"),
                "lat": -6.2, "lon": 106.8, "accuracy_m": 8.0, "mock_indicator": false,
                "face_score": 0.9, "challenge_nonce": nonce, "device_id": "dev-rl", "app_version": "t"});
            let r = check_in(State(st.clone()), authed_req("/x", c.clone(), body))
                .await
                .into_response();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                limited = true;
                break;
            }
            assert_eq!(r.status(), StatusCode::CREATED);
            let (aid,): (u64,) = sqlx::query_as("SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ? AND state = 'CheckedIn'")
                .bind(f.tenant).bind(f.employee).fetch_one(&pool).await.unwrap();
            let co = check_out(
                State(st.clone()),
                authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
            )
            .await
            .into_response();
            assert_eq!(co.status(), StatusCode::OK);
        }
        assert!(limited, "30 new check-ins/min must trip the rate guard");
    }

    #[tokio::test]
    async fn attendance_detail_respects_ownership() {
        let pool = test_pool().await;
        let f = fixture(&pool, "det").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-det", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        let r1 = do_checkin(
            &st,
            c.clone(),
            f.employee,
            "k-det-1",
            -6.2,
            106.8,
            &pool,
            f.tenant,
            "dev-det",
        )
        .await;
        assert_eq!(r1.status(), StatusCode::CREATED);
        let (aid,): (u64,) =
            sqlx::query_as("SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ?")
                .bind(f.tenant)
                .bind(f.employee)
                .fetch_one(&pool)
                .await
                .unwrap();
        // Owner sees sessions + locations + fraud block.
        let uri = format!("/api/v1/attendance/{aid}");
        let mut rq = axum::http::Request::get(&uri)
            .body(axum::body::Body::empty())
            .unwrap();
        rq.extensions_mut().insert(Ctx(c.clone()));
        let d = attendance_detail(State(st.clone()), rq)
            .await
            .into_response();
        assert_eq!(d.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(d.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["id"], aid);
        assert!(!v["sessions"].as_array().unwrap().is_empty());
        // Another employee in the same tenant gets 403, not the record.
        let eh = ag_auth::hash_password("EmpPass123!").unwrap();
        let b_user = ag_db::users::create(&pool, f.tenant, "b-det@x.id", &eh, "Employee")
            .await
            .unwrap();
        let _b =
            ag_db::org::emp_create(&pool, f.tenant, "E-DET-B", "Bee", None, Some(b_user), None)
                .await
                .unwrap();
        let other = TenantContext {
            tenant_id: f.tenant,
            user_id: b_user,
            role: Role::Employee,
        };
        let mut rq2 = axum::http::Request::get(&uri)
            .body(axum::body::Body::empty())
            .unwrap();
        rq2.extensions_mut().insert(Ctx(other));
        let d2 = attendance_detail(State(st), rq2).await.into_response();
        assert_eq!(d2.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn overview_reports_absent_employees() {
        let pool = test_pool().await;
        let f = fixture(&pool, "abs").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-abs", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        // One employee checks in; a second active employee never does.
        let r = do_checkin(
            &st,
            c.clone(),
            f.employee,
            "k-abs-1",
            -6.2,
            106.8,
            &pool,
            f.tenant,
            "dev-abs",
        )
        .await;
        assert_eq!(r.status(), StatusCode::CREATED);
        let eh = ag_auth::hash_password("EmpPass123!").unwrap();
        let b_user = ag_db::users::create(&pool, f.tenant, "b-abs@x.id", &eh, "Employee")
            .await
            .unwrap();
        ag_db::org::emp_create(
            &pool,
            f.tenant,
            "E-ABS-B",
            "Absent Bee",
            None,
            Some(b_user),
            None,
        )
        .await
        .unwrap();
        let mut rq = axum::http::Request::get("/api/v1/monitoring/overview")
            .body(axum::body::Body::empty())
            .unwrap();
        rq.extensions_mut().insert(Ctx(c));
        let o = overview(State(st), rq).await.into_response();
        assert_eq!(o.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(o.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["absent_today"], 1);
        assert_eq!(v["absent"][0]["name"], "Absent Bee");
    }

    #[tokio::test]
    async fn logout_all_revokes_everywhere() {
        let pool = test_pool().await;
        let f = fixture(&pool, "out").await;
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let r = login(
            State(st.clone()),
            None,
            Json(
                serde_json::from_value(
                    serde_json::json!({"email": f.emp_email, "password": "EmpPass123!"}),
                )
                .unwrap(),
            ),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(r.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let rt = v["refresh_token"].as_str().unwrap().to_string();
        let c = f.ctx_emp().await;
        let lo = logout_all(
            State(st.clone()),
            authed_req("/x", c, serde_json::json!({})),
        )
        .await
        .into_response();
        assert_eq!(lo.status(), StatusCode::OK);
        // The previously issued refresh token is dead everywhere now.
        let r2 = refresh(State(st), Json(RefreshReq { refresh_token: rt }))
            .await
            .into_response();
        assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn subscription_read_and_password_policy() {
        let pool = test_pool().await;
        let f = fixture(&pool, "sub").await;
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        // No subscription row yet -> 404 (honest, not fake data).
        let mut rq = axum::http::Request::get("/api/v1/subscription")
            .body(axum::body::Body::empty())
            .unwrap();
        rq.extensions_mut().insert(Ctx(c.clone()));
        assert_eq!(
            subscription(State(st.clone()), rq)
                .await
                .into_response()
                .status(),
            StatusCode::NOT_FOUND
        );
        sqlx::query("INSERT INTO subscriptions (tenant_id, plan, seats, status) VALUES (?,?,?,?)")
            .bind(f.tenant)
            .bind("pro")
            .bind(50)
            .bind("active")
            .execute(&pool)
            .await
            .unwrap();
        let mut rq2 = axum::http::Request::get("/api/v1/subscription")
            .body(axum::body::Body::empty())
            .unwrap();
        rq2.extensions_mut().insert(Ctx(c));
        let s = subscription(State(st), rq2).await.into_response();
        assert_eq!(s.status(), StatusCode::OK);
        // Weak passwords are rejected everywhere with the same rule.
        assert!(super::check_password_policy("short").is_err());
        assert!(super::check_password_policy("alllettersnodigits").is_err());
        assert!(super::check_password_policy("12345678").is_err());
        assert!(super::check_password_policy("GoodPass1").is_ok());
    }

    #[tokio::test]
    async fn approvals_bundle_lists_pending_work() {
        let pool = test_pool().await;
        let f = fixture(&pool, "appr").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-appr", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        // Closed attendance + correction request => pending in bundle.
        let (_, nonce) = ag_db::tokens::challenge_issue(
            &pool,
            "liveness_challenges",
            f.tenant,
            f.employee,
            Some("Blink"),
            5,
        )
        .await
        .unwrap();
        let body = serde_json::json!({
            "employee_id": f.employee, "idempotency_key": "k-appr-1",
            "lat": -6.2, "lon": 106.8, "accuracy_m": 8.0, "mock_indicator": false,
            "face_score": 0.9, "challenge_nonce": nonce, "device_id": "dev-appr", "app_version": "t"});
        let ci = check_in(State(st.clone()), authed_req("/x", c.clone(), body))
            .await
            .into_response();
        assert_eq!(ci.status(), StatusCode::CREATED);
        let (aid,): (u64,) =
            sqlx::query_as("SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ?")
                .bind(f.tenant)
                .bind(f.employee)
                .fetch_one(&pool)
                .await
                .unwrap();
        let co = check_out(
            State(st.clone()),
            authed_req("/x", c.clone(), serde_json::json!({"attendance_id": aid})),
        )
        .await
        .into_response();
        assert_eq!(co.status(), StatusCode::OK);
        let cr = correction_req(
            State(st.clone()),
            authed_req(
                "/x",
                c,
                serde_json::json!({"attendance_id": aid, "reason": "needs review"}),
            ),
        )
        .await
        .into_response();
        assert_eq!(cr.status(), StatusCode::CREATED);
        let hr = TenantContext {
            tenant_id: f.tenant,
            user_id: 9999,
            role: Role::HrAdmin,
        };
        let mut rq = axum::http::Request::get("/api/v1/approvals")
            .body(axum::body::Body::empty())
            .unwrap();
        rq.extensions_mut().insert(Ctx(hr));
        let a = approvals(State(st), rq).await.into_response();
        assert_eq!(a.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(a.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["pending_corrections"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn concurrent_double_checkout_single_winner() {
        let pool = test_pool().await;
        let f = fixture(&pool, "coc").await;
        ag_db::devices::enroll(&pool, f.tenant, f.employee, "dev-coc", "pk")
            .await
            .unwrap();
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let c = f.ctx_emp().await;
        let (_, nonce) = ag_db::tokens::challenge_issue(
            &pool,
            "liveness_challenges",
            f.tenant,
            f.employee,
            Some("Blink"),
            5,
        )
        .await
        .unwrap();
        let body = serde_json::json!({
            "employee_id": f.employee, "idempotency_key": "k-coc-1",
            "lat": -6.2, "lon": 106.8, "accuracy_m": 8.0, "mock_indicator": false,
            "face_score": 0.9, "challenge_nonce": nonce, "device_id": "dev-coc", "app_version": "t"});
        assert_eq!(
            check_in(State(st.clone()), authed_req("/x", c.clone(), body))
                .await
                .into_response()
                .status(),
            StatusCode::CREATED
        );
        let (aid,): (u64,) =
            sqlx::query_as("SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ?")
                .bind(f.tenant)
                .bind(f.employee)
                .fetch_one(&pool)
                .await
                .unwrap();
        // Two concurrent check-outs of the same open session: exactly one wins.
        let mut handles = vec![];
        for _ in 0..10 {
            let (sc, cc, aa) = (st.clone(), c.clone(), aid);
            handles.push(tokio::spawn(async move {
                check_out(
                    State(sc),
                    authed_req("/x", cc, serde_json::json!({"attendance_id": aa})),
                )
                .await
                .into_response()
            }));
        }
        let mut ok = 0;
        let mut conflict = 0;
        for h in handles {
            match h.await.unwrap().status() {
                StatusCode::OK => ok += 1,
                StatusCode::CONFLICT => conflict += 1,
                s => panic!("unexpected status {s}"),
            }
        }
        assert_eq!(ok, 1);
        assert_eq!(conflict, 9);
    }

    #[tokio::test]
    async fn late_arrivals_use_shift_and_wib() {
        let pool = test_pool().await;
        let f = fixture(&pool, "late").await;
        // Shift 08:00, default grace 15m. Check-in at 02:00 UTC = 09:00 WIB.
        let sid = ag_db::org::named_create(
            &pool,
            f.tenant,
            "shifts",
            "Pagi",
            &serde_json::json!({"start_min": 480, "end_min": 1020}),
        )
        .await
        .unwrap()["id"]
            .as_u64()
            .unwrap();
        let today = chrono::Utc::now().date_naive();
        ag_db::org::shift_assign(&pool, f.tenant, f.employee, sid, today)
            .await
            .unwrap();
        let checkin = today.and_hms_opt(2, 0, 0).unwrap();
        sqlx::query("INSERT INTO attendance (tenant_id, employee_id, work_date, idempotency_key, state, check_in_at, server_time, risk_score, verdict)
            VALUES (?,?,?,?, 'CheckedIn', ?,?,?, 'Pass')")
            .bind(f.tenant).bind(f.employee).bind(today).bind("k-late-1")
            .bind(checkin).bind(checkin).bind(0i32)
            .execute(&pool).await.unwrap();
        let late = ag_db::attendance::late_arrivals(&pool, f.tenant, today)
            .await
            .unwrap();
        assert_eq!(late.len(), 1);
        // 09:00 WIB - 08:00 shift - 15 grace = 45 minutes late.
        assert_eq!(late[0]["late_by_min"], 45);
        // On-time check-ins are excluded: another employee at 00:30 UTC (07:30 WIB).
        let eh = ag_auth::hash_password("EmpPass123!").unwrap();
        let bu = ag_db::users::create(&pool, f.tenant, "b-late@x.id", &eh, "Employee")
            .await
            .unwrap();
        let be = ag_db::org::emp_create(&pool, f.tenant, "E-LATE-B", "Early", None, Some(bu), None)
            .await
            .unwrap();
        ag_db::org::shift_assign(&pool, f.tenant, be, sid, today)
            .await
            .unwrap();
        let early = today.and_hms_opt(0, 30, 0).unwrap();
        sqlx::query("INSERT INTO attendance (tenant_id, employee_id, work_date, idempotency_key, state, check_in_at, server_time, risk_score, verdict)
            VALUES (?,?,?,?, 'CheckedIn', ?,?, ?, 'Pass')")
            .bind(f.tenant).bind(be).bind(today).bind("k-late-2")
            .bind(early).bind(early).bind(0i32)
            .execute(&pool).await.unwrap();
        let late2 = ag_db::attendance::late_arrivals(&pool, f.tenant, today)
            .await
            .unwrap();
        assert_eq!(late2.len(), 1, "07:30 WIB is within grace");
        // And the daily report surfaces the count.
        let st = AppState {
            pool: pool.clone(),
            jwt_secret: secret(),
        };
        let hr = TenantContext {
            tenant_id: f.tenant,
            user_id: 9999,
            role: Role::HrAdmin,
        };
        let mut rq = axum::http::Request::get(format!("/api/v1/reports/daily?date={today}"))
            .body(axum::body::Body::empty())
            .unwrap();
        rq.extensions_mut().insert(Ctx(hr));
        let r = report_daily(State(st), rq).await.into_response();
        assert_eq!(r.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(r.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["late_count"], 1);
    }

    #[tokio::test]
    async fn late_arrivals_handles_overnight_shifts() {
        let pool = test_pool().await;
        let f = fixture(&pool, "nite").await;
        // Night shift 22:00-06:00 (overnight). WIB = UTC+7.
        let sid = ag_db::org::named_create(
            &pool,
            f.tenant,
            "shifts",
            "Malam",
            &serde_json::json!({"start_min": 1320, "end_min": 1800, "overnight": true}),
        )
        .await
        .unwrap()["id"]
            .as_u64()
            .unwrap();
        let today = chrono::Utc::now().date_naive();
        // Employee A: checks in 16:45 UTC = 23:45 WIB -> 90 min late.
        let ea = ag_db::org::emp_create(&pool, f.tenant, "E-NITE-A", "Night A", None, None, None)
            .await
            .unwrap();
        ag_db::org::shift_assign(&pool, f.tenant, ea, sid, today)
            .await
            .unwrap();
        let ci_a = today.and_hms_opt(16, 45, 0).unwrap();
        sqlx::query("INSERT INTO attendance (tenant_id, employee_id, work_date, idempotency_key, state, check_in_at, server_time, risk_score, verdict) VALUES (?,?,?,?, 'CheckedIn', ?,?, 0, 'Pass')")
            .bind(f.tenant).bind(ea).bind(today).bind("k-nite-a").bind(ci_a).bind(ci_a).execute(&pool).await.unwrap();
        // Employee B: checks in 18:30 UTC = 01:30 WIB next day (tail of the night shift, not "early").
        let eb = ag_db::org::emp_create(&pool, f.tenant, "E-NITE-B", "Night B", None, None, None)
            .await
            .unwrap();
        ag_db::org::shift_assign(&pool, f.tenant, eb, sid, today)
            .await
            .unwrap();
        let ci_b = today.and_hms_opt(18, 30, 0).unwrap();
        sqlx::query("INSERT INTO attendance (tenant_id, employee_id, work_date, idempotency_key, state, check_in_at, server_time, risk_score, verdict) VALUES (?,?,?,?, 'CheckedIn', ?,?, 0, 'Pass')")
            .bind(f.tenant).bind(eb).bind(today).bind("k-nite-b").bind(ci_b).bind(ci_b).execute(&pool).await.unwrap();
        let late = ag_db::attendance::late_arrivals(&pool, f.tenant, today)
            .await
            .unwrap();
        assert_eq!(late.len(), 2);
        let by_emp: std::collections::HashMap<u64, i64> = late
            .iter()
            .map(|v| {
                (
                    v["employee_id"].as_u64().unwrap(),
                    v["late_by_min"].as_i64().unwrap(),
                )
            })
            .collect();
        assert_eq!(by_emp[&ea], 90);
        assert_eq!(by_emp[&eb], 195);
    }
}
