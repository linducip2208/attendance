//! Attendance engine repository. All mutations are transactional with row
//! locks; server time (UTC) is authoritative; the original event history is
//! never rewritten (corrections are additive).

use ag_antifraud::{RiskConfig, Signal, Verdict as FraudVerdict};
use ag_attendance::{next_state, AttendanceEvent, AttendanceState};
use chrono::{NaiveDate, Utc};
use serde_json::Value;
use sqlx::{MySqlPool, Row};

use crate::{DbError, DbResult};

#[derive(Debug, Clone)]
pub struct CheckInInput {
    pub tenant_id: u64,
    pub employee_id: u64,
    pub actor_id: u64,
    pub idempotency_key: String,
    pub lat: f64,
    pub lon: f64,
    pub accuracy_m: f64,
    pub mock_indicator: bool,
    pub client_fix_age_secs: Option<i64>,
    pub face_score: f32,
    pub liveness_nonce: Option<String>,
    pub device_id: String,
    pub app_version: String,
    pub selfie_object_key: Option<String>,
    pub selfie_sha256: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CheckInOutcome {
    pub attendance_id: u64,
    pub state: String,
    pub server_time: String,
    pub risk_score: i64,
    pub risk_reasons: Vec<String>,
    pub location: String,
    pub duplicate: bool,
}

fn state_str(s: AttendanceState) -> &'static str {
    match s {
        AttendanceState::CheckedIn => "CheckedIn",
        AttendanceState::OnBreak => "OnBreak",
        AttendanceState::CheckedOut => "CheckedOut",
        AttendanceState::Incomplete => "Incomplete",
        AttendanceState::PendingCorrection => "PendingCorrection",
    }
}

fn parse_state(s: &str) -> Result<AttendanceState, DbError> {
    match s {
        "CheckedIn" => Ok(AttendanceState::CheckedIn),
        "OnBreak" => Ok(AttendanceState::OnBreak),
        "CheckedOut" => Ok(AttendanceState::CheckedOut),
        "PendingCorrection" => Ok(AttendanceState::PendingCorrection),
        _ => Err(DbError::Validation(format!("unknown state {s}"))),
    }
}

pub async fn load_weights(pool: &MySqlPool, tenant_id: u64) -> DbResult<RiskConfig> {
    let rows = sqlx::query("SELECT code, weight FROM risk_weights WHERE tenant_id = ?")
        .bind(tenant_id)
        .fetch_all(pool)
        .await?;
    let mut cfg = RiskConfig::default();
    for r in rows {
        let code: String = r.try_get("code")?;
        let w: i32 = r.try_get("weight")?;
        cfg.weights.insert(code, w as u32);
    }
    Ok(cfg)
}

/// Full online-only check-in inside ONE transaction.
/// Deadlock-safe: on InnoDB lock-wait/deadlock (1213/1205) the idempotent
/// operation is retried; concurrent duplicates still collapse to one row.
pub async fn check_in(pool: &MySqlPool, inp: CheckInInput) -> DbResult<CheckInOutcome> {
    let mut last: DbError = DbError::Validation("internal".into());
    for _ in 0..3 {
        match check_in_once(pool, &inp).await {
            Err(DbError::Sqlx(e)) if is_lock_conflict(&e) => {
                last = DbError::Sqlx(e);
                continue;
            }
            other => return other,
        }
    }
    Err(last)
}

fn is_lock_conflict(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if matches!(db.code().as_deref(), Some("1213") | Some("1205")))
}

async fn check_in_once(pool: &MySqlPool, inp: &CheckInInput) -> DbResult<CheckInOutcome> {
    if inp.idempotency_key.trim().is_empty() || inp.idempotency_key.len() > 128 {
        return Err(DbError::Validation(
            "idempotency_key required (<=128)".into(),
        ));
    }
    if !(-90.0..=90.0).contains(&inp.lat) || !(-180.0..=180.0).contains(&inp.lon) {
        return Err(DbError::Validation(
            "coordinates out of range (possible spoof)".into(),
        ));
    }
    if !(0.0..=10_000.0).contains(&inp.accuracy_m) {
        return Err(DbError::Validation("accuracy out of range".into()));
    }
    if inp.device_id.trim().is_empty() {
        return Err(DbError::Validation("device_id required".into()));
    }

    // 6. Fraud scoring with tenant weights (loaded BEFORE the txn opens to
    // keep lock-hold time minimal under burst load).
    let cfg = load_weights(pool, inp.tenant_id).await?;
    let today: NaiveDate = Utc::now().date_naive();
    let now = Utc::now().naive_utc();

    // Anti-abuse: at most 30 NEW check-in transactions per employee per
    // minute. Idempotent duplicates are resolved above and never counted.
    let (recent,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM attendance_sessions
         WHERE tenant_id = ? AND kind = 'checkin' AND at >= ? - INTERVAL 1 MINUTE
         AND attendance_id IN (SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ?)",
    )
    .bind(inp.tenant_id)
    .bind(now)
    .bind(inp.tenant_id)
    .bind(inp.employee_id)
    .fetch_one(pool)
    .await?;
    if recent >= 30 {
        return Err(DbError::RateLimited(
            "too many check-in attempts, slow down".into(),
        ));
    }

    let mut tx = pool.begin().await?;

    // 1. Idempotency first (cheap path, still tenant/employee/date scoped).
    if let Some(r) = sqlx::query(
        "SELECT id, state FROM attendance WHERE tenant_id = ? AND employee_id = ? AND work_date = ? AND idempotency_key = ?")
        .bind(inp.tenant_id).bind(inp.employee_id).bind(today).bind(&inp.idempotency_key)
        .fetch_optional(&mut *tx).await? {
        let id: u64 = r.try_get("id")?;
        let st: String = r.try_get("state")?;
        tx.commit().await?;
        return Ok(CheckInOutcome {
            attendance_id: id, state: st, server_time: now.to_string(),
            risk_score: 0, risk_reasons: vec![], location: "Duplicate".into(), duplicate: true,
        });
    }

    // 2. Employee must be active in this tenant.
    let emp: Option<(String,)> =
        sqlx::query_as("SELECT status FROM employees WHERE id = ? AND tenant_id = ?")
            .bind(inp.employee_id)
            .bind(inp.tenant_id)
            .fetch_optional(&mut *tx)
            .await?;
    if emp.map(|(s,)| s).as_deref() != Some("active") {
        return Err(DbError::Validation("employee not found or inactive".into()));
    }

    // 2b. No overlapping open session: a new check-in requires the previous
    // one to be checked out first (split sessions allowed, overlaps are not).
    let open: Option<(u64,)> = sqlx::query_as(
        "SELECT id FROM attendance WHERE tenant_id = ? AND employee_id = ? AND work_date = ?
         AND state IN ('CheckedIn','OnBreak') LIMIT 1",
    )
    .bind(inp.tenant_id)
    .bind(inp.employee_id)
    .bind(today)
    .fetch_optional(&mut *tx)
    .await?;
    if open.is_some() {
        return Err(DbError::Conflict(
            "already checked in (close the current session first)".into(),
        ));
    }

    // 3. Device must be bound and not revoked (no anonymous devices).
    let dev: Option<(String,)> = sqlx::query_as(
        "SELECT public_key FROM employee_devices WHERE tenant_id = ? AND employee_id = ? AND device_id = ? AND revoked = 0")
        .bind(inp.tenant_id).bind(inp.employee_id).bind(&inp.device_id)
        .fetch_optional(&mut *tx).await?;
    if dev.is_none() {
        return Err(DbError::Forbidden("device not enrolled or revoked".into()));
    }

    // 4. Liveness proof: consume the one-time server nonce when required.
    let req_live: Option<(i8,)> =
        sqlx::query_as("SELECT require_liveness FROM tenant_settings WHERE tenant_id = ?")
            .bind(inp.tenant_id)
            .fetch_optional(&mut *tx)
            .await?;
    let need_live = req_live.map(|(v,)| v != 0).unwrap_or(true);
    let mut liveness_ok = false;
    if need_live {
        let nonce = inp.liveness_nonce.clone().unwrap_or_default();
        if nonce.is_empty() {
            return Err(DbError::Validation("liveness proof required".into()));
        }
        let row = sqlx::query(
            "SELECT id, expires_at, used FROM liveness_challenges
             WHERE nonce = ? AND tenant_id = ? AND employee_id = ? FOR UPDATE",
        )
        .bind(&nonce)
        .bind(inp.tenant_id)
        .bind(inp.employee_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DbError::Validation("unknown liveness challenge (replay blocked)".into()))?;
        let used: i8 = row.try_get("used")?;
        let exp: chrono::NaiveDateTime = row.try_get("expires_at")?;
        if used != 0 || exp < now {
            return Err(DbError::Validation(
                "liveness challenge expired or reused".into(),
            ));
        }
        let cid: String = row.try_get("id")?;
        sqlx::query("UPDATE liveness_challenges SET used = 1 WHERE id = ?")
            .bind(&cid)
            .execute(&mut *tx)
            .await?;
        liveness_ok = true;
    }

    // 5. GPS: accuracy cap, staleness, assigned-geofence distance.
    let threshold: Option<(i32,)> =
        sqlx::query_as("SELECT gps_accuracy_threshold_m FROM tenant_settings WHERE tenant_id = ?")
            .bind(inp.tenant_id)
            .fetch_optional(&mut *tx)
            .await?;
    let threshold = threshold.map(|(v,)| v as f64).unwrap_or(50.0);
    let stale = inp.client_fix_age_secs.unwrap_or(0);
    let ev = ag_location::LocationEvidence {
        accuracy_m: inp.accuracy_m,
        mock_indicator: inp.mock_indicator,
        timestamp_skew_secs: stale as f64,
    };
    let fences =
        crate::org::geofences_for_employee_tx(&mut tx, inp.tenant_id, inp.employee_id).await?;
    // 5b. Impossible travel vs the employee's previous fix (server-side).
    // Previous fix = latest recorded location; elapsed from its authoritative
    // server_time. Same-second fixes only flag when physically impossible (>100m).
    let cur = ag_location::GeoPoint {
        lat: inp.lat,
        lon: inp.lon,
    };
    let prev_fix: Option<(f64, f64, chrono::NaiveDateTime)> = sqlx::query_as(
        "SELECT CAST(l.lat AS DOUBLE), CAST(l.lon AS DOUBLE), a.server_time
         FROM attendance_locations l JOIN attendance a ON a.id = l.attendance_id
         WHERE a.tenant_id = ? AND a.employee_id = ? ORDER BY l.id DESC LIMIT 1",
    )
    .bind(inp.tenant_id)
    .bind(inp.employee_id)
    .fetch_optional(&mut *tx)
    .await?;
    let impossible = match prev_fix {
        Some((plat, plon, at)) => {
            let prev = ag_location::GeoPoint {
                lat: plat,
                lon: plon,
            };
            let elapsed = (now - at).num_seconds() as f64;
            let d = ag_location::haversine_m(&prev, &cur);
            if elapsed > 0.0 {
                ag_location::impossible_travel(&prev, &cur, elapsed)
            } else {
                d > 100.0
            }
        }
        None => false,
    };
    let (dist, verdict) = if ev.mock_indicator {
        // Mock location is decisive evidence of tampering: reject even when
        // no geofence is assigned (never silently pass a spoofed fix).
        (f64::MAX, ag_location::LocationVerdict::Rejected)
    } else if fences.is_empty() {
        (f64::MAX, ag_location::LocationVerdict::ReviewRequired)
    } else {
        let mut best = (f64::MAX, ag_location::LocationVerdict::ReviewRequired);
        for f in &fences {
            let (d, v) = match f.kind.as_str() {
                "circle" => {
                    let c = ag_location::GeoPoint {
                        lat: f.center_lat.unwrap_or(0.0),
                        lon: f.center_lon.unwrap_or(0.0),
                    };
                    let p = ag_location::GeoPoint {
                        lat: inp.lat,
                        lon: inp.lon,
                    };
                    let dd = ag_location::haversine_m(&p, &c);
                    (
                        dd,
                        ag_location::classify_circle(
                            dd,
                            f.radius_m.unwrap_or(100) as f64,
                            &ev,
                            threshold,
                        ),
                    )
                }
                _ => {
                    // polygon stored as JSON [[lat,lon],...]
                    let poly: Vec<ag_location::GeoPoint> = f
                        .polygon
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<Vec<Vec<f64>>>(s).ok())
                        .map(|pts| {
                            pts.into_iter()
                                .filter_map(|p| {
                                    if p.len() == 2 {
                                        Some(ag_location::GeoPoint {
                                            lat: p[0],
                                            lon: p[1],
                                        })
                                    } else {
                                        None
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if poly.len() < 3 {
                        (f64::MAX, ag_location::LocationVerdict::ReviewRequired)
                    } else {
                        let inside = ag_location::point_in_polygon(
                            &ag_location::GeoPoint {
                                lat: inp.lat,
                                lon: inp.lon,
                            },
                            &poly,
                        );
                        let v = if ev.mock_indicator {
                            ag_location::LocationVerdict::Rejected
                        } else if !inside {
                            ag_location::LocationVerdict::ReviewRequired
                        } else {
                            ag_location::classify_circle(0.0, 1.0, &ev, threshold)
                        };
                        (if inside { 0.0 } else { f64::MAX }, v)
                    }
                }
            };
            if rank(v) < rank(best.1) {
                best = (d, v);
            }
        }
        best
    };
    let _ = dist;

    // 6. Fraud scoring with tenant weights (cfg loaded before txn).
    let signals = vec![
        Signal {
            code: "MOCK_LOCATION",
            weight: 30,
            present: inp.mock_indicator,
        },
        Signal {
            code: "FACE_MISMATCH",
            weight: 35,
            present: inp.face_score < 0.75,
        },
        Signal {
            code: "LIVENESS_FAILURE",
            weight: 30,
            present: !liveness_ok,
        },
        Signal {
            code: "IMPOSSIBLE_TRAVEL",
            weight: 25,
            present: impossible,
        },
    ];
    let (risk, reasons, fverdict) = ag_antifraud::score(&signals, &cfg);
    let loc_s = format!("{:?}", verdict);
    if fverdict == FraudVerdict::Rejected || verdict == ag_location::LocationVerdict::Rejected {
        // Record the rejected attempt as fraud evidence (no attendance row).
        for code in &reasons {
            let w = *cfg.weights.get(code).unwrap_or(&0) as i32;
            sqlx::query("INSERT INTO fraud_events (tenant_id, attendance_id, employee_id, code, weight) VALUES (?,?,?,?,?)")
                .bind(inp.tenant_id).bind(Option::<u64>::None).bind(inp.employee_id).bind(code).bind(w)
                .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        return Err(DbError::Validation(format!(
            "attendance rejected by verification (risk {risk}, reasons {reasons:?}, location {loc_s})")));
    }

    // 7. Persist: attendance + session + location + score (+ optional selfie ref).
    let to_state = next_state(None, AttendanceEvent::CheckIn)
        .map_err(|e| DbError::Validation(e.to_string()))?;
    let r = sqlx::query(
        "INSERT INTO attendance (tenant_id, employee_id, work_date, idempotency_key, state, check_in_at, server_time, risk_score, verdict)
         VALUES (?,?,?,?,?,?,?, ?, ?)")
        .bind(inp.tenant_id).bind(inp.employee_id).bind(today).bind(&inp.idempotency_key)
        .bind(state_str(to_state)).bind(now).bind(now).bind(risk as i32)
        .bind(format!("{:?}", fverdict))
        .execute(&mut *tx).await.map_err(|e| {
            if let sqlx::Error::Database(db) = &e {
                if db.code().as_deref() == Some("23000") {
                    return DbError::Conflict("duplicate attendance (concurrent check-in blocked)".into());
                }
            }
            DbError::Sqlx(e)
        })?;
    let aid = r.last_insert_id();
    sqlx::query("INSERT INTO attendance_sessions (tenant_id, attendance_id, kind, at) VALUES (?,?, 'checkin', ?)")
        .bind(inp.tenant_id).bind(aid).bind(now).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO attendance_locations (tenant_id, attendance_id, lat, lon, accuracy_m, mock_indicator, verdict)
         VALUES (?,?,?,?,?,?,?)")
        .bind(inp.tenant_id).bind(aid).bind(inp.lat).bind(inp.lon).bind(inp.accuracy_m)
        .bind(inp.mock_indicator as i8).bind(loc_s.clone()).execute(&mut *tx).await?;
    if let (Some(key), Some(hash)) = (inp.selfie_object_key.clone(), inp.selfie_sha256.clone()) {
        if key.len() <= 512 && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            sqlx::query("INSERT INTO attendance_evidence (tenant_id, attendance_id, object_key, sha256) VALUES (?,?,?,?)")
                .bind(inp.tenant_id).bind(aid).bind(key).bind(hash).execute(&mut *tx).await?;
        }
    }
    sqlx::query("INSERT INTO biometric_verifications (tenant_id, employee_id, attendance_id, similarity, threshold, passed) VALUES (?,?,?,?,?,?)")
        .bind(inp.tenant_id).bind(inp.employee_id).bind(aid)
        .bind(inp.face_score).bind(0.75f32).bind((inp.face_score >= 0.75) as i8)
        .execute(&mut *tx).await?;
    sqlx::query("INSERT INTO fraud_scores (tenant_id, attendance_id, score, reasons, verdict) VALUES (?,?,?,?,?)")
        .bind(inp.tenant_id).bind(aid).bind(risk as i32)
        .bind(serde_json::to_string(&reasons).unwrap_or_default()).bind(format!("{:?}", fverdict))
        .execute(&mut *tx).await?;
    if matches!(
        fverdict,
        FraudVerdict::ReviewRequired | FraudVerdict::Rejected
    ) {
        sqlx::query("INSERT INTO fraud_investigations (tenant_id, attendance_id, status) VALUES (?,?, 'open')")
            .bind(inp.tenant_id).bind(aid).execute(&mut *tx).await?;
    }
    tx.commit().await?;

    // 8. Audit (outside txn so audit failure never blocks attendance; logged on error).
    let _ = crate::audit::append(
        pool,
        inp.tenant_id,
        inp.actor_id,
        "attendance.checkin",
        "attendance",
        &aid.to_string(),
        serde_json::json!({"risk": risk, "reasons": reasons, "location": loc_s}),
        inp.request_id.as_deref(),
    )
    .await;

    Ok(CheckInOutcome {
        attendance_id: aid,
        state: state_str(to_state).into(),
        server_time: now.to_string(),
        risk_score: risk as i64,
        risk_reasons: reasons,
        location: loc_s,
        duplicate: false,
    })
}

fn rank(v: ag_location::LocationVerdict) -> u8 {
    use ag_location::LocationVerdict::*;
    match v {
        Pass => 0,
        Warning => 1,
        ReviewRequired => 2,
        Rejected => 3,
    }
}

/// Break/checkout transition with SELECT ... FOR UPDATE (concurrent-safe).
/// Explicit tenant-scoped params are intentional (no hidden context).
#[allow(clippy::too_many_arguments)]
pub async fn transition(
    pool: &MySqlPool,
    tenant_id: u64,
    actor_id: u64,
    attendance_id: u64,
    event: AttendanceEvent,
    kind: &str,
    request_id: Option<&str>,
    idempotency_key: Option<&str>,
) -> DbResult<String> {
    if let Some(key) = idempotency_key {
        // Transition-level idempotency: same key returns current state.
        let r: Option<(u64, String)> = sqlx::query_as(
            "SELECT a.id, a.state FROM attendance a WHERE a.tenant_id = ? AND a.idempotency_key = ? AND a.employee_id = (SELECT employee_id FROM attendance WHERE id = ? AND tenant_id = ?)")
            .bind(tenant_id).bind(key).bind(attendance_id).bind(tenant_id)
            .fetch_optional(pool).await?;
        if let Some((_, st)) = r {
            return Ok(st);
        }
    }
    let mut tx = pool.begin().await?;
    let r = sqlx::query(
        "SELECT id, employee_id, state FROM attendance WHERE id = ? AND tenant_id = ? FOR UPDATE",
    )
    .bind(attendance_id)
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(DbError::NotFound)?;
    let cur = parse_state(r.try_get::<String, _>("state")?.as_str())?;
    let ns = next_state(Some(cur), event).map_err(|e| DbError::Validation(e.to_string()))?;
    let now = Utc::now().naive_utc();
    sqlx::query("UPDATE attendance SET state = ?, check_out_at = IF(? = 'CheckedOut', ?, check_out_at) WHERE id = ?")
        .bind(state_str(ns)).bind(state_str(ns)).bind(now).bind(attendance_id)
        .execute(&mut *tx).await?;
    let kind_db = match kind {
        "break_start" => "break_start",
        "break_end" => "break_end",
        _ => "checkout",
    };
    sqlx::query(
        "INSERT INTO attendance_sessions (tenant_id, attendance_id, kind, at) VALUES (?,?,?,?)",
    )
    .bind(tenant_id)
    .bind(attendance_id)
    .bind(kind_db)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if kind_db == "break_start" {
        sqlx::query(
            "INSERT INTO break_records (tenant_id, attendance_id, break_start) VALUES (?,?,?)",
        )
        .bind(tenant_id)
        .bind(attendance_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    } else if kind_db == "break_end" {
        sqlx::query("UPDATE break_records SET break_end = ? WHERE attendance_id = ? AND tenant_id = ? AND break_end IS NULL")
            .bind(now).bind(attendance_id).bind(tenant_id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    let _ = crate::audit::append(
        pool,
        tenant_id,
        actor_id,
        &format!("attendance.{kind}"),
        "attendance",
        &attendance_id.to_string(),
        serde_json::json!({}),
        request_id,
    )
    .await;
    Ok(state_str(ns).into())
}

pub async fn history(
    pool: &MySqlPool,
    tenant_id: u64,
    limit: i64,
    offset: i64,
) -> DbResult<(Vec<Value>, i64)> {
    let rows = sqlx::query(
        "SELECT a.id, a.employee_id, e.employee_code, a.work_date, a.state, a.check_in_at, a.check_out_at,
                a.server_time, a.risk_score, a.verdict, a.has_pending_correction
         FROM attendance a LEFT JOIN employees e ON e.id = a.employee_id
         WHERE a.tenant_id = ? ORDER BY a.id DESC LIMIT ? OFFSET ?")
        .bind(tenant_id).bind(limit).bind(offset).fetch_all(pool).await?;
    let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM attendance WHERE tenant_id = ?")
        .bind(tenant_id)
        .fetch_one(pool)
        .await?;
    let mut out = Vec::new();
    for r in rows {
        out.push(serde_json::json!({
            "id": r.try_get::<u64, _>("id")?,
            "employee_id": r.try_get::<u64, _>("employee_id")?,
            "employee_code": r.try_get::<Option<String>, _>("employee_code")?,
            "work_date": r.try_get::<NaiveDate, _>("work_date")?.to_string(),
            "state": r.try_get::<String, _>("state")?,
            "check_in_at": r.try_get::<Option<chrono::NaiveDateTime>, _>("check_in_at")?.map(|t| t.to_string()),
            "check_out_at": r.try_get::<Option<chrono::NaiveDateTime>, _>("check_out_at")?.map(|t| t.to_string()),
            "server_time": r.try_get::<chrono::NaiveDateTime, _>("server_time")?.to_string(),
            "risk_score": r.try_get::<i32, _>("risk_score")?,
            "verdict": r.try_get::<String, _>("verdict")?,
            "has_pending_correction": r.try_get::<i8, _>("has_pending_correction")? != 0,
        }));
    }
    Ok((out, total))
}

/// Filtered history: employee, state (allow-listed), date range, paginated.
/// State values come from a fixed set — never interpolated raw (no SQLi).
/// Explicit tenant-scoped params are intentional (no hidden context).
#[allow(clippy::too_many_arguments)]
pub async fn history_filtered(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: Option<u64>,
    state: Option<&str>,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    limit: i64,
    offset: i64,
) -> DbResult<(Vec<Value>, i64)> {
    if let Some(s) = state {
        if ![
            "CheckedIn",
            "OnBreak",
            "CheckedOut",
            "Incomplete",
            "PendingCorrection",
        ]
        .contains(&s)
        {
            return Err(DbError::Validation("bad state filter".into()));
        }
    }
    let mut where_c = String::from("a.tenant_id = ?");
    if employee_id.is_some() {
        where_c.push_str(" AND a.employee_id = ?");
    }
    if state.is_some() {
        where_c.push_str(" AND a.state = ?");
    }
    if from.is_some() {
        where_c.push_str(" AND a.work_date >= ?");
    }
    if to.is_some() {
        where_c.push_str(" AND a.work_date <= ?");
    }
    let count_sql = format!("SELECT COUNT(*) FROM attendance a WHERE {where_c}");
    let mut cq = sqlx::query_as::<_, (i64,)>(&count_sql).bind(tenant_id);
    if let Some(e) = employee_id {
        cq = cq.bind(e);
    }
    if let Some(s) = state {
        cq = cq.bind(s);
    }
    if let Some(f) = from {
        cq = cq.bind(f);
    }
    if let Some(t) = to {
        cq = cq.bind(t);
    }
    let (total,): (i64,) = cq.fetch_one(pool).await?;
    let list_sql = format!(
        "SELECT a.id, a.employee_id, e.employee_code, a.work_date, a.state, a.check_in_at, a.check_out_at,
                a.server_time, a.risk_score, a.verdict, a.has_pending_correction
         FROM attendance a LEFT JOIN employees e ON e.id = a.employee_id
         WHERE {where_c} ORDER BY a.id DESC LIMIT ? OFFSET ?");
    let mut q = sqlx::query(&list_sql).bind(tenant_id);
    if let Some(e) = employee_id {
        q = q.bind(e);
    }
    if let Some(s) = state {
        q = q.bind(s);
    }
    if let Some(f) = from {
        q = q.bind(f);
    }
    if let Some(t) = to {
        q = q.bind(t);
    }
    q = q.bind(limit).bind(offset);
    let rows = q.fetch_all(pool).await?;
    let mut out = Vec::new();
    for r in rows {
        out.push(serde_json::json!({
            "id": r.try_get::<u64, _>("id")?,
            "employee_id": r.try_get::<u64, _>("employee_id")?,
            "employee_code": r.try_get::<Option<String>, _>("employee_code")?,
            "work_date": r.try_get::<NaiveDate, _>("work_date")?.to_string(),
            "state": r.try_get::<String, _>("state")?,
            "check_in_at": r.try_get::<Option<chrono::NaiveDateTime>, _>("check_in_at")?.map(|t| t.to_string()),
            "check_out_at": r.try_get::<Option<chrono::NaiveDateTime>, _>("check_out_at")?.map(|t| t.to_string()),
            "server_time": r.try_get::<chrono::NaiveDateTime, _>("server_time")?.to_string(),
            "risk_score": r.try_get::<i32, _>("risk_score")?,
            "verdict": r.try_get::<String, _>("verdict")?,
            "has_pending_correction": r.try_get::<i8, _>("has_pending_correction")? != 0,
        }));
    }
    Ok((out, total))
}

pub async fn detail(pool: &MySqlPool, tenant_id: u64, attendance_id: u64) -> DbResult<Value> {
    let a: Option<sqlx::mysql::MySqlRow> = sqlx::query(
        "SELECT id, employee_id, work_date, state, check_in_at, check_out_at, server_time, risk_score, verdict
         FROM attendance WHERE id = ? AND tenant_id = ?")
        .bind(attendance_id).bind(tenant_id).fetch_optional(pool).await?;
    let a = a.ok_or(DbError::NotFound)?;
    let sessions = sqlx::query("SELECT kind, at FROM attendance_sessions WHERE attendance_id = ? AND tenant_id = ? ORDER BY id")
        .bind(attendance_id).bind(tenant_id).fetch_all(pool).await?;
    let locs = sqlx::query("SELECT lat, lon, accuracy_m, mock_indicator, verdict FROM attendance_locations WHERE attendance_id = ? AND tenant_id = ?")
        .bind(attendance_id).bind(tenant_id).fetch_all(pool).await?;
    let scores = sqlx::query("SELECT score, reasons, verdict FROM fraud_scores WHERE attendance_id = ? AND tenant_id = ? ORDER BY id DESC LIMIT 1")
        .bind(attendance_id).bind(tenant_id).fetch_all(pool).await?;
    Ok(serde_json::json!({
        "id": a.try_get::<u64, _>("id")?,
        "employee_id": a.try_get::<u64, _>("employee_id")?,
        "work_date": a.try_get::<NaiveDate, _>("work_date")?.to_string(),
        "state": a.try_get::<String, _>("state")?,
        "server_time": a.try_get::<chrono::NaiveDateTime, _>("server_time")?.to_string(),
        "risk_score": a.try_get::<i32, _>("risk_score")?,
        "sessions": sessions.iter().map(|s| serde_json::json!({
            "kind": s.try_get::<String, _>("kind").unwrap_or_default(),
            "at": s.try_get::<chrono::NaiveDateTime, _>("at").map(|t| t.to_string()).unwrap_or_default()})).collect::<Vec<_>>(),
        "locations": locs.iter().map(|s| serde_json::json!({
            "lat": s.try_get::<f64, _>("lat").unwrap_or(0.0),
            "lon": s.try_get::<f64, _>("lon").unwrap_or(0.0),
            "accuracy_m": s.try_get::<f32, _>("accuracy_m").unwrap_or(0.0),
            "verdict": s.try_get::<String, _>("verdict").unwrap_or_default()})).collect::<Vec<_>>(),
        "fraud": scores.first().map(|s| serde_json::json!({
            "score": s.try_get::<i32, _>("score").unwrap_or(0),
            "verdict": s.try_get::<String, _>("verdict").unwrap_or_default()})),
    }))
}

// ---------- corrections & approvals ----------

pub async fn correction_create(
    pool: &MySqlPool,
    tenant_id: u64,
    requested_by: u64,
    attendance_id: u64,
    reason: &str,
) -> DbResult<u64> {
    if reason.trim().len() < 5 {
        return Err(DbError::Validation("reason too short".into()));
    }
    let mut tx = pool.begin().await?;
    let row =
        sqlx::query("SELECT id, state FROM attendance WHERE id = ? AND tenant_id = ? FOR UPDATE")
            .bind(attendance_id)
            .bind(tenant_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(DbError::NotFound)?;
    let cur: String = row.try_get("state")?;
    if cur == "PendingCorrection" {
        return Err(DbError::Conflict(
            "correction already pending for this record".into(),
        ));
    }
    let r = sqlx::query(
        "INSERT INTO attendance_corrections (tenant_id, attendance_id, requested_by, reason) VALUES (?,?,?,?)")
        .bind(tenant_id).bind(attendance_id).bind(requested_by).bind(reason)
        .execute(&mut *tx).await?;
    let id = r.last_insert_id();
    // Terminal records visibly park in PendingCorrection (restored on decision);
    // open sessions keep their state + flag so nobody is stranded mid-shift.
    if cur == "CheckedOut" || cur == "Incomplete" {
        sqlx::query("UPDATE attendance SET prev_state = ?, state = 'PendingCorrection', has_pending_correction = 1 WHERE id = ?")
            .bind(&cur).bind(attendance_id)
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query("UPDATE attendance SET has_pending_correction = 1 WHERE id = ?")
            .bind(attendance_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    let _ = crate::audit::append(
        pool,
        tenant_id,
        requested_by,
        "correction.requested",
        "correction",
        &id.to_string(),
        serde_json::json!({"attendance_id": attendance_id}),
        None,
    )
    .await;
    Ok(id)
}

pub async fn correction_list(pool: &MySqlPool, tenant_id: u64, limit: i64) -> DbResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, attendance_id, requested_by, reason, status, created_at FROM attendance_corrections
         WHERE tenant_id = ? ORDER BY id DESC LIMIT ?")
        .bind(tenant_id).bind(limit).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.try_get::<u64, _>("id").unwrap_or(0),
                "attendance_id": r.try_get::<u64, _>("attendance_id").unwrap_or(0),
                "reason": r.try_get::<String, _>("reason").unwrap_or_default(),
                "status": r.try_get::<String, _>("status").unwrap_or_default(),
            })
        })
        .collect())
}

pub async fn correction_review(
    pool: &MySqlPool,
    tenant_id: u64,
    decided_by: u64,
    correction_id: u64,
    approve: bool,
    note: &str,
) -> DbResult<String> {
    let mut tx = pool.begin().await?;
    let r = sqlx::query("SELECT id, attendance_id, status FROM attendance_corrections WHERE id = ? AND tenant_id = ? FOR UPDATE")
        .bind(correction_id).bind(tenant_id).fetch_optional(&mut *tx).await?
        .ok_or(DbError::NotFound)?;
    let cur: String = r.try_get("status")?;
    if cur != "pending" {
        return Err(DbError::Validation("correction already decided".into()));
    }
    let aid: u64 = r.try_get("attendance_id")?;
    let decision = if approve { "approved" } else { "rejected" };
    sqlx::query("UPDATE attendance_corrections SET status = ? WHERE id = ?")
        .bind(decision)
        .bind(correction_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO attendance_approvals (tenant_id, correction_id, decided_by, decision) VALUES (?,?,?,?)")
        .bind(tenant_id).bind(correction_id).bind(decided_by).bind(decision).execute(&mut *tx).await?;
    // Restore a parked PendingCorrection to its pre-request state (or clear
    // the flag for records that never parked). Original events are preserved.
    let parked: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT prev_state FROM attendance WHERE id = ? AND tenant_id = ? AND state = 'PendingCorrection'")
        .bind(aid).bind(tenant_id).fetch_optional(&mut *tx).await?;
    if let Some((prev,)) = parked {
        let back = prev.unwrap_or_else(|| "CheckedOut".to_string());
        sqlx::query("UPDATE attendance SET state = ?, prev_state = NULL, has_pending_correction = 0 WHERE id = ?")
            .bind(back).bind(aid).execute(&mut *tx).await?;
    } else {
        sqlx::query("UPDATE attendance SET has_pending_correction = 0 WHERE id = ?")
            .bind(aid)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    let _ = crate::audit::append(
        pool,
        tenant_id,
        decided_by,
        &format!("correction.{decision}"),
        "correction",
        &correction_id.to_string(),
        serde_json::json!({"note": note, "attendance_id": aid}),
        None,
    )
    .await;
    Ok(decision.into())
}

// ---------- overview & employee reports ----------

pub async fn owner_of(
    pool: &MySqlPool,
    tenant_id: u64,
    attendance_id: u64,
) -> DbResult<Option<u64>> {
    let r: Option<(u64,)> =
        sqlx::query_as("SELECT employee_id FROM attendance WHERE id = ? AND tenant_id = ?")
            .bind(attendance_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await?;
    Ok(r.map(|(e,)| e))
}

pub async fn overview_counts(pool: &MySqlPool, tenant_id: u64, day: NaiveDate) -> DbResult<Value> {
    let rows = sqlx::query("SELECT state, COUNT(*) AS c FROM attendance WHERE tenant_id = ? AND work_date = ? GROUP BY state")
        .bind(tenant_id).bind(day).fetch_all(pool).await?;
    let mut by_state = std::collections::HashMap::new();
    for r in rows {
        by_state.insert(r.try_get::<String, _>("state")?, r.try_get::<i64, _>("c")?);
    }
    let (susp,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM attendance WHERE tenant_id = ? AND work_date = ? AND risk_score >= 40")
        .bind(tenant_id).bind(day).fetch_one(pool).await?;
    let (pending,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM attendance WHERE tenant_id = ? AND has_pending_correction = 1",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await?;
    // Absent = active employees with no attendance record today.
    let absent: Vec<(u64, String)> = sqlx::query_as(
        "SELECT e.id, e.official_name FROM employees e LEFT JOIN attendance a
         ON a.employee_id = e.id AND a.tenant_id = e.tenant_id AND a.work_date = ?
         WHERE e.tenant_id = ? AND e.status = 'active' AND a.id IS NULL ORDER BY e.id LIMIT 200",
    )
    .bind(day)
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(serde_json::json!({
        "tenant_id": tenant_id, "date": day.to_string(),
        "by_state": by_state, "total": by_state.values().sum::<i64>(),
        "present_today": by_state.get("CheckedIn").copied().unwrap_or(0),
        "on_break": by_state.get("OnBreak").copied().unwrap_or(0),
        "checked_out": by_state.get("CheckedOut").copied().unwrap_or(0),
        "suspicious": susp, "pending_correction": pending,
        "absent_today": absent.len(),
        "absent": absent.iter().map(|(id, n)| serde_json::json!({"id": id, "name": n})).collect::<Vec<_>>(),
    }))
}

pub async fn report_employee(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
    from: NaiveDate,
    to: NaiveDate,
) -> DbResult<Value> {
    let rows = sqlx::query(
        "SELECT state, COUNT(*) AS c, CAST(AVG(risk_score) AS DOUBLE) AS avg_risk FROM attendance
         WHERE tenant_id = ? AND employee_id = ? AND work_date BETWEEN ? AND ? GROUP BY state",
    )
    .bind(tenant_id)
    .bind(employee_id)
    .bind(from)
    .bind(to)
    .fetch_all(pool)
    .await?;
    let mut by_state = std::collections::HashMap::new();
    for r in rows {
        by_state.insert(
            r.try_get::<String, _>("state")?,
            serde_json::json!({"count": r.try_get::<i64, _>("c")?,
                "avg_risk": r.try_get::<Option<f64>, _>("avg_risk")?.unwrap_or(0.0)}),
        );
    }
    Ok(
        serde_json::json!({"tenant_id": tenant_id, "employee_id": employee_id,
        "from": from.to_string(), "to": to.to_string(), "by_state": by_state}),
    )
}

pub async fn report_daily(pool: &MySqlPool, tenant_id: u64, day: NaiveDate) -> DbResult<Value> {
    let rows = sqlx::query(
        "SELECT state, COUNT(*) AS c FROM attendance WHERE tenant_id = ? AND work_date = ? GROUP BY state")
        .bind(tenant_id).bind(day).fetch_all(pool).await?;
    let mut m = std::collections::HashMap::new();
    for r in rows {
        m.insert(r.try_get::<String, _>("state")?, r.try_get::<i64, _>("c")?);
    }
    let (susp,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM attendance WHERE tenant_id = ? AND work_date = ? AND risk_score >= 40")
        .bind(tenant_id).bind(day).fetch_one(pool).await?;
    let late = late_arrivals(pool, tenant_id, day)
        .await
        .unwrap_or_default();
    Ok(serde_json::json!({
        "date": day.to_string(), "tenant_id": tenant_id,
        "by_state": m, "suspicious": susp,
        "total": m.values().sum::<i64>(),
        "late_count": late.len(),
        "late": late,
    }))
}

/// Late arrivals: first check-in of the day vs assigned shift start + grace.
/// Times stored UTC; comparison in the tenant's timezone (WIB default).
/// Employees without an assigned shift are skipped (no rule to judge by).
pub async fn late_arrivals(
    pool: &MySqlPool,
    tenant_id: u64,
    day: NaiveDate,
) -> DbResult<Vec<Value>> {
    use chrono::Timelike;
    let tzname: Option<(String,)> = sqlx::query_as("SELECT timezone FROM tenants WHERE id = ?")
        .bind(tenant_id)
        .fetch_optional(pool)
        .await?;
    let tz: chrono_tz::Tz = tzname
        .map(|(s,)| s)
        .as_deref()
        .unwrap_or("Asia/Jakarta")
        .parse()
        .unwrap_or(chrono_tz::Asia::Jakarta);
    let grace: Option<(i32,)> = sqlx::query_as(
        "SELECT grace_minutes FROM attendance_rules WHERE tenant_id = ? ORDER BY id LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    let grace = grace.map(|(g,)| g).unwrap_or(15) as i64;
    let rows = sqlx::query(
        "SELECT a.employee_id, e.employee_code, a.check_in_at, s.start_min, s.overnight
         FROM attendance a
         JOIN employee_shifts es ON es.tenant_id = a.tenant_id AND es.employee_id = a.employee_id AND es.work_date = a.work_date
         JOIN shifts s ON s.id = es.shift_id AND s.tenant_id = a.tenant_id
         JOIN employees e ON e.id = a.employee_id AND e.tenant_id = a.tenant_id
         WHERE a.tenant_id = ? AND a.work_date = ? AND a.check_in_at IS NOT NULL
         ORDER BY a.employee_id")
        .bind(tenant_id).bind(day).fetch_all(pool).await?;
    let mut out = Vec::new();
    for r in rows {
        let emp: u64 = r.try_get("employee_id")?;
        let code: Option<String> = r.try_get("employee_code").unwrap_or(None);
        let at: chrono::NaiveDateTime = r.try_get("check_in_at")?;
        let start: i32 = r.try_get("start_min")?;
        let overnight: bool = r
            .try_get::<i8, _>("overnight")
            .map(|v| v != 0)
            .unwrap_or(false);
        let local = at.and_utc().with_timezone(&tz);
        let mut mins = local.hour() as i64 * 60 + local.minute() as i64;
        // Overnight shifts (e.g. 22:00-06:00): a check-in after midnight belongs
        // to the previous evening's window, so lift it past 24:00 instead of
        // reporting it as "early". Only when clearly the tail (>12h gap).
        if overnight && mins < start as i64 - 720 {
            mins += 1440;
        }
        let late_by = mins - (start as i64) - grace;
        if late_by > 0 {
            out.push(serde_json::json!({
                "employee_id": emp, "employee_code": code,
                "checked_in_at": at.to_string(), "shift_start_min": start,
                "overnight": overnight, "late_by_min": late_by,
            }));
        }
    }
    Ok(out)
}

pub async fn report_monthly(
    pool: &MySqlPool,
    tenant_id: u64,
    year: i32,
    month: u32,
) -> DbResult<Value> {
    let rows = sqlx::query(
        "SELECT work_date, COUNT(*) AS c, CAST(SUM(risk_score >= 40) AS SIGNED) AS s FROM attendance
         WHERE tenant_id = ? AND YEAR(work_date) = ? AND MONTH(work_date) = ? GROUP BY work_date ORDER BY work_date")
        .bind(tenant_id).bind(year).bind(month).fetch_all(pool).await?;
    let days: Vec<Value> = rows.iter().map(|r| serde_json::json!({
        "date": r.try_get::<NaiveDate, _>("work_date").map(|d| d.to_string()).unwrap_or_default(),
        "total": r.try_get::<i64, _>("c").unwrap_or(0),
        "suspicious": r.try_get::<i64, _>("s").unwrap_or(0),
    })).collect();
    Ok(serde_json::json!({"year": year, "month": month, "tenant_id": tenant_id, "days": days}))
}
