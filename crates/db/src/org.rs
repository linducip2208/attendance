//! Employee, branch, department, shift, schedule, rule, geofence repository.
//! Every read/write carries tenant_id; cross-tenant rows are unreachable.

use serde_json::Value;
use sqlx::{MySqlPool, Row};

use crate::{DbError, DbResult};

// ---------- employees ----------

#[derive(Debug, Clone)]
pub struct EmployeeRow {
    pub id: u64,
    pub tenant_id: u64,
    pub user_id: Option<u64>,
    pub code: String,
    pub name: String,
    pub phone: Option<String>,
    pub status: String,
    pub department_id: Option<u64>,
}

fn emp_from(r: &sqlx::mysql::MySqlRow) -> Result<EmployeeRow, sqlx::Error> {
    Ok(EmployeeRow {
        id: r.try_get("id")?,
        tenant_id: r.try_get("tenant_id")?,
        user_id: r.try_get("user_id")?,
        code: r.try_get("employee_code")?,
        name: r.try_get("official_name")?,
        phone: r.try_get("registered_phone")?,
        status: r.try_get("status")?,
        department_id: r.try_get("department_id").unwrap_or(None),
    })
}

pub async fn emp_list(
    pool: &MySqlPool,
    tenant_id: u64,
    limit: i64,
    offset: i64,
) -> DbResult<(Vec<Value>, i64)> {
    let rows = sqlx::query(
        "SELECT id, tenant_id, user_id, employee_code, official_name, registered_phone, status, department_id
         FROM employees WHERE tenant_id = ? ORDER BY id LIMIT ? OFFSET ?")
        .bind(tenant_id).bind(limit).bind(offset).fetch_all(pool).await?;
    let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM employees WHERE tenant_id = ?")
        .bind(tenant_id)
        .fetch_one(pool)
        .await?;
    let mut out = Vec::new();
    for r in &rows {
        let e = emp_from(r).map_err(DbError::Sqlx)?;
        out.push(
            serde_json::json!({"id": e.id, "tenant_id": e.tenant_id, "user_id": e.user_id,
            "employee_code": e.code, "official_name": e.name, "registered_phone": e.phone,
            "status": e.status, "department_id": e.department_id}),
        );
    }
    Ok((out, total))
}

pub async fn emp_get(pool: &MySqlPool, tenant_id: u64, id: u64) -> DbResult<EmployeeRow> {
    let r = sqlx::query(
        "SELECT id, tenant_id, user_id, employee_code, official_name, registered_phone, status, department_id
         FROM employees WHERE id = ? AND tenant_id = ?")
        .bind(id).bind(tenant_id).fetch_optional(pool).await?.ok_or(DbError::NotFound)?;
    emp_from(&r).map_err(DbError::Sqlx)
}

/// Resolves the employee linked to a user (identity ownership root).
pub async fn emp_by_user(pool: &MySqlPool, tenant_id: u64, user_id: u64) -> DbResult<EmployeeRow> {
    let r = sqlx::query(
        "SELECT id, tenant_id, user_id, employee_code, official_name, registered_phone, status, department_id
         FROM employees WHERE user_id = ? AND tenant_id = ?")
        .bind(user_id).bind(tenant_id).fetch_optional(pool).await?.ok_or(DbError::NotFound)?;
    emp_from(&r).map_err(DbError::Sqlx)
}

pub async fn emp_create(
    pool: &MySqlPool,
    tenant_id: u64,
    code: &str,
    name: &str,
    phone: Option<&str>,
    user_id: Option<u64>,
    department_id: Option<u64>,
) -> DbResult<u64> {
    if name.trim().is_empty() {
        return Err(DbError::Validation("official_name required".into()));
    }
    let r = sqlx::query(
        "INSERT INTO employees (tenant_id, user_id, employee_code, official_name, registered_phone, status, department_id)
         VALUES (?,?,?,?,?,'active',?)")
        .bind(tenant_id).bind(user_id).bind(code).bind(name).bind(phone).bind(department_id)
        .execute(pool).await.map_err(|e| {
            if let sqlx::Error::Database(db) = &e {
                if db.code().as_deref() == Some("23000") { return DbError::Conflict("employee_code taken or bad reference".into()); }
            }
            DbError::Sqlx(e)
        })?;
    Ok(r.last_insert_id())
}

pub async fn emp_update(
    pool: &MySqlPool,
    tenant_id: u64,
    id: u64,
    name: Option<&str>,
    phone: Option<&str>,
    status: Option<&str>,
    department_id: Option<Option<u64>>,
) -> DbResult<EmployeeRow> {
    if let Some(n) = name {
        if n.trim().is_empty() {
            return Err(DbError::Validation("official_name required".into()));
        }
        sqlx::query("UPDATE employees SET official_name = ? WHERE id = ? AND tenant_id = ?")
            .bind(n)
            .bind(id)
            .bind(tenant_id)
            .execute(pool)
            .await?;
    }
    if let Some(p) = phone {
        sqlx::query("UPDATE employees SET registered_phone = ? WHERE id = ? AND tenant_id = ?")
            .bind(p)
            .bind(id)
            .bind(tenant_id)
            .execute(pool)
            .await?;
    }
    if let Some(s) = status {
        if !["active", "inactive", "suspended"].contains(&s) {
            return Err(DbError::Validation("bad status".into()));
        }
        sqlx::query("UPDATE employees SET status = ? WHERE id = ? AND tenant_id = ?")
            .bind(s)
            .bind(id)
            .bind(tenant_id)
            .execute(pool)
            .await?;
    }
    if let Some(d) = department_id {
        sqlx::query("UPDATE employees SET department_id = ? WHERE id = ? AND tenant_id = ?")
            .bind(d)
            .bind(id)
            .bind(tenant_id)
            .execute(pool)
            .await?;
    }
    emp_get(pool, tenant_id, id).await
}

// ---------- generic named resources ----------
// branches / departments / shifts / schedules / rules each have their own
// table; the functions below keep column lists explicit per entity.

pub async fn named_list(pool: &MySqlPool, tenant_id: u64, table: &str) -> DbResult<Vec<Value>> {
    let allowed = [
        "branches",
        "departments",
        "shifts",
        "work_schedules",
        "attendance_rules",
    ];
    if !allowed.contains(&table) {
        return Err(DbError::Validation("unknown resource".into()));
    }
    let rows = sqlx::query(&format!(
        "SELECT id, tenant_id, name FROM {table} WHERE tenant_id = ? ORDER BY id"
    ))
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.try_get::<u64, _>("id").unwrap_or(0),
                "tenant_id": r.try_get::<u64, _>("tenant_id").unwrap_or(0),
                "name": r.try_get::<String, _>("name").unwrap_or_default(),
            })
        })
        .collect())
}

pub async fn named_create(
    pool: &MySqlPool,
    tenant_id: u64,
    table: &str,
    name: &str,
    extra: &Value,
) -> DbResult<Value> {
    if name.trim().is_empty() {
        return Err(DbError::Validation("name required".into()));
    }
    let id: u64 = match table {
        "branches" => {
            let tz = extra
                .get("timezone")
                .and_then(|v| v.as_str())
                .unwrap_or("Asia/Jakarta");
            let r = sqlx::query("INSERT INTO branches (tenant_id, name, timezone) VALUES (?,?,?)")
                .bind(tenant_id)
                .bind(name)
                .bind(tz)
                .execute(pool)
                .await
                .map_err(conflict_map)?;
            r.last_insert_id()
        }
        "departments" => {
            let branch = extra.get("branch_id").and_then(|v| v.as_u64());
            let r =
                sqlx::query("INSERT INTO departments (tenant_id, branch_id, name) VALUES (?,?,?)")
                    .bind(tenant_id)
                    .bind(branch)
                    .bind(name)
                    .execute(pool)
                    .await
                    .map_err(conflict_map)?;
            r.last_insert_id()
        }
        "shifts" => {
            let start = extra
                .get("start_min")
                .and_then(|v| v.as_i64())
                .unwrap_or(480);
            let end = extra
                .get("end_min")
                .and_then(|v| v.as_i64())
                .unwrap_or(1020);
            if !(0..1440).contains(&start) || !(0..2880).contains(&end) || end <= start {
                return Err(DbError::Validation("bad shift window".into()));
            }
            let overnight = extra
                .get("overnight")
                .and_then(|v| v.as_bool())
                .unwrap_or(false) as i8;
            let r = sqlx::query("INSERT INTO shifts (tenant_id, name, start_min, end_min, overnight) VALUES (?,?,?,?,?)")
                .bind(tenant_id).bind(name).bind(start).bind(end).bind(overnight)
                .execute(pool).await.map_err(conflict_map)?;
            r.last_insert_id()
        }
        "work_schedules" => {
            let cfg = serde_json::to_string(extra.get("config").unwrap_or(&Value::Null))
                .unwrap_or_default();
            let r = sqlx::query(
                "INSERT INTO work_schedules (tenant_id, name, config_json) VALUES (?,?,?)",
            )
            .bind(tenant_id)
            .bind(name)
            .bind(cfg)
            .execute(pool)
            .await
            .map_err(conflict_map)?;
            r.last_insert_id()
        }
        "attendance_rules" => {
            let grace = extra
                .get("grace_minutes")
                .and_then(|v| v.as_i64())
                .unwrap_or(15);
            if !(0..=240).contains(&grace) {
                return Err(DbError::Validation("grace_minutes out of range".into()));
            }
            let cfg = serde_json::to_string(extra.get("config").unwrap_or(&Value::Null))
                .unwrap_or_default();
            let r = sqlx::query("INSERT INTO attendance_rules (tenant_id, name, grace_minutes, config_json) VALUES (?,?,?,?)")
                .bind(tenant_id).bind(name).bind(grace).bind(cfg).execute(pool).await.map_err(conflict_map)?;
            r.last_insert_id()
        }
        _ => return Err(DbError::Validation("unknown resource".into())),
    };
    Ok(serde_json::json!({"id": id, "tenant_id": tenant_id, "name": name}))
}

fn conflict_map(e: sqlx::Error) -> DbError {
    if let sqlx::Error::Database(db) = &e {
        if db.code().as_deref() == Some("23000") {
            return DbError::Conflict("duplicate or bad reference".into());
        }
    }
    DbError::Sqlx(e)
}

// ---------- geofences ----------

#[derive(Debug, Clone)]
pub struct GeofenceRow {
    pub id: u64,
    pub branch_id: Option<u64>,
    pub name: String,
    pub kind: String,
    pub center_lat: Option<f64>,
    pub center_lon: Option<f64>,
    pub radius_m: Option<i32>,
    pub polygon: Option<String>,
    pub is_active: bool,
}

pub async fn geofence_list(pool: &MySqlPool, tenant_id: u64) -> DbResult<Vec<GeofenceRow>> {
    let rows = sqlx::query(
        "SELECT id, branch_id, name, kind, CAST(center_lat AS DOUBLE) AS clat, CAST(center_lon AS DOUBLE) AS clon,
                radius_m, CAST(polygon AS CHAR) AS poly, is_active
         FROM geofences WHERE tenant_id = ? AND is_active = 1 ORDER BY id")
        .bind(tenant_id).fetch_all(pool).await?;
    let mut out = Vec::new();
    for r in rows {
        out.push(GeofenceRow {
            id: r.try_get("id")?,
            branch_id: r.try_get("branch_id")?,
            name: r.try_get("name")?,
            kind: r.try_get("kind")?,
            center_lat: r.try_get("clat")?,
            center_lon: r.try_get("clon")?,
            radius_m: r.try_get("radius_m")?,
            polygon: r.try_get("poly")?,
            is_active: r.try_get::<i8, _>("is_active")? != 0,
        });
    }
    Ok(out)
}

/// Explicit per-entity columns (no generic stringly-typed writes).
#[allow(clippy::too_many_arguments)]
pub async fn geofence_create(
    pool: &MySqlPool,
    tenant_id: u64,
    branch_id: Option<u64>,
    name: &str,
    kind: &str,
    lat: Option<f64>,
    lon: Option<f64>,
    radius_m: Option<i32>,
    polygon: Option<&Value>,
) -> DbResult<u64> {
    if name.trim().is_empty() {
        return Err(DbError::Validation("name required".into()));
    }
    match kind {
        "circle" => {
            let (la, lo, ra) = (lat, lon, radius_m);
            if la.is_none() || lo.is_none() || ra.is_none() {
                return Err(DbError::Validation(
                    "circle needs center_lat/center_lon/radius_m".into(),
                ));
            }
            let (la, lo) = (la.unwrap(), lo.unwrap());
            if !(-90.0..=90.0).contains(&la) || !(-180.0..=180.0).contains(&lo) {
                return Err(DbError::Validation("coordinates out of range".into()));
            }
            if !(10..=50_000).contains(&ra.unwrap()) {
                return Err(DbError::Validation(
                    "radius_m out of range 10..50000".into(),
                ));
            }
        }
        "polygon" => {
            let pts = polygon
                .and_then(|p| p.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            if pts < 3 {
                return Err(DbError::Validation("polygon needs >=3 points".into()));
            }
        }
        _ => return Err(DbError::Validation("kind must be circle|polygon".into())),
    }
    let poly = polygon.map(|p| p.to_string());
    let r = sqlx::query(
        "INSERT INTO geofences (tenant_id, branch_id, name, kind, center_lat, center_lon, radius_m, polygon)
         VALUES (?,?,?,?,?,?,?,?)")
        .bind(tenant_id).bind(branch_id).bind(name).bind(kind)
        .bind(lat).bind(lon).bind(radius_m).bind(poly)
        .execute(pool).await.map_err(conflict_map)?;
    Ok(r.last_insert_id())
}

/// Geofences relevant to an employee: via department -> branch; plus
/// branch-less (company-wide) geofences. Empty vec = no assignment.
pub async fn geofences_for_employee(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
) -> DbResult<Vec<GeofenceRow>> {
    let rows = sqlx::query(
        "SELECT g.id, g.branch_id, g.name, g.kind, CAST(g.center_lat AS DOUBLE) AS clat,
                CAST(g.center_lon AS DOUBLE) AS clon, g.radius_m, CAST(g.polygon AS CHAR) AS poly, g.is_active
         FROM geofences g
         LEFT JOIN employees e ON e.tenant_id = g.tenant_id
         LEFT JOIN departments d ON d.id = e.department_id AND d.tenant_id = g.tenant_id
         WHERE g.tenant_id = ? AND g.is_active = 1 AND e.id = ?
           AND (g.branch_id IS NULL OR g.branch_id = d.branch_id)")
        .bind(tenant_id).bind(employee_id).fetch_all(pool).await?;
    rows_to_fences(rows)
}

/// Transaction-scoped variant used inside the check-in transaction (row locks
/// held by the caller stay valid; no separate connection checkout).
pub async fn geofences_for_employee_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    tenant_id: u64,
    employee_id: u64,
) -> DbResult<Vec<GeofenceRow>> {
    let rows = sqlx::query(
        "SELECT g.id, g.branch_id, g.name, g.kind, CAST(g.center_lat AS DOUBLE) AS clat,
                CAST(g.center_lon AS DOUBLE) AS clon, g.radius_m, CAST(g.polygon AS CHAR) AS poly, g.is_active
         FROM geofences g
         LEFT JOIN employees e ON e.tenant_id = g.tenant_id
         LEFT JOIN departments d ON d.id = e.department_id AND d.tenant_id = g.tenant_id
         WHERE g.tenant_id = ? AND g.is_active = 1 AND e.id = ?
           AND (g.branch_id IS NULL OR g.branch_id = d.branch_id)")
        .bind(tenant_id).bind(employee_id).fetch_all(&mut **tx).await?;
    rows_to_fences(rows)
}

fn rows_to_fences(rows: Vec<sqlx::mysql::MySqlRow>) -> DbResult<Vec<GeofenceRow>> {
    let mut out = Vec::new();
    for r in rows {
        out.push(GeofenceRow {
            id: r.try_get("id")?,
            branch_id: r.try_get("branch_id")?,
            name: r.try_get("name")?,
            kind: r.try_get("kind")?,
            center_lat: r.try_get("clat")?,
            center_lon: r.try_get("clon")?,
            radius_m: r.try_get("radius_m")?,
            polygon: r.try_get("poly")?,
            is_active: r.try_get::<i8, _>("is_active")? != 0,
        });
    }
    Ok(out)
}

pub async fn subscription_of(pool: &MySqlPool, tenant_id: u64) -> DbResult<serde_json::Value> {
    let r = sqlx::query(
        "SELECT tenant_id, plan, seats, status, current_period_end FROM subscriptions WHERE tenant_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1")
        .bind(tenant_id).fetch_optional(pool).await?;
    match r {
        Some(row) => Ok(serde_json::json!({
            "tenant_id": row.try_get::<u64, _>("tenant_id")?,
            "plan": row.try_get::<String, _>("plan")?,
            "seats": row.try_get::<i32, _>("seats")?,
            "status": row.try_get::<String, _>("status")?,
            "current_period_end": row.try_get::<Option<chrono::NaiveDate>, _>("current_period_end")?.map(|d| d.to_string()),
            "billing": "external provider (not integrated - BLOCKED_EXTERNAL)",
        })),
        None => Err(DbError::NotFound),
    }
}

pub async fn tenant_accuracy_threshold(pool: &MySqlPool, tenant_id: u64) -> DbResult<i32> {
    let r: Option<(i32,)> =
        sqlx::query_as("SELECT gps_accuracy_threshold_m FROM tenant_settings WHERE tenant_id = ?")
            .bind(tenant_id)
            .fetch_optional(pool)
            .await?;
    Ok(r.map(|(v,)| v).unwrap_or(50))
}

/// Identity-change requests (Phase D): employees may REQUEST, never apply.
/// Only HR approves, and approval writes old+new values to the audit trail.
/// Allowed fields are allow-listed — role, tenant, status can never change here.
pub async fn identity_request_create(
    pool: &MySqlPool,
    tenant_id: u64,
    requested_by: u64,
    employee_id: u64,
    field: &str,
    new_value: &str,
) -> DbResult<u64> {
    if !["official_name", "department_id"].contains(&field) {
        return Err(DbError::Validation(
            "field not changeable via request".into(),
        ));
    }
    if new_value.trim().is_empty() || new_value.len() > 255 {
        return Err(DbError::Validation("invalid new value".into()));
    }
    if field == "department_id" {
        let did: Option<u64> = new_value.parse().ok();
        let ok: Option<(u64,)> = match did {
            Some(d) => {
                sqlx::query_as("SELECT id FROM departments WHERE id = ? AND tenant_id = ?")
                    .bind(d)
                    .bind(tenant_id)
                    .fetch_optional(pool)
                    .await?
            }
            None => None,
        };
        if ok.is_none() {
            return Err(DbError::Validation("department not found".into()));
        }
    }
    let emp: Option<(String, Option<String>, Option<u64>)> = sqlx::query_as(
        "SELECT official_name, registered_phone, department_id FROM employees WHERE id = ? AND tenant_id = ?")
        .bind(employee_id).bind(tenant_id).fetch_optional(pool).await?;
    let (name, _phone, dept) = emp.ok_or(DbError::NotFound)?;
    let old: String = match field {
        "official_name" => name,
        _ => dept.map(|d| d.to_string()).unwrap_or_default(),
    };
    if old == new_value {
        return Err(DbError::Validation("no change".into()));
    }
    let r = sqlx::query(
        "INSERT INTO identity_change_requests (tenant_id, employee_id, field_name, old_value, new_value, status)
         VALUES (?,?,?,?,?, 'pending')")
        .bind(tenant_id).bind(employee_id).bind(field).bind(old).bind(new_value)
        .execute(pool).await?;
    let _ = requested_by;
    Ok(r.last_insert_id())
}

pub async fn identity_request_review(
    pool: &MySqlPool,
    tenant_id: u64,
    decided_by: u64,
    id: u64,
    approve: bool,
) -> DbResult<String> {
    let mut tx = pool.begin().await?;
    let r = sqlx::query(
        "SELECT id, employee_id, field_name, old_value, new_value, status FROM identity_change_requests
         WHERE id = ? AND tenant_id = ? FOR UPDATE")
        .bind(id).bind(tenant_id).fetch_optional(&mut *tx).await?
        .ok_or(DbError::NotFound)?;
    if r.try_get::<String, _>("status")? != "pending" {
        return Err(DbError::Validation("request already decided".into()));
    }
    let decision = if approve { "approved" } else { "rejected" };
    sqlx::query("UPDATE identity_change_requests SET status = ? WHERE id = ?")
        .bind(decision)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let emp: u64 = r.try_get("employee_id")?;
    let field: String = r.try_get("field_name")?;
    let new_value: String = r.try_get("new_value")?;
    let old_value: Option<String> = r.try_get("old_value")?;
    if approve {
        match field.as_str() {
            "official_name" => {
                sqlx::query(
                    "UPDATE employees SET official_name = ? WHERE id = ? AND tenant_id = ?",
                )
                .bind(&new_value)
                .bind(emp)
                .bind(tenant_id)
                .execute(&mut *tx)
                .await?;
            }
            "department_id" => {
                let did: u64 = new_value
                    .parse()
                    .map_err(|_| DbError::Validation("bad department".into()))?;
                sqlx::query(
                    "UPDATE employees SET department_id = ? WHERE id = ? AND tenant_id = ?",
                )
                .bind(did)
                .bind(emp)
                .bind(tenant_id)
                .execute(&mut *tx)
                .await?;
            }
            _ => return Err(DbError::Validation("field not changeable".into())),
        }
    }
    tx.commit().await?;
    let _ = crate::audit::append(
        pool,
        tenant_id,
        decided_by,
        &format!("identity.{decision}"),
        "identity",
        &emp.to_string(),
        serde_json::json!({"field": field, "old": old_value, "new": new_value}),
        None,
    )
    .await;
    Ok(decision.into())
}

pub async fn identity_requests_pending(
    pool: &MySqlPool,
    tenant_id: u64,
    limit: i64,
) -> DbResult<Vec<serde_json::Value>> {
    let rows = sqlx::query(
        "SELECT id, employee_id, field_name, old_value, new_value, status, created_at FROM identity_change_requests
         WHERE tenant_id = ? AND status = 'pending' ORDER BY id DESC LIMIT ?")
        .bind(tenant_id).bind(limit).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.try_get::<u64, _>("id").unwrap_or(0),
                "employee_id": r.try_get::<u64, _>("employee_id").unwrap_or(0),
                "field_name": r.try_get::<String, _>("field_name").unwrap_or_default(),
                "old_value": r.try_get::<Option<String>, _>("old_value").unwrap_or(None),
                "new_value": r.try_get::<String, _>("new_value").unwrap_or_default(),
                "status": r.try_get::<String, _>("status").unwrap_or_default(),
            })
        })
        .collect())
}

// ---------- shift assignments ----------

/// Assigns a shift to an employee for a work date. Both sides must belong to
/// the tenant; the UNIQUE(tenant,employee,work_date) key blocks double
/// booking (returns Conflict).
pub async fn shift_assign(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
    shift_id: u64,
    work_date: chrono::NaiveDate,
) -> DbResult<u64> {
    let emp: Option<(u64,)> =
        sqlx::query_as("SELECT id FROM employees WHERE id = ? AND tenant_id = ?")
            .bind(employee_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await?;
    if emp.is_none() {
        return Err(DbError::Validation("employee not found".into()));
    }
    let sh: Option<(u64,)> = sqlx::query_as("SELECT id FROM shifts WHERE id = ? AND tenant_id = ?")
        .bind(shift_id)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await?;
    if sh.is_none() {
        return Err(DbError::Validation("shift not found".into()));
    }
    let r = sqlx::query(
        "INSERT INTO employee_shifts (tenant_id, employee_id, shift_id, work_date) VALUES (?,?,?,?)")
        .bind(tenant_id).bind(employee_id).bind(shift_id).bind(work_date)
        .execute(pool).await.map_err(|e| {
            if let sqlx::Error::Database(db) = &e {
                if db.code().as_deref() == Some("23000") {
                    return DbError::Conflict("employee already has a shift that date".into());
                }
            }
            DbError::Sqlx(e)
        })?;
    Ok(r.last_insert_id())
}

pub async fn shifts_for_employee(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
    limit: i64,
) -> DbResult<Vec<serde_json::Value>> {
    let rows = sqlx::query(
        "SELECT es.work_date, s.id AS shift_id, s.name, s.start_min, s.end_min, s.overnight
         FROM employee_shifts es JOIN shifts s ON s.id = es.shift_id
         WHERE es.tenant_id = ? AND es.employee_id = ? ORDER BY es.work_date DESC LIMIT ?",
    )
    .bind(tenant_id)
    .bind(employee_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(|r| serde_json::json!({
        "work_date": r.try_get::<chrono::NaiveDate, _>("work_date").map(|d| d.to_string()).unwrap_or_default(),
        "shift_id": r.try_get::<u64, _>("shift_id").unwrap_or(0),
        "name": r.try_get::<String, _>("name").unwrap_or_default(),
        "start_min": r.try_get::<i32, _>("start_min").unwrap_or(0),
        "end_min": r.try_get::<i32, _>("end_min").unwrap_or(0),
        "overnight": r.try_get::<i8, _>("overnight").unwrap_or(0) != 0,
    })).collect())
}

/// Bulk assignment in ONE transaction (all-or-nothing): validates every row
/// first, then inserts. Any conflict aborts the whole batch — no partial
/// rosters. Returns the number of rows inserted.
pub async fn shift_assign_bulk(
    pool: &MySqlPool,
    tenant_id: u64,
    items: &[(u64, u64, chrono::NaiveDate)],
) -> DbResult<usize> {
    if items.is_empty() {
        return Err(DbError::Validation("empty batch".into()));
    }
    if items.len() > 500 {
        return Err(DbError::Validation("batch too large (max 500)".into()));
    }
    let mut tx = pool.begin().await?;
    for (employee_id, shift_id, day) in items {
        let emp: Option<(u64,)> =
            sqlx::query_as("SELECT id FROM employees WHERE id = ? AND tenant_id = ?")
                .bind(employee_id)
                .bind(tenant_id)
                .fetch_optional(&mut *tx)
                .await?;
        if emp.is_none() {
            return Err(DbError::Validation(format!(
                "employee {employee_id} not found"
            )));
        }
        let sh: Option<(u64,)> =
            sqlx::query_as("SELECT id FROM shifts WHERE id = ? AND tenant_id = ?")
                .bind(shift_id)
                .bind(tenant_id)
                .fetch_optional(&mut *tx)
                .await?;
        if sh.is_none() {
            return Err(DbError::Validation(format!("shift {shift_id} not found")));
        }
        sqlx::query("INSERT INTO employee_shifts (tenant_id, employee_id, shift_id, work_date) VALUES (?,?,?,?)")
            .bind(tenant_id).bind(employee_id).bind(shift_id).bind(day)
            .execute(&mut *tx).await.map_err(|e| {
                if let sqlx::Error::Database(db) = &e {
                    if db.code().as_deref() == Some("23000") {
                        return DbError::Conflict(format!("employee {employee_id} already booked on {day}"));
                    }
                }
                DbError::Sqlx(e)
            })?;
    }
    tx.commit().await?;
    Ok(items.len())
}
