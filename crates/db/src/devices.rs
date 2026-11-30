//! Device binding repository: enrollment, challenge proof-of-possession,
//! revocation. Sharing policy enforced in SQL (no in-memory state).

use serde_json::Value;
use sqlx::{MySqlPool, Row};

use crate::{DbError, DbResult};

pub async fn enroll(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
    device_id: &str,
    public_key: &str,
) -> DbResult<u64> {
    if device_id.trim().is_empty() || public_key.trim().is_empty() {
        return Err(DbError::Validation(
            "device_id and public_key required".into(),
        ));
    }
    if public_key.len() > 4096 {
        return Err(DbError::Validation("public_key too large".into()));
    }
    // Employee must exist, be active, and belong to the tenant.
    let emp: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM employees WHERE id = ? AND tenant_id = ? AND status = 'active'",
    )
    .bind(employee_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    if emp.is_none() {
        return Err(DbError::Validation("employee not found or inactive".into()));
    }
    // Default policy: a non-revoked device_id cannot be shared across accounts.
    let shared: Option<(u64,)> = sqlx::query_as(
        "SELECT employee_id FROM employee_devices WHERE tenant_id = ? AND device_id = ? AND revoked = 0 AND employee_id <> ? LIMIT 1")
        .bind(tenant_id).bind(device_id).bind(employee_id).fetch_optional(pool).await?;
    if shared.is_some() {
        return Err(DbError::Conflict(
            "device already bound to another account in tenant".into(),
        ));
    }
    let r = sqlx::query(
        "INSERT INTO employee_devices (tenant_id, employee_id, device_id, public_key) VALUES (?,?,?,?)
         ON DUPLICATE KEY UPDATE public_key = VALUES(public_key), revoked = 0")
        .bind(tenant_id).bind(employee_id).bind(device_id).bind(public_key)
        .execute(pool).await?;
    let row_id = if r.last_insert_id() != 0 {
        r.last_insert_id()
    } else {
        let (id,): (u64,) = sqlx::query_as(
            "SELECT id FROM employee_devices WHERE tenant_id = ? AND device_id = ? AND employee_id = ?")
            .bind(tenant_id).bind(device_id).bind(employee_id).fetch_one(pool).await?;
        id
    };
    sqlx::query(
        "INSERT INTO device_public_keys (tenant_id, device_row_id, alg, public_key) VALUES (?,?, 'P256-ECDSA', ?)")
        .bind(tenant_id).bind(row_id).bind(public_key).execute(pool).await?;
    Ok(row_id)
}

pub async fn change_requests_pending(
    pool: &MySqlPool,
    tenant_id: u64,
    limit: i64,
) -> DbResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, employee_id, old_device_id, new_device_id, status, created_at FROM device_change_requests
         WHERE tenant_id = ? AND status = 'pending' ORDER BY id DESC LIMIT ?")
        .bind(tenant_id).bind(limit).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.try_get::<u64, _>("id").unwrap_or(0),
                "employee_id": r.try_get::<u64, _>("employee_id").unwrap_or(0),
                "old_device_id": r.try_get::<Option<String>, _>("old_device_id").unwrap_or(None),
                "new_device_id": r.try_get::<String, _>("new_device_id").unwrap_or_default(),
                "status": r.try_get::<String, _>("status").unwrap_or_default(),
            })
        })
        .collect())
}

pub async fn list(pool: &MySqlPool, tenant_id: u64, limit: i64) -> DbResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT d.employee_id, d.device_id, d.public_key, d.revoked, d.created_at, e.employee_code
         FROM employee_devices d LEFT JOIN employees e ON e.id = d.employee_id
         WHERE d.tenant_id = ? ORDER BY d.id DESC LIMIT ?",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(|r| serde_json::json!({
        "employee_id": r.try_get::<u64, _>("employee_id").unwrap_or(0),
        "employee_code": r.try_get::<Option<String>, _>("employee_code").unwrap_or(None),
        "device_id": r.try_get::<String, _>("device_id").unwrap_or_default(),
        "revoked": r.try_get::<i8, _>("revoked").unwrap_or(0) != 0,
        "created_at": r.try_get::<chrono::NaiveDateTime, _>("created_at").map(|t| t.to_string()).unwrap_or_default(),
    })).collect())
}

pub async fn get_pubkey(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
    device_id: &str,
) -> DbResult<String> {
    let r: Option<(String,)> = sqlx::query_as(
        "SELECT public_key FROM employee_devices WHERE tenant_id = ? AND employee_id = ? AND device_id = ? AND revoked = 0")
        .bind(tenant_id).bind(employee_id).bind(device_id).fetch_optional(pool).await?;
    r.map(|(k,)| k)
        .ok_or(DbError::Validation("device not enrolled or revoked".into()))
}

pub async fn revoke(pool: &MySqlPool, tenant_id: u64, device_row_id: u64) -> DbResult<()> {
    let n = sqlx::query("UPDATE employee_devices SET revoked = 1 WHERE id = ? AND tenant_id = ?")
        .bind(device_row_id)
        .bind(tenant_id)
        .execute(pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

pub async fn record_attestation(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
    device_id: &str,
    verdict: &str,
    raw_json: &Value,
) -> DbResult<()> {
    if !["pass", "warning", "fail"].contains(&verdict) {
        return Err(DbError::Validation("bad verdict".into()));
    }
    sqlx::query(
        "INSERT INTO device_attestations (tenant_id, employee_id, device_id, verdict, raw_json) VALUES (?,?,?,?,?)")
        .bind(tenant_id).bind(employee_id).bind(device_id).bind(verdict)
        .bind(raw_json.to_string()).execute(pool).await?;
    Ok(())
}

/// Opens a device-change request. The NEW device must already be enrolled
/// (its key is registered first); approval revokes the OLD binding.
/// `old_device_id` may be empty for a first-time device.
pub async fn change_request(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
    old_device_id: Option<&str>,
    new_device_id: &str,
) -> DbResult<u64> {
    if new_device_id.trim().is_empty() {
        return Err(DbError::Validation("new_device_id required".into()));
    }
    // New device must belong to this employee (enrolled, not revoked).
    let new_ok: Option<(u64,)> = sqlx::query_as(
        "SELECT id FROM employee_devices WHERE tenant_id = ? AND employee_id = ? AND device_id = ? AND revoked = 0")
        .bind(tenant_id).bind(employee_id).bind(new_device_id).fetch_optional(pool).await?;
    if new_ok.is_none() {
        return Err(DbError::Validation(
            "new device must be enrolled first".into(),
        ));
    }
    if let Some(old) = old_device_id.filter(|s| !s.trim().is_empty()) {
        if old == new_device_id {
            return Err(DbError::Validation(
                "old and new device are identical".into(),
            ));
        }
        let old_ok: Option<(u64,)> = sqlx::query_as(
            "SELECT id FROM employee_devices WHERE tenant_id = ? AND employee_id = ? AND device_id = ? AND revoked = 0")
            .bind(tenant_id).bind(employee_id).bind(old).fetch_optional(pool).await?;
        if old_ok.is_none() {
            return Err(DbError::Validation(
                "old device is not your active binding".into(),
            ));
        }
    }
    let r = sqlx::query(
        "INSERT INTO device_change_requests (tenant_id, employee_id, old_device_id, new_device_id, status)
         VALUES (?,?,?,?, 'pending')")
        .bind(tenant_id).bind(employee_id).bind(old_device_id).bind(new_device_id)
        .execute(pool).await?;
    Ok(r.last_insert_id())
}

/// HR decision on a change request. Approving revokes the OLD binding in the
/// same transaction (the new binding is already active).
pub async fn change_review(
    pool: &MySqlPool,
    tenant_id: u64,
    actor_id: u64,
    id: u64,
    approve: bool,
) -> DbResult<String> {
    let mut tx = pool.begin().await?;
    let r = sqlx::query(
        "SELECT id, employee_id, old_device_id, new_device_id, status FROM device_change_requests
         WHERE id = ? AND tenant_id = ? FOR UPDATE",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(DbError::NotFound)?;
    if r.try_get::<String, _>("status")? != "pending" {
        return Err(DbError::Validation("request already decided".into()));
    }
    let decision = if approve { "approved" } else { "rejected" };
    sqlx::query("UPDATE device_change_requests SET status = ? WHERE id = ?")
        .bind(decision)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if approve {
        if let Some(old) = r.try_get::<Option<String>, _>("old_device_id")? {
            sqlx::query("UPDATE employee_devices SET revoked = 1 WHERE tenant_id = ? AND employee_id = ? AND device_id = ?")
                .bind(tenant_id).bind(r.try_get::<u64, _>("employee_id")?).bind(old)
                .execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    let _ = crate::audit::append(
        pool,
        tenant_id,
        actor_id,
        &format!("device_change.{decision}"),
        "device_change",
        &id.to_string(),
        serde_json::json!({}),
        None,
    )
    .await;
    Ok(decision.into())
}
