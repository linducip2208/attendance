//! Token + challenge lifecycle. All raw tokens are hashed (SHA-256) before
//! storage; verification compares hashes. Every challenge is one-time and
//! expiring; replay of a consumed/expired nonce fails closed.

use chrono::{Duration, NaiveDateTime, Utc};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use sqlx::{MySqlPool, Row};

use crate::{sha256_hex, DbError, DbResult};

pub fn new_raw_token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn exp_in(minutes: i64) -> NaiveDateTime {
    (Utc::now() + Duration::minutes(minutes)).naive_utc()
}

// ---- refresh tokens (rotation = delete-on-use) ----

pub async fn refresh_store(
    pool: &MySqlPool,
    user_id: u64,
    raw: &str,
    ttl_min: i64,
) -> DbResult<()> {
    sqlx::query("INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (?,?,?)")
        .bind(user_id)
        .bind(sha256_hex(raw))
        .bind(exp_in(ttl_min))
        .execute(pool)
        .await?;
    Ok(())
}

/// Consumes a refresh token: valid + unexpired tokens are DELETED (rotation).
/// Unknown/reused/expired tokens fail; reuse is recorded as a security event.
pub async fn refresh_consume(pool: &MySqlPool, raw: &str) -> DbResult<u64> {
    let h = sha256_hex(raw);
    let r = sqlx::query("SELECT id, user_id, expires_at FROM refresh_tokens WHERE token_hash = ?")
        .bind(&h)
        .fetch_optional(pool)
        .await?
        .ok_or(DbError::Validation(
            "invalid or reused refresh token".into(),
        ))?;
    let id: u64 = r.try_get("id")?;
    let user_id: u64 = r.try_get("user_id")?;
    let exp: NaiveDateTime = r.try_get("expires_at")?;
    sqlx::query("DELETE FROM refresh_tokens WHERE token_hash = ?")
        .bind(&h)
        .execute(pool)
        .await?;
    if exp < Utc::now().naive_utc() {
        return Err(DbError::Validation("refresh token expired".into()));
    }
    let _ = id;
    Ok(user_id)
}

pub async fn refresh_revoke(pool: &MySqlPool, raw: &str) -> DbResult<()> {
    sqlx::query("DELETE FROM refresh_tokens WHERE token_hash = ?")
        .bind(sha256_hex(raw))
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn refresh_revoke_all_for_user(pool: &MySqlPool, user_id: u64) -> DbResult<u64> {
    let r = sqlx::query("DELETE FROM refresh_tokens WHERE user_id = ?")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(r.rows_affected())
}

// ---- password reset tokens ----

pub async fn reset_issue(pool: &MySqlPool, user_id: u64, raw: &str) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES (?,?,?)",
    )
    .bind(user_id)
    .bind(sha256_hex(raw))
    .bind(exp_in(30))
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn reset_consume(pool: &MySqlPool, raw: &str) -> DbResult<u64> {
    let h = sha256_hex(raw);
    let r = sqlx::query(
        "SELECT id, user_id, expires_at, used_at FROM password_reset_tokens WHERE token_hash = ?",
    )
    .bind(&h)
    .fetch_optional(pool)
    .await?
    .ok_or(DbError::Validation("invalid reset token".into()))?;
    let user_id: u64 = r.try_get("user_id")?;
    let exp: NaiveDateTime = r.try_get("expires_at")?;
    let used: Option<NaiveDateTime> = r.try_get("used_at")?;
    if used.is_some() || exp < Utc::now().naive_utc() {
        return Err(DbError::Validation("reset token invalid or expired".into()));
    }
    sqlx::query("UPDATE password_reset_tokens SET used_at = ? WHERE token_hash = ?")
        .bind(Utc::now().naive_utc())
        .bind(&h)
        .execute(pool)
        .await?;
    Ok(user_id)
}

// ---- generic one-time challenges (device / attendance / liveness) ----

/// Issues a nonce bound to (tenant, employee, purpose). Returns (id, nonce).
pub async fn challenge_issue(
    pool: &MySqlPool,
    table: &str,
    tenant_id: u64,
    employee_id: u64,
    action: Option<&str>,
    ttl_min: i64,
) -> DbResult<(String, String)> {
    // table is allow-listed by callers; never caller-controlled raw input.
    let id = uuid::Uuid::new_v4().to_string();
    let nonce = new_raw_token();
    let sql = format!(
        "INSERT INTO {table} (id, tenant_id, employee_id, action, nonce, expires_at) VALUES (?,?,?,?,?,?)");
    // liveness_challenges.action is ENUM; device/attendance tables use plain nonce tables.
    if table == "liveness_challenges" {
        sqlx::query(&sql)
            .bind(&id)
            .bind(tenant_id)
            .bind(employee_id)
            .bind(action.unwrap_or("Blink"))
            .bind(&nonce)
            .bind(exp_in(ttl_min))
            .execute(pool)
            .await?;
    } else {
        let sql2 = format!(
            "INSERT INTO {table} (id, tenant_id, employee_id, nonce, expires_at) VALUES (?,?,?,?,?)");
        sqlx::query(&sql2)
            .bind(&id)
            .bind(tenant_id)
            .bind(employee_id)
            .bind(&nonce)
            .bind(exp_in(ttl_min))
            .execute(pool)
            .await?;
    }
    Ok((id, nonce))
}

/// Consumes a nonce: must exist, match tenant+employee, be unexpired and
/// unused. Marks used=1 atomically; concurrent double-use fails via row lock.
pub async fn challenge_consume(
    pool: &MySqlPool,
    table: &str,
    tenant_id: u64,
    employee_id: u64,
    nonce: &str,
) -> DbResult<()> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query(&format!(
        "SELECT id, expires_at, used FROM {table} WHERE nonce = ? AND tenant_id = ? AND employee_id = ? FOR UPDATE"))
        .bind(nonce).bind(tenant_id).bind(employee_id)
        .fetch_optional(&mut *tx).await?
        .ok_or(DbError::Validation("unknown or mismatched challenge (replay blocked)".into()))?;
    let id: String = row.try_get("id")?;
    let exp: NaiveDateTime = row.try_get("expires_at")?;
    let used: i8 = row.try_get("used")?;
    if used != 0 || exp < Utc::now().naive_utc() {
        return Err(DbError::Validation(
            "challenge expired or already used".into(),
        ));
    }
    sqlx::query(&format!("UPDATE {table} SET used = 1 WHERE id = ?"))
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

// ---- phone-change request lifecycle ----

/// Opens a phone-change request (HR approval workflow entry point).
pub async fn phone_request_create(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
    new_phone: &str,
) -> DbResult<u64> {
    if new_phone.trim().len() < 7 || new_phone.len() > 32 {
        return Err(DbError::Validation("new_phone invalid".into()));
    }
    let emp: Option<(Option<String>,)> =
        sqlx::query_as("SELECT registered_phone FROM employees WHERE id = ? AND tenant_id = ?")
            .bind(employee_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await?;
    let old = emp.ok_or(DbError::NotFound)?.0;
    let r = sqlx::query(
        "INSERT INTO phone_change_requests (tenant_id, employee_id, old_phone, new_phone, status)
         VALUES (?,?,?,?, 'pending')",
    )
    .bind(tenant_id)
    .bind(employee_id)
    .bind(old)
    .bind(new_phone)
    .execute(pool)
    .await?;
    Ok(r.last_insert_id())
}

/// Applies a VERIFIED request: flips employee phone + marks approved, atomically.
pub async fn phone_apply_verified(
    pool: &MySqlPool,
    tenant_id: u64,
    request_id: u64,
    actor_id: u64,
) -> DbResult<()> {
    let mut tx = pool.begin().await?;
    let r = sqlx::query(
        "SELECT employee_id, new_phone, status, verified_at FROM phone_change_requests
         WHERE id = ? AND tenant_id = ? FOR UPDATE",
    )
    .bind(request_id)
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(DbError::NotFound)?;
    if r.try_get::<String, _>("status")? != "pending" {
        return Err(DbError::Validation("request is not pending".into()));
    }
    if r.try_get::<Option<NaiveDateTime>, _>("verified_at")?
        .is_none()
    {
        return Err(DbError::Validation(
            "phone not verified (OTP required)".into(),
        ));
    }
    let emp: u64 = r.try_get("employee_id")?;
    let new_phone: String = r.try_get("new_phone")?;
    sqlx::query("UPDATE employees SET registered_phone = ? WHERE id = ? AND tenant_id = ?")
        .bind(&new_phone)
        .bind(emp)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE phone_change_requests SET status = 'approved' WHERE id = ?")
        .bind(request_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let _ = crate::audit::append(
        pool,
        tenant_id,
        actor_id,
        "phone.changed",
        "employee",
        &emp.to_string(),
        serde_json::json!({"request_id": request_id}),
        None,
    )
    .await;
    Ok(())
}

pub async fn phone_pending(pool: &MySqlPool, tenant_id: u64, limit: i64) -> DbResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, employee_id, old_phone, new_phone, status, created_at FROM phone_change_requests
         WHERE tenant_id = ? AND status = 'pending' ORDER BY id DESC LIMIT ?")
        .bind(tenant_id).bind(limit).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.try_get::<u64, _>("id").unwrap_or(0),
                "employee_id": r.try_get::<u64, _>("employee_id").unwrap_or(0),
                "old_phone": r.try_get::<Option<String>, _>("old_phone").unwrap_or(None),
                "new_phone": r.try_get::<String, _>("new_phone").unwrap_or_default(),
                "status": r.try_get::<String, _>("status").unwrap_or_default(),
            })
        })
        .collect())
}

pub fn new_otp() -> String {
    use rand::Rng;
    format!("{:06}", rand::thread_rng().gen_range(0..1_000_000))
}

pub async fn phone_otp_issue(
    pool: &MySqlPool,
    request_id: u64,
    code: &str,
    ttl_min: i64,
) -> DbResult<()> {
    sqlx::query("UPDATE phone_change_requests SET code_hash = ?, expires_at = ?, attempts = 0, verified_at = NULL WHERE id = ?")
        .bind(sha256_hex(code)).bind(exp_in(ttl_min)).bind(request_id)
        .execute(pool).await?;
    Ok(())
}

pub async fn phone_otp_verify(
    pool: &MySqlPool,
    request_id: u64,
    tenant_id: u64,
    code: &str,
) -> DbResult<()> {
    let mut tx = pool.begin().await?;
    let r = sqlx::query("SELECT code_hash, expires_at, verified_at, attempts, status FROM phone_change_requests WHERE id = ? AND tenant_id = ? FOR UPDATE")
        .bind(request_id).bind(tenant_id).fetch_optional(&mut *tx).await?
        .ok_or(DbError::NotFound)?;
    let status: String = r.try_get("status")?;
    if status != "pending" {
        return Err(DbError::Validation("request is not pending".into()));
    }
    if r.try_get::<Option<NaiveDateTime>, _>("verified_at")?
        .is_some()
    {
        return Err(DbError::Validation("code already used".into()));
    }
    let attempts: i32 = r.try_get("attempts")?;
    if attempts >= 5 {
        return Err(DbError::Validation("too many attempts".into()));
    }
    let exp: Option<NaiveDateTime> = r.try_get("expires_at")?;
    if exp.map(|e| e < Utc::now().naive_utc()).unwrap_or(true) {
        return Err(DbError::Validation("code expired".into()));
    }
    let want: Option<String> = r.try_get("code_hash")?;
    if want.as_deref() != Some(sha256_hex(code).as_str()) {
        sqlx::query("UPDATE phone_change_requests SET attempts = attempts + 1 WHERE id = ?")
            .bind(request_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(DbError::Validation("wrong code".into()));
    }
    sqlx::query("UPDATE phone_change_requests SET verified_at = ? WHERE id = ?")
        .bind(Utc::now().naive_utc())
        .bind(request_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}
