//! Notifications: stored per tenant/user; delivery providers (email/SMS/
//! push) are BLOCKED_EXTERNAL — rows record what the system decided to send,
//! and `sent_at` stays NULL until a provider confirms delivery. Never claim
//! delivery without provider confirmation.

use serde_json::Value;
use sqlx::{MySqlPool, Row};

use crate::{DbError, DbResult};

pub async fn list(
    pool: &MySqlPool,
    tenant_id: u64,
    user_id: u64,
    limit: i64,
) -> DbResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, title, body, read_at, created_at FROM notifications
         WHERE tenant_id = ? AND user_id = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(tenant_id)
    .bind(user_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(|r| serde_json::json!({
        "id": r.try_get::<u64, _>("id").unwrap_or(0),
        "title": r.try_get::<String, _>("title").unwrap_or_default(),
        "body": r.try_get::<Option<String>, _>("body").unwrap_or(None),
        "read_at": r.try_get::<Option<chrono::NaiveDateTime>, _>("read_at").ok().flatten().map(|t| t.to_string()),
        "created_at": r.try_get::<chrono::NaiveDateTime, _>("created_at").map(|t| t.to_string()).unwrap_or_default(),
    })).collect())
}

pub async fn create(
    pool: &MySqlPool,
    tenant_id: u64,
    user_id: u64,
    title: &str,
    body: Option<&str>,
) -> DbResult<u64> {
    if title.trim().is_empty() || title.len() > 255 {
        return Err(DbError::Validation("title required (<=255)".into()));
    }
    // Target must exist in the tenant (no cross-tenant notification injection).
    let u: Option<(u64,)> = sqlx::query_as("SELECT id FROM users WHERE id = ? AND tenant_id = ?")
        .bind(user_id)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await?;
    if u.is_none() {
        return Err(DbError::Validation("target user not in tenant".into()));
    }
    let r =
        sqlx::query("INSERT INTO notifications (tenant_id, user_id, title, body) VALUES (?,?,?,?)")
            .bind(tenant_id)
            .bind(user_id)
            .bind(title)
            .bind(body)
            .execute(pool)
            .await?;
    Ok(r.last_insert_id())
}

pub async fn mark_read(pool: &MySqlPool, tenant_id: u64, user_id: u64, id: u64) -> DbResult<()> {
    let n = sqlx::query(
        "UPDATE notifications SET read_at = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ? AND user_id = ? AND read_at IS NULL")
        .bind(id)
        .bind(tenant_id)
        .bind(user_id)
        .execute(pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

/// Fraud digest: for every recently-opened investigation without a matching
/// notification yet, notify all HR users in the tenant. Idempotent (title is
/// the dedup key per tenant). Returns notifications created.
pub async fn digest_open_investigations(pool: &MySqlPool) -> DbResult<usize> {
    let rows: Vec<(u64, u64, u64)> = sqlx::query_as(
        "SELECT tenant_id, id, attendance_id FROM fraud_investigations
         WHERE status = 'open' AND updated_at >= UTC_TIMESTAMP() - INTERVAL 1 HOUR",
    )
    .fetch_all(pool)
    .await?;
    let mut created = 0;
    for (tenant, inv_id, att_id) in rows {
        let done: Option<(u64,)> = sqlx::query_as(
            "SELECT id FROM notifications WHERE tenant_id = ? AND title = CONCAT('Fraud #', ?) LIMIT 1",
        )
        .bind(tenant)
        .bind(inv_id)
        .fetch_optional(pool)
        .await?;
        if done.is_some() {
            continue;
        }
        let hrs = crate::users::hr_user_ids(pool, tenant).await?;
        for uid in hrs {
            sqlx::query(
                "INSERT INTO notifications (tenant_id, user_id, title, body) VALUES (?,?,?,?)",
            )
            .bind(tenant)
            .bind(uid)
            .bind(format!("Fraud #{inv_id}"))
            .bind(format!(
                "Open investigation for attendance {att_id}; review required."
            ))
            .execute(pool)
            .await?;
            created += 1;
        }
    }
    Ok(created)
}
