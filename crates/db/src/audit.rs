//! Append-only audit log with tamper-evident hash chain.
//! The chain aids tamper-EVIDENCE, never tamper-PROOF: it is combined with
//! revoke-safe DB grants and access logging in production.

use chrono::{Timelike, Utc};
use serde_json::Value;
use sqlx::{MySqlPool, Row};

use crate::DbResult;

pub fn hash_event(
    prev: &str,
    tenant_id: u64,
    actor: u64,
    action: &str,
    entity: &str,
    entity_id: &str,
    at: &chrono::NaiveDateTime,
) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in format!("{prev}|{tenant_id}|{actor}|{action}|{entity}|{entity_id}|{at}").bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", h)
}

#[allow(clippy::too_many_arguments)]
pub async fn append(
    pool: &MySqlPool,
    tenant_id: u64,
    actor_id: u64,
    action: &str,
    entity: &str,
    entity_id: &str,
    meta: Value,
    request_id: Option<&str>,
) -> DbResult<()> {
    let prev: Option<String> = sqlx::query_scalar(
        "SELECT hash FROM audit_logs WHERE tenant_id = ? ORDER BY id DESC LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    let prev = prev.unwrap_or_else(|| "GENESIS".into());
    // Second precision: DATETIME columns store no fractional seconds, so the
    // hashed instant must equal the stored one exactly.
    let at = Utc::now().naive_utc();
    let at = at.with_nanosecond(0).unwrap_or(at);
    let hash = hash_event(&prev, tenant_id, actor_id, action, entity, entity_id, &at);
    let meta_str = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".into());
    sqlx::query(
        "INSERT INTO audit_logs (tenant_id, actor_id, action, entity, entity_id, meta, prev_hash, hash, request_id)
         VALUES (?,?,?,?,?,?,?,?,?)")
        .bind(tenant_id).bind(actor_id).bind(action).bind(entity).bind(entity_id)
        .bind(meta_str).bind(prev).bind(hash).bind(request_id)
        .execute(pool).await?;
    Ok(())
}

pub async fn list(pool: &MySqlPool, tenant_id: u64, limit: i64) -> DbResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT action, entity, entity_id, meta, request_id, created_at FROM audit_logs
         WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for r in rows {
        let meta: String = r.try_get("meta")?;
        out.push(serde_json::json!({
            "action": r.try_get::<String, _>("action")?,
            "entity": r.try_get::<String, _>("entity")?,
            "entity_id": r.try_get::<String, _>("entity_id")?,
            "meta": serde_json::from_str::<Value>(&meta).unwrap_or(Value::Null),
            "request_id": r.try_get::<Option<String>, _>("request_id")?,
            "at": r.try_get::<chrono::NaiveDateTime, _>("created_at")?.to_string(),
        }));
    }
    Ok(out)
}

/// Verifies the hash chain for a tenant. Returns (events_checked, first_bad_id).
/// Any break (reorder, edit, delete) fails the chain from that point on.
pub async fn verify_chain(pool: &MySqlPool, tenant_id: u64) -> DbResult<(usize, Option<u64>)> {
    let rows = sqlx::query(
        "SELECT id, tenant_id, actor_id, action, entity, entity_id, prev_hash, hash, created_at
         FROM audit_logs WHERE tenant_id = ? ORDER BY id ASC",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let mut prev = "GENESIS".to_string();
    let n = rows.len();
    for r in &rows {
        let id: u64 = r.try_get("id")?;
        let ph: String = r.try_get("prev_hash")?;
        if ph != prev {
            return Ok((n, Some(id)));
        }
        let recomputed = hash_event(
            &ph,
            r.try_get("tenant_id")?,
            r.try_get("actor_id")?,
            r.try_get::<String, _>("action")?.as_str(),
            r.try_get::<String, _>("entity")?.as_str(),
            r.try_get::<String, _>("entity_id")?.as_str(),
            &r.try_get::<chrono::NaiveDateTime, _>("created_at")?,
        );
        let h: String = r.try_get("hash")?;
        if recomputed != h {
            return Ok((n, Some(id)));
        }
        prev = h;
    }
    Ok((n, None))
}
