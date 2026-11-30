//! Fraud events, investigations, and review workflow.
//! Scores are advisory: every ReviewRequired/Rejected case opens an
//! investigation that only a human decision can close.

use serde_json::Value;
use sqlx::{MySqlPool, Row};

use crate::{DbError, DbResult};

pub async fn investigations_list(
    pool: &MySqlPool,
    tenant_id: u64,
    limit: i64,
) -> DbResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT i.id, i.attendance_id, i.status, i.decided_by, i.note, i.updated_at,
                a.employee_id, a.risk_score
         FROM fraud_investigations i LEFT JOIN attendance a ON a.id = i.attendance_id
         WHERE i.tenant_id = ? ORDER BY i.id DESC LIMIT ?",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.try_get::<u64, _>("id").unwrap_or(0),
                "attendance_id": r.try_get::<u64, _>("attendance_id").unwrap_or(0),
                "employee_id": r.try_get::<Option<u64>, _>("employee_id").unwrap_or(None),
                "risk_score": r.try_get::<Option<i32>, _>("risk_score").unwrap_or(None),
                "status": r.try_get::<String, _>("status").unwrap_or_default(),
                "decided_by": r.try_get::<Option<u64>, _>("decided_by").unwrap_or(None),
                "note": r.try_get::<Option<String>, _>("note").unwrap_or(None),
            })
        })
        .collect())
}

pub async fn investigation_create(
    pool: &MySqlPool,
    tenant_id: u64,
    attendance_id: u64,
    title: Option<&str>,
) -> DbResult<u64> {
    let att: Option<(u64,)> =
        sqlx::query_as("SELECT id FROM attendance WHERE id = ? AND tenant_id = ?")
            .bind(attendance_id)
            .bind(tenant_id)
            .fetch_optional(pool)
            .await?;
    if att.is_none() {
        return Err(DbError::NotFound);
    }
    let r = sqlx::query(
        "INSERT INTO fraud_investigations (tenant_id, attendance_id, status, note) VALUES (?,?, 'open', ?)")
        .bind(tenant_id).bind(attendance_id).bind(title).execute(pool).await?;
    Ok(r.last_insert_id())
}

/// HR review: open/reviewing -> cleared|confirmed. Terminal states are final.
pub async fn investigation_review(
    pool: &MySqlPool,
    tenant_id: u64,
    decided_by: u64,
    id: u64,
    decision: &str,
    note: &str,
) -> DbResult<String> {
    if !["cleared", "confirmed"].contains(&decision) {
        return Err(DbError::Validation(
            "decision must be cleared|confirmed".into(),
        ));
    }
    let mut tx = pool.begin().await?;
    let r = sqlx::query(
        "SELECT id, status FROM fraud_investigations WHERE id = ? AND tenant_id = ? FOR UPDATE",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(DbError::NotFound)?;
    let cur: String = r.try_get("status")?;
    if !["open", "reviewing"].contains(&cur.as_str()) {
        return Err(DbError::Validation("investigation already closed".into()));
    }
    let st = if decision == "cleared" {
        "cleared"
    } else {
        "confirmed"
    };
    sqlx::query(
        "UPDATE fraud_investigations SET status = ?, decided_by = ?, note = ? WHERE id = ?",
    )
    .bind(st)
    .bind(decided_by)
    .bind(note)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let _ = crate::audit::append(
        pool,
        tenant_id,
        decided_by,
        &format!("fraud.{decision}"),
        "investigation",
        &id.to_string(),
        serde_json::json!({"note": note}),
        None,
    )
    .await;
    Ok(st.into())
}

pub async fn events_recent(pool: &MySqlPool, tenant_id: u64, limit: i64) -> DbResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT employee_id, attendance_id, code, weight, created_at FROM fraud_events
         WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "employee_id": r.try_get::<u64, _>("employee_id").unwrap_or(0),
                "attendance_id": r.try_get::<Option<u64>, _>("attendance_id").unwrap_or(None),
                "code": r.try_get::<String, _>("code").unwrap_or_default(),
                "weight": r.try_get::<i32, _>("weight").unwrap_or(0),
            })
        })
        .collect())
}

pub async fn weights(pool: &MySqlPool, tenant_id: u64) -> DbResult<Value> {
    let rows = sqlx::query("SELECT code, weight FROM risk_weights WHERE tenant_id = ?")
        .bind(tenant_id)
        .fetch_all(pool)
        .await?;
    let mut m = serde_json::Map::new();
    for r in rows {
        m.insert(
            r.try_get::<String, _>("code")?,
            serde_json::json!(r.try_get::<i32, _>("weight")?),
        );
    }
    Ok(Value::Object(m))
}
