//! Biometric enrollment registry. What is stored is a *reference* to a template
//! (S3 object key), never raw pixels — plus explicit consent metadata.
//! Matching itself stays behind `BiometricProvider`; the Noop default refuses
//! until a real model is integrated (BLOCKED_EXTERNAL, honestly reported).

use serde_json::Value;
use sqlx::{MySqlPool, Row};

use crate::{DbError, DbResult};

fn valid_template_ref(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 512 {
        return false;
    }
    if b[0] == b'/' || s.contains("..") || s.contains(' ') {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'/'))
}

/// Enroll (or re-enroll) an employee's face template reference.
/// Requires explicit consent=true; records consent_at server-side.
/// Re-enrollment overwrites the reference and is audited by the caller.
pub async fn enroll(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: u64,
    template_ref: &str,
    consent: bool,
) -> DbResult<u64> {
    if !consent {
        return Err(DbError::Validation(
            "explicit biometric consent is required".into(),
        ));
    }
    if !valid_template_ref(template_ref) {
        return Err(DbError::Validation(
            "template_ref must be a safe S3 object key".into(),
        ));
    }
    let emp: Option<(u64,)> = sqlx::query_as(
        "SELECT id FROM employees WHERE id = ? AND tenant_id = ? AND status = 'active'",
    )
    .bind(employee_id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?;
    if emp.is_none() {
        return Err(DbError::Validation("employee not found or inactive".into()));
    }
    let r = sqlx::query(
        "INSERT INTO biometric_enrollments (tenant_id, employee_id, template_ref) VALUES (?,?,?)
         ON DUPLICATE KEY UPDATE template_ref = VALUES(template_ref), consent_at = CURRENT_TIMESTAMP")
        .bind(tenant_id).bind(employee_id).bind(template_ref)
        .execute(pool).await?;
    let id = if r.last_insert_id() != 0 {
        r.last_insert_id()
    } else {
        let (id,): (u64,) = sqlx::query_as(
            "SELECT id FROM biometric_enrollments WHERE tenant_id = ? AND employee_id = ?",
        )
        .bind(tenant_id)
        .bind(employee_id)
        .fetch_one(pool)
        .await?;
        id
    };
    Ok(id)
}

pub async fn list(
    pool: &MySqlPool,
    tenant_id: u64,
    employee_id: Option<u64>,
    limit: i64,
) -> DbResult<Vec<Value>> {
    let mut sql = String::from(
        "SELECT b.id, b.employee_id, e.employee_code, b.template_ref, b.consent_at, b.created_at
         FROM biometric_enrollments b JOIN employees e ON e.id = b.employee_id
         WHERE b.tenant_id = ?",
    );
    if employee_id.is_some() {
        sql.push_str(" AND b.employee_id = ?");
    }
    sql.push_str(" ORDER BY b.id DESC LIMIT ?");
    let mut q = sqlx::query(&sql).bind(tenant_id);
    if let Some(e) = employee_id {
        q = q.bind(e);
    }
    let rows = q.bind(limit).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.try_get::<u64, _>("id").unwrap_or(0),
                "employee_id": r.try_get::<u64, _>("employee_id").unwrap_or(0),
                "employee_code": r.try_get::<Option<String>, _>("employee_code").unwrap_or(None),
                "template_ref": r.try_get::<String, _>("template_ref").unwrap_or_default(),
                "consent_at": r.try_get::<chrono::NaiveDateTime, _>("consent_at").map(|t| t.to_string()).unwrap_or_default(),
            })
        })
        .collect())
}

pub async fn enrolled(pool: &MySqlPool, tenant_id: u64, employee_id: u64) -> DbResult<bool> {
    let r: Option<(u64,)> = sqlx::query_as(
        "SELECT id FROM biometric_enrollments WHERE tenant_id = ? AND employee_id = ?",
    )
    .bind(tenant_id)
    .bind(employee_id)
    .fetch_optional(pool)
    .await?;
    Ok(r.is_some())
}
