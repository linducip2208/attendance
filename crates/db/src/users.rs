//! User + tenant identity repository. Tenant is always derived from the
//! authenticated JWT, never from request bodies.

use chrono::{NaiveDateTime, Utc};
use sqlx::{MySqlPool, Row};

use crate::{DbError, DbResult};

#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: u64,
    pub tenant_id: u64,
    pub email: String,
    pub password_hash: String,
    pub role: String,
    pub is_active: bool,
    pub locked_until: Option<NaiveDateTime>,
}

#[derive(Debug, Clone)]
pub struct TenantRow {
    pub id: u64,
    pub slug: String,
    pub name: String,
    pub timezone: String,
    pub status: String,
}

/// Email is unique per tenant, not globally: the same address may exist in
/// several tenants. Callers must disambiguate with `tenant_slug`; ambiguity
/// without a slug is a hard login failure (never guess a tenant).
pub async fn find_by_email(
    pool: &MySqlPool,
    email: &str,
    tenant_slug: Option<&str>,
) -> DbResult<UserRow> {
    let rows = sqlx::query(
        "SELECT u.id, u.tenant_id, u.email, u.password_hash, u.role, u.is_active, u.locked_until, t.slug
         FROM users u JOIN tenants t ON t.id = u.tenant_id
         WHERE u.email = ?",
    )
    .bind(email)
    .fetch_all(pool)
    .await?;
    let mut cand: Vec<(UserRow, String)> = Vec::new();
    for r in rows {
        let id: u64 = r.try_get("id")?;
        let tenant_id: u64 = r.try_get("tenant_id")?;
        let email: String = r.try_get("email")?;
        let password_hash: String = r.try_get("password_hash")?;
        let role: String = r.try_get("role")?;
        let is_active: i8 = r.try_get("is_active")?;
        let locked_until: Option<NaiveDateTime> = r.try_get("locked_until")?;
        let slug: String = r.try_get("slug")?;
        cand.push((
            UserRow {
                id,
                tenant_id,
                email,
                password_hash,
                role,
                is_active: is_active != 0,
                locked_until,
            },
            slug,
        ));
    }
    if let Some(slug) = tenant_slug {
        return cand
            .into_iter()
            .find(|(_, s)| s == slug)
            .map(|(u, _)| u)
            .ok_or(DbError::NotFound);
    }
    match cand.len() {
        0 => Err(DbError::NotFound),
        1 => Ok(cand.into_iter().next().unwrap().0),
        _ => Err(DbError::Validation(
            "email exists in multiple tenants: specify tenant_slug".into(),
        )),
    }
}

pub async fn get(pool: &MySqlPool, tenant_id: u64, user_id: u64) -> DbResult<UserRow> {
    let r = sqlx::query("SELECT id, tenant_id, email, password_hash, role, is_active, locked_until FROM users WHERE id = ? AND tenant_id = ?")
        .bind(user_id).bind(tenant_id).fetch_optional(pool).await?
        .ok_or(DbError::NotFound)?;
    Ok(UserRow {
        id: r.try_get("id")?,
        tenant_id: r.try_get("tenant_id")?,
        email: r.try_get("email")?,
        password_hash: r.try_get("password_hash")?,
        role: r.try_get("role")?,
        is_active: r.try_get::<i8, _>("is_active")? != 0,
        locked_until: r.try_get("locked_until")?,
    })
}

pub async fn create(
    pool: &MySqlPool,
    tenant_id: u64,
    email: &str,
    password_hash: &str,
    role: &str,
) -> DbResult<u64> {
    let r =
        sqlx::query("INSERT INTO users (tenant_id, email, password_hash, role) VALUES (?,?,?,?)")
            .bind(tenant_id)
            .bind(email)
            .bind(password_hash)
            .bind(role)
            .execute(pool)
            .await
            .map_err(|e| {
                if let sqlx::Error::Database(db) = &e {
                    if db.code().as_deref() == Some("23000") {
                        return DbError::Conflict("email already registered in tenant".into());
                    }
                }
                DbError::Sqlx(e)
            })?;
    Ok(r.last_insert_id())
}

pub async fn set_locked_until(
    pool: &MySqlPool,
    user_id: u64,
    until: Option<NaiveDateTime>,
) -> DbResult<()> {
    sqlx::query("UPDATE users SET locked_until = ? WHERE id = ?")
        .bind(until)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn update_password(pool: &MySqlPool, user_id: u64, new_hash: &str) -> DbResult<()> {
    let n = sqlx::query("UPDATE users SET password_hash = ?, locked_until = NULL WHERE id = ?")
        .bind(new_hash)
        .bind(user_id)
        .execute(pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound);
    }
    Ok(())
}

pub async fn count_all(pool: &MySqlPool) -> DbResult<i64> {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    Ok(n)
}

pub async fn record_login_attempt(
    pool: &MySqlPool,
    email: &str,
    ip: &str,
    success: bool,
) -> DbResult<()> {
    sqlx::query("INSERT INTO login_attempts (email, ip, success) VALUES (?,?,?)")
        .bind(email)
        .bind(ip)
        .bind(success as i8)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn recent_failures(pool: &MySqlPool, email: &str, since: NaiveDateTime) -> DbResult<i64> {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM login_attempts WHERE email = ? AND success = 0 AND created_at >= ?",
    )
    .bind(email)
    .bind(since)
    .fetch_one(pool)
    .await?;
    Ok(n)
}

pub async fn tenant_by_slug(pool: &MySqlPool, slug: &str) -> DbResult<TenantRow> {
    let r = sqlx::query("SELECT id, slug, name, timezone, status FROM tenants WHERE slug = ?")
        .bind(slug)
        .fetch_optional(pool)
        .await?
        .ok_or(DbError::NotFound)?;
    Ok(TenantRow {
        id: r.try_get("id")?,
        slug: r.try_get("slug")?,
        name: r.try_get("name")?,
        timezone: r.try_get("timezone")?,
        status: r.try_get("status")?,
    })
}

pub async fn create_tenant(
    pool: &MySqlPool,
    slug: &str,
    name: &str,
    timezone: &str,
) -> DbResult<u64> {
    let mut tx = pool.begin().await?;
    let r = sqlx::query("INSERT INTO tenants (slug, name, timezone) VALUES (?,?,?)")
        .bind(slug)
        .bind(name)
        .bind(timezone)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(db) = &e {
                if db.code().as_deref() == Some("23000") {
                    return DbError::Conflict("tenant slug taken".into());
                }
            }
            DbError::Sqlx(e)
        })?;
    let tid = r.last_insert_id();
    sqlx::query("INSERT INTO tenant_settings (tenant_id) VALUES (?)")
        .bind(tid)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT IGNORE INTO risk_weights (tenant_id, code, weight) VALUES
         (?, 'MOCK_LOCATION', 30), (?, 'FACE_MISMATCH', 35), (?, 'LIVENESS_FAILURE', 30),
         (?, 'IMPOSSIBLE_TRAVEL', 25), (?, 'INVALID_CHALLENGE', 30),
         (?, 'DEVICE_INTEGRITY_FAILURE', 20), (?, 'REPEATED_EVIDENCE', 20), (?, 'DEVICE_SHARING', 25)")
        .bind(tid).bind(tid).bind(tid).bind(tid).bind(tid).bind(tid).bind(tid).bind(tid)
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(tid)
}

/// One-time bootstrap for a fresh install: creates the first owner.
/// Reuses the tenant when the slug already exists (e.g. 001 seed data) and
/// backfills tenant defaults idempotently. Refuses only when the admin email
/// is already taken.
pub async fn bootstrap_first_owner(
    pool: &MySqlPool,
    slug: &str,
    tenant_name: &str,
    email: &str,
    password_hash: &str,
) -> DbResult<(u64, u64)> {
    let tid = match tenant_by_slug(pool, slug).await {
        Ok(t) => t.id,
        Err(_) => create_tenant(pool, slug, tenant_name, "Asia/Jakarta").await?,
    };
    // Backfill defaults for pre-seeded tenants (idempotent).
    sqlx::query("INSERT IGNORE INTO tenant_settings (tenant_id) VALUES (?)")
        .bind(tid)
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT IGNORE INTO risk_weights (tenant_id, code, weight) VALUES
         (?, 'MOCK_LOCATION', 30), (?, 'FACE_MISMATCH', 35), (?, 'LIVENESS_FAILURE', 30),
         (?, 'IMPOSSIBLE_TRAVEL', 25), (?, 'INVALID_CHALLENGE', 30),
         (?, 'DEVICE_INTEGRITY_FAILURE', 20), (?, 'REPEATED_EVIDENCE', 20), (?, 'DEVICE_SHARING', 25)",
    )
    .bind(tid)
    .bind(tid)
    .bind(tid)
    .bind(tid)
    .bind(tid)
    .bind(tid)
    .bind(tid)
    .bind(tid)
    .execute(pool)
    .await?;
    let uid = create(pool, tid, email, password_hash, "CompanyOwner").await?;
    Ok((tid, uid))
}

pub fn utc_now() -> NaiveDateTime {
    Utc::now().naive_utc()
}

/// User ids that may receive HR notifications (manage-capable, active).
pub async fn hr_user_ids(pool: &MySqlPool, tenant_id: u64) -> DbResult<Vec<u64>> {
    let rows: Vec<(u64,)> = sqlx::query_as(
        "SELECT id FROM users WHERE tenant_id = ? AND is_active = 1
         AND role IN ('SuperAdmin','CompanyOwner','CompanyAdmin','HrAdmin','AttendanceManager')",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}
