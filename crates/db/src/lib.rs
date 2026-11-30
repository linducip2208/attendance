//! ag-db: MySQL persistence layer (SQLx). Production source of truth.
//!
//! Conventions (enforced here, not in handlers):
//! - Every query is tenant-scoped; cross-tenant rows are never returned.
//! - All timestamps written are UTC (`Utc::now().naive_utc()`).
//! - Secrets/tokens are stored as SHA-256 hex, never raw.
//! - Multi-step mutations run in transactions with row locks.

use sqlx::mysql::{MySqlPool, MySqlPoolOptions};
use std::time::Duration;

pub mod attendance;
pub mod audit;
pub mod biometric;
pub mod devices;
pub mod fraud;
pub mod notify;
pub mod org;
pub mod tokens;
pub mod users;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("database: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("validation: {0}")]
    Validation(String),
    #[error("unprocessable: {0}")]
    Unprocessable(String),
    #[error("too many requests: {0}")]
    RateLimited(String),
}

pub type DbResult<T> = Result<T, DbError>;

/// Production pool: bounded, with acquisition timeout so overload fails fast
/// instead of queueing forever.
pub async fn connect(url: &str) -> DbResult<MySqlPool> {
    connect_with(url, 20).await
}

pub async fn connect_with(url: &str, max: u32) -> DbResult<MySqlPool> {
    let pool = MySqlPoolOptions::new()
        .max_connections(max)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Some(Duration::from_secs(300)))
        .max_lifetime(Some(Duration::from_secs(1800)))
        .connect(url)
        .await?;
    Ok(pool)
}

pub fn sha256_hex(raw: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Splits a migration file into statements. Quote/backtick/comment aware:
/// `;` inside string literals, backticks, or `--` comments never splits.
fn split_statements(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = sql.chars().peekable();
    let mut in_str = false;
    let mut in_bt = false;
    let mut in_comment = false;
    while let Some(c) = chars.next() {
        if in_comment {
            if c == '\n' {
                in_comment = false;
            }
            continue;
        }
        if in_str {
            cur.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            } else if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    cur.push(chars.next().unwrap());
                } else {
                    in_str = false;
                }
            }
            continue;
        }
        if in_bt {
            cur.push(c);
            if c == '`' {
                in_bt = false;
            }
            continue;
        }
        if c == '-' && chars.peek() == Some(&'-') {
            chars.next();
            in_comment = true;
            continue;
        }
        if c == '\'' {
            in_str = true;
            cur.push(c);
            continue;
        }
        if c == '`' {
            in_bt = true;
            cur.push(c);
            continue;
        }
        if c == ';' {
            let s = cur.trim().to_string();
            if !s.is_empty() {
                out.push(s);
            }
            cur.clear();
            continue;
        }
        cur.push(c);
    }
    let s = cur.trim().to_string();
    if !s.is_empty() {
        out.push(s);
    }
    out
}

/// Applies migrations/001 + 002 idempotently (used by prod boot path tests
/// and integration tests against a sandbox).
pub async fn apply_migrations(pool: &MySqlPool) -> DbResult<usize> {
    // ONE connection for the whole run: 002 uses @session variables
    // (guarded ALTERs) which are connection-scoped.
    let mut conn = pool.acquire().await.map_err(DbError::Sqlx)?;
    let files = [
        include_str!("../../../migrations/001_init.sql"),
        include_str!("../../../migrations/002_additions.sql"),
        include_str!("../../../migrations/003_datetime_utc.sql"),
        include_str!("../../../migrations/004_pending_correction.sql"),
    ];
    let mut applied = 0;
    for raw in files {
        for stmt in split_statements(raw) {
            let up = stmt.to_uppercase();
            if up.starts_with("CREATE DATABASE") || up.starts_with("USE ") {
                continue;
            }
            if let Err(e) = sqlx::raw_sql(&stmt).execute(&mut *conn).await {
                let head: String = stmt.chars().take(120).collect();
                return Err(DbError::Validation(format!(
                    "migration stmt failed [{head}...]: {e}"
                )));
            }
            applied += 1;
        }
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    #[test]
    fn splitter_respects_strings_and_comments() {
        let sql = "-- comment; with semicolon\nCREATE TABLE a (c VARCHAR(10) COMMENT 'x;y');\nINSERT INTO t VALUES ('it''s; ok');";
        let parts = super::split_statements(sql);
        assert_eq!(parts.len(), 2);
        assert!(parts[0].contains("'x;y'"));
        assert!(parts[1].contains("'it''s; ok'"));
    }
}
