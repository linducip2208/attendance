//! MySQL integration: applies migrations/001 + 002 via ag_db::apply_migrations
//! (single-connection, session-safe) to a sandbox database and verifies
//! schema invariants. FAILS loudly when MySQL is unavailable — integration
//! must never silently skip (see docs/TESTING_STRATEGY.md).

use std::collections::HashSet;

const SANDBOX: &str = "attendance_guard_test";

fn test_url(admin_url: &str) -> String {
    match admin_url.rsplit_once('/') {
        Some((head, _)) => format!("{head}/{SANDBOX}"),
        None => admin_url.to_string(),
    }
}

#[tokio::test]
async fn mysql_schema_smoke() {
    let admin_url = std::env::var("MYSQL_ADMIN_URL")
        .unwrap_or_else(|_| "mysql://root@127.0.0.1:3306/mysql".into());
    let admin = sqlx::MySqlPool::connect(&admin_url)
        .await
        .expect("MySQL required for integration tests (set MYSQL_ADMIN_URL)");
    sqlx::query(&format!(
        "CREATE DATABASE IF NOT EXISTS {SANDBOX} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"
    ))
    .execute(&admin)
    .await
    .expect("create sandbox db");
    admin.close().await;

    let pool = sqlx::MySqlPool::connect(&test_url(&admin_url))
        .await
        .expect("connect sandbox");
    let applied = ag_db::apply_migrations(&pool)
        .await
        .expect("apply migrations");
    assert!(
        applied >= 85,
        "expected >=85 statements applied, got {applied}"
    );

    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()",
    )
    .fetch_one(&pool)
    .await
    .expect("count tables");
    assert!(n >= 42, "expected >=42 tables, got {n}");
    let (name,): (String,) = sqlx::query_as("SELECT name FROM tenants WHERE id = 1")
        .fetch_one(&pool)
        .await
        .expect("seed tenant");
    assert!(!name.is_empty());
    let (uk,): (i64,) = sqlx::query_as(
        "SELECT COUNT(DISTINCT index_name) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'attendance' AND index_name = 'uq_att'")
        .fetch_one(&pool).await.expect("uq_att check");
    assert_eq!(
        uk, 1,
        "UNIQUE(tenant,employee,work_date,idempotency_key) missing"
    );
    let (rt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'refresh_tokens' AND non_unique = 0")
        .fetch_one(&pool).await.expect("refresh_tokens unique check");
    assert!(
        rt >= 1,
        "refresh_tokens must have a UNIQUE key for rotation"
    );
    // 002 artifacts
    let (rw,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM risk_weights WHERE tenant_id = 1")
        .fetch_one(&pool)
        .await
        .expect("risk_weights seed");
    assert!(rw >= 8, "expected default risk weights seeded, got {rw}");
    let cols: Vec<(String,)> = sqlx::query_as(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'phone_change_requests'")
        .fetch_all(&pool).await.expect("phone columns");
    let set: HashSet<String> = cols.into_iter().map(|(c,)| c).collect();
    for c in ["code_hash", "expires_at", "verified_at", "attempts"] {
        assert!(
            set.contains(c),
            "phone_change_requests.{c} missing from 002"
        );
    }
    pool.close().await;
}
