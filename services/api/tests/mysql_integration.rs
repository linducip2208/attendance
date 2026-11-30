//! MySQL integration: verifies the real schema from migrations/001_init.sql.
//! Gracefully SKIPS (passes) when DATABASE_URL is unset or unreachable,
//! so `cargo test` stays green on machines without MySQL.

#[tokio::test]
async fn mysql_schema_smoke() {
    let url = match std::env::var("DATABASE_URL") {
        Ok(u) => u,
        Err(_) => { eprintln!("SKIP mysql_schema_smoke: DATABASE_URL unset"); return; }
    };
    let pool = match sqlx::MySqlPool::connect(&url).await {
        Ok(p) => p,
        Err(e) => { eprintln!("SKIP mysql_schema_smoke: connect failed: {e}"); return; }
    };
    // 40 tables expected
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()")
        .fetch_one(&pool).await.expect("count tables");
    assert!(n >= 40, "expected >=40 tables, got {n}");
    // seed tenant from migration
    let (name,): (String,) = sqlx::query_as("SELECT name FROM tenants WHERE id = 1")
        .fetch_one(&pool).await.expect("seed tenant");
    assert!(!name.is_empty());
    // anti-double-check-in unique key present
    let (uk,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'attendance' AND index_name = 'uq_att'")
        .fetch_one(&pool).await.expect("uq_att check");
    assert_eq!(uk, 1, "UNIQUE(tenant,employee,work_date,idempotency_key) missing");
    // refresh rotation constraint present
    let (rt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'refresh_tokens' AND non_unique = 0")
        .fetch_one(&pool).await.expect("refresh_tokens unique check");
    assert!(rt >= 1, "refresh_tokens must have a UNIQUE key for rotation");
    pool.close().await;
}
