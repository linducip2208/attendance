//! MySQL integration: applies migrations/001_init.sql to a sandbox database
//! (`attendance_guard_test`) and verifies schema invariants.
//! Gracefully SKIPS (passes) when DATABASE_URL is unset or unreachable,
//! so `cargo test` stays green on machines without MySQL.

const SANDBOX: &str = "attendance_guard_test";

fn test_url(base: &str) -> String {
    // swap the database segment of mysql://user@host:port/db -> .../attendance_guard_test
    match base.rsplit_once('/') {
        Some((head, _)) => format!("{head}/{SANDBOX}"),
        None => base.to_string(),
    }
}

#[tokio::test]
async fn mysql_schema_smoke() {
    // Needs a PRIVILEGED MySQL user (CREATE DATABASE). The app's own
    // DATABASE_URL is typically least-privilege, so a separate admin URL is
    // used here. Skips gracefully when unreachable.
    let admin_url = std::env::var("MYSQL_ADMIN_URL")
        .unwrap_or_else(|_| "mysql://root@127.0.0.1:3306/mysql".into());
    let admin = match sqlx::MySqlPool::connect(&admin_url).await {
        Ok(p) => p,
        Err(e) => { eprintln!("SKIP mysql_schema_smoke: admin connect failed: {e}"); return; }
    };
    sqlx::query(&format!("CREATE DATABASE IF NOT EXISTS {SANDBOX} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"))
        .execute(&admin).await.expect("create sandbox db");
    admin.close().await;

    let pool = sqlx::MySqlPool::connect(&test_url(&admin_url)).await.expect("connect sandbox");
    let raw = include_str!("../../../migrations/001_init.sql");
    // Strip `--` comment lines FIRST (one contains a `;` that would corrupt statement splitting).
    let code: String = raw
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut applied = 0;
    for chunk in code.split(';') {
        let stmt = chunk.trim();
        let upper = stmt.to_uppercase();
        if stmt.is_empty()
            || upper.starts_with("CREATE DATABASE")
            || upper.starts_with("USE ")
            || upper.starts_with("SET ") // prepared protocol rejects SET; tables are already dependency-ordered
        {
            continue;
        }
        sqlx::query(stmt).execute(&pool).await.unwrap_or_else(|e| panic!("migration stmt failed: {e}\n---\n{stmt}"));
        applied += 1;
    }
    assert!(applied >= 40, "expected >=40 statements applied, got {applied}");

    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()")
        .fetch_one(&pool).await.expect("count tables");
    assert!(n >= 40, "expected >=40 tables, got {n}");
    let (name,): (String,) = sqlx::query_as("SELECT name FROM tenants WHERE id = 1")
        .fetch_one(&pool).await.expect("seed tenant");
    assert!(!name.is_empty());
    let (uk,): (i64,) = sqlx::query_as(
        "SELECT COUNT(DISTINCT index_name) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'attendance' AND index_name = 'uq_att'")
        .fetch_one(&pool).await.expect("uq_att check");
    assert_eq!(uk, 1, "UNIQUE(tenant,employee,work_date,idempotency_key) missing");
    let (rt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'refresh_tokens' AND non_unique = 0")
        .fetch_one(&pool).await.expect("refresh_tokens unique check");
    assert!(rt >= 1, "refresh_tokens must have a UNIQUE key for rotation");
    pool.close().await;
}
