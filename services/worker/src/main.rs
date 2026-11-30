use sqlx::MySqlPool;
use tokio::time::{interval, Duration};
use tracing::{info, warn};

async fn sweep(pool: &MySqlPool) {
    // Expired one-time material must disappear even if clients never complete flows.
    let jobs: &[(&str, &str)] = &[
        ("refresh_tokens", "DELETE FROM refresh_tokens WHERE expires_at < UTC_TIMESTAMP()"),
        ("password_reset_tokens", "DELETE FROM password_reset_tokens WHERE expires_at < UTC_TIMESTAMP() OR used_at IS NOT NULL"),
        ("attendance_challenges", "DELETE FROM attendance_challenges WHERE expires_at < UTC_TIMESTAMP() - INTERVAL 1 DAY"),
        ("liveness_challenges", "DELETE FROM liveness_challenges WHERE expires_at < UTC_TIMESTAMP() - INTERVAL 1 DAY"),
        ("login_attempts(90d)", "DELETE FROM login_attempts WHERE created_at < UTC_TIMESTAMP() - INTERVAL 90 DAY"),
        ("notifications(read,90d)", "DELETE FROM notifications WHERE read_at IS NOT NULL AND created_at < UTC_TIMESTAMP() - INTERVAL 90 DAY"),
    ];
    for (name, sql) in jobs {
        match sqlx::query(sql).execute(pool).await {
            Ok(r) => info!("sweep {name}: {} rows purged", r.rows_affected()),
            Err(e) => warn!("sweep {name} failed: {e}"),
        }
    }
    // Fraud digest: open investigations must reach a human. Idempotent.
    match ag_db::notify::digest_open_investigations(pool).await {
        Ok(n) if n > 0 => info!("digest: {n} fraud notifications created"),
        Ok(_) => {}
        Err(e) => warn!("digest failed: {e}"),
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        eprintln!("FATAL: worker requires DATABASE_URL (no silent idle mode).");
        std::process::exit(1);
    });
    let pool = ag_db::connect(&url).await.unwrap_or_else(|e| {
        eprintln!("FATAL: worker cannot connect to MySQL: {e}");
        std::process::exit(1);
    });
    info!("ag-worker starting: retention sweeps every 60s");
    let mut tick = interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        sweep(&pool).await;
    }
}
