use sqlx::MySqlPool;
use tokio::time::{interval, Duration};
use tracing::{info, warn};

/// Latest fraud-digest notifications (for the external alert webhook).
async fn recent_fraud_digest(pool: &MySqlPool, limit: i64) -> Vec<serde_json::Value> {
    sqlx::query(
        "SELECT tenant_id, title, body, created_at FROM notifications
         WHERE title LIKE 'Fraud #%' ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .iter()
    .map(|r| {
        use sqlx::Row;
        serde_json::json!({
            "tenant_id": r.try_get::<u64, _>("tenant_id").unwrap_or(0),
            "title": r.try_get::<String, _>("title").unwrap_or_default(),
            "body": r.try_get::<String, _>("body").unwrap_or_default(),
            "created_at": r.try_get::<chrono::NaiveDateTime, _>("created_at").map(|t| t.to_string()).unwrap_or_default(),
        })
    })
    .collect()
}

/// Webhook payload (pure: unit-tested shape, no I/O).
fn alert_payload(items: &[serde_json::Value]) -> serde_json::Value {
    serde_json::json!({
        "source": "attendance-guard-worker",
        "kind": "fraud-digest",
        "count": items.len(),
        "items": items,
    })
}

/// POST the digest to an external alert endpoint (PagerDuty/Opsgenie/custom).
/// Failures are returned, never panic: the DB notifications are the durable
/// channel, the webhook is best-effort fan-out.
async fn dispatch_webhook(
    client: &reqwest::Client,
    url: &str,
    payload: &serde_json::Value,
) -> Result<(), String> {
    let r = client
        .post(url)
        .json(payload)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| format!("webhook send: {e}"))?;
    if r.status().is_success() {
        Ok(())
    } else {
        Err(format!("webhook rejected: {}", r.status()))
    }
}

async fn sweep(pool: &MySqlPool, webhook: Option<&str>) {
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
        Ok(n) if n > 0 => {
            info!("digest: {n} fraud notifications created");
            if let Some(url) = webhook {
                let items = recent_fraud_digest(pool, 10).await;
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(5))
                    .build();
                match client {
                    Ok(c) => match dispatch_webhook(&c, url, &alert_payload(&items)).await {
                        Ok(()) => info!("webhook alert delivered ({n} digest rows)"),
                        Err(e) => warn!("webhook alert failed (DB channel intact): {e}"),
                    },
                    Err(e) => warn!("webhook client build failed: {e}"),
                }
            }
        }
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
    let webhook_url = std::env::var("ALERT_WEBHOOK_URL").ok();
    if let Some(u) = &webhook_url {
        info!("webhook alerting enabled -> {u}");
    }
    let mut tick = interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        sweep(&pool, webhook_url.as_deref()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn alert_payload_shape() {
        let items = vec![serde_json::json!({"title": "Fraud #9"})];
        let p = alert_payload(&items);
        assert_eq!(p["source"], "attendance-guard-worker");
        assert_eq!(p["kind"], "fraud-digest");
        assert_eq!(p["count"], 1);
        assert_eq!(p["items"][0]["title"], "Fraud #9");
        let empty = alert_payload(&[]);
        assert_eq!(empty["count"], 0);
    }

    /// Minimal HTTP catcher: reads one request, captures its body, answers 200.
    async fn mock_catcher() -> (String, tokio::sync::oneshot::Receiver<String>) {
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", ln.local_addr().unwrap());
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (mut s, _) = ln.accept().await.unwrap();
            let mut buf = vec![0u8; 65536];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            let _ = tx.send(body);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        });
        (url, rx)
    }

    #[tokio::test]
    async fn webhook_delivers_digest_to_local_catcher() {
        let (url, rx) = mock_catcher().await;
        let client = reqwest::Client::new();
        let payload = alert_payload(&[serde_json::json!({
            "tenant_id": 1, "title": "Fraud #7", "body": "review required",
        })]);
        dispatch_webhook(&client, &url, &payload).await.unwrap();
        let body = rx.await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["kind"], "fraud-digest");
        assert_eq!(v["items"][0]["title"], "Fraud #7");
    }

    #[tokio::test]
    async fn webhook_failure_is_graceful_never_panics() {
        let client = reqwest::Client::new();
        // Port 1 is (almost) certainly closed: must be Err, not panic.
        let err = dispatch_webhook(&client, "http://127.0.0.1:1/hook", &alert_payload(&[]))
            .await
            .unwrap_err();
        assert!(err.contains("webhook send"), "unexpected: {err}");
    }
}
