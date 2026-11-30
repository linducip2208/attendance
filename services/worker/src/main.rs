use tokio::time::{Duration, interval};
use tracing::info;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    info!("ag-worker starting: fraud-event consumer + evidence retention sweeps");
    let mut tick = interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        info!("worker tick: process pending fraud_investigations, expire liveness_challenges, purge expired refresh_tokens");
    }
}
