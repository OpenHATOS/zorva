//! Binary entrypoint for `mdm-relay`.

use mdm_relay::{RelayState, build_relay_router};
use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let token = std::env::var("MDM_RELAY_TOKEN").ok();
    let bind: SocketAddr = std::env::var("MDM_RELAY_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:3478".to_owned())
        .parse()?;
    let app = build_relay_router(RelayState::new(token));
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "mdm-relay listening");
    axum::serve(listener, app).await?;
    Ok(())
}
