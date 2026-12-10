//! Binary entrypoint for `zorva-relay`.

use std::net::SocketAddr;
use zorva_relay::{RelayState, build_relay_router};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let signer = std::env::var("ZORVA_RELAY_TICKET_KEY")
        .ok()
        .and_then(|key| zorva_core::relay::RelayTicketSigner::from_base64(&key))
        .ok_or("ZORVA_RELAY_TICKET_KEY must encode 32 bytes in Base64")?;
    let bind: SocketAddr = std::env::var("MDM_RELAY_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:3478".to_owned())
        .parse()?;
    let app = build_relay_router(RelayState::new(Some(signer)));
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "zorva-relay listening");
    axum::serve(listener, app).await?;
    Ok(())
}
