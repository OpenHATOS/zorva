//! Binary entry point for `eep-service`.

use clap::Parser;
use tracing_subscriber::EnvFilter;
use zorva_protect::ServiceConfig;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    let config = ServiceConfig::parse();
    zorva_protect::run(config).await
}
