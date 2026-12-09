//! Entry point for `mdm-api`.

use mdm_api::{ApiConfig, TlsFiles, backup, serve};
use mdm_core::{DeviceCa, PolicySigningKey, generate_escrow_master_key};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn load_backup_key() -> [u8; 32] {
    if let Ok(raw) = std::env::var("MDM_ESCROW_MASTER_KEY") {
        let trimmed = raw.trim();
        if trimmed.len() == 64 {
            let mut key = [0_u8; 32];
            let mut valid = true;
            for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                if let Ok(s) = std::str::from_utf8(chunk)
                    && let Ok(byte) = u8::from_str_radix(s, 16)
                {
                    key[idx] = byte;
                } else {
                    valid = false;
                    break;
                }
            }
            if valid {
                return key;
            }
        }
    }
    generate_escrow_master_key()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(sub) = args.get(1).map(String::as_str) {
        if sub == "backup" {
            let out = parse_flag_value(&args, "--output")
                .ok_or("usage: mdm-api backup --output <path> [--database-url <url>]")?;
            let db_url = parse_flag_value(&args, "--database-url")
                .or_else(|| std::env::var("DATABASE_URL").ok());
            let key = load_backup_key();
            backup::run_backup(&PathBuf::from(out), db_url.as_deref(), &key)?;
            println!("backup written successfully");
            return Ok(());
        }
        if sub == "restore" {
            let input = parse_flag_value(&args, "--input")
                .ok_or("usage: mdm-api restore --input <path> [--database-url <url>]")?;
            let db_url = parse_flag_value(&args, "--database-url")
                .or_else(|| std::env::var("DATABASE_URL").ok());
            let key = load_backup_key();
            let bundle = backup::run_restore(&PathBuf::from(input), db_url.as_deref(), &key)?;
            println!("restored {} key(s) from backup", bundle.keys.len());
            return Ok(());
        }
    }

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let mut config = ApiConfig::default();
    if let Ok(bind) = std::env::var("MDM_API_BIND") {
        config.bind_addr = bind.parse::<SocketAddr>()?;
    }
    if let Ok(db_url) = std::env::var("DATABASE_URL")
        && !db_url.trim().is_empty()
    {
        config.database_url = Some(db_url);
    }
    if let Ok(token) = std::env::var("MDM_ENROLLMENT_TOKEN")
        && !token.trim().is_empty()
    {
        config.enrollment_token = Some(token);
    }
    if let Ok(raw_key) = std::env::var("MDM_POLICY_SIGNING_KEY")
        && !raw_key.trim().is_empty()
    {
        config.policy_signing_key = Some(Arc::new(PolicySigningKey::parse_env_spec(&raw_key)?));
    }
    if let Ok(raw_ca) = std::env::var("MDM_CA_KEY")
        && !raw_ca.trim().is_empty()
    {
        config.device_ca = Some(Arc::new(DeviceCa::from_seed_base64(&raw_ca)?));
    }
    if let Ok(key) = std::env::var("ZORVA_RELAY_TICKET_KEY") {
        config.relay_signer = Some(
            mdm_core::relay::RelayTicketSigner::from_base64(&key)
                .ok_or("ZORVA_RELAY_TICKET_KEY must encode 32 bytes in Base64")?,
        );
    }
    if let Ok(origins) = std::env::var("MDM_CORS_ORIGINS") {
        config.cors_origins = origins
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
    }

    match (
        std::env::var_os("ZORVA_TLS_CERT_PATH"),
        std::env::var_os("ZORVA_TLS_KEY_PATH"),
    ) {
        (Some(certificate), Some(private_key)) => {
            if config.device_ca.is_none() {
                return Err(
                    "configure MDM_CA_KEY before enabling HTTPS device authentication".into(),
                );
            }
            config.tls_files = Some(TlsFiles {
                certificate: certificate.into(),
                private_key: private_key.into(),
            });
        }
        (None, None) => {}
        _ => return Err("configure both ZORVA_TLS_CERT_PATH and ZORVA_TLS_KEY_PATH".into()),
    }
    config.console_dir = std::env::var_os("ZORVA_CONSOLE_DIR")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    serve(config).await?;
    Ok(())
}
