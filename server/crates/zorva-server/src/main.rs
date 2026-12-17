//! Entry point for `zorva-server`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;
use zorva_core::{DeviceCa, PolicySigningKey};
use zorva_server::{ApiConfig, PublicEnrollConfig, TlsFiles, backup, serve};

fn parse_options<'a>(
    args: &'a [String],
    allowed: &[&str],
) -> Result<BTreeMap<&'a str, &'a str>, &'static str> {
    let (pairs, rest) = args.as_chunks::<2>();
    if !rest.is_empty() {
        return Err("each option requires a value");
    }
    let mut options = BTreeMap::new();
    for [flag, value] in pairs {
        if !allowed.contains(&flag.as_str()) || value.trim().is_empty() || value.starts_with("--") {
            return Err("unknown option or invalid option value");
        }
        if options.insert(flag.as_str(), value.as_str()).is_some() {
            return Err("duplicate option");
        }
    }
    Ok(options)
}

fn load_backup_key() -> Result<[u8; 32], &'static str> {
    std::env::var("MDM_ESCROW_MASTER_KEY")
        .ok()
        .and_then(|raw| backup::parse_master_key(&raw))
        .ok_or("MDM_ESCROW_MASTER_KEY must be set to a 32-byte hexadecimal key")
}

fn run_backup_command(sub: &str, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if sub == "backup" {
        let options = parse_options(args, &["--output", "--database-url"])?;
        let out = options
            .get("--output")
            .ok_or("usage: zorva-server backup --output <path> [--database-url <url>]")?;
        let db_url = options
            .get("--database-url")
            .map(ToString::to_string)
            .or_else(|| {
                std::env::var("DATABASE_URL")
                    .ok()
                    .filter(|url| !url.trim().is_empty())
            });
        let key = load_backup_key()?;
        backup::run_backup(&PathBuf::from(out), db_url.as_deref(), &key)?;
        println!("backup written successfully");
        return Ok(());
    }
    if sub == "restore" {
        let options = parse_options(args, &["--input", "--database-url", "--keys-output"])?;
        let input = options.get("--input").ok_or(
            "usage: zorva-server restore --input <path> [--database-url <url> | --keys-output <path>]",
        )?;
        let key = load_backup_key()?;
        if let Some(output) = options.get("--keys-output") {
            if options.contains_key("--database-url") {
                return Err(
                    "use --database-url and --keys-output in separate restore commands".into(),
                );
            }
            backup::restore_keys(&PathBuf::from(input), &PathBuf::from(output), &key)?;
            println!("recovered keys written successfully");
        } else {
            let db_url = options
                .get("--database-url")
                .map(ToString::to_string)
                .or_else(|| {
                    std::env::var("DATABASE_URL")
                        .ok()
                        .filter(|url| !url.trim().is_empty())
                });
            let bundle = backup::run_restore(&PathBuf::from(input), db_url.as_deref(), &key)?;
            if bundle.database_sql.is_some() {
                println!("database restored successfully");
            } else {
                println!("no database in backup; use --keys-output to recover keys");
            }
        }
        return Ok(());
    }
    Err("unknown command (expected backup or restore)".into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if let Some((sub, args)) = args.get(1..).and_then(|rest| rest.split_first()) {
        return run_backup_command(sub, args);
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
    config.deep_scan =
        zorva_server::deep_scan::config::DeepScanConfig::from_env(|name| std::env::var(name).ok())?;
    if let Ok(key) = std::env::var("ZORVA_RELAY_TICKET_KEY") {
        config.relay_signer = Some(
            zorva_core::relay::RelayTicketSigner::from_base64(&key)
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
    config.public_enroll = PublicEnrollConfig::from_env()?;
    serve(config).await?;
    Ok(())
}
