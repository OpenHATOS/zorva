//! Entry point for `mdm-serviced`.

use mdm_core::TrustedPolicyKey;
use mdm_ipc::DEFAULT_SERVICE_SOCKET;
use mdm_service::{ServiceConfig, serve};
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let mut config = ServiceConfig {
        socket_path: Some(PathBuf::from(DEFAULT_SERVICE_SOCKET)),
        collect_packages: true,
        sync_interval_secs: 300,
        reconcile_interval_secs: 60,
        ..ServiceConfig::default()
    };

    if let Ok(host) = std::fs::read_to_string("/etc/hostname")
        && !host.trim().is_empty()
    {
        host.trim().clone_into(&mut config.hostname);
    }
    if let Ok(bind) = std::env::var("MDM_SERVICE_BIND") {
        config.bind_addr = bind.parse::<SocketAddr>()?;
        config.socket_path = None;
    }
    if let Ok(sock) = std::env::var("MDM_SERVICE_SOCKET") {
        let trimmed = sock.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            config.socket_path = None;
        } else {
            config.socket_path = Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(api_url) = std::env::var("MDM_API_URL")
        && !api_url.trim().is_empty()
    {
        config.api_url = Some(api_url);
    }
    if let Ok(token) = std::env::var("MDM_ENROLLMENT_TOKEN")
        && !token.trim().is_empty()
    {
        config.enrollment_token = Some(token);
    }
    if let Ok(hostname) = std::env::var("MDM_HOSTNAME")
        && !hostname.trim().is_empty()
    {
        config.hostname = hostname;
    }
    if let Ok(path) = std::env::var("MDM_STATE_PATH")
        && !path.trim().is_empty()
    {
        config.state_path = Some(PathBuf::from(path));
    }
    if let Ok(secs) = std::env::var("MDM_SYNC_INTERVAL_SECS") {
        config.sync_interval_secs = secs.parse::<u64>()?;
    }
    if let Ok(secs) = std::env::var("MDM_RECONCILE_INTERVAL_SECS") {
        config.reconcile_interval_secs = secs.parse::<u64>()?;
    }
    if let Ok(raw_keys) = std::env::var("MDM_POLICY_TRUSTED_KEYS")
        && !raw_keys.trim().is_empty()
    {
        config.trusted_policy_keys = TrustedPolicyKey::parse_list(&raw_keys)?;
    }
    if let Ok(flag) = std::env::var("MDM_COLLECT_PACKAGES") {
        config.collect_packages = flag != "0" && !flag.eq_ignore_ascii_case("false");
    }
    if let Ok(flag) = std::env::var("MDM_APPLY_REMEDIATION") {
        config.apply_package_remediation = flag == "1" || flag.eq_ignore_ascii_case("true");
    }

    config.protection_data_dir = std::env::var_os("ZORVA_PROTECTION_DATA_DIR")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    if let Some(paths) = std::env::var_os("ZORVA_PROTECTION_WATCH_DIRS") {
        config.protection_watch_dirs = std::env::split_paths(&paths)
            .filter(|path| !path.as_os_str().is_empty())
            .collect();
        if config
            .protection_watch_dirs
            .iter()
            .any(|path| !path.is_absolute())
        {
            return Err("ZORVA_PROTECTION_WATCH_DIRS requires absolute paths".into());
        }
    }
    if let Some(path) = std::env::var_os("ZORVA_LOCAL_POLICY_PATH").filter(|path| !path.is_empty())
    {
        let path = PathBuf::from(path);
        let file = std::fs::File::open(&path).map_err(|err| {
            std::io::Error::new(
                err.kind(),
                format!("local policy {}: {err}", path.display()),
            )
        })?;
        config.local_policy = Some(
            serde_json::from_reader(std::io::BufReader::new(file))
                .map_err(|err| format!("invalid local policy {}: {err}", path.display()))?,
        );
    }
    if let Some(path) = std::env::var_os("ZORVA_TLS_CA_PATH").filter(|path| !path.is_empty()) {
        config.management_ca = Some(reqwest::Certificate::from_pem(&std::fs::read(path)?)?);
    }
    config.protection_event_sync = std::env::var("ZORVA_SYNC_PROTECTION_EVENTS")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    serve(config).await?;
    Ok(())
}
