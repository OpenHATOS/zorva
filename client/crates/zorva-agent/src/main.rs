//! Entry point for `zorvad`.

use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};
use tracing_subscriber::EnvFilter;
use zorva_agent::{ServiceConfig, serve};
use zorva_core::{DeviceSpec, TrustedPolicyKey};
#[cfg(unix)]
use zorva_ipc::DEFAULT_SERVICE_SOCKET;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    if let Some(outcome) = windows_service_command() {
        return outcome;
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run_agent())
}

async fn run_agent() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--report-user-flatpaks"))
    {
        let report =
            tokio::task::spawn_blocking(zorva_agent::flatpak::collect_user_flatpak_report).await?;
        let socket = std::env::var_os("ZORVA_USER_FLATPAK_SOCKET")
            .map_or_else(|| PathBuf::from(DEFAULT_SERVICE_SOCKET), PathBuf::from);
        if !socket.is_absolute() {
            return Err("ZORVA_USER_FLATPAK_SOCKET must be an absolute Unix socket path".into());
        }
        let socket = socket
            .to_str()
            .ok_or("user Flatpak socket path is not UTF-8")?;
        let client = zorva_ipc::LocalServiceClient::new(socket)?;
        client.report_user_flatpaks(&report).await?;
        return Ok(());
    }
    init_tracing();
    let config = build_config()?;
    serve(config).await?;
    Ok(())
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
}

/// Builds the agent configuration from the environment and the local policy file.
fn build_config() -> Result<ServiceConfig, Box<dyn std::error::Error>> {
    let mut config = ServiceConfig {
        socket_path: default_socket_path(),
        collect_packages: true,
        sync_interval_secs: 300,
        reconcile_interval_secs: 60,
        ..ServiceConfig::default()
    };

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
    if let Ok(limit) = std::env::var("ZORVA_TELEMETRY_SPOOL_MAX_BYTES") {
        config.telemetry_spool_max_bytes = parse_telemetry_spool_limit(&limit)?;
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

    configure_protection(&mut config)?;
    let policy_override = std::env::var_os("ZORVA_LOCAL_POLICY_PATH")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    config.local_policy = load_local_policy(policy_override.as_deref())?;
    if let Some(path) = std::env::var_os("ZORVA_TLS_CA_PATH").filter(|path| !path.is_empty()) {
        config.management_ca = Some(reqwest::Certificate::from_pem(&std::fs::read(path)?)?);
    }
    if let Ok(endpoint) = std::env::var("ZORVA_MESH_ENDPOINT")
        && !endpoint.trim().is_empty()
    {
        config.mesh_endpoint = Some(endpoint.trim().parse()?);
    }
    if let Ok(url) = std::env::var("ZORVA_MESH_RELAY_URL") {
        config.mesh_relay_url = Some(url.parse()?);
    }
    #[cfg(windows)]
    config
        .state_path
        .get_or_insert_with(|| zorva_agent::windows_host::program_data_dir().join("state.json"));
    Ok(config)
}

fn parse_telemetry_spool_limit(value: &str) -> Result<std::num::NonZeroU64, &'static str> {
    value
        .parse()
        .map_err(|_| "ZORVA_TELEMETRY_SPOOL_MAX_BYTES must be a positive integer number of bytes")
}

fn load_local_policy(policy_override: Option<&Path>) -> std::io::Result<Option<DeviceSpec>> {
    let default_path = default_local_policy_path();
    let path = policy_override.unwrap_or(&default_path);
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if policy_override.is_none() && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(std::io::Error::new(
                error.kind(),
                format!("local policy {}: {error}", path.display()),
            ));
        }
    };
    serde_json::from_reader(std::io::BufReader::new(file))
        .map(Some)
        .map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid local policy {}: {error}", path.display()),
            )
        })
}

#[expect(
    clippy::too_many_lines,
    reason = "reads the ZORVA_PROTECTION_* environment in one place"
)]
fn configure_protection(config: &mut ServiceConfig) -> Result<(), Box<dyn std::error::Error>> {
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
    if let Ok(timeout) = std::env::var("ZORVA_PROTECTION_EXEC_TIMEOUT_MS") {
        let timeout = timeout.parse::<std::num::NonZeroU64>()?;
        if timeout.get() < 50 || config.protection_watch_dirs.is_empty() {
            return Err("ZORVA_PROTECTION_EXEC_TIMEOUT_MS requires at least 50 ms and explicit watch directories".into());
        }
        config.protection_exec_timeout_ms = Some(timeout);
    }
    config.protection_allowlist_required = std::env::var("ZORVA_PROTECTION_ALLOWLIST_REQUIRED")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    config.protection_audit_only = std::env::var("ZORVA_PROTECTION_AUDIT_ONLY")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    if config.protection_allowlist_required && config.protection_exec_timeout_ms.is_none() {
        return Err(
            "ZORVA_PROTECTION_ALLOWLIST_REQUIRED requires ZORVA_PROTECTION_EXEC_TIMEOUT_MS".into(),
        );
    }
    if let Some(paths) = std::env::var_os("ZORVA_PROTECTION_FIM_PATHS") {
        config.protection_fim_paths = parse_fim_paths(&paths)?;
    }
    if let Ok(mode) = std::env::var("ZORVA_PROTECTION_USB_MODE") {
        config.protection_usb_mode = Some(mode);
    }
    if let Some(list) = std::env::var_os("ZORVA_PROTECTION_USB_ALLOWLIST") {
        config.protection_usb_allowlist = list
            .to_string_lossy()
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_owned)
            .collect();
    }
    if let Ok(interval) = std::env::var("ZORVA_PROTECTION_USB_INTERVAL_SECS") {
        config.protection_usb_interval_secs = Some(interval.parse::<std::num::NonZeroU64>()?);
    }
    if let Ok(interval) = std::env::var("ZORVA_PROTECTION_FIM_INTERVAL_SECS") {
        let interval = interval.parse::<std::num::NonZeroU64>()?;
        if config.protection_fim_paths.is_empty() {
            return Err(
                "ZORVA_PROTECTION_FIM_INTERVAL_SECS requires ZORVA_PROTECTION_FIM_PATHS".into(),
            );
        }
        config.protection_fim_interval_secs = Some(interval);
    }
    if let Ok(interval) = std::env::var("ZORVA_PROTECTION_PERSISTENCE_INTERVAL_SECS") {
        config.protection_persistence_interval_secs = Some(interval.parse()?);
    }
    if let Ok(address) = std::env::var("ZORVA_PROTECTION_DNS_UPSTREAM") {
        let upstream = address.parse::<SocketAddr>()?;
        if upstream == SocketAddr::from(([127, 0, 0, 55], 53))
            || upstream.port() == 0
            || upstream.ip().is_unspecified()
        {
            return Err(
                "ZORVA_PROTECTION_DNS_UPSTREAM must identify a separate DNS resolver".into(),
            );
        }
        config.protection_dns_upstream = Some(upstream);
    }
    config.protection_manage_resolved = std::env::var("ZORVA_PROTECTION_MANAGE_RESOLVED")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    if config.protection_manage_resolved && config.protection_dns_upstream.is_none() {
        return Err(
            "ZORVA_PROTECTION_MANAGE_RESOLVED requires ZORVA_PROTECTION_DNS_UPSTREAM".into(),
        );
    }
    config.protection_ip_filter = std::env::var("ZORVA_PROTECTION_IP_FILTER")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    if let Some(paths) = std::env::var_os("ZORVA_PROTECTION_CANARY_DIRS") {
        config.protection_canary_dirs = std::env::split_paths(&paths)
            .filter(|path| !path.as_os_str().is_empty())
            .collect();
        if !config.protection_canary_dirs.is_empty()
            && (!config.protection_ip_filter
                || config.protection_data_dir.is_none()
                || config
                    .protection_canary_dirs
                    .iter()
                    .any(|path| !path.is_absolute()))
        {
            return Err("ZORVA_PROTECTION_CANARY_DIRS requires absolute paths, protection data, and the unified IP filter".into());
        }
    }
    config.protection_snapshot_paths = match (
        std::env::var_os("ZORVA_PROTECTION_SNAPSHOT_SOURCE").map(PathBuf::from),
        std::env::var_os("ZORVA_PROTECTION_SNAPSHOT_DIRECTORY").map(PathBuf::from),
    ) {
        (None, None) => None,
        (Some(source), Some(directory))
            if source.is_absolute() && directory.is_absolute() && config.protection_data_dir.is_some() =>
        {
            Some((source, directory))
        }
        _ => return Err("Btrfs rollback requires absolute source and snapshot directory paths and enabled endpoint protection".into()),
    };
    config.protection_feed_public_key = std::env::var("ZORVA_PROTECTION_FEED_PUBLIC_KEY").ok();
    config.protection_block_dns_bypass = std::env::var("ZORVA_PROTECTION_BLOCK_DNS_BYPASS")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    if config.protection_block_dns_bypass
        && (!config.protection_ip_filter || config.protection_dns_upstream.is_none())
    {
        return Err(
            "ZORVA_PROTECTION_BLOCK_DNS_BYPASS requires the protection firewall and DNS filter"
                .into(),
        );
    }
    config.protection_process_monitor = std::env::var("ZORVA_PROTECTION_PROCESS_MONITOR")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    config.protection_network_attribution = std::env::var("ZORVA_PROTECTION_NETWORK_ATTRIBUTION")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    if let Ok(raw) = std::env::var("ZORVA_PROTECTION_INJECTION_ALLOWLIST") {
        config.protection_injection_allowlist = raw
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_owned)
            .collect();
    }
    config.protection_event_sync = std::env::var("ZORVA_SYNC_PROTECTION_EVENTS")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    Ok(())
}

/// Unix domain socket for local IPC. Other platforms serve loopback TCP instead.
#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "Windows returns None, so the Option is part of the shared signature"
)]
fn default_socket_path() -> Option<PathBuf> {
    Some(PathBuf::from(DEFAULT_SERVICE_SOCKET))
}

/// Windows has no Unix domain socket here, so the agent serves loopback TCP.
#[cfg(not(unix))]
fn default_socket_path() -> Option<PathBuf> {
    None
}

/// Location of the offline policy file when `ZORVA_LOCAL_POLICY_PATH` is unset.
#[cfg(not(windows))]
fn default_local_policy_path() -> PathBuf {
    PathBuf::from("/etc/zorva/agent-policy.json")
}

/// Location of the offline policy file under the machine-wide `ProgramData` folder.
#[cfg(windows)]
fn default_local_policy_path() -> PathBuf {
    std::env::var_os("PROGRAMDATA")
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from)
        .join("Zorva")
        .join("agent-policy.json")
}

/// Splits FIM paths on commas and legacy colons.
#[cfg(unix)]
fn parse_fim_paths(paths: &std::ffi::OsStr) -> Result<Vec<PathBuf>, &'static str> {
    let paths: Vec<_> = paths
        .as_bytes()
        .split(|byte| matches!(byte, b',' | b':'))
        .filter(|path| !path.is_empty())
        .map(|path| PathBuf::from(std::ffi::OsString::from_vec(path.to_vec())))
        .collect();
    if paths.iter().any(|path| !path.is_absolute()) {
        return Err("ZORVA_PROTECTION_FIM_PATHS requires absolute paths");
    }
    Ok(paths)
}

/// Splits FIM paths on commas only, because Windows drive letters contain a colon.
#[cfg(not(unix))]
fn parse_fim_paths(paths: &std::ffi::OsStr) -> Result<Vec<PathBuf>, &'static str> {
    let text = paths
        .to_str()
        .ok_or("ZORVA_PROTECTION_FIM_PATHS must be valid UTF-8 on this platform")?;
    let paths: Vec<PathBuf> = text
        .split(',')
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .collect();
    if paths.iter().any(|path| !path.is_absolute()) {
        return Err("ZORVA_PROTECTION_FIM_PATHS requires absolute paths");
    }
    Ok(paths)
}

#[cfg(all(test, not(unix)))]
mod non_unix_tests {
    use super::parse_fim_paths;
    use std::ffi::OsStr;
    use std::path::PathBuf;

    #[test]
    fn fim_paths_keep_drive_letters_and_split_on_commas() {
        assert_eq!(
            parse_fim_paths(OsStr::new(r"C:\Windows,D:\data")).unwrap(),
            [r"C:\Windows", r"D:\data"].map(PathBuf::from)
        );
        assert!(parse_fim_paths(OsStr::new(r"C:\Windows,relative")).is_err());
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{parse_fim_paths, parse_telemetry_spool_limit};
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::PathBuf;

    #[test]
    fn telemetry_spool_limit_requires_positive_integer_bytes() {
        assert_eq!(parse_telemetry_spool_limit("1024").unwrap().get(), 1024);
        for invalid in ["0", "-1", "1MiB", "", "18446744073709551616"] {
            assert!(parse_telemetry_spool_limit(invalid).is_err());
        }
    }

    #[test]
    fn fim_paths_accept_comma_and_legacy_colon_separators() {
        assert_eq!(
            parse_fim_paths(OsStr::new("/etc/sudoers.d,/etc/pam.d:/usr/local/bin")).unwrap(),
            ["/etc/sudoers.d", "/etc/pam.d", "/usr/local/bin"].map(PathBuf::from)
        );
        assert!(parse_fim_paths(OsStr::new("/etc/sudoers.d,relative")).is_err());
        assert_eq!(
            parse_fim_paths(OsStr::new(",:")).unwrap(),
            Vec::<PathBuf>::new()
        );
        let non_utf8 = OsString::from_vec(b"/tmp/\xff,/etc/pam.d".to_vec());
        let parsed = parse_fim_paths(&non_utf8).unwrap();
        assert_eq!(
            parsed[0],
            PathBuf::from(OsString::from_vec(b"/tmp/\xff".to_vec()))
        );
        assert_eq!(parsed[1], PathBuf::from("/etc/pam.d"));
    }
}

/// Runs a Windows service command. Returns `None` for a normal run.
#[cfg(windows)]
fn windows_service_command() -> Option<Result<(), Box<dyn std::error::Error>>> {
    match std::env::args().nth(1)?.as_str() {
        zorva_agent::windows_host::SERVICE_ARGUMENT => Some(run_windows_service()),
        "--install-service" => Some(install_windows_service()),
        "--prepare-data-folder" => Some(prepare_data_folder()),
        "--uninstall-service" => Some(uninstall_windows_service()),
        "--sign-in" => Some(show_sign_in()),
        _ => None,
    }
}

/// Runs the agent under the Service Control Manager until the service is stopped.
#[cfg(windows)]
fn run_windows_service() -> Result<(), Box<dyn std::error::Error>> {
    zorva_agent::windows_host::run_as_service(|stop_requests, ready| {
        init_tracing();
        let folder = zorva_agent::windows_host::program_data_dir();
        // Do not write diagnostics to a directory that failed verification.
        if zorva_agent::windows_acl::verify_private_folder(&folder).is_err() {
            return 1;
        }
        let outcome = {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())
        }
        .and_then(|runtime| {
            let mut config = build_config().map_err(|error| error.to_string())?;
            // Service mode publishes read-only status on the named pipe and no HTTP API.
            config.status_pipe =
                Some(zorva_ipc::windows_status::WINDOWS_STATUS_PIPE_NAME.to_owned());
            // Enrollment requests come only from the protected folder. The status pipe stays read-only.
            config.enrollment_mailbox =
                Some(folder.join(zorva_ipc::windows_enrollment::ENROLLMENT_MAILBOX_DIR));
            // Firewall reviews use their own admin-only folder, which also holds the audit log.
            config.firewall_mailbox =
                Some(folder.join(zorva_ipc::windows_firewall::FIREWALL_MAILBOX_DIR));
            if config.state_path.as_deref().and_then(Path::parent) != Some(folder.as_path()) {
                return Err("Service state must stay in the protected Zorva directory".to_owned());
            }
            // Axum first polls this future after the listener binds.
            let stop = async move {
                ready();
                let _ = stop_requests.await;
            };
            runtime
                .block_on(zorva_agent::serve_until(config, stop))
                .map_err(|error| error.to_string())
        });
        match outcome {
            Ok(()) => 0,
            Err(message) => {
                zorva_agent::windows_host::record_startup_failure(&message);
                1
            }
        }
    })?;
    Ok(())
}

/// Creates or verifies the protected data folder. The MSI runs this before it installs the service.
///
/// A new folder gets a private DACL. An existing folder is checked, and the install fails
/// if the check fails, so a service never starts on an unprotected folder.
#[cfg(windows)]
fn prepare_data_folder() -> Result<(), Box<dyn std::error::Error>> {
    let folder = zorva_agent::windows_host::program_data_dir();
    zorva_agent::windows_acl::prepare_directory(&folder)?;
    Ok(())
}

/// Creates the protected data folder and registers the service. Run as Administrator.
#[cfg(windows)]
fn install_windows_service() -> Result<(), Box<dyn std::error::Error>> {
    let folder = zorva_agent::windows_host::program_data_dir();
    zorva_agent::windows_acl::prepare_directory(&folder)?;
    let executable = std::env::current_exe()?;
    zorva_agent::windows_host::install(&executable)?;
    if let Err(error) = zorva_agent::windows_sign_in::register(&executable) {
        zorva_agent::windows_host::uninstall()?;
        return Err(error.into());
    }
    println!(
        "Registered the Zorva agent service and its sign-in status view. Data folder: {}",
        folder.display()
    );
    Ok(())
}

/// Removes the service registration. The data folder and device identity are kept.
#[cfg(windows)]
fn uninstall_windows_service() -> Result<(), Box<dyn std::error::Error>> {
    zorva_agent::windows_host::uninstall()?;
    zorva_agent::windows_sign_in::unregister()?;
    println!("Removed the Zorva agent service and its sign-in status view.");
    Ok(())
}

/// Shows the device status in a message box. Runs at each interactive sign-in.
#[cfg(windows)]
fn show_sign_in() -> Result<(), Box<dyn std::error::Error>> {
    let text = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(zorva_agent::windows_sign_in::status_text());
    zorva_agent::windows_sign_in::show_dialog(&text)?;
    Ok(())
}
