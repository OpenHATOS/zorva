//! Zorva command-line interface (`zorva-cli`).
//!
//! Communicates with the local `zorvad` daemon over IPC.
#[cfg(any(windows, test))]
mod firewall_trial;
mod ocsf_log;
#[cfg(target_os = "linux")]
mod proc_snapshot;
#[cfg(target_os = "linux")]
mod run_script;
#[cfg(target_os = "linux")]
pub mod triage;
#[cfg(any(windows, test))]
mod windows_enroll;
#[cfg(any(windows, test))]
mod windows_firewall;
#[cfg(any(windows, test))]
pub mod windows_triage;

use clap::{Parser, Subcommand, ValueEnum};
use std::fmt::Write as _;
use std::path::PathBuf;
use zorva_ipc::{DEFAULT_SERVICE_URL, LocalServiceClient, UnenrollRequest};
#[cfg(not(windows))]
use zorva_ipc::{DefaultUserSecretStore, EnrollRequest, UserSecretStore as _};

/// Command-line interface for managing a device via the local `OpenHATOS` MDM service.
#[derive(Debug, Parser)]
#[command(
    name = "zorva-cli",
    version,
    about = "Zorva device management and endpoint protection"
)]
pub struct Cli {
    /// Base URL of the local `zorvad` IPC endpoint.
    #[arg(long, env = "MDM_SERVICE_URL", default_value = DEFAULT_SERVICE_URL)]
    pub service_url: String,

    /// Emit machine-readable JSON to stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Available CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Display local device, enrollment, and security patch status.
    /// On Windows, shows the read-only status published by the agent service.
    Status,
    /// Show telemetry policy or sample local host metrics.
    Telemetry {
        /// Show a local metrics sample instead of the applied policy.
        #[command(subcommand)]
        action: Option<TelemetryAction>,
    },
    /// Collect a local incident triage archive.
    #[cfg(any(target_os = "linux", windows))]
    Triage {
        /// Path for the new gzip-compressed archive.
        #[arg(long)]
        output: PathBuf,
    },
    /// Download an install script one time, check it, and start it.
    ///
    /// The command compares the script with the hash lists. If the policy of an enrolled
    /// computer permits it, the command also waits for an analysis by the server.
    #[cfg(target_os = "linux")]
    RunScript(run_script::RunScriptArgs),
    /// Inspect local protection or scan a file.
    Protect {
        /// Protection action.
        #[command(subcommand)]
        action: ProtectionCommand,
    },
    /// Inspect software and firmware inventory.
    Inventory {
        /// Inventory to display.
        #[command(subcommand)]
        action: InventoryAction,
    },
    /// Enable host network isolation. Use a local console.
    Isolate,
    /// Release host network isolation.
    Unisolate,
    /// Display installed packages, available updates, and unapplied security advisories.
    #[command(hide = true)]
    Packages {
        /// Show only unapplied security advisories and security-related updates.
        #[arg(long)]
        security_only: bool,
    },
    /// Display installed Flatpak applications, remotes, and available updates.
    #[command(hide = true)]
    Flatpaks,
    /// Display hardware firmware inventory, pending LVFS updates, and HSI level.
    #[command(hide = true)]
    Firmware,
    /// Configure the local service to enroll with a remote `mdm-api` server using an enrollment code or `--api-url`.
    Enroll {
        /// Compact enrollment code from the admin console. Use `-` to read it from stdin.
        #[arg(value_name = "CODE")]
        code: Option<String>,
        /// Base URL of the remote `mdm-api` server.
        #[arg(long)]
        api_url: Option<String>,
    },
    /// Review, then give local consent to turn on one Windows Firewall profile. Windows only.
    /// This command records consent without a firewall write.
    EnableFirewall {
        /// Ask for approval of one change. Omit for a read-only preview.
        #[arg(long)]
        request_approval: bool,
        /// Profile to review: `domain`, `private` or `public`.
        #[arg(value_name = "PROFILE")]
        profile: String,
    },
    /// Turn on one Windows Firewall profile for a trial with local recovery. Opt-in. Windows only.
    /// Recovery is scheduled before the change. It reverts the change unless the code is typed in
    /// time, and after a restart.
    FirewallTrial {
        /// Trial action.
        #[command(subcommand)]
        action: FirewallTrialAction,
    },
    /// Trigger an immediate sync with the configured remote `mdm-api` server.
    Sync,
    /// Unenroll this device using a server-issued, time-bound token.
    Unenroll {
        /// Single-use unenrollment token issued by `mdm-api`.
        #[arg(long, env = "MDM_UNENROLL_TOKEN")]
        token: String,
    },
    /// Inspect RFC-0002 security checks, fix steps, and catalog (works offline from cache).
    Checks {
        /// Optional checks subcommand (defaults to listing checks with failing first).
        #[command(subcommand)]
        action: Option<ChecksAction>,
    },
    /// Inspect overlay `WireGuard` mesh networking status.
    Net {
        /// Net subcommand.
        #[command(subcommand)]
        action: NetAction,
    },
    /// Manage short-lived internal `MagicDNS` TLS certificates.
    Cert {
        /// Cert subcommand.
        #[command(subcommand)]
        action: CertAction,
    },
}

/// Actions under `zorva-cli firewall-trial`.
#[derive(Debug, Subcommand)]
pub enum FirewallTrialAction {
    /// Review, give local consent, then turn on one profile with recovery in place.
    Enable {
        /// Profile to turn on: `domain`, `private` or `public`.
        #[arg(value_name = "PROFILE")]
        profile: String,
    },
    /// Revert an unconfirmed trial now.
    Recover,
    /// Check for a reboot or an expired deadline.
    #[command(hide = true)]
    RecoverDue,
    /// Clear the suspension after repeated failed trials.
    ClearSuspension,
}

/// Telemetry actions.
#[derive(Debug, Subcommand)]
pub enum TelemetryAction {
    /// Sample local metrics without requiring enrollment.
    Metrics,
}

/// Subcommands under `zorva-cli inventory`.
#[derive(Debug, Subcommand)]
pub enum InventoryAction {
    /// Display installed packages, available updates, and security advisories.
    Packages {
        /// Show only unapplied security advisories and security-related updates.
        #[arg(long)]
        security_only: bool,
    },
    /// Display installed Flatpak applications, remotes, and available updates.
    Flatpaks,
    /// Display hardware firmware inventory, pending LVFS updates, and HSI level.
    Firmware,
    /// Download and validate an OSV export for later offline use.
    RefreshVulns {
        /// HTTPS URL of an OSV JSON export.
        #[arg(long, value_name = "URL")]
        osv_url: String,
        /// Cache file to replace after the download validates.
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
        /// Optional HTTPS URL of a CISA KEV catalog or CVE list.
        #[arg(long, env = "ZORVA_KEV_URL", value_name = "URL")]
        kev_url: Option<String>,
    },
    /// Show local package advisories, or match installed packages against a feed.
    Vulns {
        /// Path to a JSON array of advisory records.
        #[arg(long, value_name = "PATH")]
        advisories: Option<PathBuf>,
        /// Path to an OSV JSON export instead of the advisory array.
        #[arg(long, value_name = "PATH")]
        osv: Option<PathBuf>,
        /// HTTPS URL of an OSV JSON export to fetch.
        #[arg(long, value_name = "URL")]
        osv_url: Option<String>,
        /// Path to a known-exploited CVE list that annotates the feed.
        #[arg(long, value_name = "PATH")]
        kev: Option<PathBuf>,
        /// HTTPS URL of a known-exploited CVE list to fetch.
        #[arg(long, value_name = "URL")]
        kev_url: Option<String>,
    },
}

/// Subcommands under `zorva-cli cert`.
#[derive(Debug, Subcommand)]
pub enum CertAction {
    /// Issue a short-lived certificate for a `MagicDNS` FQDN.
    Issue {
        /// Target FQDN (e.g., `ws-01.mesh.internal`).
        fqdn: String,
        /// Base64-encoded raw 32-byte Ed25519 service public key.
        #[arg(long)]
        public_key_b64: String,
        /// Certificate validity in hours (default: 24).
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..=168))]
        ttl_hours: Option<i64>,
    },
    /// Show the local device certificate and its expiration time.
    Status,
}

/// Output formats for protection events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EventFormat {
    /// Human-readable one-line summaries.
    Text,
    /// Newline-delimited OCSF JSON.
    Ocsf,
}

/// Subcommands under `zorva-cli net`.
#[derive(Debug, Subcommand)]
pub enum NetAction {
    /// Show the overlay address and the applied mesh rules and peers.
    Status,
}

/// Subcommands under `zorva-cli checks`.
#[derive(Debug, Subcommand)]
pub enum ChecksAction {
    /// List cached check results (failing checks first) with severity and mode.
    List,
    /// Show why a check matters, observed status, and fix steps.
    Show {
        /// Check identifier (e.g., `disk.root_encrypted`).
        id: String,
    },
    /// Trigger immediate local check re-evaluation and print updated results.
    Run,
    /// Print the agent's registered check catalog as JSON.
    Catalog,
}

/// Local endpoint protection actions on the agent socket.
#[derive(Debug, Subcommand)]
pub enum ProtectionCommand {
    /// Show local protection status.
    Status,
    /// Configure USB reporting decisions or opt-in allowlist / read-only enforcement.
    Usb {
        /// Policy mode: off, audit, allowlist, or `read_only`.
        #[arg(long, default_value = "audit")]
        mode: String,
        /// Allowed VID:PID pair; repeat to add entries. Omit to clear the list.
        #[arg(long = "allow")]
        allowlist: Vec<String>,
        /// Show proposed decisions and affected devices without saving the policy.
        #[arg(long)]
        preview: bool,
        /// Opt in to local USB allowlist (`USBGuard`) or `read_only` block-device enforcement (requires `--confirm-snapshot`).
        #[arg(long)]
        enforce: bool,
        /// Snapshot digest from `--preview` confirming an enforcing change.
        #[arg(long = "confirm-snapshot")]
        confirm_snapshot_id: Option<String>,
        /// Local recovery method (for example `ssh`, `serial`, or `local-console`) when devices would be blocked.
        #[arg(long = "recovery")]
        recovery_method: Option<String>,
        /// Safely restore Zorva's recorded `USBGuard` state without touching foreign rules.
        #[arg(long)]
        recover: bool,
    },
    /// Enable host network isolation. Use a local console.
    Isolate,
    /// Release host network isolation.
    Unisolate,
    /// Reject or allow direct DNS traffic and connections to known encrypted DNS resolvers.
    DnsBypass {
        /// DNS bypass action.
        #[command(subcommand)]
        action: DnsBypassAction,
    },
    /// List or change local protection rules.
    Rules {
        /// Rule action.
        #[command(subcommand)]
        action: ProtectionRuleAction,
    },
    /// List the bundled Sigma rules and their ATT&CK techniques.
    Sigma,
    /// Show recent local protection events.
    Events {
        /// Maximum number of events to return.
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Output format for the events.
        #[arg(long, value_enum, default_value_t = EventFormat::Text)]
        format: EventFormat,
        /// Append OCSF JSON lines to this file, rotating at 8 MiB to `<path>.1`.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// List processes recently observed by endpoint protection.
    Processes {
        /// Maximum number of processes to return.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Manage local threat feeds.
    Feeds {
        /// Threat feed action.
        #[command(subcommand)]
        action: ProtectionFeedAction,
    },
    /// List the monitored Linux startup and scheduled configuration entries.
    Persistence,
    /// Scan a file as the local administrator.
    Scan {
        /// File to scan.
        path: PathBuf,
        /// Quarantine the file if the engine detects a threat.
        #[arg(long)]
        quarantine: bool,
    },
    /// Inspect quarantined files or restore a file.
    Quarantine {
        /// Quarantine action.
        #[command(subcommand)]
        action: QuarantineCommand,
    },
    /// Manage local Btrfs rollback snapshots.
    Rollback {
        /// Snapshot action.
        #[command(subcommand)]
        action: RollbackCommand,
    },
}

/// Local threat feed actions.
#[derive(Debug, Subcommand)]
pub enum ProtectionFeedAction {
    /// Refresh the threat indicators configured on the agent.
    Update,
    /// Verify and apply a signed threat feed bundle.
    Apply {
        /// JSON file with the payload string and detached signature.
        bundle: PathBuf,
    },
}

/// Local DNS bypass protection actions.
#[derive(Debug, Subcommand)]
pub enum DnsBypassAction {
    /// Enable DNS bypass protection.
    Enable,
    /// Disable DNS bypass protection.
    Disable,
}

/// Indicator kinds for local rules.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProtectionRuleKind {
    /// IP address or CIDR range.
    Ip,
    /// Fully qualified domain name.
    Fqdn,
    /// URL whose host is matched.
    Url,
    /// SHA-256 file digest.
    Sha256,
    /// Absolute executable path for per-application local egress rules.
    Executable,
}

impl From<ProtectionRuleKind> for zorva_core::protection::RuleKind {
    fn from(kind: ProtectionRuleKind) -> Self {
        match kind {
            ProtectionRuleKind::Ip => Self::Ip,
            ProtectionRuleKind::Fqdn => Self::Fqdn,
            ProtectionRuleKind::Url => Self::Url,
            ProtectionRuleKind::Sha256 => Self::Sha256,
            ProtectionRuleKind::Executable => Self::Executable,
        }
    }
}

/// Fields for a new local rule.
#[derive(Debug, clap::Args)]
pub struct ProtectionRuleArgs {
    /// Indicator kind.
    kind: ProtectionRuleKind,
    /// Indicator value.
    value: String,
    /// Reason for the rule.
    #[arg(long)]
    reason: Option<String>,
}

/// Local protection rule actions.
#[derive(Debug, Subcommand)]
pub enum ProtectionRuleAction {
    /// List local allow and block rules.
    List,
    /// Add a local block rule.
    Block(ProtectionRuleArgs),
    /// Add a local allow rule.
    Allow(ProtectionRuleArgs),
    /// Remove a local rule by ID.
    Remove {
        /// Rule UUID.
        id: uuid::Uuid,
    },
}

/// Actions for local Btrfs rollback snapshots.
#[derive(Debug, Subcommand)]
pub enum RollbackCommand {
    /// List local snapshots and their IDs.
    List,
    /// Create a read-only snapshot of the configured subvolume.
    Create {
        /// Reason for the snapshot.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Restore a file from a snapshot, replacing any file at the target path.
    Restore {
        /// Snapshot ID.
        snapshot_id: String,
        /// Absolute path of the file within the snapshot source subvolume.
        target_path: String,
    },
}

/// Actions for files held in local quarantine.
#[derive(Debug, Subcommand)]
pub enum QuarantineCommand {
    /// List quarantined files and their IDs.
    List,
    /// Restore a quarantined file to its original path.
    Restore {
        /// Quarantine entry ID.
        id: uuid::Uuid,
        /// Allow this exact file hash so the watcher does not quarantine it again.
        #[arg(long)]
        allowlist_hash: bool,
    },
}

/// Errors produced by CLI execution.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Local service IPC call failed.
    #[error(transparent)]
    Ipc(#[from] zorva_ipc::IpcError),

    /// Invalid enrollment code or arguments.
    #[error("{0}")]
    InvalidArgs(String),

    /// Enrolment through the Windows service did not complete.
    #[error("{0}")]
    Enrollment(String),

    /// A Windows Firewall review or approval did not complete. Nothing was changed.
    #[error("{0}")]
    Firewall(String),

    /// The script of `run-script` ended, or it did not start. The value is the exit code.
    #[error("the script ended with exit code {0}")]
    ScriptExit(u8),

    /// Failed to serialize JSON output.
    #[error("failed to format JSON output: {0}")]
    Json(#[from] serde_json::Error),

    /// Failed to read or write a local file.
    #[error("file operation failed: {0}")]
    Io(#[from] std::io::Error),

    /// The Windows agent status could not be read.
    #[cfg(windows)]
    #[error(transparent)]
    WindowsStatus(#[from] zorva_ipc::windows_status::WindowsStatusError),

    /// The triage collection task could not complete.
    #[error("triage collection task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// Executes a parsed [`Cli`] command and returns formatted output for stdout.
///
/// # Errors
///
/// Returns [`CliError`] if the local service is unreachable or returns an error.
#[expect(
    clippy::too_many_lines,
    reason = "Top-level CLI command dispatcher covering status, inventory, enroll, sync, and checks"
)]
pub async fn run(cli: Cli) -> Result<String, CliError> {
    #[cfg(windows)]
    if let Command::FirewallTrial { action } = cli.command {
        let json = cli.json;
        return tokio::task::spawn_blocking(move || run_windows_firewall_trial(action, json))
            .await
            .map_err(|_| CliError::Firewall("Trial interrupted. Check local recovery.".into()))?;
    }
    let client = LocalServiceClient::new(cli.service_url)?;

    match cli.command {
        #[cfg(windows)]
        Command::Status => run_windows_status(cli.json).await,
        #[cfg(not(windows))]
        Command::Status => run_status(&client, cli.json).await,
        #[cfg(not(windows))]
        Command::Telemetry { action } => run_telemetry(&client, action, cli.json).await,
        #[cfg(windows)]
        Command::Telemetry { .. } => Err(CliError::InvalidArgs(
            "Telemetry is not available on Windows.".to_owned(),
        )),
        #[cfg(target_os = "linux")]
        Command::Triage { output } => triage::collect(&client, output, cli.json).await,
        #[cfg(windows)]
        Command::Triage { output } => windows_triage::collect(output, cli.json).await,
        #[cfg(target_os = "linux")]
        Command::RunScript(args) => {
            Err(CliError::ScriptExit(run_script::run(&client, args).await?))
        }
        action @ (Command::Isolate | Command::Unisolate) => {
            run_isolation(&client, matches!(action, Command::Isolate), cli.json).await
        }
        Command::Protect { action } => match action {
            ProtectionCommand::Status => {
                let status = client.protection_status().await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&status)?)
                } else {
                    Ok(format!(
                        "Protection: {:?}\nExecution guard: {}\n{}",
                        status.protection_status,
                        status.engine_health.execution_guard_summary(),
                        format_usb_policy(status.usb_policy.as_ref())
                    ))
                }
            }
            ProtectionCommand::Usb {
                mode,
                allowlist,
                preview,
                enforce,
                confirm_snapshot_id,
                recovery_method,
                recover,
            } => {
                if recover {
                    let result = client.recover_usb_policy().await?;
                    return if cli.json {
                        Ok(serde_json::to_string_pretty(&result)?)
                    } else {
                        Ok(format!(
                            "USBGuard recovery: {}\nRestored: {}\nConflict: {}\n{}",
                            match result.enforcement_state {
                                zorva_core::protection::UsbEnforcementState::Inactive => "inactive",
                                zorva_core::protection::UsbEnforcementState::Active => "active",
                                zorva_core::protection::UsbEnforcementState::Degraded => "degraded",
                                zorva_core::protection::UsbEnforcementState::Conflict => "conflict",
                            },
                            if result.restored { "yes" } else { "no" },
                            if result.conflict { "yes" } else { "no" },
                            result.message
                        ))
                    };
                }
                let update = zorva_core::protection::UsbPolicyUpdate {
                    mode,
                    allowlist,
                    enforce,
                    confirm_snapshot_id,
                    recovery_method,
                };
                if preview {
                    let result = client.preview_usb_policy(&update).await?;
                    return if cli.json {
                        Ok(serde_json::to_string_pretty(&result)?)
                    } else {
                        Ok(result.summary())
                    };
                }
                let policy = client.set_usb_policy(&update).await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&policy)?)
                } else {
                    Ok(policy.summary())
                }
            }
            action @ (ProtectionCommand::Isolate | ProtectionCommand::Unisolate) => {
                run_isolation(
                    &client,
                    matches!(action, ProtectionCommand::Isolate),
                    cli.json,
                )
                .await
            }
            ProtectionCommand::DnsBypass { action } => {
                let status = client
                    .set_dns_bypass_protection(matches!(action, DnsBypassAction::Enable))
                    .await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&status)?)
                } else if status.engine_health.dns_bypass_protection_active {
                    Ok("DNS bypass protection enabled".to_owned())
                } else {
                    Ok("DNS bypass protection disabled".to_owned())
                }
            }
            ProtectionCommand::Rules { action } => {
                run_protection_rules(&client, action, cli.json).await
            }
            ProtectionCommand::Events {
                limit,
                format,
                output,
            } => {
                let events = client.protection_events(limit).await?;
                if cli.json {
                    return Ok(serde_json::to_string_pretty(&events)?);
                }
                if let Some(path) = output {
                    if format != EventFormat::Ocsf {
                        return Err(CliError::InvalidArgs(
                            "--output requires --format ocsf".to_owned(),
                        ));
                    }
                    let jsonl = zorva_core::protection::ocsf::to_jsonl(&events)?;
                    ocsf_log::append(path.as_path(), &jsonl, ocsf_log::DEFAULT_MAX_BYTES)?;
                    return Ok(format!(
                        "Wrote {} OCSF events to {}",
                        events.len(),
                        path.display()
                    ));
                }
                if format == EventFormat::Ocsf {
                    Ok(zorva_core::protection::ocsf::to_jsonl(&events)?)
                } else {
                    Ok(format_protection_events(&events))
                }
            }
            ProtectionCommand::Processes { limit } => {
                let processes = client.protection_processes(limit).await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&processes)?)
                } else if processes.is_empty() {
                    Ok("No processes recorded.".to_owned())
                } else {
                    Ok(processes
                        .iter()
                        .map(|process| {
                            format!("PID {} PPID {} {}", process.pid, process.ppid, process.comm)
                        })
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
            }
            ProtectionCommand::Sigma => {
                let rules = zorva_core::protection::sigma::baseline_rules()
                    .map_err(|err| CliError::InvalidArgs(err.to_string()))?;
                if cli.json {
                    let rendered: Vec<serde_json::Value> = rules
                        .iter()
                        .map(|rule| {
                            serde_json::json!({
                                "id": rule.id,
                                "title": rule.title,
                                "techniques": rule.techniques(),
                            })
                        })
                        .collect();
                    Ok(serde_json::to_string_pretty(&rendered)?)
                } else {
                    let mut out = String::new();
                    for rule in &rules {
                        let _ = writeln!(
                            out,
                            "{} [{}] {}",
                            rule.id,
                            rule.techniques().join(","),
                            rule.title
                        );
                    }
                    Ok(out)
                }
            }
            ProtectionCommand::Feeds { action } => {
                run_protection_feeds(&client, action, cli.json).await
            }
            ProtectionCommand::Persistence => {
                let entries = client.protection_persistence().await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&entries)?)
                } else if entries.is_empty() {
                    Ok("No persistence baseline entries recorded.".to_owned())
                } else {
                    Ok(entries
                        .iter()
                        .map(|entry| {
                            format!(
                                "[{}] {} ({}) - {}",
                                entry.vector, entry.path, entry.sha256, entry.summary
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n"))
                }
            }
            ProtectionCommand::Quarantine { action } => match action {
                QuarantineCommand::List => {
                    let entries = client.protection_quarantine().await?;
                    if cli.json {
                        Ok(serde_json::to_string_pretty(&entries)?)
                    } else if entries.is_empty() {
                        Ok("No quarantined files".to_owned())
                    } else {
                        Ok(entries
                            .iter()
                            .map(|entry| {
                                format!(
                                    "{}  {}  {}",
                                    entry.id, entry.original_path, entry.rule_name
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n"))
                    }
                }
                QuarantineCommand::Restore { id, allowlist_hash } => {
                    let entry = client
                        .protection_restore_quarantine(
                            id,
                            &zorva_core::protection::RestoreRequest { allowlist_hash },
                        )
                        .await?;
                    if cli.json {
                        Ok(serde_json::to_string_pretty(&entry)?)
                    } else {
                        Ok(format!("Restored {} to {}", entry.id, entry.original_path))
                    }
                }
            },
            ProtectionCommand::Rollback { action } => run_rollback(&client, action, cli.json).await,
            ProtectionCommand::Scan { path, quarantine } => {
                let path = path
                    .canonicalize()
                    .map_err(|err| CliError::InvalidArgs(format!("{}: {err}", path.display())))?;
                let path = path.into_os_string().into_string().map_err(|_| {
                    CliError::InvalidArgs("scan path must be valid UTF-8".to_owned())
                })?;
                let report = client
                    .protection_scan(&zorva_core::protection::ScanRequest {
                        path,
                        quarantine_if_malicious: quarantine,
                    })
                    .await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&report)?)
                } else if let Some(id) = report.quarantined_id {
                    Ok(format!(
                        "{:?}: {} (quarantine {id})",
                        report.verdict, report.path
                    ))
                } else {
                    Ok(format!("{:?}: {}", report.verdict, report.path))
                }
            }
        },
        Command::Packages { security_only }
        | Command::Inventory {
            action: InventoryAction::Packages { security_only },
        } => {
            let report = client.package_inventory(security_only).await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&report)?)
            } else if report.inventory_reported == Some(false) {
                Ok(
                    "RPM inventory unavailable; no package inventory has been collected."
                        .to_owned(),
                )
            } else {
                let mut output = format_packages_output(&report.inventory);
                if let Some(warning) = rpm_inventory_warning(&report) {
                    let _ = write!(output, "\nWarning: {warning}");
                }
                Ok(output)
            }
        }
        Command::Flatpaks
        | Command::Inventory {
            action: InventoryAction::Flatpaks,
        } => {
            let inv = client.flatpaks().await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&inv)?)
            } else {
                Ok(format_flatpaks_output(&inv))
            }
        }
        Command::Firmware
        | Command::Inventory {
            action: InventoryAction::Firmware,
        } => {
            let inv = client.firmware().await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&inv)?)
            } else {
                Ok(format_firmware_output(&inv))
            }
        }
        Command::Inventory {
            action:
                InventoryAction::RefreshVulns {
                    osv_url,
                    output,
                    kev_url,
                },
        } => {
            if output.file_name().is_some_and(|name| name == "kev.json") {
                return Err(CliError::InvalidArgs(
                    "OSV cache cannot be named kev.json; that name is reserved for the KEV catalog"
                        .to_owned(),
                ));
            }
            let text = fetch_feed(&osv_url).await?;
            zorva_core::protection::advisories::advisories_from_osv_json(&text)
                .map_err(CliError::InvalidArgs)?;
            let kev = if let Some(url) = kev_url {
                let text = fetch_feed(&url).await?;
                zorva_core::protection::advisories::known_exploited_from_json(&text)
                    .map_err(CliError::InvalidArgs)?;
                Some(text)
            } else {
                None
            };
            write_advisory_caches(&output, &text, kev.as_deref())?;
            Ok(format!("Updated advisory cache {}", output.display()))
        }
        Command::Inventory {
            action:
                InventoryAction::Vulns {
                    advisories,
                    osv,
                    osv_url,
                    kev,
                    kev_url,
                },
        } => {
            use zorva_core::protection::advisories::{
                PackageSource, ecosystem_coverage, flatpak_version_known, inventory_software,
                match_scoped_advisories, rpm_source,
            };
            if advisories.is_none() && osv.is_none() && osv_url.is_none() {
                if kev.is_some() || kev_url.is_some() {
                    return Err(CliError::InvalidArgs(
                        "--kev and --kev-url require an advisory feed; the local report uses the agent's cached catalog".to_owned(),
                    ));
                }
                let report = client.package_advisories().await?;
                return if cli.json {
                    Ok(serde_json::to_string_pretty(&report)?)
                } else {
                    Ok(format_package_advisories(&report))
                };
            }
            let mut feed = match (advisories, osv, osv_url) {
                (Some(path), None, None) => {
                    let text = std::fs::read_to_string(&path)?;
                    if let Some(warning) = feed_file_age_warning(&path, "Advisory file") {
                        eprintln!("Warning: {warning}");
                    }
                    serde_json::from_str(&text)?
                }
                (None, Some(path), None) => {
                    let text = std::fs::read_to_string(&path)?;
                    if let Some(warning) = feed_file_age_warning(&path, "OSV file") {
                        eprintln!("Warning: {warning}");
                    }
                    zorva_core::protection::advisories::advisories_from_osv_json(&text)
                        .map_err(CliError::InvalidArgs)?
                }
                (None, None, Some(url)) => {
                    let text = fetch_feed(&url).await?;
                    eprintln!(
                        "Warning: The publication age of the downloaded OSV feed is not verified."
                    );
                    zorva_core::protection::advisories::advisories_from_osv_json(&text)
                        .map_err(CliError::InvalidArgs)?
                }
                _ => {
                    return Err(CliError::InvalidArgs(
                        "pass exactly one of --advisories, --osv or --osv-url".to_owned(),
                    ));
                }
            };
            let kev_text = match (kev, kev_url) {
                (Some(path), None) => {
                    let text = std::fs::read_to_string(&path)?;
                    if let Some(warning) =
                        feed_file_age_warning(&path, "Known-exploited catalog file")
                    {
                        eprintln!("Warning: {warning}");
                    }
                    Some(text)
                }
                (None, Some(url)) => {
                    let text = fetch_feed(&url).await?;
                    eprintln!(
                        "Warning: The publication age of the downloaded known-exploited catalog is not verified."
                    );
                    Some(text)
                }
                (None, None) => {
                    eprintln!(
                        "Warning: No separate known-exploited catalog was supplied; exploitation status may be incomplete."
                    );
                    None
                }
                _ => {
                    return Err(CliError::InvalidArgs(
                        "pass at most one of --kev or --kev-url".to_owned(),
                    ));
                }
            };
            if let Some(text) = kev_text {
                let known = zorva_core::protection::advisories::known_exploited_from_json(&text)
                    .map_err(CliError::InvalidArgs)?;
                zorva_core::protection::advisories::annotate_known_exploited(&mut feed, &known);
            }
            let report = client.package_inventory(false).await?;
            if let Some(warning) = rpm_inventory_warning(&report) {
                eprintln!("Warning: {warning}");
            }
            let rpm_available = report.inventory_reported != Some(false);
            let mut inv = report.inventory;
            if !rpm_available {
                inv.installed.clear();
            }
            let status = client.status().await?;
            let flatpaks = client.flatpaks().await.ok();
            let source = rpm_source(status.device.platform, &status.device.status.os_version);
            if let Some(inventory) = &flatpaks {
                eprintln!(
                    "On enrolled devices, recent user Flatpak reports are sent to the management server."
                );
                eprintln!(
                    "Warning: Other users’ private Flatpak installations may not be included."
                );
                if !inventory.apps_collected {
                    eprintln!(
                        "Warning: Flatpak application inventory was unavailable or not reported."
                    );
                }
                let apps = inventory
                    .apps
                    .iter()
                    .filter(|app| !flatpak_version_known(&app.version))
                    .count();
                let runtimes = inventory
                    .runtimes
                    .iter()
                    .filter(|runtime| {
                        runtime
                            .version
                            .as_deref()
                            .is_none_or(|version| !flatpak_version_known(version))
                    })
                    .count();
                if apps > 0 || runtimes > 0 {
                    eprintln!(
                        "Warning: {apps} Flatpak application(s) and {runtimes} runtime(s) lack a usable version and were not checked."
                    );
                }
                if !inventory.runtimes_collected {
                    eprintln!(
                        "Warning: Flatpak runtime inventory was not available for this report."
                    );
                }
                for user in &inventory.user_inventories {
                    eprintln!(
                        "User {} Flatpak inventory received {}.",
                        user.uid, user.received_at
                    );
                    if !user.apps_collected || !user.runtimes_collected {
                        eprintln!(
                            "Warning: User {} Flatpak inventory was incomplete.",
                            user.uid
                        );
                    }
                    let missing_apps = user
                        .apps
                        .iter()
                        .filter(|app| !flatpak_version_known(&app.version))
                        .count();
                    let missing_runtimes = user
                        .runtimes
                        .iter()
                        .filter(|runtime| {
                            runtime
                                .version
                                .as_deref()
                                .is_none_or(|version| !flatpak_version_known(version))
                        })
                        .count();
                    if missing_apps > 0 || missing_runtimes > 0 {
                        eprintln!(
                            "Warning: User {} has {missing_apps} Flatpak application(s) and {missing_runtimes} runtime(s) without a usable version.",
                            user.uid
                        );
                    }
                }
            } else {
                eprintln!("Warning: Flatpak inventory was not available for this report.");
            }
            let installed = inventory_software(&inv, flatpaks.as_ref(), &source);
            let mut sources = Vec::new();
            if rpm_available {
                sources.push(source);
            }
            if flatpaks.is_some() {
                sources.push(PackageSource::Flatpak);
            }
            let mut coverage = ecosystem_coverage(&feed, &sources);
            let missing_scopes =
                zorva_core::protection::advisories::sources_without_scoped_advisories(
                    &feed, &sources,
                );
            if !missing_scopes.is_empty() {
                eprintln!(
                    "Warning: The feed has no scoped advisory records for {missing_scopes:?}; coverage is unknown."
                );
            }
            zorva_core::protection::advisories::include_uncheckable_versions(
                &mut coverage,
                &installed,
                &feed,
            );
            if let Some(warning) = zorva_core::protection::advisories::unsupported_range_warning(
                &coverage.unsupported_range_advisories,
            ) {
                eprintln!("Warning: {warning}");
            }
            if coverage.unscoped_advisories > 0 || !coverage.ignored_ecosystems.is_empty() {
                eprintln!(
                    "Warning: {} advisories lack ecosystem information; {} feed ecosystems do not match the available inventory.",
                    coverage.unscoped_advisories,
                    coverage.ignored_ecosystems.len()
                );
                if !coverage.ignored_ecosystems.is_empty() {
                    let names: Vec<String> = coverage
                        .ignored_ecosystems
                        .iter()
                        .take(3)
                        .map(|name| name.chars().take(80).collect())
                        .collect();
                    eprintln!("Skipped ecosystem examples: {names:?}");
                }
            }
            let vulns = match_scoped_advisories(installed, &feed);
            if cli.json {
                Ok(serde_json::to_string_pretty(&vulns)?)
            } else {
                Ok(format_vulns_output(&vulns))
            }
        }
        #[cfg(windows)]
        Command::Enroll { code, api_url } => run_windows_enroll(code, api_url, cli.json).await,
        #[cfg(windows)]
        Command::EnableFirewall {
            profile,
            request_approval,
        } => run_windows_enable_firewall(&profile, request_approval, cli.json).await,
        #[cfg(not(windows))]
        Command::EnableFirewall { .. } => Err(CliError::InvalidArgs(
            "Windows Firewall changes run only on Windows. Nothing was changed.".to_owned(),
        )),
        #[cfg(windows)]
        Command::FirewallTrial { .. } => unreachable!("handled before IPC setup"),
        #[cfg(not(windows))]
        Command::FirewallTrial { .. } => Err(CliError::InvalidArgs(
            "Windows Firewall trials run only on Windows. Nothing was changed.".to_owned(),
        )),
        #[cfg(not(windows))]
        Command::Enroll { code, api_url } => {
            let status = if let Some(mut raw_code) = code {
                if raw_code == "-" {
                    raw_code.clear();
                    std::io::stdin().read_line(&mut raw_code).map_err(|err| {
                        CliError::InvalidArgs(format!("could not read enrollment code: {err}"))
                    })?;
                }
                let bundle = zorva_core::EnrollmentCodeBundle::decode_compact(&raw_code)
                    .map_err(CliError::InvalidArgs)?;
                client.enroll_with_code(&bundle).await?
            } else {
                let api_url = api_url.ok_or_else(|| {
                    CliError::InvalidArgs(
                        "provide either a compact enrollment <code> or --api-url <URL>".to_owned(),
                    )
                })?;
                // Read optional enrollment token from env or oo7 Secret Service rather than CLI args.
                let enrollment_token = std::env::var("MDM_ENROLLMENT_TOKEN").ok().or_else(|| {
                    DefaultUserSecretStore::default()
                        .get_secret("enrollment_token")
                        .ok()
                        .flatten()
                });
                client
                    .enroll(&EnrollRequest {
                        api_url,
                        enrollment_token,
                    })
                    .await?
            };
            if cli.json {
                Ok(serde_json::to_string_pretty(&status)?)
            } else {
                Ok(format!(
                    "Configured remote API: {}\nEnrollment: {:?}",
                    status.api_url.as_deref().unwrap_or("(none)"),
                    status.device.enrollment,
                ))
            }
        }
        Command::Sync => {
            let outcome = client.sync().await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&outcome)?)
            } else {
                Ok(format!(
                    "Synced: {} ({:?}) - {}",
                    outcome.remote_synced, outcome.enrollment, outcome.message
                ))
            }
        }
        Command::Unenroll { token } => run_unenroll(&client, token, cli.json).await,
        Command::Checks { action } => match action.unwrap_or(ChecksAction::List) {
            ChecksAction::List => {
                let checks = client.checks_results().await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&checks)?)
                } else {
                    Ok(format_checks_list(&checks))
                }
            }
            ChecksAction::Show { id } => {
                let checks = client.checks_results().await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&checks)?)
                } else {
                    format_check_detail(&checks, &id)
                }
            }
            ChecksAction::Run => {
                let checks = client.checks_run().await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&checks)?)
                } else {
                    Ok(format_checks_list(&checks))
                }
            }
            ChecksAction::Catalog => {
                let catalog = client.checks_catalog().await?;
                Ok(serde_json::to_string_pretty(&catalog)?)
            }
        },
        Command::Net { action } => match action {
            NetAction::Status => {
                let status = client.mesh_status().await?;
                if cli.json {
                    return Ok(serde_json::to_string_pretty(&status)?);
                }
                Ok(format_mesh_status(&status))
            }
        },
        Command::Cert { action } => match action {
            CertAction::Issue {
                fqdn,
                public_key_b64,
                ttl_hours,
            } => {
                let device_id = client.status().await?.device.id;
                let certificate = client
                    .issue_mesh_certificate(&zorva_core::MeshCertRequest {
                        device_id,
                        fqdn,
                        public_key_b64,
                        ttl_hours,
                    })
                    .await?;
                if cli.json {
                    Ok(serde_json::to_string_pretty(&certificate)?)
                } else {
                    Ok(certificate.cert_pem)
                }
            }
            CertAction::Status => {
                let status = client.device_certificate_status().await?;
                if cli.json {
                    return Ok(serde_json::to_string_pretty(&status)?);
                }
                Ok(match status {
                    Some(certificate) => format!(
                        "Device certificate: {}\nExpires: {}\nWithin validity period: {}",
                        certificate.serial_hex,
                        certificate.expires_at,
                        if certificate.within_validity_period {
                            "yes"
                        } else {
                            "no"
                        },
                    ),
                    None => "No device certificate installed".to_owned(),
                })
            }
        },
    }
}

/// Formats local check results with failing checks sorted first.
#[must_use]
pub fn format_checks_list(checks: &zorva_ipc::LocalChecksResponse) -> String {
    let mut out = if checks.state == zorva_core::DeviceState::Stale && checks.results.is_empty() {
        "Device Health: Stale (score unavailable)\n".to_owned()
    } else if checks.state == zorva_core::DeviceState::Stale {
        format!("Device Health: Stale (last score {}%)\n", checks.score)
    } else {
        format!(
            "Device Health: {:?} (score {}%)\n",
            checks.state, checks.score
        )
    };
    if checks.excepted_checks.is_none() {
        out.push_str("Exception information is unavailable from this agent.\n");
    }
    let mut sorted = checks.results.clone();
    sorted.sort_by_key(|r| match r.status {
        zorva_core::CheckStatus::Fail => 0_u8,
        zorva_core::CheckStatus::Error | zorva_core::CheckStatus::Unknown => 1,
        zorva_core::CheckStatus::Pass => 2,
        zorva_core::CheckStatus::NotApplicable => 3,
    });
    for r in sorted {
        let sev = checks
            .catalog
            .iter()
            .find(|d| d.id == r.check_id)
            .map_or("medium", |d| match d.severity {
                zorva_core::Severity::Critical => "critical",
                zorva_core::Severity::High => "high",
                zorva_core::Severity::Medium => "medium",
                zorva_core::Severity::Low => "low",
            });
        let _ = writeln!(
            out,
            "  [{:?}{}] {} (severity={sev}, mode={:?}) — {}",
            r.status,
            if checks
                .excepted_checks
                .as_ref()
                .is_some_and(|ids| ids.contains(&r.check_id))
            {
                ", excepted"
            } else {
                ""
            },
            r.check_id,
            r.mode,
            r.summary
        );
    }
    out
}

/// Formats detailed explanation and fix steps for a single check ID.
///
/// # Errors
///
/// Returns [`CliError::InvalidArgs`] if `check_id` is not present in local results or catalog.
pub fn format_check_detail(
    checks: &zorva_ipc::LocalChecksResponse,
    check_id: &str,
) -> Result<String, CliError> {
    let def = checks.catalog.iter().find(|d| d.id.as_str() == check_id);
    let res = checks
        .results
        .iter()
        .find(|r| r.check_id.as_str() == check_id);
    if def.is_none() && res.is_none() {
        return Err(CliError::InvalidArgs(format!("unknown check '{check_id}'")));
    }
    let mut out = String::new();
    if let Some(d) = def {
        let _ = writeln!(out, "{} ({})", d.title, d.id);
        let _ = writeln!(out, "Why it matters: {}", d.description);
    } else {
        let _ = writeln!(out, "{check_id}");
    }
    if let Some(r) = res {
        let _ = writeln!(out, "Status: {:?} (mode={:?})", r.status, r.mode);
        if checks
            .excepted_checks
            .as_ref()
            .is_some_and(|ids| ids.contains(&r.check_id))
        {
            let _ = writeln!(
                out,
                "Active exception: excluded from compliance scoring; local enforcement still applies."
            );
        }
        if checks.excepted_checks.is_none() {
            let _ = writeln!(out, "Exception information is unavailable from this agent.");
        }
        let _ = writeln!(out, "Observed: {}", r.summary);
        if let Some(ref hint) = r.remediation_hint {
            let _ = writeln!(out, "How to fix: {hint}");
        }
    } else if let Some(d) = def {
        let _ = writeln!(out, "How to fix: {}", d.remediation_hint);
    }
    Ok(out)
}

fn format_protection_events(events: &[zorva_core::protection::SecurityEvent]) -> String {
    if events.is_empty() {
        return "No protection events recorded".to_owned();
    }

    let mut output = String::new();
    for event in events {
        let _ = writeln!(
            output,
            "[{}] {:?} {:?}: {} ({})",
            event.occurred_at, event.severity, event.kind, event.summary, event.target
        );
        let techniques = event.techniques();
        if !techniques.is_empty() {
            let _ = writeln!(output, "  ATT&CK: {}", techniques.join(", "));
        }
        if let Some(hash) = &event.file_sha256 {
            let _ = writeln!(output, "  File SHA-256: {hash}");
        }
        if let Some(ip) = event.network_src_ip {
            let _ = writeln!(output, "  DNS source IP: {ip}");
        }
        if let Some(process) = &event.process {
            let completeness = match process.lineage_complete {
                Some(true) => "",
                Some(false) => " (incomplete)",
                None => " (completeness unknown)",
            };
            let _ = writeln!(output, "  Lineage: {}{completeness}", process.lineage);
            if let Some(hash) = &process.process.sha256 {
                let _ = writeln!(output, "  SHA-256: {hash}");
            }
        }
    }
    output
}

#[cfg(not(windows))]
async fn run_unenroll(
    client: &LocalServiceClient,
    token: String,
    json: bool,
) -> Result<String, CliError> {
    let outcome = client.unenroll(&UnenrollRequest { token }).await?;
    if json {
        Ok(serde_json::to_string_pretty(&outcome)?)
    } else {
        Ok(format!(
            "Unenrolled: {} ({:?}) - {}",
            outcome.unenrolled, outcome.enrollment, outcome.message
        ))
    }
}

/// Unenrols this Windows computer through the service's ACL-protected enrollment mailbox.
///
/// The token is read from standard input (`zorva-cli unenroll -`) so it never appears
/// in process arguments visible to other local users.
#[cfg(windows)]
async fn run_unenroll(
    _client: &LocalServiceClient,
    token: String,
    json: bool,
) -> Result<String, CliError> {
    if token.trim() != "-" {
        return Err(CliError::InvalidArgs(
            "On Windows, do not give the unenrollment token as an argument, because other users \
             can see arguments. Run `zorva-cli unenroll -` and paste the token on standard input."
                .to_owned(),
        ));
    }
    let mut raw = String::new();
    std::io::stdin().read_line(&mut raw).map_err(|err| {
        CliError::InvalidArgs(format!("could not read unenrollment token: {err}"))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidArgs(
            "Unenrollment token must not be empty.".to_owned(),
        ));
    }
    let program_data = std::env::var_os("ProgramData")
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
    let dir = zorva_ipc::windows_enrollment::mailbox_dir_in(&program_data);
    if !dir.is_dir() {
        return Err(CliError::Enrollment(
            "The Zorva service has no enrollment folder. Start the ZorvaAgent service and try again."
                .to_owned(),
        ));
    }
    let message = windows_enroll::unenroll_through_mailbox(&dir, trimmed).await?;
    if json {
        return Ok(serde_json::to_string_pretty(&serde_json::json!({
            "unenrolled": true,
            "enrollment": "revoked",
            "message": message,
        }))?);
    }
    Ok(message)
}

/// Enrols this Windows computer through the service's enrollment mailbox.
///
/// The code is read from standard input only, so it never appears in process arguments.
/// The manager and the policy are confirmed on the console before the service enrols.
#[cfg(windows)]
async fn run_windows_enroll(
    code: Option<String>,
    api_url: Option<String>,
    json: bool,
) -> Result<String, CliError> {
    if api_url.is_some() {
        return Err(CliError::InvalidArgs(
            "On Windows, enrol with an enrollment code: run `zorva enroll -` and paste the code \
             on standard input."
                .to_owned(),
        ));
    }
    match code.as_deref() {
        Some("-") => {}
        Some(_) => {
            return Err(CliError::InvalidArgs(
                "On Windows, do not give the code as an argument, because other users can see \
                 arguments. Run `zorva enroll -` and paste the code on standard input."
                    .to_owned(),
            ));
        }
        None => {
            return Err(CliError::InvalidArgs(
                "Run `zorva enroll -` and paste the enrollment code on standard input.".to_owned(),
            ));
        }
    }
    // Open the console first, so a run without one never sends a code to the service.
    let console = std::fs::File::open("CONIN$").map_err(|_| {
        CliError::Enrollment(
            "Enrolment must be confirmed in an administrator console. Run it from an elevated \
             Command Prompt or PowerShell window."
                .to_owned(),
        )
    })?;
    let mut console = std::io::BufReader::new(console);
    let mut raw = String::new();
    std::io::stdin()
        .read_line(&mut raw)
        .map_err(|err| CliError::InvalidArgs(format!("could not read enrollment code: {err}")))?;
    let code = windows_enroll::validate_code(&raw)?;
    let program_data = std::env::var_os("ProgramData")
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
    let dir = zorva_ipc::windows_enrollment::mailbox_dir_in(&program_data);
    if !dir.is_dir() {
        return Err(CliError::Enrollment(
            "The Zorva service has no enrollment folder. Start the ZorvaAgent service and try again."
                .to_owned(),
        ));
    }
    let message = windows_enroll::enroll_through_mailbox(&dir, &code, &mut console).await?;
    if json {
        return Ok(serde_json::to_string_pretty(&serde_json::json!({
            "status": "enrolled",
            "message": message,
        }))?);
    }
    Ok(message)
}

/// Runs one firewall trial action. The trial reads the firewall itself and changes the profile only
/// after the review, the typed consent and the recovery schedule are in place.
#[cfg(windows)]
fn run_windows_firewall_trial(action: FirewallTrialAction, json: bool) -> Result<String, CliError> {
    let trial_dir = firewall_trial::TrialDir::new(PathBuf::from(firewall_trial::TRIAL_DIR));
    let host = firewall_trial::WindowsHost;
    let message = match action {
        FirewallTrialAction::Recover | FirewallTrialAction::RecoverDue => {
            firewall_trial::recover_at(
                &host,
                &trial_dir,
                &zorva_core::windows_firewall_trial::Utc::now,
                matches!(action, FirewallTrialAction::Recover),
            )
            .map_err(CliError::Firewall)?
        }
        FirewallTrialAction::ClearSuspension => {
            trial_dir.prepare(&host).map_err(CliError::Firewall)?;
            firewall_trial::clear_suspension(&trial_dir).map_err(CliError::Firewall)?
        }
        FirewallTrialAction::Enable { profile } => {
            run_windows_firewall_trial_enable(&profile, &host, &trial_dir)?
        }
    };
    if json {
        return Ok(serde_json::to_string_pretty(&serde_json::json!({
            "message": message,
        }))?);
    }
    Ok(message)
}

/// Reviews one profile from local facts, takes the typed consent, then runs the trial.
#[cfg(windows)]
fn run_windows_firewall_trial_enable(
    profile: &str,
    host: &firewall_trial::WindowsHost,
    trial_dir: &firewall_trial::TrialDir,
) -> Result<String, CliError> {
    use std::io::BufRead as _;
    let profile = windows_firewall::parse_profile(profile)?;
    // Open the console before anything changes, so a run without one changes nothing.
    let console = std::fs::File::open("CONIN$").map_err(|_| {
        CliError::Firewall(
            "The firewall trial must be confirmed in an administrator console. Run it from an \
             elevated Command Prompt or PowerShell window."
                .to_owned(),
        )
    })?;
    let mut console = std::io::BufReader::new(console);
    trial_dir.prepare(host).map_err(CliError::Firewall)?;
    let mailbox =
        zorva_ipc::windows_firewall::mailbox_dir_in(std::path::Path::new(r"C:\ProgramData"));
    let runtime = tokio::runtime::Handle::current();
    eprintln!(
        "Trial requested. After approval Zorva will schedule recovery and turn on this profile. Keep local access available."
    );
    let approved = runtime.block_on(windows_firewall::enable_through_mailbox(
        &mailbox,
        profile,
        true,
        &mut console,
    ))?;
    let (review, approval) = approved
        .grant
        .ok_or_else(|| CliError::Firewall("Approval is required.".into()))?;
    firewall_trial::preflight(
        &review,
        trial_dir,
        zorva_core::windows_firewall_trial::Utc::now(),
    )
    .map_err(CliError::Firewall)?;
    let manager = firewall_trial::Manager {
        mailbox: &mailbox,
        review: &review,
        approval: &approval,
    };
    let wait = move |code: &str, remaining: std::time::Duration| {
        eprintln!(
            "Type the code {code} within {} seconds to keep the change. Otherwise Zorva reverts it.",
            remaining.as_secs()
        );
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = console.read_line(&mut line);
            let _ = tx.send(line);
        });
        rx.recv_timeout(remaining).ok()
    };
    let clock = || zorva_core::windows_firewall_trial::Utc::now();
    firewall_trial::execute_with_manager(&review, host, trial_dir, &clock, wait, &manager)
        .map_err(CliError::Firewall)
}

/// Reviews one Windows Firewall profile through the service and records local consent.
///
/// The profile name and the review code are typed on the console. Neither is read from the
/// process arguments. The service checks the review again before it records the approval.
#[cfg(windows)]
async fn run_windows_enable_firewall(
    profile: &str,
    request_approval: bool,
    json: bool,
) -> Result<String, CliError> {
    let profile = windows_firewall::parse_profile(profile)?;
    // Open the console first, so a run without one never sends a request to the service.
    let console = std::fs::File::open("CONIN$").map_err(|_| {
        CliError::Firewall(
            "The firewall review must be confirmed in an administrator console. Run it from an \
             elevated Command Prompt or PowerShell window."
                .to_owned(),
        )
    })?;
    let mut console = std::io::BufReader::new(console);
    let program_data = std::env::var_os("ProgramData")
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
    let dir = zorva_ipc::windows_firewall::mailbox_dir_in(&program_data);
    if !dir.is_dir() {
        return Err(CliError::Firewall(
            "The Zorva service has no firewall folder. Start the ZorvaAgent service and try again."
                .to_owned(),
        ));
    }
    let outcome =
        windows_firewall::enable_through_mailbox(&dir, profile, request_approval, &mut console)
            .await?;
    if json {
        return Ok(serde_json::to_string_pretty(&serde_json::json!({
            "status": outcome.status,
            "message": outcome.message,
        }))?);
    }
    Ok(outcome.message)
}

/// Shows the sanitized snapshot that the agent publishes on its local status pipe.
/// The Windows agent serves no HTTP API, so `status` reads the pipe here.
#[cfg(windows)]
async fn run_windows_status(json: bool) -> Result<String, CliError> {
    let snapshot = zorva_ipc::windows_status::read_windows_status(
        zorva_ipc::windows_status::WINDOWS_STATUS_PIPE_NAME,
    )
    .await?;
    if json {
        return Ok(serde_json::to_string_pretty(&snapshot)?);
    }
    Ok(zorva_ipc::windows_status::render_text(&snapshot))
}

#[cfg(not(windows))]
async fn run_telemetry(
    client: &LocalServiceClient,
    action: Option<TelemetryAction>,
    json: bool,
) -> Result<String, CliError> {
    if matches!(action, Some(TelemetryAction::Metrics)) {
        let metrics = client.telemetry_metrics().await?;
        return if json {
            Ok(serde_json::to_string_pretty(&metrics)?)
        } else {
            Ok(format_local_metrics(&metrics))
        };
    }
    let status = client.status().await?;
    let policy = status.device.spec.telemetry.as_ref();
    let runtime = status.device.status.telemetry.as_ref();
    if json {
        return Ok(serde_json::to_string_pretty(&serde_json::json!({
            "enrollment": status.device.enrollment,
            "policy": policy,
            "runtime": runtime,
            "spool_limit_bytes": status.telemetry_spool_limit_bytes,
        }))?);
    }
    Ok(format_telemetry_detail(
        policy,
        runtime,
        status.telemetry_spool_limit_bytes,
    ))
}

#[cfg(not(windows))]
fn format_telemetry_detail(
    policy: Option<&zorva_core::TelemetryPolicy>,
    runtime: Option<&zorva_core::TelemetryStatus>,
    spool_limit: Option<u64>,
) -> String {
    let configured = policy.is_some_and(|value| value.metrics.is_some() || value.logs.is_some());
    if !configured {
        return "Telemetry: off\n  User session logs: not sent".to_owned();
    }
    let mut output = "Telemetry: configured\n".to_owned();
    output.push_str(format_telemetry_status(policy, runtime).trim_start());
    if let Some(runtime) = runtime {
        if let Some(time) = runtime.last_upload_at {
            let instant: std::time::SystemTime = time.into();
            let _ = write!(output, "\n  Last upload: {time}");
            if let Ok(elapsed) = std::time::SystemTime::now().duration_since(instant) {
                let _ = write!(output, " ({} s ago)", elapsed.as_secs());
            }
        } else {
            output.push_str("\n  Last upload: none reported");
        }
        let _ = write!(
            output,
            "\n  Waiting to send: {}",
            format_bytes(runtime.spool_bytes)
        );
        if let Some(limit) = spool_limit {
            let _ = write!(output, " (limit {})", format_bytes(limit));
        }
    }
    if policy.and_then(|value| value.metrics.as_ref()).is_some() {
        output.push_str("\n  CPU, memory, swap, disk use, load, network bytes, uptime");
    }
    if let Some(logs) = policy.and_then(|value| value.logs.as_ref()) {
        let priority = format!("{:?}", logs.min_priority).to_ascii_lowercase();
        let _ = write!(output, "\n  Configured log priority: {priority} and higher");
        if !logs.exclude_units.is_empty() {
            let _ = write!(
                output,
                "\n  Excluded units: {}",
                logs.exclude_units.join(", ")
            );
        }
        let privacy = if logs.include_user_sessions {
            "configured to include user sessions"
        } else {
            "not sent"
        };
        let _ = write!(output, "\n  User session logs: {privacy}");
    } else {
        output.push_str("\n  User session logs: not sent");
    }
    output
}

#[cfg(not(windows))]
fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut divisor = 1_u64;
    let mut unit = 0;
    while bytes / divisor >= 1024 && unit + 1 < UNITS.len() {
        divisor *= 1024;
        unit += 1;
    }
    let tenths = (u128::from(bytes) * 10 + u128::from(divisor) / 2) / u128::from(divisor);
    format!("{}.{:01} {}", tenths / 10, tenths % 10, UNITS[unit])
}

#[cfg(not(windows))]
fn format_local_metrics(metrics: &zorva_ipc::LocalTelemetryMetrics) -> String {
    fn percent(used: u64, total: u64) -> String {
        if total == 0 {
            "unknown".to_owned()
        } else {
            format!("{} %", u128::from(used) * 100 / u128::from(total))
        }
    }
    let cpu = metrics.cpu_utilization.map_or_else(
        || "unknown".to_owned(),
        |value| format!("{:.0} %", value * 100.0),
    );
    let disk = metrics
        .filesystems
        .iter()
        .find(|fs| fs.mount == "/")
        .map_or_else(
            || "unknown".to_owned(),
            |fs| {
                format!(
                    "{} ({} of {})",
                    percent(fs.total.saturating_sub(fs.free), fs.total),
                    format_bytes(fs.total.saturating_sub(fs.free)),
                    format_bytes(fs.total)
                )
            },
        );
    let days = metrics.uptime_secs / 86_400;
    let hours = metrics.uptime_secs % 86_400 / 3600;
    format!(
        "CPU        {cpu}\nMemory     {} ({} of {})\nSwap       {}\nDisk /     {disk}\nLoad       {:.2} {:.2} {:.2}\nUptime     {days} d {hours} h",
        percent(metrics.memory_used, metrics.memory_total),
        format_bytes(metrics.memory_used),
        format_bytes(metrics.memory_total),
        percent(metrics.swap_used, metrics.swap_total),
        metrics.load[0],
        metrics.load[1],
        metrics.load[2]
    )
}

#[cfg(not(windows))]
async fn run_status(client: &LocalServiceClient, json: bool) -> Result<String, CliError> {
    let (status, protection) = tokio::join!(client.status(), client.protection_status());
    let status = status?;
    if json {
        let mut output = serde_json::to_value(&status)?;
        if let Ok(protection) = protection {
            output["protection"] = serde_json::to_value(protection)?;
        }
        return Ok(serde_json::to_string_pretty(&output)?);
    }

    let mut output = format_status_output(&status);
    let _ = write!(
        output,
        "\nPolicy Checks:    {}",
        status.device.spec.checks.len()
    );
    match protection {
        Ok(protection) => {
            let _ = write!(
                output,
                "\nProtection:       {:?}",
                protection.protection_status
            );
            let _ = write!(
                output,
                "\n{}",
                format_usb_policy(protection.usb_policy.as_ref())
            );
        }
        Err(err) => {
            let _ = write!(output, "\nProtection:       unavailable ({err})");
        }
    }
    Ok(output)
}

async fn run_isolation(
    client: &LocalServiceClient,
    enabled: bool,
    json: bool,
) -> Result<String, CliError> {
    let status = client.set_protection_isolation(enabled).await?;
    if json {
        Ok(serde_json::to_string_pretty(&status)?)
    } else {
        Ok(format!("Protection: {:?}", status.protection_status))
    }
}

async fn run_protection_feeds(
    client: &LocalServiceClient,
    action: ProtectionFeedAction,
    json: bool,
) -> Result<String, CliError> {
    let stats = match action {
        ProtectionFeedAction::Update => client.update_protection_feeds().await?,
        ProtectionFeedAction::Apply { bundle } => {
            let bytes = std::fs::read(&bundle)
                .map_err(|err| CliError::InvalidArgs(format!("{}: {err}", bundle.display())))?;
            let request = serde_json::from_slice(&bytes)
                .map_err(|err| CliError::InvalidArgs(format!("{}: {err}", bundle.display())))?;
            client.apply_protection_feed(&request).await?
        }
    };
    if json {
        Ok(serde_json::to_string_pretty(&stats)?)
    } else {
        Ok(format!(
            "Feeds updated: {} blocked IPs, {} blocked FQDNs, {} blocked hashes",
            stats.blocked_ips, stats.blocked_fqdns, stats.blocked_hashes
        ))
    }
}

async fn run_protection_rules(
    client: &LocalServiceClient,
    action: ProtectionRuleAction,
    json: bool,
) -> Result<String, CliError> {
    use zorva_core::protection::RuleAction;

    let (args, action) = match action {
        ProtectionRuleAction::Block(args) => (args, RuleAction::Block),
        ProtectionRuleAction::Allow(args) => (args, RuleAction::Allow),
        ProtectionRuleAction::List => {
            let rules = client.protection_rules().await?;
            return if json {
                Ok(serde_json::to_string_pretty(&rules)?)
            } else if rules.is_empty() {
                Ok("No local protection rules".to_owned())
            } else {
                Ok(rules
                    .iter()
                    .map(format_protection_rule)
                    .collect::<Vec<_>>()
                    .join("\n"))
            };
        }
        ProtectionRuleAction::Remove { id } => {
            client.remove_protection_rule(id).await?;
            return if json {
                Ok(serde_json::to_string(
                    &serde_json::json!({ "id": id, "removed": true }),
                )?)
            } else {
                Ok(format!("Removed local protection rule {id}"))
            };
        }
    };
    let rule = client
        .add_protection_rule(&zorva_core::protection::CreateRuleRequest {
            kind: args.kind.into(),
            value: args.value,
            reason: args.reason,
            action,
        })
        .await?;
    if json {
        Ok(serde_json::to_string_pretty(&rule)?)
    } else {
        Ok(format_protection_rule(&rule))
    }
}

fn format_protection_rule(rule: &zorva_core::protection::PolicyRule) -> String {
    format!(
        "{}  {:?}  {:?}  {}  {}",
        rule.id,
        rule.action,
        rule.kind,
        rule.value,
        rule.reason.as_deref().unwrap_or_default()
    )
}

async fn run_rollback(
    client: &LocalServiceClient,
    action: RollbackCommand,
    json: bool,
) -> Result<String, CliError> {
    match action {
        RollbackCommand::List => {
            let snapshots = client.protection_snapshots().await?;
            if json {
                Ok(serde_json::to_string_pretty(&snapshots)?)
            } else if snapshots.is_empty() {
                Ok("No rollback snapshots".to_owned())
            } else {
                Ok(snapshots
                    .iter()
                    .map(|snapshot| format!("{}  {}", snapshot.id, snapshot.source_subvolume))
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
        }
        RollbackCommand::Create { reason } => {
            let snapshot = client
                .protection_create_snapshot(&zorva_core::protection::CreateSnapshotRequest {
                    reason,
                })
                .await?;
            if json {
                Ok(serde_json::to_string_pretty(&snapshot)?)
            } else {
                Ok(format!("Created snapshot {}", snapshot.id))
            }
        }
        RollbackCommand::Restore {
            snapshot_id,
            target_path,
        } => {
            let restored = client
                .protection_restore_snapshot(&zorva_core::protection::RollbackRestoreRequest {
                    snapshot_id,
                    target_path,
                })
                .await?;
            if json {
                Ok(serde_json::to_string_pretty(&restored)?)
            } else {
                Ok(format!(
                    "Restored {} from {}",
                    restored.restored_path, restored.snapshot_id
                ))
            }
        }
    }
}

const MAX_FEED_BYTES: usize = 32 * 1024 * 1024;

async fn fetch_feed(url: &str) -> Result<String, CliError> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|err| CliError::InvalidArgs(format!("invalid feed URL: {err}")))?;
    if parsed.scheme() != "https" {
        return Err(CliError::InvalidArgs("feed URLs must use HTTPS".to_owned()));
    }
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|err| CliError::InvalidArgs(format!("feed client failed: {err}")))?;
    let mut response = client
        .get(parsed)
        .send()
        .await
        .map_err(|err| CliError::InvalidArgs(format!("feed download failed: {err}")))?;
    if !response.status().is_success() {
        return Err(CliError::InvalidArgs(format!(
            "feed download failed: HTTP {}",
            response.status()
        )));
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_FEED_BYTES as u64)
    {
        return Err(CliError::InvalidArgs("feed is too large".to_owned()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| CliError::InvalidArgs(format!("feed download failed: {err}")))?
    {
        if chunk.len() > MAX_FEED_BYTES - bytes.len() {
            return Err(CliError::InvalidArgs("feed is too large".to_owned()));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| CliError::InvalidArgs("feed is not UTF-8".to_owned()))
}

fn write_advisory_caches(
    path: &std::path::Path,
    osv: &str,
    kev: Option<&str>,
) -> Result<(), CliError> {
    // Validate both inputs before either file changes. Write the OSV cache
    // last so a failure to write KEV cannot replace a working OSV cache.
    zorva_core::protection::advisories::advisories_from_osv_json(osv)
        .map_err(CliError::InvalidArgs)?;
    if let Some(kev) = kev {
        zorva_core::protection::advisories::known_exploited_from_json(kev)
            .map_err(CliError::InvalidArgs)?;
        write_atomic_cache(&path.with_file_name("kev.json"), kev)?;
    }
    write_atomic_cache(path, osv)
}

fn write_atomic_cache(path: &std::path::Path, text: &str) -> Result<(), CliError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    std::io::Write::write_all(&mut temporary, text.as_bytes())?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

fn format_usb_policy(policy: Option<&zorva_core::protection::UsbPolicyStatus>) -> String {
    let Some(policy) = policy else {
        return "USB policy: not reported".to_owned();
    };
    policy.summary()
}

fn feed_file_age_warning(path: &std::path::Path, source: &str) -> Option<String> {
    let modified = std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .map(Into::into);
    zorva_ipc::AdvisoryFreshness::from_timestamp(modified, std::time::SystemTime::now().into())
        .warning(source)
}

fn rpm_inventory_warning(report: &zorva_ipc::LocalPackageInventory) -> Option<String> {
    match (
        report.inventory_reported,
        report.rpm_inventory_last_refresh_ok,
    ) {
        (Some(false), _) => {
            Some("RPM inventory is unavailable; RPM packages were not checked.".to_owned())
        }
        (Some(true), Some(false)) => Some(format!(
            "RPM inventory refresh failed; matches use the inventory collected {}.",
            report.inventory.collected_at
        )),
        (Some(true), Some(true)) => None,
        _ => Some("RPM inventory availability or last refresh status is unknown.".to_owned()),
    }
}

fn format_package_advisories(report: &zorva_ipc::LocalPackageAdvisories) -> String {
    if report.status != zorva_core::PackageDataStatus::Available {
        return "Package security advisories: unknown (data unavailable).\n".to_owned();
    }
    let mut out = format!(
        "Package security advisories: {} (collected {})\n",
        report.advisories.len(),
        report.collected_at
    );
    if let Some(warning) = report
        .inventory_freshness
        .warning("Fedora advisory inventory")
    {
        let _ = writeln!(out, "{warning}");
    }
    if report.kev_updated_at.is_some()
        && let Some(warning) = report.kev_freshness.warning("Known-exploited catalog file")
    {
        let _ = writeln!(out, "{warning}");
    }
    if let Some(updated) = report.kev_updated_at {
        let _ = writeln!(out, "Known-exploited catalog updated {updated}");
    } else {
        out.push_str("Known-exploited catalog unavailable; exploitation status is unknown.\n");
    }
    for entry in &report.advisories {
        let advisory = &entry.advisory;
        let exploited = if entry.known_exploited_cves.is_empty() {
            String::new()
        } else {
            format!(
                " [known exploitation: {}]",
                entry.known_exploited_cves.join(", ")
            )
        };
        let _ = writeln!(
            out,
            "{} [{}] {} | {}{}",
            advisory.id,
            advisory.severity,
            advisory.title,
            advisory.cves.join(", "),
            exploited
        );
    }
    if !report.advisories.is_empty() {
        out.push_str("Review updates with zorva-cli inventory packages --security-only; apply them with sudo dnf upgrade.\n");
    }
    out
}

fn format_vulns_output(vulns: &[zorva_core::protection::advisories::VulnerablePackage]) -> String {
    if vulns.is_empty() {
        return "No vulnerable packages matched the advisory feed.\n".to_owned();
    }
    let mut out = format!("Vulnerable packages: {}\n", vulns.len());
    for item in vulns {
        let exploited = if !item.advisory.known_exploited_cves.is_empty() {
            format!(
                " [known exploitation: {}]",
                item.advisory.known_exploited_cves.join(", ")
            )
        } else if item.advisory.known_exploited {
            " [known exploitation]".to_owned()
        } else {
            String::new()
        };
        let cves = if item.advisory.cves.is_empty() {
            "-".to_owned()
        } else {
            item.advisory.cves.join(",")
        };
        let version_status = if !item.advisory.fixed_version.is_empty() {
            format!("< {}", item.advisory.fixed_version)
        } else if let Some(last) = &item.advisory.last_affected {
            format!("<= {last} (no fix reported)")
        } else {
            "(no fix reported)".to_owned()
        };
        let _ = writeln!(
            out,
            "{} {} {} | {} | {} | {}{} | {}",
            item.package,
            item.installed,
            version_status,
            item.advisory.id,
            item.advisory.severity.as_deref().unwrap_or("unknown"),
            cves,
            exploited,
            item.remediation(),
        );
    }
    out
}

fn format_packages_output(inv: &zorva_core::PackageInventory) -> String {
    let mut out = format!(
        "Installed: {} | Updates: {} | Unapplied Security Advisories: {}\n",
        inv.summary.installed_count,
        package_data_count(
            inv.summary.updates_status,
            inv.summary.updates_available_count
        ),
        package_data_count(
            inv.summary.security_advisories_status,
            inv.summary.security_updates_count
        ),
    );
    if !inv.security_advisories.is_empty() {
        out.push_str("\nUNAPPLIED SECURITY ADVISORIES:\n");
        for adv in &inv.security_advisories {
            let cves = if adv.cves.is_empty() {
                "-".to_owned()
            } else {
                adv.cves.join(", ")
            };
            let _ = writeln!(
                out,
                "  [{}] {} ({cves}) - {}",
                adv.severity.to_string().to_uppercase(),
                adv.id,
                adv.title
            );
        }
    }
    if !inv.updates.is_empty() {
        out.push_str("\nAVAILABLE UPDATES:\n");
        for upd in &inv.updates {
            let cur = upd.current_version.as_deref().unwrap_or("?");
            let sec = upd
                .advisory_id
                .as_deref()
                .map_or_else(String::new, |id| format!(" [SECURITY: {id}]"));
            let _ = writeln!(
                out,
                "  {}.{}: {cur} -> {} ({}){sec}",
                upd.name, upd.arch, upd.available_version, upd.repository
            );
        }
    }
    out.trim_end().to_owned()
}

fn package_data_count(status: zorva_core::PackageDataStatus, count: usize) -> String {
    if status == zorva_core::PackageDataStatus::Available {
        count.to_string()
    } else {
        "unknown".to_owned()
    }
}

#[cfg(not(windows))]
fn format_status_output(status: &zorva_ipc::LocalServiceStatus) -> String {
    let api = status.api_url.as_deref().unwrap_or("(standalone)");
    let pkg = &status.device.status.package_summary;
    let mut out = format!(
        "Device:           {} ({})\nPlatform:         {}\nOS Version:       {}\nEnrollment:       {:?}\nAPI URL:          {api}\nCompliant:        {}\nReboot Required:  {}\nInstalled Pkgs:   {}\nUpdates Avail:    {}\nSecurity Patches: {}",
        status.device.hostname,
        status.device.id,
        status.device.platform,
        status.device.status.os_version,
        status.device.enrollment,
        status.device.status.compliant,
        status.device.status.reboot_required,
        pkg.installed_count,
        package_data_count(pkg.updates_status, pkg.updates_available_count),
        package_data_count(pkg.security_advisories_status, pkg.security_updates_count),
    );
    let facts = &status.device.status.facts;
    out.push_str(&format_telemetry_status(
        status.device.spec.telemetry.as_ref(),
        status.device.status.telemetry.as_ref(),
    ));
    if let Some(deep_scan) = &status.deep_scan {
        use std::fmt::Write as _;
        for (label, text) in deep_scan.lines() {
            let _ = write!(out, "\n{:<18}{text}", format!("{label}:"));
        }
    }
    if let Some(model) = facts.get("hardware.model") {
        use std::fmt::Write as _;
        let vendor = facts.get("hardware.vendor").map_or("", String::as_str);
        let _ = write!(out, "\nHardware:         {vendor} {model}");
    }
    if let Some(failed) = facts.get("systemd.failed_units") {
        use std::fmt::Write as _;
        let _ = write!(out, "\nFailed Units:     {failed}");
    }
    out
}

fn format_telemetry_status(
    policy: Option<&zorva_core::TelemetryPolicy>,
    active: Option<&zorva_core::TelemetryStatus>,
) -> String {
    let mut out = String::new();
    match policy {
        Some(policy) => {
            let metrics = policy.metrics.as_ref().map_or_else(
                || "off".to_owned(),
                |metrics| format!("configured every {} s", metrics.interval_secs),
            );
            let running = active.map_or(
                "unknown",
                |value| if value.metrics_on { "yes" } else { "no" },
            );
            let logs = if policy.logs.is_some() {
                "configured"
            } else {
                "off"
            };
            let log_running =
                active.map_or("unknown", |value| if value.logs_on { "yes" } else { "no" });
            let _ = write!(
                out,
                "\nTelemetry:        metrics {metrics}; running {running}; logs {logs} (running {log_running})"
            );
            if let Some(value) = active {
                let _ = write!(
                    out,
                    "\nTelemetry queue:  {} bytes; {} dropped records",
                    value.spool_bytes, value.dropped_records
                );
                if let Some(time) = value.last_upload_at {
                    let _ = write!(out, "\nTelemetry upload: {time}");
                }
                if let Some(error) = &value.last_error {
                    let _ = write!(out, "\nTelemetry error:  {error}");
                }
            } else {
                out.push_str("\nTelemetry state:  unavailable or not enrolled");
            }
        }
        None => out.push_str("\nTelemetry:        off"),
    }
    out
}

fn format_firmware_output(inv: &zorva_core::FirmwareInventory) -> String {
    let hsi = inv.summary.hsi_level.as_deref().unwrap_or("unknown");
    let mut out = format!(
        "HSI Level: {} | Devices: {} | Pending Updates: {} (Security: {})\n",
        hsi,
        if inv.summary.devices_collected == Some(true) {
            inv.summary.device_count.to_string()
        } else {
            "unknown".to_owned()
        },
        if inv.summary.updates_collected == Some(true) {
            inv.summary.pending_updates.to_string()
        } else {
            "unknown".to_owned()
        },
        if inv.summary.updates_collected == Some(true) {
            inv.summary.pending_security_updates.to_string()
        } else {
            "unknown".to_owned()
        },
    );
    for dev in &inv.devices {
        let avail = dev.available_version.as_deref().unwrap_or("-");
        let sec = if dev.security_update {
            " [SECURITY]"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  {} ({}): {} -> {}{sec}",
            dev.name, dev.vendor, dev.current_version, avail
        );
    }
    out.trim_end().to_owned()
}

fn format_flatpaks_output(inv: &zorva_core::FlatpakInventory) -> String {
    let mut out = format!(
        "Flatpak Apps: {} | Remotes: {} | Updates: {}\n",
        if inv.apps_collected {
            inv.summary.installed_count.to_string()
        } else {
            "unknown".to_owned()
        },
        if inv.remotes_collected == Some(true) {
            inv.summary.remotes_count.to_string()
        } else {
            "unknown".to_owned()
        },
        if inv.updates_collected == Some(true) {
            inv.summary.updates_available_count.to_string()
        } else {
            "unknown".to_owned()
        },
    );
    for app in &inv.apps {
        let _ = writeln!(
            out,
            "  {} ({}) {} [{}]",
            app.app_id, app.version, app.origin, app.branch
        );
    }
    if !inv.user_inventories.is_empty() {
        out.push_str(
            "On enrolled devices, recent user Flatpak reports are sent to the management server.\n",
        );
    }
    for user in &inv.user_inventories {
        let _ = writeln!(
            out,
            "  User {} (received {}): applications {}, runtimes {}",
            user.uid,
            user.received_at,
            if user.apps_collected {
                user.apps.len().to_string()
            } else {
                "unknown".to_owned()
            },
            if user.runtimes_collected {
                user.runtimes.len().to_string()
            } else {
                "unknown".to_owned()
            }
        );
        for app in &user.apps {
            let _ = writeln!(
                out,
                "    {} ({}) {} [{}]",
                app.app_id, app.version, app.origin, app.branch
            );
        }
    }
    out.trim_end().to_owned()
}

fn format_mesh_status(status: &zorva_core::MeshDataplaneStatus) -> String {
    let management_path = match status.management_path {
        zorva_core::ManagementPathState::NotConfigured => "not configured",
        zorva_core::ManagementPathState::Active => "active",
        zorva_core::ManagementPathState::Degraded => "degraded",
    };
    let mut output = format!(
        "Mesh address: {}\nConfigured peers: {}\nGrant rules: {}\nManagement path: {}\nReconciled: {}",
        status.ipv4_cgnat.as_deref().unwrap_or("(none)"),
        status.peer_count,
        status.rule_count,
        management_path,
        if status.compliant { "yes" } else { "no" },
    );
    for note in &status.notes {
        let _ = write!(output, "\n{note}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[tokio::test]
    async fn telemetry_metrics_command_uses_local_ipc_without_enrollment() {
        use axum::{Json, Router, routing::get};
        let sample = serde_json::json!({
            "cpu_utilization":0.25,"memory_total":100,"memory_used":30,
            "swap_total":0,"swap_used":0,"filesystems":[],"load":[0.1,0.2,0.3],
            "network":[],"uptime_secs":100,"sampled_at":"2026-01-01T00:00:00Z"
        });
        let app = Router::new().route(
            "/v1/telemetry/metrics",
            get(move || {
                let sample = sample.clone();
                async move { Json(sample) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let target = format!("http://{address}");
        let cli = Cli::try_parse_from([
            "zorva-cli",
            "--service-url",
            &target,
            "telemetry",
            "metrics",
            "--json",
        ])
        .unwrap();
        let output = run(cli).await.unwrap();
        let sample: zorva_ipc::LocalTelemetryMetrics = serde_json::from_str(&output).unwrap();
        assert_eq!(sample.memory_used, 30);
        assert!(format_local_metrics(&sample).contains("Memory     30 %"));
        server.abort();
    }

    #[test]
    fn telemetry_status_distinguishes_disabled_unknown_and_active() {
        assert!(format_telemetry_status(None, None).contains("Telemetry:        off"));
        let policy = zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy { interval_secs: 30 }),
            logs: None,
        };
        let unknown = format_telemetry_status(Some(&policy), None);
        assert!(unknown.contains("configured every 30 s; running unknown"));
        let status = zorva_core::TelemetryStatus {
            metrics_on: true,
            logs_on: false,
            last_upload_at: None,
            spool_bytes: 17,
            dropped_records: 2,
            last_error: Some("retrying".into()),
        };
        let active = format_telemetry_status(Some(&policy), Some(&status));
        assert!(active.contains("running yes"));
        assert!(active.contains("17 bytes; 2 dropped records"));
        assert!(active.contains("retrying"));
    }

    #[cfg(not(windows))]
    #[test]
    fn telemetry_details_explain_collection_and_user_logs() {
        assert!(format_telemetry_detail(None, None, None).contains("Telemetry: off"));
        let policy = zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy::default()),
            logs: Some(zorva_core::LogsPolicy::default()),
        };
        let text = format_telemetry_detail(Some(&policy), None, None);
        assert!(text.contains("CPU, memory, swap, disk use, load, network bytes, uptime"));
        assert!(text.contains("Configured log priority: info and higher"));
        assert!(text.contains("User session logs: not sent"));
        let mut inclusive = policy;
        let logs = inclusive.logs.as_mut().unwrap();
        logs.include_user_sessions = true;
        logs.exclude_units.push("private.service".to_owned());
        let text = format_telemetry_detail(Some(&inclusive), None, None);
        assert!(text.contains("Excluded units: private.service"));
        assert!(text.contains("User session logs: configured to include user sessions"));
    }

    #[cfg(not(windows))]
    #[test]
    fn telemetry_detail_shows_reported_queue_limit() {
        let policy = zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy::default()),
            logs: None,
        };
        let status = zorva_core::TelemetryStatus {
            metrics_on: true,
            logs_on: false,
            last_upload_at: None,
            spool_bytes: 1024 * 1024,
            dropped_records: 0,
            last_error: None,
        };
        let text = format_telemetry_detail(Some(&policy), Some(&status), Some(64 * 1024 * 1024));
        assert!(text.contains("Waiting to send: 1.0 MiB (limit 64.0 MiB)"));
        let text = format_telemetry_detail(Some(&policy), Some(&status), None);
        assert!(text.contains("Waiting to send: 1.0 MiB"));
        assert!(!text.contains("(limit"));
    }

    #[test]
    fn flatpak_counts_distinguish_unknown_from_empty() {
        let mut inventory = zorva_core::FlatpakInventory::from_parts(
            "2026-01-01T00:00:00Z".parse().unwrap(),
            vec![],
            vec![],
            vec![],
        );
        inventory.apps_collected = false;
        inventory.remotes_collected = None;
        inventory.updates_collected = Some(false);
        assert_eq!(
            format_flatpaks_output(&inventory),
            "Flatpak Apps: unknown | Remotes: unknown | Updates: unknown"
        );
        inventory.apps_collected = true;
        inventory.remotes_collected = Some(true);
        inventory.updates_collected = Some(true);
        assert_eq!(
            format_flatpaks_output(&inventory),
            "Flatpak Apps: 0 | Remotes: 0 | Updates: 0"
        );
    }

    #[test]
    fn parses_usb_reporting_policy_update() {
        let cli = Cli::try_parse_from([
            "zorva-cli",
            "protect",
            "usb",
            "--mode",
            "allowlist",
            "--allow",
            "1234:5678",
            "--allow",
            "abcd:0001",
        ])
        .unwrap();
        let Command::Protect {
            action:
                ProtectionCommand::Usb {
                    mode,
                    allowlist,
                    preview,
                    enforce,
                    confirm_snapshot_id,
                    recovery_method,
                    recover,
                },
        } = cli.command
        else {
            panic!("expected USB policy command");
        };
        assert_eq!(mode, "allowlist");
        assert!(!preview);
        assert!(!enforce);
        assert!(confirm_snapshot_id.is_none());
        assert!(recovery_method.is_none());
        assert!(!recover);
        assert_eq!(allowlist, ["1234:5678", "abcd:0001"]);
    }

    #[tokio::test]
    async fn package_cli_does_not_present_missing_inventory_as_zero_packages() {
        use axum::{Json, Router, routing::get};
        let app = Router::new().route("/v1/packages", get(|| async { Json(serde_json::json!({
            "collected_at":"2026-01-01T00:00:00Z",
            "summary":{"installed_count":0,"updates_available_count":0,"security_updates_count":0,"highest_severity":null},
            "installed":[],"updates":[],"security_advisories":[],
            "inventory_reported":false,"rpm_inventory_last_refresh_ok":false
        })) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let target = format!("http://{address}");
        let cli = Cli::try_parse_from([
            "zorva-cli",
            "--service-url",
            &target,
            "inventory",
            "packages",
        ])
        .unwrap();
        let text = run(cli).await.unwrap();
        assert!(text.contains("inventory unavailable"));
        assert!(!text.contains("Installed: 0"));
        let cli = Cli::try_parse_from([
            "zorva-cli",
            "--service-url",
            &target,
            "--json",
            "inventory",
            "packages",
        ])
        .unwrap();
        let json: serde_json::Value = serde_json::from_str(&run(cli).await.unwrap()).unwrap();
        assert_eq!(json["inventory_reported"], false);
        assert_eq!(json["rpm_inventory_last_refresh_ok"], false);
        server.abort();
    }

    #[test]
    fn firmware_output_does_not_treat_unverified_collection_as_zero() {
        let mut inventory: zorva_core::FirmwareInventory = serde_json::from_value(serde_json::json!({
            "collected_at":"2026-01-01T00:00:00Z", "summary":{"hsi_level":null,"device_count":0,"pending_updates":0,"pending_security_updates":0},"devices":[]
        })).unwrap();
        let output = format_firmware_output(&inventory);
        assert!(output.contains("Devices: unknown"));
        assert!(output.contains("Pending Updates: unknown"));
        inventory.summary.devices_collected = Some(true);
        inventory.summary.updates_collected = Some(true);
        let output = format_firmware_output(&inventory);
        assert!(output.contains("Devices: 0"));
        assert!(output.contains("Pending Updates: 0"));
    }

    #[test]
    fn explicit_vulnerability_feed_warns_for_missing_stale_and_old_inventory() {
        let inventory: zorva_core::PackageInventory = serde_json::from_value(serde_json::json!({
            "collected_at":"2026-01-01T00:00:00Z",
            "summary":{"installed_count":0,"updates_available_count":0,"security_updates_count":0,"highest_severity":null},
            "installed":[],"updates":[],"security_advisories":[]
        })).unwrap();
        let mut report = zorva_ipc::LocalPackageInventory {
            inventory,
            inventory_reported: Some(false),
            rpm_inventory_last_refresh_ok: Some(false),
        };
        assert!(
            rpm_inventory_warning(&report)
                .unwrap()
                .contains("not checked")
        );
        report.inventory_reported = Some(true);
        assert!(
            rpm_inventory_warning(&report)
                .unwrap()
                .contains("refresh failed")
        );
        report.rpm_inventory_last_refresh_ok = Some(true);
        assert!(rpm_inventory_warning(&report).is_none());
        report.inventory_reported = None;
        report.rpm_inventory_last_refresh_ok = None;
        assert!(rpm_inventory_warning(&report).unwrap().contains("unknown"));
    }

    #[test]
    fn usb_status_discloses_configuration_and_inactive_enforcement() {
        let mut policy = zorva_core::protection::UsbPolicyStatus {
            mode: "allowlist".into(),
            valid_mode: true,
            allowlist: vec!["1234:5678".into()],
            enforcement_active: false,
            enforcement_requested: false,
            enforcement_state: zorva_core::protection::UsbEnforcementState::Inactive,
            enforcement_note: None,
        };
        let output = format_usb_policy(Some(&policy));
        assert!(output.contains("allowlist"));
        assert!(output.contains("1234:5678"));
        assert!(output.contains("inactive; decisions are logged only"));
        policy.enforcement_active = true;
        policy.enforcement_requested = true;
        policy.enforcement_state = zorva_core::protection::UsbEnforcementState::Active;
        assert!(format_usb_policy(Some(&policy)).contains("USB enforcement: active"));
        policy.enforcement_active = false;
        policy.enforcement_state = zorva_core::protection::UsbEnforcementState::Conflict;
        policy.enforcement_note = Some("foreign rules present".into());
        assert!(format_usb_policy(Some(&policy)).contains("conflict; foreign rules present"));
        policy.valid_mode = false;
        assert!(format_usb_policy(Some(&policy)).contains("monitor inactive"));
        policy.mode = "off".into();
        policy.valid_mode = true;
        assert!(format_usb_policy(Some(&policy)).contains("USB reporting is disabled"));
        assert!(format_usb_policy(None).contains("not reported"));
    }

    #[test]
    fn explicit_feed_file_reports_old_or_unavailable_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("advisories.json");
        assert!(
            feed_file_age_warning(&path, "Advisory file")
                .unwrap()
                .contains("freshness is unknown")
        );
        std::fs::write(&path, "[]").unwrap();
        assert!(feed_file_age_warning(&path, "Advisory file").is_none());
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_hours(49))
            .unwrap();
        assert!(
            feed_file_age_warning(&path, "Advisory file")
                .unwrap()
                .contains("older than 48 hours")
        );
    }

    #[test]
    fn local_package_advisory_report_distinguishes_unknown_and_known_exploitation() {
        let mut report = zorva_ipc::LocalPackageAdvisories {
            collected_at: std::time::SystemTime::now().into(),
            inventory_freshness: zorva_ipc::AdvisoryFreshness::Recent,
            status: zorva_core::PackageDataStatus::Available,
            kev_updated_at: Some(std::time::SystemTime::now().into()),
            kev_freshness: zorva_ipc::AdvisoryFreshness::Recent,
            advisories: vec![zorva_ipc::LocalPackageAdvisory {
                advisory: zorva_core::SecurityAdvisory {
                    id: "FEDORA-TEST".into(),
                    title: "Security update".into(),
                    severity: zorva_core::AdvisorySeverity::Important,
                    cves: vec!["CVE-2026-12345".into()],
                    packages: vec![],
                    issued_at: None,
                },
                known_exploited_cves: vec!["CVE-2026-12345".into()],
            }],
        };
        let output = format_package_advisories(&report);
        assert!(output.contains("known exploitation: CVE-2026-12345"));
        assert!(output.contains("sudo dnf upgrade"));
        report.inventory_freshness = zorva_ipc::AdvisoryFreshness::Stale;
        report.kev_freshness = zorva_ipc::AdvisoryFreshness::Future;
        let warnings = format_package_advisories(&report);
        assert!(warnings.contains("older than 48 hours"));
        assert!(warnings.contains("future timestamp"));
        report.kev_updated_at = None;
        report.advisories[0].known_exploited_cves.clear();
        assert!(format_package_advisories(&report).contains("exploitation status is unknown"));
        report.status = zorva_core::PackageDataStatus::Unavailable;
        assert!(format_package_advisories(&report).contains("advisories: unknown"));
    }

    #[test]
    fn parses_status_with_json_flag() {
        let cli = Cli::try_parse_from(["mdm", "status", "--json"]).expect("parse cli");
        assert!(cli.json);
        assert_eq!(cli.service_url, DEFAULT_SERVICE_URL);
        assert!(matches!(cli.command, Command::Status));
    }

    #[test]
    fn parses_vulns_with_a_feed_path() {
        let cli = Cli::try_parse_from([
            "mdm",
            "inventory",
            "vulns",
            "--advisories",
            "/tmp/feed.json",
            "--json",
        ])
        .expect("parse vulns");
        assert!(cli.json);
        match cli.command {
            Command::Inventory {
                action: InventoryAction::Vulns { advisories, .. },
            } => assert_eq!(advisories, Some(PathBuf::from("/tmp/feed.json"))),
            _ => panic!("expected vulns command"),
        }
    }

    #[test]
    fn parses_osv_and_kev_feed_paths() {
        let cli = Cli::try_parse_from([
            "mdm",
            "inventory",
            "vulns",
            "--osv",
            "/tmp/osv.json",
            "--kev",
            "/tmp/kev.json",
        ])
        .expect("parse vulns");
        match cli.command {
            Command::Inventory {
                action:
                    InventoryAction::Vulns {
                        advisories,
                        osv,
                        kev,
                        ..
                    },
            } => {
                assert!(advisories.is_none());
                assert_eq!(osv, Some(PathBuf::from("/tmp/osv.json")));
                assert_eq!(kev, Some(PathBuf::from("/tmp/kev.json")));
            }
            _ => panic!("expected vulns command"),
        }
    }

    #[test]
    fn parses_osv_and_kev_urls() {
        let cli = Cli::try_parse_from([
            "mdm",
            "inventory",
            "vulns",
            "--osv-url",
            "https://example.invalid/osv.json",
            "--kev-url",
            "https://example.invalid/kev.json",
        ])
        .expect("parse vulns");
        match cli.command {
            Command::Inventory {
                action:
                    InventoryAction::Vulns {
                        osv_url, kev_url, ..
                    },
            } => {
                assert_eq!(osv_url.as_deref(), Some("https://example.invalid/osv.json"));
                assert_eq!(kev_url.as_deref(), Some("https://example.invalid/kev.json"));
            }
            _ => panic!("expected vulns command"),
        }
    }

    #[test]
    fn protection_event_output_includes_attack_tags() {
        let events: Vec<zorva_core::protection::SecurityEvent> =
            serde_json::from_value(serde_json::json!([{
                "id": "6c1e5b1a-0000-4000-8000-0000000000bb",
                "kind": "execution_blocked",
                "severity": "high",
                "summary": "blocked",
                "target": "/tmp/x",
                "rule_name": null,
                "occurred_at": "2026-12-01T00:00:00Z"
            }]))
            .expect("events");
        let output = format_protection_events(&events);
        assert!(output.contains("ATT&CK: T1059"), "{output}");

        let mut stored = events[0].clone();
        stored.mitre_techniques = vec!["T9999".to_owned()];
        stored.file_sha256 = Some("ab".repeat(32));
        stored.network_src_ip = Some("2001:db8::20".parse().unwrap());
        let output = format_protection_events(std::slice::from_ref(&stored));
        assert!(output.contains("ATT&CK: T9999"), "{output}");
        assert!(!output.contains("T1059"), "{output}");
        assert!(output.contains("DNS source IP: 2001:db8::20"), "{output}");
        assert!(
            output.contains(&format!("File SHA-256: {}", "ab".repeat(32))),
            "{output}"
        );
    }

    #[test]
    fn protection_event_output_marks_incomplete_or_unknown_lineage() {
        let mut event: zorva_core::protection::SecurityEvent = serde_json::from_value(serde_json::json!({
            "id": "6c1e5b1a-0000-4000-8000-0000000000bb",
            "kind": "execution_blocked", "severity": "high", "summary": "blocked",
            "target": "/tmp/x", "occurred_at": "2026-12-01T00:00:00Z",
            "process": {"process": {"pid": 2, "ppid": 1, "comm": "test", "started_at": "2026-12-01T00:00:00Z"},
                "ancestors": [], "lineage": "test(2)"}
        })).unwrap();
        assert!(
            format_protection_events(&[event.clone()])
                .contains("Lineage: test(2) (completeness unknown)")
        );
        event.process.as_mut().unwrap().lineage_complete = Some(false);
        assert!(
            format_protection_events(&[event.clone()]).contains("Lineage: test(2) (incomplete)")
        );
        event.process.as_mut().unwrap().lineage_complete = Some(true);
        assert!(format_protection_events(&[event]).contains("Lineage: test(2)\n"));
    }

    #[test]
    fn formats_a_vulnerable_package() {
        use zorva_core::protection::advisories::{VulnAdvisory, VulnerablePackage};
        let vuln = VulnerablePackage {
            package: "openssl-libs".to_owned(),
            installed: "3.0.8-1.fc45".to_owned(),
            source: Some(zorva_core::protection::advisories::PackageSource::Fedora {
                release: Some("45".to_owned()),
            }),
            advisory: VulnAdvisory {
                id: "FEDORA-2026-x".to_owned(),
                package: "openssl-libs".to_owned(),
                ecosystem: None,
                introduced_version: None,
                fixed_version: "3.0.9-1.fc45".to_owned(),
                last_affected: None,
                limit_version: None,
                exact_version: None,
                version_scheme: zorva_core::protection::advisories::VersionScheme::Rpm,
                severity: Some("important".to_owned()),
                cves: vec!["CVE-2026-00001".to_owned()],
                known_exploited: true,
                known_exploited_cves: Vec::new(),
                remediation: None,
            },
        };
        let out = format_vulns_output(std::slice::from_ref(&vuln));
        assert!(out.contains("openssl-libs 3.0.8-1.fc45 < 3.0.9-1.fc45"));
        assert!(out.contains("known exploitation"));
        assert!(out.contains("sudo dnf upgrade openssl-libs"));
        let mut annotated = vuln;
        annotated.advisory.known_exploited_cves = vec!["CVE-2026-00001".to_owned()];
        assert!(format_vulns_output(&[annotated]).contains("[known exploitation: CVE-2026-00001]"));
    }

    #[test]
    fn formats_an_advisory_without_a_known_fix() {
        use zorva_core::protection::advisories::{VersionScheme, VulnAdvisory, VulnerablePackage};
        let finding = VulnerablePackage {
            package: "example".to_owned(),
            installed: "1.0.0".to_owned(),
            source: None,
            advisory: VulnAdvisory {
                id: "CVE-2026-12345".to_owned(),
                package: "example".to_owned(),
                ecosystem: None,
                introduced_version: None,
                fixed_version: String::new(),
                last_affected: Some("1.0.0".to_owned()),
                limit_version: Some("2.0.0".to_owned()),
                exact_version: None,
                version_scheme: VersionScheme::Semver,
                severity: None,
                cves: vec![],
                known_exploited: false,
                known_exploited_cves: Vec::new(),
                remediation: None,
            },
        };
        let output = format_vulns_output(&[finding]);
        assert!(output.contains("<= 1.0.0 (no fix reported)"));
        assert!(output.contains("No fixed version reported"));
    }

    #[test]
    fn package_output_marks_failed_queries_unknown() {
        let mut inventory = zorva_core::PackageInventory::from_parts(
            "2026-01-01T00:00:00Z".parse().unwrap(),
            vec![],
            vec![],
            vec![],
        );
        inventory.summary.updates_status = zorva_core::PackageDataStatus::Unavailable;
        inventory.summary.security_advisories_status = zorva_core::PackageDataStatus::Unknown;
        let output = format_packages_output(&inventory);
        assert!(output.contains("Updates: unknown"));
        assert!(output.contains("Unapplied Security Advisories: unknown"));
    }

    #[test]
    fn advisory_cache_keeps_last_valid_feed_after_invalid_refresh() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("osv.json");
        let valid = r#"{"id":"FEDORA-1","affected":[{"package":{"name":"pkg"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}"#;
        super::write_advisory_caches(&path, valid, None).unwrap();
        assert!(super::write_advisory_caches(&path, "not JSON", None).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), valid);
        let partial = format!(
            r#"{{"vulns":[{valid},{{"id":"broken","affected":[{{"package":{{"name":"pkg"}},"ranges":{{}}}}]}}]}}"#
        );
        assert!(super::write_advisory_caches(&path, &partial, None).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), valid);
        super::write_advisory_caches(&path, r#"{"vulns":[]}"#, None).unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), r#"{"vulns":[]}"#);
    }

    #[test]
    fn advisory_refresh_keeps_osv_cache_if_kev_write_fails() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("osv.json");
        let old = r#"{"vulns":[]}"#;
        let new = r#"{"id":"FEDORA-1","affected":[{"package":{"name":"pkg"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}"#;
        std::fs::write(&path, old).unwrap();
        std::fs::create_dir(directory.path().join("kev.json")).unwrap();
        assert!(super::write_advisory_caches(&path, new, Some("[]")).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), old);
    }

    #[test]
    fn advisory_refresh_validates_both_feeds_before_writing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("osv.json");
        let kev_path = directory.path().join("kev.json");
        std::fs::write(&path, r#"{"vulns":[]}"#).unwrap();
        std::fs::write(&kev_path, "[]").unwrap();
        assert!(
            super::write_advisory_caches(&path, "invalid", Some(r#"["CVE-2026-0001"]"#)).is_err()
        );
        assert!(super::write_advisory_caches(&path, r#"{"vulns":[]}"#, Some("invalid")).is_err());
        let incomplete = r#"{"count":2,"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}"#;
        assert!(super::write_advisory_caches(&path, r#"{"vulns":[]}"#, Some(incomplete)).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"vulns":[]}"#);
        assert_eq!(std::fs::read_to_string(&kev_path).unwrap(), "[]");
    }

    #[test]
    fn advisory_refresh_can_update_kev_before_an_osv_write_failure() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("osv.json");
        let kev_path = directory.path().join("kev.json");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(&kev_path, "[]").unwrap();
        let new_kev = r#"["CVE-2026-0001"]"#;
        assert!(super::write_advisory_caches(&path, r#"{"vulns":[]}"#, Some(new_kev)).is_err());
        assert_eq!(std::fs::read_to_string(kev_path).unwrap(), new_kev);
    }

    #[tokio::test]
    async fn advisory_fetch_rejects_plain_http() {
        assert!(
            super::fetch_feed("http://127.0.0.1/feed.json")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn advisory_refresh_rejects_overlapping_cache_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("kev.json");
        std::fs::write(&path, "existing KEV catalog").unwrap();
        for kev_url in [None, Some("https://example.test/kev")] {
            let mut args = vec![
                "zorva-cli",
                "inventory",
                "refresh-vulns",
                "--osv-url",
                "https://example.test/osv",
                "--output",
                path.to_str().unwrap(),
            ];
            if let Some(url) = kev_url {
                args.extend(["--kev-url", url]);
            }
            let error = super::run(Cli::try_parse_from(args).unwrap())
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("cannot be named kev.json"),
                "unexpected error: {error}"
            );
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                "existing KEV catalog"
            );
        }
    }

    #[test]
    fn parses_packages_security_only() {
        let cli =
            Cli::try_parse_from(["mdm", "packages", "--security-only"]).expect("parse packages");
        match cli.command {
            Command::Packages { security_only } => assert!(security_only),
            _ => panic!("expected packages command"),
        }
    }

    #[test]
    fn parses_zorva_inventory_and_isolation() {
        let cli = Cli::try_parse_from(["zorva-cli", "inventory", "packages", "--security-only"])
            .expect("parse inventory");
        assert!(matches!(
            cli.command,
            Command::Inventory {
                action: InventoryAction::Packages {
                    security_only: true
                }
            },
        ));
        let cli = Cli::try_parse_from(["zorva-cli", "isolate"]).expect("parse isolation");
        assert!(matches!(cli.command, Command::Isolate));
    }

    #[test]
    fn parses_enroll_subcommand() {
        let cli = Cli::try_parse_from(["mdm", "enroll", "--api-url", "https://mdm.example.com"])
            .expect("parse enroll");
        match cli.command {
            Command::Enroll { api_url, .. } => {
                assert_eq!(api_url.as_deref(), Some("https://mdm.example.com"));
            }
            _ => panic!("expected enroll command"),
        }
    }

    #[test]
    fn parses_unenroll_subcommand() {
        let cli =
            Cli::try_parse_from(["mdm", "unenroll", "--token", "tok-123"]).expect("parse unenroll");
        match cli.command {
            Command::Unenroll { token } => assert_eq!(token, "tok-123"),
            _ => panic!("expected unenroll command"),
        }
    }

    #[test]
    fn formats_checks_with_failing_first_and_shows_fix_steps() {
        let now = std::time::SystemTime::now().into();
        let pass_id = zorva_core::CheckId::parse("firewall.enabled").expect("id");
        let fail_id = zorva_core::CheckId::parse("boot.secure_boot").expect("id");
        let resp = zorva_ipc::LocalChecksResponse {
            state: zorva_core::DeviceState::NonCompliant,
            score: 50,
            excepted_checks: Some(vec![fail_id.clone()]),
            results: vec![
                zorva_core::CheckResult {
                    check_id: pass_id.clone(),
                    status: zorva_core::CheckStatus::Pass,
                    mode: zorva_core::CheckMode::Enforce,
                    enforcement: zorva_core::EnforcementOutcome::NotAttempted,
                    summary: "firewalld active".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 2,
                },
                zorva_core::CheckResult {
                    check_id: fail_id.clone(),
                    status: zorva_core::CheckStatus::Fail,
                    mode: zorva_core::CheckMode::Enforce,
                    enforcement: zorva_core::EnforcementOutcome::NotAttempted,
                    summary: "Secure Boot disabled".to_owned(),
                    details: None,
                    remediation_hint: Some("Enable Secure Boot in UEFI setup".to_owned()),
                    evaluated_at: now,
                    duration_ms: 3,
                },
            ],
            catalog: vec![zorva_core::CheckDefinition {
                id: fail_id,
                title: "Secure Boot".to_owned(),
                description: "Verifies firmware boot integrity".to_owned(),
                area: "boot".to_owned(),
                severity: zorva_core::Severity::High,
                default_mode: zorva_core::CheckMode::Enforce,
                remediation_kind: zorva_core::RemediationKind::Manual,
                remediation_hint: "Enable Secure Boot in UEFI setup".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![],
                references: vec![],
            }],
        };

        let list = format_checks_list(&resp);
        let fail_pos = list.find("boot.secure_boot").expect("fail present");
        let pass_pos = list.find("firewall.enabled").expect("pass present");
        assert!(fail_pos < pass_pos, "failing check must appear first");
        assert!(list.contains("excepted"));

        let detail = format_check_detail(&resp, "boot.secure_boot").expect("detail");
        assert!(detail.contains("Active exception"));
        assert!(detail.contains("local enforcement still applies"));
        assert!(detail.contains("Verifies firmware boot integrity"));
        assert!(detail.contains("Enable Secure Boot in UEFI setup"));
        let mut pending = resp;
        pending.excepted_checks = None;
        assert!(
            format_check_detail(&pending, "boot.secure_boot")
                .unwrap()
                .contains("Exception information is unavailable")
        );
        pending.state = zorva_core::DeviceState::Stale;
        pending.results.clear();
        assert!(format_checks_list(&pending).contains("score unavailable"));
    }

    #[test]
    fn mesh_status_displays_management_path_states() {
        let mut status = zorva_core::MeshDataplaneStatus {
            ipv4_cgnat: Some("100.64.0.10".to_owned()),
            peer_count: 2,
            rule_count: 1,
            compliant: true,
            management_path: zorva_core::ManagementPathState::Active,
            notes: Vec::new(),
        };
        let active = format_mesh_status(&status);
        assert!(active.contains("Management path: active"));
        assert!(active.contains("Reconciled: yes"));

        status.compliant = false;
        status.management_path = zorva_core::ManagementPathState::Degraded;
        status.notes = vec!["failed: tunnel timeout".to_owned()];
        let degraded = format_mesh_status(&status);
        assert!(degraded.contains("Management path: degraded"));
        assert!(degraded.contains("failed: tunnel timeout"));

        status.management_path = zorva_core::ManagementPathState::NotConfigured;
        assert!(format_mesh_status(&status).contains("Management path: not configured"));
    }
}
