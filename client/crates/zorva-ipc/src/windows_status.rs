//! Sanitized device status that the Windows agent publishes on a local named pipe.
//!
//! The agent writes one [`WindowsStatusSnapshot`] to each client that connects,
//! then closes that connection. Clients never send requests, so no operation
//! can change agent state through this channel. Remote clients are rejected by
//! the agent, and the default pipe access control lets local users read it.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use zorva_core::{CheckId, CheckStatus, DeviceState, EnrollmentState};

/// Named pipe on which the Windows agent publishes its status snapshot.
pub const WINDOWS_STATUS_PIPE_NAME: &str = r"\\.\pipe\ZorvaAgentStatus";

/// Version of the snapshot layout. Clients refuse other versions.
pub const WINDOWS_STATUS_SCHEMA_VERSION: u32 = 1;

/// Largest snapshot a client accepts. The agent caps its lists to stay below this.
pub const MAX_WINDOWS_STATUS_BYTES: usize = 64 * 1024;

/// Most setting names included in one snapshot.
pub const MAX_STATUS_SETTINGS: usize = 64;

/// Most failing check IDs included in one snapshot.
pub const MAX_STATUS_FAILING_CHECKS: usize = 64;

/// Most check result lines included in one snapshot.
pub const MAX_STATUS_CHECK_LINES: usize = 16;

/// Longest setting name or check ID included in one snapshot.
pub const MAX_STATUS_NAME_CHARS: usize = 128;

/// Sanitized status of one Windows device. It holds no secrets, paths, tokens or device identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsStatusSnapshot {
    /// Layout version, equal to [`WINDOWS_STATUS_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Time the agent built this snapshot.
    pub generated_at: DateTime<Utc>,
    /// Version of the agent that published the snapshot.
    pub agent_version: String,
    /// Who manages this device.
    pub manager: ManagerStatus,
    /// Where the applied policy came from.
    pub policy: PolicyStatus,
    /// Applied policy settings. Only known boolean settings show a value.
    pub settings: ListView<SettingStatus>,
    /// Compliance outcome of the most recent check evaluation.
    pub results: ResultsStatus,
    /// Categories of data sent to the manager. Empty unless the device is enrolled.
    pub data_shared: Vec<String>,
    /// Device reports waiting for the manager, and losses from the queue (`#61`).
    /// Older snapshots omit this field, which means nothing is queued.
    #[serde(default)]
    pub report_queue: ReportQueueStatus,
}

/// Device reports that wait for the manager after failed syncs (`#61`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportQueueStatus {
    /// Reports waiting to be delivered.
    pub queued: u64,
    /// Reports lost since the queue was created: too old, over the size limit, or rejected.
    pub dropped_total: u64,
    /// Observation time of the oldest waiting report, if any.
    pub oldest_observed_at: Option<DateTime<Utc>>,
    /// Next delivery attempt while the manager cannot be reached, if any.
    pub next_attempt_at: Option<DateTime<Utc>>,
}

/// Management relationship of the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagerStatus {
    /// Enrolment state reported by the agent.
    pub enrollment: EnrollmentState,
    /// Host name of the management server only. Paths, credentials and ports are removed.
    pub host: Option<String>,
    /// Time of the last successful sync, if any.
    pub last_sync: Option<DateTime<Utc>>,
    /// Freshness of the last sync.
    pub sync: SyncStatus,
}

/// Freshness of the management sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStatus {
    /// The device is not enrolled, so there is no sync.
    NotApplicable,
    /// The device has not completed a sync yet.
    Never,
    /// The last sync is no older than 24 hours.
    Recent,
    /// The last sync is older than 24 hours. The last known policy stays in force.
    Stale,
}

/// Origin of the policy the agent enforces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStatus {
    /// Where the enforced policy came from.
    pub source: PolicySource,
    /// Sequence number of the applied signed policy bundle, if any.
    pub applied_sequence: Option<u64>,
}

/// Origin of the enforced policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    /// No policy is applied.
    None,
    /// The policy file in the protected data folder is applied. This works without a server.
    LocalFile,
    /// A signed policy bundle from the management server is applied.
    SignedBundle,
    /// No local policy file exists, so the built-in Windows baseline is applied in report mode.
    BuiltInBaseline,
}

/// Compliance summary from the most recent check evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultsStatus {
    /// Whether any check result exists for the current policy.
    pub evaluated: bool,
    /// Compliance state.
    pub state: DeviceState,
    /// Weighted score from 0 to 100.
    pub score: u8,
    /// Number of checks that passed.
    pub pass: u32,
    /// Number of checks that failed.
    pub fail: u32,
    /// Number of checks that errored or are unknown to this agent.
    pub error: u32,
    /// Number of checks that do not apply to this device.
    pub not_applicable: u32,
    /// IDs of the failing checks, capped at [`MAX_STATUS_FAILING_CHECKS`].
    pub failing_checks: ListView<CheckId>,
    /// One line per check with its status and local next step, capped at [`MAX_STATUS_CHECK_LINES`].
    #[serde(default)]
    pub checks: ListView<CheckLine>,
}

/// One check result line. The text is fixed by Zorva. It never holds provider output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckLine {
    /// Check identifier.
    pub check_id: CheckId,
    /// Outcome of the check.
    pub status: CheckStatus,
    /// Fixed summary. Present only for the built-in Windows checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Local next step for the user or administrator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

/// A list that the agent may cap. `total` counts every item, and `truncated` is true when `items` holds fewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListView<T> {
    /// Items included in the snapshot.
    pub items: Vec<T>,
    /// Number of items the agent had, including any left out.
    pub total: u32,
    /// Whether some items were left out of `items`.
    pub truncated: bool,
}

impl<T> Default for ListView<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            total: 0,
            truncated: false,
        }
    }
}

/// One applied policy setting. The value is shown only for known boolean settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingStatus {
    /// Setting name, for example `patches.auto_apply`.
    pub name: String,
    /// The value of a known boolean setting. `None` means the value is redacted.
    pub value: Option<bool>,
}

/// Error returned when the status snapshot cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum WindowsStatusError {
    /// The agent is not running, or it has not published its status yet.
    #[error(
        "the Zorva agent is not running; ask an administrator to check the Zorva agent service"
    )]
    Unavailable,
    /// The pipe refused the client, for example because of its access control.
    #[error("access to the Zorva status is denied for this account")]
    Denied,
    /// The agent did not answer within the bounded wait.
    #[error("the Zorva agent did not answer in time")]
    Timeout,
    /// The snapshot is larger than the client accepts.
    #[error("the Zorva status snapshot is larger than {MAX_WINDOWS_STATUS_BYTES} bytes")]
    TooLarge,
    /// The snapshot could not be decoded.
    #[error("the Zorva status snapshot is malformed: {0}")]
    Malformed(String),
    /// The snapshot uses another layout version.
    #[error("unsupported status schema version {0}")]
    UnsupportedSchema(u32),
    /// Another I/O failure occurred.
    #[error("reading the Zorva status failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Decodes and checks one snapshot received from the pipe.
///
/// # Errors
///
/// Returns [`WindowsStatusError::TooLarge`], [`WindowsStatusError::Malformed`] or
/// [`WindowsStatusError::UnsupportedSchema`] when the bytes are not an acceptable snapshot.
pub fn decode_snapshot(bytes: &[u8]) -> Result<WindowsStatusSnapshot, WindowsStatusError> {
    if bytes.len() > MAX_WINDOWS_STATUS_BYTES {
        return Err(WindowsStatusError::TooLarge);
    }
    let snapshot: WindowsStatusSnapshot = serde_json::from_slice(bytes)
        .map_err(|error| WindowsStatusError::Malformed(error.to_string()))?;
    if snapshot.schema_version != WINDOWS_STATUS_SCHEMA_VERSION {
        return Err(WindowsStatusError::UnsupportedSchema(
            snapshot.schema_version,
        ));
    }
    Ok(snapshot)
}

/// Reads the status snapshot from the agent's named pipe, within bounded waits.
///
/// The client opens the pipe for reading only, and it sends nothing to the agent.
///
/// # Errors
///
/// Returns [`WindowsStatusError::Unavailable`] when no agent serves the pipe,
/// [`WindowsStatusError::Denied`] when access is refused, and the decoding errors
/// from [`decode_snapshot`].
#[cfg(windows)]
pub async fn read_windows_status(
    pipe_name: &str,
) -> Result<WindowsStatusSnapshot, WindowsStatusError> {
    use std::time::Duration;
    use tokio::io::AsyncReadExt as _;
    use tokio::net::windows::named_pipe::ClientOptions;

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    const READ_TIMEOUT: Duration = Duration::from_secs(5);
    const RETRY_DELAY: Duration = Duration::from_millis(50);
    // ERROR_PIPE_BUSY: every instance is serving another client, so retry within the bound.
    const ERROR_PIPE_BUSY: i32 = 231;

    let mut pipe = tokio::time::timeout(CONNECT_TIMEOUT, async {
        loop {
            match ClientOptions::new().read(true).write(false).open(pipe_name) {
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(RETRY_DELAY).await;
                }
                result => break result,
            }
        }
    })
    .await
    .map_err(|_| WindowsStatusError::Timeout)?
    .map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => WindowsStatusError::Unavailable,
        std::io::ErrorKind::PermissionDenied => WindowsStatusError::Denied,
        _ => WindowsStatusError::Io(error),
    })?;

    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_WINDOWS_STATUS_BYTES + 1).unwrap_or(u64::MAX);
    let read = tokio::time::timeout(
        READ_TIMEOUT,
        (&mut pipe).take(limit).read_to_end(&mut bytes),
    )
    .await
    .map_err(|_| WindowsStatusError::Timeout)?;
    match read {
        Ok(_) => {}
        // The agent closes its end after writing. Windows reports that close as a broken pipe.
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(error) => return Err(WindowsStatusError::Io(error)),
    }
    decode_snapshot(&bytes)
}

/// Formats a snapshot as plain text for the CLI and the sign-in view.
#[must_use]
pub fn render_text(snapshot: &WindowsStatusSnapshot) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Zorva device status");
    let _ = writeln!(out, "Generated:     {}", snapshot.generated_at.to_rfc3339());
    let _ = writeln!(out, "Agent version: {}", snapshot.agent_version);
    out.push('\n');

    let manager = match (&snapshot.manager.host, snapshot.manager.enrollment) {
        (Some(host), enrollment) => format!("{host} ({})", enrollment_label(enrollment)),
        (None, enrollment) => enrollment_label(enrollment).to_owned(),
    };
    let _ = writeln!(out, "Manager:       {manager}");
    let last_sync = snapshot
        .manager
        .last_sync
        .map_or_else(|| "never".to_owned(), |at| at.to_rfc3339());
    let _ = writeln!(
        out,
        "Last sync:     {last_sync} ({})",
        sync_label(snapshot.manager.sync)
    );
    let _ = writeln!(
        out,
        "Policy source: {}",
        policy_source_label(snapshot.policy.source)
    );
    if let Some(sequence) = snapshot.policy.applied_sequence {
        let _ = writeln!(out, "Policy sequence: {sequence}");
    }
    let _ = writeln!(out, "{}:", list_heading("Settings", &snapshot.settings));
    for setting in &snapshot.settings.items {
        let value = match setting.value {
            Some(true) => "on",
            Some(false) => "off",
            None => "value not shown",
        };
        let _ = writeln!(out, "  - {}: {value}", setting.name);
    }
    write_truncation(&mut out, &snapshot.settings);
    out.push('\n');

    let results = &snapshot.results;
    if results.evaluated {
        let _ = writeln!(
            out,
            "Compliance:    {} (score {})",
            state_label(results.state),
            results.score
        );
        let _ = writeln!(
            out,
            "Checks:        {} pass, {} fail, {} error or unknown, {} not applicable",
            results.pass, results.fail, results.error, results.not_applicable
        );
        if results.failing_checks.total > 0 {
            let _ = writeln!(
                out,
                "{}:",
                list_heading("Failing checks", &results.failing_checks)
            );
            for check in &results.failing_checks.items {
                let _ = writeln!(out, "  - {}", check.as_str());
            }
            write_truncation(&mut out, &results.failing_checks);
        }
        if results.checks.total > 0 {
            let _ = writeln!(out, "{}:", list_heading("Check results", &results.checks));
            for line in &results.checks.items {
                let _ = writeln!(
                    out,
                    "  - {}: {}",
                    line.check_id,
                    check_status_label(line.status)
                );
                if let Some(summary) = &line.summary {
                    let _ = writeln!(out, "      {summary}");
                }
                if let Some(next) = &line.next_step {
                    let _ = writeln!(out, "      Next: {next}");
                }
            }
            write_truncation(&mut out, &results.checks);
        }
    } else {
        let _ = writeln!(out, "Compliance:    not evaluated yet");
    }
    out.push('\n');

    if snapshot.data_shared.is_empty() {
        let _ = writeln!(out, "Data shared with the manager: none");
    } else {
        let _ = writeln!(
            out,
            "Data shared with the manager: {}",
            snapshot.data_shared.join(", ")
        );
    }
    write_queue(&mut out, &snapshot.report_queue);
    out
}

fn write_queue(out: &mut String, queue: &ReportQueueStatus) {
    let _ = writeln!(
        out,
        "Reports waiting for the manager: {}; lost: {}",
        queue.queued, queue.dropped_total
    );
    if let Some(oldest) = queue.oldest_observed_at {
        let _ = writeln!(
            out,
            "  Oldest waiting report observed: {}",
            oldest.to_rfc3339()
        );
    }
    if let Some(retry) = queue.next_attempt_at {
        let _ = writeln!(out, "  Next retry after {}", retry.to_rfc3339());
    }
}

fn list_heading<T>(label: &str, list: &ListView<T>) -> String {
    if list.truncated {
        format!("{label} ({} of {} shown)", list.items.len(), list.total)
    } else {
        format!("{label} ({})", list.total)
    }
}

fn write_truncation<T>(out: &mut String, list: &ListView<T>) {
    if list.truncated {
        let _ = writeln!(
            out,
            "  ... {} more not shown",
            list.total as usize - list.items.len()
        );
    }
}

/// Explains to a user why the status cannot be shown.
#[must_use]
pub fn render_unavailable(error: &WindowsStatusError) -> String {
    format!("Zorva device status\n\n{error}\n")
}

const fn enrollment_label(enrollment: EnrollmentState) -> &'static str {
    match enrollment {
        EnrollmentState::Standalone => "standalone, no manager",
        EnrollmentState::Pending => "enrolment pending",
        EnrollmentState::Enrolled => "enrolled",
        EnrollmentState::Revoked => "access denied, check certificate and enrolment",
    }
}

const fn sync_label(sync: SyncStatus) -> &'static str {
    match sync {
        SyncStatus::NotApplicable => "not applicable",
        SyncStatus::Never => "never synced",
        SyncStatus::Recent => "recent",
        SyncStatus::Stale => "stale; last known policy stays in force",
    }
}

const fn policy_source_label(source: PolicySource) -> &'static str {
    match source {
        PolicySource::None => "none",
        PolicySource::LocalFile => "local policy file",
        PolicySource::SignedBundle => "signed policy from the manager",
        PolicySource::BuiltInBaseline => "built-in Windows baseline (report mode)",
    }
}

const fn check_status_label(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "pass",
        CheckStatus::Fail => "fail",
        CheckStatus::Error => "error",
        CheckStatus::Unknown => "unknown",
        CheckStatus::NotApplicable => "not applicable",
    }
}

const fn state_label(state: DeviceState) -> &'static str {
    match state {
        DeviceState::Compliant => "compliant",
        DeviceState::AtRisk => "at risk",
        DeviceState::NonCompliant => "non-compliant",
        DeviceState::Stale => "stale",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    fn sample() -> WindowsStatusSnapshot {
        WindowsStatusSnapshot {
            schema_version: WINDOWS_STATUS_SCHEMA_VERSION,
            generated_at: Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap(),
            agent_version: "0.1.0".to_owned(),
            manager: ManagerStatus {
                enrollment: EnrollmentState::Standalone,
                host: None,
                last_sync: None,
                sync: SyncStatus::NotApplicable,
            },
            policy: PolicyStatus {
                source: PolicySource::LocalFile,
                applied_sequence: None,
            },
            settings: ListView {
                items: vec![SettingStatus {
                    name: "ci.offline-marker".to_owned(),
                    value: None,
                }],
                total: 1,
                truncated: false,
            },
            results: ResultsStatus {
                evaluated: true,
                state: DeviceState::NonCompliant,
                score: 40,
                pass: 2,
                fail: 1,
                error: 0,
                not_applicable: 1,
                failing_checks: ListView {
                    items: vec![CheckId::parse("disk.encryption").expect("valid id")],
                    total: 1,
                    truncated: false,
                },
                checks: ListView {
                    items: vec![CheckLine {
                        check_id: CheckId::parse("disk.encryption").expect("valid id"),
                        status: zorva_core::CheckStatus::Fail,
                        summary: None,
                        next_step: Some("Turn on device encryption.".to_owned()),
                    }],
                    total: 1,
                    truncated: false,
                },
            },
            data_shared: vec![],
            report_queue: ReportQueueStatus::default(),
        }
    }

    #[test]
    fn snapshot_round_trips_and_has_only_the_documented_top_level_fields() {
        let snapshot = sample();
        let bytes = serde_json::to_vec(&snapshot).expect("encode");
        assert_eq!(decode_snapshot(&bytes).expect("decode"), snapshot);

        let value = serde_json::to_value(&snapshot).expect("value");
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "agent_version",
                "data_shared",
                "generated_at",
                "manager",
                "policy",
                "report_queue",
                "results",
                "schema_version",
                "settings",
            ]
        );
    }

    #[test]
    fn decode_rejects_other_schema_versions_and_oversized_input() {
        let mut snapshot = sample();
        snapshot.schema_version = WINDOWS_STATUS_SCHEMA_VERSION + 1;
        let bytes = serde_json::to_vec(&snapshot).expect("encode");
        assert!(matches!(
            decode_snapshot(&bytes),
            Err(WindowsStatusError::UnsupportedSchema(_))
        ));
        assert!(matches!(
            decode_snapshot(&vec![b' '; MAX_WINDOWS_STATUS_BYTES + 1]),
            Err(WindowsStatusError::TooLarge)
        ));
        assert!(matches!(
            decode_snapshot(b"not json"),
            Err(WindowsStatusError::Malformed(_))
        ));
    }

    #[test]
    fn text_view_shows_manager_policy_settings_and_results() {
        let text = render_text(&sample());
        assert!(text.contains("Manager:       standalone, no manager"));
        assert!(text.contains("Policy source: local policy file"));
        assert!(text.contains("Settings (1):"));
        assert!(text.contains("  - ci.offline-marker: value not shown"));
        assert!(text.contains("Compliance:    non-compliant (score 40)"));
        assert!(text.contains("Failing checks (1):\n  - disk.encryption"));
        assert!(text.contains("Data shared with the manager: none"));
    }

    #[test]
    fn denied_sync_does_not_assert_that_the_manager_revoked_the_device() {
        // A certificate that expired on the manager also produces a forbidden sync.
        let mut snapshot = sample();
        snapshot.manager.enrollment = EnrollmentState::Revoked;
        snapshot.manager.host = Some("mgmt.example.test".to_owned());
        let text = render_text(&snapshot);
        assert!(
            text.contains("mgmt.example.test (access denied, check certificate and enrolment)")
        );
    }

    #[test]
    fn text_view_reports_a_stale_enrolled_device_without_hiding_its_manager() {
        let mut snapshot = sample();
        snapshot.manager = ManagerStatus {
            enrollment: EnrollmentState::Enrolled,
            host: Some("mgmt.example.test".to_owned()),
            last_sync: Some(Utc.with_ymd_and_hms(2026, 12, 10, 0, 0, 0).unwrap()),
            sync: SyncStatus::Stale,
        };
        snapshot.policy.source = PolicySource::SignedBundle;
        snapshot.policy.applied_sequence = Some(7);
        snapshot.results.evaluated = false;
        snapshot.data_shared = vec!["check results".to_owned()];
        let text = render_text(&snapshot);
        assert!(text.contains("Manager:       mgmt.example.test (enrolled)"));
        assert!(text.contains("stale; last known policy stays in force"));
        assert!(text.contains("Policy sequence: 7"));
        assert!(text.contains("Compliance:    not evaluated yet"));
        assert!(text.contains("Data shared with the manager: check results"));
    }

    #[test]
    fn text_view_shows_known_boolean_values_and_names_truncated_lists() {
        let mut snapshot = sample();
        snapshot.settings = ListView {
            items: vec![SettingStatus {
                name: "patches.auto_apply".to_owned(),
                value: Some(true),
            }],
            total: 3,
            truncated: true,
        };
        let text = render_text(&snapshot);
        assert!(text.contains("Settings (1 of 3 shown):"));
        assert!(text.contains("  - patches.auto_apply: on"));
        assert!(text.contains("  ... 2 more not shown"));
    }

    #[test]
    fn unavailable_view_explains_the_downtime_without_internal_detail() {
        let text = render_unavailable(&WindowsStatusError::Unavailable);
        assert!(text.contains("the Zorva agent is not running"));
        assert!(!text.contains("pipe"));
    }
}

#[cfg(test)]
mod report_queue_status_tests {
    use super::*;
    use chrono::TimeZone as _;

    fn base() -> WindowsStatusSnapshot {
        WindowsStatusSnapshot {
            schema_version: WINDOWS_STATUS_SCHEMA_VERSION,
            generated_at: Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap(),
            agent_version: "0.2.0".to_owned(),
            manager: ManagerStatus {
                enrollment: EnrollmentState::Standalone,
                host: None,
                last_sync: None,
                sync: SyncStatus::NotApplicable,
            },
            policy: PolicyStatus {
                source: PolicySource::LocalFile,
                applied_sequence: None,
            },
            settings: ListView {
                items: Vec::new(),
                total: 0,
                truncated: false,
            },
            results: ResultsStatus {
                evaluated: false,
                state: DeviceState::Stale,
                score: 0,
                pass: 0,
                fail: 0,
                error: 0,
                not_applicable: 0,
                failing_checks: ListView {
                    items: Vec::new(),
                    total: 0,
                    truncated: false,
                },
                checks: ListView {
                    items: Vec::new(),
                    total: 0,
                    truncated: false,
                },
            },
            data_shared: Vec::new(),
            report_queue: ReportQueueStatus::default(),
        }
    }

    #[test]
    fn an_older_snapshot_without_the_queue_field_decodes_with_nothing_queued() {
        let mut value = serde_json::to_value(base()).unwrap();
        value.as_object_mut().unwrap().remove("report_queue");
        let decoded = decode_snapshot(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(decoded.report_queue, ReportQueueStatus::default());
    }

    #[test]
    fn the_text_view_shows_reports_waiting_and_lost() {
        let mut snapshot = base();
        snapshot.report_queue = ReportQueueStatus {
            queued: 3,
            dropped_total: 2,
            oldest_observed_at: Some(Utc.with_ymd_and_hms(2026, 12, 15, 8, 0, 0).unwrap()),
            next_attempt_at: None,
        };
        let text = render_text(&snapshot);
        assert!(
            text.contains("Reports waiting for the manager: 3; lost: 2"),
            "{text}"
        );
        assert!(
            text.contains("Oldest waiting report observed: 2026-12-15T08:00:00+00:00"),
            "{text}"
        );
    }
}
