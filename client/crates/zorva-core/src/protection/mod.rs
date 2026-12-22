//! Shared domain models and protocol contracts for `OpenHATOS` Enterprise Endpoint Protection.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub mod advisories;
pub mod bundle_signature;
pub mod ocsf;
pub mod sigma;

/// Default Unix domain socket path for local IPC between CLI/GUI and `eep-service`.
pub const DEFAULT_LOCAL_SOCKET_PATH: &str = "/run/eep/eep.sock";

/// Default local data directory for `eep-service` (SQLite DB, quarantine vault, feeds).
pub const DEFAULT_DATA_DIR: &str = "/var/lib/eep";

/// Default local DNS filter listen address integrated with `systemd-resolved`
/// (avoids `127.0.0.53` and `127.0.0.54`, which are both reserved by `systemd-resolved`).
pub const DEFAULT_DNS_LISTEN_ADDR: &str = "127.0.0.55:53";

/// Default loopback TCP address for `eep-service` when TCP mode is explicitly requested.
pub const DEFAULT_LOCAL_SERVICE_ADDR: &str = "127.0.0.1:9443";

/// Default loopback HTTP base URL (used in dev/test fallback).
pub const DEFAULT_LOCAL_SERVICE_URL: &str = "http://127.0.0.1:9443";

/// Default socket address for the cloud/enterprise Web API server.
pub const DEFAULT_API_ADDR: &str = "0.0.0.0:8080";

/// High-level protection posture of an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionStatus {
    /// Agent is healthy and active protections are enabled.
    Protected,
    /// Agent is running with degraded capabilities or pending updates.
    Degraded,
    /// Host network isolation is active.
    Isolated,
}

/// Severity classification for endpoint security alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    /// Informational or low-impact finding.
    Low,
    /// Suspicious activity requiring analyst review.
    Medium,
    /// Confirmed malicious indicator or policy violation.
    High,
    /// Active compromise or malware detection.
    Critical,
}

/// Health status of local protection subsystems inside `eep-service`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent boolean health flags for local protection subsystems"
)]
pub struct EngineHealth {
    /// Whether the `nftables` IP/CIDR blocking engine is active.
    pub nftables_active: bool,
    /// Whether the local DNS FQDN filter is active.
    pub dns_filter_active: bool,
    /// Whether `nftables` DNS bypass protection (rogue DNS, `DoT`, and `DoH` blocking) is active.
    #[serde(default)]
    pub dns_bypass_protection_active: bool,
    /// Whether the on-download file watcher is active.
    pub download_watcher_active: bool,
    /// Whether the kernel process execution & lineage telemetry monitor is active.
    #[serde(default)]
    pub process_monitor_active: bool,
    /// Whether ransomware canary and entropy-burst protection is active.
    #[serde(default)]
    pub ransomware_guard_active: bool,
    /// Whether Btrfs snapshot-backed rollback is available on the host.
    #[serde(default)]
    pub btrfs_rollback_available: bool,
    /// Whether periodic Linux persistence auditing is active.
    #[serde(default)]
    pub persistence_auditor_active: bool,
    /// Whether `fanotify` synchronous on-access execution blocking is active.
    #[serde(default)]
    pub fanotify_active: bool,
    /// Whether the running execution guard has observed a coverage gap.
    /// Absent when the guard is inactive or the agent predates this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fanotify_coverage_degraded: Option<bool>,
    /// Whether local per-process network attribution is enabled (RFC-0009-R1).
    #[serde(default)]
    pub network_attribution_active: bool,
    /// Whether the network attribution collector has observed errors or coverage gaps (RFC-0009-R4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_attribution_degraded: Option<bool>,
    /// Directories currently watched for downloaded files.
    pub watched_dirs: Vec<String>,
}

impl EngineHealth {
    /// Human-readable execution guard state; no observed gap is not a coverage guarantee.
    #[must_use]
    pub fn execution_guard_summary(&self) -> &'static str {
        if self.fanotify_active {
            match self.fanotify_coverage_degraded {
                Some(true) => "active; coverage degraded (check agent journal)",
                Some(false) => "active; no coverage gap reported",
                None => "active; coverage unknown",
            }
        } else {
            "inactive"
        }
    }

    /// Human-readable local process network attribution state (RFC-0009-R1, R4).
    #[must_use]
    pub fn network_attribution_summary(&self) -> &'static str {
        if self.network_attribution_active {
            match self.network_attribution_degraded {
                Some(true) => "active; degraded (incomplete coverage or collector error)",
                Some(false) => "active",
                None => "active; coverage unknown",
            }
        } else {
            "inactive"
        }
    }
}

/// Summary statistics for loaded threat intelligence indicators.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedStats {
    /// Number of active blocked IP/CIDR entries.
    pub blocked_ips: usize,
    /// Number of active blocked FQDNs (including hosts extracted from URL feeds).
    pub blocked_fqdns: usize,
    /// Number of active malicious SHA-256 file hashes.
    pub blocked_hashes: usize,
    /// Timestamp of the most recent threat feed refresh.
    pub last_updated_at: Option<Timestamp>,
    /// Version of the signed feed bundle loaded into the indicator index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_feed_version: Option<u64>,
}

/// Summary of an alert detected on an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSummary {
    /// Unique identifier for the alert.
    pub id: Uuid,
    /// Human-readable alert title.
    pub title: String,
    /// Severity level.
    pub severity: AlertSeverity,
    /// Timestamp when the alert was recorded.
    pub detected_at: Timestamp,
    /// Detection source (e.g., `dns_filter`, `nftables`, `download_scanner`).
    pub source: String,
}

/// Current status reported by the local `eep-service` daemon to CLI/GUI clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// Stable identifier for this endpoint agent.
    pub endpoint_id: Uuid,
    /// Hostname of the machine running the local service.
    pub hostname: String,
    /// Operating system identifier (e.g., `linux`, `windows`, `macos`).
    pub os: String,
    /// Running service version.
    pub version: String,
    /// Current protection posture.
    pub protection_status: ProtectionStatus,
    /// Status of local protection subsystems.
    #[serde(default)]
    pub engine_health: EngineHealth,
    /// Loaded threat intelligence counts.
    #[serde(default)]
    pub feed_stats: FeedStats,
    /// Total files currently held in the quarantine vault.
    #[serde(default)]
    pub quarantined_count: usize,
    /// Whether an upstream Web API is configured and reachable.
    pub api_connected: bool,
    /// Configured upstream Web API base URL, if any.
    pub api_url: Option<String>,
    /// Timestamp of the last successful upstream heartbeat, if any.
    pub last_sync_at: Option<Timestamp>,
    /// Active local alerts.
    pub active_alerts: Vec<AlertSummary>,
    /// Configured USB policy, when reported by the service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb_policy: Option<UsbPolicyStatus>,
}

/// Observed local USB enforcement state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbEnforcementState {
    /// Enforcement is turned off; decisions are logged only or reporting is disabled.
    #[default]
    Inactive,
    /// Local enforcement is applied and verified against live daemon state.
    Active,
    /// Enforcement was requested, but live verification failed or a dependency is unavailable.
    Degraded,
    /// A conflicting non-Zorva `USBGuard` policy or external edit was detected; Zorva left it untouched.
    Conflict,
}

/// Local USB policy configuration and enforcement availability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbPolicyStatus {
    /// Configured policy mode.
    pub mode: String,
    /// Whether the mode is recognized by the service.
    pub valid_mode: bool,
    /// Configured permitted VID:PID pairs.
    pub allowlist: Vec<String>,
    /// Whether the service actively enforces USB decisions (true only when verified).
    pub enforcement_active: bool,
    /// Whether enforcement was explicitly requested by an administrator.
    #[serde(default)]
    pub enforcement_requested: bool,
    /// Verified enforcement state (`inactive`, `active`, `degraded`, or `conflict`).
    #[serde(default)]
    pub enforcement_state: UsbEnforcementState,
    /// Diagnostic explanation when enforcement is degraded, conflicted, or inactive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement_note: Option<String>,
}

/// A request to configure local USB policy reporting or opt-in enforcement.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbPolicyUpdate {
    /// Policy mode: `off`, `audit`, `allowlist`, or `read_only`.
    pub mode: String,
    /// Permitted VID:PID pairs for allowlist mode.
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Explicit local opt-in to enforce decisions via `USBGuard`. Defaults to `false`.
    #[serde(default)]
    pub enforce: bool,
    /// Preview snapshot digest confirming an enforcing policy change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_snapshot_id: Option<String>,
    /// Declared local recovery method that does not rely on affected USB devices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_method: Option<String>,
}

/// Result of a local `USBGuard` recovery operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbPolicyRecoveryResult {
    /// Whether Zorva restored its prior recorded `USBGuard` state.
    pub restored: bool,
    /// Whether recovery stopped due to a foreign or externally edited `USBGuard` state.
    pub conflict: bool,
    /// Resulting enforcement state after recovery.
    pub enforcement_state: UsbEnforcementState,
    /// Human-readable summary of the recovery outcome.
    pub message: String,
}

/// A read-only view of proposed USB decisions and affected connected devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbPolicyPreview {
    /// Normalized proposed policy.
    pub proposal: UsbPolicyUpdate,
    /// Current policy, when configured.
    pub current: Option<UsbPolicyStatus>,
    /// Connected devices and the proposed decision for each one.
    pub devices: Vec<UsbPolicyPreviewDevice>,
    /// Connected devices that would be blocked or restricted if enforced.
    #[serde(default)]
    pub affected_devices: Vec<UsbPolicyPreviewDevice>,
    /// Digest of the proposal, current policy and device snapshot; not an authorization token.
    pub snapshot_id: String,
}

/// One connected USB device and its proposed reporting decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbPolicyPreviewDevice {
    /// Sysfs USB port path.
    pub location: String,
    /// Vendor and product identifiers.
    pub vid: String,
    /// Product identifier.
    pub pid: String,
    /// Device serial, when available.
    pub serial: Option<String>,
    /// Device class, when available.
    pub class: Option<String>,
    /// Reported interface classes.
    pub interface_classes: Vec<String>,
    /// Whether all expected interface classes were readable.
    pub interface_classes_complete: bool,
    /// Proposed decision: `off`, `observe`, `allow`, `block`, `read_only`, or `unknown`.
    pub decision: String,
}

impl UsbPolicyPreview {
    /// Formats the preview and highlights any devices affected by enforcement.
    #[must_use]
    pub fn summary(&self) -> String {
        use std::fmt::Write as _;
        let enforcement_line = if self.proposal.enforce {
            "Enforcement requested: explicit confirmation with this snapshot is required."
        } else {
            "Decisions are not enforced."
        };
        let mut out = format!(
            "USB policy preview: {}\nAllowlist: {}\nSnapshot: {}\n{enforcement_line}\n",
            self.proposal.mode,
            self.proposal.allowlist.join(", "),
            self.snapshot_id
        );
        if self.proposal.enforce && !self.affected_devices.is_empty() {
            let _ = writeln!(
                out,
                "Affected connected devices ({} may be disconnected or restricted):",
                self.affected_devices.len()
            );
            for device in &self.affected_devices {
                let _ = writeln!(
                    out,
                    "  ! {} {}:{} ({})",
                    device.location, device.vid, device.pid, device.decision
                );
            }
        }
        if self.devices.is_empty() {
            out.push_str("No USB devices found.\n");
        }
        for device in &self.devices {
            let _ = writeln!(
                out,
                "{} {}:{} serial {} class {} interfaces {:?} complete {}: {}",
                device.location,
                device.vid,
                device.pid,
                device.serial.as_deref().unwrap_or("-"),
                device.class.as_deref().unwrap_or("-"),
                device.interface_classes,
                device.interface_classes_complete,
                device.decision
            );
        }
        out
    }
}

impl UsbPolicyStatus {
    /// Summarizes the configured policy and verified enforcement state.
    #[must_use]
    pub fn summary(&self) -> String {
        let mode = if self.valid_mode {
            self.mode.clone()
        } else {
            format!("{} (unrecognized; monitor inactive)", self.mode)
        };
        let allowlist = if self.allowlist.is_empty() {
            "none".to_owned()
        } else {
            self.allowlist.join(", ")
        };
        let enforcement = if !self.valid_mode || self.mode.trim().eq_ignore_ascii_case("off") {
            "inactive; USB reporting is disabled".to_owned()
        } else if self.enforcement_active && self.enforcement_state == UsbEnforcementState::Active {
            "active".to_owned()
        } else {
            match self.enforcement_state {
                UsbEnforcementState::Active => "active".to_owned(),
                UsbEnforcementState::Degraded => match &self.enforcement_note {
                    Some(note) => format!("degraded; {note}"),
                    None => "degraded; enforcement could not be verified".to_owned(),
                },
                UsbEnforcementState::Conflict => match &self.enforcement_note {
                    Some(note) => format!("conflict; {note}"),
                    None => "conflict; existing USBGuard policy left untouched".to_owned(),
                },
                UsbEnforcementState::Inactive => match &self.enforcement_note {
                    Some(note) if self.enforcement_requested => format!("inactive; {note}"),
                    _ => "inactive; decisions are logged only".to_owned(),
                },
            }
        };
        format!("USB policy: {mode}\nAllowed VID:PID: {allowlist}\nUSB enforcement: {enforcement}")
    }
}

/// Type of indicator targeted by a local policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// IPv4/IPv6 address or CIDR range.
    Ip,
    /// Fully qualified domain name (matches exact domain and subdomains).
    Fqdn,
    /// Full URL (its host/IP is extracted for network blocking).
    Url,
    /// Hex-encoded SHA-256 file digest.
    Sha256,
    /// Absolute executable path for per-application local egress rules (RFC-0009).
    Executable,
}

/// Enforcement action for a local policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Block access or quarantine matching artifacts.
    Block,
    /// Explicitly allow, overriding threat-feed blocks.
    Allow,
}

/// Persisted local policy rule configured by the user or administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Unique rule identifier.
    pub id: Uuid,
    /// Indicator type.
    pub kind: RuleKind,
    /// Normalized indicator value.
    pub value: String,
    /// Enforcement action.
    pub action: RuleAction,
    /// Optional human-readable justification.
    pub reason: Option<String>,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

/// Request payload to create a new local policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRuleRequest {
    /// Indicator type.
    pub kind: RuleKind,
    /// Raw indicator value (IP/CIDR, FQDN, URL, SHA-256, or absolute executable path).
    pub value: String,
    /// Enforcement action.
    pub action: RuleAction,
    /// Optional human-readable reason.
    pub reason: Option<String>,
}

/// Read-only preview describing the scope and affected active processes of a proposed rule (RFC-0009-R13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRulePreview {
    /// Indicator type.
    pub kind: RuleKind,
    /// Normalized indicator value.
    pub value: String,
    /// Proposed enforcement action.
    pub action: RuleAction,
    /// Currently tracked local processes matching this rule (when applicable).
    #[serde(default)]
    pub affected_active_processes: Vec<String>,
    /// Summary of where the rule applies.
    pub enforcement_scope: String,
    /// Explicit note on attribution and coverage limits.
    pub coverage_note: String,
}

/// Category of security event recorded in the local SQLite log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Outbound connection to a blocked IP/CIDR was blocked.
    NetworkIpBlocked,
    /// DNS query for a blocked FQDN/URL host was sinkholed.
    NetworkFqdnBlocked,
    /// A scanned file matched a known malware signature or hash.
    FileMalicious,
    /// A malicious file was moved into the quarantine vault.
    FileQuarantined,
    /// A quarantined file was restored by an operator.
    FileRestored,
    /// Threat intelligence feeds were refreshed.
    FeedUpdated,
    /// A threat intelligence feed update failed verification or parsing and rolled back.
    FeedRollback,
    /// A suspicious parent-child process execution chain or anomalous binary launch was observed.
    SuspiciousProcessChain,
    /// A hidden ransomware canary decoy file was modified, renamed, or deleted.
    RansomwareCanaryTripped,
    /// Rapid high-entropy writes or mass renames indicative of ransomware encryption were detected.
    RansomwareEntropyBurst,
    /// A Linux persistence vector was added or modified.
    PersistenceChanged,
    /// A monitored system file changed hash, mode, owner or group.
    IntegrityChanged,
    /// A USB device was attached and evaluated against the device policy.
    UsbDeviceAttached,
    /// An execution policy matched; the event summary records whether it was blocked or audited.
    ExecutionBlocked,
    /// The agent sends a file to the deep scan of the management server.
    SampleUploaded,
}

/// Returns owned technique identifiers for an event kind.
#[must_use]
pub fn event_techniques(kind: EventKind) -> Vec<String> {
    mitre_techniques(kind)
        .iter()
        .map(|technique| (*technique).to_owned())
        .collect()
}

/// MITRE ATT&CK technique identifiers for an event kind.
#[must_use]
pub const fn mitre_techniques(kind: EventKind) -> &'static [&'static str] {
    match kind {
        EventKind::NetworkIpBlocked => &["T1071"],
        EventKind::NetworkFqdnBlocked => &["T1071.004"],
        EventKind::FileMalicious => &["T1204"],
        EventKind::FileQuarantined => &["T1204", "T1587.001"],
        EventKind::FileRestored | EventKind::SampleUploaded => &[],
        EventKind::FeedUpdated | EventKind::FeedRollback => &["T1588.007"],
        EventKind::SuspiciousProcessChain => &["T1059.004", "T1059.005"],
        EventKind::RansomwareCanaryTripped | EventKind::RansomwareEntropyBurst => &["T1486"],
        EventKind::PersistenceChanged => &["T1543.002", "T1053.003"],
        EventKind::IntegrityChanged => &["T1565", "T1222"],
        EventKind::UsbDeviceAttached => &["T1091", "T1200"],
        EventKind::ExecutionBlocked => &["T1059"],
    }
}

/// Metadata for a single process observed by the runtime telemetry monitor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessNode {
    /// OS process identifier (`PID`).
    pub pid: u32,
    /// Parent process identifier (`PPID`).
    pub ppid: u32,
    /// Real user ID owning the process, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Kernel task name (`comm`).
    pub comm: String,
    /// Resolved executable path (e.g., `/usr/bin/bash`), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Whether the observed executable inode had no remaining filesystem links.
    /// Absent when the monitor could not inspect the executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_unlinked: Option<bool>,
    /// Command-line invocation string, if captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    /// Hex-encoded SHA-256 digest of the executable, if computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Timestamp when the process event was captured.
    pub started_at: Timestamp,
}

/// Parent-child process lineage context attached to process-related [`SecurityEvent`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessContext {
    /// Leaf process that triggered the event.
    pub process: ProcessNode,
    /// Ordered ancestor chain from root-most observed ancestor down to the immediate parent.
    #[serde(default)]
    pub ancestors: Vec<ProcessNode>,
    /// Human-readable lineage summary (`root -> parent (ppid) -> child (pid)`).
    pub lineage: String,
    /// Whether the observed ancestry reached a process with no parent.
    /// Absent when the producer cannot determine completeness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_complete: Option<bool>,
}

/// Outcome of an execution policy response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOutcome {
    /// A denial response was sent to the kernel.
    Blocked,
    /// An allow response was sent for a policy match in audit mode.
    Audited,
    /// The kernel response could not be sent.
    Unconfirmed,
}

impl ExecutionOutcome {
    /// Stable wire value for rule matching.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Audited => "audited",
            Self::Unconfirmed => "unconfirmed",
        }
    }
}

/// Persisted security event displayed in `eep-cli` and `eep-gui`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Source address of a blocked DNS query, when observed by the DNS listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_src_ip: Option<std::net::IpAddr>,
    /// Execution policy outcome, when recorded by the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_outcome: Option<ExecutionOutcome>,
    /// SHA-256 of the detected file, when the scanner computed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    /// Unique event identifier.
    pub id: Uuid,
    /// Event category.
    pub kind: EventKind,
    /// Severity classification.
    pub severity: AlertSeverity,
    /// Human-readable description.
    pub summary: String,
    /// Target indicator (IP, FQDN, or file path).
    pub target: String,
    /// Matching rule or feed name, if applicable.
    pub rule_name: Option<String>,
    /// Timestamp when the event occurred.
    pub occurred_at: Timestamp,
    /// Correlated process execution and parent-child lineage context, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessContext>,
    /// MITRE ATT&CK technique identifiers for this event kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_techniques: Vec<String>,
}

impl SecurityEvent {
    /// Techniques recorded on the event, falling back to the kind mapping.
    ///
    /// Older rows and payloads carry an empty list, so the mapping is used
    /// until a re-scan stores the value.
    #[must_use]
    pub fn techniques(&self) -> Vec<String> {
        if self.mitre_techniques.is_empty() {
            event_techniques(self.kind)
        } else {
            self.mitre_techniques.clone()
        }
    }
}

/// Paginated insertion-order slice of security events returned by the local event feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPage {
    /// Events ordered oldest-inserted first (`rowid ASC`).
    pub events: Vec<SecurityEvent>,
    /// Monotonic insertion cursor to pass as `after` on the next poll.
    pub next_cursor: u64,
}

/// Metadata for a read-only Btrfs rollback snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    /// Unique snapshot identifier (e.g., `eep-1733660000-a1b2`).
    pub id: String,
    /// Source subvolume path that was snapshotted (e.g., `/home`).
    pub source_subvolume: String,
    /// Filesystem path of the read-only snapshot directory.
    pub snapshot_path: String,
    /// Optional human-readable reason for the snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Timestamp when the snapshot was created.
    pub created_at: Timestamp,
    /// Whether the snapshot is read-only.
    pub read_only: bool,
}

/// Request payload to create a new Btrfs rollback snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateSnapshotRequest {
    /// Optional human-readable reason for creating the snapshot.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request payload to restore a file from a Btrfs rollback snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackRestoreRequest {
    /// Snapshot identifier returned by `GET /api/v1/rollback/snapshots`.
    pub snapshot_id: String,
    /// Absolute path of the file to restore inside the snapshotted subvolume.
    pub target_path: String,
}

/// Response returned after restoring a file from a Btrfs rollback snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackRestoreResponse {
    /// Snapshot identifier used for the restore.
    pub snapshot_id: String,
    /// Path that was restored.
    pub restored_path: String,
    /// Number of bytes written to the restored file.
    pub bytes_restored: u64,
}

/// Metadata for a file stored inside the local quarantine vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    /// Unique quarantine record identifier.
    pub id: Uuid,
    /// Original filesystem path prior to quarantine.
    pub original_path: String,
    /// Path inside the quarantine vault.
    pub quarantine_path: String,
    /// Hex-encoded SHA-256 digest of the quarantined file.
    pub sha256: String,
    /// Signature or rule that triggered quarantine.
    pub rule_name: String,
    /// File size in bytes.
    pub file_size: u64,
    /// Timestamp when the file was quarantined.
    pub quarantined_at: Timestamp,
}

/// Request payload to scan a file on demand via `eep-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRequest {
    /// Absolute path to the file to scan.
    pub path: String,
    /// Whether to automatically quarantine the file if detected as malicious.
    #[serde(default)]
    pub quarantine_if_malicious: bool,
}

/// Outcome of scanning a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdict {
    /// File did not match any known malicious hash or signature.
    Clean,
    /// File matched a malicious hash or signature.
    Malicious,
}

/// Detailed result returned by the file scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Path of the scanned file.
    pub path: String,
    /// Hex-encoded SHA-256 digest of the file.
    pub sha256: String,
    /// Size of the file in bytes.
    pub file_size: u64,
    /// Detection verdict.
    pub verdict: ScanVerdict,
    /// Matching rule or hash source when malicious.
    pub rule_name: Option<String>,
    /// Quarantine record ID if the file was moved to quarantine.
    pub quarantined_id: Option<Uuid>,
}

/// Request payload when restoring a file from quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreRequest {
    /// If `true`, add the file's SHA-256 digest to the local allowlist to prevent re-quarantine.
    #[serde(default = "default_true")]
    pub allowlist_hash: bool,
}

const fn default_true() -> bool {
    true
}

/// Heartbeat payload sent from `eep-service` to `eep-api` when upstream sync is configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointHeartbeat {
    /// Unique endpoint identifier.
    pub endpoint_id: Uuid,
    /// Machine hostname.
    pub hostname: String,
    /// Operating system identifier.
    pub os: String,
    /// Local service version.
    pub version: String,
    /// Current protection posture.
    pub protection_status: ProtectionStatus,
    /// Number of currently active local alerts.
    pub active_alert_count: usize,
    /// Timestamp when the heartbeat was generated.
    pub reported_at: Timestamp,
}

/// Endpoint inventory record exposed by `eep-api` to the Nuxt web UI and operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointRecord {
    /// Unique endpoint identifier.
    pub endpoint_id: Uuid,
    /// Machine hostname.
    pub hostname: String,
    /// Operating system identifier.
    pub os: String,
    /// Agent version last reported.
    pub version: String,
    /// Protection status last reported.
    pub protection_status: ProtectionStatus,
    /// Active alert count last reported.
    pub active_alert_count: usize,
    /// Timestamp when the API last received a heartbeat from this endpoint.
    pub last_seen_at: Timestamp,
}

/// Fleet-level aggregate status returned by `eep-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetStatus {
    /// API server version.
    pub api_version: String,
    /// Total number of registered endpoints.
    pub total_endpoints: usize,
    /// Number of endpoints currently in `Protected` state.
    pub protected_endpoints: usize,
    /// Number of endpoints currently in `Isolated` state.
    pub isolated_endpoints: usize,
    /// Total active alerts across all reporting endpoints.
    pub total_active_alerts: usize,
    /// Server timestamp when the summary was computed.
    pub generated_at: Timestamp,
}

/// Request payload to toggle local host isolation on `eep-service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationRequest {
    /// `true` to isolate the endpoint; `false` to restore normal networking.
    pub isolated: bool,
}

/// Request payload to toggle DNS bypass protection (rogue DNS, `DoT`, and `DoH` blocking) on `eep-service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBypassProtectionRequest {
    /// `true` to block direct outbound DNS/`DoT`/`DoH` egress; `false` to disable bypass blocking.
    pub enabled: bool,
}

/// Request payload to apply a detached Ed25519-signed threat feed bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedFeedBundleRequest {
    /// Raw JSON payload of the versioned threat feed bundle.
    pub payload: String,
    /// Hex-encoded 64-byte detached Ed25519 signature over `payload`.
    pub signature: String,
}

/// RFC 9457 Problem Details payload for structured HTTP API errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// URI reference identifying the problem type.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short, human-readable summary of the problem type.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Human-readable explanation specific to this occurrence.
    pub detail: String,
}

impl ProblemDetails {
    /// Creates a new RFC 9457 problem details payload.
    #[must_use]
    pub fn new(status: u16, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            problem_type: "about:blank".to_owned(),
            title: title.into(),
            status,
            detail: detail.into(),
        }
    }
}

/// Category of Linux persistence foothold monitored by the persistence auditor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceVector {
    /// Systemd service or timer unit file.
    SystemdUnit,
    /// XDG desktop autostart entry (`~/.config/autostart/*.desktop` or `/etc/xdg/autostart/*.desktop`).
    UserAutostart,
    /// System or user cron table / cron directory entry.
    CronJob,
    /// Dynamic linker preload configuration (`/etc/ld.so.preload`).
    LdPreload,
    /// OpenSSH `authorized_keys` file.
    SshAuthorizedKey,
    /// Shell startup profile (`/etc/profile`, `/etc/profile.d/*`, `~/.bashrc`, etc.).
    ShellProfile,
}

impl std::fmt::Display for PersistenceVector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::SystemdUnit => "systemd_unit",
            Self::UserAutostart => "user_autostart",
            Self::CronJob => "cron_job",
            Self::LdPreload => "ld_preload",
            Self::SshAuthorizedKey => "ssh_authorized_key",
            Self::ShellProfile => "shell_profile",
        };
        f.write_str(label)
    }
}

/// Snapshot of a discovered Linux persistence entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceEntry {
    /// Persistence mechanism category.
    pub vector: PersistenceVector,
    /// Canonical or normalized path to the persistence artifact.
    pub path: String,
    /// Hex-encoded SHA-256 digest of the artifact contents.
    pub sha256: String,
    /// Short human-readable summary (e.g. `Exec=` target or line count).
    pub summary: String,
    /// Timestamp when this entry was last observed.
    pub detected_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_status_round_trips_json() {
        let status = ServiceStatus {
            endpoint_id: Uuid::new_v4(),
            hostname: "fedora-workstation".to_owned(),
            os: "linux".to_owned(),
            version: "0.1.0".to_owned(),
            protection_status: ProtectionStatus::Protected,
            engine_health: EngineHealth {
                nftables_active: true,
                dns_filter_active: true,
                dns_bypass_protection_active: true,
                download_watcher_active: true,
                process_monitor_active: true,
                ransomware_guard_active: true,
                btrfs_rollback_available: true,
                persistence_auditor_active: true,
                fanotify_active: true,
                fanotify_coverage_degraded: Some(false),
                network_attribution_active: false,
                network_attribution_degraded: None,
                watched_dirs: vec!["/home/user/Downloads".to_owned()],
            },
            feed_stats: FeedStats {
                blocked_ips: 100,
                blocked_fqdns: 500,
                blocked_hashes: 250,
                last_updated_at: Some(Timestamp::now()),
                signed_feed_version: None,
            },
            quarantined_count: 1,
            api_connected: false,
            api_url: None,
            last_sync_at: None,
            active_alerts: Vec::new(),
            usb_policy: None,
        };

        let encoded = serde_json::to_string(&status).expect("serialize ServiceStatus");
        let decoded: ServiceStatus =
            serde_json::from_str(&encoded).expect("deserialize ServiceStatus");
        assert_eq!(status, decoded);
        let mut old_wire = serde_json::to_value(&status).unwrap();
        old_wire["engine_health"]
            .as_object_mut()
            .unwrap()
            .remove("fanotify_coverage_degraded");
        assert!(old_wire.get("usb_policy").is_none());
        let old_status: ServiceStatus = serde_json::from_value(old_wire).unwrap();
        assert!(old_status.usb_policy.is_none());
        assert_eq!(old_status.engine_health.fanotify_coverage_degraded, None);

        // Legacy saved report-only USB policies decode with enforcement disabled (RFC-0005-R1).
        let legacy_update: UsbPolicyUpdate =
            serde_json::from_str(r#"{"mode":"allowlist","allowlist":["1d6b:0002"]}"#)
                .expect("decode legacy UsbPolicyUpdate");
        assert!(!legacy_update.enforce);
        assert!(legacy_update.confirm_snapshot_id.is_none());
        let legacy_status: UsbPolicyStatus = serde_json::from_str(
            r#"{"mode":"allowlist","valid_mode":true,"allowlist":["1d6b:0002"],"enforcement_active":false}"#,
        )
        .expect("decode legacy UsbPolicyStatus");
        assert!(!legacy_status.enforcement_active);
        assert!(!legacy_status.enforcement_requested);
        assert_eq!(
            legacy_status.enforcement_state,
            UsbEnforcementState::Inactive
        );
    }

    #[test]
    fn problem_details_uses_rfc9457_type_field() {
        let problem = ProblemDetails::new(400, "Bad Request", "invalid payload");
        let value = serde_json::to_value(&problem).expect("serialize ProblemDetails");
        assert_eq!(value["type"], "about:blank");
        assert_eq!(value["status"], 400);
        assert_eq!(value["title"], "Bad Request");
        assert_eq!(value["detail"], "invalid payload");
    }
    #[test]
    fn stored_techniques_win_and_empty_lists_are_not_serialized() {
        let mut event: SecurityEvent = serde_json::from_value(serde_json::json!({
            "id": "6c1e5b1a-0000-4000-8000-0000000000ee",
            "kind": "execution_blocked",
            "severity": "high",
            "summary": "blocked",
            "target": "/tmp/x",
            "rule_name": null,
            "occurred_at": "2026-12-01T00:00:00Z"
        }))
        .expect("event");
        assert_eq!(event.techniques(), vec!["T1059".to_owned()]);
        assert!(
            serde_json::to_value(&event)
                .expect("json")
                .get("mitre_techniques")
                .is_none()
        );

        event.mitre_techniques = vec!["T9999".to_owned()];
        assert_eq!(event.techniques(), vec!["T9999".to_owned()]);
        assert_eq!(
            serde_json::to_value(&event).expect("json")["mitre_techniques"],
            serde_json::json!(["T9999"])
        );
    }

    #[test]
    fn events_without_techniques_still_parse_and_the_helper_fills_them() {
        let event: SecurityEvent = serde_json::from_value(serde_json::json!({
            "id": "6c1e5b1a-0000-4000-8000-0000000000dd",
            "kind": "execution_blocked",
            "severity": "high",
            "summary": "blocked",
            "target": "/tmp/x",
            "rule_name": null,
            "occurred_at": "2026-12-01T00:00:00Z"
        }))
        .expect("an event without the new field parses");
        assert_eq!(event.mitre_techniques.len(), 0);
        assert_eq!(
            event_techniques(EventKind::ExecutionBlocked),
            vec!["T1059".to_owned()]
        );
    }

    #[test]
    fn maps_every_event_kind_to_well_formed_techniques() {
        for kind in [
            EventKind::NetworkIpBlocked,
            EventKind::NetworkFqdnBlocked,
            EventKind::FileMalicious,
            EventKind::FileQuarantined,
            EventKind::FileRestored,
            EventKind::SampleUploaded,
            EventKind::FeedUpdated,
            EventKind::FeedRollback,
            EventKind::SuspiciousProcessChain,
            EventKind::RansomwareCanaryTripped,
            EventKind::RansomwareEntropyBurst,
            EventKind::PersistenceChanged,
            EventKind::ExecutionBlocked,
        ] {
            for technique in mitre_techniques(kind) {
                assert!(technique.starts_with('T'), "{kind:?} -> {technique}");
                assert!(
                    technique[1..]
                        .chars()
                        .all(|c| c.is_ascii_digit() || c == '.'),
                    "{kind:?} -> {technique}"
                );
            }
        }
        assert_eq!(mitre_techniques(EventKind::FileRestored).len(), 0);
        assert_eq!(
            mitre_techniques(EventKind::RansomwareCanaryTripped),
            ["T1486"]
        );
    }
}
