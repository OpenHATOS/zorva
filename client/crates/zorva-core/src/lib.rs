//! Shared domain models and declarative state types for `OpenHATOS` MDM.

pub mod agent_capabilities;
pub mod alerts;
pub mod assignment_compat;
pub mod auth;
pub mod builtin_packs;
pub mod checks;
pub mod commands;
pub mod deep_scan;
pub mod device_report;
pub mod enrollment;
pub mod exceptions;
pub mod firewall;
pub mod firmware;
pub mod flatpak;
pub mod fleet;
pub mod mesh;
pub mod mtls;
pub mod packages;
pub mod policy;
pub mod protection;
pub mod relay;
pub mod repo_audit;
pub mod reports;
pub mod storage;
pub mod telemetry;
pub mod vuln;
pub mod windows_baseline;
pub mod windows_firewall_change;
pub mod windows_firewall_trial;

pub use agent_capabilities::*;
pub use alerts::*;
pub use auth::*;
pub use builtin_packs::*;
pub use checks::*;
pub use commands::*;
pub use enrollment::*;
pub use exceptions::*;
pub use firewall::*;
pub use firmware::*;
pub use flatpak::*;
pub use fleet::*;
pub use mesh::*;
pub use mtls::*;
pub use packages::*;
pub use policy::*;
pub use repo_audit::*;
pub use reports::*;
pub use storage::*;
pub use telemetry::*;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use uuid::Uuid;

/// Strongly typed unique identifier for a managed device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceId(Uuid);

impl DeviceId {
    /// Creates a new random `DeviceId`.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Wraps an existing [`Uuid`].
    #[must_use]
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    /// Returns the underlying [`Uuid`].
    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl Default for DeviceId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Target operating system platform managed by the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    /// `OpenHATOS` Linux (mobile, `IoT`, desktop, server).
    Hatos,
    /// Fedora Linux (Workstation, Server, `IoT`, `bootc`/`rpm-ostree`).
    Fedora,
    /// Microsoft Windows (`OMA-DM` / `CSPs`).
    Windows,
    /// Apple macOS (`APNs` / `DDM`).
    MacOs,
    /// Apple iOS / iPadOS (`APNs` / `DDM`).
    Ios,
    /// Android (`AMAPI` or custom `DPC`).
    Android,
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Hatos => "hatos",
            Self::Fedora => "fedora",
            Self::Windows => "windows",
            Self::MacOs => "macos",
            Self::Ios => "ios",
            Self::Android => "android",
        };
        f.write_str(label)
    }
}

/// Physical or deployment form factor of a managed device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FormFactor {
    /// Mobile handset or tablet (e.g., Sonim XP8).
    Mobile,
    /// Embedded or `IoT` node (e.g., Raspberry Pi).
    Iot,
    /// Laptop or desktop workstation.
    Desktop,
    /// Headless server or edge appliance.
    Server,
}

/// Enrollment lifecycle state of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnrollmentState {
    /// Device is running locally without a remote management server configured.
    Standalone,
    /// Enrollment has been requested and is awaiting server approval or sync.
    Pending,
    /// Device is actively enrolled and syncing with a remote MDM API.
    Enrolled,
    /// Device enrollment has been revoked or decommissioned.
    Revoked,
}

/// Security advisory severity level, ordered from lowest (`Unknown`) to highest (`Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdvisorySeverity {
    /// Severity not specified or unrecognized.
    Unknown,
    /// Low-impact security advisory.
    Low,
    /// Moderate-impact security advisory.
    Moderate,
    /// Important security advisory requiring prompt remediation.
    Important,
    /// Critical security advisory requiring immediate remediation.
    Critical,
}

impl AdvisorySeverity {
    /// Parses a case-insensitive severity string (e.g., from `dnf5` advisory metadata).
    #[must_use]
    pub fn from_label(label: &str) -> Self {
        match label.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "important" | "high" => Self::Important,
            "moderate" | "medium" => Self::Moderate,
            "low" => Self::Low,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for AdvisorySeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Critical => "critical",
            Self::Important => "important",
            Self::Moderate => "moderate",
            Self::Low => "low",
            Self::Unknown => "unknown",
        };
        f.write_str(label)
    }
}

/// An installed RPM/DNF package observed on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackage {
    /// Package name (e.g., `openssl-libs`).
    pub name: String,
    /// RPM epoch (`0` when unset).
    pub epoch: u32,
    /// Upstream version string.
    pub version: String,
    /// Distro release string (e.g., `1.fc45`).
    pub release: String,
    /// Target architecture (e.g., `x86_64`, `noarch`).
    pub arch: String,
}

impl InstalledPackage {
    /// Formats the package version as `[epoch:]version-release`.
    #[must_use]
    pub fn evr(&self) -> String {
        if self.epoch > 0 {
            format!("{}:{}-{}", self.epoch, self.version, self.release)
        } else {
            format!("{}-{}", self.version, self.release)
        }
    }
}

/// A newer package version available from configured repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableUpdate {
    /// Package name.
    pub name: String,
    /// Currently installed version string, if known.
    pub current_version: Option<String>,
    /// Available newer version string.
    pub available_version: String,
    /// Package architecture.
    pub arch: String,
    /// Source repository identifier.
    pub repository: String,
    /// Associated security advisory ID, if this update addresses a security issue.
    pub advisory_id: Option<String>,
    /// Associated security severity, if this update addresses a security issue.
    pub severity: Option<AdvisorySeverity>,
}

/// An unapplied security advisory reported by the package manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAdvisory {
    /// Advisory identifier (e.g., `FEDORA-2026-1a2b3c4d`).
    pub id: String,
    /// Human-readable advisory title or synopsis.
    pub title: String,
    /// Severity classification.
    pub severity: AdvisorySeverity,
    /// Associated CVE identifiers (e.g., `CVE-2026-00001`).
    #[serde(default)]
    pub cves: Vec<String>,
    /// Affected package names or NEVRAs.
    #[serde(default)]
    pub packages: Vec<String>,
    /// Advisory issue timestamp, when reported by repository metadata.
    pub issued_at: Option<DateTime<Utc>>,
}

/// Availability of data collected from the package manager.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageDataStatus {
    /// The package manager returned data successfully.
    Available,
    /// The package manager query failed.
    Unavailable,
    /// The data has not been collected, or an older agent did not report status.
    #[default]
    Unknown,
}

/// Compact package and security posture summary embedded in fleet listings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSummary {
    /// Total number of installed packages observed.
    pub installed_count: usize,
    /// Total number of packages with newer versions available.
    pub updates_available_count: usize,
    /// Number of unapplied security advisories / security patches.
    pub security_updates_count: usize,
    /// Highest severity among unapplied security advisories, if any.
    pub highest_severity: Option<AdvisorySeverity>,
    /// Status of the available-update query.
    #[serde(default)]
    pub updates_status: PackageDataStatus,
    /// Status of the security-advisory query.
    #[serde(default)]
    pub security_advisories_status: PackageDataStatus,
}

/// Full package and security advisory inventory collected from a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInventory {
    /// Timestamp when the inventory was collected.
    pub collected_at: DateTime<Utc>,
    /// Aggregated counts and highest severity.
    pub summary: PackageSummary,
    /// All installed packages.
    #[serde(default)]
    pub installed: Vec<InstalledPackage>,
    /// Available package upgrades.
    #[serde(default)]
    pub updates: Vec<AvailableUpdate>,
    /// Unapplied security advisories.
    #[serde(default)]
    pub security_advisories: Vec<SecurityAdvisory>,
}

impl PackageInventory {
    /// Builds a [`PackageInventory`] and computes its [`PackageSummary`] automatically.
    #[must_use]
    pub fn from_parts(
        collected_at: DateTime<Utc>,
        installed: Vec<InstalledPackage>,
        updates: Vec<AvailableUpdate>,
        security_advisories: Vec<SecurityAdvisory>,
    ) -> Self {
        let highest_severity = security_advisories.iter().map(|a| a.severity).max();
        let summary = PackageSummary {
            installed_count: installed.len(),
            updates_available_count: updates.len(),
            security_updates_count: security_advisories.len(),
            highest_severity,
            updates_status: PackageDataStatus::Available,
            security_advisories_status: PackageDataStatus::Available,
        };
        Self {
            collected_at,
            summary,
            installed,
            updates,
            security_advisories,
        }
    }
}

/// Declarative desired state assigned to a device by the control plane.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSpec {
    /// Target OS image or release channel (e.g., `hatos-stable`, `fedora-45`).
    pub target_os_version: Option<String>,
    /// Desired declarative policy key/value pairs.
    #[serde(default)]
    pub policies: BTreeMap<String, String>,
    /// Desired installed package or application identifiers.
    #[serde(default)]
    pub packages: Vec<String>,
    /// Declarative corporate RPM repository definitions.
    #[serde(default)]
    pub managed_repos: Vec<ManagedRepoSpec>,
    /// Declarative Flatpak remote and application policy.
    #[serde(default)]
    pub flatpak: Option<FlatpakPolicySpec>,
    /// Whether full-disk encryption (LUKS2/Stratis) is required for `/` and `/home`.
    #[serde(default)]
    pub require_disk_encryption: bool,
    /// Resolved security check assignments for this device (`RFC-0002`).
    #[serde(default)]
    pub checks: Vec<ResolvedCheck>,
    /// Endpoint protection policy. Omitted settings use the local defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<ProtectionPolicy>,
    /// Emergency host isolation state triggered by an admin (`#24`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_isolation: Option<FirewallIsolationState>,
    /// Optional telemetry settings; absent means telemetry is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryPolicy>,
    /// Deep scan settings. Without them, the agent uploads no file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_scan: Option<deep_scan::DeepScanPolicy>,
}

/// Endpoint protection settings carried in local and signed device policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProtectionPolicy {
    /// Require or disable direct DNS and known encrypted DNS bypass blocking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_bypass: Option<bool>,
    /// Permit queued endpoint protection events to be sent to the management server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_events: Option<bool>,
}

/// Observed state reported by a device agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStatus {
    /// Current OS version reported by the device.
    pub os_version: String,
    /// Whether the device is compliant according to its evaluated checks.
    pub compliant: bool,
    /// Timestamp of the last successful telemetry report.
    pub last_seen: DateTime<Utc>,
    /// Server time of the last full sync. Absent for older records and local snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_contact: Option<DateTime<Utc>>,
    /// Compact package and security patch counts.
    #[serde(default)]
    pub package_summary: PackageSummary,
    /// Arbitrary key/value hardware or runtime facts.
    #[serde(default)]
    pub facts: BTreeMap<String, String>,
    /// Per-policy reconciliation statuses reported by the device agent.
    #[serde(default)]
    pub policy_statuses: Vec<PolicyReconciliationStatus>,
    /// Highest verified policy bundle sequence number applied on the device.
    #[serde(default)]
    pub applied_policy_sequence: Option<u64>,
    /// Recent tamper or failed unenrollment events observed by the agent.
    #[serde(default)]
    pub tamper_events: Vec<TamperEvent>,
    /// Whether a reboot is required (e.g., pending kernel or critical library update).
    #[serde(default)]
    pub reboot_required: bool,
    /// RPM 6.1 signature and `/usr` vs `/etc` repository audit report.
    #[serde(default)]
    pub repo_audit: Option<RepoAuditReport>,
    /// Compact Flatpak application/remote counts.
    #[serde(default)]
    pub flatpak_summary: Option<FlatpakSummary>,
    /// Compact `fwupd` firmware and Host Security ID (HSI) summary.
    #[serde(default)]
    pub firmware_summary: Option<FirmwareSummary>,
    /// LUKS2 and Stratis full-disk encryption posture.
    #[serde(default)]
    pub disk_encryption: Option<DiskEncryptionPosture>,
    /// Per-check evaluation results reported by `mdm-serviced` (`RFC-0002`).
    #[serde(default)]
    pub check_results: Vec<CheckResult>,
    /// Whether check results are a complete evaluation of the current policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_results_complete: Option<bool>,
    /// Fingerprint of the check settings used for the reported evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_policy_fingerprint: Option<String>,
    /// Last endpoint protection posture reported by the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_state: Option<crate::protection::ProtectionStatus>,
    /// Last aggregate quarantine and threat feed information reported by the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_summary: Option<ProtectionSummary>,
    /// Last mesh configuration state reported by the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_state: Option<MeshConfigurationState>,
    /// Agent build identity and capability declarations (`#58`). Absent on older peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentDetails>,
    /// Most recent telemetry status, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryStatus>,
    /// Aggregate compliance state computed from active check results.
    #[serde(default)]
    pub state: DeviceState,
}

/// Aggregate endpoint protection data reported to the management server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionSummary {
    /// Number of files currently held in quarantine.
    pub quarantined_count: usize,
    /// Version of the active signed threat feed, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_feed_version: Option<u64>,
}

/// Whether the agent applied its private mesh configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshConfigurationState {
    /// The mesh is disabled on this device.
    Disabled,
    /// The agent has not applied a network map yet.
    Pending,
    /// The agent applied the network map and grant rules.
    Configured,
    /// The agent could not reconcile the network map.
    Error,
}

/// Full managed device record exposed by the Web API and local service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// Unique device identifier.
    pub id: DeviceId,
    /// Human-readable hostname or device label.
    pub hostname: String,
    /// Operating system platform.
    pub platform: Platform,
    /// Device form factor.
    pub form_factor: FormFactor,
    /// Current enrollment state.
    pub enrollment: EnrollmentState,
    /// Desired declarative configuration.
    pub spec: DeviceSpec,
    /// Last reported runtime status.
    pub status: DeviceStatus,
}

/// The category of a local protection event.
pub use crate::protection::EventKind as ProtectionEventKind;
/// A bounded page of locally recorded endpoint protection events.
pub use crate::protection::EventPage as ProtectionEventPage;
/// Request to enter or release host isolation.
pub use crate::protection::IsolationRequest as ProtectionIsolationRequest;
/// A protection event recorded by the endpoint agent.
pub use crate::protection::SecurityEvent as ProtectionEvent;
/// Local protection service status returned by agent IPC.
pub use crate::protection::ServiceStatus as ProtectionServiceStatus;

/// Maximum number of protection events in one authenticated device sync.
pub const MAX_SYNC_PROTECTION_EVENTS: usize = 32;

/// Payload sent by a local service to sync state with the remote Web API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRequest {
    /// Device identifier.
    pub device_id: DeviceId,
    /// Current device hostname.
    pub hostname: String,
    /// Operating system platform.
    pub platform: Platform,
    /// Device form factor.
    pub form_factor: FormFactor,
    /// Latest observed status.
    pub status: DeviceStatus,
    /// Check definitions registered by this agent for policy validation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub check_catalog: Vec<CheckDefinition>,
    /// Full package and security advisory inventory, when collected.
    #[serde(default)]
    pub packages: Option<PackageInventory>,
    /// Tamper or failed unenrollment events reported by the agent.
    #[serde(default)]
    pub tamper_events: Vec<TamperEvent>,
    /// Full Flatpak inventory, when collected.
    #[serde(default)]
    pub flatpak: Option<FlatpakInventory>,
    /// Full `fwupd` hardware firmware inventory, when collected.
    #[serde(default)]
    pub firmware: Option<FirmwareInventory>,
    /// Queued endpoint protection events for authenticated HTTPS sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_events: Option<ProtectionEventPage>,
    /// Version of the hash list on the device. An agent without hash lists does not send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_list_version: Option<u64>,
}

/// Response returned by the remote Web API containing the latest desired state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncResponse {
    /// Server-confirmed enrollment state.
    pub enrollment: EnrollmentState,
    /// Latest desired specification for the device to reconcile.
    pub spec: DeviceSpec,
    /// Server timestamp of the sync.
    pub synced_at: DateTime<Utc>,
    /// Ed25519-signed policy bundle envelope for offline verification and replay protection.
    #[serde(default)]
    pub signed_bundle: Option<SignedPolicyBundle>,
    /// Signed remote commands queued for execution by the device agent.
    #[serde(default)]
    pub pending_commands: Vec<SignedRemoteCommand>,
    /// Cursor acknowledged after the server stores the whole event page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_events_ack: Option<u64>,
    /// Signed hash lists, when the version on the device is not the current version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_list: Option<deep_scan::SignedHashList>,
}

/// Classification of agent tamper or unauthorized unenrollment attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TamperEventKind {
    /// Local unenrollment attempted with a missing or invalid token.
    InvalidUnenrollToken,
    /// Local unenrollment attempted with an expired token.
    ExpiredUnenrollToken,
    /// Local unenrollment attempted without server authorization or while offline.
    UnauthorizedUnenrollAttempt,
    /// Signed policy bundle failed signature, device, sequence, or expiry verification.
    PolicyBundleTampered,
}

impl fmt::Display for TamperEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::InvalidUnenrollToken => "invalid-unenroll-token",
            Self::ExpiredUnenrollToken => "expired-unenroll-token",
            Self::UnauthorizedUnenrollAttempt => "unauthorized-unenroll-attempt",
            Self::PolicyBundleTampered => "policy-bundle-tampered",
        };
        f.write_str(label)
    }
}

/// Audit event recorded when a tamper or failed unenrollment attempt occurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperEvent {
    /// Unique event identifier.
    pub id: Uuid,
    /// Category of tamper event.
    pub kind: TamperEventKind,
    /// Human-readable description of the attempt.
    pub detail: String,
    /// Timestamp when the event occurred.
    pub occurred_at: DateTime<Utc>,
}

/// Request to issue a time-bound, single-use unenrollment token for a device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnenrollTokenIssueRequest {
    /// Optional lifetime in seconds (defaults to 300s, clamped to 30..=3600s).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Server-issued, time-bound unenrollment token returned to an administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnenrollTokenResponse {
    /// Target device identifier.
    pub device_id: DeviceId,
    /// Single-use unenrollment token.
    pub token: String,
    /// Expiration timestamp after which the token is rejected.
    pub expires_at: DateTime<Utc>,
}

/// Request sent by `mdm-serviced` to `mdm-api` to verify and consume an unenrollment token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnenrollVerifyRequest {
    /// Time-bound single-use unenrollment token presented by the local CLI/operator.
    pub token: String,
}

/// Response returned by `mdm-api` when unenrollment succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnenrollVerifyResponse {
    /// Device identifier that was unenrolled.
    pub device_id: DeviceId,
    /// Updated enrollment state (`EnrollmentState::Revoked`).
    pub enrollment: EnrollmentState,
    /// Timestamp when unenrollment was recorded.
    pub unenrolled_at: DateTime<Utc>,
}

/// RFC 9457 Problem Details payload for structured HTTP API errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// URI reference identifying the problem type.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Short human-readable summary of the problem.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Human-readable explanation specific to this occurrence.
    pub detail: String,
}

impl ProblemDetails {
    /// Constructs a new RFC 9457 [`ProblemDetails`] instance.
    #[must_use]
    pub fn new(
        problem_type: impl Into<String>,
        title: impl Into<String>,
        status: u16,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            problem_type: problem_type.into(),
            title: title.into(),
            status,
            detail: detail.into(),
        }
    }
}

/// Core domain validation error.
#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    /// A required field was empty or whitespace-only.
    #[error("field '{field}' must not be empty")]
    EmptyField {
        /// Name of the invalid field.
        field: &'static str,
    },
}

/// Validates that a hostname is non-empty and trimmed.
///
/// # Errors
///
/// Returns [`DomainError::EmptyField`] if `hostname` is empty or whitespace-only.
pub fn validate_hostname(hostname: &str) -> Result<&str, DomainError> {
    let trimmed = hostname.trim();
    if trimmed.is_empty() {
        return Err(DomainError::EmptyField { field: "hostname" });
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_record_round_trips_json() {
        let record = DeviceRecord {
            id: DeviceId::new(),
            hostname: "fedora45-ws-01".to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            enrollment: EnrollmentState::Enrolled,
            spec: DeviceSpec {
                target_os_version: Some("fedora-45".to_owned()),
                policies: BTreeMap::from([("firewall".to_owned(), "enabled".to_owned())]),
                packages: vec!["mdm-service".to_owned()],
                managed_repos: Vec::new(),
                flatpak: None,
                require_disk_encryption: false,
                checks: Vec::new(),
                protection: None,
                host_isolation: None,
                telemetry: None,
                deep_scan: None,
            },
            status: DeviceStatus {
                os_version: "Fedora Linux 45 (Workstation Edition)".to_owned(),
                compliant: false,
                last_seen: Utc::now(),
                last_contact: None,
                package_summary: PackageSummary {
                    installed_count: 1200,
                    updates_available_count: 3,
                    security_updates_count: 1,
                    highest_severity: Some(AdvisorySeverity::Important),
                    updates_status: PackageDataStatus::Available,
                    security_advisories_status: PackageDataStatus::Available,
                },
                facts: BTreeMap::from([("arch".to_owned(), "x86_64".to_owned())]),
                policy_statuses: Vec::new(),
                applied_policy_sequence: Some(1),
                tamper_events: Vec::new(),
                reboot_required: false,
                repo_audit: None,
                flatpak_summary: None,
                firmware_summary: None,
                disk_encryption: None,
                check_results: Vec::new(),
                check_results_complete: None,
                check_policy_fingerprint: None,
                protection_state: None,
                protection_summary: None,
                mesh_state: None,
                agent: None,
                telemetry: None,
                state: DeviceState::Stale,
            },
        };

        let json = serde_json::to_string(&record).expect("serialize device record");
        let parsed: DeviceRecord = serde_json::from_str(&json).expect("deserialize device record");
        assert_eq!(record, parsed);
    }

    #[test]
    fn advisory_severity_orders_and_parses_correctly() {
        assert!(AdvisorySeverity::Critical > AdvisorySeverity::Important);
        assert!(AdvisorySeverity::Important > AdvisorySeverity::Moderate);
        assert!(AdvisorySeverity::Moderate > AdvisorySeverity::Low);
        assert!(AdvisorySeverity::Low > AdvisorySeverity::Unknown);

        assert_eq!(
            AdvisorySeverity::from_label("CRITICAL"),
            AdvisorySeverity::Critical
        );
        assert_eq!(
            AdvisorySeverity::from_label("Important"),
            AdvisorySeverity::Important
        );
        assert_eq!(
            AdvisorySeverity::from_label("weird"),
            AdvisorySeverity::Unknown
        );
    }

    #[test]
    fn package_inventory_computes_summary() {
        let inv = PackageInventory::from_parts(
            Utc::now(),
            vec![InstalledPackage {
                name: "hatos-test-pkg".to_owned(),
                epoch: 0,
                version: "1.0.0".to_owned(),
                release: "1.fc45".to_owned(),
                arch: "noarch".to_owned(),
            }],
            vec![AvailableUpdate {
                name: "hatos-test-pkg".to_owned(),
                current_version: Some("1.0.0-1.fc45".to_owned()),
                available_version: "1.0.1-1.fc45".to_owned(),
                arch: "noarch".to_owned(),
                repository: "hatos-test".to_owned(),
                advisory_id: Some("FEDORA-TEST-2026-0001".to_owned()),
                severity: Some(AdvisorySeverity::Important),
            }],
            vec![SecurityAdvisory {
                id: "FEDORA-TEST-2026-0001".to_owned(),
                title: "Test security fix".to_owned(),
                severity: AdvisorySeverity::Important,
                cves: vec!["CVE-2026-00001".to_owned()],
                packages: vec!["hatos-test-pkg-1.0.1-1.fc45.noarch".to_owned()],
                issued_at: None,
            }],
        );

        assert_eq!(inv.summary.installed_count, 1);
        assert_eq!(inv.summary.updates_available_count, 1);
        assert_eq!(inv.summary.security_updates_count, 1);
        assert_eq!(
            inv.summary.highest_severity,
            Some(AdvisorySeverity::Important)
        );
    }

    #[test]
    fn older_package_summaries_have_unknown_query_status() {
        let summary: PackageSummary = serde_json::from_str(r#"{"installed_count":1,"updates_available_count":0,"security_updates_count":0,"highest_severity":null}"#).unwrap();
        assert_eq!(summary.updates_status, PackageDataStatus::Unknown);
        assert_eq!(
            summary.security_advisories_status,
            PackageDataStatus::Unknown
        );
    }

    #[test]
    fn validate_hostname_rejects_empty_and_whitespace() {
        assert!(validate_hostname("").is_err());
        assert!(validate_hostname("   ").is_err());
        assert_eq!(
            validate_hostname("  pi-edge-01  ").expect("valid hostname"),
            "pi-edge-01"
        );
    }
}
