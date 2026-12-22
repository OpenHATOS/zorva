//! Local IPC protocol types and HTTP client for CLI/GUI <-> `mdm-service` communication.

pub mod deep_scan;
#[cfg(feature = "legacy-protection")]
pub mod legacy_protection;
pub mod scripts;
pub mod secrets;
pub mod windows_enrollment;
pub mod windows_firewall;
pub mod windows_status;

pub use deep_scan::{DeepScanLocalStatus, UploadRecord};
pub use secrets::*;
pub use zorva_core;

use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;
use zorva_core::{
    CheckDefinition, CheckResult, DeviceRecord, DeviceState, EnrollmentState, FirmwareInventory,
    FlatpakInventory, PackageInventory,
};

// These requests can run check providers before the agent's 60-second timeout.
const CHECK_OPERATION_TIMEOUT: Duration = Duration::from_secs(65);

/// Default filesystem path where `mdm-serviced` listens on Unix platforms.
pub const DEFAULT_SERVICE_SOCKET: &str = "/run/zorva/zorva.sock";

/// Loopback endpoint where `zorvad` listens on platforms without Unix sockets.
pub const DEFAULT_LOOPBACK_SERVICE_URL: &str = "http://127.0.0.1:47821";

/// Default local endpoint where `mdm-service` listens for CLI and GUI requests.
#[cfg(unix)]
pub const DEFAULT_SERVICE_URL: &str = "unix:///run/zorva/zorva.sock";
/// Default local endpoint where `mdm-service` listens for CLI and GUI requests.
#[cfg(not(unix))]
pub const DEFAULT_SERVICE_URL: &str = DEFAULT_LOOPBACK_SERVICE_URL;

/// Offline-capable local check results, score, and catalog returned by `mdm-serviced`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalChecksResponse {
    /// Computed device compliance state.
    pub state: DeviceState,
    /// Weighted compliance score (0–100). A stale state without results has no current score.
    pub score: u8,
    /// Cached check results (most recent local evaluation).
    pub results: Vec<CheckResult>,
    /// Check IDs covered by active exceptions, or absent when an older agent did not report them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excepted_checks: Option<Vec<zorva_core::CheckId>>,
    /// Registered check definitions (for title, description, severity, and fix steps).
    pub catalog: Vec<CheckDefinition>,
}

/// Status snapshot returned by the local `mdm-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalServiceStatus {
    /// Current local device record.
    pub device: DeviceRecord,
    /// Configured remote Web API base URL, if any.
    pub api_url: Option<String>,
    /// Timestamp of the last successful sync with the remote Web API.
    pub last_sync: Option<DateTime<Utc>>,
    /// Configured local telemetry queue limit, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_spool_limit_bytes: Option<u64>,
    /// What deep scan can send from this device. Absent when the agent has no deep scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_scan: Option<DeepScanLocalStatus>,
}

/// A user-requested local host sample. It is not uploaded by this request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalTelemetryMetrics {
    /// CPU utilization as a fraction, absent if it cannot be measured.
    pub cpu_utilization: Option<f64>,
    /// Physical memory totals in bytes.
    pub memory_total: u64,
    /// Physical memory used in bytes.
    pub memory_used: u64,
    /// Swap totals in bytes.
    pub swap_total: u64,
    /// Swap used in bytes.
    pub swap_used: u64,
    /// Device-backed filesystem observations.
    pub filesystems: Vec<LocalTelemetryFilesystem>,
    /// One, five and fifteen minute load averages.
    pub load: [f64; 3],
    /// Bytes received and sent on physical interfaces.
    pub network: Vec<LocalTelemetryNetwork>,
    /// System uptime in seconds.
    pub uptime_secs: u64,
    /// Time this sample was captured.
    pub sampled_at: DateTime<Utc>,
}

/// Filesystem observations in bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTelemetryFilesystem {
    pub device: String,
    pub mount: String,
    pub total: u64,
    pub free: u64,
    pub available: u64,
}

/// Network interface byte counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTelemetryNetwork {
    pub name: String,
    pub received: u64,
    pub transmitted: u64,
}

/// Local package inventory with collection availability from newer agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPackageInventory {
    /// Package inventory, including any cached data.
    #[serde(flatten)]
    pub inventory: PackageInventory,
    /// Whether the agent has a package inventory; absent on older agents.
    #[serde(default)]
    pub inventory_reported: Option<bool>,
    /// Whether the last RPM collection succeeded; absent on older agents.
    #[serde(default)]
    pub rpm_inventory_last_refresh_ok: Option<bool>,
}

/// Coverage of a user-session Flatpak inventory in a vulnerability report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserFlatpakCoverage {
    /// User ID of the submitting session.
    pub uid: u32,
    /// Time the agent received this report.
    pub received_at: DateTime<Utc>,
    /// Number of applications without a version, or none when collection failed.
    pub apps_unversioned: Option<usize>,
    /// Number of runtimes without a version, or none when collection failed.
    pub runtimes_unversioned: Option<usize>,
}

/// Age of local advisory data at report generation time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryFreshness {
    /// The local timestamp is no more than 48 hours old.
    Recent,
    /// The local timestamp is more than 48 hours old.
    Stale,
    /// The local timestamp is more than five minutes in the future.
    Future,
    /// The timestamp or freshness was not available.
    #[default]
    Unknown,
}

impl AdvisoryFreshness {
    /// Classifies a local cache modification or inventory collection time.
    #[must_use]
    pub fn from_timestamp(timestamp: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Self {
        let Some(timestamp) = timestamp else {
            return Self::Unknown;
        };
        if timestamp > now + chrono::Duration::minutes(5) {
            Self::Future
        } else if now.signed_duration_since(timestamp) > chrono::Duration::hours(48) {
            Self::Stale
        } else {
            Self::Recent
        }
    }

    /// Explains an age or timestamp problem for a named data source.
    #[must_use]
    pub fn warning(self, source: &str) -> Option<String> {
        match self {
            Self::Recent => None,
            Self::Stale => Some(format!(
                "{source} is older than 48 hours; results may be out of date or incomplete."
            )),
            Self::Future => Some(format!(
                "{source} has a future timestamp; its freshness is unknown."
            )),
            Self::Unknown => Some(format!("{source} freshness is unknown.")),
        }
    }
}

/// Vulnerability matches computed from the local package inventory and OSV cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalVulnerabilities {
    /// Last modification time of the advisory cache.
    pub cache_updated_at: DateTime<Utc>,
    /// Age of the local advisory cache file at report generation.
    #[serde(default)]
    pub cache_freshness: AdvisoryFreshness,
    /// Last modification time of the known-exploited catalog, if available.
    #[serde(default)]
    pub kev_updated_at: Option<DateTime<Utc>>,
    /// Age of the known-exploited catalog file at report generation.
    #[serde(default)]
    pub kev_freshness: AdvisoryFreshness,
    /// Whether the most recent RPM inventory collection succeeded; absent on older agents.
    #[serde(default)]
    pub rpm_inventory_last_refresh_ok: Option<bool>,
    /// Collection time of the RPM inventory used for matching, when available.
    #[serde(default)]
    pub rpm_inventory_collected_at: Option<DateTime<Utc>>,
    /// Whether Flatpak inventory was available for matching.
    pub flatpak_included: bool,
    /// Applications without a usable version; absent when collection failed or was not reported.
    #[serde(default)]
    pub flatpak_apps_unversioned: Option<usize>,
    /// Whether Flatpak runtime enumeration succeeded.
    #[serde(default)]
    pub flatpak_runtimes_included: bool,
    /// Number of runtimes without a reported version.
    #[serde(default)]
    pub flatpak_runtimes_unversioned: usize,
    /// Coverage of visible user-session inventories.
    #[serde(default)]
    pub user_flatpak_coverage: Vec<UserFlatpakCoverage>,
    /// Distinct advisories whose package ecosystem is not identified.
    #[serde(default)]
    pub unscoped_advisories: usize,
    /// Advisory IDs with unsupported ranges or uncheckable installed versions.
    #[serde(default)]
    pub unsupported_range_advisories: Vec<String>,
    /// Feed ecosystems excluded because they do not match the available sources.
    #[serde(default)]
    pub ignored_ecosystems: Vec<String>,
    /// Available sources with no explicitly scoped feed records; absent on older agents.
    #[serde(default)]
    pub sources_without_scoped_advisories: Option<Vec<String>>,
    /// Packages matched against the cached advisories.
    pub findings: Vec<zorva_core::protection::advisories::VulnerablePackage>,
}

/// Local package-manager advisories annotated with the cached KEV catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPackageAdvisories {
    /// Time the package inventory was collected.
    pub collected_at: DateTime<Utc>,
    /// Age of the package advisory inventory at report generation.
    #[serde(default)]
    pub inventory_freshness: AdvisoryFreshness,
    /// Availability of the package-manager advisory query.
    pub status: zorva_core::PackageDataStatus,
    /// Last modification time of the known-exploited catalog, if usable.
    pub kev_updated_at: Option<DateTime<Utc>>,
    /// Age of the known-exploited catalog file at report generation.
    #[serde(default)]
    pub kev_freshness: AdvisoryFreshness,
    /// Advisories and matching known-exploited CVEs.
    pub advisories: Vec<LocalPackageAdvisory>,
}

/// One package-manager advisory and the CVEs found in the KEV catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPackageAdvisory {
    /// Advisory as reported by the package manager.
    pub advisory: zorva_core::SecurityAdvisory,
    /// Matching CVEs; an empty list is meaningful only when the catalog is available.
    pub known_exploited_cves: Vec<String>,
}

/// Public metadata for the device certificate held by the local agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificateStatus {
    /// Hex-encoded X.509 certificate serial number.
    pub serial_hex: String,
    /// UTC time when the device certificate expires.
    pub expires_at: DateTime<Utc>,
    /// Whether the current time falls within the certificate's validity period.
    pub within_validity_period: bool,
}

/// Request sent by CLI or GUI to configure or update the remote Web API endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// Base URL of the remote `mdm-api` server (e.g., `https://mdm.example.com`).
    pub api_url: String,
    /// Optional enrollment token for initial registration.
    pub enrollment_token: Option<String>,
}

/// Outcome of a manual or scheduled sync triggered via the local service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOutcome {
    /// Whether a remote API was configured and contacted.
    pub remote_synced: bool,
    /// Resulting enrollment state after the sync attempt.
    pub enrollment: EnrollmentState,
    /// Human-readable status summary.
    pub message: String,
    /// Timestamp when the sync completed.
    pub timestamp: DateTime<Utc>,
}

/// Request sent by CLI or GUI to unenroll the device using a server-issued token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnenrollRequest {
    /// Time-bound, single-use unenrollment token issued by `mdm-api`.
    pub token: String,
}

/// Outcome of a local unenrollment request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnenrollOutcome {
    /// Whether the device was successfully unenrolled.
    pub unenrolled: bool,
    /// Resulting enrollment state.
    pub enrollment: EnrollmentState,
    /// Human-readable status summary.
    pub message: String,
    /// Timestamp when the operation completed.
    pub timestamp: DateTime<Utc>,
}

/// Errors returned by [`LocalServiceClient`].
#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    /// Endpoint URI or socket path is invalid or unsupported on this platform.
    #[error("invalid IPC endpoint: {0}")]
    InvalidEndpoint(String),

    /// Failed to construct or execute an HTTP request to the local service.
    #[error("IPC {failure}: {0}", failure = transport_failure(.0))]
    Transport(#[from] reqwest::Error),

    /// Local service returned a non-success HTTP status.
    #[error("local service returned HTTP {status}: {body}")]
    ServiceRejected {
        /// HTTP status code returned by `mdm-service`.
        status: u16,
        /// Response body returned by `mdm-service`.
        body: String,
    },
}

fn transport_failure(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "request timed out"
    } else if error.is_connect() {
        "connection failed"
    } else {
        "transport error"
    }
}

/// Async client used by `zorva-cli` and `zorva` to talk to `mdm-service`.
#[derive(Debug, Clone)]
pub struct LocalServiceClient {
    base_url: String,
    http: Client,
}

impl LocalServiceClient {
    /// Creates a new client targeting `endpoint` (a `unix:///path` or `/path` Unix socket,
    /// or an `http://...` URL for dev/tests).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::InvalidEndpoint`] if the endpoint is empty or unsupported on this
    /// platform, or [`IpcError::Transport`] if the underlying HTTP client cannot be constructed.
    pub fn new(endpoint: impl Into<String>) -> Result<Self, IpcError> {
        let raw = endpoint.into();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(IpcError::InvalidEndpoint(
                "IPC endpoint must not be empty".to_owned(),
            ));
        }

        let builder = Client::builder()
            .use_rustls_tls()
            .timeout(Duration::from_secs(10));

        let (builder, base_url) = if let Some(sock_path) = parse_unix_socket_path(trimmed) {
            if sock_path.is_empty() {
                return Err(IpcError::InvalidEndpoint(
                    "Unix socket path must not be empty".to_owned(),
                ));
            }
            #[cfg(unix)]
            {
                (
                    builder.unix_socket(PathBuf::from(sock_path)),
                    "http://localhost".to_owned(),
                )
            }
            #[cfg(not(unix))]
            {
                let _ = sock_path;
                return Err(IpcError::InvalidEndpoint(
                    "Unix domain sockets are only supported on Unix platforms".to_owned(),
                ));
            }
        } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            (builder, trimmed.trim_end_matches('/').to_owned())
        } else {
            return Err(IpcError::InvalidEndpoint(format!(
                "unsupported IPC endpoint scheme: {trimmed}"
            )));
        };

        let http = builder.build()?;
        Ok(Self { base_url, http })
    }

    /// Returns the normalized base URL configured for this client.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Fetches the current status from the local service.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn status(&self) -> Result<LocalServiceStatus, IpcError> {
        let url = format!("{}/v1/status", self.base_url);
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }

    /// Capture current local metrics, independently of enrollment.
    ///
    /// # Errors
    /// Returns an IPC error if the local agent cannot supply the sample.
    pub async fn telemetry_metrics(&self) -> Result<LocalTelemetryMetrics, IpcError> {
        let url = format!("{}/v1/telemetry/metrics", self.base_url);
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Fetches local vulnerability matches from the agent's cached OSV feed.
    ///
    /// # Errors
    ///
    /// Returns an IPC error if the cache or package inventory is unavailable.
    pub async fn vulnerabilities(&self) -> Result<LocalVulnerabilities, IpcError> {
        let url = format!("{}/v1/vulnerabilities", self.base_url);
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Fetches local endpoint protection status over the agent socket.
    ///
    /// # Errors
    ///
    /// Returns an IPC error if the protection module is unavailable.
    pub async fn protection_status(
        &self,
    ) -> Result<zorva_core::protection::ServiceStatus, IpcError> {
        let url = format!("{}/v1/protect/status", self.base_url);
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Updates the local USB reporting policy through the protected control API.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] if authorization, validation, or the request fails.
    pub async fn set_usb_policy(
        &self,
        policy: &zorva_core::protection::UsbPolicyUpdate,
    ) -> Result<zorva_core::protection::UsbPolicyStatus, IpcError> {
        let url = format!("{}/v1/usb-policy", self.base_url);
        let resp = self
            .http
            .post(url)
            .timeout(CHECK_OPERATION_TIMEOUT)
            .json(policy)
            .send()
            .await?;
        parse_json_response(resp).await
    }

    /// Previews the local USB reporting or enforcement policy through the protected control API.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] if authorization, validation, or the request fails.
    pub async fn preview_usb_policy(
        &self,
        policy: &zorva_core::protection::UsbPolicyUpdate,
    ) -> Result<zorva_core::protection::UsbPolicyPreview, IpcError> {
        let url = format!("{}/v1/usb-policy/preview", self.base_url);
        let resp = self
            .http
            .post(url)
            .timeout(CHECK_OPERATION_TIMEOUT)
            .json(policy)
            .send()
            .await?;
        parse_json_response(resp).await
    }

    /// Safely restores Zorva's recorded `USBGuard` state without altering foreign rules.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] if authorization or the request fails.
    pub async fn recover_usb_policy(
        &self,
    ) -> Result<zorva_core::protection::UsbPolicyRecoveryResult, IpcError> {
        let url = format!("{}/v1/usb-policy/recover", self.base_url);
        let resp = self
            .http
            .post(url)
            .timeout(CHECK_OPERATION_TIMEOUT)
            .send()
            .await?;
        parse_json_response(resp).await
    }

    /// Changes DNS bypass protection through the local agent.
    ///
    /// # Errors
    /// Returns an IPC error if the agent denies the request or cannot apply the change.
    pub async fn set_dns_bypass_protection(
        &self,
        enabled: bool,
    ) -> Result<zorva_core::protection::ServiceStatus, IpcError> {
        let url = format!("{}/v1/protect/network/dns-bypass", self.base_url);
        let request = zorva_core::protection::DnsBypassProtectionRequest { enabled };
        parse_json_response(self.http.post(url).json(&request).send().await?).await
    }

    /// Lists local protection rules.
    ///
    /// # Errors
    /// Returns an IPC error if the agent denies the request or cannot list rules.
    pub async fn protection_rules(
        &self,
    ) -> Result<Vec<zorva_core::protection::PolicyRule>, IpcError> {
        let url = format!("{}/v1/protect/rules", self.base_url);
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Adds a local protection rule.
    ///
    /// # Errors
    /// Returns an IPC error if the agent rejects the rule or cannot apply it.
    pub async fn add_protection_rule(
        &self,
        request: &zorva_core::protection::CreateRuleRequest,
    ) -> Result<zorva_core::protection::PolicyRule, IpcError> {
        let url = format!("{}/v1/protect/rules", self.base_url);
        parse_json_response(self.http.post(url).json(request).send().await?).await
    }

    /// Removes a local protection rule.
    ///
    /// # Errors
    /// Returns an IPC error if the rule cannot be removed.
    pub async fn remove_protection_rule(&self, id: uuid::Uuid) -> Result<(), IpcError> {
        let url = format!("{}/v1/protect/rules/{id}", self.base_url);
        check_response(self.http.delete(url).send().await?).await?;
        Ok(())
    }

    /// Reads the mesh configuration status reported by the local agent.
    ///
    /// # Errors
    /// Returns an IPC error if the local agent cannot answer the request.
    pub async fn mesh_status(&self) -> Result<zorva_core::MeshDataplaneStatus, IpcError> {
        let url = format!("{}/v1/mesh/status", self.base_url);
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Reads public metadata for the local device certificate, if installed.
    ///
    /// # Errors
    /// Returns an IPC error if the local agent cannot answer the request.
    pub async fn device_certificate_status(
        &self,
    ) -> Result<Option<DeviceCertificateStatus>, IpcError> {
        let url = format!("{}/v1/cert/status", self.base_url);
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Requests an internal TLS certificate using the local agent's enrolled identity.
    ///
    /// # Errors
    /// Returns an IPC error if the agent or management server rejects the request.
    pub async fn issue_mesh_certificate(
        &self,
        request: &zorva_core::MeshCertRequest,
    ) -> Result<zorva_core::MeshCertResponse, IpcError> {
        let url = format!("{}/v1/mesh/certs", self.base_url);
        parse_json_response(self.http.post(url).json(request).send().await?).await
    }

    /// Changes host network isolation through the local agent.
    ///
    /// # Errors
    /// Returns an IPC error if the agent denies the request or cannot apply the change.
    pub async fn set_protection_isolation(
        &self,
        isolated: bool,
    ) -> Result<zorva_core::ProtectionServiceStatus, IpcError> {
        let url = format!("{}/v1/protect/isolation", self.base_url);
        let response = self
            .http
            .post(url)
            .json(&zorva_core::ProtectionIsolationRequest { isolated })
            .send()
            .await?;
        parse_json_response(response).await
    }

    /// Fetches recent local endpoint protection events.
    ///
    /// # Errors
    /// Returns an IPC error if the agent denies access or the request fails.
    pub async fn protection_events(
        &self,
        limit: usize,
    ) -> Result<Vec<zorva_core::protection::SecurityEvent>, IpcError> {
        let url = format!("{}/v1/protect/events", self.base_url);
        let resp = self.http.get(url).query(&[("limit", limit)]).send().await?;
        parse_json_response(resp).await
    }

    /// Lists processes recently observed by the local protection agent.
    ///
    /// # Errors
    /// Returns an IPC error if the agent denies access or the request fails.
    pub async fn protection_processes(
        &self,
        limit: usize,
    ) -> Result<Vec<zorva_core::protection::ProcessNode>, IpcError> {
        let url = format!("{}/v1/protect/processes", self.base_url);
        let resp = self.http.get(url).query(&[("limit", limit)]).send().await?;
        parse_json_response(resp).await
    }

    /// Refreshes the threat indicators configured on the local agent.
    ///
    /// # Errors
    /// Returns an IPC error if the agent denies the request or the update fails.
    pub async fn update_protection_feeds(
        &self,
    ) -> Result<zorva_core::protection::FeedStats, IpcError> {
        let url = format!("{}/v1/protect/feeds/update", self.base_url);
        parse_json_response(self.http.post(url).send().await?).await
    }

    /// Applies a signed threat feed bundle through the local agent.
    ///
    /// # Errors
    /// Returns an IPC error if the agent denies the request or rejects the bundle.
    pub async fn apply_protection_feed(
        &self,
        bundle: &zorva_core::protection::SignedFeedBundleRequest,
    ) -> Result<zorva_core::protection::FeedStats, IpcError> {
        let url = format!("{}/v1/protect/feeds/bundle", self.base_url);
        parse_json_response(self.http.post(url).json(bundle).send().await?).await
    }

    /// Lists entries recorded by the local startup configuration auditor.
    ///
    /// # Errors
    /// Returns an IPC error if the agent denies access or cannot read the baseline.
    pub async fn protection_persistence(
        &self,
    ) -> Result<Vec<zorva_core::protection::PersistenceEntry>, IpcError> {
        let url = format!("{}/v1/protect/persistence", self.base_url);
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Scans a local file through the agent's protection module.
    ///
    /// # Errors
    ///
    /// Returns an IPC error if the scan fails or the agent denies the request.
    pub async fn protection_scan(
        &self,
        request: &zorva_core::protection::ScanRequest,
    ) -> Result<zorva_core::protection::ScanReport, IpcError> {
        let url = format!("{}/v1/protect/scan", self.base_url);
        parse_json_response(self.http.post(url).json(request).send().await?).await
    }

    /// Lists files held by the local protection agent.
    ///
    /// # Errors
    ///
    /// Returns an IPC error if the agent denies access or the request fails.
    pub async fn protection_quarantine(
        &self,
    ) -> Result<Vec<zorva_core::protection::QuarantineEntry>, IpcError> {
        let url = format!("{}/v1/protect/quarantine", self.base_url);
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Restores a quarantined file to its original path.
    ///
    /// # Errors
    ///
    /// Returns an IPC error if the entry cannot be restored.
    pub async fn protection_restore_quarantine(
        &self,
        id: uuid::Uuid,
        request: &zorva_core::protection::RestoreRequest,
    ) -> Result<zorva_core::protection::QuarantineEntry, IpcError> {
        let url = format!("{}/v1/protect/quarantine/{id}/restore", self.base_url);
        parse_json_response(self.http.post(url).json(request).send().await?).await
    }

    /// Lists local Btrfs rollback snapshots.
    ///
    /// # Errors
    /// Returns an IPC error if the request fails.
    pub async fn protection_snapshots(
        &self,
    ) -> Result<Vec<zorva_core::protection::SnapshotRecord>, IpcError> {
        let url = format!("{}/v1/protect/rollback/snapshots", self.base_url);
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Creates a read-only snapshot of the configured rollback subvolume.
    ///
    /// # Errors
    /// Returns an IPC error if the snapshot cannot be created.
    pub async fn protection_create_snapshot(
        &self,
        request: &zorva_core::protection::CreateSnapshotRequest,
    ) -> Result<zorva_core::protection::SnapshotRecord, IpcError> {
        let url = format!("{}/v1/protect/rollback/snapshots", self.base_url);
        parse_json_response(self.http.post(url).json(request).send().await?).await
    }

    /// Restores a local file from a Btrfs snapshot.
    ///
    /// # Errors
    /// Returns an IPC error if the file cannot be restored.
    pub async fn protection_restore_snapshot(
        &self,
        request: &zorva_core::protection::RollbackRestoreRequest,
    ) -> Result<zorva_core::protection::RollbackRestoreResponse, IpcError> {
        let url = format!("{}/v1/protect/rollback/restore", self.base_url);
        parse_json_response(self.http.post(url).json(request).send().await?).await
    }

    /// Enrolls or reconfigures the local service to sync with a remote Web API.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn enroll(&self, req: &EnrollRequest) -> Result<LocalServiceStatus, IpcError> {
        let url = format!("{}/v1/enroll", self.base_url);
        let resp = self.http.post(url).json(req).send().await?;
        parse_json_response(resp).await
    }

    /// Redeems an enrollment code through the local agent.
    ///
    /// # Errors
    /// Returns an IPC error if the code is invalid or the agent cannot enroll.
    pub async fn enroll_with_code(
        &self,
        code: &zorva_core::EnrollmentCodeBundle,
    ) -> Result<LocalServiceStatus, IpcError> {
        let url = format!("{}/v1/enroll/code", self.base_url);
        parse_json_response(self.http.post(url).json(code).send().await?).await
    }

    /// Triggers an immediate sync with the configured remote Web API.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn sync(&self) -> Result<SyncOutcome, IpcError> {
        let url = format!("{}/v1/sync", self.base_url);
        let resp = self
            .http
            .post(url)
            .timeout(CHECK_OPERATION_TIMEOUT)
            .send()
            .await?;
        parse_json_response(resp).await
    }

    /// Requests local unenrollment using a server-issued, time-bound token.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or if the token/authorization is rejected.
    pub async fn unenroll(&self, req: &UnenrollRequest) -> Result<UnenrollOutcome, IpcError> {
        let url = format!("{}/v1/unenroll", self.base_url);
        let resp = self.http.post(url).json(req).send().await?;
        parse_json_response(resp).await
    }

    /// Fetches the latest local package and security advisory inventory.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn packages(&self, security_only: bool) -> Result<PackageInventory, IpcError> {
        let url = if security_only {
            format!("{}/v1/packages?security_only=true", self.base_url)
        } else {
            format!("{}/v1/packages", self.base_url)
        };
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }

    /// Fetches local package inventory and its collection availability.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn package_inventory(
        &self,
        security_only: bool,
    ) -> Result<LocalPackageInventory, IpcError> {
        let url = if security_only {
            format!("{}/v1/packages?security_only=true", self.base_url)
        } else {
            format!("{}/v1/packages", self.base_url)
        };
        parse_json_response(self.http.get(url).send().await?).await
    }

    /// Fetches package advisories with local known-exploited annotations.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn package_advisories(&self) -> Result<LocalPackageAdvisories, IpcError> {
        let url = format!("{}/v1/package-advisories", self.base_url);
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }

    /// Submits the current Unix user's Flatpak inventory to the agent.
    ///
    /// # Errors
    /// Returns an IPC error if the agent rejects the report or the connection fails.
    pub async fn report_user_flatpaks(
        &self,
        report: &zorva_core::UserFlatpakReport,
    ) -> Result<(), IpcError> {
        let url = format!("{}/v1/flatpaks/user", self.base_url);
        let response = self.http.post(url).json(report).send().await?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(IpcError::ServiceRejected {
                status: response.status().as_u16(),
                body: "user inventory report rejected".to_owned(),
            })
        }
    }

    /// Fetches the latest local Flatpak application and remote inventory.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn flatpaks(&self) -> Result<FlatpakInventory, IpcError> {
        let url = format!("{}/v1/flatpaks", self.base_url);
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }

    /// Fetches the latest local `fwupd` hardware firmware inventory and HSI level.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn firmware(&self) -> Result<FirmwareInventory, IpcError> {
        let url = format!("{}/v1/firmware", self.base_url);
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }

    /// Fetches the registered RFC-0002 check catalog from `mdm-serviced`.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn checks_catalog(&self) -> Result<Vec<CheckDefinition>, IpcError> {
        let url = format!("{}/v1/checks/catalog", self.base_url);
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }

    /// Reads locally cached check results, state, score, and catalog (works offline).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] if communication or deserialization fails.
    pub async fn checks_results(&self) -> Result<LocalChecksResponse, IpcError> {
        let url = format!("{}/v1/checks", self.base_url);
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }

    /// Triggers immediate re-evaluation of all registered checks and returns updated results.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] if communication, Polkit authorization, or evaluation fails.
    pub async fn checks_run(&self) -> Result<LocalChecksResponse, IpcError> {
        let url = format!("{}/v1/checks/run", self.base_url);
        let resp = self
            .http
            .post(url)
            .timeout(CHECK_OPERATION_TIMEOUT)
            .send()
            .await?;
        parse_json_response(resp).await
    }
}

fn parse_unix_socket_path(endpoint: &str) -> Option<&str> {
    if let Some(rest) = endpoint.strip_prefix("unix://") {
        Some(rest)
    } else if endpoint.starts_with('/') {
        Some(endpoint)
    } else {
        None
    }
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
) -> Result<T, IpcError> {
    Ok(check_response(resp).await?.json::<T>().await?)
}

async fn check_response(resp: reqwest::Response) -> Result<reqwest::Response, IpcError> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(IpcError::ServiceRejected {
            status: status.as_u16(),
            body,
        });
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advisory_freshness_handles_boundaries_missing_and_future_times() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        assert_eq!(
            AdvisoryFreshness::from_timestamp(None, now),
            AdvisoryFreshness::Unknown
        );
        assert_eq!(
            AdvisoryFreshness::from_timestamp(Some(now - chrono::Duration::hours(48)), now),
            AdvisoryFreshness::Recent
        );
        assert_eq!(
            AdvisoryFreshness::from_timestamp(
                Some(now - chrono::Duration::hours(48) - chrono::Duration::seconds(1)),
                now
            ),
            AdvisoryFreshness::Stale
        );
        assert_eq!(
            AdvisoryFreshness::from_timestamp(Some(now + chrono::Duration::minutes(5)), now),
            AdvisoryFreshness::Recent
        );
        assert_eq!(
            AdvisoryFreshness::from_timestamp(
                Some(now + chrono::Duration::minutes(5) + chrono::Duration::seconds(1)),
                now
            ),
            AdvisoryFreshness::Future
        );
    }

    #[test]
    fn client_trims_trailing_slash() {
        let client =
            LocalServiceClient::new("http://127.0.0.1:47821/").expect("build local IPC client");
        assert_eq!(client.base_url(), "http://127.0.0.1:47821");
    }

    #[cfg(unix)]
    #[test]
    fn client_accepts_unix_socket_uri_and_raw_path() {
        let from_uri = LocalServiceClient::new(DEFAULT_SERVICE_URL).expect("build UDS URI client");
        assert_eq!(from_uri.base_url(), "http://localhost");

        let from_path =
            LocalServiceClient::new(DEFAULT_SERVICE_SOCKET).expect("build UDS path client");
        assert_eq!(from_path.base_url(), "http://localhost");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reports_a_missing_socket_as_a_connection_failure() {
        let path = std::env::temp_dir().join(format!("zorva-{}.sock", uuid::Uuid::new_v4()));
        let client = LocalServiceClient::new(path.to_str().expect("socket path")).expect("client");
        let error = client.protection_status().await.expect_err("no socket");
        assert!(error.to_string().starts_with("IPC connection failed:"));
    }

    #[tokio::test]
    async fn reports_an_unresponsive_listener_as_a_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("local address");
        let client = LocalServiceClient {
            base_url: format!("http://{address}"),
            http: Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(100))
                .build()
                .expect("client"),
        };
        let error = client.protection_status().await.expect_err("no response");
        assert!(error.to_string().starts_with("IPC request timed out:"));
    }

    #[test]
    fn client_rejects_empty_or_invalid_endpoint() {
        assert!(LocalServiceClient::new("   ").is_err());
        assert!(LocalServiceClient::new("unix://").is_err());
        assert!(LocalServiceClient::new("ftp://127.0.0.1:21").is_err());
    }
}
