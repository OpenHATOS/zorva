//! Shared wire types for deep scan sample analysis.
//!
//! These types are used by agents, the administrator console, the Zorva server
//! and the analysis service. They contain no sample bytes: only hashes, sizes,
//! metadata and reports.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::DeviceId;

mod hash_list;

pub use hash_list::*;

/// Lifetime of a presigned object store URL in seconds (15 minutes or less).
pub const PRESIGN_TTL_SECS: u64 = 900;
/// Lifetime of an analysis job lease in seconds (10 minutes).
pub const LEASE_SECS: u64 = 600;
/// Duration of an empty job lease long poll in seconds.
pub const LONG_POLL_SECS: u64 = 30;
/// Maximum number of attempts for one analysis job.
pub const MAX_ATTEMPTS: u32 = 3;
/// Default maximum encrypted upload size in bytes (200 MiB).
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 200 * 1024 * 1024;

/// A lowercase hexadecimal SHA-256 digest with exactly 64 characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// Returns the digest as a hexadecimal string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Sha256Hex {
    type Err = DeepScanError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(DeepScanError::InvalidSha256);
        }
        Ok(Self(value.to_owned()))
    }
}

impl Serialize for Sha256Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Sha256Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

/// Final verdict for an analysed sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// No malicious or suspicious finding.
    Clean,
    /// A suspicious finding that needs administrator review.
    Suspicious,
    /// A malicious finding.
    Malicious,
    /// The analysis failed or the file type has no analysis.
    Unknown,
}

/// Reason the sample was submitted for analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionSource {
    /// A file quarantined by the local engines.
    Quarantine,
    /// An executable file that is unknown to the local engines.
    UnknownExecutable,
    /// An install script checked before it runs.
    Script,
    /// A file submitted by an administrator in the console.
    Manual,
}

/// Maximum length of [`RejectSampleRequest::reason`] in characters.
pub const MAX_REJECT_REASON_CHARS: usize = 512;

/// Network profile of an analysis run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfile {
    /// No network device.
    None,
    /// Simulated services on an isolated bridge.
    Simulated,
    /// Recording proxy with a per-run CA.
    Proxied,
}

/// Request to submit a hash for analysis before uploading the sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionRequest {
    /// SHA-256 of the plaintext sample.
    pub sha256: Sha256Hex,
    /// Plaintext sample size in bytes.
    pub size: u64,
    /// SHA-256 of the encrypted object. Without it, the submitter only asks for a verdict
    /// or for the approval of an administrator, and gets no upload URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_sha256: Option<Sha256Hex>,
    /// Encrypted object size in bytes. Present only together with `encrypted_sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_size: Option<u64>,
    /// Optional file type hint.
    pub file_type: Option<String>,
    /// Reason for the submission.
    pub source: SubmissionSource,
    /// Optional source URL for script submissions.
    pub source_url: Option<String>,
    /// Optional original path on the submitting device.
    pub path: Option<String>,
    /// Optional script interpreter for script submissions.
    pub interpreter: Option<String>,
}

impl SubmissionRequest {
    /// Returns the hash and the size of the encrypted object, if the request has both.
    #[must_use]
    pub fn encrypted_object(&self) -> Option<(&Sha256Hex, u64)> {
        self.encrypted_sha256.as_ref().zip(self.encrypted_size)
    }

    /// Validates the request against the maximum encrypted upload size.
    ///
    /// # Errors
    ///
    /// Returns a [`DeepScanError`] when a field is invalid or exceeds its limit.
    pub fn validate(&self, max_upload_bytes: u64) -> Result<(), DeepScanError> {
        if self.size == 0 {
            return Err(DeepScanError::EmptySample);
        }
        if self.encrypted_sha256.is_some() != self.encrypted_size.is_some() {
            return Err(DeepScanError::IncompleteEncryptedObject);
        }
        // Encryption makes a sample larger, so the plaintext size is the lower limit.
        let upload_size = self.encrypted_size.unwrap_or(self.size);
        if upload_size > max_upload_bytes {
            return Err(DeepScanError::TooLarge {
                size: upload_size,
                max: max_upload_bytes,
            });
        }
        if upload_size < self.size {
            return Err(DeepScanError::EncryptedSmallerThanPlain);
        }
        if self.source_url.is_some() && self.source != SubmissionSource::Script {
            return Err(DeepScanError::SourceUrlNotAllowed);
        }
        if let Some(url) = &self.source_url {
            if !url.starts_with("https://") {
                return Err(DeepScanError::SourceUrlNotHttps);
            }
            if url.len() > 2048 {
                return Err(DeepScanError::FieldTooLong("source_url"));
            }
        }
        if self.path.as_ref().is_some_and(|path| path.len() > 4096) {
            return Err(DeepScanError::FieldTooLong("path"));
        }
        if self
            .file_type
            .as_ref()
            .is_some_and(|value| value.len() > 128)
        {
            return Err(DeepScanError::FieldTooLong("file_type"));
        }
        if self
            .interpreter
            .as_ref()
            .is_some_and(|value| value.len() > 128)
        {
            return Err(DeepScanError::FieldTooLong("interpreter"));
        }
        Ok(())
    }
}

/// When the agent uploads files that the local engines put in quarantine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadMode {
    /// Never.
    #[default]
    Off,
    /// After an administrator requests the file.
    AskAdmin,
    /// Immediately.
    Auto,
}

/// What `zorva-cli run-script` does with a script that is on no list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownScriptAction {
    /// Starts the script.
    Allow,
    /// Asks the user.
    #[default]
    AskUser,
    /// Does not start the script.
    Block,
}

/// Deep scan section of the device policy. Without this section, the agent uploads nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeepScanPolicy {
    /// Upload of quarantined files.
    pub upload_quarantined: UploadMode,
    /// Upload of executable files that no package owns and that are on no list.
    pub upload_unknown_executables: bool,
    /// Upload of scripts that `zorva-cli run-script` checks and that are on no list.
    pub upload_scripts: bool,
    /// Largest file that the agent uploads, in MiB.
    pub max_upload_mib: u32,
    /// Action for a script that is on no list.
    pub unknown_script: UnknownScriptAction,
    /// How long `zorva-cli run-script` waits for a verdict, in seconds.
    pub script_verdict_wait_secs: u32,
}

impl Default for DeepScanPolicy {
    fn default() -> Self {
        Self {
            upload_quarantined: UploadMode::Off,
            upload_unknown_executables: false,
            upload_scripts: false,
            max_upload_mib: 200,
            unknown_script: UnknownScriptAction::AskUser,
            script_verdict_wait_secs: 300,
        }
    }
}

/// Submission sent by an enrolled device. The device proves its identity with its
/// client certificate and names itself in the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSubmission {
    /// Submitting device.
    pub device_id: DeviceId,
    /// The submission.
    #[serde(flatten)]
    pub request: SubmissionRequest,
}

/// Device confirmation that it uploaded the encrypted sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceUploaded {
    /// Submitting device.
    pub device_id: DeviceId,
}

/// Response to an upload confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedResponse {
    /// Identifier of the queued analysis job.
    pub job_id: Uuid,
}

/// Stored verdict for a sample hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictResponse {
    /// Verdict of the latest report.
    pub verdict: Verdict,
    /// Identifier of the latest report.
    pub report_id: Uuid,
    /// Files that a script downloaded in the analysis. An older server does not send them.
    #[serde(default)]
    pub downloads: Vec<ScriptDownload>,
}

/// A file that a script downloaded in the analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptDownload {
    /// Address of the file.
    pub url: String,
    /// SHA-256 of the file.
    pub sha256: String,
}

/// Response to a submission request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SubmissionResponse {
    /// A verdict already exists for the hash.
    Known {
        /// Submission identifier.
        submission_id: Uuid,
        /// Stored verdict.
        verdict: Verdict,
        /// Report identifier.
        report_id: Uuid,
    },
    /// The submitter must upload the encrypted sample to the presigned URL.
    Upload {
        /// Submission identifier.
        submission_id: Uuid,
        /// Presigned upload request.
        upload: PresignedRequest,
    },
    /// Another upload for this hash is in progress.
    Pending {
        /// Submission identifier.
        submission_id: Uuid,
    },
    /// An administrator must request the sample from the device.
    PendingAdmin {
        /// Submission identifier.
        submission_id: Uuid,
    },
    /// Deep scan rejected the submission.
    Rejected {
        /// Human-readable rejection reason.
        reason: String,
    },
}

/// A presigned HTTP request to the object store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignedRequest {
    /// HTTP method.
    pub method: String,
    /// Full request URL.
    pub url: String,
    /// Headers the client must send.
    pub headers: BTreeMap<String, String>,
    /// Time when the URL expires.
    pub expires_at: DateTime<Utc>,
}

/// Job handed to an analysis service by a lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisJob {
    /// Job identifier.
    pub job_id: Uuid,
    /// SHA-256 of the plaintext sample.
    pub sample_sha256: Sha256Hex,
    /// Plaintext sample size in bytes.
    pub sample_size: u64,
    /// SHA-256 of the encrypted object.
    pub encrypted_sha256: Sha256Hex,
    /// Encrypted object size in bytes.
    pub encrypted_size: u64,
    /// Optional file type hint.
    pub file_type: Option<String>,
    /// Reason for the submission.
    pub source: SubmissionSource,
    /// Network profile for the run.
    pub network_profile: NetworkProfile,
    /// Optional script interpreter.
    pub interpreter: Option<String>,
    /// Optional source URL for script submissions.
    pub source_url: Option<String>,
    /// Attempt number, starting at 1.
    pub attempt: u32,
    /// Time when the lease expires.
    pub lease_expires_at: DateTime<Utc>,
}

/// Report and verdict from the analysis service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisReport {
    /// Final verdict.
    pub verdict: Verdict,
    /// Verdict from the rule engine.
    pub rule_verdict: Verdict,
    /// Optional verdict from the AI classifier.
    pub ai_verdict: Option<Verdict>,
    /// Short human-readable summary.
    pub summary: String,
    /// Structured report details.
    pub details: serde_json::Value,
}

/// Details of a static analysis run in [`AnalysisReport::details`].
///
/// Values such as severities and formats are text, so that an older reader
/// accepts a report from a newer analysis service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticReport {
    /// Rules that decided the verdict, the most important rule first.
    pub reasons: Vec<RuleReason>,
    /// Signer of the sample, when the administrator trusts its key.
    pub trusted_signature: Option<String>,
    /// Version of the guest image.
    pub image_version: String,
    /// Duration of the run in milliseconds.
    pub duration_ms: u64,
    /// Notes of the analysis service about the run.
    pub notes: Vec<String>,
    /// Type of the sample.
    pub file_type: Option<ReportFileType>,
    /// Files from archives and installers.
    pub unpacked: Vec<ReportUnpackedFile>,
    /// YARA matches.
    pub yara: Vec<ReportYaraHit>,
    /// `ClamAV` signatures that matched.
    pub clamav: Vec<String>,
    /// Capabilities of an executable.
    pub capa: Option<ReportCapa>,
    /// Strings of an executable.
    pub floss: Option<ReportStrings>,
    /// Package and code signatures.
    pub signatures: Vec<ReportSignature>,
    /// `ShellCheck` findings.
    pub shellcheck: Vec<ReportShellCheck>,
    /// Findings of the Zorva script rules.
    pub script_findings: Vec<ReportScriptFinding>,
    /// Limits that the run reached.
    pub limits: Vec<ReportLimit>,
    /// Tools that failed.
    pub tool_errors: Vec<ReportToolError>,
    /// Behavior of the sample. `None` when the sample did not start.
    pub dynamic: Option<DynamicReport>,
    /// Opinion of AI models. `None` when the service does not use AI.
    pub ai: Option<AiReport>,
}

/// Opinion of AI models about a report. A sample can try to change it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AiReport {
    /// Model that gave the verdict.
    pub classifier_model: String,
    /// Model that wrote the explanation.
    pub explainer_model: String,
    /// Verdict of the classifier.
    pub verdict: Option<Verdict>,
    /// Confidence of the classifier, from 0 to 100.
    pub confidence_percent: Option<u8>,
    /// Behaviors that the classifier found, for example `persistence`.
    pub behaviors: Vec<String>,
    /// Explanation as plain text.
    pub explanation: Option<String>,
    /// MITRE ATT&CK identifiers.
    pub techniques: Vec<String>,
    /// Why a part of the opinion is missing.
    pub error: Option<String>,
}

/// Behavior of a sample in a VM.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DynamicReport {
    /// Version of the guest image.
    pub image_version: String,
    /// Duration of the run in milliseconds.
    pub duration_ms: u64,
    /// `none`, `simulated` or `proxied`.
    pub network_profile: String,
    /// End of the sample, for example `exit code 0` or `time limit`.
    pub exit: String,
    /// `bpftrace`, `strace` or `none`.
    pub tracer: String,
    /// Programs that the sample started.
    pub processes: Vec<ReportProcess>,
    /// New and changed files.
    pub files: Vec<ReportChangedFile>,
    /// Changes that start a program again later.
    pub persistence: Vec<ReportPersistence>,
    /// Connections that the sample tried to make.
    pub connections: Vec<ReportConnection>,
    /// Names that the sample asked the DNS server for.
    pub dns_names: Vec<String>,
    /// HTTP requests of the sample.
    pub requests: Vec<ReportRequest>,
    /// Limits that the run reached.
    pub limits: Vec<ReportLimit>,
    /// Tools that failed.
    pub tool_errors: Vec<ReportToolError>,
}

/// Start of one program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportProcess {
    /// Process ID.
    pub pid: u32,
    /// ID of the parent process.
    pub parent_pid: u32,
    /// User ID.
    pub uid: u32,
    /// Program and arguments.
    pub argv: Vec<String>,
}

/// One new or changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportChangedFile {
    /// Absolute path in the VM.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 in lowercase hexadecimal.
    pub sha256: String,
    /// The file has an execute permission.
    pub executable: bool,
}

/// One persistence change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPersistence {
    /// Mechanism, for example `cron`.
    pub kind: String,
    /// Changed file.
    pub path: String,
}

/// One connection attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportConnection {
    /// Process ID.
    pub pid: u32,
    /// Destination address.
    pub address: String,
    /// Destination port.
    pub port: u16,
}

/// One HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRequest {
    /// HTTP method.
    pub method: String,
    /// Full URL. Only the host and port when the content was not readable.
    pub url: String,
    /// HTTP status. `None` when there was no response.
    pub status: Option<u16>,
    /// Size of the response body in bytes.
    pub size: u64,
    /// SHA-256 of the response body.
    pub sha256: Option<String>,
}

/// One rule that decided the verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleReason {
    /// Stable identifier, for example `script.download_execute`.
    pub rule_id: String,
    /// Verdict that the rule supports.
    pub verdict: Verdict,
    /// Short explanation.
    pub message: String,
}

/// Type of a sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportFileType {
    /// MIME type.
    pub mime: String,
    /// `elf`, `pe` or `other`.
    pub format: String,
    /// The executable code looks compressed or encrypted.
    pub packed: bool,
    /// The file is a Linux program, not a library.
    #[serde(default)]
    pub program: bool,
    /// The file is an `AppImage`.
    #[serde(default)]
    pub appimage: bool,
}

/// One file from an archive or installer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportUnpackedFile {
    /// Path in the archive.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 in lowercase hexadecimal.
    pub sha256: String,
    /// Archive depth, starting at 1.
    pub depth: u32,
    /// Tool that extracted the file.
    pub unpacker: String,
    /// The file is a Linux program with compressed or encrypted code.
    #[serde(default)]
    pub packed: bool,
}

/// One YARA match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportYaraHit {
    /// Rule name.
    pub rule: String,
    /// Rule source.
    pub namespace: String,
    /// Rule tags.
    pub tags: Vec<String>,
    /// `info`, `suspicious` or `malicious`.
    pub severity_hint: String,
    /// File that matched.
    pub path: String,
}

/// Capabilities of an executable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportCapa {
    /// Capabilities.
    pub capabilities: Vec<ReportCapability>,
}

/// One capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportCapability {
    /// Rule name.
    pub name: String,
    /// Rule namespace.
    pub namespace: Option<String>,
    /// ATT&CK technique identifiers.
    pub attack: Vec<String>,
}

/// Strings of an executable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportStrings {
    /// Plain strings.
    pub static_strings: Vec<String>,
    /// Strings that the code makes on the stack.
    pub stack_strings: Vec<String>,
    /// Strings that a tight loop decodes.
    pub tight_strings: Vec<String>,
    /// Strings that a decoder function makes.
    pub decoded_strings: Vec<String>,
}

/// Result of one signature check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSignature {
    /// `rpm`, `authenticode` or `detached_gpg`.
    pub kind: String,
    /// Signed file.
    pub path: String,
    /// The signature agrees with the file and the key is known.
    pub valid: bool,
    /// Key fingerprint, key ID or certificate subject.
    pub signer: Option<String>,
    /// The administrator trusts the key.
    pub trusted_key: bool,
}

/// One `ShellCheck` finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportShellCheck {
    /// Script file.
    pub path: String,
    /// Line number.
    pub line: u32,
    /// `error`, `warning`, `info` or `style`.
    pub level: String,
    /// `ShellCheck` code.
    pub code: u32,
    /// Finding text.
    pub message: String,
}

/// One finding of the Zorva script rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportScriptFinding {
    /// Rule name, for example `download_execute`.
    pub rule: String,
    /// `info`, `suspicious` or `malicious`.
    pub severity: String,
    /// Script file.
    pub path: String,
    /// Line number.
    pub line: u32,
    /// Download hosts.
    pub hosts: Vec<String>,
}

/// A limit that a run reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportLimit {
    /// Limit name, for example `max_depth`.
    pub limit: String,
    /// File or tool that reached the limit.
    pub subject: String,
}

/// Failure of one tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportToolError {
    /// Tool name.
    pub tool: String,
    /// Reason for the failure.
    pub message: String,
}

/// Failure reported by the analysis service for a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobFailure {
    /// Human-readable failure reason.
    pub reason: String,
}

/// Request to reject a sample whose plaintext does not match its job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectSampleRequest {
    /// Human-readable reason, at most [`MAX_REJECT_REASON_CHARS`] characters.
    pub reason: String,
}

/// Status reported by an analysis service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisServiceStatus {
    /// Selected sandbox backend.
    pub backend: String,
    /// Backend version string.
    pub backend_version: String,
    /// CPUs assigned to analysis VMs.
    pub cpu_set: Option<String>,
    /// Whether the VM CPU set is isolated.
    pub cpu_set_isolated: bool,
    /// Side-channel exposures reported for the host.
    pub smt_exposure: Vec<String>,
    /// Whether dynamic runs are permitted.
    pub dynamic_runs_enabled: bool,
    /// Maximum parallel runs.
    pub capacity: u32,
    /// Runs currently active.
    pub running: u32,
    /// AI models that get a part of each report. Empty when AI is off.
    #[serde(default)]
    pub ai_models: Vec<String>,
}

/// Request from an analysis service to enrol with a one-time code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzerEnrollRequest {
    /// One-time enrolment code.
    pub code: String,
    /// Service name.
    pub name: String,
    /// Base64-encoded Ed25519 public key for the service certificate.
    pub public_key_b64: String,
    /// age recipient public key for sample encryption.
    pub age_recipient: String,
}

/// Response with the issued analysis service certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzerEnrollResponse {
    /// Assigned service identifier.
    pub service_id: Uuid,
    /// PEM-encoded client certificate.
    pub client_cert_pem: String,
    /// PEM-encoded CA certificate.
    pub ca_pem: String,
}

/// Validation error for deep scan wire types.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeepScanError {
    /// The SHA-256 value is not 64 lowercase hexadecimal characters.
    #[error("sha256 must be 64 lowercase hexadecimal characters")]
    InvalidSha256,
    /// The sample size is zero.
    #[error("sample must not be empty")]
    EmptySample,
    /// The encrypted upload exceeds the configured maximum.
    #[error("encrypted sample size {size} exceeds maximum {max}")]
    TooLarge {
        /// Requested encrypted size.
        size: u64,
        /// Configured maximum.
        max: u64,
    },
    /// Only one of `encrypted_sha256` and `encrypted_size` is present.
    #[error("encrypted_sha256 and encrypted_size must be present together")]
    IncompleteEncryptedObject,
    /// The encrypted size is smaller than the plaintext size.
    #[error("encrypted sample size is smaller than the plaintext size")]
    EncryptedSmallerThanPlain,
    /// A source URL is only valid for script submissions.
    #[error("source_url is only allowed for script submissions")]
    SourceUrlNotAllowed,
    /// The source URL must use HTTPS.
    #[error("source_url must start with https://")]
    SourceUrlNotHttps,
    /// A text field exceeds its length limit.
    #[error("field {0} is too long")]
    FieldTooLong(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> SubmissionRequest {
        SubmissionRequest {
            sha256: Sha256Hex::from_str(&"a".repeat(64)).unwrap(),
            size: 1000,
            encrypted_sha256: Some(Sha256Hex::from_str(&"b".repeat(64)).unwrap()),
            encrypted_size: Some(1200),
            file_type: Some("application/pdf".into()),
            source: SubmissionSource::Manual,
            source_url: None,
            path: Some("/tmp/sample.pdf".into()),
            interpreter: None,
        }
    }

    #[test]
    fn sha256_accepts_only_64_lowercase_hex() {
        assert!(Sha256Hex::from_str(&"a".repeat(64)).is_ok());
        assert!(Sha256Hex::from_str(&"A".repeat(64)).is_err());
        assert!(Sha256Hex::from_str(&"a".repeat(63)).is_err());
        assert!(Sha256Hex::from_str(&"g".repeat(64)).is_err());
        assert!(serde_json::from_str::<Sha256Hex>("\"ABC\"").is_err());
    }

    #[test]
    fn a_complete_submission_keeps_its_json_format() {
        let json = serde_json::json!({
            "sha256": "a".repeat(64), "size": 1000,
            "encrypted_sha256": "b".repeat(64), "encrypted_size": 1200,
            "file_type": "application/pdf", "source": "manual", "source_url": null,
            "path": "/tmp/sample.pdf", "interpreter": null,
        });
        let request: SubmissionRequest = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(request, sample_request());
        assert_eq!(serde_json::to_value(request).unwrap(), json);
    }

    #[test]
    fn a_submission_with_only_one_encrypted_field_is_refused() {
        let both = SubmissionRequest {
            encrypted_sha256: None,
            encrypted_size: None,
            ..sample_request()
        };
        assert_eq!(both.validate(10_000), Ok(()));
        assert_eq!(both.encrypted_object(), None);
        for request in [
            SubmissionRequest {
                encrypted_sha256: None,
                ..sample_request()
            },
            SubmissionRequest {
                encrypted_size: None,
                ..sample_request()
            },
        ] {
            assert_eq!(
                request.validate(10_000),
                Err(DeepScanError::IncompleteEncryptedObject)
            );
        }
    }

    #[test]
    fn a_file_over_the_limit_is_refused_before_encryption() {
        let request = SubmissionRequest {
            encrypted_sha256: None,
            encrypted_size: None,
            ..sample_request()
        };
        assert_eq!(
            request.validate(999),
            Err(DeepScanError::TooLarge {
                size: 1000,
                max: 999
            })
        );
    }

    #[test]
    fn a_policy_permits_no_upload_by_default() {
        assert_eq!(crate::DeviceSpec::default().deep_scan, None);
        let policy: DeepScanPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(policy, DeepScanPolicy::default());
        assert_eq!(policy.upload_quarantined, UploadMode::Off);
        assert!(!policy.upload_unknown_executables);
    }

    #[test]
    fn submission_response_uses_status_tag() {
        let r = SubmissionResponse::Pending {
            submission_id: Uuid::nil(),
        };
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            serde_json::json!({"status": "pending", "submission_id": Uuid::nil()})
        );
    }

    #[test]
    fn a_policy_from_before_run_script_permits_no_script_upload() {
        let policy: DeepScanPolicy =
            serde_json::from_str(r#"{"upload_quarantined":"auto","unknown_script":"allow"}"#)
                .unwrap();
        assert!(!policy.upload_scripts);
        let old: VerdictResponse = serde_json::from_str(&format!(
            r#"{{"verdict":"clean","report_id":"{}"}}"#,
            Uuid::nil()
        ))
        .unwrap();
        assert_eq!(old.downloads, []);
    }

    #[test]
    fn a_report_without_a_dynamic_run_is_accepted() {
        let report: StaticReport =
            serde_json::from_str(r#"{"image_version":"1","duration_ms":5}"#).unwrap();
        assert_eq!(report.dynamic, None);
        let report: StaticReport =
            serde_json::from_str(r#"{"dynamic":{"exit":"time limit"}}"#).unwrap();
        assert_eq!(report.dynamic.unwrap().exit, "time limit");
    }

    #[test]
    fn validate_rejects_bad_requests() {
        let ok = sample_request();
        assert!(ok.validate(DEFAULT_MAX_UPLOAD_BYTES).is_ok());
        assert_eq!(
            SubmissionRequest {
                size: 0,
                ..ok.clone()
            }
            .validate(10_000),
            Err(DeepScanError::EmptySample)
        );
        assert_eq!(
            SubmissionRequest {
                encrypted_size: Some(20_000),
                ..ok.clone()
            }
            .validate(10_000),
            Err(DeepScanError::TooLarge {
                size: 20_000,
                max: 10_000
            })
        );
        assert_eq!(
            SubmissionRequest {
                encrypted_size: Some(999),
                ..ok.clone()
            }
            .validate(10_000),
            Err(DeepScanError::EncryptedSmallerThanPlain)
        );
        assert_eq!(
            SubmissionRequest {
                source_url: Some("https://x".into()),
                ..ok.clone()
            }
            .validate(10_000),
            Err(DeepScanError::SourceUrlNotAllowed)
        );
        let script = SubmissionRequest {
            source: SubmissionSource::Script,
            ..ok.clone()
        };
        assert_eq!(
            SubmissionRequest {
                source_url: Some("http://x/i.sh".into()),
                ..script.clone()
            }
            .validate(10_000),
            Err(DeepScanError::SourceUrlNotHttps)
        );
        assert_eq!(
            SubmissionRequest {
                path: Some("p".repeat(4097)),
                ..ok
            }
            .validate(10_000),
            Err(DeepScanError::FieldTooLong("path"))
        );
    }
}
