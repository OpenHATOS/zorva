//! Deep scan job queue and report store.
//!
//! The store holds submissions, the analysis job queue, reports and analysis
//! service records. It never holds sample bytes. Both backends (PostgreSQL and
//! memory) follow the rules in [`decide_submission`] and the job lifecycle.

mod lists;
mod memory;
mod postgres;
mod requests;
mod services;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zorva_core::DeviceId;
use zorva_core::deep_scan::{
    AnalysisJob, AnalysisReport, JobFailure, NetworkProfile, PRESIGN_TTL_SECS, ScriptDownload,
    Sha256Hex, StaticReport, SubmissionRequest, SubmissionSource, Verdict,
};

use crate::{ApiError, DeviceStore};

/// Largest number of downloads that a device gets with a verdict.
const MAX_DOWNLOADS: usize = 20;

pub(crate) use lists::{
    ListedEntry, VerdictChange, VerdictOverride, add_lookup_entry, delete_entry, entry_kind,
    list_document, list_entries, list_version, override_verdict, put_entry,
};
pub(crate) use memory::DeepScanMemory;
pub(crate) use requests::{
    Approval, ApprovalInfo, RequestState, approval_of, list_approvals, request_sample,
};
pub(crate) use services::{
    ServiceRecipient, ServiceRecord, ServiceSummary, active_recipients, add_service, consume_code,
    create_code, list_services, revoke_service, service_by_fingerprint, update_status,
};

/// A sample of one tenant. Two tenants never share a sample (RFC-0010-R28, R37).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SampleRef {
    /// Tenant that submitted the sample.
    pub tenant: Uuid,
    /// SHA-256 of the plaintext sample.
    pub sha256: Sha256Hex,
}

/// Identity that made a submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Submitter {
    /// An enrolled device, identified by its client certificate.
    Device(DeviceId),
    /// An administrator, identified by the email of the session.
    Admin(String),
}

/// Result of recording a submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BeginOutcome {
    /// A report already exists for the hash.
    Known {
        /// New submission identifier.
        submission_id: Uuid,
        /// Verdict of the latest report.
        verdict: Verdict,
        /// Identifier of the latest report.
        report_id: Uuid,
    },
    /// The submitter must upload the encrypted sample.
    NeedsUpload {
        /// New submission identifier.
        submission_id: Uuid,
    },
    /// An upload or an analysis for the hash is already in progress.
    Pending {
        /// New submission identifier.
        submission_id: Uuid,
    },
    /// The submitter has no encrypted sample. An administrator must ask for it.
    PendingAdmin {
        /// Identifier of the submission that waits.
        submission_id: Uuid,
    },
}

/// State of an analysis job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum JobState {
    /// Waiting for an analysis service.
    Queued,
    /// Leased by an analysis service.
    Leased,
    /// Finished with a report.
    Done,
    /// Failed too many times.
    Failed,
}

/// State of the uploaded sample object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UploadState {
    /// The presigned upload URL was issued and the upload is not confirmed.
    AwaitingUpload,
    /// The submitter confirmed the upload.
    Uploaded,
    /// The sample object was deleted.
    Deleted,
}

/// Row in the administrator job list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct JobSummary {
    /// Job identifier.
    pub job_id: Uuid,
    /// SHA-256 of the plaintext sample.
    pub sha256: Sha256Hex,
    /// Job state.
    pub state: JobState,
    /// Reason for the first submission.
    pub source: SubmissionSource,
    /// Verdict in effect, when the job has a report. A change of an administrator comes first.
    pub verdict: Option<Verdict>,
    /// Number of lease attempts.
    pub attempts: u32,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Time of the last change.
    pub updated_at: DateTime<Utc>,
}

/// One submission shown in the job detail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SubmissionInfo {
    /// Submission identifier.
    pub submission_id: Uuid,
    /// Device that submitted the sample.
    pub device_id: Option<Uuid>,
    /// Administrator that submitted the sample.
    pub admin_email: Option<String>,
    /// Reason for the submission.
    pub source: SubmissionSource,
    /// Source URL of a script.
    pub source_url: Option<String>,
    /// Original path on the device.
    pub path: Option<String>,
    /// Time of the submission.
    pub created_at: DateTime<Utc>,
}

/// Stored report with identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct StoredReport {
    /// Report identifier.
    pub report_id: Uuid,
    /// Time the report was stored.
    pub created_at: DateTime<Utc>,
    /// Report content.
    #[serde(flatten)]
    pub report: AnalysisReport,
}

/// Job detail for administrators. It never holds a presigned URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct JobDetail {
    /// Summary row.
    #[serde(flatten)]
    pub summary: JobSummary,
    /// Network profile of the run.
    pub network_profile: NetworkProfile,
    /// Last failure reason.
    pub last_error: Option<String>,
    /// Verdict of an administrator of the tenant, when there is one.
    pub verdict_change: Option<VerdictOverride>,
    /// Submissions of the sample.
    pub submissions: Vec<SubmissionInfo>,
    /// Report, when the job is finished.
    pub report: Option<StoredReport>,
}

/// What to do with a new submission of a hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Return the existing report.
    Known {
        /// Latest report identifier.
        report_id: Uuid,
        /// Latest verdict.
        verdict: Verdict,
    },
    /// Ask the submitter to upload. `reset` is true when a sample row exists already.
    NeedsUpload {
        /// Whether to refresh an existing sample row.
        reset: bool,
    },
    /// Another upload or analysis is in progress.
    Pending,
}

impl Decision {
    fn outcome(self, submission_id: Uuid, needs_admin: bool) -> BeginOutcome {
        match self {
            Self::Known { report_id, verdict } => BeginOutcome::Known {
                submission_id,
                verdict,
                report_id,
            },
            Self::NeedsUpload { .. } if needs_admin => BeginOutcome::PendingAdmin { submission_id },
            Self::NeedsUpload { .. } => BeginOutcome::NeedsUpload { submission_id },
            Self::Pending => BeginOutcome::Pending { submission_id },
        }
    }
}

/// Stored state of a sample when a submission starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SampleState {
    /// Upload state.
    pub upload: UploadState,
    /// End of the upload URL. Empty when no URL was issued.
    pub expires_at: Option<DateTime<Utc>>,
    /// Whether the submitter has the open upload. After a failed upload it can start again.
    pub own_upload: bool,
}

/// Decides the outcome of a submission from the stored state of its hash.
///
/// A report wins (RFC-0010-R4), with one exception: an `unknown` report of a
/// deleted sample. The analysis service rejects an upload that does not match
/// its hash. Without the exception, a wrong upload would block the analysis of
/// the real file. An open upload gives `Pending`
/// (RFC-0010-R38). An expired upload URL gives a new upload.
pub(crate) fn decide_submission(
    latest_report: Option<(Uuid, Verdict)>,
    sample: Option<SampleState>,
    now: DateTime<Utc>,
) -> Decision {
    let rejected = matches!(
        (latest_report, sample.map(|sample| sample.upload)),
        (
            Some((_, Verdict::Unknown)),
            Some(UploadState::Deleted | UploadState::AwaitingUpload)
        )
    );
    if let Some((report_id, verdict)) = latest_report
        && !rejected
    {
        return Decision::Known { report_id, verdict };
    }
    let Some(sample) = sample else {
        return Decision::NeedsUpload { reset: false };
    };
    let open = sample.expires_at.is_some_and(|expires| expires > now);
    match sample.upload {
        UploadState::AwaitingUpload if open && !sample.own_upload => Decision::Pending,
        UploadState::Uploaded => Decision::Pending,
        UploadState::AwaitingUpload | UploadState::Deleted => Decision::NeedsUpload { reset: true },
    }
}

/// Upload expiry for a new presigned URL issued at `now`.
pub(crate) fn upload_expiry(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::seconds(i64::try_from(PRESIGN_TTL_SECS).unwrap_or(900))
}

/// Network profile that a submission source gets (RFC-0010-R17).
pub(crate) fn profile_for(source: SubmissionSource) -> NetworkProfile {
    match source {
        SubmissionSource::Script => NetworkProfile::Proxied,
        SubmissionSource::Quarantine
        | SubmissionSource::UnknownExecutable
        | SubmissionSource::Manual => NetworkProfile::Simulated,
    }
}

pub(crate) fn conflict_deleted() -> ApiError {
    ApiError::Conflict("the sample was deleted, so a new submission is necessary".to_owned())
}

pub(crate) fn conflict_other_upload() -> ApiError {
    ApiError::Conflict(
        "this submission has no open upload, so a new submission is necessary".to_owned(),
    )
}

pub(crate) fn conflict_not_leased() -> ApiError {
    ApiError::Conflict("the job is not leased by this service, or the lease expired".to_owned())
}

pub(crate) fn unknown_report(failure: &JobFailure) -> AnalysisReport {
    AnalysisReport {
        verdict: Verdict::Unknown,
        rule_verdict: Verdict::Unknown,
        ai_verdict: None,
        summary: format!("analysis failed: {}", failure.reason),
        details: serde_json::json!({ "failure": failure.reason }),
    }
}

pub(crate) fn rejected_report(reason: &str) -> AnalysisReport {
    AnalysisReport {
        verdict: Verdict::Unknown,
        rule_verdict: Verdict::Unknown,
        ai_verdict: None,
        summary: format!("Sample rejected: {reason}"),
        details: serde_json::json!({ "reject_reason": reason }),
    }
}

/// Records a submission and decides whether an upload is needed.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn begin_submission(
    store: &DeviceStore,
    tenant: Uuid,
    submitter: &Submitter,
    req: &SubmissionRequest,
    now: DateTime<Utc>,
) -> Result<BeginOutcome, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            postgres::begin_submission(pool, tenant, submitter, req, now).await
        }
        DeviceStore::Memory(mem) => Ok(mem
            .write()
            .await
            .deep_scan
            .begin_submission(tenant, submitter, req, now)),
    }
}

/// Record of a tenant with an ID that a request can name.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Record {
    Job(Uuid),
    Submission(Uuid),
}

/// Returns the tenant of a record.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn tenant_of(
    store: &DeviceStore,
    record: Record,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => postgres::tenant_of(pool, record).await,
        DeviceStore::Memory(mem) => Ok(mem.read().await.deep_scan.tenant_of(record)),
    }
}

/// Confirms an upload and creates the analysis job.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] for an unknown submission and
/// [`ApiError::Forbidden`] when another identity or tenant made the submission.
pub(crate) async fn mark_uploaded(
    store: &DeviceStore,
    tenant: Uuid,
    submission_id: Uuid,
    submitter: &Submitter,
    network_profile: Option<NetworkProfile>,
    now: DateTime<Utc>,
) -> Result<Uuid, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            postgres::mark_uploaded(pool, tenant, submission_id, submitter, network_profile, now)
                .await
        }
        DeviceStore::Memory(mem) => mem.write().await.deep_scan.mark_uploaded(
            tenant,
            submission_id,
            submitter,
            network_profile,
            now,
        ),
    }
}

/// Leases the oldest queued job, or a job whose lease expired.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn lease_job(
    store: &DeviceStore,
    service_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<AnalysisJob>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => postgres::lease_job(pool, service_id, now).await,
        DeviceStore::Memory(mem) => Ok(mem.write().await.deep_scan.lease_job(service_id, now)),
    }
}

/// Extends the lease of a job.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
pub(crate) async fn extend_lease(
    store: &DeviceStore,
    job_id: Uuid,
    service_id: Uuid,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => postgres::extend_lease(pool, job_id, service_id, now).await,
        DeviceStore::Memory(mem) => mem
            .write()
            .await
            .deep_scan
            .extend_lease(job_id, service_id, now),
    }
}

/// Stores the report of a job and finishes it.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
pub(crate) async fn complete_job(
    store: &DeviceStore,
    job_id: Uuid,
    service_id: Uuid,
    report: &AnalysisReport,
    now: DateTime<Utc>,
) -> Result<Uuid, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            postgres::complete_job(pool, job_id, service_id, report, now).await
        }
        DeviceStore::Memory(mem) => mem
            .write()
            .await
            .deep_scan
            .complete_job(job_id, service_id, report, now),
    }
}

/// Records a failed attempt. The job is queued again until it runs out of attempts.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
pub(crate) async fn fail_job(
    store: &DeviceStore,
    job_id: Uuid,
    service_id: Uuid,
    failure: &JobFailure,
    now: DateTime<Utc>,
) -> Result<JobState, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            postgres::fail_job(pool, job_id, service_id, failure, now).await
        }
        DeviceStore::Memory(mem) => mem
            .write()
            .await
            .deep_scan
            .fail_job(job_id, service_id, failure, now),
    }
}

/// Fails a job without a retry because its sample does not match, and marks the
/// sample as deleted. Returns the sample.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
pub(crate) async fn reject_job(
    store: &DeviceStore,
    job_id: Uuid,
    service_id: Uuid,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<SampleRef, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            postgres::reject_job(pool, job_id, service_id, reason, now).await
        }
        DeviceStore::Memory(mem) => mem
            .write()
            .await
            .deep_scan
            .reject_job(job_id, service_id, reason, now),
    }
}

/// Returns the sample of a job after a lease check.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
pub(crate) async fn job_sample(
    store: &DeviceStore,
    job_id: Uuid,
    service_id: Uuid,
    now: DateTime<Utc>,
) -> Result<SampleRef, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => postgres::job_sample(pool, job_id, service_id, now).await,
        DeviceStore::Memory(mem) => mem
            .read()
            .await
            .deep_scan
            .job_sample(job_id, service_id, now),
    }
}

/// Returns the latest report of a tenant for a sample hash. A verdict that an administrator of
/// the tenant set comes before the verdict of the report.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn latest_verdict(
    store: &DeviceStore,
    tenant: Uuid,
    sha256: &Sha256Hex,
) -> Result<Option<(Uuid, Verdict)>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => postgres::latest_verdict(pool, tenant, sha256).await,
        DeviceStore::Memory(mem) => Ok(mem.read().await.deep_scan.latest_verdict(tenant, sha256)),
    }
}

/// Tells whether an administrator asked a device for the file with this hash.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn is_requested(
    store: &DeviceStore,
    tenant: Uuid,
    sha256: &Sha256Hex,
) -> Result<bool, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => postgres::is_requested(pool, tenant, sha256).await,
        DeviceStore::Memory(mem) => Ok(mem.read().await.deep_scan.is_requested(tenant, sha256)),
    }
}

/// Returns the files that the latest run of a sample downloaded from the internet.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn script_downloads(
    store: &DeviceStore,
    tenant: Uuid,
    sha256: &Sha256Hex,
) -> Result<Vec<ScriptDownload>, ApiError> {
    let report = match store {
        DeviceStore::Postgres(pool) => postgres::latest_report(pool, tenant, sha256).await?,
        DeviceStore::Memory(mem) => mem
            .read()
            .await
            .deep_scan
            .latest_report(tenant, sha256)
            .cloned(),
    };
    Ok(report.map_or_else(Vec::new, |report| downloads(&report)))
}

fn downloads(report: &AnalysisReport) -> Vec<ScriptDownload> {
    // A report from a failed or older analysis can have no dynamic run.
    let run = StaticReport::deserialize(&report.details)
        .ok()
        .and_then(|details| details.dynamic);
    // The analysis service makes the content of a simulated network itself.
    let Some(run) = run.filter(|run| run.network_profile == "proxied") else {
        return Vec::new();
    };
    let mut found: Vec<ScriptDownload> = Vec::new();
    for request in run.requests {
        let Some(sha256) = request.sha256 else {
            continue;
        };
        let download = ScriptDownload {
            url: request.url,
            sha256,
        };
        if !found.contains(&download) {
            found.push(download);
        }
        if found.len() == MAX_DOWNLOADS {
            break;
        }
    }
    found
}

/// Lists jobs, newest first.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn list_jobs(
    store: &DeviceStore,
    tenant: Uuid,
    limit: u32,
) -> Result<Vec<JobSummary>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => postgres::list_jobs(pool, tenant, limit).await,
        DeviceStore::Memory(mem) => Ok(mem.read().await.deep_scan.list_jobs(tenant, limit)),
    }
}

/// Returns the detail of one job.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn get_job(
    store: &DeviceStore,
    tenant: Uuid,
    job_id: Uuid,
) -> Result<Option<JobDetail>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let Some(mut detail) = postgres::get_job(pool, tenant, job_id).await? else {
                return Ok(None);
            };
            detail.verdict_change =
                lists::verdict_change_in(pool, tenant, &detail.summary.sha256).await?;
            Ok(Some(detail))
        }
        DeviceStore::Memory(mem) => Ok(mem.read().await.deep_scan.get_job(tenant, job_id)),
    }
}

#[cfg(test)]
mod store_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap()
    }

    #[expect(clippy::unnecessary_wraps, reason = "the function takes an option")]
    fn sample(upload: UploadState, expires_at: Option<DateTime<Utc>>) -> Option<SampleState> {
        Some(SampleState {
            upload,
            expires_at,
            own_upload: false,
        })
    }

    #[test]
    fn the_same_submitter_can_start_its_open_upload_again() {
        let own = SampleState {
            upload: UploadState::AwaitingUpload,
            expires_at: Some(now() + Duration::seconds(1)),
            own_upload: true,
        };
        assert_eq!(
            decide_submission(None, Some(own), now()),
            Decision::NeedsUpload { reset: true }
        );
        let uploaded = SampleState {
            upload: UploadState::Uploaded,
            ..own
        };
        assert_eq!(
            decide_submission(None, Some(uploaded), now()),
            Decision::Pending
        );
    }

    #[test]
    fn report_wins_over_any_sample_state() {
        let report = (Uuid::from_u128(1), Verdict::Malicious);
        assert_eq!(
            decide_submission(Some(report), sample(UploadState::Deleted, None), now()),
            Decision::Known {
                report_id: report.0,
                verdict: report.1
            }
        );
    }

    #[test]
    fn a_rejected_sample_can_be_uploaded_again() {
        let unknown = Some((Uuid::from_u128(1), Verdict::Unknown));
        let expires = Some(now() + Duration::seconds(1));
        for (state, expires, decision) in [
            (
                UploadState::Deleted,
                None,
                Decision::NeedsUpload { reset: true },
            ),
            // The new upload is open.
            (UploadState::AwaitingUpload, expires, Decision::Pending),
        ] {
            assert_eq!(
                decide_submission(unknown, sample(state, expires), now()),
                decision
            );
        }
        // The analysis of a correct sample gave no verdict.
        assert!(matches!(
            decide_submission(unknown, sample(UploadState::Uploaded, None), now()),
            Decision::Known { .. }
        ));
    }

    #[test]
    fn open_upload_is_pending_and_expired_upload_is_reset() {
        let open = sample(
            UploadState::AwaitingUpload,
            Some(now() + Duration::seconds(1)),
        );
        let expired = sample(UploadState::AwaitingUpload, Some(now()));
        assert_eq!(decide_submission(None, open, now()), Decision::Pending);
        assert_eq!(
            decide_submission(None, expired, now()),
            Decision::NeedsUpload { reset: true }
        );
        assert_eq!(
            decide_submission(None, None, now()),
            Decision::NeedsUpload { reset: false }
        );
        assert_eq!(
            decide_submission(None, sample(UploadState::Uploaded, None), now()),
            Decision::Pending
        );
    }

    #[test]
    fn only_scripts_get_the_proxied_profile() {
        assert_eq!(
            profile_for(SubmissionSource::Script),
            NetworkProfile::Proxied
        );
        assert_eq!(
            profile_for(SubmissionSource::Quarantine),
            NetworkProfile::Simulated
        );
        assert_eq!(
            profile_for(SubmissionSource::UnknownExecutable),
            NetworkProfile::Simulated
        );
        assert_eq!(
            profile_for(SubmissionSource::Manual),
            NetworkProfile::Simulated
        );
    }
}
