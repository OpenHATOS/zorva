//! PostgreSQL deep scan store.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;
use zorva_core::deep_scan::{
    AnalysisJob, AnalysisReport, JobFailure, LEASE_SECS, MAX_ATTEMPTS, NetworkProfile, Sha256Hex,
    SubmissionRequest, SubmissionSource, Verdict,
};

use super::{
    BeginOutcome, Decision, JobDetail, JobState, JobSummary, Record, SampleRef, SampleState,
    StoredReport, SubmissionInfo, Submitter, UploadState, conflict_deleted, conflict_not_leased,
    conflict_other_upload, decide_submission, lists, profile_for, rejected_report, unknown_report,
    upload_expiry,
};
use crate::ApiError;
use crate::tenancy::cross_tenant_forbidden;

pub(super) fn db(error: &sqlx::Error) -> ApiError {
    tracing::error!(%error, "deep scan database error");
    ApiError::Internal
}

pub(super) fn text<T: Serialize>(value: &T) -> Result<String, ApiError> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(ApiError::Internal),
    }
}

pub(super) fn parse<T: DeserializeOwned>(value: &str) -> Result<T, ApiError> {
    serde_json::from_value(serde_json::Value::String(value.to_owned())).map_err(|error| {
        tracing::error!(%error, value, "deep scan database holds an unknown value");
        ApiError::Internal
    })
}

pub(super) fn sha(value: &str) -> Result<Sha256Hex, ApiError> {
    value.parse().map_err(|_| ApiError::Internal)
}

fn lease_end(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::seconds(i64::try_from(LEASE_SECS).unwrap_or(600))
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(super) fn to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn to_u32(value: i32) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

pub(super) async fn latest_verdict(
    pool: &PgPool,
    tenant: Uuid,
    sha256: &Sha256Hex,
) -> Result<Option<(Uuid, Verdict)>, ApiError> {
    latest_verdict_in(pool, tenant, sha256.as_str()).await
}

pub(super) async fn latest_report(
    pool: &PgPool,
    tenant: Uuid,
    sha256: &Sha256Hex,
) -> Result<Option<AnalysisReport>, ApiError> {
    let report: Option<Json<AnalysisReport>> = sqlx::query_scalar(
        "SELECT report FROM analysis_reports WHERE tenant_id = $1 AND sha256 = $2
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(tenant)
    .bind(sha256.as_str())
    .fetch_optional(pool)
    .await
    .map_err(|e| db(&e))?;
    Ok(report.map(|report| report.0))
}

/// A verdict of an administrator comes before the verdict of the report.
pub(super) async fn latest_verdict_in<'e, E>(
    executor: E,
    tenant: Uuid,
    sha256: &str,
) -> Result<Option<(Uuid, Verdict)>, ApiError>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let row = sqlx::query(
        "SELECT r.report_id, COALESCE(o.verdict, r.verdict) AS verdict FROM analysis_reports r
         LEFT JOIN verdict_overrides o ON o.tenant_id = r.tenant_id AND o.sha256 = r.sha256
         WHERE r.tenant_id = $1 AND r.sha256 = $2 ORDER BY r.created_at DESC LIMIT 1",
    )
    .bind(tenant)
    .bind(sha256)
    .fetch_optional(executor)
    .await
    .map_err(|e| db(&e))?;
    row.map(|row| {
        let verdict: String = row.try_get("verdict").map_err(|e| db(&e))?;
        Ok((
            row.try_get("report_id").map_err(|e| db(&e))?,
            parse(&verdict)?,
        ))
    })
    .transpose()
}

fn identity(submitter: &Submitter) -> (Option<Uuid>, Option<&str>) {
    match submitter {
        Submitter::Device(id) => (Some(id.as_uuid()), None),
        Submitter::Admin(email) => (None, Some(email.as_str())),
    }
}

/// Makes the sample row, or locks the existing row and decides from its state.
async fn decide_in(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    submission_id: Uuid,
    submitter: &Submitter,
    req: &SubmissionRequest,
    now: DateTime<Utc>,
) -> Result<Decision, ApiError> {
    let sha256 = req.sha256.as_str();
    let has_object = req.encrypted_object().is_some();
    let expires_at = has_object.then(|| upload_expiry(now));
    let upload_submission = has_object.then_some(submission_id);
    let inserted = sqlx::query(
        "INSERT INTO analysis_samples (tenant_id, sha256, size, encrypted_sha256, encrypted_size, file_type, upload_state,
             upload_expires_at, upload_submission_id, first_seen)
         VALUES ($1, $2, $3, $4, $5, $6, 'awaiting_upload', $7, $8, $9) ON CONFLICT (tenant_id, sha256) DO NOTHING",
    )
    .bind(tenant)
    .bind(sha256)
    .bind(to_i64(req.size))
    .bind(req.encrypted_sha256.as_ref().map(Sha256Hex::as_str))
    .bind(req.encrypted_size.map(to_i64))
    .bind(&req.file_type)
    .bind(expires_at)
    .bind(upload_submission)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|e| db(&e))?
    .rows_affected()
        == 1;
    if inserted {
        return Ok(Decision::NeedsUpload { reset: false });
    }
    let row = sqlx::query(
        "SELECT p.upload_state, p.upload_expires_at, o.device_id, o.admin_email FROM analysis_samples p
         LEFT JOIN analysis_submissions o ON o.submission_id = p.upload_submission_id
         WHERE p.tenant_id = $1 AND p.sha256 = $2 FOR UPDATE OF p",
    )
    .bind(tenant)
    .bind(sha256)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let uploader: (Option<Uuid>, Option<String>) = (
        row.try_get("device_id").map_err(|e| db(&e))?,
        row.try_get("admin_email").map_err(|e| db(&e))?,
    );
    let sample = SampleState {
        upload: parse(
            &row.try_get::<String, _>("upload_state")
                .map_err(|e| db(&e))?,
        )?,
        expires_at: row.try_get("upload_expires_at").map_err(|e| db(&e))?,
        own_upload: has_object && (uploader.0, uploader.1.as_deref()) == identity(submitter),
    };
    let report = latest_verdict_in(&mut **tx, tenant, sha256).await?;
    let decision = decide_submission(report, Some(sample), now);
    if has_object && decision == (Decision::NeedsUpload { reset: true }) {
        sqlx::query(
            "UPDATE analysis_samples SET size = $3, encrypted_sha256 = $4, encrypted_size = $5, file_type = $6,
             upload_state = 'awaiting_upload', upload_expires_at = $7, upload_submission_id = $8
             WHERE tenant_id = $1 AND sha256 = $2",
        )
        .bind(tenant)
        .bind(sha256)
        .bind(to_i64(req.size))
        .bind(req.encrypted_sha256.as_ref().map(Sha256Hex::as_str))
        .bind(req.encrypted_size.map(to_i64))
        .bind(&req.file_type)
        .bind(expires_at)
        .bind(upload_submission)
        .execute(&mut **tx)
        .await
        .map_err(|e| db(&e))?;
    }
    Ok(decision)
}

pub(super) async fn is_requested(
    pool: &PgPool,
    tenant: Uuid,
    sha256: &Sha256Hex,
) -> Result<bool, ApiError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM analysis_submissions
         WHERE tenant_id = $1 AND sha256 = $2 AND approval = 'requested')",
    )
    .bind(tenant)
    .bind(sha256.as_str())
    .fetch_one(pool)
    .await
    .map_err(|e| db(&e))
}

pub(super) async fn begin_submission(
    pool: &PgPool,
    tenant: Uuid,
    submitter: &Submitter,
    req: &SubmissionRequest,
    now: DateTime<Utc>,
) -> Result<BeginOutcome, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| db(&e))?;
    let sha256 = req.sha256.as_str();
    let submission_id = Uuid::new_v4();
    let decision = decide_in(&mut tx, tenant, submission_id, submitter, req, now).await?;
    let needs_admin =
        req.encrypted_object().is_none() && matches!(decision, Decision::NeedsUpload { .. });
    let (device_id, admin_email) = identity(submitter);
    if needs_admin {
        let waiting: Option<Uuid> = sqlx::query_scalar(
            "SELECT submission_id FROM analysis_submissions
             WHERE tenant_id = $1 AND sha256 = $2 AND approval IN ('pending', 'requested')
               AND device_id IS NOT DISTINCT FROM $3 AND admin_email IS NOT DISTINCT FROM $4
             ORDER BY created_at LIMIT 1",
        )
        .bind(tenant)
        .bind(sha256)
        .bind(device_id)
        .bind(admin_email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| db(&e))?;
        if let Some(submission_id) = waiting {
            return Ok(BeginOutcome::PendingAdmin { submission_id });
        }
    }
    sqlx::query(
        "INSERT INTO analysis_submissions (submission_id, tenant_id, sha256, device_id, admin_email, source, source_url, path, interpreter, approval, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(submission_id)
    .bind(tenant)
    .bind(sha256)
    .bind(device_id)
    .bind(admin_email)
    .bind(text(&req.source)?)
    .bind(&req.source_url)
    .bind(&req.path)
    .bind(&req.interpreter)
    .bind(needs_admin.then_some("pending"))
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    tx.commit().await.map_err(|e| db(&e))?;
    Ok(decision.outcome(submission_id, needs_admin))
}

/// Returns the tenant of a record.
pub(super) async fn tenant_of(pool: &PgPool, record: Record) -> Result<Option<Uuid>, ApiError> {
    let (query, id) = match record {
        Record::Job(id) => ("SELECT tenant_id FROM analysis_jobs WHERE job_id = $1", id),
        Record::Submission(id) => (
            "SELECT tenant_id FROM analysis_submissions WHERE submission_id = $1",
            id,
        ),
    };
    sqlx::query_scalar(query)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| db(&e))
}

pub(super) async fn mark_uploaded(
    pool: &PgPool,
    tenant: Uuid,
    submission_id: Uuid,
    submitter: &Submitter,
    network_profile: Option<NetworkProfile>,
    now: DateTime<Utc>,
) -> Result<Uuid, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| db(&e))?;
    let row = sqlx::query(
        "SELECT tenant_id, sha256, device_id, admin_email, source FROM analysis_submissions WHERE submission_id = $1",
    )
    .bind(submission_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| db(&e))?
    .ok_or_else(|| ApiError::NotFound(format!("submission {submission_id} not found")))?;
    if row.try_get::<Uuid, _>("tenant_id").map_err(|e| db(&e))? != tenant {
        return Err(cross_tenant_forbidden());
    }
    let device_id: Option<Uuid> = row.try_get("device_id").map_err(|e| db(&e))?;
    let admin_email: Option<String> = row.try_get("admin_email").map_err(|e| db(&e))?;
    if (device_id, admin_email.as_deref()) != identity(submitter) {
        return Err(ApiError::Forbidden(
            "the submission belongs to another identity".to_owned(),
        ));
    }
    let sha256: String = row.try_get("sha256").map_err(|e| db(&e))?;
    let source: SubmissionSource = parse(&row.try_get::<String, _>("source").map_err(|e| db(&e))?)?;

    let sample = sqlx::query(
        "SELECT upload_state, upload_submission_id, encrypted_sha256 IS NOT NULL AS has_object
         FROM analysis_samples WHERE tenant_id = $1 AND sha256 = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(&sha256)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    let existing = sqlx::query(
        "SELECT job_id FROM analysis_jobs WHERE tenant_id = $1 AND sha256 = $2 AND state <> 'failed' LIMIT 1",
    )
    .bind(tenant)
    .bind(&sha256)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    if let Some(row) = existing {
        return row.try_get("job_id").map_err(|e| db(&e));
    }
    let state: UploadState = parse(
        &sample
            .try_get::<String, _>("upload_state")
            .map_err(|e| db(&e))?,
    )?;
    let has_object: bool = sample.try_get("has_object").map_err(|e| db(&e))?;
    let uploader: Option<Uuid> = sample.try_get("upload_submission_id").map_err(|e| db(&e))?;
    if state == UploadState::Deleted {
        return Err(conflict_deleted());
    }
    if !has_object || (state == UploadState::AwaitingUpload && uploader != Some(submission_id)) {
        return Err(conflict_other_upload());
    }
    sqlx::query(
        "UPDATE analysis_samples SET upload_state = 'uploaded', upload_expires_at = NULL
         WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(tenant)
    .bind(&sha256)
    .execute(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    sqlx::query(
        "UPDATE analysis_submissions SET approval = 'uploaded'
         WHERE tenant_id = $1 AND sha256 = $2 AND approval IS NOT NULL",
    )
    .bind(tenant)
    .bind(&sha256)
    .execute(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    let job_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO analysis_jobs (job_id, tenant_id, sha256, submission_id, state, network_profile, attempts, created_at, updated_at)
         VALUES ($1, $2, $3, $4, 'queued', $5, 0, $6, $6)",
    )
    .bind(job_id)
    .bind(tenant)
    .bind(&sha256)
    .bind(submission_id)
    .bind(text(&network_profile.unwrap_or_else(|| profile_for(source)))?)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    tx.commit().await.map_err(|e| db(&e))?;
    Ok(job_id)
}

/// Marks a job failed and stores its report.
async fn finish_failed(
    tx: &mut Transaction<'_, Postgres>,
    job_id: Uuid,
    reason: &str,
    report: &AnalysisReport,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let row = sqlx::query(
        "UPDATE analysis_jobs SET state = 'failed', leased_by = NULL, lease_expires_at = NULL, last_error = $2, updated_at = $3
         WHERE job_id = $1 RETURNING tenant_id, sha256",
    )
    .bind(job_id)
    .bind(reason)
    .bind(now)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    let sample = SampleRef {
        tenant: row.try_get("tenant_id").map_err(|e| db(&e))?,
        sha256: sha(&row.try_get::<String, _>("sha256").map_err(|e| db(&e))?)?,
    };
    insert_report(tx, job_id, &sample, report, now).await?;
    Ok(())
}

async fn insert_report(
    tx: &mut Transaction<'_, Postgres>,
    job_id: Uuid,
    sample: &SampleRef,
    report: &AnalysisReport,
    now: DateTime<Utc>,
) -> Result<Uuid, ApiError> {
    let report_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO analysis_reports (report_id, job_id, tenant_id, sha256, verdict, rule_verdict, ai_verdict, report, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(report_id)
    .bind(job_id)
    .bind(sample.tenant)
    .bind(sample.sha256.as_str())
    .bind(text(&report.verdict)?)
    .bind(text(&report.rule_verdict)?)
    .bind(report.ai_verdict.as_ref().map(text).transpose()?)
    .bind(Json(report))
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|e| db(&e))?;
    Ok(report_id)
}

pub(super) async fn lease_job(
    pool: &PgPool,
    service_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<AnalysisJob>, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| db(&e))?;
    let exhausted = sqlx::query(
        "SELECT job_id FROM analysis_jobs WHERE state = 'leased' AND attempts >= $1 AND lease_expires_at <= $2
         FOR UPDATE SKIP LOCKED",
    )
    .bind(i32::try_from(MAX_ATTEMPTS).unwrap_or(3))
    .bind(now)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    for row in exhausted {
        let failure = JobFailure {
            reason: "analysis timed out".to_owned(),
        };
        finish_failed(
            &mut tx,
            row.try_get("job_id").map_err(|e| db(&e))?,
            &failure.reason,
            &unknown_report(&failure),
            now,
        )
        .await?;
    }

    let Some(row) = sqlx::query(
        "SELECT job_id FROM analysis_jobs
         WHERE state = 'queued' OR (state = 'leased' AND lease_expires_at <= $1)
         ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED",
    )
    .bind(now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| db(&e))?
    else {
        tx.commit().await.map_err(|e| db(&e))?;
        return Ok(None);
    };
    let job_id: Uuid = row.try_get("job_id").map_err(|e| db(&e))?;
    let lease_expires_at = lease_end(now);
    let job = sqlx::query(
        "UPDATE analysis_jobs SET state = 'leased', attempts = attempts + 1, leased_by = $2, lease_expires_at = $3, updated_at = $4
         WHERE job_id = $1 RETURNING tenant_id, sha256, submission_id, network_profile, attempts",
    )
    .bind(job_id)
    .bind(service_id)
    .bind(lease_expires_at)
    .bind(now)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    let sha256: String = job.try_get("sha256").map_err(|e| db(&e))?;
    let submission_id: Uuid = job.try_get("submission_id").map_err(|e| db(&e))?;
    let sample = sqlx::query(
        "SELECT size, encrypted_sha256, encrypted_size, file_type FROM analysis_samples WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(job.try_get::<Uuid, _>("tenant_id").map_err(|e| db(&e))?)
    .bind(&sha256)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    let submission = sqlx::query(
        "SELECT source, source_url, interpreter FROM analysis_submissions WHERE submission_id = $1",
    )
    .bind(submission_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    tx.commit().await.map_err(|e| db(&e))?;

    Ok(Some(AnalysisJob {
        job_id,
        sample_sha256: sha(&sha256)?,
        sample_size: to_u64(sample.try_get("size").map_err(|e| db(&e))?),
        encrypted_sha256: sha(&sample
            .try_get::<String, _>("encrypted_sha256")
            .map_err(|e| db(&e))?)?,
        encrypted_size: to_u64(sample.try_get("encrypted_size").map_err(|e| db(&e))?),
        file_type: sample.try_get("file_type").map_err(|e| db(&e))?,
        source: parse(
            &submission
                .try_get::<String, _>("source")
                .map_err(|e| db(&e))?,
        )?,
        network_profile: parse(
            &job.try_get::<String, _>("network_profile")
                .map_err(|e| db(&e))?,
        )?,
        interpreter: submission.try_get("interpreter").map_err(|e| db(&e))?,
        source_url: submission.try_get("source_url").map_err(|e| db(&e))?,
        attempt: to_u32(job.try_get("attempts").map_err(|e| db(&e))?),
        lease_expires_at,
    }))
}

/// Locks the job row and checks that the service holds a live lease.
///
/// Returns the sample and the attempt number.
async fn lock_live_lease(
    tx: &mut Transaction<'_, Postgres>,
    job_id: Uuid,
    service_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(SampleRef, u32), ApiError> {
    let row = sqlx::query(
        "SELECT tenant_id, sha256, attempts FROM analysis_jobs
         WHERE job_id = $1 AND state = 'leased' AND leased_by = $2 AND lease_expires_at > $3 FOR UPDATE",
    )
    .bind(job_id)
    .bind(service_id)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| db(&e))?
    .ok_or_else(conflict_not_leased)?;
    Ok((
        SampleRef {
            tenant: row.try_get("tenant_id").map_err(|e| db(&e))?,
            sha256: sha(&row.try_get::<String, _>("sha256").map_err(|e| db(&e))?)?,
        },
        to_u32(row.try_get("attempts").map_err(|e| db(&e))?),
    ))
}

pub(super) async fn job_sample(
    pool: &PgPool,
    job_id: Uuid,
    service_id: Uuid,
    now: DateTime<Utc>,
) -> Result<SampleRef, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| db(&e))?;
    let (sample, _) = lock_live_lease(&mut tx, job_id, service_id, now).await?;
    tx.commit().await.map_err(|e| db(&e))?;
    Ok(sample)
}

pub(super) async fn extend_lease(
    pool: &PgPool,
    job_id: Uuid,
    service_id: Uuid,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| db(&e))?;
    lock_live_lease(&mut tx, job_id, service_id, now).await?;
    let end = lease_end(now);
    sqlx::query(
        "UPDATE analysis_jobs SET lease_expires_at = $2, updated_at = $3 WHERE job_id = $1",
    )
    .bind(job_id)
    .bind(end)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    tx.commit().await.map_err(|e| db(&e))?;
    Ok(end)
}

pub(super) async fn complete_job(
    pool: &PgPool,
    job_id: Uuid,
    service_id: Uuid,
    report: &AnalysisReport,
    now: DateTime<Utc>,
) -> Result<Uuid, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| db(&e))?;
    let (sample, _) = lock_live_lease(&mut tx, job_id, service_id, now).await?;
    let report_id = insert_report(&mut tx, job_id, &sample, report, now).await?;
    lists::apply_report_in(&mut tx, sample.tenant, &sample.sha256, report.verdict, now).await?;
    sqlx::query(
        "UPDATE analysis_jobs SET state = 'done', leased_by = NULL, lease_expires_at = NULL, updated_at = $2 WHERE job_id = $1",
    )
    .bind(job_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    tx.commit().await.map_err(|e| db(&e))?;
    Ok(report_id)
}

pub(super) async fn fail_job(
    pool: &PgPool,
    job_id: Uuid,
    service_id: Uuid,
    failure: &JobFailure,
    now: DateTime<Utc>,
) -> Result<JobState, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| db(&e))?;
    let (_, attempts) = lock_live_lease(&mut tx, job_id, service_id, now).await?;
    let state = if attempts >= MAX_ATTEMPTS {
        let report = unknown_report(failure);
        finish_failed(&mut tx, job_id, &failure.reason, &report, now).await?;
        JobState::Failed
    } else {
        sqlx::query(
            "UPDATE analysis_jobs SET state = 'queued', leased_by = NULL, lease_expires_at = NULL, last_error = $2, updated_at = $3
             WHERE job_id = $1",
        )
        .bind(job_id)
        .bind(&failure.reason)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| db(&e))?;
        JobState::Queued
    };
    tx.commit().await.map_err(|e| db(&e))?;
    Ok(state)
}

pub(super) async fn reject_job(
    pool: &PgPool,
    job_id: Uuid,
    service_id: Uuid,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<SampleRef, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| db(&e))?;
    let (sample, _) = lock_live_lease(&mut tx, job_id, service_id, now).await?;
    finish_failed(&mut tx, job_id, reason, &rejected_report(reason), now).await?;
    sqlx::query(
        "UPDATE analysis_samples SET upload_state = 'deleted' WHERE tenant_id = $1 AND sha256 = $2",
    )
    .bind(sample.tenant)
    .bind(sample.sha256.as_str())
    .execute(&mut *tx)
    .await
    .map_err(|e| db(&e))?;
    tx.commit().await.map_err(|e| db(&e))?;
    Ok(sample)
}

/// Joins a job with its first submission and report, then appends a literal tail.
macro_rules! summary_sql {
    ($tail:literal) => {
        concat!(
            "SELECT j.job_id, j.sha256, j.state, s.source, j.attempts, j.created_at, j.updated_at,
                j.network_profile, j.last_error,
                CASE WHEN r.verdict IS NOT NULL THEN COALESCE(o.verdict, r.verdict) END AS verdict
             FROM analysis_jobs j
             JOIN analysis_submissions s ON s.submission_id = j.submission_id
             LEFT JOIN analysis_reports r ON r.job_id = j.job_id
             LEFT JOIN verdict_overrides o ON o.tenant_id = j.tenant_id AND o.sha256 = j.sha256 ",
            $tail
        )
    };
}

fn summary_from_row(row: &PgRow) -> Result<JobSummary, ApiError> {
    let verdict: Option<String> = row.try_get("verdict").map_err(|e| db(&e))?;
    Ok(JobSummary {
        job_id: row.try_get("job_id").map_err(|e| db(&e))?,
        sha256: sha(&row.try_get::<String, _>("sha256").map_err(|e| db(&e))?)?,
        state: parse(&row.try_get::<String, _>("state").map_err(|e| db(&e))?)?,
        source: parse(&row.try_get::<String, _>("source").map_err(|e| db(&e))?)?,
        verdict: verdict.as_deref().map(parse).transpose()?,
        attempts: to_u32(row.try_get("attempts").map_err(|e| db(&e))?),
        created_at: row.try_get("created_at").map_err(|e| db(&e))?,
        updated_at: row.try_get("updated_at").map_err(|e| db(&e))?,
    })
}

pub(super) async fn list_jobs(
    pool: &PgPool,
    tenant: Uuid,
    limit: u32,
) -> Result<Vec<JobSummary>, ApiError> {
    let rows = sqlx::query(summary_sql!(
        "WHERE j.tenant_id = $1 ORDER BY j.created_at DESC LIMIT $2"
    ))
    .bind(tenant)
    .bind(i64::from(limit))
    .fetch_all(pool)
    .await
    .map_err(|e| db(&e))?;
    rows.iter().map(summary_from_row).collect()
}

pub(super) async fn get_job(
    pool: &PgPool,
    tenant: Uuid,
    job_id: Uuid,
) -> Result<Option<JobDetail>, ApiError> {
    let Some(row) = sqlx::query(summary_sql!("WHERE j.tenant_id = $1 AND j.job_id = $2"))
        .bind(tenant)
        .bind(job_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| db(&e))?
    else {
        return Ok(None);
    };
    let summary = summary_from_row(&row)?;
    let submissions = sqlx::query(
        "SELECT submission_id, device_id, admin_email, source, source_url, path, created_at
         FROM analysis_submissions WHERE sha256 = $1 AND tenant_id = $2 ORDER BY created_at",
    )
    .bind(summary.sha256.as_str())
    .bind(tenant)
    .fetch_all(pool)
    .await
    .map_err(|e| db(&e))?
    .iter()
    .map(|row| {
        Ok(SubmissionInfo {
            submission_id: row.try_get("submission_id").map_err(|e| db(&e))?,
            device_id: row.try_get("device_id").map_err(|e| db(&e))?,
            admin_email: row.try_get("admin_email").map_err(|e| db(&e))?,
            source: parse(&row.try_get::<String, _>("source").map_err(|e| db(&e))?)?,
            source_url: row.try_get("source_url").map_err(|e| db(&e))?,
            path: row.try_get("path").map_err(|e| db(&e))?,
            created_at: row.try_get("created_at").map_err(|e| db(&e))?,
        })
    })
    .collect::<Result<Vec<_>, ApiError>>()?;
    let report =
        sqlx::query("SELECT report_id, report, created_at FROM analysis_reports WHERE job_id = $1")
            .bind(job_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| db(&e))?
            .map(|row| {
                let report: Json<AnalysisReport> = row.try_get("report").map_err(|e| db(&e))?;
                Ok::<_, ApiError>(StoredReport {
                    report_id: row.try_get("report_id").map_err(|e| db(&e))?,
                    created_at: row.try_get("created_at").map_err(|e| db(&e))?,
                    report: report.0,
                })
            })
            .transpose()?;
    Ok(Some(JobDetail {
        summary,
        network_profile: parse(
            &row.try_get::<String, _>("network_profile")
                .map_err(|e| db(&e))?,
        )?,
        last_error: row.try_get("last_error").map_err(|e| db(&e))?,
        verdict_change: None,
        submissions,
        report,
    }))
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use super::*;

    const TENANT: Uuid = crate::tenancy::DEFAULT_TENANT_ID;

    /// Runs the lease and failure sequence of the memory tests on PostgreSQL.
    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(clippy::too_many_lines, reason = "one sequence on one database")]
    async fn postgres_lease_and_failure_sequence() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("ZORVA_TEST_DATABASE_URL");
        let pool = PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();

        let unique = Uuid::new_v4().simple().to_string();
        let sha256 = Sha256Hex::from_str(&format!("{unique}{unique}")).unwrap();
        let req = SubmissionRequest {
            sha256: sha256.clone(),
            size: 10,
            encrypted_sha256: Some(Sha256Hex::from_str(&"e".repeat(64)).unwrap()),
            encrypted_size: Some(100),
            file_type: None,
            source: SubmissionSource::Script,
            source_url: Some("https://example.org/i.sh".into()),
            path: None,
            interpreter: Some("sh".into()),
        };
        let now = Utc::now();
        let admin = Submitter::Admin("admin@example.org".into());
        let BeginOutcome::NeedsUpload { submission_id } =
            begin_submission(&pool, TENANT, &admin, &req, now)
                .await
                .unwrap()
        else {
            panic!("expected an upload request");
        };
        let other = Submitter::Admin("other@example.org".into());
        assert!(matches!(
            begin_submission(&pool, TENANT, &other, &req, now)
                .await
                .unwrap(),
            BeginOutcome::Pending { .. }
        ));
        let job_id = mark_uploaded(&pool, TENANT, submission_id, &admin, None, now)
            .await
            .unwrap();

        let service = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO analysis_services (service_id, name, fingerprint_sha256, age_recipient, created_at)
             VALUES ($1, 'test', $2, 'age1test', $3)",
        )
        .bind(service)
        .bind(Uuid::new_v4().to_string())
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        let failure = JobFailure {
            reason: "vm did not boot".into(),
        };
        for _ in 1..MAX_ATTEMPTS {
            let job = lease_job(&pool, service, now).await.unwrap().unwrap();
            assert_eq!(job.job_id, job_id);
            assert_eq!(job.network_profile, NetworkProfile::Proxied);
            assert_eq!(
                fail_job(&pool, job_id, service, &failure, now)
                    .await
                    .unwrap(),
                JobState::Queued
            );
        }
        lease_job(&pool, service, now).await.unwrap().unwrap();
        assert_eq!(
            fail_job(&pool, job_id, service, &failure, now)
                .await
                .unwrap(),
            JobState::Failed
        );
        assert_eq!(
            latest_verdict(&pool, TENANT, &sha256)
                .await
                .unwrap()
                .unwrap()
                .1,
            Verdict::Unknown
        );
        let detail = get_job(&pool, TENANT, job_id).await.unwrap().unwrap();
        assert_eq!(detail.last_error.as_deref(), Some("vm did not boot"));
        assert!(detail.report.is_some());

        // A rejected sample can be uploaded again.
        let sha256 = Sha256Hex::from_str(&Uuid::new_v4().simple().to_string().repeat(2)).unwrap();
        let req = SubmissionRequest {
            sha256: sha256.clone(),
            ..req
        };
        let mut jobs = Vec::new();
        for _ in 0..2 {
            let BeginOutcome::NeedsUpload { submission_id } =
                begin_submission(&pool, TENANT, &admin, &req, now)
                    .await
                    .unwrap()
            else {
                panic!("expected an upload request");
            };
            let job_id = mark_uploaded(&pool, TENANT, submission_id, &admin, None, now)
                .await
                .unwrap();
            lease_job(&pool, service, now).await.unwrap().unwrap();
            let rejected = reject_job(&pool, job_id, service, "hash mismatch", now)
                .await
                .unwrap();
            assert_eq!(rejected.sha256, sha256);
            // The object is gone, so the old submission cannot start a job.
            assert!(matches!(
                mark_uploaded(&pool, TENANT, submission_id, &admin, None, now).await,
                Err(ApiError::Conflict(_))
            ));
            let detail = get_job(&pool, TENANT, job_id).await.unwrap().unwrap();
            assert_eq!(detail.summary.state, JobState::Failed);
            assert_eq!(
                detail.report.unwrap().report.summary,
                "Sample rejected: hash mismatch"
            );
            jobs.push(job_id);
        }
        assert_ne!(jobs[0], jobs[1]);
    }
}
