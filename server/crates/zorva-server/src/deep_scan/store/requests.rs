//! Submissions that wait for the approval of an administrator.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use uuid::Uuid;
use zorva_core::deep_scan::{Sha256Hex, SubmissionSource};
use zorva_core::{CommandLifecycle, DeviceId, SignedRemoteCommand};

use super::postgres::{db, parse, sha, text, to_u64};
use super::{Record, tenant_of};
use crate::tenancy::cross_tenant_forbidden;
use crate::{ApiError, DeviceStore};

/// State of a submission that needs an administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Approval {
    /// No administrator asked for the sample.
    Pending,
    /// An administrator asked for the sample, and the device did not upload it.
    Requested,
    /// The server has the sample.
    Uploaded,
}

/// A submission without a sample, for administrators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ApprovalInfo {
    /// Submission identifier.
    pub submission_id: Uuid,
    /// SHA-256 of the file.
    pub sha256: Sha256Hex,
    /// Size of the file in bytes.
    pub size: u64,
    /// Device that has the file.
    pub device_id: Uuid,
    /// Reason for the submission.
    pub source: SubmissionSource,
    /// Path of the file on the device.
    pub path: Option<String>,
    /// State of the approval.
    pub approval: Approval,
    /// Administrator that asked for the sample.
    pub requested_by: Option<String>,
    /// Time of the submission.
    pub created_at: DateTime<Utc>,
    /// Last command to the device, for a requested sample.
    pub request: Option<RequestState>,
}

/// State of the command that asks a device for a sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RequestState {
    /// State of the command. A command after its end time is `expired`.
    pub state: CommandLifecycle,
    /// Answer of the device.
    pub message: Option<String>,
    /// The device ignores the command after this time.
    pub expires_at: DateTime<Utc>,
}

impl RequestState {
    pub(crate) fn of(command: &SignedRemoteCommand, now: DateTime<Utc>) -> Self {
        let ended = matches!(
            command.lifecycle,
            CommandLifecycle::Succeeded | CommandLifecycle::Failed
        );
        Self {
            state: if !ended && command.payload.expires_at <= now {
                CommandLifecycle::Expired
            } else {
                command.lifecycle
            },
            message: command.result_message.clone(),
            expires_at: command.payload.expires_at,
        }
    }
}

fn not_found(submission_id: Uuid) -> ApiError {
    ApiError::NotFound(format!("submission {submission_id} not found"))
}

fn from_row(row: &PgRow) -> Result<ApprovalInfo, ApiError> {
    Ok(ApprovalInfo {
        submission_id: row.try_get("submission_id").map_err(|e| db(&e))?,
        sha256: sha(&row.try_get::<String, _>("sha256").map_err(|e| db(&e))?)?,
        size: to_u64(row.try_get("size").map_err(|e| db(&e))?),
        device_id: row.try_get("device_id").map_err(|e| db(&e))?,
        source: parse(&row.try_get::<String, _>("source").map_err(|e| db(&e))?)?,
        path: row.try_get("path").map_err(|e| db(&e))?,
        approval: parse(&row.try_get::<String, _>("approval").map_err(|e| db(&e))?)?,
        requested_by: row.try_get("requested_by").map_err(|e| db(&e))?,
        created_at: row.try_get("created_at").map_err(|e| db(&e))?,
        request: None,
    })
}

/// Lists submissions with the given approval state, newest first.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
pub(crate) async fn list_approvals(
    store: &DeviceStore,
    tenant: Uuid,
    approval: Approval,
    limit: u32,
) -> Result<Vec<ApprovalInfo>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => sqlx::query(
            "SELECT s.submission_id, s.sha256, p.size, s.device_id, s.source, s.path, s.approval,
                    s.requested_by, s.created_at
             FROM analysis_submissions s
             JOIN analysis_samples p ON p.tenant_id = s.tenant_id AND p.sha256 = s.sha256
             WHERE s.tenant_id = $1 AND s.approval = $2 AND s.device_id IS NOT NULL
             ORDER BY s.created_at DESC LIMIT $3",
        )
        .bind(tenant)
        .bind(text(&approval)?)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await
        .map_err(|e| db(&e))?
        .iter()
        .map(from_row)
        .collect(),
        DeviceStore::Memory(mem) => Ok(mem
            .read()
            .await
            .deep_scan
            .list_approvals(tenant, approval, limit)),
    }
}

/// Returns the device and the hash of a submission that waits for its sample.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] for an unknown submission, [`ApiError::Forbidden`] for a
/// submission of another tenant, and [`ApiError::Conflict`] when the server does not need the
/// sample.
pub(crate) async fn approval_of(
    store: &DeviceStore,
    tenant: Uuid,
    submission_id: Uuid,
) -> Result<(DeviceId, Sha256Hex), ApiError> {
    let found: Option<(Option<Uuid>, String, Option<Approval>)> = match store {
        DeviceStore::Postgres(pool) => sqlx::query(
            "SELECT device_id, sha256, approval FROM analysis_submissions
             WHERE submission_id = $1 AND tenant_id = $2",
        )
        .bind(submission_id)
        .bind(tenant)
        .fetch_optional(pool)
        .await
        .map_err(|e| db(&e))?
        .map(|row| {
            let approval: Option<String> = row.try_get("approval").map_err(|e| db(&e))?;
            Ok::<_, ApiError>((
                row.try_get("device_id").map_err(|e| db(&e))?,
                row.try_get("sha256").map_err(|e| db(&e))?,
                approval.as_deref().map(parse).transpose()?,
            ))
        })
        .transpose()?,
        DeviceStore::Memory(mem) => mem
            .read()
            .await
            .deep_scan
            .approval_of(tenant, submission_id),
    };
    match found {
        None => match tenant_of(store, Record::Submission(submission_id)).await? {
            Some(_) => Err(cross_tenant_forbidden()),
            None => Err(not_found(submission_id)),
        },
        Some((Some(device), sha256, Some(Approval::Pending | Approval::Requested))) => {
            Ok((DeviceId::from_uuid(device), sha(&sha256)?))
        }
        Some(_) => Err(ApiError::Conflict(
            "the submission does not wait for a sample".to_owned(),
        )),
    }
}

/// Records that an administrator asked for the sample of a submission. Returns the device
/// that has the file.
///
/// # Errors
///
/// Returns the errors of [`approval_of`].
pub(crate) async fn request_sample(
    store: &DeviceStore,
    tenant: Uuid,
    submission_id: Uuid,
    admin: &str,
) -> Result<DeviceId, ApiError> {
    let (device, _) = approval_of(store, tenant, submission_id).await?;
    match store {
        DeviceStore::Postgres(pool) => {
            // An upload can finish after the check, and then it stays `uploaded`.
            sqlx::query(
                "UPDATE analysis_submissions SET approval = 'requested', requested_by = $3
                 WHERE submission_id = $1 AND tenant_id = $2 AND approval IN ('pending', 'requested')",
            )
            .bind(submission_id)
            .bind(tenant)
            .bind(admin)
            .execute(pool)
            .await
            .map_err(|e| db(&e))?;
        }
        DeviceStore::Memory(mem) => {
            mem.write()
                .await
                .deep_scan
                .set_requested(tenant, submission_id, admin);
        }
    }
    Ok(device)
}
