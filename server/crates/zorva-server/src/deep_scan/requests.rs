//! Administrator requests for the sample of a submission.

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zorva_core::{AdminSessionInfo, DeviceId, RemoteCommandKind};

use super::store::{self, Approval, ApprovalInfo, RequestState};
use super::submissions::{SubmissionSourceSchema, parse_body};
use crate::commands::{CommandRequest, enqueue_command, sample_commands};
use crate::tenancy::TenantContext;
use crate::{ApiError, AppState, admin_auth, agent_details, rbac};

/// Days that a device has to send the sample.
const REQUEST_DAYS: i64 = 7;
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the state of an approval")]
#[serde(rename_all = "snake_case")]
enum ApprovalSchema {
    Pending,
    Requested,
    Uploaded,
}

#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "describes a submission that needs an administrator"
)]
pub(crate) struct ApprovalInfoSchema {
    #[schema(format = "uuid")]
    submission_id: String,
    #[schema(pattern = "^[0-9a-f]{64}$")]
    sha256: String,
    size: u64,
    #[schema(format = "uuid")]
    device_id: String,
    source: SubmissionSourceSchema,
    path: Option<String>,
    approval: ApprovalSchema,
    requested_by: Option<String>,
    #[schema(format = DateTime)]
    created_at: String,
    request: Option<RequestStateSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the state of a sample request")]
pub(crate) struct RequestStateSchema {
    /// `queued`, `delivered`, `running`, `succeeded`, `failed` or `expired`.
    state: String,
    message: Option<String>,
    #[schema(format = DateTime)]
    expires_at: String,
}

/// Query of the submission list.
#[derive(Debug, Deserialize)]
pub(crate) struct ApprovalsQuery {
    approval: Approval,
    limit: Option<u32>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a sample request")]
pub(crate) struct SampleRequestSchema {
    #[schema(format = "uuid")]
    submission_id: String,
}

/// Request for the sample of a submission.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SampleRequest {
    submission_id: Uuid,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a queued sample request")]
pub(crate) struct SampleRequestedSchema {
    #[schema(format = "uuid")]
    device_id: String,
    #[schema(format = "uuid")]
    command_id: String,
    #[schema(format = DateTime)]
    expires_at: String,
}

/// Queued sample request.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct SampleRequested {
    /// Device that has the file.
    pub device_id: DeviceId,
    /// Command in the queue of the device.
    pub command_id: String,
    /// The device ignores the command after this time.
    pub expires_at: DateTime<Utc>,
}

/// Lists submissions that need, or needed, an administrator (any administrator role).
///
/// # Errors
///
/// Returns [`ApiError`] when the query is invalid or the store fails.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/submissions", security(("admin_session" = [])),
    params(("approval" = String, Query, description = "pending, requested or uploaded"),
           ("limit" = Option<u32>, Query, description = "Number of submissions. Default 50, maximum 200.")),
    responses((status = 200, description = "Submissions, newest first", body = Vec<ApprovalInfoSchema>),
              (status = 400, description = "Invalid approval state or limit"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_submissions(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Query(query): Query<ApprovalsQuery>,
) -> Result<Json<Vec<ApprovalInfo>>, ApiError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let mut found =
        store::list_approvals(&state.store, tenant.tenant_id, query.approval, limit).await?;
    if query.approval == Approval::Requested {
        let devices: Vec<Uuid> = found.iter().map(|item| item.device_id).collect();
        let commands = sample_commands(&state.store, tenant.tenant_id, &devices).await?;
        let now = Utc::now();
        for item in &mut found {
            item.request = commands
                .get(&(item.device_id, item.sha256.as_str().to_owned()))
                .map(|command| RequestState::of(command, now));
        }
    }
    Ok(Json(found))
}

/// Asks a device to send the sample of a submission (Incident Responder, Admin or Owner).
///
/// The device gets a signed command that is valid for 7 days. A second request for the same
/// file does not add a second command.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] for an unknown submission, [`ApiError::Forbidden`] for a
/// submission of another tenant, and [`ApiError::Conflict`] when the submission does not wait for a sample, or the agent of the
/// device cannot send samples.
#[utoipa::path(post, path = "/api/v1/admin/deep-scan/requests", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = SampleRequestSchema,
    responses((status = 201, description = "Command queued", body = SampleRequestedSchema),
              (status = 200, description = "The command was in the queue already", body = SampleRequestedSchema),
              (status = 400, description = "Invalid request body"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role, invalid CSRF token, or a submission of another tenant"),
              (status = 404, description = "Submission not found"),
              (status = 409, description = "The submission does not wait for a sample, or the agent cannot send samples"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn request_sample(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    body: Bytes,
) -> Result<(StatusCode, Json<SampleRequested>), ApiError> {
    let kind = RemoteCommandKind::RequestSample;
    if !rbac::role_allows_command(tenant.role, kind) {
        return Err(ApiError::Forbidden(
            "this role cannot ask a device for a sample".to_owned(),
        ));
    }
    let request: SampleRequest = parse_body(&body)?;
    let (device_id, sha256) =
        store::approval_of(&state.store, tenant.tenant_id, request.submission_id).await?;
    let effective = agent_details::effective_capabilities(&state.store, device_id).await?;
    if !effective.allows(kind.required_capability()) {
        return Err(ApiError::Conflict(
            "the agent on this device cannot send samples, so update the agent first".to_owned(),
        ));
    }
    // This is first, because a device must not get a command that the server did not record.
    store::request_sample(
        &state.store,
        tenant.tenant_id,
        request.submission_id,
        &session.user.email,
    )
    .await?;
    let (command, new) = enqueue_command(
        &state,
        device_id,
        &CommandRequest {
            kind,
            ttl: Duration::days(REQUEST_DAYS),
            wipe_target_device: None,
            sample_sha256: Some(sha256.clone()),
            admin_id: session.user.id.to_string(),
        },
    )
    .await?;
    admin_auth::record_admin_audit_for_tenant(
        &state.store,
        tenant.tenant_id,
        Some(&session.user.email),
        "deep_scan.sample.request",
        "success",
        &format!(
            "sample {sha256} from device {device_id}, command_id={}",
            command.payload.command_id
        ),
    )
    .await;
    let status = if new {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(SampleRequested {
            device_id,
            command_id: command.payload.command_id,
            expires_at: command.payload.expires_at,
        }),
    ))
}
