//! Deep scan policy of one device, and what the console needs before a submission.

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State},
};
use serde::Serialize;
use zorva_core::deep_scan::{
    DEFAULT_MAX_UPLOAD_BYTES, DeepScanError, DeepScanPolicy, Sha256Hex, VerdictResponse,
};
use zorva_core::{AdminSessionInfo, DeviceSpec};

use super::submissions::{VerdictResponseSchema, parse_body};
use super::{MIB, store};
use crate::tenancy::TenantContext;
use crate::{ApiError, AppState};

/// Largest upload that a policy can permit, in MiB.
const MAX_UPLOAD_MIB: u32 = 4096;
/// Longest time that a script can wait for a verdict, in seconds.
const MAX_WAIT_SECS: u32 = 3600;

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the state of deep scan")]
pub(crate) struct DeepScanStateSchema {
    /// Whether the server has an object store for deep scan.
    configured: bool,
    /// Largest encrypted upload in MiB.
    max_upload_mib: u64,
}

/// State of deep scan for the console.
#[derive(Debug, Serialize)]
pub(crate) struct DeepScanState {
    configured: bool,
    max_upload_mib: u64,
}

/// Tells if deep scan is on, and the largest upload (any administrator role).
///
/// # Errors
///
/// Returns [`ApiError::Internal`] when the store fails.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/status", security(("admin_session" = [])),
    responses((status = 200, description = "State of deep scan", body = DeepScanStateSchema),
              (status = 401, description = "Missing administrator session"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn deep_scan_status(
    State(state): State<AppState>,
) -> Result<Json<DeepScanState>, ApiError> {
    let config = state.deep_scan_config().await?;
    Ok(Json(DeepScanState {
        configured: config.is_some(),
        max_upload_mib: config.map_or(DEFAULT_MAX_UPLOAD_BYTES, |config| config.max_upload_bytes)
            / MIB,
    }))
}

/// Returns the verdict of the tenant for a hash (any administrator role).
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] when the tenant has no verdict for the hash.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/verdicts/{sha256}", security(("admin_session" = [])),
    params(("sha256" = String, Path, description = "SHA-256 of the file")),
    responses((status = 200, description = "Verdict in effect", body = VerdictResponseSchema),
              (status = 400, description = "Invalid hash"),
              (status = 401, description = "Missing administrator session"),
              (status = 404, description = "No verdict for this hash"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn verdict_for_admin(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(sha256): Path<String>,
) -> Result<Json<VerdictResponse>, ApiError> {
    let sha256: Sha256Hex = sha256
        .parse()
        .map_err(|error: DeepScanError| ApiError::BadRequest(error.to_string()))?;
    let (report_id, verdict) = store::latest_verdict(&state.store, tenant.tenant_id, &sha256)
        .await?
        .ok_or_else(|| ApiError::NotFound("no verdict for this hash".to_owned()))?;
    Ok(Json(VerdictResponse { verdict, report_id }))
}

/// Refuses values that have no useful effect on a device.
pub(crate) fn validate_policy(policy: Option<&DeepScanPolicy>) -> Result<(), ApiError> {
    let Some(policy) = policy else {
        return Ok(());
    };
    for (name, value, max) in [
        ("max_upload_mib", policy.max_upload_mib, MAX_UPLOAD_MIB),
        (
            "script_verdict_wait_secs",
            policy.script_verdict_wait_secs,
            MAX_WAIT_SECS,
        ),
    ] {
        if !(1..=max).contains(&value) {
            return Err(ApiError::BadRequest(format!(
                "invalid deep scan policy: {name} must be from 1 to {max}"
            )));
        }
    }
    Ok(())
}

/// Replaces the deep scan policy of one device (Admin or Owner).
///
/// The device gets the signed policy at the next sync.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] for an invalid policy and [`ApiError::NotFound`] for an
/// unknown device.
#[utoipa::path(put, path = "/api/v1/devices/{id}/deep-scan-policy", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body(content = Option<crate::api_schema::SyncDeepScanPolicySchema>, description = "Deep scan policy, or null to turn deep scan off"),
    responses((status = 200, description = "Saved device specification", body = crate::api_schema::SyncDeviceSpecSchema),
              (status = 400, description = "Invalid device UUID or policy"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Device not found"),
              (status = 500, description = "Policy or audit storage failed")))]
pub(crate) async fn put_device_policy(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<DeviceSpec>, ApiError> {
    let policy: Option<DeepScanPolicy> = parse_body(&body)?;
    validate_policy(policy.as_ref())?;
    let device_id = crate::parse_device_id(&id)?;
    let detail = format!(
        "deep scan policy of device {device_id}: {}",
        policy.as_ref().map_or_else(
            || "off".to_owned(),
            |policy| format!(
                "upload_quarantined {:?}, upload_unknown_executables {}, max_upload_mib {}",
                policy.upload_quarantined, policy.upload_unknown_executables, policy.max_upload_mib
            )
        )
    );
    crate::telemetry::policy::change_device_spec(
        &state.store,
        device_id,
        session.user.email,
        "deep_scan.policy.update",
        detail,
        |spec| spec.deep_scan = policy,
    )
    .await
    .map(Json)
}
