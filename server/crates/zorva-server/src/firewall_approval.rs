//! One-shot approval for a locally initiated Windows Firewall review.
//! A signed response is never a remote command. Local approval and fresh evidence
//! are mandatory even when the server has signed the review.
use crate::{ApiError, AppState, admin_auth, raw_device};
use axum::{
    Extension, Json,
    extract::{Path, State},
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use zorva_core::{
    AdminSessionInfo, DeviceId, EnrollmentState, assignment_compat, windows_baseline,
    windows_firewall_change::{self as fw, EnableReview, SignedManagedAuthorization},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    review: EnableReview,
    confirmation: String,
}

/// Authorize one local review. Submit the CLI review object and the typed profile and code.
#[utoipa::path(post, path = "/api/v1/devices/{id}/firewall/authorize", security(("admin_session" = [])),
    params(("id" = String, Path, format = "uuid", description = "Device identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body(content = Object, description = "review from the local CLI and confirmation in the form Public abcd1234"),
    responses(
        (status = 200, description = "Signed approval for this device, profile and review until its original expiry", body = Object),
        (status = 400, description = "Invalid device identifier or JSON"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Unknown device"),
        (status = 422, description = "Review is blocked, stale or does not match the confirmation"),
        (status = 500, description = "Signing or audit failure")
    )
)]
pub(crate) async fn authorize(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(id): Path<String>,
    Json(request): Json<Request>,
) -> Result<Json<SignedManagedAuthorization>, ApiError> {
    let device = DeviceId::from_uuid(
        uuid::Uuid::parse_str(&id)
            .map_err(|_| ApiError::BadRequest("Invalid device identifier".into()))?,
    );
    let review = request.review;
    let profile = review.facts.profile;
    let result = if session.user.role.can_mutate() {
        sign(&state, device, &review, &request.confirmation).await
    } else {
        Err(ApiError::Forbidden(
            "An administrator must approve the review.".into(),
        ))
    };
    admin_auth::require_admin_audit(
        &state.store,
        Some(&session.user.email),
        "windows_firewall_authorization",
        if result.is_ok() {
            "approved"
        } else {
            "rejected"
        },
        &format!(
            "device {device}, {} profile, enable requested",
            profile.label()
        ),
    )
    .await?;
    result.map(Json)
}

async fn sign(
    state: &AppState,
    device: DeviceId,
    review: &EnableReview,
    confirmation: &str,
) -> Result<SignedManagedAuthorization, ApiError> {
    let record = raw_device(&state.store, device).await?;
    let facts = assignment_compat::DeviceFacts::new(record.platform, record.status.agent.as_ref());
    let eligible = windows_baseline::default_checks().iter().any(|check| {
        check.check_id.as_str() == windows_baseline::FIREWALL_ENABLED
            && assignment_compat::evaluate(&facts, check).is_ok()
    });
    let key = state.active_signing_key().await;
    let now = Utc::now();
    let invalid = || {
        ApiError::Unprocessable("Start a new review on an eligible enrolled Windows computer and confirm its profile and code.".into())
    };
    let start = review
        .expires_at
        .checked_sub_signed(Duration::seconds(fw::REVIEW_LIFETIME_SECS))
        .ok_or_else(invalid)?;
    if !eligible
        || record.enrollment != EnrollmentState::Enrolled
        || start > now + Duration::seconds(fw::ISSUANCE_SKEW_SECS)
        || now >= review.expires_at
        || !matches!(review.outcome, fw::ReviewOutcome::Ready { .. })
        || *review != fw::review(device, true, review.check_mode, review.facts.clone(), start)
        || confirmation
            != format!(
                "{} {}",
                review.facts.profile.label(),
                fw::confirmation_code(&review.digest)
            )
    {
        return Err(invalid());
    }
    fw::sign_managed_authorization(
        &key,
        fw::ManagedAuthorizationPayload {
            purpose: fw::MANAGED_PURPOSE.into(),
            device_id: device,
            profile: review.facts.profile,
            review_digest: review.digest.clone(),
            issued_at: now,
            expires_at: review
                .expires_at
                .min(now + Duration::seconds(fw::REVIEW_LIFETIME_SECS)),
        },
    )
    .map_err(|_| ApiError::Internal)
}
