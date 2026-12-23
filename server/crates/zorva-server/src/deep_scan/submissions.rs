//! Routes that accept deep scan submissions and issue presigned upload URLs.
//!
//! Devices call the `/api/v1/deep-scan/...` routes with their client
//! certificate. Administrators call the `/api/v1/admin/deep-scan/...` routes
//! with a session. The server never receives the sample: it only signs an
//! upload URL for the encrypted object.

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, de::DeserializeOwned};
use uuid::Uuid;
use zorva_core::deep_scan::{
    DeepScanError, DeviceSubmission, DeviceUploaded, ListKind, ListSource, PRESIGN_TTL_SECS,
    Sha256Hex, SubmissionRequest, SubmissionResponse, SubmissionSource, UploadedResponse, Verdict,
    VerdictResponse,
};
use zorva_core::{AdminSessionInfo, DeviceId};

use super::lookup::lookup;
use super::presign::{presign_put, sha256_hex_to_b64};
use super::store::{self, BeginOutcome, SampleRef, Submitter};
use crate::tenancy::TenantContext;
use crate::{ApiError, AppState, admin_auth, require_device_tls_identity, tenancy, tls};

/// Largest accepted request body of a deep scan route.
pub(crate) const BODY_LIMIT_BYTES: usize = 64 * 1024;

/// Identifier in the answer when a public source gave the verdict, not a report.
const NO_REPORT: Uuid = Uuid::nil();
const NOT_CONFIGURED: &str = "deep scan is not configured on this server";

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the submission source")]
#[serde(rename_all = "snake_case")]
pub(crate) enum SubmissionSourceSchema {
    Quarantine,
    UnknownExecutable,
    Script,
    Manual,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a deep scan verdict")]
#[serde(rename_all = "snake_case")]
pub(crate) enum VerdictSchema {
    Clean,
    Suspicious,
    Malicious,
    Unknown,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a deep scan submission")]
struct SubmissionRequestSchema {
    /// SHA-256 of the plaintext sample, 64 lowercase hexadecimal characters.
    #[schema(pattern = "^[0-9a-f]{64}$")]
    sha256: String,
    /// Plaintext size in bytes.
    size: u64,
    /// SHA-256 of the encrypted object, 64 lowercase hexadecimal characters.
    #[schema(pattern = "^[0-9a-f]{64}$")]
    /// Necessary to get an upload URL. Present only together with `encrypted_size`.
    encrypted_sha256: Option<String>,
    /// Encrypted object size in bytes.
    encrypted_size: Option<u64>,
    file_type: Option<String>,
    source: SubmissionSourceSchema,
    /// HTTPS source of a script. Only for the source `script`.
    source_url: Option<String>,
    path: Option<String>,
    interpreter: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a device deep scan submission")]
struct DeviceSubmissionSchema {
    #[schema(format = "uuid")]
    device_id: String,
    #[serde(flatten)]
    request: SubmissionRequestSchema,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a device upload confirmation")]
struct DeviceUploadedSchema {
    #[schema(format = "uuid")]
    device_id: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a presigned object store request")]
pub(crate) struct PresignedRequestSchema {
    method: String,
    url: String,
    /// Headers the client must send unchanged.
    headers: std::collections::BTreeMap<String, String>,
    #[schema(format = DateTime)]
    expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the submission response")]
#[serde(tag = "status", rename_all = "snake_case")]
enum SubmissionResponseSchema {
    Known {
        #[schema(format = "uuid")]
        submission_id: String,
        verdict: VerdictSchema,
        #[schema(format = "uuid")]
        report_id: String,
    },
    Upload {
        #[schema(format = "uuid")]
        submission_id: String,
        upload: PresignedRequestSchema,
    },
    Pending {
        #[schema(format = "uuid")]
        submission_id: String,
    },
    PendingAdmin {
        #[schema(format = "uuid")]
        submission_id: String,
    },
    Rejected {
        reason: String,
    },
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the upload confirmation response")]
struct UploadedResponseSchema {
    #[schema(format = "uuid")]
    job_id: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the verdict response")]
pub(crate) struct VerdictResponseSchema {
    verdict: VerdictSchema,
    #[schema(format = "uuid")]
    report_id: String,
    downloads: Vec<ScriptDownloadSchema>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a file that a script downloaded")]
pub(crate) struct ScriptDownloadSchema {
    url: String,
    #[schema(pattern = "^[0-9a-f]{64}$")]
    sha256: String,
}

/// Query of the device verdict route.
#[derive(Debug, Deserialize)]
pub(crate) struct VerdictQuery {
    device_id: DeviceId,
}

/// Object key of the encrypted sample.
pub(crate) fn sample_key(sample: &SampleRef) -> String {
    format!("samples/{}/{}.age", sample.tenant, sample.sha256)
}

/// Parses a JSON body and reports every failure as `400`, not `422`.
pub(super) fn parse_body<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|error| ApiError::BadRequest(format!("invalid request body: {error}")))
}

pub(super) fn parse_id(value: &str, what: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(value).map_err(|_| ApiError::BadRequest(format!("invalid {what}")))
}

fn rejected(reason: &str) -> SubmissionResponse {
    SubmissionResponse::Rejected {
        reason: reason.to_owned(),
    }
}

/// Returns the tenant of an enrolled device.
pub(super) async fn device_tenant(state: &AppState, device: DeviceId) -> Result<Uuid, ApiError> {
    tenancy::resolve_device_tenant(&state.store, device)
        .await?
        .ok_or_else(|| ApiError::Forbidden("the device is not enrolled".to_owned()))
}

async fn submit(
    state: &AppState,
    tenant: Uuid,
    submitter: &Submitter,
    request: &SubmissionRequest,
) -> Result<SubmissionResponse, ApiError> {
    let Some(config) = state.deep_scan_config().await? else {
        return match submitter {
            Submitter::Admin(_) => Ok(rejected(NOT_CONFIGURED)),
            // An agent keeps the file in its queue and sends it after the setup.
            Submitter::Device(_) => Err(ApiError::Unavailable(NOT_CONFIGURED.to_owned())),
        };
    };
    match request.validate(config.max_upload_bytes) {
        Ok(()) => {}
        Err(error @ DeepScanError::TooLarge { .. }) => return Ok(rejected(&error.to_string())),
        Err(error) => return Err(ApiError::BadRequest(error.to_string())),
    }
    if request.encrypted_object().is_none() && matches!(submitter, Submitter::Admin(_)) {
        return Err(ApiError::BadRequest(
            "encrypted_sha256 and encrypted_size are necessary".to_owned(),
        ));
    }
    let now = Utc::now();
    if let Submitter::Device(device) = submitter
        && let Some(verdict) = public_verdict(state, tenant, *device, request, now).await?
        // Without an upload, the file stays in the list for the administrator.
        && request.encrypted_object().is_some()
    {
        return Ok(SubmissionResponse::Known {
            submission_id: Uuid::new_v4(),
            verdict,
            report_id: NO_REPORT,
        });
    }
    let outcome = store::begin_submission(&state.store, tenant, submitter, request, now).await?;
    Ok(match outcome {
        BeginOutcome::Known {
            submission_id,
            verdict,
            report_id,
        } => SubmissionResponse::Known {
            submission_id,
            verdict,
            report_id,
        },
        BeginOutcome::NeedsUpload { submission_id } => {
            let (encrypted_sha256, encrypted_size) =
                request.encrypted_object().ok_or(ApiError::Internal)?;
            let sample = SampleRef {
                tenant,
                sha256: request.sha256.clone(),
            };
            SubmissionResponse::Upload {
                submission_id,
                upload: presign_put(
                    &config.target,
                    &sample_key(&sample),
                    encrypted_size,
                    &sha256_hex_to_b64(encrypted_sha256),
                    now,
                    PRESIGN_TTL_SECS,
                ),
            }
        }
        BeginOutcome::Pending { submission_id } => SubmissionResponse::Pending { submission_id },
        BeginOutcome::PendingAdmin { submission_id } => {
            SubmissionResponse::PendingAdmin { submission_id }
        }
    })
}

fn verdict_from(kind: ListKind) -> Verdict {
    match kind {
        ListKind::Allow => Verdict::Clean,
        ListKind::Deny => Verdict::Malicious,
    }
}

/// Returns what a public source knows about a file, if that is sufficient without an analysis.
///
/// A result of the tenant, and an entry or a request of an administrator, come first. An `allow`
/// of a public source says only that a file is common. It does not remove the result of a local
/// scan, and it is not sufficient to start a script.
async fn public_verdict(
    state: &AppState,
    tenant: Uuid,
    device: DeviceId,
    request: &SubmissionRequest,
    now: DateTime<Utc>,
) -> Result<Option<Verdict>, ApiError> {
    let sha256 = &request.sha256;
    if store::latest_verdict(&state.store, tenant, sha256)
        .await?
        .is_some()
        || store::is_requested(&state.store, tenant, sha256).await?
        || store::entry_kind(&state.store, tenant, sha256, ListSource::Admin, now)
            .await?
            .is_some()
    {
        return Ok(None);
    }
    let allow_permitted = !matches!(
        request.source,
        SubmissionSource::Quarantine | SubmissionSource::Script
    );
    let stored = store::entry_kind(&state.store, tenant, sha256, ListSource::Lookup, now).await?;
    if let Some(kind) = stored.filter(|kind| allow_permitted || *kind == ListKind::Deny) {
        return Ok(Some(verdict_from(kind)));
    }
    let config = state.lookup_config().await?;
    if !config.is_on() {
        return Ok(None);
    }
    if !state.lookup_limits.take(device, now) {
        tracing::warn!(%tenant, %device, "too many hashes from one device, so the server asks no public source");
        return Ok(None);
    }
    let addresses = &state.lookup_addresses;
    let Some(hit) = lookup(addresses, &config, sha256, allow_permitted).await else {
        return Ok(None);
    };
    match store::add_lookup_entry(&state.store, tenant, sha256, &hit, now).await {
        Ok(true) => Ok(Some(verdict_from(hit.kind))),
        // The result of an analysis came during the question.
        Ok(false) => Ok(None),
        // Without an entry, `run-script` finds no verdict. The analysis gives one.
        Err(ApiError::Conflict(reason)) => {
            tracing::warn!(%tenant, %sha256, reason, "cannot store the answer of a public source");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Accepts a deep scan submission from an enrolled device.
///
/// # Errors
///
/// Returns [`ApiError`] when the device identity is not accepted, the body is invalid,
/// or the store fails.
#[utoipa::path(post, path = "/api/v1/deep-scan/submissions", security(("device_certificate" = [])),
    request_body = DeviceSubmissionSchema,
    responses((status = 200, description = "Upload URL, known verdict, pending state or rejection reason", body = SubmissionResponseSchema),
              (status = 400, description = "Invalid request body"),
              (status = 401, description = "Device identity not accepted"),
              (status = 403, description = "Certificate belongs to another device or is revoked"),
              (status = 413, description = "Request body is larger than 64 KiB"),
              (status = 500, description = "Store failure"),
              (status = 503, description = "Deep scan is not configured on this server, so try again later")))]
pub(crate) async fn submit_from_device(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    body: Bytes,
) -> Result<Json<SubmissionResponse>, ApiError> {
    let mut submission: DeviceSubmission = parse_body(&body)?;
    require_device_tls_identity(&state.store, submission.device_id, peer).await?;
    // The verdict is for all users of the organization. One user must not select a program
    // that does nothing with the script.
    submission.request.interpreter = None;
    let tenant = device_tenant(&state, submission.device_id).await?;
    let submitter = Submitter::Device(submission.device_id);
    Ok(Json(
        submit(&state, tenant, &submitter, &submission.request).await?,
    ))
}

/// Confirms that a device uploaded the encrypted sample, and queues the analysis.
///
/// # Errors
///
/// Returns [`ApiError`] when the device identity is not accepted, the submission is
/// unknown or belongs to another device, or the store fails.
#[utoipa::path(post, path = "/api/v1/deep-scan/submissions/{id}/uploaded", security(("device_certificate" = [])),
    params(("id" = String, Path, description = "Submission UUID")),
    request_body = DeviceUploadedSchema,
    responses((status = 200, description = "Analysis job queued", body = UploadedResponseSchema),
              (status = 400, description = "Invalid submission UUID or request body"),
              (status = 401, description = "Device identity not accepted"),
              (status = 403, description = "The submission belongs to another device"),
              (status = 404, description = "Submission not found"),
              (status = 413, description = "Request body is larger than 64 KiB"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn uploaded_from_device(
    State(state): State<AppState>,
    Path(id): Path<String>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    body: Bytes,
) -> Result<Json<UploadedResponse>, ApiError> {
    let submission_id = parse_id(&id, "submission id")?;
    let uploaded: DeviceUploaded = parse_body(&body)?;
    require_device_tls_identity(&state.store, uploaded.device_id, peer).await?;
    let job_id = store::mark_uploaded(
        &state.store,
        device_tenant(&state, uploaded.device_id).await?,
        submission_id,
        &Submitter::Device(uploaded.device_id),
        None,
        Utc::now(),
    )
    .await?;
    Ok(Json(UploadedResponse { job_id }))
}

/// Returns the stored verdict for a sample hash.
///
/// # Errors
///
/// Returns [`ApiError`] when the device identity is not accepted, the hash is invalid,
/// no verdict exists, or the store fails.
#[utoipa::path(get, path = "/api/v1/deep-scan/verdicts/{sha256}", security(("device_certificate" = [])),
    params(("sha256" = String, Path, description = "SHA-256 of the plaintext sample"),
           ("device_id" = String, Query, description = "Requesting device UUID")),
    responses((status = 200, description = "Latest verdict", body = VerdictResponseSchema),
              (status = 400, description = "Invalid hash or device UUID"),
              (status = 401, description = "Device identity not accepted"),
              (status = 403, description = "Certificate belongs to another device or is revoked"),
              (status = 404, description = "No verdict for this hash"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn verdict_for_device(
    State(state): State<AppState>,
    Path(sha256): Path<String>,
    Query(query): Query<VerdictQuery>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
) -> Result<Json<VerdictResponse>, ApiError> {
    let sha256: Sha256Hex = sha256
        .parse()
        .map_err(|error: DeepScanError| ApiError::BadRequest(error.to_string()))?;
    require_device_tls_identity(&state.store, query.device_id, peer).await?;
    let tenant = device_tenant(&state, query.device_id).await?;
    if let Some(answer) = verdict_of(&state, tenant, &sha256).await? {
        return Ok(Json(answer));
    }
    // A clean verdict would start a script. That a public source knows it is not sufficient.
    let now = Utc::now();
    let entry = |source| store::entry_kind(&state.store, tenant, &sha256, source, now);
    let known = entry(ListSource::Lookup).await? == Some(ListKind::Deny);
    // An entry of an administrator comes first.
    if !known || entry(ListSource::Admin).await?.is_some() {
        return Err(no_verdict());
    }
    Ok(Json(VerdictResponse {
        verdict: Verdict::Malicious,
        report_id: NO_REPORT,
        downloads: Vec::new(),
    }))
}

pub(super) fn no_verdict() -> ApiError {
    ApiError::NotFound("no verdict for this hash".to_owned())
}

/// Returns the verdict from the analyses of a tenant for a hash, with the downloads of a script.
pub(super) async fn verdict_of(
    state: &AppState,
    tenant: Uuid,
    sha256: &Sha256Hex,
) -> Result<Option<VerdictResponse>, ApiError> {
    let Some((report_id, verdict)) = store::latest_verdict(&state.store, tenant, sha256).await?
    else {
        return Ok(None);
    };
    Ok(Some(VerdictResponse {
        verdict,
        report_id,
        downloads: store::script_downloads(&state.store, tenant, sha256).await?,
    }))
}

/// Accepts a deep scan submission from an administrator (Admin or Owner).
///
/// # Errors
///
/// Returns [`ApiError`] when the body is invalid or the store fails.
#[utoipa::path(post, path = "/api/v1/admin/deep-scan/submissions", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = SubmissionRequestSchema,
    responses((status = 200, description = "Upload URL, known verdict, pending state or rejection reason", body = SubmissionResponseSchema),
              (status = 400, description = "Invalid request body"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 413, description = "Request body is larger than 64 KiB"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn submit_from_admin(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    body: Bytes,
) -> Result<Json<SubmissionResponse>, ApiError> {
    let request: SubmissionRequest = parse_body(&body)?;
    let submitter = Submitter::Admin(session.user.email.clone());
    let response = submit(&state, tenant.tenant_id, &submitter, &request).await?;
    if !matches!(response, SubmissionResponse::Rejected { .. }) {
        admin_auth::record_admin_audit_for_tenant(
            &state.store,
            tenant.tenant_id,
            Some(&session.user.email),
            "deep_scan.submission.create",
            "success",
            &format!(
                "sample {} ({} bytes, source {:?})",
                request.sha256, request.size, request.source
            ),
        )
        .await;
    }
    Ok(Json(response))
}

/// Confirms that an administrator uploaded the encrypted sample, and queues the analysis.
///
/// # Errors
///
/// Returns [`ApiError`] when the submission is unknown or belongs to another administrator,
/// or the store fails.
#[utoipa::path(post, path = "/api/v1/admin/deep-scan/submissions/{id}/uploaded", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Submission UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 200, description = "Analysis job queued", body = UploadedResponseSchema),
              (status = 400, description = "Invalid submission UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role, invalid CSRF token, or the submission belongs to another administrator"),
              (status = 404, description = "Submission not found"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn uploaded_from_admin(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    Path(id): Path<String>,
) -> Result<Json<UploadedResponse>, ApiError> {
    let submission_id = parse_id(&id, "submission id")?;
    let job_id = store::mark_uploaded(
        &state.store,
        tenant.tenant_id,
        submission_id,
        &Submitter::Admin(session.user.email.clone()),
        None,
        Utc::now(),
    )
    .await?;
    Ok(Json(UploadedResponse { job_id }))
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::response::Response;
    use tower::ServiceExt as _;
    use utoipa::OpenApi as _;
    use zorva_core::AdminRole;
    use zorva_core::deep_scan::{NetworkProfile, ScriptDownload};

    use super::*;
    use crate::deep_scan::config::DeepScanConfig;
    use crate::deep_scan::presign::{Addressing, S3Target};
    use crate::tenancy::DEFAULT_TENANT_ID as DEFAULT_TENANT;
    use crate::tests::{create_test_admin_session, enroll_test_peer, post_json_with_peer};
    use crate::{ApiDoc, build_router};

    pub(crate) fn config() -> DeepScanConfig {
        DeepScanConfig {
            target: S3Target {
                endpoint: "http://127.0.0.1:39000".into(),
                region: "auto".into(),
                bucket: "deep-scan".into(),
                addressing: Addressing::Path,
                access_key_id: "ACCESS".into(),
                secret_access_key: "SECRET".into(),
            },
            max_upload_bytes: 1024 * 1024,
        }
    }

    fn submission(source: SubmissionSource) -> SubmissionRequest {
        SubmissionRequest {
            sha256: "a".repeat(64).parse().unwrap(),
            size: 1000,
            encrypted_sha256: Some("b".repeat(64).parse().unwrap()),
            encrypted_size: Some(1200),
            file_type: None,
            source,
            source_url: (source == SubmissionSource::Script)
                .then(|| "https://example.org/install.sh".to_owned()),
            path: Some("/tmp/x".into()),
            interpreter: (source == SubmissionSource::Script).then(|| "sh".to_owned()),
        }
    }

    async fn body_json<T: DeserializeOwned>(response: Response) -> T {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!("{error}: {}", String::from_utf8_lossy(&bytes));
        })
    }

    async fn admin_post<T: serde::Serialize>(
        app: &axum::Router,
        uri: &str,
        auth: &(String, String),
        body: Option<&T>,
    ) -> Response {
        let builder = Request::post(uri)
            .header(header::COOKIE, &auth.0)
            .header("x-csrf-token", &auth.1)
            .header(header::CONTENT_TYPE, "application/json");
        let body = body.map_or_else(Body::empty, |body| {
            Body::from(serde_json::to_vec(body).unwrap())
        });
        app.clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn device_submission_returns_presigned_put_with_signed_length_and_checksum() {
        let state = AppState::default().with_deep_scan(config());
        let app = build_router(state, &[]);
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "deep-scan-host").await;
        let request = submission(SubmissionSource::Quarantine);
        let response = post_json_with_peer(
            &app,
            "/api/v1/deep-scan/submissions",
            &DeviceSubmission {
                device_id: device,
                request: request.clone(),
            },
            Some(peer),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let SubmissionResponse::Upload { upload, .. } = body_json(response).await else {
            panic!("expected an upload response");
        };
        assert_eq!(upload.method, "PUT");
        assert_eq!(upload.headers["content-length"], "1200");
        assert_eq!(
            upload.headers["x-amz-checksum-sha256"],
            sha256_hex_to_b64(request.encrypted_sha256.as_ref().unwrap())
        );
        assert!(upload.url.starts_with(&format!(
            "http://127.0.0.1:39000/deep-scan/samples/00000000-0000-0000-0000-000000000001/{}.age?",
            request.sha256
        )));
        assert!(upload.url.contains(
            "X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost%3Bx-amz-checksum-sha256"
        ));
    }

    /// The verdict is for all users of the organization. With a harmless interpreter, one user
    /// could make a `clean` verdict for a bad script.
    #[tokio::test]
    async fn a_device_cannot_select_the_interpreter() {
        let state = AppState::default().with_deep_scan(config());
        let app = build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "deep-scan-host").await;
        let mut request = submission(SubmissionSource::Script);
        request.interpreter = Some("true".to_owned());
        let response = post_json_with_peer(
            &app,
            "/api/v1/deep-scan/submissions",
            &DeviceSubmission {
                device_id: device,
                request,
            },
            Some(peer.clone()),
        )
        .await;
        let SubmissionResponse::Upload { submission_id, .. } = body_json(response).await else {
            panic!("expected an upload response");
        };
        let response = post_json_with_peer(
            &app,
            &format!("/api/v1/deep-scan/submissions/{submission_id}/uploaded"),
            &DeviceUploaded { device_id: device },
            Some(peer),
        )
        .await;
        let uploaded: UploadedResponse = body_json(response).await;
        let job = store::lease_job(&state.store, Uuid::new_v4(), Utc::now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.job_id, uploaded.job_id);
        assert_eq!(job.interpreter, None);
    }

    #[tokio::test]
    async fn submission_without_client_certificate_is_401() {
        let app = build_router(AppState::default().with_deep_scan(config()), &[]);
        let response = post_json_with_peer(
            &app,
            "/api/v1/deep-scan/submissions",
            &DeviceSubmission {
                device_id: DeviceId::new(),
                request: submission(SubmissionSource::Quarantine),
            },
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn certificate_of_another_device_is_403() {
        let app = build_router(AppState::default().with_deep_scan(config()), &[]);
        let peer = enroll_test_peer(&app, DeviceId::new(), "deep-scan-a").await;
        let response = post_json_with_peer(
            &app,
            "/api/v1/deep-scan/submissions",
            &DeviceSubmission {
                device_id: DeviceId::new(),
                request: submission(SubmissionSource::Quarantine),
            },
            Some(peer),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn viewer_cannot_submit() {
        let state = AppState::default().with_deep_scan(config());
        let auth = create_test_admin_session(&state, AdminRole::Viewer).await;
        let app = build_router(state, &[]);
        let response = admin_post(
            &app,
            "/api/v1/admin/deep-scan/submissions",
            &auth,
            Some(&submission(SubmissionSource::Manual)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn invalid_sha256_in_body_is_400_not_500() {
        let state = AppState::default().with_deep_scan(config());
        let auth = create_test_admin_session(&state, AdminRole::Admin).await;
        let app = build_router(state, &[]);
        let mut body = serde_json::to_value(submission(SubmissionSource::Manual)).unwrap();
        body["sha256"] = serde_json::json!("NOT-A-HASH");
        let response = admin_post(
            &app,
            "/api/v1/admin/deep-scan/submissions",
            &auth,
            Some(&body),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn invalid_sha256_in_verdict_path_is_400() {
        let app = build_router(AppState::default().with_deep_scan(config()), &[]);
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "deep-scan-verdict").await;
        let mut request = Request::get(format!(
            "/api/v1/deep-scan/verdicts/not-a-hash?device_id={device}"
        ))
        .body(Body::empty())
        .unwrap();
        request.extensions_mut().insert(peer);
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn uploaded_creates_one_queued_job_with_simulated_profile() {
        let state = AppState::default().with_deep_scan(config());
        let auth = create_test_admin_session(&state, AdminRole::Admin).await;
        let app = build_router(state.clone(), &[]);
        let response = admin_post(
            &app,
            "/api/v1/admin/deep-scan/submissions",
            &auth,
            Some(&submission(SubmissionSource::Manual)),
        )
        .await;
        let SubmissionResponse::Upload { submission_id, .. } = body_json(response).await else {
            panic!("expected an upload response");
        };
        let uri = format!("/api/v1/admin/deep-scan/submissions/{submission_id}/uploaded");
        let first: UploadedResponse =
            body_json(admin_post::<()>(&app, &uri, &auth, None).await).await;
        let second: UploadedResponse =
            body_json(admin_post::<()>(&app, &uri, &auth, None).await).await;
        assert_eq!(
            first, second,
            "a second confirmation must not queue a second job"
        );
        let jobs = store::list_jobs(&state.store, DEFAULT_TENANT, 10)
            .await
            .unwrap();
        assert_eq!(jobs.len(), 1);
        let detail = store::get_job(&state.store, DEFAULT_TENANT, first.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(detail.network_profile, NetworkProfile::Simulated);
    }

    #[tokio::test]
    async fn script_submission_job_gets_proxied_profile() {
        let state = AppState::default().with_deep_scan(config());
        let auth = create_test_admin_session(&state, AdminRole::Owner).await;
        let app = build_router(state.clone(), &[]);
        let response = admin_post(
            &app,
            "/api/v1/admin/deep-scan/submissions",
            &auth,
            Some(&submission(SubmissionSource::Script)),
        )
        .await;
        let SubmissionResponse::Upload { submission_id, .. } = body_json(response).await else {
            panic!("expected an upload response");
        };
        let uri = format!("/api/v1/admin/deep-scan/submissions/{submission_id}/uploaded");
        let uploaded: UploadedResponse =
            body_json(admin_post::<()>(&app, &uri, &auth, None).await).await;
        let detail = store::get_job(&state.store, DEFAULT_TENANT, uploaded.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(detail.network_profile, NetworkProfile::Proxied);
    }

    #[tokio::test]
    async fn another_administrator_cannot_confirm_the_upload() {
        let state = AppState::default().with_deep_scan(config());
        let first = create_test_admin_session(&state, AdminRole::Admin).await;
        let second = create_test_admin_session(&state, AdminRole::Admin).await;
        let app = build_router(state, &[]);
        let response = admin_post(
            &app,
            "/api/v1/admin/deep-scan/submissions",
            &first,
            Some(&submission(SubmissionSource::Manual)),
        )
        .await;
        let SubmissionResponse::Upload { submission_id, .. } = body_json(response).await else {
            panic!("expected an upload response");
        };
        let uri = format!("/api/v1/admin/deep-scan/submissions/{submission_id}/uploaded");
        let response = admin_post::<()>(&app, &uri, &second, None).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn submission_when_deep_scan_off_is_rejected_with_reason() {
        let state = AppState::default();
        let auth = create_test_admin_session(&state, AdminRole::Admin).await;
        let app = build_router(state, &[]);
        let response = admin_post(
            &app,
            "/api/v1/admin/deep-scan/submissions",
            &auth,
            Some(&submission(SubmissionSource::Manual)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            body_json::<SubmissionResponse>(response).await,
            SubmissionResponse::Rejected {
                reason: NOT_CONFIGURED.to_owned()
            }
        );
    }

    /// An agent does not try again after `rejected`, but the setup can be complete later.
    #[tokio::test]
    async fn device_submission_when_deep_scan_off_is_503() {
        let app = build_router(AppState::default(), &[]);
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "deep-scan-host").await;
        let response = post_json_with_peer(
            &app,
            "/api/v1/deep-scan/submissions",
            &DeviceSubmission {
                device_id: device,
                request: submission(SubmissionSource::Quarantine),
            },
            Some(peer),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_submission_without_encrypted_object_gets_no_upload_url() {
        let state = AppState::default().with_deep_scan(config());
        let auth = create_test_admin_session(&state, AdminRole::Admin).await;
        let app = build_router(state, &[]);
        let mut request = submission(SubmissionSource::Manual);
        request.encrypted_sha256 = None;
        request.encrypted_size = None;
        let response = admin_post(
            &app,
            "/api/v1/admin/deep-scan/submissions",
            &auth,
            Some(&request),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn sample_larger_than_the_limit_is_rejected_with_reason() {
        let state = AppState::default().with_deep_scan(config());
        let auth = create_test_admin_session(&state, AdminRole::Admin).await;
        let app = build_router(state, &[]);
        let mut request = submission(SubmissionSource::Manual);
        request.encrypted_size = Some(2 * 1024 * 1024);
        let response = admin_post(
            &app,
            "/api/v1/admin/deep-scan/submissions",
            &auth,
            Some(&request),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(matches!(
            body_json::<SubmissionResponse>(response).await,
            SubmissionResponse::Rejected { reason } if reason.contains("exceeds maximum")
        ));
    }

    #[tokio::test]
    async fn request_body_over_64_kib_is_413() {
        let state = AppState::default().with_deep_scan(config());
        let auth = create_test_admin_session(&state, AdminRole::Admin).await;
        let app = build_router(state, &[]);
        let mut request = submission(SubmissionSource::Manual);
        request.path = Some("p".repeat(BODY_LIMIT_BYTES));
        let response = admin_post(
            &app,
            "/api/v1/admin/deep-scan/submissions",
            &auth,
            Some(&request),
        )
        .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn verdict_route_returns_the_stored_verdict_or_404() {
        let state = AppState::default().with_deep_scan(config());
        let app = build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "deep-scan-verdict").await;
        let hash = "a".repeat(64);
        let get = |peer: &axum::extract::ConnectInfo<tls::TlsPeer>| {
            let mut request = Request::get(format!(
                "/api/v1/deep-scan/verdicts/{hash}?device_id={device}"
            ))
            .body(Body::empty())
            .unwrap();
            request.extensions_mut().insert(peer.clone());
            request
        };
        assert_eq!(
            app.clone().oneshot(get(&peer)).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );

        let service = Uuid::new_v4();
        let now = Utc::now();
        let admin = Submitter::Admin("a@example.org".into());
        let BeginOutcome::NeedsUpload { submission_id } = store::begin_submission(
            &state.store,
            DEFAULT_TENANT,
            &admin,
            &submission(SubmissionSource::Manual),
            now,
        )
        .await
        .unwrap() else {
            panic!("expected an upload request");
        };
        let job = store::mark_uploaded(
            &state.store,
            DEFAULT_TENANT,
            submission_id,
            &admin,
            None,
            now,
        )
        .await
        .unwrap();
        store::lease_job(&state.store, service, now)
            .await
            .unwrap()
            .unwrap();
        let report_id = store::complete_job(
            &state.store,
            job,
            service,
            &zorva_core::deep_scan::AnalysisReport {
                verdict: Verdict::Malicious,
                rule_verdict: Verdict::Malicious,
                ai_verdict: None,
                summary: "drops a miner".into(),
                details: serde_json::json!({ "dynamic": { "network_profile": "proxied", "requests": [
                    { "method": "GET", "url": "https://example.org/tool", "status": 200, "size": 9,
                      "sha256": "b".repeat(64) }
                ] } }),
            },
            now,
        )
        .await
        .unwrap();
        let response = app.clone().oneshot(get(&peer)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            body_json::<VerdictResponse>(response).await,
            VerdictResponse {
                verdict: Verdict::Malicious,
                report_id,
                downloads: vec![ScriptDownload {
                    url: "https://example.org/tool".into(),
                    sha256: "b".repeat(64),
                }],
            }
        );
    }

    #[test]
    fn openapi_schemas_match_the_wire_types_and_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let keys = |schema: &str| -> Vec<String> {
            let mut keys: Vec<String> = spec["components"]["schemas"][schema]["properties"]
                .as_object()
                .unwrap_or_else(|| panic!("schema {schema} has no properties"))
                .keys()
                .cloned()
                .collect();
            keys.sort();
            keys
        };
        let wire_keys = |value: &serde_json::Value| -> Vec<String> {
            let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            keys
        };
        let request = serde_json::to_value(submission(SubmissionSource::Script)).unwrap();
        assert_eq!(keys("SubmissionRequestSchema"), wire_keys(&request));
        let uploaded = serde_json::to_value(UploadedResponse {
            job_id: Uuid::nil(),
        })
        .unwrap();
        assert_eq!(keys("UploadedResponseSchema"), wire_keys(&uploaded));
        let verdict = serde_json::to_value(VerdictResponse {
            verdict: Verdict::Clean,
            report_id: Uuid::nil(),
            downloads: Vec::new(),
        })
        .unwrap();
        assert_eq!(keys("VerdictResponseSchema"), wire_keys(&verdict));
        assert_eq!(
            spec["components"]["schemas"]["VerdictSchema"]["enum"],
            serde_json::json!(["clean", "suspicious", "malicious", "unknown"])
        );
        assert_eq!(
            spec["components"]["schemas"]["SubmissionSourceSchema"]["enum"],
            serde_json::json!(["quarantine", "unknown_executable", "script", "manual"])
        );

        let device = &spec["paths"]["/api/v1/deep-scan/submissions"]["post"];
        assert_eq!(
            device["security"][0]["device_certificate"],
            serde_json::json!([])
        );
        let admin = &spec["paths"]["/api/v1/admin/deep-scan/submissions"]["post"];
        assert_eq!(admin["security"][0]["admin_session"], serde_json::json!([]));
        assert!(
            admin["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
        );
    }

    #[test]
    fn submission_response_variants_match_the_schema_tags() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let rendered = spec["components"]["schemas"]["SubmissionResponseSchema"].to_string();
        for status in ["known", "upload", "pending", "pending_admin", "rejected"] {
            assert!(
                rendered.contains(&format!("\"{status}\"")),
                "missing {status}"
            );
        }
    }
}
