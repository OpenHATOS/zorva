//! Job lease API for sample analysis services.
//!
//! Every route needs the client certificate of an active analysis service. A
//! service leases one job, gets short-lived presigned URLs for its sample and
//! artifacts, and then sends a report or a failure. A call from a service that
//! does not hold a live lease returns `409`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
    response::{IntoResponse as _, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zorva_core::deep_scan::{
    AnalysisReport, AnalysisServiceStatus, JobFailure, MAX_REJECT_REASON_CHARS, PRESIGN_TTL_SECS,
    PresignedRequest, RejectSampleRequest,
};

use super::config::DeepScanConfig;
use super::presign::{presign_delete, presign_get, presign_put_artifact};
use super::services::require_analyzer;
use super::store::{self, JobState};
use super::submissions::{
    PresignedRequestSchema, SubmissionSourceSchema, VerdictSchema, parse_body, parse_id, sample_key,
};
use crate::{ApiError, AppState, tls};

/// Time a lease call waits for a job. It stays below the 30 second request timeout.
#[cfg(not(test))]
const LONG_POLL: Duration = Duration::from_secs(zorva_core::deep_scan::LONG_POLL_SECS - 5);
#[cfg(not(test))]
const POLL_INTERVAL: Duration = Duration::from_secs(1);
#[cfg(test)]
const LONG_POLL: Duration = Duration::from_millis(150);
#[cfg(test)]
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Largest report body. Reports hold a summary and structured details, never samples.
pub(crate) const REPORT_BODY_LIMIT_BYTES: usize = 1024 * 1024;
const MAX_ARTIFACTS: usize = 20;
const MAX_FAILURE_REASON: usize = 1024;
const MAX_SUMMARY: usize = 8 * 1024;
const MAX_STATUS_FIELD: usize = 128;

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes an analysis job")]
struct AnalysisJobSchema {
    #[schema(format = "uuid")]
    job_id: String,
    #[schema(pattern = "^[0-9a-f]{64}$")]
    sample_sha256: String,
    sample_size: u64,
    #[schema(pattern = "^[0-9a-f]{64}$")]
    encrypted_sha256: String,
    encrypted_size: u64,
    file_type: Option<String>,
    source: SubmissionSourceSchema,
    network_profile: NetworkProfileSchema,
    interpreter: Option<String>,
    source_url: Option<String>,
    /// Attempt number, starting at 1.
    attempt: u32,
    #[schema(format = DateTime)]
    lease_expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the network profile of a run")]
#[serde(rename_all = "snake_case")]
pub(crate) enum NetworkProfileSchema {
    None,
    Simulated,
    Proxied,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes an analysis report")]
struct AnalysisReportSchema {
    verdict: VerdictSchema,
    rule_verdict: VerdictSchema,
    ai_verdict: Option<VerdictSchema>,
    summary: String,
    /// Structured details of any JSON shape.
    details: serde_json::Value,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a job failure")]
struct JobFailureSchema {
    reason: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a sample rejection")]
struct RejectSampleRequestSchema {
    /// At most 512 characters.
    #[schema(max_length = 512)]
    reason: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a request for artifact upload URLs")]
struct ArtifactUrlsRequestSchema {
    /// At most 20 names. Each name matches `[A-Za-z0-9._-]{1,64}` and is not only dots.
    names: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the lease extension response")]
struct ExtendResponseSchema {
    #[schema(format = DateTime)]
    lease_expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the report response")]
struct ReportResponseSchema {
    #[schema(format = "uuid")]
    report_id: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the failure response")]
struct FailResponseSchema {
    state: JobStateSchema,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the state of a job")]
#[serde(rename_all = "snake_case")]
pub(crate) enum JobStateSchema {
    Queued,
    Leased,
    Done,
    Failed,
}

#[derive(Debug, Serialize)]
pub(crate) struct ExtendResponse {
    lease_expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ReportResponse {
    report_id: Uuid,
}

#[derive(Debug, Serialize)]
pub(crate) struct FailResponse {
    state: JobState,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ArtifactUrlsRequest {
    names: Vec<String>,
}

async fn config(state: &AppState) -> Result<Arc<DeepScanConfig>, ApiError> {
    state.deep_scan_config().await?.ok_or_else(|| {
        ApiError::Unprocessable("deep scan is not configured on this server".to_owned())
    })
}

/// Allows letters, digits, dot, underscore and dash. A name of only dots is refused.
fn valid_artifact_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && name.bytes().any(|byte| byte != b'.')
}

/// Leases the oldest queued job, or waits up to 25 seconds for one.
///
/// # Errors
///
/// Returns [`ApiError`] when the service identity is not accepted or the store fails.
#[utoipa::path(post, path = "/api/v1/analysis/jobs/lease", security(("analysis_service_certificate" = [])),
    responses((status = 200, description = "A leased job", body = AnalysisJobSchema),
              (status = 204, description = "No job became available while waiting"),
              (status = 401, description = "No client certificate"),
              (status = 403, description = "The certificate is not an active analysis service"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn lease_analysis_job(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
) -> Result<Response, ApiError> {
    let service_id = require_analyzer(&state.store, peer).await?;
    let deadline = tokio::time::Instant::now() + LONG_POLL;
    loop {
        if let Some(job) = store::lease_job(&state.store, service_id, Utc::now()).await? {
            return Ok(Json(job).into_response());
        }
        if tokio::time::Instant::now() + POLL_INTERVAL > deadline {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Extends the lease of a job.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
#[utoipa::path(post, path = "/api/v1/analysis/jobs/{id}/extend", security(("analysis_service_certificate" = [])),
    params(("id" = String, Path, description = "Job UUID")),
    responses((status = 200, description = "New lease end", body = ExtendResponseSchema),
              (status = 400, description = "Invalid job UUID"),
              (status = 401, description = "No client certificate"),
              (status = 403, description = "The certificate is not an active analysis service"),
              (status = 409, description = "The service holds no live lease for this job"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn extend_analysis_job_lease(
    State(state): State<AppState>,
    Path(id): Path<String>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
) -> Result<Json<ExtendResponse>, ApiError> {
    let service_id = require_analyzer(&state.store, peer).await?;
    let job_id = parse_id(&id, "job id")?;
    let lease_expires_at =
        store::extend_lease(&state.store, job_id, service_id, Utc::now()).await?;
    Ok(Json(ExtendResponse { lease_expires_at }))
}

/// Returns a presigned `GET` URL for the encrypted sample of a leased job.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
#[utoipa::path(post, path = "/api/v1/analysis/jobs/{id}/sample-url", security(("analysis_service_certificate" = [])),
    params(("id" = String, Path, description = "Job UUID")),
    responses((status = 200, description = "Presigned GET request, valid for 15 minutes", body = PresignedRequestSchema),
              (status = 400, description = "Invalid job UUID"),
              (status = 401, description = "No client certificate"),
              (status = 403, description = "The certificate is not an active analysis service"),
              (status = 409, description = "The service holds no live lease for this job"),
              (status = 422, description = "Deep scan is not configured on this server"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn analysis_job_sample_url(
    State(state): State<AppState>,
    Path(id): Path<String>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
) -> Result<Json<PresignedRequest>, ApiError> {
    let service_id = require_analyzer(&state.store, peer).await?;
    let job_id = parse_id(&id, "job id")?;
    let config = config(&state).await?;
    let sample = store::job_sample(&state.store, job_id, service_id, Utc::now()).await?;
    Ok(Json(presign_get(
        &config.target,
        &sample_key(&sample),
        Utc::now(),
        PRESIGN_TTL_SECS,
    )))
}

/// Returns presigned `PUT` URLs for artifacts of a leased job.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] for an invalid name list and
/// [`ApiError::Conflict`] when the service does not hold a live lease.
#[utoipa::path(post, path = "/api/v1/analysis/jobs/{id}/artifact-urls", security(("analysis_service_certificate" = [])),
    params(("id" = String, Path, description = "Job UUID")),
    request_body = ArtifactUrlsRequestSchema,
    responses((status = 200, description = "Presigned PUT request for each name", body = std::collections::BTreeMap<String, PresignedRequestSchema>),
              (status = 400, description = "Invalid job UUID or artifact names"),
              (status = 401, description = "No client certificate"),
              (status = 403, description = "The certificate is not an active analysis service"),
              (status = 409, description = "The service holds no live lease for this job"),
              (status = 413, description = "Request body is larger than 64 KiB"),
              (status = 422, description = "Deep scan is not configured on this server"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn analysis_job_artifact_urls(
    State(state): State<AppState>,
    Path(id): Path<String>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    body: Bytes,
) -> Result<Json<BTreeMap<String, PresignedRequest>>, ApiError> {
    let service_id = require_analyzer(&state.store, peer).await?;
    let job_id = parse_id(&id, "job id")?;
    let request: ArtifactUrlsRequest = parse_body(&body)?;
    if request.names.len() > MAX_ARTIFACTS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_ARTIFACTS} artifact names are allowed"
        )));
    }
    if let Some(name) = request.names.iter().find(|name| !valid_artifact_name(name)) {
        return Err(ApiError::BadRequest(format!(
            "invalid artifact name {name:?}: use 1 to 64 characters of letters, digits, dot, underscore and dash"
        )));
    }
    let config = config(&state).await?;
    let sample = store::job_sample(&state.store, job_id, service_id, Utc::now()).await?;
    let now = Utc::now();
    Ok(Json(
        request
            .names
            .into_iter()
            .map(|name| {
                let key = format!(
                    "artifacts/{}/{}/{job_id}/{name}",
                    sample.tenant, sample.sha256
                );
                let url = presign_put_artifact(&config.target, &key, now, PRESIGN_TTL_SECS);
                (name, url)
            })
            .collect(),
    ))
}

/// Stores the report of a leased job and finishes it.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
#[utoipa::path(post, path = "/api/v1/analysis/jobs/{id}/report", security(("analysis_service_certificate" = [])),
    params(("id" = String, Path, description = "Job UUID")),
    request_body = AnalysisReportSchema,
    responses((status = 200, description = "Report stored", body = ReportResponseSchema),
              (status = 400, description = "Invalid job UUID or report"),
              (status = 401, description = "No client certificate"),
              (status = 403, description = "The certificate is not an active analysis service"),
              (status = 409, description = "The service holds no live lease for this job"),
              (status = 413, description = "Request body is larger than 1 MiB"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn report_analysis_job(
    State(state): State<AppState>,
    Path(id): Path<String>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    body: Bytes,
) -> Result<Json<ReportResponse>, ApiError> {
    let service_id = require_analyzer(&state.store, peer).await?;
    let job_id = parse_id(&id, "job id")?;
    let report: AnalysisReport = parse_body(&body)?;
    if report.summary.len() > MAX_SUMMARY {
        return Err(ApiError::BadRequest(format!(
            "summary is longer than {MAX_SUMMARY} bytes"
        )));
    }
    let report_id =
        store::complete_job(&state.store, job_id, service_id, &report, Utc::now()).await?;
    Ok(Json(ReportResponse { report_id }))
}

/// Records a failed attempt. The job is queued again until it runs out of attempts.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
#[utoipa::path(post, path = "/api/v1/analysis/jobs/{id}/fail", security(("analysis_service_certificate" = [])),
    params(("id" = String, Path, description = "Job UUID")),
    request_body = JobFailureSchema,
    responses((status = 200, description = "Job state after the failure", body = FailResponseSchema),
              (status = 400, description = "Invalid job UUID or failure"),
              (status = 401, description = "No client certificate"),
              (status = 403, description = "The certificate is not an active analysis service"),
              (status = 409, description = "The service holds no live lease for this job"),
              (status = 413, description = "Request body is larger than 64 KiB"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn fail_analysis_job(
    State(state): State<AppState>,
    Path(id): Path<String>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    body: Bytes,
) -> Result<Json<FailResponse>, ApiError> {
    let service_id = require_analyzer(&state.store, peer).await?;
    let job_id = parse_id(&id, "job id")?;
    let failure: JobFailure = parse_body(&body)?;
    if failure.reason.len() > MAX_FAILURE_REASON {
        return Err(ApiError::BadRequest(format!(
            "reason is longer than {MAX_FAILURE_REASON} bytes"
        )));
    }
    let state = store::fail_job(&state.store, job_id, service_id, &failure, Utc::now()).await?;
    Ok(Json(FailResponse { state }))
}

/// Rejects a sample whose plaintext does not match its job.
///
/// The job fails without a retry and gets a report with the verdict `unknown`.
/// The response is a presigned `DELETE` request for the sample object.
///
/// # Errors
///
/// Returns [`ApiError::Conflict`] when the service does not hold a live lease.
#[utoipa::path(post, path = "/api/v1/analysis/jobs/{id}/reject-sample", security(("analysis_service_certificate" = [])),
    params(("id" = String, Path, description = "Job UUID")),
    request_body = RejectSampleRequestSchema,
    responses((status = 200, description = "Presigned DELETE request for the sample, valid for 15 minutes", body = PresignedRequestSchema),
              (status = 400, description = "Invalid job UUID or reason"),
              (status = 401, description = "No client certificate"),
              (status = 403, description = "The certificate is not an active analysis service"),
              (status = 409, description = "The service holds no live lease for this job"),
              (status = 413, description = "Request body is larger than 64 KiB"),
              (status = 422, description = "Deep scan is not configured on this server"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn reject_analysis_job_sample(
    State(state): State<AppState>,
    Path(id): Path<String>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    body: Bytes,
) -> Result<Json<PresignedRequest>, ApiError> {
    let service_id = require_analyzer(&state.store, peer).await?;
    let job_id = parse_id(&id, "job id")?;
    let rejection: RejectSampleRequest = parse_body(&body)?;
    if rejection.reason.chars().count() > MAX_REJECT_REASON_CHARS {
        return Err(ApiError::BadRequest(format!(
            "reason is longer than {MAX_REJECT_REASON_CHARS} characters"
        )));
    }
    let config = config(&state).await?;
    let now = Utc::now();
    let sample =
        store::reject_job(&state.store, job_id, service_id, &rejection.reason, now).await?;
    Ok(Json(presign_delete(
        &config.target,
        &sample_key(&sample),
        now,
        PRESIGN_TTL_SECS,
    )))
}

/// Updates the status of the analysis service and marks it as seen.
///
/// # Errors
///
/// Returns [`ApiError`] when the service identity is not accepted or the store fails.
#[utoipa::path(post, path = "/api/v1/analysis/status", security(("analysis_service_certificate" = [])),
    request_body = super::services::AnalysisServiceStatusSchema,
    responses((status = 204, description = "Status stored"),
              (status = 400, description = "Invalid status"),
              (status = 401, description = "No client certificate"),
              (status = 403, description = "The certificate is not an active analysis service"),
              (status = 413, description = "Request body is larger than 64 KiB"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn report_analysis_service_status(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let service_id = require_analyzer(&state.store, peer).await?;
    let status: AnalysisServiceStatus = parse_body(&body)?;
    let too_long = |value: &str| value.len() > MAX_STATUS_FIELD;
    if too_long(&status.backend)
        || too_long(&status.backend_version)
        || status.cpu_set.as_deref().is_some_and(too_long)
        || status.smt_exposure.len() > 16
        || status.smt_exposure.iter().any(|item| too_long(item))
        || status.ai_models.len() > 4
        || status.ai_models.iter().any(|item| too_long(item))
    {
        return Err(ApiError::BadRequest("status field is too long".to_owned()));
    }
    store::update_status(&state.store, service_id, &status, Utc::now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use axum::body::Body;
    use axum::http::{Request, header};
    use serde::de::DeserializeOwned;
    use tower::ServiceExt as _;
    use zorva_core::DeviceId;
    use zorva_core::deep_scan::{
        AnalysisJob, NetworkProfile, Sha256Hex, SubmissionRequest, SubmissionSource, Verdict,
        VerdictResponse,
    };

    use super::*;
    use crate::build_router;
    use crate::deep_scan::presign::{Addressing, S3Target};
    use crate::deep_scan::store::{BeginOutcome, ServiceRecord, Submitter};
    use crate::tenancy::DEFAULT_TENANT_ID as DEFAULT_TENANT;
    use crate::tests::enroll_test_peer;

    const FINGERPRINT: &str = "analyzer-test-fingerprint";

    fn config() -> DeepScanConfig {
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

    fn peer(fingerprint: &str) -> axum::extract::ConnectInfo<tls::TlsPeer> {
        axum::extract::ConnectInfo(tls::TlsPeer {
            fingerprint: Some(fingerprint.to_owned()),
        })
    }

    async fn add_service(state: &AppState, fingerprint: &str) -> Uuid {
        let service_id = Uuid::new_v4();
        store::add_service(
            &state.store,
            &ServiceRecord {
                service_id,
                name: "test-analyzer".into(),
                fingerprint_sha256: fingerprint.to_owned(),
                age_recipient: "age1test".into(),
                created_at: Utc::now(),
            },
        )
        .await
        .unwrap();
        service_id
    }

    /// Queues one job the way an administrator upload does.
    async fn queue_job(state: &AppState, hash_char: &str, source: SubmissionSource) -> Uuid {
        let admin = Submitter::Admin("admin@example.org".into());
        let request = SubmissionRequest {
            sha256: Sha256Hex::from_str(&hash_char.repeat(64)).unwrap(),
            size: 10,
            encrypted_sha256: Some(Sha256Hex::from_str(&"e".repeat(64)).unwrap()),
            encrypted_size: Some(100),
            file_type: Some("application/x-sh".into()),
            source,
            source_url: None,
            path: None,
            interpreter: None,
        };
        let now = Utc::now();
        let BeginOutcome::NeedsUpload { submission_id } =
            store::begin_submission(&state.store, DEFAULT_TENANT, &admin, &request, now)
                .await
                .unwrap()
        else {
            panic!("expected an upload request");
        };
        store::mark_uploaded(
            &state.store,
            DEFAULT_TENANT,
            submission_id,
            &admin,
            None,
            now,
        )
        .await
        .unwrap()
    }

    async fn call(
        app: &axum::Router,
        method: &str,
        uri: &str,
        peer: Option<axum::extract::ConnectInfo<tls::TlsPeer>>,
        body: Option<serde_json::Value>,
    ) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |body| {
                Body::from(serde_json::to_vec(&body).unwrap())
            }))
            .unwrap();
        if let Some(peer) = peer {
            request.extensions_mut().insert(peer);
        }
        app.clone().oneshot(request).await.unwrap()
    }

    async fn body_json<T: DeserializeOwned>(response: Response) -> T {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!("{error}: {}", String::from_utf8_lossy(&bytes));
        })
    }

    fn report_body(verdict: &str) -> serde_json::Value {
        serde_json::json!({
            "verdict": verdict, "rule_verdict": verdict, "ai_verdict": null,
            "summary": "found a miner", "details": {"files": 3}
        })
    }

    async fn setup() -> (AppState, axum::Router, Uuid) {
        let state = AppState::default().with_deep_scan(config());
        let service = add_service(&state, FINGERPRINT).await;
        let app = build_router(state.clone(), &[]);
        (state, app, service)
    }

    #[tokio::test]
    async fn lease_returns_204_when_queue_is_empty() {
        let (_, app, _) = setup().await;
        let response = call(
            &app,
            "POST",
            "/api/v1/analysis/jobs/lease",
            Some(peer(FINGERPRINT)),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn lease_without_a_service_certificate_is_401_or_403() {
        let (_, app, _) = setup().await;
        let uri = "/api/v1/analysis/jobs/lease";
        assert_eq!(
            call(&app, "POST", uri, None, None).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let device_peer = enroll_test_peer(&app, DeviceId::new(), "not-an-analyzer").await;
        assert_eq!(
            call(&app, "POST", uri, Some(device_peer), None)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn lease_returns_job_and_sample_url_is_a_get_for_the_sample_key() {
        let (state, app, _) = setup().await;
        let job_id = queue_job(&state, "a", SubmissionSource::Script).await;
        let response = call(
            &app,
            "POST",
            "/api/v1/analysis/jobs/lease",
            Some(peer(FINGERPRINT)),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let job: AnalysisJob = body_json(response).await;
        assert_eq!(job.job_id, job_id);
        assert_eq!(job.network_profile, NetworkProfile::Proxied);
        assert_eq!(job.attempt, 1);

        let uri = format!("/api/v1/analysis/jobs/{job_id}/sample-url");
        let response = call(&app, "POST", &uri, Some(peer(FINGERPRINT)), None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let url: PresignedRequest = body_json(response).await;
        assert_eq!(url.method, "GET");
        assert!(url.url.starts_with(&format!(
            "http://127.0.0.1:39000/deep-scan/samples/00000000-0000-0000-0000-000000000001/{}.age?",
            "a".repeat(64)
        )));
        assert!(url.headers.is_empty());
        assert!(url.expires_at <= Utc::now() + chrono::Duration::seconds(901));
    }

    #[tokio::test]
    async fn report_completes_job_and_verdict_route_returns_it() {
        let (state, app, _) = setup().await;
        let job_id = queue_job(&state, "a", SubmissionSource::Manual).await;
        call(
            &app,
            "POST",
            "/api/v1/analysis/jobs/lease",
            Some(peer(FINGERPRINT)),
            None,
        )
        .await;
        let uri = format!("/api/v1/analysis/jobs/{job_id}/report");
        let response = call(
            &app,
            "POST",
            &uri,
            Some(peer(FINGERPRINT)),
            Some(report_body("malicious")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let reported: serde_json::Value = body_json(response).await;

        let device = DeviceId::new();
        let device_peer = enroll_test_peer(&app, device, "verdict-reader").await;
        let mut request = Request::get(format!(
            "/api/v1/deep-scan/verdicts/{}?device_id={device}",
            "a".repeat(64)
        ))
        .body(Body::empty())
        .unwrap();
        request.extensions_mut().insert(device_peer);
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let verdict: VerdictResponse = body_json(response).await;
        assert_eq!(verdict.verdict, Verdict::Malicious);
        assert_eq!(verdict.report_id.to_string(), reported["report_id"]);

        // A new submission of the same hash is known now.
        let admin = Submitter::Admin("another@example.org".into());
        let outcome = store::begin_submission(
            &state.store,
            DEFAULT_TENANT,
            &admin,
            &SubmissionRequest {
                sha256: Sha256Hex::from_str(&"a".repeat(64)).unwrap(),
                size: 10,
                encrypted_sha256: Some(Sha256Hex::from_str(&"f".repeat(64)).unwrap()),
                encrypted_size: Some(100),
                file_type: None,
                source: SubmissionSource::Manual,
                source_url: None,
                path: None,
                interpreter: None,
            },
            Utc::now(),
        )
        .await
        .unwrap();
        assert!(matches!(
            outcome,
            BeginOutcome::Known {
                verdict: Verdict::Malicious,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn report_after_lease_expired_is_409_and_job_is_requeued() {
        let (state, app, _) = setup().await;
        let job_id = queue_job(&state, "a", SubmissionSource::Manual).await;
        call(
            &app,
            "POST",
            "/api/v1/analysis/jobs/lease",
            Some(peer(FINGERPRINT)),
            None,
        )
        .await;
        if let crate::DeviceStore::Memory(mem) = &state.store {
            mem.write().await.deep_scan.expire_leases(Utc::now());
        }
        let uri = format!("/api/v1/analysis/jobs/{job_id}/report");
        let response = call(
            &app,
            "POST",
            &uri,
            Some(peer(FINGERPRINT)),
            Some(report_body("clean")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);

        add_service(&state, "second-analyzer").await;
        let response = call(
            &app,
            "POST",
            "/api/v1/analysis/jobs/lease",
            Some(peer("second-analyzer")),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let job: AnalysisJob = body_json(response).await;
        assert_eq!((job.job_id, job.attempt), (job_id, 2));
        let detail = store::get_job(&state.store, DEFAULT_TENANT, job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(detail.summary.state, JobState::Leased);
    }

    #[tokio::test]
    async fn report_from_other_service_is_409() {
        let (state, app, _) = setup().await;
        add_service(&state, "other-analyzer").await;
        let job_id = queue_job(&state, "a", SubmissionSource::Manual).await;
        call(
            &app,
            "POST",
            "/api/v1/analysis/jobs/lease",
            Some(peer(FINGERPRINT)),
            None,
        )
        .await;
        for action in ["report", "fail", "extend", "sample-url", "reject-sample"] {
            let uri = format!("/api/v1/analysis/jobs/{job_id}/{action}");
            let body = match action {
                "report" => Some(report_body("clean")),
                "fail" | "reject-sample" => Some(serde_json::json!({"reason": "x"})),
                _ => None,
            };
            let response = call(&app, "POST", &uri, Some(peer("other-analyzer")), body).await;
            assert_eq!(response.status(), StatusCode::CONFLICT, "{action}");
        }
    }

    #[tokio::test]
    async fn fail_queues_again_and_extend_moves_the_lease() {
        let (state, app, _) = setup().await;
        let job_id = queue_job(&state, "a", SubmissionSource::Manual).await;
        call(
            &app,
            "POST",
            "/api/v1/analysis/jobs/lease",
            Some(peer(FINGERPRINT)),
            None,
        )
        .await;
        let extend = format!("/api/v1/analysis/jobs/{job_id}/extend");
        let response = call(&app, "POST", &extend, Some(peer(FINGERPRINT)), None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let extended: serde_json::Value = body_json(response).await;
        assert!(extended["lease_expires_at"].is_string());

        let fail = format!("/api/v1/analysis/jobs/{job_id}/fail");
        let response = call(
            &app,
            "POST",
            &fail,
            Some(peer(FINGERPRINT)),
            Some(serde_json::json!({"reason": "vm did not boot"})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            body_json::<serde_json::Value>(response).await["state"],
            "queued"
        );
        let response = call(
            &app,
            "POST",
            &fail,
            Some(peer(FINGERPRINT)),
            Some(serde_json::json!({"reason": "again"})),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::CONFLICT,
            "the lease ended with the failure"
        );
    }

    #[tokio::test]
    async fn reject_sample_fails_the_job_and_returns_a_delete_url() {
        let (state, app, _) = setup().await;
        let job_id = queue_job(&state, "a", SubmissionSource::Manual).await;
        let lease = "/api/v1/analysis/jobs/lease";
        call(&app, "POST", lease, Some(peer(FINGERPRINT)), None).await;
        let uri = format!("/api/v1/analysis/jobs/{job_id}/reject-sample");

        let long = serde_json::json!({"reason": "x".repeat(513)});
        let response = call(&app, "POST", &uri, Some(peer(FINGERPRINT)), Some(long)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // The limit counts characters, not bytes.
        let reason = "é".repeat(512);
        let body = serde_json::json!({"reason": reason});
        let response = call(
            &app,
            "POST",
            &uri,
            Some(peer(FINGERPRINT)),
            Some(body.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let delete: PresignedRequest = body_json(response).await;
        assert_eq!(delete.method, "DELETE");
        assert!(delete.url.starts_with(&format!(
            "http://127.0.0.1:39000/deep-scan/samples/00000000-0000-0000-0000-000000000001/{}.age?",
            "a".repeat(64)
        )));

        let detail = store::get_job(&state.store, DEFAULT_TENANT, job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(detail.summary.state, JobState::Failed);
        let report = detail.report.unwrap().report;
        assert_eq!(report.verdict, Verdict::Unknown);
        assert_eq!(report.summary, format!("Sample rejected: {reason}"));
        assert_eq!(report.details, serde_json::json!({"reject_reason": reason}));

        // The job does not retry, and the lease is gone.
        let response = call(&app, "POST", lease, Some(peer(FINGERPRINT)), None).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = call(&app, "POST", &uri, Some(peer(FINGERPRINT)), Some(body)).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn reject_sample_after_lease_expiry_is_409() {
        let (state, app, _) = setup().await;
        let job_id = queue_job(&state, "a", SubmissionSource::Manual).await;
        let lease = "/api/v1/analysis/jobs/lease";
        call(&app, "POST", lease, Some(peer(FINGERPRINT)), None).await;
        if let crate::DeviceStore::Memory(mem) = &state.store {
            mem.write().await.deep_scan.expire_leases(Utc::now());
        }
        let uri = format!("/api/v1/analysis/jobs/{job_id}/reject-sample");
        let body = serde_json::json!({"reason": "hash mismatch"});
        let response = call(&app, "POST", &uri, Some(peer(FINGERPRINT)), Some(body)).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn artifact_urls_sign_content_type_only_and_reject_bad_names() {
        let (state, app, _) = setup().await;
        let job_id = queue_job(&state, "a", SubmissionSource::Manual).await;
        call(
            &app,
            "POST",
            "/api/v1/analysis/jobs/lease",
            Some(peer(FINGERPRINT)),
            None,
        )
        .await;
        let uri = format!("/api/v1/analysis/jobs/{job_id}/artifact-urls");

        let response = call(
            &app,
            "POST",
            &uri,
            Some(peer(FINGERPRINT)),
            Some(serde_json::json!({"names": ["trace.json", "pcap-1.bin"]})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let urls: BTreeMap<String, PresignedRequest> = body_json(response).await;
        assert_eq!(urls.len(), 2);
        let trace = &urls["trace.json"];
        assert_eq!(trace.method, "PUT");
        assert!(trace.url.contains(&format!(
            "/artifacts/00000000-0000-0000-0000-000000000001/{}/{job_id}/trace.json?",
            "a".repeat(64)
        )));
        assert!(
            trace
                .url
                .contains("X-Amz-SignedHeaders=content-type%3Bhost")
        );
        assert_eq!(
            trace.headers.keys().collect::<Vec<_>>(),
            vec!["content-type"]
        );

        let too_many: Vec<String> = (0..21).map(|n| format!("a{n}")).collect();
        for names in [
            serde_json::json!(["dir/file"]),
            serde_json::json!([".."]),
            serde_json::json!([""]),
            serde_json::json!(["x".repeat(65)]),
            serde_json::json!(["white space"]),
            serde_json::json!(too_many),
        ] {
            let response = call(
                &app,
                "POST",
                &uri,
                Some(peer(FINGERPRINT)),
                Some(serde_json::json!({"names": names})),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{names}");
        }
    }

    #[tokio::test]
    async fn status_updates_last_seen() {
        let (state, app, service) = setup().await;
        let status = serde_json::json!({
            "backend": "firecracker", "backend_version": "1.13", "cpu_set": "2-5",
            "cpu_set_isolated": true, "smt_exposure": [], "dynamic_runs_enabled": true,
            "capacity": 2, "running": 1
        });
        let response = call(
            &app,
            "POST",
            "/api/v1/analysis/status",
            Some(peer(FINGERPRINT)),
            Some(status.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let listed = store::list_services(&state.store).await.unwrap();
        let row = listed.iter().find(|row| row.service_id == service).unwrap();
        assert!(row.last_seen.is_some());
        assert_eq!(row.status.as_ref().unwrap().backend, "firecracker");
        // An older service does not know the field for AI.
        assert_eq!(row.status.as_ref().unwrap().ai_models, Vec::<String>::new());
        for models in [vec!["a".to_owned(); 5], vec!["a".repeat(129)]] {
            let mut status = status.clone();
            status["ai_models"] = models.into();
            let response = call(
                &app,
                "POST",
                "/api/v1/analysis/status",
                Some(peer(FINGERPRINT)),
                Some(status),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn openapi_schemas_match_the_wire_types_and_access() {
        use utoipa::OpenApi as _;
        let spec = serde_json::to_value(crate::ApiDoc::openapi()).unwrap();
        let schema_keys = |name: &str| -> Vec<String> {
            let mut keys: Vec<String> = spec["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap_or_else(|| panic!("schema {name} has no properties"))
                .keys()
                .cloned()
                .collect();
            keys.sort();
            keys
        };
        let wire_keys = |value: serde_json::Value| -> Vec<String> {
            let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            keys
        };
        let job = AnalysisJob {
            job_id: Uuid::nil(),
            sample_sha256: Sha256Hex::from_str(&"a".repeat(64)).unwrap(),
            sample_size: 1,
            encrypted_sha256: Sha256Hex::from_str(&"b".repeat(64)).unwrap(),
            encrypted_size: 2,
            file_type: None,
            source: SubmissionSource::Script,
            network_profile: NetworkProfile::None,
            interpreter: None,
            source_url: None,
            attempt: 1,
            lease_expires_at: Utc::now(),
        };
        assert_eq!(
            schema_keys("AnalysisJobSchema"),
            wire_keys(serde_json::to_value(job).unwrap())
        );
        let report = AnalysisReport {
            verdict: Verdict::Clean,
            rule_verdict: Verdict::Clean,
            ai_verdict: None,
            summary: String::new(),
            details: serde_json::json!({}),
        };
        assert_eq!(
            schema_keys("AnalysisReportSchema"),
            wire_keys(serde_json::to_value(report).unwrap())
        );
        let status = AnalysisServiceStatus {
            backend: String::new(),
            backend_version: String::new(),
            cpu_set: None,
            cpu_set_isolated: false,
            smt_exposure: vec![],
            dynamic_runs_enabled: false,
            capacity: 0,
            running: 0,
            ai_models: vec!["a".into()],
        };
        assert_eq!(
            schema_keys("AnalysisServiceStatusSchema"),
            wire_keys(serde_json::to_value(status).unwrap())
        );
        assert_eq!(
            schema_keys("JobFailureSchema"),
            wire_keys(
                serde_json::to_value(JobFailure {
                    reason: String::new()
                })
                .unwrap()
            )
        );
        assert_eq!(
            spec["components"]["schemas"]["NetworkProfileSchema"]["enum"],
            serde_json::json!(["none", "simulated", "proxied"])
        );
        assert_eq!(
            spec["components"]["schemas"]["JobStateSchema"]["enum"],
            serde_json::json!(["queued", "leased", "done", "failed"])
        );
        for path in [
            "/api/v1/analysis/jobs/lease",
            "/api/v1/analysis/jobs/{id}/report",
            "/api/v1/analysis/jobs/{id}/reject-sample",
            "/api/v1/analysis/status",
        ] {
            assert_eq!(
                spec["paths"][path]["post"]["security"][0]["analysis_service_certificate"],
                serde_json::json!([]),
                "{path}"
            );
        }
    }

    #[test]
    fn artifact_names_allow_only_safe_characters() {
        for good in ["a", "trace.json", "A-b_c.1", ".hidden", &"x".repeat(64)] {
            assert!(valid_artifact_name(good), "{good}");
        }
        for bad in ["", ".", "..", "a/b", "a b", "a\\b", "é", &"x".repeat(65)] {
            assert!(!valid_artifact_name(bad), "{bad}");
        }
    }
}
