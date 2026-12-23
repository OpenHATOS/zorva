//! Administrator view of deep scan jobs.
//!
//! The view shows jobs, their submissions and their reports. It never shows a
//! presigned URL, because a URL gives access to the object store.

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use uuid::Uuid;

use super::jobs::{JobStateSchema, NetworkProfileSchema};
use super::store::{self, JobDetail, JobSummary};
use super::submissions::{SubmissionSourceSchema, VerdictSchema, parse_id};
use crate::tenancy::TenantContext;
use crate::{ApiError, AppState};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a row of the job list")]
struct JobSummarySchema {
    #[schema(format = "uuid")]
    job_id: String,
    #[schema(pattern = "^[0-9a-f]{64}$")]
    sha256: String,
    state: JobStateSchema,
    source: SubmissionSourceSchema,
    /// Verdict in effect. A change of an administrator comes before the verdict of the report.
    /// Empty while the job has no report.
    verdict: Option<VerdictSchema>,
    attempts: u32,
    #[schema(format = DateTime)]
    created_at: String,
    #[schema(format = DateTime)]
    updated_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a submission of a sample")]
struct SubmissionInfoSchema {
    #[schema(format = "uuid")]
    submission_id: String,
    #[schema(format = "uuid")]
    device_id: Option<String>,
    admin_email: Option<String>,
    source: SubmissionSourceSchema,
    source_url: Option<String>,
    path: Option<String>,
    #[schema(format = DateTime)]
    created_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a stored report")]
struct StoredReportSchema {
    #[schema(format = "uuid")]
    report_id: String,
    #[schema(format = DateTime)]
    created_at: String,
    verdict: VerdictSchema,
    rule_verdict: VerdictSchema,
    ai_verdict: Option<VerdictSchema>,
    summary: String,
    details: serde_json::Value,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes a verdict of an administrator")]
struct VerdictOverrideSchema {
    verdict: VerdictSchema,
    reason: String,
    changed_by: String,
    #[schema(format = DateTime)]
    changed_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "describes the detail of a job")]
struct JobDetailSchema {
    #[schema(format = "uuid")]
    job_id: String,
    #[schema(pattern = "^[0-9a-f]{64}$")]
    sha256: String,
    state: JobStateSchema,
    source: SubmissionSourceSchema,
    verdict: Option<VerdictSchema>,
    attempts: u32,
    #[schema(format = DateTime)]
    created_at: String,
    #[schema(format = DateTime)]
    updated_at: String,
    network_profile: NetworkProfileSchema,
    last_error: Option<String>,
    /// Verdict of an administrator. It is in effect in place of the verdict of the report.
    verdict_change: Option<VerdictOverrideSchema>,
    submissions: Vec<SubmissionInfoSchema>,
    report: Option<StoredReportSchema>,
}

/// Query of the job list.
#[derive(Debug, Deserialize)]
pub(crate) struct JobsQuery {
    limit: Option<u32>,
}

/// Lists deep scan jobs, newest first (any administrator role).
///
/// # Errors
///
/// Returns [`ApiError`] when the query is invalid or the store fails.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/jobs", security(("admin_session" = [])),
    params(("limit" = Option<u32>, Query, description = "Number of jobs. Default 50, maximum 200.")),
    responses((status = 200, description = "Jobs, newest first", body = Vec<JobSummarySchema>),
              (status = 400, description = "Invalid limit"),
              (status = 401, description = "Missing administrator session"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_jobs(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Query(query): Query<JobsQuery>,
) -> Result<Json<Vec<JobSummary>>, ApiError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    Ok(Json(
        store::list_jobs(&state.store, tenant.tenant_id, limit).await?,
    ))
}

/// Returns the detail of one job with its submissions and report (any administrator role).
///
/// # Errors
///
/// Returns [`ApiError`] when the job id is invalid, the job does not exist, or the store fails.
#[utoipa::path(get, path = "/api/v1/admin/deep-scan/jobs/{id}", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Job UUID")),
    responses((status = 200, description = "Job detail", body = JobDetailSchema),
              (status = 400, description = "Invalid job UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "The job belongs to another tenant"),
              (status = 404, description = "Job not found"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn get_job(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(id): Path<String>,
) -> Result<Json<JobDetail>, ApiError> {
    let job_id: Uuid = parse_id(&id, "job id")?;
    store::get_job(&state.store, tenant.tenant_id, job_id)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::NotFound(format!("job {job_id} not found")))
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use chrono::{Duration, Utc};
    use serde::de::DeserializeOwned;
    use tower::ServiceExt as _;
    use utoipa::OpenApi as _;
    use zorva_core::AdminRole;
    use zorva_core::deep_scan::{
        AnalysisReport, Sha256Hex, SubmissionRequest, SubmissionSource, Verdict,
    };

    use super::*;
    use crate::deep_scan::store::{BeginOutcome, Submitter};
    use crate::tenancy::DEFAULT_TENANT_ID as DEFAULT_TENANT;
    use crate::tests::create_test_admin_session;
    use crate::{ApiDoc, build_router};

    async fn get(
        app: &axum::Router,
        uri: &str,
        auth: &(String, String),
    ) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::get(uri)
                    .header(header::COOKIE, &auth.0)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn body_json<T: DeserializeOwned>(response: axum::response::Response) -> T {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!("{error}: {}", String::from_utf8_lossy(&bytes));
        })
    }

    /// Queues a job for `hash_char` at `at`, submitted by a device path and a script URL.
    async fn queue_job(state: &AppState, hash_char: &str, at: chrono::DateTime<Utc>) -> Uuid {
        let admin = Submitter::Admin("admin@example.org".into());
        let request = SubmissionRequest {
            sha256: Sha256Hex::from_str(&hash_char.repeat(64)).unwrap(),
            size: 10,
            encrypted_sha256: Some(Sha256Hex::from_str(&"e".repeat(64)).unwrap()),
            encrypted_size: Some(100),
            file_type: None,
            source: SubmissionSource::Script,
            source_url: Some("https://example.org/install.sh".into()),
            path: Some("/tmp/install.sh".into()),
            interpreter: Some("sh".into()),
        };
        let BeginOutcome::NeedsUpload { submission_id } =
            store::begin_submission(&state.store, DEFAULT_TENANT, &admin, &request, at)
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
            at,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn viewer_lists_jobs_newest_first() {
        let state = AppState::default();
        let viewer = create_test_admin_session(&state, AdminRole::Viewer).await;
        let app = build_router(state.clone(), &[]);
        let now = Utc::now();
        let older = queue_job(&state, "a", now - Duration::minutes(2)).await;
        let newer = queue_job(&state, "b", now - Duration::minutes(1)).await;

        let response = get(&app, "/api/v1/admin/deep-scan/jobs", &viewer).await;
        assert_eq!(response.status(), StatusCode::OK);
        let jobs: Vec<serde_json::Value> = body_json(response).await;
        let ids: Vec<&str> = jobs
            .iter()
            .map(|job| job["job_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec![newer.to_string(), older.to_string()]);
        assert_eq!(jobs[0]["state"], "queued");
        assert_eq!(jobs[0]["source"], "script");
        assert!(jobs[0]["verdict"].is_null());
    }

    #[tokio::test]
    async fn limit_over_200_is_clamped_and_zero_gives_one() {
        let state = AppState::default();
        let viewer = create_test_admin_session(&state, AdminRole::Viewer).await;
        let app = build_router(state.clone(), &[]);
        for n in 0..3 {
            queue_job(&state, &format!("{n}"), Utc::now()).await;
        }
        let count = |uri: &'static str| {
            let app = app.clone();
            let viewer = viewer.clone();
            async move {
                let response = get(&app, uri, &viewer).await;
                assert_eq!(response.status(), StatusCode::OK, "{uri}");
                body_json::<Vec<serde_json::Value>>(response).await.len()
            }
        };
        assert_eq!(count("/api/v1/admin/deep-scan/jobs?limit=100000").await, 3);
        assert_eq!(count("/api/v1/admin/deep-scan/jobs?limit=0").await, 1);
        assert_eq!(count("/api/v1/admin/deep-scan/jobs?limit=2").await, 2);
        let invalid = get(&app, "/api/v1/admin/deep-scan/jobs?limit=abc", &viewer).await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn job_detail_has_report_and_no_urls() {
        let state = AppState::default();
        let viewer = create_test_admin_session(&state, AdminRole::Viewer).await;
        let app = build_router(state.clone(), &[]);
        let job_id = queue_job(&state, "a", Utc::now()).await;
        let service = Uuid::new_v4();
        store::lease_job(&state.store, service, Utc::now())
            .await
            .unwrap()
            .unwrap();
        store::complete_job(
            &state.store,
            job_id,
            service,
            &AnalysisReport {
                verdict: Verdict::Suspicious,
                rule_verdict: Verdict::Suspicious,
                ai_verdict: Some(Verdict::Malicious),
                summary: "downloads a binary".into(),
                details: serde_json::json!({"network": ["example.org"]}),
            },
            Utc::now(),
        )
        .await
        .unwrap();

        let response = get(
            &app,
            &format!("/api/v1/admin/deep-scan/jobs/{job_id}"),
            &viewer,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let detail: serde_json::Value = body_json(response).await;
        assert_eq!(detail["state"], "done");
        assert_eq!(detail["verdict"], "suspicious");
        assert_eq!(detail["network_profile"], "proxied");
        assert_eq!(detail["report"]["summary"], "downloads a binary");
        assert_eq!(detail["report"]["ai_verdict"], "malicious");
        assert_eq!(detail["report"]["details"]["network"][0], "example.org");
        let submission = &detail["submissions"][0];
        assert_eq!(submission["admin_email"], "admin@example.org");
        assert_eq!(submission["source_url"], "https://example.org/install.sh");
        assert_eq!(submission["path"], "/tmp/install.sh");
        let rendered = detail.to_string();
        for forbidden in ["X-Amz", "upload_url", "presigned", "\"url\""] {
            assert!(!rendered.contains(forbidden), "{forbidden} in {rendered}");
        }
    }

    #[tokio::test]
    async fn unknown_or_invalid_job_ids_are_404_and_400() {
        let state = AppState::default();
        let viewer = create_test_admin_session(&state, AdminRole::Viewer).await;
        let app = build_router(state, &[]);
        let missing = get(
            &app,
            &format!("/api/v1/admin/deep-scan/jobs/{}", Uuid::new_v4()),
            &viewer,
        )
        .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let invalid = get(&app, "/api/v1/admin/deep-scan/jobs/not-a-uuid", &viewer).await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn openapi_schemas_match_the_wire_types() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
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
        let state = AppState::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (summary, detail) = runtime.block_on(async {
            let job_id = queue_job(&state, "a", Utc::now()).await;
            let service = Uuid::new_v4();
            store::lease_job(&state.store, service, Utc::now())
                .await
                .unwrap();
            store::complete_job(
                &state.store,
                job_id,
                service,
                &AnalysisReport {
                    verdict: Verdict::Clean,
                    rule_verdict: Verdict::Clean,
                    ai_verdict: None,
                    summary: String::new(),
                    details: serde_json::json!({}),
                },
                Utc::now(),
            )
            .await
            .unwrap();
            (
                serde_json::to_value(
                    store::list_jobs(&state.store, DEFAULT_TENANT, 1)
                        .await
                        .unwrap()
                        .remove(0),
                )
                .unwrap(),
                serde_json::to_value(
                    store::get_job(&state.store, DEFAULT_TENANT, job_id)
                        .await
                        .unwrap()
                        .unwrap(),
                )
                .unwrap(),
            )
        });
        let wire_keys = |value: &serde_json::Value| -> Vec<String> {
            let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            keys
        };
        assert_eq!(schema_keys("JobSummarySchema"), wire_keys(&summary));
        assert_eq!(schema_keys("JobDetailSchema"), wire_keys(&detail));
        assert_eq!(
            schema_keys("SubmissionInfoSchema"),
            wire_keys(&detail["submissions"][0])
        );
        assert_eq!(
            schema_keys("StoredReportSchema"),
            wire_keys(&detail["report"])
        );
    }
}
