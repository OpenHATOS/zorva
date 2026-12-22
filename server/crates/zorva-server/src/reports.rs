use crate::{ApiError, AppState};
use axum::{
    Extension, Json,
    extract::{Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use zorva_core::{
    AdminSessionInfo, InsuranceQuestionResult, evaluate_insurance_questionnaire,
    render_compliance_csv, render_compliance_pdf,
};

/// Query parameters for `GET /api/v1/reports/compliance`.
#[derive(Debug, Deserialize)]
pub(crate) struct ComplianceExportQuery {
    #[serde(default = "default_format")]
    format: String,
}

fn default_format() -> String {
    "csv".to_owned()
}

/// `GET /api/v1/reports/compliance?format=csv|pdf` — admin-only fleet compliance export.
///
/// # Errors
///
/// Returns [`ApiError`] if `format` is invalid or report assembly fails.
#[utoipa::path(
    get, path = "/api/v1/reports/compliance", security(("admin_session" = [])),
    params(("format" = Option<String>, Query, description = "Report format: csv (default) or pdf")),
    responses(
        (status = 200, description = "Fleet compliance report", content(
            (String = "text/csv"), (String = "application/pdf")
        )),
        (status = 400, description = "Unsupported format"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Report assembly failure")
    )
)]
pub(crate) async fn export_compliance_report(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Query(query): Query<ComplianceExportQuery>,
) -> Result<Response, ApiError> {
    let (input, _) =
        crate::checks_store::build_compliance_report_input_for_tenant(&state, tenant.tenant_id)
            .await?;
    match query.format.trim().to_ascii_lowercase().as_str() {
        "csv" => {
            let body = render_compliance_csv(&input);
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"mdm-compliance-report.csv\"",
                    ),
                ],
                body,
            )
                .into_response())
        }
        "pdf" => {
            let body = render_compliance_pdf(&input);
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/pdf"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"mdm-compliance-report.pdf\"",
                    ),
                ],
                body,
            )
                .into_response())
        }
        other => Err(ApiError::BadRequest(format!(
            "unsupported export format '{other}' (expected csv or pdf)"
        ))),
    }
}

/// `GET /api/v1/reports/questionnaire` — evaluates cyber-insurance questions against fleet checks.
///
/// # Errors
///
/// Returns [`ApiError`] if report assembly fails.
#[utoipa::path(
    get, path = "/api/v1/reports/questionnaire", security(("admin_session" = [])),
    responses(
        (status = 200, description = "Insurance questions evaluated against fleet checks", body = [crate::api_schema::InsuranceQuestionResultSchema]),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Report assembly failure")
    )
)]
pub(crate) async fn get_insurance_questionnaire(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<InsuranceQuestionResult>>, ApiError> {
    let (input, _) =
        crate::checks_store::build_compliance_report_input_for_tenant(&state, tenant.tenant_id)
            .await?;
    Ok(Json(evaluate_insurance_questionnaire(&input.devices)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, checks_store::persist_check_results};
    use axum::{body::Body, http::Request};
    use chrono::Utc;
    use tower::ServiceExt;
    use zorva_core::{AdminRole, CheckId, CheckMode, CheckResult, DeviceId, EnforcementOutcome};

    #[tokio::test]
    async fn exports_csv_and_pdf_compliance_reports_and_questionnaire() {
        verify_report_exports(AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_exports_csv_pdf_and_questionnaire_from_device_results() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("migrated test database");
        verify_report_exports(state).await;
    }

    fn assert_media_type(response: &Response, expected: &str) {
        let actual = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
        assert_eq!(actual.split(';').next().unwrap(), expected);
    }

    async fn verify_report_exports(state: AppState) {
        let app = build_router(state.clone(), &[]);
        let (cookie, _csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Viewer).await;
        let device_id = DeviceId::new();
        crate::tests::register_test_device(&app, device_id, "report-host-01").await;
        let now = Utc::now();
        persist_check_results(
            &state.store,
            device_id,
            &[CheckResult {
                check_id: CheckId::parse("disk.root_encrypted").expect("id"),
                status: zorva_core::CheckStatus::Pass,
                mode: CheckMode::Enforce,
                enforcement: EnforcementOutcome::NotAttempted,
                summary: "LUKS2 encrypted".to_owned(),
                details: None,
                remediation_hint: None,
                evaluated_at: now,
                duration_ms: 4,
            }],
            now,
        )
        .await
        .expect("persist check result");

        crate::tests::register_test_device(&app, DeviceId::new(), "report-unchecked-fixture").await;

        let csv_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/reports/compliance?format=csv")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(csv_resp.status(), StatusCode::OK);
        assert_media_type(&csv_resp, "text/csv");
        let csv_bytes = axum::body::to_bytes(csv_resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let csv_str = String::from_utf8_lossy(&csv_bytes);
        assert!(csv_str.lines().any(|line| line.contains("report-host-01")
            && line.contains("disk.root_encrypted")
            && line.contains("LUKS2 encrypted")));
        assert!(csv_str.contains(zorva_core::COMPLIANCE_DISCLAIMER));

        let pdf_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/reports/compliance?format=pdf")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(pdf_resp.status(), StatusCode::OK);
        assert_media_type(&pdf_resp, "application/pdf");
        let pdf_bytes = axum::body::to_bytes(pdf_resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        assert!(pdf_bytes.starts_with(b"%PDF-1.4"));
        assert!(String::from_utf8_lossy(&pdf_bytes).contains("report-host-01"));

        let q_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/reports/questionnaire")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(q_resp.status(), StatusCode::OK);
        let q_bytes = axum::body::to_bytes(q_resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let qs: Vec<InsuranceQuestionResult> = serde_json::from_slice(&q_bytes).expect("parse");
        assert_eq!(qs[0].answer, zorva_core::InsuranceAnswer::Unknown);
        for hostname in ["report-unchecked-fixture", "report-host-01"] {
            assert!(qs[0].unknown_hostnames.iter().any(|name| name == hostname));
            assert!(!qs[0].failing_hostnames.iter().any(|name| name == hostname));
        }
    }
}
