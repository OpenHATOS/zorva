use crate::{ApiError, AppState, DeviceStore, checks_store};
use axum::{
    Extension, Json,
    extract::{Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use mdm_core::{
    AdminSessionInfo, CheckException, CheckId, CheckResult, ComplianceReportDeviceRow,
    ComplianceReportInput, InsuranceQuestionResult, evaluate_insurance_questionnaire,
    render_compliance_csv, render_compliance_pdf, resolve_excepted_checks_for_device,
};
use serde::Deserialize;
use std::collections::BTreeSet;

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
pub(crate) async fn export_compliance_report(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Query(query): Query<ComplianceExportQuery>,
) -> Result<Response, ApiError> {
    let input = build_compliance_report_input(&state.store).await?;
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
pub(crate) async fn get_insurance_questionnaire(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
) -> Result<Json<Vec<InsuranceQuestionResult>>, ApiError> {
    let input = build_compliance_report_input(&state.store).await?;
    Ok(Json(evaluate_insurance_questionnaire(&input.devices)))
}

async fn build_compliance_report_input(
    store: &DeviceStore,
) -> Result<ComplianceReportInput, ApiError> {
    let now = Utc::now();
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let all_exceptions: Vec<CheckException> =
                guard.exceptions.exceptions.values().cloned().collect();
            let mut rows = Vec::with_capacity(guard.devices.len());
            let mut score_sum = 0_u64;

            for rec in guard.devices.values() {
                let latest: Vec<CheckResult> = guard
                    .checks
                    .latest
                    .iter()
                    .filter(|((did, _), _)| *did == rec.record.id)
                    .map(|(_, r)| r.clone())
                    .collect();
                let effective = if latest.is_empty() {
                    rec.record.status.check_results.clone()
                } else {
                    latest
                };
                let group_ids: Vec<String> = guard
                    .fleet
                    .groups
                    .values()
                    .filter(|g| g.device_ids.contains(&rec.record.id))
                    .map(|g| g.group_id.clone())
                    .collect();
                let excepted_map = resolve_excepted_checks_for_device(
                    &all_exceptions,
                    rec.record.id,
                    &group_ids,
                    now,
                );
                let excepted_ids: BTreeSet<CheckId> = excepted_map.keys().cloned().collect();
                let active_exceptions: Vec<CheckException> = all_exceptions
                    .iter()
                    .filter(|e| {
                        excepted_ids.contains(&e.check_id)
                            && mdm_core::exception_applies_to_device(
                                e,
                                rec.record.id,
                                &group_ids,
                                now,
                            )
                    })
                    .cloned()
                    .collect();

                let (dev_state, dev_score) = checks_store::score_device_results(
                    &effective,
                    &guard.checks.catalog,
                    &excepted_ids,
                    rec.record.status.last_seen,
                    now,
                );
                score_sum = score_sum.saturating_add(u64::from(dev_score));

                let (pack_id, pack_version) =
                    guard.packs.assignments.get(&rec.record.id).map_or_else(
                        || ("unassigned".to_owned(), "0".to_owned()),
                        |a| (a.pack_id.clone(), a.pack_version.clone()),
                    );

                rows.push(ComplianceReportDeviceRow {
                    device_id: rec.record.id,
                    hostname: rec.record.hostname.clone(),
                    state: dev_state,
                    score: dev_score,
                    pack_id,
                    pack_version,
                    check_results: effective,
                    active_exceptions,
                });
            }

            rows.sort_by(|a, b| a.hostname.cmp(&b.hostname));
            let fleet_score = score_sum
                .checked_div(rows.len() as u64)
                .map_or(100, |v| u8::try_from(v).unwrap_or(100));

            Ok(ComplianceReportInput {
                generated_at: now,
                fleet_score,
                devices: rows,
            })
        }
        DeviceStore::Postgres(_) => Ok(ComplianceReportInput {
            generated_at: now,
            fleet_score: 100,
            devices: Vec::new(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use axum::{body::Body, http::Request};
    use mdm_core::{AdminRole, CheckMode, DeviceId, EnforcementOutcome};
    use tower::ServiceExt;

    #[tokio::test]
    async fn exports_csv_and_pdf_compliance_reports_and_questionnaire() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Viewer).await;
        let device_id = DeviceId::new();
        crate::tests::register_test_device(&app, device_id, "report-host-01").await;

        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            let cid = CheckId::parse("disk.root_encrypted").expect("id");
            guard.checks.latest.insert(
                (device_id, cid.clone()),
                CheckResult {
                    check_id: cid,
                    status: mdm_core::CheckStatus::Pass,
                    mode: CheckMode::Enforce,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "LUKS2 encrypted".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: Utc::now(),
                    duration_ms: 4,
                },
            );
        }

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
        let csv_bytes = axum::body::to_bytes(csv_resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let csv_str = String::from_utf8_lossy(&csv_bytes);
        assert!(csv_str.contains("report-host-01"));
        assert!(csv_str.contains(mdm_core::COMPLIANCE_DISCLAIMER));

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
        let pdf_bytes = axum::body::to_bytes(pdf_resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        assert!(pdf_bytes.starts_with(b"%PDF-1.4"));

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
        assert_eq!(qs[0].answer, mdm_core::InsuranceAnswer::Yes);
    }
}
