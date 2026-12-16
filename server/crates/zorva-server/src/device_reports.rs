//! Ingestion of device reports that a device queued while it could not reach the server.
//!
//! The server records each report once per device and report ID, so a device can
//! replay its queue after a failure and receive the same acknowledgement again.
//! A report updates the current device state only when its observation time is
//! newer than the device's current `last_seen`. The device sets that time on each
//! sync and each report. An older report stays in the history without changing
//! the current state.

use std::collections::BTreeSet;

use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, State},
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::types::Json as SqlJson;
use uuid::Uuid;
use zorva_core::DeviceStatus;
use zorva_core::device_report::{
    DeviceReport, DeviceReportAck, DeviceReportBatch, ReportAck, ReportOutcome,
};
use zorva_core::{CheckId, CheckResult, DeviceId, DeviceState, ResolvedCheck};

use crate::{
    ApiError, AppState, DeviceStore, alerts, check_results_match_policy, exceptions, fleet,
    parse_device_id, raw_device, require_device_tls_identity, tls,
};
use crate::{alert_schedule, checks_store};

/// Most history entries returned for one device.
const HISTORY_LIMIT: usize = 100;

/// One stored report, kept in memory for tests and development.
#[derive(Debug, Clone)]
pub(crate) struct MemoryDeviceReport {
    report_id: Uuid,
    applied: bool,
    received_at: DateTime<Utc>,
    report: DeviceReport,
}

/// One report in the device history.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DeviceReportHistoryEntry {
    /// Report identifier chosen by the device.
    pub(crate) report_id: Uuid,
    /// Device clock time of the observation.
    pub(crate) observed_at: DateTime<Utc>,
    /// Server time when the report was first recorded.
    pub(crate) received_at: DateTime<Utc>,
    /// Whether this report changed the current device state when it arrived.
    pub(crate) applied: bool,
    /// Compact report content.
    pub(crate) report: DeviceReport,
}

/// The fields of the current device status that a report can change.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StatusUpdate {
    applied_policy_sequence: Option<u64>,
    last_seen: DateTime<Utc>,
    state: DeviceState,
    compliant: bool,
    check_results_complete: bool,
    check_policy_fingerprint: Option<String>,
    check_results: Vec<CheckResult>,
}

/// Whether a report's check results are a complete evaluation of the given policy.
pub(crate) fn report_is_complete(report: &DeviceReport, checks: &[ResolvedCheck]) -> bool {
    let claimed = report
        .check_results_complete
        .unwrap_or(!report.check_results.is_empty());
    let fingerprint_matches = report
        .check_policy_fingerprint
        .as_deref()
        .is_some_and(|observed| {
            zorva_core::check_policy_fingerprint(checks).is_ok_and(|expected| observed == expected)
        });
    claimed && fingerprint_matches && check_results_match_policy(checks, &report.check_results)
}

/// Accepts a batch of queued reports from an enrolled device.
///
/// # Errors
///
/// Returns [`ApiError`] when the device identity is not accepted, the batch is too large,
/// or storage fails. A failed batch can be sent again, because reports are idempotent.
#[utoipa::path(
    post, path = "/api/v1/reports", security(("device_certificate" = [])),
    request_body = crate::api_schema::DeviceReportBatchSchema,
    responses(
        (status = 200, description = "Acknowledgement for each report", body = crate::api_schema::DeviceReportAckSchema),
        (status = 401, description = "Device identity not accepted"),
        (status = 422, description = "Batch or report exceeds the size limits"),
        (status = 500, description = "Storage failure")
    )
)]
pub(crate) async fn ingest_reports(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    Json(batch): Json<DeviceReportBatch>,
) -> Result<Json<DeviceReportAck>, ApiError> {
    require_device_tls_identity(&state.store, batch.device_id, peer).await?;
    batch
        .validate()
        .map_err(|error| ApiError::Unprocessable(error.to_owned()))?;
    let received_at = Utc::now();
    let mut acks = Vec::with_capacity(zorva_core::device_report::MAX_REPORT_BATCH);
    for report in &batch.reports {
        let outcome = ingest_one(&state, batch.device_id, report, received_at).await?;
        acks.push(ReportAck {
            report_id: report.report_id,
            outcome,
        });
    }
    Ok(Json(DeviceReportAck { acks }))
}

async fn ingest_one(
    state: &AppState,
    device_id: DeviceId,
    report: &DeviceReport,
    received_at: DateTime<Utc>,
) -> Result<ReportOutcome, ApiError> {
    let store = &state.store;
    let device = raw_device(store, device_id).await?;
    let now = received_at;
    let desired =
        fleet::effective_policy_without_exceptions(store, device.id, &device.spec).await?;
    let complete = report_is_complete(report, &desired.checks);
    let results: Vec<CheckResult> = if complete {
        report.check_results.clone()
    } else {
        Vec::new()
    };
    let catalog = checks_store::device_catalog(store, device.id).await?;
    let excepted: BTreeSet<CheckId> =
        exceptions::active_excepted_map_for_device(store, device.id, now)
            .await?
            .into_keys()
            .collect();
    let status_times = checks_store::status_times(store, Some(device.id)).await?;
    let (computed, _) = checks_store::score_device_results(
        (device.id, device.platform),
        &results,
        &status_times,
        &catalog,
        &excepted,
        report.observed_at,
        now,
    );
    let state_value = if complete {
        computed
    } else {
        DeviceState::Stale
    };
    let update = StatusUpdate {
        applied_policy_sequence: report.applied_policy_sequence,
        last_seen: report.observed_at,
        state: state_value,
        compliant: state_value == DeviceState::Compliant,
        check_results_complete: complete,
        check_policy_fingerprint: report.check_policy_fingerprint.clone(),
        check_results: results,
    };
    let (outcome, transitions) = match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            record_memory(&mut guard, device_id, report, now, update)?
        }
        DeviceStore::Postgres(pool) => {
            record_postgres(pool, device_id, report, now, update).await?
        }
    };
    if !transitions.is_empty() {
        alerts::dispatch_check_transitions(
            store,
            &state.escrow_master_key,
            device_id,
            &transitions,
            &catalog,
            &excepted,
            now,
        );
    }
    Ok(outcome)
}

type Recorded = (ReportOutcome, Vec<checks_store::CheckTransition>);

impl StatusUpdate {
    fn apply(self, status: &mut DeviceStatus) {
        status.applied_policy_sequence = self.applied_policy_sequence;
        status.last_seen = self.last_seen;
        status.state = self.state;
        status.compliant = self.compliant;
        status.check_results_complete = Some(self.check_results_complete);
        status.check_policy_fingerprint = self.check_policy_fingerprint;
        status.check_results = self.check_results;
    }
}

fn record_memory(
    guard: &mut crate::MemoryStore,
    id: DeviceId,
    report: &DeviceReport,
    received_at: DateTime<Utc>,
    update: StatusUpdate,
) -> Result<Recorded, ApiError> {
    let device = guard.devices.get_mut(&id).ok_or(ApiError::Internal)?;
    let status = &mut device.record.status;
    let history = guard.device_reports.entry(id).or_default();
    if history.iter().any(|row| row.report_id == report.report_id) {
        return Ok((ReportOutcome::Duplicate, Vec::new()));
    }
    let applied = report.observed_at > status.last_seen;
    history.push(MemoryDeviceReport {
        report_id: report.report_id,
        applied,
        received_at,
        report: report.clone(),
    });
    if !applied {
        return Ok((ReportOutcome::Recorded, Vec::new()));
    }
    let previous = device.last_confirmed_check_state.unwrap_or(status.state);
    let confirmed = if update.check_results_complete {
        update.state
    } else {
        previous
    };
    device.last_confirmed_check_state = Some(confirmed);
    if previous != confirmed {
        if confirmed == DeviceState::NonCompliant {
            alert_schedule::enqueue_noncompliant_memory(
                &mut guard.alerts,
                id,
                device.policy_sequence,
                received_at,
            );
        } else if previous == DeviceState::NonCompliant {
            alert_schedule::cancel_noncompliant_memory(&mut guard.alerts, id, received_at);
        }
    }
    update.apply(status);
    let results = status.check_results.clone();
    if status.check_results_complete == Some(true) {
        let keep = |(device, check): &(DeviceId, CheckId)| {
            *device != id || results.iter().any(|r| r.check_id == *check)
        };
        guard.checks.latest.retain(|key, _| keep(key));
        guard.checks.status_since.retain(|key, _| keep(key));
    }
    Ok((
        ReportOutcome::Applied,
        checks_store::record_memory_checks(guard, id, &results, received_at),
    ))
}

// Serialize updates per device. The deduplication record, materialized checks and
// current status must all commit before an acknowledgement or an alert can escape.
async fn record_postgres(
    pool: &sqlx::PgPool,
    id: DeviceId,
    report: &DeviceReport,
    received_at: DateTime<Utc>,
    update: StatusUpdate,
) -> Result<Recorded, ApiError> {
    let mut tx = pool.begin().await.map_err(|e| database_error(&e))?;
    let (SqlJson(mut status), previous, sequence) = sqlx::query_as::<_, (SqlJson<DeviceStatus>, String, i64)>(
        "SELECT status, COALESCE(status->>'_last_confirmed_check_state', status->>'state'), policy_sequence FROM devices WHERE id = $1 FOR UPDATE",
    )
    .bind(id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| database_error(&e))?;
    let applied = report.observed_at > status.last_seen;
    let inserted = sqlx::query(
        "INSERT INTO device_reports (device_id, report_id, observed_at, received_at, applied, report)
         VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (device_id, report_id) DO NOTHING")
        .bind(id.as_uuid()).bind(report.report_id).bind(report.observed_at)
        .bind(received_at).bind(applied).bind(SqlJson(report))
        .execute(&mut *tx).await.map_err(|e| database_error(&e))?;
    let outcome = if inserted.rows_affected() == 0 {
        (ReportOutcome::Duplicate, Vec::new())
    } else if !applied {
        (ReportOutcome::Recorded, Vec::new())
    } else {
        update.apply(&mut status);
        let changes =
            checks_store::record_postgres_checks(&mut tx, id, &status.check_results, received_at)
                .await?;
        if status.check_results_complete == Some(true) {
            let ids: Vec<_> = status
                .check_results
                .iter()
                .map(|r| r.check_id.as_str())
                .collect();
            sqlx::query(
                "DELETE FROM check_results WHERE device_id = $1 AND NOT (check_id = ANY($2))",
            )
            .bind(id.as_uuid())
            .bind(ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| database_error(&e))?;
        }
        let confirmed = if status.check_results_complete == Some(true) {
            status.state.as_str()
        } else {
            &previous
        };
        if previous != confirmed {
            if confirmed == "non_compliant" {
                alert_schedule::enqueue_noncompliant_postgres(
                    &mut tx,
                    id,
                    u64::try_from(sequence).map_err(|_| ApiError::Internal)?,
                    received_at,
                )
                .await?;
            } else if previous == "non_compliant" {
                alert_schedule::cancel_noncompliant_postgres(&mut tx, id, received_at).await?;
            }
        }
        sqlx::query("UPDATE devices SET status = jsonb_set($2::jsonb, '{_last_confirmed_check_state}', to_jsonb($3::text), true), updated_at = now() WHERE id = $1")
            .bind(id.as_uuid())
            .bind(SqlJson(&status))
            .bind(confirmed)
            .execute(&mut *tx)
            .await
            .map_err(|e| database_error(&e))?;
        (ReportOutcome::Applied, changes)
    };
    tx.commit().await.map_err(|e| database_error(&e))?;
    Ok(outcome)
}

/// Lists the newest reports of a device, by observation time.
///
/// # Errors
///
/// Returns [`ApiError`] for an invalid identifier, an unknown device or a storage failure.
#[utoipa::path(
    get, path = "/api/v1/devices/{id}/reports", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses(
        (status = 200, description = "Recent device reports, newest observation first", body = [crate::api_schema::DeviceReportHistorySchema]),
        (status = 400, description = "Invalid device UUID"),
        (status = 401, description = "Missing administrator session"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Storage failure")
    )
)]
pub(crate) async fn list_history(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Vec<DeviceReportHistoryEntry>>, ApiError> {
    let device_id = parse_device_id(&id)?;
    // The device lookup returns 404 for an unknown identifier.
    raw_device(&state.store, device_id).await?;
    let entries = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let mut entries: Vec<DeviceReportHistoryEntry> = guard
                .device_reports
                .get(&device_id)
                .map_or_else(Vec::new, |reports| {
                    reports
                        .iter()
                        .map(|stored| DeviceReportHistoryEntry {
                            report_id: stored.report_id,
                            observed_at: stored.report.observed_at,
                            received_at: stored.received_at,
                            applied: stored.applied,
                            report: stored.report.clone(),
                        })
                        .collect()
                });
            entries.sort_by(|a, b| {
                (b.observed_at, b.received_at).cmp(&(a.observed_at, a.received_at))
            });
            entries.truncate(HISTORY_LIMIT);
            entries
        }
        DeviceStore::Postgres(pool) => sqlx::query_as::<
            _,
            (
                Uuid,
                DateTime<Utc>,
                DateTime<Utc>,
                bool,
                SqlJson<DeviceReport>,
            ),
        >(
            "SELECT report_id, observed_at, received_at, applied, report
             FROM device_reports WHERE device_id = $1
             ORDER BY observed_at DESC, received_at DESC LIMIT $2",
        )
        .bind(device_id.as_uuid())
        .bind(i64::try_from(HISTORY_LIMIT).unwrap_or(i64::MAX))
        .fetch_all(pool)
        .await
        .map_err(|error| database_error(&error))?
        .into_iter()
        .map(
            |(report_id, observed_at, received_at, applied, SqlJson(report))| {
                DeviceReportHistoryEntry {
                    report_id,
                    observed_at,
                    received_at,
                    applied,
                    report,
                }
            },
        )
        .collect(),
    };
    Ok(Json(entries))
}

fn database_error(error: &sqlx::Error) -> ApiError {
    tracing::error!(%error, "device report database error");
    ApiError::Internal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use crate::tests::{
        assign_test_result_policy, build_test_sync_req, enroll_test_peer, post_json_with_peer,
        test_sync,
    };
    use axum::{Router, http::StatusCode, response::Response};
    use chrono::TimeZone as _;
    use zorva_core::{CheckMode, CheckStatus, EnforcementOutcome};

    const CHECK: &str = "packages.repo_signatures";

    fn at(hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, hour, minute, 0).unwrap()
    }

    fn check_result(status: CheckStatus, observed: DateTime<Utc>) -> CheckResult {
        CheckResult {
            check_id: CheckId::parse(CHECK).unwrap(),
            status,
            mode: CheckMode::Report,
            enforcement: EnforcementOutcome::NotAttempted,
            summary: "Repository signature check".to_owned(),
            details: None,
            remediation_hint: None,
            evaluated_at: observed,
            duration_ms: 1,
        }
    }

    /// Enrolls a Fedora device whose policy has one check. A sync at 08:00 sets the
    /// current state to a passing check.
    async fn synced_device(
        state: &AppState,
        app: &Router,
    ) -> (DeviceId, axum::extract::ConnectInfo<tls::TlsPeer>) {
        let device = DeviceId::new();
        let peer = enroll_test_peer(app, device, "report-fixture").await;
        let mut request = build_test_sync_req(device, "report-fixture");
        request.status.last_seen = at(8, 0);
        request.status.check_results = vec![check_result(CheckStatus::Pass, at(8, 0))];
        assign_test_result_policy(state, &mut request).await;
        assert_eq!(
            test_sync(app, peer.clone(), &request).await.status(),
            StatusCode::OK
        );
        (device, peer)
    }

    fn report(
        seed: u128,
        observed: DateTime<Utc>,
        fingerprint: &str,
        status: CheckStatus,
    ) -> DeviceReport {
        DeviceReport {
            report_id: Uuid::from_u128(seed),
            observed_at: observed,
            state: DeviceState::AtRisk,
            compliant: false,
            applied_policy_sequence: Some(1),
            check_results_complete: Some(true),
            check_policy_fingerprint: Some(fingerprint.to_owned()),
            check_results: vec![check_result(status, observed)],
            dropped_before: 0,
        }
    }

    async fn fingerprint(state: &AppState, device: DeviceId) -> String {
        let spec = raw_device(&state.store, device).await.unwrap().spec;
        zorva_core::check_policy_fingerprint(&spec.checks).unwrap()
    }

    async fn deliver(
        app: &Router,
        peer: Option<axum::extract::ConnectInfo<tls::TlsPeer>>,
        batch: &DeviceReportBatch,
    ) -> Response {
        post_json_with_peer(app, "/api/v1/reports", batch, peer).await
    }

    async fn ack_outcomes(response: Response) -> Vec<(u128, ReportOutcome)> {
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let ack: DeviceReportAck = serde_json::from_slice(&body).unwrap();
        ack.acks
            .iter()
            .map(|a| (a.report_id.as_u128(), a.outcome))
            .collect()
    }

    async fn current_check(
        state: &AppState,
        device: DeviceId,
    ) -> (DateTime<Utc>, Vec<CheckStatus>) {
        let record = raw_device(&state.store, device).await.unwrap();
        (
            record.status.last_seen,
            record
                .status
                .check_results
                .iter()
                .map(|r| r.status)
                .collect(),
        )
    }

    async fn history_ids(state: &AppState, device: DeviceId) -> Vec<(u128, bool)> {
        let Json(entries) = list_history(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        entries
            .iter()
            .map(|e| (e.report_id.as_u128(), e.applied))
            .collect()
    }

    #[tokio::test]
    async fn a_newer_report_updates_the_current_state_and_is_recorded_as_applied() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (device, peer) = synced_device(&state, &app).await;
        let fp = fingerprint(&state, device).await;

        let batch = DeviceReportBatch {
            device_id: device,
            reports: vec![report(1, at(8, 30), &fp, CheckStatus::Fail)],
        };
        assert_eq!(
            ack_outcomes(deliver(&app, Some(peer), &batch).await).await,
            [(1, ReportOutcome::Applied)]
        );

        let (last_seen, statuses) = current_check(&state, device).await;
        assert_eq!(last_seen, at(8, 30));
        assert_eq!(statuses, [CheckStatus::Fail]);
        assert_eq!(history_ids(&state, device).await, [(1, true)]);
    }

    #[tokio::test]
    async fn a_stale_report_is_kept_in_history_and_does_not_replace_current_results() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (device, peer) = synced_device(&state, &app).await;
        let fp = fingerprint(&state, device).await;

        let batch = DeviceReportBatch {
            device_id: device,
            reports: vec![report(2, at(7, 0), &fp, CheckStatus::Fail)],
        };
        assert_eq!(
            ack_outcomes(deliver(&app, Some(peer), &batch).await).await,
            [(2, ReportOutcome::Recorded)]
        );

        let (last_seen, statuses) = current_check(&state, device).await;
        assert_eq!(last_seen, at(8, 0));
        assert_eq!(statuses, [CheckStatus::Pass]);
        assert_eq!(history_ids(&state, device).await, [(2, false)]);
    }

    #[tokio::test]
    async fn out_of_order_replays_twice_keep_one_entry_per_report_and_the_newest_state() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (device, peer) = synced_device(&state, &app).await;
        let fp = fingerprint(&state, device).await;
        let early = report(10, at(8, 10), &fp, CheckStatus::Fail);
        let middle = report(11, at(8, 20), &fp, CheckStatus::Pass);
        let late = report(12, at(8, 30), &fp, CheckStatus::Fail);

        // First delivery arrives out of order: the newest report is applied first.
        let first = DeviceReportBatch {
            device_id: device,
            reports: vec![late.clone(), early.clone(), middle.clone()],
        };
        assert_eq!(
            ack_outcomes(deliver(&app, Some(peer.clone()), &first).await).await,
            [
                (12, ReportOutcome::Applied),
                (10, ReportOutcome::Recorded),
                (11, ReportOutcome::Recorded)
            ]
        );
        // The second replay of the same queue changes nothing.
        let replay = DeviceReportBatch {
            device_id: device,
            reports: vec![early, middle, late],
        };
        for _ in 0..2 {
            assert_eq!(
                ack_outcomes(deliver(&app, Some(peer.clone()), &replay).await).await,
                [
                    (10, ReportOutcome::Duplicate),
                    (11, ReportOutcome::Duplicate),
                    (12, ReportOutcome::Duplicate)
                ]
            );
        }

        assert_eq!(
            history_ids(&state, device).await,
            [(12, true), (11, false), (10, false)],
            "history holds each report once, newest observation first"
        );
        let (last_seen, statuses) = current_check(&state, device).await;
        assert_eq!(last_seen, at(8, 30));
        assert_eq!(
            statuses,
            [CheckStatus::Fail],
            "the newest observation decides the latest state"
        );
    }

    #[tokio::test]
    async fn a_report_for_another_policy_is_stored_as_incomplete_and_clears_results() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (device, peer) = synced_device(&state, &app).await;

        let batch = DeviceReportBatch {
            device_id: device,
            reports: vec![report(
                20,
                at(8, 40),
                "sha256:other-policy",
                CheckStatus::Pass,
            )],
        };
        assert_eq!(
            ack_outcomes(deliver(&app, Some(peer), &batch).await).await,
            [(20, ReportOutcome::Applied)]
        );

        let record = raw_device(&state.store, device).await.unwrap();
        assert_eq!(record.status.state, DeviceState::Stale);
        assert_eq!(record.status.check_results_complete, Some(false));
        assert_eq!(record.status.check_results, []);
    }

    #[tokio::test]
    async fn oversized_batches_are_rejected_before_anything_is_stored() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (device, peer) = synced_device(&state, &app).await;
        let fp = fingerprint(&state, device).await;
        let batch = DeviceReportBatch {
            device_id: device,
            reports: (1..=33)
                .map(|seed| report(seed, at(8, 30), &fp, CheckStatus::Fail))
                .collect(),
        };
        assert_eq!(
            deliver(&app, Some(peer), &batch).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(history_ids(&state, device).await, []);
    }

    #[tokio::test]
    async fn reports_require_the_device_tls_identity() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (device, _peer) = synced_device(&state, &app).await;
        let fp = fingerprint(&state, device).await;
        let batch = DeviceReportBatch {
            device_id: device,
            reports: vec![report(30, at(8, 30), &fp, CheckStatus::Fail)],
        };
        let response = deliver(&app, None, &batch).await;
        assert_ne!(response.status(), StatusCode::OK);
        assert_eq!(history_ids(&state, device).await, []);
    }

    #[tokio::test]
    async fn history_for_an_unknown_device_is_not_found() {
        let state = AppState::default();
        let error = list_history(State(state), Path(DeviceId::new().to_string()))
            .await
            .unwrap_err();
        assert!(matches!(error, ApiError::NotFound(_)));
    }

    async fn alert_lifecycle(state: &AppState) {
        use crate::alert_schedule::tests::pending_noncompliance_count;
        let app = build_router(state.clone(), &[]);
        let (id, _) = synced_device(state, &app).await;
        let fp = fingerprint(state, id).await;
        for (minute, verdict, expected) in [
            (1, DeviceState::NonCompliant, 1),
            (2, DeviceState::Stale, 1),
            (3, DeviceState::Compliant, 0),
            (4, DeviceState::NonCompliant, 1),
        ] {
            let now = Utc::now();
            let evidence = report(minute.into(), at(9, minute), &fp, CheckStatus::Pass);
            let update = StatusUpdate {
                last_seen: evidence.observed_at,
                applied_policy_sequence: Some(2),
                state: verdict,
                compliant: verdict == DeviceState::Compliant,
                check_results_complete: verdict != DeviceState::Stale,
                check_policy_fingerprint: Some(fp.clone()),
                check_results: Vec::new(),
            };
            match &state.store {
                DeviceStore::Memory(mem) => {
                    record_memory(&mut *mem.write().await, id, &evidence, now, update)
                }
                DeviceStore::Postgres(pool) => {
                    record_postgres(pool, id, &evidence, now, update).await
                }
            }
            .unwrap();
            assert_eq!(
                pending_noncompliance_count(&state.store, id).await,
                expected
            );
            let active = alert_schedule::scheduled_source_current(
                &state.store,
                &format!("non_compliant:{id}"),
                None,
                now,
            )
            .await
            .unwrap();
            assert_eq!(active, Some(expected == 1));
        }
    }

    #[tokio::test]
    async fn incomplete_report_preserves_pending_noncompliance_until_recovery() {
        alert_lifecycle(&AppState::default()).await;
    }

    async fn simultaneous_retries(state: &AppState) {
        let app = build_router(state.clone(), &[]);
        let (device, _) = synced_device(state, &app).await;
        let fp = fingerprint(state, device).await;
        let mut latest = report(72, at(9, 0), &fp, CheckStatus::Fail);
        latest.applied_policy_sequence = Some(2);
        let older = report(71, at(8, 55), &fp, CheckStatus::Pass);
        let now = Utc::now();
        let (first, second, delayed) = tokio::join!(
            ingest_one(state, device, &latest, now),
            ingest_one(state, device, &latest, now),
            ingest_one(state, device, &older, now)
        );
        let outcomes = [first.unwrap(), second.unwrap()];
        assert!(outcomes.contains(&ReportOutcome::Duplicate));
        assert!(outcomes.contains(&ReportOutcome::Applied));
        assert_ne!(delayed.unwrap(), ReportOutcome::Duplicate);
        assert_eq!(history_ids(state, device).await.len(), 2);
        let current = raw_device(&state.store, device).await.unwrap();
        assert_eq!(current.status.applied_policy_sequence, Some(2));
        assert_eq!(
            current_check(state, device).await,
            (at(9, 0), vec![CheckStatus::Fail])
        );
    }

    #[tokio::test]
    async fn concurrent_retries_cannot_replace_newer_results() {
        simultaneous_retries(&AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_reports_are_deduplicated_and_ordered_by_observation() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        simultaneous_retries(&state).await;
        alert_lifecycle(&state).await;
        let app = build_router(state.clone(), &[]);
        let (device, peer) = synced_device(&state, &app).await;
        let fp = fingerprint(&state, device).await;
        let batch = DeviceReportBatch {
            device_id: device,
            reports: vec![
                report(40, at(8, 50), &fp, CheckStatus::Fail),
                report(41, at(7, 50), &fp, CheckStatus::Pass),
            ],
        };
        assert_eq!(
            ack_outcomes(deliver(&app, Some(peer.clone()), &batch).await).await,
            [(40, ReportOutcome::Applied), (41, ReportOutcome::Recorded)]
        );
        assert_eq!(
            ack_outcomes(deliver(&app, Some(peer), &batch).await).await,
            [
                (40, ReportOutcome::Duplicate),
                (41, ReportOutcome::Duplicate)
            ]
        );
        assert_eq!(history_ids(&state, device).await, [(40, true), (41, false)]);
        let (last_seen, statuses) = current_check(&state, device).await;
        assert_eq!(last_seen, at(8, 50));
        assert_eq!(statuses, [CheckStatus::Fail]);
    }
}
