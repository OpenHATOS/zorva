use crate::{ApiError, AppState, DeviceStore};
use axum::Json;
use axum::extract::{Path, State};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;
use zorva_core::{
    CheckDefinition, CheckHistoryEntry, CheckId, CheckMode, CheckResult, CheckStatus,
    ComplianceReportDeviceRow, ComplianceReportInput, DeviceChecksResponse, DeviceId, DeviceState,
    FailingCheckCount, FleetComplianceReport, FleetStateCounts, Severity,
    compute_device_compliance,
};

/// Default retention window for append-only `check_result_changes` history.
pub const DEFAULT_CHECK_HISTORY_RETENTION_DAYS: i64 = 400;
/// Default stale device threshold in days (`RFC-0002 § 8`).
pub const DEFAULT_STALE_DEVICE_DAYS: i64 = 7;

/// In-memory check persistence state mirrored alongside PostgreSQL.
#[derive(Debug, Default)]
pub(crate) struct MemoryChecksState {
    pub(crate) catalog: BTreeMap<CheckId, CheckDefinition>,
    pub(crate) device_catalogs: HashMap<DeviceId, BTreeMap<CheckId, CheckDefinition>>,
    pub(crate) latest: HashMap<(DeviceId, CheckId), CheckResult>,
    pub(crate) status_since: HashMap<(DeviceId, CheckId), (CheckStatus, CheckMode, DateTime<Utc>)>,
    pub(crate) history: HashMap<(DeviceId, CheckId), Vec<CheckHistoryEntry>>,
}

pub(crate) async fn store_device_catalog(
    store: &DeviceStore,
    device: DeviceId,
    definitions: Vec<CheckDefinition>,
) -> Result<(), ApiError> {
    if definitions.is_empty() {
        return Ok(());
    }
    match store {
        DeviceStore::Memory(mem) => {
            let catalog = definitions
                .into_iter()
                .map(|def| (def.id.clone(), def))
                .collect();
            mem.write()
                .await
                .checks
                .device_catalogs
                .insert(device, catalog);
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO device_check_catalogs (device_id, definitions) VALUES ($1, $2)
                 ON CONFLICT (device_id) DO UPDATE SET definitions = EXCLUDED.definitions
                 WHERE device_check_catalogs.definitions IS DISTINCT FROM EXCLUDED.definitions",
            )
            .bind(device.as_uuid())
            .bind(sqlx::types::Json(definitions))
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(())
}

pub(crate) async fn postgres_device_catalog(
    connection: &mut sqlx::PgConnection,
    device: DeviceId,
) -> Result<BTreeMap<CheckId, CheckDefinition>, ApiError> {
    let definitions = sqlx::query_scalar::<_, sqlx::types::Json<Vec<CheckDefinition>>>(
        "SELECT definitions FROM device_check_catalogs WHERE device_id = $1",
    )
    .bind(device.as_uuid())
    .fetch_optional(connection)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(definitions.map_or_else(BTreeMap::new, |definitions| {
        definitions
            .0
            .into_iter()
            .map(|def| (def.id.clone(), def))
            .collect()
    }))
}

/// Loads the catalog reported by this device, with any in-memory baseline definitions.
pub(crate) async fn device_catalog(
    store: &DeviceStore,
    device: DeviceId,
) -> Result<BTreeMap<CheckId, CheckDefinition>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let mut catalog = guard.checks.catalog.clone();
            if let Some(definitions) = guard.checks.device_catalogs.get(&device) {
                catalog.extend(definitions.clone());
            }
            Ok(catalog)
        }
        DeviceStore::Postgres(pool) => {
            let mut connection = pool.acquire().await.map_err(|_| ApiError::Internal)?;
            postgres_device_catalog(&mut connection, device).await
        }
    }
}

/// Prior state needed to detect check and enforcement transitions.
#[derive(Debug)]
pub(crate) struct CheckTransition {
    pub result: CheckResult,
    pub previous_status: Option<CheckStatus>,
    pub previous_enforcement: Option<zorva_core::EnforcementOutcome>,
}

fn unavailable(status: CheckStatus, mode: CheckMode) -> bool {
    mode != CheckMode::Off && matches!(status, CheckStatus::Error | CheckStatus::Unknown)
}

/// Persists `results` for `device_id`, appending to `check_result_changes` only on status change.
pub(crate) async fn persist_check_results(
    store: &DeviceStore,
    device_id: DeviceId,
    results: &[CheckResult],
    now: DateTime<Utc>,
) -> Result<Vec<CheckTransition>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            Ok(record_memory_checks(&mut guard, device_id, results, now))
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let changes = record_postgres_checks(&mut tx, device_id, results, now).await?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            Ok(changes)
        }
    }
}

pub(crate) fn record_memory_checks(
    guard: &mut crate::MemoryStore,
    device_id: DeviceId,
    results: &[CheckResult],
    now: DateTime<Utc>,
) -> Vec<CheckTransition> {
    let mut transitions = Vec::with_capacity(results.len());
    for result in results {
        let key = (device_id, result.check_id.clone());
        let previous = guard.checks.latest.get(&key);
        let prev_status = previous.map(|prev| prev.status);
        let previous_enforcement = previous.map(|prev| prev.enforcement.clone());
        transitions.push(CheckTransition {
            result: result.clone(),
            previous_status: prev_status,
            previous_enforcement,
        });
        let since = guard
            .checks
            .status_since
            .get(&key)
            .filter(|(status, mode, _)| {
                unavailable(*status, *mode) && unavailable(result.status, result.mode)
            })
            .map_or(now, |(_, _, since)| *since);
        guard
            .checks
            .status_since
            .insert(key.clone(), (result.status, result.mode, since));
        if prev_status != Some(result.status) {
            guard
                .checks
                .history
                .entry(key.clone())
                .or_default()
                .push(CheckHistoryEntry {
                    check_id: result.check_id.clone(),
                    previous_status: prev_status,
                    new_status: result.status,
                    summary: result.summary.clone(),
                    changed_at: now,
                });
        }
        guard.checks.latest.insert(key, result.clone());
    }
    // Prune history older than retention threshold
    let cutoff = now - ChronoDuration::days(DEFAULT_CHECK_HISTORY_RETENTION_DAYS);
    for entries in guard.checks.history.values_mut() {
        entries.retain(|e| e.changed_at >= cutoff);
    }
    transitions
}

pub(crate) async fn record_postgres_checks(
    connection: &mut sqlx::PgConnection,
    device_id: DeviceId,
    results: &[CheckResult],
    now: DateTime<Utc>,
) -> Result<Vec<CheckTransition>, ApiError> {
    let mut transitions = Vec::with_capacity(results.len());
    for result in results {
        let prev_row = sqlx::query(
                    "SELECT status, enforcement_json FROM check_results WHERE device_id = $1 AND check_id = $2",
                )
                .bind(device_id.as_uuid())
                .bind(result.check_id.as_str())
                .fetch_optional(&mut *connection)
                .await
                .map_err(|_| ApiError::Internal)?;

        let prev_status_str: Option<String> = prev_row
            .as_ref()
            .and_then(|r| r.try_get::<String, _>("status").ok());
        let previous_status = prev_status_str.as_ref().and_then(|status| {
            serde_json::from_value(serde_json::Value::String(status.clone())).ok()
        });
        let previous_enforcement = prev_row
            .as_ref()
            .and_then(|row| row.try_get::<serde_json::Value, _>("enforcement_json").ok())
            .and_then(|value| serde_json::from_value(value).ok());
        transitions.push(CheckTransition {
            result: result.clone(),
            previous_status,
            previous_enforcement,
        });
        let new_status_str = serde_json::to_value(result.status)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".to_owned());

        if prev_status_str.as_deref() != Some(new_status_str.as_str()) {
            sqlx::query(
                        "INSERT INTO check_result_changes (device_id, check_id, previous_status, new_status, summary, changed_at) VALUES ($1, $2, $3, $4, $5, $6)",
                    )
                    .bind(device_id.as_uuid())
                    .bind(result.check_id.as_str())
                    .bind(prev_status_str)
                    .bind(&new_status_str)
                    .bind(&result.summary)
                    .bind(now)
                    .execute(&mut *connection)
                    .await
                    .map_err(|_| ApiError::Internal)?;
        }

        let mode_str = serde_json::to_value(result.mode)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "report".to_owned());
        let enforcement_json =
            serde_json::to_value(&result.enforcement).map_err(|_| ApiError::Internal)?;
        let duration_i64 = i64::try_from(result.duration_ms).unwrap_or(i64::MAX);

        sqlx::query(
                    "INSERT INTO check_results (device_id, check_id, status, mode, enforcement_json, summary, details, remediation_hint, evaluated_at, duration_ms, status_since)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                     ON CONFLICT (device_id, check_id) DO UPDATE SET
                       status_since = CASE WHEN check_results.status IN ('error', 'unknown')
                           AND EXCLUDED.status IN ('error', 'unknown')
                           AND check_results.mode <> 'off' AND EXCLUDED.mode <> 'off'
                           THEN check_results.status_since ELSE EXCLUDED.status_since END,
                       status = EXCLUDED.status,
                       mode = EXCLUDED.mode,
                       enforcement_json = EXCLUDED.enforcement_json,
                       summary = EXCLUDED.summary,
                       details = EXCLUDED.details,
                       remediation_hint = EXCLUDED.remediation_hint,
                       evaluated_at = EXCLUDED.evaluated_at,
                       duration_ms = EXCLUDED.duration_ms",
                )
                .bind(device_id.as_uuid())
                .bind(result.check_id.as_str())
                .bind(&new_status_str)
                .bind(&mode_str)
                .bind(enforcement_json)
                .bind(&result.summary)
                .bind(&result.details)
                .bind(&result.remediation_hint)
                .bind(result.evaluated_at)
                .bind(duration_i64)
                .bind(now)
                .execute(&mut *connection)
                .await
                .map_err(|_| ApiError::Internal)?;
    }
    Ok(transitions)
}

/// Removes current results omitted from a complete device snapshot while retaining history.
pub(crate) async fn retain_snapshot(
    store: &DeviceStore,
    device: DeviceId,
    results: &[CheckResult],
) -> Result<(), ApiError> {
    let ids: BTreeSet<_> = results
        .iter()
        .map(|result| result.check_id.clone())
        .collect();
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .checks
                .latest
                .retain(|(id, check), _| *id != device || ids.contains(check));
            guard
                .checks
                .status_since
                .retain(|(id, check), _| *id != device || ids.contains(check));
        }
        DeviceStore::Postgres(pool) => {
            let names: Vec<_> = ids.iter().map(CheckId::as_str).collect();
            sqlx::query(
                "DELETE FROM check_results WHERE device_id = $1 AND NOT (check_id = ANY($2))",
            )
            .bind(device.as_uuid())
            .bind(names)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(())
}

pub(crate) type StatusTimes = HashMap<(DeviceId, CheckId), (CheckStatus, CheckMode, DateTime<Utc>)>;

fn parse_status_times(rows: Vec<sqlx::postgres::PgRow>) -> Result<StatusTimes, ApiError> {
    let mut times = HashMap::new();
    for row in rows {
        let id = DeviceId::from_uuid(row.try_get("device_id").map_err(|_| ApiError::Internal)?);
        let check: String = row.try_get("check_id").map_err(|_| ApiError::Internal)?;
        let status: String = row.try_get("status").map_err(|_| ApiError::Internal)?;
        let mode: String = row.try_get("mode").map_err(|_| ApiError::Internal)?;
        let mode = serde_json::from_value(serde_json::Value::String(mode))
            .map_err(|_| ApiError::Internal)?;
        let check = CheckId::parse(&check).map_err(|_| ApiError::Internal)?;
        let status = serde_json::from_value(serde_json::Value::String(status))
            .map_err(|_| ApiError::Internal)?;
        times.insert(
            (id, check),
            (
                status,
                mode,
                row.try_get("status_since")
                    .map_err(|_| ApiError::Internal)?,
            ),
        );
    }
    Ok(times)
}

pub(crate) async fn postgres_status_times_for_devices(
    pool: &sqlx::PgPool,
    devices: &[Uuid],
) -> Result<StatusTimes, ApiError> {
    let rows = sqlx::query("SELECT device_id, check_id, status, mode, status_since FROM check_results WHERE device_id = ANY($1)")
        .bind(devices).fetch_all(pool).await.map_err(|_| ApiError::Internal)?;
    parse_status_times(rows)
}

/// Loads the start of each persisted check status for scoring.
pub(crate) async fn status_times(
    store: &DeviceStore,
    device: Option<DeviceId>,
) -> Result<StatusTimes, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(guard
                .checks
                .status_since
                .iter()
                .filter(|((id, _), _)| device.is_none_or(|target| target == *id))
                .map(|(key, value)| (key.clone(), *value))
                .collect())
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query("SELECT device_id, check_id, status, mode, status_since FROM check_results WHERE ($1::uuid IS NULL OR device_id = $1)")
                .bind(device.map(DeviceId::as_uuid)).fetch_all(pool).await.map_err(|_| ApiError::Internal)?;
            parse_status_times(rows)
        }
    }
}

/// Computes `(DeviceState, score)` for a device given its results and catalog severities.
pub(crate) fn score_device_results(
    (device, platform): (DeviceId, zorva_core::Platform),
    results: &[CheckResult],
    status_times: &StatusTimes,
    catalog: &BTreeMap<CheckId, CheckDefinition>,
    excepted_ids: &BTreeSet<CheckId>,
    last_seen: DateTime<Utc>,
    now: DateTime<Utc>,
) -> (DeviceState, u8) {
    let mut severities: BTreeMap<CheckId, Severity> = catalog
        .iter()
        .map(|(id, def)| (id.clone(), def.severity))
        .collect();
    let windows = platform == zorva_core::Platform::Windows;
    if windows {
        // Built-in Windows packs define severity even if an agent omits or changes the catalog.
        for def in zorva_core::windows_baseline::all_definitions() {
            severities.insert(def.id, def.severity);
        }
    }
    let mut scoring_results = results.to_vec();
    for result in &mut scoring_results {
        if unavailable(result.status, result.mode) {
            result.evaluated_at = status_times
                .get(&(device, result.check_id.clone()))
                .filter(|(status, mode, _)| unavailable(*status, *mode))
                .map_or(now, |(_, _, since)| *since);
        }
    }
    let (state, score) = compute_device_compliance(
        &scoring_results,
        &severities,
        excepted_ids,
        last_seen,
        now,
        DEFAULT_STALE_DEVICE_DAYS,
    );
    if windows {
        zorva_core::windows_baseline::assess(state, score, results, excepted_ids)
    } else {
        (state, score)
    }
}

/// `GET /api/v1/checks` — returns the catalog of known check definitions.
#[utoipa::path(get, path = "/api/v1/checks", security(("admin_session" = [])), responses(
    (status = 200, description = "Known check definitions", body = [crate::api_schema::CheckDefinitionSchema]),
    (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn list_check_catalog(
    State(state): State<AppState>,
) -> Result<Json<Vec<CheckDefinition>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let mut catalog = guard.checks.catalog.clone();
            let mut reported: Vec<_> = guard.checks.device_catalogs.iter().collect();
            reported.sort_unstable_by_key(|(device, _)| device.as_uuid());
            for (_, definitions) in reported {
                for (id, definition) in definitions {
                    catalog
                        .entry(id.clone())
                        .or_insert_with(|| definition.clone());
                }
            }
            Ok(Json(catalog.into_values().collect()))
        }
        DeviceStore::Postgres(pool) => {
            let definitions: Vec<sqlx::types::Json<CheckDefinition>> = sqlx::query_scalar(
                "SELECT DISTINCT ON (definition->>'id') definition
                 FROM device_check_catalogs
                 CROSS JOIN LATERAL jsonb_array_elements(definitions) AS entries(definition)
                 ORDER BY definition->>'id', device_id",
            )
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            Ok(Json(
                definitions
                    .into_iter()
                    .map(|definition| definition.0)
                    .collect(),
            ))
        }
    }
}

/// `GET /api/v1/devices/{id}/checks` — returns latest check results, computed state, and score.
#[expect(
    clippy::too_many_lines,
    reason = "Handles both memory and Postgres check retrieval with active exception evaluation"
)]
#[utoipa::path(get, path = "/api/v1/devices/{id}/checks", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID")), responses(
    (status = 200, description = "Device compliance and latest check results", body = crate::api_schema::DeviceChecksSchema),
    (status = 400, description = "Invalid device ID"), (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role"), (status = 404, description = "Device not found"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn get_device_checks(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> Result<Json<DeviceChecksResponse>, ApiError> {
    let uuid = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::BadRequest("device id must be a valid UUID".to_owned()))?;
    let device_id = DeviceId::from_uuid(uuid);
    let now = Utc::now();

    let excepted_map =
        crate::exceptions::active_excepted_map_for_device(&state.store, device_id, now).await?;
    let excepted_ids: BTreeSet<CheckId> = excepted_map.keys().cloned().collect();
    let excepted_checks: Vec<CheckId> = excepted_ids.iter().cloned().collect();
    let catalog = device_catalog(&state.store, device_id).await?;
    let status_times = status_times(&state.store, Some(device_id)).await?;
    let mut device = crate::raw_device(&state.store, device_id).await?;
    crate::project_check_freshness(&state.store, &mut device).await?;
    let policy_current = device.status.check_results_complete != Some(false);

    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let rec = guard
                .devices
                .get(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            let results: Vec<CheckResult> = guard
                .checks
                .latest
                .iter()
                .filter(|((did, _), _)| *did == device_id)
                .map(|(_, r)| r.clone())
                .collect();
            let effective = if policy_current || results.is_empty() {
                &rec.record.status.check_results
            } else {
                &results
            };
            let (mut dev_state, score) = score_device_results(
                (device_id, device.platform),
                effective,
                &status_times,
                &catalog,
                &excepted_ids,
                rec.record.status.last_seen,
                now,
            );
            if !policy_current || rec.record.status.check_results_complete == Some(false) {
                dev_state = DeviceState::Stale;
            }
            Ok(Json(DeviceChecksResponse {
                device_id,
                state: dev_state,
                score,
                results: effective.clone(),
                excepted_checks,
            }))
        }
        DeviceStore::Postgres(pool) => {
            let dev_row = sqlx::query("SELECT COALESCE((status->>'last_seen')::timestamptz, updated_at) AS last_seen, COALESCE((status->>'check_results_complete')::boolean, true) AS checks_complete FROM devices WHERE id = $1")
                .bind(uuid)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)?
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            let last_seen: DateTime<Utc> = dev_row
                .try_get("last_seen")
                .map_err(|_| ApiError::Internal)?;

            let rows = sqlx::query(
                "SELECT check_id, status, mode, enforcement_json, summary, details, remediation_hint, evaluated_at, duration_ms FROM check_results WHERE device_id = $1 ORDER BY check_id",
            )
            .bind(uuid)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;

            let mut results = Vec::with_capacity(rows.len());
            for row in rows {
                let cid_raw: String = row.try_get("check_id").map_err(|_| ApiError::Internal)?;
                let status_raw: String = row.try_get("status").map_err(|_| ApiError::Internal)?;
                let mode_raw: String = row.try_get("mode").map_err(|_| ApiError::Internal)?;
                let enforcement_val: serde_json::Value = row
                    .try_get("enforcement_json")
                    .map_err(|_| ApiError::Internal)?;
                let duration_i64: i64 =
                    row.try_get("duration_ms").map_err(|_| ApiError::Internal)?;
                results.push(CheckResult {
                    check_id: CheckId::parse(&cid_raw).map_err(|_| ApiError::Internal)?,
                    status: serde_json::from_value(serde_json::Value::String(status_raw))
                        .unwrap_or(CheckStatus::Unknown),
                    mode: serde_json::from_value(serde_json::Value::String(mode_raw))
                        .unwrap_or(CheckMode::Report),
                    enforcement: serde_json::from_value(enforcement_val)
                        .unwrap_or(zorva_core::EnforcementOutcome::NotAttempted),
                    summary: row.try_get("summary").map_err(|_| ApiError::Internal)?,
                    details: row.try_get("details").map_err(|_| ApiError::Internal)?,
                    remediation_hint: row
                        .try_get("remediation_hint")
                        .map_err(|_| ApiError::Internal)?,
                    evaluated_at: row
                        .try_get("evaluated_at")
                        .map_err(|_| ApiError::Internal)?,
                    duration_ms: u64::try_from(duration_i64).unwrap_or(0),
                });
            }
            if policy_current {
                results.clone_from(&device.status.check_results);
            }
            let (mut dev_state, score) = score_device_results(
                (device_id, device.platform),
                &results,
                &status_times,
                &catalog,
                &excepted_ids,
                last_seen,
                now,
            );
            if !policy_current
                || !dev_row
                    .try_get::<bool, _>("checks_complete")
                    .map_err(|_| ApiError::Internal)?
            {
                dev_state = DeviceState::Stale;
            }
            Ok(Json(DeviceChecksResponse {
                device_id,
                state: dev_state,
                score,
                results,
                excepted_checks,
            }))
        }
    }
}

/// `GET /api/v1/devices/{id}/checks/{check}/history` — returns status transition history.
#[utoipa::path(get, path = "/api/v1/devices/{id}/checks/{check}/history", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"), ("check" = String, Path, description = "Check ID")), responses(
    (status = 200, description = "Recorded transitions in chronological order", body = [crate::api_schema::CheckHistorySchema]),
    (status = 400, description = "Invalid device or check ID"), (status = 401, description = "Missing administrator session"),
    (status = 403, description = "Insufficient role"), (status = 500, description = "Database failure")
))]
pub(crate) async fn get_device_check_history(
    State(state): State<AppState>,
    Path((raw_id, raw_check)): Path<(String, String)>,
) -> Result<Json<Vec<CheckHistoryEntry>>, ApiError> {
    let uuid = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::BadRequest("device id must be a valid UUID".to_owned()))?;
    let device_id = DeviceId::from_uuid(uuid);
    let check_id = CheckId::parse(&raw_check)
        .map_err(|e| ApiError::BadRequest(format!("invalid check id: {e}")))?;

    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let entries = guard
                .checks
                .history
                .get(&(device_id, check_id))
                .cloned()
                .unwrap_or_default();
            Ok(Json(entries))
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT check_id, previous_status, new_status, summary, changed_at FROM check_result_changes WHERE device_id = $1 AND check_id = $2 ORDER BY changed_at ASC",
            )
            .bind(uuid)
            .bind(check_id.as_str())
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;

            let mut history = Vec::with_capacity(rows.len());
            for row in rows {
                let prev_raw: Option<String> = row
                    .try_get("previous_status")
                    .map_err(|_| ApiError::Internal)?;
                let new_raw: String = row.try_get("new_status").map_err(|_| ApiError::Internal)?;
                history.push(CheckHistoryEntry {
                    check_id: check_id.clone(),
                    previous_status: prev_raw
                        .and_then(|s| serde_json::from_value(serde_json::Value::String(s)).ok()),
                    new_status: serde_json::from_value(serde_json::Value::String(new_raw))
                        .unwrap_or(CheckStatus::Unknown),
                    summary: row.try_get("summary").map_err(|_| ApiError::Internal)?,
                    changed_at: row.try_get("changed_at").map_err(|_| ApiError::Internal)?,
                });
            }
            Ok(Json(history))
        }
    }
}

/// `GET /api/v1/fleet/compliance` — returns fleet score, state counts, and top 5 failing checks.
#[utoipa::path(get, path = "/api/v1/fleet/compliance", security(("admin_session" = [])), responses(
    (status = 200, description = "Fleet scores and failing checks", body = crate::api_schema::FleetComplianceSchema),
    (status = 401, description = "Missing administrator session"), (status = 403, description = "Insufficient role"),
    (status = 500, description = "Database failure")
))]
pub(crate) async fn get_fleet_compliance(
    State(state): State<AppState>,
    axum::Extension(tenant): axum::Extension<crate::tenancy::TenantContext>,
) -> Result<Json<FleetComplianceReport>, ApiError> {
    let (input, mut catalog) =
        build_compliance_report_input_for_tenant(&state, tenant.tenant_id).await?;
    for definition in zorva_core::windows_baseline::all_definitions() {
        catalog.insert(definition.id.clone(), definition);
    }
    let mut counts = FleetStateCounts::default();
    let mut failing_counts = BTreeMap::<CheckId, usize>::new();
    for device in &input.devices {
        match device.state {
            DeviceState::Compliant => counts.compliant += 1,
            DeviceState::AtRisk => counts.at_risk += 1,
            DeviceState::NonCompliant => counts.non_compliant += 1,
            DeviceState::Stale => counts.stale += 1,
        }
        for result in &device.check_results {
            if device.state != DeviceState::Stale
                && result.mode != CheckMode::Off
                && result.status == CheckStatus::Fail
                && !device
                    .active_exceptions
                    .iter()
                    .any(|e| e.check_id == result.check_id)
            {
                *failing_counts.entry(result.check_id.clone()).or_default() += 1;
            }
        }
    }
    let mut top: Vec<_> = failing_counts
        .into_iter()
        .map(|(check_id, failing_devices)| {
            let definition = catalog.get(&check_id);
            FailingCheckCount {
                title: definition
                    .map_or_else(|| check_id.as_str().to_owned(), |def| def.title.clone()),
                severity: definition.map_or(Severity::Medium, |def| def.severity),
                check_id,
                failing_devices,
            }
        })
        .collect();
    top.sort_by(|a, b| {
        b.failing_devices
            .cmp(&a.failing_devices)
            .then_with(|| a.check_id.cmp(&b.check_id))
    });
    top.truncate(5);
    Ok(Json(FleetComplianceReport {
        fleet_score: input.fleet_score,
        fleet_score_current: !input.devices.is_empty() && counts.stale == 0,
        total_devices: input.devices.len(),
        counts_by_state: counts,
        top_failing_checks: top,
    }))
}

pub(crate) async fn build_compliance_report_input_for_tenant(
    state: &AppState,
    tenant_id: uuid::Uuid,
) -> Result<(ComplianceReportInput, BTreeMap<CheckId, CheckDefinition>), ApiError> {
    let mut records = crate::raw_devices_for_tenant(&state.store, tenant_id).await?;
    crate::project_check_freshness_for_many(&state.store, &mut records).await?;
    build_compliance_report_input_for_records(state, records).await
}

#[cfg_attr(not(test), expect(dead_code, reason = "used in compliance tests"))]
pub(crate) async fn build_compliance_report_input(
    state: &AppState,
) -> Result<(ComplianceReportInput, BTreeMap<CheckId, CheckDefinition>), ApiError> {
    let mut records = crate::raw_devices(&state.store).await?;
    crate::project_check_freshness_for_many(&state.store, &mut records).await?;
    build_compliance_report_input_for_records(state, records).await
}

#[expect(
    clippy::too_many_lines,
    reason = "combines per-device results and catalogs for both storage backends"
)]
pub(crate) async fn build_compliance_report_input_for_records(
    state: &AppState,
    records: Vec<zorva_core::DeviceRecord>,
) -> Result<(ComplianceReportInput, BTreeMap<CheckId, CheckDefinition>), ApiError> {
    let now = Utc::now();
    let Json(definitions) = list_check_catalog(State(state.clone())).await?;
    let mut catalog: BTreeMap<CheckId, CheckDefinition> = definitions
        .into_iter()
        .map(|def| (def.id.clone(), def))
        .collect();
    let exceptions = crate::exceptions::load_all_exceptions(&state.store).await?;
    let status_times = status_times(&state.store, None).await?;
    let current_policies: HashMap<_, _> = records
        .into_iter()
        .map(|device| {
            (
                device.id,
                (
                    device.platform,
                    (device.status.check_results_complete != Some(false))
                        .then_some(device.status.check_results),
                ),
            )
        })
        .collect();
    let mut devices = Vec::new();
    let mut add_device = |mut device: FleetInput| {
        let id = DeviceId::from_uuid(device.id);
        let Some((platform, snapshot)) = current_policies.get(&id) else {
            return;
        };
        if let Some(current) = snapshot {
            device.results.0.clone_from(current);
        }
        let active_exceptions: Vec<_> = exceptions
            .iter()
            .filter(|exception| {
                zorva_core::exception_applies_to_device(exception, id, &device.groups, now)
            })
            .cloned()
            .collect();
        let excepted_ids = active_exceptions
            .iter()
            .map(|e| e.check_id.clone())
            .collect();
        let device_catalog: BTreeMap<_, _> = device
            .definitions
            .0
            .into_iter()
            .map(|definition| (definition.id.clone(), definition))
            .collect();
        // A fleet summary has one severity per check ID. Use the most severe
        // definition when devices report different versions of that check.
        for (id, definition) in &device_catalog {
            let entry = catalog
                .entry(id.clone())
                .or_insert_with(|| definition.clone());
            if definition.severity < entry.severity {
                *entry = definition.clone();
            }
        }
        let (mut device_state, score) = score_device_results(
            (id, *platform),
            &device.results.0,
            &status_times,
            &device_catalog,
            &excepted_ids,
            device.last_seen,
            now,
        );
        if !device.checks_complete || snapshot.is_none() {
            device_state = DeviceState::Stale;
        }
        devices.push(ComplianceReportDeviceRow {
            device_id: id,
            hostname: device.hostname,
            state: device_state,
            score,
            pack_id: device.pack_id.unwrap_or_else(|| "unassigned".to_owned()),
            pack_version: device.pack_version.unwrap_or_else(|| "0".to_owned()),
            check_results: device.results.0,
            active_exceptions,
        });
    };
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            for rec in guard.devices.values() {
                let id = rec.record.id;
                let latest: Vec<_> = guard
                    .checks
                    .latest
                    .iter()
                    .filter(|((device, _), _)| *device == id)
                    .map(|(_, result)| result.clone())
                    .collect();
                let results = if latest.is_empty() {
                    &rec.record.status.check_results
                } else {
                    &latest
                };
                let groups: Vec<_> = guard
                    .fleet
                    .groups
                    .values()
                    .filter(|group| group.device_ids.contains(&id))
                    .map(|group| group.group_id.clone())
                    .collect();
                let assignment = guard.packs.assignments.get(&id);
                let mut definitions = guard.checks.catalog.clone();
                if let Some(device_catalog) = guard.checks.device_catalogs.get(&id) {
                    definitions.extend(device_catalog.clone());
                }
                add_device(FleetInput {
                    id: id.as_uuid(),
                    hostname: rec.record.hostname.clone(),
                    last_seen: rec.record.status.last_seen,
                    checks_complete: rec.record.status.check_results_complete != Some(false),
                    groups,
                    results: sqlx::types::Json(results.clone()),
                    definitions: sqlx::types::Json(definitions.into_values().collect()),
                    pack_id: assignment.map(|a| a.pack_id.clone()),
                    pack_version: assignment.map(|a| a.pack_version.clone()),
                });
            }
        }
        DeviceStore::Postgres(pool) => {
            postgres_fleet_inputs(pool)
                .await?
                .into_iter()
                .for_each(add_device);
        }
    }
    devices.sort_by_cached_key(|row| (row.hostname.clone(), row.device_id.as_uuid()));
    let fleet_score = devices
        .iter()
        .map(|device| u64::from(device.score))
        .sum::<u64>()
        .checked_div(devices.len() as u64)
        .map_or(100, |score| u8::try_from(score).unwrap_or(100));
    Ok((
        ComplianceReportInput {
            generated_at: now,
            fleet_score,
            devices,
        },
        catalog,
    ))
}

#[derive(sqlx::FromRow)]
struct FleetInput {
    id: Uuid,
    hostname: String,
    last_seen: DateTime<Utc>,
    checks_complete: bool,
    groups: Vec<String>,
    results: sqlx::types::Json<Vec<CheckResult>>,
    definitions: sqlx::types::Json<Vec<CheckDefinition>>,
    pack_id: Option<String>,
    pack_version: Option<String>,
}

async fn postgres_fleet_inputs(pool: &sqlx::PgPool) -> Result<Vec<FleetInput>, ApiError> {
    sqlx::query_as::<_, FleetInput>(
        "SELECT d.id, d.hostname,
                    COALESCE((d.status->>'last_seen')::timestamptz, d.updated_at) AS last_seen,
                    COALESCE((d.status->>'check_results_complete')::boolean, true) AS checks_complete,
                    ARRAY(SELECT m.group_id FROM device_group_members m WHERE m.device_id = d.id) AS groups,
                    COALESCE(
                        (SELECT jsonb_agg((to_jsonb(r) - 'enforcement_json') ||
                            jsonb_build_object('enforcement', r.enforcement_json))
                         FROM check_results r WHERE r.device_id = d.id),
                        NULLIF(d.status->'check_results', 'null'::jsonb),
                        '[]'::jsonb
                    ) AS results,
                    COALESCE((SELECT definitions FROM device_check_catalogs c WHERE c.device_id = d.id), '[]'::jsonb) AS definitions,
                    a.pack_id, a.pack_version
                 FROM devices d
                 LEFT JOIN device_assignments a ON a.device_id = d.id",
    )
    .fetch_all(pool)
    .await
    .map_err(|err| {
        tracing::warn!(%err, "failed to load fleet compliance inputs");
        ApiError::Internal
    })
}

#[cfg(test)]
mod catalog_tests {
    use super::*;

    #[test]
    fn windows_needs_observed_results_even_during_the_linux_grace_period() {
        use zorva_core::Platform;
        let now = Utc::now();
        let id = DeviceId::new();
        let score = |platform, results: &[CheckResult]| {
            score_device_results(
                (id, platform),
                results,
                &StatusTimes::new(),
                &BTreeMap::new(),
                &BTreeSet::new(),
                now,
                now,
            )
        };
        assert_eq!(score(Platform::Fedora, &[]), (DeviceState::Compliant, 100));
        assert_eq!(score(Platform::Windows, &[]), (DeviceState::AtRisk, 0));
        let mut result = CheckResult {
            check_id: CheckId::parse("windows.firewall.enabled").unwrap(),
            status: CheckStatus::Unknown,
            mode: CheckMode::Report,
            enforcement: zorva_core::EnforcementOutcome::NotAttempted,
            summary: String::new(),
            details: None,
            remediation_hint: None,
            evaluated_at: now,
            duration_ms: 0,
        };
        for status in [
            CheckStatus::Unknown,
            CheckStatus::Error,
            CheckStatus::NotApplicable,
        ] {
            result.status = status;
            assert_eq!(
                score(Platform::Windows, std::slice::from_ref(&result)),
                (DeviceState::AtRisk, 0)
            );
        }
        result.status = CheckStatus::Fail;
        assert_eq!(
            score(Platform::Windows, std::slice::from_ref(&result)).0,
            DeviceState::NonCompliant
        );
        result.status = CheckStatus::Pass;
        assert_eq!(
            score(Platform::Windows, &[result]),
            (DeviceState::Compliant, 100)
        );
    }

    async fn exercise_empty_windows_report(state: &AppState) {
        let app = crate::build_router(state.clone(), &[]);
        let id = DeviceId::new();
        let peer = crate::tests::enroll_test_peer(&app, id, "windows-empty").await;
        let mut request = crate::tests::build_test_sync_req(id, "windows-empty");
        request.platform = zorva_core::Platform::Windows;
        request.status.check_results_complete = Some(true);
        request.status.compliant = true;
        request.status.state = DeviceState::Compliant;
        let response = crate::tests::test_sync(&app, peer, &request).await;
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let record = crate::raw_device(&state.store, id).await.unwrap();
        assert!(!record.status.compliant);
        let Json(checks) = get_device_checks(State(state.clone()), Path(id.to_string()))
            .await
            .unwrap();
        assert_eq!((checks.state, checks.score), (DeviceState::AtRisk, 0));
        let (fleet, _) = build_compliance_report_input(state).await.unwrap();
        let row = fleet.devices.iter().find(|d| d.device_id == id).unwrap();
        assert_eq!((row.state, row.score), (DeviceState::AtRisk, 0));
    }

    #[tokio::test]
    async fn empty_windows_report_cannot_claim_compliance() {
        exercise_empty_windows_report(&AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_empty_windows_report_cannot_claim_compliance() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        exercise_empty_windows_report(&state).await;
    }

    async fn exercise_device_specific_severity(state: &AppState) {
        let app = crate::build_router(state.clone(), &[]);
        let check_id =
            CheckId::parse(&format!("fixture.rule_{}", Uuid::new_v4().simple())).unwrap();
        let mut devices = Vec::new();
        for (severity, expected) in [
            (Severity::Critical, DeviceState::NonCompliant),
            (Severity::Low, DeviceState::AtRisk),
        ] {
            let id = DeviceId::new();
            let peer = crate::tests::register_test_device(&app, id, "severity-fixture").await;
            let mut request = crate::tests::build_test_sync_req(id, "severity-fixture");
            request.check_catalog = vec![CheckDefinition {
                id: check_id.clone(),
                title: "Severity fixture".to_owned(),
                description: String::new(),
                area: "fixture".to_owned(),
                severity,
                default_mode: CheckMode::Report,
                remediation_kind: zorva_core::RemediationKind::Manual,
                remediation_hint: String::new(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: Vec::new(),
            }];
            request.status.check_results = vec![CheckResult {
                check_id: check_id.clone(),
                status: CheckStatus::Fail,
                mode: CheckMode::Report,
                enforcement: zorva_core::EnforcementOutcome::NotAttempted,
                summary: "failed".to_owned(),
                details: None,
                remediation_hint: None,
                evaluated_at: Utc::now(),
                duration_ms: 0,
            }];
            crate::tests::assign_test_result_policy(state, &mut request).await;
            let response = crate::tests::test_sync(&app, peer.clone(), &request).await;
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let Json(first_record) = crate::get_device(State(state.clone()), Path(id.to_string()))
                .await
                .unwrap();
            assert_eq!(first_record.status.state, expected);
            // An older or incremental sync may omit the catalog. The saved definitions still apply.
            request.check_catalog.clear();
            let response = crate::tests::test_sync(&app, peer, &request).await;
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            let Json(record) = crate::get_device(State(state.clone()), Path(id.to_string()))
                .await
                .unwrap();
            assert_eq!(record.status.state, expected);
            let Json(checks) = get_device_checks(State(state.clone()), Path(id.to_string()))
                .await
                .unwrap();
            assert_eq!(checks.state, expected);
            devices.push((id, expected));
        }
        let (report, catalog) = build_compliance_report_input(state).await.unwrap();
        assert_eq!(catalog[&check_id].severity, Severity::Critical);
        for (id, expected) in &devices {
            assert_eq!(
                report
                    .devices
                    .iter()
                    .find(|row| row.device_id == *id)
                    .unwrap()
                    .state,
                *expected
            );
        }
        if let DeviceStore::Postgres(pool) = &state.store {
            for (id, _) in devices {
                sqlx::query("DELETE FROM devices WHERE id = $1")
                    .bind(id.as_uuid())
                    .execute(pool)
                    .await
                    .unwrap();
            }
        }
    }

    async fn exercise_transition_persistence(state: &AppState, restarted: &AppState) {
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        crate::tests::register_test_device(&app, device, "transition-fixture").await;
        let mut result = CheckResult {
            check_id: CheckId::parse("fixture.transition").unwrap(),
            status: CheckStatus::Fail,
            mode: CheckMode::Enforce,
            enforcement: zorva_core::EnforcementOutcome::Suspended,
            summary: "test".into(),
            details: None,
            remediation_hint: None,
            evaluated_at: Utc::now(),
            duration_ms: 0,
        };
        let first = persist_check_results(&state.store, device, &[result.clone()], Utc::now())
            .await
            .unwrap();
        assert_eq!(first[0].previous_status, None);
        assert_eq!(first[0].previous_enforcement, None);
        let repeated =
            persist_check_results(&restarted.store, device, &[result.clone()], Utc::now())
                .await
                .unwrap();
        assert_eq!(repeated[0].previous_status, Some(CheckStatus::Fail));
        assert_eq!(
            repeated[0].previous_enforcement,
            Some(zorva_core::EnforcementOutcome::Suspended)
        );
        result.status = CheckStatus::Pass;
        result.enforcement = zorva_core::EnforcementOutcome::NotAttempted;
        persist_check_results(&restarted.store, device, &[result.clone()], Utc::now())
            .await
            .unwrap();
        result.status = CheckStatus::Fail;
        result.enforcement = zorva_core::EnforcementOutcome::Suspended;
        let reopened = persist_check_results(&restarted.store, device, &[result], Utc::now())
            .await
            .unwrap();
        assert_eq!(reopened[0].previous_status, Some(CheckStatus::Pass));
        assert_eq!(
            reopened[0].previous_enforcement,
            Some(zorva_core::EnforcementOutcome::NotAttempted)
        );
        if let DeviceStore::Postgres(pool) = &state.store {
            sqlx::query("DELETE FROM devices WHERE id = $1")
                .bind(device.as_uuid())
                .execute(pool)
                .await
                .unwrap();
        }
    }

    async fn set_spec(state: &AppState, device: DeviceId, spec: &zorva_core::DeviceSpec) {
        match &state.store {
            DeviceStore::Memory(mem) => {
                mem.write()
                    .await
                    .devices
                    .get_mut(&device)
                    .unwrap()
                    .record
                    .spec = spec.clone();
            }
            DeviceStore::Postgres(pool) => {
                sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
                    .bind(device.as_uuid())
                    .bind(sqlx::types::Json(spec))
                    .execute(pool)
                    .await
                    .unwrap();
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "covers policy changes, legacy clients and group inheritance"
    )]
    async fn exercise_policy_fingerprint(state: &AppState) {
        use axum::{
            body::Body,
            http::{Request, header},
        };
        use tower::ServiceExt as _;
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer =
            crate::tests::register_test_device(&app, device, "policy-fingerprint-fixture").await;
        let check_id = CheckId::parse("fixture.policy").unwrap();
        let mut spec = zorva_core::DeviceSpec {
            checks: vec![zorva_core::ResolvedCheck {
                check_id: check_id.clone(),
                mode: CheckMode::Report,
                params: BTreeMap::from([("limit".into(), zorva_core::ParamValue::Int(1))]),
                auto_confirm: false,
                confirmed: false,
                opt_in_fix: false,
                settings_key: None,
                excepted_until: None,
            }],
            ..Default::default()
        };
        let mut disabled = spec.checks[0].clone();
        disabled.check_id = CheckId::parse("fixture.disabled").unwrap();
        disabled.mode = CheckMode::Off;
        spec.checks.push(disabled);
        set_spec(state, device, &spec).await;
        let mut request = crate::tests::build_test_sync_req(device, "policy-fingerprint-fixture");
        request.status.check_results_complete = Some(true);
        request.status.check_policy_fingerprint =
            Some(zorva_core::check_policy_fingerprint(&spec.checks).unwrap());
        request.status.check_results = vec![CheckResult {
            check_id: check_id.clone(),
            status: CheckStatus::Pass,
            mode: CheckMode::Report,
            enforcement: zorva_core::EnforcementOutcome::NotAttempted,
            summary: "pass".into(),
            details: None,
            remediation_hint: None,
            evaluated_at: DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap(),
            duration_ms: 0,
        }];
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let Json(before) = crate::get_device(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(before.status.state, DeviceState::Compliant);
        let good_result = request.status.check_results[0].clone();
        let mut lagging = good_result.clone();
        lagging.status = CheckStatus::Fail;
        persist_check_results(&state.store, device, &[lagging], Utc::now())
            .await
            .unwrap();
        let Json(check_view) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(check_view.results, vec![good_result.clone()]);
        let (fleet_report, _) = build_compliance_report_input(state).await.unwrap();
        assert_eq!(
            fleet_report
                .devices
                .iter()
                .find(|row| row.device_id == device)
                .unwrap()
                .check_results,
            vec![good_result.clone()]
        );
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let mut wrong_mode = good_result.clone();
        wrong_mode.mode = CheckMode::Off;
        let mut extra = good_result.clone();
        extra.check_id = CheckId::parse("fixture.unassigned").unwrap();
        for results in [
            vec![],
            vec![good_result.clone(), good_result.clone()],
            vec![wrong_mode],
            vec![good_result.clone(), extra],
        ] {
            let mut invalid = request.clone();
            invalid.status.check_results = results;
            assert_eq!(
                crate::tests::test_sync(&app, peer.clone(), &invalid)
                    .await
                    .status(),
                axum::http::StatusCode::OK
            );
            let Json(device_view) =
                crate::get_device(State(state.clone()), Path(device.to_string()))
                    .await
                    .unwrap();
            assert_eq!(device_view.status.state, DeviceState::Stale);
            let Json(check_view) =
                get_device_checks(State(state.clone()), Path(device.to_string()))
                    .await
                    .unwrap();
            assert_eq!(check_view.state, DeviceState::Stale);
            assert_eq!(check_view.results, vec![good_result.clone()]);
            assert_eq!(
                crate::tests::test_sync(&app, peer.clone(), &request)
                    .await
                    .status(),
                axum::http::StatusCode::OK
            );
        }
        spec.checks[0]
            .params
            .insert("limit".into(), zorva_core::ParamValue::Int(2));
        set_spec(state, device, &spec).await;
        let Json(changed) = crate::get_device(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(changed.status.state, DeviceState::Stale);
        assert!(!changed.status.compliant);
        let Json(list) = crate::list_devices(
            State(state.clone()),
            axum::Extension(crate::tenancy::TenantContext::default()),
            axum::extract::Query(crate::DevicesQuery {
                needs_security_patches: false,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            list.devices
                .iter()
                .find(|item| item.id == device)
                .unwrap()
                .status
                .state,
            DeviceState::Stale
        );
        let Json(checks) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(checks.state, DeviceState::Stale);
        let (report, _) = build_compliance_report_input(state).await.unwrap();
        assert_eq!(
            report
                .devices
                .iter()
                .find(|row| row.device_id == device)
                .unwrap()
                .state,
            DeviceState::Stale
        );
        let predicate = zorva_core::PosturePredicate {
            require_checks: vec![check_id.clone()],
            ..Default::default()
        };
        assert!(!predicate.matches(&changed.status));
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let Json(old) = crate::get_device(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(old.status.state, DeviceState::Stale);
        request.status.check_policy_fingerprint =
            Some(zorva_core::check_policy_fingerprint(&spec.checks).unwrap());
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let Json(current) = crate::get_device(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(current.status.state, DeviceState::Compliant);
        let fingerprint = request.status.check_policy_fingerprint.take();
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let Json(unverified) = crate::get_device(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(unverified.status.state, DeviceState::Stale);
        request.status.check_policy_fingerprint = fingerprint;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(state, zorva_core::AdminRole::Owner).await;
        let mut group_spec = zorva_core::DeviceSpec::default();
        let mut group_check = spec.checks[0].clone();
        group_check.check_id = CheckId::parse("fixture.group_policy").unwrap();
        group_spec.checks.push(group_check);
        let group = zorva_core::UpsertGroupRequest {
            name: format!("policy-fixture-{device}"),
            priority: None,
            tags: vec![],
            spec: group_spec,
            pack_id: None,
            pack_version: None,
            check_overrides: vec![],
            device_ids: vec![device],
        };
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/groups")
                    .header(header::COOKIE, cookie)
                    .header("x-csrf-token", csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&group).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::CREATED);
        let Json(group_changed) = crate::get_device(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(group_changed.status.state, DeviceState::Stale);
        let Json(list) = crate::list_devices(
            State(state.clone()),
            axum::Extension(crate::tenancy::TenantContext::default()),
            axum::extract::Query(crate::DevicesQuery {
                needs_security_patches: false,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            list.devices
                .iter()
                .find(|item| item.id == device)
                .unwrap()
                .status
                .state,
            DeviceState::Stale
        );
        request.status.check_policy_fingerprint = None;
        assert_eq!(
            crate::tests::test_sync(&app, peer, &request).await.status(),
            axum::http::StatusCode::OK
        );
        let Json(legacy) = crate::get_device(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(legacy.status.state, DeviceState::Stale);
        if let DeviceStore::Postgres(pool) = &state.store {
            sqlx::query("DELETE FROM devices WHERE id = $1")
                .bind(device.as_uuid())
                .execute(pool)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn memory_policy_fingerprint_detects_stale_snapshots() {
        Box::pin(exercise_policy_fingerprint(&AppState::default())).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_policy_fingerprint_detects_stale_snapshots() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        Box::pin(exercise_policy_fingerprint(&state)).await;
    }

    async fn exercise_check_snapshots(state: &AppState) {
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device, "snapshot-fixture").await;
        let mut request = crate::tests::build_test_sync_req(device, "snapshot-fixture");
        let result = |id: &str, status| CheckResult {
            check_id: CheckId::parse(id).unwrap(),
            status,
            mode: CheckMode::Report,
            enforcement: zorva_core::EnforcementOutcome::NotAttempted,
            summary: "fixture".into(),
            details: None,
            remediation_hint: None,
            evaluated_at: Utc::now(),
            duration_ms: 0,
        };
        let first = result("fixture.first", CheckStatus::Pass);
        let removed = result("fixture.removed", CheckStatus::Fail);
        request.status.check_results = vec![first.clone(), removed];
        request.status.check_results_complete = Some(true);
        crate::tests::assign_test_result_policy(state, &mut request).await;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let Json(checks) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(checks.results.len(), 2);
        request.status.check_results.clear();
        request.status.check_results_complete = Some(false);
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let Json(checks) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(checks.state, DeviceState::Stale);
        assert_eq!(checks.results.len(), 2);
        let (report, _) = build_compliance_report_input(state).await.unwrap();
        assert_eq!(
            report
                .devices
                .iter()
                .find(|row| row.device_id == device)
                .unwrap()
                .state,
            DeviceState::Stale
        );
        request.status.check_results_complete = Some(true);
        request.status.check_results = vec![first];
        crate::tests::assign_test_result_policy(state, &mut request).await;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let Json(checks) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(checks.results.len(), 1);
        assert_eq!(checks.results[0].check_id.as_str(), "fixture.first");
        request.status.check_results.clear();
        request.status.check_results_complete = None; // Older agents cannot certify an empty snapshot.
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &request)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let Json(checks) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(checks.state, DeviceState::Stale);
        assert_eq!(checks.results.len(), 1);
        request.status.check_results_complete = Some(true);
        crate::tests::assign_test_result_policy(state, &mut request).await;
        assert_eq!(
            crate::tests::test_sync(&app, peer, &request).await.status(),
            axum::http::StatusCode::OK
        );
        let Json(checks) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(checks.results, Vec::<CheckResult>::new());
        if let DeviceStore::Postgres(pool) = &state.store {
            sqlx::query("DELETE FROM devices WHERE id = $1")
                .bind(device.as_uuid())
                .execute(pool)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn memory_sync_distinguishes_complete_and_pending_check_snapshots() {
        exercise_check_snapshots(&AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_sync_distinguishes_complete_and_pending_check_snapshots() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        exercise_check_snapshots(&state).await;
    }

    async fn exercise_persistent_error_age(state: &AppState) {
        let app = crate::build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device, "error-age-fixture").await;
        let now = DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap();
        let mut result = CheckResult {
            check_id: CheckId::parse("fixture.error_age").unwrap(),
            status: CheckStatus::Error,
            mode: CheckMode::Report,
            enforcement: zorva_core::EnforcementOutcome::NotAttempted,
            summary: "check failed to run".into(),
            details: None,
            remediation_hint: None,
            evaluated_at: now - ChronoDuration::hours(25),
            duration_ms: 0,
        };
        persist_check_results(&state.store, device, &[result.clone()], result.evaluated_at)
            .await
            .unwrap();
        result.evaluated_at = now;
        result.status = CheckStatus::Unknown;
        let mut first_sync = crate::tests::build_test_sync_req(device, "error-age-fixture");
        first_sync.status.check_results = vec![result.clone()];
        first_sync.status.check_results_complete = Some(true);
        crate::tests::assign_test_result_policy(state, &mut first_sync).await;
        assert_eq!(
            crate::tests::test_sync(&app, peer.clone(), &first_sync)
                .await
                .status(),
            axum::http::StatusCode::OK
        );
        let Json(checks) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(checks.state, DeviceState::AtRisk);
        assert_eq!(checks.results[0].evaluated_at, now);
        let (report, _) = build_compliance_report_input(state).await.unwrap();
        assert_eq!(
            report
                .devices
                .iter()
                .find(|row| row.device_id == device)
                .unwrap()
                .state,
            DeviceState::AtRisk
        );
        let mut request = crate::tests::build_test_sync_req(device, "error-age-fixture");
        request.status.check_results = vec![result.clone()];
        request
            .status
            .check_policy_fingerprint
            .clone_from(&first_sync.status.check_policy_fingerprint);
        assert_eq!(
            crate::tests::test_sync(&app, peer, &request).await.status(),
            axum::http::StatusCode::OK
        );
        let Json(device_record) = crate::get_device(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(device_record.status.state, DeviceState::AtRisk);
        assert!(!device_record.status.compliant);
        result.mode = CheckMode::Off;
        persist_check_results(&state.store, device, &[result.clone()], now)
            .await
            .unwrap();
        result.mode = CheckMode::Report;
        persist_check_results(&state.store, device, &[result.clone()], now)
            .await
            .unwrap();
        let Json(checks) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(checks.state, DeviceState::Compliant);
        result.status = CheckStatus::Pass;
        persist_check_results(&state.store, device, &[result.clone()], now)
            .await
            .unwrap();
        result.status = CheckStatus::Error;
        persist_check_results(&state.store, device, &[result], now)
            .await
            .unwrap();
        let Json(checks) = get_device_checks(State(state.clone()), Path(device.to_string()))
            .await
            .unwrap();
        assert_eq!(checks.state, DeviceState::Compliant);
        if let DeviceStore::Postgres(pool) = &state.store {
            sqlx::query("DELETE FROM devices WHERE id = $1")
                .bind(device.as_uuid())
                .execute(pool)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn memory_compliance_tracks_the_duration_of_repeated_errors() {
        exercise_persistent_error_age(&AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_compliance_tracks_the_duration_of_repeated_errors() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        exercise_persistent_error_age(&state).await;
    }

    #[tokio::test]
    async fn memory_tracks_previous_check_transitions() {
        let state = AppState::default();
        exercise_transition_persistence(&state, &state).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_tracks_previous_check_transitions_after_reconnect() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let restarted = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        exercise_transition_persistence(&state, &restarted).await;
    }

    #[tokio::test]
    async fn memory_compliance_uses_each_devices_reported_severity() {
        exercise_device_specific_severity(&AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_compliance_uses_each_devices_reported_severity() {
        use sqlx::Connection as _;
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        // Sync emits alerts; serialize with tests that inspect shared alert channels.
        let mut test_lock = sqlx::PgConnection::connect(&url).await.unwrap();
        sqlx::query("SELECT pg_advisory_lock(784632901)")
            .execute(&mut test_lock)
            .await
            .unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        exercise_device_specific_severity(&state).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises fleet transitions with real database fixtures"
    )]
    async fn postgres_fleet_compliance_respects_group_exception_expiry() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("migrated test database");
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("Postgres store")
        };
        let app = crate::build_router(state.clone(), &[]);
        let first = DeviceId::new();
        let second = DeviceId::new();
        let group = Uuid::new_v4().to_string();
        let id = CheckId::parse("fixture.fleet_compliance").expect("check ID");
        let now = Utc::now();
        let spec = zorva_core::DeviceSpec {
            checks: vec![zorva_core::ResolvedCheck {
                check_id: id.clone(),
                mode: CheckMode::Report,
                params: BTreeMap::new(),
                auto_confirm: false,
                confirmed: false,
                opt_in_fix: false,
                settings_key: None,
                excepted_until: None,
            }],
            ..Default::default()
        };
        for device in [first, second] {
            let peer = crate::tests::register_test_device(&app, device, "fleet-fixture").await;
            set_spec(&state, device, &spec).await;
            let mut request = crate::tests::build_test_sync_req(device, "fleet-fixture");
            request.status.check_results_complete = Some(true);
            request.status.check_policy_fingerprint =
                Some(zorva_core::check_policy_fingerprint(&spec.checks).unwrap());
            request.status.check_results = vec![CheckResult {
                check_id: id.clone(),
                status: CheckStatus::Fail,
                mode: CheckMode::Report,
                enforcement: zorva_core::EnforcementOutcome::NotAttempted,
                summary: "Fleet fixture".to_owned(),
                details: None,
                remediation_hint: None,
                evaluated_at: now,
                duration_ms: 0,
            }];
            assert_eq!(
                crate::tests::test_sync(&app, peer, &request).await.status(),
                axum::http::StatusCode::OK
            );
        }
        sqlx::query("INSERT INTO device_groups (group_id, name, spec, created_at) VALUES ($1, $1, '{}', now())")
            .bind(&group).execute(pool).await.expect("group");
        sqlx::query("INSERT INTO device_group_members (group_id, device_id) VALUES ($1, $2)")
            .bind(&group)
            .bind(first.as_uuid())
            .execute(pool)
            .await
            .expect("member");
        sqlx::query("INSERT INTO check_exceptions VALUES ($1, $2, 'group', $1, 'fixture', 'fixture', now(), now() + interval '1 hour')")
            .bind(&group).bind(id.as_str()).execute(pool).await.expect("exception");
        let Json(report) = get_fleet_compliance(
            State(state.clone()),
            axum::Extension(crate::tenancy::TenantContext::default()),
        )
        .await
        .expect("fleet report");
        assert!(report.total_devices >= 2);
        assert_eq!(
            report
                .top_failing_checks
                .iter()
                .find(|check| check.check_id == id)
                .expect("failing check")
                .failing_devices,
            1
        );
        sqlx::query("UPDATE check_exceptions SET expires_at = now() WHERE exception_id = $1")
            .bind(&group)
            .execute(pool)
            .await
            .expect("expire exception");
        let Json(report) = get_fleet_compliance(
            State(state.clone()),
            axum::Extension(crate::tenancy::TenantContext::default()),
        )
        .await
        .expect("fleet report");
        assert_eq!(
            report
                .top_failing_checks
                .iter()
                .find(|check| check.check_id == id)
                .expect("failing check")
                .failing_devices,
            2
        );
        set_spec(&state, first, &zorva_core::DeviceSpec::default()).await;
        let Json(report) = get_fleet_compliance(
            State(state.clone()),
            axum::Extension(crate::tenancy::TenantContext::default()),
        )
        .await
        .unwrap();
        assert!(!report.fleet_score_current);
        assert_eq!(
            report
                .top_failing_checks
                .iter()
                .find(|check| check.check_id == id)
                .unwrap()
                .failing_devices,
            1
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_check_catalog_lists_one_definition_per_id() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("migrated test database");
        let app = crate::build_router(state.clone(), &[]);
        let id = CheckId::parse("fixture.catalog").expect("check ID");
        let first = DeviceId::new();
        let second = DeviceId::new();
        for (device, title) in [
            (first, "First device check"),
            (second, "Second device check"),
        ] {
            crate::tests::register_test_device(&app, device, "catalog-fixture").await;
            store_device_catalog(
                &state.store,
                device,
                vec![CheckDefinition {
                    id: id.clone(),
                    title: title.to_owned(),
                    description: "Catalog fixture".to_owned(),
                    area: "fixture".to_owned(),
                    severity: Severity::Medium,
                    default_mode: CheckMode::Report,
                    remediation_kind: zorva_core::RemediationKind::Manual,
                    remediation_hint: String::new(),
                    requires_confirmation: false,
                    reboot_required: false,
                    params: Vec::new(),
                    references: Vec::new(),
                }],
            )
            .await
            .expect("store catalog");
        }
        let Json(catalog) = list_check_catalog(State(state.clone()))
            .await
            .expect("list catalog");
        assert_eq!(
            catalog
                .iter()
                .filter(|definition| definition.id == id)
                .count(),
            1
        );
        let DeviceStore::Postgres(pool) = state.store else {
            panic!("PostgreSQL store required");
        };
        let mut connection = pool.acquire().await.expect("database connection");
        let catalog = postgres_device_catalog(&mut connection, second)
            .await
            .expect("device catalog");
        assert_eq!(catalog[&id].title, "Second device check");
    }
}
