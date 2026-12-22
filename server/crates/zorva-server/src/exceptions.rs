use crate::{ApiError, AppState, DeviceStore, fleet};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::Row;
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;
use zorva_core::{
    AdminSessionInfo, CheckException, CheckId, CreateExceptionRequest, DeviceId, ExceptionScope,
    resolve_excepted_checks_for_device, validate_exception_request,
};

#[derive(Debug, Default)]
pub(crate) struct MemoryExceptionsState {
    pub exceptions: HashMap<String, CheckException>,
}

/// Lists all active and recently configured check exceptions (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
#[utoipa::path(
    get, path = "/api/v1/exceptions", security(("admin_session" = [])),
    responses(
        (status = 200, description = "Configured exceptions, ordered by expiry", body = [crate::api_schema::CheckExceptionSchema]),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn list_exceptions(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<CheckException>>, ApiError> {
    let mut list = load_tenant_exceptions(&state.store, tenant.tenant_id).await?;
    list.sort_by_key(|e| e.expires_at);
    Ok(Json(list))
}

/// Creates a time-bounded check exception (admin-only, max 365 days).
///
/// # Errors
///
/// Returns [`ApiError`] if validation or persistence fails.
#[utoipa::path(
    post, path = "/api/v1/exceptions", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = crate::api_schema::CreateExceptionSchema,
    responses(
        (status = 201, description = "Exception created", body = crate::api_schema::CheckExceptionSchema),
        (status = 400, description = "Invalid request"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn create_exception(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(req): Json<CreateExceptionRequest>,
) -> Result<(StatusCode, Json<CheckException>), ApiError> {
    let now = Utc::now();
    if let Err(msg) = validate_exception_request(&req, now) {
        return Err(ApiError::BadRequest(msg));
    }
    if req.scope_kind == ExceptionScope::Device
        && let Some(raw) = req.scope_target_id.as_deref()
        && let Ok(uuid) = Uuid::parse_str(raw.trim())
        && let Some(owner) =
            crate::tenancy::resolve_device_tenant(&state.store, DeviceId::from_uuid(uuid)).await?
        && owner != tenant.tenant_id
    {
        return Err(crate::tenancy::cross_tenant_forbidden());
    }
    if req.scope_kind == ExceptionScope::Group
        && let Some(raw) = req.scope_target_id.as_deref()
        && let Some(owner) = crate::tenancy::resolve_group_tenant(&state.store, raw.trim()).await?
        && owner != tenant.tenant_id
    {
        return Err(crate::tenancy::cross_tenant_forbidden());
    }

    let exception = CheckException {
        exception_id: Uuid::new_v4().to_string(),
        check_id: req.check_id,
        scope_kind: req.scope_kind,
        scope_target_id: req.scope_target_id.map(|s| s.trim().to_owned()),
        reason: req.reason.trim().to_owned(),
        created_by: session.user.email.clone(),
        created_at: now,
        expires_at: req.expires_at,
    };

    match &state.store {
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO check_exceptions (exception_id, tenant_id, check_id, scope_kind, scope_target_id, reason, created_by, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(&exception.exception_id)
            .bind(tenant.tenant_id)
            .bind(exception.check_id.as_str())
            .bind(scope_as_str(exception.scope_kind))
            .bind(&exception.scope_target_id)
            .bind(&exception.reason)
            .bind(&exception.created_by)
            .bind(exception.created_at)
            .bind(exception.expires_at)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .tenancy
                .exception_tenants
                .insert(exception.exception_id.clone(), tenant.tenant_id);
            guard
                .exceptions
                .exceptions
                .insert(exception.exception_id.clone(), exception.clone());
        }
    }

    let target_dev = if exception.scope_kind == ExceptionScope::Device {
        exception
            .scope_target_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(DeviceId::from_uuid)
    } else {
        None
    };

    fleet::record_fleet_audit(
        &state.store,
        target_dev,
        "exception",
        &session.user.email,
        &format!(
            "accepted risk for {} ({:?}, expires {}): {}",
            exception.check_id.as_str(),
            exception.scope_kind,
            exception.expires_at.to_rfc3339(),
            exception.reason
        ),
    )
    .await;

    Ok((StatusCode::CREATED, Json(exception)))
}

/// Deletes a check exception (admin-only) and writes an audit event.
///
/// # Errors
///
/// Returns [`ApiError`] if not found or persistence fails.
#[utoipa::path(
    delete, path = "/api/v1/exceptions/{exception_id}", security(("admin_session" = [])),
    params(("exception_id" = String, Path, description = "Exception identifier"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses(
        (status = 204, description = "Exception deleted"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Exception not found"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn delete_exception(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(exception_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    match &state.store {
        DeviceStore::Postgres(pool) => {
            let res = sqlx::query("DELETE FROM check_exceptions WHERE exception_id = $1")
                .bind(&exception_id)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            if res.rows_affected() == 0 {
                return Err(ApiError::NotFound(format!(
                    "exception {exception_id} not found"
                )));
            }
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if guard.exceptions.exceptions.remove(&exception_id).is_none() {
                return Err(ApiError::NotFound(format!(
                    "exception {exception_id} not found"
                )));
            }
        }
    }

    fleet::record_fleet_audit(
        &state.store,
        None,
        "exception",
        &session.user.email,
        &format!("deleted exception {exception_id}"),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Resolves active `(CheckId -> expires_at)` exceptions applying to `device_id` at `now`.
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
pub(crate) async fn active_excepted_map_for_device(
    store: &DeviceStore,
    device_id: DeviceId,
    now: DateTime<Utc>,
) -> Result<BTreeMap<CheckId, DateTime<Utc>>, ApiError> {
    let all = load_all_exceptions(store).await?;
    let group_ids = fleet::device_group_ids(store, device_id).await?;
    Ok(resolve_excepted_checks_for_device(
        &all, device_id, &group_ids, now,
    ))
}

/// `GET /api/v1/exceptions/expiring` — returns exceptions expiring within 7 days (admin-only).
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
#[utoipa::path(
    get, path = "/api/v1/exceptions/expiring", security(("admin_session" = [])),
    responses(
        (status = 200, description = "Active exceptions expiring within seven days", body = [crate::api_schema::CheckExceptionSchema]),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Database failure")
    )
)]
pub(crate) async fn get_expiring_exceptions(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<CheckException>>, ApiError> {
    let now = Utc::now();
    let horizon = now + ChronoDuration::days(7);
    let list = load_tenant_exceptions(&state.store, tenant.tenant_id)
        .await?
        .into_iter()
        .filter(|e| e.expires_at > now && e.expires_at <= horizon)
        .collect();
    Ok(Json(list))
}

pub(crate) async fn load_tenant_exceptions(
    store: &DeviceStore,
    tenant_id: Uuid,
) -> Result<Vec<CheckException>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT exception_id, check_id, scope_kind, scope_target_id, reason, created_by, created_at, expires_at FROM check_exceptions WHERE tenant_id = $1",
            )
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<CheckException, ApiError> {
                    let cid_str: String = r.try_get("check_id").map_err(|_| ApiError::Internal)?;
                    let check_id = CheckId::parse(&cid_str).map_err(|_| ApiError::Internal)?;
                    let scope_str: String =
                        r.try_get("scope_kind").map_err(|_| ApiError::Internal)?;
                    Ok(CheckException {
                        exception_id: r.try_get("exception_id").map_err(|_| ApiError::Internal)?,
                        check_id,
                        scope_kind: str_to_scope(&scope_str),
                        scope_target_id: r
                            .try_get("scope_target_id")
                            .map_err(|_| ApiError::Internal)?,
                        reason: r.try_get("reason").map_err(|_| ApiError::Internal)?,
                        created_by: r.try_get("created_by").map_err(|_| ApiError::Internal)?,
                        created_at: r.try_get("created_at").map_err(|_| ApiError::Internal)?,
                        expires_at: r.try_get("expires_at").map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(guard
                .exceptions
                .exceptions
                .iter()
                .filter(|(id, _)| guard.tenancy.exception_tenant(id) == tenant_id)
                .map(|(_, e)| e.clone())
                .collect())
        }
    }
}

/// Returns active exceptions expiring within `within_days` days from `now` (e.g., 7-day warning).
///
/// # Errors
///
/// Returns [`ApiError`] if database lookup fails.
#[cfg(test)]
pub(crate) async fn list_expiring_exceptions(
    store: &DeviceStore,
    within_days: i64,
    now: DateTime<Utc>,
) -> Result<Vec<CheckException>, ApiError> {
    let all = load_all_exceptions(store).await?;
    let horizon = now + ChronoDuration::days(within_days);
    Ok(all
        .into_iter()
        .filter(|e| e.expires_at > now && e.expires_at <= horizon)
        .collect())
}

pub(crate) async fn load_all_exceptions(
    store: &DeviceStore,
) -> Result<Vec<CheckException>, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT exception_id, check_id, scope_kind, scope_target_id, reason, created_by, created_at, expires_at FROM check_exceptions",
            )
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            rows.into_iter()
                .map(|r| -> Result<CheckException, ApiError> {
                    let cid_str: String = r.try_get("check_id").map_err(|_| ApiError::Internal)?;
                    let check_id = CheckId::parse(&cid_str).map_err(|_| ApiError::Internal)?;
                    let scope_str: String =
                        r.try_get("scope_kind").map_err(|_| ApiError::Internal)?;
                    Ok(CheckException {
                        exception_id: r.try_get("exception_id").map_err(|_| ApiError::Internal)?,
                        check_id,
                        scope_kind: str_to_scope(&scope_str),
                        scope_target_id: r
                            .try_get("scope_target_id")
                            .map_err(|_| ApiError::Internal)?,
                        reason: r.try_get("reason").map_err(|_| ApiError::Internal)?,
                        created_by: r.try_get("created_by").map_err(|_| ApiError::Internal)?,
                        created_at: r.try_get("created_at").map_err(|_| ApiError::Internal)?,
                        expires_at: r.try_get("expires_at").map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(guard.exceptions.exceptions.values().cloned().collect())
        }
    }
}

const fn scope_as_str(scope: ExceptionScope) -> &'static str {
    match scope {
        ExceptionScope::Fleet => "fleet",
        ExceptionScope::Device => "device",
        ExceptionScope::Group => "group",
    }
}

fn str_to_scope(s: &str) -> ExceptionScope {
    match s {
        "device" => ExceptionScope::Device,
        "group" => ExceptionScope::Group,
        _ => ExceptionScope::Fleet,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;
    use zorva_core::{
        AdminRole, CheckDefinition, CheckMode, CheckResult, CheckStatus, DeviceChecksResponse,
        DeviceState, EnforcementOutcome, FleetAuditEvent, RemediationKind, Severity,
    };

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Tests exception creation, scoring exclusion, expiry, deletion, and audit"
    )]
    async fn exception_excludes_failing_check_from_non_compliant_until_expiry() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let device_id = DeviceId::new();
        let peer = crate::tests::register_test_device(&app, device_id, "exc-host-01").await;

        let check_id = CheckId::parse("boot.secure_boot").expect("id");
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            guard
                .devices
                .get_mut(&device_id)
                .unwrap()
                .record
                .status
                .check_results_complete = Some(true);
            guard
                .devices
                .get_mut(&device_id)
                .unwrap()
                .record
                .status
                .check_policy_fingerprint =
                Some(zorva_core::check_policy_fingerprint(&[]).unwrap());
            guard.checks.catalog.insert(
                check_id.clone(),
                CheckDefinition {
                    id: check_id.clone(),
                    title: "Secure Boot".to_owned(),
                    description: "UEFI Secure Boot must be enabled".to_owned(),
                    area: "boot".to_owned(),
                    severity: Severity::High,
                    default_mode: CheckMode::Enforce,
                    remediation_kind: RemediationKind::Manual,
                    remediation_hint: "Enable Secure Boot in UEFI".to_owned(),
                    requires_confirmation: false,
                    reboot_required: false,
                    params: vec![],
                    references: vec![],
                },
            );
            guard.checks.latest.insert(
                (device_id, check_id.clone()),
                CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::Fail,
                    mode: CheckMode::Enforce,
                    enforcement: EnforcementOutcome::Failed,
                    summary: "Secure Boot disabled".to_owned(),
                    details: None,
                    remediation_hint: Some("Enable Secure Boot in UEFI".to_owned()),
                    evaluated_at: Utc::now(),
                    duration_ms: 5,
                },
            );
        }
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!()
        };
        let result = mem.read().await.checks.latest[&(device_id, check_id.clone())].clone();
        let mut request = crate::tests::build_test_sync_req(device_id, "exc-host-01");
        request.status.check_results = vec![result];
        crate::tests::assign_test_result_policy(&state, &mut request).await;
        assert_eq!(
            crate::tests::test_sync(&app, peer, &request).await.status(),
            StatusCode::OK
        );

        // Rejects > 365 day exception.
        let too_long = CreateExceptionRequest {
            check_id: check_id.clone(),
            scope_kind: ExceptionScope::Device,
            scope_target_id: Some(device_id.to_string()),
            reason: "Hardware unsupported".to_owned(),
            expires_at: Utc::now() + ChronoDuration::days(400),
        };
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/exceptions")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&too_long).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // Create 5-day exception (also triggers 7-day expiring-soon helper).
        let valid_req = CreateExceptionRequest {
            check_id: check_id.clone(),
            scope_kind: ExceptionScope::Device,
            scope_target_id: Some(device_id.to_string()),
            reason: "Old desktop BIOS".to_owned(),
            expires_at: Utc::now() + ChronoDuration::days(5),
        };
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/exceptions")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&valid_req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(ok_resp.status(), StatusCode::CREATED);
        let created: CheckException = serde_json::from_slice(
            &axum::body::to_bytes(ok_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");

        let expiring = list_expiring_exceptions(&state.store, 7, Utc::now())
            .await
            .expect("expiring");
        assert_eq!(expiring.len(), 1);

        // With active exception, device is Compliant and check_id is listed in excepted_checks.
        let chk_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/devices/{device_id}/checks"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(chk_resp.status(), StatusCode::OK);
        let parsed: DeviceChecksResponse = serde_json::from_slice(
            &axum::body::to_bytes(chk_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert_eq!(parsed.state, DeviceState::Compliant);
        assert_eq!(parsed.excepted_checks, vec![check_id.clone()]);

        // Delete exception -> check immediately counts as NonCompliant again, audit recorded.
        let del_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/exceptions/{}", created.exception_id))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

        let chk_after = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/devices/{device_id}/checks"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        let parsed_after: DeviceChecksResponse = serde_json::from_slice(
            &axum::body::to_bytes(chk_after.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert_eq!(parsed_after.state, DeviceState::NonCompliant);
        assert_eq!(parsed_after.excepted_checks, []);

        let audit_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/audit")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        let events: Vec<FleetAuditEvent> = serde_json::from_slice(
            &axum::body::to_bytes(audit_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert!(events.iter().filter(|e| e.category == "exception").count() >= 2);
    }
}
