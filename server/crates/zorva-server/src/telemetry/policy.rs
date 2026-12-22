//! Atomic device telemetry policy changes and administrator audit.

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
};
use zorva_core::{AdminAuditEvent, AdminSessionInfo, DeviceSpec, TelemetryPolicy};

#[utoipa::path(put, path = "/api/v1/devices/{id}/telemetry-policy", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"), ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body(content = Option<crate::api_schema::SyncTelemetryPolicySchema>, description = "Device telemetry override, or null to remove it"),
    responses((status = 200, description = "Saved device specification", body = crate::api_schema::SyncDeviceSpecSchema),
        (status = 400, description = "Invalid device ID or telemetry policy"),
        (status = 401, description = "Administrator session required"),
        (status = 403, description = "Insufficient role or invalid CSRF token"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Policy or audit storage failed")))]
pub(crate) async fn update(
    State(state): State<crate::AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(id): Path<String>,
    payload: Result<Json<Option<TelemetryPolicy>>, JsonRejection>,
) -> Result<Json<DeviceSpec>, crate::ApiError> {
    if !session.user.role.can_mutate() {
        return Err(crate::ApiError::Forbidden(
            "admin or owner role required".into(),
        ));
    }
    let Json(policy) =
        payload.map_err(|_| crate::ApiError::BadRequest("invalid telemetry policy".into()))?;
    if let Some(policy) = &policy {
        policy.validate().map_err(|error| {
            crate::ApiError::BadRequest(format!("invalid telemetry policy: {error}"))
        })?;
    }
    let device_id = crate::parse_device_id(&id)?;
    change_device_spec(
        &state.store,
        device_id,
        session.user.email,
        "telemetry.policy.update",
        format!("updated telemetry policy for device {device_id}"),
        |spec| spec.telemetry = policy,
    )
    .await
    .map(Json)
}

/// Changes one part of a device specification and records the change in the audit log of the
/// tenant of the device.
///
/// PostgreSQL does both in one transaction.
pub(crate) async fn change_device_spec(
    store: &crate::DeviceStore,
    device_id: zorva_core::DeviceId,
    actor: String,
    action: &str,
    detail: String,
    change: impl FnOnce(&mut DeviceSpec),
) -> Result<DeviceSpec, crate::ApiError> {
    let event = AdminAuditEvent {
        event_id: uuid::Uuid::new_v4().to_string(),
        actor: Some(actor),
        action: action.to_owned(),
        outcome: "success".into(),
        detail,
        occurred_at: chrono::Utc::now(),
    };
    let saved = match store {
        crate::DeviceStore::Memory(memory) => {
            let mut guard = memory.write().await;
            let saved = {
                let device = guard.devices.get_mut(&device_id).ok_or_else(|| {
                    crate::ApiError::NotFound(format!("device {device_id} not found"))
                })?;
                change(&mut device.record.spec);
                device.record.spec.clone()
            };
            if let Some(tenant) = guard.tenancy.device_tenants.get(&device_id).copied() {
                guard
                    .tenancy
                    .admin_audit_tenants
                    .insert(event.event_id.clone(), tenant);
            }
            guard.admin_auth.audit_events.push(event);
            saved
        }
        crate::DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| crate::ApiError::Internal)?;
            let mut spec: DeviceSpec = sqlx::query_scalar::<_, sqlx::types::Json<DeviceSpec>>(
                "SELECT spec FROM devices WHERE id = $1 FOR UPDATE",
            )
            .bind(device_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| crate::ApiError::Internal)?
            .ok_or_else(|| crate::ApiError::NotFound(format!("device {device_id} not found")))?
            .0;
            change(&mut spec);
            sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
                .bind(device_id.as_uuid())
                .bind(sqlx::types::Json(&spec))
                .execute(&mut *tx)
                .await
                .map_err(|_| crate::ApiError::Internal)?;
            sqlx::query("INSERT INTO admin_audit_events (event_id, actor, action, outcome, detail, occurred_at, tenant_id) SELECT $1, $2, $3, $4, $5, $6, tenant_id FROM devices WHERE id = $7")
                .bind(&event.event_id).bind(&event.actor).bind(&event.action).bind(&event.outcome)
                .bind(&event.detail).bind(event.occurred_at).bind(device_id.as_uuid()).execute(&mut *tx).await
                .map_err(|_| crate::ApiError::Internal)?;
            tx.commit().await.map_err(|_| crate::ApiError::Internal)?;
            spec
        }
    };
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt as _;
    use zorva_core::{AdminRole, DeviceId, MetricsPolicy, PolicyKeyRing, SyncResponse};

    #[expect(
        clippy::too_many_lines,
        reason = "covers authorization, validation, preservation, audit and signed sync for each store"
    )]
    async fn exercise_policy(state: crate::AppState) {
        let app = crate::build_router(state.clone(), &[]);
        let id = DeviceId::new();
        let peer = crate::tests::register_test_device(&app, id, "policy-test").await;
        let (admin, csrf) = crate::tests::create_test_admin_session(&state, AdminRole::Admin).await;
        let (viewer, viewer_csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Viewer).await;
        let mut baseline = crate::raw_device(&state.store, id).await.unwrap().spec;
        baseline.packages = vec!["preserve-package".into()];
        baseline
            .policies
            .insert("preserve-key".into(), "value".into());
        baseline.protection = Some(zorva_core::ProtectionPolicy {
            dns_bypass: Some(true),
            report_events: Some(false),
        });
        baseline.checks.push(zorva_core::ResolvedCheck {
            check_id: zorva_core::CheckId::parse("disk.luks_enabled").unwrap(),
            mode: zorva_core::CheckMode::Report,
            params: std::collections::BTreeMap::new(),
            auto_confirm: false,
            confirmed: false,
            opt_in_fix: false,
            settings_key: None,
            excepted_until: None,
        });
        match &state.store {
            crate::DeviceStore::Memory(mem) => {
                mem.write().await.devices.get_mut(&id).unwrap().record.spec = baseline.clone();
            }
            crate::DeviceStore::Postgres(pool) => {
                sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
                    .bind(id.as_uuid())
                    .bind(sqlx::types::Json(&baseline))
                    .execute(pool)
                    .await
                    .unwrap();
            }
        }
        let path = format!("/api/v1/devices/{id}/telemetry-policy");
        let request = |cookie: &str, token: &str, body: &str| {
            Request::builder()
                .method("PUT")
                .uri(&path)
                .header("cookie", cookie)
                .header("x-csrf-token", token)
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap()
        };
        let valid = r#"{"metrics":{"interval_secs":60},"logs":null}"#;
        assert_eq!(
            app.clone()
                .oneshot(request(&viewer, &viewer_csrf, valid))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.clone()
                .oneshot(request(&admin, "invalid", valid))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.clone()
                .oneshot(request(
                    &admin,
                    &csrf,
                    r#"{"metrics":{"interval_secs":1},"logs":null}"#
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            app.clone()
                .oneshot(request(&admin, &csrf, r#"{"metrics":42}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let response = app
            .clone()
            .oneshot(request(&admin, &csrf, valid))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let saved: DeviceSpec = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(saved.packages, baseline.packages);
        assert_eq!(saved.policies, baseline.policies);
        assert_eq!(saved.checks, baseline.checks);
        assert_eq!(saved.protection, baseline.protection);
        assert_eq!(
            saved.telemetry.as_ref().unwrap().metrics,
            Some(MetricsPolicy { interval_secs: 60 })
        );
        let keys = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/policy-keys")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let keys: crate::PolicyKeysResponse =
            serde_json::from_slice(&axum::body::to_bytes(keys.into_body(), 65536).await.unwrap())
                .unwrap();
        let sync = crate::tests::test_sync(
            &app,
            peer,
            &crate::tests::build_test_sync_req(id, "policy-test"),
        )
        .await;
        assert_eq!(sync.status(), StatusCode::OK);
        let sync: SyncResponse = serde_json::from_slice(
            &axum::body::to_bytes(sync.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let verified = PolicyKeyRing::from_keys(&keys.keys)
            .unwrap()
            .verify(&sync.signed_bundle.unwrap(), id, 0, chrono::Utc::now())
            .unwrap();
        assert_eq!(verified.spec.telemetry, saved.telemetry);
        let response = app.oneshot(request(&admin, &csrf, "null")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cleared: DeviceSpec = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(cleared.telemetry.is_none());
        assert_eq!(cleared.packages, baseline.packages);
        let detail = format!("updated telemetry policy for device {id}");
        let count = match &state.store {
            crate::DeviceStore::Memory(mem) => i64::try_from(
                mem.read()
                    .await
                    .admin_auth
                    .audit_events
                    .iter()
                    .filter(|e| e.action == "telemetry.policy.update" && e.detail == detail)
                    .count(),
            )
            .unwrap(),
            crate::DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM admin_audit_events WHERE action = 'telemetry.policy.update' AND detail = $1",
            )
            .bind(&detail)
            .fetch_one(pool)
            .await
            .unwrap(),
        };
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn policy_update_preserves_other_fields_and_reaches_signed_sync() {
        exercise_policy(crate::AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_policy_update_preserves_fields_and_audits() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        exercise_policy(
            crate::AppState::connect_postgres(&url, None, None, None)
                .await
                .unwrap(),
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_audit_failure_rolls_back_policy_update() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = crate::AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = crate::build_router(state.clone(), &[]);
        let id = DeviceId::new();
        crate::tests::register_test_device(&app, id, "policy-rollback").await;
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Admin).await;
        let crate::DeviceStore::Postgres(pool) = &state.store else {
            panic!("postgres store")
        };
        sqlx::query("CREATE FUNCTION reject_telemetry_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'telemetry.policy.update' THEN RAISE EXCEPTION 'test failure'; END IF; RETURN NEW; END $$").execute(pool).await.unwrap();
        sqlx::query("CREATE TRIGGER reject_telemetry_audit BEFORE INSERT ON admin_audit_events FOR EACH ROW EXECUTE FUNCTION reject_telemetry_audit()").execute(pool).await.unwrap();
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/api/v1/devices/{id}/telemetry-policy"))
            .header("cookie", cookie)
            .header("x-csrf-token", csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"metrics":{"interval_secs":60},"logs":null}"#,
            ))
            .unwrap();
        assert_eq!(
            app.oneshot(request).await.unwrap().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(
            crate::raw_device(&state.store, id)
                .await
                .unwrap()
                .spec
                .telemetry
                .is_none()
        );
        sqlx::query("DROP TRIGGER reject_telemetry_audit ON admin_audit_events")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION reject_telemetry_audit()")
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_policy_update_preserves_a_concurrent_spec_change() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = crate::AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = crate::build_router(state.clone(), &[]);
        let id = DeviceId::new();
        crate::tests::register_test_device(&app, id, "policy-race").await;
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Admin).await;
        let crate::DeviceStore::Postgres(pool) = &state.store else {
            panic!("postgres store")
        };
        let mut spec = crate::raw_device(&state.store, id).await.unwrap().spec;
        spec.packages = vec!["concurrent-package".into()];
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(sqlx::types::Json(&spec))
            .execute(&mut *transaction)
            .await
            .unwrap();
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/api/v1/devices/{id}/telemetry-policy"))
            .header("cookie", cookie)
            .header("x-csrf-token", csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"metrics":{"interval_secs":60},"logs":null}"#,
            ))
            .unwrap();
        let mut task = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(150), &mut task)
                .await
                .is_err()
        );
        transaction.commit().await.unwrap();
        assert_eq!(task.await.unwrap().status(), StatusCode::OK);
        let saved = crate::raw_device(&state.store, id).await.unwrap().spec;
        assert_eq!(saved.packages, vec!["concurrent-package"]);
        assert!(saved.telemetry.is_some());
    }
}
