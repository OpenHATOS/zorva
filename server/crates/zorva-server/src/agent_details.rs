//! Storage of agent details and capability checks before remote commands are queued (`#58`).

use crate::{ApiError, DeviceStore, deserialize_enum};
use chrono::{DateTime, Utc};
use sqlx::{Postgres, Row as _, Transaction};
use std::collections::BTreeSet;
use zorva_core::assignment_compat::DeviceFacts;
use zorva_core::{AgentDetails, DeviceId, EffectiveCapabilities, Platform};

/// Returns the capabilities that apply to a device right now.
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the device does not exist, or [`ApiError::Internal`] on
/// a store or decoding failure.
pub(crate) async fn effective_capabilities(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<EffectiveCapabilities, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                r"
                SELECT d.platform, a.protocol_version, a.observed_at, a.edition, a.build,
                       a.revision, a.architecture, a.report_capabilities,
                       a.enforcement_capabilities
                FROM devices AS d
                LEFT JOIN device_agent_details AS a ON a.device_id = d.id
                WHERE d.id = $1
                ",
            )
            .bind(device_id.as_uuid())
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            let platform: String = row.try_get("platform").map_err(|_| ApiError::Internal)?;
            let platform: Platform = deserialize_enum(&platform)?;
            let details = details_from_row(&row)?;
            Ok(EffectiveCapabilities::for_device(
                platform,
                details.as_ref(),
            ))
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let device = guard
                .devices
                .get(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            Ok(EffectiveCapabilities::for_device(
                device.record.platform,
                device.record.status.agent.as_ref(),
            ))
        }
    }
}

/// Returns the facts that decide which checks a device can receive (`#60`).
///
/// # Errors
///
/// Returns [`ApiError::NotFound`] if the device does not exist, or [`ApiError::Internal`] on
/// a store or decoding failure.
pub(crate) async fn device_facts(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<DeviceFacts, ApiError> {
    match store {
        DeviceStore::Postgres(pool) => device_facts_pg(pool, device_id).await,
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            device_facts_in(&guard, device_id)
        }
    }
}

/// Returns the facts of a device from a Postgres connection or pool.
pub(crate) async fn device_facts_pg<'e, E>(
    executor: E,
    device_id: DeviceId,
) -> Result<DeviceFacts, ApiError>
where
    E: sqlx::PgExecutor<'e>,
{
    let row = sqlx::query(
        r"
        SELECT d.platform, a.protocol_version, a.observed_at, a.edition, a.build,
               a.revision, a.architecture, a.report_capabilities,
               a.enforcement_capabilities
        FROM devices AS d
        LEFT JOIN device_agent_details AS a ON a.device_id = d.id
        WHERE d.id = $1
        ",
    )
    .bind(device_id.as_uuid())
    .fetch_optional(executor)
    .await
    .map_err(|_| ApiError::Internal)?
    .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    let platform: String = row.try_get("platform").map_err(|_| ApiError::Internal)?;
    let platform: Platform = deserialize_enum(&platform)?;
    let details = details_from_row(&row)?;
    Ok(DeviceFacts::new(platform, details.as_ref()))
}

/// Returns the facts of a device from the in-memory store.
pub(crate) fn device_facts_in(
    guard: &crate::MemoryStore,
    device_id: DeviceId,
) -> Result<DeviceFacts, ApiError> {
    let device = guard
        .devices
        .get(&device_id)
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    Ok(DeviceFacts::new(
        device.record.platform,
        device.record.status.agent.as_ref(),
    ))
}

fn details_from_row(row: &sqlx::postgres::PgRow) -> Result<Option<AgentDetails>, ApiError> {
    let protocol: Option<i64> = row
        .try_get("protocol_version")
        .map_err(|_| ApiError::Internal)?;
    let Some(protocol) = protocol else {
        return Ok(None);
    };
    let observed_at: DateTime<Utc> = row.try_get("observed_at").map_err(|_| ApiError::Internal)?;
    let build: Option<i64> = row.try_get("build").map_err(|_| ApiError::Internal)?;
    let revision: Option<i64> = row.try_get("revision").map_err(|_| ApiError::Internal)?;
    let report: Vec<String> = row
        .try_get("report_capabilities")
        .map_err(|_| ApiError::Internal)?;
    let enforcement: Vec<String> = row
        .try_get("enforcement_capabilities")
        .map_err(|_| ApiError::Internal)?;
    Ok(Some(AgentDetails {
        protocol_version: u32::try_from(protocol).map_err(|_| ApiError::Internal)?,
        observed_at,
        edition: row.try_get("edition").map_err(|_| ApiError::Internal)?,
        build: build
            .map(u32::try_from)
            .transpose()
            .map_err(|_| ApiError::Internal)?,
        revision: revision
            .map(u32::try_from)
            .transpose()
            .map_err(|_| ApiError::Internal)?,
        architecture: row
            .try_get("architecture")
            .map_err(|_| ApiError::Internal)?,
        report_capabilities: report.into_iter().collect::<BTreeSet<_>>(),
        enforcement_capabilities: enforcement.into_iter().collect::<BTreeSet<_>>(),
    }))
}

/// Replaces or removes the stored details of one device inside the sync transaction.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] if the write fails.
pub(crate) async fn store_postgres(
    transaction: &mut Transaction<'_, Postgres>,
    device_id: DeviceId,
    details: Option<&AgentDetails>,
) -> Result<(), ApiError> {
    let Some(details) = details else {
        sqlx::query("DELETE FROM device_agent_details WHERE device_id = $1")
            .bind(device_id.as_uuid())
            .execute(&mut **transaction)
            .await
            .map_err(|_| ApiError::Internal)?;
        return Ok(());
    };
    sqlx::query(
        r"
        INSERT INTO device_agent_details (device_id, protocol_version, observed_at, edition,
            build, revision, architecture, report_capabilities, enforcement_capabilities)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (device_id) DO UPDATE SET
            protocol_version = EXCLUDED.protocol_version,
            observed_at = EXCLUDED.observed_at,
            edition = EXCLUDED.edition,
            build = EXCLUDED.build,
            revision = EXCLUDED.revision,
            architecture = EXCLUDED.architecture,
            report_capabilities = EXCLUDED.report_capabilities,
            enforcement_capabilities = EXCLUDED.enforcement_capabilities
        ",
    )
    .bind(device_id.as_uuid())
    .bind(i64::from(details.protocol_version))
    .bind(details.observed_at)
    .bind(details.edition.as_deref())
    .bind(details.build.map(i64::from))
    .bind(details.revision.map(i64::from))
    .bind(details.architecture.as_deref())
    .bind(
        details
            .report_capabilities
            .iter()
            .cloned()
            .collect::<Vec<String>>(),
    )
    .bind(
        details
            .enforcement_capabilities
            .iter()
            .cloned()
            .collect::<Vec<String>>(),
    )
    .execute(&mut **transaction)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::tests::{
        build_test_sync_req, create_test_admin_session, enroll_test_peer, post_json_with_peer,
        test_sync,
    };
    use crate::tls::TlsPeer;
    use crate::{AppState, DeviceStore, build_router};
    use axum::extract::connect_info::ConnectInfo;
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode, header},
    };
    use chrono::Utc;
    use std::collections::BTreeSet;
    use tower::ServiceExt;
    use zorva_core::{
        AGENT_PROTOCOL_VERSION, AdminRole, AgentDetails, DeviceId, EnqueueCommandRequest, Platform,
        RemoteCommandKind, SyncRequest,
    };

    fn details(enforcement: &[&str]) -> AgentDetails {
        AgentDetails {
            protocol_version: AGENT_PROTOCOL_VERSION,
            observed_at: Utc::now(),
            edition: Some("Home".to_owned()),
            build: Some(26100),
            revision: Some(1),
            architecture: Some("x64".to_owned()),
            report_capabilities: BTreeSet::from(["checks.evaluate".to_owned()]),
            enforcement_capabilities: enforcement.iter().map(|t| (*t).to_owned()).collect(),
        }
    }

    fn windows_sync(device: DeviceId, hostname: &str, agent: Option<AgentDetails>) -> SyncRequest {
        let mut req = build_test_sync_req(device, hostname);
        req.platform = Platform::Windows;
        req.status.agent = agent;
        req
    }

    async fn enqueue(
        app: &Router,
        cookie: &str,
        csrf: &str,
        device: DeviceId,
        kind: RemoteCommandKind,
    ) -> StatusCode {
        let body = EnqueueCommandRequest {
            kind,
            expires_in_secs: None,
            wipe_confirm_hostname: None,
            wipe_target_device: None,
            wipe_passkey_assertion: None,
        };
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/devices/{device}/commands"))
            .header(header::COOKIE, cookie)
            .header("x-csrf-token", csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        app.clone().oneshot(request).await.unwrap().status()
    }

    async fn sync(app: &Router, peer: &ConnectInfo<TlsPeer>, req: &SyncRequest) -> StatusCode {
        test_sync(app, peer.clone(), req).await.status()
    }

    async fn verify_overlapping_contacts(store: &DeviceStore) {
        let device = DeviceId::new();
        let newest = chrono::DateTime::from_timestamp(1_780_000_000, 0).unwrap();
        for received in [newest, newest - chrono::Duration::seconds(1)] {
            let mut req = windows_sync(device, "overlap", None);
            req.status.last_contact = Some(received);
            crate::upsert_synced_device(
                store,
                device,
                req.hostname,
                req.platform,
                req.form_factor,
                req.status,
                None,
                None,
                None,
                received,
            )
            .await
            .unwrap();
        }
        assert_eq!(
            crate::raw_device(store, device)
                .await
                .unwrap()
                .status
                .last_contact,
            Some(newest)
        );
    }

    #[tokio::test]
    async fn overlapping_sync_keeps_newest_contact() {
        verify_overlapping_contacts(&AppState::default().store).await;
    }

    #[tokio::test]
    async fn windows_contact_uses_server_time_independent_of_evidence_age() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "contact").await;
        let mut agent = details(&[]);
        let before = Utc::now();
        agent.observed_at = before - chrono::Duration::days(2);
        let mut request = windows_sync(device, "contact", Some(agent.clone()));
        request.status.last_contact = Some(before + chrono::Duration::days(1));
        request.status.last_seen = before - chrono::Duration::hours(1);
        assert_eq!(sync(&app, &peer, &request).await, StatusCode::OK);
        let status = crate::raw_device(&state.store, device)
            .await
            .unwrap()
            .status;
        assert!((before..=Utc::now()).contains(&status.last_contact.unwrap()));
        assert_eq!(status.last_seen, request.status.last_seen);
        assert_eq!(status.agent.unwrap().observed_at, agent.observed_at);
    }

    #[tokio::test]
    async fn legacy_windows_device_runs_report_commands_but_refuses_lock() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "placeholder").await;

        assert_eq!(
            sync(&app, &peer, &windows_sync(device, "win-legacy", None)).await,
            StatusCode::OK
        );

        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::RerunChecks).await,
            StatusCode::CREATED
        );
        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::Lock).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        for path in ["isolate", "isolate/release"] {
            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/devices/{device}/{path}"))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"reason":"test"}"#))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }
    }

    #[tokio::test]
    async fn release_existing_isolation_after_capability_withdrawal() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "fedora").await;
        let mut req = build_test_sync_req(device, "fedora");
        req.platform = Platform::Fedora;
        let post = |path: &str| {
            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/devices/{device}/{path}"))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"reason":"test recovery"}"#))
                .unwrap();
            app.clone().oneshot(request)
        };
        assert_eq!(sync(&app, &peer, &req).await, StatusCode::OK);
        assert_eq!(post("isolate").await.unwrap().status(), StatusCode::OK);
        req.status.agent = Some(details(&[]));
        assert_eq!(sync(&app, &peer, &req).await, StatusCode::OK);
        assert_eq!(
            post("isolate").await.unwrap().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            post("isolate/release").await.unwrap().status(),
            StatusCode::OK
        );
        let record = crate::raw_device(&state.store, device).await.unwrap();
        assert!(!record.spec.host_isolation.unwrap().isolated);
    }

    #[tokio::test]
    async fn declared_details_allow_only_the_enforcement_they_name() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "placeholder").await;
        let mut req = windows_sync(device, "fedora-declared", Some(details(&["session.lock"])));
        req.platform = Platform::Fedora;

        assert_eq!(sync(&app, &peer, &req).await, StatusCode::OK);

        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::Lock).await,
            StatusCode::CREATED
        );
        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::Reboot).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn narrowed_claim_withdraws_an_earlier_enforcement_claim() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "placeholder").await;
        let mut declared =
            windows_sync(device, "fedora-downgrade", Some(details(&["session.lock"])));
        declared.platform = Platform::Fedora;
        assert_eq!(sync(&app, &peer, &declared).await, StatusCode::OK);
        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::Lock).await,
            StatusCode::CREATED
        );

        let mut downgraded = windows_sync(device, "fedora-downgrade", Some(details(&[])));
        downgraded.platform = Platform::Fedora;
        assert_eq!(sync(&app, &peer, &downgraded).await, StatusCode::OK);

        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::Lock).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn invalid_details_are_rejected_and_leave_the_stored_status_unchanged() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "placeholder").await;
        assert_eq!(
            sync(&app, &peer, &windows_sync(device, "win-invalid", None)).await,
            StatusCode::OK
        );

        let mut bad = details(&[]);
        bad.edition = Some("Home\nInjected".to_owned());
        let rejected = windows_sync(device, "win-invalid", Some(bad));
        assert_eq!(
            sync(&app, &peer, &rejected).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let record = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device}"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(record.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(value["status"].get("agent").is_none(), "{value}");
    }

    #[tokio::test]
    async fn sync_without_protocol_version_is_rejected() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let _admin = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "win-no-protocol").await;
        let req = windows_sync(device, "win-no-protocol", Some(details(&[])));
        let mut value = serde_json::to_value(&req).unwrap();
        value["status"]["agent"]
            .as_object_mut()
            .unwrap()
            .remove("protocol_version");

        let response = post_json_with_peer(&app, "/api/v1/sync", &value, Some(peer)).await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn declared_details_round_trip_through_the_device_record() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "placeholder").await;
        let req = windows_sync(device, "win-record", Some(details(&["session.lock"])));
        assert_eq!(sync(&app, &peer, &req).await, StatusCode::OK);

        let record = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device}"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(record.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(value["status"]["agent"]["protocol_version"], 1);
        assert_eq!(value["status"]["agent"]["build"], 26100);
        assert_eq!(value["status"]["agent"]["edition"], "Home");
    }

    #[tokio::test]
    async fn command_for_unknown_device_is_still_not_found() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, AdminRole::Owner).await;

        assert_eq!(
            enqueue(
                &app,
                &cookie,
                &csrf,
                DeviceId::new(),
                RemoteCommandKind::Lock
            )
            .await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn windows_device_claiming_linux_only_enforcement_is_still_refused() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "placeholder").await;
        let req = windows_sync(
            device,
            "win-claims",
            Some(details(&["session.lock", "console.lockdown"])),
        );
        assert_eq!(sync(&app, &peer, &req).await, StatusCode::OK);

        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::Lock).await,
            StatusCode::CREATED
        );
        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::VtLockdown).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn unknown_protocol_revision_fails_closed_for_every_command() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "placeholder").await;
        let mut future = details(&["session.lock"]);
        future.protocol_version = AGENT_PROTOCOL_VERSION + 1;
        let mut req = windows_sync(device, "fedora-future", Some(future));
        req.platform = Platform::Fedora;
        assert_eq!(sync(&app, &peer, &req).await, StatusCode::OK);

        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::Lock).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::RerunChecks).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn downgrade_withdraws_queued_commands_from_sync_delivery() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "placeholder").await;
        let mut declared = windows_sync(device, "fedora-queue", Some(details(&["session.lock"])));
        declared.platform = Platform::Fedora;
        assert_eq!(sync(&app, &peer, &declared).await, StatusCode::OK);
        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::Lock).await,
            StatusCode::CREATED
        );
        assert_eq!(
            pending_command_count(&app, &peer, &declared).await,
            1,
            "a command queued under a valid claim must be delivered"
        );

        let mut downgraded = windows_sync(device, "fedora-queue", Some(details(&[])));
        downgraded.platform = Platform::Fedora;
        assert_eq!(
            pending_command_count(&app, &peer, &downgraded).await,
            0,
            "a queued command must not be delivered after the claim is withdrawn"
        );
    }

    async fn pending_command_count(
        app: &Router,
        peer: &ConnectInfo<TlsPeer>,
        req: &SyncRequest,
    ) -> usize {
        let response = test_sync(app, peer.clone(), req).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        value["pending_commands"].as_array().map_or(0, Vec::len)
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_agent_details_are_additive_and_gate_commands() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("expected a PostgreSQL store");
        };
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, AdminRole::Owner).await;
        let device = DeviceId::new();

        verify_overlapping_contacts(&state.store).await;

        // A legacy Windows row written before the details table existed has no detail row.
        let legacy_peer = enroll_test_peer(&app, device, "pg-legacy").await;
        assert_eq!(
            sync(&app, &legacy_peer, &windows_sync(device, "pg-legacy", None)).await,
            StatusCode::OK
        );
        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::Lock).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            enqueue(&app, &cookie, &csrf, device, RemoteCommandKind::RerunChecks).await,
            StatusCode::CREATED
        );

        let declared = DeviceId::new();
        let peer = enroll_test_peer(&app, declared, "pg-declared").await;
        let mut req = windows_sync(declared, "pg-declared", Some(details(&["session.lock"])));
        req.platform = Platform::Fedora;
        assert_eq!(sync(&app, &peer, &req).await, StatusCode::OK);
        let (protocol, edition): (i64, Option<String>) = sqlx::query_as(
            "SELECT protocol_version, edition FROM device_agent_details WHERE device_id = $1",
        )
        .bind(declared.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(protocol, 1);
        assert_eq!(edition.as_deref(), Some("Home"));
        assert_eq!(
            enqueue(&app, &cookie, &csrf, declared, RemoteCommandKind::Lock).await,
            StatusCode::CREATED
        );
        assert_eq!(
            enqueue(&app, &cookie, &csrf, declared, RemoteCommandKind::Reboot).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let mut narrowed = windows_sync(declared, "pg-declared", Some(details(&[])));
        narrowed.platform = Platform::Fedora;
        assert_eq!(
            pending_command_count(&app, &peer, &narrowed).await,
            0,
            "a queued Lock must not be delivered after the claim is narrowed"
        );

        let mut withdrawn = windows_sync(declared, "pg-declared", None);
        withdrawn.platform = Platform::Fedora;
        assert_eq!(sync(&app, &peer, &withdrawn).await, StatusCode::OK);
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM device_agent_details WHERE device_id = $1")
                .bind(declared.as_uuid())
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0);

        sqlx::query("DELETE FROM devices WHERE id = $1")
            .bind(declared.as_uuid())
            .execute(pool)
            .await
            .unwrap();
    }
}
