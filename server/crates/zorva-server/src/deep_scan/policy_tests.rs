//! Route tests for the deep scan policy of a device and the state for the console.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt as _;
use zorva_core::deep_scan::UploadMode;
use zorva_core::{AdminRole, DeviceId};

use crate::tests::{create_test_admin_session, register_test_device};
use crate::{AppState, DeviceStore, build_router};

async fn call(
    app: &axum::Router,
    auth: &(String, String),
    method: Method,
    uri: &str,
    body: &Value,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, &auth.0)
        .header("x-csrf-token", &auth.1)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn policy_scenario(state: AppState) {
    let app = build_router(state.clone(), &[]);
    let admin = create_test_admin_session(&state, AdminRole::Admin).await;
    let viewer = create_test_admin_session(&state, AdminRole::Viewer).await;
    let id = DeviceId::new();
    register_test_device(&app, id, "deep-scan-policy").await;
    let telemetry = json!({ "metrics": { "interval_secs": 60 }, "logs": null });
    let uri = format!("/api/v1/devices/{id}/telemetry-policy");
    let (status, _) = call(&app, &admin, Method::PUT, &uri, &telemetry).await;
    assert_eq!(status, StatusCode::OK);

    let uri = format!("/api/v1/devices/{id}/deep-scan-policy");
    let policy = json!({ "upload_quarantined": "ask_admin", "max_upload_mib": 50 });
    let (status, _) = call(&app, &viewer, Method::PUT, &uri, &policy).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, spec) = call(&app, &admin, Method::PUT, &uri, &policy).await;
    assert_eq!(status, StatusCode::OK, "{spec}");
    assert_eq!(spec["deep_scan"]["upload_quarantined"], "ask_admin");
    assert_eq!(spec["telemetry"]["metrics"]["interval_secs"], 60);
    let stored = crate::raw_device(&state.store, id).await.unwrap().spec;
    let stored = stored.deep_scan.unwrap();
    assert_eq!(stored.upload_quarantined, UploadMode::AskAdmin);
    assert_eq!(stored.max_upload_mib, 50);
    assert!(!stored.upload_unknown_executables);

    for invalid in [
        json!({ "max_upload_mib": 0 }),
        json!({ "max_upload_mib": 4097 }),
        json!({ "script_verdict_wait_secs": 3601 }),
        json!({ "upload_quarantined": "always" }),
        json!(42),
    ] {
        let (status, _) = call(&app, &admin, Method::PUT, &uri, &invalid).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
    }
    // The general route has the same limits.
    let mut general = spec.clone();
    general["deep_scan"]["max_upload_mib"] = json!(0);
    let general_uri = format!("/api/v1/devices/{id}/spec");
    let (status, _) = call(&app, &admin, Method::PUT, &general_uri, &general).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, spec) = call(&app, &admin, Method::PUT, &uri, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert!(spec.get("deep_scan").is_none_or(Value::is_null));
    let unknown = format!("/api/v1/devices/{}/deep-scan-policy", DeviceId::new());
    let (status, _) = call(&app, &admin, Method::PUT, &unknown, &policy).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, events) = call(
        &app,
        &admin,
        Method::GET,
        "/api/v1/admin/audit",
        &Value::Null,
    )
    .await;
    let details: Vec<_> = events
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["action"] == "deep_scan.policy.update")
        .map(|event| event["detail"].as_str().unwrap())
        .collect();
    assert_eq!(details.len(), 2);
    assert!(details.iter().any(|text| text.contains("AskAdmin")));
    assert!(details.iter().any(|text| text.ends_with(": off")));
}

async fn audit_scenario(state: AppState) {
    let app = build_router(state.clone(), &[]);
    let owner = create_test_admin_session(&state, AdminRole::Owner).await;
    let slug = format!("second-{}", DeviceId::new());
    let tenant = json!({ "slug": slug, "display_name": "Second" });
    let (_, tenant) = call(&app, &owner, Method::POST, "/api/v1/tenants", &tenant).await;
    let tenant_id: uuid::Uuid = tenant["id"].as_str().unwrap().parse().unwrap();
    let id = DeviceId::new();
    register_test_device(&app, id, "second-tenant").await;
    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard.tenancy.device_tenants.insert(id, tenant_id);
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query("DELETE FROM device_certificates WHERE device_id = $1")
                .bind(id.as_uuid())
                .execute(pool)
                .await
                .unwrap();
            sqlx::query("UPDATE devices SET tenant_id = $2 WHERE id = $1")
                .bind(id.as_uuid())
                .bind(tenant_id)
                .execute(pool)
                .await
                .unwrap();
        }
    }
    let select = json!({ "tenant_id": tenant_id });
    call(
        &app,
        &owner,
        Method::POST,
        "/api/v1/tenants/select",
        &select,
    )
    .await;
    let uri = format!("/api/v1/devices/{id}/deep-scan-policy");
    let policy = json!({ "upload_quarantined": "auto" });
    let (status, _) = call(&app, &owner, Method::PUT, &uri, &policy).await;
    assert_eq!(status, StatusCode::OK);
    let (_, events) = call(
        &app,
        &owner,
        Method::GET,
        "/api/v1/admin/audit",
        &Value::Null,
    )
    .await;
    assert!(
        events.to_string().contains("deep_scan.policy.update"),
        "the organization of the device sees the change: {events}"
    );
}

#[tokio::test]
async fn a_policy_change_is_in_the_audit_log_of_the_device_tenant() {
    audit_scenario(AppState::default()).await;
}

#[tokio::test]
#[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
async fn postgres_a_policy_change_is_in_the_audit_log_of_the_device_tenant() {
    audit_scenario(postgres().await).await;
}

#[tokio::test]
async fn an_administrator_sets_the_policy_of_a_device() {
    policy_scenario(AppState::default()).await;
}

#[tokio::test]
#[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
async fn postgres_an_administrator_sets_the_policy_of_a_device() {
    policy_scenario(postgres().await).await;
}

async fn postgres() -> AppState {
    let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("ZORVA_TEST_DATABASE_URL");
    let pool = PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    AppState {
        store: DeviceStore::Postgres(pool),
        ..AppState::default()
    }
}
