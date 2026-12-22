//! Route tests for the deep scan settings.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt as _;
use zorva_core::AdminRole;

use super::config::DeepScanConfig;
use super::presign::{Addressing, S3Target};
use crate::tests::create_test_admin_session;
use crate::{AppState, DeviceStore, build_router};

const SETTINGS: &str = "settings";

struct Server {
    state: AppState,
    app: axum::Router,
    owner: (String, String),
}

impl Server {
    async fn new(state: AppState) -> Self {
        let owner = create_test_admin_session(&state, AdminRole::Owner).await;
        let app = build_router(state.clone(), &[]);
        Self { state, app, owner }
    }

    async fn call(
        &self,
        auth: &(String, String),
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, &auth.0)
            .header("x-csrf-token", &auth.1)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn owner(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let uri = format!("/api/v1/admin/deep-scan/{path}");
        self.call(&self.owner, method, &uri, body).await
    }

    async fn secret(&self) -> Option<String> {
        let config = self.state.deep_scan_config().await.unwrap()?;
        Some(config.target.secret_access_key.clone())
    }
}

fn settings() -> Value {
    json!({
        "endpoint": "https://s3.example.org/",
        "bucket": "deep-scan",
        "access_key_id": "ACCESS",
        "secret_access_key": "TOP-SECRET",
    })
}

fn with(name: &str, value: Value) -> Value {
    let mut body = settings();
    body[name] = value;
    body
}

fn environment() -> DeepScanConfig {
    DeepScanConfig {
        target: S3Target {
            endpoint: "http://garage:3900".into(),
            region: "garage".into(),
            bucket: "from-env".into(),
            addressing: Addressing::Path,
            access_key_id: "ENV".into(),
            secret_access_key: "ENV-SECRET".into(),
        },
        max_upload_bytes: 10 * 1024 * 1024,
    }
}

#[tokio::test]
async fn settings_never_return_the_secret() {
    settings_scenario(Server::new(AppState::default()).await).await;
}

#[tokio::test]
#[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
async fn postgres_settings_never_return_the_secret() {
    let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("ZORVA_TEST_DATABASE_URL");
    let pool = PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let state = AppState {
        store: DeviceStore::Postgres(pool),
        ..AppState::default()
    };
    settings_scenario(Server::new(state).await).await;
}

/// Stores, reads, changes and removes the settings.
async fn settings_scenario(server: Server) {
    let (status, off) = server.owner(Method::GET, SETTINGS, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(off["configured"], false);
    assert_eq!(off["max_upload_mib"], 200);
    assert_eq!(server.secret().await, None);

    let (status, stored) = server.owner(Method::PUT, SETTINGS, Some(settings())).await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    let (_, read) = server.owner(Method::GET, SETTINGS, None).await;
    assert_eq!(read, stored);
    assert!(!read.to_string().contains("TOP-SECRET"));
    assert_eq!(read["configured"], true);
    assert_eq!(read["managed_by_environment"], false);
    assert_eq!(read["has_secret"], true);
    assert_eq!(read["endpoint"], "https://s3.example.org");
    assert_eq!(read["region"], "auto");
    assert_eq!(read["addressing"], "path");
    assert_eq!(read["sample_retention_days"], 30);
    assert_eq!(read["artifact_retention_days"], 90);
    assert_eq!(server.secret().await.as_deref(), Some("TOP-SECRET"));

    let mut change = with("secret_access_key", json!(""));
    change["bucket"] = json!("other");
    change["addressing"] = json!("virtual-host");
    change["max_upload_mib"] = json!(50);
    let (status, changed) = server.owner(Method::PUT, SETTINGS, Some(change)).await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["bucket"], "other");
    let config = server.state.deep_scan_config().await.unwrap().unwrap();
    assert_eq!(config.target.secret_access_key, "TOP-SECRET");
    assert_eq!(config.target.addressing, Addressing::VirtualHost);
    assert_eq!(config.max_upload_bytes, 50 * 1024 * 1024);

    let (status, _) = server.owner(Method::DELETE, SETTINGS, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(server.secret().await, None);
    let (status, _) = server.owner(Method::DELETE, SETTINGS, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_empty_secret_keeps_the_stored_secret() {
    let server = Server::new(AppState::default()).await;
    let empty = with("secret_access_key", json!(""));
    // There is no stored secret at first.
    let (status, _) = server
        .owner(Method::PUT, SETTINGS, Some(empty.clone()))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    server.owner(Method::PUT, SETTINGS, Some(settings())).await;
    let mut missing = settings();
    missing.as_object_mut().unwrap().remove("secret_access_key");
    for body in [empty, missing] {
        let (status, _) = server.owner(Method::PUT, SETTINGS, Some(body)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(server.secret().await.as_deref(), Some("TOP-SECRET"));
    }
    let new = with("secret_access_key", json!("NEW"));
    server.owner(Method::PUT, SETTINGS, Some(new)).await;
    assert_eq!(server.secret().await.as_deref(), Some("NEW"));
}

#[tokio::test]
async fn stored_settings_turn_deep_scan_on_without_restart() {
    let server = Server::new(AppState::default()).await;
    let submission = json!({
        "sha256": "a".repeat(64),
        "size": 10,
        "encrypted_sha256": "b".repeat(64),
        "encrypted_size": 100,
        "source": "manual",
    });
    let (_, answer) = server
        .owner(Method::POST, "submissions", Some(submission.clone()))
        .await;
    assert_eq!(answer["status"], "rejected");
    server.owner(Method::PUT, SETTINGS, Some(settings())).await;
    let (_, answer) = server
        .owner(Method::POST, "submissions", Some(submission))
        .await;
    assert_eq!(answer["status"], "upload");
    let url = answer["upload"]["url"].as_str().unwrap();
    assert!(
        url.starts_with("https://s3.example.org/deep-scan/samples/"),
        "{url}"
    );
}

#[tokio::test]
async fn environment_settings_come_first_and_are_read_only() {
    let state = AppState::default().with_deep_scan(environment());
    let server = Server::new(state).await;
    let (status, read) = server.owner(Method::GET, SETTINGS, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["managed_by_environment"], true);
    assert_eq!(read["bucket"], "from-env");
    assert_eq!(read["max_upload_mib"], 10);
    assert!(!read.to_string().contains("ENV-SECRET"));
    let (status, _) = server.owner(Method::PUT, SETTINGS, Some(settings())).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = server.owner(Method::DELETE, SETTINGS, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(server.secret().await.as_deref(), Some("ENV-SECRET"));
}

#[tokio::test]
async fn an_http_endpoint_is_refused_unless_it_is_loopback() {
    let server = Server::new(AppState::default()).await;
    for (endpoint, status) in [
        ("http://s3.example.org", 400),
        ("http://localhost.example.org", 400),
        ("http://10.0.0.5:3900", 400),
        ("https://s3.example.org/path", 400),
        ("https://user:pass@s3.example.org", 400),
        ("s3.example.org", 400),
        ("http://127.0.0.1:3900", 200),
        ("http://[::1]:3900", 200),
        ("http://localhost:3900", 200),
    ] {
        let body = with("endpoint", json!(endpoint));
        let (actual, _) = server.owner(Method::PUT, SETTINGS, Some(body)).await;
        assert_eq!(actual.as_u16(), status, "{endpoint}");
    }
}

#[tokio::test]
async fn invalid_values_are_refused() {
    let server = Server::new(AppState::default()).await;
    for (name, value) in [
        ("bucket", json!(" ")),
        ("bucket", json!("two words")),
        ("access_key_id", json!("")),
        ("max_upload_mib", json!(0)),
        ("max_upload_mib", json!(4097)),
        ("sample_retention_days", json!(0)),
        ("artifact_retention_days", json!(3651)),
        ("addressing", json!("other")),
        ("secret", json!("typo")),
    ] {
        let body = with(name, value.clone());
        let (status, _) = server.owner(Method::PUT, SETTINGS, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}={value}");
    }
    assert_eq!(server.secret().await, None);
}

#[tokio::test]
async fn settings_changes_are_audited_without_the_secret() {
    let server = Server::new(AppState::default()).await;
    server.owner(Method::PUT, SETTINGS, Some(settings())).await;
    let mut change = with("secret_access_key", json!(""));
    change["bucket"] = json!("other");
    server.owner(Method::PUT, SETTINGS, Some(change)).await;
    let (_, events) = server
        .call(&server.owner, Method::GET, "/api/v1/admin/audit", None)
        .await;
    let details: Vec<&str> = events
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["action"] == "deep_scan.settings.change")
        .map(|event| event["detail"].as_str().unwrap())
        .collect();
    assert_eq!(details.len(), 2);
    assert!(
        details
            .iter()
            .any(|text| text.starts_with("off -> ") && text.contains("secret changed: true"))
    );
    assert!(details.iter().any(|text| {
        text.contains("bucket deep-scan")
            && text.contains("bucket other")
            && text.contains("secret changed: false")
    }));
    assert!(!events.to_string().contains("TOP-SECRET"));
}

#[tokio::test]
async fn only_an_owner_of_the_default_organization_manages_the_server() {
    let server = Server::new(AppState::default()).await;
    let admin = create_test_admin_session(&server.state, AdminRole::Admin).await;
    let (_, tenant) = server
        .call(
            &server.owner,
            Method::POST,
            "/api/v1/tenants",
            Some(json!({ "slug": "second", "display_name": "Second" })),
        )
        .await;
    let base = "/api/v1/admin/deep-scan";
    let calls = [
        (Method::GET, format!("{base}/settings"), None),
        (Method::PUT, format!("{base}/settings"), Some(settings())),
        (Method::DELETE, format!("{base}/settings"), None),
        (
            Method::GET,
            format!("{base}/settings/bucket-rules?origin=https://zorva.example.org"),
            None,
        ),
        (Method::POST, format!("{base}/services/codes"), None),
        (
            Method::POST,
            format!("{base}/services/{}/revoke", uuid::Uuid::new_v4()),
            None,
        ),
    ];
    for (method, uri, body) in calls.clone() {
        let (status, _) = server.call(&admin, method.clone(), &uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    // The Owner of the second organization is the same person here, but the context differs.
    let (status, _) = server
        .call(
            &server.owner,
            Method::POST,
            "/api/v1/tenants/select",
            Some(json!({ "tenant_id": tenant["id"] })),
        )
        .await;
    assert!(status.is_success(), "{status}");
    for (method, uri, body) in calls {
        let (status, _) = server.call(&server.owner, method.clone(), &uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
}

#[tokio::test]
async fn bucket_rules_use_the_retention_days_and_the_origin() {
    let server = Server::new(AppState::default()).await;
    let body = with("sample_retention_days", json!(14));
    server.owner(Method::PUT, SETTINGS, Some(body)).await;
    let path = "settings/bucket-rules?origin=https://zorva.example.org";
    let (status, rules) = server.owner(Method::GET, path, None).await;
    assert_eq!(status, StatusCode::OK);
    let lifecycle = &rules["lifecycle"]["Rules"];
    assert_eq!(lifecycle[0]["Filter"]["Prefix"], "samples/");
    assert_eq!(lifecycle[0]["Expiration"]["Days"], 14);
    assert_eq!(lifecycle[1]["Filter"]["Prefix"], "artifacts/");
    assert_eq!(lifecycle[1]["Expiration"]["Days"], 90);
    let cors = &rules["cors"]["CORSRules"][0];
    assert_eq!(cors["AllowedOrigins"], json!(["https://zorva.example.org"]));
    assert_eq!(cors["AllowedMethods"], json!(["PUT"]));
    let (status, _) = server
        .owner(Method::GET, "settings/bucket-rules?origin=*", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
