//! Route tests for the public hash sources: settings, submissions and verdicts.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{Method, Request, StatusCode, header};
use axum::{Extension, Router};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt as _;
use zorva_core::{AdminRole, DeviceId};

use super::config::DeepScanConfig;
use super::lookup::Addresses;
use super::lookup_settings::get_lookup_settings;
use super::presign::{Addressing, S3Target};
use super::store;
use crate::tenancy::{DEFAULT_TENANT_ID, TenantContext};
use crate::tests::{create_test_admin_session, enroll_test_peer};
use crate::{ApiError, AppState, DeviceStore, build_router, tls};

const ADMIN: &str = "/api/v1/admin/deep-scan";
const KEY: &str = "TOP-SECRET-KEY";

/// Hashes that the sources got: `circl` or `bazaar`, and the complete address or body.
type Questions = Arc<Mutex<Vec<String>>>;

/// CIRCL trusts hashes with `a`, and `MalwareBazaar` knows hashes with `d`.
async fn source(State(questions): State<Questions>, request: Request<Body>) -> String {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 4096).await.unwrap();
    let text = format!("{}{}", parts.uri, String::from_utf8_lossy(&body));
    let hash = text[text.len() - 64..].to_owned();
    questions.lock().unwrap().push(hash.clone());
    if parts.method == Method::GET {
        let trust = if hash.starts_with('a') { 100 } else { 50 };
        json!({ "SHA-256": hash, "hashlookup:trust": trust }).to_string()
    } else {
        assert_eq!(parts.headers["auth-key"], KEY);
        if hash.starts_with('d') {
            json!({ "query_status": "ok", "data": [{ "sha256_hash": hash }] }).to_string()
        } else {
            json!({ "query_status": "hash_not_found" }).to_string()
        }
    }
}

struct Server {
    app: Router,
    state: AppState,
    owner: (String, String),
    device: DeviceId,
    peer: ConnectInfo<tls::TlsPeer>,
    questions: Questions,
}

fn hash(first: char) -> String {
    format!(
        "{first}{}",
        uuid::Uuid::new_v4().simple().to_string().repeat(2)
    )
    .split_at(64)
    .0
    .to_owned()
}

impl Server {
    async fn new() -> Self {
        Self::with(AppState::default()).await
    }

    async fn with(state: AppState) -> Self {
        let questions = Questions::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let sources = Router::new()
            .fallback(source)
            .with_state(Arc::clone(&questions));
        tokio::spawn(async move { axum::serve(listener, sources).await.unwrap() });
        let state = AppState {
            lookup_addresses: Arc::new(Addresses {
                circl: url.clone(),
                bazaar: format!("{url}/api/v1/"),
            }),
            ..state
        }
        .with_deep_scan(DeepScanConfig {
            target: S3Target {
                endpoint: "http://127.0.0.1:39000".into(),
                region: "auto".into(),
                bucket: "deep-scan".into(),
                addressing: Addressing::Path,
                access_key_id: "ACCESS".into(),
                secret_access_key: "SECRET".into(),
            },
            max_upload_bytes: 1024 * 1024,
        });
        let owner = create_test_admin_session(&state, AdminRole::Owner).await;
        let app = build_router(state.clone(), &[]);
        let device = DeviceId::new();
        let peer = enroll_test_peer(&app, device, "lookup-host").await;
        Self {
            app,
            state,
            owner,
            device,
            peer,
            questions,
        }
    }

    async fn send(&self, mut request: Request<Body>) -> (StatusCode, Value) {
        request.extensions_mut().insert(self.peer.clone());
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

    async fn admin_as(
        &self,
        auth: &(String, String),
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(format!("{ADMIN}/{path}"))
            .header(header::COOKIE, &auth.0)
            .header("x-csrf-token", &auth.1)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        self.send(request).await
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.admin_as(&self.owner, method, path, body).await
    }

    async fn turn_on(&self) {
        let body = json!({ "circl": true, "malware_bazaar": true, "malware_bazaar_key": KEY });
        let (status, answer) = self
            .admin(Method::PUT, "settings/lookups", Some(body))
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    async fn submit(&self, sha256: &str, source: &str) -> Value {
        let mut body = json!({ "device_id": self.device, "sha256": sha256, "size": 10,
            "encrypted_sha256": "e".repeat(64), "encrypted_size": 100, "source": source });
        if source == "script" {
            body["source_url"] = "https://example.org/x.sh".into();
        }
        self.submit_body(&body).await
    }

    async fn submit_body(&self, body: &Value) -> Value {
        let request = Request::post("/api/v1/deep-scan/submissions")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, answer) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer
    }

    async fn verdict(&self, sha256: &str) -> (StatusCode, Value) {
        let uri = format!(
            "/api/v1/deep-scan/verdicts/{sha256}?device_id={}",
            self.device
        );
        self.send(Request::get(uri).body(Body::empty()).unwrap())
            .await
    }

    fn questions(&self) -> usize {
        self.questions.lock().unwrap().len()
    }
}

#[tokio::test]
async fn lookups_are_off_by_default() {
    let server = Server::new().await;
    let (status, settings) = server.admin(Method::GET, "settings/lookups", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        settings,
        json!({ "circl": false, "malware_bazaar": false, "has_key": false,
                "updated_by": null, "updated_at": null })
    );
    let answer = server.submit(&hash('d'), "unknown_executable").await;
    assert_eq!(answer["status"], "upload");
    assert_eq!(server.questions(), 0);
}

#[tokio::test]
async fn a_hit_adds_an_entry_and_needs_no_upload() {
    hit_scenario(Server::new().await).await;
}

#[tokio::test]
#[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
async fn postgres_a_hit_adds_an_entry_and_needs_no_upload() {
    let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("ZORVA_TEST_DATABASE_URL");
    let pool = PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let state = AppState {
        store: DeviceStore::Postgres(pool),
        ..AppState::default()
    };
    hit_scenario(Server::with(state).await).await;
}

async fn hit_scenario(server: Server) {
    server.turn_on().await;
    for (first, verdict, kind) in [('a', "clean", "allow"), ('d', "malicious", "deny")] {
        let sha256 = hash(first);
        let before = server.questions();
        for _ in 0..2 {
            let answer = server.submit(&sha256, "unknown_executable").await;
            assert_eq!(answer["status"], "known", "{answer}");
            assert_eq!(answer["verdict"], verdict);
            assert_eq!(answer["report_id"], uuid::Uuid::nil().to_string());
        }
        // The second submission uses the entry.
        assert_eq!(server.questions(), before + 2);
        let (_, lists) = server.admin(Method::GET, "lists", None).await;
        let entry = lists["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["sha256"] == sha256.as_str())
            .unwrap();
        assert_eq!(entry["source"], "lookup");
        assert_eq!(entry["kind"], kind);
    }
    let unknown = hash('b');
    let answer = server.submit(&unknown, "unknown_executable").await;
    assert_eq!(answer["status"], "upload");
    assert_eq!(server.verdict(&unknown).await.0, StatusCode::NOT_FOUND);
}

/// "Known" does not mean "safe": a distribution can contain an attack script.
#[tokio::test]
async fn a_script_gets_no_clean_verdict_from_a_source() {
    let server = Server::new().await;
    server.turn_on().await;
    let script = hash('a');
    // Also with an entry from before.
    server.submit(&script, "unknown_executable").await;
    assert_eq!(server.submit(&script, "script").await["status"], "upload");
    assert_eq!(server.verdict(&script).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        server.submit(&hash('a'), "script").await["status"],
        "upload"
    );

    let malware = hash('d');
    assert_eq!(
        server.submit(&malware, "script").await["verdict"],
        "malicious"
    );
    let (status, answer) = server.verdict(&malware).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["verdict"], "malicious");
}

/// The console asks for the verdict before it sends a file.
#[tokio::test]
async fn an_entry_of_a_source_does_not_stop_an_analysis_from_the_console() {
    let server = Server::new().await;
    server.turn_on().await;
    for first in ['a', 'd'] {
        let sha256 = hash(first);
        server.submit(&sha256, "unknown_executable").await;
        let path = format!("verdicts/{sha256}");
        let (status, _) = server.admin(Method::GET, &path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn an_entry_of_an_administrator_stops_the_questions() {
    let server = Server::new().await;
    server.turn_on().await;
    for kind in ["allow", "deny"] {
        let sha256 = hash('a');
        let path = format!("lists/{sha256}");
        let (status, answer) = server
            .admin(Method::PUT, &path, Some(json!({ "kind": kind })))
            .await;
        assert!(status.is_success(), "{answer}");
        let answer = server.submit(&sha256, "unknown_executable").await;
        assert_eq!(answer["status"], "upload");
    }
    assert_eq!(server.questions(), 0);

    // An administrator permits a file that a source calls malware.
    let sha256 = hash('d');
    server.submit(&sha256, "script").await;
    let path = format!("lists/{sha256}");
    server
        .admin(Method::PUT, &path, Some(json!({ "kind": "allow" })))
        .await;
    assert_eq!(server.verdict(&sha256).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn one_device_cannot_use_all_questions() {
    let server = Server::new().await;
    server.turn_on().await;
    for _ in 0..60 {
        let answer = server.submit(&hash('a'), "unknown_executable").await;
        assert_eq!(answer["status"], "known");
    }
    let before = server.questions();
    // The file goes to the analysis as without lookups.
    let answer = server.submit(&hash('d'), "unknown_executable").await;
    assert_eq!(answer["status"], "upload");
    assert_eq!(server.questions(), before);
}

#[tokio::test]
async fn a_key_that_cannot_be_decrypted_does_not_stop_submissions() {
    let mut server = Server::new().await;
    server.turn_on().await;
    server.state.escrow_master_key = [9; 32];
    server.app = build_router(server.state.clone(), &[]);
    // CIRCL alone must not allow a file while the other source is on.
    let answer = server.submit(&hash('a'), "unknown_executable").await;
    assert_eq!(answer["status"], "upload");
    assert_eq!(server.questions(), 0);
}

/// A local scan found something in a file of the quarantine.
#[tokio::test]
async fn a_quarantined_file_gets_no_allow_entry() {
    let server = Server::new().await;
    server.turn_on().await;
    let answer = server.submit(&hash('a'), "quarantine").await;
    assert_eq!(answer["status"], "upload");
    let answer = server.submit(&hash('d'), "quarantine").await;
    assert_eq!(answer["verdict"], "malicious");
    // Also with an entry from before.
    let sha256 = hash('a');
    server.submit(&sha256, "unknown_executable").await;
    let answer = server.submit(&sha256, "quarantine").await;
    assert_eq!(answer["status"], "upload");
}

#[tokio::test]
async fn a_request_of_an_administrator_uses_no_lookup() {
    let server = Server::new().await;
    // The device reports two hashes before the owner turns the lookups on.
    let hash_only = |sha256: &str| json!({ "device_id": server.device, "sha256": sha256, "size": 10, "source": "quarantine" });
    let (requested, waiting) = (hash('d'), hash('d'));
    let answer = server.submit_body(&hash_only(&requested)).await;
    assert_eq!(answer["status"], "pending_admin");
    let id = answer["submission_id"].as_str().unwrap().parse().unwrap();
    server.submit_body(&hash_only(&waiting)).await;
    store::request_sample(
        &server.state.store,
        DEFAULT_TENANT_ID,
        id,
        "admin@example.org",
    )
    .await
    .unwrap();
    server.turn_on().await;
    assert_eq!(
        server.submit(&requested, "quarantine").await["status"],
        "upload"
    );
    // The entry blocks the file, but an administrator can still request it.
    let answer = server.submit_body(&hash_only(&waiting)).await;
    assert_eq!(answer["status"], "pending_admin");
    let new = hash('d');
    let answer = server.submit_body(&hash_only(&new)).await;
    assert_eq!(answer["status"], "pending_admin");
    assert_eq!(server.verdict(&new).await.1["verdict"], "malicious");

    // An administrator who uploads a file wants an analysis.
    let before = server.questions();
    let body = json!({ "sha256": hash('d'), "size": 10, "encrypted_sha256": "e".repeat(64),
        "encrypted_size": 100, "source": "manual" });
    let (_, answer) = server.admin(Method::POST, "submissions", Some(body)).await;
    assert_eq!(answer["status"], "upload");
    assert_eq!(server.questions(), before);
}

#[tokio::test]
async fn a_source_that_is_off_gets_no_question_and_its_entries_stay() {
    let server = Server::new().await;
    server.turn_on().await;
    let known = hash('d');
    server.submit(&known, "script").await;
    let off = json!({ "circl": false, "malware_bazaar": false });
    let (_, settings) = server
        .admin(Method::PUT, "settings/lookups", Some(off))
        .await;
    // Without the source, the server does not need the key.
    assert_eq!(settings["has_key"], false);
    let before = server.questions();
    assert_eq!(server.submit(&known, "script").await["status"], "known");
    assert_eq!(
        server.submit(&hash('d'), "script").await["status"],
        "upload"
    );
    assert_eq!(server.questions(), before);
}

#[tokio::test]
async fn malware_bazaar_needs_a_key() {
    let server = Server::new().await;
    let on =
        |key: Value| json!({ "circl": false, "malware_bazaar": true, "malware_bazaar_key": key });
    for body in [
        json!({ "circl": false, "malware_bazaar": true }),
        on("".into()),
        on("two words".into()),
        on("line\nbreak".into()),
        on("x".repeat(513).into()),
        json!({ "circl": true }),
        json!({ "circl": true, "malware_bazaar": false, "typo": 1 }),
    ] {
        let (status, _) = server
            .admin(Method::PUT, "settings/lookups", Some(body.clone()))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    server.turn_on().await;
    // Without a new key, the stored key stays.
    let (status, _) = server
        .admin(
            Method::PUT,
            "settings/lookups",
            Some(json!({ "circl": false, "malware_bazaar": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(server.submit(&hash('d'), "script").await["status"], "known");
}

#[tokio::test]
async fn the_key_is_never_returned() {
    let server = Server::new().await;
    server.turn_on().await;
    let (_, settings) = server.admin(Method::GET, "settings/lookups", None).await;
    assert_eq!(settings["has_key"], true);
    assert!(!settings.to_string().contains(KEY));
    let mut request = Request::get("/api/v1/admin/audit")
        .body(Body::empty())
        .unwrap();
    request
        .headers_mut()
        .insert(header::COOKIE, server.owner.0.parse().unwrap());
    let (_, events) = server.send(request).await;
    let event = events
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["action"] == "deep_scan.lookups.change")
        .unwrap();
    assert_eq!(
        event["detail"],
        "CIRCL hashlookup: off -> on; MalwareBazaar: off -> on; key changed: true"
    );
    assert!(!events.to_string().contains(KEY));
}

#[tokio::test]
async fn only_an_owner_changes_lookups() {
    let server = Server::new().await;
    for role in [AdminRole::Admin, AdminRole::Viewer] {
        let auth = create_test_admin_session(&server.state, role).await;
        let body = json!({ "circl": true, "malware_bazaar": false });
        for (method, body) in [(Method::GET, None), (Method::PUT, Some(body))] {
            let (status, _) = server
                .admin_as(&auth, method, "settings/lookups", body)
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
    }
    // An Owner of a different organization.
    let tenant = TenantContext {
        tenant_id: uuid::Uuid::new_v4(),
        role: AdminRole::Owner,
        ..TenantContext::default()
    };
    let result = get_lookup_settings(State(server.state.clone()), Extension(tenant)).await;
    assert!(matches!(result, Err(ApiError::Forbidden(_))));
}
