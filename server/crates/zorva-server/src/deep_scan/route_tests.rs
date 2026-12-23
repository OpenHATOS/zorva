//! Route tests for hash lists, verdict changes, sample requests and the list in the sync.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use chrono::{Duration, Utc};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;
use zorva_core::deep_scan::{
    AnalysisReport, DeviceSubmission, ListKind, Sha256Hex, SubmissionRequest, SubmissionSource,
    Verdict, verify_hash_list,
};
use zorva_core::{
    AdminRole, AgentDetails, DeviceId, PolicyKeyRing, RemoteCommandKind, SyncRequest, SyncResponse,
};

use super::store::{self, BeginOutcome, Submitter};
use crate::tenancy::DEFAULT_TENANT_ID;
use crate::tests::{
    build_test_sync_req, create_test_admin_session, enroll_test_peer, post_json_with_peer,
};
use crate::{AppState, build_router, tls};

type Peer = ConnectInfo<tls::TlsPeer>;

/// Path of the organizations, relative to the deep scan routes.
const TENANTS: &str = "/api/v1/tenants";

struct Server {
    state: AppState,
    app: axum::Router,
    owner: (String, String),
}

impl Server {
    async fn new() -> Self {
        Self::with(AppState::default()).await
    }

    async fn postgres() -> Self {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("ZORVA_TEST_DATABASE_URL");
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        Self::with(AppState {
            store: crate::DeviceStore::Postgres(pool),
            ..AppState::default()
        })
        .await
    }

    async fn with(state: AppState) -> Self {
        let owner = create_test_admin_session(&state, AdminRole::Owner).await;
        let app = build_router(state.clone(), &[]);
        Self { state, app, owner }
    }

    async fn call(
        &self,
        auth: &(String, String),
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Response {
        let uri = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/api/v1/admin/deep-scan/{path}")
        };
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, &auth.0)
            .header("x-csrf-token", &auth.1)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        self.app.clone().oneshot(request).await.unwrap()
    }

    /// Makes a second organization. Returns its ID and the session of its owner.
    async fn other_tenant(&self) -> (Uuid, (String, String)) {
        let auth = create_test_admin_session(&self.state, AdminRole::Owner).await;
        let slug = format!("other-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let body = json!({ "slug": slug, "display_name": "Other" });
        let response = self.call(&auth, Method::POST, TENANTS, Some(body)).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let tenant: Uuid = read::<Value>(response).await["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let select = format!("{TENANTS}/select");
        let body = json!({ "tenant_id": tenant });
        let response = self.call(&auth, Method::POST, &select, Some(body)).await;
        assert_eq!(response.status(), StatusCode::OK);
        (tenant, auth)
    }

    async fn owner(&self, method: Method, path: &str, body: Option<Value>) -> Response {
        self.call(&self.owner, method, path, body).await
    }

    /// Enrols a device. `deep_scan` selects an agent that can send samples.
    async fn device(&self, deep_scan: bool) -> (DeviceId, Peer) {
        let device = DeviceId::new();
        let peer = enroll_test_peer(&self.app, device, "deep-scan-host").await;
        self.sync(device, &peer, deep_scan, None).await;
        (device, peer)
    }

    /// Enrols a device in an organization other than the default one.
    async fn device_of(&self, tenant: Uuid) -> (DeviceId, Peer) {
        let (device, peer) = self.device(true).await;
        match &self.state.store {
            crate::DeviceStore::Memory(mem) => {
                let mut guard = mem.write().await;
                guard.tenancy.device_tenants.insert(device, tenant);
            }
            crate::DeviceStore::Postgres(pool) => {
                sqlx::query(
                    "WITH device AS (UPDATE devices SET tenant_id = $2 WHERE id = $1)
                     UPDATE device_certificates SET tenant_id = $2 WHERE device_id = $1",
                )
                .bind(device.as_uuid())
                .bind(tenant)
                .execute(pool)
                .await
                .unwrap();
            }
        }
        (device, peer)
    }

    async fn sync(
        &self,
        device: DeviceId,
        peer: &Peer,
        deep_scan: bool,
        version: Option<u64>,
    ) -> SyncResponse {
        let mut request: SyncRequest = build_test_sync_req(device, "deep-scan-host");
        request.hash_list_version = version;
        if deep_scan {
            request.status.agent = Some(AgentDetails::linux_with_deep_scan(Utc::now()));
        }
        let response =
            post_json_with_peer(&self.app, "/api/v1/sync", &request, Some(peer.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
        read(response).await
    }

    /// Records a submission that waits for an administrator.
    async fn waiting(&self, tenant: Uuid, device: DeviceId) -> Uuid {
        let outcome = store::begin_submission(
            &self.state.store,
            tenant,
            &Submitter::Device(device),
            &submission(false),
            Utc::now(),
        )
        .await
        .unwrap();
        let BeginOutcome::PendingAdmin { submission_id } = outcome else {
            panic!("expected pending_admin, got {outcome:?}");
        };
        submission_id
    }

    /// Stores a report with the verdict for the test hash.
    async fn analysed(&self, verdict: Verdict) -> (Uuid, Uuid) {
        let (now, service) = (Utc::now(), Uuid::new_v4());
        let admin = Submitter::Admin("admin@example.org".into());
        let store = &self.state.store;
        let BeginOutcome::NeedsUpload { submission_id } =
            store::begin_submission(store, DEFAULT_TENANT_ID, &admin, &submission(true), now)
                .await
                .unwrap()
        else {
            panic!("expected an upload");
        };
        let job = store::mark_uploaded(store, DEFAULT_TENANT_ID, submission_id, &admin, None, now)
            .await
            .unwrap();
        let record = store::ServiceRecord {
            service_id: service,
            name: "test".into(),
            fingerprint_sha256: service.to_string(),
            age_recipient: "age1test".into(),
            created_at: now,
        };
        store::add_service(store, &record).await.unwrap();
        store::lease_job(store, service, now).await.unwrap();
        let report = AnalysisReport {
            verdict,
            rule_verdict: verdict,
            ai_verdict: None,
            summary: "test".into(),
            details: Value::Null,
        };
        store::complete_job(store, job, service, &report, now)
            .await
            .unwrap();
        (submission_id, job)
    }

    async fn audit(&self, action: &str) -> Vec<String> {
        let request = Request::get("/api/v1/admin/audit")
            .header(header::COOKIE, &self.owner.0)
            .body(Body::empty())
            .unwrap();
        let events: Vec<Value> = read(self.app.clone().oneshot(request).await.unwrap()).await;
        events
            .iter()
            .filter(|event| event["action"] == action)
            .map(|event| event["detail"].as_str().unwrap().to_owned())
            .collect()
    }
}

async fn read<T: DeserializeOwned>(response: Response) -> T {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&bytes)))
}

fn hash() -> Sha256Hex {
    "a".repeat(64).parse().unwrap()
}

fn submission(with_object: bool) -> SubmissionRequest {
    SubmissionRequest {
        sha256: hash(),
        size: 10,
        encrypted_sha256: with_object.then(|| "e".repeat(64).parse().unwrap()),
        encrypted_size: with_object.then_some(100),
        file_type: None,
        source: SubmissionSource::Quarantine,
        source_url: None,
        path: Some("/home/sam/tool.bin".into()),
        interpreter: None,
    }
}

fn entry_path() -> String {
    format!("lists/{}", hash())
}

fn samples(response: &SyncResponse) -> usize {
    response
        .pending_commands
        .iter()
        .filter(|command| {
            command.payload.kind == RemoteCommandKind::RequestSample
                && command.payload.sample_sha256 == Some(hash())
        })
        .count()
}

#[tokio::test]
async fn request_sample_needs_the_capability_of_the_device() {
    let server = Server::new().await;
    let (device, peer) = server.device(false).await;
    let submission_id = server.waiting(DEFAULT_TENANT_ID, device).await;
    let body = json!({ "submission_id": submission_id });
    let response = server
        .owner(Method::POST, "requests", Some(body.clone()))
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let problem: Value = read(response).await;
    assert!(
        problem.to_string().contains("update the agent"),
        "{problem}"
    );

    // After the update of the agent, the request is possible.
    server.sync(device, &peer, true, None).await;
    let response = server.owner(Method::POST, "requests", Some(body)).await;
    assert_eq!(response.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn request_sample_queues_one_command_for_two_requests() {
    one_command_for_two_requests(Server::new().await).await;
}

#[tokio::test]
#[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
async fn postgres_request_sample_queues_one_command_for_two_requests() {
    one_command_for_two_requests(Server::postgres().await).await;
}

async fn one_command_for_two_requests(server: Server) {
    let (device, peer) = server.device(true).await;
    let submission_id = server.waiting(DEFAULT_TENANT_ID, device).await;
    let body = json!({ "submission_id": submission_id });
    let first = server
        .owner(Method::POST, "requests", Some(body.clone()))
        .await;
    assert_eq!(first.status(), StatusCode::CREATED);
    let first: Value = read(first).await;
    let expires: chrono::DateTime<Utc> =
        serde_json::from_value(first["expires_at"].clone()).unwrap();
    assert!(
        (expires - Utc::now() - Duration::days(7))
            .num_seconds()
            .abs()
            < 60
    );
    let second = server.owner(Method::POST, "requests", Some(body)).await;
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(read::<Value>(second).await, first);
    assert_eq!(samples(&server.sync(device, &peer, true, None).await), 1);

    let listed: Vec<Value> = read(
        server
            .owner(Method::GET, "submissions?approval=requested", None)
            .await,
    )
    .await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["submission_id"], json!(submission_id));
    assert_eq!(listed[0]["path"], "/home/sam/tool.bin");
    let audit = server.audit("deep_scan.sample.request").await;
    assert_eq!(audit.len(), 2);
    assert!(audit[0].contains(hash().as_str()));
}

#[tokio::test]
async fn a_failed_request_shows_the_reason_and_can_repeat() {
    failed_request_can_repeat(Server::new().await).await;
}

#[tokio::test]
#[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
async fn postgres_a_failed_request_shows_the_reason_and_can_repeat() {
    failed_request_can_repeat(Server::postgres().await).await;
}

async fn failed_request_can_repeat(server: Server) {
    let (device, peer) = server.device(true).await;
    let submission_id = server.waiting(DEFAULT_TENANT_ID, device).await;
    let body = json!({ "submission_id": submission_id });
    let shown = async || {
        let list = server
            .owner(Method::GET, "submissions?approval=requested", None)
            .await;
        read::<Vec<Value>>(list)
            .await
            .into_iter()
            .find(|item| item["submission_id"] == json!(submission_id))
            .unwrap()
    };
    let first: Value = read(
        server
            .owner(Method::POST, "requests", Some(body.clone()))
            .await,
    )
    .await;
    let request = shown().await["request"].clone();
    assert_eq!(request["state"], "queued");
    assert_eq!(request["expires_at"], first["expires_at"]);

    server.sync(device, &peer, true, None).await;
    let result = zorva_core::CommandExecutionResultRequest {
        lifecycle: zorva_core::CommandLifecycle::Failed,
        message: Some("The file is not in quarantine.".to_owned()),
    };
    let uri = format!(
        "/api/v1/devices/{device}/commands/{}/result",
        first["command_id"].as_str().unwrap()
    );
    let response = post_json_with_peer(&server.app, &uri, &result, Some(peer.clone())).await;
    assert_eq!(response.status(), StatusCode::OK);
    let request = shown().await["request"].clone();
    assert_eq!(request["state"], "failed");
    assert_eq!(request["message"], "The file is not in quarantine.");

    let second = server.owner(Method::POST, "requests", Some(body)).await;
    assert_eq!(second.status(), StatusCode::CREATED);
    assert_eq!(shown().await["request"]["state"], "queued");
}

#[tokio::test]
async fn viewer_cannot_change_lists_or_verdicts() {
    let server = Server::new().await;
    let viewer = create_test_admin_session(&server.state, AdminRole::Viewer).await;
    let (device, _) = server.device(true).await;
    let submission_id = server.waiting(DEFAULT_TENANT_ID, device).await;
    for (method, path, body) in [
        (Method::PUT, entry_path(), Some(json!({ "kind": "allow" }))),
        (Method::DELETE, entry_path(), None),
        (
            Method::PUT,
            format!("verdicts/{}", hash()),
            Some(json!({ "verdict": "clean", "reason": "checked" })),
        ),
        (
            Method::POST,
            "requests".to_owned(),
            Some(json!({ "submission_id": submission_id })),
        ),
    ] {
        let response = server.call(&viewer, method.clone(), &path, body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
    }
    for path in ["lists", "submissions?approval=pending"] {
        let response = server.call(&viewer, Method::GET, path, None).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn verdict_and_list_changes_are_in_the_audit_log() {
    let server = Server::new().await;
    server.analysed(Verdict::Malicious).await;
    let response = server
        .owner(
            Method::PUT,
            &format!("verdicts/{}", hash()),
            Some(json!({ "verdict": "clean", "reason": "our own tool" })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let changed: Value = read(response).await;
    assert_eq!(
        changed,
        json!({ "verdict": "clean", "previous_verdict": "malicious" })
    );
    let audit = server.audit("deep_scan.verdict.change").await;
    assert_eq!(audit.len(), 1);
    for part in [hash().as_str(), "Malicious -> Clean", "our own tool"] {
        assert!(audit[0].contains(part), "{part} in {}", audit[0]);
    }

    for kind in ["allow", "deny"] {
        let body = json!({ "kind": kind, "note": "ticket 12" });
        let response = server.owner(Method::PUT, &entry_path(), Some(body)).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
    let audit = server.audit("deep_scan.list.put").await;
    assert_eq!(audit.len(), 2);
    let last = audit.iter().find(|text| text.contains("-> Deny")).unwrap();
    assert!(last.contains("Allow from Admin"), "{last}");
    assert!(last.contains("ticket 12"), "{last}");

    let response = server.owner(Method::DELETE, &entry_path(), None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let audit = server.audit("deep_scan.list.delete").await;
    assert!(audit[0].contains("-> no entry"), "{}", audit[0]);
    let response = server.owner(Method::DELETE, &entry_path(), None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_administrator_reads_the_state_and_the_verdict() {
    let server = Server::new().await;
    let status: Value = read(server.owner(Method::GET, "status", None).await).await;
    assert_eq!(status["configured"], server.state.deep_scan.is_some());
    assert!(status["max_upload_mib"].as_u64().is_some());
    let path = format!("verdicts/{}", hash());
    let response = server.owner(Method::GET, &path, None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    server.analysed(Verdict::Suspicious).await;
    let found: Value = read(server.owner(Method::GET, &path, None).await).await;
    assert_eq!(found["verdict"], "suspicious");
    let change = json!({ "verdict": "clean", "reason": "our own tool" });
    server.owner(Method::PUT, &path, Some(change)).await;
    let found: Value = read(server.owner(Method::GET, &path, None).await).await;
    assert_eq!(
        found["verdict"], "clean",
        "the verdict of the administrator applies"
    );
    let viewer = create_test_admin_session(&server.state, AdminRole::Viewer).await;
    for path in ["status".to_owned(), path] {
        let uri = format!("/api/v1/admin/deep-scan/{path}");
        let request = Request::get(uri)
            .header(header::COOKIE, &viewer.0)
            .body(Body::empty())
            .unwrap();
        let response = server.app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "each role can read {path}"
        );
    }
    let response = server.owner(Method::GET, "verdicts/abc", None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn invalid_entries_and_verdicts_are_refused() {
    let server = Server::new().await;
    let long = "x".repeat(501);
    let past = Utc::now() - Duration::seconds(1);
    for body in [
        json!({ "kind": "block" }),
        json!({ "kind": "allow", "expires_at": past }),
        json!({ "kind": "allow", "note": long }),
        json!({ "kind": "allow", "expires": "2027-01-01T00:00:00Z" }),
    ] {
        let response = server
            .owner(Method::PUT, &entry_path(), Some(body.clone()))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    }
    let verdict = format!("verdicts/{}", hash());
    for (path, body, status) in [
        (&verdict, json!({ "verdict": "clean", "reason": " " }), 400),
        (&verdict, json!({ "verdict": "clean" }), 400),
        (&verdict, json!({ "verdict": "clean", "reason": "ok" }), 404),
        (
            &"verdicts/abc".to_owned(),
            json!({ "verdict": "clean", "reason": "ok" }),
            400,
        ),
    ] {
        let response = server.owner(Method::PUT, path, Some(body.clone())).await;
        assert_eq!(response.status().as_u16(), status, "{path} {body}");
    }
    let lists: Value = read(server.owner(Method::GET, "lists", None).await).await;
    assert_eq!(lists, json!({ "version": 0, "entries": [] }));
}

#[tokio::test]
async fn sync_sends_the_list_only_when_the_version_is_different() {
    let server = Server::new().await;
    let (device, peer) = server.device(true).await;
    let none = server.sync(device, &peer, true, Some(0)).await;
    assert_eq!(none.hash_list, None);
    server.analysed(Verdict::Malicious).await;

    let list = server
        .sync(device, &peer, true, Some(0))
        .await
        .hash_list
        .expect("a list");
    let keys = server.state.signing_keys.read().await.clone();
    let keys: Vec<_> = keys.iter().map(|key| key.public_key()).collect();
    let ring = PolicyKeyRing::from_keys(&keys).unwrap();
    let payload = verify_hash_list(&ring, &list, 0).unwrap();
    assert_eq!(payload.version, 1);
    assert_eq!(payload.tenant_id, DEFAULT_TENANT_ID.to_string());
    assert_eq!(payload.entries.len(), 1);
    assert_eq!(payload.entries[0].sha256, hash());
    assert_eq!(payload.entries[0].kind, ListKind::Deny);

    let same = server.sync(device, &peer, true, Some(1)).await;
    assert_eq!(same.hash_list, None);
}

#[tokio::test]
async fn sync_of_an_older_agent_has_no_hash_list_and_no_request_sample() {
    let server = Server::new().await;
    let (device, peer) = server.device(true).await;
    server.analysed(Verdict::Malicious).await;
    let other = SubmissionRequest {
        sha256: "b".repeat(64).parse().unwrap(),
        ..submission(false)
    };
    let submitter = Submitter::Device(device);
    let BeginOutcome::PendingAdmin { submission_id } = store::begin_submission(
        &server.state.store,
        DEFAULT_TENANT_ID,
        &submitter,
        &other,
        Utc::now(),
    )
    .await
    .unwrap() else {
        panic!("expected pending_admin");
    };
    let response = server
        .owner(
            Method::POST,
            "requests",
            Some(json!({ "submission_id": submission_id })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    // The device goes back to an agent that does not know deep scan.
    let old = server.sync(device, &peer, false, None).await;
    assert_eq!(old.hash_list, None);
    assert_eq!(old.pending_commands, Vec::new());
    let new = server.sync(device, &peer, true, Some(0)).await;
    assert_eq!(new.pending_commands.len(), 1);
}

#[tokio::test]
async fn another_tenant_cannot_request_the_sample() {
    let server = Server::new().await;
    let (device, peer) = server.device(true).await;
    let submission_id = server.waiting(Uuid::from_u128(2), device).await;
    let response = server
        .owner(
            Method::POST,
            "requests",
            Some(json!({ "submission_id": submission_id })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(samples(&server.sync(device, &peer, true, None).await), 0);
}

#[tokio::test]
async fn another_tenant_gets_no_data_from_the_routes() {
    no_data_for_another_tenant(Server::new().await).await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn postgres_another_tenant_gets_no_data_from_the_routes() {
    no_data_for_another_tenant(Server::postgres().await).await;
}

async fn no_data_for_another_tenant(server: Server) {
    let (submission_id, job_id) = server.analysed(Verdict::Malicious).await;
    let (device, _) = server.device(true).await;
    let waiting = SubmissionRequest {
        sha256: "b".repeat(64).parse().unwrap(),
        ..submission(false)
    };
    let submitter = Submitter::Device(device);
    let store = &server.state.store;
    store::begin_submission(store, DEFAULT_TENANT_ID, &submitter, &waiting, Utc::now())
        .await
        .unwrap();
    let (_, other) = server.other_tenant().await;
    let verdict = format!("verdicts/{}", hash());
    let change = json!({ "verdict": "clean", "reason": "checked" });
    let uploaded = format!("submissions/{submission_id}/uploaded");
    let missing = Uuid::new_v4();

    // The ID of a record says nothing about a file, so the answer is the same as for other
    // records. A hash is different: `403` would tell that another organization has the file.
    let forbidden = StatusCode::FORBIDDEN;
    let not_found = StatusCode::NOT_FOUND;
    for (method, path, body, status) in [
        (Method::GET, format!("jobs/{job_id}"), None, forbidden),
        // Other forms of the same ID.
        (
            Method::GET,
            format!("jobs/{}", job_id.simple()),
            None,
            forbidden,
        ),
        (
            Method::GET,
            format!(
                "jobs/%{:02X}{}",
                job_id.to_string().as_bytes()[0],
                &job_id.to_string()[1..]
            ),
            None,
            forbidden,
        ),
        (Method::GET, format!("jobs/{missing}"), None, not_found),
        (Method::POST, uploaded, None, forbidden),
        (
            Method::POST,
            format!("submissions/{missing}/uploaded"),
            None,
            not_found,
        ),
        (
            Method::POST,
            "requests".to_owned(),
            Some(json!({ "submission_id": submission_id })),
            forbidden,
        ),
        (Method::GET, verdict.clone(), None, not_found),
        (Method::PUT, verdict.clone(), Some(change), not_found),
        (Method::DELETE, entry_path(), None, not_found),
    ] {
        let response = server.call(&other, method.clone(), &path, body).await;
        assert_eq!(response.status(), status, "{method} {path}");
        let content_type = &response.headers()[header::CONTENT_TYPE];
        assert_eq!(content_type, "application/problem+json", "{path}");
        let text = read::<Value>(response).await.to_string();
        for secret in ["malicious", "admin@example.org", "tool.bin"] {
            assert!(!text.contains(secret), "{method} {path}: {text}");
        }
    }
    for path in ["jobs", "submissions?approval=pending", "lists"] {
        let response = server.call(&other, Method::GET, path, None).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let text = read::<Value>(response).await.to_string();
        let empty = ["[]", r#"{"entries":[],"version":0}"#];
        assert!(empty.contains(&text.as_str()), "{path}: {text}");
    }
    // The first organization continues to see its data.
    let response = server.owner(Method::GET, &verdict, None).await;
    assert_eq!(read::<Value>(response).await["verdict"], "malicious");
}

#[tokio::test]
async fn a_known_hash_of_another_tenant_is_new_for_a_tenant() {
    known_hash_is_new_for_another_tenant(Server::with(with_store_config()).await).await;
}

#[tokio::test]
#[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
async fn postgres_a_known_hash_of_another_tenant_is_new_for_a_tenant() {
    let store = Server::postgres().await.state.store;
    let state = AppState {
        store,
        ..with_store_config()
    };
    known_hash_is_new_for_another_tenant(Server::with(state).await).await;
}

fn with_store_config() -> AppState {
    AppState::default().with_deep_scan(super::submissions::tests::config())
}

/// The first organization has a report and a `deny` entry for the file.
async fn known_hash_is_new_for_another_tenant(server: Server) {
    server.analysed(Verdict::Malicious).await;
    let (tenant, admin) = server.other_tenant().await;
    let (device, peer) = server.device_of(tenant).await;

    let verdict = Request::get(format!(
        "/api/v1/deep-scan/verdicts/{}?device_id={device}",
        hash()
    ))
    .extension(peer.clone())
    .body(Body::empty())
    .unwrap();
    let response = server.app.clone().oneshot(verdict).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let list = server.sync(device, &peer, true, Some(9)).await.hash_list;
    let keys = server.state.signing_keys.read().await.clone();
    let keys: Vec<_> = keys.iter().map(|key| key.public_key()).collect();
    let ring = PolicyKeyRing::from_keys(&keys).unwrap();
    let list = verify_hash_list(&ring, &list.expect("a list"), 0).unwrap();
    assert_eq!(list.tenant_id, tenant.to_string());
    assert_eq!(list.entries, Vec::new());

    // Only the hash.
    let submit = async |request: SubmissionRequest| -> Value {
        let body = DeviceSubmission {
            device_id: device,
            request,
        };
        let path = "/api/v1/deep-scan/submissions";
        let response = post_json_with_peer(&server.app, path, &body, Some(peer.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
        read(response).await
    };
    assert_eq!(submit(submission(false)).await["status"], "pending_admin");

    // With the file, from the console and from a device. A file that no organization has gets the
    // same answer.
    let unknown = SubmissionRequest {
        sha256: "c".repeat(64).parse().unwrap(),
        ..submission(true)
    };
    let reference = submit(unknown).await;
    let console = json!(submission(true));
    let response = server
        .call(&admin, Method::POST, "submissions", Some(console))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let answer: Value = read(response).await;
    let fields =
        |value: &Value| -> Vec<String> { value.as_object().unwrap().keys().cloned().collect() };
    assert_eq!(answer["status"], "upload");
    assert_eq!(fields(&answer), fields(&reference));
    let upload = answer["upload"].to_string();
    assert!(upload.contains(&format!("samples/{tenant}/")), "{upload}");
    assert!(!upload.contains(&DEFAULT_TENANT_ID.to_string()), "{upload}");
}

#[tokio::test]
async fn the_general_command_route_refuses_request_sample() {
    let server = Server::new().await;
    let (device, _) = server.device(true).await;
    let request = Request::post(format!("/api/v1/devices/{device}/commands"))
        .header(header::COOKIE, &server.owner.0)
        .header("x-csrf-token", &server.owner.1)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "kind": "request_sample" }).to_string()))
        .unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
