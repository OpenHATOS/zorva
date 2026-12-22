//! Tests with a local management server and a local object store.

use std::collections::VecDeque;
use std::io::Read as _;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zorva_core::protection::{EventKind, QuarantineEntry};
use zorva_core::{DeviceSpec, PolicySigningKey};
use zorva_protect::store::Store;

use super::*;
use crate::ServiceConfig;
use crate::tests::{sign_test_bundle, spawn_https_mock};

const CONTENT: &[u8] = b"a strange program";

/// A policy that replaces the active one.
pub(super) struct NewPolicy(pub(super) Option<DeepScanPolicy>);

/// What the two mock services saw and what they must answer.
#[derive(Default)]
pub(super) struct Seen {
    pub(super) submissions: Vec<Value>,
    pub(super) objects: Vec<(HeaderMap, Vec<u8>)>,
    confirmed: u32,
    pub(super) events_at_upload: Vec<usize>,
    pub(super) recipients: Vec<String>,
    /// Answers for the next submissions. Without one, the mock acts like the server.
    pub(super) answers: VecDeque<(StatusCode, Value)>,
    pub(super) put_status: Option<StatusCode>,
    /// The policy that becomes active while the server handles a submission.
    pub(super) policy_after_submission: Option<NewPolicy>,
    /// Answer for a verdict request. Without one, the server has no verdict.
    pub(super) verdict: Option<Value>,
}

#[derive(Clone)]
pub(super) struct Mock {
    seen: Arc<Mutex<Seen>>,
    bucket: String,
    store: Store,
    device: Arc<Mutex<Option<ServiceState>>>,
}

pub(super) struct Fixture {
    pub(super) dir: tempfile::TempDir,
    pub(super) mock: Mock,
    pub(super) state: ServiceState,
    pub(super) identity: age::x25519::Identity,
    config: ServiceConfig,
    now: DateTime<Utc>,
}

async fn submit(State(mock): State<Mock>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    let device = mock.device.lock().unwrap().clone();
    let (answer, policy) = {
        let mut seen = mock.seen.lock().unwrap();
        seen.submissions.push(body.clone());
        (
            seen.answers.pop_front(),
            seen.policy_after_submission.take(),
        )
    };
    if let (Some(device), Some(NewPolicy(policy))) = (device, policy) {
        device.inner.write().await.device.spec.deep_scan = policy;
    }
    let (status, value) = answer.unwrap_or_else(|| {
        let id = Uuid::new_v4();
        let value = if body["encrypted_sha256"].is_string() {
            json!({"status": "upload", "submission_id": id, "upload": {
                "method": "PUT", "url": format!("{}/object", mock.bucket),
                "headers": {"content-length": body["encrypted_size"].to_string(),
                            "x-amz-checksum-sha256": "signed"},
                "expires_at": Utc::now() + Duration::minutes(15)}})
        } else {
            json!({"status": "pending_admin", "submission_id": id})
        };
        (StatusCode::OK, value)
    });
    (status, Json(value))
}

async fn store_object(State(mock): State<Mock>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let events = upload_events(&mock.store);
    let mut seen = mock.seen.lock().unwrap();
    seen.events_at_upload.push(events);
    seen.objects.push((headers, body.to_vec()));
    seen.put_status.unwrap_or(StatusCode::OK)
}

pub(super) fn upload_events(store: &Store) -> usize {
    store
        .list_events(1000)
        .unwrap_or_default()
        .iter()
        .filter(|event| event.kind == EventKind::SampleUploaded)
        .count()
}

fn policy(upload_quarantined: UploadMode, upload_unknown_executables: bool) -> DeepScanPolicy {
    DeepScanPolicy {
        upload_quarantined,
        upload_unknown_executables,
        ..DeepScanPolicy::default()
    }
}

#[expect(deprecated, reason = "analysis services use X25519 keys")]
pub(super) async fn fixture(policy: Option<DeepScanPolicy>) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("agent.db")).unwrap();
    let identity = age::x25519::Identity::generate();
    let mock = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = Mock {
            seen: Arc::new(Mutex::new(Seen {
                recipients: vec![identity.to_public().to_string()],
                ..Seen::default()
            })),
            bucket: format!("http://{}", listener.local_addr().unwrap()),
            store: store.clone(),
            device: Arc::default(),
        };
        let bucket = Router::new()
            .route("/object", put(store_object))
            .layer(axum::extract::DefaultBodyLimit::disable())
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(listener, bucket).await });
        mock
    };
    let app = Router::new()
        .route(
            "/api/v1/deep-scan/recipients",
            get(|State(mock): State<Mock>| async move {
                let seen = mock.seen.lock().unwrap();
                Json(
                    seen.recipients
                        .iter()
                        .map(|key| json!({"service_id": Uuid::nil(), "name": "a", "age_recipient": key}))
                        .collect::<Vec<_>>(),
                )
            }),
        )
        .route(
            "/api/v1/deep-scan/verdicts/{sha256}",
            get(|State(mock): State<Mock>| async move {
                let verdict = mock.seen.lock().unwrap().verdict.clone();
                verdict.map(Json).ok_or(StatusCode::NOT_FOUND)
            }),
        )
        .route("/api/v1/deep-scan/submissions", post(submit))
        .route(
            "/api/v1/deep-scan/submissions/{id}/uploaded",
            post(|State(mock): State<Mock>, UrlPath(_): UrlPath<Uuid>| async move {
                mock.seen.lock().unwrap().confirmed += 1;
                Json(json!({"job_id": Uuid::new_v4()}))
            }),
        )
        .with_state(mock.clone());
    let ca = zorva_core::DeviceCa::generate().unwrap();
    let (api_url, management_ca, _server) = spawn_https_mock(app, &ca).await;
    let config = ServiceConfig {
        platform: Platform::Fedora,
        api_url: Some(api_url),
        management_ca: Some(management_ca),
        ..ServiceConfig::default()
    };
    let state = enrolled_state(&config, dir.path(), &store, &ca, policy).await;
    *mock.device.lock().unwrap() = Some(state.clone());
    Fixture {
        dir,
        mock,
        state,
        identity,
        config,
        now: Utc::now(),
    }
}

async fn enrolled_state(
    config: &ServiceConfig,
    dir: &std::path::Path,
    store: &Store,
    ca: &zorva_core::DeviceCa,
    policy: Option<DeepScanPolicy>,
) -> ServiceState {
    let mut state = ServiceState::new(config);
    state.protection = Some(
        zorva_protect::ServiceState::with_store(
            &crate::embedded_protection_config(config, dir),
            store.clone(),
        )
        .unwrap(),
    );
    let public = STANDARD
        .decode(state.identity_key.public_key_b64())
        .unwrap();
    {
        let mut guard = state.inner.write().await;
        let device = guard.device.id;
        let key = PolicySigningKey::generate("test").unwrap();
        guard.client_cert = Some(ca.issue_client_cert(device, &public, 3600).unwrap());
        guard.device.enrollment = EnrollmentState::Enrolled;
        guard.active_bundle = Some(sign_test_bundle(&key, device, 1, DeviceSpec::default()));
        guard.device.spec.deep_scan = policy;
    }
    state
}

impl Fixture {
    pub(super) fn store(&self) -> &Store {
        &self.mock.store
    }

    /// Puts a file into the quarantine records and returns its hash.
    pub(super) fn quarantine(&self, content: &[u8]) -> String {
        let sha256 = hex::encode(Sha256::digest(content));
        let vault = self.dir.path().join(format!("{sha256}.quar"));
        std::fs::write(&vault, content).unwrap();
        self.store()
            .insert_quarantine(&QuarantineEntry {
                id: Uuid::new_v4(),
                original_path: "/home/sam/Downloads/tool.bin".to_owned(),
                quarantine_path: vault.display().to_string(),
                sha256: sha256.clone(),
                rule_name: "rule".to_owned(),
                file_size: content.len() as u64,
                quarantined_at: jiff::Timestamp::now(),
            })
            .unwrap();
        sha256
    }

    pub(super) async fn run_after(&mut self, minutes: i64) {
        self.now += Duration::minutes(minutes);
        run_once(&self.state, self.now).await;
    }

    pub(super) async fn set_policy(&self, policy: Option<DeepScanPolicy>) {
        self.state.inner.write().await.device.spec.deep_scan = policy;
    }

    pub(super) fn entry(&self, sha256: &str) -> QueuedSample {
        self.store().deep_scan_entry(sha256).unwrap().unwrap()
    }

    pub(super) fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.mock.seen.lock().unwrap()
    }

    pub(super) fn counts(&self) -> (usize, usize) {
        let seen = self.seen();
        (seen.submissions.len(), seen.objects.len())
    }
}

#[tokio::test]
async fn policy_off_sends_nothing() {
    for off in [None, Some(policy(UploadMode::Off, false))] {
        let mut f = fixture(off).await;
        let sha256 = f.quarantine(CONTENT);
        f.run_after(0).await;
        assert_eq!(f.counts(), (0, 0));
        // A later policy does not send files from the time without uploads.
        f.set_policy(Some(policy(UploadMode::Auto, true))).await;
        f.run_after(1).await;
        assert_eq!(f.counts(), (0, 0));
        assert_eq!(f.store().deep_scan_entry(&sha256).unwrap(), None);
    }
}

#[tokio::test]
async fn a_policy_that_is_not_signed_or_an_unenrolled_device_sends_nothing() {
    let mut f = fixture(Some(policy(UploadMode::Auto, true))).await;
    f.quarantine(CONTENT);
    f.state.inner.write().await.active_bundle = None;
    f.run_after(0).await;
    assert_eq!(f.counts(), (0, 0));

    let mut f = fixture(Some(policy(UploadMode::Auto, true))).await;
    f.quarantine(CONTENT);
    f.state.inner.write().await.device.enrollment = EnrollmentState::Revoked;
    f.run_after(0).await;
    assert_eq!(f.counts(), (0, 0));
}

#[tokio::test]
async fn ask_admin_sends_the_hash_and_uploads_only_after_request_sample() {
    let mut f = fixture(Some(policy(UploadMode::AskAdmin, false))).await;
    let sha256 = f.quarantine(CONTENT);
    f.run_after(0).await;
    f.run_after(60).await;
    assert_eq!(f.counts(), (1, 0));
    {
        let seen = f.seen();
        let sent = &seen.submissions[0];
        assert_eq!(sent["sha256"], sha256.as_str());
        assert_eq!(sent["size"], CONTENT.len());
        assert_eq!(sent["source"], "quarantine");
        assert!(sent["encrypted_sha256"].is_null());
    }
    assert_eq!(f.entry(&sha256).state, QueueState::WaitingForAdmin);
    assert_eq!(upload_events(f.store()), 0);

    request_sample(&f.state, Some(&sha256)).await.unwrap();
    f.run_after(0).await;
    assert_eq!(f.counts(), (2, 1));
    assert_eq!(f.seen().confirmed, 1);
    let entry = f.entry(&sha256);
    assert_eq!(entry.state, QueueState::Done);
    assert!(entry.uploaded_at.is_some());
}

#[tokio::test]
async fn auto_uploads_without_request_and_the_object_decrypts_to_the_quarantined_file() {
    let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
    // More than one age block, so the test covers the stream format.
    let content: Vec<u8> = (0..200_000_u32).flat_map(u32::to_le_bytes).collect();
    let sha256 = f.quarantine(&content);
    f.run_after(0).await;
    assert_eq!(f.entry(&sha256).state, QueueState::Done);
    let seen = f.seen();
    let (headers, object) = &seen.objects[0];
    let sent = &seen.submissions[0];
    assert_eq!(sent["encrypted_size"], object.len());
    assert_eq!(
        sent["encrypted_sha256"],
        hex::encode(Sha256::digest(object)).as_str()
    );
    assert_eq!(headers["content-length"], object.len().to_string().as_str());
    assert!(!headers.contains_key("transfer-encoding"));
    assert_eq!(headers["x-amz-checksum-sha256"], "signed");
    let mut plain = Vec::new();
    age::Decryptor::new(object.as_slice())
        .unwrap()
        .decrypt(std::iter::once(&f.identity as &dyn age::Identity))
        .unwrap()
        .read_to_end(&mut plain)
        .unwrap();
    assert!(plain == content);
    let left = std::fs::read_dir(f.dir.path().join("deep-scan")).unwrap();
    assert_eq!(left.count(), 0, "the encrypted copy is deleted");
}

#[tokio::test]
async fn request_sample_with_policy_off_fails_the_command() {
    for off in [None, Some(policy(UploadMode::Off, true))] {
        let f = fixture(off).await;
        let sha256 = f.quarantine(CONTENT);
        let error = request_sample(&f.state, Some(&sha256)).await.unwrap_err();
        assert!(error.contains("policy"), "{error}");
        assert!(!f.entry(&sha256).requested);
    }
}

#[tokio::test]
async fn a_restored_file_fails_the_command_with_a_reason() {
    let f = fixture(Some(policy(UploadMode::AskAdmin, false))).await;
    let sha256 = f.quarantine(CONTENT);
    let id = f.store().list_quarantine().unwrap()[0].id;
    f.store().delete_quarantine(id).unwrap();
    let error = request_sample(&f.state, Some(&sha256)).await.unwrap_err();
    assert!(error.contains("not in quarantine"), "{error}");
    let error = request_sample(&f.state, None).await.unwrap_err();
    assert!(error.contains("does not name a file"), "{error}");
}

#[tokio::test]
async fn a_policy_change_before_the_upload_stops_it() {
    for (new, state) in [
        (None, None),
        (
            Some(policy(UploadMode::AskAdmin, false)),
            Some(QueueState::WaitingForAdmin),
        ),
    ] {
        let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
        let sha256 = f.quarantine(CONTENT);
        f.seen().policy_after_submission = Some(NewPolicy(new));
        f.run_after(0).await;
        f.run_after(1).await;
        assert_eq!(f.counts().1, 0);
        assert_eq!(upload_events(f.store()), 0);
        let entry = f.store().deep_scan_entry(&sha256).unwrap();
        assert_eq!(entry.map(|entry| entry.state), state);
    }
}

#[tokio::test]
async fn the_event_is_recorded_before_the_upload_starts() {
    let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
    let sha256 = f.quarantine(CONTENT);
    f.seen().put_status = Some(StatusCode::FORBIDDEN);
    f.run_after(0).await;
    f.seen().put_status = None;
    f.run_after(1).await;
    assert_eq!(f.seen().events_at_upload, [1, 1], "one event for each file");
    let events = f.store().list_events(10).unwrap();
    let event = events
        .iter()
        .find(|event| event.kind == EventKind::SampleUploaded)
        .unwrap();
    assert_eq!(event.target, "/home/sam/Downloads/tool.bin");
    assert_eq!(event.file_sha256.as_deref(), Some(sha256.as_str()));
}

#[tokio::test]
async fn the_local_status_shows_the_policy_and_the_last_upload() {
    let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
    let sha256 = f.quarantine(CONTENT);
    let status = |state: ServiceState| async move {
        let axum::Json(status) = crate::get_status(State(state)).await;
        status.deep_scan.unwrap()
    };
    let before = status(f.state.clone()).await;
    assert_eq!(before.quarantined, UploadMode::Auto);
    assert_eq!(before.last_upload, None);
    f.run_after(0).await;
    let after = status(f.state.clone()).await;
    let upload = after.last_upload.unwrap();
    assert_eq!(upload.path, "/home/sam/Downloads/tool.bin");
    assert_eq!(upload.sha256, sha256);
    assert_eq!(after.waiting, 0);
    f.set_policy(None).await;
    let off = status(f.state.clone()).await;
    assert_eq!(off.quarantined, UploadMode::Off);
    assert!(off.last_upload.is_some(), "the record stays");
}

#[tokio::test]
async fn no_event_means_no_upload() {
    let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
    let sha256 = f.quarantine(CONTENT);
    rusqlite::Connection::open(f.dir.path().join("agent.db"))
        .unwrap()
        .execute_batch("ALTER TABLE events RENAME TO broken")
        .unwrap();
    f.run_after(0).await;
    assert_eq!(f.counts().1, 0);
    assert_eq!(f.entry(&sha256).attempts, 1);
}

#[tokio::test]
async fn a_failed_upload_tries_again_three_times() {
    let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
    let sha256 = f.quarantine(CONTENT);
    f.seen().put_status = Some(StatusCode::FORBIDDEN);
    f.run_after(0).await;
    for (minutes, uploads) in [(0, 1), (1, 2), (4, 2), (1, 3), (29, 3), (1, 4)] {
        f.run_after(minutes).await;
        assert_eq!(f.counts().1, uploads);
    }
    let entry = f.entry(&sha256);
    assert_eq!(entry.state, QueueState::Failed);
    assert_eq!(entry.uploaded_at, None);
    assert!(entry.error.unwrap().contains("403"));
    f.run_after(600).await;
    assert_eq!(f.counts().1, 4);
}

#[tokio::test]
async fn the_answers_of_the_server_end_or_delay_a_submission() {
    let id = Uuid::new_v4();
    for (answer, state, attempts) in [
        (
            json!({"status": "known", "submission_id": id, "verdict": "clean", "report_id": id}),
            QueueState::Done,
            0,
        ),
        (
            json!({"status": "rejected", "reason": "off"}),
            QueueState::Failed,
            4,
        ),
        (
            json!({"status": "pending", "submission_id": id}),
            QueueState::New,
            1,
        ),
    ] {
        let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
        let sha256 = f.quarantine(CONTENT);
        f.seen().answers.push_back((StatusCode::OK, answer));
        f.run_after(0).await;
        assert_eq!(f.counts(), (1, 0));
        let entry = f.entry(&sha256);
        assert_eq!((entry.state, entry.attempts), (state, attempts));
    }
}

#[tokio::test]
async fn offline_submissions_wait() {
    let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
    let sha256 = f.quarantine(CONTENT);
    let key = std::mem::take(&mut f.seen().recipients);
    for _ in 0..10 {
        f.run_after(1).await;
    }
    f.seen().recipients = key;
    for _ in 0..10 {
        f.seen()
            .answers
            .push_back((StatusCode::SERVICE_UNAVAILABLE, json!({})));
    }
    for _ in 0..10 {
        f.run_after(1).await;
    }
    let entry = f.entry(&sha256);
    assert_eq!((entry.state, entry.attempts), (QueueState::New, 0));
    f.run_after(1).await;
    assert_eq!(f.entry(&sha256).state, QueueState::Done);
}

#[tokio::test]
async fn the_queue_continues_after_a_restart() {
    let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
    let sha256 = f.quarantine(CONTENT);
    f.seen().put_status = Some(StatusCode::BAD_GATEWAY);
    f.run_after(0).await;
    assert_eq!(f.entry(&sha256).state, QueueState::Uploading);
    f.seen().put_status = None;

    let store = Store::open(&f.dir.path().join("agent.db")).unwrap();
    let ca = zorva_core::DeviceCa::generate().unwrap();
    let old = f.state.inner.read().await;
    let (cert, bundle) = (old.client_cert.clone(), old.active_bundle.clone());
    let device = old.device.clone();
    drop(old);
    let mut restarted = enrolled_state(&f.config, f.dir.path(), &store, &ca, None).await;
    restarted.identity_key = Arc::clone(&f.state.identity_key);
    {
        let mut guard = restarted.inner.write().await;
        guard.device = device;
        guard.client_cert = cert;
        guard.active_bundle = bundle;
    }
    f.state = restarted;
    f.run_after(1).await;
    assert_eq!(f.entry(&sha256).state, QueueState::Done);
}

#[tokio::test]
async fn automatic_submissions_stop_at_20_in_an_hour() {
    let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
    let files: Vec<String> = (0..25_u8)
        .map(|number| f.quarantine(&[number; 10]))
        .collect();
    f.run_after(0).await;
    assert_eq!(f.counts(), (20, 20));
    let waiting = files
        .iter()
        .find(|sha256| f.entry(sha256).state == QueueState::New)
        .unwrap();
    request_sample(&f.state, Some(waiting)).await.unwrap();
    f.run_after(30).await;
    assert_eq!(f.counts(), (21, 21), "a request has no limit");
    f.run_after(31).await;
    assert_eq!(f.counts(), (25, 25));
}

#[tokio::test]
async fn a_changed_or_large_file_is_not_sent() {
    let mut f = fixture(Some(policy(UploadMode::Auto, false))).await;
    let sha256 = f.quarantine(CONTENT);
    std::fs::write(f.dir.path().join(format!("{sha256}.quar")), b"other").unwrap();
    f.run_after(0).await;
    assert_eq!(f.counts(), (0, 0));
    assert_eq!(f.entry(&sha256).state, QueueState::Failed);

    let mut small = policy(UploadMode::Auto, false);
    small.max_upload_mib = 1;
    let mut f = fixture(Some(small)).await;
    let sha256 = f.quarantine(&vec![7; 1024 * 1024 + 1]);
    f.run_after(0).await;
    assert_eq!(f.counts(), (0, 0));
    assert!(f.entry(&sha256).error.unwrap().contains("limit of 1 MiB"));
    let error = request_sample(&f.state, Some(&sha256)).await.unwrap_err();
    assert!(error.contains("limit of 1 MiB"), "{error}");
}

#[tokio::test]
async fn the_copy_of_an_unknown_executable_is_sent_and_deleted() {
    let mut f = fixture(Some(policy(UploadMode::Off, true))).await;
    let folder = f.state.protection.as_ref().unwrap().sample_folder();
    let copy = folder.prepare().unwrap().join("a.sample");
    std::fs::write(&copy, CONTENT).unwrap();
    let sha256 = hex::encode(Sha256::digest(CONTENT));
    f.store()
        .queue_executable(&sha256, "/home/sam/tool", CONTENT.len() as u64, &copy)
        .unwrap();
    f.run_after(0).await;
    assert_eq!(f.seen().submissions[0]["source"], "unknown_executable");
    assert_eq!(f.counts(), (1, 1));
    assert!(!copy.exists());
    assert_eq!(f.entry(&sha256).copy_path, None);
}
