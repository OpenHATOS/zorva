//! Test server with the analysis API and an object store.

#![allow(
    dead_code,
    clippy::allow_attributes,
    reason = "each test file uses a part of this module"
)]

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use chrono::Utc;
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use uuid::Uuid;
use zorva_analyzer::client::ApiClient;
use zorva_analyzer::fetch::ObjectClient;
use zorva_analyzer::images::ImageName;
use zorva_analyzer::images::manifest::{ImageManifest, public_key_from_seed, sign_manifest_bytes};
use zorva_analyzer::{Config, GeneratedIdentity, Identity};
use zorva_core::deep_scan::{AnalysisJob, NetworkProfile, PresignedRequest, SubmissionSource};

/// State of the test server.
#[derive(Default)]
pub struct Shared {
    /// Objects by key.
    pub objects: HashMap<String, Vec<u8>>,
    /// Jobs that a lease call returns.
    pub queue: VecDeque<AnalysisJob>,
    /// Sample key of each job.
    pub samples: HashMap<Uuid, String>,
    /// API calls with their bodies.
    pub calls: Vec<(String, Value)>,
    /// Number of the next lease requests that fail.
    pub failed_leases: u32,
    /// The object store refuses each `PUT` request.
    pub refuse_uploads: bool,
    /// The object store refuses each `GET` request.
    pub refuse_downloads: bool,
    /// Actions that return `409`.
    pub conflicts: Vec<String>,
    origin: String,
}

type AppState = Arc<Mutex<Shared>>;

/// HTTP server on the loopback interface.
pub struct TestServer {
    pub shared: AppState,
    pub config: Config,
    pub identity: Arc<Identity>,
    dir: PathBuf,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = digest(&SHA256, bytes);
    digest.as_ref().iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

#[expect(deprecated, reason = "RFC-0010 section 6.4 uses age X25519 recipients")]
pub fn encrypt(recipient: &str, plain: &[u8]) -> Vec<u8> {
    let recipient: age::x25519::Recipient = recipient.parse().unwrap();
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .unwrap();
    let mut encrypted = Vec::new();
    let mut writer = encryptor.wrap_output(&mut encrypted).unwrap();
    writer.write_all(plain).unwrap();
    writer.finish().unwrap();
    encrypted
}

pub fn job_for(plain: &[u8], encrypted: &[u8]) -> AnalysisJob {
    AnalysisJob {
        job_id: Uuid::new_v4(),
        sample_sha256: sha256_hex(plain).parse().unwrap(),
        sample_size: plain.len() as u64,
        encrypted_sha256: sha256_hex(encrypted).parse().unwrap(),
        encrypted_size: encrypted.len() as u64,
        file_type: None,
        source: SubmissionSource::Manual,
        network_profile: NetworkProfile::Simulated,
        interpreter: None,
        source_url: None,
        attempt: 1,
        lease_expires_at: Utc::now() + chrono::Duration::seconds(600),
    }
}

/// Writes a small signed static image and returns the path of its public key.
pub fn signed_image(dir: &Path) -> PathBuf {
    signed_image_named(dir, ImageName::Static)
}

/// Writes a small signed image and returns the path of its public key.
pub fn signed_image_named(dir: &Path, name: ImageName) -> PathBuf {
    let hash = |bytes: &[u8]| sha256_hex(bytes).parse().unwrap();
    let (kernel, rootfs) = (format!("{name}-vmlinux"), format!("{name}-rootfs.ext4"));
    let manifest = ImageManifest {
        schema_version: 1,
        name,
        version: "test".to_owned(),
        kernel: kernel.clone(),
        kernel_sha256: hash(b"kernel"),
        rootfs: rootfs.clone(),
        rootfs_sha256: hash(b"rootfs"),
        guest_agent_sha256: hash(b"agent"),
        tools: std::collections::BTreeMap::default(),
    };
    let seed = [7; 32];
    let manifest = serde_json::to_vec(&manifest).unwrap();
    fs::create_dir_all(dir).unwrap();
    let signature = sign_manifest_bytes(&manifest, &seed).unwrap();
    fs::write(dir.join(name.signature_file()), signature).unwrap();
    fs::write(dir.join(name.manifest_file()), manifest).unwrap();
    fs::write(dir.join(kernel), b"kernel").unwrap();
    fs::write(dir.join(rootfs), b"rootfs").unwrap();
    let key = dir.join("image.pub");
    let public = public_key_from_seed(&seed).unwrap();
    fs::write(
        &key,
        base64::engine::general_purpose::STANDARD.encode(public),
    )
    .unwrap();
    key
}

impl TestServer {
    pub async fn start() -> Self {
        // A short path keeps the VM socket path below the kernel limit.
        let dir = std::env::temp_dir().join(format!("zan-{:08x}", Uuid::new_v4().as_fields().0));
        let shared = AppState::default();
        let app = Router::new()
            .route("/api/v1/analysis/jobs/lease", post(lease))
            .route("/api/v1/analysis/jobs/{id}/{action}", post(job_action))
            .route("/api/v1/analysis/status", post(status))
            .route(
                "/store/{*key}",
                get(get_object).put(put_object).delete(delete_object),
            )
            .with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        shared.lock().unwrap().origin.clone_from(&origin);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config = Config::from_toml(&format!(
            "[server]\nurl = \"{origin}\"\nstate_dir = \"{}\"\n",
            dir.display()
        ))
        .unwrap();
        let generated = GeneratedIdentity::generate().unwrap();
        let public_key = base64::engine::general_purpose::STANDARD
            .decode(generated.public_key_b64())
            .unwrap();
        let bundle = zorva_core::DeviceCa::generate()
            .unwrap()
            .issue_service_cert(Uuid::new_v4(), &public_key, 3600)
            .unwrap();
        let identity = Arc::new(
            Identity::write_new(&dir, &generated, &bundle.cert_pem, &bundle.ca_cert_pem).unwrap(),
        );
        Self {
            shared,
            config,
            identity,
            dir,
        }
    }

    pub fn state_dir(&self) -> &Path {
        &self.dir
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn api(&self) -> ApiClient {
        ApiClient::new(&self.config, &self.identity).unwrap()
    }

    pub fn objects(&self) -> ObjectClient {
        ObjectClient::new(&self.config).unwrap()
    }

    /// Stores an encrypted sample and makes a job for it.
    pub fn add_sample(&self, plain: &[u8], edit: impl FnOnce(&mut AnalysisJob)) -> AnalysisJob {
        self.add_object(encrypt(self.identity.age_recipient(), plain), plain, edit)
    }

    pub fn add_object(
        &self,
        encrypted: Vec<u8>,
        plain: &[u8],
        edit: impl FnOnce(&mut AnalysisJob),
    ) -> AnalysisJob {
        let mut job = job_for(plain, &encrypted);
        edit(&mut job);
        let key = format!("samples/{}.age", job.job_id);
        let mut shared = self.shared.lock().unwrap();
        shared.objects.insert(key.clone(), encrypted);
        shared.samples.insert(job.job_id, key);
        job
    }

    pub fn has_object(&self, job: &AnalysisJob) -> bool {
        let shared = self.shared.lock().unwrap();
        shared.objects.contains_key(&shared.samples[&job.job_id])
    }

    /// Makes all calls of an action return `409`.
    pub fn conflict(&self, action: &str) {
        self.shared
            .lock()
            .unwrap()
            .conflicts
            .push(action.to_owned());
    }

    /// Returns the bodies of all calls of an action.
    pub fn calls(&self, action: &str) -> Vec<Value> {
        self.shared
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(name, _)| name == action)
            .map(|(_, body)| body.clone())
            .collect()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Shared {
    fn presigned(&self, method: &str, key: &str) -> PresignedRequest {
        PresignedRequest {
            method: method.to_owned(),
            url: format!("{}/store/{key}?signature=secret", self.origin),
            headers: std::collections::BTreeMap::default(),
            expires_at: Utc::now(),
        }
    }
}

async fn lease(State(state): State<AppState>) -> Response {
    let job = {
        let mut shared = state.lock().unwrap();
        if shared.failed_leases > 0 {
            shared.failed_leases -= 1;
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        shared.queue.pop_front()
    };
    if let Some(job) = job {
        return Json(job).into_response();
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    StatusCode::NO_CONTENT.into_response()
}

async fn status(State(state): State<AppState>, body: Json<Value>) -> StatusCode {
    state.lock().unwrap().calls.push(("status".into(), body.0));
    StatusCode::NO_CONTENT
}

async fn job_action(
    State(state): State<AppState>,
    UrlPath((id, action)): UrlPath<(Uuid, String)>,
    body: Bytes,
) -> Response {
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let mut shared = state.lock().unwrap();
    shared.calls.push((action.clone(), body.clone()));
    if shared.conflicts.contains(&action) {
        return StatusCode::CONFLICT.into_response();
    }
    let sample = shared
        .samples
        .get(&id)
        .cloned()
        .unwrap_or_else(|| "missing".to_owned());
    match action.as_str() {
        "extend" => Json(json!({"lease_expires_at": Utc::now()})).into_response(),
        "sample-url" => Json(shared.presigned("GET", &sample)).into_response(),
        "reject-sample" => Json(shared.presigned("DELETE", &sample)).into_response(),
        "artifact-urls" => {
            let urls: HashMap<String, PresignedRequest> = body["names"]
                .as_array()
                .unwrap()
                .iter()
                .map(|name| {
                    let name = name.as_str().unwrap();
                    let key = format!("artifacts/{id}/{name}");
                    (name.to_owned(), shared.presigned("PUT", &key))
                })
                .collect();
            Json(urls).into_response()
        }
        "report" => Json(json!({"report_id": Uuid::new_v4()})).into_response(),
        "fail" => Json(json!({"state": "queued"})).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn get_object(State(state): State<AppState>, UrlPath(key): UrlPath<String>) -> Response {
    let shared = state.lock().unwrap();
    match shared.objects.get(&key) {
        _ if shared.refuse_downloads => StatusCode::FORBIDDEN.into_response(),
        Some(object) => object.clone().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn put_object(
    State(state): State<AppState>,
    UrlPath(key): UrlPath<String>,
    body: Bytes,
) -> StatusCode {
    let mut shared = state.lock().unwrap();
    if shared.refuse_uploads {
        return StatusCode::INSUFFICIENT_STORAGE;
    }
    shared.objects.insert(key, body.to_vec());
    StatusCode::OK
}

async fn delete_object(State(state): State<AppState>, UrlPath(key): UrlPath<String>) -> StatusCode {
    match state.lock().unwrap().objects.remove(&key) {
        Some(_) => StatusCode::NO_CONTENT,
        None => StatusCode::NOT_FOUND,
    }
}
