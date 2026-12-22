use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::post;
use base64::Engine as _;
use tokio::net::TcpListener;
use uuid::Uuid;
use zorva_analyzer::config::Config;
use zorva_analyzer::identity::{CA_FILE, CLIENT_CERT_FILE, CLIENT_KEY_FILE, Identity};
use zorva_analyzer::{EnrollError, IdentityError, enroll};
use zorva_core::deep_scan::{AnalyzerEnrollRequest, AnalyzerEnrollResponse};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("zorva-analyzer-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Default)]
struct TestServerState {
    inner: Arc<Mutex<TestServerInner>>,
}

#[derive(Default)]
struct TestServerInner {
    code: String,
    used: bool,
    last_request: Option<AnalyzerEnrollRequest>,
    response: Option<AnalyzerEnrollResponse>,
}

async fn enroll_handler(
    State(state): State<TestServerState>,
    Json(request): Json<AnalyzerEnrollRequest>,
) -> Response {
    let mut inner = state.inner.lock().unwrap();
    if request.code != inner.code || inner.used {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(request.public_key_b64.trim())
        .ok();
    if request.name.trim().is_empty()
        || request.name.len() > 64
        || !request.age_recipient.starts_with("age1")
        || decoded.is_none_or(|key| key.len() != 32)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    inner.used = true;
    inner.last_request = Some(request);
    let response = inner.response.clone().unwrap();
    (StatusCode::OK, Json(response)).into_response()
}

struct TestServer {
    url: String,
    state: TestServerState,
    handle: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(code: &str, response: AnalyzerEnrollResponse) -> Self {
        let state = TestServerState::default();
        {
            let mut inner = state.inner.lock().unwrap();
            code.clone_into(&mut inner.code);
            inner.response = Some(response);
        }
        let app = axum::Router::new()
            .route("/api/v1/analysis/enroll", post(enroll_handler))
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            url: format!("http://{addr}"),
            state,
            handle,
        }
    }

    fn last_request(&self) -> Option<AnalyzerEnrollRequest> {
        self.state.inner.lock().unwrap().last_request.clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn server_response() -> AnalyzerEnrollResponse {
    AnalyzerEnrollResponse {
        service_id: Uuid::new_v4(),
        client_cert_pem:
            "-----BEGIN CERTIFICATE-----\nTEST CLIENT CERT\n-----END CERTIFICATE-----\n".to_owned(),
        ca_pem: "-----BEGIN CERTIFICATE-----\nTEST CA CERT\n-----END CERTIFICATE-----\n".to_owned(),
    }
}

fn config_for(state_dir: &Path, url: &str) -> Config {
    let text = format!(
        "[server]\nurl = \"{url}\"\nstate_dir = \"{}\"\n",
        state_dir.display()
    );
    Config::from_toml(&text).unwrap()
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
async fn enroll_saves_identity_once_and_second_code_use_is_rejected() {
    let root = TempDir::new("enroll-success");
    let response = server_response();
    let server = TestServer::start("TEST-CODE-1234", response.clone()).await;

    let state_dir = root.path().join("state");
    let config = config_for(&state_dir, &server.url);
    let enrolled = enroll(&config, None, "TEST-CODE-1234").await.unwrap();
    assert_eq!(enrolled, response);

    let request = server.last_request().expect("request reached server");
    assert_eq!(request.code, "TEST-CODE-1234");
    assert_ne!(request.name, "");
    assert!(request.age_recipient.starts_with("age1"));
    let public_key = base64::engine::general_purpose::STANDARD
        .decode(request.public_key_b64.trim())
        .unwrap();
    assert_eq!(public_key.len(), 32);

    assert_eq!(mode(&state_dir), 0o700);
    for name in [
        zorva_analyzer::identity::AGE_IDENTITY_FILE,
        CLIENT_KEY_FILE,
        CLIENT_CERT_FILE,
        CA_FILE,
    ] {
        assert_eq!(mode(&state_dir.join(name)), 0o600, "{name}");
    }
    let identity = Identity::load(&state_dir).unwrap();
    assert_eq!(identity.age_recipient(), request.age_recipient);
    assert_eq!(identity.client_cert_pem(), response.client_cert_pem);
    assert_eq!(identity.ca_pem(), response.ca_pem);

    let error = enroll(&config, None, "TEST-CODE-1234").await.unwrap_err();
    assert!(matches!(
        error,
        EnrollError::Identity(IdentityError::AlreadyExists(_))
    ));

    let second_state = root.path().join("second-state");
    let second_config = config_for(&second_state, &server.url);
    let error = enroll(&second_config, None, "TEST-CODE-1234")
        .await
        .unwrap_err();
    match error {
        EnrollError::Rejected { status, .. } => assert_eq!(status, 401),
        other => panic!("expected 401 rejection, got {other:?}"),
    }
    assert!(!second_state.exists());
    assert!(!Identity::exists(&second_state));
}

#[tokio::test]
async fn enroll_rejects_invalid_inputs_before_a_request() {
    let root = TempDir::new("enroll-invalid");
    let state_dir = root.path().join("state");
    let config = config_for(&state_dir, "http://127.0.0.1:9");

    let error = enroll(&config, None, "   ").await.unwrap_err();
    assert!(matches!(error, EnrollError::EmptyCode));

    for url in [
        "ftp://zorva.example.org",
        "https://user:pass@zorva.example.org",
        "https://zorva.example.org/api",
        "",
    ] {
        let error = enroll(&config, Some(url), "CODE").await.unwrap_err();
        assert!(
            matches!(error, EnrollError::InvalidServerUrl(_)),
            "{url}: {error:?}"
        );
    }

    let missing_ca = root.path().join("missing-ca.pem");
    let ca_config = Config::from_toml(&format!(
        "[server]\nurl = \"https://zorva.example.org\"\nstate_dir = \"{}\"\nca_file = \"{}\"\n",
        state_dir.display(),
        missing_ca.display()
    ))
    .unwrap();
    let error = enroll(&ca_config, None, "CODE").await.unwrap_err();
    assert!(matches!(error, EnrollError::CaFile { .. }));
    assert!(!state_dir.exists());
}

#[tokio::test]
async fn enroll_uses_the_server_override_and_does_not_save_a_bad_response() {
    struct BadResponseServer {
        url: String,
        handle: tokio::task::JoinHandle<()>,
    }
    impl Drop for BadResponseServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }
    let app = axum::Router::new().route(
        "/api/v1/analysis/enroll",
        post(|| async {
            Json(AnalyzerEnrollResponse {
                service_id: Uuid::nil(),
                client_cert_pem: String::new(),
                ca_pem: String::new(),
            })
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let server = BadResponseServer {
        url: format!("http://{addr}"),
        handle,
    };

    let root = TempDir::new("enroll-bad-response");
    let state_dir = root.path().join("state");
    let config = config_for(&state_dir, "http://127.0.0.1:9");
    let error = enroll(&config, Some(&server.url), "CODE")
        .await
        .unwrap_err();
    assert!(matches!(error, EnrollError::InvalidResponse(_)));
    assert!(!state_dir.exists());
}

#[tokio::test]
async fn enroll_checks_the_state_directory_before_it_sends_the_code() {
    let root = TempDir::new("preflight");
    let file = root.path().join("file");
    std::fs::write(&file, b"not a directory").unwrap();
    for state_dir in [file.clone(), file.join("state")] {
        // No server listens on this port, so a request gives an HTTP error.
        let config = config_for(&state_dir, "http://127.0.0.1:9");
        let error = enroll(&config, None, "code").await.unwrap_err();
        assert!(matches!(error, EnrollError::Identity(_)), "{error:?}");
    }
}
