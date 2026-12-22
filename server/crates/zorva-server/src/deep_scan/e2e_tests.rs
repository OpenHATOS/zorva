//! End-to-end test of submission, upload, lease and sample download against a real S3 store.
//!
//! Run it against Garage or `MinIO`. For Garage, start a container and make a bucket and a key
//! as in the research page "Research: deep scan spikes", section 3. Then run:
//!
//! ```text
//! ZORVA_TEST_S3_ENDPOINT=http://127.0.0.1:39000 \
//! ZORVA_TEST_S3_BUCKET=deep-scan \
//! ZORVA_TEST_S3_ACCESS_KEY_ID=... ZORVA_TEST_S3_SECRET_ACCESS_KEY=... \
//! ZORVA_TEST_S3_REGION=garage \
//! cargo test -p zorva-server --lib deep_scan_round_trip_against_s3_store -- --ignored
//! ```

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use chrono::Utc;
use ring::digest::{SHA256, digest};
use tower::ServiceExt as _;
use uuid::Uuid;
use zorva_core::AdminRole;
use zorva_core::deep_scan::{
    AnalysisJob, PresignedRequest, Sha256Hex, SubmissionRequest, SubmissionResponse,
    SubmissionSource, UploadedResponse,
};

use super::config::DeepScanConfig;
use super::presign::{Addressing, S3Target, presign_delete};
use super::store::SampleRef;
use super::store::{self, ServiceRecord};
use super::submissions::sample_key;
use crate::build_router;
use crate::tenancy::DEFAULT_TENANT_ID;
use crate::tests::create_test_admin_session;
use crate::{AppState, tls};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
}

fn sha256(data: &[u8]) -> Sha256Hex {
    use std::fmt::Write as _;
    let hex = digest(&SHA256, data)
        .as_ref()
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        });
    hex.parse().unwrap()
}

/// Sends a presigned request. `content-length` comes from the body, as the signature requires.
async fn send(
    client: &reqwest::Client,
    request: &PresignedRequest,
    body: Vec<u8>,
) -> reqwest::Response {
    let method = reqwest::Method::from_bytes(request.method.as_bytes()).unwrap();
    let mut builder = client.request(method, &request.url);
    for (name, value) in &request.headers {
        if !name.eq_ignore_ascii_case("content-length") {
            builder = builder.header(name, value);
        }
    }
    builder.body(body).send().await.unwrap()
}

async fn json<T: serde::de::DeserializeOwned>(response: Response) -> T {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(
        status.is_success(),
        "{status}: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap_or_else(|error| {
        panic!("{error}: {}", String::from_utf8_lossy(&bytes));
    })
}

fn request_for(encrypted: &[u8], plain_marker: &str) -> SubmissionRequest {
    SubmissionRequest {
        sha256: sha256(format!("plain-{plain_marker}").as_bytes()),
        size: 100,
        encrypted_sha256: Some(sha256(encrypted)),
        encrypted_size: Some(u64::try_from(encrypted.len()).unwrap()),
        file_type: Some("application/x-sh".into()),
        source: SubmissionSource::Manual,
        source_url: None,
        path: None,
        interpreter: None,
    }
}

#[tokio::test]
#[ignore = "requires ZORVA_TEST_S3_ENDPOINT (Garage or MinIO)"]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario from submission to download, in the order of the real flow"
)]
async fn deep_scan_round_trip_against_s3_store() {
    let config = DeepScanConfig {
        target: S3Target {
            endpoint: env("ZORVA_TEST_S3_ENDPOINT")
                .trim_end_matches('/')
                .to_owned(),
            region: std::env::var("ZORVA_TEST_S3_REGION").unwrap_or_else(|_| "garage".to_owned()),
            bucket: env("ZORVA_TEST_S3_BUCKET"),
            addressing: Addressing::Path,
            access_key_id: env("ZORVA_TEST_S3_ACCESS_KEY_ID"),
            secret_access_key: env("ZORVA_TEST_S3_SECRET_ACCESS_KEY"),
        },
        max_upload_bytes: 10 * 1024 * 1024,
    };
    let target = config.target.clone();
    let state = AppState::default().with_deep_scan(config);
    let auth = create_test_admin_session(&state, AdminRole::Admin).await;
    let app = build_router(state.clone(), &[]);
    let http = reqwest::Client::new();

    let run = Uuid::new_v4();
    let good: Vec<u8> = format!("encrypted sample {run}\n").repeat(200).into_bytes();
    let mut tampered = good.clone();
    tampered[10] ^= 0x01;
    let tampered_marker = format!("{run}-tampered");

    let submit = |request: &SubmissionRequest| {
        let app = app.clone();
        let auth = auth.clone();
        let body = serde_json::to_vec(request).unwrap();
        async move {
            let response = app
                .oneshot(
                    Request::post("/api/v1/admin/deep-scan/submissions")
                        .header(header::COOKIE, &auth.0)
                        .header("x-csrf-token", &auth.1)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            json::<SubmissionResponse>(response).await
        }
    };

    // The store rejects a body that differs from the signed checksum, even by one byte.
    let tampered_request = request_for(&good, &tampered_marker);
    let SubmissionResponse::Upload { upload, .. } = submit(&tampered_request).await else {
        panic!("expected an upload request");
    };
    let rejected = send(&http, &upload, tampered).await;
    let (status, text) = (rejected.status(), rejected.text().await.unwrap());
    // Only 400 proves that the store compared the checksum. A 403 would mean a bad signature.
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");

    // The correct body is accepted.
    let request = request_for(&good, &run.to_string());
    let SubmissionResponse::Upload {
        submission_id,
        upload,
    } = submit(&request).await
    else {
        panic!("expected an upload request");
    };
    let accepted = send(&http, &upload, good.clone()).await;
    let (status, text) = (accepted.status(), accepted.text().await.unwrap());
    assert!(status.is_success(), "{status}: {text}");

    // The administrator confirms the upload, and an analysis service leases the job.
    let response = app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/v1/admin/deep-scan/submissions/{submission_id}/uploaded"
            ))
            .header(header::COOKIE, &auth.0)
            .header("x-csrf-token", &auth.1)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let uploaded: UploadedResponse = json(response).await;

    store::add_service(
        &state.store,
        &ServiceRecord {
            service_id: Uuid::new_v4(),
            name: "e2e-analyzer".into(),
            fingerprint_sha256: format!("e2e-{run}"),
            age_recipient: "age1e2e".into(),
            created_at: Utc::now(),
        },
    )
    .await
    .unwrap();
    let peer = axum::extract::ConnectInfo(tls::TlsPeer {
        fingerprint: Some(format!("e2e-{run}")),
    });
    let service_call = |uri: String| {
        let app = app.clone();
        let peer = peer.clone();
        async move {
            let mut request = Request::post(uri).body(Body::empty()).unwrap();
            request.extensions_mut().insert(peer);
            app.oneshot(request).await.unwrap()
        }
    };
    let response = service_call("/api/v1/analysis/jobs/lease".to_owned()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let job: AnalysisJob = json(response).await;
    assert_eq!(job.job_id, uploaded.job_id);
    assert_eq!(Some(job.encrypted_sha256), request.encrypted_sha256);

    // The sample URL downloads the exact bytes.
    let response = service_call(format!("/api/v1/analysis/jobs/{}/sample-url", job.job_id)).await;
    let sample_url: PresignedRequest = json(response).await;
    let downloaded = send(&http, &sample_url, Vec::new()).await;
    assert!(downloaded.status().is_success(), "{}", downloaded.status());
    assert_eq!(downloaded.bytes().await.unwrap().as_ref(), good.as_slice());

    // Clean up the object. The tampered submission left none.
    let delete = presign_delete(
        &target,
        &sample_key(&SampleRef {
            tenant: DEFAULT_TENANT_ID,
            sha256: request.sha256.clone(),
        }),
        Utc::now(),
        60,
    );
    let deleted = send(&http, &delete, Vec::new()).await;
    let (status, text) = (deleted.status(), deleted.text().await.unwrap());
    assert!(status.is_success(), "{status}: {text}");
}
