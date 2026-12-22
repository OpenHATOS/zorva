//! Tests of the routes for `zorva-cli run-script`, with the mock server of the queue tests.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use axum::body::{Body, Bytes, HttpBody};
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tower::ServiceExt as _;
use zorva_core::protection::EventKind;

use super::tests::{Fixture, NewPolicy, fixture, upload_events};
use super::*;
use zorva_core::deep_scan::UnknownScriptAction;

const SCRIPT: &[u8] = b"#!/bin/bash\necho hello\n";

fn hash(content: &[u8]) -> String {
    hex::encode(Sha256::digest(content))
}

fn scripts_on() -> DeepScanPolicy {
    DeepScanPolicy {
        upload_scripts: true,
        ..DeepScanPolicy::default()
    }
}

fn submission(content: &[u8]) -> Value {
    json!({ "sha256": hash(content), "content_b64": STANDARD.encode(content),
        "source_url": "https://user:secret@example.org/install.sh?token=abc#part" })
}

impl Fixture {
    async fn post(&self, route: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::post(format!("/v1/scripts/{route}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = crate::build_router(self.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn check(&self, sha256: &str) -> Value {
        let (status, check) = self.post("check", &json!({ "sha256": sha256 })).await;
        assert_eq!(status, StatusCode::OK);
        check
    }
}

#[tokio::test]
async fn a_local_deny_entry_applies_without_enrolment() {
    let f = fixture(None).await;
    f.state.inner.write().await.device.enrollment = EnrollmentState::Standalone;
    let sha256 = hash(SCRIPT);
    let check = f.check(&sha256).await;
    assert_eq!(
        check,
        json!({ "list": "none", "note": null, "unknown_script": "ask_user", "wait_secs": 300,
            "can_submit": false })
    );
    let protection = f.state.protection.as_ref().unwrap();
    for (kind, note) in [("deny", "not this one"), ("allow", "tested")] {
        protection
            .set_local_hash_entries(vec![
                serde_json::from_value(json!({ "sha256": sha256, "kind": kind, "source": "local",
                    "expires_at": null, "note": note }))
                .unwrap(),
            ])
            .await;
        let check = f.check(&sha256).await;
        assert_eq!(check["list"], kind);
        assert_eq!(check["note"], note);
    }
}

/// A public source only says that a script is common.
#[tokio::test]
async fn an_allow_entry_of_a_public_source_is_no_result_for_a_script() {
    let f = fixture(None).await;
    let sha256 = hash(SCRIPT);
    let protection = f.state.protection.as_ref().unwrap();
    for (kind, list) in [("allow", "none"), ("deny", "deny")] {
        protection
            .set_local_hash_entries(vec![
                serde_json::from_value(json!({ "sha256": sha256, "kind": kind, "source": "lookup",
                    "expires_at": null, "note": "known" }))
                .unwrap(),
            ])
            .await;
        assert_eq!(f.check(&sha256).await["list"], list);
    }
    assert_eq!(f.check(&sha256).await["note"], "known");
}

#[tokio::test]
async fn the_policy_applies_while_the_server_is_not_available() {
    let f = fixture(Some(DeepScanPolicy {
        unknown_script: UnknownScriptAction::Block,
        script_verdict_wait_secs: 7,
        ..scripts_on()
    }))
    .await;
    f.state.inner.write().await.api_url = Some("https://127.0.0.1:1".to_owned());
    let check = f.check(&hash(SCRIPT)).await;
    assert_eq!(check["unknown_script"], "block");
    assert_eq!(check["wait_secs"], 7);
    assert_eq!(check["can_submit"], true);
    let (status, answer) = f.post("submit", &submission(SCRIPT)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["state"], "not_sent");
    assert_eq!(upload_events(f.store()), 0);
}

#[tokio::test]
async fn a_script_is_not_sent_without_permission() {
    let f = fixture(Some(DeepScanPolicy::default())).await;
    f.seen().verdict = Some(json!({ "verdict": "clean", "report_id": uuid::Uuid::nil() }));
    assert_eq!(f.check(&hash(SCRIPT)).await["can_submit"], false);
    let (_, answer) = f.post("submit", &submission(SCRIPT)).await;
    assert_eq!(answer["state"], "not_sent");
    let (_, answer) = f.post("verdict", &json!({ "sha256": hash(SCRIPT) })).await;
    assert_eq!(answer["state"], "not_sent");
    assert_eq!(f.counts(), (0, 0));

    // The policy turns off while the server answers.
    f.set_policy(Some(scripts_on())).await;
    f.seen().policy_after_submission = Some(NewPolicy(Some(DeepScanPolicy::default())));
    let (_, answer) = f.post("submit", &submission(SCRIPT)).await;
    assert_eq!(answer["state"], "not_sent");
    assert_eq!(f.counts(), (1, 0));
}

#[tokio::test]
async fn a_script_is_sent_with_a_url_without_secrets() {
    let mut f = fixture(Some(scripts_on())).await;
    let (status, answer) = f.post("submit", &submission(SCRIPT)).await;
    assert_eq!(
        (status, answer),
        (StatusCode::OK, json!({ "state": "waiting" }))
    );
    {
        let seen = f.seen();
        let sent = &seen.submissions[0];
        assert_eq!(sent["source"], "script");
        assert_eq!(sent["source_url"], "https://example.org/install.sh");
        // The analysis reads the first line. A user cannot select a harmless interpreter.
        assert!(sent["interpreter"].is_null());
        assert!(sent["path"].is_null());
        assert_eq!(
            age::decrypt(&f.identity, &seen.objects[0].1).unwrap(),
            SCRIPT
        );
        // The user sees the event before the first byte leaves the device.
        assert_eq!(seen.events_at_upload, [1]);
    }
    let events = f.store().list_events(10).unwrap();
    let event = events
        .iter()
        .find(|event| event.kind == EventKind::SampleUploaded)
        .unwrap();
    assert_eq!(event.target, "https://example.org/install.sh");
    assert!(event.summary.contains("run-script"), "{}", event.summary);
    let status = local_status(&f.state, Some(&scripts_on())).unwrap();
    assert_eq!(status.last_upload.unwrap().sha256, hash(SCRIPT));
    assert_eq!(status.waiting, 0);
    // The queue does not send the script again.
    f.run_after(60).await;
    assert_eq!(f.counts(), (1, 1));

    let query = json!({ "sha256": hash(SCRIPT) });
    assert_eq!(f.post("verdict", &query).await.1["state"], "waiting");
    let downloads = json!([{ "url": "https://example.org/tool", "sha256": hash(b"tool") }]);
    f.seen().verdict = Some(
        json!({ "verdict": "suspicious", "report_id": uuid::Uuid::nil(),
        "downloads": downloads }),
    );
    assert_eq!(
        f.post("verdict", &query).await.1,
        json!({ "state": "verdict", "verdict": "suspicious", "downloads": downloads })
    );
}

#[tokio::test]
async fn a_known_script_gets_its_verdict_without_an_upload() {
    let f = fixture(Some(scripts_on())).await;
    {
        let mut seen = f.seen();
        let known = json!({ "status": "known", "submission_id": uuid::Uuid::nil(), "verdict": "malicious",
            "report_id": uuid::Uuid::nil() });
        seen.answers.push_back((StatusCode::OK, known));
        seen.verdict = Some(json!({ "verdict": "malicious", "report_id": uuid::Uuid::nil() }));
    }
    let (_, answer) = f.post("submit", &submission(SCRIPT)).await;
    assert_eq!(answer["verdict"], "malicious");
    assert_eq!(f.counts(), (1, 0));
    // Another device can send the same script at this moment.
    let pending = json!({ "status": "pending", "submission_id": uuid::Uuid::nil() });
    f.seen().answers.push_back((StatusCode::OK, pending));
    f.seen().verdict = None;
    let (_, answer) = f.post("submit", &submission(b"echo 2\n")).await;
    assert_eq!(answer, json!({ "state": "waiting" }));
}

#[tokio::test]
async fn content_that_does_not_agree_with_the_hash_is_refused() {
    let f = fixture(Some(scripts_on())).await;
    let mut wrong = submission(SCRIPT);
    wrong["content_b64"] = json!(STANDARD.encode(b"echo other"));
    let mut no_base64 = submission(SCRIPT);
    no_base64["content_b64"] = json!("*");
    for body in [wrong, no_base64, submission(b"")] {
        assert_eq!(f.post("submit", &body).await.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(f.counts(), (0, 0));
}

#[tokio::test]
async fn a_large_body_is_refused() {
    let f = fixture(Some(scripts_on())).await;
    let largest = vec![b'#'; zorva_ipc::scripts::MAX_SCRIPT_BYTES];
    assert_eq!(
        f.post("submit", &submission(&largest)).await.0,
        StatusCode::OK
    );
    for size in [largest.len() + 1, 2 * largest.len()] {
        let (status, _) = f.post("submit", &submission(&vec![b'#'; size])).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{size}");
    }
    assert_eq!(f.counts(), (1, 1));
}

#[tokio::test]
async fn script_21_in_one_hour_is_not_sent() {
    let mut f = fixture(Some(DeepScanPolicy {
        upload_quarantined: UploadMode::Auto,
        ..scripts_on()
    }))
    .await;
    for n in 0..20 {
        let script = format!("echo {n}\n");
        let (_, answer) = f.post("submit", &submission(script.as_bytes())).await;
        assert_eq!(answer["state"], "waiting", "{n}");
    }
    let (_, answer) = f.post("submit", &submission(b"echo 20\n")).await;
    assert_eq!(answer["state"], "not_sent");
    assert_eq!(f.counts(), (20, 20));
    // Scripts do not use the limit of the files from the quarantine.
    f.quarantine(b"a strange program");
    f.run_after(0).await;
    assert_eq!(f.counts(), (21, 21));
}

#[tokio::test]
async fn parallel_scripts_cannot_pass_the_limit() {
    let f = fixture(Some(scripts_on())).await;
    let bodies: Vec<Value> = (0..30)
        .map(|n| submission(format!("echo {n}\n").as_bytes()))
        .collect();
    let answers =
        futures_util::future::join_all(bodies.iter().map(|body| f.post("submit", body))).await;
    let sent = answers
        .iter()
        .filter(|(_, answer)| answer["state"] == "waiting")
        .count();
    assert_eq!(sent, 20);
    assert_eq!(f.counts(), (20, 20));
}

#[tokio::test]
async fn a_second_try_after_a_failed_upload_is_complete() {
    let mut f = fixture(Some(scripts_on())).await;
    f.seen().put_status = Some(StatusCode::BAD_GATEWAY);
    for _ in 0..2 {
        let (_, answer) = f.post("submit", &submission(SCRIPT)).await;
        assert_eq!(answer["state"], "not_sent");
    }
    let waiting =
        |f: &Fixture| local_status(&f.state, Some(&scripts_on())).map(|status| status.waiting);
    assert_eq!(waiting(&f), Some(0));
    f.seen().put_status = None;
    let (_, answer) = f.post("submit", &submission(SCRIPT)).await;
    assert_eq!(answer["state"], "waiting");
    assert_eq!(waiting(&f), Some(0));
    // The queue has no work for a script.
    f.run_after(60).await;
    assert_eq!(f.counts(), (3, 3));
}

/// A body that never sends data. It counts the requests that the agent reads.
struct Silent {
    counted: bool,
    readers: Arc<AtomicUsize>,
}

impl HttpBody for Silent {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if !self.counted {
            self.counted = true;
            self.readers.fetch_add(1, Ordering::Relaxed);
        }
        Poll::Pending
    }
}

#[tokio::test]
async fn a_request_that_sends_nothing_ends_and_uses_little_memory() {
    let f = fixture(Some(scripts_on())).await;
    let router = crate::build_router(f.state.clone());
    let readers = Arc::new(AtomicUsize::new(0));
    // Time goes forward by itself when no task has work.
    tokio::time::pause();
    let requests = (0..10).map(|_| {
        let body = Silent {
            counted: false,
            readers: readers.clone(),
        };
        let request = Request::post("/v1/scripts/submit")
            .header("content-type", "application/json")
            .body(Body::new(body))
            .unwrap();
        router.clone().oneshot(request)
    });
    let limit = std::time::Duration::from_secs(120);
    let answers = tokio::time::timeout(limit, futures_util::future::join_all(requests))
        .await
        .expect("each request must end");
    for answer in answers {
        assert_eq!(answer.unwrap().status(), StatusCode::REQUEST_TIMEOUT);
    }
    assert_eq!(readers.load(Ordering::Relaxed), 4);
}
