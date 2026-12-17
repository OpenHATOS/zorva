//! Service side of the Windows enrollment mailbox.
//!
//! The service polls the mailbox folder. For each request file it:
//!
//! 1. reads the file and deletes it at once, so an enrollment code does not stay on disk;
//! 2. for a preview, asks the manager what the code does and keeps the code in memory;
//! 3. for an accept, checks that the manager and the policy still match the reviewed preview,
//!    then enrolls with the code that the service holds.
//!
//! A pending session is single-use and expires after [`SESSION_LIFETIME`]. Responses never
//! contain the code, and failures carry a reason only.

use crate::ServiceState;
use crate::enrollment_code::{self, ManagerRule};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zorva_core::EnrollmentCodeBundle;
use zorva_ipc::windows_enrollment::{
    EnrollmentRequest, EnrollmentResponse, REQUEST_FILE_PREFIX, confirmation_error, manager_host,
    read_request, write_response,
};

/// How long a reviewed preview waits for the administrator to accept it.
pub(crate) const SESSION_LIFETIME: Duration = Duration::from_mins(5);
#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(500);

struct PendingEnrollment {
    bundle: EnrollmentCodeBundle,
    digest: String,
    expires: Instant,
}

/// Reviewed previews that wait for an accept. Only the most recent preview is kept.
#[derive(Default)]
pub(crate) struct Sessions {
    pending: HashMap<String, PendingEnrollment>,
}

/// Polls the mailbox until the service stops. Runs inside the service runtime.
#[cfg(windows)]
pub(crate) async fn run(state: ServiceState, dir: PathBuf) {
    let mut sessions = Sessions::default();
    loop {
        process_pending(&state, &dir, &mut sessions).await;
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Handles every request file in the mailbox once. Returns how many files it handled.
pub(crate) async fn process_pending(
    state: &ServiceState,
    dir: &Path,
    sessions: &mut Sessions,
) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut handled = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(id) = name
            .strip_prefix(REQUEST_FILE_PREFIX)
            .and_then(|rest| rest.strip_suffix(".json"))
        else {
            continue;
        };
        let id = id.to_owned();
        let path = entry.path();
        let parsed = read_request(&path);
        // Delete the file before anything else runs, so a code never stays on disk.
        if std::fs::remove_file(&path).is_err() {
            tracing::warn!("could not remove enrollment request, deferring processing");
            continue;
        }
        let response = match parsed {
            Err(detail) => EnrollmentResponse::Failed { detail },
            Ok(EnrollmentRequest::Preview { code }) => start_preview(state, sessions, &code).await,
            Ok(EnrollmentRequest::Accept {
                session,
                preview_digest,
                confirm_manager,
                confirm_policy,
            }) => {
                finish(
                    state,
                    sessions,
                    &session,
                    &preview_digest,
                    &confirm_manager,
                    &confirm_policy,
                )
                .await
            }
            Ok(EnrollmentRequest::Unenroll { token }) => finish_unenroll(state, &token).await,
        };
        if let Err(error) = write_response(dir, &id, &response) {
            tracing::warn!(%error, "could not write the enrollment response");
        }
        handled += 1;
    }
    // A review that has expired is dropped after this poll, so its code is no longer held in
    // memory. Requests in this poll still see the expiry and report it.
    let now = Instant::now();
    sessions.pending.retain(|_, pending| now < pending.expires);
    handled
}

async fn start_preview(
    state: &ServiceState,
    sessions: &mut Sessions,
    code: &str,
) -> EnrollmentResponse {
    let Ok(bundle) = EnrollmentCodeBundle::decode_compact(code) else {
        return EnrollmentResponse::Failed {
            detail: "The enrollment code is not valid.".to_owned(),
        };
    };
    let origin = match enrollment_code::validated_enrollment_origin(&bundle.api_url) {
        Ok(origin) => origin,
        Err(detail) => return EnrollmentResponse::Failed { detail },
    };
    let current = state.inner.read().await.api_url.clone();
    if let Some(detail) =
        enrollment_code::manager_conflict(current.as_deref(), &origin, ManagerRule::SameManagerOnly)
    {
        return EnrollmentResponse::Failed { detail };
    }
    match enrollment_code::fetch_preview(state, &bundle).await {
        Err(detail) => EnrollmentResponse::Failed { detail },
        Ok(preview) => {
            let digest = preview.digest_sha256();
            let session = uuid::Uuid::new_v4().to_string();
            sessions.pending.clear();
            sessions.pending.insert(
                session.clone(),
                PendingEnrollment {
                    bundle,
                    digest: digest.clone(),
                    expires: Instant::now() + SESSION_LIFETIME,
                },
            );
            EnrollmentResponse::Preview {
                session,
                preview: Box::new(preview),
                digest,
            }
        }
    }
}

async fn finish(
    state: &ServiceState,
    sessions: &mut Sessions,
    session: &str,
    preview_digest: &str,
    confirm_manager: &str,
    confirm_policy: &str,
) -> EnrollmentResponse {
    // A session is single-use. It is removed here, whatever the outcome.
    let Some(pending) = sessions.pending.remove(session) else {
        return EnrollmentResponse::Failed {
            detail: "No review is waiting for this confirmation. Review the code again.".to_owned(),
        };
    };
    if Instant::now() >= pending.expires {
        return EnrollmentResponse::Failed {
            detail: "The review expired. Review the code again.".to_owned(),
        };
    }
    if preview_digest != pending.digest {
        return EnrollmentResponse::Failed {
            detail: "The review does not match. Review the code again.".to_owned(),
        };
    }
    // The manager and the policy are checked again, so a change after review stops the enrollment.
    let fresh = match enrollment_code::fetch_preview(state, &pending.bundle).await {
        Ok(preview) => preview,
        Err(detail) => return EnrollmentResponse::Failed { detail },
    };
    let fresh_digest = fresh.digest_sha256();
    if fresh_digest != pending.digest {
        return EnrollmentResponse::Failed {
            detail: "The manager or the policy changed after review. Review the code again."
                .to_owned(),
        };
    }
    if let Some(reason) = confirmation_error(&fresh, &fresh_digest, confirm_manager, confirm_policy)
    {
        return EnrollmentResponse::Failed { detail: reason };
    }
    let reviewed = fresh
        .default_pack
        .as_ref()
        .map_or("none", |pack| pack.fingerprint.as_str());
    let response = enrollment_code::enroll_bundle(
        state,
        pending.bundle,
        ManagerRule::SameManagerOnly,
        Some(reviewed),
    )
    .await;
    if response.status().is_success() {
        let host = manager_host(&fresh.manager_origin).unwrap_or_default();
        tracing::info!(manager = %host, "device enrolled through the enrollment mailbox");
        return EnrollmentResponse::Enrolled { manager_host: host };
    }
    EnrollmentResponse::Failed {
        detail: problem_detail(response).await,
    }
}

async fn finish_unenroll(state: &ServiceState, token: &str) -> EnrollmentResponse {
    match crate::perform_unenroll(state, token).await {
        Ok(outcome) => {
            tracing::info!("device unenrolled through the enrollment mailbox");
            EnrollmentResponse::Unenrolled {
                message: outcome.message,
            }
        }
        Err((_, problem)) => EnrollmentResponse::Failed {
            detail: problem.detail,
        },
    }
}

async fn problem_detail(response: axum::response::Response) -> String {
    let status = response.status();
    let fallback = format!("Enrollment failed with HTTP {}.", status.as_u16());
    let Ok(bytes) = axum::body::to_bytes(response.into_body(), 16 * 1024).await else {
        return fallback;
    };
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|value| {
            value
                .get("detail")
                .and_then(|d| d.as_str())
                .map(str::to_owned)
        })
        .unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ServiceConfig;
    use crate::tests::{mock_csr_route, spawn_https_mock};
    use axum::{
        Json, Router,
        routing::{get, post},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use reqwest::Certificate;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use tokio::task::JoinHandle;
    use zorva_core::{
        DeviceCa, EnrollmentPreview, EnrollmentPreviewCheck, EnrollmentPreviewPack,
        EnrollmentPreviewRequest, EnrollmentState, PolicySigningKey, sha256_fingerprint_hex,
    };
    use zorva_ipc::windows_enrollment::{
        ENROLLMENT_MAILBOX_DIR, EnrollmentRequest, MAX_MAILBOX_MESSAGE_BYTES, manager_host,
        policy_confirmation, request_path, take_response, write_request,
    };

    /// A manager that answers previews. `revision` changes the policy and `with_pack` decides
    /// whether the code names a default pack.
    struct Manager {
        url: String,
        certificate: Certificate,
        ca: Arc<DeviceCa>,
        revision: Arc<AtomicU32>,
        with_pack: Arc<AtomicBool>,
        _server: JoinHandle<()>,
    }

    fn preview_for(revision: u32, with_pack: bool) -> EnrollmentPreview {
        EnrollmentPreview {
            manager_origin: String::new(),
            ca_fingerprint_sha256: "00".repeat(32),
            policy_key_ids: vec!["k1".to_owned()],
            default_pack: with_pack.then(|| EnrollmentPreviewPack {
                fingerprint: "aa".repeat(32),
                pack_id: "essentials".to_owned(),
                pack_version: revision.to_string(),
                check_count: 1,
                checks: vec![EnrollmentPreviewCheck {
                    mode: zorva_core::CheckMode::Report,
                    params: std::collections::BTreeMap::new(),
                    check_id: "windows.firewall.enabled".to_owned(),
                    title: "Firewall is on".to_owned(),
                }],
            }),
            // A fixed time keeps the digest stable across calls.
            expires_at: chrono::DateTime::parse_from_rfc3339("2099-01-01T00:00:00Z")
                .expect("time")
                .with_timezone(&chrono::Utc),
            uses_remaining: 1,
        }
    }

    async fn spawn_manager() -> Manager {
        let ca = Arc::new(DeviceCa::generate().expect("ca"));
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(ca.ca_cert_der())
        );
        let revision = Arc::new(AtomicU32::new(1));
        let with_pack = Arc::new(AtomicBool::new(true));
        let app = Router::new()
            .route(
                "/api/v1/ca.pem",
                get(move || {
                    let pem = pem.clone();
                    async move { pem }
                }),
            )
            .route(
                "/api/v1/enroll/preview",
                post({
                    let revision = Arc::clone(&revision);
                    let with_pack = Arc::clone(&with_pack);
                    move |Json(_req): Json<EnrollmentPreviewRequest>| {
                        let revision = Arc::clone(&revision);
                        let with_pack = Arc::clone(&with_pack);
                        async move {
                            Json(preview_for(
                                revision.load(Ordering::SeqCst),
                                with_pack.load(Ordering::SeqCst),
                            ))
                        }
                    }
                }),
            )
            .route("/api/v1/enroll/csr", mock_csr_route(Arc::clone(&ca)));
        let (url, certificate, server) = spawn_https_mock(app, &ca).await;
        Manager {
            url,
            certificate,
            ca,
            revision,
            with_pack,
            _server: server,
        }
    }

    fn bundle_for(manager: &Manager, token: &str) -> EnrollmentCodeBundle {
        EnrollmentCodeBundle {
            api_url: manager.url.clone(),
            ca_fingerprint_sha256: sha256_fingerprint_hex(manager.ca.ca_cert_der()),
            trusted_policy_keys: vec![PolicySigningKey::generate("k1").expect("key").public_key()],
            token: token.to_owned(),
        }
    }

    fn code_for(manager: &Manager, token: &str) -> String {
        bundle_for(manager, token).encode_compact().expect("code")
    }

    fn scratch_mailbox(name: &str) -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::Builder::new().prefix(name).tempdir().unwrap();
        let dir = root.path().join(ENROLLMENT_MAILBOX_DIR);
        std::fs::create_dir_all(&dir).expect("mailbox");
        (root, dir)
    }

    fn state_for(dir: &Path, manager: &Manager) -> ServiceState {
        let root = dir.parent().expect("root");
        ServiceState::new(&ServiceConfig {
            state_path: Some(root.join("state.json")),
            management_ca: Some(manager.certificate.clone()),
            ..ServiceConfig::default()
        })
    }

    async fn send(
        dir: &Path,
        state: &ServiceState,
        sessions: &mut Sessions,
        request: EnrollmentRequest,
    ) -> EnrollmentResponse {
        let id = write_request(dir, &request).expect("write request");
        process_pending(state, dir, sessions).await;
        take_response(dir, &id)
            .expect("read response")
            .expect("response written")
    }

    fn preview_of(response: EnrollmentResponse) -> (String, EnrollmentPreview, String) {
        match response {
            EnrollmentResponse::Preview {
                session,
                preview,
                digest,
            } => (session, *preview, digest),
            other => panic!("expected a preview, got {other:?}"),
        }
    }

    fn accept(session: &str, digest: &str, manager: &str) -> EnrollmentRequest {
        EnrollmentRequest::Accept {
            session: session.to_owned(),
            preview_digest: digest.to_owned(),
            confirm_manager: manager.to_owned(),
            confirm_policy: policy_confirmation(digest),
        }
    }

    /// Reviews a code and accepts it with the correct confirmations.
    async fn enroll_with(
        dir: &Path,
        state: &ServiceState,
        sessions: &mut Sessions,
        code: String,
    ) -> EnrollmentResponse {
        let origin = EnrollmentCodeBundle::decode_compact(&code)
            .expect("decode")
            .api_url;
        let host = manager_host(&origin).expect("host");
        let (session, _, digest) =
            preview_of(send(dir, state, sessions, EnrollmentRequest::Preview { code }).await);
        send(dir, state, sessions, accept(&session, &digest, &host)).await
    }

    #[tokio::test]
    async fn preview_shows_the_review_and_keeps_the_code_off_disk_and_out_of_responses() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("preview");
        let state = state_for(&dir, &manager);
        let code = code_for(&manager, "token-secret-fixture");
        let mut sessions = Sessions::default();

        let response = send(
            &dir,
            &state,
            &mut sessions,
            EnrollmentRequest::Preview { code },
        )
        .await;
        let (session, preview, digest) = preview_of(response.clone());
        assert_ne!(session, "");
        assert_eq!(
            preview.manager_origin, manager.url,
            "the origin comes from the code"
        );
        assert_eq!(digest, preview.digest_sha256());
        assert!(!format!("{response:?}").contains("token-secret-fixture"));

        for entry in std::fs::read_dir(&dir).expect("mailbox listing").flatten() {
            let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
            assert!(
                !text.contains("token-secret-fixture"),
                "{}",
                entry.path().display()
            );
        }
        assert!(
            state.inner.read().await.api_url.is_none(),
            "a review enrolls nothing"
        );
    }

    #[tokio::test]
    async fn accept_enrolls_after_the_manager_and_policy_are_confirmed() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("accept");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();

        let outcome = enroll_with(
            &dir,
            &state,
            &mut sessions,
            code_for(&manager, "token-accept"),
        )
        .await;

        assert_eq!(
            outcome,
            EnrollmentResponse::Enrolled {
                manager_host: manager_host(&manager.url).expect("host"),
            }
        );
        let guard = state.inner.read().await;
        assert_eq!(guard.api_url.as_deref(), Some(manager.url.as_str()));
        assert_eq!(guard.device.enrollment, EnrollmentState::Enrolled);
    }

    #[tokio::test]
    async fn a_wrong_manager_confirmation_enrolls_nothing() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("wrong-manager");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();
        let (session, _, digest) = preview_of(
            send(
                &dir,
                &state,
                &mut sessions,
                EnrollmentRequest::Preview {
                    code: code_for(&manager, "token-wrong"),
                },
            )
            .await,
        );

        let outcome = send(
            &dir,
            &state,
            &mut sessions,
            accept(&session, &digest, "mdm.attacker.example"),
        )
        .await;

        assert!(
            matches!(outcome, EnrollmentResponse::Failed { .. }),
            "{outcome:?}"
        );
        assert!(state.inner.read().await.api_url.is_none());
    }

    #[tokio::test]
    async fn a_policy_change_after_review_stops_the_enrollment() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("policy-change");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();
        let (session, _, digest) = preview_of(
            send(
                &dir,
                &state,
                &mut sessions,
                EnrollmentRequest::Preview {
                    code: code_for(&manager, "token-change"),
                },
            )
            .await,
        );
        manager.revision.store(2, Ordering::SeqCst);
        let host = manager_host(&manager.url).expect("host");

        let outcome = send(
            &dir,
            &state,
            &mut sessions,
            accept(&session, &digest, &host),
        )
        .await;

        match outcome {
            EnrollmentResponse::Failed { detail } => {
                assert!(detail.contains("changed after review"), "{detail}");
            }
            other => panic!("expected refusal, got {other:?}"),
        }
        assert!(state.inner.read().await.api_url.is_none());
    }

    #[tokio::test]
    async fn a_review_is_single_use() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("single-use");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();
        let (session, _, digest) = preview_of(
            send(
                &dir,
                &state,
                &mut sessions,
                EnrollmentRequest::Preview {
                    code: code_for(&manager, "token-single"),
                },
            )
            .await,
        );
        let host = manager_host(&manager.url).expect("host");
        let first = send(
            &dir,
            &state,
            &mut sessions,
            accept(&session, &digest, &host),
        )
        .await;
        assert!(matches!(first, EnrollmentResponse::Enrolled { .. }));

        let second = send(
            &dir,
            &state,
            &mut sessions,
            accept(&session, &digest, &host),
        )
        .await;
        assert!(
            matches!(second, EnrollmentResponse::Failed { .. }),
            "{second:?}"
        );
    }

    #[tokio::test]
    async fn an_expired_review_is_refused() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("expired");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();
        let (session, _, digest) = preview_of(
            send(
                &dir,
                &state,
                &mut sessions,
                EnrollmentRequest::Preview {
                    code: code_for(&manager, "token-expired"),
                },
            )
            .await,
        );
        sessions.pending.get_mut(&session).expect("pending").expires = Instant::now();
        let host = manager_host(&manager.url).expect("host");

        let outcome = send(
            &dir,
            &state,
            &mut sessions,
            accept(&session, &digest, &host),
        )
        .await;

        match outcome {
            EnrollmentResponse::Failed { detail } => {
                assert!(detail.contains("expired"), "{detail}");
            }
            other => panic!("expected expiry, got {other:?}"),
        }
        assert!(state.inner.read().await.api_url.is_none());
    }

    #[tokio::test]
    async fn an_expired_review_is_dropped_from_memory_on_the_next_poll() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("purge");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();
        let (session, _, _) = preview_of(
            send(
                &dir,
                &state,
                &mut sessions,
                EnrollmentRequest::Preview {
                    code: code_for(&manager, "token-purge"),
                },
            )
            .await,
        );
        sessions.pending.get_mut(&session).expect("pending").expires = Instant::now();

        process_pending(&state, &dir, &mut sessions).await;

        assert!(
            !sessions.pending.contains_key(&session),
            "the expired code is no longer held"
        );
    }

    #[tokio::test]
    async fn oversized_requests_are_refused_and_removed() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("oversized");
        let state = state_for(&dir, &manager);
        let path = request_path(&dir, "big");
        std::fs::write(
            &path,
            vec![b' '; usize::try_from(MAX_MAILBOX_MESSAGE_BYTES + 1).unwrap()],
        )
        .expect("write");
        let mut sessions = Sessions::default();

        assert_eq!(process_pending(&state, &dir, &mut sessions).await, 1);

        assert!(!path.exists(), "the oversized request is removed");
        match take_response(&dir, "big").expect("read").expect("response") {
            EnrollmentResponse::Failed { detail } => {
                assert!(detail.contains("mailbox limit"), "{detail}");
            }
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_unreachable_manager_keeps_the_device_unenrolled_and_its_local_state() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("offline");
        let state = state_for(&dir, &manager);
        let before = state.inner.read().await.device.spec.clone();
        let mut offline = bundle_for(&manager, "token-offline");
        offline.api_url = "https://127.0.0.1:9".to_owned();
        let mut sessions = Sessions::default();

        let outcome = send(
            &dir,
            &state,
            &mut sessions,
            EnrollmentRequest::Preview {
                code: offline.encode_compact().expect("code"),
            },
        )
        .await;

        assert!(
            matches!(outcome, EnrollmentResponse::Failed { .. }),
            "{outcome:?}"
        );
        let guard = state.inner.read().await;
        assert!(guard.api_url.is_none());
        assert_eq!(
            guard.device.spec, before,
            "local policy is unchanged while offline"
        );
    }

    #[tokio::test]
    async fn the_device_enrols_once_the_manager_is_reachable_again() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("reconnect");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();
        let mut offline = bundle_for(&manager, "token-while-offline");
        offline.api_url = "https://127.0.0.1:9".to_owned();

        let failed = send(
            &dir,
            &state,
            &mut sessions,
            EnrollmentRequest::Preview {
                code: offline.encode_compact().expect("code"),
            },
        )
        .await;
        assert!(
            matches!(failed, EnrollmentResponse::Failed { .. }),
            "{failed:?}"
        );

        // The manager answers again. A new code completes the enrolment.
        let outcome = enroll_with(
            &dir,
            &state,
            &mut sessions,
            code_for(&manager, "token-after-reconnect"),
        )
        .await;

        assert!(
            matches!(outcome, EnrollmentResponse::Enrolled { .. }),
            "{outcome:?}"
        );
        assert_eq!(
            state.inner.read().await.api_url.as_deref(),
            Some(manager.url.as_str())
        );
    }

    #[tokio::test]
    async fn a_fresh_code_with_the_same_key_re_enrolls_the_same_device_record() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("reenroll");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();
        assert!(matches!(
            enroll_with(
                &dir,
                &state,
                &mut sessions,
                code_for(&manager, "token-first")
            )
            .await,
            EnrollmentResponse::Enrolled { .. }
        ));
        let device_id = state.inner.read().await.device.id;
        let public_key = state.identity_key.public_key_b64();

        // Recover with the original identity and a fresh code without a default pack.
        manager.with_pack.store(false, Ordering::SeqCst);
        let outcome = enroll_with(
            &dir,
            &state,
            &mut sessions,
            code_for(&manager, "token-fresh"),
        )
        .await;

        assert!(
            matches!(outcome, EnrollmentResponse::Enrolled { .. }),
            "{outcome:?}"
        );
        let guard = state.inner.read().await;
        assert_eq!(
            guard.device.id, device_id,
            "the same device record is recovered"
        );
        assert_eq!(
            state.identity_key.public_key_b64(),
            public_key,
            "the same key is kept"
        );
        assert_eq!(guard.device.enrollment, EnrollmentState::Enrolled);
    }

    #[tokio::test]
    async fn recovery_works_when_the_fresh_code_names_no_default_pack() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("no-pack");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();
        assert!(matches!(
            enroll_with(&dir, &state, &mut sessions, code_for(&manager, "token-a")).await,
            EnrollmentResponse::Enrolled { .. }
        ));
        manager.with_pack.store(false, Ordering::SeqCst);

        let outcome = enroll_with(&dir, &state, &mut sessions, code_for(&manager, "token-b")).await;

        assert!(
            matches!(outcome, EnrollmentResponse::Enrolled { .. }),
            "{outcome:?}"
        );
        assert_eq!(
            state.inner.read().await.device.enrollment,
            EnrollmentState::Enrolled
        );
    }

    #[tokio::test]
    async fn a_different_manager_is_refused_and_the_enrolled_state_is_kept() {
        let first = spawn_manager().await;
        let second = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("switch");
        let state = state_for(&dir, &first);
        let mut sessions = Sessions::default();
        assert!(matches!(
            enroll_with(&dir, &state, &mut sessions, code_for(&first, "token-first")).await,
            EnrollmentResponse::Enrolled { .. }
        ));
        let device_id = state.inner.read().await.device.id;
        let spec_before = state.inner.read().await.device.spec.clone();

        let preview = send(
            &dir,
            &state,
            &mut sessions,
            EnrollmentRequest::Preview {
                code: code_for(&second, "token-switch"),
            },
        )
        .await;

        match preview {
            EnrollmentResponse::Failed { detail } => {
                assert!(detail.contains("local unenrolment"), "{detail}");
            }
            other => panic!("expected refusal, got {other:?}"),
        }
        let guard = state.inner.read().await;
        assert_eq!(guard.api_url.as_deref(), Some(first.url.as_str()));
        assert_eq!(guard.device.id, device_id);
        assert_eq!(guard.device.enrollment, EnrollmentState::Enrolled);
        assert_eq!(guard.device.spec, spec_before);
    }

    #[tokio::test]
    async fn a_failed_recovery_keeps_the_manager_policy_and_identity() {
        let manager = spawn_manager().await;
        let (_root, dir) = scratch_mailbox("failed-recovery");
        let state = state_for(&dir, &manager);
        let mut sessions = Sessions::default();
        assert!(matches!(
            enroll_with(
                &dir,
                &state,
                &mut sessions,
                code_for(&manager, "token-first")
            )
            .await,
            EnrollmentResponse::Enrolled { .. }
        ));
        state.inner.write().await.device.enrollment = EnrollmentState::Revoked;
        let (before_url, before_id, before_spec, before_key) = {
            let guard = state.inner.read().await;
            (
                guard.api_url.clone(),
                guard.device.id,
                guard.device.spec.clone(),
                state.identity_key.public_key_b64(),
            )
        };
        // The policy changes after review, so the accept must fail.
        let (session, _, digest) = preview_of(
            send(
                &dir,
                &state,
                &mut sessions,
                EnrollmentRequest::Preview {
                    code: code_for(&manager, "token-recover"),
                },
            )
            .await,
        );
        manager.revision.store(2, Ordering::SeqCst);
        let host = manager_host(&manager.url).expect("host");

        let outcome = send(
            &dir,
            &state,
            &mut sessions,
            accept(&session, &digest, &host),
        )
        .await;

        assert!(
            matches!(outcome, EnrollmentResponse::Failed { .. }),
            "{outcome:?}"
        );
        let guard = state.inner.read().await;
        assert_eq!(guard.api_url, before_url, "the manager is unchanged");
        assert_eq!(guard.device.id, before_id, "the device record is unchanged");
        assert_eq!(guard.device.spec, before_spec, "the policy is unchanged");
        assert_eq!(
            state.identity_key.public_key_b64(),
            before_key,
            "the identity key is unchanged"
        );
        assert_eq!(guard.device.enrollment, EnrollmentState::Revoked);
    }

    #[tokio::test]
    async fn mailbox_unenroll_verifies_token_with_manager_and_clears_enrollment() {
        let ca = DeviceCa::generate().expect("ca");
        let app = Router::new().route(
            "/api/v1/devices/{id}/unenroll",
            post(
                |Json(body): Json<zorva_core::UnenrollVerifyRequest>| async move {
                    if body.token == "valid-win-token" {
                        (
                            axum::http::StatusCode::OK,
                            Json(serde_json::json!({ "unenrolled_at": chrono::Utc::now() })),
                        )
                    } else {
                        (
                            axum::http::StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "detail": "invalid token" })),
                        )
                    }
                },
            ),
        );
        let (url, ca_cert, _task) = spawn_https_mock(app, &ca).await;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(ENROLLMENT_MAILBOX_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = root.path().join("state.json");
        let config = ServiceConfig {
            platform: zorva_core::Platform::Windows,
            api_url: Some(url),
            state_path: Some(state_path),
            management_ca: Some(ca_cert),
            ..Default::default()
        };
        let state = ServiceState::new(&config);
        let mut sessions = Sessions::default();

        // Invalid token is rejected, never echoed, and keeps enrollment intact.
        let bad = send(
            &dir,
            &state,
            &mut sessions,
            EnrollmentRequest::Unenroll {
                token: "wrong-secret-token".to_owned(),
            },
        )
        .await;
        match bad {
            EnrollmentResponse::Failed { detail } => {
                assert!(!detail.contains("wrong-secret-token"));
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(state.inner.read().await.api_url.is_some());

        // Valid token unenrols the device locally and transitions to Revoked.
        let ok = send(
            &dir,
            &state,
            &mut sessions,
            EnrollmentRequest::Unenroll {
                token: "valid-win-token".to_owned(),
            },
        )
        .await;
        assert!(
            matches!(ok, EnrollmentResponse::Unenrolled { .. }),
            "expected Unenrolled, got {ok:?}"
        );
        let guard = state.inner.read().await;
        assert_eq!(guard.api_url, None);
        assert_eq!(guard.device.enrollment, EnrollmentState::Revoked);
    }
}
