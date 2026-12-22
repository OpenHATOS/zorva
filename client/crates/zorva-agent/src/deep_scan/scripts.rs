//! Local routes for `zorva-cli run-script`.
//!
//! The command line runs with the account of the user. Only the agent has the device
//! certificate and the lists, so it checks and sends the script. It never starts a script.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, FromRequest as _, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{Duration, Utc};
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex, Semaphore};
use tower_http::timeout::TimeoutLayer;
use zorva_core::deep_scan::{ListKind, ListSource, Sha256Hex, SubmissionSource, VerdictResponse};
use zorva_ipc::scripts::{
    MAX_SCRIPT_BYTES, ScriptAnswer, ScriptCheck, ScriptList, ScriptQuery, ScriptSubmission,
};
use zorva_protect::deep_scan::{QueueState, QueuedSample};
use zorva_protect::hash_lists::{DEFAULT_HASH_LIST_DIR, HashLists, read_local_lists};

use super::{Failure, Script, call_optional, link, send};
use crate::{ServiceState, device_http_client};

/// Largest number of scripts that the agent sends in one hour.
const MAX_SCRIPTS_PER_HOUR: u32 = 20;
/// Base64 makes a script larger by one third. The JSON fields need little space.
const MAX_BODY_BYTES: usize = MAX_SCRIPT_BYTES / 3 * 4 + 64 * 1024;
const NOT_PERMITTED: &str = "the policy of this computer does not permit the upload of scripts";

/// Largest number of scripts in the memory of the agent. Each user can send scripts.
const MAX_SCRIPTS_IN_MEMORY: usize = 4;
/// Longest time for one request, as for the other local routes.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Limits for all users of the computer together.
#[derive(Debug)]
pub(crate) struct Limits {
    memory: Arc<Semaphore>,
    /// One submission at a time, so that each one sees the count of the others.
    submission: Mutex<()>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory: Arc::new(Semaphore::new(MAX_SCRIPTS_IN_MEMORY)),
            submission: Mutex::new(()),
        }
    }
}

pub(crate) fn routes() -> Router<ServiceState> {
    Router::new()
        .route(
            "/v1/scripts/submit",
            post(submit).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)),
        )
        .route("/v1/scripts/check", post(check))
        .route("/v1/scripts/verdict", post(verdict))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
}

async fn check(
    State(state): State<ServiceState>,
    Json(query): Json<ScriptQuery>,
) -> Json<ScriptCheck> {
    let now = Utc::now();
    let entry = if let Some(protection) = &state.protection {
        protection.hash_list_entry(query.sha256.as_str(), now).await
    } else {
        // The local lists apply also when endpoint protection is off.
        tokio::task::spawn_blocking(|| read_local_lists(DEFAULT_HASH_LIST_DIR.as_ref()))
            .await
            .ok()
            .and_then(|local| {
                HashLists::new(None, local)
                    .entry(query.sha256.as_str(), now)
                    .cloned()
            })
    };
    // A public source says only that a script is common. That is no reason to start it.
    let entry = entry
        .filter(|entry| !(entry.source == ListSource::Lookup && entry.kind == ListKind::Allow));
    // The last known policy applies also while the server is not available.
    let policy = state.inner.read().await.device.spec.deep_scan.clone();
    let policy = policy.unwrap_or_default();
    Json(ScriptCheck {
        list: entry
            .as_ref()
            .map_or(ScriptList::None, |entry| match entry.kind {
                ListKind::Deny => ScriptList::Deny,
                ListKind::Allow => ScriptList::Allow,
            }),
        note: entry.and_then(|entry| entry.note),
        unknown_script: policy.unknown_script,
        wait_secs: policy.script_verdict_wait_secs,
        can_submit: state.protection.is_some()
            && link(&state)
                .await
                .is_some_and(|link| link.policy.upload_scripts),
    })
}

async fn submit(
    State(state): State<ServiceState>,
    request: Request,
) -> Result<Json<ScriptAnswer>, Response> {
    // Wait here before the agent reads the script into its memory.
    let permit = state
        .script_limits
        .memory
        .clone()
        .acquire_owned()
        .await
        .map_err(|error| refuse(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()))?;
    let Json(submission) = Json::<ScriptSubmission>::from_request(request, &state)
        .await
        .map_err(IntoResponse::into_response)?;
    let content = STANDARD
        .decode(&submission.content_b64)
        .map_err(|_| refuse(StatusCode::BAD_REQUEST, "the script is not valid Base64"))?;
    if content.len() > MAX_SCRIPT_BYTES {
        return Err(refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the script is larger than 5 MiB",
        ));
    }
    if content.is_empty() || hex::encode(Sha256::digest(&content)) != submission.sha256.as_str() {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "the script does not agree with its hash",
        ));
    }
    let script = Script {
        content,
        source_url: submission.source_url.as_deref().and_then(public_url),
    };
    // The upload continues when the user stops the command, so that the records are complete.
    tokio::spawn(async move {
        let _permit = permit;
        submit_script(&state, &submission.sha256, &script).await
    })
    .await
    .map(Json)
    .map_err(|error| refuse(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()))
}

fn refuse(status: StatusCode, reason: &str) -> Response {
    (status, reason.to_owned()).into_response()
}

/// Removes the parts of an address that can contain secrets.
fn public_url(url: &str) -> Option<String> {
    let mut url: reqwest::Url = url.parse().ok()?;
    if url.scheme() != "https" {
        return None;
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    Some(url.into())
}

fn not_sent(reason: impl Into<String>) -> ScriptAnswer {
    ScriptAnswer::NotSent {
        reason: reason.into(),
    }
}

async fn submit_script(state: &ServiceState, sha256: &Sha256Hex, script: &Script) -> ScriptAnswer {
    let _one = state.script_limits.submission.lock().await;
    let now = Utc::now();
    let link = link(state).await.filter(|link| link.policy.upload_scripts);
    let (Some(link), Some(protection)) = (link, &state.protection) else {
        return not_sent(NOT_PERMITTED);
    };
    let store = protection.store();
    match store.script_submissions_since(now - Duration::hours(1)) {
        Ok(count) if count < MAX_SCRIPTS_PER_HOUR => {}
        Ok(_) => {
            return not_sent(format!(
                "this computer sent {MAX_SCRIPTS_PER_HOUR} scripts in the last hour"
            ));
        }
        Err(error) => return not_sent(error.to_string()),
    }
    let mut sample = QueuedSample {
        sha256: sha256.to_string(),
        source: SubmissionSource::Script,
        path: script
            .source_url
            .clone()
            .unwrap_or_else(|| "script".to_owned()),
        file_size: script.content.len() as u64,
        copy_path: None,
        state: QueueState::New,
        requested: false,
        attempts: 0,
        next_attempt: now,
        submitted_at: None,
        event_recorded: false,
        uploaded_at: None,
        error: None,
    };
    let result = send(state, &link, &mut sample, Some(script), now).await;
    if sample.submitted_at.is_some() {
        sample.state = QueueState::Done;
        if let Err(error) = store.record_script(&sample) {
            tracing::warn!(%error, "could not record a script submission");
        }
    }
    match result {
        Ok(QueueState::Done) | Err(Failure::InProgress) => verdict_of(state, sha256).await,
        Ok(QueueState::New) => not_sent(NOT_PERMITTED),
        Ok(_) => not_sent("the server did not accept the script"),
        Err(Failure::Offline(reason) | Failure::Retry(reason) | Failure::Final(reason)) => {
            not_sent(reason)
        }
    }
}

async fn verdict(
    State(state): State<ServiceState>,
    Json(query): Json<ScriptQuery>,
) -> Json<ScriptAnswer> {
    Json(verdict_of(&state, &query.sha256).await)
}

async fn verdict_of(state: &ServiceState, sha256: &Sha256Hex) -> ScriptAnswer {
    let Some(link) = link(state).await.filter(|link| link.policy.upload_scripts) else {
        return not_sent(NOT_PERMITTED);
    };
    let http = match device_http_client(state, Some(&link.cert)).await {
        Ok(http) => http,
        Err(error) => return not_sent(error.to_string()),
    };
    let request = http
        .get(format!(
            "{}/api/v1/deep-scan/verdicts/{sha256}",
            link.api_url
        ))
        .query(&[("device_id", link.device_id.to_string())]);
    match call_optional::<VerdictResponse>(request).await {
        Ok(Some(found)) => ScriptAnswer::Verdict {
            verdict: found.verdict,
            downloads: found.downloads,
        },
        Ok(None) | Err(Failure::InProgress) => ScriptAnswer::Waiting,
        Err(Failure::Offline(reason) | Failure::Retry(reason) | Failure::Final(reason)) => {
            not_sent(reason)
        }
    }
}
