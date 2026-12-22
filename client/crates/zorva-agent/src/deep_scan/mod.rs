//! Sends quarantined files and unknown executables to the deep scan of the server.
//!
//! Nothing leaves the device unless the active signed policy permits it for that source.
//! The local event log shows each upload before the upload starts.

pub(crate) mod scripts;
mod upload;

use std::fs::File;
use std::path::PathBuf;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use reqwest::{Client, RequestBuilder};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use zorva_core::deep_scan::{
    DeepScanPolicy, DeviceSubmission, DeviceUploaded, PresignedRequest, SubmissionRequest,
    SubmissionResponse, SubmissionSource, UploadMode, UploadedResponse,
};
use zorva_core::{AgentDetails, ClientCertBundle, DeviceId, EnrollmentState, Platform};
use zorva_protect::deep_scan::{QueueState, QueuedSample};

use self::upload::{EncryptedSample, Recipient, UploadError};
use crate::{ServiceState, device_http_client, host};

/// Time between two reads of the queue.
const INTERVAL: StdDuration = StdDuration::from_secs(30);
/// Largest number of submissions without a request in one hour.
const MAX_AUTOMATIC_PER_HOUR: u32 = 20;
/// Time to the next attempt while the server is not available.
const OFFLINE_DELAY: Duration = Duration::minutes(1);
/// Time to the next attempt after each failure. After the last one, the agent stops.
const RETRY_MINUTES: [i64; 3] = [1, 5, 30];
/// Number of attempts of an entry that is complete after a failure.
const NO_MORE_ATTEMPTS: u32 = 4;
const MIB: u64 = 1024 * 1024;

/// Reason why the agent did not complete a file.
#[derive(Debug)]
enum Failure {
    /// The server or an analysis service is not available. This is not a failed attempt.
    Offline(String),
    /// The attempt failed. A later attempt can be successful.
    Retry(String),
    /// Another device uploads the same file.
    InProgress,
    /// Another attempt cannot be successful.
    Final(String),
}

/// What the policy permits for a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Permit {
    Nothing,
    Hash,
    File,
}

fn permit(policy: Option<&DeepScanPolicy>, sample: &QueuedSample) -> Permit {
    let Some(policy) = policy else {
        return Permit::Nothing;
    };
    match sample.source {
        SubmissionSource::Quarantine => match policy.upload_quarantined {
            UploadMode::Off => Permit::Nothing,
            UploadMode::AskAdmin if !sample.requested => Permit::Hash,
            UploadMode::AskAdmin | UploadMode::Auto => Permit::File,
        },
        SubmissionSource::UnknownExecutable if policy.upload_unknown_executables => Permit::File,
        SubmissionSource::Script if policy.upload_scripts => Permit::File,
        _ => Permit::Nothing,
    }
}

/// A script that `zorva-cli run-script` examines. It is only in the memory of the agent.
struct Script {
    content: Vec<u8>,
    source_url: Option<String>,
}

/// Returns the declaration of a Linux agent that can run `RequestSample`.
pub(crate) fn linux_details(state: &ServiceState, platform: Platform) -> Option<AgentDetails> {
    (host::runs_linux_providers(platform) && state.protection.is_some())
        .then(|| AgentDetails::linux_with_deep_scan(Utc::now()))
}

/// The enrolment and the signed policy at one moment.
struct Link {
    api_url: String,
    device_id: DeviceId,
    cert: ClientCertBundle,
    policy: DeepScanPolicy,
}

async fn link(state: &ServiceState) -> Option<Link> {
    let guard = state.inner.read().await;
    if guard.device.enrollment != EnrollmentState::Enrolled || guard.active_bundle.is_none() {
        return None;
    }
    Some(Link {
        api_url: guard.api_url.clone()?.trim_end_matches('/').to_owned(),
        device_id: guard.device.id,
        cert: guard.client_cert.clone()?,
        policy: guard.device.spec.deep_scan.clone()?,
    })
}

/// Returns what the device user sees about deep scan, or `None` without endpoint protection.
pub(crate) fn local_status(
    state: &ServiceState,
    policy: Option<&DeepScanPolicy>,
) -> Option<zorva_ipc::DeepScanLocalStatus> {
    let store = state.protection.as_ref()?.store();
    let read = || {
        let last_upload = store.last_deep_scan_upload()?;
        Ok::<_, zorva_protect::store::StoreError>((last_upload, store.deep_scan_waiting()?))
    };
    let (last_upload, waiting) = read()
        .inspect_err(|error| tracing::warn!(%error, "cannot read the deep scan queue"))
        .ok()?;
    let policy = policy.cloned().unwrap_or_default();
    Some(zorva_ipc::DeepScanLocalStatus {
        quarantined: policy.upload_quarantined,
        unknown_executables: policy.upload_unknown_executables,
        scripts: policy.upload_scripts,
        last_upload: last_upload.and_then(|sample| {
            Some(zorva_ipc::UploadRecord {
                at: sample.uploaded_at?,
                path: sample.path,
                sha256: sample.sha256,
            })
        }),
        waiting,
    })
}

/// Starts the task that sends the files of the queue.
pub(crate) fn spawn(state: ServiceState) {
    if state.protection.is_none() {
        return;
    }
    tokio::spawn(async move {
        loop {
            let _ = tokio::time::timeout(INTERVAL, state.deep_scan_wake.notified()).await;
            run_once(&state, Utc::now()).await;
        }
    });
}

/// Queues a quarantined file that an administrator requested.
pub(crate) async fn request_sample(
    state: &ServiceState,
    sha256: Option<&str>,
) -> Result<String, String> {
    let protection = state
        .protection
        .as_ref()
        .ok_or("Refused: endpoint protection is off on this computer.")?;
    let sha256 = sha256.ok_or("Refused: the command does not name a file.")?;
    let policy = link(state).await.map(|link| link.policy);
    let policy = policy
        .filter(|policy| policy.upload_quarantined != UploadMode::Off)
        .ok_or("Refused: the policy of this computer does not permit the upload.")?;
    let entry = protection
        .store()
        .list_quarantine()
        .map_err(|error| error.to_string())?
        .into_iter()
        .find(|entry| entry.sha256 == sha256)
        .ok_or("The file is not in quarantine. It was restored or deleted.")?;
    if entry.file_size > u64::from(policy.max_upload_mib) * MIB {
        return Err(too_large(&policy));
    }
    protection
        .store()
        .request_deep_scan(&entry)
        .map_err(|error| error.to_string())?;
    state.deep_scan_wake.notify_one();
    Ok("The file is in the upload queue.".to_owned())
}

fn too_large(policy: &DeepScanPolicy) -> String {
    format!(
        "The file is larger than the limit of {} MiB.",
        policy.max_upload_mib
    )
}

/// Does the work that is due. Only one call at a time is permitted.
async fn run_once(state: &ServiceState, now: DateTime<Utc>) {
    if let Err(error) = run_queue(state, now).await {
        tracing::warn!(%error, "could not use the deep scan queue");
    }
}

async fn run_queue(
    state: &ServiceState,
    now: DateTime<Utc>,
) -> Result<(), zorva_protect::store::StoreError> {
    let Some(protection) = &state.protection else {
        return Ok(());
    };
    let store = protection.store();
    let current = link(state).await;
    let policy = current.as_ref().map(|link| &link.policy);
    if policy.is_none_or(|policy| policy.upload_quarantined == UploadMode::Off) {
        store.discard_deep_scan(SubmissionSource::Quarantine)?;
    }
    if policy.is_none_or(|policy| !policy.upload_unknown_executables) {
        store.discard_deep_scan(SubmissionSource::UnknownExecutable)?;
    }
    store.prune_deep_scan(now)?;
    protection.sample_folder().clean(store)?;
    for mut sample in store.deep_scan_due(now)? {
        // Read the policy again. It can change while another file is in progress.
        let Some(link) = link(state).await else {
            return Ok(());
        };
        if permit(Some(&link.policy), &sample) == Permit::Nothing {
            continue;
        }
        if !sample.requested
            && sample.submitted_at.is_none()
            && store.automatic_submissions_since(now - Duration::hours(1))?
                >= MAX_AUTOMATIC_PER_HOUR
        {
            continue;
        }
        let result = send(state, &link, &mut sample, None, now).await;
        finish(&mut sample, result, now);
        if sample.state.is_final()
            && let Some(copy) = sample.copy_path.take()
            && let Err(error) = std::fs::remove_file(&copy)
        {
            tracing::warn!(%error, path = %copy.display(), "could not delete a sample copy");
        }
        store.update_deep_scan(&sample)?;
    }
    Ok(())
}

/// Saves the result of an attempt in the entry.
fn finish(sample: &mut QueuedSample, result: Result<QueueState, Failure>, now: DateTime<Utc>) {
    let (reason, last_state) = match result {
        Ok(state) => {
            sample.state = state;
            sample.error = None;
            return;
        }
        Err(Failure::Offline(reason)) => {
            tracing::debug!(%reason, "a file waits for deep scan");
            sample.next_attempt = now + OFFLINE_DELAY;
            sample.error = Some(reason);
            return;
        }
        Err(Failure::Final(reason)) => {
            sample.attempts = NO_MORE_ATTEMPTS;
            (reason, QueueState::Failed)
        }
        Err(Failure::Retry(reason)) => (reason, QueueState::Failed),
        Err(Failure::InProgress) => (
            "another upload of the same file is in progress".to_owned(),
            QueueState::Done,
        ),
    };
    let delay = usize::try_from(sample.attempts)
        .ok()
        .and_then(|attempts| RETRY_MINUTES.get(attempts));
    if let Some(minutes) = delay {
        sample.attempts += 1;
        sample.next_attempt = now + Duration::minutes(*minutes);
    } else {
        sample.attempts = NO_MORE_ATTEMPTS;
        sample.state = last_state;
    }
    tracing::warn!(%reason, sha256 = %sample.sha256, "a deep scan submission was not complete");
    sample.error = Some(reason);
}

/// Sends the hash or the file, as the policy permits. Returns the new state.
async fn send(
    state: &ServiceState,
    link: &Link,
    sample: &mut QueuedSample,
    script: Option<&Script>,
    now: DateTime<Utc>,
) -> Result<QueueState, Failure> {
    if sample.file_size > u64::from(link.policy.max_upload_mib) * MIB {
        return Err(Failure::Final(too_large(&link.policy)));
    }
    let http = device_http_client(state, Some(&link.cert))
        .await
        .map_err(|error| Failure::Retry(error.to_string()))?;
    let encrypted = if permit(Some(&link.policy), sample) == Permit::File {
        let recipients = recipients(&http, link).await?;
        Some(encrypt(state, sample, script, recipients).await?)
    } else {
        None
    };
    let request = SubmissionRequest {
        sha256: sample
            .sha256
            .parse()
            .map_err(|_| Failure::Final("the recorded hash is not valid".to_owned()))?,
        size: sample.file_size,
        encrypted_sha256: encrypted.as_ref().map(|object| object.sha256.clone()),
        encrypted_size: encrypted.as_ref().map(|object| object.size),
        file_type: None,
        source: sample.source,
        source_url: script.and_then(|script| script.source_url.clone()),
        path: script.is_none().then(|| sample.path.clone()),
        // The first line of the script decides, because the verdict is for all users.
        interpreter: None,
    };
    request
        .validate(u64::MAX)
        .map_err(|error| Failure::Final(error.to_string()))?;
    let response: SubmissionResponse = call(
        http.post(format!("{}/api/v1/deep-scan/submissions", link.api_url))
            .json(&DeviceSubmission {
                device_id: link.device_id,
                request,
            }),
    )
    .await?;
    sample.submitted_at.get_or_insert(now);
    match (response, encrypted) {
        (SubmissionResponse::Known { .. }, _) => Ok(QueueState::Done),
        (SubmissionResponse::PendingAdmin { .. }, _) => Ok(QueueState::WaitingForAdmin),
        (SubmissionResponse::Pending { .. }, _) => Err(Failure::InProgress),
        (SubmissionResponse::Rejected { reason }, _) => Err(Failure::Final(reason)),
        (
            SubmissionResponse::Upload {
                submission_id,
                upload,
            },
            Some(encrypted),
        ) => {
            if !upload_file(state, link, sample, &encrypted, &upload, now).await? {
                return Ok(QueueState::New);
            }
            let _: UploadedResponse = call(
                http.post(format!(
                    "{}/api/v1/deep-scan/submissions/{submission_id}/uploaded",
                    link.api_url
                ))
                .json(&DeviceUploaded {
                    device_id: link.device_id,
                }),
            )
            .await
            .map_err(|failure| match failure {
                // The address expires, so the agent must start again with a new submission.
                Failure::Offline(reason) => Failure::Retry(reason),
                other => other,
            })?;
            Ok(QueueState::Done)
        }
        (SubmissionResponse::Upload { .. }, None) => Err(Failure::Retry(
            "the server requested a file that the policy does not permit".to_owned(),
        )),
    }
}

/// Records the event and sends the file. Returns `false` if the policy changed.
async fn upload_file(
    state: &ServiceState,
    before: &Link,
    sample: &mut QueuedSample,
    encrypted: &EncryptedSample,
    request: &PresignedRequest,
    now: DateTime<Utc>,
) -> Result<bool, Failure> {
    let retry = |error: &dyn std::fmt::Display| Failure::Retry(error.to_string());
    let Some(protection) = &state.protection else {
        return Ok(false);
    };
    // The encryption and the submission can take minutes. Use the policy of this moment.
    let permitted = link(state).await.is_some_and(|link| {
        link.api_url == before.api_url
            && link.device_id == before.device_id
            && permit(Some(&link.policy), sample) == Permit::File
    });
    if !permitted {
        return Ok(false);
    }
    if !sample.event_recorded {
        protection
            .store()
            .insert_event(&upload_event(sample))
            .map_err(|error| retry(&error))?;
        sample.event_recorded = true;
    }
    // The queue does not have the content of a script, so it cannot continue the upload.
    if sample.source != SubmissionSource::Script {
        sample.state = QueueState::Uploading;
        protection
            .store()
            .update_deep_scan(sample)
            .map_err(|error| retry(&error))?;
    }
    upload::put(encrypted, request, state.management_ca.as_ref())
        .await
        .map_err(|error| retry(&error))?;
    sample.uploaded_at = Some(now);
    Ok(true)
}

fn upload_event(sample: &QueuedSample) -> zorva_core::ProtectionEvent {
    use zorva_core::protection::{AlertSeverity, EventKind, event_techniques};
    let reason = match sample.source {
        SubmissionSource::UnknownExecutable => "no list and no package knows this program",
        SubmissionSource::Script => "a user started it with `zorva-cli run-script`",
        _ if sample.requested => "an administrator requested the quarantined file",
        _ => "the policy sends quarantined files",
    };
    zorva_core::ProtectionEvent {
        network_src_ip: None,
        file_sha256: Some(sample.sha256.clone()),
        execution_outcome: None,
        id: uuid::Uuid::new_v4(),
        kind: EventKind::SampleUploaded,
        mitre_techniques: event_techniques(EventKind::SampleUploaded),
        severity: AlertSeverity::Low,
        summary: format!("Sent `{}` for analysis: {reason}", sample.path),
        target: sample.path.clone(),
        rule_name: None,
        occurred_at: jiff::Timestamp::now(),
        process: None,
    }
}

/// Gets the public keys of the analysis services.
async fn recipients(http: &Client, link: &Link) -> Result<Vec<Recipient>, Failure> {
    #[derive(Deserialize)]
    struct Service {
        age_recipient: String,
    }
    let services: Vec<Service> = call(
        http.get(format!("{}/api/v1/deep-scan/recipients", link.api_url))
            .query(&[("device_id", link.device_id.to_string())]),
    )
    .await?;
    let recipients: Vec<_> = services
        .iter()
        .filter_map(|service| service.age_recipient.parse().ok())
        .collect();
    if recipients.is_empty() {
        return Err(Failure::Offline(
            "no analysis service is available".to_owned(),
        ));
    }
    Ok(recipients)
}

/// Plaintext of a sample.
enum Source {
    File(PathBuf),
    Memory(Vec<u8>),
}

/// Encrypts the script, or the file from the quarantine or from the private copy.
async fn encrypt(
    state: &ServiceState,
    sample: &QueuedSample,
    script: Option<&Script>,
    recipients: Vec<Recipient>,
) -> Result<EncryptedSample, Failure> {
    let Some(protection) = state.protection.clone() else {
        return Err(Failure::Final("endpoint protection is off".to_owned()));
    };
    let source = match (script, &sample.copy_path) {
        (Some(script), _) => Source::Memory(script.content.clone()),
        (None, Some(copy)) => Source::File(copy.clone()),
        (None, None) => protection
            .store()
            .list_quarantine()
            .map_err(|error| Failure::Retry(error.to_string()))?
            .into_iter()
            .find(|entry| entry.sha256 == sample.sha256)
            .map(|entry| Source::File(PathBuf::from(entry.quarantine_path)))
            .ok_or_else(|| Failure::Final("the file is not in quarantine".to_owned()))?,
    };
    let sha256 = sample.sha256.clone();
    tokio::task::spawn_blocking(move || {
        let dir = protection.sample_folder().prepare()?;
        match source {
            Source::File(path) => upload::encrypt(File::open(path)?, &sha256, &recipients, dir),
            Source::Memory(content) => {
                upload::encrypt(content.as_slice(), &sha256, &recipients, dir)
            }
        }
    })
    .await
    .map_err(|error| Failure::Retry(error.to_string()))?
    .map_err(|error| match error {
        UploadError::HashMismatch => Failure::Final(error.to_string()),
        other => Failure::Retry(other.to_string()),
    })
}

/// Sends a request to the server and reads the JSON response.
async fn call<T: DeserializeOwned>(request: RequestBuilder) -> Result<T, Failure> {
    call_optional(request)
        .await?
        .ok_or_else(|| Failure::Retry("the server answered 404 Not Found".to_owned()))
}

/// Sends a request to the server. Returns `None` when the server does not have the object.
async fn call_optional<T: DeserializeOwned>(request: RequestBuilder) -> Result<Option<T>, Failure> {
    let response = request
        .send()
        .await
        .map_err(|error| Failure::Offline(error.to_string()))?;
    let status = response.status();
    if status.is_server_error() || matches!(status.as_u16(), 408 | 429) {
        return Err(Failure::Offline(format!("the server answered {status}")));
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(Failure::Retry(format!("the server answered {status}")));
    }
    response
        .json()
        .await
        .map(Some)
        .map_err(|error| Failure::Retry(error.to_string()))
}

#[cfg(all(test, target_os = "linux"))]
mod script_tests;
#[cfg(all(test, target_os = "linux"))]
mod tests;
