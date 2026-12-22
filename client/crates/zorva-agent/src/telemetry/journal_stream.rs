//! Explicit, policy-gated journal stream consumption. This starts no process.

use super::{
    journal::{JournalCursor, JournalLine, JournalLines, encode_batch, parse_line},
    spool::{Spool, SpoolScope},
};
use crate::{InnerState, ServiceState};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use prost::Message as _;
use std::{io, time::Duration};
use tokio::{io::AsyncRead, sync::oneshot};
use zorva_core::{EnrollmentState, LogsPolicy, Platform};

const MAX_RECORDS: usize = 5000;
const MAX_BATCH_ESTIMATE: usize = 1024 * 1024 - 16 * 1024;
const BATCH_INTERVAL: Duration = Duration::from_secs(30);

pub(super) fn current_logs(
    state: &ServiceState,
    guard: &InnerState,
) -> Option<(SpoolScope, LogsPolicy)> {
    if guard.device.enrollment != EnrollmentState::Enrolled
        || guard.active_bundle.is_none()
        || guard.last_sync.is_none()
        || !matches!(
            guard.device.platform,
            Platform::Fedora | Platform::Hatos | Platform::Windows
        )
    {
        return None;
    }
    let telemetry = guard.device.spec.telemetry.as_ref()?;
    if telemetry.validate().is_err() {
        return None;
    }
    let policy = telemetry.logs.clone()?;
    let origin = guard.api_url.as_ref()?;
    let certificate = guard.client_cert.as_ref()?;
    let scope = SpoolScope::new(
        guard.device.id,
        origin,
        &certificate.ca_cert_pem,
        &state.identity_key.public_key_b64(),
    )
    .ok()?;
    Some((scope, policy))
}

#[derive(Default)]
struct Pending {
    records: Vec<LogRecord>,
    cursor: Option<String>,
    estimated_bytes: usize,
}

async fn authorized(
    state: &ServiceState,
    spool: &Spool,
    expected: &LogsPolicy,
) -> io::Result<bool> {
    let guard = state.inner.read().await;
    let Some((scope, policy)) = current_logs(state, &guard) else {
        return Ok(false);
    };
    Ok(&policy == expected && spool.belongs_to(&scope)?)
}

async fn flush(
    state: &ServiceState,
    spool: &Spool,
    cursor_file: &JournalCursor,
    expected: &LogsPolicy,
    pending: &mut Pending,
) -> io::Result<bool> {
    if pending.records.is_empty() {
        return authorized(state, spool, expected).await;
    }
    let guard = state.inner.read().await;
    let Some((scope, policy)) = current_logs(state, &guard) else {
        return Ok(false);
    };
    if &policy != expected || !spool.belongs_to(&scope)? {
        return Ok(false);
    }
    let os_type = if guard.device.platform == Platform::Windows {
        "windows"
    } else {
        "linux"
    };
    let resource = super::metrics::agent_resource(
        &guard.device.hostname,
        os_type,
        &guard.device.status.os_version,
        env!("CARGO_PKG_VERSION"),
    );
    let count = u64::try_from(pending.records.len()).map_err(io::Error::other)?;
    let body = encode_batch(resource, std::mem::take(&mut pending.records))?;
    let cursor = pending
        .cursor
        .take()
        .ok_or_else(|| io::Error::other("journal batch has no cursor"))?;
    cursor_file.queue_batch(spool, count, &body, &cursor)?;
    pending.estimated_bytes = 0;
    Ok(true)
}

/// Reason a journal stream stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamExit {
    /// The input stream ended after its complete records were flushed.
    Ended,
    /// Cancellation was requested; uncommitted records were discarded.
    Cancelled,
    /// Enrollment, scope, or signed policy no longer authorizes collection.
    PolicyChanged,
}

/// Consume one journal output stream with bounded batching and policy checks.
/// A caller must stop and join this future before purging its spool or cursor.
///
/// # Errors
/// Returns an error if stream reading, encoding, spool persistence, or cursor
/// persistence fails. The caller can retry from the last committed cursor.
pub async fn consume_stream<R: AsyncRead + Unpin>(
    state: &ServiceState,
    spool: &Spool,
    cursor_file: &JournalCursor,
    expected: &LogsPolicy,
    input: R,
    mut cancel: oneshot::Receiver<()>,
) -> io::Result<StreamExit> {
    if !matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
        return Ok(StreamExit::Cancelled);
    }
    if !authorized(state, spool, expected).await? {
        return Ok(StreamExit::PolicyChanged);
    }
    let mut lines = JournalLines::new(input);
    let mut pending = Pending::default();
    let mut ticker =
        tokio::time::interval_at(tokio::time::Instant::now() + BATCH_INTERVAL, BATCH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = &mut cancel => return Ok(StreamExit::Cancelled),
            _ = ticker.tick() => {
                if !flush(state, spool, cursor_file, expected, &mut pending).await? { return Ok(StreamExit::PolicyChanged); }
            }
            line = lines.next_line() => match line? {
                JournalLine::End => {
                    return Ok(if flush(state, spool, cursor_file, expected, &mut pending).await? { StreamExit::Ended } else { StreamExit::PolicyChanged });
                }
                JournalLine::Oversized => {
                    if !authorized(state, spool, expected).await? { return Ok(StreamExit::PolicyChanged); }
                    spool.record_dropped(1)?;
                }
                JournalLine::Complete(line) => {
                    if !authorized(state, spool, expected).await? { return Ok(StreamExit::PolicyChanged); }
                    if let Some((cursor, record)) = parse_line(&line, expected) {
                        let size = record.encoded_len().saturating_add(16);
                        if !pending.records.is_empty() && (pending.records.len() >= MAX_RECORDS || pending.estimated_bytes.saturating_add(size) > MAX_BATCH_ESTIMATE)
                            && !flush(state, spool, cursor_file, expected, &mut pending).await? {
                            return Ok(StreamExit::PolicyChanged);
                        }
                        pending.estimated_bytes = pending.estimated_bytes.saturating_add(size);
                        pending.records.push(record);
                        pending.cursor = Some(cursor);
                        if (pending.records.len() >= MAX_RECORDS || pending.estimated_bytes >= MAX_BATCH_ESTIMATE)
                            && !flush(state, spool, cursor_file, expected, &mut pending).await? {
                            return Ok(StreamExit::PolicyChanged);
                        }
                    }
                }
            }
        }
    }
}

/// Run `journalctl` while the signed policy authorizes log collection.
/// The child is killed and reaped on cancellation, policy change, or error.
/// A stopped child is restarted with bounded exponential backoff.
/// The caller must prepare the policy marker before starting this worker.
///
/// # Errors
/// Returns an error if the spool, cursor, or stream cannot be persisted or read.
pub async fn run_journal(
    state: &ServiceState,
    spool: &Spool,
    cursor_dir: &std::path::Path,
    cancel: oneshot::Receiver<()>,
) -> io::Result<StreamExit> {
    run_with(state, spool, cursor_dir, cancel, |policy, cursor| {
        let mut command = tokio::process::Command::new("/usr/bin/journalctl");
        command.args(super::journal::journalctl_args(policy, cursor));
        command
    })
    .await
}

#[cfg(target_os = "linux")]
pub(super) async fn run_journal_observed(
    state: &ServiceState,
    spool: &Spool,
    cursor_dir: &std::path::Path,
    cancel: oneshot::Receiver<()>,
    observations: &super::status::Observations,
    program: &std::path::Path,
) -> io::Result<StreamExit> {
    run_with_observed(
        state,
        spool,
        cursor_dir,
        cancel,
        Some(observations),
        |policy, cursor| {
            let mut command = tokio::process::Command::new(program);
            command.args(super::journal::journalctl_args(policy, cursor));
            command
        },
    )
    .await
}

async fn run_with<F>(
    state: &ServiceState,
    spool: &Spool,
    cursor_dir: &std::path::Path,
    cancel: oneshot::Receiver<()>,
    command: F,
) -> io::Result<StreamExit>
where
    F: FnMut(&LogsPolicy, Option<&str>) -> tokio::process::Command,
{
    run_with_observed(state, spool, cursor_dir, cancel, None, command).await
}

#[expect(
    clippy::too_many_lines,
    reason = "the supervisor owns policy checks, child lifetime, cancellation, and retry state"
)]
async fn run_with_observed<F>(
    state: &ServiceState,
    spool: &Spool,
    cursor_dir: &std::path::Path,
    mut cancel: oneshot::Receiver<()>,
    observations: Option<&super::status::Observations>,
    mut command: F,
) -> io::Result<StreamExit>
where
    F: FnMut(&LogsPolicy, Option<&str>) -> tokio::process::Command,
{
    use std::process::Stdio;
    if !matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
        return Ok(StreamExit::Cancelled);
    }
    let guard = state.inner.read().await;
    let Some((scope, policy)) = current_logs(state, &guard) else {
        return Ok(StreamExit::PolicyChanged);
    };
    if !spool.belongs_to(&scope)? {
        return Ok(StreamExit::PolicyChanged);
    }
    let cursor_file = JournalCursor::new(cursor_dir, scope)?;
    if cursor_file.policy_matches(&policy)? != Some(true) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal policy marker is not prepared",
        ));
    }
    drop(guard);
    let mut backoff = Duration::from_secs(1);
    loop {
        let guard = state.inner.read().await;
        let Some((scope, current)) = current_logs(state, &guard) else {
            return Ok(StreamExit::PolicyChanged);
        };
        if current != policy || !spool.belongs_to(&scope)? {
            return Ok(StreamExit::PolicyChanged);
        }
        if !matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
            return Ok(StreamExit::Cancelled);
        }
        let cursor = cursor_file.load()?;
        let mut child = match command(&policy, cursor.as_deref())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => Some(child),
            Err(error) => {
                tracing::warn!(%error, "journal collector could not start");
                set_journal_error(
                    observations,
                    Some("system journal collector could not start"),
                );
                None
            }
        };
        drop(guard);
        let started = tokio::time::Instant::now();
        if let Some(process) = child.as_mut() {
            struct Running<'a>(Option<&'a std::sync::atomic::AtomicBool>);
            impl Drop for Running<'_> {
                fn drop(&mut self) {
                    if let Some(flag) = self.0 {
                        flag.store(false, std::sync::atomic::Ordering::Release);
                    }
                }
            }
            let stdout = process
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("journal stdout unavailable"))?;
            let running = observations.map(|value| &value.logs_running);
            if let Some(flag) = running {
                flag.store(true, std::sync::atomic::Ordering::Release);
            }
            let _running = Running(running);
            let (stop, receiver) = oneshot::channel();
            let stream = consume_stream(state, spool, &cursor_file, &policy, stdout, receiver);
            tokio::pin!(stream);
            let healthy = tokio::time::sleep(Duration::from_secs(30));
            tokio::pin!(healthy);
            let mut reported_healthy = false;
            let result = loop {
                tokio::select! {
                    biased;
                    _ = &mut cancel => {
                        let _ = stop.send(());
                        let result = stream.await;
                        let _ = process.kill().await;
                        let _ = process.wait().await;
                        result?;
                        return Ok(StreamExit::Cancelled);
                    }
                    result = &mut stream => break result,
                    () = &mut healthy, if !reported_healthy => {
                        set_journal_error(observations, None);
                        reported_healthy = true;
                    }
                }
            };
            let _ = process.kill().await;
            let _ = process.wait().await;
            match result? {
                StreamExit::Ended => {
                    set_journal_error(
                        observations,
                        Some("system journal collector stopped; retrying"),
                    );
                }
                other => return Ok(other),
            }
        }
        if started.elapsed() >= Duration::from_secs(30) {
            backoff = Duration::from_secs(1);
        }
        tokio::select! {
            biased;
            _ = &mut cancel => return Ok(StreamExit::Cancelled),
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = backoff.saturating_mul(2).min(Duration::from_secs(300));
    }
}

fn set_journal_error(observations: Option<&super::status::Observations>, error: Option<&str>) {
    if let Some(observations) = observations {
        *observations
            .journal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = error.map(str::to_owned);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::fs_private;
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use tokio::io::AsyncWriteExt as _;
    use zorva_core::{
        DeviceCa, POLICY_BUNDLE_SCHEMA_VERSION, PolicyBundlePayload, PolicySigningKey,
        TelemetryPolicy,
    };

    pub(in crate::telemetry) async fn fixture() -> (
        tempfile::TempDir,
        ServiceState,
        Spool,
        JournalCursor,
        LogsPolicy,
    ) {
        let ca = DeviceCa::generate().unwrap();
        let signing = PolicySigningKey::generate("journal-test").unwrap();
        let state = ServiceState::new(&crate::ServiceConfig {
            api_url: Some("https://manager.example".into()),
            platform: Platform::Fedora,
            trusted_policy_keys: vec![signing.public_key()],
            ..Default::default()
        });
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let policy = LogsPolicy::default();
        let scope = {
            let mut guard = state.inner.write().await;
            guard.device.enrollment = EnrollmentState::Enrolled;
            guard.device.spec.telemetry = Some(TelemetryPolicy {
                metrics: None,
                logs: Some(policy.clone()),
            });
            guard.client_cert = Some(
                ca.issue_client_cert(guard.device.id, &public, 3600)
                    .unwrap(),
            );
            let payload = PolicyBundlePayload {
                version: POLICY_BUNDLE_SCHEMA_VERSION,
                device_id: guard.device.id,
                sequence: 1,
                issued_at: chrono::Utc::now(),
                expires_at: None,
                spec: guard.device.spec.clone(),
            };
            guard.active_bundle = Some(signing.sign(&payload).unwrap());
            guard.last_sync = Some(chrono::Utc::now());
            current_logs(&state, &guard).unwrap().0
        };
        let directory = tempfile::tempdir().unwrap();
        fs_private::make_test_dir_private(directory.path());
        let spool = Spool::open(&directory.path().join("spool"), 1024 * 1024, &scope).unwrap();
        let cursor = JournalCursor::new(directory.path(), scope).unwrap();
        (directory, state, spool, cursor, policy)
    }

    #[tokio::test]
    async fn stream_filters_and_commits_complete_records_before_cursor() {
        use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
        use std::io::Read as _;
        let (_directory, state, spool, cursor, policy) = fixture().await;
        let (mut writer, reader) = tokio::io::duplex(4096);
        writer.write_all(b"{\"PRIORITY\":\"3\",\"_UID\":\"0\",\"MESSAGE\":\"allowed\",\"__CURSOR\":\"one\"}\n{\"PRIORITY\":\"3\",\"_UID\":\"1000\",\"MESSAGE\":\"private\",\"__CURSOR\":\"two\"}\n").await.unwrap();
        drop(writer);
        let (_cancel, receiver) = oneshot::channel();
        assert_eq!(
            consume_stream(&state, &spool, &cursor, &policy, reader, receiver)
                .await
                .unwrap(),
            StreamExit::Ended
        );
        assert_eq!(cursor.load().unwrap().as_deref(), Some("one"));
        let batch = spool.oldest().unwrap().unwrap();
        assert_eq!(batch.records, 1);
        let mut bytes = Vec::new();
        flate2::read::GzDecoder::new(batch.body.as_ref())
            .read_to_end(&mut bytes)
            .unwrap();
        let request = ExportLogsServiceRequest::decode(bytes.as_slice()).unwrap();
        assert_eq!(request.resource_logs[0].scope_logs[0].log_records.len(), 1);
    }

    #[tokio::test]
    async fn disabled_or_cancelled_stream_never_reads_or_creates_cursor() {
        let (directory, state, spool, cursor, policy) = fixture().await;
        state.inner.write().await.device.spec.telemetry = None;
        let (_writer, reader) = tokio::io::duplex(64);
        let (_cancel, receiver) = oneshot::channel();
        assert_eq!(
            consume_stream(&state, &spool, &cursor, &policy, reader, receiver)
                .await
                .unwrap(),
            StreamExit::PolicyChanged
        );
        assert!(spool.oldest().unwrap().is_none());
        assert!(cursor.load().unwrap().is_none());
        let (_writer, reader) = tokio::io::duplex(64);
        let (cancel, receiver) = oneshot::channel();
        cancel.send(()).unwrap();
        assert_eq!(
            consume_stream(&state, &spool, &cursor, &policy, reader, receiver)
                .await
                .unwrap(),
            StreamExit::Cancelled
        );
        let (_cancel, receiver) = oneshot::channel();
        assert_eq!(
            run_with(&state, &spool, directory.path(), receiver, |_, _| panic!(
                "disabled collector must not launch a process"
            ))
            .await
            .unwrap(),
            StreamExit::PolicyChanged
        );
    }

    #[tokio::test]
    async fn runtime_accepts_logs_only_and_purges_when_all_signals_are_off() {
        let (_directory, state, _spool, _cursor, _policy) = fixture().await;
        {
            let guard = state.inner.read().await;
            assert!(super::super::runtime::current_target(&state, &guard).is_some());
            assert!(!super::super::runtime::policy_requires_purge(&guard));
        }
        let mut guard = state.inner.write().await;
        guard.device.spec.telemetry = None;
        assert!(super::super::runtime::current_target(&state, &guard).is_none());
        assert!(super::super::runtime::policy_requires_purge(&guard));
    }

    #[tokio::test]
    async fn policy_change_discards_pending_records_without_advancing_cursor() {
        let (_directory, state, spool, cursor, policy) = fixture().await;
        let (mut writer, reader) = tokio::io::duplex(4096);
        writer.write_all(b"{\"PRIORITY\":\"3\",\"_UID\":\"0\",\"MESSAGE\":\"allowed\",\"__CURSOR\":\"one\"}\n").await.unwrap();
        let (_cancel, receiver) = oneshot::channel();
        let stream = consume_stream(&state, &spool, &cursor, &policy, reader, receiver);
        tokio::pin!(stream);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut stream)
                .await
                .is_err()
        );
        state.inner.write().await.device.spec.telemetry = None;
        drop(writer);
        assert_eq!(stream.await.unwrap(), StreamExit::PolicyChanged);
        assert!(spool.oldest().unwrap().is_none());
        assert!(cursor.load().unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_restarts_from_the_committed_cursor_and_cancels() {
        let (directory, state, spool, cursor, policy) = fixture().await;
        cursor.prepare_policy(&spool, &policy).unwrap();
        let (started, mut events) = tokio::sync::mpsc::unbounded_channel();
        let (cancel, receiver) = oneshot::channel();
        let supervisor = run_with(
            &state,
            &spool,
            directory.path(),
            receiver,
            move |_, saved| {
                started.send(saved.map(str::to_owned)).unwrap();
                let mut command = tokio::process::Command::new("/bin/sh");
                command.arg("-c").arg("printf '%s\\n' '{\"PRIORITY\":\"3\",\"_UID\":\"0\",\"MESSAGE\":\"fixture\",\"__CURSOR\":\"one\"}'");
                command
            },
        );
        tokio::pin!(supervisor);
        let first = tokio::select! {
            item = events.recv() => item.unwrap(),
            result = &mut supervisor => panic!("supervisor stopped early: {result:?}"),
        };
        assert_eq!(first, None);
        let second = tokio::select! {
            item = events.recv() => item.unwrap(),
            result = &mut supervisor => panic!("supervisor stopped early: {result:?}"),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("supervisor did not restart"),
        };
        assert_eq!(second.as_deref(), Some("one"));
        assert_eq!(cursor.load().unwrap().as_deref(), Some("one"));
        cancel.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), &mut supervisor)
                .await
                .unwrap()
                .unwrap(),
            StreamExit::Cancelled
        );
    }

    #[tokio::test]
    async fn supervisor_does_not_spawn_without_a_prepared_policy() {
        let (directory, state, spool, _cursor, _policy) = fixture().await;
        let (_cancel, receiver) = oneshot::channel();
        let result = run_with(&state, &spool, directory.path(), receiver, |_, _| {
            panic!("unprepared policy must not launch a process")
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancellation_stops_a_live_child_and_clears_running_status() {
        use std::sync::atomic::Ordering;
        let (directory, state, spool, cursor, policy) = fixture().await;
        cursor.prepare_policy(&spool, &policy).unwrap();
        let observations = super::super::status::Observations::default();
        let running = &observations.logs_running;
        let (cancel, receiver) = oneshot::channel();
        let supervisor = run_with_observed(
            &state,
            &spool,
            directory.path(),
            receiver,
            Some(&observations),
            |_, _| {
                let mut command = tokio::process::Command::new("/bin/sleep");
                command.arg("30");
                command
            },
        );
        tokio::pin!(supervisor);
        tokio::select! {
            result = &mut supervisor => panic!("supervisor stopped early: {result:?}"),
            () = async {
                tokio::time::timeout(Duration::from_secs(3), async {
                    while !running.load(Ordering::Acquire) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.unwrap();
            } => {}
        }
        cancel.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), &mut supervisor)
                .await
                .unwrap()
                .unwrap(),
            StreamExit::Cancelled
        );
        assert!(!running.load(Ordering::Acquire));
        assert!(cursor.load().unwrap().is_none());
    }

    #[tokio::test]
    async fn failed_collector_reports_a_generic_error_and_retries() {
        let (directory, state, spool, cursor, policy) = fixture().await;
        cursor.prepare_policy(&spool, &policy).unwrap();
        let observations = super::super::status::Observations::default();
        let (cancel, receiver) = oneshot::channel();
        let supervisor = run_with_observed(
            &state,
            &spool,
            directory.path(),
            receiver,
            Some(&observations),
            |_, _| tokio::process::Command::new("/nonexistent/zorva-journal-test"),
        );
        tokio::pin!(supervisor);
        tokio::select! {
            result = &mut supervisor => panic!("supervisor stopped early: {result:?}"),
            () = async {
                tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        if observations.journal_error.lock().unwrap().is_some() { break; }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.unwrap();
            } => {}
        }
        assert_eq!(
            observations.journal_error.lock().unwrap().as_deref(),
            Some("system journal collector could not start")
        );
        cancel.send(()).unwrap();
        assert_eq!(supervisor.await.unwrap(), StreamExit::Cancelled);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exited_collector_reports_error_and_restarts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (directory, state, spool, cursor, policy) = fixture().await;
        cursor.prepare_policy(&spool, &policy).unwrap();
        let observations = super::super::status::Observations::default();
        let launches = AtomicUsize::new(0);
        let (cancel, receiver) = oneshot::channel();
        let supervisor = run_with_observed(
            &state,
            &spool,
            directory.path(),
            receiver,
            Some(&observations),
            |_, _| {
                launches.fetch_add(1, Ordering::Relaxed);
                tokio::process::Command::new("/bin/true")
            },
        );
        tokio::pin!(supervisor);
        tokio::select! {
            result = &mut supervisor => panic!("supervisor stopped early: {result:?}"),
            () = async {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while launches.load(Ordering::Relaxed) < 2 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.unwrap();
            } => {}
        }
        assert_eq!(
            observations.journal_error.lock().unwrap().as_deref(),
            Some("system journal collector stopped; retrying")
        );
        cancel.send(()).unwrap();
        assert_eq!(supervisor.await.unwrap(), StreamExit::Cancelled);
    }
}
