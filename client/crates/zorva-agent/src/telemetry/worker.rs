//! Supervision for explicitly started collection and delivery.

use super::{
    capture::{self, CollectorExit},
    driver,
    journal_stream::StreamExit,
    metrics::HostSource,
    spool::Spool,
};
use crate::ServiceState;
use std::{
    io,
    sync::{Arc, atomic::Ordering},
};
use tokio::sync::{oneshot, watch};

/// Run collection and delivery together without spawning detached tasks.
/// A policy change or failure stops the other half before this returns. The
/// caller must await this future before purging the spool. A request received
/// by the server before cancellation cannot be recalled.
///
/// # Errors
/// Returns an error when either collection or delivery fails.
pub async fn run<S: HostSource, F: FnOnce() -> S>(
    state: &ServiceState,
    spool: &Spool,
    cancel: oneshot::Receiver<()>,
    syncs: watch::Receiver<u64>,
    source: F,
) -> io::Result<CollectorExit> {
    run_observed(state, spool, cancel, syncs, source, Arc::default()).await
}

struct Running(Arc<super::status::Observations>);
enum Stopped {
    Cancelled,
    Metrics(io::Result<CollectorExit>),
    Logs(io::Result<StreamExit>),
    Delivery(io::Result<()>),
}
impl Drop for Running {
    fn drop(&mut self) {
        self.0.metrics_running.store(false, Ordering::Release);
        self.0.logs_running.store(false, Ordering::Release);
        *self
            .0
            .journal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

async fn prepare_journal(
    spool: &Spool,
    scope: &super::spool::SpoolScope,
    cursor_dir: &std::path::Path,
    logs: Option<&zorva_core::LogsPolicy>,
    observations: &super::status::Observations,
) -> io::Result<()> {
    use super::{journal::JournalCursor, spool::Signal};
    let cursor = JournalCursor::new(cursor_dir, scope.clone())?;
    let mut discarded_logs = false;
    if let Some(policy) = logs {
        if cursor.policy_matches(policy)? == Some(false) {
            discarded_logs = spool.contains_signal(Signal::Logs)?;
            spool.discard_signal(Signal::Logs)?;
            cursor.clear()?;
        }
        cursor.prepare_policy(spool, policy)?;
    } else {
        discarded_logs = spool.contains_signal(Signal::Logs)?;
        spool.discard_signal(Signal::Logs)?;
        cursor.clear()?;
    }
    if discarded_logs {
        *observations.driver.lock().await = super::driver::DeliveryDriver::default();
    }
    Ok(())
}

/// Run the enabled collectors and exporter under one cancellation boundary.
/// Preflight completes before any collector or exporter starts.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one cancellation boundary supervises collectors, preflight, and delivery"
)]
pub(super) async fn run_combined_observed<S: HostSource, F: FnOnce() -> S>(
    state: &ServiceState,
    spool: &Spool,
    scope: &super::spool::SpoolScope,
    cursor_dir: &std::path::Path,
    journal_program: &std::path::Path,
    metrics_policy: Option<&zorva_core::MetricsPolicy>,
    logs: Option<&zorva_core::LogsPolicy>,
    mut cancel: oneshot::Receiver<()>,
    syncs: watch::Receiver<u64>,
    source: F,
    observations: Arc<super::status::Observations>,
) -> io::Result<()> {
    use super::journal_stream;
    let _running = Running(Arc::clone(&observations));
    if !matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
        return Ok(());
    }
    let guard = state.inner.read().await;
    let current_metrics = capture::current_metrics(state, &guard);
    let current_logs = journal_stream::current_logs(state, &guard);
    if current_metrics
        .as_ref()
        .map(|(actual_scope, policy)| (actual_scope, policy))
        != metrics_policy.map(|policy| (scope, policy))
        || current_logs
            .as_ref()
            .map(|(actual_scope, policy)| (actual_scope, policy))
            != logs.map(|policy| (scope, policy))
    {
        return Ok(());
    }
    prepare_journal(spool, scope, cursor_dir, logs, &observations).await?;
    if !matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
        return Ok(());
    }
    drop(guard);
    let (metrics_tx, metrics_rx) = oneshot::channel();
    let (logs_tx, logs_rx) = oneshot::channel();
    let (delivery_tx, delivery_rx) = oneshot::channel();
    let metrics = async {
        if metrics_policy.is_some() {
            capture::run_metrics(state, spool, metrics_rx, || {
                let source = source();
                observations.metrics_running.store(true, Ordering::Release);
                source
            })
            .await
        } else {
            std::future::pending().await
        }
    };
    let journal = async {
        if logs.is_some() {
            #[cfg(target_os = "linux")]
            {
                journal_stream::run_journal_observed(
                    state,
                    spool,
                    cursor_dir,
                    logs_rx,
                    &observations,
                    journal_program,
                )
                .await
            }
            #[cfg(target_os = "windows")]
            {
                let _ = journal_program;
                super::windows_eventlog::run_eventlog_observed(
                    state,
                    spool,
                    cursor_dir,
                    logs_rx,
                    &observations,
                )
                .await
            }
        } else {
            std::future::pending().await
        }
    };
    let delivery =
        driver::run_delivery_for_policy(spool, state, delivery_rx, syncs, &observations, logs);
    tokio::pin!(metrics, journal, delivery);
    let stopped = tokio::select! {
        biased;
        _ = &mut cancel => Stopped::Cancelled,
        result = &mut metrics => Stopped::Metrics(result),
        result = &mut journal => Stopped::Logs(result),
        result = &mut delivery => Stopped::Delivery(result),
    };
    let _ = metrics_tx.send(());
    let _ = logs_tx.send(());
    let _ = delivery_tx.send(());
    match stopped {
        Stopped::Cancelled => {
            if metrics_policy.is_some() {
                metrics.await?;
            }
            if logs.is_some() {
                journal.await?;
            }
            delivery.await?;
            Ok(())
        }
        Stopped::Metrics(result) => {
            if logs.is_some() {
                journal.await?;
            }
            delivery.await?;
            result.map(|_| ())
        }
        Stopped::Logs(result) => {
            if metrics_policy.is_some() {
                metrics.await?;
            }
            delivery.await?;
            result.map(|_| ())
        }
        Stopped::Delivery(result) => {
            if metrics_policy.is_some() {
                metrics.await?;
            }
            if logs.is_some() {
                journal.await?;
            }
            result?;
            Err(io::Error::other("telemetry delivery stopped unexpectedly"))
        }
    }
}

pub(super) async fn run_observed<S: HostSource, F: FnOnce() -> S>(
    state: &ServiceState,
    spool: &Spool,
    mut cancel: oneshot::Receiver<()>,
    syncs: watch::Receiver<u64>,
    source: F,
    observations: Arc<super::status::Observations>,
) -> io::Result<CollectorExit> {
    let _running = Running(Arc::clone(&observations));
    let (collector_tx, collector_rx) = oneshot::channel();
    let (delivery_tx, delivery_rx) = oneshot::channel();
    let collector = capture::run_metrics(state, spool, collector_rx, || {
        let source = source();
        observations.metrics_running.store(true, Ordering::Release);
        source
    });
    let delivery = driver::run_delivery_observed(spool, state, delivery_rx, syncs, &observations);
    tokio::pin!(collector, delivery);
    tokio::select! {
        biased;
        _ = &mut cancel => {
            let _ = collector_tx.send(());
            let _ = delivery_tx.send(());
            collector.await?;
            delivery.await?;
            Ok(CollectorExit::Cancelled)
        }
        result = &mut collector => {
            let _ = delivery_tx.send(());
            delivery.await?;
            result
        }
        result = &mut delivery => {
            let _ = collector_tx.send(());
            collector.await?;
            result?;
            Err(io::Error::other("telemetry delivery stopped unexpectedly"))
        }
    }
}

#[cfg(test)]
mod combined_tests {
    use super::super::{
        fs_private,
        journal::JournalCursor,
        spool::{Signal, SpoolScope},
    };
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    fn setup() -> (tempfile::TempDir, Spool, SpoolScope) {
        let dir = tempfile::tempdir().unwrap();
        fs_private::make_test_dir_private(dir.path());
        let scope = SpoolScope::new(
            zorva_core::DeviceId::from_uuid(uuid::Uuid::from_u128(1)),
            "https://manager.example",
            "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----",
            &STANDARD.encode([7_u8; 32]),
        )
        .unwrap();
        let spool = Spool::open(&dir.path().join("spool"), 100, &scope).unwrap();
        (dir, spool, scope)
    }
    #[tokio::test]
    async fn changed_log_policy_discards_only_old_logs_before_delivery() {
        let (dir, spool, scope) = setup();
        let cursor = JournalCursor::new(dir.path(), scope.clone()).unwrap();
        let old = zorva_core::LogsPolicy::default();
        cursor.prepare_policy(&spool, &old).unwrap();
        cursor
            .queue_batch(&spool, 2, b"old-logs", "old-cursor")
            .unwrap();
        spool.push(Signal::Metrics, 1, b"metric").unwrap();
        let new = zorva_core::LogsPolicy {
            include_user_sessions: true,
            ..old
        };
        let observations = super::super::status::Observations::default();
        prepare_journal(&spool, &scope, dir.path(), Some(&new), &observations)
            .await
            .unwrap();
        assert_eq!(spool.dropped_records(), 2);
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"metric");
        assert_eq!(cursor.policy_matches(&new).unwrap(), Some(true));
        assert!(cursor.load().unwrap().is_none());
        cursor
            .queue_batch(&spool, 1, b"new-log", "new-cursor")
            .unwrap();
        prepare_journal(&spool, &scope, dir.path(), None, &observations)
            .await
            .unwrap();
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"metric");
        assert_eq!(spool.dropped_records(), 3);
        assert!(cursor.load().unwrap().is_none());
        assert_eq!(cursor.policy_matches(&new).unwrap(), None);
    }
    #[tokio::test]
    async fn unknown_log_policy_blocks_delivery_without_deleting_data() {
        let (dir, spool, scope) = setup();
        spool.push(Signal::Logs, 1, b"unidentified").unwrap();
        let observations = super::super::status::Observations::default();
        assert!(
            prepare_journal(
                &spool,
                &scope,
                dir.path(),
                Some(&zorva_core::LogsPolicy::default()),
                &observations
            )
            .await
            .is_err()
        );
        assert_eq!(
            spool.oldest().unwrap().unwrap().body.as_ref(),
            b"unidentified"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn logs_only_worker_collects_synthetic_input_and_stops() {
        use std::{fs, os::unix::fs::PermissionsExt as _};
        let (dir, state, spool, cursor, policy) =
            super::super::journal_stream::tests::fixture().await;
        let scope = {
            let guard = state.inner.read().await;
            super::super::journal_stream::current_logs(&state, &guard)
                .unwrap()
                .0
        };
        let program = dir.path().join("fake-journalctl");
        fs::write(&program, b"#!/bin/sh\nsleep 0.2\nprintf '%s\\n' '{\"PRIORITY\":\"3\",\"_UID\":\"0\",\"MESSAGE\":\"fixture\",\"__CURSOR\":\"test-cursor\"}'\n").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let (cancel, receiver) = oneshot::channel();
        let (_sync, syncs) = watch::channel(0);
        let observations = Arc::new(super::super::status::Observations::default());
        let worker = run_combined_observed(
            &state,
            &spool,
            &scope,
            dir.path(),
            &program,
            None,
            Some(&policy),
            receiver,
            syncs,
            || -> super::super::metrics::SysinfoSource { panic!("metrics must not start") },
            Arc::clone(&observations),
        );
        tokio::pin!(worker);
        tokio::select! {
            result = &mut worker => panic!("worker stopped early: {result:?}"),
            () = async {
                tokio::time::timeout(std::time::Duration::from_secs(3), async {
                    loop {
                        if cursor.load().unwrap().as_deref() == Some("test-cursor") { break; }
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                }).await.unwrap();
            } => {}
        }
        assert_eq!(spool.oldest().unwrap().unwrap().records, 1);
        cancel.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), &mut worker)
            .await
            .unwrap()
            .unwrap();
        assert!(!observations.logs_running.load(Ordering::Acquire));
    }
}
