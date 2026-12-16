//! Explicit worker lifecycle. This controller is not connected to the agent runtime.

use super::spool::{Spool, SpoolScope};
use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Mutex, oneshot},
    task::JoinHandle,
};

struct ActiveWorker {
    cancel: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    spool: Arc<Spool>,
}
#[derive(Default)]
struct State {
    epoch: u64,
    cleanup_pending: bool,
    purge_pending: bool,
    active: Option<ActiveWorker>,
}

/// Serializes worker starts, cancellation, and spool deletion.
/// Dropping this value is not a substitute for awaiting [`Self::stop`] or
/// [`Self::disable`].
pub struct Lifecycle {
    directory: PathBuf,
    max_bytes: u64,
    grace: Duration,
    state: Mutex<State>,
}
impl Lifecycle {
    /// Create an inactive controller. It does not open a spool or start a worker.
    #[must_use]
    pub fn new(directory: &Path, max_bytes: u64) -> Self {
        Self {
            directory: directory.to_owned(),
            max_bytes,
            grace: Duration::from_secs(2),
            state: Mutex::new(State::default()),
        }
    }
    /// Maximum compressed queue size in bytes.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }
    /// Return a start token. The caller must obtain it only while its signed policy is current.
    pub async fn epoch(&self) -> u64 {
        self.state.lock().await.epoch
    }

    /// Whether the worker is still running.
    pub async fn is_running(&self) -> bool {
        self.state
            .lock()
            .await
            .active
            .as_ref()
            .is_some_and(|worker| !worker.task.is_finished())
    }

    /// Read queue counters while the controller owns an open spool.
    pub async fn queue_counters(&self) -> Option<(u64, u64)> {
        self.state
            .lock()
            .await
            .active
            .as_ref()
            .map(|worker| (worker.spool.bytes(), worker.spool.dropped_records()))
    }

    /// Start exactly one worker if the token is still current and cleanup is complete.
    /// The worker must not detach tasks or leak the spool handle.
    ///
    /// # Errors
    /// Returns an error for a stale token, an active worker, pending cleanup, or spool failure.
    pub async fn start<F, Fut>(&self, epoch: u64, scope: &SpoolScope, worker: F) -> io::Result<()>
    where
        F: FnOnce(Arc<Spool>, oneshot::Receiver<()>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let mut state = self.state.lock().await;
        if state.epoch != epoch || state.cleanup_pending || state.active.is_some() {
            return Err(io::Error::other(
                "telemetry start is stale or cleanup is pending",
            ));
        }
        let spool = Arc::new(Spool::open(&self.directory, self.max_bytes, scope)?);
        let (cancel, receiver) = oneshot::channel();
        let task = tokio::spawn(worker(Arc::clone(&spool), receiver));
        state.active = Some(ActiveWorker {
            cancel: Some(cancel),
            task,
            spool,
        });
        Ok(())
    }

    /// Cancel and join the worker, release its spool, then purge queue data.
    /// If this future is cancelled, cleanup remains pending and starts are rejected.
    /// A request already received by a remote server cannot be recalled.
    ///
    /// # Errors
    /// Returns an error when a worker leaks its spool, panics, or queue cleanup fails.
    pub async fn disable(&self) -> io::Result<()> {
        self.stop_inner(true).await
    }

    /// Cancel and join the worker while preserving the queue for a restart.
    /// If this future is cancelled, cleanup remains pending and starts are rejected.
    ///
    /// # Errors
    /// Returns an error when a worker leaks its spool or panics.
    pub async fn stop(&self) -> io::Result<()> {
        self.stop_inner(false).await
    }

    async fn stop_inner(&self, purge: bool) -> io::Result<()> {
        let mut state = self.state.lock().await;
        state.epoch = state
            .epoch
            .checked_add(1)
            .ok_or_else(|| io::Error::other("telemetry epoch exhausted"))?;
        state.cleanup_pending = true;
        state.purge_pending |= purge;
        let mut worker_failed = false;
        if let Some(active) = state.active.as_mut() {
            if let Some(cancel) = active.cancel.take() {
                let _ = cancel.send(());
            }
            let result =
                if let Ok(result) = tokio::time::timeout(self.grace, &mut active.task).await {
                    result
                } else {
                    active.task.abort();
                    (&mut active.task).await
                };
            worker_failed = result.is_err_and(|error| !error.is_cancelled());
        }
        if let Some(active) = state.active.take()
            && Arc::try_unwrap(active.spool).is_err()
        {
            return Err(io::Error::other("telemetry worker leaked its spool handle"));
        }
        if state.purge_pending {
            Spool::purge(&self.directory)?;
            state.purge_pending = false;
        }
        state.cleanup_pending = false;
        if worker_failed {
            return Err(io::Error::other("telemetry worker failed"));
        }
        Ok(())
    }
}
impl Drop for Lifecycle {
    fn drop(&mut self) {
        if let Some(mut active) = self.state.get_mut().active.take() {
            if let Some(cancel) = active.cancel.take() {
                let _ = cancel.send(());
            }
            active.task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::spool::{Signal, SpoolScope};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn fixture() -> (tempfile::TempDir, PathBuf, SpoolScope) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("spool");
        let scope = SpoolScope::new(
            zorva_core::DeviceId::from_uuid(uuid::Uuid::from_u128(1)),
            "https://manager.example",
            "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----",
            &STANDARD.encode([7_u8; 32]),
        )
        .unwrap();
        (dir, path, scope)
    }
    #[tokio::test]
    async fn disabled_controller_starts_nothing_and_rejects_stale_start() {
        let (_dir, path, scope) = fixture();
        let controller = Lifecycle::new(&path, 100);
        let old = controller.epoch().await;
        controller.disable().await.unwrap();
        assert!(!path.exists());
        let called = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&called);
        assert!(
            controller
                .start(old, &scope, move |_, _| {
                    flag.store(true, Ordering::SeqCst);
                    async {}
                })
                .await
                .is_err()
        );
        assert!(!called.load(Ordering::SeqCst));
        assert!(!path.exists());
    }
    #[tokio::test]
    async fn disable_waits_for_worker_then_purges_queue() {
        let (_dir, path, scope) = fixture();
        let controller = Lifecycle::new(&path, 100);
        let (started_tx, started_rx) = oneshot::channel();
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stopped);
        controller
            .start(
                controller.epoch().await,
                &scope,
                move |spool, cancel| async move {
                    spool.push(Signal::Metrics, 1, b"private").unwrap();
                    started_tx.send(()).unwrap();
                    let _ = cancel.await;
                    flag.store(true, Ordering::SeqCst);
                },
            )
            .await
            .unwrap();
        started_rx.await.unwrap();
        controller.disable().await.unwrap();
        assert!(stopped.load(Ordering::SeqCst));
        assert!(!path.join("manifest.json").exists());
        assert!(!path.join("00000000000000000001-metrics.pb.gz").exists());
    }
    #[tokio::test]
    async fn stop_joins_worker_and_preserves_queue_for_restart() {
        let (_dir, path, scope) = fixture();
        let controller = Lifecycle::new(&path, 100);
        let (ready_tx, ready_rx) = oneshot::channel();
        controller
            .start(
                controller.epoch().await,
                &scope,
                move |spool, cancel| async move {
                    spool.push(Signal::Metrics, 2, b"queued").unwrap();
                    ready_tx.send(()).unwrap();
                    let _ = cancel.await;
                },
            )
            .await
            .unwrap();
        ready_rx.await.unwrap();
        controller.stop().await.unwrap();
        let (seen_tx, seen_rx) = oneshot::channel();
        controller
            .start(
                controller.epoch().await,
                &scope,
                move |spool, cancel| async move {
                    let entry = spool.oldest().unwrap().unwrap();
                    seen_tx.send((entry.records, entry.body)).unwrap();
                    let _ = cancel.await;
                },
            )
            .await
            .unwrap();
        let (records, body) = seen_rx.await.unwrap();
        assert_eq!(records, 2);
        assert_eq!(body.as_ref(), b"queued");
        controller.disable().await.unwrap();
        assert!(!path.join("manifest.json").exists());
    }
    #[tokio::test]
    async fn unresponsive_worker_is_aborted_and_joined_before_purge() {
        let (_dir, path, scope) = fixture();
        let mut controller = Lifecycle::new(&path, 100);
        controller.grace = Duration::from_millis(40);
        let (started_tx, started_rx) = oneshot::channel();
        controller
            .start(
                controller.epoch().await,
                &scope,
                move |spool, _cancel| async move {
                    spool.push(Signal::Logs, 1, b"private").unwrap();
                    started_tx.send(()).unwrap();
                    std::future::pending::<()>().await;
                },
            )
            .await
            .unwrap();
        started_rx.await.unwrap();
        controller.disable().await.unwrap();
        assert!(!path.join("manifest.json").exists());
        assert!(!path.join("00000000000000000001-logs.pb.gz").exists());
    }
    #[tokio::test]
    async fn leaked_spool_blocks_purge_and_restart_until_released() {
        let (_dir, path, scope) = fixture();
        let controller = Lifecycle::new(&path, 100);
        let (leak_tx, leak_rx) = oneshot::channel();
        controller
            .start(
                controller.epoch().await,
                &scope,
                move |spool, cancel| async move {
                    spool.push(Signal::Logs, 1, b"private").unwrap();
                    leak_tx.send(Arc::clone(&spool)).ok().unwrap();
                    let _ = cancel.await;
                },
            )
            .await
            .unwrap();
        let leaked = leak_rx.await.unwrap();
        assert!(controller.disable().await.is_err());
        assert!(path.join("manifest.json").exists());
        assert!(
            controller
                .start(controller.epoch().await, &scope, |_, _| async {})
                .await
                .is_err()
        );
        drop(leaked);
        controller.disable().await.unwrap();
        assert!(!path.join("manifest.json").exists());
    }
    #[tokio::test]
    async fn cancelled_disable_keeps_cleanup_pending_until_retry() {
        let (_dir, path, scope) = fixture();
        let controller = Arc::new(Lifecycle::new(&path, 100));
        let (started_tx, started_rx) = oneshot::channel();
        let (seen_tx, seen_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        controller
            .start(
                controller.epoch().await,
                &scope,
                move |spool, cancel| async move {
                    spool.push(Signal::Metrics, 1, b"private").unwrap();
                    started_tx.send(()).unwrap();
                    let _ = cancel.await;
                    seen_tx.send(()).unwrap();
                    let _ = release_rx.await;
                },
            )
            .await
            .unwrap();
        started_rx.await.unwrap();
        let clone = Arc::clone(&controller);
        let stopping = tokio::spawn(async move { clone.disable().await });
        seen_rx.await.unwrap();
        stopping.abort();
        let _ = stopping.await;
        assert!(
            controller
                .start(controller.epoch().await, &scope, |_, _| async {})
                .await
                .is_err()
        );
        release_tx.send(()).unwrap();
        // A retry through stop must still honor the earlier deletion request.
        controller.stop().await.unwrap();
        assert!(!path.join("manifest.json").exists());
    }
}
