//! Policy-driven telemetry controller.

use super::{
    capture, journal::JournalCursor, journal_stream, lifecycle::Lifecycle, metrics::SysinfoSource,
    spool::SpoolScope, worker,
};
use crate::ServiceState;
use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{Mutex, watch};
use zorva_core::{EnrollmentState, LogsPolicy, MetricsPolicy};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Target {
    scope: SpoolScope,
    metrics: Option<MetricsPolicy>,
    logs: Option<LogsPolicy>,
}

pub(super) fn current_target(state: &ServiceState, guard: &crate::InnerState) -> Option<Target> {
    let metrics = capture::current_metrics(state, guard);
    let logs = journal_stream::current_logs(state, guard);
    let scope = metrics
        .as_ref()
        .map(|item| &item.0)
        .or_else(|| logs.as_ref().map(|item| &item.0))?
        .clone();
    if metrics.as_ref().is_some_and(|item| item.0 != scope)
        || logs.as_ref().is_some_and(|item| item.0 != scope)
    {
        return None;
    }
    Some(Target {
        scope,
        metrics: metrics.map(|item| item.1),
        logs: logs.map(|item| item.1),
    })
}

pub(super) fn policy_requires_purge(guard: &crate::InnerState) -> bool {
    matches!(
        guard.device.enrollment,
        EnrollmentState::Standalone | EnrollmentState::Revoked
    ) || !guard.device.spec.telemetry.as_ref().is_some_and(|policy| {
        policy.validate().is_ok() && (policy.metrics.is_some() || policy.logs.is_some())
    })
}

/// Serializes policy transitions for one telemetry queue.
pub struct TelemetryRuntime {
    lifecycle: Lifecycle,
    cursor_dir: PathBuf,
    target: Mutex<Option<Target>>,
    syncs: watch::Sender<u64>,
    shutting_down: AtomicBool,
    observations: Arc<super::status::Observations>,
}

impl std::fmt::Debug for TelemetryRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TelemetryRuntime")
            .finish_non_exhaustive()
    }
}

impl TelemetryRuntime {
    /// Maximum compressed queue size in bytes.
    #[must_use]
    pub const fn spool_limit_bytes(&self) -> u64 {
        self.lifecycle.max_bytes()
    }
    /// Construct an inactive controller.
    #[must_use]
    pub fn new(path: &Path, max_bytes: u64) -> Self {
        Self::new_with_cursor_dir(path, path, max_bytes)
    }

    /// Construct an inactive controller with a separate private cursor directory.
    #[must_use]
    pub fn new_with_cursor_dir(path: &Path, cursor_dir: &Path, max_bytes: u64) -> Self {
        let (syncs, _) = watch::channel(0);
        Self {
            lifecycle: Lifecycle::new(path, max_bytes),
            cursor_dir: cursor_dir.to_owned(),
            target: Mutex::new(None),
            syncs,
            shutting_down: AtomicBool::new(false),
            observations: Arc::default(),
        }
    }

    /// Reconcile with the current verified policy after it changes. `synced`
    /// must be true only after a successful verified management sync.
    ///
    /// # Errors
    /// Returns an error if stopping, opening, or deleting the spool fails.
    pub async fn refresh(&self, state: &ServiceState, synced: bool) -> io::Result<()> {
        let mut current = self.target.lock().await;
        let result = self.refresh_locked(state, synced, &mut current).await;
        *self
            .observations
            .runtime_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = result
            .as_ref()
            .err()
            .map(|_| "telemetry setup or cleanup failed; see agent log".to_owned());
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "serialized transitions stop, clean, recheck, and start the worker"
    )]
    async fn refresh_locked(
        &self,
        state: &ServiceState,
        synced: bool,
        current: &mut Option<Target>,
    ) -> io::Result<()> {
        if self.shutting_down.load(Ordering::Acquire) {
            let disabled = {
                let guard = state.inner.read().await;
                policy_requires_purge(&guard)
            };
            if disabled {
                self.lifecycle.disable().await?;
                JournalCursor::clear_directory(&self.cursor_dir)?;
                self.reset_delivery().await;
                *current = None;
            }
            return Ok(());
        }
        let (desired, policy_off) = {
            let guard = state.inner.read().await;
            (current_target(state, &guard), policy_requires_purge(&guard))
        };
        if desired == *current && desired.is_some() && self.lifecycle.is_running().await {
            if synced {
                self.syncs
                    .send_modify(|value| *value = value.wrapping_add(1));
            }
            return Ok(());
        }
        let purge = policy_off
            || current
                .as_ref()
                .zip(desired.as_ref())
                .is_some_and(|(old, new)| old.scope != new.scope);
        if purge {
            self.lifecycle.disable().await?;
            JournalCursor::clear_directory(&self.cursor_dir)?;
            self.reset_delivery().await;
        } else {
            self.lifecycle.stop().await?;
        }
        *current = None;
        // Recheck after the worker has stopped. Keep the read lock until start
        // installs its task, so a policy writer cannot slip between them.
        let guard = state.inner.read().await;
        let Some(target) = current_target(state, &guard) else {
            let purge = policy_requires_purge(&guard);
            drop(guard);
            if purge {
                self.lifecycle.disable().await?;
                JournalCursor::clear_directory(&self.cursor_dir)?;
                self.reset_delivery().await;
            }
            return Ok(());
        };
        if desired
            .as_ref()
            .is_some_and(|old| old.scope != target.scope)
        {
            drop(guard);
            self.lifecycle.disable().await?;
            JournalCursor::clear_directory(&self.cursor_dir)?;
            self.reset_delivery().await;
            return Err(io::Error::other("telemetry scope changed during restart"));
        }
        if synced {
            self.observations.driver.lock().await.on_successful_sync();
        }
        let worker_state = state.clone();
        let syncs = self.syncs.subscribe();
        let observations = Arc::clone(&self.observations);
        let cursor_dir = self.cursor_dir.clone();
        let worker_target = target.clone();
        self.lifecycle
            .start(
                self.lifecycle.epoch().await,
                &target.scope,
                move |spool, cancel| async move {
                    if let Err(error) = worker::run_combined_observed(
                        &worker_state,
                        &spool,
                        &worker_target.scope,
                        &cursor_dir,
                        Path::new("/usr/bin/journalctl"),
                        worker_target.metrics.as_ref(),
                        worker_target.logs.as_ref(),
                        cancel,
                        syncs,
                        SysinfoSource::default,
                        Arc::clone(&observations),
                    )
                    .await
                    {
                        tracing::warn!(%error, "telemetry worker stopped");
                        observations
                            .delivery
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .last_error =
                            Some("telemetry worker stopped; see agent log".to_owned());
                    }
                },
            )
            .await?;
        *current = Some(target);
        Ok(())
    }

    async fn reset_delivery(&self) {
        *self.observations.driver.lock().await = super::driver::DeliveryDriver::default();
        *self
            .observations
            .delivery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            super::status::Delivery::default();
    }

    /// Report current collector, delivery, and queue observations.
    pub async fn status(&self) -> zorva_core::TelemetryStatus {
        let current = self.target.lock().await;
        let (spool_bytes, dropped_records) =
            self.lifecycle.queue_counters().await.unwrap_or_default();
        let delivery = self
            .observations
            .delivery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let runtime_error = self
            .observations
            .runtime_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        zorva_core::TelemetryStatus {
            metrics_on: current.is_some()
                && self.observations.metrics_running.load(Ordering::Acquire),
            logs_on: current.is_some() && self.observations.logs_running.load(Ordering::Acquire),
            last_upload_at: delivery.last_upload_at,
            spool_bytes,
            dropped_records,
            last_error: runtime_error
                .clone()
                .or_else(|| {
                    self.observations
                        .journal_error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone()
                })
                .or_else(|| delivery.last_error.clone()),
        }
    }

    /// Stop the worker and keep the queue for the next agent start.
    ///
    /// # Errors
    /// Returns an error if the worker cannot be stopped.
    pub async fn stop(&self) -> io::Result<()> {
        let mut current = self.target.lock().await;
        self.lifecycle.stop().await?;
        *current = None;
        Ok(())
    }

    /// Permanently stop this controller and preserve its queue for the next process.
    ///
    /// # Errors
    /// Returns an error if the worker cannot be stopped.
    pub async fn shutdown(&self) -> io::Result<()> {
        self.shutting_down.store(true, Ordering::Release);
        self.stop().await
    }
}
