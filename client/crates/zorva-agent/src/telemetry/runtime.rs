//! Policy-driven telemetry controller.

use super::{capture, lifecycle::Lifecycle, metrics::SysinfoSource, spool::SpoolScope, worker};
use crate::ServiceState;
use std::{
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{Mutex, watch};
use zorva_core::{EnrollmentState, MetricsPolicy};

type Target = (SpoolScope, MetricsPolicy);

fn policy_requires_purge(guard: &crate::InnerState) -> bool {
    matches!(
        guard.device.enrollment,
        EnrollmentState::Standalone | EnrollmentState::Revoked
    ) || !guard
        .device
        .spec
        .telemetry
        .as_ref()
        .is_some_and(|policy| policy.validate().is_ok() && policy.metrics.is_some())
}

/// Serializes policy transitions for one telemetry queue.
pub struct TelemetryRuntime {
    lifecycle: Lifecycle,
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
        let (syncs, _) = watch::channel(0);
        Self {
            lifecycle: Lifecycle::new(path, max_bytes),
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
                self.reset_delivery().await;
                *current = None;
            }
            return Ok(());
        }
        let (desired, policy_off) = {
            let guard = state.inner.read().await;
            (
                capture::current_metrics(state, &guard),
                policy_requires_purge(&guard),
            )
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
                .is_some_and(|(old, new)| old.0 != new.0);
        if purge {
            self.lifecycle.disable().await?;
            self.reset_delivery().await;
        } else {
            self.lifecycle.stop().await?;
        }
        *current = None;
        // Recheck after the worker has stopped. Keep the read lock until start
        // installs its task, so a policy writer cannot slip between them.
        let guard = state.inner.read().await;
        let Some(target) = capture::current_metrics(state, &guard) else {
            let purge = policy_requires_purge(&guard);
            drop(guard);
            if purge {
                self.lifecycle.disable().await?;
                self.reset_delivery().await;
            }
            return Ok(());
        };
        if desired.as_ref().is_some_and(|old| old.0 != target.0) {
            drop(guard);
            self.lifecycle.disable().await?;
            self.reset_delivery().await;
            return Err(io::Error::other("telemetry scope changed during restart"));
        }
        if synced {
            self.observations.driver.lock().await.on_successful_sync();
        }
        let worker_state = state.clone();
        let syncs = self.syncs.subscribe();
        let observations = Arc::clone(&self.observations);
        self.lifecycle
            .start(
                self.lifecycle.epoch().await,
                &target.0,
                move |spool, cancel| async move {
                    if let Err(error) = worker::run_observed(
                        &worker_state,
                        &spool,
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
            logs_on: false,
            last_upload_at: delivery.last_upload_at,
            spool_bytes,
            dropped_records,
            last_error: runtime_error
                .clone()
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
