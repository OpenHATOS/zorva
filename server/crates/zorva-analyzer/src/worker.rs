//! Queue worker of the analysis service.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use zorva_core::deep_scan::AnalysisServiceStatus;

use crate::client::AnalyzerApi;
use crate::config::AiConfig;
use crate::pipeline::{JobRunner, stopped};
use crate::sandbox::HostState;

/// The server accepts at most this number of exposure lines.
const MAX_EXPOSURES: usize = 16;
/// The server accepts at most this number of bytes in a status text.
const MAX_STATUS_BYTES: usize = 128;

/// Time settings of the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerTimes {
    /// Time between two status reports.
    pub status_interval: Duration,
    /// Time before the next lease request when there was no job.
    pub idle_delay: Duration,
    /// First delay after a failed lease request. Each failure doubles it.
    pub first_retry: Duration,
    /// Longest delay after a failed lease request.
    pub max_retry: Duration,
}

impl Default for WorkerTimes {
    fn default() -> Self {
        Self {
            status_interval: Duration::from_secs(30),
            idle_delay: Duration::from_secs(1),
            first_retry: Duration::from_secs(2),
            max_retry: Duration::from_mins(1),
        }
    }
}

/// Returns the backend and CPU state for a status report.
pub type StatusSource = Arc<dyn Fn() -> AnalysisServiceStatus + Send + Sync>;

/// Leases jobs and runs them.
pub struct Worker {
    /// Analysis API of the server.
    pub api: Arc<dyn AnalyzerApi>,
    /// Runs one job.
    pub runner: Arc<dyn JobRunner>,
    /// Source of the status without the number of runs.
    pub status: StatusSource,
    /// Maximum number of jobs at the same time.
    pub capacity: u32,
    /// Time settings.
    pub times: WorkerTimes,
}

impl Worker {
    /// Leases and runs jobs until `shutdown` changes to `true`. Then it stops
    /// the active jobs and returns after their cleanup.
    pub async fn run(self, shutdown: watch::Receiver<bool>) {
        let running = Arc::new(AtomicU32::new(0));
        let status_task = tokio::spawn(report_status(
            self.api.clone(),
            self.status.clone(),
            self.capacity,
            running.clone(),
            self.times.status_interval,
        ));
        let mut jobs = JoinSet::new();
        let mut stop = shutdown.clone();
        tokio::select! {
            () = self.lease_jobs(&mut jobs, &running, &shutdown) => {}
            () = stopped(&mut stop) => {}
        }
        tracing::info!(
            running = running.load(Ordering::Relaxed),
            "the worker stops"
        );
        while let Some(result) = jobs.join_next().await {
            log_panic(result);
        }
        status_task.abort();
    }

    async fn lease_jobs(
        &self,
        jobs: &mut JoinSet<()>,
        running: &Arc<AtomicU32>,
        shutdown: &watch::Receiver<bool>,
    ) {
        let slots = Arc::new(Semaphore::new(self.capacity as usize));
        let mut retry = self.times.first_retry;
        // The semaphore is never closed.
        while let Ok(slot) = slots.clone().acquire_owned().await {
            while let Some(result) = jobs.try_join_next() {
                log_panic(result);
            }
            match self.api.lease().await {
                Ok(Some(job)) => {
                    retry = self.times.first_retry;
                    tracing::info!(job_id = %job.job_id, attempt = job.attempt, "leased a job");
                    let runner = self.runner.clone();
                    let shutdown = shutdown.clone();
                    let active = Active::new(running.clone());
                    jobs.spawn(async move {
                        let job_id = job.job_id;
                        let outcome = runner.run(job, shutdown).await;
                        tracing::info!(%job_id, ?outcome, "job ended");
                        drop((active, slot));
                    });
                }
                Ok(None) => {
                    retry = self.times.first_retry;
                    tokio::time::sleep(self.times.idle_delay).await;
                }
                Err(error) => {
                    tracing::warn!(%error, delay = ?retry, "cannot lease a job");
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(self.times.max_retry);
                }
            }
        }
    }
}

/// Counts one active job, also when the job panics.
struct Active(Arc<AtomicU32>);

impl Active {
    fn new(count: Arc<AtomicU32>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn log_panic(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        tracing::error!(%error, "a job task failed");
    }
}

async fn report_status(
    api: Arc<dyn AnalyzerApi>,
    source: StatusSource,
    capacity: u32,
    running: Arc<AtomicU32>,
    interval: Duration,
) {
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        let mut status = source();
        status.capacity = capacity;
        status.running = running.load(Ordering::Relaxed);
        if let Err(error) = api.status(&status).await {
            tracing::warn!(%error, "cannot report the service status");
        }
    }
}

/// Makes the status of a service that has only static runs.
#[must_use]
pub fn static_status(backend: &str, version: &str, host: &HostState) -> AnalysisServiceStatus {
    AnalysisServiceStatus {
        backend: limit(backend),
        backend_version: limit(version),
        cpu_set: host.cpu_set.as_deref().map(limit),
        cpu_set_isolated: host.cpu_set_isolated,
        smt_exposure: host
            .smt_exposure
            .iter()
            .take(MAX_EXPOSURES)
            .map(|line| limit(line))
            .collect(),
        dynamic_runs_enabled: false,
        capacity: 0,
        running: 0,
        ai_models: Vec::new(),
    }
}

/// Returns the names of the AI models for the status.
#[must_use]
pub fn ai_models(config: Option<&AiConfig>) -> Vec<String> {
    config.map_or_else(Vec::new, |ai| {
        vec![limit(&ai.classifier_model), limit(&ai.explainer_model)]
    })
}

/// Makes the status of a service that cannot run VMs.
#[must_use]
pub fn unavailable_status(reason: &str) -> AnalysisServiceStatus {
    static_status("unavailable", reason, &HostState::default())
}

/// Reports `status` at regular intervals until `work` ends.
pub(crate) async fn report_while<T>(
    api: &dyn AnalyzerApi,
    status: &AnalysisServiceStatus,
    interval: Duration,
    work: impl Future<Output = T>,
) -> T {
    let reports = async {
        let mut ticks = tokio::time::interval(interval);
        loop {
            ticks.tick().await;
            if let Err(error) = api.status(status).await {
                tracing::warn!(%error, "cannot report the service status");
            }
        }
    };
    tokio::select! {
        result = work => result,
        () = reports => unreachable!("the reports have no end"),
    }
}

fn limit(text: &str) -> String {
    let mut end = text.len().min(MAX_STATUS_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}
