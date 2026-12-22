//! Processing of one analysis job.

mod dynamic_run;
mod static_run;
mod vm;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;
use tokio::sync::watch;
use zorva_analyzer_guest::protocol::ProtocolError;
use zorva_core::deep_scan::{AnalysisJob, LEASE_SECS, Verdict};

use crate::ai::Ai;
use crate::artifacts::ArtifactError;
use crate::client::{AnalyzerApi, ApiError};
use crate::config::Config;
use crate::fetch::{FetchError, ObjectClient, reject_and_delete};
use crate::identity::Identity;
use crate::images::{ImageError, ImageStore};
use crate::network::NetworkError;
use crate::sandbox::jailer::Slots;
use crate::sandbox::{SandboxBackend, SandboxError};
use crate::signatures::{SignatureError, Signatures};

const LEASE_INTERVAL: Duration = Duration::from_secs(LEASE_SECS / 3);

/// Reason for a run without a report.
#[derive(Debug, Error)]
pub enum PipelineError {
    /// The guest image is not usable.
    #[error("guest image: {0}")]
    Image(#[from] ImageError),
    /// The sample is not available.
    #[error(transparent)]
    Fetch(#[from] FetchError),
    /// The signatures disk is not available.
    #[error("signatures disk: {0}")]
    Signatures(#[from] SignatureError),
    /// The VM failed.
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    /// The network of the run failed.
    #[error("run network: {0}")]
    Network(#[from] NetworkError),
    /// The guest agent reported a failure.
    #[error("the guest failed: {0}")]
    Guest(String),
    /// The messages of the guest agent are not valid.
    #[error("guest connection: {0}")]
    Protocol(#[from] ProtocolError),
    /// The VM stopped without a result.
    #[error("the VM stopped without a result")]
    NoResult,
    /// The run reached its time limit.
    #[error("the run did not finish in {0} seconds")]
    TimedOut(u64),
    /// An artifact is not available.
    #[error(transparent)]
    Artifact(#[from] ArtifactError),
    /// The server did not accept the report.
    #[error(transparent)]
    Api(#[from] ApiError),
}

impl PipelineError {
    fn is_lease_lost(&self) -> bool {
        matches!(
            self,
            Self::Api(ApiError::LeaseLost)
                | Self::Fetch(FetchError::Api(ApiError::LeaseLost))
                | Self::Artifact(ArtifactError::Api(ApiError::LeaseLost))
        )
    }
}

/// End state of a job for this service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobOutcome {
    /// The server has the report.
    Reported(Verdict),
    /// The sample was not acceptable. The service asked for its deletion.
    Rejected,
    /// The attempt failed. The server decides about a retry.
    Failed,
    /// Another service can have the job. This service sent nothing more.
    LeaseLost,
    /// The service stopped during the job.
    Interrupted,
}

/// Runs one job to its end. Tests of the worker replace this.
#[async_trait]
pub trait JobRunner: Send + Sync {
    /// Runs the job. A change of `shutdown` to `true` stops it.
    async fn run(&self, job: AnalysisJob, shutdown: watch::Receiver<bool>) -> JobOutcome;
}

/// Returns when the value is `true` or the sender is gone.
pub(crate) async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    // A dropped sender means that the service ends.
    let _ = shutdown.wait_for(|stop| *stop).await;
}

/// Static and dynamic analysis of samples.
pub struct StaticPipeline {
    config: Config,
    api: Arc<dyn AnalyzerApi>,
    objects: ObjectClient,
    identity: Arc<Identity>,
    images: ImageStore,
    signatures: Arc<Signatures>,
    backend: Arc<dyn SandboxBackend>,
    dynamic: DynamicSettings,
    ai: Option<Ai>,
    /// UIDs of the network helpers. They must differ from the VM monitors.
    helper_slots: Arc<Slots>,
    lease_interval: Duration,
}

/// Settings for dynamic runs.
#[derive(Clone)]
pub struct DynamicSettings {
    /// Decides if the host can start samples, or gives the reason.
    pub gate: Arc<dyn Fn() -> Result<(), String> + Send + Sync>,
    /// Program with the `network-helper` command.
    pub helper: PathBuf,
}

/// Parts of a [`StaticPipeline`].
pub struct PipelineParts {
    /// Configuration of the service.
    pub config: Config,
    /// Analysis API of the server.
    pub api: Arc<dyn AnalyzerApi>,
    /// Client for the object store.
    pub objects: ObjectClient,
    /// Identity of the service.
    pub identity: Arc<Identity>,
    /// Guest images.
    pub images: ImageStore,
    /// Signature files.
    pub signatures: Arc<Signatures>,
    /// VM monitor.
    pub backend: Arc<dyn SandboxBackend>,
    /// Settings for dynamic runs.
    pub dynamic: DynamicSettings,
}

impl StaticPipeline {
    /// Makes the pipeline.
    #[must_use]
    pub fn new(parts: PipelineParts) -> Self {
        let PipelineParts {
            config,
            api,
            objects,
            identity,
            images,
            signatures,
            backend,
            dynamic,
        } = parts;
        let sandbox = &config.sandbox;
        let runs = sandbox.max_parallel_runs;
        Self {
            helper_slots: Slots::new(sandbox.uid_base + runs, runs),
            config,
            api,
            objects,
            identity,
            images,
            signatures,
            backend,
            dynamic,
            ai: None,
            lease_interval: LEASE_INTERVAL,
        }
    }

    /// Uses AI models for an opinion about each report.
    #[must_use]
    pub fn with_ai(mut self, ai: Option<Ai>) -> Self {
        self.ai = ai;
        self
    }

    /// Changes the time between two lease extensions.
    #[must_use]
    pub fn with_lease_interval(mut self, interval: Duration) -> Self {
        self.lease_interval = interval;
        self
    }

    /// Extends the lease until it is lost.
    async fn keep_lease(&self, job: &AnalysisJob) {
        let mut expires_at = job.lease_expires_at;
        loop {
            tokio::time::sleep(self.lease_interval).await;
            match self.api.extend(job.job_id).await {
                Ok(end) => expires_at = end,
                Err(ApiError::LeaseLost) => return,
                Err(error) => {
                    tracing::warn!(job_id = %job.job_id, %error, "cannot extend the job lease");
                    if chrono::Utc::now() >= expires_at {
                        return;
                    }
                }
            }
        }
    }

    async fn fail(&self, job: &AnalysisJob, reason: &str) {
        if let Err(error) = self.api.fail(job.job_id, reason).await {
            tracing::warn!(job_id = %job.job_id, %error, "cannot report a failed attempt");
        }
    }
}

#[async_trait]
impl JobRunner for StaticPipeline {
    async fn run(&self, job: AnalysisJob, mut shutdown: watch::Receiver<bool>) -> JobOutcome {
        // A branch that ends first drops the analysis, and the drop kills the
        // VM and removes the plaintext.
        let result = tokio::select! {
            result = self.analyze(&job) => result,
            () = self.keep_lease(&job) => Err(ApiError::LeaseLost.into()),
            () = stopped(&mut shutdown) => {
                self.fail(&job, "service shutdown").await;
                return JobOutcome::Interrupted;
            }
        };
        let error = match result {
            Ok(verdict) => {
                tracing::info!(job_id = %job.job_id, ?verdict, "analysis finished");
                return JobOutcome::Reported(verdict);
            }
            Err(error) => error,
        };
        if error.is_lease_lost() {
            tracing::warn!(job_id = %job.job_id, "the job lease is lost");
            return JobOutcome::LeaseLost;
        }
        tracing::warn!(job_id = %job.job_id, attempt = job.attempt, %error, "analysis failed");
        if let PipelineError::Fetch(fetch) = &error
            && fetch.rejects_sample(job.attempt)
        {
            let rejected = reject_and_delete(
                self.api.as_ref(),
                &self.objects,
                job.job_id,
                &fetch.to_string(),
            )
            .await;
            match rejected {
                Ok(()) => return JobOutcome::Rejected,
                Err(ApiError::LeaseLost) => return JobOutcome::LeaseLost,
                Err(error) => {
                    tracing::warn!(job_id = %job.job_id, %error, "cannot reject a sample");
                }
            }
        }
        self.fail(&job, &error.to_string()).await;
        JobOutcome::Failed
    }
}
