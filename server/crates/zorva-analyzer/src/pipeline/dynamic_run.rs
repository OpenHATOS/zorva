//! One dynamic run: the VM starts the sample.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use uuid::Uuid;
use zorva_analyzer_guest::dynamic::results::{DynamicRunResult, SampleKind};
use zorva_analyzer_guest::protocol::{AGENT_PORT, DynamicRequest, HostMessage};
use zorva_analyzer_guest::results::StaticRunResult;
use zorva_core::deep_scan::{AnalysisJob, DynamicReport, NetworkProfile};

use super::static_run::json_artifact;
use super::vm::{VmResult, guest_time_limit};
use super::{PipelineError, StaticPipeline};
use crate::artifacts::{Artifact, Content, MAX_ARTIFACT_BYTES, MAX_FILE_BYTES};
use crate::fetch::PreparedSample;
use crate::images::ImageName;
use crate::network::{NetworkRecord, NetworkResult, RunNetwork};
use crate::report::dynamic_report;
use crate::sandbox::{RunSpec, SandboxError};
use crate::verdict::DynamicOutcome;

/// Space for the files of the sample. The disk is a sparse file.
const SCRATCH_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const NETWORK_DIR: &str = "network";
/// The server accepts at most 20 artifacts for a job.
const MAX_DOWNLOADS: usize = 10;

/// Dynamic run of one sample.
pub(super) enum DynamicRun {
    NotNeeded,
    NotRun(String),
    Stopped {
        reason: String,
        network: Option<NetworkResult>,
    },
    Ran {
        result: Box<DynamicRunResult>,
        network: Option<NetworkResult>,
        image_version: String,
        duration: Duration,
    },
}

/// Record of a run without a network.
static NO_TRAFFIC: NetworkRecord = NetworkRecord {
    dns_names: Vec::new(),
    requests: Vec::new(),
    limits: Vec::new(),
};

impl DynamicRun {
    pub(super) fn outcome(&self) -> DynamicOutcome<'_> {
        match self {
            Self::NotNeeded => DynamicOutcome::NotNeeded,
            Self::NotRun(reason) => DynamicOutcome::NotRun(reason.clone()),
            Self::Stopped { reason, .. } => DynamicOutcome::Stopped(reason.clone()),
            Self::Ran {
                result, network, ..
            } => DynamicOutcome::Ran(result, record(network.as_ref())),
        }
    }

    pub(super) fn report(&self, profile: NetworkProfile) -> Option<DynamicReport> {
        let Self::Ran {
            result,
            network,
            image_version,
            duration,
        } = self
        else {
            return None;
        };
        let record = record(network.as_ref());
        Some(dynamic_report(
            result,
            record,
            image_version,
            *duration,
            profile,
        ))
    }

    /// Returns the artifacts, and adds a note when a download is not one.
    pub(super) fn artifacts(self, notes: &mut Vec<String>) -> Vec<Artifact> {
        let mut artifacts = Vec::new();
        let network = match self {
            Self::NotNeeded | Self::NotRun(_) => None,
            Self::Stopped { network, .. } => network,
            Self::Ran {
                mut result,
                network,
                ..
            } => {
                result.limit_size(MAX_ARTIFACT_BYTES);
                artifacts.push(json_artifact("dynamic-result.json", &result));
                network
            }
        };
        let Some(network) = network else {
            return artifacts;
        };
        artifacts.push(json_artifact("network.json", &limited(network.record)));
        artifacts.push(Artifact {
            name: "network.pcap".to_owned(),
            content: Content::File(network.capture),
        });
        let count = network.downloads.len();
        let downloads: Vec<Artifact> = network
            .downloads
            .into_iter()
            .filter(|path| {
                fs::symlink_metadata(path).is_ok_and(|file| file.len() <= MAX_FILE_BYTES)
            })
            .filter_map(download)
            .take(MAX_DOWNLOADS)
            .collect();
        if downloads.len() < count {
            notes.push(format!(
                "downloads.missing: {} downloaded files are not in the artifacts",
                count - downloads.len()
            ));
        }
        artifacts.extend(downloads);
        artifacts
    }
}

fn record(network: Option<&NetworkResult>) -> &NetworkRecord {
    network.map_or(&NO_TRAFFIC, |network| &network.record)
}

/// Shortens the lists until the artifact is not too large.
fn limited(mut record: NetworkRecord) -> NetworkRecord {
    while serde_json::to_vec(&record).is_ok_and(|json| json.len() > MAX_ARTIFACT_BYTES) {
        record.requests.truncate(record.requests.len() / 2);
        record.dns_names.truncate(record.dns_names.len().max(2) / 2);
    }
    record
}

/// The server permits artifact names of 64 characters.
fn download(path: PathBuf) -> Option<Artifact> {
    let hash = path.file_name()?.to_str()?.get(..32)?;
    Some(Artifact {
        name: format!("download-{hash}"),
        content: Content::File(path),
    })
}

impl StaticPipeline {
    /// Starts the sample in a VM when its type permits it.
    pub(super) async fn run_sample(
        &self,
        job: &AnalysisJob,
        sample: &PreparedSample,
        result: &StaticRunResult,
        run_dir: &Path,
    ) -> Result<DynamicRun, PipelineError> {
        let interpreter = job.interpreter.as_deref();
        let Some(kind) = SampleKind::detect(result, interpreter) else {
            return Ok(DynamicRun::NotNeeded);
        };
        if let Err(reason) = (self.dynamic.gate)() {
            return Ok(DynamicRun::NotRun(reason));
        }
        let image = match self.images.load_verified(ImageName::Dynamic).await {
            Ok(image) => image,
            Err(error) => {
                tracing::warn!(%error, "the dynamic image is not usable");
                let reason = format!("the dynamic image is not usable: {error}");
                return Ok(DynamicRun::NotRun(reason));
            }
        };
        let image = self.backend.prepare(&image).await?;
        let started = Instant::now();
        // The slot stays in use until the helper stops.
        let slot = self
            .helper_slots
            .reserve()
            .ok_or(SandboxError::NoFreeSlot)?;
        let network = match job.network_profile {
            NetworkProfile::None => None,
            profile => Some(
                RunNetwork::start(
                    &self.dynamic.helper,
                    profile,
                    &run_dir.join(NETWORK_DIR),
                    slot.uid,
                )
                .await?,
            ),
        };
        let sandbox = &self.config.sandbox;
        let spec = RunSpec {
            run_id: Uuid::new_v4(),
            sample_disk: sample.disk.clone(),
            sample_size: sample.size,
            signatures_disk: None,
            scratch_bytes: SCRATCH_BYTES.saturating_add(sample.size.saturating_mul(2)),
            vcpus: sandbox.vm_vcpus,
            memory_mib: sandbox.vm_memory_mib,
            cpu_set: sandbox.cpus.clone(),
            network: network.as_ref().map(|network| network.attachment.clone()),
            vsock_port: AGENT_PORT,
            image: image.clone(),
        };
        let request = DynamicRequest {
            job_id: job.job_id.to_string(),
            sample_size: sample.size,
            sample_device: PathBuf::from("/dev/vdb"),
            kind,
            interpreter: job.interpreter.clone(),
            time_limit_secs: guest_time_limit(sandbox.run_time_limit_secs),
            network: network.as_ref().map(|network| network.guest.clone()),
        };
        let result = self
            .run_vm(spec, HostMessage::RunDynamic { request })
            .await?;
        let network = match network {
            Some(network) => Some(network.finish().await?),
            None => None,
        };
        drop(slot);
        match result {
            VmResult::Dynamic(result) => Ok(DynamicRun::Ran {
                result,
                network,
                image_version: image.version,
                duration: started.elapsed(),
            }),
            VmResult::Stopped(error) => Ok(DynamicRun::Stopped {
                reason: error.to_string(),
                network,
            }),
            VmResult::Static(_) => Err(PipelineError::wrong_result()),
        }
    }
}
