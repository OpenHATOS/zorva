//! One static run in a VM without a network.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::io::BufReader;
use tokio::net::UnixStream;
use uuid::Uuid;
use zorva_analyzer_guest::protocol::{
    AGENT_PORT, GuestMessage, HostMessage, RunRequest, read_message, write_message,
};
use zorva_analyzer_guest::results::StaticRunResult;
use zorva_core::deep_scan::{AnalysisJob, AnalysisReport, NetworkProfile, Verdict};

use super::{PipelineError, StaticPipeline};
use crate::artifacts::{Artifact, MAX_ARTIFACT_BYTES, upload};
use crate::fetch::{RunDir, fetch_and_prepare};
use crate::images::ImageName;
use crate::report::{RunInfo, build_report};
use crate::sandbox::{RunSpec, SandboxError};
use crate::verdict::{RunContext, score_static};

const UNPACK_MAX_DEPTH: u32 = 5;
const UNPACK_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const UNPACK_MAX_FILES: u32 = 10_000;
/// Space for the unpacked files and tool files, without the sample. The disk is
/// a sparse file.
const SCRATCH_BYTES: u64 = 3 * 1024 * 1024 * 1024;
const MAX_GUEST_ERROR_CHARS: usize = 300;

impl StaticPipeline {
    pub(super) async fn analyze(&self, job: &AnalysisJob) -> Result<Verdict, PipelineError> {
        let started = Instant::now();
        let image = self.images.load_verified(ImageName::Static).await?;
        let image = self.backend.prepare(&image).await?;
        let signatures = self.signatures.image().await?;
        let mut notes = Vec::new();
        if !signatures.has_clamav {
            notes.push("signatures.missing: there is no ClamAV database".to_owned());
        }
        if signatures.yara_incomplete {
            notes.push(
                "signatures.missing: the rules of a configured YARA source are missing".to_owned(),
            );
        }

        let run_dir = RunDir::create(&self.config.server.state_dir, job.job_id, job.attempt)?;
        let sample = fetch_and_prepare(
            self.api.as_ref(),
            &self.objects,
            &self.identity,
            job,
            &run_dir,
        )
        .await?;
        let sandbox = &self.config.sandbox;
        let spec = RunSpec {
            run_id: Uuid::new_v4(),
            sample_disk: sample.disk,
            sample_size: sample.size,
            signatures_disk: Some(signatures.path),
            // The guest and an unpacker can each make a copy of the sample.
            scratch_bytes: SCRATCH_BYTES.saturating_add(sample.size.saturating_mul(2)),
            vcpus: sandbox.vm_vcpus,
            memory_mib: sandbox.vm_memory_mib,
            cpu_set: sandbox.cpus.clone(),
            // The network profile of the job is for dynamic runs.
            network_profile: NetworkProfile::None,
            vsock_port: AGENT_PORT,
            image: image.clone(),
        };
        let result = self
            .run_vm(spec, self.run_request(job, sample.size))
            .await?;
        drop(run_dir);

        let source = job
            .source_url
            .as_deref()
            .and_then(|url| reqwest::Url::parse(url).ok());
        let trace = score_static(
            &result,
            RunContext {
                yara_expected: signatures.has_yara,
                yara_incomplete: signatures.yara_incomplete,
                source_host: source.as_ref().and_then(|url| url.host_str()),
            },
        );
        let info = RunInfo {
            image_version: image.version,
            duration: started.elapsed(),
            notes,
        };
        let report = build_report(&trace, Some(&result), &info);
        upload(
            self.api.as_ref(),
            &self.objects,
            self.identity.age_recipient(),
            job.job_id,
            &artifacts(result, &report),
        )
        .await?;
        self.api.report(job.job_id, &report).await?;
        Ok(report.verdict)
    }

    fn run_request(&self, job: &AnalysisJob, sample_size: u64) -> RunRequest {
        RunRequest {
            job_id: job.job_id.to_string(),
            sample_size,
            sample_device: PathBuf::from("/dev/vdb"),
            signatures_device: Some(PathBuf::from("/dev/vdc")),
            scratch_dir: PathBuf::from("/work"),
            interpreter: job.interpreter.clone(),
            file_type: job.file_type.clone(),
            unpack_max_depth: UNPACK_MAX_DEPTH,
            unpack_max_bytes: UNPACK_MAX_BYTES,
            unpack_max_files: UNPACK_MAX_FILES,
            // One slow tool must not use all the time of the run.
            tool_timeout_secs: (self.config.sandbox.run_time_limit_secs / 2).max(1),
            time_limit_secs: guest_time_limit(self.config.sandbox.run_time_limit_secs),
        }
    }

    async fn run_vm(
        &self,
        spec: RunSpec,
        request: RunRequest,
    ) -> Result<StaticRunResult, PipelineError> {
        let seconds = self.config.sandbox.run_time_limit_secs;
        let mut handle = self.backend.start(spec).await?;
        let session = async {
            let stream = handle.connect().await?;
            talk(stream, request).await
        };
        let result = tokio::time::timeout(Duration::from_secs(seconds), session)
            .await
            .unwrap_or(Err(PipelineError::TimedOut(seconds)));
        if result.is_err() {
            let log = handle.monitor_log();
            if !log.is_empty() {
                tracing::warn!(run_id = %handle.run_id(), log, "messages of the VM monitor");
            }
        }
        self.backend.destroy(handle).await;
        result
    }
}

/// The guest must end before the host stops the VM, because the host then has
/// no result. The difference is for the VM start and the result.
fn guest_time_limit(run_secs: u64) -> u64 {
    run_secs.saturating_sub((run_secs / 6).clamp(1, 30)).max(1)
}

/// Sends the run to the guest agent and returns its result.
async fn talk(stream: UnixStream, request: RunRequest) -> Result<StaticRunResult, PipelineError> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut request = Some(request);
    write_message(&mut writer, &HostMessage::Hello).await?;
    while let Some(message) = read_message::<GuestMessage, _>(&mut reader).await? {
        match message {
            GuestMessage::Ready { version } => {
                let Some(request) = request.take() else {
                    return Err(PipelineError::Guest("it sent `ready` again".to_owned()));
                };
                tracing::debug!(version, "the guest agent is ready");
                write_message(&mut writer, &HostMessage::Run { request }).await?;
            }
            GuestMessage::Progress { stage } => tracing::debug!(?stage, "guest progress"),
            GuestMessage::Result { result } => {
                if request.is_some() {
                    return Err(PipelineError::Guest(
                        "it sent a result before the run".to_owned(),
                    ));
                }
                return Ok(*result);
            }
            GuestMessage::DynamicResult { .. } => {
                return Err(PipelineError::Guest(
                    "it sent a dynamic result in a static run".to_owned(),
                ));
            }
            GuestMessage::Error { message } => {
                return Err(PipelineError::Guest(
                    message
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(MAX_GUEST_ERROR_CHARS)
                        .collect(),
                ));
            }
        }
    }
    Err(PipelineError::NoResult)
}

/// The artifacts have no content of the sample apart from tool output.
fn artifacts(mut result: StaticRunResult, report: &AnalysisReport) -> [Artifact; 2] {
    result.limit_size(MAX_ARTIFACT_BYTES);
    // These types have only text keys, so the conversion cannot fail.
    [
        Artifact {
            name: "static-result.json",
            content: serde_json::to_vec(&result).unwrap_or_default(),
        },
        Artifact {
            name: "report.json",
            content: serde_json::to_vec(report).unwrap_or_default(),
        },
    ]
}

impl From<std::io::Error> for PipelineError {
    fn from(error: std::io::Error) -> Self {
        Self::Sandbox(SandboxError::Process(error))
    }
}
