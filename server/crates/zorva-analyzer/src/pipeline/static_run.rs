//! Analysis of one sample: the static run, the dynamic run and the report.

use std::path::PathBuf;
use std::time::Instant;

use uuid::Uuid;
use zorva_analyzer_guest::protocol::{AGENT_PORT, HostMessage, RunRequest};
use zorva_analyzer_guest::results::StaticRunResult;
use zorva_core::deep_scan::{AnalysisJob, AnalysisReport, Verdict};

use super::dynamic_run::DynamicRun;
use super::vm::{VmResult, guest_time_limit};
use super::{PipelineError, StaticPipeline};
use crate::artifacts::{Artifact, Content, MAX_ARTIFACT_BYTES, upload};
use crate::fetch::{RunDir, fetch_and_prepare};
use crate::images::ImageName;
use crate::report::{RunInfo, build_report};
use crate::sandbox::RunSpec;
use crate::verdict::{RunContext, score, score_static};

const UNPACK_MAX_DEPTH: u32 = 5;
const UNPACK_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const UNPACK_MAX_FILES: u32 = 10_000;
/// Space for the unpacked files and tool files, without the sample. The disk is
/// a sparse file.
const SCRATCH_BYTES: u64 = 3 * 1024 * 1024 * 1024;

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
            sample_disk: sample.disk.clone(),
            sample_size: sample.size,
            signatures_disk: Some(signatures.path),
            // The guest and an unpacker can each make a copy of the sample.
            scratch_bytes: SCRATCH_BYTES.saturating_add(sample.size.saturating_mul(2)),
            vcpus: sandbox.vm_vcpus,
            memory_mib: sandbox.vm_memory_mib,
            cpu_set: sandbox.cpus.clone(),
            // The network profile of the job is for dynamic runs.
            network: None,
            vsock_port: AGENT_PORT,
            image: image.clone(),
        };
        let request = self.run_request(job, sample.size);
        let result = match self.run_vm(spec, HostMessage::Run { request }).await? {
            VmResult::Static(result) => *result,
            VmResult::Dynamic(_) => return Err(PipelineError::wrong_result()),
            VmResult::Stopped(error) => return Err(error),
        };

        let source = job
            .source_url
            .as_deref()
            .and_then(|url| reqwest::Url::parse(url).ok());
        let context = RunContext {
            yara_expected: signatures.has_yara,
            yara_incomplete: signatures.yara_incomplete,
            source_host: source.as_ref().and_then(|url| url.host_str()),
        };
        // A result that is certain needs no dynamic run.
        let run = if score_static(&result, context).verdict == Verdict::Malicious {
            DynamicRun::NotNeeded
        } else {
            self.run_sample(job, &sample, &result, run_dir.path())
                .await?
        };
        let trace = score(&result, context, &run.outcome());
        let mut info = RunInfo {
            image_version: image.version,
            duration: started.elapsed(),
            notes,
            dynamic: run.report(job.network_profile),
        };
        let run_artifacts = run.artifacts(&mut info.notes);
        let mut report = build_report(&trace, Some(&result), &info);
        if let Some(ai) = &self.ai {
            report = ai.review(report).await;
        }
        upload(
            self.api.as_ref(),
            &self.objects,
            self.identity.age_recipient(),
            job.job_id,
            &artifacts(result, run_artifacts, &report),
        )
        .await?;
        drop(run_dir);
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
}

fn artifacts(
    mut result: StaticRunResult,
    dynamic: Vec<Artifact>,
    report: &AnalysisReport,
) -> Vec<Artifact> {
    result.limit_size(MAX_ARTIFACT_BYTES);
    let mut artifacts = vec![json_artifact("static-result.json", &result)];
    artifacts.extend(dynamic);
    artifacts.push(json_artifact("report.json", report));
    artifacts
}

pub(super) fn json_artifact(name: &str, value: &impl serde::Serialize) -> Artifact {
    Artifact {
        name: name.to_owned(),
        // These types have only text keys, so the conversion cannot fail.
        content: Content::Bytes(serde_json::to_vec(value).unwrap_or_default()),
    }
}
