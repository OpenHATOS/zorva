//! Tests for the static pipeline with a fake VM.

mod common;

use std::fs;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::{TestServer, sha256_hex, signed_image};
use tokio::io::BufReader;
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;
use tokio::sync::watch;
use zorva_analyzer::images::{ImageStore, VerifiedImage};
use zorva_analyzer::pipeline::{JobOutcome, JobRunner as _, PipelineParts, StaticPipeline};
use zorva_analyzer::sandbox::{PreparedImage, RunHandle, RunSpec, SandboxBackend, SandboxError};
use zorva_analyzer::signatures::{SignatureTools, Signatures};
use zorva_analyzer_guest::protocol::{
    GuestMessage, HostMessage, RunRequest, Stage, read_message, write_message,
};
use zorva_analyzer_guest::results::{
    BinaryFormat, FileTypeResult, ScriptFinding, ScriptRule, Severity, StaticRunResult,
};
use zorva_core::deep_scan::{AnalysisJob, AnalysisReport, NetworkProfile, StaticReport, Verdict};

/// What the fake guest does after it got the run.
#[derive(Clone)]
enum Guest {
    Finish(Box<StaticRunResult>),
    Fail,
    Hang,
    Close,
    /// Sends the result without a run.
    Hurry,
}

struct FakeBackend {
    guest: Guest,
    runs: Mutex<Vec<(RunSpec, Vec<u8>, u32)>>,
    requests: Arc<Mutex<Vec<RunRequest>>>,
    dir: PathBuf,
}

#[async_trait]
impl SandboxBackend for FakeBackend {
    async fn prepare(&self, image: &VerifiedImage) -> Result<PreparedImage, SandboxError> {
        Ok(PreparedImage {
            kernel: image.kernel.clone(),
            rootfs: image.rootfs.clone(),
            version: image.version.clone(),
            manifest_sha256: image.manifest_sha256.clone(),
        })
    }

    async fn start(&self, spec: RunSpec) -> Result<RunHandle, SandboxError> {
        let run_dir = self.dir.join(spec.run_id.simple().to_string());
        fs::create_dir_all(&run_dir).unwrap();
        let socket = run_dir.join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let child = Command::new("sleep")
            .arg("600")
            .process_group(0)
            .spawn()
            .unwrap();
        let sample = fs::read(&spec.sample_disk).unwrap();
        let pid = child.id().unwrap();
        let handle = RunHandle::new(spec.run_id, child, listener, run_dir);
        self.runs.lock().unwrap().push((spec, sample, pid));
        let guest = self.guest.clone();
        let requests = self.requests.clone();
        tokio::spawn(async move {
            let stream = UnixStream::connect(socket).await.unwrap();
            play(guest, stream, &requests).await
        });
        Ok(handle)
    }
}

async fn play(guest: Guest, stream: UnixStream, requests: &Mutex<Vec<RunRequest>>) -> Option<()> {
    let mut stream = BufReader::new(stream);
    let _hello: HostMessage = read_message(&mut stream).await.ok()??;
    if matches!(guest, Guest::Hurry) {
        let result = Box::default();
        write_message(&mut stream, &GuestMessage::Result { result })
            .await
            .ok()?;
        return None;
    }
    let version = "test".to_owned();
    write_message(&mut stream, &GuestMessage::Ready { version })
        .await
        .ok()?;
    let HostMessage::Run { request } = read_message(&mut stream).await.ok()?? else {
        return None;
    };
    requests.lock().unwrap().push(request);
    let stage = Stage::Analyze;
    write_message(&mut stream, &GuestMessage::Progress { stage })
        .await
        .ok()?;
    let message = match guest {
        Guest::Finish(result) => GuestMessage::Result { result },
        Guest::Fail => GuestMessage::Error {
            message: "bad\u{1b}[31m device".to_owned(),
        },
        Guest::Hang => {
            tokio::time::sleep(Duration::from_mins(10)).await;
            return None;
        }
        Guest::Close | Guest::Hurry => return None,
    };
    write_message(&mut stream, &message).await.ok()
}

struct Fixture {
    server: TestServer,
    backend: Arc<FakeBackend>,
    pipeline: StaticPipeline,
    stop: watch::Sender<bool>,
}

impl Fixture {
    async fn new(guest: Guest) -> Self {
        Self::with_limits(guest, 30, Duration::from_mins(1)).await
    }

    async fn with_limits(guest: Guest, run_secs: u64, lease: Duration) -> Self {
        let server = TestServer::start().await;
        let mut config = server.config.clone();
        config.sandbox.run_time_limit_secs = run_secs;
        config.images.public_key_file = Some(signed_image(&config.images.dir));
        fs::create_dir_all(config.signatures.dir.join("clamav")).unwrap();
        fs::write(config.signatures.dir.join("clamav/test.ndb"), "x").unwrap();
        let backend = Arc::new(FakeBackend {
            guest,
            runs: Mutex::default(),
            requests: Arc::default(),
            dir: server.state_dir().join("j"),
        });
        let pipeline = StaticPipeline::new(PipelineParts {
            api: Arc::new(server.api()),
            objects: server.objects(),
            identity: server.identity.clone(),
            images: ImageStore::new(&config.images).unwrap(),
            signatures: Arc::new(
                Signatures::new(config.signatures.clone(), SignatureTools::default()).unwrap(),
            ),
            backend: backend.clone(),
            config,
        })
        .with_lease_interval(lease);
        Self {
            server,
            backend,
            pipeline,
            stop: watch::channel(false).0,
        }
    }

    async fn run(&self, job: &AnalysisJob) -> JobOutcome {
        self.pipeline.run(job.clone(), self.stop.subscribe()).await
    }

    /// Checks that no VM process, run directory or plaintext stays.
    fn assert_clean(&self) {
        for (spec, _, pid) in self.backend.runs.lock().unwrap().iter() {
            assert!(!spec.sample_disk.exists());
            // The kernel ends a killed process with a short delay. A process
            // that ended has no command line.
            let command = PathBuf::from(format!("/proc/{pid}/cmdline"));
            let ended = (0..200).any(|_| {
                std::thread::sleep(Duration::from_millis(5));
                fs::read(&command).is_ok_and(|line| line.is_empty()) || !command.exists()
            });
            assert!(ended, "the VM still runs");
        }
        for name in ["runs", "j"] {
            let dir = self.server.state_dir().join(name);
            let count = fs::read_dir(dir).map_or(0, Iterator::count);
            assert_eq!(count, 0, "{name}");
        }
    }
}

fn clean_elf() -> StaticRunResult {
    StaticRunResult {
        file_type: Some(FileTypeResult {
            mime: "application/x-executable".to_owned(),
            format: BinaryFormat::Elf,
            packed: false,
            program: false,
            appimage: false,
        }),
        ..StaticRunResult::default()
    }
}

fn finish(result: StaticRunResult) -> Guest {
    Guest::Finish(Box::new(result))
}

#[tokio::test]
async fn pipeline_reports_the_result_and_uploads_encrypted_artifacts() {
    let result = StaticRunResult {
        clamav_hits: vec!["Eicar-Test-Signature".to_owned()],
        ..clean_elf()
    };
    let fixture = Fixture::new(finish(result.clone())).await;
    let job = fixture.server.add_sample(b"sample bytes", |job| {
        job.interpreter = Some("bash".to_owned());
        job.network_profile = NetworkProfile::Simulated;
    });
    assert_eq!(
        fixture.run(&job).await,
        JobOutcome::Reported(Verdict::Malicious)
    );
    fixture.assert_clean();

    let (spec, sample, _) = fixture.backend.runs.lock().unwrap()[0].clone();
    assert_eq!(sample, b"sample bytes");
    assert_eq!(spec.sample_size, 12);
    assert_eq!(spec.network_profile, NetworkProfile::None);
    let request = fixture.backend.requests.lock().unwrap()[0].clone();
    assert_eq!(request.sample_size, 12);
    assert_eq!(request.interpreter.as_deref(), Some("bash"));

    let reports = fixture.server.calls("report");
    assert_eq!(reports.len(), 1);
    let report: AnalysisReport = serde_json::from_value(reports[0].clone()).unwrap();
    let details: StaticReport = serde_json::from_value(report.details.clone()).unwrap();
    assert_eq!(details.image_version, "test");
    assert_eq!(details.notes, [] as [&str; 0]);
    assert_eq!(
        fixture.server.calls("artifact-urls")[0]["names"],
        serde_json::json!(["static-result.json.age", "report.json.age"])
    );
    let artifact = |name: &str| {
        let key = format!("artifacts/{}/{name}.age", job.job_id);
        let encrypted = fixture.server.shared.lock().unwrap().objects[&key].clone();
        let identity = fixture.server.identity().age_identity().unwrap();
        let mut plain = Vec::new();
        age::Decryptor::new_buffered(encrypted.as_slice())
            .unwrap()
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .unwrap()
            .read_to_end(&mut plain)
            .unwrap();
        plain
    };
    assert_eq!(
        serde_json::from_slice::<StaticRunResult>(&artifact("static-result.json")).unwrap(),
        result
    );
    assert_eq!(
        serde_json::from_slice::<AnalysisReport>(&artifact("report.json")).unwrap(),
        report
    );
    assert_eq!(fixture.server.calls("fail"), [] as [serde_json::Value; 0]);
}

#[tokio::test]
async fn pipeline_notes_missing_signatures() {
    let fixture = Fixture::new(finish(clean_elf())).await;
    fs::remove_dir_all(fixture.server.state_dir().join("signatures/clamav")).unwrap();
    let job = fixture.server.add_sample(b"x", |_| {});
    fixture.run(&job).await;
    let report = &fixture.server.calls("report")[0];
    let note = report["details"]["notes"][0].as_str().unwrap();
    assert!(note.starts_with("signatures.missing"), "{note}");
}

#[tokio::test]
async fn pipeline_compares_download_hosts_with_the_script_source() {
    let result = StaticRunResult {
        file_type: Some(FileTypeResult {
            mime: "text/x-shellscript".to_owned(),
            format: BinaryFormat::Other,
            packed: false,
            program: false,
            appimage: false,
        }),
        script_findings: vec![ScriptFinding {
            rule: ScriptRule::DownloadExecute,
            severity: Severity::Suspicious,
            path: "sample".to_owned(),
            line: 1,
            hosts: vec!["get.example.org".to_owned()],
        }],
        ..StaticRunResult::default()
    };
    let fixture = Fixture::new(finish(result)).await;
    for (url, verdict) in [
        ("https://get.example.org/install.sh", Verdict::Clean),
        ("https://other.example.org/install.sh", Verdict::Suspicious),
    ] {
        let job = fixture
            .server
            .add_sample(b"x", |job| job.source_url = Some(url.to_owned()));
        assert_eq!(fixture.run(&job).await, JobOutcome::Reported(verdict));
    }
}

#[tokio::test]
async fn pipeline_failures_are_reported_and_cleaned_up() {
    for (guest, reason) in [
        (Guest::Fail, "the guest failed: bad[31m device"),
        (Guest::Close, "the VM stopped without a result"),
        (Guest::Hurry, "it sent a result before the run"),
        (Guest::Hang, "the run did not finish in 1 seconds"),
    ] {
        let fixture = Fixture::with_limits(guest, 1, Duration::from_mins(1)).await;
        let job = fixture.server.add_sample(b"x", |_| {});
        assert_eq!(fixture.run(&job).await, JobOutcome::Failed);
        let failures = fixture.server.calls("fail");
        assert_eq!(failures.len(), 1);
        let text = failures[0]["reason"].as_str().unwrap();
        assert!(text.contains(reason), "{text}");
        assert_eq!(fixture.server.calls("report"), [] as [serde_json::Value; 0]);
        fixture.assert_clean();
    }
}

#[tokio::test]
async fn pipeline_rejects_a_sample_that_does_not_match() {
    let fixture = Fixture::new(finish(clean_elf())).await;
    let job = fixture.server.add_sample(b"x", |job| {
        job.sample_sha256 = sha256_hex(b"other").parse().unwrap();
    });
    assert_eq!(fixture.run(&job).await, JobOutcome::Rejected);
    assert!(!fixture.server.has_object(&job));
    assert!(fixture.backend.runs.lock().unwrap().is_empty());
    assert_eq!(fixture.server.calls("fail"), [] as [serde_json::Value; 0]);
    fixture.assert_clean();
}

#[tokio::test]
async fn pipeline_does_not_start_an_image_with_a_changed_file() {
    let fixture = Fixture::new(finish(clean_elf())).await;
    let kernel = fixture.server.state_dir().join("images/vmlinux");
    fs::remove_file(&kernel).unwrap();
    fs::write(&kernel, "changed").unwrap();
    let job = fixture.server.add_sample(b"x", |_| {});
    assert_eq!(fixture.run(&job).await, JobOutcome::Failed);
    assert!(fixture.backend.runs.lock().unwrap().is_empty());
    assert!(
        fixture.server.calls("sample-url").is_empty(),
        "no plaintext without a usable image"
    );
}

#[tokio::test]
async fn pipeline_extends_the_lease_while_the_vm_runs() {
    let fixture = Fixture::with_limits(Guest::Hang, 1, Duration::from_millis(100)).await;
    let job = fixture.server.add_sample(b"x", |_| {});
    assert_eq!(fixture.run(&job).await, JobOutcome::Failed);
    let count = fixture.server.calls("extend").len();
    assert!((5..=12).contains(&count), "{count}");
}

#[tokio::test]
async fn pipeline_stops_when_the_lease_is_lost() {
    let fixture = Fixture::with_limits(Guest::Hang, 30, Duration::from_millis(100)).await;
    fixture.server.conflict("extend");
    let job = fixture.server.add_sample(b"x", |_| {});
    assert_eq!(fixture.run(&job).await, JobOutcome::LeaseLost);
    fixture.assert_clean();
    assert_eq!(fixture.server.calls("fail"), [] as [serde_json::Value; 0]);

    // The server can also refuse the report.
    let fixture = Fixture::new(finish(clean_elf())).await;
    fixture.server.conflict("report");
    let job = fixture.server.add_sample(b"x", |_| {});
    assert_eq!(fixture.run(&job).await, JobOutcome::LeaseLost);
    assert_eq!(fixture.server.calls("fail"), [] as [serde_json::Value; 0]);
}

#[tokio::test]
async fn pipeline_fails_the_job_when_an_upload_fails() {
    let fixture = Fixture::new(finish(clean_elf())).await;
    fixture.server.shared.lock().unwrap().refuse_uploads = true;
    let job = fixture.server.add_sample(b"x", |_| {});
    assert_eq!(fixture.run(&job).await, JobOutcome::Failed);
    let reason = fixture.server.calls("fail")[0]["reason"].to_string();
    assert!(reason.contains("artifact upload failed"), "{reason}");
    assert_eq!(fixture.server.calls("report"), [] as [serde_json::Value; 0]);
}

#[tokio::test]
async fn pipeline_shutdown_destroys_the_vm_and_fails_the_job() {
    let fixture = Fixture::new(Guest::Hang).await;
    let job = fixture.server.add_sample(b"x", |_| {});
    let stop = async {
        while fixture.backend.requests.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        fixture.stop.send(true).unwrap();
    };
    let (outcome, ()) = tokio::join!(fixture.run(&job), stop);
    assert_eq!(outcome, JobOutcome::Interrupted);
    assert_eq!(
        fixture.server.calls("fail")[0]["reason"],
        "service shutdown"
    );
    fixture.assert_clean();
}
