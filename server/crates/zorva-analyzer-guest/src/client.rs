//! Guest agent session.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::sync::mpsc;
use tokio_vsock::{VMADDR_CID_HOST, VsockAddr, VsockStream};

use crate::dynamic::results::DynamicRunResult;
use crate::init::SIGNATURES_DIR;
use crate::protocol::{
    AGENT_PORT, DynamicRequest, GuestMessage, HostMessage, ProtocolError, RunRequest, Stage,
    read_message, write_message,
};
use crate::results::StaticRunResult;
use crate::tools::{SystemRunner, analyze_sample};

/// Name of the sample copy in the scratch directory.
pub const SAMPLE_FILE: &str = "sample";

/// Guest agent error.
#[derive(Debug, Error)]
pub enum AgentError {
    /// The host connection or a message is invalid.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// The analysis could not give a result.
    #[error("{0}")]
    Analysis(String),
}

/// Runs the analysis of one sample. Tests replace the static tools.
pub trait Analyzer: Send + 'static {
    /// Analyses the sample of `request` and reports each stage.
    ///
    /// # Errors
    ///
    /// Returns a message when there is no usable result. A failure of one tool
    /// is not an error. It goes into [`StaticRunResult::tool_errors`].
    fn analyze(
        &mut self,
        request: &RunRequest,
        progress: &mut dyn FnMut(Stage),
    ) -> Result<StaticRunResult, String>;

    /// Starts the sample of `request` and records its behavior.
    ///
    /// # Errors
    ///
    /// Returns a message when there is no usable result. The static image
    /// always returns an error, because it never starts a sample.
    fn run_sample(
        &mut self,
        request: &DynamicRequest,
        progress: &mut dyn FnMut(Stage),
    ) -> Result<DynamicRunResult, String> {
        let _ = (request, progress);
        Err("this image does not start samples".to_owned())
    }
}

/// Static analysis of a sample. The analyzer never starts the sample.
#[derive(Debug, Default)]
pub struct StaticAnalyzer;

impl Analyzer for StaticAnalyzer {
    fn analyze(
        &mut self,
        request: &RunRequest,
        progress: &mut dyn FnMut(Stage),
    ) -> Result<StaticRunResult, String> {
        let started = Instant::now();
        progress(Stage::CopySample);
        let sample = copy_sample(
            &request.sample_device,
            request.sample_size,
            &request.scratch_dir,
        )
        .map_err(|error| {
            format!(
                "cannot copy the sample from {}: {error}",
                request.sample_device.display()
            )
        })?;
        progress(Stage::Analyze);
        let temp_dir = request.scratch_dir.join("tmp");
        std::fs::create_dir_all(&temp_dir)
            .map_err(|error| format!("cannot make {}: {error}", temp_dir.display()))?;
        let deadline = started + Duration::from_secs(request.time_limit_secs);
        let mut runner = SystemRunner {
            timeout: Duration::from_secs(request.tool_timeout_secs),
            deadline,
            temp_dir,
        };
        Ok(analyze_sample(
            request,
            &sample,
            Path::new(SIGNATURES_DIR),
            &mut runner,
        ))
    }
}

/// Copies exactly `size` bytes from `device` to `<scratch_dir>/sample`.
///
/// # Errors
///
/// Returns an I/O error when the device is shorter than `size`, or a file
/// operation fails.
pub fn copy_sample(device: &Path, size: u64, scratch_dir: &Path) -> std::io::Result<PathBuf> {
    let path = scratch_dir.join(SAMPLE_FILE);
    let mut input = File::open(device)?.take(size);
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    let copied = std::io::copy(&mut input, &mut output)?;
    if copied != size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("the device has {copied} bytes, but the sample has {size} bytes"),
        ));
    }
    output.flush()?;
    // An explicit mode makes the result independent of the umask.
    output.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    Ok(path)
}

/// Serves one host session on `stream`.
///
/// On a failure the agent sends [`GuestMessage::Error`] and returns the error.
///
/// # Errors
///
/// Returns [`AgentError`] when the protocol or the analysis fails.
pub async fn serve<S, A>(stream: S, analyzer: A) -> Result<(), AgentError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Analyzer,
{
    let mut stream = BufReader::new(stream);
    let outcome = session(&mut stream, analyzer).await;
    if let Err(error) = &outcome {
        // The connection can be the cause of the failure, so a second failure
        // here gives no new information.
        let _ = write_message(
            &mut stream,
            &GuestMessage::Error {
                message: error.to_string(),
            },
        )
        .await;
    }
    outcome
}

/// Connects to the host over vsock and serves one session.
///
/// # Errors
///
/// Returns [`AgentError`] when the connection, the protocol or the analysis
/// fails.
pub async fn run(analyzer: impl Analyzer) -> Result<(), AgentError> {
    serve(connect().await?, analyzer).await
}

/// Tells the host that the guest failed before the agent started.
///
/// # Errors
///
/// Returns [`AgentError`] when the host does not accept the message.
pub async fn report_failure(message: String) -> Result<(), AgentError> {
    let mut stream = connect().await?;
    write_message(&mut stream, &GuestMessage::Error { message }).await?;
    Ok(())
}

async fn connect() -> Result<VsockStream, ProtocolError> {
    Ok(VsockStream::connect(VsockAddr::new(VMADDR_CID_HOST, AGENT_PORT)).await?)
}

async fn session<S, A>(stream: &mut BufReader<S>, mut analyzer: A) -> Result<(), AgentError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: Analyzer,
{
    match read_message(stream).await? {
        Some(HostMessage::Hello) => {}
        Some(HostMessage::Shutdown) => return Ok(()),
        Some(other) => return Err(unexpected(&other, "the guest waits for hello")),
        None => return Err(disconnected()),
    }
    let ready = GuestMessage::Ready {
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    write_message(stream, &ready).await?;

    let run = match read_message(stream).await? {
        Some(HostMessage::Shutdown) => return Ok(()),
        Some(run @ (HostMessage::Run { .. } | HostMessage::RunDynamic { .. })) => run,
        Some(other) => return Err(unexpected(&other, "the guest waits for a run")),
        None => return Err(disconnected()),
    };
    let (sender, mut stages) = mpsc::unbounded_channel();
    let analysis = tokio::task::spawn_blocking(move || {
        let mut progress = |stage| {
            // The receiver is closed only when the session failed.
            let _ = sender.send(stage);
        };
        match run {
            HostMessage::Run { request } => {
                analyzer
                    .analyze(&request, &mut progress)
                    .map(|result| GuestMessage::Result {
                        result: Box::new(result),
                    })
            }
            HostMessage::RunDynamic { request } => analyzer
                .run_sample(&request, &mut progress)
                .map(|result| GuestMessage::DynamicResult {
                    result: Box::new(result),
                }),
            HostMessage::Hello | HostMessage::Shutdown => Err("there is no run".to_owned()),
        }
    });
    while let Some(stage) = stages.recv().await {
        write_message(stream, &GuestMessage::Progress { stage }).await?;
    }
    let result = analysis
        .await
        .map_err(|error| AgentError::Analysis(format!("the analysis stopped: {error}")))?
        .map_err(AgentError::Analysis)?;
    write_message(stream, &result).await?;

    match read_message(stream).await? {
        Some(HostMessage::Shutdown) | None => Ok(()),
        Some(other) => Err(unexpected(&other, "the guest waits for shutdown")),
    }
}

fn unexpected(message: &HostMessage, state: &'static str) -> AgentError {
    let message = match message {
        HostMessage::Hello => "hello",
        HostMessage::Run { .. } => "run",
        HostMessage::RunDynamic { .. } => "run_dynamic",
        HostMessage::Shutdown => "shutdown",
    };
    ProtocolError::UnexpectedMessage { message, state }.into()
}

fn disconnected() -> AgentError {
    ProtocolError::from(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dynamic::results::SampleKind;
    use tokio::io::DuplexStream;

    struct FakeAnalyzer(Result<StaticRunResult, String>);

    impl Analyzer for FakeAnalyzer {
        fn analyze(
            &mut self,
            _request: &RunRequest,
            progress: &mut dyn FnMut(Stage),
        ) -> Result<StaticRunResult, String> {
            progress(Stage::CopySample);
            progress(Stage::Analyze);
            self.0.clone()
        }
    }

    fn request(device: &Path, size: u64, scratch: &Path) -> RunRequest {
        RunRequest {
            job_id: "job-1".to_owned(),
            sample_size: size,
            sample_device: device.to_path_buf(),
            signatures_device: None,
            scratch_dir: scratch.to_path_buf(),
            interpreter: None,
            file_type: None,
            unpack_max_depth: 5,
            unpack_max_bytes: 1024,
            unpack_max_files: 10,
            tool_timeout_secs: 5,
            time_limit_secs: 100,
        }
    }

    fn run_message() -> HostMessage {
        HostMessage::Run {
            request: request(Path::new("/dev/null"), 0, Path::new("/work")),
        }
    }

    type Session = tokio::task::JoinHandle<Result<(), AgentError>>;

    fn start(result: Result<StaticRunResult, String>) -> (BufReader<DuplexStream>, Session) {
        let (host, guest) = tokio::io::duplex(4096);
        let session = tokio::spawn(serve(guest, FakeAnalyzer(result)));
        (BufReader::new(host), session)
    }

    async fn send(host: &mut BufReader<DuplexStream>, message: HostMessage) {
        write_message(host.get_mut(), &message).await.unwrap();
    }

    async fn receive(host: &mut BufReader<DuplexStream>) -> GuestMessage {
        read_message(host).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn a_session_reports_ready_progress_and_result() {
        let (mut host, session) = start(Ok(StaticRunResult::default()));
        send(&mut host, HostMessage::Hello).await;
        assert_eq!(
            receive(&mut host).await,
            GuestMessage::Ready {
                version: env!("CARGO_PKG_VERSION").to_owned()
            }
        );
        send(&mut host, run_message()).await;
        for stage in [Stage::CopySample, Stage::Analyze] {
            assert_eq!(receive(&mut host).await, GuestMessage::Progress { stage });
        }
        assert_eq!(
            receive(&mut host).await,
            GuestMessage::Result {
                result: Box::default()
            }
        );
        send(&mut host, HostMessage::Shutdown).await;
        session.await.unwrap().unwrap();
    }

    fn dynamic_message() -> HostMessage {
        HostMessage::RunDynamic {
            request: DynamicRequest {
                job_id: "job-1".to_owned(),
                sample_size: 0,
                sample_device: PathBuf::from("/dev/null"),
                kind: SampleKind::Elf,
                interpreter: None,
                time_limit_secs: 10,
                network: None,
            },
        }
    }

    struct FakeDynamic;

    impl Analyzer for FakeDynamic {
        fn analyze(
            &mut self,
            _request: &RunRequest,
            _progress: &mut dyn FnMut(Stage),
        ) -> Result<StaticRunResult, String> {
            Err("static".to_owned())
        }

        fn run_sample(
            &mut self,
            _request: &DynamicRequest,
            progress: &mut dyn FnMut(Stage),
        ) -> Result<DynamicRunResult, String> {
            progress(Stage::Execute);
            Ok(DynamicRunResult::default())
        }
    }

    #[tokio::test]
    async fn a_dynamic_run_reports_its_result() {
        let (host, guest) = tokio::io::duplex(4096);
        let session = tokio::spawn(serve(guest, FakeDynamic));
        let mut host = BufReader::new(host);
        send(&mut host, HostMessage::Hello).await;
        receive(&mut host).await;
        send(&mut host, dynamic_message()).await;
        let stage = Stage::Execute;
        assert_eq!(receive(&mut host).await, GuestMessage::Progress { stage });
        assert_eq!(
            receive(&mut host).await,
            GuestMessage::DynamicResult {
                result: Box::default()
            }
        );
        drop(host);
        session.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_static_image_refuses_to_start_a_sample() {
        let (mut host, session) = start(Ok(StaticRunResult::default()));
        send(&mut host, HostMessage::Hello).await;
        receive(&mut host).await;
        send(&mut host, dynamic_message()).await;
        let message = "this image does not start samples".to_owned();
        assert_eq!(receive(&mut host).await, GuestMessage::Error { message });
        session.await.unwrap().unwrap_err();
    }

    #[tokio::test]
    async fn a_failed_analysis_sends_an_error_and_fails_the_session() {
        let (mut host, session) = start(Err("bad device".to_owned()));
        send(&mut host, HostMessage::Hello).await;
        receive(&mut host).await;
        send(&mut host, run_message()).await;
        receive(&mut host).await;
        receive(&mut host).await;
        assert_eq!(
            receive(&mut host).await,
            GuestMessage::Error {
                message: "bad device".to_owned()
            }
        );
        assert!(matches!(
            session.await.unwrap(),
            Err(AgentError::Analysis(_))
        ));
    }

    #[tokio::test]
    async fn a_message_in_the_wrong_state_sends_an_error() {
        // Run before Hello, a second Hello, and a second Run.
        for messages in [
            vec![run_message()],
            vec![HostMessage::Hello, HostMessage::Hello],
            vec![HostMessage::Hello, run_message(), run_message()],
        ] {
            let (mut host, session) = start(Ok(StaticRunResult::default()));
            for message in messages {
                send(&mut host, message).await;
            }
            let last = loop {
                if let GuestMessage::Error { message } = receive(&mut host).await {
                    break message;
                }
            };
            assert!(last.contains("unexpected message"), "{last}");
            assert!(matches!(
                session.await.unwrap(),
                Err(AgentError::Protocol(
                    ProtocolError::UnexpectedMessage { .. }
                ))
            ));
        }
    }

    #[tokio::test]
    async fn a_host_that_disconnects_before_the_run_fails_the_session() {
        let (host, session) = start(Ok(StaticRunResult::default()));
        drop(host);
        assert!(session.await.unwrap().is_err());
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("zorva-guest-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn copy_sample_removes_the_device_padding() {
        let dir = TempDir::new();
        let device = dir.0.join("device");
        std::fs::write(&device, b"sample\0\0\0\0").unwrap();
        let copy = copy_sample(&device, 6, &dir.0).unwrap();
        assert_eq!(copy, dir.0.join(SAMPLE_FILE));
        assert_eq!(std::fs::read(&copy).unwrap(), b"sample");
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "the sample must not be executable");
    }

    #[test]
    fn a_device_shorter_than_the_sample_is_an_error() {
        let dir = TempDir::new();
        let device = dir.0.join("device");
        std::fs::write(&device, b"short").unwrap();
        let error = copy_sample(&device, 6, &dir.0).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_missing_device_is_reported_with_its_path() {
        let dir = TempDir::new();
        let device = dir.0.join("missing");
        let error = StaticAnalyzer
            .analyze(&request(&device, 1, &dir.0), &mut |_| {})
            .unwrap_err();
        assert!(error.contains(&device.display().to_string()), "{error}");
    }
}
