//! Session with the guest agent of one VM.

use std::io::ErrorKind;
use std::time::Duration;

use tokio::io::BufReader;
use tokio::net::UnixStream;
use zorva_analyzer_guest::dynamic::results::DynamicRunResult;
use zorva_analyzer_guest::protocol::{
    GuestMessage, HostMessage, ProtocolError, Stage, read_message, write_message,
};
use zorva_analyzer_guest::results::StaticRunResult;

use super::{PipelineError, StaticPipeline};
use crate::sandbox::{RunSpec, SandboxError};

const MAX_GUEST_ERROR_CHARS: usize = 300;

/// End of a VM.
pub(super) enum VmResult {
    Static(Box<StaticRunResult>),
    Dynamic(Box<DynamicRunResult>),
    /// The VM gave no result after it started the sample. The sample can cause
    /// this, so it is not a failure of the service.
    Stopped(PipelineError),
}

impl PipelineError {
    pub(super) fn wrong_result() -> Self {
        Self::Guest("it sent the result of a different run".to_owned())
    }
}

impl From<std::io::Error> for PipelineError {
    fn from(error: std::io::Error) -> Self {
        Self::Sandbox(SandboxError::Process(error))
    }
}

impl StaticPipeline {
    /// Starts a VM, sends `request` and returns the result.
    pub(super) async fn run_vm(
        &self,
        spec: RunSpec,
        request: HostMessage,
    ) -> Result<VmResult, PipelineError> {
        let seconds = self.config.sandbox.run_time_limit_secs;
        let mut handle = self.backend.start(spec).await?;
        let mut executing = false;
        let session = async {
            let stream = handle.connect().await?;
            talk(stream, request, &mut executing).await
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
        match result {
            Err(error) if executing => Ok(VmResult::Stopped(error)),
            result => result,
        }
    }
}

/// The guest must end before the host stops the VM, because the host then has
/// no result. The difference is for the VM start and the result.
pub(super) fn guest_time_limit(run_secs: u64) -> u64 {
    run_secs.saturating_sub((run_secs / 6).clamp(1, 30)).max(1)
}

/// Sends the run to the guest agent and returns its result. Sets `executing`
/// when the sample starts.
async fn talk(
    stream: UnixStream,
    request: HostMessage,
    executing: &mut bool,
) -> Result<VmResult, PipelineError> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut request = Some(request);
    // QEMU connects before the guest starts. An old image has no agent for its serial port, so
    // QEMU can stop before it reads the greeting.
    let greeting = write_message(&mut writer, &HostMessage::Hello).await;
    if !greeting.as_ref().is_err_and(is_closed) {
        greeting?;
    }
    loop {
        let message = match read_message::<GuestMessage, _>(&mut reader).await {
            Ok(Some(message)) => message,
            Ok(None) => break,
            Err(error) if request.is_some() && is_closed(&error) => break,
            Err(error) => return Err(error.into()),
        };
        let result = match message {
            GuestMessage::Ready { version } => {
                let Some(request) = request.take() else {
                    return Err(PipelineError::Guest("it sent `ready` again".to_owned()));
                };
                tracing::debug!(version, "the guest agent is ready");
                write_message(&mut writer, &request).await?;
                continue;
            }
            GuestMessage::Progress { stage } => {
                tracing::debug!(?stage, "guest progress");
                *executing |= stage == Stage::Execute;
                continue;
            }
            GuestMessage::Result { result } => VmResult::Static(result),
            GuestMessage::DynamicResult { result } => VmResult::Dynamic(result),
            GuestMessage::Error { message } => {
                return Err(PipelineError::Guest(
                    message
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(MAX_GUEST_ERROR_CHARS)
                        .collect(),
                ));
            }
        };
        if request.is_some() {
            return Err(PipelineError::Guest(
                "it sent a result before the run".to_owned(),
            ));
        }
        return Ok(result);
    }
    if request.is_some() {
        return Err(PipelineError::Guest(
            "it stopped before its agent was ready. If the guest images are older than the service, make new images".to_owned(),
        ));
    }
    Err(PipelineError::NoResult)
}

/// Tells whether the other side closed the connection before it read all data.
fn is_closed(error: &ProtocolError) -> bool {
    matches!(error, ProtocolError::Io(error)
        if matches!(error.kind(), ErrorKind::ConnectionReset | ErrorKind::BrokenPipe))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_old_image_gives_a_clear_error() {
        let (host, guest) = UnixStream::pair().unwrap();
        // The guest reads the greeting and stops.
        let guest = tokio::spawn(async move {
            let mut guest = BufReader::new(guest);
            let _ = read_message::<HostMessage, _>(&mut guest).await;
        });
        let result = talk(host, HostMessage::Shutdown, &mut false).await;
        guest.await.unwrap();
        assert_old_image(result);

        // QEMU does not read the greeting when no agent opened the port. The kernel then reports
        // a reset, not the end of the file.
        let (host, guest) = UnixStream::pair().unwrap();
        let guest = tokio::spawn(async move {
            guest.readable().await.unwrap();
            drop(guest);
        });
        let result = talk(host, HostMessage::Shutdown, &mut false).await;
        guest.await.unwrap();
        assert_old_image(result);

        // QEMU stopped before the greeting.
        let (host, guest) = UnixStream::pair().unwrap();
        drop(guest);
        assert_old_image(talk(host, HostMessage::Shutdown, &mut false).await);
    }

    fn assert_old_image(result: Result<VmResult, PipelineError>) {
        let Err(error) = result else {
            panic!("a guest without an agent gives no result");
        };
        assert!(error.to_string().contains("make new images"), "{error}");
    }
}
