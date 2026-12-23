//! Messages between the host analyzer and the guest agent.
//!
//! Each message is one line of JSON that ends with a newline. The host must
//! treat all guest messages as untrusted: the sample can control the guest.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::dynamic::results::{DynamicRunResult, SampleKind};
use crate::results::StaticRunResult;

/// Maximum size of one JSON line, without the newline.
pub const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Vsock port on which the host listens for the guest agent.
pub const AGENT_PORT: u32 = 5000;
/// Name of the virtio serial port to the host. Only QEMU uses it.
pub const AGENT_PORT_NAME: &str = "org.openhatos.zorva.agent";
/// Kernel argument that selects the serial port and not vsock.
pub const SERIAL_AGENT_ARGUMENT: &str = "zorva.agent=serial";

/// Protocol error.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// The connection failed.
    #[error("connection failed: {0}")]
    Io(#[from] std::io::Error),
    /// A line is longer than [`MAX_LINE_BYTES`].
    #[error("message exceeds the {MAX_LINE_BYTES} byte limit")]
    LineTooLong,
    /// The peer closed the connection in the middle of a line.
    #[error("connection closed inside a message")]
    Truncated,
    /// A line is not a valid message.
    #[error("invalid message: {0}")]
    InvalidMessage(#[from] serde_json::Error),
    /// A message is not permitted in the current state.
    #[error("unexpected message `{message}` while {state}")]
    UnexpectedMessage {
        /// Name of the message.
        message: &'static str,
        /// State of the receiver.
        state: &'static str,
    },
}

/// Message from the host to the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostMessage {
    /// Starts the session. The guest answers with [`GuestMessage::Ready`].
    Hello,
    /// Starts the analysis. One session has at most one run.
    Run {
        /// Run parameters.
        request: RunRequest,
    },
    /// Starts the sample and records its behavior. Only the dynamic image
    /// accepts this message.
    RunDynamic {
        /// Run parameters.
        request: DynamicRequest,
    },
    /// Stops the guest agent. The agent reads it only between runs. To stop a
    /// run, the host stops the VM.
    Shutdown,
}

/// Message from the guest to the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestMessage {
    /// The guest is ready for a run.
    Ready {
        /// Guest agent version.
        version: String,
    },
    /// The analysis entered a new stage.
    Progress {
        /// New stage.
        stage: Stage,
    },
    /// The analysis finished.
    Result {
        /// Normalized tool results.
        result: Box<StaticRunResult>,
    },
    /// The dynamic run finished.
    DynamicResult {
        /// Behavior of the sample.
        result: Box<DynamicRunResult>,
    },
    /// The guest failed. The guest agent stops after this message.
    Error {
        /// Reason for the failure.
        message: String,
    },
}

/// Stage of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Copy of the sample from its block device.
    CopySample,
    /// Static tools.
    Analyze,
    /// The sample runs.
    Execute,
    /// Search for new and changed files.
    Scan,
}

/// Parameters of one dynamic run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRequest {
    /// Job identifier, for messages only.
    pub job_id: String,
    /// Exact sample size. The block device can be larger because of padding.
    pub sample_size: u64,
    /// Block device with the raw sample.
    pub sample_device: PathBuf,
    /// Kind of the sample.
    pub kind: SampleKind,
    /// Interpreter that the submitter gave for a script.
    pub interpreter: Option<String>,
    /// Time limit for the sample and the scan together.
    pub time_limit_secs: u64,
    /// Network of the guest. `None` when the VM has no network device.
    pub network: Option<GuestNetwork>,
}

/// Network settings of the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestNetwork {
    /// Address of the guest.
    pub address: Ipv4Addr,
    /// Prefix length of the network.
    pub prefix: u8,
    /// Address of the host side. It is also the DNS server.
    pub gateway: Ipv4Addr,
    /// Certificate of the CA for this run, in PEM.
    pub ca_certificate_pem: String,
    /// URL of the recording proxy. `None` with simulated services.
    pub proxy_url: Option<String>,
}

/// Parameters of one static run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRequest {
    /// Job identifier, for messages only.
    pub job_id: String,
    /// Exact sample size. The block device can be larger because of padding.
    pub sample_size: u64,
    /// Block device with the raw sample.
    pub sample_device: PathBuf,
    /// Block device with the signatures, if the host attached one.
    pub signatures_device: Option<PathBuf>,
    /// Writable scratch directory.
    pub scratch_dir: PathBuf,
    /// Interpreter that the submitter gave for a script.
    pub interpreter: Option<String>,
    /// File type that the submitter gave.
    pub file_type: Option<String>,
    /// Maximum depth of nested archives.
    pub unpack_max_depth: u32,
    /// Maximum total size of unpacked files.
    pub unpack_max_bytes: u64,
    /// Maximum number of unpacked files.
    pub unpack_max_files: u32,
    /// Time limit for each tool.
    pub tool_timeout_secs: u64,
    /// Time limit for all tools together. The guest sends its result after it,
    /// also when a tool did not finish.
    pub time_limit_secs: u64,
}

/// Reads one message. Returns `None` when the peer closed the connection
/// between two messages.
///
/// # Errors
///
/// Returns [`ProtocolError`] when the connection fails, the line is too long or
/// truncated, or the JSON is not a valid message.
pub async fn read_message<T, R>(reader: &mut R) -> Result<Option<T>, ProtocolError>
where
    T: DeserializeOwned,
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(ProtocolError::Truncated)
            };
        }
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let length = newline.unwrap_or(chunk.len());
        if line.len() + length > MAX_LINE_BYTES {
            return Err(ProtocolError::LineTooLong);
        }
        line.extend_from_slice(&chunk[..length]);
        reader.consume(length + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(Some(serde_json::from_slice(&line)?));
        }
    }
}

/// Writes one message and flushes the stream.
///
/// # Errors
///
/// Returns [`ProtocolError`] when the message is too long or the connection
/// fails.
pub async fn write_message<T, W>(writer: &mut W, message: &T) -> Result<(), ProtocolError>
where
    T: Serialize + Sync,
    W: AsyncWrite + Unpin,
{
    let mut line = serde_json::to_vec(message)?;
    if line.len() > MAX_LINE_BYTES {
        return Err(ProtocolError::LineTooLong);
    }
    line.push(b'\n');
    writer.write_all(&line).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::results::ToolError;

    fn request() -> RunRequest {
        RunRequest {
            job_id: "job-1".to_owned(),
            sample_size: 68,
            sample_device: PathBuf::from("/dev/vdb"),
            signatures_device: Some(PathBuf::from("/dev/vdc")),
            scratch_dir: PathBuf::from("/work"),
            interpreter: None,
            file_type: Some("text/x-shellscript".to_owned()),
            unpack_max_depth: 5,
            unpack_max_bytes: 1 << 30,
            unpack_max_files: 10_000,
            tool_timeout_secs: 60,
            time_limit_secs: 100,
        }
    }

    async fn round_trip<T>(messages: &[T])
    where
        T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug + Sync,
    {
        let mut wire = Vec::new();
        for message in messages {
            write_message(&mut wire, message).await.unwrap();
        }
        assert_eq!(
            wire.split_inclusive(|byte| *byte == b'\n').count(),
            messages.len(),
            "one line for each message"
        );
        let mut reader = wire.as_slice();
        for message in messages {
            assert_eq!(
                read_message::<T, _>(&mut reader).await.unwrap().as_ref(),
                Some(message)
            );
        }
        assert_eq!(read_message::<T, _>(&mut reader).await.unwrap(), None);
    }

    #[tokio::test]
    async fn messages_round_trip_as_lines() {
        round_trip(&[
            HostMessage::Hello,
            HostMessage::Run { request: request() },
            HostMessage::RunDynamic {
                request: DynamicRequest {
                    job_id: "job-1".to_owned(),
                    sample_size: 68,
                    sample_device: PathBuf::from("/dev/vdb"),
                    kind: SampleKind::Script,
                    interpreter: Some("bash".to_owned()),
                    time_limit_secs: 100,
                    network: Some(GuestNetwork {
                        address: Ipv4Addr::new(10, 77, 0, 2),
                        prefix: 30,
                        gateway: Ipv4Addr::new(10, 77, 0, 1),
                        ca_certificate_pem: "-----BEGIN".to_owned(),
                        proxy_url: None,
                    }),
                },
            },
            HostMessage::Shutdown,
        ])
        .await;
        round_trip(&[
            GuestMessage::Ready {
                version: "1".to_owned(),
            },
            GuestMessage::Progress {
                stage: Stage::CopySample,
            },
            GuestMessage::Result {
                result: Box::new(StaticRunResult {
                    tool_errors: vec![ToolError {
                        tool: "file".to_owned(),
                        message: "line one\nline two".to_owned(),
                    }],
                    ..StaticRunResult::default()
                }),
            },
            GuestMessage::DynamicResult {
                result: Box::default(),
            },
            GuestMessage::Error {
                message: "bad device".to_owned(),
            },
        ])
        .await;
    }

    #[tokio::test]
    async fn a_line_at_the_limit_is_read_and_a_longer_line_is_rejected() {
        let mut line = vec![b'a'; MAX_LINE_BYTES];
        line[0] = b'"';
        line[MAX_LINE_BYTES - 1] = b'"';
        line.push(b'\n');
        let text = read_message::<String, _>(&mut line.as_slice())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(text.len(), MAX_LINE_BYTES - 2);

        line.insert(1, b'a');
        assert!(matches!(
            read_message::<String, _>(&mut line.as_slice()).await,
            Err(ProtocolError::LineTooLong)
        ));
    }

    #[tokio::test]
    async fn an_endless_line_is_rejected_without_a_newline() {
        let mut endless = tokio::io::BufReader::new(tokio::io::repeat(b'a'));
        assert!(matches!(
            read_message::<String, _>(&mut endless).await,
            Err(ProtocolError::LineTooLong)
        ));
    }

    #[tokio::test]
    async fn a_message_over_the_limit_is_not_written() {
        let mut wire = Vec::new();
        let error = write_message(&mut wire, &"a".repeat(MAX_LINE_BYTES))
            .await
            .unwrap_err();
        assert!(matches!(error, ProtocolError::LineTooLong));
        assert_eq!(wire, [] as [u8; 0]);
    }

    #[tokio::test]
    async fn truncated_and_invalid_lines_are_rejected() {
        assert!(matches!(
            read_message::<HostMessage, _>(&mut br#"{"type":"hello"}"#.as_slice()).await,
            Err(ProtocolError::Truncated)
        ));
        assert!(matches!(
            read_message::<HostMessage, _>(&mut b"{\"type\":\"reboot\"}\n".as_slice()).await,
            Err(ProtocolError::InvalidMessage(_))
        ));
    }
}
