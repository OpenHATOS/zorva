//! Persistent mTLS Server-Sent Events client for low-latency signed remote commands.

use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use zorva_core::{ClientCertBundle, DeviceId, SignedRemoteCommand, verify_remote_command};

use crate::commands::{RemoteCommandExecutor, SystemRemoteCommandExecutor};
use crate::{ServiceState, device_stream_http_client, isolation_commands};

const MAX_SSE_BUFFER_BYTES: usize = 256 * 1024;
const INITIAL_BACKOFF_SECS: u64 = 1;
const MAX_BACKOFF_SECS: u64 = 60;
const IDLE_CHECK_INTERVAL_SECS: u64 = 15;

/// Parsed Server-Sent Event frame emitted by the command stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SseFrame {
    pub(crate) event: Option<String>,
    pub(crate) id: Option<String>,
    pub(crate) data: String,
}

/// Incremental UTF-8 SSE frame parser handling arbitrary TCP chunk boundaries.
#[derive(Debug, Default)]
pub(crate) struct SseFrameParser {
    buffer: String,
    event: Option<String>,
    id: Option<String>,
    data_lines: Vec<String>,
}

impl SseFrameParser {
    /// Appends a chunk of bytes and extracts any complete SSE frames.
    ///
    /// # Errors
    ///
    /// Returns an error if the frame buffer exceeds [`MAX_SSE_BUFFER_BYTES`] or the
    /// stream contains invalid UTF-8.
    pub(crate) fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseFrame>, String> {
        let text = std::str::from_utf8(chunk)
            .map_err(|err| format!("command stream contained invalid UTF-8: {err}"))?;
        if self.buffer.len().saturating_add(text.len()) > MAX_SSE_BUFFER_BYTES {
            return Err("command stream frame exceeded maximum buffer size".to_owned());
        }
        self.buffer.push_str(text);

        let mut frames = Vec::new();
        while let Some(newline_pos) = self.buffer.find('\n') {
            let mut line = self.buffer[..newline_pos].to_owned();
            self.buffer.drain(..=newline_pos);
            if line.ends_with('\r') {
                line.pop();
            }
            if line.is_empty() {
                if let Some(frame) = self.flush_frame() {
                    frames.push(frame);
                }
                continue;
            }
            if line.starts_with(':') {
                // Keepalive or comment line.
                continue;
            }
            let (field, value) = match line.split_once(':') {
                Some((field, rest)) => (field, rest.strip_prefix(' ').unwrap_or(rest)),
                None => (line.as_str(), ""),
            };
            match field {
                "event" => self.event = Some(value.to_owned()),
                "id" => self.id = Some(value.to_owned()),
                "data" => self.data_lines.push(value.to_owned()),
                _ => {}
            }
        }
        Ok(frames)
    }

    fn flush_frame(&mut self) -> Option<SseFrame> {
        let event = self.event.take();
        let id = self.id.take();
        if self.data_lines.is_empty() {
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        Some(SseFrame { event, id, data })
    }
}

/// Parses a signed remote command from a `command` (or default) SSE frame.
#[must_use]
pub(crate) fn parse_command_frame(frame: &SseFrame) -> Option<SignedRemoteCommand> {
    if frame.event.as_deref().is_some_and(|name| name != "command") {
        return None;
    }
    serde_json::from_str(&frame.data).ok()
}

/// Spawns the background mTLS command stream loop for an enrolled agent.
///
/// The loop stays idle when the device is standalone/unenrolled and backs off
/// exponentially when the server is unreachable so offline enforcement is never affected.
pub(crate) fn spawn_background_stream(state: ServiceState, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(INITIAL_BACKOFF_SECS);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let target = current_stream_target(&state).await;
            let Some((api_url, device_id, cert)) = target else {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(Duration::from_secs(IDLE_CHECK_INTERVAL_SECS)) => continue,
                }
            };

            match consume_stream_once(
                &state,
                &api_url,
                device_id,
                &cert,
                Arc::new(SystemRemoteCommandExecutor),
                &mut shutdown_rx,
            )
            .await
            {
                Ok(StreamExit::Shutdown) => break,
                Ok(StreamExit::Disconnected) => {
                    backoff = Duration::from_secs(INITIAL_BACKOFF_SECS);
                }
                Err(err) => {
                    tracing::debug!(%err, ?backoff, "command stream disconnected; backing off");
                }
            }

            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(MAX_BACKOFF_SECS));
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamExit {
    Disconnected,
    Shutdown,
}

async fn current_stream_target(
    state: &ServiceState,
) -> Option<(String, DeviceId, ClientCertBundle)> {
    let guard = state.inner.read().await;
    if guard.device.enrollment == zorva_core::EnrollmentState::Revoked {
        return None;
    }
    let api_url = guard.api_url.clone()?;
    let cert = guard.client_cert.clone()?;
    let device_id = guard.device.id;
    Some((api_url, device_id, cert))
}

/// Connects once to the persistent mTLS command stream and dispatches verified commands.
///
/// # Errors
///
/// Returns an error string when TLS setup, HTTP connection, or SSE framing fails.
pub(crate) async fn consume_stream_once(
    state: &ServiceState,
    api_url: &str,
    device_id: DeviceId,
    cert: &ClientCertBundle,
    executor: Arc<dyn RemoteCommandExecutor>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<StreamExit, String> {
    let client = device_stream_http_client(state, Some(cert))
        .await
        .map_err(|err| format!("failed to build mTLS stream client: {err}"))?;
    let endpoint = format!(
        "{}/api/v1/devices/{device_id}/commands/stream",
        api_url.trim_end_matches('/')
    );
    let mut response = client
        .get(&endpoint)
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .send()
        .await
        .map_err(|err| format!("command stream request failed: {err}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "command stream returned HTTP {}",
            response.status().as_u16()
        ));
    }

    let mut parser = SseFrameParser::default();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(StreamExit::Shutdown);
                }
            }
            chunk = response.chunk() => {
                let Some(bytes) = chunk.map_err(|err| format!("command stream read error: {err}"))? else {
                    return Ok(StreamExit::Disconnected);
                };
                let frames = parser.push_bytes(&bytes)?;
                for frame in frames {
                    let Some(command) = parse_command_frame(&frame) else {
                        continue;
                    };
                    let keyring = state.effective_policy_keyring().await;
                    if let Err(err) = verify_remote_command(&keyring, &command, device_id, Utc::now()) {
                        tracing::warn!(
                            %device_id,
                            command_id = %command.payload.command_id,
                            %err,
                            "ignoring invalid command on mTLS stream"
                        );
                        continue;
                    }
                    isolation_commands::process_with_executor(
                        state,
                        api_url,
                        device_id,
                        cert,
                        vec![command],
                        Arc::clone(&executor),
                    )
                    .await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use zorva_core::{
        PolicySigningKey, RemoteCommandKind, RemoteCommandPayload, sign_remote_command,
    };

    #[test]
    fn sse_parser_handles_split_chunks_crlf_keepalives_and_multiline_data() {
        let mut parser = SseFrameParser::default();
        assert_eq!(
            parser.push_bytes(b":keepalive\r\n\r\n").unwrap(),
            Vec::<SseFrame>::new()
        );

        let part1 = parser
            .push_bytes(b"event: command\r\nid: cmd-1\r\ndata: {\"a\":")
            .unwrap();
        assert_eq!(part1, Vec::<SseFrame>::new());

        let part2 = parser.push_bytes(b"1}\r\ndata: second\n\n").unwrap();
        assert_eq!(part2.len(), 1);
        assert_eq!(part2[0].event.as_deref(), Some("command"));
        assert_eq!(part2[0].id.as_deref(), Some("cmd-1"));
        assert_eq!(part2[0].data, "{\"a\":1}\nsecond");
    }

    #[test]
    fn sse_parser_rejects_oversized_frames() {
        let mut parser = SseFrameParser::default();
        let oversized = vec![b'a'; MAX_SSE_BUFFER_BYTES + 1];
        assert!(parser.push_bytes(&oversized).is_err());
    }

    #[test]
    fn parse_command_frame_extracts_signed_command_and_ignores_other_events() {
        let key = PolicySigningKey::generate("stream-key").expect("key");
        let device_id = DeviceId::new();
        let now = Utc::now();
        let signed = sign_remote_command(
            &key,
            RemoteCommandPayload {
                command_id: uuid::Uuid::new_v4().to_string(),
                device_id,
                kind: RemoteCommandKind::RerunChecks,
                sequence: 1,
                issued_at: now,
                expires_at: now + ChronoDuration::minutes(5),
                wipe_target_device: None,
                sample_sha256: None,
                issued_by_admin_id: Some("admin".to_owned()),
            },
        )
        .expect("sign");

        let command_frame = SseFrame {
            event: Some("command".to_owned()),
            id: Some(signed.payload.command_id.clone()),
            data: serde_json::to_string(&signed).expect("json"),
        };
        let parsed = parse_command_frame(&command_frame).expect("command");
        assert_eq!(parsed.payload.command_id, signed.payload.command_id);

        let other_frame = SseFrame {
            event: Some("heartbeat".to_owned()),
            id: None,
            data: command_frame.data,
        };
        assert!(parse_command_frame(&other_frame).is_none());
    }
}
