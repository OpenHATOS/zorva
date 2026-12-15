//! Bounded execution for the local mesh network tools.

use std::io;
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const REAP_TIMEOUT: Duration = Duration::from_secs(2);

async fn read_bounded(mut reader: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let count = reader.read(&mut chunk).await?;
        if count == 0 {
            return Ok(output);
        }
        if count > MAX_OUTPUT_BYTES.saturating_sub(output.len()) {
            return Err(io::Error::other(
                "mesh command output exceeded its size limit",
            ));
        }
        output.extend_from_slice(&chunk[..count]);
    }
}

/// Runs one direct child with bounded time and output. Input is never logged.
pub(super) fn run(
    mut command: Command,
    input: Option<Vec<u8>>,
    limit: Duration,
) -> Result<Output, String> {
    let name = command.get_program().to_string_lossy().into_owned();
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    std::thread::Builder::new()
        .name("zorva-mesh-command".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| format!("could not initialize mesh command runtime: {error}"))?;
            runtime.block_on(async move {
                let mut command = tokio::process::Command::from(command);
                command.kill_on_drop(true);
                let mut child = command
                    .spawn()
                    .map_err(|error| format!("failed to invoke {name}: {error}"))?;
                let stdout = child
                    .stdout
                    .take()
                    .ok_or_else(|| "mesh command stdout unavailable".to_owned())?;
                let stderr = child
                    .stderr
                    .take()
                    .ok_or_else(|| "mesh command stderr unavailable".to_owned())?;
                let mut stdout_task = tokio::spawn(read_bounded(stdout));
                let mut stderr_task = tokio::spawn(read_bounded(stderr));
                let stdin = child.stdin.take();
                let mut input_task = tokio::spawn(async move {
                    if let Some(bytes) = input {
                        let mut stdin = stdin
                            .ok_or_else(|| io::Error::other("mesh command stdin unavailable"))?;
                        stdin.write_all(&bytes).await?;
                        stdin.shutdown().await?;
                    }
                    Ok::<(), io::Error>(())
                });
                let completed = tokio::time::timeout(limit, async {
                    let (status, stdout, stderr, written) = tokio::join!(
                        child.wait(),
                        &mut stdout_task,
                        &mut stderr_task,
                        &mut input_task
                    );
                    let status =
                        status.map_err(|error| format!("could not wait for {name}: {error}"))?;
                    let stdout = stdout
                        .map_err(|error| format!("mesh output task failed: {error}"))?
                        .map_err(|error| error.to_string())?;
                    let stderr = stderr
                        .map_err(|error| format!("mesh error task failed: {error}"))?
                        .map_err(|error| error.to_string())?;
                    written
                        .map_err(|error| format!("mesh input task failed: {error}"))?
                        .map_err(|error| {
                            format!("could not send configuration to {name}: {error}")
                        })?;
                    Ok(Output {
                        status,
                        stdout,
                        stderr,
                    })
                })
                .await;
                if let Ok(result) = completed {
                    result
                } else {
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(REAP_TIMEOUT, child.wait()).await;
                    stdout_task.abort();
                    stderr_task.abort();
                    input_task.abort();
                    Err(format!("{name} timed out"))
                }
            })
        })
        .map_err(|error| format!("could not start mesh command worker: {error}"))?
        .join()
        .map_err(|_| "mesh command worker failed".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn times_out_even_when_input_pipe_is_blocked() {
        let mut command = Command::new("/usr/bin/sleep");
        command.arg("30");
        let start = std::time::Instant::now();
        let error = run(
            command,
            Some(vec![0; 1024 * 1024]),
            Duration::from_millis(150),
        )
        .unwrap_err();
        assert!(error.contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sends_input_and_collects_output() {
        let output = run(
            Command::new("/usr/bin/cat"),
            Some(b"mesh test\n".to_vec()),
            Duration::from_secs(3),
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"mesh test\n");
    }

    #[tokio::test]
    async fn rejects_output_over_the_limit() {
        let reader = tokio::io::repeat(0).take(u64::try_from(MAX_OUTPUT_BYTES).unwrap() + 1);
        let error = read_bounded(reader).await.unwrap_err();
        assert!(error.to_string().contains("size limit"));
    }
}
