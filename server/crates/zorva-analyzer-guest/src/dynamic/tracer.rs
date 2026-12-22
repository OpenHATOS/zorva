//! Tracer processes.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};

use super::trace::BPFTRACE_PROGRAM;
use crate::init::GUEST_PATH;

const START_TIMEOUT: Duration = Duration::from_secs(20);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(50);
const MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

/// Output of a tracer.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TracerOutput {
    /// Records.
    pub text: String,
    /// The reason when the records are not complete.
    pub problem: Option<String>,
}

/// A `bpftrace` process that records the control group of the sample.
pub struct Bpftrace {
    child: Child,
    output: Arc<Mutex<Vec<u8>>>,
    errors: Arc<Mutex<Vec<u8>>>,
    readers: Vec<JoinHandle<()>>,
}

impl Bpftrace {
    /// Starts the tracer and waits until its probes are active.
    ///
    /// # Errors
    ///
    /// Returns the reason when the probes do not become active.
    pub fn start() -> Result<Self, String> {
        let mut child = Command::new("bpftrace")
            .args(["-B", "line", "-e", BPFTRACE_PROGRAM])
            .env_clear()
            .env("PATH", GUEST_PATH)
            .env("BPFTRACE_MAX_STRLEN", "1024")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("cannot start bpftrace: {error}"))?;
        let output = Arc::new(Mutex::new(Vec::new()));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let mut readers = Vec::new();
        if let Some(pipe) = child.stdout.take() {
            readers.push(collect(pipe, output.clone()));
        }
        if let Some(pipe) = child.stderr.take() {
            readers.push(collect(pipe, errors.clone()));
        }
        let mut tracer = Self {
            child,
            output,
            errors,
            readers,
        };
        let deadline = Instant::now() + START_TIMEOUT;
        while !text(&tracer.output).lines().any(|line| line == "ready") {
            let stopped = !matches!(tracer.child.try_wait(), Ok(None));
            if stopped || Instant::now() >= deadline {
                let _ = tracer.child.kill();
                let _ = tracer.child.wait();
                return Err(format!(
                    "bpftrace did not become ready: {}",
                    text(&tracer.errors).trim()
                ));
            }
            std::thread::sleep(POLL);
        }
        Ok(tracer)
    }

    /// Stops the tracer after the sample.
    #[must_use]
    pub fn finish(mut self) -> TracerOutput {
        // The sample can get root in the VM and stop the tracer.
        let stopped_early = !matches!(self.child.try_wait(), Ok(None));
        let mut ended = false;
        if !stopped_early {
            let pid = i32::try_from(self.child.id()).ok().and_then(Pid::from_raw);
            if let Some(pid) = pid {
                let _ = kill_process(pid, Signal::INT);
            }
            let deadline = Instant::now() + STOP_TIMEOUT;
            let mut status = self.child.try_wait();
            while matches!(status, Ok(None)) && Instant::now() < deadline {
                std::thread::sleep(POLL);
                status = self.child.try_wait();
            }
            ended = matches!(status, Ok(Some(status)) if status.success());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
        let text = text(&self.output);
        let errors = self::text(&self.errors);
        TracerOutput {
            problem: problem(stopped_early, ended, text.len(), &errors),
            text,
        }
    }
}

/// Finds out if the records are complete.
fn problem(stopped_early: bool, ended: bool, bytes: usize, errors: &str) -> Option<String> {
    if stopped_early {
        return Some(format!(
            "bpftrace stopped before the sample: {}",
            errors.trim()
        ));
    }
    // A stopped process keeps the signal for later.
    if !ended {
        return Some("bpftrace did not end normally, so records can be missing".to_owned());
    }
    if bytes >= MAX_OUTPUT_BYTES {
        return Some("the sample made too many records".to_owned());
    }
    errors
        .lines()
        .find(|line| line.contains("Lost "))
        .map(str::to_owned)
}

fn text(buffer: &Mutex<Vec<u8>>) -> String {
    let bytes = buffer.lock().unwrap_or_else(PoisonError::into_inner);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Reads until the end, but keeps only the first part. A full pipe would stop
/// the tracer.
fn collect(mut pipe: impl Read + Send + 'static, buffer: Arc<Mutex<Vec<u8>>>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut chunk = vec![0; 64 * 1024];
        while let Ok(length) = pipe.read(&mut chunk) {
            if length == 0 {
                return;
            }
            let mut bytes = buffer.lock().unwrap_or_else(PoisonError::into_inner);
            let free = MAX_OUTPUT_BYTES - bytes.len();
            bytes.extend_from_slice(&chunk[..length.min(free)]);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_with_a_gap_are_not_complete() {
        assert_eq!(problem(false, true, 100, "Attached 4 probes\n"), None);
        for (stopped, ended, bytes, errors, text) in [
            (true, false, 100, "", "stopped before the sample"),
            (false, false, 100, "", "did not end"),
            (false, true, MAX_OUTPUT_BYTES, "", "too many"),
            (
                false,
                true,
                100,
                "WARNING: Lost 12 events\n",
                "Lost 12 events",
            ),
        ] {
            let problem = problem(stopped, ended, bytes, errors).unwrap();
            assert!(problem.contains(text), "{problem}");
        }
    }
}
