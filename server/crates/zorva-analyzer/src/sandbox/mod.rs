//! Sandbox backends that run one analysis in one disposable VM.
//!
//! The [`SandboxBackend`] trait hides the VM monitor. Each [`RunHandle`] owns
//! all host resources of one run. The cleanup runs in `destroy`, and also when
//! a handle is dropped, so an aborted task cannot leave a VM or plaintext.

pub mod firecracker;
pub mod host;
pub mod jailer;
pub mod qemu;
mod shared;
pub mod start_helper;

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use rustix::process::{Pid, Signal, kill_process_group};
use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Child;
use uuid::Uuid;
use zorva_core::deep_scan::Sha256Hex;

use crate::images::VerifiedImage;
use jailer::SlotGuard;

pub use firecracker::FirecrackerBackend;
pub use host::{
    FirecrackerBinaries, HostPaths, HostState, Monitor, detect_backend, dynamic_gate, host_state,
    isolate_cpu_set,
};
pub use qemu::{QemuBackend, QemuBinary};
pub use shared::{BackendOptions, remove_stale_runs};

/// File in the run directory with the error output of the VM monitor.
pub const MONITOR_LOG: &str = "monitor.log";
/// File in the run directory with the serial console of the guest.
pub const SERIAL_LOG: &str = "serial.log";

const MONITOR_LOG_TAIL_BYTES: usize = 2048;
const CGROUP_REMOVE_ATTEMPTS: u32 = 50;
const CGROUP_REMOVE_DELAY: Duration = Duration::from_millis(20);

/// Sandbox error.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// A value in the run specification is not valid.
    #[error("invalid run specification: {0}")]
    InvalidSpec(String),
    /// All run slots are in use.
    #[error("no free sandbox slot")]
    NoFreeSlot,
    /// The host cannot run the backend.
    #[error("the sandbox backend is not available: {}", .0.join("; "))]
    Unavailable(Vec<String>),
    /// File system access failed.
    #[error("cannot access {path}: {source}")]
    Io {
        /// Path of the failed operation.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The VM monitor process failed.
    #[error("the VM monitor failed: {0}")]
    Process(#[source] io::Error),
}

/// A verified image that is ready for runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedImage {
    /// Guest kernel.
    pub kernel: PathBuf,
    /// Read-only root file system.
    pub rootfs: PathBuf,
    /// Image version for the report.
    pub version: String,
    /// SHA-256 of the verified manifest.
    pub manifest_sha256: Sha256Hex,
}

/// Network of one VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAttachment {
    /// Path of the network namespace.
    pub namespace: PathBuf,
    /// Name of the tap device in the namespace.
    pub tap: String,
}

/// Parameters of one VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSpec {
    /// Unique run identifier.
    pub run_id: Uuid,
    /// Guest image.
    pub image: PreparedImage,
    /// Raw disk with the plaintext sample.
    pub sample_disk: PathBuf,
    /// Exact sample size in bytes.
    pub sample_size: u64,
    /// Signatures disk of a static run.
    pub signatures_disk: Option<PathBuf>,
    /// Size of the writable scratch disk in bytes.
    pub scratch_bytes: u64,
    /// vCPU count.
    pub vcpus: u32,
    /// Memory in MiB.
    pub memory_mib: u32,
    /// Host CPUs for the VM, for example `36-39`.
    pub cpu_set: Option<String>,
    /// Network of the run. `None` gives a VM without a network device.
    pub network: Option<NetworkAttachment>,
    /// Vsock port on which the host listens for the guest agent.
    pub vsock_port: u32,
}

/// Result of [`SandboxBackend::wait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    /// The VM stopped before the time limit.
    Exited {
        /// `true` when the VM monitor reported no error.
        success: bool,
    },
    /// The time limit ended the VM.
    TimedOut,
}

/// A VM monitor that runs analysis VMs.
#[async_trait]
pub trait SandboxBackend: Send + Sync {
    /// Checks that a verified image can be used by runs.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError`] when an image file is not usable.
    async fn prepare(&self, image: &VerifiedImage) -> Result<PreparedImage, SandboxError>;

    /// Starts one VM.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError`] when the specification is not valid, no slot is
    /// free, or the VM monitor cannot start. No resource stays after an error.
    async fn start(&self, spec: RunSpec) -> Result<RunHandle, SandboxError>;

    /// Waits until the VM stops, and kills it at the time limit.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError`] when the process status cannot be read.
    async fn wait(
        &self,
        handle: &mut RunHandle,
        limit: Duration,
    ) -> Result<RunOutcome, SandboxError> {
        handle.wait(limit).await
    }

    /// Kills the VM and removes all its host resources.
    async fn destroy(&self, handle: RunHandle) {
        handle.destroy().await;
    }
}

/// Host resources of one run.
#[derive(Debug)]
pub(crate) struct RunResources {
    pub(crate) run_dir: PathBuf,
    pub(crate) cgroup: Option<PathBuf>,
    /// Keeps the UID of the run reserved until the cleanup is complete.
    #[expect(dead_code, reason = "the drop of the guard frees the slot")]
    pub(crate) slot: Option<SlotGuard>,
}

impl RunResources {
    /// Kills all processes in the control group and removes it with the run
    /// directory.
    fn remove(&self) {
        if let Some(cgroup) = &self.cgroup {
            remove_cgroup(cgroup);
        }
        match fs::remove_dir_all(&self.run_dir) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                tracing::error!(path = %self.run_dir.display(), %error, "cannot remove a run directory");
            }
            _ => {}
        }
    }
}

impl Drop for RunResources {
    fn drop(&mut self) {
        self.remove();
    }
}

pub(crate) fn remove_cgroup(path: &Path) {
    let kill = fs::OpenOptions::new()
        .write(true)
        .open(path.join("cgroup.kill"))
        .and_then(|mut file| file.write_all(b"1"));
    if let Err(error) = kill
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), %error, "cannot kill a control group");
    }
    // The kernel removes killed processes from the group with a short delay.
    for attempt in 1..=CGROUP_REMOVE_ATTEMPTS {
        match fs::remove_dir(path) {
            Err(error) if error.kind() == io::ErrorKind::ResourceBusy => {
                if attempt == CGROUP_REMOVE_ATTEMPTS {
                    tracing::error!(path = %path.display(), %error, "cannot remove a control group");
                } else {
                    std::thread::sleep(CGROUP_REMOVE_DELAY);
                }
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                tracing::error!(path = %path.display(), %error, "cannot remove a control group");
                return;
            }
            _ => return,
        }
    }
}

/// A running VM and its host resources.
#[derive(Debug)]
pub struct RunHandle {
    run_id: Uuid,
    // Fields drop in this order: the process must stop before the cleanup.
    process: ProcessGroup,
    listener: UnixListener,
    resources: RunResources,
}

impl RunHandle {
    /// Makes a handle for a process that leads its own process group.
    #[must_use]
    pub fn new(run_id: Uuid, child: Child, listener: UnixListener, run_dir: PathBuf) -> Self {
        Self::with_resources(
            run_id,
            child,
            listener,
            RunResources {
                run_dir,
                cgroup: None,
                slot: None,
            },
        )
    }

    pub(crate) fn with_resources(
        run_id: Uuid,
        child: Child,
        listener: UnixListener,
        resources: RunResources,
    ) -> Self {
        Self {
            run_id,
            process: ProcessGroup(child),
            listener,
            resources,
        }
    }

    /// Run identifier.
    #[must_use]
    pub fn run_id(&self) -> Uuid {
        self.run_id
    }

    /// Directory with all files of the run.
    #[must_use]
    pub fn run_dir(&self) -> &Path {
        &self.resources.run_dir
    }

    /// Process ID of the VM monitor, or `None` after it stopped.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.process.0.id()
    }

    /// Accepts the connection of the guest agent.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the socket fails or the VM monitor stops
    /// before the connection.
    pub async fn connect(&mut self) -> io::Result<UnixStream> {
        tokio::select! {
            connection = self.listener.accept() => Ok(connection?.0),
            status = self.process.0.wait() => Err(io::Error::other(format!(
                "it stopped before the guest connected: {}",
                status?
            ))),
        }
    }

    /// Returns the end of the VM monitor error output. The guest cannot write
    /// to this output.
    #[must_use]
    pub fn monitor_log(&self) -> String {
        let bytes = fs::read(self.run_dir().join(MONITOR_LOG)).unwrap_or_default();
        let start = bytes.len().saturating_sub(MONITOR_LOG_TAIL_BYTES);
        String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
    }

    async fn wait(&mut self, limit: Duration) -> Result<RunOutcome, SandboxError> {
        if let Ok(status) = tokio::time::timeout(limit, self.process.0.wait()).await {
            let success = status.map_err(SandboxError::Process)?.success();
            return Ok(RunOutcome::Exited { success });
        }
        self.process.kill();
        self.process.0.wait().await.map_err(SandboxError::Process)?;
        Ok(RunOutcome::TimedOut)
    }

    async fn destroy(mut self) {
        self.process.kill();
        if let Err(error) = self.process.0.wait().await {
            tracing::error!(run_id = %self.run_id, %error, "cannot wait for a VM monitor");
        }
        // The cleanup deletes large files and can wait for the kernel.
        if let Err(error) = tokio::task::spawn_blocking(move || drop(self)).await {
            tracing::error!(%error, "the sandbox cleanup failed");
        }
    }
}

/// A child process that leads its own process group.
#[derive(Debug)]
struct ProcessGroup(Child);

impl ProcessGroup {
    fn kill(&self) {
        // The ID is `None` after the process was reaped. The kernel can then
        // give the same ID to a different process.
        let Some(pid) = self
            .0
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw)
        else {
            return;
        };
        if let Err(error) = kill_process_group(pid, Signal::KILL) {
            tracing::warn!(%error, "cannot kill a process group");
        }
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.kill();
    }
}
