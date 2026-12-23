//! Parts that all backends use.

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Child;
use uuid::Uuid;

use super::host::parse_cpu_list;
use super::jailer::{
    JailPaths, PARENT_CGROUP, create_private_dir, create_writable_file, io_error, place_sample,
    place_shared_file,
};
use super::{MONITOR_LOG, PreparedImage, RunSpec, SERIAL_LOG, SandboxError, remove_cgroup};
use crate::images::VerifiedImage;

pub(super) const KERNEL_FILE: &str = "vmlinux";
pub(super) const ROOTFS_FILE: &str = "rootfs.ext4";
pub(super) const SAMPLE_FILE: &str = "sample.raw";
pub(super) const SIGNATURES_FILE: &str = "signatures.ext4";
pub(super) const SCRATCH_FILE: &str = "scratch.raw";
/// Each VM has its own network namespace, so all VMs can use one address.
pub(super) const GUEST_MAC: &str = "06:00:0a:4d:00:02";
const MAX_VCPUS: u32 = 32;
/// Linux limit for the path of a Unix socket, without the final zero byte.
const MAX_SOCKET_PATH: usize = 107;
const MAX_LOG_BYTES: u64 = 1024 * 1024;

/// Host settings of a backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendOptions {
    /// Directory for the jails. It must be on the file system of the images
    /// to share them without a copy.
    pub jail_base: PathBuf,
    /// Mount point of the cgroup v2 hierarchy.
    pub cgroup_root: PathBuf,
    /// First UID and GID for the run slots.
    pub uid_base: u32,
    /// Number of run slots.
    pub slots: u32,
}

/// Checks the values of a run that go to the VM monitor.
pub(super) fn check_spec(spec: &RunSpec) -> Result<(), SandboxError> {
    if !(1..=MAX_VCPUS).contains(&spec.vcpus) {
        return Err(SandboxError::InvalidSpec(format!(
            "the vCPU count {} is not between 1 and {MAX_VCPUS}",
            spec.vcpus
        )));
    }
    if let Some(cpus) = &spec.cpu_set
        && parse_cpu_list(cpus).is_none_or(|cpus| cpus.is_empty())
    {
        return Err(SandboxError::InvalidSpec(format!(
            "`{cpus}` is not a CPU list"
        )));
    }
    Ok(())
}

pub(super) fn check_socket_path(socket: &Path) -> Result<(), SandboxError> {
    let length = socket.as_os_str().len();
    if length > MAX_SOCKET_PATH {
        return Err(SandboxError::Unavailable(vec![format!(
            "the state directory path is too long: a VM socket path has {length} bytes, but the limit is {MAX_SOCKET_PATH}"
        )]));
    }
    Ok(())
}

/// Makes the directory with the runs of one VM monitor.
pub(super) fn make_runs_dir(dir: &Path) -> Result<(), SandboxError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|error| io_error(dir, error))
}

pub(super) fn prepare_image(image: &VerifiedImage) -> Result<PreparedImage, SandboxError> {
    for path in [&image.kernel, &image.rootfs] {
        let metadata = fs::symlink_metadata(path).map_err(|error| io_error(path, error))?;
        if !metadata.is_file() {
            return Err(SandboxError::InvalidSpec(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
    }
    Ok(PreparedImage {
        kernel: image.kernel.clone(),
        rootfs: image.rootfs.clone(),
        version: image.version.clone(),
        manifest_sha256: image.manifest_sha256.clone(),
    })
}

/// Puts the kernel and the disks of a run into its root directory.
pub(super) fn fill_jail(spec: &RunSpec, paths: &JailPaths, uid: u32) -> Result<(), SandboxError> {
    let root = &paths.root;
    create_private_dir(root)?;
    place_shared_file(&spec.image.kernel, &root.join(KERNEL_FILE), uid)?;
    place_shared_file(&spec.image.rootfs, &root.join(ROOTFS_FILE), uid)?;
    if let Some(disk) = &spec.signatures_disk {
        place_shared_file(disk, &root.join(SIGNATURES_FILE), uid)?;
    }
    place_sample(
        &spec.sample_disk,
        spec.sample_size,
        &root.join(SAMPLE_FILE),
        uid,
    )?;
    create_writable_file(&root.join(SCRATCH_FILE), scratch_size(spec), uid)
}

/// Size of the scratch disk, which is also the limit for each file of the VM monitor.
///
/// QEMU rounds the size of a disk up to full sectors. Without full sectors in the file, the limit
/// would prevent a write to the last sector.
pub(super) fn scratch_size(spec: &RunSpec) -> u64 {
    spec.scratch_bytes.next_multiple_of(4096)
}

/// Removes the VMs and files that an earlier process left.
///
/// This does not need Firecracker or KVM, so the service can do it before all
/// other steps.
///
/// # Errors
///
/// Returns [`SandboxError`] when a directory cannot be read or removed.
pub fn remove_stale_runs(jail_base: &Path, cgroup_root: &Path) -> Result<(), SandboxError> {
    // The first level has the name of the VM monitor.
    for programs in read_dir_or_empty(jail_base)? {
        if !programs.is_dir() {
            continue;
        }
        for run in read_dir_or_empty(&programs)? {
            let Some(id) = run
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| Uuid::try_parse(name).is_ok())
            else {
                continue;
            };
            tracing::warn!(run = id, "removing a run of an earlier process");
            remove_cgroup(&cgroup_root.join(PARENT_CGROUP).join(id));
            fs::remove_dir_all(&run).map_err(|error| io_error(&run, error))?;
        }
    }
    Ok(())
}

fn read_dir_or_empty(dir: &Path) -> Result<Vec<PathBuf>, SandboxError> {
    match fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<_>>()
            .map_err(|error| io_error(dir, error)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(io_error(dir, error)),
    }
}

/// Saves the serial console and the error output of a VM monitor.
pub(super) fn save_logs(child: &mut Child, run_dir: &Path) {
    if let Some(output) = child.stdout.take() {
        tokio::spawn(save_output(output, run_dir.join(SERIAL_LOG)));
    }
    if let Some(output) = child.stderr.take() {
        tokio::spawn(save_output(output, run_dir.join(MONITOR_LOG)));
    }
}

/// Saves the first part of an output and discards the rest. The guest controls
/// the serial console, so the size must have a limit, and the pipe must stay
/// open so that the VM monitor does not block.
async fn save_output(mut output: impl AsyncRead + Unpin, path: PathBuf) {
    let result = async {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .await?;
        tokio::io::copy(&mut (&mut output).take(MAX_LOG_BYTES), &mut file).await?;
        file.flush().await
    }
    .await;
    if let Err(error) = result {
        tracing::warn!(path = %path.display(), %error, "cannot save a run log");
    }
    let _ = tokio::io::copy(&mut output, &mut tokio::io::sink()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_run_log_has_a_size_limit_and_the_output_does_not_block() {
        let path = std::env::temp_dir().join(format!("zorva-log-{}", Uuid::new_v4()));
        let (mut writer, reader) = tokio::io::duplex(4096);
        let save = tokio::spawn(save_output(reader, path.clone()));
        let chunk = vec![b'x'; 64 * 1024];
        for _ in 0..32 {
            writer.write_all(&chunk).await.unwrap();
        }
        drop(writer);
        save.await.unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), MAX_LOG_BYTES);
        fs::remove_file(path).unwrap();
    }
}
