//! `jailer` command line, chroot files and run slots.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _, chown};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use uuid::Uuid;

use super::shared::scratch_size;
use super::{RunSpec, SandboxError};

/// Parent control group of all analysis VMs.
pub const PARENT_CGROUP: &str = "zorva-analyzer";

/// Host memory for the VM monitor in addition to the guest memory.
const MONITOR_MEMORY_MIB: u64 = 256;
const MAX_PROCESSES: u32 = 64;
pub(crate) const MAX_OPEN_FILES: u32 = 256;
const CPU_PERIOD_US: u64 = 100_000;
const SECTOR_BYTES: u64 = 512;

/// Run slots. Each slot has its own unprivileged UID and GID, so one VM
/// monitor cannot access the files or processes of another.
#[derive(Debug)]
pub(crate) struct Slots {
    uid_base: u32,
    used: Mutex<Vec<bool>>,
}

impl Slots {
    pub(crate) fn new(uid_base: u32, count: u32) -> Arc<Self> {
        Arc::new(Self {
            uid_base,
            used: Mutex::new(vec![false; count as usize]),
        })
    }

    /// Reserves a slot until the guard is dropped.
    pub(crate) fn reserve(self: &Arc<Self>) -> Option<SlotGuard> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let index = used.iter().position(|used| !used)?;
        let uid = self.uid_base.checked_add(u32::try_from(index).ok()?)?;
        used[index] = true;
        Some(SlotGuard {
            slots: Arc::clone(self),
            index,
            uid,
        })
    }
}

/// A reserved run slot.
#[derive(Debug)]
pub(crate) struct SlotGuard {
    slots: Arc<Slots>,
    index: usize,
    /// UID and GID of the slot.
    pub(crate) uid: u32,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let mut used = self
            .slots
            .used
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        used[self.index] = false;
    }
}

/// Paths of one jail. `jailer` fixes this layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailPaths {
    /// Jail identifier.
    pub id: String,
    /// Directory of the run.
    pub run_dir: PathBuf,
    /// Root directory of the VM monitor.
    pub root: PathBuf,
}

impl JailPaths {
    /// Returns the paths for a run of the program `exec_name`.
    #[must_use]
    pub fn new(base: &Path, exec_name: &str, run_id: Uuid) -> Self {
        let id = run_id.simple().to_string();
        let run_dir = base.join(exec_name).join(&id);
        let root = run_dir.join("root");
        Self { id, run_dir, root }
    }
}

/// Returns the control group settings of one run.
pub(crate) fn vm_limits(spec: &RunSpec, max_processes: u32) -> Vec<(&'static str, String)> {
    let memory_max = (u64::from(spec.memory_mib) + MONITOR_MEMORY_MIB) * 1024 * 1024;
    let mut limits = vec![
        ("memory.max", memory_max.to_string()),
        // Plaintext must not go to the swap space of the host.
        ("memory.swap.max", "0".to_owned()),
        ("pids.max", max_processes.to_string()),
        (
            "cpu.max",
            format!("{} {CPU_PERIOD_US}", u64::from(spec.vcpus) * CPU_PERIOD_US),
        ),
    ];
    if let Some(cpus) = &spec.cpu_set {
        limits.push(("cpuset.cpus", cpus.clone()));
    }
    limits
}

/// Returns the `jailer` arguments for one run.
#[must_use]
pub fn jailer_args(
    spec: &RunSpec,
    paths: &JailPaths,
    base: &Path,
    firecracker: &Path,
    uid: u32,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    let mut option = |name: &str, value: OsString| args.extend([name.into(), value]);
    option("--id", paths.id.clone().into());
    option("--exec-file", firecracker.into());
    option("--uid", uid.to_string().into());
    option("--gid", uid.to_string().into());
    option("--chroot-base-dir", base.into());
    option("--cgroup-version", "2".into());
    option("--parent-cgroup", PARENT_CGROUP.into());
    if let Some(network) = &spec.network {
        option("--netns", network.namespace.clone().into());
    }
    for (name, value) in vm_limits(spec, MAX_PROCESSES) {
        option("--cgroup", format!("{name}={value}").into());
    }
    option(
        "--resource-limit",
        format!("fsize={}", scratch_size(spec)).into(),
    );
    option(
        "--resource-limit",
        format!("no-file={MAX_OPEN_FILES}").into(),
    );
    args.extend(
        [
            "--",
            "--no-api",
            "--config-file",
            super::firecracker::CONFIG_FILE,
        ]
        .map(Into::into),
    );
    args
}

/// Makes a private directory that must not exist.
pub(crate) fn create_private_dir(path: &Path) -> Result<(), SandboxError> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| io_error(path, error))
}

/// Puts a shared read-only file into the jail.
///
/// All slots use the same image files. A hard link keeps the owner and the
/// mode of the source, so a link is only possible when the slot user can read
/// the file and cannot change it. In other cases the jail gets a copy.
pub(crate) fn place_shared_file(source: &Path, dest: &Path, uid: u32) -> Result<(), SandboxError> {
    let metadata = fs::symlink_metadata(source).map_err(|error| io_error(source, error))?;
    if !metadata.is_file() {
        return Err(SandboxError::InvalidSpec(format!(
            "{} is not a regular file",
            source.display()
        )));
    }
    let mode = metadata.permissions().mode();
    let shareable = mode & 0o004 != 0 && mode & 0o022 == 0;
    if shareable && fs::hard_link(source, dest).is_ok() {
        return Ok(());
    }
    fs::copy(source, dest).map_err(|error| io_error(source, error))?;
    give_read_only(dest, uid)
}

/// Puts the sample disk into the jail.
///
/// The sample belongs to one run, so the slot user gets the file itself and no
/// second plaintext copy exists.
pub(crate) fn place_sample(
    source: &Path,
    size: u64,
    dest: &Path,
    uid: u32,
) -> Result<(), SandboxError> {
    let metadata = fs::symlink_metadata(source).map_err(|error| io_error(source, error))?;
    if !metadata.is_file() || metadata.len() < size {
        return Err(SandboxError::InvalidSpec(format!(
            "{} is not a disk with the full sample",
            source.display()
        )));
    }
    // A block device has only full sectors. Without the padding, the guest
    // cannot read the last bytes of the sample.
    let padded = metadata.len().max(1).next_multiple_of(SECTOR_BYTES);
    if padded != metadata.len() {
        OpenOptions::new()
            .write(true)
            .open(source)
            .and_then(|file| file.set_len(padded))
            .map_err(|error| io_error(source, error))?;
    }
    fs::hard_link(source, dest).map_err(|error| io_error(dest, error))?;
    give_read_only(dest, uid)
}

/// Makes a file that only the slot user can read and write.
pub(crate) fn create_writable_file(path: &Path, size: u64, uid: u32) -> Result<(), SandboxError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|file| file.set_len(size))
        .and_then(|()| chown(path, Some(uid), Some(uid)))
        .map_err(|error| io_error(path, error))
}

/// Writes a file that only the slot user can read.
pub(crate) fn write_read_only(path: &Path, bytes: &[u8], uid: u32) -> Result<(), SandboxError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|error| io_error(path, error))?;
    give_read_only(path, uid)
}

fn give_read_only(path: &Path, uid: u32) -> Result<(), SandboxError> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o400))
        .and_then(|()| chown(path, Some(uid), Some(uid)))
        .map_err(|error| io_error(path, error))
}

pub(crate) fn io_error(path: &Path, source: std::io::Error) -> SandboxError {
    SandboxError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_parallel_run_has_its_own_uid_and_returns_it() {
        let slots = Slots::new(90_000, 2);
        let first = slots.reserve().unwrap();
        let second = slots.reserve().unwrap();
        assert_eq!((first.uid, second.uid), (90_000, 90_001));
        assert!(slots.reserve().is_none());
        drop(first);
        assert_eq!(slots.reserve().unwrap().uid, 90_000);
    }
}
