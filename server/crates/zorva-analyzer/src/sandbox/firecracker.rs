//! Firecracker backend.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, chown};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::process::Command;
use uuid::Uuid;

use super::host::parse_cpu_list;
use super::jailer::{
    JailPaths, PARENT_CGROUP, Slots, create_private_dir, create_writable_file, io_error,
    jailer_args, place_sample, place_shared_file, write_read_only,
};
use super::{
    FirecrackerBinaries, MONITOR_LOG, PreparedImage, RunHandle, RunResources, RunSpec, SERIAL_LOG,
    SandboxBackend, SandboxError, remove_cgroup,
};
use crate::images::VerifiedImage;

/// Configuration file name in the jail.
pub(crate) const CONFIG_FILE: &str = "config.json";

const KERNEL_FILE: &str = "vmlinux";
const ROOTFS_FILE: &str = "rootfs.ext4";
const SAMPLE_FILE: &str = "sample.raw";
const SIGNATURES_FILE: &str = "signatures.ext4";
const SCRATCH_FILE: &str = "scratch.raw";
const VSOCK_FILE: &str = "v.sock";
const LOG_FILE: &str = "firecracker.log";
const BOOT_ARGS: &str = "init=/sbin/zorva-init console=ttyS0 reboot=k panic=1 pci=off";
/// Guest context ID. Each VM has its own socket, so all VMs can use one ID.
const GUEST_CID: u32 = 3;
/// Each VM has its own network namespace, so all VMs can use one address.
const GUEST_MAC: &str = "06:00:0a:4d:00:02";
const MAX_VCPUS: u32 = 32;
/// Linux limit for the path of a Unix socket, without the final zero byte.
const MAX_SOCKET_PATH: usize = 107;
const MAX_LOG_BYTES: u64 = 1024 * 1024;

/// Host settings of the Firecracker backend.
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

/// Runs analysis VMs with Firecracker under `jailer`.
#[derive(Debug)]
pub struct FirecrackerBackend {
    binaries: FirecrackerBinaries,
    exec_name: String,
    options: BackendOptions,
    slots: Arc<Slots>,
}

impl FirecrackerBackend {
    /// Makes the backend.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError`] when the jail directory cannot be made.
    pub fn new(
        binaries: FirecrackerBinaries,
        options: BackendOptions,
    ) -> Result<Self, SandboxError> {
        let exec_name = binaries
            .firecracker
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                SandboxError::Unavailable(vec!["the Firecracker path has no file name".to_owned()])
            })?
            .to_owned();
        let jail = JailPaths::new(&options.jail_base, &exec_name, Uuid::nil());
        let socket = socket_path(&jail, zorva_analyzer_guest::protocol::AGENT_PORT);
        let length = socket.as_os_str().len();
        if length > MAX_SOCKET_PATH {
            return Err(SandboxError::Unavailable(vec![format!(
                "the state directory path is too long: a VM socket path has {length} bytes, but the limit is {MAX_SOCKET_PATH}"
            )]));
        }
        let runs = options.jail_base.join(&exec_name);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&runs)
            .map_err(|error| io_error(&runs, error))?;
        Ok(Self {
            slots: Slots::new(options.uid_base, options.slots),
            binaries,
            exec_name,
            options,
        })
    }

    fn cgroup(&self, id: &str) -> PathBuf {
        self.options.cgroup_root.join(PARENT_CGROUP).join(id)
    }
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
    // The first level has the name of the Firecracker program.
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

/// Firecracker connects to this host socket when the guest connects to `port`.
fn socket_path(paths: &JailPaths, port: u32) -> PathBuf {
    paths.root.join(format!("{VSOCK_FILE}_{port}"))
}

/// Returns the Firecracker configuration for one run. All paths are relative
/// to the root directory of the jail.
///
/// # Errors
///
/// Returns [`SandboxError`] when a value is not valid.
pub fn firecracker_config(spec: &RunSpec) -> Result<Value, SandboxError> {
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
    let drive = |id: &str, path: &str, read_only: bool| {
        json!({
            "drive_id": id,
            "path_on_host": path,
            "is_root_device": id == "rootfs",
            "is_read_only": read_only,
        })
    };
    // The guest finds the disks by their order. The scratch disk is vdd in a
    // static run, and vdc in a dynamic run, which has no signatures disk.
    let mut drives = vec![
        drive("rootfs", ROOTFS_FILE, true),
        drive("sample", SAMPLE_FILE, true),
    ];
    if spec.signatures_disk.is_some() {
        drives.push(drive("signatures", SIGNATURES_FILE, true));
    }
    drives.push(drive("scratch", SCRATCH_FILE, false));
    let mut config = json!({
        "boot-source": {
            "kernel_image_path": KERNEL_FILE,
            "boot_args": BOOT_ARGS,
        },
        "machine-config": {
            "vcpu_count": spec.vcpus,
            "mem_size_mib": spec.memory_mib,
        },
        "drives": drives,
        "vsock": {
            "guest_cid": GUEST_CID,
            "uds_path": VSOCK_FILE,
        },
        "logger": {
            "log_path": LOG_FILE,
            "level": "Warning",
        },
    });
    if let Some(network) = &spec.network {
        config["network-interfaces"] = json!([{
            "iface_id": "eth0",
            "guest_mac": GUEST_MAC,
            "host_dev_name": network.tap,
        }]);
    }
    Ok(config)
}

#[async_trait]
impl SandboxBackend for FirecrackerBackend {
    async fn prepare(&self, image: &VerifiedImage) -> Result<PreparedImage, SandboxError> {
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

    async fn start(&self, spec: RunSpec) -> Result<RunHandle, SandboxError> {
        let config = firecracker_config(&spec)?.to_string();
        let slot = self.slots.reserve().ok_or(SandboxError::NoFreeSlot)?;
        let uid = slot.uid;
        let paths = JailPaths::new(&self.options.jail_base, &self.exec_name, spec.run_id);
        // A second run with the same ID must not remove the first run.
        create_private_dir(&paths.run_dir)?;
        let resources = RunResources {
            run_dir: paths.run_dir.clone(),
            cgroup: Some(self.cgroup(&paths.id)),
            slot: Some(slot),
        };

        let (spec, paths, resources) = tokio::task::spawn_blocking(move || {
            fill_jail(&spec, &paths, &config, uid).map(|()| (spec, paths, resources))
        })
        .await
        .map_err(|error| SandboxError::Process(io::Error::other(error)))??;

        let socket = socket_path(&paths, spec.vsock_port);
        let listener = UnixListener::bind(&socket)
            .and_then(|listener| {
                chown(&socket, Some(uid), Some(uid))?;
                Ok(listener)
            })
            .map_err(|error| io_error(&socket, error))?;

        let mut child = Command::new(&self.binaries.jailer)
            .args(jailer_args(
                &spec,
                &paths,
                &self.options.jail_base,
                &self.binaries.firecracker,
                uid,
            ))
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .map_err(SandboxError::Process)?;
        if let Some(output) = child.stdout.take() {
            tokio::spawn(save_output(output, paths.run_dir.join(SERIAL_LOG)));
        }
        if let Some(output) = child.stderr.take() {
            tokio::spawn(save_output(output, paths.run_dir.join(MONITOR_LOG)));
        }
        Ok(RunHandle::with_resources(
            spec.run_id,
            child,
            listener,
            resources,
        ))
    }
}

fn fill_jail(
    spec: &RunSpec,
    paths: &JailPaths,
    config: &str,
    uid: u32,
) -> Result<(), SandboxError> {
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
    create_writable_file(&root.join(SCRATCH_FILE), spec.scratch_bytes, uid)?;
    create_writable_file(&root.join(LOG_FILE), 0, uid)?;
    write_read_only(&root.join(CONFIG_FILE), config.as_bytes(), uid)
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
