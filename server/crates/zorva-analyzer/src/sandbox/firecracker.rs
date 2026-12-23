//! Firecracker backend.

use std::io;
use std::os::unix::fs::chown;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio::process::Command;
use uuid::Uuid;

use super::jailer::{
    JailPaths, PARENT_CGROUP, Slots, create_private_dir, create_writable_file, io_error,
    jailer_args, write_read_only,
};
use super::shared::{
    BackendOptions, GUEST_MAC, KERNEL_FILE, ROOTFS_FILE, SAMPLE_FILE, SCRATCH_FILE,
    SIGNATURES_FILE, check_socket_path, check_spec, fill_jail, make_runs_dir, prepare_image,
    save_logs,
};
use super::{
    FirecrackerBinaries, PreparedImage, RunHandle, RunResources, RunSpec, SandboxBackend,
    SandboxError,
};
use crate::images::VerifiedImage;

/// Configuration file name in the jail.
pub(crate) const CONFIG_FILE: &str = "config.json";

const VSOCK_FILE: &str = "v.sock";
const LOG_FILE: &str = "firecracker.log";
const BOOT_ARGS: &str = "init=/sbin/zorva-init console=ttyS0 reboot=k panic=1 pci=off";
/// Guest context ID. Each VM has its own socket, so all VMs can use one ID.
const GUEST_CID: u32 = 3;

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
        check_socket_path(&socket)?;
        make_runs_dir(&options.jail_base.join(&exec_name))?;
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
    check_spec(spec)?;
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
        prepare_image(image)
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
            fill_jail(&spec, &paths, uid)?;
            create_writable_file(&paths.root.join(LOG_FILE), 0, uid)?;
            write_read_only(&paths.root.join(CONFIG_FILE), config.as_bytes(), uid)?;
            Ok::<_, SandboxError>((spec, paths, resources))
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
        save_logs(&mut child, &paths.run_dir);
        Ok(RunHandle::with_resources(
            spec.run_id,
            child,
            listener,
            resources,
        ))
    }
}
