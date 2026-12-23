//! QEMU backend for hosts without Firecracker.
//!
//! It uses the machine type `microvm`, which has no PCI, USB or graphics devices. QEMU starts as
//! root to open its files. Before it starts the VM, it changes its root directory to an empty
//! directory and its user to the user of the run.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::net::UnixListener;
use tokio::process::Command;
use uuid::Uuid;
use zorva_analyzer_guest::protocol::{AGENT_PORT_NAME, SERIAL_AGENT_ARGUMENT};

use super::jailer::{
    JailPaths, MAX_OPEN_FILES, PARENT_CGROUP, Slots, create_private_dir, io_error, vm_limits,
};
use super::shared::{
    BackendOptions, GUEST_MAC, KERNEL_FILE, ROOTFS_FILE, SAMPLE_FILE, SCRATCH_FILE,
    SIGNATURES_FILE, check_socket_path, check_spec, fill_jail, make_runs_dir, prepare_image,
    save_logs, scratch_size,
};
use super::{PreparedImage, RunHandle, RunResources, RunSpec, SandboxBackend, SandboxError};
use crate::images::VerifiedImage;

/// Directory of the runs below the jail directory.
const RUNS_DIR: &str = "qemu";
/// Empty root directory of QEMU.
const EMPTY_DIR: &str = "empty";
const AGENT_SOCKET: &str = "agent.sock";
/// QEMU can use 64 threads for the disks, and one for each vCPU.
const MAX_PROCESSES: u32 = 128;

/// QEMU program of the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuBinary {
    /// Path of `qemu-system-x86_64`.
    pub path: PathBuf,
    /// Version, for example `10.1.2`.
    pub version: String,
}

impl QemuBinary {
    /// Major and minor version.
    pub(crate) fn release(&self) -> Option<(u32, u32)> {
        let mut parts = self.version.split('.').map(str::parse);
        Some((parts.next()?.ok()?, parts.next()?.ok()?))
    }

    /// Returns the option that changes the user. QEMU 9.1 has a new option, and later versions
    /// do not have the old one.
    fn user_option(&self, uid: u32) -> [String; 2] {
        let user = format!("{uid}:{uid}");
        if self.release() >= Some((9, 1)) {
            ["-run-with".to_owned(), format!("user={user}")]
        } else {
            ["-runas".to_owned(), user]
        }
    }
}

/// Runs analysis VMs with QEMU and KVM.
#[derive(Debug)]
pub struct QemuBackend {
    qemu: QemuBinary,
    helper: PathBuf,
    options: BackendOptions,
    slots: Arc<Slots>,
}

impl QemuBackend {
    /// Makes the backend. `helper` is the `zorva-analyzer` program.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError`] when the jail directory cannot be made.
    pub fn new(
        qemu: QemuBinary,
        helper: PathBuf,
        options: BackendOptions,
    ) -> Result<Self, SandboxError> {
        let paths = JailPaths::new(&options.jail_base, RUNS_DIR, Uuid::nil());
        check_socket_path(&paths.root.join(AGENT_SOCKET))?;
        make_runs_dir(&options.jail_base.join(RUNS_DIR))?;
        Ok(Self {
            slots: Slots::new(options.uid_base, options.slots),
            qemu,
            helper,
            options,
        })
    }
}

/// Returns a path as a value in an option of QEMU. A comma would start a new value.
fn value(path: &Path) -> Result<String, SandboxError> {
    path.to_str()
        .map(|path| path.replace(',', ",,"))
        .ok_or_else(|| {
            SandboxError::InvalidSpec(format!("the path {} is not UTF-8 text", path.display()))
        })
}

/// Returns the QEMU arguments for one run.
///
/// # Errors
///
/// Returns [`SandboxError`] when a value is not valid.
pub fn qemu_args(
    qemu: &QemuBinary,
    spec: &RunSpec,
    paths: &JailPaths,
    uid: u32,
) -> Result<Vec<String>, SandboxError> {
    check_spec(spec)?;
    let file = |name: &str| value(&paths.root.join(name));
    let mut args: Vec<String> = [
        "-nodefaults",
        "-no-user-config",
        "-no-reboot",
        "-display",
        "none",
        "-monitor",
        "none",
        "-machine",
        // The kernel of the guest finds the disks only with ACPI.
        "microvm,accel=kvm,acpi=on,pcie=off,usb=off,pit=off,pic=off,mem-merge=off,dump-guest-core=off",
        "-cpu",
        "host,vmx=off,svm=off,pmu=off",
        // `spawn` prevents each new program, and the filter prevents new privileges. QEMU needs
        // `elevateprivileges` itself to remove its privileges.
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=allow,spawn=deny,resourcecontrol=deny",
        "-chardev",
        "stdio,id=console,signal=off",
        "-serial",
        "chardev:console",
        "-append",
    ]
    .map(str::to_owned)
    .to_vec();
    args.push(format!(
        "root=/dev/vda ro init=/sbin/zorva-init console=ttyS0 reboot=t panic=-1 {SERIAL_AGENT_ARGUMENT}"
    ));
    let mut option = |name: &str, value: String| args.extend([name.to_owned(), value]);
    option("-kernel", kernel_path(paths)?);
    option("-smp", spec.vcpus.to_string());
    option("-m", format!("{}M", spec.memory_mib));
    option(
        "-run-with",
        format!("chroot={}", value(&paths.run_dir.join(EMPTY_DIR))?),
    );
    let [name, user] = qemu.user_option(uid);
    option(&name, user);

    // The guest finds the disks by their order.
    let mut drives = vec![("rootfs", ROOTFS_FILE, "on"), ("sample", SAMPLE_FILE, "on")];
    if spec.signatures_disk.is_some() {
        drives.push(("signatures", SIGNATURES_FILE, "on"));
    }
    drives.push(("scratch", SCRATCH_FILE, "off"));
    for (id, name, read_only) in drives {
        // Parallel runs share the read-only disks.
        option(
            "-blockdev",
            format!(
                "driver=raw,node-name={id},read-only={read_only},file.driver=file,file.locking=off,file.filename={}",
                file(name)?
            ),
        );
        option("-device", format!("virtio-blk-device,drive={id}"));
    }
    if let Some(network) = &spec.network {
        option(
            "-netdev",
            format!(
                "tap,id=net,ifname={},script=no,downscript=no",
                value(Path::new(&network.tap))?
            ),
        );
        option(
            "-device",
            format!("virtio-net-device,netdev=net,mac={GUEST_MAC}"),
        );
    }
    option(
        "-chardev",
        format!("socket,id=agent,path={}", file(AGENT_SOCKET)?),
    );
    option("-device", "virtio-serial-device".to_owned());
    option(
        "-device",
        format!("virtserialport,chardev=agent,name={AGENT_PORT_NAME}"),
    );
    Ok(args)
}

fn kernel_path(paths: &JailPaths) -> Result<String, SandboxError> {
    let path = paths.root.join(KERNEL_FILE);
    path.to_str().map(ToOwned::to_owned).ok_or_else(|| {
        SandboxError::InvalidSpec(format!("the path {} is not UTF-8 text", path.display()))
    })
}

/// Makes the control group of a run with its limits.
fn make_cgroup(root: &Path, id: &str, spec: &RunSpec) -> Result<PathBuf, SandboxError> {
    let write = |path: PathBuf, value: &str| {
        fs::write(&path, value).map_err(|error| io_error(&path, error))
    };
    let parent = root.join(PARENT_CGROUP);
    let group = parent.join(id);
    match fs::create_dir(&parent) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
            return Err(io_error(&parent, error));
        }
        _ => {}
    }
    let mut controllers = "+cpu +memory +pids".to_owned();
    if spec.cpu_set.is_some() {
        controllers.push_str(" +cpuset");
    }
    for dir in [root, &parent] {
        write(dir.join("cgroup.subtree_control"), &controllers)?;
    }
    fs::create_dir(&group).map_err(|error| io_error(&group, error))?;
    for (name, value) in vm_limits(spec, MAX_PROCESSES) {
        write(group.join(name), &value)?;
    }
    Ok(group)
}

#[async_trait]
impl SandboxBackend for QemuBackend {
    async fn prepare(&self, image: &VerifiedImage) -> Result<PreparedImage, SandboxError> {
        prepare_image(image)
    }

    async fn start(&self, spec: RunSpec) -> Result<RunHandle, SandboxError> {
        let slot = self.slots.reserve().ok_or(SandboxError::NoFreeSlot)?;
        let uid = slot.uid;
        let paths = JailPaths::new(&self.options.jail_base, RUNS_DIR, spec.run_id);
        let args = qemu_args(&self.qemu, &spec, &paths, uid)?;
        // A second run with the same ID must not remove the first run.
        create_private_dir(&paths.run_dir)?;
        let cgroup_root = self.options.cgroup_root.clone();
        let resources = RunResources {
            run_dir: paths.run_dir.clone(),
            cgroup: Some(cgroup_root.join(PARENT_CGROUP).join(&paths.id)),
            slot: Some(slot),
        };
        let (spec, paths, resources) = tokio::task::spawn_blocking(move || {
            fill_jail(&spec, &paths, uid)?;
            create_private_dir(&paths.run_dir.join(EMPTY_DIR))?;
            make_cgroup(&cgroup_root, &paths.id, &spec)?;
            Ok::<_, SandboxError>((spec, paths, resources))
        })
        .await
        .map_err(|error| SandboxError::Process(io::Error::other(error)))??;

        // QEMU connects to this socket when it starts.
        let socket = paths.root.join(AGENT_SOCKET);
        let listener = UnixListener::bind(&socket).map_err(|error| io_error(&socket, error))?;
        let mut command = Command::new(&self.helper);
        command.arg("start-vm").arg("--cgroup");
        command.arg(cgroup_path(&resources));
        if let Some(network) = &spec.network {
            command.arg("--network-namespace").arg(&network.namespace);
        }
        let mut child = command
            .args(["--max-file-size", &scratch_size(&spec).to_string()])
            .args(["--max-open-files", &MAX_OPEN_FILES.to_string()])
            .arg("--")
            .arg(&self.qemu.path)
            .args(args.iter().map(OsString::from))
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

fn cgroup_path(resources: &RunResources) -> &Path {
    resources.cgroup.as_deref().unwrap_or(Path::new("/"))
}
