//! PID 1 of the analysis VM.
//!
//! The root file system is read-only. Init mounts the kernel file systems, the
//! signatures disk and a new scratch file system, then starts the agent.

use std::ffi::CString;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

use rustix::io::Errno;
use rustix::mount::MountFlags;
use rustix::process::{Pid, WaitOptions};
use rustix::system::RebootCommand;
use thiserror::Error;

/// Block device with the read-only signatures.
pub const SIGNATURES_DEVICE: &str = "/dev/vdc";
/// Block device for the writable scratch file system.
pub const SCRATCH_DEVICE: &str = "/dev/vdd";
/// Mount point of the signatures.
pub const SIGNATURES_DIR: &str = "/signatures";
/// Mount point of the scratch file system.
pub const SCRATCH_DIR: &str = "/work";
/// Scratch device of the dynamic image, which has no signatures disk.
pub const DYNAMIC_SCRATCH_DEVICE: &str = "/dev/vdc";
/// Writable part of the root file system in the dynamic image. It has only new
/// and changed files.
pub const OVERLAY_UPPER_DIR: &str = "/work/upper";
/// Fixed program search path in the guest.
pub const GUEST_PATH: &str = "/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin";

/// Init error.
#[derive(Debug, Error)]
#[error("init step `{step}` failed: {message}")]
pub struct InitError {
    /// Step that failed.
    pub step: String,
    /// Reason for the failure.
    pub message: String,
}

/// One step that prepares the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitStep {
    /// Mount a file system.
    Mount {
        /// Device or file system name.
        source: &'static str,
        /// Mount point.
        target: &'static str,
        /// File system type.
        fstype: &'static str,
        /// Mount flags.
        flags: MountFlags,
        /// File system options.
        data: &'static str,
    },
    /// Make a directory if it does not exist.
    MakeDir(&'static str),
    /// Make a symbolic link if it does not exist.
    Symlink {
        /// Value of the link.
        target: &'static str,
        /// Path of the link.
        link: &'static str,
    },
    /// Make an ext4 file system on a device.
    MakeExt4(&'static str),
    /// Show a directory at a second path.
    Bind {
        /// Directory.
        source: &'static str,
        /// Second path.
        target: &'static str,
    },
    /// Set the mode of a directory.
    SetMode(&'static str, u32),
    /// Change the root directory of init and of all later processes.
    ChangeRoot(&'static str),
}

impl std::fmt::Display for InitStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mount { target, .. } => write!(f, "mount {target}"),
            Self::MakeDir(path) => write!(f, "mkdir {path}"),
            Self::Symlink { link, .. } => write!(f, "symlink {link}"),
            Self::MakeExt4(device) => write!(f, "mkfs.ext4 {device}"),
            Self::Bind { target, .. } => write!(f, "bind {target}"),
            Self::SetMode(path, _) => write!(f, "chmod {path}"),
            Self::ChangeRoot(path) => write!(f, "chroot {path}"),
        }
    }
}

/// Operations of the guest system. Tests replace the kernel.
pub trait GuestSystem {
    /// Applies one step.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the step fails.
    fn apply(&mut self, step: &InitStep) -> std::io::Result<()>;
}

/// The real guest system.
#[derive(Debug, Default)]
pub struct LinuxGuest;

/// Returns the steps in the order in which init applies them.
#[must_use]
pub fn init_steps() -> Vec<InitStep> {
    let private = MountFlags::NOSUID | MountFlags::NODEV;
    let kernel = private | MountFlags::NOEXEC;
    let mount = |source, target, fstype, flags, data| InitStep::Mount {
        source,
        target,
        fstype,
        flags,
        data,
    };
    vec![
        mount("proc", "/proc", "proc", kernel, ""),
        mount("sysfs", "/sys", "sysfs", kernel, ""),
        mount(
            "devtmpfs",
            "/dev",
            "devtmpfs",
            MountFlags::NOSUID,
            "mode=0755",
        ),
        InitStep::MakeDir("/dev/pts"),
        mount(
            "devpts",
            "/dev/pts",
            "devpts",
            MountFlags::NOSUID | MountFlags::NOEXEC,
            "mode=0620,ptmxmode=0666",
        ),
        InitStep::Symlink {
            target: "/proc/self/fd",
            link: "/dev/fd",
        },
        InitStep::Symlink {
            target: "/proc/self/fd/0",
            link: "/dev/stdin",
        },
        InitStep::Symlink {
            target: "/proc/self/fd/1",
            link: "/dev/stdout",
        },
        InitStep::Symlink {
            target: "/proc/self/fd/2",
            link: "/dev/stderr",
        },
        mount("tmpfs", "/run", "tmpfs", private, "mode=0755"),
        mount("tmpfs", "/tmp", "tmpfs", private, "mode=1777"),
        InitStep::MakeExt4(SCRATCH_DEVICE),
        mount(SCRATCH_DEVICE, SCRATCH_DIR, "ext4", private, ""),
        mount(
            SIGNATURES_DEVICE,
            SIGNATURES_DIR,
            "ext4",
            kernel | MountFlags::RDONLY,
            "",
        ),
    ]
}

/// Returns the steps for the dynamic image.
///
/// The sample gets a writable copy of the root file system. The kernel file
/// systems are mounted in the copy, and `/tmp` and `/run` stay in it, so that
/// the scan finds all files that the sample writes.
#[must_use]
pub fn dynamic_init_steps() -> Vec<InitStep> {
    let private = MountFlags::NOSUID | MountFlags::NODEV;
    let kernel = private | MountFlags::NOEXEC;
    let mount = |source, target, fstype, flags, data| InitStep::Mount {
        source,
        target,
        fstype,
        flags,
        data,
    };
    let link = |target, link| InitStep::Symlink { target, link };
    vec![
        mount("proc", "/proc", "proc", kernel, ""),
        mount(
            "devtmpfs",
            "/dev",
            "devtmpfs",
            MountFlags::NOSUID,
            "mode=0755",
        ),
        InitStep::MakeExt4(DYNAMIC_SCRATCH_DEVICE),
        mount(DYNAMIC_SCRATCH_DEVICE, SCRATCH_DIR, "ext4", private, ""),
        InitStep::SetMode(SCRATCH_DIR, 0o700),
        InitStep::MakeDir(OVERLAY_UPPER_DIR),
        InitStep::MakeDir("/work/work"),
        InitStep::MakeDir("/work/root"),
        mount(
            "overlay",
            "/work/root",
            "overlay",
            MountFlags::empty(),
            "lowerdir=/,upperdir=/work/upper,workdir=/work/work",
        ),
        mount("proc", "/work/root/proc", "proc", kernel, ""),
        mount("sysfs", "/work/root/sys", "sysfs", kernel, ""),
        mount("cgroup2", "/work/root/sys/fs/cgroup", "cgroup2", kernel, ""),
        mount(
            "tracefs",
            "/work/root/sys/kernel/tracing",
            "tracefs",
            kernel,
            "",
        ),
        mount(
            "devtmpfs",
            "/work/root/dev",
            "devtmpfs",
            MountFlags::NOSUID,
            "mode=0755",
        ),
        InitStep::MakeDir("/work/root/dev/pts"),
        mount(
            "devpts",
            "/work/root/dev/pts",
            "devpts",
            MountFlags::NOSUID | MountFlags::NOEXEC,
            "mode=0620,ptmxmode=0666",
        ),
        link("/proc/self/fd", "/work/root/dev/fd"),
        link("/proc/self/fd/0", "/work/root/dev/stdin"),
        link("/proc/self/fd/1", "/work/root/dev/stdout"),
        link("/proc/self/fd/2", "/work/root/dev/stderr"),
        link("/tmp", "/work/root/dev/shm"),
        InitStep::Bind {
            source: SCRATCH_DIR,
            target: "/work/root/work",
        },
        InitStep::ChangeRoot("/work/root"),
    ]
}

/// Applies all steps and stops at the first failure.
///
/// # Errors
///
/// Returns [`InitError`] with the step that failed.
pub fn prepare_guest(system: &mut impl GuestSystem, steps: Vec<InitStep>) -> Result<(), InitError> {
    for step in steps {
        system.apply(&step).map_err(|error| InitError {
            step: step.to_string(),
            message: error.to_string(),
        })?;
    }
    Ok(())
}

impl GuestSystem for LinuxGuest {
    fn apply(&mut self, step: &InitStep) -> std::io::Result<()> {
        match step {
            InitStep::Mount {
                source,
                target,
                fstype,
                flags,
                data,
            } => {
                let data = CString::new(*data).map_err(std::io::Error::other)?;
                match rustix::mount::mount(*source, *target, *fstype, *flags, data.as_c_str()) {
                    // The kernel can mount devtmpfs before it starts init.
                    Err(Errno::BUSY) if *fstype == "devtmpfs" => Ok(()),
                    result => Ok(result?),
                }
            }
            InitStep::MakeDir(path) => ignore_existing(std::fs::create_dir(path)),
            InitStep::Symlink { target, link } => {
                ignore_existing(std::os::unix::fs::symlink(target, link))
            }
            InitStep::Bind { source, target } => Ok(rustix::mount::mount_bind(*source, *target)?),
            InitStep::SetMode(path, mode) => {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode))
            }
            InitStep::ChangeRoot(path) => {
                rustix::process::chroot(*path)?;
                std::env::set_current_dir("/")
            }
            InitStep::MakeExt4(device) => {
                // The scratch disk lives for one run, so it needs no journal.
                let output = Command::new("mkfs.ext4")
                    .args(["-q", "-F", "-m", "0", "-O", "^has_journal", device])
                    .env("PATH", GUEST_PATH)
                    .output()?;
                if output.status.success() {
                    Ok(())
                } else {
                    Err(std::io::Error::other(format!(
                        "{}: {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr).trim()
                    )))
                }
            }
        }
    }
}

fn ignore_existing(result: std::io::Result<()>) -> std::io::Result<()> {
    match result {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        other => other,
    }
}

/// Starts `command` and reaps all child processes until it exits.
///
/// Orphans of the static tools become children of PID 1, so init must reap
/// them.
///
/// # Errors
///
/// Returns an I/O error when the command cannot start or the wait fails.
pub fn supervise(command: &mut Command) -> std::io::Result<bool> {
    let child = Pid::from_child(&command.spawn()?);
    loop {
        match rustix::process::wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) if pid == child => {
                return Ok(status.exit_status() == Some(0));
            }
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// Writes all data and restarts the VM. Firecracker exits on a guest restart.
///
/// # Errors
///
/// Returns an I/O error when the kernel refuses the restart.
pub fn restart() -> std::io::Result<()> {
    rustix::fs::sync();
    Ok(rustix::system::reboot(RebootCommand::Restart)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeGuest {
        applied: Vec<InitStep>,
        fail_at: Option<&'static str>,
    }

    impl GuestSystem for FakeGuest {
        fn apply(&mut self, step: &InitStep) -> std::io::Result<()> {
            if self.fail_at.is_some_and(|name| step.to_string() == name) {
                return Err(std::io::Error::other("bad device"));
            }
            self.applied.push(step.clone());
            Ok(())
        }
    }

    fn position(steps: &[InitStep], name: &str) -> usize {
        steps
            .iter()
            .position(|step| step.to_string() == name)
            .unwrap_or_else(|| panic!("missing step {name}"))
    }

    #[test]
    fn steps_that_need_a_file_system_run_after_its_mount() {
        let mut guest = FakeGuest::default();
        prepare_guest(&mut guest, init_steps()).unwrap();
        let steps = guest.applied;
        for (first, second) in [
            ("mount /proc", "symlink /dev/fd"),
            ("mount /dev", "symlink /dev/fd"),
            ("mount /dev", "symlink /dev/stdin"),
            ("mount /dev", "symlink /dev/stdout"),
            ("mount /dev", "symlink /dev/stderr"),
            ("mount /dev", "mkdir /dev/pts"),
            ("mkdir /dev/pts", "mount /dev/pts"),
            ("mount /dev", "mount /signatures"),
            ("mount /dev", "mkfs.ext4 /dev/vdd"),
            ("mkfs.ext4 /dev/vdd", "mount /work"),
        ] {
            assert!(
                position(&steps, first) < position(&steps, second),
                "{first} must run before {second}"
            );
        }
        for name in ["mount /sys", "mount /run", "mount /tmp"] {
            position(&steps, name);
        }
    }

    #[test]
    fn the_dynamic_image_has_a_writable_root_that_the_scan_can_read() {
        let steps = dynamic_init_steps();
        for (first, second) in [
            ("mkfs.ext4 /dev/vdc", "mount /work"),
            ("mount /work", "mkdir /work/upper"),
            ("mkdir /work/upper", "mount /work/root"),
            ("mkdir /work/work", "mount /work/root"),
            ("mount /work/root", "mount /work/root/proc"),
            ("mount /work/root", "mount /work/root/dev"),
            ("mount /work/root/sys", "mount /work/root/sys/fs/cgroup"),
            (
                "mount /work/root/sys",
                "mount /work/root/sys/kernel/tracing",
            ),
            ("mount /work/root", "bind /work/root/work"),
            ("chmod /work", "chroot /work/root"),
        ] {
            assert!(
                position(&steps, first) < position(&steps, second),
                "{first} must run before {second}"
            );
        }
        assert_eq!(steps.last(), Some(&InitStep::ChangeRoot("/work/root")));
        // Files in a `tmpfs` are not in the writable directory of the overlay.
        assert!(!steps.iter().any(|step| matches!(
            step,
            InitStep::Mount {
                fstype: "tmpfs",
                ..
            }
        )));
        let overlay = &steps[position(&steps, "mount /work/root")];
        let InitStep::Mount { data, flags, .. } = overlay else {
            panic!("not a mount");
        };
        assert!(data.contains("upperdir=/work/upper"), "{data}");
        // `sudo` must work for the sample.
        assert!(!flags.contains(MountFlags::NOSUID));
    }

    #[test]
    fn signatures_are_read_only_and_not_executable() {
        let steps = init_steps();
        let InitStep::Mount { source, flags, .. } = &steps[position(&steps, "mount /signatures")]
        else {
            panic!("not a mount");
        };
        assert_eq!(*source, SIGNATURES_DEVICE);
        assert!(flags.contains(MountFlags::RDONLY | MountFlags::NOEXEC | MountFlags::NOSUID));
    }

    #[test]
    fn a_failed_step_stops_init_and_names_the_step() {
        let mut guest = FakeGuest {
            fail_at: Some("mkfs.ext4 /dev/vdd"),
            ..FakeGuest::default()
        };
        let error = prepare_guest(&mut guest, init_steps()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "init step `mkfs.ext4 /dev/vdd` failed: bad device"
        );
        assert!(
            guest
                .applied
                .iter()
                .all(|step| step.to_string() != "mount /work")
        );
    }
}
