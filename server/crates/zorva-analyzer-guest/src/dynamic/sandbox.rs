//! Separation of the sample from the agent and its tracer.
//!
//! The sample can get root in the VM with `sudo`. It must not stop the tracer,
//! change the clock or write to the directory that the scan reads. Thus, it has
//! its own process, mount and control group namespaces, and its root user does
//! not have the capabilities that lead out of them. The agent also runs in a
//! changed root directory, so Linux refuses new user namespaces.

use std::io::{self, BufRead as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};

use rustix::io::Errno;
use rustix::mount::{MountFlags, UnmountFlags, mount_bind, mount_remount, unmount};
use rustix::process::{Pid, WaitOptions};

use super::results::SampleExit;

/// Program that removes the privileges and starts the sample.
pub(super) const SETPRIV: &str = "/usr/bin/setpriv";
/// First line of the output, after the preparation.
pub(super) const READY: &str = "ready";

/// Capabilities that give access to the agent, the kernel or the raw disks.
const REMOVED_CAPABILITIES: &str = "-sys_admin,-sys_time,-sys_ptrace,-sys_module,-sys_boot,\
-sys_rawio,-sys_chroot,-mknod,-dac_read_search,-bpf,-perfmon,-mac_admin,-mac_override";
/// The scan directory, the control groups and the trace files of the kernel.
const HIDDEN_MOUNTS: &[&str] = &["/work", "/sys/kernel/tracing", "/sys/fs/cgroup"];
/// With `/proc/sys/kernel/core_pattern`, the kernel starts a program outside of
/// the namespaces.
const READ_ONLY: &[&str] = &["/proc/sys", "/proc/sysrq-trigger", "/sys"];
const REMOVED_DEVICES: &[&str] = &["mem", "port", "kmsg", "vsock"];

/// Returns the arguments of `unshare` that start [`run`] with `argv`.
pub(super) fn command(uid: Option<u32>, argv: &[String]) -> Vec<String> {
    let mut words: Vec<String> = [
        "/usr/bin/unshare",
        "--mount",
        "--pid",
        "--cgroup",
        "--fork",
        "--kill-child",
        "--mount-proc",
        "--",
        "/usr/libexec/zorva-analyzer-guest",
        "--start-sample",
        SETPRIV,
        "--bounding-set",
        REMOVED_CAPABILITIES,
    ]
    .map(str::to_owned)
    .to_vec();
    if let Some(uid) = uid {
        let uid = uid.to_string();
        words.extend(["--reuid", &uid, "--regid", &uid, "--init-groups"].map(str::to_owned));
    }
    words.push("--".to_owned());
    words.extend_from_slice(argv);
    words
}

/// Runs as PID 1 of the sample. Writes `ready`, waits for a line, starts
/// `argv` and writes its end. Then it waits until no process of the sample
/// stays.
///
/// # Errors
///
/// Returns an I/O error when the preparation or the start fails.
pub fn run(argv: &[String]) -> io::Result<()> {
    if std::process::id() != 1 {
        return Err(io::Error::other("the sample has no process namespace"));
    }
    prepare()?;
    print(READY)?;
    io::stdin().lock().read_line(&mut String::new())?;
    let (program, arguments) = argv
        .split_first()
        .ok_or_else(|| io::Error::other("there is no command"))?;
    let child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let child = Pid::from_child(&child);
    loop {
        match rustix::process::wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) if pid == child => {
                let end = match (status.exit_status(), status.terminating_signal()) {
                    (Some(code), _) => format!("exit {code}"),
                    (None, Some(signal)) => format!("signal {signal}"),
                    (None, None) => continue,
                };
                print(&end)?;
            }
            Ok(_) | Err(Errno::INTR) => {}
            Err(Errno::CHILD) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

fn print(line: &str) -> io::Result<()> {
    let mut output = io::stdout();
    writeln!(output, "{line}")?;
    output.flush()
}

fn prepare() -> io::Result<()> {
    let step = |path: &str, error: Errno| io::Error::other(format!("{path}: {error}"));
    for path in HIDDEN_MOUNTS {
        unmount(*path, UnmountFlags::DETACH).map_err(|error| step(path, error))?;
    }
    let flags = MountFlags::BIND
        | MountFlags::RDONLY
        | MountFlags::NOSUID
        | MountFlags::NODEV
        | MountFlags::NOEXEC;
    for path in READ_ONLY {
        mount_bind(*path, *path)
            .and_then(|()| mount_remount(*path, flags, c""))
            .map_err(|error| step(path, error))?;
    }
    for entry in std::fs::read_dir("/dev")? {
        let entry = entry?;
        if is_removed_device(&entry.file_name().to_string_lossy()) {
            std::fs::remove_file(Path::new("/dev").join(entry.file_name()))?;
        }
    }
    Ok(())
}

fn is_removed_device(name: &str) -> bool {
    name.starts_with("vd") || name.starts_with("vport") || REMOVED_DEVICES.contains(&name)
}

/// Reads the end of the sample from the output of [`run`].
pub(super) fn parse_end(line: &str) -> Option<SampleExit> {
    let (kind, number) = line.trim().split_once(' ')?;
    let number = number.parse().ok()?;
    match kind {
        "exit" => Some(SampleExit::Code(number)),
        "signal" => Some(SampleExit::Signal(number)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_the_sample_is_one_line() {
        assert_eq!(parse_end("exit 3\n"), Some(SampleExit::Code(3)));
        assert_eq!(parse_end("signal 9"), Some(SampleExit::Signal(9)));
        for line in ["", READY, "exit", "exit x", "stop 1"] {
            assert_eq!(parse_end(line), None, "{line}");
        }
    }

    #[test]
    fn raw_disks_and_memory_are_removed_devices() {
        for name in ["vda", "vdc", "mem", "vsock", "vport3p1"] {
            assert!(is_removed_device(name), "{name}");
        }
        for name in ["null", "tty", "urandom", "pts"] {
            assert!(!is_removed_device(name), "{name}");
        }
    }

    #[test]
    fn a_package_manager_keeps_root_but_not_all_capabilities() {
        let argv = ["rpm".to_owned()];
        let root = command(None, &argv).join(" ");
        assert!(root.ends_with(&format!("--bounding-set {REMOVED_CAPABILITIES} -- rpm")));
        let user = command(Some(1000), &argv).join(" ");
        assert!(user.ends_with("--reuid 1000 --regid 1000 --init-groups -- rpm"));
    }
}
