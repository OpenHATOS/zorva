//! Start of a VM monitor that has no `jailer`.
//!
//! The service starts this helper as root in a new process. The helper joins the control group
//! and the network namespace of the run, sets the limits and then becomes the VM monitor. Thus,
//! the VM monitor never runs without its limits.

use std::fs::{self, File};
use std::io;
use std::os::fd::AsFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::Command;

use rustix::process::{Resource, Rlimit, geteuid, setrlimit};
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

/// Settings of the helper.
#[derive(Debug, Clone, clap::Args)]
pub struct StartOptions {
    /// Control group of the run.
    #[arg(long)]
    pub cgroup: PathBuf,
    /// Network namespace of the run.
    #[arg(long)]
    pub network_namespace: Option<PathBuf>,
    /// Largest file that the VM monitor can write, in bytes.
    #[arg(long)]
    pub max_file_size: u64,
    /// Number of files that the VM monitor can open.
    #[arg(long)]
    pub max_open_files: u64,
    /// Program with its arguments.
    #[arg(last = true, required = true)]
    pub command: Vec<std::ffi::OsString>,
}

/// Applies the limits and replaces this process with the VM monitor.
///
/// # Errors
///
/// Returns an I/O error when a limit or the start fails. It does not return after a start.
pub fn run(options: &StartOptions) -> io::Result<()> {
    let step = |name: &str, error: io::Error| io::Error::other(format!("{name}: {error}"));
    // `0` is the process that writes.
    fs::write(options.cgroup.join("cgroup.procs"), "0")
        .map_err(|error| step("cannot join the control group", error))?;
    if let Some(path) = &options.network_namespace {
        File::open(path)
            .and_then(|namespace| {
                move_into_link_name_space(namespace.as_fd(), Some(LinkNameSpaceType::Network))
                    .map_err(Into::into)
            })
            .map_err(|error| step("cannot join the network namespace", error))?;
    }
    for (resource, limit) in [
        (Resource::Fsize, options.max_file_size),
        (Resource::Nofile, options.max_open_files),
        // A core file could contain the plaintext sample.
        (Resource::Core, 0),
    ] {
        let limit = Rlimit {
            current: Some(limit),
            maximum: Some(limit),
        };
        setrlimit(resource, limit).map_err(|error| step("cannot set a limit", error.into()))?;
    }
    let error = command(options, geteuid().is_root())?.exec();
    Err(step("cannot start the VM monitor", error))
}

/// Returns the command that replaces this process.
fn command(options: &StartOptions, root: bool) -> io::Result<Command> {
    let (program, arguments) = options
        .command
        .split_first()
        .ok_or_else(|| io::Error::other("there is no program"))?;
    // A VM without a network gets an empty network namespace. Thus, a sample that controls the VM
    // monitor cannot connect to the host. Only root can make the namespace, and only root can
    // start a real VM monitor here, because it changes its user.
    let mut command = if options.network_namespace.is_none() && root {
        let mut command = Command::new("unshare");
        command.args(["--net", "--"]).arg(program);
        command
    } else {
        Command::new(program)
    };
    command.args(arguments);
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_without_a_network_cannot_use_the_network_of_the_host() {
        let options = |network_namespace: Option<&str>| StartOptions {
            cgroup: "/cgroup".into(),
            network_namespace: network_namespace.map(Into::into),
            max_file_size: 1,
            max_open_files: 1,
            command: ["/usr/bin/qemu", "-nodefaults"].map(Into::into).to_vec(),
        };
        let words = |options: &StartOptions, root| {
            let command = command(options, root).unwrap();
            std::iter::once(command.get_program())
                .chain(command.get_args())
                .map(|word| word.to_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            words(&options(None), true),
            ["unshare", "--net", "--", "/usr/bin/qemu", "-nodefaults"]
        );
        let direct = ["/usr/bin/qemu", "-nodefaults"];
        assert_eq!(words(&options(Some("/proc/7/fd/3")), true), direct);
        assert_eq!(words(&options(None), false), direct);
    }
}
