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

use rustix::process::{Resource, Rlimit, setrlimit};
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
    let (program, arguments) = options
        .command
        .split_first()
        .ok_or_else(|| io::Error::other("there is no program"))?;
    let error = Command::new(program).args(arguments).exec();
    Err(step("cannot start the VM monitor", error))
}
