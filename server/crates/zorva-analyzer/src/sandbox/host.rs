//! Detection of the backend and of the CPU side-channel state of the host.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::process::Command;

use super::jailer::PARENT_CGROUP;
use super::{
    BackendOptions, FirecrackerBackend, QemuBackend, QemuBinary, SandboxBackend, SandboxError,
};
use crate::config::{BackendChoice, SandboxConfig};

/// Firecracker release whose guest configuration the images use.
pub const IMAGE_FIRECRACKER_VERSION: &str = "1.19.0";

const FIRECRACKER: &str = "firecracker";
const QEMU: &str = "qemu-system-x86_64";
/// Older versions cannot change the root directory together with the other options.
const MIN_QEMU: (u32, u32) = (8, 2);
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CPU: u32 = 8191;

/// Kernel interfaces of the host. Tests use other directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    /// CPU directory in sysfs.
    pub cpu_dir: PathBuf,
    /// Mount point of the cgroup v2 hierarchy.
    pub cgroup_root: PathBuf,
    /// KVM device.
    pub kvm: PathBuf,
}

impl Default for HostPaths {
    fn default() -> Self {
        Self {
            cpu_dir: PathBuf::from("/sys/devices/system/cpu"),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            kvm: PathBuf::from("/dev/kvm"),
        }
    }
}

/// Firecracker programs of the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirecrackerBinaries {
    /// Firecracker program.
    pub firecracker: PathBuf,
    /// `jailer` program.
    pub jailer: PathBuf,
    /// Version of both programs, for example `1.19.0`.
    pub version: String,
}

impl FirecrackerBinaries {
    /// Returns a note when the version differs from the version that the guest
    /// images use.
    #[must_use]
    pub fn version_note(&self) -> Option<String> {
        (self.version != IMAGE_FIRECRACKER_VERSION).then(|| {
            format!(
                "Firecracker {} is installed, but the guest images are made for {IMAGE_FIRECRACKER_VERSION}",
                self.version
            )
        })
    }
}

/// CPU state of the host for the service status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostState {
    /// Configured CPUs for the analysis VMs.
    pub cpu_set: Option<String>,
    /// `true` when no other workload shares a core with the analysis VMs.
    pub cpu_set_isolated: bool,
    /// Vulnerability lines that show an exposure.
    pub smt_exposure: Vec<String>,
}

/// VM monitor that the service uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Monitor {
    /// Firecracker with `jailer`.
    Firecracker(FirecrackerBinaries),
    /// QEMU.
    Qemu(QemuBinary),
}

impl Monitor {
    /// Name for the service status.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Firecracker(_) => "firecracker",
            Self::Qemu(_) => "qemu",
        }
    }

    /// Version for the service status.
    #[must_use]
    pub fn version(&self) -> &str {
        match self {
            Self::Firecracker(binaries) => &binaries.version,
            Self::Qemu(qemu) => &qemu.version,
        }
    }

    /// Returns a note for the service log.
    #[must_use]
    pub fn note(&self) -> Option<String> {
        match self {
            Self::Firecracker(binaries) => binaries.version_note(),
            Self::Qemu(_) => Some(
                "QEMU runs the analysis VMs. Firecracker gives a sample fewer ways to attack the host"
                    .to_owned(),
            ),
        }
    }

    /// Makes the backend. `helper` is the `zorva-analyzer` program.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError`] when the jail directory cannot be made.
    pub fn into_backend(
        self,
        options: BackendOptions,
        helper: PathBuf,
    ) -> Result<Arc<dyn SandboxBackend>, SandboxError> {
        Ok(match self {
            Self::Firecracker(binaries) => Arc::new(FirecrackerBackend::new(binaries, options)?),
            Self::Qemu(qemu) => Arc::new(QemuBackend::new(qemu, helper, options)?),
        })
    }
}

/// Finds the VM monitor and checks KVM access.
///
/// QEMU is only used without a configuration for it when there is no Firecracker program. A
/// Firecracker installation with an error is not a reason to use more device code.
///
/// # Errors
///
/// Returns [`SandboxError::Unavailable`] with all reasons.
pub async fn detect_backend(
    config: &SandboxConfig,
    paths: &HostPaths,
) -> Result<Monitor, SandboxError> {
    let search = std::env::var_os("PATH").unwrap_or_default();
    let configured = [&config.firecracker_path, &config.jailer_path].map(Option::as_deref);
    match config.backend {
        BackendChoice::Qemu => detect_qemu(config, paths).await,
        BackendChoice::Auto if !has_firecracker(configured, &search) => detect_qemu(config, paths)
            .await
            .map_err(|error| match error {
                SandboxError::Unavailable(mut problems) => {
                    problems.insert(0, not_installed(FIRECRACKER));
                    SandboxError::Unavailable(problems)
                }
                error => error,
            }),
        BackendChoice::Auto | BackendChoice::Firecracker => detect_firecracker(config, paths).await,
    }
}

/// Without KVM, QEMU would run the VM in its own code. The QEMU project does not see that as a
/// protection against a guest.
fn kvm_problem(paths: &HostPaths) -> Option<String> {
    let error = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&paths.kvm)
        .err()?;
    Some(format!("cannot open {}: {error}", paths.kvm.display()))
}

async fn detect_qemu(config: &SandboxConfig, paths: &HostPaths) -> Result<Monitor, SandboxError> {
    let mut problems = Vec::from_iter(kvm_problem(paths));
    let (path, version) = match find_program(QEMU, config.qemu_path.as_deref()).await {
        Ok(found) => found,
        Err(problem) => {
            problems.push(problem);
            return Err(SandboxError::Unavailable(problems));
        }
    };
    let qemu = QemuBinary { path, version };
    let (major, minor) = MIN_QEMU;
    if qemu.release() < Some(MIN_QEMU) {
        problems.push(format!(
            "QEMU {} is installed, but version {major}.{minor} or later is necessary",
            qemu.version
        ));
    }
    match program_output(&qemu.path, &["-machine", "help"]).await {
        Ok(machines) if machines.lines().any(|line| line.starts_with("microvm ")) => {}
        Ok(_) => problems.push(format!(
            "{} does not have the machine type `microvm`",
            qemu.path.display()
        )),
        Err(problem) => problems.push(problem),
    }
    if !problems.is_empty() {
        return Err(SandboxError::Unavailable(problems));
    }
    Ok(Monitor::Qemu(qemu))
}

async fn detect_firecracker(
    config: &SandboxConfig,
    paths: &HostPaths,
) -> Result<Monitor, SandboxError> {
    let mut problems = Vec::from_iter(kvm_problem(paths));
    let firecracker = find_program(FIRECRACKER, config.firecracker_path.as_deref()).await;
    let jailer = find_program("jailer", config.jailer_path.as_deref()).await;
    let (firecracker, jailer) = match (firecracker, jailer) {
        (Ok(firecracker), Ok(jailer)) => (firecracker, jailer),
        (firecracker, jailer) => {
            problems.extend([firecracker.err(), jailer.err()].into_iter().flatten());
            return Err(SandboxError::Unavailable(problems));
        }
    };
    if firecracker.1 != jailer.1 {
        problems.push(format!(
            "Firecracker {} and jailer {} must have the same version",
            firecracker.1, jailer.1
        ));
    }
    // `jailer` refuses other names.
    if !firecracker
        .0
        .file_name()
        .is_some_and(|name| name.to_string_lossy().contains("firecracker"))
    {
        problems.push(format!(
            "the file name of {} must contain `firecracker`",
            firecracker.0.display()
        ));
    }
    if !problems.is_empty() {
        return Err(SandboxError::Unavailable(problems));
    }
    Ok(Monitor::Firecracker(FirecrackerBinaries {
        firecracker: firecracker.0,
        jailer: jailer.0,
        version: firecracker.1,
    }))
}

/// Tells whether the operator installed a part of Firecracker.
fn has_firecracker(configured: [Option<&Path>; 2], search: &OsStr) -> bool {
    // A link to a removed program is also a part of an installation.
    configured.iter().any(Option::is_some)
        || std::env::split_paths(search).any(|dir| {
            [FIRECRACKER, "jailer"]
                .iter()
                .any(|name| fs::symlink_metadata(dir.join(name)).is_ok_and(|file| !file.is_dir()))
        })
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

fn not_installed(name: &str) -> String {
    format!("{name} is not installed")
}

/// Starts a program that only prints text.
async fn program_output(path: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(VERSION_TIMEOUT, output)
        .await
        .map_err(|_| format!("{} {} did not stop", path.display(), args.join(" ")))?
        .map_err(|error| format!("cannot start {}: {error}", path.display()))?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn find_program(name: &str, configured: Option<&Path>) -> Result<(PathBuf, String), String> {
    let path = match configured {
        Some(path) => path.to_path_buf(),
        None => find_in_path(name).ok_or_else(|| not_installed(name))?,
    };
    // `jailer` uses the resolved file name for its directories.
    let path = fs::canonicalize(&path)
        .map_err(|error| format!("cannot find {}: {error}", path.display()))?;
    let output = program_output(&path, &["--version"]).await?;
    let version = parse_version(name, &output)
        .ok_or_else(|| format!("{} did not report a {name} version", path.display()))?;
    Ok((path, version))
}

fn parse_version(name: &str, output: &str) -> Option<String> {
    let line = output.lines().next()?.trim();
    if name == QEMU {
        // For example `QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1)`.
        let version = line.strip_prefix("QEMU emulator version ")?;
        return version.split_whitespace().next().map(ToOwned::to_owned);
    }
    let (program, version) = line.split_once(" v")?;
    (program.eq_ignore_ascii_case(name) && version.starts_with(|c: char| c.is_ascii_digit()))
        .then(|| version.to_owned())
}

/// Reads the CPU state of the host.
#[must_use]
pub fn host_state(config: &SandboxConfig, paths: &HostPaths) -> HostState {
    HostState {
        cpu_set: config.cpus.clone(),
        cpu_set_isolated: config
            .cpus
            .as_deref()
            .is_some_and(|cpus| cpu_set_is_isolated(cpus, paths)),
        smt_exposure: smt_exposure(&paths.cpu_dir.join("vulnerabilities")),
    }
}

/// Reserves the configured CPUs for the analysis VMs. Without `sandbox.cpus`
/// this does nothing.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the kernel refuses a setting. It accepts
/// some settings that have no effect, so call [`host_state`] after this.
pub fn isolate_cpu_set(config: &SandboxConfig, paths: &HostPaths) -> Result<(), SandboxError> {
    let Some(cpus) = &config.cpus else {
        return Ok(());
    };
    let write = |path: PathBuf, value: &str| {
        fs::write(&path, value).map_err(|source| SandboxError::Io { path, source })
    };
    write(paths.cgroup_root.join("cgroup.subtree_control"), "+cpuset")?;
    let group = paths.cgroup_root.join(PARENT_CGROUP);
    match fs::create_dir(&group) {
        Err(source) if source.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(SandboxError::Io {
                path: group,
                source,
            });
        }
        _ => {}
    }
    write(group.join("cpuset.cpus"), cpus)?;
    write(group.join("cpuset.cpus.exclusive"), cpus)?;
    write(group.join("cpuset.cpus.partition"), "isolated")
}

/// Decides if the host can start samples (RFC-0010-R21).
///
/// # Errors
///
/// Returns the reason when a sample in a VM could read data of other programs.
pub fn dynamic_gate(config: &SandboxConfig, state: &HostState) -> Result<(), String> {
    if state.smt_exposure.is_empty() || state.cpu_set_isolated || config.accept_smt_risk {
        return Ok(());
    }
    Err("Dynamic runs stopped: isolate the VM CPU set or accept the risk".to_owned())
}

fn smt_exposure(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return vec!["the kernel does not report CPU vulnerabilities".to_owned()];
    };
    let mut lines: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let text = fs::read_to_string(entry.path()).ok()?;
            let text = text.trim();
            is_exposed(text).then(|| format!("{}: {text}", entry.file_name().to_string_lossy()))
        })
        .collect();
    lines.sort();
    lines
}

/// A line that names SMT is an exposure unless it says that SMT is safe.
fn is_exposed(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.contains("vulnerable")
        || (text.contains("smt")
            && !["smt disabled", "smt mitigated", "smt enabled with stibp"]
                .iter()
                .any(|safe| text.contains(safe)))
}

/// Checks the conditions of RFC-0010 section 6.9. A valid cpuset partition has
/// exclusive CPUs: the kernel shows `invalid` when another control group can
/// use them.
fn cpu_set_is_isolated(cpus: &str, paths: &HostPaths) -> bool {
    let read = |path: PathBuf| fs::read_to_string(path).ok();
    let group = paths.cgroup_root.join(PARENT_CGROUP);
    let Some(cpus) = parse_cpu_list(cpus).filter(|cpus| !cpus.is_empty()) else {
        return false;
    };
    let partition = read(group.join("cpuset.cpus.partition"));
    let effective = read(group.join("cpuset.cpus.effective"))
        .as_deref()
        .and_then(parse_cpu_list);
    matches!(
        partition.as_deref().map(str::trim),
        Some("isolated" | "root")
    ) && effective.as_ref() == Some(&cpus)
        && cpus.iter().all(|cpu| {
            read(
                paths
                    .cpu_dir
                    .join(format!("cpu{cpu}/topology/thread_siblings_list")),
            )
            .as_deref()
            .and_then(parse_cpu_list)
            .is_some_and(|siblings| siblings.is_subset(&cpus))
        })
}

/// Parses a kernel CPU list, for example `0,2-3`.
pub(crate) fn parse_cpu_list(text: &str) -> Option<BTreeSet<u32>> {
    let mut cpus = BTreeSet::new();
    let text = text.trim();
    if text.is_empty() {
        return Some(cpus);
    }
    for part in text.split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last) = (first.parse::<u32>().ok()?, last.parse::<u32>().ok()?);
        if first > last || last > MAX_CPU {
            return None;
        }
        cpus.extend(first..=last);
    }
    Some(cpus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_of_firecracker_is_an_installation() {
        let dir = std::env::temp_dir().join(format!("zorva-host-{}", uuid::Uuid::new_v4()));
        let installed = |name: &str| {
            let bin = dir.join(name);
            std::fs::create_dir_all(&bin).unwrap();
            // A link to a removed version.
            std::os::unix::fs::symlink("/missing/program", bin.join(name)).unwrap();
            has_firecracker([None, None], bin.as_os_str())
        };
        assert!(!installed("qemu-system-x86_64"));
        let path = Some(Path::new("/opt/program"));
        let found = [
            installed("firecracker"),
            installed("jailer"),
            has_firecracker([path, None], dir.as_os_str()),
            has_firecracker([None, path], dir.as_os_str()),
        ];
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found, [true; 4]);
    }

    #[test]
    fn cpu_lists_are_parsed_and_bad_lists_are_rejected() {
        assert_eq!(
            parse_cpu_list("0,2-4\n"),
            Some(BTreeSet::from([0, 2, 3, 4]))
        );
        assert_eq!(parse_cpu_list(""), Some(BTreeSet::new()));
        for bad in ["4-2", "a", "1,", "0-4294967295", "1 --uid 0"] {
            assert_eq!(parse_cpu_list(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_version_comes_from_the_first_line() {
        assert_eq!(
            parse_version("firecracker", "Firecracker v1.13.1\n\n2026 exiting v9\n").as_deref(),
            Some("1.13.1")
        );
        assert_eq!(
            parse_version(
                QEMU,
                "QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.10)\nCopyright\n"
            )
            .as_deref(),
            Some("8.2.2")
        );
        assert_eq!(parse_version(QEMU, "Firecracker v1.13.1\n"), None);
        assert_eq!(parse_version("jailer", "Firecracker v1.13.1\n"), None);
        assert_eq!(parse_version("jailer", "usage: jailer\n"), None);
    }

    #[test]
    fn only_exposed_vulnerability_lines_are_reported() {
        for exposed in [
            "Vulnerable: No microcode",
            "Mitigation: Clear CPU buffers; SMT vulnerable",
            "Mitigation: Clear CPU buffers; SMT Host state unknown",
        ] {
            assert!(is_exposed(exposed), "{exposed}");
        }
        for safe in [
            "Not affected",
            "Mitigation: Clear CPU buffers; SMT disabled",
            "Mitigation: Safe RET",
            "Mitigation: untrained return thunk; SMT enabled with STIBP protection",
        ] {
            assert!(!is_exposed(safe), "{safe}");
        }
    }
}
