//! Start of the sample and collection of its behavior.

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Read};
use std::os::unix::fs::{PermissionsExt as _, chown};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime};

use super::launch::{SampleCommand, command};
use super::results::{DynamicRunResult, Persistence, SampleExit, SampleKind, Tracer};
use super::scan::{ScanLimits, changed_files};
use super::trace::{parse_bpftrace, parse_strace};
use super::tracer::Bpftrace;
use super::{documents, network, persistence};
use crate::client::{Analyzer, copy_sample};
use crate::init::{GUEST_PATH, OVERLAY_UPPER_DIR};
use crate::protocol::{DynamicRequest, RunRequest, Stage};
use crate::results::{MAX_RESULT_BYTES, StaticRunResult, ToolError};

/// User of the sample in the guest image.
const SAMPLE_USER: &str = "sample";
const SAMPLE_UID: u32 = 1000;
const SAMPLE_HOME: &str = "/home/sample";
const CGROUP: &str = "/sys/fs/cgroup/sample";
const STRACE_LOG: &str = "/work/strace.log";
/// Time for the processes that stay after the main process ends.
const BACKGROUND_TIME: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(50);
/// The clock for file times is behind the system clock by one timer tick.
const CLOCK_STEP: Duration = Duration::from_millis(50);
const SCAN_LIMITS: ScanLimits = ScanLimits {
    files: 20_000,
    bytes: 2 * 1024 * 1024 * 1024,
};
const MAX_SCAN_ERRORS: usize = 20;

/// Starts samples in the dynamic image.
#[derive(Debug, Default)]
pub struct SampleAnalyzer;

impl Analyzer for SampleAnalyzer {
    fn analyze(
        &mut self,
        _request: &RunRequest,
        _progress: &mut dyn FnMut(Stage),
    ) -> Result<StaticRunResult, String> {
        Err("this image has no static tools".to_owned())
    }

    fn run_sample(
        &mut self,
        request: &DynamicRequest,
        progress: &mut dyn FnMut(Stage),
    ) -> Result<DynamicRunResult, String> {
        let end = Instant::now() + sample_time(request.time_limit_secs);
        progress(Stage::CopySample);
        let home = Path::new(SAMPLE_HOME);
        let sample = copy_sample(&request.sample_device, request.sample_size, home)
            .and_then(|path| {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
                chown(&path, Some(SAMPLE_UID), Some(SAMPLE_UID))?;
                Ok(path)
            })
            .map_err(|error| format!("cannot copy the sample: {error}"))?;
        let documents = prepare_documents(&home.join("Documents"))
            .map_err(|error| format!("cannot write the documents: {error}"))?;
        if let Some(settings) = &request.network {
            network::configure(settings)?;
        }
        let command = match command(request, &sample) {
            Ok(command) => command,
            Err(reason) => {
                return Ok(DynamicRunResult {
                    exit: SampleExit::NotStarted(reason),
                    ..DynamicRunResult::default()
                });
            }
        };
        let mut result = DynamicRunResult::default();
        let payload = payload(request.kind, &sample, &mut result);
        std::fs::create_dir_all(CGROUP)
            .map_err(|error| format!("cannot make the control group: {error}"))?;

        let bpftrace = Bpftrace::start()
            .map_err(|message| {
                result.tool_errors.push(tool_error("bpftrace", message));
            })
            .ok();
        progress(Stage::Execute);
        let since = SystemTime::now();
        std::thread::sleep(CLOCK_STEP);
        let mut child = start(&command, request, bpftrace.is_none())
            .map_err(|error| format!("cannot start the sample: {error}"))?;
        result.exit = wait(&mut child, end);
        if let SampleExit::Code(code @ (126 | 127)) = result.exit
            && matches!(request.kind, SampleKind::Elf | SampleKind::AppImage)
        {
            result.exit =
                SampleExit::NotStarted(format!("the VM cannot run the program (exit code {code})"));
        }
        record_trace(bpftrace, command.root, &mut result);

        progress(Stage::Scan);
        let scan = changed_files(Path::new(OVERLAY_UPPER_DIR), since, &payload, SCAN_LIMITS);
        result.encrypted_documents = documents::encrypted(&documents, &scan.files);
        result.persistence = scan
            .files
            .iter()
            .filter(|file| !file.from_package)
            .filter_map(|file| {
                Some(Persistence {
                    kind: persistence::classify(&file.path)?,
                    path: file.path.clone(),
                })
            })
            .collect();
        result.files = scan.files;
        result.limits.extend(scan.limits);
        result.tool_errors.extend(
            scan.errors
                .into_iter()
                .take(MAX_SCAN_ERRORS)
                .map(|message| tool_error("scan", message)),
        );
        result.limit_size(MAX_RESULT_BYTES);
        Ok(result)
    }
}

/// The scan and the result need the rest of the time.
fn sample_time(limit_secs: u64) -> Duration {
    Duration::from_secs(limit_secs - (limit_secs / 5).min(30))
}

fn tool_error(tool: &str, message: String) -> ToolError {
    ToolError {
        tool: tool.to_owned(),
        message,
    }
}

fn prepare_documents(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let documents = documents::create(dir)?;
    for path in documents.iter().map(PathBuf::as_path).chain([dir]) {
        chown(path, Some(SAMPLE_UID), Some(SAMPLE_UID))?;
    }
    Ok(documents)
}

/// Lists the files in a package. Their installation is normal.
fn payload(kind: SampleKind, sample: &Path, result: &mut DynamicRunResult) -> BTreeSet<String> {
    let (program, arguments, read): (_, &[&str], fn(ChildStdout) -> _) = match kind {
        SampleKind::Rpm => (
            "rpm",
            &["--query", "--list", "--nosignature", "--package"],
            |output| BufReader::new(output).lines().collect(),
        ),
        SampleKind::Deb => ("dpkg-deb", &["--fsys-tarfile"], |output| tar_names(output)),
        _ => return BTreeSet::new(),
    };
    list_payload(program, arguments, sample, read).unwrap_or_else(|error| {
        result
            .tool_errors
            .push(tool_error(program, error.to_string()));
        BTreeSet::new()
    })
}

fn list_payload(
    program: &str,
    arguments: &[&str],
    sample: &Path,
    read: fn(ChildStdout) -> std::io::Result<BTreeSet<String>>,
) -> std::io::Result<BTreeSet<String>> {
    let mut child = Command::new(program)
        .args(arguments)
        .arg(sample)
        .env_clear()
        .env("PATH", GUEST_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let output = child.stdout.take().map(read);
    let status = child.wait()?;
    let names = output.unwrap_or_else(|| Ok(BTreeSet::new()))?;
    if status.success() {
        Ok(names)
    } else {
        Err(std::io::Error::other(format!("{status}")))
    }
}

/// Reads the names of a tar archive as absolute paths. Fedora has links from
/// `/lib` and `/bin` to `/usr`, so both names are in the result.
fn tar_names(archive: impl Read) -> std::io::Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for entry in tar::Archive::new(archive).entries()? {
        let entry = entry?;
        let path = entry.path()?;
        let name = path.to_string_lossy();
        let name = name.trim_start_matches("./").trim_end_matches('/');
        if name.is_empty() {
            continue;
        }
        if ["bin/", "sbin/", "lib/", "lib64/"]
            .iter()
            .any(|dir| name.starts_with(dir))
        {
            names.insert(format!("/usr/{name}"));
        }
        names.insert(format!("/{name}"));
    }
    Ok(names)
}

/// Starts the sample in its control group.
fn start(
    command: &SampleCommand,
    request: &DynamicRequest,
    use_strace: bool,
) -> std::io::Result<Child> {
    // The shell joins the control group before it starts the sample, so the
    // tracer sees the first program also.
    let mut arguments = vec![
        "-c".to_owned(),
        format!("echo $$ > {CGROUP}/cgroup.procs && exec \"$@\""),
        "sh".to_owned(),
    ];
    let mut add = |words: &[&str]| arguments.extend(words.iter().map(|word| (*word).to_owned()));
    if use_strace {
        add(&[
            "strace",
            "-f",
            "-qq",
            "-s",
            "200",
            "-e",
            "trace=execve,connect",
        ]);
        add(&["-o", STRACE_LOG]);
        if !command.root {
            // `strace` keeps root, so `sudo` works in the sample.
            add(&["-u", SAMPLE_USER]);
        }
        add(&["--"]);
    } else if !command.root {
        let uid = SAMPLE_UID.to_string();
        add(&[
            "setpriv",
            "--reuid",
            &uid,
            "--regid",
            &uid,
            "--init-groups",
            "--",
        ]);
    }
    let (user, home) = if command.root {
        ("root", "/root")
    } else {
        (SAMPLE_USER, SAMPLE_HOME)
    };
    let mut process = Command::new("/bin/sh");
    process
        .args(arguments)
        .args(&command.argv)
        .current_dir(home)
        .env_clear()
        .env("PATH", GUEST_PATH)
        .env("HOME", home)
        .env("USER", user)
        .env("LOGNAME", user)
        .env("LANG", "C.UTF-8")
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if request.kind == SampleKind::AppImage {
        // The guest has no FUSE.
        process.env("APPIMAGE_EXTRACT_AND_RUN", "1");
    }
    if let Some(settings) = &request.network {
        process.envs(network::environment(settings));
    }
    process.spawn()
}

/// Waits for the main process and for a short time for its other processes.
/// Then kills all processes of the sample.
fn wait(child: &mut Child, end: Instant) -> SampleExit {
    let mut status = None;
    let mut end = end;
    while Instant::now() < end {
        if status.is_none()
            && let Ok(Some(exit)) = child.try_wait()
        {
            status = Some(exit);
            end = end.min(Instant::now() + BACKGROUND_TIME);
        }
        if status.is_some() && !has_processes() {
            break;
        }
        std::thread::sleep(POLL);
    }
    // A failure here has no effect on the result, because the VM stops soon.
    let _ = std::fs::write(Path::new(CGROUP).join("cgroup.kill"), "1");
    let _ = child.kill();
    let _ = child.wait();
    status.map_or(SampleExit::TimeLimit, sample_exit)
}

fn has_processes() -> bool {
    std::fs::read_to_string(Path::new(CGROUP).join("cgroup.events"))
        .is_ok_and(|events| events.lines().any(|line| line == "populated 1"))
}

fn sample_exit(status: ExitStatus) -> SampleExit {
    match (status.code(), status.signal()) {
        (Some(code), _) => SampleExit::Code(code),
        (None, Some(signal)) => SampleExit::Signal(signal),
        (None, None) => SampleExit::Code(-1),
    }
}

/// Adds the records of the tracer. Records with a gap do not count as a trace,
/// because the sample can hide its behavior there.
fn record_trace(bpftrace: Option<Bpftrace>, root: bool, result: &mut DynamicRunResult) {
    if let Some(bpftrace) = bpftrace {
        let output = bpftrace.finish();
        (result.processes, result.connections) = parse_bpftrace(&output.text);
        // The first program is `setpriv` from `start`, not from the sample.
        if !root && !result.processes.is_empty() {
            result.processes.remove(0);
        }
        result.tracer = Tracer::Bpftrace;
        if let Some(problem) = output.problem {
            result.tracer = Tracer::None;
            result.tool_errors.push(tool_error("bpftrace", problem));
        }
        return;
    }
    match std::fs::read(STRACE_LOG) {
        Ok(log) => {
            let uid = if root { 0 } else { SAMPLE_UID };
            (result.processes, result.connections) =
                parse_strace(&String::from_utf8_lossy(&log), uid);
            result.tracer = Tracer::Strace;
        }
        Err(error) => result
            .tool_errors
            .push(tool_error("strace", format!("there is no log: {error}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scan_has_time_after_the_sample() {
        assert_eq!(sample_time(150), Duration::from_secs(120));
        assert_eq!(sample_time(50), Duration::from_secs(40));
        assert_eq!(sample_time(1), Duration::from_secs(1));
    }

    #[test]
    fn the_names_of_a_debian_package_are_absolute() {
        let mut archive = tar_archive(&["./", "./usr/bin/tool", "./lib/systemd/system/x.service"]);
        archive.extend([0; 1024]);
        let names = tar_names(archive.as_slice()).unwrap();
        for name in [
            "/usr/bin/tool",
            "/lib/systemd/system/x.service",
            "/usr/lib/systemd/system/x.service",
        ] {
            assert!(names.contains(name), "{name}: {names:?}");
        }
        assert!(!names.contains("/usr/usr/bin/tool"));
    }

    fn tar_archive(names: &[&str]) -> Vec<u8> {
        names
            .iter()
            .flat_map(|name| {
                let mut header = [0u8; 512];
                header[..name.len()].copy_from_slice(name.as_bytes());
                header[100..107].copy_from_slice(b"0000644");
                header[124..135].copy_from_slice(b"00000000000");
                header[156] = b'0';
                header[257..263].copy_from_slice(b"ustar\0");
                header[148..156].fill(b' ');
                let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
                header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
                header
            })
            .collect()
    }
}
