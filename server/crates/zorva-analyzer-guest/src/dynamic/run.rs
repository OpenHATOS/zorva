//! Start of the sample and collection of its behavior.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::{PermissionsExt as _, chown};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime};

use super::launch::{SampleCommand, command};
use super::results::{
    ChangedFile, DynamicRunResult, Persistence, PersistenceKind, ProcessEvent, SampleExit,
    SampleKind, Tracer,
};
use super::sandbox::SETPRIV;
use super::scan::{ScanLimits, changed_files};
use super::trace::{parse_bpftrace, parse_strace};
use super::tracer::Bpftrace;
use super::{documents, network, payload, persistence, sandbox};
use crate::client::{Analyzer, copy_sample};
use crate::init::{GUEST_PATH, OVERLAY_UPPER_DIR};
use crate::protocol::{DynamicRequest, RunRequest, Stage};
use crate::results::{Limit, LimitHit, MAX_RESULT_BYTES, StaticRunResult, ToolError};

/// User of the sample in the guest image.
const SAMPLE_USER: &str = "sample";
const SAMPLE_UID: u32 = 1000;
const SAMPLE_HOME: &str = "/home/sample";
const CGROUP: &str = "/sys/fs/cgroup/sample";
const STRACE_LOG: &str = "/work/strace.log";
/// Time for the processes that stay after the main process ends.
const BACKGROUND_TIME: Duration = Duration::from_secs(30);
const START_TIMEOUT: Duration = Duration::from_secs(10);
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
        let payload = payload::list(request.kind, &sample, &mut result);
        std::fs::create_dir_all(CGROUP)
            .map_err(|error| format!("cannot make the control group: {error}"))?;

        let bpftrace = Bpftrace::start()
            .map_err(|message| {
                result.tool_errors.push(tool_error("bpftrace", message));
            })
            .ok();
        let mut sample = start(&command, request, bpftrace.is_none())?;
        let since = SystemTime::now();
        std::thread::sleep(CLOCK_STEP);
        progress(Stage::Execute);
        sample.go();
        let (exit, background) = sample.wait(end);
        if background {
            // These processes can do more after the analysis.
            result.limits.push(LimitHit {
                limit: Limit::ToolTimeout,
                subject: "background processes".to_owned(),
            });
        }
        result.exit = check_exit(exit, request.kind);
        record_trace(bpftrace, &mut result);

        progress(Stage::Scan);
        let scan = changed_files(Path::new(OVERLAY_UPPER_DIR), since, &payload, SCAN_LIMITS);
        result.encrypted_documents = documents::encrypted(&documents, &scan.files);
        result.persistence = persistence(&scan.files);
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

/// A program that the VM cannot run, and a package that is not installed, showed
/// no behavior.
fn check_exit(exit: SampleExit, kind: SampleKind) -> SampleExit {
    match (exit, kind) {
        (SampleExit::Code(code @ (126 | 127)), SampleKind::Elf | SampleKind::AppImage) => {
            SampleExit::NotStarted(format!("the VM cannot run the program (exit code {code})"))
        }
        (SampleExit::Code(code), SampleKind::Rpm | SampleKind::Deb) if code != 0 => {
            SampleExit::NotStarted(format!("the package manager failed (exit code {code})"))
        }
        (exit, _) => exit,
    }
}

/// Finds the changes that start a program again later. A package normally has
/// unit files and scheduled jobs. No package has a reason for the other changes.
fn persistence(files: &[ChangedFile]) -> Vec<Persistence> {
    files
        .iter()
        .filter_map(|file| {
            let kind = persistence::classify(&file.path)?;
            let normal = file.from_package
                && matches!(
                    kind,
                    PersistenceKind::SystemdUnit
                        | PersistenceKind::Cron
                        | PersistenceKind::Autostart
                );
            (!normal).then(|| Persistence {
                kind,
                path: file.path.clone(),
            })
        })
        .collect()
}

/// The scan and the result need the rest of the time.
fn sample_time(limit_secs: u64) -> Duration {
    Duration::from_secs(limit_secs - (limit_secs / 5).min(30))
}

pub(super) fn tool_error(tool: &str, message: String) -> ToolError {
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

/// Processes of the sample.
struct Sample {
    child: Child,
    lines: Receiver<String>,
}

/// Prepares the namespaces of the sample. The sample does not run yet.
fn start(
    command: &SampleCommand,
    request: &DynamicRequest,
    use_strace: bool,
) -> Result<Sample, String> {
    // The shell joins the control group, so the agent can stop all processes.
    let mut arguments = vec![
        "-c".to_owned(),
        format!("echo $$ > {CGROUP}/cgroup.procs && exec \"$@\""),
        "sh".to_owned(),
    ];
    if use_strace {
        // `strace` is outside of the namespaces, so the sample cannot stop it.
        let words = [
            "strace",
            "-f",
            "-qq",
            "-s",
            "200",
            "-e",
            "trace=execve,connect",
        ];
        arguments.extend(words.map(str::to_owned));
        arguments.extend(["-o", STRACE_LOG, "--"].map(str::to_owned));
    }
    let uid = (!command.root).then_some(SAMPLE_UID);
    arguments.extend(sandbox::command(uid, &command.argv));
    let (user, home) = if command.root {
        ("root", "/root")
    } else {
        (SAMPLE_USER, SAMPLE_HOME)
    };
    let mut process = Command::new("/bin/sh");
    process
        .args(arguments)
        .current_dir(home)
        .env_clear()
        .env("PATH", GUEST_PATH)
        .env("HOME", home)
        .env("USER", user)
        .env("LOGNAME", user)
        .env("LANG", "C.UTF-8")
        .env("TERM", "dumb")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if request.kind == SampleKind::AppImage {
        // The guest has no FUSE.
        process.env("APPIMAGE_EXTRACT_AND_RUN", "1");
    }
    if let Some(settings) = &request.network {
        process.envs(network::environment(settings));
    }
    let mut child = process
        .spawn()
        .map_err(|error| format!("cannot start the sample: {error}"))?;
    let (sender, lines) = mpsc::channel();
    if let Some(output) = child.stdout.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                let _ = sender.send(line);
            }
        });
    }
    let mut sample = Sample { child, lines };
    match sample.lines.recv_timeout(START_TIMEOUT) {
        Ok(line) if line == sandbox::READY => Ok(sample),
        other => {
            sample.kill();
            let reason = other.unwrap_or_else(|error| error.to_string());
            Err(format!("cannot isolate the sample: {reason}"))
        }
    }
}

impl Sample {
    fn go(&mut self) {
        // A failure here also ends the output, so `wait` finds it.
        if let Some(mut input) = self.child.stdin.take() {
            let _ = input.write_all(b"\n");
        }
    }

    /// Waits for the main process and for a short time for its other processes.
    /// Then stops all processes. Returns `true` when other processes still ran.
    fn wait(&mut self, end: Instant) -> (SampleExit, bool) {
        let mut exit = None;
        let mut end = end;
        let mut ended = false;
        while !ended && Instant::now() < end {
            // The process ends after the last process of the sample.
            ended = !matches!(self.child.try_wait(), Ok(None));
            if exit.is_none()
                && let Ok(line) = self.lines.recv_timeout(POLL)
            {
                exit = sandbox::parse_end(&line);
                end = end.min(Instant::now() + BACKGROUND_TIME);
            } else if exit.is_some() {
                std::thread::sleep(POLL);
            }
        }
        self.kill();
        let background = exit.is_some() && !ended;
        let exit = exit.unwrap_or_else(|| {
            if ended {
                SampleExit::NotStarted("the start of the sample failed".to_owned())
            } else {
                SampleExit::TimeLimit
            }
        });
        (exit, background)
    }

    fn kill(&mut self) {
        // A failure here has no effect on the result, because the VM stops soon.
        let _ = std::fs::write(Path::new(CGROUP).join("cgroup.kill"), "1");
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Removes the programs of the agent that start the sample.
fn remove_start(processes: &mut Vec<ProcessEvent>) {
    let last = processes
        .iter()
        .position(|process| process.argv.first().is_some_and(|name| name == SETPRIV));
    if let Some(last) = last {
        processes.drain(..=last);
    }
}

/// Adds the records of the tracer. Records with a gap do not count as a trace,
/// because the sample can hide its behavior there.
fn record_trace(bpftrace: Option<Bpftrace>, result: &mut DynamicRunResult) {
    if let Some(bpftrace) = bpftrace {
        let output = bpftrace.finish();
        (result.processes, result.connections) = parse_bpftrace(&output.text);
        remove_start(&mut result.processes);
        result.tracer = Tracer::Bpftrace;
        if let Some(problem) = output.problem {
            result.tracer = Tracer::None;
            result.tool_errors.push(tool_error("bpftrace", problem));
        }
        return;
    }
    match std::fs::read(STRACE_LOG) {
        Ok(log) => {
            (result.processes, result.connections) =
                parse_strace(&String::from_utf8_lossy(&log), SAMPLE_UID);
            remove_start(&mut result.processes);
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
    fn a_package_that_is_not_installed_did_not_run() {
        let exit = SampleExit::Code;
        for (code, kind) in [
            (1, SampleKind::Rpm),
            (2, SampleKind::Deb),
            (126, SampleKind::Elf),
        ] {
            let result = check_exit(exit(code), kind);
            assert!(matches!(result, SampleExit::NotStarted(_)), "{kind:?}");
        }
        for (code, kind) in [
            (0, SampleKind::Rpm),
            (1, SampleKind::Elf),
            (127, SampleKind::Script),
        ] {
            assert_eq!(check_exit(exit(code), kind), exit(code));
        }
    }

    #[test]
    fn a_package_can_have_jobs_but_not_keys_or_preloaded_libraries() {
        let file = |path: &str, from_package| ChangedFile {
            path: path.to_owned(),
            size: 1,
            sha256: String::new(),
            executable: false,
            high_entropy: false,
            from_package,
        };
        let files = [
            file("/etc/cron.d/a", true),
            file("/usr/lib/systemd/system/a.service", true),
            file("/etc/ld.so.preload", true),
            file("/root/.ssh/authorized_keys", true),
            file("/etc/cron.d/b", false),
        ];
        let paths: Vec<_> = persistence(&files).into_iter().map(|p| p.path).collect();
        assert_eq!(
            paths,
            [
                "/etc/ld.so.preload",
                "/root/.ssh/authorized_keys",
                "/etc/cron.d/b"
            ]
        );
    }

    #[test]
    fn the_start_programs_are_not_in_the_report() {
        let process = |name: &str| ProcessEvent {
            pid: 1,
            parent_pid: 0,
            uid: 0,
            argv: vec![name.to_owned()],
        };
        let mut processes = vec![process("agent"), process(SETPRIV), process("sample")];
        remove_start(&mut processes);
        assert_eq!(processes, [process("sample")]);
    }
}
