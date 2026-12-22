//! Results of a dynamic run.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::results::{Limit, LimitHit, StaticRunResult, ToolError};

const MIN_KEPT_ENTRIES: usize = 100;

/// Kind of a sample that the guest can start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleKind {
    /// Linux program.
    Elf,
    /// Script with an interpreter.
    Script,
    /// RPM package.
    Rpm,
    /// Debian package.
    Deb,
    /// `AppImage` program.
    AppImage,
}

impl SampleKind {
    /// Finds the kind from the static result and the interpreter of the job.
    /// Returns `None` for a type that the guest cannot start.
    #[must_use]
    pub fn detect(result: &StaticRunResult, interpreter: Option<&str>) -> Option<Self> {
        let file_type = result.file_type.as_ref()?;
        if file_type.appimage {
            return Some(Self::AppImage);
        }
        if file_type.program {
            return Some(Self::Elf);
        }
        match file_type.mime.as_str() {
            "text/x-shellscript" | "text/x-script.python" | "text/x-python" | "text/x-perl" => {
                Some(Self::Script)
            }
            "text/plain" if interpreter.is_some() => Some(Self::Script),
            "application/x-rpm" => Some(Self::Rpm),
            "application/vnd.debian.binary-package" | "application/x-debian-package" => {
                Some(Self::Deb)
            }
            _ => None,
        }
    }
}

/// Behavior of a sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DynamicRunResult {
    /// Programs that the sample started.
    pub processes: Vec<ProcessEvent>,
    /// New and changed files.
    pub files: Vec<ChangedFile>,
    /// Network connections that the sample tried to make.
    pub connections: Vec<Connection>,
    /// Changes that start a program again later.
    pub persistence: Vec<Persistence>,
    /// Number of prepared documents that now have encrypted data.
    pub encrypted_documents: u32,
    /// Tracer that recorded the processes until the end of the run.
    pub tracer: Tracer,
    /// End of the sample.
    pub exit: SampleExit,
    /// Limits that the run reached.
    pub limits: Vec<LimitHit>,
    /// Tools that failed.
    pub tool_errors: Vec<ToolError>,
}

impl Default for DynamicRunResult {
    fn default() -> Self {
        Self {
            processes: Vec::new(),
            files: Vec::new(),
            connections: Vec::new(),
            persistence: Vec::new(),
            encrypted_documents: 0,
            tracer: Tracer::None,
            exit: SampleExit::NotStarted(String::new()),
            limits: Vec::new(),
            tool_errors: Vec::new(),
        }
    }
}

impl DynamicRunResult {
    /// Shortens the lists until the JSON has at most `max_bytes` bytes.
    /// Persistence and connections are the last to be shortened.
    pub fn limit_size(&mut self, max_bytes: usize) {
        if self.fits(max_bytes) {
            return;
        }
        // The first entries stay when the list becomes shorter.
        self.limits.insert(
            0,
            LimitHit {
                limit: Limit::ResultSize,
                subject: "result".to_owned(),
            },
        );
        let steps: [fn(&mut Self, usize); 3] = [
            |result, keep| result.processes.truncate(keep),
            |result, keep| result.files.truncate(keep),
            |result, keep| {
                result.tool_errors.truncate(keep);
                result.limits.truncate(keep);
                result.connections.truncate(keep);
                result.persistence.truncate(keep);
            },
        ];
        for step in steps {
            step(self, MIN_KEPT_ENTRIES);
            if self.fits(max_bytes) {
                return;
            }
        }
        // One entry of each list stays, so the verdict does not change.
        let mut keep = MIN_KEPT_ENTRIES;
        while keep > 1 && !self.fits(max_bytes) {
            keep /= 2;
            for step in steps {
                step(self, keep);
            }
        }
    }

    fn fits(&self, max_bytes: usize) -> bool {
        serde_json::to_vec(self).is_ok_and(|json| json.len() <= max_bytes)
    }
}

/// Start of one program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEvent {
    /// Process ID.
    pub pid: u32,
    /// ID of the parent process.
    pub parent_pid: u32,
    /// User ID.
    pub uid: u32,
    /// Program and arguments.
    pub argv: Vec<String>,
}

/// One new or changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFile {
    /// Absolute path in the guest.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 in lowercase hexadecimal.
    pub sha256: String,
    /// The file has an execute permission.
    pub executable: bool,
    /// The content looks compressed or encrypted.
    pub high_entropy: bool,
    /// The file is in the payload of the installed package.
    pub from_package: bool,
}

/// One connection attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    /// Process ID.
    pub pid: u32,
    /// Destination address.
    pub address: IpAddr,
    /// Destination port.
    pub port: u16,
}

/// One persistence change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Persistence {
    /// Mechanism.
    pub kind: PersistenceKind,
    /// Changed file.
    pub path: String,
}

/// Mechanism that starts a program again later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceKind {
    /// Cron table.
    Cron,
    /// systemd service, timer or other unit.
    SystemdUnit,
    /// Desktop autostart entry.
    Autostart,
    /// SSH key that permits a login.
    SshKey,
    /// Start file of a shell.
    ShellProfile,
    /// Library that the linker loads into each program.
    Preload,
}

/// Tracer of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tracer {
    /// eBPF programs.
    Bpftrace,
    /// `strace`, when `bpftrace` cannot start.
    Strace,
    /// No tracer worked until the end of the run.
    None,
}

/// End of the sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleExit {
    /// The sample stopped with an exit code.
    Code(i32),
    /// A signal stopped the sample.
    Signal(i32),
    /// The guest stopped the sample at the time limit.
    TimeLimit,
    /// The guest could not start the sample.
    NotStarted(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::results::{BinaryFormat, FileTypeResult};

    fn typed(mime: &str, program: bool, appimage: bool) -> StaticRunResult {
        StaticRunResult {
            file_type: Some(FileTypeResult {
                mime: mime.to_owned(),
                format: BinaryFormat::Other,
                packed: false,
                program,
                appimage,
            }),
            ..StaticRunResult::default()
        }
    }

    #[test]
    fn the_kind_comes_from_the_file_type() {
        for (mime, program, appimage, kind) in [
            (
                "application/x-executable",
                true,
                false,
                Some(SampleKind::Elf),
            ),
            (
                "application/x-sharedlib",
                true,
                false,
                Some(SampleKind::Elf),
            ),
            ("application/x-sharedlib", false, false, None),
            (
                "application/x-executable",
                true,
                true,
                Some(SampleKind::AppImage),
            ),
            ("text/x-shellscript", false, false, Some(SampleKind::Script)),
            (
                "text/x-script.python",
                false,
                false,
                Some(SampleKind::Script),
            ),
            ("text/x-perl", false, false, Some(SampleKind::Script)),
            ("text/plain", false, false, None),
            ("application/x-rpm", false, false, Some(SampleKind::Rpm)),
            (
                "application/vnd.debian.binary-package",
                false,
                false,
                Some(SampleKind::Deb),
            ),
            (
                "application/x-debian-package",
                false,
                false,
                Some(SampleKind::Deb),
            ),
            ("application/pdf", false, false, None),
        ] {
            let result = typed(mime, program, appimage);
            assert_eq!(SampleKind::detect(&result, None), kind, "{mime}");
        }
        assert_eq!(SampleKind::detect(&StaticRunResult::default(), None), None);
    }

    #[test]
    fn an_interpreter_from_the_submitter_makes_a_text_file_a_script() {
        let text = typed("text/plain", false, false);
        assert_eq!(
            SampleKind::detect(&text, Some("bash")),
            Some(SampleKind::Script)
        );
        let pdf = typed("application/pdf", false, false);
        assert_eq!(SampleKind::detect(&pdf, Some("bash")), None);
    }

    #[test]
    fn a_short_result_keeps_persistence_and_connections() {
        let mut result = DynamicRunResult {
            processes: vec![
                ProcessEvent {
                    pid: 1,
                    parent_pid: 0,
                    uid: 1000,
                    argv: vec!["x".repeat(200)],
                };
                5000
            ],
            files: vec![
                ChangedFile {
                    path: "/home/sample/f".repeat(10),
                    size: 1,
                    sha256: "0".repeat(64),
                    executable: false,
                    high_entropy: false,
                    from_package: false,
                };
                5000
            ],
            connections: vec![Connection {
                pid: 1,
                address: [192, 0, 2, 1].into(),
                port: 443,
            }],
            persistence: vec![Persistence {
                kind: PersistenceKind::Cron,
                path: "/etc/cron.d/x".to_owned(),
            }],
            ..DynamicRunResult::default()
        };
        let expected = (result.connections.clone(), result.persistence.clone());
        result.limit_size(100_000);
        assert!(serde_json::to_vec(&result).unwrap().len() <= 100_000);
        assert_eq!((result.connections, result.persistence), expected);
        assert_eq!(result.limits[0].limit, Limit::ResultSize);
        assert_ne!(result.files.len(), 0);
    }

    #[test]
    fn a_result_within_the_limit_does_not_change() {
        let mut result = DynamicRunResult::default();
        result.limit_size(100_000);
        assert_eq!(result, DynamicRunResult::default());
    }
}
