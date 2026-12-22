//! `USBGuard` ownership protocol, durable intent journal, live verification, and safe recovery.
//!
//! Implements the local enforcement and ownership safety controls of RFC-0005:
//! - Never modifies a non-Zorva `USBGuard` ruleset without explicit administrator consent.
//! - Records an intent journal before modifying owned rules and synchronizes it to disk.
//! - Verifies live daemon rules after every change and on startup reconciliation.
//! - Restores only rules whose content still matches Zorva's recorded digest.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zorva_core::protection::{UsbEnforcementState, UsbPolicyRecoveryResult};

const JOURNAL_FILE: &str = "usbguard-journal.json";
const LOCK_FILE: &str = ".usbguard.lock";
const DEFAULT_RULES_PATH: &str = "/etc/usbguard/rules.conf";
const HEADER_COMMENT: &str = "# Managed by Zorva USBGuard enforcement (RFC-0005)";

/// Phase of a durable `USBGuard` ownership operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalPhase {
    /// Intent persisted before touching the rules file or daemon.
    Intent,
    /// Rules written and verified against the live `USBGuard` daemon.
    Verified,
    /// Zorva state was safely rolled back to its recorded prior rules.
    RolledBack,
    /// An external change invalidated Zorva's recorded ownership state.
    Conflict,
}

/// Durable intent and ownership record persisted before any `USBGuard` modification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbGuardJournalRecord {
    /// Monotonically increasing operation generation.
    pub generation: u64,
    /// Target rules file owned by Zorva.
    pub resource_path: String,
    /// SHA-256 hex digest of the rules file before Zorva modified it.
    pub prior_rules_sha256: String,
    /// Exact prior rules file content preserved for safe recovery.
    pub prior_rules_content: String,
    /// SHA-256 hex digest of the rules Zorva intended to apply.
    pub target_rules_sha256: String,
    /// Exact rendered rules Zorva intended to apply.
    pub target_rules_content: String,
    /// Normalized allowlist (`VID:PID`) associated with this target state.
    pub allowlist: Vec<String>,
    /// Current lifecycle phase of the operation.
    pub phase: JournalPhase,
}

/// Observed enforcement outcome returned by the `USBGuard` controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnforcementOutcome {
    /// True only when rules were applied and verified against live daemon state.
    pub active: bool,
    /// Categorized state (`inactive`, `active`, `degraded`, or `conflict`).
    pub state: UsbEnforcementState,
    /// Diagnostic explanation for operators and local users.
    pub note: Option<String>,
}

/// Abstract `USBGuard` system interface (real daemon or deterministic test fake).
pub trait UsbGuardBackend: std::fmt::Debug + Send + Sync {
    /// Path to the `USBGuard` rules file managed by this backend.
    fn rules_path(&self) -> &Path;

    /// Returns whether the `usbguard` CLI and active daemon are reachable.
    ///
    /// # Errors
    /// Returns an error if the CLI is missing or the daemon is unreachable.
    fn is_available(&self) -> Result<(), String>;

    /// Reads the current rules file content (`Ok(None)` if the file does not exist yet).
    ///
    /// # Errors
    /// Returns an error if the file exists but cannot be read.
    fn read_rules_file(&self) -> Result<Option<String>, String>;

    /// Atomically replaces the rules file with `content`.
    ///
    /// # Errors
    /// Returns an error if writing or renaming the file fails.
    fn write_rules_file(&self, content: &str) -> Result<(), String>;

    /// Applies or reloads rules in the running `usbguard-daemon` so they take effect live.
    ///
    /// # Errors
    /// Returns an error if the daemon reload or rule synchronization fails.
    fn reload_daemon(&self) -> Result<(), String>;

    /// Reads the live effective rule lines reported by the running `usbguard-daemon`.
    ///
    /// # Errors
    /// Returns an error if the daemon cannot be queried.
    fn list_live_rules(&self) -> Result<Vec<String>, String>;
}

/// Production Linux `USBGuard` backend backed by `/etc/usbguard/rules.conf` and `usbguard` CLI.
#[derive(Debug, Clone)]
pub struct SystemUsbGuardBackend {
    rules_path: PathBuf,
}

impl Default for SystemUsbGuardBackend {
    fn default() -> Self {
        Self {
            rules_path: PathBuf::from(DEFAULT_RULES_PATH),
        }
    }
}

impl SystemUsbGuardBackend {
    /// Creates a backend targeting a specific `USBGuard` rules file path.
    #[must_use]
    pub const fn with_rules_path(rules_path: PathBuf) -> Self {
        Self { rules_path }
    }
}

impl UsbGuardBackend for SystemUsbGuardBackend {
    fn rules_path(&self) -> &Path {
        &self.rules_path
    }

    fn is_available(&self) -> Result<(), String> {
        let output = Command::new("usbguard")
            .arg("list-rules")
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("USBGuard CLI is unavailable: {error}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("USBGuard daemon is unavailable: {}", stderr.trim()));
        }
        Ok(())
    }

    fn read_rules_file(&self) -> Result<Option<String>, String> {
        match fs::read_to_string(&self.rules_path) {
            Ok(content) => Ok(Some(content)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!(
                "could not read {}: {error}",
                self.rules_path.display()
            )),
        }
    }

    fn write_rules_file(&self, content: &str) -> Result<(), String> {
        let parent = self
            .rules_path
            .parent()
            .ok_or_else(|| "USBGuard rules path has no parent directory".to_owned())?;
        let temp = parent.join(format!(".zorva-usbguard-{}.tmp", std::process::id()));
        let write_res = (|| -> io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options.open(&temp)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temp, &self.rules_path)?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&temp);
        }
        write_res.map_err(|error| format!("could not write {}: {error}", self.rules_path.display()))
    }

    fn reload_daemon(&self) -> Result<(), String> {
        let status = Command::new("systemctl")
            .args(["reload-or-restart", "usbguard.service"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|error| format!("could not invoke systemctl for usbguard: {error}"))?;
        if !status.status.success() {
            let stderr = String::from_utf8_lossy(&status.stderr);
            return Err(format!(
                "could not reload usbguard.service: {}",
                stderr.trim()
            ));
        }
        Ok(())
    }

    fn list_live_rules(&self) -> Result<Vec<String>, String> {
        let output = Command::new("usbguard")
            .arg("list-rules")
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("could not query usbguard list-rules: {error}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("usbguard list-rules failed: {}", stderr.trim()));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_usbguard_list_rules(&text))
    }
}

/// Parses `usbguard list-rules` output (`<id>: <rule>`) into normalized rule strings.
#[must_use]
pub fn parse_usbguard_list_rules(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.split_once(':')
                .filter(|(prefix, _)| {
                    !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit())
                })
                .map_or(line, |(_, rest)| rest.trim())
                .to_owned()
        })
        .collect()
}

/// Renders deterministic `USBGuard` rules for Zorva allowlist enforcement.
///
/// Permits USB host controller root hubs (`09:00:*`) and each normalized `VID:PID`
/// in `allowlist`, and blocks all other USB devices.
#[must_use]
pub fn render_allowlist_rules(allowlist: &[String]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from(HEADER_COMMENT);
    out.push('\n');
    out.push_str("allow with-interface equals { 09:00:* }\n");
    for entry in allowlist {
        let _ = writeln!(out, "allow id {entry}");
    }
    out.push_str("block\n");
    out
}

fn normalized_rule_lines(content: &str) -> Vec<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn sha256_hex(content: &str) -> String {
    hex::encode(Sha256::digest(content.as_bytes()))
}

fn has_meaningful_rules(content: &str) -> bool {
    !normalized_rule_lines(content).is_empty()
}

/// Owns the durable journal and exclusive lock coordinating `USBGuard` operations.
#[derive(Debug, Clone)]
pub struct UsbGuardController {
    journal_dir: PathBuf,
}

impl UsbGuardController {
    /// Creates a controller storing its journal and lock file in `journal_dir`.
    #[must_use]
    pub const fn new(journal_dir: PathBuf) -> Self {
        Self { journal_dir }
    }

    fn ensure_private_journal_dir(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
            match fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.journal_dir)
            {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            let meta = fs::symlink_metadata(&self.journal_dir)?;
            if !meta.file_type().is_dir()
                || meta.uid() != nix::unistd::geteuid().as_raw()
                || meta.mode() & 0o077 != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "USBGuard journal directory is not safely owned",
                ));
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            fs::create_dir_all(&self.journal_dir)
        }
    }

    fn acquire_lock(&self) -> io::Result<File> {
        self.ensure_private_journal_dir()?;
        let lock_path = self.journal_dir.join(LOCK_FILE);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW);
        }
        let file = options.open(&lock_path)?;
        file.try_lock().map_err(|error| match error {
            fs::TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "another USBGuard ownership operation is already in progress",
            ),
            fs::TryLockError::Error(error) => error,
        })?;
        Ok(file)
    }

    fn journal_path(&self) -> PathBuf {
        self.journal_dir.join(JOURNAL_FILE)
    }

    fn load_journal(&self) -> Result<Option<UsbGuardJournalRecord>, String> {
        let path = self.journal_path();
        match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map(Some)
                .map_err(|error| format!("corrupt USBGuard journal: {error}")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("could not read USBGuard journal: {error}")),
        }
    }

    fn save_journal(&self, record: &UsbGuardJournalRecord) -> Result<(), String> {
        let encoded = serde_json::to_string_pretty(record)
            .map_err(|error| format!("could not encode USBGuard journal: {error}"))?;
        let target = self.journal_path();
        let temp = self
            .journal_dir
            .join(format!(".journal-{}.tmp", std::process::id()));
        let res = (|| -> io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options.open(&temp)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temp, &target)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&temp);
        }
        res.map_err(|error| format!("could not persist USBGuard journal: {error}"))
    }

    /// Reconciles any persisted journal on startup without altering non-Zorva rules.
    pub fn reconcile_startup(&self, backend: &dyn UsbGuardBackend) -> EnforcementOutcome {
        let _lock = match self.acquire_lock() {
            Ok(lock) => lock,
            Err(error) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(format!("USBGuard lock unavailable: {error}")),
                };
            }
        };
        let journal = match self.load_journal() {
            Ok(Some(record)) => record,
            Ok(None) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Inactive,
                    note: None,
                };
            }
            Err(error) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(error),
                };
            }
        };

        if journal.phase == JournalPhase::RolledBack {
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Inactive,
                note: None,
            };
        }

        let current_file = match backend.read_rules_file() {
            Ok(content) => content.unwrap_or_default(),
            Err(error) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(error),
                };
            }
        };
        let current_sha = sha256_hex(&current_file);

        if current_sha == journal.target_rules_sha256 {
            return self.verify_live_rules(backend, &journal);
        }
        if journal.phase == JournalPhase::Intent && current_sha == journal.prior_rules_sha256 {
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Degraded,
                note: Some(
                    "previous USBGuard change did not finish; prior rules remain intact".to_owned(),
                ),
            };
        }

        let mut conflicted = journal;
        conflicted.phase = JournalPhase::Conflict;
        let _ = self.save_journal(&conflicted);
        EnforcementOutcome {
            active: false,
            state: UsbEnforcementState::Conflict,
            note: Some(
                "USBGuard rules were modified outside Zorva; Zorva left the existing rules untouched"
                    .to_owned(),
            ),
        }
    }

    fn prepare_ownership_transition(
        &self,
        backend: &dyn UsbGuardBackend,
        current_file: String,
    ) -> Result<(u64, String, String), EnforcementOutcome> {
        let current_sha = sha256_hex(&current_file);
        let existing = self.load_journal().map_err(|error| EnforcementOutcome {
            active: false,
            state: UsbEnforcementState::Degraded,
            note: Some(error),
        })?;
        match existing {
            None => {
                // RFC-0005-R6: Never replace an existing non-Zorva USBGuard policy.
                if has_meaningful_rules(&current_file) {
                    return Err(EnforcementOutcome {
                        active: false,
                        state: UsbEnforcementState::Conflict,
                        note: Some(
                            "an existing non-Zorva USBGuard policy is present; Zorva left it untouched"
                                .to_owned(),
                        ),
                    });
                }
                if let Ok(live) = backend.list_live_rules()
                    && !live.is_empty()
                {
                    return Err(EnforcementOutcome {
                        active: false,
                        state: UsbEnforcementState::Conflict,
                        note: Some(
                            "USBGuard daemon already has active non-Zorva rules; Zorva left them untouched"
                                .to_owned(),
                        ),
                    });
                }
                Ok((1_u64, current_sha, current_file))
            }
            Some(prev) => {
                let expected_sha = match prev.phase {
                    JournalPhase::RolledBack => &prev.prior_rules_sha256,
                    JournalPhase::Verified | JournalPhase::Intent | JournalPhase::Conflict => {
                        &prev.target_rules_sha256
                    }
                };
                if current_sha != *expected_sha && current_sha != prev.prior_rules_sha256 {
                    let mut conflicted = prev;
                    conflicted.phase = JournalPhase::Conflict;
                    let _ = self.save_journal(&conflicted);
                    return Err(EnforcementOutcome {
                        active: false,
                        state: UsbEnforcementState::Conflict,
                        note: Some(
                            "USBGuard rules no longer match Zorva's recorded state; Zorva will not overwrite external rules"
                                .to_owned(),
                        ),
                    });
                }
                Ok((
                    prev.generation.saturating_add(1),
                    prev.prior_rules_sha256,
                    prev.prior_rules_content,
                ))
            }
        }
    }

    /// Applies Zorva allowlist enforcement after ownership checks, journal commit, and live verification.
    pub fn apply_allowlist(
        &self,
        backend: &dyn UsbGuardBackend,
        allowlist: &[String],
    ) -> EnforcementOutcome {
        let _lock = match self.acquire_lock() {
            Ok(lock) => lock,
            Err(error) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(error.to_string()),
                };
            }
        };

        if let Err(error) = backend.is_available() {
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Degraded,
                note: Some(error),
            };
        }

        let current_file = match backend.read_rules_file() {
            Ok(content) => content.unwrap_or_default(),
            Err(error) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(error),
                };
            }
        };

        let (generation, prior_sha, prior_content) =
            match self.prepare_ownership_transition(backend, current_file) {
                Ok(values) => values,
                Err(outcome) => return outcome,
            };

        let target_content = render_allowlist_rules(allowlist);
        let target_sha = sha256_hex(&target_content);
        let mut record = UsbGuardJournalRecord {
            generation,
            resource_path: backend.rules_path().display().to_string(),
            prior_rules_sha256: prior_sha,
            prior_rules_content: prior_content,
            target_rules_sha256: target_sha,
            target_rules_content: target_content.clone(),
            allowlist: allowlist.to_vec(),
            phase: JournalPhase::Intent,
        };
        if let Err(error) = self.save_journal(&record) {
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Degraded,
                note: Some(error),
            };
        }

        if let Err(error) = backend.write_rules_file(&target_content) {
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Degraded,
                note: Some(error),
            };
        }
        if let Err(error) = backend.reload_daemon() {
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Degraded,
                note: Some(error),
            };
        }

        let verified = self.verify_live_rules(backend, &record);
        if verified.active {
            record.phase = JournalPhase::Verified;
            if let Err(error) = self.save_journal(&record) {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(error),
                };
            }
        }
        verified
    }

    /// Safely restores Zorva's prior recorded `USBGuard` rules only if live state still matches Zorva.
    ///
    /// Never removes or overwrites rules modified by another administrator (RFC-0005-R16).
    pub fn recover(&self, backend: &dyn UsbGuardBackend) -> UsbPolicyRecoveryResult {
        let _lock = match self.acquire_lock() {
            Ok(lock) => lock,
            Err(error) => {
                return UsbPolicyRecoveryResult {
                    restored: false,
                    conflict: false,
                    enforcement_state: UsbEnforcementState::Degraded,
                    message: error.to_string(),
                };
            }
        };

        let Some(mut record) = (match self.load_journal() {
            Ok(record) => record,
            Err(error) => {
                return UsbPolicyRecoveryResult {
                    restored: false,
                    conflict: false,
                    enforcement_state: UsbEnforcementState::Degraded,
                    message: error,
                };
            }
        }) else {
            return UsbPolicyRecoveryResult {
                restored: true,
                conflict: false,
                enforcement_state: UsbEnforcementState::Inactive,
                message: "No Zorva USBGuard ownership state was recorded; nothing changed."
                    .to_owned(),
            };
        };

        if record.phase == JournalPhase::RolledBack {
            return UsbPolicyRecoveryResult {
                restored: true,
                conflict: false,
                enforcement_state: UsbEnforcementState::Inactive,
                message: "Zorva USBGuard state was already restored.".to_owned(),
            };
        }

        let current_file = match backend.read_rules_file() {
            Ok(content) => content.unwrap_or_default(),
            Err(error) => {
                return UsbPolicyRecoveryResult {
                    restored: false,
                    conflict: false,
                    enforcement_state: UsbEnforcementState::Degraded,
                    message: error,
                };
            }
        };
        let current_sha = sha256_hex(&current_file);

        // RFC-0005-R16: Stop and report conflict if another administrator changed the rules.
        if current_sha != record.target_rules_sha256 && current_sha != record.prior_rules_sha256 {
            record.phase = JournalPhase::Conflict;
            let _ = self.save_journal(&record);
            return UsbPolicyRecoveryResult {
                restored: false,
                conflict: true,
                enforcement_state: UsbEnforcementState::Conflict,
                message: "USBGuard rules were modified outside Zorva; recovery stopped to avoid removing foreign rules.".to_owned(),
            };
        }

        if current_sha == record.target_rules_sha256 {
            if let Err(error) = backend.write_rules_file(&record.prior_rules_content) {
                return UsbPolicyRecoveryResult {
                    restored: false,
                    conflict: false,
                    enforcement_state: UsbEnforcementState::Degraded,
                    message: error,
                };
            }
            if let Err(error) = backend.reload_daemon() {
                return UsbPolicyRecoveryResult {
                    restored: false,
                    conflict: false,
                    enforcement_state: UsbEnforcementState::Degraded,
                    message: error,
                };
            }
        }

        record.phase = JournalPhase::RolledBack;
        if let Err(error) = self.save_journal(&record) {
            return UsbPolicyRecoveryResult {
                restored: false,
                conflict: false,
                enforcement_state: UsbEnforcementState::Degraded,
                message: error,
            };
        }

        UsbPolicyRecoveryResult {
            restored: true,
            conflict: false,
            enforcement_state: UsbEnforcementState::Inactive,
            message: "Restored Zorva's recorded USBGuard state and disabled enforcement."
                .to_owned(),
        }
    }

    fn verify_live_rules(
        &self,
        backend: &dyn UsbGuardBackend,
        record: &UsbGuardJournalRecord,
    ) -> EnforcementOutcome {
        let live_rules = match backend.list_live_rules() {
            Ok(rules) => rules,
            Err(error) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(error),
                };
            }
        };
        let expected_rules = normalized_rule_lines(&record.target_rules_content);
        if live_rules != expected_rules {
            let mut conflicted = record.clone();
            conflicted.phase = JournalPhase::Conflict;
            let _ = self.save_journal(&conflicted);
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Conflict,
                note: Some(
                    "live USBGuard daemon rules do not match Zorva's recorded policy".to_owned(),
                ),
            };
        }
        EnforcementOutcome {
            active: true,
            state: UsbEnforcementState::Active,
            note: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug)]
    struct FakeUsbGuard {
        path: PathBuf,
        available: Mutex<Result<(), String>>,
        file_content: Mutex<Option<String>>,
        live_rules: Mutex<Vec<String>>,
        fail_reload: Mutex<bool>,
    }

    impl FakeUsbGuard {
        fn empty() -> Self {
            Self {
                path: PathBuf::from("/fake/etc/usbguard/rules.conf"),
                available: Mutex::new(Ok(())),
                file_content: Mutex::new(None),
                live_rules: Mutex::new(Vec::new()),
                fail_reload: Mutex::new(false),
            }
        }

        fn with_foreign_rules(rules: &str) -> Self {
            Self {
                path: PathBuf::from("/fake/etc/usbguard/rules.conf"),
                available: Mutex::new(Ok(())),
                file_content: Mutex::new(Some(rules.to_owned())),
                live_rules: Mutex::new(normalized_rule_lines(rules)),
                fail_reload: Mutex::new(false),
            }
        }
    }

    impl UsbGuardBackend for FakeUsbGuard {
        fn rules_path(&self) -> &Path {
            &self.path
        }

        fn is_available(&self) -> Result<(), String> {
            self.available.lock().unwrap().clone()
        }

        fn read_rules_file(&self) -> Result<Option<String>, String> {
            Ok(self.file_content.lock().unwrap().clone())
        }

        fn write_rules_file(&self, content: &str) -> Result<(), String> {
            *self.file_content.lock().unwrap() = Some(content.to_owned());
            Ok(())
        }

        fn reload_daemon(&self) -> Result<(), String> {
            if *self.fail_reload.lock().unwrap() {
                return Err("reload failed".to_owned());
            }
            let content = self
                .file_content
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_default();
            *self.live_rules.lock().unwrap() = normalized_rule_lines(&content);
            Ok(())
        }

        fn list_live_rules(&self) -> Result<Vec<String>, String> {
            self.is_available()?;
            Ok(self.live_rules.lock().unwrap().clone())
        }
    }

    #[test]
    fn parses_numbered_usbguard_list_rules_output() {
        let parsed = parse_usbguard_list_rules(
            "1: allow with-interface equals { 09:00:* }\n2: allow id 1d6b:0002\n3: block\n",
        );
        assert_eq!(
            parsed,
            vec![
                "allow with-interface equals { 09:00:* }",
                "allow id 1d6b:0002",
                "block",
            ]
        );
    }

    #[test]
    fn refuses_to_overwrite_existing_foreign_usbguard_policy() {
        let dir = tempfile::tempdir().unwrap();
        let controller = UsbGuardController::new(dir.path().join("journal"));
        let foreign = "allow id 046d:c52b\nreject\n";
        let backend = FakeUsbGuard::with_foreign_rules(foreign);

        let outcome = controller.apply_allowlist(&backend, &["1d6b:0002".to_owned()]);
        assert!(!outcome.active);
        assert_eq!(outcome.state, UsbEnforcementState::Conflict);
        // Foreign rules must remain completely untouched (RFC-0005-R6).
        assert_eq!(backend.read_rules_file().unwrap().as_deref(), Some(foreign));
    }

    #[test]
    fn unavailable_usbguard_reports_degraded_never_active() {
        let dir = tempfile::tempdir().unwrap();
        let controller = UsbGuardController::new(dir.path().join("journal"));
        let backend = FakeUsbGuard::empty();
        *backend.available.lock().unwrap() = Err("usbguard not installed".to_owned());

        let outcome = controller.apply_allowlist(&backend, &["1d6b:0002".to_owned()]);
        assert!(!outcome.active);
        assert_eq!(outcome.state, UsbEnforcementState::Degraded);
    }

    #[test]
    fn applies_verifies_detects_external_edits_and_recovers_safely() {
        let dir = tempfile::tempdir().unwrap();
        let controller = UsbGuardController::new(dir.path().join("journal"));
        let backend = FakeUsbGuard::empty();

        // 1. Fresh apply verifies live daemon state and succeeds.
        let outcome = controller.apply_allowlist(&backend, &["1d6b:0002".to_owned()]);
        assert!(outcome.active);
        assert_eq!(outcome.state, UsbEnforcementState::Active);
        assert!(
            backend
                .read_rules_file()
                .unwrap()
                .unwrap()
                .contains("allow id 1d6b:0002")
        );

        // 2. Startup reconciliation on restart verifies the persisted state stays active.
        let startup = controller.reconcile_startup(&backend);
        assert!(startup.active);
        assert_eq!(startup.state, UsbEnforcementState::Active);

        // 3. Safe recovery restores prior empty rules when Zorva still owns the file.
        let recovered = controller.recover(&backend);
        assert!(recovered.restored);
        assert!(!recovered.conflict);
        assert_eq!(recovered.enforcement_state, UsbEnforcementState::Inactive);
        assert_eq!(backend.read_rules_file().unwrap().as_deref(), Some(""));

        // 4. Re-apply, then simulate an external administrator editing the rules file.
        let outcome = controller.apply_allowlist(&backend, &["1d6b:0002".to_owned()]);
        assert!(outcome.active);
        let foreign_edit = "allow id dead:beef\n";
        backend.write_rules_file(foreign_edit).unwrap();

        // Recovery MUST stop and preserve the foreign rule (RFC-0005-R16).
        let conflict = controller.recover(&backend);
        assert!(!conflict.restored);
        assert!(conflict.conflict);
        assert_eq!(conflict.enforcement_state, UsbEnforcementState::Conflict);
        assert_eq!(
            backend.read_rules_file().unwrap().as_deref(),
            Some(foreign_edit)
        );
    }

    #[test]
    fn startup_reconciliation_handles_incomplete_intent_and_external_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let controller = UsbGuardController::new(dir.path().join("journal"));
        let backend = FakeUsbGuard::empty();
        *backend.fail_reload.lock().unwrap() = true;

        // Reload fails after file write -> journal stays in Intent, outcome is Degraded.
        let failed = controller.apply_allowlist(&backend, &["1d6b:0002".to_owned()]);
        assert!(!failed.active);
        assert_eq!(failed.state, UsbEnforcementState::Degraded);

        // On restart, if live daemon still doesn't match target rules, startup reports Conflict.
        let conflict = controller.reconcile_startup(&backend);
        assert!(!conflict.active);
        assert_eq!(conflict.state, UsbEnforcementState::Conflict);

        // If the daemon subsequently reloads the target rules, reconciliation sees Active.
        *backend.fail_reload.lock().unwrap() = false;
        backend.reload_daemon().unwrap();
        let active = controller.reconcile_startup(&backend);
        assert!(active.active);
        assert_eq!(active.state, UsbEnforcementState::Active);
    }

    #[test]
    fn concurrent_lock_prevents_overlapping_ownership_operations() {
        let dir = tempfile::tempdir().unwrap();
        let controller = UsbGuardController::new(dir.path().join("journal"));
        let backend = FakeUsbGuard::empty();
        let _held = controller.acquire_lock().unwrap();

        let contended = controller.apply_allowlist(&backend, &["1d6b:0002".to_owned()]);
        assert!(!contended.active);
        assert_eq!(contended.state, UsbEnforcementState::Degraded);
        assert!(
            contended
                .note
                .as_deref()
                .is_some_and(|n| n.contains("already in progress"))
        );
    }
}
