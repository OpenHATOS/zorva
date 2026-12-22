//! Read-only USB mass-storage block-device enforcement and verification (RFC-0005).
//!
//! `USBGuard` supports `allow`, `block`, and `reject` targets but has no read-only target.
//! This module implements verified write protection for supported removable USB mass-storage
//! block devices (`SUBSYSTEM=="block", ENV{ID_BUS}=="usb"`) using a Zorva-owned pre-mount
//! `udev` rule (`/etc/udev/rules.d/75-zorva-usb-readonly.rules`) combined with `blockdev --setro`
//! and live kernel verification (`/sys/block/<dev>/ro`, partition `ro`, `/proc/self/mounts`, and
//! SCSI generic pass-through checks).
//!
//! Any unsupported storage path (such as MTP/PTP class `06`, unclassified USB interfaces, SCSI
//! generic pass-through `sg*` nodes, writable mounts, or partitions with `ro == 0`) is reported
//! as `degraded` — never silently claimed as `active` (RFC-0005-R5, RFC-0005-R13).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zorva_core::protection::{UsbEnforcementState, UsbPolicyRecoveryResult};

use crate::usb::{UsbDecision, UsbDevice, UsbMode, UsbPolicy};
use crate::usbguard::{EnforcementOutcome, JournalPhase};

const JOURNAL_FILE: &str = "usb-readonly-journal.json";
const LOCK_FILE: &str = ".usb-readonly.lock";
const DEFAULT_UDEV_RULE_PATH: &str = "/etc/udev/rules.d/75-zorva-usb-readonly.rules";
const HEADER_COMMENT: &str = "# Managed by Zorva USB read-only enforcement (RFC-0005)";

/// Live kernel state observed for one attached USB block device or partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbBlockDeviceState {
    /// Device node path, for example `/dev/sdb` or `/dev/sdb1`.
    pub dev_path: String,
    /// True when this node is a partition rather than a whole-disk raw block device.
    pub is_partition: bool,
    /// USB sysfs port location (for example `1-2`), when resolved from sysfs.
    pub usb_location: Option<String>,
    /// True only when the kernel reports read-only (`ro == 1`) for this block device.
    pub kernel_ro: bool,
    /// Mount points where this block device is currently mounted read-write (`rw`).
    pub writable_mounts: Vec<String>,
    /// True when an associated SCSI generic (`sg*`) pass-through node is exposed.
    pub has_sg_passthrough: bool,
}

/// Durable ownership journal record persisted before writing or removing the udev rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbReadOnlyJournalRecord {
    /// Monotonically increasing operation generation.
    pub generation: u64,
    /// Target udev rule path owned by Zorva.
    pub resource_path: String,
    /// SHA-256 hex digest of the rendered Zorva udev rule.
    pub target_rule_sha256: String,
    /// Exact rendered Zorva udev rule content.
    pub target_rule_content: String,
    /// Current lifecycle phase.
    pub phase: JournalPhase,
}

/// Abstract backend for USB read-only block-device enforcement (real Linux host or test fake).
pub trait UsbReadOnlyBackend: std::fmt::Debug + Send + Sync {
    /// Path to the Zorva-owned pre-mount udev rule file.
    fn udev_rule_path(&self) -> &Path;

    /// Checks whether `udevadm` and `blockdev` are available on the host.
    ///
    /// # Errors
    /// Returns an error if required block-device or udev tools are unavailable.
    fn is_available(&self) -> Result<(), String>;

    /// Reads the current udev rule file content (`Ok(None)` if absent).
    ///
    /// # Errors
    /// Returns an error if the file exists but cannot be read.
    fn read_udev_rule(&self) -> Result<Option<String>, String>;

    /// Atomically writes the pre-mount udev rule file.
    ///
    /// # Errors
    /// Returns an error if creating, syncing, or renaming the rule file fails.
    fn write_udev_rule(&self, content: &str) -> Result<(), String>;

    /// Removes the Zorva-owned udev rule file.
    ///
    /// # Errors
    /// Returns an error if removing the file fails.
    fn remove_udev_rule(&self) -> Result<(), String>;

    /// Reloads udev rules and triggers USB block devices so rules apply immediately.
    ///
    /// # Errors
    /// Returns an error if `udevadm` fails.
    fn reload_and_trigger_udev(&self) -> Result<(), String>;

    /// Marks an already-attached USB block device or partition read-only (`blockdev --setro`).
    ///
    /// # Errors
    /// Returns an error if the kernel rejects the read-only ioctl.
    fn set_block_device_readonly(&self, dev_path: &str) -> Result<(), String>;

    /// Discovers currently attached USB block devices, partitions, read-only flags, and mounts.
    ///
    /// # Errors
    /// Returns an error if sysfs or `/proc/self/mounts` cannot be inspected.
    fn discover_usb_block_devices(&self) -> Result<Vec<UsbBlockDeviceState>, String>;
}

/// Production Linux backend using `/etc/udev/rules.d/75-zorva-usb-readonly.rules`,
/// `udevadm`, `blockdev`, `/sys/block`, and `/proc/self/mounts`.
#[derive(Debug, Clone)]
pub struct SystemUsbReadOnlyBackend {
    udev_rule_path: PathBuf,
}

impl Default for SystemUsbReadOnlyBackend {
    fn default() -> Self {
        Self {
            udev_rule_path: PathBuf::from(DEFAULT_UDEV_RULE_PATH),
        }
    }
}

impl SystemUsbReadOnlyBackend {
    /// Creates a backend targeting a specific udev rule path.
    #[must_use]
    pub const fn with_udev_rule_path(udev_rule_path: PathBuf) -> Self {
        Self { udev_rule_path }
    }
}

impl UsbReadOnlyBackend for SystemUsbReadOnlyBackend {
    fn udev_rule_path(&self) -> &Path {
        &self.udev_rule_path
    }

    fn is_available(&self) -> Result<(), String> {
        let udevadm = Command::new("udevadm")
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("udevadm is unavailable: {error}"))?;
        if !udevadm.status.success() {
            return Err("udevadm returned a non-zero exit status".to_owned());
        }
        let blockdev = Command::new("blockdev")
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("blockdev is unavailable: {error}"))?;
        if !blockdev.status.success() {
            return Err("blockdev returned a non-zero exit status".to_owned());
        }
        Ok(())
    }

    fn read_udev_rule(&self) -> Result<Option<String>, String> {
        match fs::read_to_string(&self.udev_rule_path) {
            Ok(content) => Ok(Some(content)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!(
                "could not read {}: {error}",
                self.udev_rule_path.display()
            )),
        }
    }

    fn write_udev_rule(&self, content: &str) -> Result<(), String> {
        let parent = self
            .udev_rule_path
            .parent()
            .ok_or_else(|| "udev rule path has no parent directory".to_owned())?;
        let temp = parent.join(format!(".zorva-usb-ro-{}.tmp", std::process::id()));
        let write_res = (|| -> io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o644);
            }
            let mut file = options.open(&temp)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temp, &self.udev_rule_path)?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&temp);
        }
        write_res
            .map_err(|error| format!("could not write {}: {error}", self.udev_rule_path.display()))
    }

    fn remove_udev_rule(&self) -> Result<(), String> {
        match fs::remove_file(&self.udev_rule_path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!(
                "could not remove {}: {error}",
                self.udev_rule_path.display()
            )),
        }
    }

    fn reload_and_trigger_udev(&self) -> Result<(), String> {
        let reload = Command::new("udevadm")
            .args(["control", "--reload-rules"])
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("could not run udevadm control --reload-rules: {error}"))?;
        if !reload.status.success() {
            let stderr = String::from_utf8_lossy(&reload.stderr);
            return Err(format!("udevadm reload-rules failed: {}", stderr.trim()));
        }
        let trigger = Command::new("udevadm")
            .args([
                "trigger",
                "--subsystem-match=block",
                "--property-match=ID_BUS=usb",
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("could not run udevadm trigger: {error}"))?;
        if !trigger.status.success() {
            let stderr = String::from_utf8_lossy(&trigger.stderr);
            return Err(format!("udevadm trigger failed: {}", stderr.trim()));
        }
        Ok(())
    }

    fn set_block_device_readonly(&self, dev_path: &str) -> Result<(), String> {
        let output = Command::new("blockdev")
            .args(["--setro", dev_path])
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("could not run blockdev --setro {dev_path}: {error}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "blockdev --setro {dev_path} failed: {}",
                stderr.trim()
            ));
        }
        Ok(())
    }

    fn discover_usb_block_devices(&self) -> Result<Vec<UsbBlockDeviceState>, String> {
        discover_linux_usb_block_devices(Path::new("/sys/block"), Path::new("/proc/self/mounts"))
    }
}

/// Renders the Zorva-owned pre-mount `udev` rule (`75-zorva-usb-readonly.rules`).
///
/// Ordered at priority `75` so write protection (`ATTR{ro}="1"`, `blockdev --setro`, and
/// `UDISKS_MOUNT_OPTIONS_DEFAULTS="ro"`) runs before `80-udisks2.rules` and mount services
/// mount whole-disk devices or partitions (RFC-0005-R4).
#[must_use]
pub fn render_udev_readonly_rule() -> String {
    format!(
        "{HEADER_COMMENT}\n\
ACTION==\"add|change\", SUBSYSTEM==\"block\", ENV{{ID_BUS}}==\"usb\", ENV{{DEVTYPE}}==\"disk|partition\", ATTR{{ro}}=\"1\", ENV{{UDISKS_MOUNT_OPTIONS_DEFAULTS}}=\"ro\", RUN+=\"/usr/sbin/blockdev --setro /dev/%k\"\n"
    )
}

/// Parses `/proc/self/mounts` lines and returns mount points where `dev_path` is mounted `rw`.
#[must_use]
pub fn parse_writable_mounts_for_device(mounts_content: &str, dev_path: &str) -> Vec<String> {
    let mut writable = Vec::new();
    for line in mounts_content.lines() {
        let mut fields = line.split_whitespace();
        let (Some(src), Some(target), Some(_fstype), Some(options)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if src == dev_path && options.split(',').any(|opt| opt == "rw") {
            writable.push(target.to_owned());
        }
    }
    writable
}

fn discover_linux_usb_block_devices(
    sys_block_root: &Path,
    mounts_path: &Path,
) -> Result<Vec<UsbBlockDeviceState>, String> {
    let mounts_content = fs::read_to_string(mounts_path).unwrap_or_default();
    let entries = match fs::read_dir(sys_block_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "could not read {}: {error}",
                sys_block_root.display()
            ));
        }
    };

    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let block_dir = entry.path();
        let Ok(resolved) = fs::canonicalize(&block_dir) else {
            continue;
        };
        let resolved_str = resolved.to_string_lossy();
        if !resolved_str.contains("/usb") {
            continue;
        }
        let usb_location = extract_usb_location(&resolved_str);
        let has_sg_passthrough = has_scsi_generic_node(&block_dir);
        let disk_ro = read_ro_flag(&block_dir);
        let disk_path = format!("/dev/{name}");
        devices.push(UsbBlockDeviceState {
            writable_mounts: parse_writable_mounts_for_device(&mounts_content, &disk_path),
            dev_path: disk_path,
            is_partition: false,
            usb_location: usb_location.clone(),
            kernel_ro: disk_ro,
            has_sg_passthrough,
        });

        if let Ok(children) = fs::read_dir(&block_dir) {
            for child in children.flatten() {
                let child_name = child.file_name().to_string_lossy().into_owned();
                if !child_name.starts_with(&name) || !child.path().join("partition").exists() {
                    continue;
                }
                let part_path = format!("/dev/{child_name}");
                devices.push(UsbBlockDeviceState {
                    writable_mounts: parse_writable_mounts_for_device(&mounts_content, &part_path),
                    dev_path: part_path,
                    is_partition: true,
                    usb_location: usb_location.clone(),
                    kernel_ro: read_ro_flag(&child.path()),
                    has_sg_passthrough: false,
                });
            }
        }
    }
    devices.sort_by(|a, b| a.dev_path.cmp(&b.dev_path));
    Ok(devices)
}

fn read_ro_flag(sysfs_block_dir: &Path) -> bool {
    fs::read_to_string(sysfs_block_dir.join("ro")).is_ok_and(|val| val.trim() == "1")
}

fn has_scsi_generic_node(sysfs_block_dir: &Path) -> bool {
    let sg_dir = sysfs_block_dir.join("device/scsi_generic");
    fs::read_dir(sg_dir).is_ok_and(|mut iter| iter.next().is_some())
}

fn extract_usb_location(canonical_sysfs_path: &str) -> Option<String> {
    // Match the most specific USB port segment (for example `1-2` or `1-2.1`) before `:`.
    canonical_sysfs_path.split('/').rev().find_map(|segment| {
        let port = segment.split_once(':').map_or(segment, |(lhs, _)| lhs);
        let valid = port.contains('-')
            && port
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'.');
        valid.then(|| port.to_owned())
    })
}

fn sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

fn is_zorva_owned_rule(content: &str) -> bool {
    content
        .lines()
        .next()
        .is_some_and(|first| first.trim() == HEADER_COMMENT)
}

/// Evaluates whether the live USB block-device state and connected USB topology satisfy
/// verified read-only write protection without any uncovered paths (RFC-0005-R4, R5, R13).
#[must_use]
pub fn evaluate_readonly_verification(
    connected_devices: &[UsbDevice],
    block_devices: &[UsbBlockDeviceState],
) -> EnforcementOutcome {
    let mut issues = Vec::new();
    let policy = UsbPolicy {
        mode: UsbMode::ReadOnly,
        allowlist: Vec::new(),
    };

    for block in block_devices {
        if !block.kernel_ro {
            issues.push(format!(
                "{} is still writable (kernel ro=0)",
                block.dev_path
            ));
        }
        if !block.writable_mounts.is_empty() {
            issues.push(format!(
                "{} has active read-write mount(s): {}",
                block.dev_path,
                block.writable_mounts.join(", ")
            ));
        }
        if block.has_sg_passthrough {
            issues.push(format!(
                "{} exposes an unrestricted SCSI generic (sg*) pass-through device",
                block.dev_path
            ));
        }
    }

    for usb in connected_devices {
        let decision = policy.evaluate(usb);
        if decision == UsbDecision::Unknown {
            issues.push(format!(
                "USB device {} ({}) has incomplete or unclassified interface metadata",
                usb.identity(),
                usb.location
            ));
            continue;
        }
        // Imaging / MTP / PTP storage protocols (`06`) do not use kernel block devices.
        let has_mtp_or_imaging = usb.class.as_deref() == Some("06")
            || usb.interface_classes.iter().any(|class| class == "06");
        if has_mtp_or_imaging {
            issues.push(format!(
                "USB device {} ({}) exposes MTP/PTP imaging interface (class 06), which is not protected by block-device read-only controls",
                usb.identity(),
                usb.location
            ));
        }
        if decision == UsbDecision::ReadOnly {
            let has_verified_block = block_devices.iter().any(|block| {
                block.kernel_ro
                    && block.writable_mounts.is_empty()
                    && !block.has_sg_passthrough
                    && block
                        .usb_location
                        .as_deref()
                        .is_none_or(|loc| loc == usb.location)
            });
            if !has_verified_block {
                issues.push(format!(
                    "USB mass-storage device {} ({}) has no verified read-only kernel block device",
                    usb.identity(),
                    usb.location
                ));
            }
        }
    }

    if issues.is_empty() {
        EnforcementOutcome {
            active: true,
            state: UsbEnforcementState::Active,
            note: None,
        }
    } else {
        EnforcementOutcome {
            active: false,
            state: UsbEnforcementState::Degraded,
            note: Some(issues.join("; ")),
        }
    }
}

/// Durable controller for Zorva-owned USB read-only block-device enforcement (RFC-0005).
#[derive(Debug, Clone)]
pub struct UsbReadOnlyController {
    state_dir: PathBuf,
}

impl UsbReadOnlyController {
    /// Creates a controller storing its intent journal and exclusive lock under `state_dir`.
    #[must_use]
    pub const fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    fn journal_path(&self) -> PathBuf {
        self.state_dir.join(JOURNAL_FILE)
    }

    fn lock_path(&self) -> PathBuf {
        self.state_dir.join(LOCK_FILE)
    }

    fn ensure_private_state_dir(&self) -> Result<(), String> {
        if let Ok(meta) = fs::symlink_metadata(&self.state_dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "USB read-only state path `{}` is not a real directory",
                    self.state_dir.display()
                ));
            }
        } else {
            fs::create_dir_all(&self.state_dir).map_err(|error| {
                format!(
                    "could not create USB read-only state directory `{}`: {error}",
                    self.state_dir.display()
                )
            })?;
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&self.state_dir, fs::Permissions::from_mode(0o700)).map_err(
                |error| {
                    format!(
                        "could not restrict permissions on `{}`: {error}",
                        self.state_dir.display()
                    )
                },
            )?;
        }
        Ok(())
    }

    fn acquire_exclusive_lock(&self) -> Result<File, String> {
        self.ensure_private_state_dir()?;
        let lock_path = self.lock_path();
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW);
        }
        let file = options
            .open(&lock_path)
            .map_err(|error| format!("could not open USB read-only lock file: {error}"))?;
        file.try_lock().map_err(|error| match error {
            fs::TryLockError::WouldBlock => {
                "another USB read-only ownership operation is already in progress".to_owned()
            }
            fs::TryLockError::Error(error) => {
                format!("could not lock USB read-only journal: {error}")
            }
        })?;
        Ok(file)
    }

    fn read_journal(&self) -> Result<Option<UsbReadOnlyJournalRecord>, String> {
        match fs::read_to_string(self.journal_path()) {
            Ok(raw) => serde_json::from_str(&raw)
                .map(Some)
                .map_err(|error| format!("corrupt USB read-only journal: {error}")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("could not read USB read-only journal: {error}")),
        }
    }

    fn write_journal(&self, record: &UsbReadOnlyJournalRecord) -> Result<(), String> {
        let encoded = serde_json::to_vec_pretty(record)
            .map_err(|error| format!("could not encode USB read-only journal: {error}"))?;
        let journal_path = self.journal_path();
        let temp_path = self.state_dir.join(format!(".{JOURNAL_FILE}.tmp"));
        let res = (|| -> io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW);
            }
            let mut file = options.open(&temp_path)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
            fs::rename(&temp_path, &journal_path)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        res.map_err(|error| format!("could not persist USB read-only journal: {error}"))
    }

    fn degraded(reason: String) -> EnforcementOutcome {
        EnforcementOutcome {
            active: false,
            state: UsbEnforcementState::Degraded,
            note: Some(reason),
        }
    }

    fn enforce_and_verify_blocks(
        backend: &dyn UsbReadOnlyBackend,
        connected_devices: &[UsbDevice],
    ) -> EnforcementOutcome {
        let initial_blocks = match backend.discover_usb_block_devices() {
            Ok(blocks) => blocks,
            Err(error) => return Self::degraded(error),
        };
        let mut setro_errors = Vec::new();
        for block in &initial_blocks {
            if !block.kernel_ro
                && let Err(error) = backend.set_block_device_readonly(&block.dev_path)
            {
                setro_errors.push(error);
            }
        }
        let verified_blocks = match backend.discover_usb_block_devices() {
            Ok(blocks) => blocks,
            Err(error) => return Self::degraded(error),
        };
        let mut outcome = evaluate_readonly_verification(connected_devices, &verified_blocks);
        if !setro_errors.is_empty() {
            outcome.active = false;
            outcome.state = UsbEnforcementState::Degraded;
            let combined = match outcome.note.take() {
                Some(existing) => format!("{}; {existing}", setro_errors.join("; ")),
                None => setro_errors.join("; "),
            };
            outcome.note = Some(combined);
        }
        outcome
    }

    /// Installs the pre-mount udev rule, enforces read-only on attached USB block devices and
    /// partitions, and verifies the effective kernel and mount state (RFC-0005-R4, R5, R13).
    #[must_use]
    pub fn apply_readonly(
        &self,
        backend: &dyn UsbReadOnlyBackend,
        connected_devices: &[UsbDevice],
    ) -> EnforcementOutcome {
        let _lock = match self.acquire_exclusive_lock() {
            Ok(lock) => lock,
            Err(error) => return Self::degraded(error),
        };
        if let Err(reason) = backend.is_available() {
            return Self::degraded(reason);
        }
        let existing_rule = match backend.read_udev_rule() {
            Ok(content) => content,
            Err(error) => return Self::degraded(error),
        };
        let prior_journal = match self.read_journal() {
            Ok(journal) => journal,
            Err(error) => return Self::degraded(error),
        };
        if let Some(ref existing) = existing_rule {
            let owned_by_zorva = match prior_journal.as_ref() {
                Some(journal) if journal.phase != JournalPhase::RolledBack => {
                    sha256_hex(existing) == journal.target_rule_sha256
                }
                _ => is_zorva_owned_rule(existing),
            };
            if !owned_by_zorva {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Conflict,
                    note: Some(format!(
                        "existing non-Zorva or externally modified udev rule at {}; refusing to overwrite",
                        backend.udev_rule_path().display()
                    )),
                };
            }
        }

        let target_rule = render_udev_readonly_rule();
        let generation = prior_journal.as_ref().map_or(1, |j| j.generation + 1);
        let mut record = UsbReadOnlyJournalRecord {
            generation,
            resource_path: backend.udev_rule_path().display().to_string(),
            target_rule_sha256: sha256_hex(&target_rule),
            target_rule_content: target_rule.clone(),
            phase: JournalPhase::Intent,
        };
        if let Err(error) = self.write_journal(&record) {
            return Self::degraded(error);
        }
        if let Err(error) = backend.write_udev_rule(&target_rule) {
            return Self::degraded(error);
        }
        if let Err(error) = backend.reload_and_trigger_udev() {
            return Self::degraded(error);
        }

        let outcome = Self::enforce_and_verify_blocks(backend, connected_devices);
        record.phase = if outcome.active {
            JournalPhase::Verified
        } else {
            JournalPhase::Intent
        };
        let _ = self.write_journal(&record);
        outcome
    }

    /// Reconciles live USB read-only state on agent startup or after hotplug changes.
    #[must_use]
    pub fn reconcile_live_state(
        &self,
        backend: &dyn UsbReadOnlyBackend,
        connected_devices: &[UsbDevice],
    ) -> EnforcementOutcome {
        let _lock = match self.acquire_exclusive_lock() {
            Ok(lock) => lock,
            Err(error) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(error),
                };
            }
        };
        if let Err(reason) = backend.is_available() {
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Degraded,
                note: Some(reason),
            };
        }
        let Ok(Some(journal)) = self.read_journal() else {
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Degraded,
                note: Some("no Zorva USB read-only ownership journal recorded".to_owned()),
            };
        };
        if journal.phase == JournalPhase::RolledBack {
            return EnforcementOutcome {
                active: false,
                state: UsbEnforcementState::Inactive,
                note: None,
            };
        }
        match backend.read_udev_rule() {
            Ok(Some(existing)) if sha256_hex(&existing) == journal.target_rule_sha256 => {}
            Ok(Some(_)) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Conflict,
                    note: Some(format!(
                        "udev rule at {} was modified outside Zorva",
                        backend.udev_rule_path().display()
                    )),
                };
            }
            Ok(None) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(format!(
                        "Zorva USB read-only udev rule {} is missing",
                        backend.udev_rule_path().display()
                    )),
                };
            }
            Err(error) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(error),
                };
            }
        }
        let blocks = match backend.discover_usb_block_devices() {
            Ok(blocks) => blocks,
            Err(error) => {
                return EnforcementOutcome {
                    active: false,
                    state: UsbEnforcementState::Degraded,
                    note: Some(error),
                };
            }
        };
        evaluate_readonly_verification(connected_devices, &blocks)
    }

    /// Safely removes Zorva's owned read-only udev rule without touching foreign rules.
    #[must_use]
    pub fn recover(&self, backend: &dyn UsbReadOnlyBackend) -> UsbPolicyRecoveryResult {
        let _lock = match self.acquire_exclusive_lock() {
            Ok(lock) => lock,
            Err(error) => {
                return UsbPolicyRecoveryResult {
                    restored: false,
                    conflict: false,
                    enforcement_state: UsbEnforcementState::Degraded,
                    message: error,
                };
            }
        };
        let journal = match self.read_journal() {
            Ok(Some(journal)) if journal.phase != JournalPhase::RolledBack => journal,
            Ok(_) => {
                return UsbPolicyRecoveryResult {
                    restored: true,
                    conflict: false,
                    enforcement_state: UsbEnforcementState::Inactive,
                    message: "No active Zorva USB read-only rule to remove.".to_owned(),
                };
            }
            Err(error) => {
                return UsbPolicyRecoveryResult {
                    restored: false,
                    conflict: false,
                    enforcement_state: UsbEnforcementState::Degraded,
                    message: error,
                };
            }
        };
        match backend.read_udev_rule() {
            Ok(Some(existing)) if sha256_hex(&existing) != journal.target_rule_sha256 => {
                let mut conflicted = journal;
                conflicted.phase = JournalPhase::Conflict;
                let _ = self.write_journal(&conflicted);
                return UsbPolicyRecoveryResult {
                    restored: false,
                    conflict: true,
                    enforcement_state: UsbEnforcementState::Conflict,
                    message: format!(
                        "Refusing to remove {}: rule differs from Zorva's recorded digest",
                        backend.udev_rule_path().display()
                    ),
                };
            }
            Ok(Some(_)) => {
                if let Err(error) = backend.remove_udev_rule() {
                    return UsbPolicyRecoveryResult {
                        restored: false,
                        conflict: false,
                        enforcement_state: UsbEnforcementState::Degraded,
                        message: error,
                    };
                }
            }
            Ok(None) => {}
            Err(error) => {
                return UsbPolicyRecoveryResult {
                    restored: false,
                    conflict: false,
                    enforcement_state: UsbEnforcementState::Degraded,
                    message: error,
                };
            }
        }
        let _ = backend.reload_and_trigger_udev();
        let mut rolled_back = journal;
        rolled_back.phase = JournalPhase::RolledBack;
        if let Err(error) = self.write_journal(&rolled_back) {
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
            message: "Removed Zorva USB read-only udev rule safely.".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Debug)]
    struct FakeReadOnlyBackend {
        rule_path: PathBuf,
        available: Mutex<Result<(), String>>,
        rule_content: Mutex<Option<String>>,
        blocks: Mutex<Vec<UsbBlockDeviceState>>,
        fail_setro_for: Mutex<Option<String>>,
        reloads: Mutex<usize>,
    }

    impl FakeReadOnlyBackend {
        fn new(blocks: Vec<UsbBlockDeviceState>) -> Self {
            Self {
                rule_path: PathBuf::from("/etc/udev/rules.d/75-zorva-usb-readonly.rules"),
                available: Mutex::new(Ok(())),
                rule_content: Mutex::new(None),
                blocks: Mutex::new(blocks),
                fail_setro_for: Mutex::new(None),
                reloads: Mutex::new(0),
            }
        }
    }

    impl UsbReadOnlyBackend for FakeReadOnlyBackend {
        fn udev_rule_path(&self) -> &Path {
            &self.rule_path
        }

        fn is_available(&self) -> Result<(), String> {
            self.available.lock().unwrap().clone()
        }

        fn read_udev_rule(&self) -> Result<Option<String>, String> {
            Ok(self.rule_content.lock().unwrap().clone())
        }

        fn write_udev_rule(&self, content: &str) -> Result<(), String> {
            *self.rule_content.lock().unwrap() = Some(content.to_owned());
            Ok(())
        }

        fn remove_udev_rule(&self) -> Result<(), String> {
            *self.rule_content.lock().unwrap() = None;
            Ok(())
        }

        fn reload_and_trigger_udev(&self) -> Result<(), String> {
            *self.reloads.lock().unwrap() += 1;
            Ok(())
        }

        fn set_block_device_readonly(&self, dev_path: &str) -> Result<(), String> {
            if self.fail_setro_for.lock().unwrap().as_deref() == Some(dev_path) {
                return Err(format!("simulated blockdev --setro failure on {dev_path}"));
            }
            for block in self.blocks.lock().unwrap().iter_mut() {
                if block.dev_path == dev_path {
                    block.kernel_ro = true;
                }
            }
            Ok(())
        }

        fn discover_usb_block_devices(&self) -> Result<Vec<UsbBlockDeviceState>, String> {
            Ok(self.blocks.lock().unwrap().clone())
        }
    }

    fn usb_mass_storage(location: &str, vid: &str, pid: &str) -> UsbDevice {
        UsbDevice {
            location: location.to_owned(),
            vid: vid.to_owned(),
            pid: pid.to_owned(),
            serial: Some("SN-1".to_owned()),
            class: Some("00".to_owned()),
            interface_classes: vec!["08".to_owned()],
            interface_classes_complete: true,
        }
    }

    #[test]
    fn enforces_raw_disk_and_partitions_and_handles_composite_devices_and_removal() {
        let dir = tempfile::tempdir().unwrap();
        let controller = UsbReadOnlyController::new(dir.path().join("usb-ro"));
        // Composite device: HID keyboard (03) + mass storage (08) with whole disk + 2 partitions.
        let composite = UsbDevice {
            location: "1-2".to_owned(),
            vid: "0951".to_owned(),
            pid: "1666".to_owned(),
            serial: Some("COMP-1".to_owned()),
            class: Some("00".to_owned()),
            interface_classes: vec!["03".to_owned(), "08".to_owned()],
            interface_classes_complete: true,
        };
        let backend = FakeReadOnlyBackend::new(vec![
            UsbBlockDeviceState {
                dev_path: "/dev/sdb".to_owned(),
                is_partition: false,
                usb_location: Some("1-2".to_owned()),
                kernel_ro: false,
                writable_mounts: vec![],
                has_sg_passthrough: false,
            },
            UsbBlockDeviceState {
                dev_path: "/dev/sdb1".to_owned(),
                is_partition: true,
                usb_location: Some("1-2".to_owned()),
                kernel_ro: false,
                writable_mounts: vec![],
                has_sg_passthrough: false,
            },
            UsbBlockDeviceState {
                dev_path: "/dev/sdb2".to_owned(),
                is_partition: true,
                usb_location: Some("1-2".to_owned()),
                kernel_ro: false,
                writable_mounts: vec![],
                has_sg_passthrough: false,
            },
        ]);

        let outcome = controller.apply_readonly(&backend, std::slice::from_ref(&composite));
        assert!(outcome.active, "expected active outcome: {outcome:?}");
        assert_eq!(outcome.state, UsbEnforcementState::Active);
        assert!(
            backend
                .read_udev_rule()
                .unwrap()
                .unwrap()
                .contains("blockdev --setro /dev/%k")
        );
        assert!(
            backend
                .discover_usb_block_devices()
                .unwrap()
                .iter()
                .all(|b| b.kernel_ro),
            "raw disk and all partitions must be kernel read-only"
        );

        // Device removal: live reconciliation remains Active with zero connected storage.
        backend.blocks.lock().unwrap().clear();
        let after_removal = controller.reconcile_live_state(&backend, &[]);
        assert!(after_removal.active);
        assert_eq!(after_removal.state, UsbEnforcementState::Active);
    }

    #[test]
    fn reports_degraded_for_writable_mount_sg_passthrough_mtp_and_unwritable_partition() {
        let dir = tempfile::tempdir().unwrap();
        let controller = UsbReadOnlyController::new(dir.path().join("usb-ro"));
        let storage = usb_mass_storage("1-3", "0781", "5581");

        // 1. Existing writable mount must report Degraded, never Active.
        let rw_backend = FakeReadOnlyBackend::new(vec![UsbBlockDeviceState {
            dev_path: "/dev/sdc1".to_owned(),
            is_partition: true,
            usb_location: Some("1-3".to_owned()),
            kernel_ro: true,
            writable_mounts: vec!["/run/media/user/USB".to_owned()],
            has_sg_passthrough: false,
        }]);
        let rw_outcome = controller.apply_readonly(&rw_backend, std::slice::from_ref(&storage));
        assert!(!rw_outcome.active);
        assert_eq!(rw_outcome.state, UsbEnforcementState::Degraded);
        assert!(
            rw_outcome
                .note
                .as_deref()
                .unwrap()
                .contains("read-write mount")
        );

        // 2. SCSI generic pass-through node must report Degraded.
        let sg_backend = FakeReadOnlyBackend::new(vec![UsbBlockDeviceState {
            dev_path: "/dev/sdc".to_owned(),
            is_partition: false,
            usb_location: Some("1-3".to_owned()),
            kernel_ro: true,
            writable_mounts: vec![],
            has_sg_passthrough: true,
        }]);
        let sg_outcome = controller.apply_readonly(&sg_backend, std::slice::from_ref(&storage));
        assert!(!sg_outcome.active);
        assert_eq!(sg_outcome.state, UsbEnforcementState::Degraded);
        assert!(sg_outcome.note.as_deref().unwrap().contains("sg*"));

        // 3. MTP / PTP imaging device (class 06) must report Degraded.
        let mtp_device = UsbDevice {
            location: "1-4".to_owned(),
            vid: "18d1".to_owned(),
            pid: "4ee1".to_owned(),
            serial: None,
            class: Some("00".to_owned()),
            interface_classes: vec!["06".to_owned()],
            interface_classes_complete: true,
        };
        let mtp_backend = FakeReadOnlyBackend::new(vec![]);
        let mtp_outcome = controller.apply_readonly(&mtp_backend, &[mtp_device]);
        assert!(!mtp_outcome.active);
        assert_eq!(mtp_outcome.state, UsbEnforcementState::Degraded);
        assert!(mtp_outcome.note.as_deref().unwrap().contains("MTP/PTP"));

        // 4. Failed blockdev --setro on partition keeps state Degraded.
        let part_fail_backend = FakeReadOnlyBackend::new(vec![
            UsbBlockDeviceState {
                dev_path: "/dev/sdd".to_owned(),
                is_partition: false,
                usb_location: Some("1-3".to_owned()),
                kernel_ro: false,
                writable_mounts: vec![],
                has_sg_passthrough: false,
            },
            UsbBlockDeviceState {
                dev_path: "/dev/sdd1".to_owned(),
                is_partition: true,
                usb_location: Some("1-3".to_owned()),
                kernel_ro: false,
                writable_mounts: vec![],
                has_sg_passthrough: false,
            },
        ]);
        *part_fail_backend.fail_setro_for.lock().unwrap() = Some("/dev/sdd1".to_owned());
        let part_outcome =
            controller.apply_readonly(&part_fail_backend, std::slice::from_ref(&storage));
        assert!(!part_outcome.active);
        assert_eq!(part_outcome.state, UsbEnforcementState::Degraded);
        assert!(part_outcome.note.as_deref().unwrap().contains("/dev/sdd1"));
    }

    #[test]
    fn refuses_foreign_udev_rule_and_recovers_only_zorva_owned_rule() {
        let dir = tempfile::tempdir().unwrap();
        let controller = UsbReadOnlyController::new(dir.path().join("usb-ro"));
        let backend = FakeReadOnlyBackend::new(vec![]);
        *backend.rule_content.lock().unwrap() =
            Some("# Administrator custom rule\nACTION==\"add\", SUBSYSTEM==\"block\"\n".to_owned());

        let conflict = controller.apply_readonly(&backend, &[]);
        assert!(!conflict.active);
        assert_eq!(conflict.state, UsbEnforcementState::Conflict);
        assert!(
            backend
                .read_udev_rule()
                .unwrap()
                .unwrap()
                .contains("Administrator custom rule")
        );

        // Fresh ownership, then external modification blocks destructive removal on recovery.
        *backend.rule_content.lock().unwrap() = None;
        let active = controller.apply_readonly(&backend, &[]);
        assert!(active.active);
        *backend.rule_content.lock().unwrap() = Some("# Tampered externally\n".to_owned());
        let rec_conflict = controller.recover(&backend);
        assert!(rec_conflict.conflict);
        assert!(!rec_conflict.restored);
        assert_eq!(
            backend.read_udev_rule().unwrap().as_deref(),
            Some("# Tampered externally\n")
        );

        // Restoring Zorva's rule allows clean recovery and removes the rule file.
        *backend.rule_content.lock().unwrap() = Some(render_udev_readonly_rule());
        let ok = controller.recover(&backend);
        assert!(ok.restored);
        assert!(!ok.conflict);
        assert_eq!(backend.read_udev_rule().unwrap(), None);
    }

    #[test]
    fn parses_writable_mounts_accurately() {
        let mounts = "\
/dev/sda1 /boot ext4 ro,relatime 0 0\n\
/dev/sdb1 /run/media/alice/FLASH vfat rw,nosuid,nodev,relatime 0 0\n\
/dev/sdb2 /mnt/ro vfat ro,nosuid,nodev 0 0\n";
        assert_eq!(
            parse_writable_mounts_for_device(mounts, "/dev/sdb1"),
            vec!["/run/media/alice/FLASH".to_owned()]
        );
        assert_eq!(
            parse_writable_mounts_for_device(mounts, "/dev/sdb2"),
            Vec::<String>::new()
        );
    }
}
