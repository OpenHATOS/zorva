//! Per-file RPM transaction evidence for File Integrity Monitoring (RFC-0006).
//!
//! Classifies monitored file changes using exact per-file before/after state
//! evidence from completed local RPM transactions. Incomplete, failed, expired,
//! mismatched, or unavailable evidence never suppresses an integrity alert.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zorva_core::protection::{AlertSeverity, EventKind, SecurityEvent};

use crate::fim::{FimChange, FimChangeKind, FimMetadata};

/// Maximum number of pending evidence files accepted in the local spool directory.
pub const MAX_SPOOL_FILES: usize = 256;
/// Maximum byte length of a single evidence batch file (1 MiB).
pub const MAX_EVIDENCE_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum future clock skew permitted for `recorded_at_unix`.
const MAX_CLOCK_SKEW_SECS: i64 = 60;

/// Terminal result of an RPM transaction reported by an evidence producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpmTransactionResult {
    /// The RPM transaction completed without error.
    Succeeded,
    /// The RPM transaction failed (including a failing scriptlet).
    Failed,
    /// The transaction never recorded a terminal outcome.
    Incomplete,
}

/// Supported per-file RPM actions that can account for a FIM change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpmFileAction {
    /// New file installed by an RPM package.
    Install,
    /// Existing file replaced or updated by an RPM package.
    Upgrade,
    /// Existing file removed by an RPM package.
    Remove,
    /// Any other action (for example scriptlet side effect) cannot suppress alerts.
    Unsupported,
}

/// Complete per-file evidence emitted for one monitored path in an RPM transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpmFileEvidence {
    /// Unique identifier for single-use atomic consumption.
    pub evidence_id: String,
    /// Unique RPM transaction identifier.
    pub transaction_id: String,
    /// Terminal transaction result; only [`RpmTransactionResult::Succeeded`] may match.
    pub transaction_result: RpmTransactionResult,
    /// Package NEVRA identity, for example `openssh-server-9.9p1-1.fc45.x86_64`.
    pub package_nevra: String,
    /// Exact absolute path key (`/...` or `nonutf8-hex:<hex>` matching [`crate::fim`]).
    pub path_key: String,
    /// Per-file action performed by RPM.
    pub action: RpmFileAction,
    /// Captured metadata before the file change (`None` for installs).
    pub before: Option<FimMetadata>,
    /// Captured metadata after the file change (`None` for removals).
    pub after: Option<FimMetadata>,
    /// Unix timestamp (seconds) when the producer recorded the evidence.
    pub recorded_at_unix: i64,
    /// Unix timestamp (seconds) after which this evidence is expired and unusable.
    pub expires_at_unix: i64,
}

/// Durable local audit record retained whenever FIM accepts a change via RPM evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimAcceptedChange {
    /// Unique audit record identifier.
    pub id: String,
    /// RPM transaction identifier that produced the evidence.
    pub transaction_id: String,
    /// Package NEVRA that owned the file action.
    pub package_nevra: String,
    /// Exact monitored path key.
    pub path_key: String,
    /// Observed FIM change category.
    pub change_kind: FimChangeKind,
    /// Single-use evidence record identifier consumed by this decision.
    pub evidence_id: String,
    /// RFC 3339 timestamp when the change was accepted.
    pub accepted_at: String,
}

/// Availability state of the local RPM evidence spool directory (RFC-0006-R9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceProducerHealth {
    /// Spool directory is present, safely owned, and readable.
    Available,
    /// Evidence collection is unavailable; FIM continues scanning without suppression.
    Unavailable(String),
}

/// Result of classifying a set of FIM changes against active RPM transaction evidence.
#[derive(Debug, Default)]
pub struct FimClassification {
    /// Security events to commit (High alerts for unexplained changes, Low audit records for accepted changes).
    pub events: Vec<SecurityEvent>,
    /// Durable accepted-change audit rows to persist alongside the baseline.
    pub accepted: Vec<FimAcceptedChange>,
    /// Single-use `evidence_id` values consumed by accepted changes.
    pub consumed_evidence_ids: Vec<String>,
}

/// Encodes raw absolute path bytes into the exact key format used by [`crate::fim::FimBaseline`].
///
/// Valid absolute UTF-8 paths are kept verbatim; paths containing non-UTF-8 bytes are encoded as
/// `nonutf8-hex:<lowercase-hex>` so comparisons always operate on exact raw bytes (RFC-0006-R11).
#[must_use]
pub fn path_key_from_bytes(raw: &[u8]) -> Option<String> {
    if raw.first() != Some(&b'/') {
        return None;
    }
    match std::str::from_utf8(raw) {
        Ok(valid) => Some(valid.to_owned()),
        Err(_) => Some(format!("nonutf8-hex:{}", hex::encode(raw))),
    }
}

fn valid_path_key(key: &str) -> bool {
    key.starts_with('/')
        || key.strip_prefix("nonutf8-hex:").is_some_and(|hex_part| {
            !hex_part.is_empty()
                && hex_part.len().is_multiple_of(2)
                && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

fn has_complete_file_digest(meta: &FimMetadata) -> bool {
    meta.is_directory || !meta.sha256.is_empty()
}

/// Returns `true` only if `evidence` completely and unambiguously accounts for `change`.
#[must_use]
pub fn evidence_matches_change(
    evidence: &RpmFileEvidence,
    change: &FimChange,
    now_unix: i64,
) -> bool {
    if evidence.transaction_result != RpmTransactionResult::Succeeded {
        return false;
    }
    if evidence.evidence_id.trim().is_empty()
        || evidence.transaction_id.trim().is_empty()
        || evidence.package_nevra.trim().is_empty()
    {
        return false;
    }
    if evidence.expires_at_unix <= now_unix
        || evidence.recorded_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS)
        || evidence.expires_at_unix <= evidence.recorded_at_unix
    {
        return false;
    }
    if !valid_path_key(&evidence.path_key) || evidence.path_key != change.path {
        return false;
    }

    match (change.kind, evidence.action) {
        (FimChangeKind::Added, RpmFileAction::Install) => {
            evidence.before.is_none()
                && change.previous.is_none()
                && evidence.after.as_ref().is_some_and(|after| {
                    has_complete_file_digest(after) && change.current.as_ref() == Some(after)
                })
        }
        (FimChangeKind::Modified, RpmFileAction::Upgrade) => {
            let before_ok = evidence.before.as_ref().is_some_and(|before| {
                has_complete_file_digest(before) && change.previous.as_ref() == Some(before)
            });
            let after_ok = evidence.after.as_ref().is_some_and(|after| {
                has_complete_file_digest(after) && change.current.as_ref() == Some(after)
            });
            before_ok && after_ok
        }
        (FimChangeKind::Removed, RpmFileAction::Remove) => {
            evidence.after.is_none()
                && change.current.is_none()
                && evidence.before.as_ref().is_some_and(|before| {
                    has_complete_file_digest(before) && change.previous.as_ref() == Some(before)
                })
        }
        _ => false,
    }
}

/// Classifies all detected FIM changes against unconsumed RPM evidence records.
///
/// Each matching evidence record is consumed at most once so overlapping scans or
/// repeated modifications cannot reuse evidence (RFC-0006-R12).
#[must_use]
pub fn classify_fim_changes<F>(
    changes: Vec<FimChange>,
    evidence: &[RpmFileEvidence],
    now_unix: i64,
    alert_summary: F,
) -> FimClassification
where
    F: Fn(&FimChange) -> String,
{
    let mut out = FimClassification::default();
    let mut used_ids = HashSet::new();
    let now_ts = Timestamp::now();

    for change in changes {
        let matched = evidence.iter().find(|record| {
            !used_ids.contains(&record.evidence_id)
                && evidence_matches_change(record, &change, now_unix)
        });
        let file_sha256 = change.current.as_ref().and_then(|metadata| {
            (!metadata.is_directory && !metadata.sha256.is_empty()).then(|| metadata.sha256.clone())
        });

        if let Some(record) = matched {
            used_ids.insert(record.evidence_id.clone());
            out.consumed_evidence_ids.push(record.evidence_id.clone());
            out.accepted.push(FimAcceptedChange {
                id: Uuid::new_v4().to_string(),
                transaction_id: record.transaction_id.clone(),
                package_nevra: record.package_nevra.clone(),
                path_key: change.path.clone(),
                change_kind: change.kind,
                evidence_id: record.evidence_id.clone(),
                accepted_at: now_ts.to_string(),
            });
            out.events.push(SecurityEvent {
                network_src_ip: None,
                file_sha256,
                execution_outcome: None,
                id: Uuid::new_v4(),
                kind: EventKind::IntegrityChanged,
                mitre_techniques: zorva_core::protection::event_techniques(
                    EventKind::IntegrityChanged,
                ),
                severity: AlertSeverity::Low,
                summary: format!(
                    "Accepted RPM file integrity change ({:?}) for `{}` (tx {} package {})",
                    change.kind, change.path, record.transaction_id, record.package_nevra
                ),
                target: change.path,
                rule_name: Some("fim.rpm_evidence".to_owned()),
                occurred_at: now_ts,
                process: None,
            });
        } else {
            out.events.push(SecurityEvent {
                network_src_ip: None,
                file_sha256,
                execution_outcome: None,
                id: Uuid::new_v4(),
                kind: EventKind::IntegrityChanged,
                mitre_techniques: zorva_core::protection::event_techniques(
                    EventKind::IntegrityChanged,
                ),
                severity: AlertSeverity::High,
                summary: alert_summary(&change),
                target: change.path,
                rule_name: Some("fim".to_owned()),
                occurred_at: now_ts,
                process: None,
            });
        }
    }
    out
}

fn check_private_spool_dir(dir: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|error| format!("RPM evidence spool unavailable: {error}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("RPM evidence spool path is not a real directory".to_owned());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err(
                "RPM evidence spool directory permissions or ownership are unsafe".to_owned(),
            );
        }
    }
    Ok(())
}

/// Non-blocking, bounded evidence writer for a local privileged producer (RFC-0006-R8).
///
/// Fails fast when the spool directory is missing, full, or unwritable so a package
/// transaction is never stalled or interrupted by evidence storage failures.
///
/// # Errors
///
/// Returns an error if the spool is unavailable, full, or the batch exceeds size limits.
pub fn write_evidence_batch_bounded(
    spool_dir: &Path,
    records: &[RpmFileEvidence],
) -> Result<(), String> {
    check_private_spool_dir(spool_dir)?;
    let existing_count = fs::read_dir(spool_dir)
        .map_err(|error| format!("could not list RPM evidence spool: {error}"))?
        .filter_map(Result::ok)
        .count();
    if existing_count >= MAX_SPOOL_FILES {
        return Err(
            "RPM evidence spool is full; dropping evidence without blocking RPM".to_owned(),
        );
    }
    let encoded = serde_json::to_vec(records)
        .map_err(|error| format!("could not encode RPM evidence batch: {error}"))?;
    if u64::try_from(encoded.len()).unwrap_or(u64::MAX) > MAX_EVIDENCE_FILE_BYTES {
        return Err("RPM evidence batch exceeds 1 MiB limit".to_owned());
    }
    let id = Uuid::new_v4();
    let temp = spool_dir.join(format!(".{id}.tmp"));
    let final_path = spool_dir.join(format!("{id}.json"));
    let write_res = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW);
        }
        let mut file = options.open(&temp)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        fs::rename(&temp, &final_path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_res.map_err(|error| format!("could not write RPM evidence batch: {error}"))
}

/// Reads and drains valid evidence batch files from `spool_dir` into `store`.
///
/// Returns [`EvidenceProducerHealth::Unavailable`] when the spool directory is missing,
/// unsafe, or unreadable without stopping file integrity monitoring (RFC-0006-R9).
#[must_use]
pub fn ingest_spool_into_store(
    spool_dir: &Path,
    store: &crate::store::Store,
    now_unix: i64,
) -> EvidenceProducerHealth {
    if let Err(reason) = check_private_spool_dir(spool_dir) {
        return EvidenceProducerHealth::Unavailable(reason);
    }
    let entries = match fs::read_dir(spool_dir) {
        Ok(entries) => entries,
        Err(error) => {
            return EvidenceProducerHealth::Unavailable(format!(
                "could not read RPM evidence spool: {error}"
            ));
        }
    };
    let mut processed = 0_usize;
    for entry in entries.flatten() {
        if processed >= MAX_SPOOL_FILES {
            break;
        }
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.len() > MAX_EVIDENCE_FILE_BYTES
        {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if let Ok(records) = serde_json::from_slice::<Vec<RpmFileEvidence>>(&bytes)
            && store.insert_rpm_evidence(&records).is_ok()
        {
            let _ = fs::remove_file(&path);
            processed += 1;
        }
    }
    let _ = store.purge_expired_rpm_evidence(now_unix);
    EvidenceProducerHealth::Available
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(sha: &str, mode: u32) -> FimMetadata {
        FimMetadata {
            sha256: sha.to_owned(),
            is_directory: false,
            unhashed_fingerprint: None,
            mode,
            uid: 0,
            gid: 0,
        }
    }

    fn sample_upgrade_evidence(path: &str, now: i64) -> RpmFileEvidence {
        RpmFileEvidence {
            evidence_id: "ev-1".to_owned(),
            transaction_id: "tx-42".to_owned(),
            transaction_result: RpmTransactionResult::Succeeded,
            package_nevra: "openssh-server-9.9p1-1.fc45.x86_64".to_owned(),
            path_key: path.to_owned(),
            action: RpmFileAction::Upgrade,
            before: Some(meta("aaa", 0o600)),
            after: Some(meta("bbb", 0o600)),
            recorded_at_unix: now - 10,
            expires_at_unix: now + 300,
        }
    }

    fn sample_change(path: &str, before: &str, after: &str) -> FimChange {
        FimChange {
            path: path.to_owned(),
            kind: FimChangeKind::Modified,
            previous: Some(meta(before, 0o600)),
            current: Some(meta(after, 0o600)),
            permission_changed: false,
        }
    }

    #[test]
    fn exact_evidence_accepts_expected_change_while_unrelated_file_alerts() {
        let now = 1_700_000_000;
        let evidence = vec![sample_upgrade_evidence("/etc/ssh/sshd_config", now)];
        let changes = vec![
            sample_change("/etc/ssh/sshd_config", "aaa", "bbb"),
            sample_change("/etc/sudoers.d/backdoor", "111", "222"),
        ];
        let classified =
            classify_fim_changes(changes, &evidence, now, |c| format!("alert {}", c.path));
        assert_eq!(classified.accepted.len(), 1);
        assert_eq!(classified.accepted[0].transaction_id, "tx-42");
        assert_eq!(classified.consumed_evidence_ids, vec!["ev-1"]);
        assert_eq!(classified.events.len(), 2);
        assert_eq!(classified.events[0].severity, AlertSeverity::Low);
        assert_eq!(
            classified.events[0].rule_name.as_deref(),
            Some("fim.rpm_evidence")
        );
        // Unrelated file change during the same transaction MUST remain a High alert (RFC-0006-R4).
        assert_eq!(classified.events[1].severity, AlertSeverity::High);
        assert_eq!(classified.events[1].rule_name.as_deref(), Some("fim"));
    }

    #[test]
    fn failed_expired_mismatched_or_missing_digest_evidence_never_suppresses_alert() {
        let now = 1_700_000_000;
        let change = sample_change("/etc/ssh/sshd_config", "aaa", "bbb");

        // Failed transaction (RFC-0006-R3).
        let mut failed = sample_upgrade_evidence("/etc/ssh/sshd_config", now);
        failed.transaction_result = RpmTransactionResult::Failed;
        assert!(!evidence_matches_change(&failed, &change, now));

        // Expired evidence (RFC-0006-R2).
        let mut expired = sample_upgrade_evidence("/etc/ssh/sshd_config", now);
        expired.expires_at_unix = now - 1;
        assert!(!evidence_matches_change(&expired, &change, now));

        // Missing digest on regular file (RFC-0006-R2, R5).
        let mut no_digest = sample_upgrade_evidence("/etc/ssh/sshd_config", now);
        no_digest.after = Some(meta("", 0o600));
        assert!(!evidence_matches_change(&no_digest, &change, now));

        // Mode mismatch between evidence and observed file (RFC-0006-R5).
        let mut mode_mismatch = sample_upgrade_evidence("/etc/ssh/sshd_config", now);
        mode_mismatch.after = Some(meta("bbb", 0o644));
        assert!(!evidence_matches_change(&mode_mismatch, &change, now));

        // Unsupported action (RFC-0006-R2).
        let mut unsupported = sample_upgrade_evidence("/etc/ssh/sshd_config", now);
        unsupported.action = RpmFileAction::Unsupported;
        assert!(!evidence_matches_change(&unsupported, &change, now));
    }

    #[test]
    fn non_utf8_paths_compare_exact_raw_bytes_and_evidence_is_single_use() {
        let now = 1_700_000_000;
        let raw_path = b"/etc/pam.d/bad-\xff-file";
        let other_raw = b"/etc/pam.d/bad-\xfe-file";
        let key = path_key_from_bytes(raw_path).unwrap();
        let other_key = path_key_from_bytes(other_raw).unwrap();
        assert_ne!(key, other_key);
        assert!(key.starts_with("nonutf8-hex:"));

        let ev = sample_upgrade_evidence(&key, now);
        let matching_change = sample_change(&key, "aaa", "bbb");
        let duplicate_change = sample_change(&key, "aaa", "bbb");
        let other_change = sample_change(&other_key, "aaa", "bbb");

        let classified = classify_fim_changes(
            vec![matching_change, duplicate_change, other_change],
            &[ev],
            now,
            |c| format!("alert {}", c.path),
        );
        // Only the first exact-byte match consumes the single-use evidence (RFC-0006-R11, R12).
        assert_eq!(classified.accepted.len(), 1);
        assert_eq!(classified.events[0].severity, AlertSeverity::Low);
        assert_eq!(classified.events[1].severity, AlertSeverity::High);
        assert_eq!(classified.events[2].severity, AlertSeverity::High);
    }

    #[test]
    fn bounded_spool_fails_fast_when_unavailable_or_full_and_ingests_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let spool_dir = dir.path().join("spool");
        let missing = write_evidence_batch_bounded(&spool_dir, &[]);
        assert!(missing.is_err());

        fs::create_dir(&spool_dir).unwrap();
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&spool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let now = 1_700_000_000;
        let ev = sample_upgrade_evidence("/etc/ssh/sshd_config", now);
        write_evidence_batch_bounded(&spool_dir, std::slice::from_ref(&ev)).unwrap();

        let store = crate::store::Store::open_in_memory().unwrap();
        let health = ingest_spool_into_store(&spool_dir, &store, now);
        assert_eq!(health, EvidenceProducerHealth::Available);
        let active = store.load_active_rpm_evidence(now).unwrap();
        assert_eq!(active, vec![ev]);
        // Spool file drained after durable SQLite ingest.
        assert_eq!(fs::read_dir(&spool_dir).unwrap().count(), 0);
    }
}
