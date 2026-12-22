//! Restricted local quarantine vault with safe restore and permanent deletion.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zorva_core::protection::{
    AlertSeverity, EventKind, QuarantineEntry, ScanReport, ScanVerdict, SecurityEvent,
};

use crate::hash_lists::HASH_LIST_RULE;
use crate::store::{Store, StoreError};

/// Errors returned by quarantine operations.
#[derive(Debug, Error)]
pub enum QuarantineError {
    /// Filesystem I/O error.
    #[error("quarantine I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Database persistence error.
    #[error("quarantine store error: {0}")]
    Store(#[from] StoreError),
    /// Requested quarantine entry was not found.
    #[error("quarantine entry `{0}` not found")]
    NotFound(Uuid),
}

/// Moves a detected file into `quarantine_dir` with restrictive permissions and logs the event.
///
/// # Errors
///
/// Returns [`QuarantineError`] if moving the file or persisting metadata fails.
pub fn quarantine_file(
    quarantine_dir: &Path,
    report: &ScanReport,
    store: &Store,
) -> Result<QuarantineEntry, QuarantineError> {
    std::fs::create_dir_all(quarantine_dir)?;
    set_dir_permissions(quarantine_dir)?;

    let id = Uuid::new_v4();
    let src = Path::new(&report.path);
    let dst = quarantine_dir.join(format!("{id}.quar"));

    move_file_cross_fs(src, &dst)?;
    set_quarantine_file_permissions(&dst)?;

    let rule_name = report
        .rule_name
        .clone()
        .unwrap_or_else(|| "unknown_threat".to_owned());

    let entry = QuarantineEntry {
        id,
        original_path: report.path.clone(),
        quarantine_path: dst.display().to_string(),
        sha256: report.sha256.clone(),
        rule_name: rule_name.clone(),
        file_size: report.file_size,
        quarantined_at: Timestamp::now(),
    };

    store.insert_quarantine(&entry)?;

    let event = SecurityEvent {
        network_src_ip: None,
        file_sha256: Some(report.sha256.clone()),
        execution_outcome: None,
        id: Uuid::new_v4(),
        kind: EventKind::FileQuarantined,
        mitre_techniques: zorva_core::protection::event_techniques(EventKind::FileQuarantined),
        severity: AlertSeverity::Critical,
        summary: format!("Quarantined malicious file `{}` ({rule_name})", report.path),
        target: report.path.clone(),
        rule_name: Some(rule_name),
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = store.insert_event(&event);

    Ok(entry)
}

/// Moves a file that a hash list blocked into quarantine. The file stays if its content is
/// not the content that was blocked.
///
/// # Errors
///
/// Returns [`QuarantineError`] if the file cannot be read or moved.
pub fn quarantine_blocked_file(
    quarantine_dir: &Path,
    path: &Path,
    sha256: &str,
    store: &Store,
) -> Result<Option<QuarantineEntry>, QuarantineError> {
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Ok(None);
    }
    let mut file = std::fs::File::open(path)?;
    let file_size = file.metadata()?.len();
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 65_536];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    if hex::encode(hasher.finalize()) != sha256 {
        return Ok(None);
    }
    let report = ScanReport {
        path: path.display().to_string(),
        sha256: sha256.to_owned(),
        file_size,
        verdict: ScanVerdict::Malicious,
        rule_name: Some(HASH_LIST_RULE.to_owned()),
        quarantined_id: None,
    };
    quarantine_file(quarantine_dir, &report, store).map(Some)
}

/// Restores a quarantined file back to its original path and removes its vault record.
///
/// # Errors
///
/// Returns [`QuarantineError`] if the record does not exist or restoring fails.
pub fn restore_entry(id: Uuid, store: &Store) -> Result<QuarantineEntry, QuarantineError> {
    let entry = store
        .get_quarantine(id)?
        .ok_or(QuarantineError::NotFound(id))?;

    let src = PathBuf::from(&entry.quarantine_path);
    let dst = PathBuf::from(&entry.original_path);
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }

    move_file_cross_fs(&src, &dst)?;
    let _ = store.delete_quarantine(id)?;

    let event = SecurityEvent {
        network_src_ip: None,
        file_sha256: Some(entry.sha256.clone()),
        execution_outcome: None,
        id: Uuid::new_v4(),
        kind: EventKind::FileRestored,
        mitre_techniques: zorva_core::protection::event_techniques(EventKind::FileRestored),
        severity: AlertSeverity::Medium,
        summary: format!("Restored quarantined file to `{}`", entry.original_path),
        target: entry.original_path.clone(),
        rule_name: Some(entry.rule_name.clone()),
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = store.insert_event(&event);

    Ok(entry)
}

/// Permanently deletes a quarantined file from disk and removes its database record.
///
/// # Errors
///
/// Returns [`QuarantineError`] if the record does not exist or deletion fails.
pub fn delete_entry(id: Uuid, store: &Store) -> Result<(), QuarantineError> {
    let entry = store
        .get_quarantine(id)?
        .ok_or(QuarantineError::NotFound(id))?;

    let path = PathBuf::from(&entry.quarantine_path);
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    let _ = store.delete_quarantine(id)?;
    Ok(())
}

fn move_file_cross_fs(src: &Path, dst: &Path) -> std::io::Result<()> {
    if std::fs::rename(src, dst).is_err() {
        std::fs::copy(src, dst)?;
        std::fs::remove_file(src)?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_dir_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_dir_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_quarantine_file_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_quarantine_file_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn quarantine_and_restore_round_trip() {
        let root = tempdir().expect("tempdir");
        let downloads = root.path().join("Downloads");
        let vault = root.path().join("quarantine");
        std::fs::create_dir_all(&downloads).expect("create downloads");

        let sample = downloads.join("eicar.com");
        std::fs::write(&sample, b"test-payload").expect("write sample");

        let store = Store::open_in_memory().expect("store");
        let report = ScanReport {
            path: sample.display().to_string(),
            sha256: "abc123".to_owned(),
            file_size: 12,
            verdict: ScanVerdict::Malicious,
            rule_name: Some("EICAR-Test-Signature".to_owned()),
            quarantined_id: None,
        };

        let entry = quarantine_file(&vault, &report, &store).expect("quarantine");
        assert!(!sample.exists());
        assert!(Path::new(&entry.quarantine_path).exists());

        let restored = restore_entry(entry.id, &store).expect("restore");
        assert_eq!(restored.original_path, sample.display().to_string());
        assert!(sample.exists());
        assert_eq!(store.list_quarantine().expect("list").len(), 0);
    }
}
