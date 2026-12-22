//! On-download directory watcher using Linux `inotify` (via `notify`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use notify::event::{AccessKind, AccessMode, ModifyKind};
use notify::{Event, EventKind as NotifyEventKind, RecursiveMode, Watcher};
use tokio::sync::{RwLock, mpsc, watch};
use tracing::{debug, info, warn};
use zorva_core::protection::{QuarantineEntry, ScanReport, ScanVerdict};

use crate::feeds::ThreatIndex;
use crate::scanner::engine::scan_file_with_yara;
use crate::scanner::quarantine::{QuarantineError, quarantine_file};
use crate::scanner::yara::YaraRuleSet;
use crate::store::Store;

/// Temporary file extensions created by browsers while downloads are still in progress.
const PARTIAL_DOWNLOAD_EXTENSIONS: &[&str] = &["part", "crdownload", "tmp", "download", "filepart"];

fn record_and_quarantine_download(
    quarantine_dir: &Path,
    report: &ScanReport,
    store: &Store,
) -> Result<QuarantineEntry, QuarantineError> {
    if let Err(error) = super::record_detection(store, report, "download scan") {
        warn!(%error, "could not record downloaded file detection");
    }
    quarantine_file(quarantine_dir, report, store)
}

/// Returns `true` if `path` looks like an incomplete browser download that should be skipped
/// until renamed on completion.
#[must_use]
pub fn is_partial_download(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| PARTIAL_DOWNLOAD_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Discovers default user `Downloads` directories on Linux (`/home/*/Downloads`)
/// or Windows (`%SystemDrive%\Users\*\Downloads`).
#[must_use]
pub fn discover_download_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(windows)]
    {
        let drive = std::env::var_os("SystemDrive")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from(r"C:\"), |d| PathBuf::from(d).join(r"\"));
        let users_root = drive.join("Users");
        if let Ok(entries) = std::fs::read_dir(&users_root) {
            for entry in entries.flatten() {
                let home_path = entry.path();
                let home_ok = std::fs::symlink_metadata(&home_path)
                    .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir());
                if !home_ok {
                    continue;
                }
                let candidate = home_path.join("Downloads");
                let is_real_dir = std::fs::symlink_metadata(&candidate)
                    .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir());
                if is_real_dir && !dirs.contains(&candidate) {
                    dirs.push(candidate);
                }
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let candidate = PathBuf::from(profile).join("Downloads");
            let is_real_dir = std::fs::symlink_metadata(&candidate)
                .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir());
            if is_real_dir && !dirs.contains(&candidate) {
                dirs.push(candidate);
            }
        }
        return dirs;
    }
    #[cfg(not(windows))]
    {
        if let Ok(entries) = std::fs::read_dir("/home") {
            for entry in entries.flatten() {
                let home_path = entry.path();
                let home_ok = std::fs::symlink_metadata(&home_path)
                    .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir());
                if !home_ok {
                    continue;
                }
                let candidate = home_path.join("Downloads");
                let is_real_dir = std::fs::symlink_metadata(&candidate)
                    .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir());
                if is_real_dir {
                    dirs.push(candidate);
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let candidate = PathBuf::from(home).join("Downloads");
            let is_real_dir = std::fs::symlink_metadata(&candidate)
                .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir());
            if is_real_dir && !dirs.contains(&candidate) {
                dirs.push(candidate);
            }
        }
        dirs
    }
}

/// Starts watching `watch_dirs` for completed file downloads and automatically scans & quarantines
/// malicious files until `shutdown_rx` signals termination.
///
/// # Errors
///
/// Returns a [`notify::Error`] if the underlying OS watcher cannot be initialized.
pub async fn run_download_watcher(
    watch_dirs: Vec<PathBuf>,
    quarantine_dir: PathBuf,
    threats: Arc<RwLock<ThreatIndex>>,
    yara_rules: Arc<YaraRuleSet>,
    store: Store,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), notify::Error> {
    let (tx, mut rx) = mpsc::channel::<PathBuf>(256);

    let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
        let Ok(event) = res else {
            return;
        };
        let interesting = matches!(
            event.kind,
            NotifyEventKind::Access(AccessKind::Close(AccessMode::Write))
                | NotifyEventKind::Create(_)
                | NotifyEventKind::Modify(ModifyKind::Name(_))
        );
        if !interesting {
            return;
        }
        for path in event.paths {
            if !is_partial_download(&path) {
                let _ = tx.try_send(path);
            }
        }
    })?;

    for dir in &watch_dirs {
        if dir.exists() {
            watcher.watch(dir, RecursiveMode::NonRecursive)?;
            info!(dir = %dir.display(), "watching directory for downloaded files");
        }
    }

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_path = rx.recv() => {
                let Some(path) = maybe_path else {
                    break;
                };
                if !path.is_file() || is_partial_download(&path) {
                    continue;
                }
                // Brief settle delay so writers finish flushing before we hash.
                tokio::time::sleep(Duration::from_millis(75)).await;
                if !path.is_file() {
                    continue;
                }

                let snapshot = threats.read().await.clone();
                let yara = Arc::clone(&yara_rules);
                let scan_path = path.clone();
                let report =
                    tokio::task::spawn_blocking(move || scan_file_with_yara(&scan_path, &snapshot, &yara))
                        .await;

                match report {
                    Ok(Ok(report)) => {
                        debug!(path = %report.path, verdict = ?report.verdict, "scanned downloaded file");
                        if let Some(event) = super::package_exception_event(&report)
                            && let Err(error) = store.insert_event(&event)
                        {
                            warn!(%error, "could not record a hash list exception");
                        }
                        if report.verdict == ScanVerdict::Malicious {
                            let q_dir = quarantine_dir.clone();
                            let store_clone = store.clone();
                            let q_res = tokio::task::spawn_blocking(move || {
                                record_and_quarantine_download(&q_dir, &report, &store_clone)
                            })
                            .await;
                            match q_res {
                                Ok(Ok(entry)) => {
                                    info!(id = %entry.id, path = %entry.original_path, "quarantined downloaded threat");
                                }
                                Ok(Err(err)) => {
                                    warn!(error = %err, "failed to quarantine malicious download");
                                }
                                Err(err) => {
                                    warn!(error = %err, "quarantine task join error");
                                }
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        debug!(path = %path.display(), error = %err, "skipped unreadable file");
                    }
                    Err(err) => {
                        warn!(error = %err, "scan task join error");
                    }
                }
            }
        }
    }

    drop(watcher);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_browser_partial_download_extensions() {
        assert!(is_partial_download(Path::new(
            "/home/u/Downloads/file.zip.part"
        )));
        assert!(is_partial_download(Path::new(
            "/home/u/Downloads/file.bin.crdownload"
        )));
        assert!(!is_partial_download(Path::new(
            "/home/u/Downloads/eicar.com"
        )));
    }

    #[test]
    fn failed_quarantine_keeps_the_download_detection() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("download");
        std::fs::write(&file, b"sample").unwrap();
        let invalid_vault = dir.path().join("not-a-directory");
        std::fs::write(&invalid_vault, b"file").unwrap();
        let store = Store::open_in_memory().unwrap();
        let report = ScanReport {
            path: file.display().to_string(),
            sha256: "ab".repeat(32),
            file_size: 6,
            verdict: ScanVerdict::Malicious,
            rule_name: Some("test-rule".into()),
            quarantined_id: None,
        };
        assert!(record_and_quarantine_download(&invalid_vault, &report, &store).is_err());
        assert!(file.exists());
        let events = store.list_events_after(0, 10).unwrap().events;
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].kind,
            zorva_core::protection::EventKind::FileMalicious
        );
        assert_eq!(events[0].target, report.path);
        assert_eq!(events[0].rule_name.as_deref(), Some("test-rule"));
        assert_eq!(
            events[0].file_sha256.as_deref(),
            Some(report.sha256.as_str())
        );
    }
}
