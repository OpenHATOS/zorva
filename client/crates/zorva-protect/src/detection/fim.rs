//! File integrity monitoring for critical system paths.

use std::collections::BTreeMap;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use jiff::Timestamp;
use notify::{Event, EventKind as NotifyEventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{mpsc, watch};

use crate::fim;
use crate::fim_rpm;
use crate::store::Store;

// Bound scan frequency when a busy directory produces continuous notifications.
const NOTIFICATION_DEBOUNCE: Duration = Duration::from_secs(1);

fn watch_targets(roots: &[PathBuf]) -> BTreeMap<PathBuf, bool> {
    let mut targets = BTreeMap::new();
    for root in roots {
        if fim::validate_root(root).is_err() {
            continue;
        }
        if std::fs::symlink_metadata(root).is_ok_and(|metadata| metadata.is_dir()) {
            targets.insert(root.clone(), true);
        }
        // Watch the closest existing parent for deletion, replacement, or
        // creation of a missing root without recursively watching that parent.
        let mut parent = root.parent();
        while let Some(path) = parent {
            if path.is_dir() {
                targets.entry(path.to_path_buf()).or_insert(false);
                break;
            }
            parent = path.parent();
        }
    }
    targets
}

fn relevant_event(event: &Event, roots: &[PathBuf]) -> bool {
    if matches!(event.kind, NotifyEventKind::Access(_)) {
        return false;
    }
    event.paths.is_empty()
        || event.paths.iter().any(|path| {
            roots
                .iter()
                .any(|root| path.starts_with(root) || root.starts_with(path))
        })
}

fn queue_watcher_event(
    result: notify::Result<Event>,
    roots: &[PathBuf],
    sender: &mpsc::Sender<()>,
    needs_restart: &AtomicBool,
) {
    let relevant = match result {
        Ok(event) if event.need_rescan() => {
            // Events may have been lost, including directory-creation events
            // needed to install recursive watches. Rebuild and scan all roots.
            needs_restart.store(true, Ordering::Release);
            true
        }
        Ok(event) => relevant_event(&event, roots),
        Err(error) => {
            tracing::warn!(%error, "file integrity watcher reported an error");
            // A full channel must not lose the fact that the watcher needs replacement.
            needs_restart.store(true, Ordering::Release);
            true
        }
    };
    if relevant {
        let _ = sender.try_send(());
    }
}

fn start_watcher(
    roots: &[PathBuf],
    targets: &BTreeMap<PathBuf, bool>,
    sender: mpsc::Sender<()>,
    needs_restart: Arc<AtomicBool>,
) -> notify::Result<RecommendedWatcher> {
    let monitored = roots.to_vec();
    let mut watcher = RecommendedWatcher::new(
        move |result: notify::Result<Event>| {
            queue_watcher_event(result, &monitored, &sender, &needs_restart);
        },
        notify::Config::default().with_follow_symlinks(false),
    )?;
    for (path, recursive) in targets {
        let mode = if *recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        if let Err(error) = watcher.watch(Path::new(&path), mode) {
            tracing::warn!(%error, path = %path.display(), "could not watch file integrity path; periodic scans remain active");
            return Err(error);
        }
    }
    Ok(watcher)
}

fn change_summary(change: &fim::FimChange) -> String {
    let mut details = Vec::new();
    if let (Some(old), Some(new)) = (&change.previous, &change.current) {
        if old.is_directory != new.is_directory {
            details.push("entry type changed".to_owned());
        } else if old.sha256 != new.sha256 {
            // An empty digest means the file was too large to hash, so this
            // comparison cannot establish whether its content changed.
            details.push(if old.sha256.is_empty() || new.sha256.is_empty() {
                "digest availability changed".to_owned()
            } else {
                "content changed".to_owned()
            });
        }
        if old.unhashed_fingerprint.is_some()
            && new.unhashed_fingerprint.is_some()
            && old.unhashed_fingerprint != new.unhashed_fingerprint
        {
            details.push(
                "unhashed file size or timestamps changed; content was not verified".to_owned(),
            );
        }
        if old.mode != new.mode {
            details.push(format!("mode {:04o} to {:04o}", old.mode, new.mode));
        }
        if old.uid != new.uid {
            details.push(format!("UID {} to {}", old.uid, new.uid));
        }
        if old.gid != new.gid {
            details.push(format!("GID {} to {}", old.gid, new.gid));
        }
    }
    let suffix = if details.is_empty() {
        String::new()
    } else {
        format!(": {}", details.join(", "))
    };
    format!(
        "File integrity change ({:?}) for `{}`{suffix}",
        change.kind, change.path
    )
}

/// Executes one FIM scan cycle, classifying changes against any active per-file RPM
/// transaction evidence and committing alerts, accepted changes, evidence consumption,
/// and the updated baseline in one SQLite transaction (RFC-0006-R7).
#[must_use]
pub fn scan_and_commit_once(
    store: &Store,
    roots: &[PathBuf],
    evidence_spool_dir: Option<&Path>,
) -> fim_rpm::EvidenceProducerHealth {
    let now_unix = Timestamp::now().as_second();
    let health = if let Some(dir) = evidence_spool_dir {
        fim_rpm::ingest_spool_into_store(dir, store, now_unix)
    } else {
        let _ = store.purge_expired_rpm_evidence(now_unix);
        fim_rpm::EvidenceProducerHealth::Unavailable(
            "no RPM evidence spool directory configured".to_owned(),
        )
    };
    let current = match fim::capture(roots) {
        Ok(baseline) => baseline,
        Err(error) => {
            tracing::warn!(%error, "file integrity capture failed");
            return health;
        }
    };
    let baseline = match store.load_fim_baseline() {
        Ok(baseline) => baseline,
        Err(error) => {
            tracing::warn!(%error, "could not read the file integrity baseline");
            return health;
        }
    };
    let initialized = match store.fim_baseline_initialized() {
        Ok(initialized) => initialized,
        Err(error) => {
            tracing::warn!(%error, "could not read the file integrity baseline state");
            return health;
        }
    };
    if !initialized {
        if let Err(error) = store.replace_fim_baseline(&current) {
            tracing::warn!(%error, "could not record the file integrity baseline");
        } else {
            tracing::info!(
                files = current.len(),
                "recorded the file integrity baseline"
            );
        }
        return health;
    }
    let changes = fim::diff(&baseline, &current);
    let active_evidence = store.load_active_rpm_evidence(now_unix).unwrap_or_default();
    let classified =
        fim_rpm::classify_fim_changes(changes, &active_evidence, now_unix, change_summary);
    if let Err(error) = store.commit_fim_audit_with_evidence(
        &classified.events,
        &classified.accepted,
        &classified.consumed_evidence_ids,
        &current,
    ) {
        tracing::warn!(
            %error,
            "could not commit file integrity events, evidence, and baseline; will retry"
        );
    }
    health
}

/// Captures a baseline, then reports drift after notifications and at each interval.
pub async fn run_fim_monitor(
    store: Store,
    roots: Vec<PathBuf>,
    interval: Duration,
    shutdown: watch::Receiver<bool>,
) {
    run_fim_monitor_with_evidence_dir(store, roots, None, interval, shutdown).await;
}

/// Captures a baseline and reports drift while consuming per-file RPM transaction evidence
/// from an optional local spool directory without blocking or halting FIM if unavailable.
pub async fn run_fim_monitor_with_evidence_dir(
    store: Store,
    roots: Vec<PathBuf>,
    evidence_spool_dir: Option<PathBuf>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    let (notifications, mut notified) = mpsc::channel(1);
    let needs_restart = Arc::new(AtomicBool::new(false));
    let mut watcher = None;
    let mut watched_targets = BTreeMap::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            trigger = async {
                tokio::select! {
                    _ = ticker.tick() => false,
                    result = notified.recv() => result.is_some(),
                }
            } => {
                if trigger {
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        () = tokio::time::sleep(NOTIFICATION_DEBOUNCE) => {}
                    }
                    while notified.try_recv().is_ok() {}
                }
                if needs_restart.swap(false, Ordering::AcqRel) {
                    watcher = None;
                }
                let targets = watch_targets(&roots);
                if watcher.is_none() || targets != watched_targets {
                    // Do not retain a stale watch on a path that is no longer valid.
                    watcher = None;
                    match start_watcher(&roots, &targets, notifications.clone(), Arc::clone(&needs_restart)) {
                        Ok(replacement) => {
                            watcher = Some(replacement);
                            watched_targets = targets;
                        }
                        Err(error) => tracing::warn!(%error, "file integrity watcher unavailable; periodic scans remain active"),
                    }
                }
                let paths = roots.clone();
                let store_clone = store.clone();
                let spool_clone = evidence_spool_dir.clone();
                if let Err(error) = tokio::task::spawn_blocking(move || {
                    let _ = scan_and_commit_once(&store_clone, &paths, spool_clone.as_deref());
                })
                .await
                {
                    tracing::warn!(%error, "file integrity scan task failed");
                }
            }
        }
    }
    drop(watcher);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    #[cfg(unix)]
    use uuid::Uuid;

    #[test]
    fn summary_reports_content_and_permission_changes_without_guessing_large_file_content() {
        let old = fim::FimMetadata {
            sha256: "old".into(),
            is_directory: false,
            unhashed_fingerprint: None,
            mode: 0o600,
            uid: 1,
            gid: 2,
        };
        let mut new = fim::FimMetadata {
            sha256: "new".into(),
            is_directory: false,
            unhashed_fingerprint: None,
            mode: 0o644,
            uid: 3,
            gid: 4,
        };
        let mut change = fim::FimChange {
            path: "/etc/example".into(),
            kind: fim::FimChangeKind::Modified,
            previous: Some(old),
            current: Some(new.clone()),
            permission_changed: true,
        };
        let summary = change_summary(&change);
        assert!(summary.contains("content changed"));
        assert!(summary.contains("mode 0600 to 0644"));
        assert!(summary.contains("UID 1 to 3"));
        assert!(summary.contains("GID 2 to 4"));
        new.sha256.clear();
        change.current = Some(new);
        let summary = change_summary(&change);
        assert!(summary.contains("digest availability changed"));
        assert!(!summary.contains("content changed"));
        let mut previous = change.previous.take().unwrap();
        let mut current = change.current.take().unwrap();
        previous.sha256.clear();
        previous.unhashed_fingerprint = Some("old".into());
        current.unhashed_fingerprint = Some("new".into());
        change.previous = Some(previous);
        change.current = Some(current);
        let summary = change_summary(&change);
        assert!(summary.contains("content was not verified"));
        assert!(!summary.contains("content changed"));
    }

    #[test]
    fn watcher_ignores_unrelated_and_access_only_events() {
        let roots = vec![PathBuf::from("/etc/ssh/sshd_config")];
        let event = Event::new(NotifyEventKind::Any).add_path(PathBuf::from("/etc/ssh/other"));
        assert!(!relevant_event(&event, &roots));
        let parent = Event::new(NotifyEventKind::Any).add_path(PathBuf::from("/etc/ssh"));
        assert!(relevant_event(&parent, &roots));
        let access = Event::new(NotifyEventKind::Access(notify::event::AccessKind::Any))
            .add_path(roots[0].clone());
        assert!(!relevant_event(&access, &roots));
    }

    #[test]
    fn watcher_error_requests_restart_even_when_notification_channel_is_full() {
        let (sender, mut receiver) = mpsc::channel(1);
        let restart = AtomicBool::new(false);
        let roots = vec![PathBuf::from("/etc/ssh")];
        sender.try_send(()).unwrap();
        queue_watcher_event(
            Err(notify::Error::generic("watch failed")),
            &roots,
            &sender,
            &restart,
        );
        assert!(restart.swap(false, Ordering::AcqRel));
        assert!(receiver.try_recv().is_ok());
        assert!(!restart.load(Ordering::Acquire));
    }

    #[test]
    fn watcher_rescan_flag_forces_a_scan_and_restart_even_for_an_unrelated_access() {
        let (sender, mut receiver) = mpsc::channel(1);
        let restart = AtomicBool::new(false);
        let roots = vec![PathBuf::from("/etc/ssh")];
        let event = Event::new(NotifyEventKind::Access(notify::event::AccessKind::Any))
            .add_path(PathBuf::from("/unrelated"))
            .set_flag(notify::event::Flag::Rescan);
        queue_watcher_event(Ok(event.clone()), &roots, &sender, &restart);
        assert!(restart.swap(false, Ordering::AcqRel));
        assert!(receiver.try_recv().is_ok());
        sender.try_send(()).unwrap();
        queue_watcher_event(Ok(event), &roots, &sender, &restart);
        assert!(restart.load(Ordering::Acquire));
        assert!(receiver.try_recv().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn watcher_does_not_recursively_follow_a_symlink_root() {
        let dir = std::env::temp_dir().join(format!("zorva-fim-link-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("target")).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(dir.join("target"), &link).unwrap();
        let targets = watch_targets(&[link]);
        assert_eq!(targets.get(&dir), Some(&false));
        assert_eq!(targets.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn watcher_skips_roots_with_a_symbolic_link_in_the_parent_path() {
        let dir = std::env::temp_dir().join(format!("zorva-fim-parent-link-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("target/child")).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(dir.join("target"), &link).unwrap();
        assert!(watch_targets(&[link.join("child")]).is_empty());
        assert!(watch_targets(&[link.join("missing")]).is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    async fn wait_for(mut ready: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while !ready() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("monitor made no progress");
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn empty_baseline_reports_additions_and_missing_root_reports_removals() {
        let dir = std::env::temp_dir().join(format!("zorva-fim-monitor-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.join("watched");
        std::fs::create_dir(&root).unwrap();
        let store = Store::open_in_memory().unwrap();
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(run_fim_monitor(
            store.clone(),
            vec![root.clone()],
            Duration::from_millis(20),
            receiver,
        ));
        wait_for(|| store.fim_baseline_initialized().unwrap()).await;
        std::fs::write(root.join("example"), b"first").unwrap();
        wait_for(|| {
            store
                .list_events(10)
                .unwrap()
                .iter()
                .any(|event| event.summary.contains("Added"))
                && !store.load_fim_baseline().unwrap().is_empty()
        })
        .await;
        let file = root.join("example");
        let expected_hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"first"));
        assert!(store.list_events(10).unwrap().iter().any(|event| {
            event.target == file.to_string_lossy()
                && event.summary.contains("Added")
                && event.file_sha256.as_deref() == Some(expected_hash.as_str())
        }));
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777;
        let new_mode = if mode == 0o600 { 0o644 } else { 0o600 };
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(new_mode)).unwrap();
        let expected = format!("to {new_mode:04o}");
        wait_for(|| {
            store.list_events(10).unwrap().iter().any(|event| {
                event.target == file.to_string_lossy() && event.summary.contains(&expected)
            })
        })
        .await;
        std::fs::remove_dir_all(&root).unwrap();
        wait_for(|| {
            store
                .list_events(10)
                .unwrap()
                .iter()
                .any(|event| event.summary.contains("Removed"))
                && store.load_fim_baseline().unwrap().is_empty()
        })
        .await;
        assert!(store.list_events(10).unwrap().iter().any(|event| {
            event.target == file.to_string_lossy()
                && event.summary.contains("Removed")
                && event.file_sha256.is_none()
        }));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("example"), b"second").unwrap();
        wait_for(|| {
            store
                .list_events(10)
                .unwrap()
                .iter()
                .filter(|event| {
                    event.target == root.join("example").to_string_lossy()
                        && event.summary.contains("Added")
                })
                .count()
                == 2
        })
        .await;
        shutdown.send(true).unwrap();
        task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn non_utf8_path_generates_an_integrity_event() {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let dir = std::env::temp_dir().join(format!("zorva-fim-bytes-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let store = Store::open_in_memory().unwrap();
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(run_fim_monitor(
            store.clone(),
            vec![dir.clone()],
            Duration::from_millis(20),
            receiver,
        ));
        wait_for(|| store.fim_baseline_initialized().unwrap()).await;
        let file = dir.join(std::ffi::OsString::from_vec(b"name-\xff".to_vec()));
        std::fs::write(&file, b"test").unwrap();
        let expected = format!("nonutf8-hex:{}", hex::encode(file.as_os_str().as_bytes()));
        wait_for(|| {
            store
                .list_events(10)
                .unwrap()
                .iter()
                .any(|event| event.target == expected && event.summary.contains("Added"))
        })
        .await;
        shutdown.send(true).unwrap();
        task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn monitored_directory_permission_change_creates_alert() {
        let dir = std::env::temp_dir().join(format!("zorva-fim-dir-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let store = Store::open_in_memory().unwrap();
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(run_fim_monitor(
            store.clone(),
            vec![dir.clone()],
            Duration::from_millis(20),
            receiver,
        ));
        wait_for(|| store.fim_baseline_initialized().unwrap()).await;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        wait_for(|| {
            store.list_events(10).unwrap().iter().any(|event| {
                event.target == dir.to_string_lossy() && event.summary.contains("mode 0750 to 0777")
            })
        })
        .await;
        assert!(store.load_fim_baseline().unwrap()[dir.to_str().unwrap()].is_directory);
        shutdown.send(true).unwrap();
        task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn large_file_changes_generate_an_unverified_alert_and_survive_restart() {
        use std::io::{Seek as _, Write as _};
        let dir = std::env::temp_dir().join(format!("zorva-fim-large-monitor-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("large");
        let mut file = std::fs::File::create(&file_path).unwrap();
        file.set_len(fim::MAX_HASH_BYTES + 1).unwrap();
        let db_path = dir.join("state.db");
        let store = Store::open(&db_path).unwrap();
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(run_fim_monitor(
            store.clone(),
            vec![file_path.clone()],
            Duration::from_millis(20),
            receiver,
        ));
        wait_for(|| store.fim_baseline_initialized().unwrap()).await;
        let initial = store.load_fim_baseline().unwrap();
        assert!(
            initial[file_path.to_str().unwrap()]
                .unhashed_fingerprint
                .is_some()
        );
        file.seek(std::io::SeekFrom::Start(0)).unwrap();
        file.write_all(b"changed").unwrap();
        file.sync_all().unwrap();
        wait_for(|| {
            store.list_events(10).unwrap().iter().any(|event| {
                event.target == file_path.to_string_lossy()
                    && event.summary.contains("content was not verified")
            })
        })
        .await;
        assert!(
            store
                .list_events(10)
                .unwrap()
                .iter()
                .all(|event| event.file_sha256.is_none())
        );
        shutdown.send(true).unwrap();
        task.await.unwrap();
        let saved = store.load_fim_baseline().unwrap();
        assert_ne!(saved, initial);
        drop(store);
        let reopened = Store::open(&db_path).unwrap();
        assert_eq!(reopened.load_fim_baseline().unwrap(), saved);
        assert_eq!(reopened.list_events(10).unwrap().len(), 1);
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn invalid_parent_keeps_baseline_and_monitor_recovers() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("zorva-fim-invalid-parent-{}", Uuid::new_v4()));
        let parent = dir.join("parent");
        let saved_parent = dir.join("saved-parent");
        let alternate = dir.join("alternate");
        std::fs::create_dir_all(parent.join("watched")).unwrap();
        std::fs::create_dir_all(alternate.join("watched")).unwrap();
        let root = parent.join("watched");
        let file = root.join("config");
        std::fs::write(&file, b"original").unwrap();
        std::fs::write(alternate.join("watched/config"), b"alternate").unwrap();
        let store = Store::open_in_memory().unwrap();
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(run_fim_monitor(
            store.clone(),
            vec![root],
            Duration::from_millis(30),
            receiver,
        ));
        wait_for(|| store.fim_baseline_initialized().unwrap()).await;
        let baseline = store.load_fim_baseline().unwrap();
        std::fs::rename(&parent, &saved_parent).unwrap();
        symlink(&alternate, &parent).unwrap();
        // Allow the notification debounce and multiple periodic scan attempts.
        tokio::time::sleep(NOTIFICATION_DEBOUNCE + Duration::from_millis(300)).await;
        assert_eq!(store.load_fim_baseline().unwrap(), baseline);
        assert_eq!(store.list_events(10).unwrap().len(), 0);
        std::fs::remove_file(&parent).unwrap();
        std::fs::rename(&saved_parent, &parent).unwrap();
        std::fs::write(&file, b"changed").unwrap();
        wait_for(|| {
            store.list_events(10).unwrap().iter().any(|event| {
                event.target == file.to_string_lossy() && event.summary.contains("content changed")
            })
        })
        .await;
        shutdown.send(true).unwrap();
        task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn notifications_detect_changes_before_the_periodic_scan() {
        let dir = std::env::temp_dir().join(format!("zorva-fim-notify-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.join("missing");
        let store = Store::open_in_memory().unwrap();
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(run_fim_monitor(
            store.clone(),
            vec![root.clone()],
            Duration::from_secs(60),
            receiver,
        ));
        wait_for(|| store.fim_baseline_initialized().unwrap()).await;
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("example"), b"first").unwrap();
        wait_for(|| {
            store
                .list_events(10)
                .unwrap()
                .iter()
                .any(|event| event.summary.contains("Added"))
                && !store.load_fim_baseline().unwrap().is_empty()
        })
        .await;
        std::fs::remove_dir_all(&root).unwrap();
        wait_for(|| {
            store
                .list_events(10)
                .unwrap()
                .iter()
                .any(|event| event.summary.contains("Removed"))
                && store.load_fim_baseline().unwrap().is_empty()
        })
        .await;
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("example"), b"second").unwrap();
        wait_for(|| {
            store
                .list_events(10)
                .unwrap()
                .iter()
                .filter(|event| {
                    event.target == root.join("example").to_string_lossy()
                        && event.summary.contains("Added")
                })
                .count()
                == 2
        })
        .await;
        shutdown.send(true).unwrap();
        task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rpm_evidence_accepts_matched_file_and_alerts_unrelated_or_repeated_change() {
        use crate::fim_rpm::{
            EvidenceProducerHealth, RpmFileAction, RpmFileEvidence, RpmTransactionResult,
            write_evidence_batch_bounded,
        };
        use zorva_core::protection::AlertSeverity;

        let dir = std::env::temp_dir().join(format!("zorva-fim-rpm-e2e-{}", Uuid::new_v4()));
        let watched = dir.join("watched");
        let spool = dir.join("spool");
        std::fs::create_dir_all(&watched).unwrap();
        std::fs::create_dir_all(&spool).unwrap();
        std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o700)).unwrap();

        let pkg_file = watched.join("pkg-owned");
        let unrelated_file = watched.join("unrelated");
        std::fs::write(&pkg_file, b"v1").unwrap();
        std::fs::write(&unrelated_file, b"orig").unwrap();

        let store = Store::open_in_memory().unwrap();
        let health = scan_and_commit_once(&store, std::slice::from_ref(&watched), Some(&spool));
        assert_eq!(health, EvidenceProducerHealth::Available);
        let baseline = store.load_fim_baseline().unwrap();
        let pkg_key = pkg_file.to_str().unwrap().to_owned();
        let unrelated_key = unrelated_file.to_str().unwrap().to_owned();
        let before_meta = baseline[&pkg_key].clone();

        // Simulate an RPM upgrade of pkg_file alongside an unauthorized change to unrelated_file.
        std::fs::write(&pkg_file, b"v2").unwrap();
        std::fs::write(&unrelated_file, b"tampered").unwrap();
        let after_snapshot = fim::capture(std::slice::from_ref(&watched)).unwrap();
        let after_meta = after_snapshot[&pkg_key].clone();

        let now = Timestamp::now().as_second();
        let evidence = RpmFileEvidence {
            evidence_id: "ev-e2e-1".to_owned(),
            transaction_id: "tx-e2e-1".to_owned(),
            transaction_result: RpmTransactionResult::Succeeded,
            package_nevra: "demo-pkg-2.0-1.fc45.x86_64".to_owned(),
            path_key: pkg_key.clone(),
            action: RpmFileAction::Upgrade,
            before: Some(before_meta),
            after: Some(after_meta),
            recorded_at_unix: now - 1,
            expires_at_unix: now + 300,
        };
        write_evidence_batch_bounded(&spool, &[evidence]).unwrap();

        let health = scan_and_commit_once(&store, std::slice::from_ref(&watched), Some(&spool));
        assert_eq!(health, EvidenceProducerHealth::Available);

        let events = store.list_events(10).unwrap();
        assert!(
            events.iter().any(|event| {
                event.target == pkg_key
                    && event.severity == AlertSeverity::Low
                    && event.rule_name.as_deref() == Some("fim.rpm_evidence")
            }),
            "matched RPM file change should emit a Low accepted audit event"
        );
        assert!(
            events.iter().any(|event| {
                event.target == unrelated_key
                    && event.severity == AlertSeverity::High
                    && event.rule_name.as_deref() == Some("fim")
            }),
            "unrelated file change during RPM transaction must still raise a High alert"
        );
        let accepted = store.list_fim_accepted_changes(10).unwrap();
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].evidence_id, "ev-e2e-1");
        assert_eq!(accepted[0].package_nevra, "demo-pkg-2.0-1.fc45.x86_64");

        // A subsequent modification to pkg_file without new evidence must alert at High.
        std::fs::write(&pkg_file, b"v3-tampered").unwrap();
        let _ = scan_and_commit_once(&store, std::slice::from_ref(&watched), Some(&spool));
        let events_after = store.list_events(10).unwrap();
        assert!(
            events_after.iter().any(|event| {
                event.target == pkg_key
                    && event.severity == AlertSeverity::High
                    && event.rule_name.as_deref() == Some("fim")
            }),
            "consumed evidence must not suppress a later change"
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unavailable_rpm_evidence_spool_keeps_fim_alerting() {
        use crate::fim_rpm::EvidenceProducerHealth;
        use zorva_core::protection::AlertSeverity;

        let dir = std::env::temp_dir().join(format!("zorva-fim-rpm-unavail-{}", Uuid::new_v4()));
        let watched = dir.join("watched");
        let missing_spool = dir.join("missing-spool");
        std::fs::create_dir_all(&watched).unwrap();
        let file = watched.join("target");
        std::fs::write(&file, b"initial").unwrap();

        let store = Store::open_in_memory().unwrap();
        let health =
            scan_and_commit_once(&store, std::slice::from_ref(&watched), Some(&missing_spool));
        assert!(matches!(health, EvidenceProducerHealth::Unavailable(_)));

        std::fs::write(&file, b"modified").unwrap();
        let health =
            scan_and_commit_once(&store, std::slice::from_ref(&watched), Some(&missing_spool));
        assert!(matches!(health, EvidenceProducerHealth::Unavailable(_)));

        let events = store.list_events(10).unwrap();
        assert!(events.iter().any(|event| {
            event.target == file.to_string_lossy()
                && event.severity == AlertSeverity::High
                && event.rule_name.as_deref() == Some("fim")
        }));

        std::fs::remove_dir_all(dir).unwrap();
    }
}
