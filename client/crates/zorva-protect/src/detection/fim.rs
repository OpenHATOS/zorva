//! File integrity monitoring for critical system paths.

use std::collections::BTreeMap;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use jiff::Timestamp;
use notify::{Event, EventKind as NotifyEventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;
use zorva_core::protection::{AlertSeverity, EventKind, SecurityEvent};

use crate::fim;
use crate::store::Store;

// Bound scan frequency when a busy directory produces continuous notifications.
const NOTIFICATION_DEBOUNCE: Duration = Duration::from_secs(1);

fn watch_targets(roots: &[PathBuf]) -> BTreeMap<PathBuf, bool> {
    let mut targets = BTreeMap::new();
    for root in roots {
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

fn start_watcher(
    roots: &[PathBuf],
    targets: &BTreeMap<PathBuf, bool>,
    sender: mpsc::Sender<()>,
) -> notify::Result<RecommendedWatcher> {
    let monitored = roots.to_vec();
    let mut watcher = RecommendedWatcher::new(
        move |result: notify::Result<Event>| {
            let relevant = match result {
                Ok(event) => relevant_event(&event, &monitored),
                Err(error) => {
                    tracing::warn!(%error, "file integrity watcher reported an error");
                    true
                }
            };
            if relevant {
                let _ = sender.try_send(());
            }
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

/// Captures a baseline, then reports drift after notifications and at each interval.
pub async fn run_fim_monitor(
    store: Store,
    roots: Vec<PathBuf>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    let (notifications, mut notified) = mpsc::channel(1);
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
                let targets = watch_targets(&roots);
                if watcher.is_none() || targets != watched_targets {
                    match start_watcher(&roots, &targets, notifications.clone()) {
                        Ok(replacement) => {
                            watcher = Some(replacement);
                            watched_targets = targets;
                        }
                        Err(error) => tracing::warn!(%error, "file integrity watcher unavailable; periodic scans remain active"),
                    }
                }
                let paths = roots.clone();
                let captured = tokio::task::spawn_blocking(move || fim::capture(&paths)).await;
                let current = match captured {
                    Ok(Ok(baseline)) => baseline,
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "file integrity capture failed");
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "file integrity task failed");
                        continue;
                    }
                };
                let baseline = match store.load_fim_baseline() {
                    Ok(baseline) => baseline,
                    Err(error) => {
                        tracing::warn!(%error, "could not read the file integrity baseline");
                        continue;
                    }
                };
                let initialized = match store.fim_baseline_initialized() {
                    Ok(initialized) => initialized,
                    Err(error) => {
                        tracing::warn!(%error, "could not read the file integrity baseline state");
                        continue;
                    }
                };
                if !initialized {
                    if let Err(error) = store.replace_fim_baseline(&current) {
                        tracing::warn!(%error, "could not record the file integrity baseline");
                    } else {
                        tracing::info!(files = current.len(), "recorded the file integrity baseline");
                    }
                    continue;
                }
                for change in fim::diff(&baseline, &current) {
                    let event = SecurityEvent {
                        id: Uuid::new_v4(),
                        kind: EventKind::IntegrityChanged,
                        mitre_techniques: zorva_core::protection::event_techniques(EventKind::IntegrityChanged),
                        severity: AlertSeverity::High,
                        summary: format!(
                            "File integrity change ({:?}) for `{}`",
                            change.kind, change.path
                        ),
                        target: change.path.clone(),
                        rule_name: Some("fim".to_owned()),
                        occurred_at: Timestamp::now(),
                        process: None,
                    };
                    if let Err(error) = store.insert_event(&event) {
                        tracing::warn!(%error, path = %change.path, "could not store a file integrity event");
                    }
                }
                if let Err(error) = store.replace_fim_baseline(&current) {
                    tracing::warn!(%error, "could not update the file integrity baseline");
                }
            }
        }
    }
    drop(watcher);
}

#[cfg(test)]
mod tests {
    use super::*;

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
                .filter(|event| event.summary.contains("Added"))
                .count()
                == 2
        })
        .await;
        shutdown.send(true).unwrap();
        task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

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
                .filter(|event| event.summary.contains("Added"))
                .count()
                == 2
        })
        .await;
        shutdown.send(true).unwrap();
        task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
