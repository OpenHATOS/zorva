//! Periodic file integrity monitoring for critical system paths.

use std::path::PathBuf;
use std::time::Duration;

use jiff::Timestamp;
use tokio::sync::watch;
use uuid::Uuid;
use zorva_core::protection::{AlertSeverity, EventKind, SecurityEvent};

use crate::fim;
use crate::store::Store;

/// Captures a baseline, then reports drift on each interval.
pub async fn run_fim_monitor(
    store: Store,
    roots: Vec<PathBuf>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = ticker.tick() => {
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
