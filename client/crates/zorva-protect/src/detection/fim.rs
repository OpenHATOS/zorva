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
                if baseline.is_empty() {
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
