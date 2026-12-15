//! On-download file watcher, signature/hash scan engine, and quarantine vault.

pub mod archive;
pub mod engine;
pub mod fanotify;
pub mod quarantine;
pub mod watcher;
pub mod yara;

use jiff::Timestamp;
use uuid::Uuid;
use zorva_core::protection::{AlertSeverity, EventKind, ScanReport, SecurityEvent};

use crate::store::{Store, StoreError};

pub(super) fn record_detection(
    store: &Store,
    report: &ScanReport,
    source: &str,
) -> Result<(), StoreError> {
    store.insert_event(&SecurityEvent {
        network_src_ip: None,
        file_sha256: Some(report.sha256.clone()),
        execution_outcome: None,
        id: Uuid::new_v4(),
        kind: EventKind::FileMalicious,
        mitre_techniques: zorva_core::protection::event_techniques(EventKind::FileMalicious),
        severity: AlertSeverity::High,
        summary: format!("Malicious file detected by {source}: `{}`", report.path),
        target: report.path.clone(),
        rule_name: report.rule_name.clone(),
        occurred_at: Timestamp::now(),
        process: None,
    })
}
