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

/// Returns the event for a file on a deny list that did not stop, because an installed
/// package owns it.
pub(super) fn package_exception_event(report: &ScanReport) -> Option<SecurityEvent> {
    if report.rule_name.as_deref() != Some(crate::hash_lists::PACKAGE_FILE_RULE) {
        return None;
    }
    Some(SecurityEvent {
        network_src_ip: None,
        file_sha256: Some(report.sha256.clone()),
        execution_outcome: None,
        id: Uuid::new_v4(),
        kind: EventKind::FileMalicious,
        mitre_techniques: zorva_core::protection::event_techniques(EventKind::FileMalicious),
        severity: AlertSeverity::Medium,
        summary: format!(
            "Did not block `{}`: the file is on the deny list from analysis, but an installed package owns it",
            report.path
        ),
        target: report.path.clone(),
        rule_name: report.rule_name.clone(),
        occurred_at: Timestamp::now(),
        process: None,
    })
}
