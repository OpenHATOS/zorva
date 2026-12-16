//! Compact device reports that a managed device sends after a sync could not reach the server.
//!
//! A report carries only the facts that the server needs to update compliance:
//! the state, the policy evaluation fingerprint and the check results. It omits
//! inventories, raw check diagnostics, tamper details and protection events. The
//! device sends each report at most once per report ID, and the server ignores a
//! repeated ID.

use crate::{CheckResult, DeviceId, DeviceState, DeviceStatus};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maximum number of reports in one batch.
pub const MAX_REPORT_BATCH: usize = 32;

/// Maximum number of check results in one report.
pub const MAX_REPORT_CHECK_RESULTS: usize = 512;

/// One compact observation of a device, taken when a sync attempt could not deliver it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceReport {
    /// Unique report identifier. The server accepts each identifier for a device once.
    pub report_id: Uuid,
    /// Device clock time of the observation. The server orders reports by this value.
    pub observed_at: DateTime<Utc>,
    /// Compliance state computed by the device when it observed the checks.
    pub state: DeviceState,
    /// Whether the device was compliant when it observed the checks.
    pub compliant: bool,
    /// Policy sequence the device had applied when it observed the checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_policy_sequence: Option<u64>,
    /// Whether the check results are a complete evaluation of the policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_results_complete: Option<bool>,
    /// Fingerprint of the check settings used for the evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_policy_fingerprint: Option<String>,
    /// Check results for the checks that apply to the device. Diagnostic details are omitted.
    #[serde(default)]
    pub check_results: Vec<CheckResult>,
    /// Reports that the device dropped from its queue before this report was queued.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dropped_before: u64,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if requires a borrowed field"
)]
fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl DeviceReport {
    /// Builds a compact report from an observed device status.
    ///
    /// The observation time is `status.last_seen`. Check diagnostic details are
    /// removed, because they can contain raw command output or file content.
    #[must_use]
    pub fn from_status(report_id: Uuid, status: &DeviceStatus, dropped_before: u64) -> Self {
        Self {
            report_id,
            observed_at: status.last_seen,
            state: status.state,
            compliant: status.compliant,
            applied_policy_sequence: status.applied_policy_sequence,
            check_results_complete: status.check_results_complete,
            check_policy_fingerprint: status.check_policy_fingerprint.clone(),
            check_results: status
                .check_results
                .iter()
                .map(|result| CheckResult {
                    details: None,
                    ..result.clone()
                })
                .collect(),
            dropped_before,
        }
    }

    /// Checks the size limits of one report.
    ///
    /// # Errors
    ///
    /// Returns a short message when the report has too many check results.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.check_results.len() > MAX_REPORT_CHECK_RESULTS {
            return Err("report contains too many check results");
        }
        Ok(())
    }
}

/// A batch of queued reports for one device, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceReportBatch {
    /// Device that observed every report in the batch.
    pub device_id: DeviceId,
    /// Reports to record.
    pub reports: Vec<DeviceReport>,
}

impl DeviceReportBatch {
    /// Checks the batch size and each report.
    ///
    /// # Errors
    ///
    /// Returns a short message when the batch is empty, too large or contains an
    /// invalid report.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.reports.is_empty() {
            return Err("report batch is empty");
        }
        if self.reports.len() > MAX_REPORT_BATCH {
            return Err("report batch contains too many reports");
        }
        self.reports.iter().try_for_each(DeviceReport::validate)
    }
}

/// What the server did with one report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportOutcome {
    /// The report is new and its observation is newer than the device's current state.
    /// The server updated the current state from it.
    Applied,
    /// The report is new. The server kept it in history, but its observation is older
    /// than the device's current state, so the current state did not change.
    Recorded,
    /// The server already stored this report ID for the device. Nothing changed.
    Duplicate,
}

/// Acknowledgement for one report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportAck {
    /// Report identifier from the batch.
    pub report_id: Uuid,
    /// Outcome on the server.
    pub outcome: ReportOutcome,
}

/// Server response to a [`DeviceReportBatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceReportAck {
    /// One acknowledgement for each report the server stored or recognized.
    pub acks: Vec<ReportAck>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CheckMode, CheckStatus, EnforcementOutcome};
    use chrono::TimeZone as _;
    use serde_json::json;

    fn result(id: &str, details: Option<&str>) -> CheckResult {
        CheckResult {
            check_id: crate::CheckId::parse(id).expect("valid check id"),
            status: CheckStatus::Fail,
            mode: CheckMode::Report,
            enforcement: EnforcementOutcome::NotAttempted,
            summary: "Firewall is off".to_owned(),
            details: details.map(str::to_owned),
            remediation_hint: Some("Turn on the firewall".to_owned()),
            evaluated_at: Utc.with_ymd_and_hms(2026, 12, 16, 8, 0, 0).unwrap(),
            duration_ms: 12,
        }
    }

    fn status() -> DeviceStatus {
        DeviceStatus {
            os_version: "Windows 11".to_owned(),
            compliant: false,
            last_seen: Utc.with_ymd_and_hms(2026, 12, 16, 8, 5, 0).unwrap(),
            last_contact: None,
            package_summary: crate::PackageSummary::default(),
            facts: std::collections::BTreeMap::from([(
                "private".to_owned(),
                "C:/Users/kerry".to_owned(),
            )]),
            policy_statuses: Vec::new(),
            applied_policy_sequence: Some(7),
            tamper_events: Vec::new(),
            reboot_required: false,
            repo_audit: None,
            flatpak_summary: None,
            firmware_summary: None,
            disk_encryption: None,
            check_results: vec![result("windows.firewall.enabled", Some("raw netsh output"))],
            check_results_complete: Some(true),
            check_policy_fingerprint: Some("sha256:abc".to_owned()),
            protection_state: None,
            protection_summary: None,
            mesh_state: None,
            agent: None,
            telemetry: None,
            state: DeviceState::AtRisk,
        }
    }

    #[test]
    fn from_status_keeps_facts_and_removes_check_details() {
        let id = Uuid::from_u128(1);
        let report = DeviceReport::from_status(id, &status(), 3);

        assert_eq!(report.report_id, id);
        assert_eq!(
            report.observed_at,
            Utc.with_ymd_and_hms(2026, 12, 16, 8, 5, 0).unwrap()
        );
        assert_eq!(report.state, DeviceState::AtRisk);
        assert!(!report.compliant);
        assert_eq!(report.applied_policy_sequence, Some(7));
        assert_eq!(report.check_results_complete, Some(true));
        assert_eq!(
            report.check_policy_fingerprint.as_deref(),
            Some("sha256:abc")
        );
        assert_eq!(report.dropped_before, 3);
        assert_eq!(report.check_results.len(), 1);
        assert_eq!(report.check_results[0].summary, "Firewall is off");
        assert_eq!(
            report.check_results[0].remediation_hint.as_deref(),
            Some("Turn on the firewall")
        );
        assert!(report.check_results[0].details.is_none());
    }

    #[test]
    fn report_json_omits_inventory_facts_and_zero_losses() {
        let report = DeviceReport::from_status(Uuid::from_u128(2), &status(), 0);
        let wire = serde_json::to_string(&report).unwrap();

        assert!(!wire.contains("private"));
        assert!(!wire.contains("C:/Users"));
        assert!(!wire.contains("raw netsh output"));
        assert!(!wire.contains("dropped_before"));
    }

    #[test]
    fn older_report_without_optional_fields_still_parses() {
        let wire = json!({
            "report_id": "00000000-0000-0000-0000-000000000003",
            "observed_at": "2026-12-16T08:00:00Z",
            "state": "compliant",
            "compliant": true
        });
        let report: DeviceReport = serde_json::from_value(wire).unwrap();

        assert_eq!(report.state, DeviceState::Compliant);
        assert_eq!(report.applied_policy_sequence, None);
        assert_eq!(report.check_results_complete, None);
        assert_eq!(report.check_policy_fingerprint, None);
        assert_eq!(report.check_results, []);
        assert_eq!(report.dropped_before, 0);
    }

    #[test]
    fn batch_validation_bounds_count_and_rejects_empty_batches() {
        let device_id = DeviceId::new();
        let report = DeviceReport::from_status(Uuid::from_u128(4), &status(), 0);
        let empty = DeviceReportBatch {
            device_id,
            reports: Vec::new(),
        };
        assert_eq!(empty.validate(), Err("report batch is empty"));

        let full = DeviceReportBatch {
            device_id,
            reports: vec![report.clone(); MAX_REPORT_BATCH],
        };
        assert_eq!(full.validate(), Ok(()));

        let too_many = DeviceReportBatch {
            device_id,
            reports: vec![report; MAX_REPORT_BATCH + 1],
        };
        assert_eq!(
            too_many.validate(),
            Err("report batch contains too many reports")
        );
    }

    #[test]
    fn report_validation_bounds_check_results() {
        let mut report = DeviceReport::from_status(Uuid::from_u128(5), &status(), 0);
        report.check_results =
            vec![result("windows.firewall.enabled", None); MAX_REPORT_CHECK_RESULTS + 1];
        assert_eq!(
            report.validate(),
            Err("report contains too many check results")
        );
    }

    #[test]
    fn outcomes_use_snake_case_on_the_wire() {
        let ack = DeviceReportAck {
            acks: vec![
                ReportAck {
                    report_id: Uuid::from_u128(6),
                    outcome: ReportOutcome::Applied,
                },
                ReportAck {
                    report_id: Uuid::from_u128(7),
                    outcome: ReportOutcome::Duplicate,
                },
            ],
        };
        let wire = serde_json::to_value(&ack).unwrap();
        assert_eq!(wire["acks"][0]["outcome"], "applied");
        assert_eq!(wire["acks"][1]["outcome"], "duplicate");
        let back: DeviceReportAck = serde_json::from_value(wire).unwrap();
        assert_eq!(back, ack);
    }
}
