use crate::{CheckException, CheckMode, CheckResult, CheckStatus, DeviceId, DeviceState};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Disclaimer required on every compliance report (RFC-0002 / issue #78).
pub const COMPLIANCE_DISCLAIMER: &str =
    "Informational check-pack summary only; does not claim STIG or CMMC compliance.";

/// Per-device data aggregated for compliance exports and insurance questionnaires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceReportDeviceRow {
    /// Device ID.
    pub device_id: DeviceId,
    /// Hostname.
    pub hostname: String,
    /// Computed device state.
    pub state: DeviceState,
    /// Weighted compliance score (0–100).
    pub score: u8,
    /// Assigned check pack ID (or `unassigned`).
    pub pack_id: String,
    /// Assigned check pack version (or `0`).
    pub pack_version: String,
    /// Latest check results.
    pub check_results: Vec<CheckResult>,
    /// Active exceptions covering this device.
    pub active_exceptions: Vec<CheckException>,
}

/// Complete fleet snapshot used to render CSV or PDF compliance reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceReportInput {
    /// Report generation timestamp (UTC).
    pub generated_at: DateTime<Utc>,
    /// Mean fleet compliance score (0–100).
    pub fleet_score: u8,
    /// Per-device rows.
    pub devices: Vec<ComplianceReportDeviceRow>,
}

/// Insurance questionnaire answer classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsuranceAnswer {
    /// Every evaluated device passes the mapped checks.
    Yes,
    /// Some devices pass while others fail.
    Partly,
    /// All devices fail at least one mapped check.
    No,
    /// One or more devices lack current, conclusive results.
    Unknown,
}

/// Cyber-insurance question evaluated dynamically against fleet check results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsuranceQuestionResult {
    /// Stable question identifier.
    pub question_id: String,
    /// Human-readable questionnaire prompt.
    pub question: String,
    /// Mapped RFC-0002 check IDs.
    pub mapped_checks: Vec<String>,
    /// Derived answer (`yes`, `partly`, `no`, `unknown`).
    pub answer: InsuranceAnswer,
    /// Number of devices passing all mapped checks.
    pub passing_devices: usize,
    /// Total devices evaluated.
    pub total_devices: usize,
    /// Hostnames with a confirmed failing mapped check.
    pub failing_hostnames: Vec<String>,
    /// Hostnames without current, conclusive mapped results.
    #[serde(default)]
    pub unknown_hostnames: Vec<String>,
}

/// Renders a fleet compliance report as RFC 4180 CSV.
#[must_use]
pub fn render_compliance_csv(input: &ComplianceReportInput) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {COMPLIANCE_DISCLAIMER}");
    let _ = writeln!(
        out,
        "generated_at,device_id,hostname,pack_id,pack_version,device_state,device_score,check_id,status,mode,exception_reason,summary"
    );

    let ts = input.generated_at.to_rfc3339();
    for dev in &input.devices {
        if dev.check_results.is_empty() {
            let _ = writeln!(
                out,
                "{},{},{},{},{},{:?},{},none,unknown,off,,no check results recorded",
                csv_escape(&ts),
                dev.device_id,
                csv_escape(&dev.hostname),
                csv_escape(&dev.pack_id),
                csv_escape(&dev.pack_version),
                dev.state,
                dev.score,
            );
            continue;
        }
        for res in &dev.check_results {
            let exc_reason = dev
                .active_exceptions
                .iter()
                .find(|e| e.check_id == res.check_id)
                .map_or("", |e| e.reason.as_str());
            let _ = writeln!(
                out,
                "{},{},{},{},{},{:?},{},{},{:?},{:?},{},{}",
                csv_escape(&ts),
                dev.device_id,
                csv_escape(&dev.hostname),
                csv_escape(&dev.pack_id),
                csv_escape(&dev.pack_version),
                dev.state,
                dev.score,
                csv_escape(res.check_id.as_str()),
                res.status,
                res.mode,
                csv_escape(exc_reason),
                csv_escape(&res.summary),
            );
        }
    }
    out
}

/// Renders a concise one-page PDF 1.4 summary in pure Rust (zero C or browser dependencies).
#[must_use]
pub fn render_compliance_pdf(input: &ComplianceReportInput) -> Vec<u8> {
    let mut lines = vec![
        "OpenHATOS MDM Fleet Compliance Summary".to_owned(),
        format!("Generated: {}", input.generated_at.to_rfc3339()),
        format!(
            "Fleet Score: {}%{} | Devices: {}",
            input.fleet_score,
            if input.devices.is_empty()
                || input.devices.iter().any(|d| d.state == DeviceState::Stale)
            {
                " (not current)"
            } else {
                ""
            },
            input.devices.len()
        ),
        COMPLIANCE_DISCLAIMER.to_owned(),
        String::new(),
    ];

    for dev in input.devices.iter().take(20) {
        let failing = dev
            .check_results
            .iter()
            .filter(|r| r.status == CheckStatus::Fail)
            .count();
        lines.push(format!(
            "{} | pack={} v{} | state={:?} | score={}% | fail={} | exc={}",
            dev.hostname,
            dev.pack_id,
            dev.pack_version,
            dev.state,
            dev.score,
            failing,
            dev.active_exceptions.len()
        ));
    }

    let mut content = String::from("BT\n/F1 10 Tf\n50 760 Td\n14 TL\n");
    for (idx, line) in lines.iter().enumerate() {
        let esc = pdf_escape(line);
        if idx == 0 {
            let _ = writeln!(content, "({esc}) Tj");
        } else {
            let _ = writeln!(content, "T* ({esc}) Tj");
        }
    }
    content.push_str("ET\n");

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");

    let mut offsets = Vec::with_capacity(6);
    offsets.push(0_usize);

    let objects = [
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_owned(),
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_owned(),
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n".to_owned(),
        "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_owned(),
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
            content.len(),
            content
        ),
    ];

    for obj in &objects {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj.as_bytes());
    }

    let xref_offset = pdf.len();
    let mut xref = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for off in offsets.iter().skip(1) {
        let _ = writeln!(xref, "{off:010} 00000 n ");
    }
    let _ = write!(
        xref,
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
        objects.len() + 1
    );
    pdf.extend_from_slice(xref.as_bytes());
    pdf
}

/// Evaluates common cyber-insurance questionnaire prompts against fleet check results.
#[must_use]
pub fn evaluate_insurance_questionnaire(
    devices: &[ComplianceReportDeviceRow],
) -> Vec<InsuranceQuestionResult> {
    let mapping: [(&str, &str, &[&str]); 5] = [
        (
            "ins_disk_encryption",
            "Are all workstations protected with full-disk encryption?",
            &["disk.root_encrypted"],
        ),
        (
            "ins_auto_updates",
            "Are automatic security updates enabled across managed devices?",
            &["updates.automatic_enabled"],
        ),
        (
            "ins_firewall",
            "Is a host firewall enabled on every endpoint?",
            &["firewall.enabled"],
        ),
        (
            "ins_admin_ssh",
            "Are unauthorized local admins blocked and SSH hardened?",
            &["accounts.unauthorized_admins", "ssh.server_hardened"],
        ),
        (
            "ins_backups",
            "Are recent backups verified on managed endpoints?",
            &["backup.recent"],
        ),
    ];

    mapping
        .into_iter()
        .map(|(qid, question, checks)| {
            let mut passing_devices = 0_usize;
            let mut failing_hostnames = Vec::new();
            let mut unknown_hostnames = Vec::new();
            for dev in devices {
                if dev.state == DeviceState::Stale {
                    unknown_hostnames.push(dev.hostname.clone());
                    continue;
                }
                let results: Vec<_> = checks
                    .iter()
                    .map(|cid| {
                        dev.check_results
                            .iter()
                            .find(|r| r.check_id.as_str() == *cid && r.mode != CheckMode::Off)
                    })
                    .collect();
                if results
                    .iter()
                    .flatten()
                    .any(|r| r.status == CheckStatus::Fail)
                {
                    failing_hostnames.push(dev.hostname.clone());
                } else if results
                    .iter()
                    .all(|r| r.is_some_and(|r| r.status == CheckStatus::Pass))
                {
                    passing_devices += 1;
                } else {
                    unknown_hostnames.push(dev.hostname.clone());
                }
            }
            let total = devices.len();
            let answer = if total == 0 || !unknown_hostnames.is_empty() {
                InsuranceAnswer::Unknown
            } else if passing_devices == total {
                InsuranceAnswer::Yes
            } else if passing_devices > 0 {
                InsuranceAnswer::Partly
            } else {
                InsuranceAnswer::No
            };
            InsuranceQuestionResult {
                question_id: qid.to_owned(),
                question: question.to_owned(),
                mapped_checks: checks.iter().map(|s| (*s).to_owned()).collect(),
                answer,
                passing_devices,
                total_devices: total,
                failing_hostnames,
                unknown_hostnames,
            }
        })
        .collect()
}

fn csv_escape(raw: &str) -> String {
    if raw.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_owned()
    }
}

fn pdf_escape(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CheckId, CheckMode, EnforcementOutcome};

    #[test]
    fn renders_csv_pdf_with_disclaimer_and_evaluates_questionnaire() {
        let now = Utc::now();
        let disk_id = CheckId::parse("disk.root_encrypted").expect("id");
        let mut input = ComplianceReportInput {
            generated_at: now,
            fleet_score: 75,
            devices: vec![
                ComplianceReportDeviceRow {
                    device_id: DeviceId::new(),
                    hostname: "laptop-1".to_owned(),
                    state: DeviceState::Compliant,
                    score: 100,
                    pack_id: "recommended".to_owned(),
                    pack_version: "3".to_owned(),
                    check_results: vec![CheckResult {
                        check_id: disk_id.clone(),
                        status: CheckStatus::Pass,
                        mode: CheckMode::Enforce,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: "LUKS2 active".to_owned(),
                        details: None,
                        remediation_hint: None,
                        evaluated_at: now,
                        duration_ms: 4,
                    }],
                    active_exceptions: vec![],
                },
                ComplianceReportDeviceRow {
                    device_id: DeviceId::new(),
                    hostname: "laptop-2".to_owned(),
                    state: DeviceState::NonCompliant,
                    score: 50,
                    pack_id: "recommended".to_owned(),
                    pack_version: "3".to_owned(),
                    check_results: vec![CheckResult {
                        check_id: disk_id,
                        status: CheckStatus::Fail,
                        mode: CheckMode::Enforce,
                        enforcement: EnforcementOutcome::Failed,
                        summary: "Unencrypted root".to_owned(),
                        details: None,
                        remediation_hint: None,
                        evaluated_at: now,
                        duration_ms: 4,
                    }],
                    active_exceptions: vec![],
                },
            ],
        };

        let csv = render_compliance_csv(&input);
        assert!(csv.contains(COMPLIANCE_DISCLAIMER));
        assert!(csv.contains("recommended,3"));
        assert!(csv.contains("laptop-1"));

        let pdf = render_compliance_pdf(&input);
        let pdf_str = String::from_utf8_lossy(&pdf);
        assert!(pdf_str.starts_with("%PDF-1.4"));
        assert!(pdf_str.contains(COMPLIANCE_DISCLAIMER));
        assert!(pdf_str.contains("pack=recommended v3"));
        assert!(pdf_str.trim_end().ends_with("%%EOF"));

        let q = evaluate_insurance_questionnaire(&input.devices);
        assert_eq!(q[0].answer, InsuranceAnswer::Partly);
        assert_eq!(q[0].failing_hostnames, vec!["laptop-2".to_owned()]);
        input.devices[0].state = DeviceState::Stale;
        let q = evaluate_insurance_questionnaire(&input.devices);
        assert_eq!(q[0].answer, InsuranceAnswer::Unknown);
        assert_eq!(q[0].unknown_hostnames, vec!["laptop-1".to_owned()]);
        assert!(String::from_utf8_lossy(&render_compliance_pdf(&input)).contains("not current"));
        input.devices[0].state = DeviceState::Compliant;
        input.devices[0].check_results[0].mode = CheckMode::Off;
        assert_eq!(
            evaluate_insurance_questionnaire(&input.devices)[0].answer,
            InsuranceAnswer::Unknown
        );
        input.devices[0].check_results[0].mode = CheckMode::Enforce;
        input.devices[0].check_results[0].status = CheckStatus::Error;
        assert_eq!(
            evaluate_insurance_questionnaire(&input.devices)[0].answer,
            InsuranceAnswer::Unknown
        );
        assert_eq!(
            evaluate_insurance_questionnaire(&[])[0].answer,
            InsuranceAnswer::Unknown
        );
    }
}
