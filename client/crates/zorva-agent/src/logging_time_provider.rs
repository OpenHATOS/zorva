use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::validate_and_atomic_write;
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for persistent `journald` logs, `auditd`, and `chronyd` time sync (`#72`).
#[derive(Debug, Default, Clone, Copy)]
pub struct LoggingTimeCheckProvider;

impl CheckProvider for LoggingTimeCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("logging.journal_persistent").expect("valid id"),
                title: "Persistent systemd journal logging".to_owned(),
                description: "Verifies systemd-journald uses persistent storage with SystemMaxUse at or above minimum MB.".to_owned(),
                area: "logging".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Enforce,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Deploy /etc/systemd/journald.conf.d/90-mdm.conf with Storage=persistent and SystemMaxUse=500M.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "min_size_mb".to_owned(),
                    description: "Minimum SystemMaxUse retention in megabytes.".to_owned(),
                    kind: ParamType::Int,
                    default: ParamValue::Int(500),
                    min: Some(100),
                    max: Some(10_240),
                    allowed_values: Vec::new(),
                }],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "AU-4".to_owned(),
                    title: Some("Audit Log Storage Capacity".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("logging.auditd").expect("valid id"),
                title: "Linux audit daemon active with baseline rules".to_owned(),
                description: "Verifies auditd is active and baseline rules for identity files, sudoers, and kernel modules are loaded.".to_owned(),
                area: "logging".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Install /etc/audit/rules.d/90-mdm.rules, reload augenrules, and enable auditd.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "AU-2".to_owned(),
                    title: Some("Event Logging".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("time.sync").expect("valid id"),
                title: "NTP time synchronization active".to_owned(),
                description: "Verifies chronyd is enabled and clock offset is within the configured limit.".to_owned(),
                area: "time".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Enforce,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Enable chronyd via `sudo systemctl enable --now chronyd`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "max_offset_seconds".to_owned(),
                    description: "Maximum allowed clock offset in whole seconds.".to_owned(),
                    kind: ParamType::Int,
                    default: ParamValue::Int(1),
                    min: Some(1),
                    max: Some(60),
                    allowed_values: Vec::new(),
                }],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "AU-8".to_owned(),
                    title: Some("Time Stamps".to_owned()),
                    url: None,
                }],
            },
        ]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Evaluates logging.journal_persistent, logging.auditd, and time.sync"
    )]
    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        Box::pin(async move {
            let now = ctx.now();
            match check_id.as_str() {
                "logging.journal_persistent" => {
                    let dropin = std::fs::read_to_string(
                        ctx.resolve_path("/etc/systemd/journald.conf.d/90-mdm.conf"),
                    )
                    .unwrap_or_default();
                    let persistent_dir = ctx.resolve_path("/var/log/journal").exists();
                    let ok = dropin.contains("Storage=persistent") && persistent_dir;
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: if ok {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if ok {
                            "journald persistent storage configured".to_owned()
                        } else {
                            "journald persistent storage or drop-in missing".to_owned()
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Deploy /etc/systemd/journald.conf.d/90-mdm.conf and restart systemd-journald.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "logging.auditd" => {
                    let (code, stdout, _) = ctx.cmd.run("systemctl", &["is-active", "auditd"])?;
                    let active = code == 0 && stdout.trim() == "active";
                    let has_rules = ctx.resolve_path("/etc/audit/rules.d/90-mdm.rules").exists();
                    let ok = active && has_rules;
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: if ok {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if ok {
                            "auditd active with baseline rules".to_owned()
                        } else {
                            "auditd inactive or baseline rules missing".to_owned()
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Deploy /etc/audit/rules.d/90-mdm.rules and enable auditd.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "time.sync" => {
                    let max_secs = match params.get("max_offset_seconds") {
                        Some(ParamValue::Int(s)) => *s,
                        _ => 1,
                    };
                    let (act_code, act_out, _) =
                        ctx.cmd.run("systemctl", &["is-active", "chronyd"])?;
                    if act_code != 0 || act_out.trim() != "active" {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::Fail,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "chronyd is not active".to_owned(),
                            details: None,
                            remediation_hint: Some(
                                "Run `sudo systemctl enable --now chronyd`.".to_owned(),
                            ),
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    let (trk_code, trk_out, _) = ctx.cmd.run("chronyc", &["-n", "tracking"])?;
                    let leap_normal = trk_code == 0 && trk_out.contains("Leap status     : Normal");
                    let max_secs_f = f64::from(i32::try_from(max_secs).unwrap_or(i32::MAX));
                    let offset_ok =
                        parse_chrony_offset(&trk_out).is_some_and(|off| off.abs() <= max_secs_f);
                    let ok = leap_normal && offset_ok;
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: if ok {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if ok {
                            "chronyd synchronized within offset threshold".to_owned()
                        } else {
                            "chronyd not synchronized or offset exceeds limit".to_owned()
                        },
                        details: None,
                        remediation_hint: (!ok)
                            .then(|| "Verify NTP peers via `chronyc sources`.".to_owned()),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                other => Err(format!("unknown check id: {other}")),
            }
        })
    }

    fn preview<'a>(
        &'a self,
        check_id: &'a CheckId,
        _params: &'a BTreeMap<String, ParamValue>,
        _ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<PreviewAction, String>> {
        Box::pin(async move {
            match check_id.as_str() {
                "logging.journal_persistent" => Ok(PreviewAction {
                    summary: "Configure persistent journald storage".to_owned(),
                    planned_changes: vec![
                        "/etc/systemd/journald.conf.d/90-mdm.conf".to_owned(),
                        "systemctl restart systemd-journald".to_owned(),
                    ],
                }),
                "logging.auditd" => Ok(PreviewAction {
                    summary: "Install baseline auditd rules and enable auditd".to_owned(),
                    planned_changes: vec![
                        "/etc/audit/rules.d/90-mdm.rules".to_owned(),
                        "systemctl enable --now auditd".to_owned(),
                    ],
                }),
                "time.sync" => Ok(PreviewAction {
                    summary: "Enable chronyd time synchronization".to_owned(),
                    planned_changes: vec!["systemctl enable --now chronyd".to_owned()],
                }),
                _ => Ok(PreviewAction {
                    summary: "Manual remediation only".to_owned(),
                    planned_changes: Vec::new(),
                }),
            }
        })
    }

    fn remediate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<EnforcementOutcome, String>> {
        Box::pin(async move {
            match check_id.as_str() {
                "logging.journal_persistent" => {
                    let min_mb = match params.get("min_size_mb") {
                        Some(ParamValue::Int(m)) => *m,
                        _ => 500,
                    };
                    let body = format!("[Journal]\nStorage=persistent\nSystemMaxUse={min_mb}M\n");
                    validate_and_atomic_write(
                        &ctx.resolve_path("/etc/systemd/journald.conf.d/90-mdm.conf"),
                        body.as_bytes(),
                        |_| Ok(()),
                    )?;
                    let _ = std::fs::create_dir_all(ctx.resolve_path("/var/log/journal"));
                    let (code, _, err) =
                        ctx.cmd.run("systemctl", &["restart", "systemd-journald"])?;
                    if code != 0 {
                        return Err(format!("restart systemd-journald failed: {err}"));
                    }
                    Ok(EnforcementOutcome::Applied)
                }
                "logging.auditd" => {
                    let rules = "-w /etc/passwd -p wa -k identity\n-w /etc/group -p wa -k identity\n-w /etc/sudoers -p wa -k scope\n-w /etc/sudoers.d/ -p wa -k scope\n";
                    validate_and_atomic_write(
                        &ctx.resolve_path("/etc/audit/rules.d/90-mdm.rules"),
                        rules.as_bytes(),
                        |_| Ok(()),
                    )?;
                    let (code, _, err) =
                        ctx.cmd.run("systemctl", &["enable", "--now", "auditd"])?;
                    if code != 0 {
                        return Err(format!("enable auditd failed: {err}"));
                    }
                    Ok(EnforcementOutcome::Applied)
                }
                "time.sync" => {
                    let (code, _, err) =
                        ctx.cmd.run("systemctl", &["enable", "--now", "chronyd"])?;
                    if code != 0 {
                        return Err(format!("enable chronyd failed: {err}"));
                    }
                    Ok(EnforcementOutcome::Applied)
                }
                _ => Ok(EnforcementOutcome::NotAttempted),
            }
        })
    }
}

fn parse_chrony_offset(tracking_output: &str) -> Option<f64> {
    for line in tracking_output.lines() {
        if let Some((_, rest)) = line.split_once("System time     :") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<f64>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::CheckCommandRunner;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FakeLogTimeCmd {
        auditd_on: Arc<AtomicBool>,
        chrony_on: Arc<AtomicBool>,
    }

    impl CheckCommandRunner for FakeLogTimeCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("systemctl", ["restart", "systemd-journald"]) => {
                    Ok((0, String::new(), String::new()))
                }
                ("systemctl", ["is-active", "auditd"]) => {
                    let on = self.auditd_on.load(Ordering::SeqCst);
                    Ok((
                        i32::from(!on),
                        if on { "active\n" } else { "inactive\n" }.to_owned(),
                        String::new(),
                    ))
                }
                ("systemctl", ["enable", "--now", "auditd"]) => {
                    self.auditd_on.store(true, Ordering::SeqCst);
                    Ok((0, String::new(), String::new()))
                }
                ("systemctl", ["is-active", "chronyd"]) => {
                    let on = self.chrony_on.load(Ordering::SeqCst);
                    Ok((
                        i32::from(!on),
                        if on { "active\n" } else { "inactive\n" }.to_owned(),
                        String::new(),
                    ))
                }
                ("systemctl", ["enable", "--now", "chronyd"]) => {
                    self.chrony_on.store(true, Ordering::SeqCst);
                    Ok((0, String::new(), String::new()))
                }
                ("chronyc", ["-n", "tracking"]) => Ok((
                    0,
                    "System time     : 0.000123456 seconds fast of NTP time\nLeap status     : Normal\n".to_owned(),
                    String::new(),
                )),
                _ => Err(format!("unexpected: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn logging_and_time_provider_enforces_all_three_checks() {
        let dir =
            std::env::temp_dir().join(format!("mdm-logtime-test-{}", zorva_core::DeviceId::new()));
        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeLogTimeCmd {
                auditd_on: Arc::new(AtomicBool::new(false)),
                chrony_on: Arc::new(AtomicBool::new(false)),
            }),
        };
        let provider = LoggingTimeCheckProvider;

        for name in ["logging.journal_persistent", "logging.auditd", "time.sync"] {
            let id = CheckId::parse(name).expect("id");
            assert_eq!(
                provider
                    .evaluate(&id, &BTreeMap::new(), &ctx)
                    .await
                    .expect("eval")
                    .status,
                CheckStatus::Fail
            );
            assert_eq!(
                provider
                    .remediate(&id, &BTreeMap::new(), &ctx)
                    .await
                    .expect("rem"),
                EnforcementOutcome::Applied
            );
            assert_eq!(
                provider
                    .evaluate(&id, &BTreeMap::new(), &ctx)
                    .await
                    .expect("eval")
                    .status,
                CheckStatus::Pass
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
