use crate::checks::{CheckContext, CheckFuture, CheckProvider};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for off-device backup presence and freshness (`#74`).
#[derive(Debug, Default, Clone, Copy)]
pub struct BackupCheckProvider;

impl CheckProvider for BackupCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse("backup.recent").expect("valid id"),
            title: "Recent off-device backup verified".to_owned(),
            description: "Checks last successful run of Déjà Dup, restic, borg, or borgmatic without reading backup contents or credentials. Local-only Btrfs snapshots do not satisfy off-device backup.".to_owned(),
            area: "backup".to_owned(),
            severity: Severity::High,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::Manual,
            remediation_hint: "Open GNOME Settings -> Backups (Déjà Dup) and configure an encrypted off-device backup destination (cloud or external drive).".to_owned(),
            requires_confirmation: false,
            reboot_required: false,
            params: vec![ParamSpec {
                name: "max_age_days".to_owned(),
                description: "Maximum allowed days since the last successful backup run.".to_owned(),
                kind: ParamType::Int,
                default: ParamValue::Int(7),
                min: Some(1),
                max: Some(90),
                allowed_values: Vec::new(),
            }],
            references: vec![Reference {
                framework: "NIST SP 800-53".to_owned(),
                id: "CP-9".to_owned(),
                title: Some("System Backup".to_owned()),
                url: None,
            }],
        }]
    }

    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        Box::pin(async move {
            let now = ctx.now();
            if check_id.as_str() != "backup.recent" {
                return Err(format!("unknown check id: {check_id}"));
            }
            let max_age_days = match params.get("max_age_days") {
                Some(ParamValue::Int(d)) => *d,
                _ => 7,
            };

            let off_device_last_run = detect_last_backup_timestamp(ctx);
            if let Some((tool, last_run)) = off_device_last_run {
                let age = now - last_run;
                if age <= ChronoDuration::days(max_age_days) {
                    return Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: CheckStatus::Pass,
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: format!(
                            "Recent {tool} backup completed {} day(s) ago",
                            age.num_days()
                        ),
                        details: None,
                        remediation_hint: None,
                        evaluated_at: now,
                        duration_ms: 0,
                    });
                }
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::Fail,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: format!(
                        "{tool} backup is {} day(s) old (max {max_age_days})",
                        age.num_days()
                    ),
                    details: None,
                    remediation_hint: Some(
                        "Run a manual backup in Déjà Dup or check restic/borgmatic timer logs."
                            .to_owned(),
                    ),
                    evaluated_at: now,
                    duration_ms: 0,
                });
            }

            let snapshots_only = has_local_snapshots_only(ctx);
            Ok(CheckResult {
                check_id: check_id.clone(),
                status: CheckStatus::Fail,
                mode: CheckMode::Report,
                enforcement: EnforcementOutcome::NotAttempted,
                summary: if snapshots_only {
                    "Local snapshots present, no off-device backup configured".to_owned()
                } else {
                    "No recent off-device backup detected".to_owned()
                },
                details: None,
                remediation_hint: Some(
                    "Set up Déjà Dup (GNOME Backups) or a restic/borgmatic timer to an off-device destination.".to_owned(),
                ),
                evaluated_at: now,
                duration_ms: 0,
            })
        })
    }
}

fn detect_last_backup_timestamp(ctx: &CheckContext) -> Option<(&'static str, DateTime<Utc>)> {
    if let Some(raw) = ctx.facts.get("backup.deja_dup.last_run")
        && let Ok(ts) = DateTime::parse_from_rfc3339(raw.trim())
    {
        return Some(("Déjà Dup", ts.with_timezone(&Utc)));
    }
    for (unit, label) in [
        ("restic-backup.service", "restic"),
        ("borgmatic.service", "borgmatic"),
        ("borg-backup.service", "borg"),
    ] {
        if let Ok((0, out, _)) = ctx.cmd.run(
            "systemctl",
            &["show", unit, "--property=ExecMainExitTimestamp", "--value"],
        ) && let Ok(ts) = DateTime::parse_from_rfc3339(out.trim())
        {
            return Some((label, ts.with_timezone(&Utc)));
        }
    }
    None
}

fn has_local_snapshots_only(ctx: &CheckContext) -> bool {
    ctx.resolve_path("/.snapshots").exists()
        || ctx
            .cmd
            .run("systemctl", &["is-active", "snapper-timeline.timer"])
            .is_ok_and(|(c, out, _)| c == 0 && out.trim() == "active")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::CheckCommandRunner;
    use std::sync::Arc;

    struct FakeBackupCmd {
        restic_ts: Option<String>,
        snapper_active: bool,
    }

    impl CheckCommandRunner for FakeBackupCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                (
                    "systemctl",
                    [
                        "show",
                        "restic-backup.service",
                        "--property=ExecMainExitTimestamp",
                        "--value",
                    ],
                ) => Ok((0, self.restic_ts.clone().unwrap_or_default(), String::new())),
                ("systemctl", ["is-active", "snapper-timeline.timer"]) => Ok((
                    i32::from(!self.snapper_active),
                    if self.snapper_active {
                        "active\n"
                    } else {
                        "inactive\n"
                    }
                    .to_owned(),
                    String::new(),
                )),
                _ => Ok((1, String::new(), String::new())),
            }
        }
    }

    #[tokio::test]
    async fn backup_provider_handles_recent_stale_snapshots_only_and_none() {
        let now = Utc::now();
        let dir = std::env::temp_dir().join(format!("mdm-backup-{}", zorva_core::DeviceId::new()));
        let provider = BackupCheckProvider;
        let id = CheckId::parse("backup.recent").expect("id");

        // Fresh Déjà Dup backup -> Pass
        let ctx_deja = CheckContext {
            facts: BTreeMap::from([(
                "backup.deja_dup.last_run".to_owned(),
                (now - ChronoDuration::days(2)).to_rfc3339(),
            )]),
            fs_root: dir.clone(),
            now_fn: Arc::new(move || now),
            cmd: Arc::new(FakeBackupCmd {
                restic_ts: None,
                snapper_active: false,
            }),
        };
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx_deja)
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );

        // Stale restic backup -> Fail
        let ctx_stale = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(move || now),
            cmd: Arc::new(FakeBackupCmd {
                restic_ts: Some((now - ChronoDuration::days(15)).to_rfc3339()),
                snapper_active: false,
            }),
        };
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx_stale)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );

        // Snapshots only -> Fail with explicit snapshots message
        let ctx_snap = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(move || now),
            cmd: Arc::new(FakeBackupCmd {
                restic_ts: None,
                snapper_active: true,
            }),
        };
        let snap_res = provider
            .evaluate(&id, &BTreeMap::new(), &ctx_snap)
            .await
            .expect("eval");
        assert_eq!(snap_res.status, CheckStatus::Fail);
        assert!(snap_res.summary.contains("Local snapshots present"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
