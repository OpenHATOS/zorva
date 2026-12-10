use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::validate_and_atomic_write;
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for automatic `dnf5-automatic` and Flatpak updates (`#69`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoUpdatesCheckProvider;

impl CheckProvider for AutoUpdatesCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse("updates.automatic_enabled").expect("valid id"),
            title: "Automatic OS and Flatpak security updates enabled".to_owned(),
            description: "Verifies dnf5-automatic.timer is active and configured to apply updates automatically.".to_owned(),
            area: "updates".to_owned(),
            severity: Severity::High,
            default_mode: CheckMode::Enforce,
            remediation_kind: RemediationKind::Automatic,
            remediation_hint: "Configure /etc/dnf/automatic.conf with `apply_updates = yes` and run `sudo systemctl enable --now dnf5-automatic.timer`.".to_owned(),
            requires_confirmation: false,
            reboot_required: false,
            params: vec![ParamSpec {
                name: "scope".to_owned(),
                description: "Update scope (`security` or `all`).".to_owned(),
                kind: ParamType::String,
                default: ParamValue::String("security".to_owned()),
                min: None,
                max: None,
                allowed_values: vec!["security".to_owned(), "all".to_owned()],
            }],
            references: vec![Reference {
                framework: "NIST SP 800-53".to_owned(),
                id: "SI-2".to_owned(),
                title: Some("Flaw Remediation".to_owned()),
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
            if check_id.as_str() != "updates.automatic_enabled" {
                return Err(format!("unknown check id: {check_id}"));
            }
            if ctx.resolve_path("/run/ostree-booted").exists() {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::NotApplicable,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "Image-based ostree OS handles updates via rpm-ostree".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
            }

            let scope = match params.get("scope") {
                Some(ParamValue::String(s)) => s.as_str(),
                _ => "security",
            };
            let (code, stdout, _) = ctx
                .cmd
                .run("systemctl", &["is-enabled", "dnf5-automatic.timer"])?;
            let timer_enabled = code == 0 && stdout.trim() == "enabled";

            let conf = std::fs::read_to_string(ctx.resolve_path("/etc/dnf/automatic.conf"))
                .unwrap_or_default();
            let applies =
                conf.contains("apply_updates = yes") || conf.contains("apply_updates=yes");
            let scope_ok = if scope == "all" {
                conf.contains("upgrade_type = default") || conf.contains("upgrade_type=default")
            } else {
                conf.contains("upgrade_type = security")
                    || conf.contains("upgrade_type = default")
                    || conf.contains("upgrade_type=security")
            };

            let ok = timer_enabled && applies && scope_ok;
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
                    format!("dnf5-automatic.timer enabled (scope={scope})")
                } else {
                    "Automatic updates timer or configuration is missing/disabled".to_owned()
                },
                details: None,
                remediation_hint: (!ok).then(|| {
                    "Enable dnf5-automatic.timer and set apply_updates = yes in /etc/dnf/automatic.conf.".to_owned()
                }),
                evaluated_at: now,
                duration_ms: 0,
            })
        })
    }

    fn preview<'a>(
        &'a self,
        _check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        _ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<PreviewAction, String>> {
        let scope = match params.get("scope") {
            Some(ParamValue::String(s)) => s.clone(),
            _ => "security".to_owned(),
        };
        Box::pin(async move {
            Ok(PreviewAction {
                summary: format!("Enable dnf5-automatic.timer (scope={scope})"),
                planned_changes: vec![
                    "Write /etc/dnf/automatic.conf".to_owned(),
                    "systemctl enable --now dnf5-automatic.timer".to_owned(),
                ],
            })
        })
    }

    fn remediate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<EnforcementOutcome, String>> {
        Box::pin(async move {
            if check_id.as_str() != "updates.automatic_enabled" {
                return Ok(EnforcementOutcome::NotAttempted);
            }
            let scope = match params.get("scope") {
                Some(ParamValue::String(s)) => s.as_str(),
                _ => "security",
            };
            let upgrade_type = if scope == "all" {
                "default"
            } else {
                "security"
            };
            let conf = format!(
                "[commands]\nupgrade_type = {upgrade_type}\napply_updates = yes\ndownload_updates = yes\n"
            );
            validate_and_atomic_write(
                &ctx.resolve_path("/etc/dnf/automatic.conf"),
                conf.as_bytes(),
                |_| Ok(()),
            )?;
            let (code, _, stderr) = ctx
                .cmd
                .run("systemctl", &["enable", "--now", "dnf5-automatic.timer"])?;
            if code != 0 {
                return Err(format!("enable dnf5-automatic.timer failed: {stderr}"));
            }
            Ok(EnforcementOutcome::Applied)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::CheckCommandRunner;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FakeAutoCmd {
        enabled: Arc<AtomicBool>,
    }

    impl CheckCommandRunner for FakeAutoCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("systemctl", ["is-enabled", "dnf5-automatic.timer"]) => {
                    let ok = self.enabled.load(Ordering::SeqCst);
                    Ok((
                        i32::from(!ok),
                        if ok { "enabled\n" } else { "disabled\n" }.to_owned(),
                        String::new(),
                    ))
                }
                ("systemctl", ["enable", "--now", "dnf5-automatic.timer"]) => {
                    self.enabled.store(true, Ordering::SeqCst);
                    Ok((0, String::new(), String::new()))
                }
                _ => Err(format!("unexpected: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn auto_updates_provider_handles_fail_remediate_pass_and_ostree_na() {
        let dir = std::env::temp_dir().join(format!("mdm-autoupd-{}", zorva_core::DeviceId::new()));
        let enabled = Arc::new(AtomicBool::new(false));
        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeAutoCmd {
                enabled: Arc::clone(&enabled),
            }),
        };
        let provider = AutoUpdatesCheckProvider;
        let id = CheckId::parse("updates.automatic_enabled").expect("id");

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

        std::fs::create_dir_all(dir.join("run")).expect("mkdir run");
        std::fs::write(dir.join("run/ostree-booted"), b"").expect("ostree");
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::NotApplicable
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
