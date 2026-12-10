use crate::checks::{CheckContext, CheckFuture, CheckProvider};
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamValue,
    Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for AIDE file integrity monitoring and `fapolicyd` (`#75`).
#[derive(Debug, Default, Clone, Copy)]
pub struct IntegrityCheckProvider;

impl CheckProvider for IntegrityCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("integrity.aide").expect("valid id"),
                title: "AIDE file integrity monitoring initialized".to_owned(),
                description: "Verifies AIDE is installed, database initialized, and periodic check timer enabled.".to_owned(),
                area: "integrity".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Off,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Install `aide`, run `sudo aide --init`, move `/var/lib/aide/aide.db.new.gz` to `aide.db.gz`, and enable the aide-check timer.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "SI-7".to_owned(),
                    title: Some("Software, Firmware, and Information Integrity".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("integrity.fapolicyd").expect("valid id"),
                title: "Application allowlisting (fapolicyd) enforcing".to_owned(),
                description: "Verifies fapolicyd is installed, active, and running in enforcing mode (not permissive).".to_owned(),
                area: "integrity".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Off,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Set `permissive = 0` in /etc/fapolicyd/fapolicyd.conf and enable `fapolicyd.service` after auditing rules.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "CM-7(5)".to_owned(),
                    title: Some("Authorized Software / Allowlisting".to_owned()),
                    url: None,
                }],
            },
        ]
    }

    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        _params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        Box::pin(async move {
            let now = ctx.now();
            match check_id.as_str() {
                "integrity.aide" => {
                    let db_exists = ctx.resolve_path("/var/lib/aide/aide.db.gz").exists();
                    let (t_code, t_out, _) = ctx
                        .cmd
                        .run("systemctl", &["is-enabled", "aide-check.timer"])?;
                    let timer_on = t_code == 0 && t_out.trim() == "enabled";
                    let ok = db_exists && timer_on;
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
                            "AIDE database initialized and check timer enabled".to_owned()
                        } else {
                            "AIDE database or aide-check.timer missing".to_owned()
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Run `sudo aide --init` and enable `aide-check.timer`.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "integrity.fapolicyd" => {
                    let (code, out, _) = ctx.cmd.run("systemctl", &["is-active", "fapolicyd"])?;
                    let active = code == 0 && out.trim() == "active";
                    let conf =
                        std::fs::read_to_string(ctx.resolve_path("/etc/fapolicyd/fapolicyd.conf"))
                            .unwrap_or_default();
                    let enforcing =
                        !conf.contains("permissive = 1") && !conf.contains("permissive=1");
                    let ok = active && enforcing;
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
                            "fapolicyd active in enforcing mode".to_owned()
                        } else {
                            "fapolicyd inactive or in permissive mode".to_owned()
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Ensure fapolicyd.service is active with permissive = 0.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                other => Err(format!("unknown check id: {other}")),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::CheckCommandRunner;
    use std::sync::Arc;

    struct FakeIntegrityCmd {
        aide_timer: bool,
        fapolicyd_active: bool,
    }

    impl CheckCommandRunner for FakeIntegrityCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("systemctl", ["is-enabled", "aide-check.timer"]) => Ok((
                    i32::from(!self.aide_timer),
                    if self.aide_timer {
                        "enabled\n"
                    } else {
                        "disabled\n"
                    }
                    .to_owned(),
                    String::new(),
                )),
                ("systemctl", ["is-active", "fapolicyd"]) => Ok((
                    i32::from(!self.fapolicyd_active),
                    if self.fapolicyd_active {
                        "active\n"
                    } else {
                        "inactive\n"
                    }
                    .to_owned(),
                    String::new(),
                )),
                _ => Err(format!("unexpected: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn integrity_provider_evaluates_aide_and_fapolicyd() {
        let dir = std::env::temp_dir().join(format!(
            "mdm-integrity-test-{}",
            zorva_core::DeviceId::new()
        ));
        std::fs::create_dir_all(dir.join("var/lib/aide")).expect("mkdir aide");
        std::fs::write(dir.join("var/lib/aide/aide.db.gz"), b"db").expect("write db");
        std::fs::create_dir_all(dir.join("etc/fapolicyd")).expect("mkdir fap");
        std::fs::write(dir.join("etc/fapolicyd/fapolicyd.conf"), "permissive = 0\n")
            .expect("write conf");

        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeIntegrityCmd {
                aide_timer: true,
                fapolicyd_active: true,
            }),
        };
        let provider = IntegrityCheckProvider;
        assert_eq!(
            provider
                .evaluate(
                    &CheckId::parse("integrity.aide").expect("id"),
                    &BTreeMap::new(),
                    &ctx,
                )
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );
        assert_eq!(
            provider
                .evaluate(
                    &CheckId::parse("integrity.fapolicyd").expect("id"),
                    &BTreeMap::new(),
                    &ctx,
                )
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
