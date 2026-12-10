use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::validate_and_atomic_write;
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for GNOME 51 `dconf` screen-lock and GDM auto-login checks (`#27`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DesktopCheckProvider;

impl CheckProvider for DesktopCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("desktop.screen_lock").expect("valid id"),
                title: "Desktop screen lock and idle timeout".to_owned(),
                description: "Ensures GNOME screen lock is enabled, idle-delay is within the configured limit, and locked against user override.".to_owned(),
                area: "desktop".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Enforce,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Deploy /etc/dconf/db/mdm.d/00-screenlock and lock keys, then run `dconf update`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "idle_delay_minutes".to_owned(),
                    description: "Maximum idle delay in minutes before screen lock activates.".to_owned(),
                    kind: ParamType::Int,
                    default: ParamValue::Int(15),
                    min: Some(1),
                    max: Some(60),
                    allowed_values: Vec::new(),
                }],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "AC-11".to_owned(),
                    title: Some("Device Lock".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("desktop.lock_on_suspend").expect("valid id"),
                title: "Lock screen on suspend".to_owned(),
                description: "Ensures GNOME locks the session when the system suspends or lid closes.".to_owned(),
                area: "desktop".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Enforce,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Set `lock-enabled=true` and `lock-delay=uint32 0` in /etc/dconf/db/mdm.d/ and run `dconf update`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "AC-11".to_owned(),
                    title: Some("Device Lock".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("desktop.no_autologin").expect("valid id"),
                title: "Disable GDM automatic login".to_owned(),
                description: "Ensures GDM does not automatically log into a desktop session without authentication.".to_owned(),
                area: "desktop".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Enforce,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Set `AutomaticLoginEnable=false` in /etc/gdm/custom.conf.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "IA-2".to_owned(),
                    title: Some("Identification and Authentication".to_owned()),
                    url: None,
                }],
            },
        ]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Evaluates desktop.screen_lock, desktop.lock_on_suspend, and desktop.no_autologin"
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
                "desktop.screen_lock" => {
                    let max_mins = match params.get("idle_delay_minutes") {
                        Some(ParamValue::Int(m)) => *m,
                        _ => 15,
                    };
                    let max_secs = max_mins * 60;
                    let keyfile = ctx.resolve_path("/etc/dconf/db/mdm.d/00-screenlock");
                    let lockfile = ctx.resolve_path("/etc/dconf/db/mdm.d/locks/00-screenlock");
                    let key_text = std::fs::read_to_string(&keyfile).unwrap_or_default();
                    let lock_text = std::fs::read_to_string(&lockfile).unwrap_or_default();

                    let has_lock_enabled = key_text.contains("lock-enabled=true");
                    let has_idle = key_text.contains(&format!("idle-delay=uint32 {max_secs}"));
                    let is_locked = lock_text
                        .contains("/org/gnome/desktop/screensaver/lock-enabled")
                        && lock_text.contains("/org/gnome/desktop/session/idle-delay");
                    let ok = has_lock_enabled && has_idle && is_locked;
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
                            format!("GNOME screen lock enforced at {max_mins}m")
                        } else {
                            "GNOME screen lock or dconf lock missing".to_owned()
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Deploy dconf screen-lock profile and locks, then run `dconf update`."
                                .to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "desktop.lock_on_suspend" => {
                    let keyfile = ctx.resolve_path("/etc/dconf/db/mdm.d/00-screenlock");
                    let key_text = std::fs::read_to_string(&keyfile).unwrap_or_default();
                    let ok = key_text.contains("lock-enabled=true")
                        && key_text.contains("lock-delay=uint32 0");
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
                            "Lock on suspend enforced".to_owned()
                        } else {
                            "Lock on suspend not enforced in dconf".to_owned()
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Set lock-enabled=true and lock-delay=uint32 0 in dconf.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "desktop.no_autologin" => {
                    let gdm_path = ctx.resolve_path("/etc/gdm/custom.conf");
                    let Ok(content) = std::fs::read_to_string(&gdm_path) else {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::NotApplicable,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "GDM configuration not present".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    };
                    let autologin_enabled = content.lines().any(|l| {
                        let t = l.trim();
                        !t.starts_with('#') && t.eq_ignore_ascii_case("AutomaticLoginEnable=true")
                    });
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: if autologin_enabled {
                            CheckStatus::Fail
                        } else {
                            CheckStatus::Pass
                        },
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if autologin_enabled {
                            "GDM AutomaticLoginEnable=true is active".to_owned()
                        } else {
                            "GDM automatic login is disabled".to_owned()
                        },
                        details: None,
                        remediation_hint: autologin_enabled.then(|| {
                            "Set AutomaticLoginEnable=false in /etc/gdm/custom.conf.".to_owned()
                        }),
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
                "desktop.screen_lock" | "desktop.lock_on_suspend" => Ok(PreviewAction {
                    summary: "Write GNOME dconf screen-lock profile and run dconf update"
                        .to_owned(),
                    planned_changes: vec![
                        "Write /etc/dconf/db/mdm.d/00-screenlock".to_owned(),
                        "Write /etc/dconf/db/mdm.d/locks/00-screenlock".to_owned(),
                        "dconf update".to_owned(),
                    ],
                }),
                "desktop.no_autologin" => Ok(PreviewAction {
                    summary: "Disable GDM AutomaticLoginEnable in /etc/gdm/custom.conf".to_owned(),
                    planned_changes: vec!["Set AutomaticLoginEnable=false".to_owned()],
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
                "desktop.screen_lock" | "desktop.lock_on_suspend" => {
                    let max_mins = match params.get("idle_delay_minutes") {
                        Some(ParamValue::Int(m)) => *m,
                        _ => 15,
                    };
                    let max_secs = max_mins * 60;
                    let key_body = format!(
                        "[org/gnome/desktop/session]\nidle-delay=uint32 {max_secs}\n\n[org/gnome/desktop/screensaver]\nlock-enabled=true\nlock-delay=uint32 0\n"
                    );
                    let lock_body = "/org/gnome/desktop/session/idle-delay\n/org/gnome/desktop/screensaver/lock-enabled\n/org/gnome/desktop/screensaver/lock-delay\n";
                    validate_and_atomic_write(
                        &ctx.resolve_path("/etc/dconf/db/mdm.d/00-screenlock"),
                        key_body.as_bytes(),
                        |_| Ok(()),
                    )?;
                    validate_and_atomic_write(
                        &ctx.resolve_path("/etc/dconf/db/mdm.d/locks/00-screenlock"),
                        lock_body.as_bytes(),
                        |_| Ok(()),
                    )?;
                    let (code, _, stderr) = ctx.cmd.run("dconf", &["update"])?;
                    if code != 0 {
                        return Err(format!("dconf update failed: {stderr}"));
                    }
                    Ok(EnforcementOutcome::Applied)
                }
                "desktop.no_autologin" => {
                    let gdm_path = ctx.resolve_path("/etc/gdm/custom.conf");
                    let existing = std::fs::read_to_string(&gdm_path).unwrap_or_default();
                    let mut updated = existing
                        .lines()
                        .filter(|l| !l.trim().eq_ignore_ascii_case("AutomaticLoginEnable=true"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    if !updated.contains("AutomaticLoginEnable=false") {
                        if !updated.contains("[daemon]") {
                            updated.push_str("\n[daemon]");
                        }
                        updated.push_str("\nAutomaticLoginEnable=false\n");
                    }
                    validate_and_atomic_write(&gdm_path, updated.as_bytes(), |_| Ok(()))?;
                    Ok(EnforcementOutcome::Applied)
                }
                _ => Ok(EnforcementOutcome::NotAttempted),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::CheckCommandRunner;
    use std::sync::Arc;

    struct FakeDconfCmd;
    impl CheckCommandRunner for FakeDconfCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("dconf", ["update"]) => Ok((0, String::new(), String::new())),
                _ => Err(format!("unexpected: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn desktop_provider_enforces_screen_lock_and_disables_autologin() {
        let dir =
            std::env::temp_dir().join(format!("mdm-desktop-test-{}", zorva_core::DeviceId::new()));
        std::fs::create_dir_all(dir.join("etc/gdm")).expect("mkdir gdm");
        std::fs::write(
            dir.join("etc/gdm/custom.conf"),
            "[daemon]\nAutomaticLoginEnable=true\n",
        )
        .expect("write gdm");

        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeDconfCmd),
        };
        let provider = DesktopCheckProvider;
        let sl_id = CheckId::parse("desktop.screen_lock").expect("id");
        let gdm_id = CheckId::parse("desktop.no_autologin").expect("id");

        assert_eq!(
            provider
                .evaluate(&sl_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );
        assert_eq!(
            provider
                .remediate(&sl_id, &BTreeMap::new(), &ctx)
                .await
                .expect("rem"),
            EnforcementOutcome::Applied
        );
        assert_eq!(
            provider
                .evaluate(&sl_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );

        assert_eq!(
            provider
                .evaluate(&gdm_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );
        assert_eq!(
            provider
                .remediate(&gdm_id, &BTreeMap::new(), &ctx)
                .await
                .expect("rem"),
            EnforcementOutcome::Applied
        );
        assert_eq!(
            provider
                .evaluate(&gdm_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
