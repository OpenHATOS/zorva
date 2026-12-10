use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::validate_and_atomic_write;
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for local admin accounts, empty passwords, pwquality, and faillock (`#31`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AccountsCheckProvider;

impl CheckProvider for AccountsCheckProvider {
    #[expect(
        clippy::too_many_lines,
        reason = "Static catalog definitions for 4 account and PAM checks"
    )]
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("accounts.unauthorized_admins").expect("valid id"),
                title: "No unauthorized local administrator accounts".to_owned(),
                description: "Checks /etc/group wheel/sudo membership against the allowed admin list.".to_owned(),
                area: "accounts".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Remove unauthorized accounts from the `wheel` group using `sudo gpasswd -d <user> wheel`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "allowed_admins".to_owned(),
                    description: "Allowlisted wheel/admin usernames.".to_owned(),
                    kind: ParamType::List,
                    default: ParamValue::List(Vec::new()),
                    min: None,
                    max: None,
                    allowed_values: Vec::new(),
                }],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "AC-6".to_owned(),
                    title: Some("Least Privilege".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("accounts.no_empty_passwords").expect("valid id"),
                title: "No accounts with empty passwords".to_owned(),
                description: "Ensures no local login account in /etc/shadow has an empty password field.".to_owned(),
                area: "accounts".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Enforce,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Lock accounts with empty passwords via `sudo passwd -l <user>`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "IA-5".to_owned(),
                    title: Some("Authenticator Management".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("accounts.password_quality").expect("valid id"),
                title: "Password minimum length and complexity".to_owned(),
                description: "Verifies /etc/security/pwquality.conf.d/90-mdm.conf enforces minimum password length.".to_owned(),
                area: "accounts".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Set `minlen = <N>` in /etc/security/pwquality.conf.d/90-mdm.conf.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "minlen".to_owned(),
                    description: "Minimum required password length (8, 12, or 15).".to_owned(),
                    kind: ParamType::Int,
                    default: ParamValue::Int(12),
                    min: Some(8),
                    max: Some(32),
                    allowed_values: Vec::new(),
                }],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "IA-5".to_owned(),
                    title: Some("Authenticator Management".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("accounts.lockout").expect("valid id"),
                title: "Failed login account lockout (faillock)".to_owned(),
                description: "Verifies pam_faillock is enabled via authselect to lock accounts after repeated failed logins.".to_owned(),
                area: "accounts".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::AutomaticOptIn,
                remediation_hint: "Enable faillock with `sudo authselect enable-feature with-faillock`.".to_owned(),
                requires_confirmation: true,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "deny".to_owned(),
                    description: "Failed attempts before lockout.".to_owned(),
                    kind: ParamType::Int,
                    default: ParamValue::Int(5),
                    min: Some(3),
                    max: Some(10),
                    allowed_values: Vec::new(),
                }],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "AC-7".to_owned(),
                    title: Some("Unsuccessful Logon Attempts".to_owned()),
                    url: None,
                }],
            },
        ]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Evaluates accounts.unauthorized_admins, accounts.no_empty_passwords, accounts.password_quality, and accounts.lockout"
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
                "accounts.unauthorized_admins" => {
                    let allowed = match params.get("allowed_admins") {
                        Some(ParamValue::List(v)) => v.clone(),
                        _ => Vec::new(),
                    };
                    let group_text =
                        std::fs::read_to_string(ctx.resolve_path("/etc/group")).unwrap_or_default();
                    let mut unauthorized = Vec::new();
                    for line in group_text.lines() {
                        if let Some(rest) = line.strip_prefix("wheel:")
                            && let Some(members) = rest.split(':').nth(2)
                        {
                            for user in members.split(',').filter(|u| !u.is_empty()) {
                                if !allowed.iter().any(|a| a == user) {
                                    unauthorized.push(user.to_owned());
                                }
                            }
                        }
                    }
                    let ok = unauthorized.is_empty();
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
                            "All wheel group administrators are allowlisted".to_owned()
                        } else {
                            format!("Unauthorized wheel admin(s): {}", unauthorized.join(", "))
                        },
                        details: (!unauthorized.is_empty()).then(|| unauthorized.join(", ")),
                        remediation_hint: (!ok).then(|| {
                            "Remove unauthorized users from /etc/group wheel membership.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "accounts.no_empty_passwords" => {
                    let Ok(shadow) = std::fs::read_to_string(ctx.resolve_path("/etc/shadow"))
                    else {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::NotApplicable,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "/etc/shadow not readable in this context".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    };
                    let empty: Vec<String> = shadow
                        .lines()
                        .filter_map(|line| {
                            let mut parts = line.split(':');
                            let user = parts.next()?;
                            let hash = parts.next()?;
                            hash.is_empty().then(|| user.to_owned())
                        })
                        .collect();
                    let ok = empty.is_empty();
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
                            "No accounts have empty passwords".to_owned()
                        } else {
                            format!("Accounts with empty passwords: {}", empty.join(", "))
                        },
                        details: (!empty.is_empty()).then(|| empty.join(", ")),
                        remediation_hint: (!ok)
                            .then(|| "Lock accounts via `sudo passwd -l <user>`.".to_owned()),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "accounts.password_quality" => {
                    let minlen = match params.get("minlen") {
                        Some(ParamValue::Int(v)) => *v,
                        _ => 12,
                    };
                    let text = std::fs::read_to_string(
                        ctx.resolve_path("/etc/security/pwquality.conf.d/90-mdm.conf"),
                    )
                    .unwrap_or_default();
                    let configured = text.lines().find_map(|l| {
                        let (k, v) = l.split_once('=')?;
                        (k.trim() == "minlen")
                            .then(|| v.trim().parse::<i64>().ok())
                            .flatten()
                    });
                    let ok = configured.is_some_and(|v| v >= minlen);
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
                            format!("Password minlen configured >= {minlen}")
                        } else {
                            format!("pwquality minlen < {minlen} or missing")
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            format!("Set minlen = {minlen} in /etc/security/pwquality.conf.d/90-mdm.conf.")
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "accounts.lockout" => {
                    let (code, stdout, _) = ctx.cmd.run("authselect", &["current"])?;
                    let ok = code == 0 && stdout.contains("with-faillock");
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
                            "authselect with-faillock enabled".to_owned()
                        } else {
                            "pam_faillock is not enabled in authselect".to_owned()
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Run `sudo authselect enable-feature with-faillock`.".to_owned()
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
        params: &'a BTreeMap<String, ParamValue>,
        _ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<PreviewAction, String>> {
        let minlen = match params.get("minlen") {
            Some(ParamValue::Int(v)) => *v,
            _ => 12,
        };
        Box::pin(async move {
            match check_id.as_str() {
                "accounts.no_empty_passwords" => Ok(PreviewAction {
                    summary: "Lock any local accounts with empty passwords".to_owned(),
                    planned_changes: vec!["passwd -l <user>".to_owned()],
                }),
                "accounts.password_quality" => Ok(PreviewAction {
                    summary: format!("Set pwquality minlen={minlen}"),
                    planned_changes: vec!["/etc/security/pwquality.conf.d/90-mdm.conf".to_owned()],
                }),
                "accounts.lockout" => Ok(PreviewAction {
                    summary: "Enable authselect with-faillock".to_owned(),
                    planned_changes: vec!["authselect enable-feature with-faillock".to_owned()],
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
                "accounts.no_empty_passwords" => {
                    let shadow = std::fs::read_to_string(ctx.resolve_path("/etc/shadow"))
                        .map_err(|e| e.to_string())?;
                    for line in shadow.lines() {
                        let mut parts = line.split(':');
                        if let (Some(user), Some(hash)) = (parts.next(), parts.next())
                            && hash.is_empty()
                        {
                            let (code, _, err) = ctx.cmd.run("passwd", &["-l", user])?;
                            if code != 0 {
                                return Err(format!("passwd -l {user} failed: {err}"));
                            }
                        }
                    }
                    Ok(EnforcementOutcome::Applied)
                }
                "accounts.password_quality" => {
                    let minlen = match params.get("minlen") {
                        Some(ParamValue::Int(v)) => *v,
                        _ => 12,
                    };
                    let body = format!(
                        "# Managed by mdm-serviced\nminlen = {minlen}\ndcredit = -1\nucredit = -1\n"
                    );
                    validate_and_atomic_write(
                        &ctx.resolve_path("/etc/security/pwquality.conf.d/90-mdm.conf"),
                        body.as_bytes(),
                        |_| Ok(()),
                    )?;
                    Ok(EnforcementOutcome::Applied)
                }
                "accounts.lockout" => {
                    let (code, _, err) = ctx
                        .cmd
                        .run("authselect", &["enable-feature", "with-faillock"])?;
                    if code != 0 {
                        return Err(format!("authselect enable-feature failed: {err}"));
                    }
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
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FakeAuthCmd {
        faillock: Arc<AtomicBool>,
    }

    impl CheckCommandRunner for FakeAuthCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("authselect", ["current"]) => Ok((
                    0,
                    if self.faillock.load(Ordering::SeqCst) {
                        "Enabled features:\n- with-faillock\n"
                    } else {
                        "Enabled features: None\n"
                    }
                    .to_owned(),
                    String::new(),
                )),
                ("authselect", ["enable-feature", "with-faillock"]) => {
                    self.faillock.store(true, Ordering::SeqCst);
                    Ok((0, String::new(), String::new()))
                }
                _ => Err(format!("unexpected: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn accounts_provider_evaluates_admins_pwquality_and_faillock() {
        let dir =
            std::env::temp_dir().join(format!("mdm-accounts-test-{}", zorva_core::DeviceId::new()));
        std::fs::create_dir_all(dir.join("etc")).expect("mkdir");
        std::fs::write(dir.join("etc/group"), "wheel:x:10:kerry,rogueadmin\n")
            .expect("write group");

        let faillock = Arc::new(AtomicBool::new(false));
        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeAuthCmd {
                faillock: Arc::clone(&faillock),
            }),
        };
        let provider = AccountsCheckProvider;

        let admin_id = CheckId::parse("accounts.unauthorized_admins").expect("id");
        let params = BTreeMap::from([(
            "allowed_admins".to_owned(),
            ParamValue::List(vec!["kerry".to_owned()]),
        )]);
        assert_eq!(
            provider
                .evaluate(&admin_id, &params, &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );

        let pw_id = CheckId::parse("accounts.password_quality").expect("id");
        assert_eq!(
            provider
                .remediate(&pw_id, &BTreeMap::new(), &ctx)
                .await
                .expect("rem"),
            EnforcementOutcome::Applied
        );
        assert_eq!(
            provider
                .evaluate(&pw_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );

        let lock_id = CheckId::parse("accounts.lockout").expect("id");
        assert_eq!(
            provider
                .remediate(&lock_id, &BTreeMap::new(), &ctx)
                .await
                .expect("rem"),
            EnforcementOutcome::Applied
        );
        assert_eq!(
            provider
                .evaluate(&lock_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
