use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::{apply_with_connectivity_rollback, validate_and_atomic_write};
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for OpenSSH daemon hardening (`#71`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SshCheckProvider;

impl CheckProvider for SshCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse("ssh.server_hardened").expect("valid id"),
            title: "OpenSSH server disabled or hardened".to_owned(),
            description: "Passes when sshd is disabled (unless allowed=false). When active, verifies PermitRootLogin no, PasswordAuthentication no, PermitEmptyPasswords no, MaxAuthTries <= 4, X11Forwarding no, and ClientAliveInterval > 0.".to_owned(),
            area: "ssh".to_owned(),
            severity: Severity::High,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::AutomaticOptIn,
            remediation_hint: "Deploy /etc/ssh/sshd_config.d/10-mdm.conf, verify `sshd -t`, and ensure authorized_keys exist before disabling password auth.".to_owned(),
            requires_confirmation: true,
            reboot_required: false,
            params: vec![
                ParamSpec {
                    name: "allowed".to_owned(),
                    description: "Whether sshd is allowed to run on this host.".to_owned(),
                    kind: ParamType::Bool,
                    default: ParamValue::Bool(true),
                    min: None,
                    max: None,
                    allowed_values: Vec::new(),
                },
                ParamSpec {
                    name: "require_key_only".to_owned(),
                    description: "Require PasswordAuthentication no when sshd is running.".to_owned(),
                    kind: ParamType::Bool,
                    default: ParamValue::Bool(true),
                    min: None,
                    max: None,
                    allowed_values: Vec::new(),
                },
            ],
            references: vec![Reference {
                framework: "NIST SP 800-53".to_owned(),
                id: "AC-17".to_owned(),
                title: Some("Remote Access".to_owned()),
                url: None,
            }],
        }]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Evaluates sshd service state, allowed flag, and sshd -T effective configuration"
    )]
    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        Box::pin(async move {
            let now = ctx.now();
            if check_id.as_str() != "ssh.server_hardened" {
                return Err(format!("unknown check id: {check_id}"));
            }
            let allowed = match params.get("allowed") {
                Some(ParamValue::Bool(b)) => *b,
                _ => true,
            };
            let require_key_only = match params.get("require_key_only") {
                Some(ParamValue::Bool(b)) => *b,
                _ => true,
            };

            let (act_code, act_out, _) = ctx.cmd.run("systemctl", &["is-active", "sshd"])?;
            let active = act_code == 0 && act_out.trim() == "active";
            if !active {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::Pass,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "sshd is not active".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
            }
            if !allowed {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::Fail,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "sshd is running but disallowed by policy".to_owned(),
                    details: None,
                    remediation_hint: Some(
                        "Disable sshd via `sudo systemctl disable --now sshd`.".to_owned(),
                    ),
                    evaluated_at: now,
                    duration_ms: 0,
                });
            }

            let (t_code, t_out, t_err) = ctx.cmd.run("sshd", &["-T"])?;
            if t_code != 0 {
                return Err(format!("sshd -T failed: {t_err}"));
            }
            let mut settings = BTreeMap::new();
            for line in t_out.lines() {
                if let Some((k, v)) = line.trim().split_once(char::is_whitespace) {
                    settings.insert(k.to_ascii_lowercase(), v.trim().to_ascii_lowercase());
                }
            }

            let mut issues = Vec::new();
            if settings.get("permitrootlogin").map(String::as_str) != Some("no") {
                issues.push("PermitRootLogin != no");
            }
            if require_key_only
                && settings.get("passwordauthentication").map(String::as_str) != Some("no")
            {
                issues.push("PasswordAuthentication != no");
            }
            if settings.get("permitemptypasswords").map(String::as_str) != Some("no") {
                issues.push("PermitEmptyPasswords != no");
            }
            let max_tries = settings
                .get("maxauthtries")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(6);
            if max_tries > 4 {
                issues.push("MaxAuthTries > 4");
            }
            if settings.get("x11forwarding").map(String::as_str) != Some("no") {
                issues.push("X11Forwarding != no");
            }
            let alive = settings
                .get("clientaliveinterval")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            if alive == 0 {
                issues.push("ClientAliveInterval == 0");
            }

            let ok = issues.is_empty();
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
                    "sshd effective configuration passes hardening baseline".to_owned()
                } else {
                    format!("sshd hardening gaps: {}", issues.join(", "))
                },
                details: (!issues.is_empty()).then(|| issues.join("; ")),
                remediation_hint: (!ok).then(|| {
                    "Deploy /etc/ssh/sshd_config.d/10-mdm.conf, test with `sshd -t`, and reload sshd.".to_owned()
                }),
                evaluated_at: now,
                duration_ms: 0,
            })
        })
    }

    fn preview<'a>(
        &'a self,
        _check_id: &'a CheckId,
        _params: &'a BTreeMap<String, ParamValue>,
        _ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<PreviewAction, String>> {
        Box::pin(async {
            Ok(PreviewAction {
                summary: "Write /etc/ssh/sshd_config.d/10-mdm.conf, validate with sshd -t, and reload sshd".to_owned(),
                planned_changes: vec![
                    "Write /etc/ssh/sshd_config.d/10-mdm.conf".to_owned(),
                    "Validate with sshd -t".to_owned(),
                    "systemctl reload sshd".to_owned(),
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
            if check_id.as_str() != "ssh.server_hardened" {
                return Ok(EnforcementOutcome::NotAttempted);
            }
            let require_key_only = match params.get("require_key_only") {
                Some(ParamValue::Bool(b)) => *b,
                _ => true,
            };
            // Never lock out a user who has no authorized_keys configured.
            if require_key_only
                && ctx
                    .facts
                    .get("ssh.authorized_keys_present")
                    .is_none_or(|v| v != "true")
            {
                return Ok(EnforcementOutcome::Blocked);
            }

            let pw_auth = if require_key_only { "no" } else { "yes" };
            let conf = format!(
                "# Managed by mdm-serviced\nPermitRootLogin no\nPasswordAuthentication {pw_auth}\nPermitEmptyPasswords no\nMaxAuthTries 4\nX11Forwarding no\nClientAliveInterval 300\n"
            );
            let target = ctx.resolve_path("/etc/ssh/sshd_config.d/10-mdm.conf");
            apply_with_connectivity_rollback(
                &target,
                || {
                    validate_and_atomic_write(&target, conf.as_bytes(), |_| {
                        let (code, _, err) = ctx.cmd.run("sshd", &["-t"])?;
                        if code != 0 {
                            return Err(format!("sshd -t failed: {err}"));
                        }
                        Ok(())
                    })?;
                    let (rc, _, err) = ctx.cmd.run("systemctl", &["reload", "sshd"])?;
                    if rc != 0 {
                        return Err(format!("reload sshd failed: {err}"));
                    }
                    Ok(())
                },
                || {
                    ctx.facts
                        .get("mdm_api_reachable")
                        .is_none_or(|v| v == "true")
                },
            )?;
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

    struct FakeSshCmd {
        hardened: Arc<AtomicBool>,
    }

    impl CheckCommandRunner for FakeSshCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("systemctl", ["is-active", "sshd"]) => {
                    Ok((0, "active\n".to_owned(), String::new()))
                }
                ("sshd", ["-T"]) => {
                    if self.hardened.load(Ordering::SeqCst) {
                        Ok((
                            0,
                            "permitrootlogin no\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 4\nx11forwarding no\nclientaliveinterval 300\n".to_owned(),
                            String::new(),
                        ))
                    } else {
                        Ok((
                            0,
                            "permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords no\nmaxauthtries 6\nx11forwarding yes\nclientaliveinterval 0\n".to_owned(),
                            String::new(),
                        ))
                    }
                }
                ("sshd", ["-t"]) => Ok((0, String::new(), String::new())),
                ("systemctl", ["reload", "sshd"]) => {
                    self.hardened.store(true, Ordering::SeqCst);
                    Ok((0, String::new(), String::new()))
                }
                _ => Err(format!("unexpected: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn ssh_provider_blocks_lockout_without_keys_and_enforces_with_keys() {
        let dir =
            std::env::temp_dir().join(format!("mdm-ssh-test-{}", zorva_core::DeviceId::new()));
        let hardened = Arc::new(AtomicBool::new(false));
        let cmd = Arc::new(FakeSshCmd {
            hardened: Arc::clone(&hardened),
        });
        let provider = SshCheckProvider;
        let id = CheckId::parse("ssh.server_hardened").expect("id");

        let ctx_no_keys = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::clone(&cmd) as Arc<dyn CheckCommandRunner>,
        };
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx_no_keys)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );
        assert_eq!(
            provider
                .remediate(&id, &BTreeMap::new(), &ctx_no_keys)
                .await
                .expect("rem"),
            EnforcementOutcome::Blocked
        );

        let ctx_with_keys = CheckContext {
            facts: BTreeMap::from([("ssh.authorized_keys_present".to_owned(), "true".to_owned())]),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd,
        };
        assert_eq!(
            provider
                .remediate(&id, &BTreeMap::new(), &ctx_with_keys)
                .await
                .expect("rem"),
            EnforcementOutcome::Applied
        );
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx_with_keys)
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
