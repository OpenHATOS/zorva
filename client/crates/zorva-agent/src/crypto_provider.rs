use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for Fedora system-wide cryptographic policies (`#70`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CryptoCheckProvider;

fn policy_strength(raw: &str) -> u8 {
    let base = raw
        .trim()
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    match base.as_str() {
        "LEGACY" => 1,
        "DEFAULT" => 2,
        "FUTURE" => 3,
        "FIPS" => 4,
        _ => 0,
    }
}

impl CheckProvider for CryptoCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse("crypto.system_policy").expect("valid id"),
            title: "System-wide cryptographic policy".to_owned(),
            description: "Verifies update-crypto-policies meets at least DEFAULT or FUTURE without LEGACY weak algorithms. (Note: FIPS mode is not managed by this check.)".to_owned(),
            area: "crypto".to_owned(),
            severity: Severity::High,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::Automatic,
            remediation_hint: "Run `sudo update-crypto-policies --set DEFAULT` (or FUTURE) and reboot.".to_owned(),
            requires_confirmation: false,
            reboot_required: true,
            params: vec![ParamSpec {
                name: "minimum".to_owned(),
                description: "Minimum required crypto policy (`DEFAULT` or `FUTURE`).".to_owned(),
                kind: ParamType::String,
                default: ParamValue::String("DEFAULT".to_owned()),
                min: None,
                max: None,
                allowed_values: vec!["DEFAULT".to_owned(), "FUTURE".to_owned()],
            }],
            references: vec![Reference {
                framework: "NIST SP 800-53".to_owned(),
                id: "SC-13".to_owned(),
                title: Some("Cryptographic Protection".to_owned()),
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
            if check_id.as_str() != "crypto.system_policy" {
                return Err(format!("unknown check id: {check_id}"));
            }
            let min_policy = match params.get("minimum") {
                Some(ParamValue::String(s)) => s.as_str(),
                _ => "DEFAULT",
            };
            let (code, stdout, stderr) = ctx.cmd.run("update-crypto-policies", &["--show"])?;
            if code != 0 {
                return Err(format!("update-crypto-policies --show failed: {stderr}"));
            }
            let current = stdout.trim();
            let ok = policy_strength(current) >= policy_strength(min_policy)
                && !current.to_ascii_uppercase().starts_with("LEGACY");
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
                    format!("System crypto policy is {current} (min {min_policy})")
                } else {
                    format!("System crypto policy '{current}' is weaker than {min_policy}")
                },
                details: None,
                remediation_hint: (!ok).then(|| {
                    format!("Run `sudo update-crypto-policies --set {min_policy}` and reboot (FIPS is not offered here).")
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
        let min_policy = match params.get("minimum") {
            Some(ParamValue::String(s)) => s.clone(),
            _ => "DEFAULT".to_owned(),
        };
        Box::pin(async move {
            Ok(PreviewAction {
                summary: format!("Set system crypto policy to {min_policy}"),
                planned_changes: vec![format!("update-crypto-policies --set {min_policy}")],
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
            if check_id.as_str() != "crypto.system_policy" {
                return Ok(EnforcementOutcome::NotAttempted);
            }
            let min_policy = match params.get("minimum") {
                Some(ParamValue::String(s)) => s.as_str(),
                _ => "DEFAULT",
            };
            let (code, _, stderr) = ctx
                .cmd
                .run("update-crypto-policies", &["--set", min_policy])?;
            if code != 0 {
                return Err(format!("update-crypto-policies --set failed: {stderr}"));
            }
            Ok(EnforcementOutcome::Applied)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::CheckCommandRunner;
    use std::sync::{Arc, Mutex};

    struct FakeCryptoCmd {
        current: Mutex<String>,
    }

    impl CheckCommandRunner for FakeCryptoCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("update-crypto-policies", ["--show"]) => {
                    let s = self.current.lock().expect("lock").clone();
                    Ok((0, format!("{s}\n"), String::new()))
                }
                ("update-crypto-policies", ["--set", target]) => {
                    *self.current.lock().expect("lock") = (*target).to_owned();
                    Ok((0, String::new(), String::new()))
                }
                _ => Err(format!("unexpected: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn crypto_provider_evaluates_legacy_default_future_and_subpolicies() {
        let cmd = Arc::new(FakeCryptoCmd {
            current: Mutex::new("LEGACY".to_owned()),
        });
        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: std::env::temp_dir(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd,
        };
        let provider = CryptoCheckProvider;
        let id = CheckId::parse("crypto.system_policy").expect("id");

        // LEGACY fails DEFAULT
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );

        // Enforce -> DEFAULT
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

        // Require FUTURE -> DEFAULT fails
        let future_params = BTreeMap::from([(
            "minimum".to_owned(),
            ParamValue::String("FUTURE".to_owned()),
        )]);
        assert_eq!(
            provider
                .evaluate(&id, &future_params, &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );
    }
}
