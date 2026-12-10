use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::validate_and_atomic_write;
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamValue,
    Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for Firefox & Chromium managed enterprise policies (`#30`).
#[derive(Debug, Default, Clone, Copy)]
pub struct BrowserCheckProvider;

impl CheckProvider for BrowserCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse("browser.managed_policy").expect("valid id"),
            title: "Managed enterprise browser security policies".to_owned(),
            description: "Verifies Firefox and Chromium managed policy JSON files exist and are valid for all installed browsers (RPM and Flatpak).".to_owned(),
            area: "browser".to_owned(),
            severity: Severity::Medium,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::Automatic,
            remediation_hint: "Deploy /etc/firefox/policies/policies.json and /etc/chromium/policies/managed/mdm.json.".to_owned(),
            requires_confirmation: false,
            reboot_required: false,
            params: Vec::new(),
            references: vec![Reference {
                framework: "NIST SP 800-53".to_owned(),
                id: "CM-7".to_owned(),
                title: Some("Least Functionality".to_owned()),
                url: None,
            }],
        }]
    }

    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        _params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        Box::pin(async move {
            let now = ctx.now();
            if check_id.as_str() != "browser.managed_policy" {
                return Err(format!("unknown check id: {check_id}"));
            }

            let firefox_installed = ctx.resolve_path("/usr/bin/firefox").exists()
                || ctx
                    .resolve_path("/var/lib/flatpak/app/org.mozilla.firefox")
                    .exists();
            let chromium_installed = ctx.resolve_path("/usr/bin/chromium-browser").exists()
                || ctx.resolve_path("/usr/bin/chromium").exists()
                || ctx
                    .resolve_path("/var/lib/flatpak/app/org.chromium.Chromium")
                    .exists();

            if !firefox_installed && !chromium_installed {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::NotApplicable,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "No supported browser (Firefox/Chromium) installed".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
            }

            let mut missing = Vec::new();
            if firefox_installed {
                let ff_path = ctx.resolve_path("/etc/firefox/policies/policies.json");
                let valid = std::fs::read_to_string(&ff_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                    .is_some_and(|v| v.get("policies").is_some());
                if !valid {
                    missing.push("firefox");
                }
            }
            if chromium_installed {
                let cr_path = ctx.resolve_path("/etc/chromium/policies/managed/mdm.json");
                let valid = std::fs::read_to_string(&cr_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                    .is_some_and(|v| v.is_object());
                if !valid {
                    missing.push("chromium");
                }
            }

            let ok = missing.is_empty();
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
                    "Enterprise browser policies valid for all installed browsers".to_owned()
                } else {
                    format!("Missing/invalid managed policy for: {}", missing.join(", "))
                },
                details: (!missing.is_empty()).then(|| missing.join(", ")),
                remediation_hint: (!ok).then(|| {
                    "Write valid managed policy JSON for Firefox and Chromium.".to_owned()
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
                summary: "Write validated Firefox & Chromium managed policy JSON files".to_owned(),
                planned_changes: vec![
                    "/etc/firefox/policies/policies.json".to_owned(),
                    "/etc/chromium/policies/managed/mdm.json".to_owned(),
                ],
            })
        })
    }

    fn remediate<'a>(
        &'a self,
        check_id: &'a CheckId,
        _params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<EnforcementOutcome, String>> {
        Box::pin(async move {
            if check_id.as_str() != "browser.managed_policy" {
                return Ok(EnforcementOutcome::NotAttempted);
            }
            let ff_json = serde_json::to_vec_pretty(&serde_json::json!({
                "policies": {
                    "DisableTelemetry": true,
                    "OfferToSaveLogins": false,
                    "Certificates": { "ImportEnterpriseRoots": true }
                }
            }))
            .map_err(|e| e.to_string())?;
            validate_and_atomic_write(
                &ctx.resolve_path("/etc/firefox/policies/policies.json"),
                &ff_json,
                |p| {
                    let s = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
                    serde_json::from_str::<serde_json::Value>(&s)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                },
            )?;

            let cr_json = serde_json::to_vec_pretty(&serde_json::json!({
                "SafeBrowsingProtectionLevel": 1,
                "PasswordManagerEnabled": false,
                "MetricsReportingEnabled": false
            }))
            .map_err(|e| e.to_string())?;
            validate_and_atomic_write(
                &ctx.resolve_path("/etc/chromium/policies/managed/mdm.json"),
                &cr_json,
                |p| {
                    let s = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
                    serde_json::from_str::<serde_json::Value>(&s)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                },
            )?;

            Ok(EnforcementOutcome::Applied)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn browser_provider_handles_not_applicable_fail_and_remediate() {
        let dir =
            std::env::temp_dir().join(format!("mdm-browser-test-{}", zorva_core::DeviceId::new()));
        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(crate::checks::SystemCommandRunner),
        };
        let provider = BrowserCheckProvider;
        let id = CheckId::parse("browser.managed_policy").expect("id");

        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::NotApplicable
        );

        std::fs::create_dir_all(dir.join("usr/bin")).expect("mkdir");
        std::fs::write(dir.join("usr/bin/firefox"), b"").expect("bin");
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

        let _ = std::fs::remove_dir_all(&dir);
    }
}
