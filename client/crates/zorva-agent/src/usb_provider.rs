use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use std::collections::BTreeMap;
use std::sync::Arc;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for `USBGuard` peripheral control (`#25`).
#[derive(Debug, Default, Clone, Copy)]
pub struct UsbCheckProvider;

fn service_active(code: i32, output: &str) -> Result<bool, String> {
    match (code, output.trim()) {
        (0, "active") => Ok(true),
        (3 | 4, _) => Ok(false),
        _ => Err("USBGuard service probe failed or timed out".to_owned()),
    }
}

impl CheckProvider for UsbCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse("usb.mass_storage_blocked").expect("valid id"),
            title: "Block unauthorized USB mass storage".to_owned(),
            description:
                "Reports USBGuard service status for manual review of the mass-storage policy."
                    .to_owned(),
            area: "usb".to_owned(),
            severity: Severity::Medium,
            default_mode: CheckMode::Off,
            remediation_kind: RemediationKind::Manual,
            remediation_hint:
                "Review the active USBGuard policy and connected devices with an administrator."
                    .to_owned(),
            requires_confirmation: false,
            reboot_required: false,
            params: vec![ParamSpec {
                name: "preset".to_owned(),
                description:
                    "USBGuard preset policy (allow-all, block-mass-storage, allowlist-only)."
                        .to_owned(),
                kind: ParamType::String,
                default: ParamValue::String("block-mass-storage".to_owned()),
                min: None,
                max: None,
                allowed_values: vec![
                    "allow-all".to_owned(),
                    "block-mass-storage".to_owned(),
                    "allowlist-only".to_owned(),
                ],
            }],
            references: vec![Reference {
                framework: "NIST SP 800-53".to_owned(),
                id: "MP-7".to_owned(),
                title: Some("Media Use".to_owned()),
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
            if check_id.as_str() != "usb.mass_storage_blocked" {
                return Err(format!("unknown check id: {check_id}"));
            }
            let preset = match params.get("preset") {
                Some(ParamValue::String(s)) => s.as_str(),
                _ => "block-mass-storage",
            };
            if preset == "allow-all" {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::NotApplicable,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "The allow-all preset does not request mass-storage blocking"
                        .to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
            }

            let runner = Arc::clone(&ctx.cmd);
            let (code, stdout, _) = tokio::task::spawn_blocking(move || {
                runner.run("timeout", &["5s", "systemctl", "is-active", "usbguard"])
            })
            .await
            .map_err(|error| format!("USBGuard service probe task failed: {error}"))??;
            if !service_active(code, &stdout)? {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::Fail,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "usbguard.service is not active".to_owned(),
                    details: Some(stdout.trim().to_owned()),
                    remediation_hint: Some(
                        "Generate HID-safe baseline rules and enable `usbguard.service`."
                            .to_owned(),
                    ),
                    evaluated_at: now,
                    duration_ms: 0,
                });
            }

            if preset == "block-mass-storage" {
                let runner = Arc::clone(&ctx.cmd);
                let verification = tokio::task::spawn_blocking(move || {
                    crate::usbguard_verify::verify(runner.as_ref())
                })
                .await
                .map_err(|error| format!("USBGuard verification task failed: {error}"))??;
                let (status, summary) = match verification {
                    crate::usbguard_verify::Verification::AllowedStorage => (
                        CheckStatus::Fail,
                        "USBGuard currently allows a mass-storage device",
                    ),
                    crate::usbguard_verify::Verification::Verified => (
                        CheckStatus::Pass,
                        "USBGuard reports no allowed mass-storage device and its current insertion policy blocks storage interfaces",
                    ),
                    crate::usbguard_verify::Verification::Unverified => (
                        CheckStatus::Error,
                        "USBGuard is active, but its effective mass-storage policy is not verified",
                    ),
                };
                return Ok(CheckResult {
                    check_id: check_id.clone(), status, mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted, summary: summary.to_owned(),
                    details: Some("This is a point-in-time check of active USBGuard state.".to_owned()),
                    remediation_hint: (status != CheckStatus::Pass).then(|| "Review the active USBGuard policy and connected devices with an administrator.".to_owned()),
                    evaluated_at: now, duration_ms: 0,
                });
            }

            Ok(CheckResult {
                check_id: check_id.clone(),
                status: CheckStatus::Error,
                mode: CheckMode::Report,
                enforcement: EnforcementOutcome::NotAttempted,
                summary: "USBGuard is active, but its effective mass-storage policy is not verified".to_owned(),
                details: Some(format!("Preset: {preset}. Rules and currently allowed devices require manual review.")),
                remediation_hint: Some("Review the active USBGuard policy and connected devices with an administrator.".to_owned()),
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
        let preset = match params.get("preset") {
            Some(ParamValue::String(s)) => s.clone(),
            _ => "block-mass-storage".to_owned(),
        };
        Box::pin(async move {
            Ok(PreviewAction {
                summary: format!("Manual USBGuard policy review required ({preset})"),
                planned_changes: Vec::new(),
            })
        })
    }

    fn remediate<'a>(
        &'a self,
        check_id: &'a CheckId,
        _params: &'a BTreeMap<String, ParamValue>,
        _ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<EnforcementOutcome, String>> {
        Box::pin(async move {
            if check_id.as_str() != "usb.mass_storage_blocked" {
                return Ok(EnforcementOutcome::NotAttempted);
            }
            Ok(EnforcementOutcome::Blocked)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::CheckCommandRunner;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FakeUsbCmd {
        active: Arc<AtomicBool>,
    }

    struct EffectiveUsbCmd {
        allowed_storage: bool,
    }

    impl CheckCommandRunner for EffectiveUsbCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            let output = match (program, args) {
                ("timeout", ["5s", "systemctl", "is-active", "usbguard"]) => "active\n",
                ("timeout", ["5s", "usbguard", "list-devices", "--allowed"])
                    if self.allowed_storage =>
                {
                    "1: allow with-interface 08:06:50 with-connect-type \"hotplug\"\n"
                }
                ("timeout", ["5s", "usbguard", "list-devices", "--allowed"]) => {
                    "1: allow with-interface 03:01:01 with-connect-type \"unknown\"\n"
                }
                ("timeout", ["5s", "usbguard", "get-parameter", "InsertedDevicePolicy"]) => {
                    "apply-policy\n"
                }
                ("timeout", ["5s", "usbguard", "list-rules"]) => {
                    "1: reject with-interface one-of { 08:*:* }\n"
                }
                _ => return Err(format!("unexpected command: {program}")),
            };
            Ok((0, output.to_owned(), String::new()))
        }
    }

    impl CheckCommandRunner for FakeUsbCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("timeout", ["5s", "systemctl", "is-active", "usbguard"]) => {
                    let is_act = self.active.load(Ordering::SeqCst);
                    Ok((
                        if is_act { 0 } else { 3 },
                        if is_act { "active\n" } else { "inactive\n" }.to_owned(),
                        String::new(),
                    ))
                }
                ("timeout", ["5s", "usbguard", "list-devices", "--allowed"]) => {
                    Ok((0, String::new(), String::new()))
                }
                ("timeout", ["5s", "usbguard", "get-parameter", "InsertedDevicePolicy"]) => {
                    Ok((0, "apply-policy\n".to_owned(), String::new()))
                }
                ("timeout", ["5s", "usbguard", "list-rules"]) => Ok((
                    0,
                    "1: allow\n2: reject with-interface equals { 08:*:* }\n".to_owned(),
                    String::new(),
                )),
                _ => Err(format!("unexpected command: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn usb_provider_never_claims_unverified_policy_or_changes_usbguard() {
        let dir =
            std::env::temp_dir().join(format!("mdm-usb-test-{}", zorva_core::DeviceId::new()));
        let active = Arc::new(AtomicBool::new(false));
        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeUsbCmd {
                active: Arc::clone(&active),
            }),
        };
        let provider = UsbCheckProvider;
        let id = CheckId::parse("usb.mass_storage_blocked").expect("id");
        assert_eq!(
            provider.definitions()[0].remediation_kind,
            RemediationKind::Manual
        );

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
                .expect("remediate"),
            EnforcementOutcome::Blocked
        );
        assert!(!active.load(Ordering::SeqCst));
        let rules_path = dir.join("etc/usbguard/rules.d/90-mdm.conf");
        std::fs::create_dir_all(rules_path.parent().unwrap()).unwrap();
        let misleading = "allow\n# reject with-interface equals { 08:*:* }\n";
        std::fs::write(&rules_path, misleading).unwrap();
        active.store(true, Ordering::SeqCst);
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Error
        );
        std::fs::write(
            &rules_path,
            "allow\nreject with-interface equals { 08:*:* }\n",
        )
        .unwrap();
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx)
                .await
                .unwrap()
                .status,
            CheckStatus::Error
        );
        std::fs::write(&rules_path, misleading).unwrap();
        let mut params = BTreeMap::new();
        params.insert(
            "preset".to_owned(),
            ParamValue::String("allow-all".to_owned()),
        );
        assert_eq!(
            provider.evaluate(&id, &params, &ctx).await.unwrap().status,
            CheckStatus::NotApplicable
        );
        assert_eq!(std::fs::read_to_string(rules_path).unwrap(), misleading);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn usb_provider_reports_verified_and_currently_allowed_storage() {
        let provider = UsbCheckProvider;
        let id = CheckId::parse("usb.mass_storage_blocked").unwrap();
        for (allowed_storage, expected) in [(false, CheckStatus::Pass), (true, CheckStatus::Fail)] {
            let ctx = CheckContext {
                facts: BTreeMap::new(),
                fs_root: std::path::PathBuf::from("/"),
                now_fn: Arc::new(chrono::Utc::now),
                cmd: Arc::new(EffectiveUsbCmd { allowed_storage }),
            };
            let result = provider
                .evaluate(&id, &BTreeMap::new(), &ctx)
                .await
                .unwrap();
            assert_eq!(result.status, expected);
            assert_eq!(result.enforcement, EnforcementOutcome::NotAttempted);
        }
    }

    #[test]
    fn service_probe_distinguishes_inactive_from_failed_or_timed_out() {
        assert_eq!(service_active(0, "active\n"), Ok(true));
        assert_eq!(service_active(3, "inactive\n"), Ok(false));
        assert_eq!(service_active(4, "unknown\n"), Ok(false));
        assert!(service_active(124, "").is_err());
        assert!(service_active(1, "").is_err());
        assert!(service_active(0, "unexpected").is_err());
    }
}
