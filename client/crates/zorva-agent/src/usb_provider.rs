use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::validate_and_atomic_write;
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for `USBGuard` peripheral control (`#25`).
#[derive(Debug, Default, Clone, Copy)]
pub struct UsbCheckProvider;

impl CheckProvider for UsbCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse("usb.mass_storage_blocked").expect("valid id"),
            title: "Block unauthorized USB mass storage".to_owned(),
            description: "Enforces USBGuard policy to block USB mass-storage devices while keeping attached keyboards and mice active.".to_owned(),
            area: "usb".to_owned(),
            severity: Severity::Medium,
            default_mode: CheckMode::Off,
            remediation_kind: RemediationKind::AutomaticOptIn,
            remediation_hint: "Run `sudo usbguard generate-policy > /etc/usbguard/rules.conf`, append `reject with-interface equals { 08:*:* }`, and enable usbguard.".to_owned(),
            requires_confirmation: true,
            reboot_required: false,
            params: vec![ParamSpec {
                name: "preset".to_owned(),
                description: "USBGuard preset policy (allow-all, block-mass-storage, allowlist-only).".to_owned(),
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
                    status: CheckStatus::Pass,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "USBGuard preset is allow-all".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
            }

            let (code, stdout, _) = ctx.cmd.run("systemctl", &["is-active", "usbguard"])?;
            if code != 0 || stdout.trim() != "active" {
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

            let rules_path = ctx.resolve_path("/etc/usbguard/rules.d/90-mdm.conf");
            let rules_content = std::fs::read_to_string(&rules_path).unwrap_or_default();
            let blocks_storage = rules_content.contains("08:*:*");
            Ok(CheckResult {
                check_id: check_id.clone(),
                status: if blocks_storage {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                mode: CheckMode::Report,
                enforcement: EnforcementOutcome::NotAttempted,
                summary: if blocks_storage {
                    format!("USBGuard active with '{preset}' policy")
                } else {
                    "USBGuard active but missing mass-storage block rule".to_owned()
                },
                details: None,
                remediation_hint: (!blocks_storage).then(|| {
                    "Deploy /etc/usbguard/rules.d/90-mdm.conf blocking USB class 08:*.*.".to_owned()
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
        let preset = match params.get("preset") {
            Some(ParamValue::String(s)) => s.clone(),
            _ => "block-mass-storage".to_owned(),
        };
        Box::pin(async move {
            Ok(PreviewAction {
                summary: format!("Generate HID-safe USBGuard rules ({preset})"),
                planned_changes: vec![
                    "usbguard generate-policy (preserve attached HID keyboards/mice)".to_owned(),
                    "Write /etc/usbguard/rules.d/90-mdm.conf".to_owned(),
                    "systemctl enable --now usbguard".to_owned(),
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
            if check_id.as_str() != "usb.mass_storage_blocked" {
                return Ok(EnforcementOutcome::NotAttempted);
            }
            // Generate initial policy from attached HID devices so keyboards/mice are never blocked.
            let (gen_code, base_rules, gen_err) = ctx.cmd.run("usbguard", &["generate-policy"])?;
            if gen_code != 0 {
                return Err(format!("usbguard generate-policy failed: {gen_err}"));
            }
            let rendered = format!(
                "# Managed by mdm-serviced\n{base_rules}\nallow with-interface one-of {{ 03:*:* }}\nreject with-interface equals {{ 08:*:* }}\n"
            );
            let target = ctx.resolve_path("/etc/usbguard/rules.d/90-mdm.conf");
            validate_and_atomic_write(&target, rendered.as_bytes(), |p| {
                let text = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
                if text.contains("03:*:*") && text.contains("08:*:*") {
                    Ok(())
                } else {
                    Err(
                        "generated USBGuard rules missing HID allowlist or storage block"
                            .to_owned(),
                    )
                }
            })?;
            let (code, _, stderr) = ctx.cmd.run("systemctl", &["enable", "--now", "usbguard"])?;
            if code != 0 {
                return Err(format!("enable usbguard failed: {stderr}"));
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

    struct FakeUsbCmd {
        active: Arc<AtomicBool>,
    }

    impl CheckCommandRunner for FakeUsbCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("systemctl", ["is-active", "usbguard"]) => {
                    let is_act = self.active.load(Ordering::SeqCst);
                    Ok((
                        i32::from(!is_act),
                        if is_act { "active\n" } else { "inactive\n" }.to_owned(),
                        String::new(),
                    ))
                }
                ("usbguard", ["generate-policy"]) => Ok((
                    0,
                    "allow id 1d6b:0002 name \"Root Hub\"\n".to_owned(),
                    String::new(),
                )),
                ("systemctl", ["enable", "--now", "usbguard"]) => {
                    self.active.store(true, Ordering::SeqCst);
                    Ok((0, String::new(), String::new()))
                }
                _ => Err(format!("unexpected command: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn usb_provider_evaluates_and_preserves_hid_on_remediation() {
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
        let rules = std::fs::read_to_string(dir.join("etc/usbguard/rules.d/90-mdm.conf"))
            .expect("rules file");
        assert!(rules.contains("03:*:*"));
        assert!(rules.contains("08:*:*"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
