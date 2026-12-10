use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::validate_and_atomic_write;
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Default kernel sysctl hardening baseline for Fedora 45 / Kernel 7.2 (`#23`).
fn default_sysctl_baseline() -> Vec<String> {
    vec![
        "kernel.yama.ptrace_scope=1".to_owned(),
        "kernel.kptr_restrict=2".to_owned(),
        "kernel.dmesg_restrict=1".to_owned(),
        "kernel.unprivileged_bpf_disabled=1".to_owned(),
    ]
}

/// Built-in [`CheckProvider`] for Secure Boot, `SELinux`, Kernel 7.2 sysctls, and lockdown (`#23`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PostureCheckProvider;

impl CheckProvider for PostureCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("boot.secure_boot").expect("valid id"),
                title: "UEFI Secure Boot enabled".to_owned(),
                description: "Verifies UEFI Secure Boot is enabled to protect early boot integrity.".to_owned(),
                area: "boot".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Enable Secure Boot in the system UEFI/BIOS firmware setup.".to_owned(),
                requires_confirmation: false,
                reboot_required: true,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "SI-7".to_owned(),
                    title: Some("Software, Firmware, and Information Integrity".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("selinux.enforcing").expect("valid id"),
                title: "SELinux enforcing mode".to_owned(),
                description: "Ensures SELinux is active and enforcing mandatory access control."
                    .to_owned(),
                area: "selinux".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Enforce,
                remediation_kind: RemediationKind::AutomaticOptIn,
                remediation_hint: "Set SELINUX=enforcing in /etc/selinux/config and run `sudo setenforce 1`.".to_owned(),
                requires_confirmation: true,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "AC-3".to_owned(),
                    title: Some("Access Enforcement".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("kernel.hardening_sysctl").expect("valid id"),
                title: "Kernel hardening sysctl baseline".to_owned(),
                description: "Verifies Kernel 7.2 hardening sysctl keys including restricted ptrace, kptr_restrict, dmesg_restrict, and unprivileged BPF restrictions.".to_owned(),
                area: "kernel".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Write hardened keys to /etc/sysctl.d/90-mdm.conf and run `sudo sysctl --system`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "settings".to_owned(),
                    description: "Expected sysctl key=value pairs.".to_owned(),
                    kind: ParamType::List,
                    default: ParamValue::List(default_sysctl_baseline()),
                    min: None,
                    max: None,
                    allowed_values: Vec::new(),
                }],
                references: vec![
                    Reference {
                        framework: "NIST SP 800-53".to_owned(),
                        id: "CM-6".to_owned(),
                        title: Some("Configuration Settings".to_owned()),
                        url: None,
                    },
                    Reference {
                        framework: "NIST SP 800-53".to_owned(),
                        id: "SC-39".to_owned(),
                        title: Some("Process Isolation".to_owned()),
                        url: None,
                    },
                ],
            },
            CheckDefinition {
                id: CheckId::parse("kernel.lockdown").expect("valid id"),
                title: "Kernel lockdown mode".to_owned(),
                description: "Reports whether Linux kernel lockdown (integrity or confidentiality) is active.".to_owned(),
                area: "kernel".to_owned(),
                severity: Severity::Low,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Enable UEFI Secure Boot or pass `lockdown=integrity` on the kernel command line.".to_owned(),
                requires_confirmation: false,
                reboot_required: true,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "SI-7".to_owned(),
                    title: Some("Software, Firmware, and Information Integrity".to_owned()),
                    url: None,
                }],
            },
        ]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Evaluates boot.secure_boot, selinux.enforcing, kernel.hardening_sysctl, and kernel.lockdown"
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
                "boot.secure_boot" => {
                    let efi_dir = ctx.resolve_path("/sys/firmware/efi");
                    if !efi_dir.exists() {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::NotApplicable,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "System is not booted via UEFI".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    let (code, stdout, _) = ctx.cmd.run("mokutil", &["--sb-state"])?;
                    let enabled = code == 0 && stdout.contains("SecureBoot enabled");
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: if enabled {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if enabled {
                            "UEFI Secure Boot is enabled".to_owned()
                        } else {
                            "UEFI Secure Boot is disabled".to_owned()
                        },
                        details: Some(stdout.trim().to_owned()),
                        remediation_hint: (!enabled)
                            .then(|| "Enable Secure Boot in UEFI/BIOS settings.".to_owned()),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "selinux.enforcing" => {
                    let (code, stdout, _) = ctx.cmd.run("getenforce", &[])?;
                    if code != 0 {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::Error,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "Unable to query SELinux mode".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    let mode_str = stdout.trim();
                    let enforcing = mode_str.eq_ignore_ascii_case("Enforcing");
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: if enforcing {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: format!("SELinux mode: {mode_str}"),
                        details: None,
                        remediation_hint: (!enforcing).then(|| {
                            "Set SELINUX=enforcing in /etc/selinux/config and run `sudo setenforce 1`.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "kernel.hardening_sysctl" => {
                    let expected = match params.get("settings") {
                        Some(ParamValue::List(items)) if !items.is_empty() => items.clone(),
                        _ => default_sysctl_baseline(),
                    };
                    let mut drifted = Vec::new();
                    for item in &expected {
                        let Some((key, want)) = item.split_once('=') else {
                            continue;
                        };
                        let proc_rel = format!("/proc/sys/{}", key.trim().replace('.', "/"));
                        let proc_path = ctx.resolve_path(&proc_rel);
                        let actual = std::fs::read_to_string(&proc_path)
                            .map_or_else(|_| "missing".to_owned(), |s| s.trim().to_owned());
                        if actual != want.trim() {
                            drifted.push(format!("{key}: got {actual}, want {}", want.trim()));
                        }
                    }
                    let ok = drifted.is_empty();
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
                            "All kernel hardening sysctl controls match baseline".to_owned()
                        } else {
                            format!("{} sysctl key(s) drifted from baseline", drifted.len())
                        },
                        details: (!drifted.is_empty()).then(|| drifted.join("; ")),
                        remediation_hint: (!ok).then(|| {
                            "Write /etc/sysctl.d/90-mdm.conf and run `sudo sysctl --system`."
                                .to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "kernel.lockdown" => {
                    let path = ctx.resolve_path("/sys/kernel/security/lockdown");
                    let Ok(raw) = std::fs::read_to_string(&path) else {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::NotApplicable,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "Kernel lockdown sysfs entry unavailable".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    };
                    let active = raw.contains("[integrity]") || raw.contains("[confidentiality]");
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: if active {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if active {
                            format!("Kernel lockdown active: {}", raw.trim())
                        } else {
                            format!("Kernel lockdown disabled: {}", raw.trim())
                        },
                        details: None,
                        remediation_hint: (!active).then(|| {
                            "Enable Secure Boot or boot with `lockdown=integrity`.".to_owned()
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
        Box::pin(async move {
            match check_id.as_str() {
                "selinux.enforcing" => Ok(PreviewAction {
                    summary: "Switch SELinux to enforcing mode".to_owned(),
                    planned_changes: vec![
                        "setenforce 1".to_owned(),
                        "Set SELINUX=enforcing in /etc/selinux/config".to_owned(),
                    ],
                }),
                "kernel.hardening_sysctl" => {
                    let items = match params.get("settings") {
                        Some(ParamValue::List(list)) if !list.is_empty() => list.clone(),
                        _ => default_sysctl_baseline(),
                    };
                    Ok(PreviewAction {
                        summary: "Write /etc/sysctl.d/90-mdm.conf and reload sysctl".to_owned(),
                        planned_changes: items,
                    })
                }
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
                "selinux.enforcing" => {
                    let (code, _, stderr) = ctx.cmd.run("setenforce", &["1"])?;
                    if code != 0 {
                        return Err(format!("setenforce 1 failed ({code}): {stderr}"));
                    }
                    let cfg_path = ctx.resolve_path("/etc/selinux/config");
                    if let Ok(content) = std::fs::read_to_string(&cfg_path) {
                        let updated = content
                            .lines()
                            .map(|line| {
                                if line.trim_start().starts_with("SELINUX=") {
                                    "SELINUX=enforcing"
                                } else {
                                    line
                                }
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                            + "\n";
                        validate_and_atomic_write(&cfg_path, updated.as_bytes(), |_| Ok(()))?;
                    }
                    Ok(EnforcementOutcome::Applied)
                }
                "kernel.hardening_sysctl" => {
                    let items = match params.get("settings") {
                        Some(ParamValue::List(list)) if !list.is_empty() => list.clone(),
                        _ => default_sysctl_baseline(),
                    };
                    let mut body = String::from("# Managed by mdm-serviced\n");
                    for item in &items {
                        body.push_str(item);
                        body.push('\n');
                    }
                    let target = ctx.resolve_path("/etc/sysctl.d/90-mdm.conf");
                    validate_and_atomic_write(&target, body.as_bytes(), |p| {
                        let content = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
                        if content.lines().all(|l| {
                            let t = l.trim();
                            t.is_empty() || t.starts_with('#') || t.contains('=')
                        }) {
                            Ok(())
                        } else {
                            Err("invalid sysctl syntax".to_owned())
                        }
                    })?;
                    let (code, _, stderr) = ctx.cmd.run("sysctl", &["--system"])?;
                    if code != 0 {
                        return Err(format!("sysctl --system failed ({code}): {stderr}"));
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

    struct FakeCmd {
        sb_enabled: bool,
        selinux_mode: String,
    }

    impl CheckCommandRunner for FakeCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("mokutil", ["--sb-state"]) => Ok((
                    0,
                    if self.sb_enabled {
                        "SecureBoot enabled\n".to_owned()
                    } else {
                        "SecureBoot disabled\n".to_owned()
                    },
                    String::new(),
                )),
                ("getenforce", []) => Ok((0, format!("{}\n", self.selinux_mode), String::new())),
                ("sysctl", ["--system"]) => Ok((0, String::new(), String::new())),
                _ => Err(format!("unexpected command: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn posture_provider_evaluates_and_enforces_with_fakes() {
        let dir =
            std::env::temp_dir().join(format!("mdm-posture-test-{}", zorva_core::DeviceId::new()));
        std::fs::create_dir_all(dir.join("sys/firmware/efi")).expect("mkdir efi");
        std::fs::create_dir_all(dir.join("sys/kernel/security")).expect("mkdir sec");
        std::fs::write(
            dir.join("sys/kernel/security/lockdown"),
            "none [integrity] confidentiality\n",
        )
        .expect("write lockdown");

        for (rel, val) in [
            ("proc/sys/kernel/yama/ptrace_scope", "1\n"),
            ("proc/sys/kernel/kptr_restrict", "2\n"),
            ("proc/sys/kernel/dmesg_restrict", "1\n"),
            ("proc/sys/kernel/unprivileged_bpf_disabled", "0\n"),
        ] {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(&p, val).expect("write");
        }

        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeCmd {
                sb_enabled: true,
                selinux_mode: "Permissive".to_owned(),
            }),
        };

        let provider = PostureCheckProvider;
        assert_eq!(
            provider
                .evaluate(
                    &CheckId::parse("boot.secure_boot").expect("id"),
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
                    &CheckId::parse("selinux.enforcing").expect("id"),
                    &BTreeMap::new(),
                    &ctx,
                )
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );
        assert_eq!(
            provider
                .evaluate(
                    &CheckId::parse("kernel.hardening_sysctl").expect("id"),
                    &BTreeMap::new(),
                    &ctx,
                )
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );
        assert_eq!(
            provider
                .evaluate(
                    &CheckId::parse("kernel.lockdown").expect("id"),
                    &BTreeMap::new(),
                    &ctx,
                )
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );

        let outcome = provider
            .remediate(
                &CheckId::parse("kernel.hardening_sysctl").expect("id"),
                &BTreeMap::new(),
                &ctx,
            )
            .await
            .expect("remediate");
        assert_eq!(outcome, EnforcementOutcome::Applied);
        let written =
            std::fs::read_to_string(dir.join("etc/sysctl.d/90-mdm.conf")).expect("sysctl file");
        assert!(written.contains("kernel.unprivileged_bpf_disabled=1"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
