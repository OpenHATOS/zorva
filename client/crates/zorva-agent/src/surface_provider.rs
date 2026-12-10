use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::validate_and_atomic_write;
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

fn default_denylist_services() -> Vec<String> {
    vec![
        "telnet.socket".to_owned(),
        "rsh.socket".to_owned(),
        "tftp.socket".to_owned(),
        "vsftpd.service".to_owned(),
        "rpcbind.service".to_owned(),
        "cups-browsed.service".to_owned(),
    ]
}

fn default_blacklisted_modules() -> Vec<String> {
    vec![
        "cramfs".to_owned(),
        "freevxfs".to_owned(),
        "hfs".to_owned(),
        "hfsplus".to_owned(),
        "jffs2".to_owned(),
        "udf".to_owned(),
        "dccp".to_owned(),
        "sctp".to_owned(),
        "rds".to_owned(),
        "tipc".to_owned(),
    ]
}

/// Built-in [`CheckProvider`] for attack surface reduction (`#73`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SurfaceCheckProvider;

impl CheckProvider for SurfaceCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("surface.unneeded_services").expect("valid id"),
                title: "No unneeded legacy network services enabled".to_owned(),
                description: "Checks that legacy or risky services (telnet, rsh, tftp, vsftpd, rpcbind, cups-browsed) are disabled.".to_owned(),
                area: "surface".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::AutomaticOptIn,
                remediation_hint: "Disable unneeded units via `sudo systemctl disable --now <unit>`.".to_owned(),
                requires_confirmation: true,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "denylist".to_owned(),
                    description: "Systemd units that must be disabled.".to_owned(),
                    kind: ParamType::List,
                    default: ParamValue::List(default_denylist_services()),
                    min: None,
                    max: None,
                    allowed_values: Vec::new(),
                }],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "CM-7".to_owned(),
                    title: Some("Least Functionality".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("surface.kernel_modules").expect("valid id"),
                title: "Unused filesystems and network protocols blacklisted".to_owned(),
                description: "Verifies /etc/modprobe.d/90-mdm-blacklist.conf blacklists unused filesystems and protocols.".to_owned(),
                area: "surface".to_owned(),
                severity: Severity::Low,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Deploy /etc/modprobe.d/90-mdm-blacklist.conf with `install <mod> /bin/false` and `blacklist <mod>`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "modules".to_owned(),
                    description: "Kernel modules to blacklist.".to_owned(),
                    kind: ParamType::List,
                    default: ParamValue::List(default_blacklisted_modules()),
                    min: None,
                    max: None,
                    allowed_values: Vec::new(),
                }],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "CM-7".to_owned(),
                    title: Some("Least Functionality".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("surface.core_dumps").expect("valid id"),
                title: "Core dumps restricted".to_owned(),
                description: "Verifies systemd-coredump Storage=none / ProcessSizeMax=0 and fs.suid_dumpable=0.".to_owned(),
                area: "surface".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Set Storage=none, ProcessSizeMax=0 in /etc/systemd/coredump.conf.d/90-mdm.conf and fs.suid_dumpable=0.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "SC-28".to_owned(),
                    title: Some("Protection of Information at Rest".to_owned()),
                    url: None,
                }],
            },
        ]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Evaluates surface.unneeded_services, surface.kernel_modules, and surface.core_dumps"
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
                "surface.unneeded_services" => {
                    let denylist = match params.get("denylist") {
                        Some(ParamValue::List(v)) if !v.is_empty() => v.clone(),
                        _ => default_denylist_services(),
                    };
                    let mut active_bad = Vec::new();
                    for unit in &denylist {
                        if let Ok((code, out, _)) = ctx.cmd.run("systemctl", &["is-enabled", unit])
                            && code == 0
                            && out.trim() == "enabled"
                        {
                            active_bad.push(unit.clone());
                        }
                    }
                    let ok = active_bad.is_empty();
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
                            "No unneeded legacy services enabled".to_owned()
                        } else {
                            format!("Enabled unneeded units: {}", active_bad.join(", "))
                        },
                        details: (!active_bad.is_empty()).then(|| active_bad.join(", ")),
                        remediation_hint: (!ok).then(|| {
                            "Disable listed units with `sudo systemctl disable --now <unit>`."
                                .to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "surface.kernel_modules" => {
                    let modules = match params.get("modules") {
                        Some(ParamValue::List(v)) if !v.is_empty() => v.clone(),
                        _ => default_blacklisted_modules(),
                    };
                    let content = std::fs::read_to_string(
                        ctx.resolve_path("/etc/modprobe.d/90-mdm-blacklist.conf"),
                    )
                    .unwrap_or_default();
                    let missing: Vec<String> = modules
                        .into_iter()
                        .filter(|m| {
                            !content.contains(&format!("install {m} /bin/false"))
                                || !content.contains(&format!("blacklist {m}"))
                        })
                        .collect();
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
                            "All unused kernel modules blacklisted".to_owned()
                        } else {
                            format!("{} module(s) not blacklisted", missing.len())
                        },
                        details: (!missing.is_empty()).then(|| missing.join(", ")),
                        remediation_hint: (!ok)
                            .then(|| "Deploy /etc/modprobe.d/90-mdm-blacklist.conf.".to_owned()),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "surface.core_dumps" => {
                    let cd_conf = std::fs::read_to_string(
                        ctx.resolve_path("/etc/systemd/coredump.conf.d/90-mdm.conf"),
                    )
                    .unwrap_or_default();
                    let suid =
                        std::fs::read_to_string(ctx.resolve_path("/proc/sys/fs/suid_dumpable"))
                            .map_or_else(|_| String::new(), |s| s.trim().to_owned());
                    let ok = cd_conf.contains("Storage=none")
                        && cd_conf.contains("ProcessSizeMax=0")
                        && suid == "0";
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
                            "Core dumps and suid_dumpable disabled".to_owned()
                        } else {
                            "Core dump restrictions incomplete".to_owned()
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Write /etc/systemd/coredump.conf.d/90-mdm.conf and set fs.suid_dumpable=0.".to_owned()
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
                "surface.unneeded_services" => Ok(PreviewAction {
                    summary: "Disable unneeded legacy systemd units".to_owned(),
                    planned_changes: vec!["systemctl disable --now <unit>".to_owned()],
                }),
                "surface.kernel_modules" => Ok(PreviewAction {
                    summary: "Blacklist unused kernel modules".to_owned(),
                    planned_changes: vec!["/etc/modprobe.d/90-mdm-blacklist.conf".to_owned()],
                }),
                "surface.core_dumps" => Ok(PreviewAction {
                    summary: "Disable coredumps and set fs.suid_dumpable=0".to_owned(),
                    planned_changes: vec![
                        "/etc/systemd/coredump.conf.d/90-mdm.conf".to_owned(),
                        "/etc/sysctl.d/91-zorva-coredump.conf".to_owned(),
                    ],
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
                "surface.unneeded_services" => {
                    let denylist = match params.get("denylist") {
                        Some(ParamValue::List(v)) if !v.is_empty() => v.clone(),
                        _ => default_denylist_services(),
                    };
                    for unit in &denylist {
                        if let Ok((code, out, _)) = ctx.cmd.run("systemctl", &["is-enabled", unit])
                            && code == 0
                            && out.trim() == "enabled"
                        {
                            let _ = ctx.cmd.run("systemctl", &["disable", "--now", unit]);
                        }
                    }
                    Ok(EnforcementOutcome::Applied)
                }
                "surface.kernel_modules" => {
                    let modules = match params.get("modules") {
                        Some(ParamValue::List(v)) if !v.is_empty() => v.clone(),
                        _ => default_blacklisted_modules(),
                    };
                    let mut body = String::from("# Managed by mdm-serviced\n");
                    for m in &modules {
                        use std::fmt::Write as _;
                        let _ = writeln!(body, "install {m} /bin/false\nblacklist {m}");
                    }
                    validate_and_atomic_write(
                        &ctx.resolve_path("/etc/modprobe.d/90-mdm-blacklist.conf"),
                        body.as_bytes(),
                        |_| Ok(()),
                    )?;
                    Ok(EnforcementOutcome::Applied)
                }
                "surface.core_dumps" => {
                    let cd_body = "[Coredump]\nStorage=none\nProcessSizeMax=0\n";
                    validate_and_atomic_write(
                        &ctx.resolve_path("/etc/systemd/coredump.conf.d/90-mdm.conf"),
                        cd_body.as_bytes(),
                        |_| Ok(()),
                    )?;
                    validate_and_atomic_write(
                        &ctx.resolve_path("/etc/sysctl.d/91-zorva-coredump.conf"),
                        b"fs.suid_dumpable = 0\n",
                        |_| Ok(()),
                    )?;
                    let _ = ctx.cmd.run("sysctl", &["--system"]);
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

    struct FakeSurfaceCmd {
        telnet_enabled: Arc<AtomicBool>,
    }

    impl CheckCommandRunner for FakeSurfaceCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("systemctl", ["is-enabled", "telnet.socket"]) => {
                    let on = self.telnet_enabled.load(Ordering::SeqCst);
                    Ok((
                        i32::from(!on),
                        if on { "enabled\n" } else { "disabled\n" }.to_owned(),
                        String::new(),
                    ))
                }
                ("systemctl", ["is-enabled", _]) => Ok((1, "disabled\n".to_owned(), String::new())),
                ("systemctl", ["disable", "--now", "telnet.socket"]) => {
                    self.telnet_enabled.store(false, Ordering::SeqCst);
                    Ok((0, String::new(), String::new()))
                }
                ("sysctl", ["--system"]) => Ok((0, String::new(), String::new())),
                _ => Err(format!("unexpected: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn surface_provider_evaluates_and_enforces_all_three_checks() {
        let dir =
            std::env::temp_dir().join(format!("mdm-surface-test-{}", zorva_core::DeviceId::new()));
        std::fs::create_dir_all(dir.join("proc/sys/fs")).expect("mkdir proc");
        std::fs::write(dir.join("proc/sys/fs/suid_dumpable"), "0\n").expect("write suid");

        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeSurfaceCmd {
                telnet_enabled: Arc::new(AtomicBool::new(true)),
            }),
        };
        let provider = SurfaceCheckProvider;

        for name in [
            "surface.unneeded_services",
            "surface.kernel_modules",
            "surface.core_dumps",
        ] {
            let id = CheckId::parse(name).expect("id");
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
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
