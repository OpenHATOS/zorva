use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::apply_with_connectivity_rollback;
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for `firewalld` posture and port allowlists (`#24`).
#[derive(Debug, Default, Clone, Copy)]
pub struct FirewallCheckProvider;

impl CheckProvider for FirewallCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("firewall.enabled").expect("valid id"),
                title: "Host firewall enabled and active".to_owned(),
                description: "Verifies firewalld is running and its default zone is not set to trusted.".to_owned(),
                area: "firewall".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Enforce,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Enable firewalld (`sudo systemctl enable --now firewalld`) and set a non-trusted default zone.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "SC-7".to_owned(),
                    title: Some("Boundary Protection".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("firewall.open_ports").expect("valid id"),
                title: "Firewall open services and ports allowlist".to_owned(),
                description: "Ensures only allowlisted services and ports are exposed in the active firewalld zone.".to_owned(),
                area: "firewall".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::AutomaticOptIn,
                remediation_hint: "Remove unapproved services/ports using `firewall-cmd --permanent --remove-service=<svc>` and reload.".to_owned(),
                requires_confirmation: true,
                reboot_required: false,
                params: vec![
                    ParamSpec {
                        name: "allowed_services".to_owned(),
                        description: "Allowlisted firewalld service names.".to_owned(),
                        kind: ParamType::List,
                        default: ParamValue::List(vec!["dhcpv6-client".to_owned(), "mdns".to_owned()]),
                        min: None,
                        max: None,
                        allowed_values: Vec::new(),
                    },
                    ParamSpec {
                        name: "allowed_ports".to_owned(),
                        description: "Allowlisted port/proto entries (e.g. 443/tcp).".to_owned(),
                        kind: ParamType::List,
                        default: ParamValue::List(Vec::new()),
                        min: None,
                        max: None,
                        allowed_values: Vec::new(),
                    },
                ],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "CM-7".to_owned(),
                    title: Some("Least Functionality".to_owned()),
                    url: None,
                }],
            },
        ]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Evaluates firewall.enabled and firewall.open_ports"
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
                "firewall.enabled" => {
                    let (code, stdout, _) = ctx.cmd.run("firewall-cmd", &["--state"])?;
                    if code != 0 || stdout.trim() != "running" {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::Fail,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "firewalld is not running".to_owned(),
                            details: Some(stdout.trim().to_owned()),
                            remediation_hint: Some(
                                "Run `sudo systemctl enable --now firewalld`.".to_owned(),
                            ),
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    let (_, zone_out, _) = ctx.cmd.run("firewall-cmd", &["--get-default-zone"])?;
                    let zone = zone_out.trim();
                    let ok = !zone.is_empty() && zone != "trusted";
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
                            format!("firewalld running (default zone: {zone})")
                        } else {
                            format!("firewalld default zone '{zone}' is overly permissive")
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Set default zone to `public` or `FedoraWorkstation`.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "firewall.open_ports" => {
                    let allowed_services = match params.get("allowed_services") {
                        Some(ParamValue::List(v)) => v.clone(),
                        _ => vec!["dhcpv6-client".to_owned(), "mdns".to_owned()],
                    };
                    let allowed_ports = match params.get("allowed_ports") {
                        Some(ParamValue::List(v)) => v.clone(),
                        _ => Vec::new(),
                    };

                    let (active, _, _) = ctx.cmd.run("systemctl", &["is-active", "firewalld"])?;
                    if active != 0 {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::NotApplicable,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "firewalld is not running; open ports check skipped"
                                .to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }

                    let (svc_code, svc_out, svc_err) =
                        ctx.cmd.run("firewall-cmd", &["--list-services"])?;
                    let (port_code, port_out, port_err) =
                        ctx.cmd.run("firewall-cmd", &["--list-ports"])?;
                    if svc_code != 0 || port_code != 0 {
                        return Err(format!(
                            "could not read firewalld rules: {svc_err}{port_err}"
                        ));
                    }

                    let mut extra = Vec::new();
                    for svc in svc_out.split_whitespace() {
                        if !allowed_services.iter().any(|a| a == svc) {
                            extra.push(format!("service:{svc}"));
                        }
                    }
                    for port in port_out.split_whitespace() {
                        if !allowed_ports.iter().any(|a| a == port) {
                            extra.push(format!("port:{port}"));
                        }
                    }

                    let ok = extra.is_empty();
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
                            "All active firewalld services and ports are allowlisted".to_owned()
                        } else {
                            format!("Unapproved exposed services/ports: {}", extra.join(", "))
                        },
                        details: (!extra.is_empty()).then(|| extra.join(", ")),
                        remediation_hint: (!ok).then(|| {
                            "Remove unapproved services/ports from the active firewalld zone."
                                .to_owned()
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
                "firewall.enabled" => Ok(PreviewAction {
                    summary: "Enable firewalld and set non-trusted default zone".to_owned(),
                    planned_changes: vec![
                        "systemctl enable --no-reload --now firewalld".to_owned(),
                        "firewall-cmd --set-default-zone=public".to_owned(),
                    ],
                }),
                "firewall.open_ports" => Ok(PreviewAction {
                    summary: "Validate firewalld config and remove unapproved services/ports"
                        .to_owned(),
                    planned_changes: vec![
                        "firewall-cmd --check-config".to_owned(),
                        "Remove unapproved services/ports and reload".to_owned(),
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
            let watched = ctx.resolve_path("/etc/firewalld/firewalld.conf");
            match check_id.as_str() {
                "firewall.enabled" => {
                    apply_with_connectivity_rollback(
                        &watched,
                        || {
                            let (c1, _, e1) = ctx.cmd.run(
                                "systemctl",
                                &["enable", "--no-reload", "--now", "firewalld"],
                            )?;
                            if c1 != 0 {
                                return Err(format!("enable firewalld failed: {e1}"));
                            }
                            let (c2, _, e2) = ctx
                                .cmd
                                .run("firewall-cmd", &["--set-default-zone=public"])?;
                            if c2 != 0 {
                                return Err(format!("set-default-zone failed: {e2}"));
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
                }
                "firewall.open_ports" => {
                    let (chk_code, _, chk_err) =
                        ctx.cmd.run("firewall-cmd", &["--check-config"])?;
                    if chk_code != 0 {
                        return Err(format!("firewall-cmd --check-config failed: {chk_err}"));
                    }
                    let allowed_services = match params.get("allowed_services") {
                        Some(ParamValue::List(v)) => v.clone(),
                        _ => vec!["dhcpv6-client".to_owned(), "mdns".to_owned()],
                    };
                    let (_, svc_out, _) = ctx.cmd.run("firewall-cmd", &["--list-services"])?;
                    apply_with_connectivity_rollback(
                        &watched,
                        || {
                            for svc in svc_out.split_whitespace() {
                                if !allowed_services.iter().any(|a| a == svc) {
                                    let flag = format!("--remove-service={svc}");
                                    let (rc, _, err) =
                                        ctx.cmd.run("firewall-cmd", &["--permanent", &flag])?;
                                    if rc != 0 {
                                        return Err(format!("remove-service {svc} failed: {err}"));
                                    }
                                }
                            }
                            let (rc, _, err) = ctx.cmd.run("firewall-cmd", &["--reload"])?;
                            if rc != 0 {
                                return Err(format!("firewall-cmd --reload failed: {err}"));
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

    struct FakeFirewallCmd {
        running: bool,
        zone: &'static str,
        services: &'static str,
    }

    impl CheckCommandRunner for FakeFirewallCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("systemctl", ["is-active", "firewalld"]) => {
                    Ok((i32::from(!self.running), String::new(), String::new()))
                }
                ("firewall-cmd", ["--state"]) => Ok((
                    i32::from(!self.running),
                    if self.running {
                        "running\n"
                    } else {
                        "not running\n"
                    }
                    .to_owned(),
                    String::new(),
                )),
                ("firewall-cmd", ["--get-default-zone"]) => {
                    Ok((0, format!("{}\n", self.zone), String::new()))
                }
                ("firewall-cmd", ["--list-services"]) if self.running => {
                    Ok((0, self.services.to_owned(), String::new()))
                }
                ("firewall-cmd", ["--list-ports"]) if self.running => {
                    Ok((0, String::new(), String::new()))
                }
                ("firewall-cmd", ["--check-config" | "--reload" | "--set-default-zone=public"])
                | ("systemctl", ["enable", "--no-reload", "--now", "firewalld"]) => {
                    Ok((0, String::new(), String::new()))
                }
                ("firewall-cmd", ["--permanent", _]) => Ok((0, String::new(), String::new())),
                _ => Err(format!("unexpected: {program} {args:?}")),
            }
        }
    }

    #[tokio::test]
    async fn firewall_provider_evaluates_enabled_and_open_ports() {
        let provider = FirewallCheckProvider;
        let ctx_ok = CheckContext {
            facts: BTreeMap::new(),
            fs_root: std::env::temp_dir(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeFirewallCmd {
                running: true,
                zone: "FedoraWorkstation",
                services: "dhcpv6-client mdns ssh",
            }),
        };

        assert_eq!(
            provider
                .evaluate(
                    &CheckId::parse("firewall.enabled").expect("id"),
                    &BTreeMap::new(),
                    &ctx_ok,
                )
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );
        let stopped = CheckContext {
            cmd: Arc::new(FakeFirewallCmd {
                running: false,
                zone: "",
                services: "",
            }),
            ..CheckContext::system(BTreeMap::new())
        };
        assert_eq!(
            provider
                .evaluate(
                    &CheckId::parse("firewall.open_ports").expect("id"),
                    &BTreeMap::new(),
                    &stopped,
                )
                .await
                .expect("skip inactive firewalld")
                .status,
            CheckStatus::NotApplicable
        );

        // ssh is not in default [dhcpv6-client, mdns] -> Fail
        assert_eq!(
            provider
                .evaluate(
                    &CheckId::parse("firewall.open_ports").expect("id"),
                    &BTreeMap::new(),
                    &ctx_ok,
                )
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );

        let outcome = provider
            .remediate(
                &CheckId::parse("firewall.open_ports").expect("id"),
                &BTreeMap::new(),
                &ctx_ok,
            )
            .await
            .expect("remediate");
        assert_eq!(outcome, EnforcementOutcome::Applied);
    }
}
