use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use crate::guardrails::{apply_with_connectivity_rollback, validate_and_atomic_write};
use std::collections::BTreeMap;
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamSpec,
    ParamType, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for DNS-over-TLS/DNSSEC (`dns.encrypted`) and corporate CA trust (`trust.unmanaged_cas`) (`#29`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DnsTrustCheckProvider;

impl CheckProvider for DnsTrustCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("dns.encrypted").expect("valid id"),
                title: "Encrypted DNS (DNS-over-TLS / DNSSEC)".to_owned(),
                description: "Verifies systemd-resolved enforces DNS-over-TLS and/or DNSSEC."
                    .to_owned(),
                area: "dns".to_owned(),
                severity: Severity::Low,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Deploy /etc/systemd/resolved.conf.d/50-mdm.conf with DNSOverTLS=yes and reload systemd-resolved.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "mode".to_owned(),
                    description: "Required systemd-resolved DNSOverTLS mode (yes or opportunistic).".to_owned(),
                    kind: ParamType::String,
                    default: ParamValue::String("yes".to_owned()),
                    min: None,
                    max: None,
                    allowed_values: vec!["yes".to_owned(), "opportunistic".to_owned()],
                }],
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "SC-8".to_owned(),
                    title: Some("Transmission Confidentiality and Integrity".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("trust.unmanaged_cas").expect("valid id"),
                title: "No unmanaged root CA certificates".to_owned(),
                description: "Reports any custom CA anchors in /etc/pki/ca-trust/source/anchors/ not installed by MDM.".to_owned(),
                area: "trust".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Remove unrecognized CA certificates from /etc/pki/ca-trust/source/anchors/ and run `sudo update-ca-trust extract`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "NIST SP 800-53".to_owned(),
                    id: "SC-12".to_owned(),
                    title: Some("Cryptographic Key Establishment and Management".to_owned()),
                    url: None,
                }],
            },
        ]
    }

    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        Box::pin(async move {
            let now = ctx.now();
            match check_id.as_str() {
                "dns.encrypted" => {
                    let want = match params.get("mode") {
                        Some(ParamValue::String(s)) => s.as_str(),
                        _ => "yes",
                    };
                    let dropin = ctx.resolve_path("/etc/systemd/resolved.conf.d/50-mdm.conf");
                    let content = std::fs::read_to_string(&dropin).unwrap_or_default();
                    let magicdns_dropin =
                        ctx.resolve_path("/etc/systemd/resolved.conf.d/60-mdm-magicdns.conf");
                    let magicdns_content =
                        std::fs::read_to_string(&magicdns_dropin).unwrap_or_default();
                    let magicdns_split_ok =
                        magicdns_content.is_empty() || magicdns_content.contains("Domains=~");
                    let ok = content.contains(&format!("DNSOverTLS={want}")) && magicdns_split_ok;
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
                            format!("systemd-resolved DNSOverTLS={want} configured")
                        } else {
                            format!("DNSOverTLS={want} not configured in resolved.conf.d")
                        },
                        details: None,
                        remediation_hint: (!ok).then(|| {
                            "Write /etc/systemd/resolved.conf.d/50-mdm.conf and restart systemd-resolved.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "trust.unmanaged_cas" => {
                    let anchors_dir = ctx.resolve_path("/etc/pki/ca-trust/source/anchors");
                    let Ok(entries) = std::fs::read_dir(&anchors_dir) else {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::Pass,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "No unmanaged CA anchors present".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    };
                    let mut unmanaged = Vec::new();
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if !name.starts_with("mdm-") {
                            unmanaged.push(name);
                        }
                    }
                    let ok = unmanaged.is_empty();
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
                            "All custom CA anchors are MDM-managed".to_owned()
                        } else {
                            format!("{} unmanaged CA anchor(s) found", unmanaged.len())
                        },
                        details: (!unmanaged.is_empty()).then(|| unmanaged.join(", ")),
                        remediation_hint: (!ok).then(|| {
                            "Remove unmanaged anchors and run `sudo update-ca-trust extract`."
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
        params: &'a BTreeMap<String, ParamValue>,
        _ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<PreviewAction, String>> {
        let want = match params.get("mode") {
            Some(ParamValue::String(s)) => s.clone(),
            _ => "yes".to_owned(),
        };
        Box::pin(async move {
            if check_id.as_str() == "dns.encrypted" {
                Ok(PreviewAction {
                    summary: format!("Configure systemd-resolved DNSOverTLS={want}"),
                    planned_changes: vec![
                        "Write /etc/systemd/resolved.conf.d/50-mdm.conf".to_owned(),
                        "systemctl restart systemd-resolved".to_owned(),
                    ],
                })
            } else {
                Ok(PreviewAction {
                    summary: "Manual remediation only".to_owned(),
                    planned_changes: Vec::new(),
                })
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
            if check_id.as_str() != "dns.encrypted" {
                return Ok(EnforcementOutcome::NotAttempted);
            }
            let want = match params.get("mode") {
                Some(ParamValue::String(s)) => s.as_str(),
                _ => "yes",
            };
            let target = ctx.resolve_path("/etc/systemd/resolved.conf.d/50-mdm.conf");
            let body = format!("[Resolve]\nDNSOverTLS={want}\nDNSSEC=allow-downgrade\n");
            apply_with_connectivity_rollback(
                &target,
                || {
                    validate_and_atomic_write(&target, body.as_bytes(), |_| Ok(()))?;
                    let (code, _, stderr) =
                        ctx.cmd.run("systemctl", &["restart", "systemd-resolved"])?;
                    if code != 0 {
                        return Err(format!("restart systemd-resolved failed: {stderr}"));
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

    struct FakeResolvedCmd;
    impl CheckCommandRunner for FakeResolvedCmd {
        fn run(&self, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
            match (program, args) {
                ("systemctl", ["restart", "systemd-resolved"]) => {
                    Ok((0, String::new(), String::new()))
                }
                _ => Err(format!("unexpected: {program}")),
            }
        }
    }

    #[tokio::test]
    async fn dns_and_trust_provider_evaluates_and_enforces() {
        let dir =
            std::env::temp_dir().join(format!("mdm-dnstrust-test-{}", zorva_core::DeviceId::new()));
        let anchors = dir.join("etc/pki/ca-trust/source/anchors");
        std::fs::create_dir_all(&anchors).expect("mkdir");
        std::fs::write(anchors.join("rogue-ca.pem"), b"cert").expect("write");

        let ctx = CheckContext {
            facts: BTreeMap::new(),
            fs_root: dir.clone(),
            now_fn: Arc::new(chrono::Utc::now),
            cmd: Arc::new(FakeResolvedCmd),
        };
        let provider = DnsTrustCheckProvider;
        let dns_id = CheckId::parse("dns.encrypted").expect("id");
        let trust_id = CheckId::parse("trust.unmanaged_cas").expect("id");

        assert_eq!(
            provider
                .evaluate(&trust_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );
        assert_eq!(
            provider
                .remediate(&dns_id, &BTreeMap::new(), &ctx)
                .await
                .expect("remediate"),
            EnforcementOutcome::Applied
        );
        assert_eq!(
            provider
                .evaluate(&dns_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );

        // Cooperates with MagicDNS split-DNS on wg-mdm0 (does not report as drift).
        std::fs::write(
            dir.join("etc/systemd/resolved.conf.d/60-mdm-magicdns.conf"),
            "[Resolve]\nDNS=127.0.0.54\nDomains=~mesh.internal\n",
        )
        .expect("write magicdns dropin");
        assert_eq!(
            provider
                .evaluate(&dns_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval with magicdns")
                .status,
            CheckStatus::Pass
        );

        // Internal MDM CA anchor installed via #29/#39 is recognized as managed by `trust.unmanaged_cas`.
        let _ = std::fs::remove_file(anchors.join("rogue-ca.pem"));
        std::fs::write(anchors.join("mdm-internal-ca.pem"), b"cert").expect("write managed ca");
        assert_eq!(
            provider
                .evaluate(&trust_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval managed ca")
                .status,
            CheckStatus::Pass
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
