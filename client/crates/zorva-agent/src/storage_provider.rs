use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, DiskEncryptionPosture,
    EnforcementOutcome, ParamValue, Reference, RemediationKind, Severity,
};

/// Built-in [`CheckProvider`] for LUKS2 and Stratis full-disk encryption checks (`#22`).
#[derive(Debug, Clone)]
pub struct DiskEncryptionCheckProvider {
    posture: Arc<RwLock<Option<DiskEncryptionPosture>>>,
}

impl DiskEncryptionCheckProvider {
    /// Creates a [`DiskEncryptionCheckProvider`] reading from a shared posture snapshot.
    #[must_use]
    pub const fn new(posture: Arc<RwLock<Option<DiskEncryptionPosture>>>) -> Self {
        Self { posture }
    }
}

impl CheckProvider for DiskEncryptionCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("disk.root_encrypted").expect("valid id"),
                title: "Root filesystem encryption".to_owned(),
                description: "Verifies the root filesystem (/) is backed by LUKS2 or an encrypted Stratis pool.".to_owned(),
                area: "disk".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Reinstall with full-disk encryption enabled in the Fedora installer (LUKS2 or encrypted Stratis).".to_owned(),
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
            CheckDefinition {
                id: CheckId::parse("disk.home_encrypted").expect("valid id"),
                title: "Home directory encryption".to_owned(),
                description: "Verifies /home is encrypted when mounted on a separate volume from /."
                    .to_owned(),
                area: "disk".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Back up /home and recreate the partition with LUKS2 or encrypted Stratis.".to_owned(),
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
            CheckDefinition {
                id: CheckId::parse("disk.recovery_key_escrowed").expect("valid id"),
                title: "Disk recovery key escrowed".to_owned(),
                description: "Checks whether a LUKS2/Stratis recovery key has been escrowed to mdm-api.".to_owned(),
                area: "disk".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Generate and escrow a recovery key using `systemd-cryptenroll` and upload it via `mdm-serviced`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: Vec::new(),
            },
            CheckDefinition {
                id: CheckId::parse("disk.tpm_unlock").expect("valid id"),
                title: "TPM 2.0 automatic disk unlock".to_owned(),
                description: "Reports whether the encrypted root volume is bound to TPM 2.0."
                    .to_owned(),
                area: "disk".to_owned(),
                severity: Severity::Low,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Bind TPM 2.0 with `sudo systemd-cryptenroll --tpm2-device=auto <device>`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: Vec::new(),
            },
        ]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Evaluates disk.root_encrypted, disk.home_encrypted, disk.recovery_key_escrowed, and disk.tpm_unlock"
    )]
    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        _params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        let posture = Arc::clone(&self.posture);
        Box::pin(async move {
            let now = ctx.now();
            let guard = posture
                .read()
                .map_err(|_| "disk posture lock poisoned".to_owned())?;
            let Some(ref p) = *guard else {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::NotApplicable,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "Disk encryption posture not collected yet".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
            };

            match check_id.as_str() {
                "disk.root_encrypted" => Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: if p.root_encrypted {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    },
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: if p.root_encrypted {
                        "Root volume is encrypted".to_owned()
                    } else {
                        "Root volume is NOT encrypted".to_owned()
                    },
                    details: (!p.notes.is_empty()).then(|| p.notes.join("; ")),
                    remediation_hint: (!p.root_encrypted).then(|| {
                        "Reinstall Fedora with disk encryption enabled (LUKS2 or Stratis)."
                            .to_owned()
                    }),
                    evaluated_at: now,
                    duration_ms: 0,
                }),
                "disk.home_encrypted" => {
                    let separate_home = p.volumes.iter().any(|v| v.mount_point == "/home");
                    if !separate_home {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::NotApplicable,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "/home shares the root filesystem".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: if p.home_encrypted {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if p.home_encrypted {
                            "/home volume is encrypted".to_owned()
                        } else {
                            "/home volume is NOT encrypted".to_owned()
                        },
                        details: None,
                        remediation_hint: (!p.home_encrypted).then(|| {
                            "Back up /home and encrypt the partition with LUKS2.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "disk.recovery_key_escrowed" => {
                    let escrowed = ctx
                        .facts
                        .get("disk.recovery_key_escrowed")
                        .is_some_and(|v| v == "true");
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status: if escrowed {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if escrowed {
                            "Recovery key is escrowed to mdm-api".to_owned()
                        } else {
                            "No escrowed recovery key recorded".to_owned()
                        },
                        details: None,
                        remediation_hint: (!escrowed).then(|| {
                            "Generate a recovery key and escrow it to mdm-api.".to_owned()
                        }),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "disk.tpm_unlock" => Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: if p.tpm2_auto_unlock {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    },
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: if p.tpm2_auto_unlock {
                        "TPM 2.0 auto-unlock is bound".to_owned()
                    } else {
                        "TPM 2.0 auto-unlock is not configured".to_owned()
                    },
                    details: None,
                    remediation_hint: (!p.tpm2_auto_unlock).then(|| {
                        "Run `sudo systemd-cryptenroll --tpm2-device=auto <device>`.".to_owned()
                    }),
                    evaluated_at: now,
                    duration_ms: 0,
                }),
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
            if check_id.as_str() == "disk.recovery_key_escrowed" {
                Ok(PreviewAction {
                    summary: "Generate and escrow LUKS2 recovery key".to_owned(),
                    planned_changes: vec![
                        "Enroll new recovery key slot and upload sealed key to mdm-api".to_owned(),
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use zorva_core::{EncryptionBackend, VolumeEncryptionStatus};

    #[tokio::test]
    async fn disk_encryption_provider_covers_pass_fail_and_not_applicable() {
        let posture = Arc::new(RwLock::new(Some(DiskEncryptionPosture {
            root_encrypted: true,
            home_encrypted: false,
            tpm2_auto_unlock: true,
            compliant: true,
            volumes: vec![VolumeEncryptionStatus {
                mount_point: "/".to_owned(),
                device_path: "/dev/nvme0n1p3".to_owned(),
                backend: EncryptionBackend::Luks2,
                encrypted: true,
                cipher: Some("aes-xts-plain64".to_owned()),
                keyslot_count: Some(2),
                tpm2_bound: true,
                clevis_bound: false,
                stratis_pool: None,
            }],
            notes: Vec::new(),
        })));
        let provider = DiskEncryptionCheckProvider::new(posture);
        let ctx = CheckContext::system(BTreeMap::from([(
            "disk.recovery_key_escrowed".to_owned(),
            "true".to_owned(),
        )]));

        let root_res = provider
            .evaluate(
                &CheckId::parse("disk.root_encrypted").expect("id"),
                &BTreeMap::new(),
                &ctx,
            )
            .await
            .expect("eval");
        assert_eq!(root_res.status, CheckStatus::Pass);

        // No separate /home mount -> NotApplicable
        let home_res = provider
            .evaluate(
                &CheckId::parse("disk.home_encrypted").expect("id"),
                &BTreeMap::new(),
                &ctx,
            )
            .await
            .expect("eval");
        assert_eq!(home_res.status, CheckStatus::NotApplicable);

        let escrow_res = provider
            .evaluate(
                &CheckId::parse("disk.recovery_key_escrowed").expect("id"),
                &BTreeMap::new(),
                &ctx,
            )
            .await
            .expect("eval");
        assert_eq!(escrow_res.status, CheckStatus::Pass);

        let tpm_res = provider
            .evaluate(
                &CheckId::parse("disk.tpm_unlock").expect("id"),
                &BTreeMap::new(),
                &ctx,
            )
            .await
            .expect("eval");
        assert_eq!(tpm_res.status, CheckStatus::Pass);
    }
}
