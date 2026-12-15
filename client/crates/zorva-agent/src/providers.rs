use crate::checks::{CheckContext, CheckFuture, CheckProvider, PreviewAction};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome,
    FirmwareInventory, FlatpakInventory, PackageInventory, ParamSpec, ParamType, ParamValue,
    Reference, RemediationKind, RepoAuditReport, Severity,
};

/// Shared snapshot of latest collected inventories read by built-in check providers.
#[derive(Debug, Default)]
pub struct ProviderInventoryCache {
    /// Latest package inventory.
    pub packages: Option<PackageInventory>,
    /// Latest repo audit report.
    pub repo_audit: Option<RepoAuditReport>,
    /// Whether a reboot is required.
    pub reboot_required: bool,
    /// Latest Flatpak inventory.
    pub flatpak: Option<FlatpakInventory>,
    /// Latest firmware inventory.
    pub firmware: Option<FirmwareInventory>,
}

/// Built-in [`CheckProvider`] for RPM packages, security patches, and repository signatures.
#[derive(Debug, Clone)]
pub struct PackagesCheckProvider {
    cache: Arc<RwLock<ProviderInventoryCache>>,
}

impl PackagesCheckProvider {
    /// Creates a [`PackagesCheckProvider`] reading from `cache`.
    #[must_use]
    pub const fn new(cache: Arc<RwLock<ProviderInventoryCache>>) -> Self {
        Self { cache }
    }
}

impl CheckProvider for PackagesCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("updates.security_pending").expect("valid id"),
                title: "Pending OS security updates".to_owned(),
                description: "Ensures unapplied RPM security advisories do not exceed max_age_days."
                    .to_owned(),
                area: "updates".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Run `sudo dnf5 upgrade --security -y`.".to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "max_age_days".to_owned(),
                    description: "Maximum allowed age in days for unapplied security advisories."
                        .to_owned(),
                    kind: ParamType::Int,
                    default: ParamValue::Int(7),
                    min: Some(0),
                    max: Some(365),
                    allowed_values: Vec::new(),
                }],
                references: vec![Reference {
                    framework: "CIS Fedora Linux".to_owned(),
                    id: "1.2.1".to_owned(),
                    title: Some("Ensure updates and security patches are installed".to_owned()),
                    url: None,
                }],
            },
            CheckDefinition {
                id: CheckId::parse("updates.reboot_pending").expect("valid id"),
                title: "Pending system reboot".to_owned(),
                description: "Reports when a kernel or core library update requires a reboot."
                    .to_owned(),
                area: "updates".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Reboot the system during a maintenance window.".to_owned(),
                requires_confirmation: false,
                reboot_required: true,
                params: Vec::new(),
                references: Vec::new(),
            },
            CheckDefinition {
                id: CheckId::parse("packages.repo_signatures").expect("valid id"),
                title: "RPM repository GPG signature enforcement".to_owned(),
                description: "Verifies all enabled RPM repositories enforce gpgcheck=1 and no unsigned packages are installed.".to_owned(),
                area: "packages".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Automatic,
                remediation_hint: "Enable gpgcheck=1 on all enabled /etc/yum.repos.d/*.repo files."
                    .to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: vec![Reference {
                    framework: "CIS Fedora Linux".to_owned(),
                    id: "1.2.2".to_owned(),
                    title: Some("Ensure gpgcheck is globally activated".to_owned()),
                    url: None,
                }],
            },
        ]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Evaluates updates.security_pending, updates.reboot_pending, and packages.repo_signatures"
    )]
    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        let cache = Arc::clone(&self.cache);
        Box::pin(async move {
            let now = ctx.now();
            let guard = cache
                .read()
                .map_err(|_| "inventory cache poisoned".to_owned())?;

            match check_id.as_str() {
                "updates.security_pending" => {
                    let Some(ref inv) = guard.packages else {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::Error,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "Package inventory not collected yet".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    };
                    if inv.summary.security_advisories_status
                        != zorva_core::PackageDataStatus::Available
                    {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::Error,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "Security advisory data is unavailable".to_owned(),
                            details: None,
                            remediation_hint: Some(
                                "Check the DNF repositories and retry the inventory refresh."
                                    .to_owned(),
                            ),
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    let max_age_days = match params.get("max_age_days") {
                        Some(ParamValue::Int(v)) => *v,
                        _ => 7,
                    };
                    let overdue: Vec<&str> = inv
                        .security_advisories
                        .iter()
                        .filter(|adv| {
                            adv.issued_at
                                .is_none_or(|issued| (now - issued).num_days() >= max_age_days)
                        })
                        .map(|adv| adv.id.as_str())
                        .collect();
                    let status = if overdue.is_empty() {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    };
                    let summary = if overdue.is_empty() {
                        "No overdue security advisories".to_owned()
                    } else {
                        format!("{} overdue security advisories", overdue.len())
                    };
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status,
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary,
                        details: (!overdue.is_empty()).then(|| overdue.join(", ")),
                        remediation_hint: (!overdue.is_empty())
                            .then(|| "Run `sudo dnf5 upgrade --security -y`.".to_owned()),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "updates.reboot_pending" => {
                    if guard.packages.is_none() {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::NotApplicable,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "Package inventory not collected yet".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    let status = if guard.reboot_required {
                        CheckStatus::Fail
                    } else {
                        CheckStatus::Pass
                    };
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status,
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if guard.reboot_required {
                            "System reboot required to activate updated packages".to_owned()
                        } else {
                            "No reboot required".to_owned()
                        },
                        details: None,
                        remediation_hint: guard
                            .reboot_required
                            .then(|| "Reboot device during maintenance window.".to_owned()),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "packages.repo_signatures" => {
                    let Some(ref audit) = guard.repo_audit else {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::NotApplicable,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "Repository audit not collected yet".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    };
                    let status = if audit.compliant {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    };
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status,
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if audit.compliant {
                            "All enabled repositories enforce GPG signatures".to_owned()
                        } else {
                            format!(
                                "{} unsigned/unapproved repos or packages detected",
                                audit.violations.len()
                            )
                        },
                        details: (!audit.violations.is_empty()).then(|| audit.violations.join("; ")),
                        remediation_hint: (!audit.compliant).then(|| {
                            "Set gpgcheck=1 on all enabled repositories and remove unsigned packages."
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
                "updates.security_pending" => Ok(PreviewAction {
                    summary: "Apply pending RPM security updates with dnf5".to_owned(),
                    planned_changes: vec!["dnf5 upgrade --security -y".to_owned()],
                }),
                "packages.repo_signatures" => Ok(PreviewAction {
                    summary: "Enable gpgcheck=1 on enabled /etc/yum.repos.d/*.repo files"
                        .to_owned(),
                    planned_changes: vec!["Update gpgcheck=0 -> gpgcheck=1".to_owned()],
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
        _params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<EnforcementOutcome, String>> {
        Box::pin(async move {
            match check_id.as_str() {
                "updates.security_pending" => {
                    let (code, _, stderr) =
                        ctx.cmd.run("dnf5", &["upgrade", "--security", "-y"])?;
                    if code == 0 {
                        Ok(EnforcementOutcome::Applied)
                    } else {
                        Err(format!("dnf5 security upgrade failed ({code}): {stderr}"))
                    }
                }
                "packages.repo_signatures" => {
                    let repos_dir = ctx.resolve_path("/etc/yum.repos.d");
                    let Ok(entries) = std::fs::read_dir(&repos_dir) else {
                        return Ok(EnforcementOutcome::NotAttempted);
                    };
                    let mut changed = false;
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.extension().and_then(|s| s.to_str()) != Some("repo") {
                            continue;
                        }
                        if let Ok(content) = std::fs::read_to_string(&path)
                            && content.contains("gpgcheck=0")
                        {
                            let updated = content.replace("gpgcheck=0", "gpgcheck=1");
                            std::fs::write(&path, updated).map_err(|e| e.to_string())?;
                            changed = true;
                        }
                    }
                    Ok(if changed {
                        EnforcementOutcome::Applied
                    } else {
                        EnforcementOutcome::NotAttempted
                    })
                }
                _ => Ok(EnforcementOutcome::NotAttempted),
            }
        })
    }
}

/// Built-in [`CheckProvider`] for Flatpak remote allowlists.
#[derive(Debug, Clone)]
pub struct FlatpakCheckProvider {
    cache: Arc<RwLock<ProviderInventoryCache>>,
}

impl FlatpakCheckProvider {
    /// Creates a [`FlatpakCheckProvider`] reading from `cache`.
    #[must_use]
    pub const fn new(cache: Arc<RwLock<ProviderInventoryCache>>) -> Self {
        Self { cache }
    }
}

impl CheckProvider for FlatpakCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![CheckDefinition {
            id: CheckId::parse("flatpak.remotes_allowed").expect("valid id"),
            title: "Approved Flatpak remotes".to_owned(),
            description: "Ensures only allowlisted Flatpak remotes are enabled.".to_owned(),
            area: "flatpak".to_owned(),
            severity: Severity::Medium,
            default_mode: CheckMode::Report,
            remediation_kind: RemediationKind::Automatic,
            remediation_hint: "Remove unapproved Flatpak remotes via `flatpak remote-delete`."
                .to_owned(),
            requires_confirmation: false,
            reboot_required: false,
            params: vec![ParamSpec {
                name: "allowed_remotes".to_owned(),
                description: "Allowlisted Flatpak remote names.".to_owned(),
                kind: ParamType::List,
                default: ParamValue::List(vec!["fedora".to_owned(), "flathub".to_owned()]),
                min: None,
                max: None,
                allowed_values: Vec::new(),
            }],
            references: Vec::new(),
        }]
    }

    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        let cache = Arc::clone(&self.cache);
        Box::pin(async move {
            let now = ctx.now();
            if check_id.as_str() != "flatpak.remotes_allowed" {
                return Err(format!("unknown check id: {check_id}"));
            }
            let guard = cache
                .read()
                .map_err(|_| "inventory cache poisoned".to_owned())?;
            let Some(ref inv) = guard.flatpak else {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::NotApplicable,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "Flatpak inventory not available".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
            };
            let allowed: Vec<String> = match params.get("allowed_remotes") {
                Some(ParamValue::List(items)) => items.clone(),
                _ => vec!["fedora".to_owned(), "flathub".to_owned()],
            };
            let unapproved: Vec<&str> = inv
                .remotes
                .iter()
                .filter(|r| !r.disabled && !allowed.iter().any(|a| a == &r.name))
                .map(|r| r.name.as_str())
                .collect();
            let status = if !unapproved.is_empty() {
                CheckStatus::Fail
            } else if inv.remotes_collected == Some(true) {
                CheckStatus::Pass
            } else {
                CheckStatus::Unknown
            };
            Ok(CheckResult {
                check_id: check_id.clone(),
                status,
                mode: CheckMode::Report,
                enforcement: EnforcementOutcome::NotAttempted,
                summary: if unapproved.is_empty() && inv.remotes_collected != Some(true) {
                    "Flatpak remote inventory is unavailable or incomplete".to_owned()
                } else if unapproved.is_empty() {
                    "All enabled Flatpak remotes are allowlisted".to_owned()
                } else {
                    format!("Unapproved Flatpak remotes: {}", unapproved.join(", "))
                },
                details: (!unapproved.is_empty()).then(|| unapproved.join(", ")),
                remediation_hint: (!unapproved.is_empty())
                    .then(|| "Remove unapproved Flatpak remotes.".to_owned()),
                evaluated_at: now,
                duration_ms: 0,
            })
        })
    }

    fn remediate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<EnforcementOutcome, String>> {
        let cache = Arc::clone(&self.cache);
        Box::pin(async move {
            if check_id.as_str() != "flatpak.remotes_allowed" {
                return Ok(EnforcementOutcome::NotAttempted);
            }
            let unapproved: Vec<String> = {
                let guard = cache
                    .read()
                    .map_err(|_| "inventory cache poisoned".to_owned())?;
                let Some(ref inv) = guard.flatpak else {
                    return Ok(EnforcementOutcome::NotAttempted);
                };
                let allowed: Vec<String> = match params.get("allowed_remotes") {
                    Some(ParamValue::List(items)) => items.clone(),
                    _ => vec!["fedora".to_owned(), "flathub".to_owned()],
                };
                inv.remotes
                    .iter()
                    .filter(|r| !r.disabled && !allowed.iter().any(|a| a == &r.name))
                    .map(|r| r.name.clone())
                    .collect()
            };
            for remote in unapproved {
                let (code, _, stderr) = ctx
                    .cmd
                    .run("flatpak", &["remote-delete", "--force", &remote])?;
                if code != 0 {
                    return Err(format!("flatpak remote-delete {remote} failed: {stderr}"));
                }
            }
            Ok(EnforcementOutcome::Applied)
        })
    }
}

/// Built-in [`CheckProvider`] for LVFS firmware updates and Host Security ID (HSI) levels.
#[derive(Debug, Clone)]
pub struct FirmwareCheckProvider {
    cache: Arc<RwLock<ProviderInventoryCache>>,
}

impl FirmwareCheckProvider {
    /// Creates a [`FirmwareCheckProvider`] reading from `cache`.
    #[must_use]
    pub const fn new(cache: Arc<RwLock<ProviderInventoryCache>>) -> Self {
        Self { cache }
    }
}

impl CheckProvider for FirmwareCheckProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        vec![
            CheckDefinition {
                id: CheckId::parse("firmware.updates_pending").expect("valid id"),
                title: "Pending LVFS firmware updates".to_owned(),
                description: "Reports firmware devices with unapplied LVFS updates.".to_owned(),
                area: "firmware".to_owned(),
                severity: Severity::Medium,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Run `fwupdmgr update` and reboot on AC power.".to_owned(),
                requires_confirmation: false,
                reboot_required: true,
                params: Vec::new(),
                references: Vec::new(),
            },
            CheckDefinition {
                id: CheckId::parse("firmware.hsi_level").expect("valid id"),
                title: "Minimum Host Security ID (HSI) level".to_owned(),
                description: "Verifies hardware firmware meets the configured minimum HSI level."
                    .to_owned(),
                area: "firmware".to_owned(),
                severity: Severity::High,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: "Review `fwupdmgr security` and enable BIOS/UEFI protections."
                    .to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: vec![ParamSpec {
                    name: "min_hsi_level".to_owned(),
                    description: "Minimum required HSI level (0-4).".to_owned(),
                    kind: ParamType::Int,
                    default: ParamValue::Int(1),
                    min: Some(0),
                    max: Some(4),
                    allowed_values: Vec::new(),
                }],
                references: Vec::new(),
            },
        ]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates firmware updates and HSI with explicit unavailable states"
    )]
    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        let cache = Arc::clone(&self.cache);
        Box::pin(async move {
            let now = ctx.now();
            let guard = cache
                .read()
                .map_err(|_| "inventory cache poisoned".to_owned())?;
            let Some(ref inv) = guard.firmware else {
                return Ok(CheckResult {
                    check_id: check_id.clone(),
                    status: CheckStatus::Unknown,
                    mode: CheckMode::Report,
                    enforcement: EnforcementOutcome::NotAttempted,
                    summary: "Firmware inventory not available".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: now,
                    duration_ms: 0,
                });
            };

            match check_id.as_str() {
                "firmware.updates_pending" => {
                    if inv.summary.pending_updates == 0
                        && inv.summary.devices_collected != Some(true)
                    {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::Unknown,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "Firmware device enumeration unavailable or unverified"
                                .to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    if inv.summary.device_count == 0 {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::NotApplicable,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "No fwupd-managed devices found".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    if inv.summary.pending_updates == 0
                        && inv.summary.updates_collected != Some(true)
                    {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::Unknown,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "Firmware update availability is unknown".to_owned(),
                            details: None,
                            remediation_hint: Some("Review `fwupdmgr get-updates`.".to_owned()),
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    }
                    let status = if inv.summary.pending_updates > 0 {
                        CheckStatus::Fail
                    } else {
                        CheckStatus::Pass
                    };
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status,
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: if inv.summary.pending_updates > 0 {
                            format!(
                                "{} firmware updates pending ({} security)",
                                inv.summary.pending_updates, inv.summary.pending_security_updates
                            )
                        } else {
                            "All firmware up to date".to_owned()
                        },
                        details: None,
                        remediation_hint: (inv.summary.pending_updates > 0)
                            .then(|| "Run `fwupdmgr update` on AC power.".to_owned()),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                "firmware.hsi_level" => {
                    let Some(ref raw_level) = inv.summary.hsi_level else {
                        return Ok(CheckResult {
                            check_id: check_id.clone(),
                            status: CheckStatus::Unknown,
                            mode: CheckMode::Report,
                            enforcement: EnforcementOutcome::NotAttempted,
                            summary: "HSI level unavailable or unverified".to_owned(),
                            details: None,
                            remediation_hint: None,
                            evaluated_at: now,
                            duration_ms: 0,
                        });
                    };
                    let parsed_level = parse_hsi_number(raw_level)
                        .ok_or_else(|| format!("unable to parse HSI level from '{raw_level}'"))?;
                    let min_level = match params.get("min_hsi_level") {
                        Some(ParamValue::Int(v)) => *v,
                        _ => 1,
                    };
                    let status = if i64::from(parsed_level) >= min_level {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    };
                    Ok(CheckResult {
                        check_id: check_id.clone(),
                        status,
                        mode: CheckMode::Report,
                        enforcement: EnforcementOutcome::NotAttempted,
                        summary: format!("Host Security ID: {raw_level} (min HSI:{min_level})"),
                        details: None,
                        remediation_hint: (status == CheckStatus::Fail)
                            .then(|| "Review `fwupdmgr security` output.".to_owned()),
                        evaluated_at: now,
                        duration_ms: 0,
                    })
                }
                other => Err(format!("unknown check id: {other}")),
            }
        })
    }
}

fn parse_hsi_number(raw: &str) -> Option<u8> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("HSI:")
        .unwrap_or(trimmed)
        .split(|c: char| !c.is_ascii_digit())
        .next()?;
    digits.parse::<u8>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use zorva_core::{
        AdvisorySeverity, FirmwareDevice, FlatpakInstallation, FlatpakRemote, SecurityAdvisory,
    };

    #[tokio::test]
    async fn packages_provider_covers_pass_fail_and_unavailable_data() {
        let cache = Arc::new(RwLock::new(ProviderInventoryCache::default()));
        let provider = PackagesCheckProvider::new(Arc::clone(&cache));
        let ctx = CheckContext::system(BTreeMap::new());
        let id = CheckId::parse("updates.security_pending").expect("id");

        let na = provider
            .evaluate(&id, &BTreeMap::new(), &ctx)
            .await
            .expect("eval");
        assert_eq!(na.status, CheckStatus::Error);

        {
            let mut inventory =
                PackageInventory::from_parts(Utc::now(), Vec::new(), Vec::new(), Vec::new());
            inventory.summary.security_advisories_status =
                zorva_core::PackageDataStatus::Unavailable;
            cache.write().expect("lock").packages = Some(inventory);
        }
        let unavailable = provider
            .evaluate(&id, &BTreeMap::new(), &ctx)
            .await
            .expect("eval");
        assert_eq!(unavailable.status, CheckStatus::Error);
        assert!(unavailable.summary.contains("unavailable"));

        {
            let mut guard = cache.write().expect("lock");
            guard.packages = Some(PackageInventory::from_parts(
                Utc::now(),
                Vec::new(),
                Vec::new(),
                vec![SecurityAdvisory {
                    id: "FEDORA-2026-1".to_owned(),
                    title: "Kernel fix".to_owned(),
                    severity: AdvisorySeverity::Critical,
                    cves: Vec::new(),
                    packages: Vec::new(),
                    issued_at: Some(Utc::now() - ChronoDuration::days(10)),
                }],
            ));
        }
        let fail = provider
            .evaluate(&id, &BTreeMap::new(), &ctx)
            .await
            .expect("eval");
        assert_eq!(fail.status, CheckStatus::Fail);

        {
            let mut guard = cache.write().expect("lock");
            guard.packages = Some(PackageInventory::from_parts(
                Utc::now(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ));
        }
        let pass = provider
            .evaluate(&id, &BTreeMap::new(), &ctx)
            .await
            .expect("eval");
        assert_eq!(pass.status, CheckStatus::Pass);
    }

    #[tokio::test]
    async fn firmware_updates_require_a_complete_query_before_passing() {
        let cache = Arc::new(RwLock::new(ProviderInventoryCache::default()));
        let provider = FirmwareCheckProvider::new(Arc::clone(&cache));
        let ctx = CheckContext::system(BTreeMap::new());
        let id = CheckId::parse("firmware.updates_pending").unwrap();
        let mut inventory = FirmwareInventory::from_parts(
            Utc::now(),
            None,
            vec![FirmwareDevice {
                device_id: "id".into(),
                name: "BIOS".into(),
                vendor: "v".into(),
                current_version: "1".into(),
                available_version: None,
                security_update: false,
                embargoed: false,
            }],
        );
        inventory.summary.devices_collected = Some(true);
        inventory.summary.updates_collected = Some(false);
        cache.write().unwrap().firmware = Some(inventory.clone());
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx)
                .await
                .unwrap()
                .status,
            CheckStatus::Unknown
        );
        inventory.summary.updates_collected = Some(true);
        cache.write().unwrap().firmware = Some(inventory.clone());
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx)
                .await
                .unwrap()
                .status,
            CheckStatus::Pass
        );
        inventory.summary.updates_collected = Some(false);
        inventory.devices[0].available_version = Some("2".into());
        inventory.summary.pending_updates = 1;
        cache.write().unwrap().firmware = Some(inventory);
        assert_eq!(
            provider
                .evaluate(&id, &BTreeMap::new(), &ctx)
                .await
                .unwrap()
                .status,
            CheckStatus::Fail
        );
    }

    #[tokio::test]
    async fn flatpak_remotes_require_complete_inventory_for_pass() {
        let cache = Arc::new(RwLock::new(ProviderInventoryCache::default()));
        let fp = FlatpakCheckProvider::new(Arc::clone(&cache));
        let ctx = CheckContext::system(BTreeMap::new());
        let flatpak_check_id = CheckId::parse("flatpak.remotes_allowed").expect("id");
        cache.write().expect("lock").flatpak = Some(FlatpakInventory::from_parts(
            Utc::now(),
            vec![],
            vec![FlatpakRemote {
                name: "untrusted-remote".to_owned(),
                url: "https://example.com".to_owned(),
                installation: FlatpakInstallation::System,
                filtered: false,
                disabled: false,
            }],
            vec![],
        ));
        {
            let mut guard = cache.write().expect("lock");
            let inventory = guard.flatpak.as_mut().expect("flatpak inventory");
            inventory.remotes_collected = Some(false);
        }
        assert_eq!(
            fp.evaluate(&flatpak_check_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );
        {
            let mut guard = cache.write().expect("lock");
            guard
                .flatpak
                .as_mut()
                .expect("flatpak inventory")
                .remotes
                .clear();
        }
        assert_eq!(
            fp.evaluate(&flatpak_check_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Unknown
        );
        {
            let mut guard = cache.write().expect("lock");
            guard
                .flatpak
                .as_mut()
                .expect("flatpak inventory")
                .remotes_collected = Some(true);
        }
        assert_eq!(
            fp.evaluate(&flatpak_check_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );
    }

    #[tokio::test]
    async fn flatpak_and_firmware_providers_cover_pass_fail_and_not_applicable() {
        let cache = Arc::new(RwLock::new(ProviderInventoryCache::default()));
        let fp = FlatpakCheckProvider::new(Arc::clone(&cache));
        let fw = FirmwareCheckProvider::new(Arc::clone(&cache));
        let ctx = CheckContext::system(BTreeMap::new());
        let flatpak_check_id = CheckId::parse("flatpak.remotes_allowed").expect("id");
        let firmware_check_id = CheckId::parse("firmware.hsi_level").expect("id");

        assert_eq!(
            fp.evaluate(&flatpak_check_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::NotApplicable
        );
        assert_eq!(
            fw.evaluate(&firmware_check_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Unknown
        );

        {
            let mut guard = cache.write().expect("lock");
            guard.flatpak = Some(FlatpakInventory::from_parts(
                Utc::now(),
                Vec::new(),
                vec![FlatpakRemote {
                    name: "untrusted-remote".to_owned(),
                    url: "https://evil.example.com".to_owned(),
                    installation: FlatpakInstallation::System,
                    filtered: false,
                    disabled: false,
                }],
                Vec::new(),
            ));
            guard.firmware = Some(FirmwareInventory::from_parts(
                Utc::now(),
                Some("HSI:1".to_owned()),
                vec![FirmwareDevice {
                    device_id: "dev-1".to_owned(),
                    name: "BIOS".to_owned(),
                    vendor: "Lenovo".to_owned(),
                    current_version: "1.0".to_owned(),
                    available_version: None,
                    security_update: false,
                    embargoed: false,
                }],
            ));
        }

        assert_eq!(
            fp.evaluate(&flatpak_check_id, &BTreeMap::new(), &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );
        let mut hsi_params = BTreeMap::new();
        hsi_params.insert("min_hsi_level".to_owned(), ParamValue::Int(2));
        assert_eq!(
            fw.evaluate(&firmware_check_id, &hsi_params, &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Fail
        );

        hsi_params.insert("min_hsi_level".to_owned(), ParamValue::Int(1));
        assert_eq!(
            fw.evaluate(&firmware_check_id, &hsi_params, &ctx)
                .await
                .expect("eval")
                .status,
            CheckStatus::Pass
        );
    }
}
