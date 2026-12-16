//! Per-device compatibility of check assignments (`#60`).
//!
//! The server uses these rules before it signs a policy for a device. The agent uses the same
//! rules again before it applies a signed policy, so both sides must agree. The module is in the
//! shared, permissively licensed crate and has no server dependency.
//!
//! The rules keep Linux behaviour unchanged. A Linux device receives every check that it
//! received before, except the Windows baseline checks, which only Windows devices can run.
//! A Windows device receives only the baseline checks that it qualifies for, and only in report
//! mode. Linux-only controls, such as RPM, Flatpak and disk encryption, never reach a Windows
//! device.

use crate::agent_capabilities::{
    AgentDetails, CAPABILITY_CHECKS_EVALUATE, EffectiveCapabilities, RequiredCapability,
};
use crate::checks::check_policy_fingerprint;
use crate::windows_baseline::{self, WindowsEdition, WindowsHost};
use crate::{CheckId, CheckMode, Platform, ResolvedCheck};
use serde::{Deserialize, Serialize};

/// Prefix of every Windows baseline check identifier.
pub const WINDOWS_CHECK_PREFIX: &str = "windows.";

/// Prefixes of controls that exist only on Linux. A Windows device never receives them.
const LINUX_ONLY_PREFIXES: [&str; 3] = ["packages.", "flatpak.", "disk."];

/// Why a check is not assigned to a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    /// The check is for another platform.
    PlatformMismatch,
    /// The check is a Linux control, such as RPM, Flatpak or disk encryption.
    LinuxOnlyControl,
    /// The check is not in the Windows baseline that this build knows.
    UnknownCheck,
    /// The device does not declare the report capability that evaluates checks.
    CapabilityMissing,
    /// The device did not report its Windows edition and build.
    UnknownBuildIdentity,
    /// The Windows edition is not qualified, for example Server, S mode or Education.
    UnqualifiedEdition,
    /// The Windows build is not qualified.
    UnqualifiedBuild,
    /// The check asks for enforcement, which Windows baseline checks do not support.
    EnforcementUnsupported,
}

impl ExclusionReason {
    /// Returns a fixed English explanation that the console and the local status view show.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::PlatformMismatch => "The check is for another operating system.",
            Self::LinuxOnlyControl => "The control exists only on Linux.",
            Self::UnknownCheck => "This Zorva version does not know the check.",
            Self::CapabilityMissing => "The device does not report that it can evaluate checks.",
            Self::UnknownBuildIdentity => {
                "The device did not report its Windows edition and build."
            }
            Self::UnqualifiedEdition => "This Windows edition is not qualified for the check.",
            Self::UnqualifiedBuild => "This Windows build is not qualified for the check.",
            Self::EnforcementUnsupported => {
                "Windows baseline checks report only. Enforcement is not available."
            }
        }
    }
}

/// One check that is not assigned to a device, with the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exclusion {
    /// Check that is not assigned.
    pub check_id: CheckId,
    /// Why the check is not assigned.
    pub reason: ExclusionReason,
}

/// Facts about a device that decide whether a check applies to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFacts {
    platform: Platform,
    windows_host: Option<WindowsHost>,
    may_evaluate: bool,
}

impl DeviceFacts {
    /// Builds the facts from the platform and the agent details, when the device sent them.
    ///
    /// Without details, a Windows device has no build identity, so it receives no baseline
    /// checks. The report capability uses the same legacy rules as the agent capability gate.
    #[must_use]
    pub fn new(platform: Platform, details: Option<&AgentDetails>) -> Self {
        let capabilities = EffectiveCapabilities::for_device(platform, details);
        let may_evaluate =
            capabilities.allows(RequiredCapability::Report(CAPABILITY_CHECKS_EVALUATE));
        let windows_host = if platform == Platform::Windows {
            details.and_then(windows_host_from_details)
        } else {
            None
        };
        Self {
            platform,
            windows_host,
            may_evaluate,
        }
    }

    /// Returns the platform of the device.
    #[must_use]
    pub const fn platform(&self) -> Platform {
        self.platform
    }
}

fn windows_host_from_details(details: &AgentDetails) -> Option<WindowsHost> {
    let edition = details.edition.as_deref()?;
    let build = details.build?;
    Some(WindowsHost {
        edition: WindowsEdition::from_edition_id(edition),
        build,
    })
}

/// Returns `true` when the check ID names a Windows baseline check.
#[must_use]
pub fn is_windows_check(check_id: &CheckId) -> bool {
    check_id.as_str().starts_with(WINDOWS_CHECK_PREFIX)
}

/// Decides whether one check applies to a device.
///
/// # Errors
///
/// Returns the [`ExclusionReason`] for the first rule that the device fails.
pub fn evaluate(facts: &DeviceFacts, check: &ResolvedCheck) -> Result<(), ExclusionReason> {
    let id = check.check_id.as_str();
    if facts.platform != Platform::Windows {
        return if is_windows_check(&check.check_id) {
            Err(ExclusionReason::PlatformMismatch)
        } else {
            Ok(())
        };
    }
    if !is_windows_check(&check.check_id) {
        return Err(
            if LINUX_ONLY_PREFIXES
                .iter()
                .any(|prefix| id.starts_with(prefix))
            {
                ExclusionReason::LinuxOnlyControl
            } else {
                ExclusionReason::PlatformMismatch
            },
        );
    }
    let Some(definition) = windows_baseline::BASELINE_CHECKS
        .iter()
        .find(|definition| definition.id == id)
    else {
        return Err(ExclusionReason::UnknownCheck);
    };
    if !facts.may_evaluate {
        return Err(ExclusionReason::CapabilityMissing);
    }
    if check.mode == CheckMode::Enforce {
        return Err(ExclusionReason::EnforcementUnsupported);
    }
    let Some(host) = facts.windows_host else {
        return Err(ExclusionReason::UnknownBuildIdentity);
    };
    if !definition.applicability.editions.contains(&host.edition) {
        return Err(ExclusionReason::UnqualifiedEdition);
    }
    let build_qualified = definition
        .applicability
        .builds
        .iter()
        .any(|range| (range.min..=range.max).contains(&host.build));
    if !build_qualified {
        return Err(ExclusionReason::UnqualifiedBuild);
    }
    Ok(())
}

/// The checks that apply to one device, with the checks that do not and the reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilityReview {
    /// Checks that apply to the device, in the order of the input.
    pub compatible: Vec<ResolvedCheck>,
    /// Checks that do not apply to the device, in the order of the input.
    pub excluded: Vec<Exclusion>,
}

impl CompatibilityReview {
    /// Returns the policy fingerprint of the compatible checks.
    ///
    /// # Errors
    ///
    /// Returns an error if the checks cannot be serialized.
    pub fn fingerprint(&self) -> Result<String, serde_json::Error> {
        check_policy_fingerprint(&self.compatible)
    }
}

/// Splits checks into the ones that apply to the device and the ones that do not.
#[must_use]
pub fn review_checks(facts: &DeviceFacts, checks: &[ResolvedCheck]) -> CompatibilityReview {
    let mut compatible = Vec::new();
    let mut excluded = Vec::new();
    for check in checks {
        match evaluate(facts, check) {
            Ok(()) => compatible.push(check.clone()),
            Err(reason) => excluded.push(Exclusion {
                check_id: check.check_id.clone(),
                reason,
            }),
        }
    }
    CompatibilityReview {
        compatible,
        excluded,
    }
}

/// Builds the policy checks for a Windows device from a signed policy and local checks.
///
/// A check ID named by the signed policy is a managed control. The signed entry replaces any
/// local entry with the same ID. Local checks for other IDs stay in force, so an unassigned
/// local control keeps working. Managed controls that do not apply to the device are excluded
/// and never fall back to a local entry.
#[must_use]
pub fn merge_windows_policy(
    facts: &DeviceFacts,
    signed: &[ResolvedCheck],
    local: &[ResolvedCheck],
) -> CompatibilityReview {
    let managed: std::collections::BTreeSet<&CheckId> =
        signed.iter().map(|check| &check.check_id).collect();
    let mut result = review_checks(facts, signed);
    result.compatible.extend(
        local
            .iter()
            .filter(|check| !managed.contains(&check.check_id))
            .cloned(),
    );
    result
}

/// What one check pack would give one device, shown before the assignment is saved (`#60`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssignmentPreview {
    /// Device that the preview is for.
    pub device_id: crate::DeviceId,
    /// Platform that the server used for the decision.
    pub platform: Platform,
    /// Pack that would be assigned.
    pub pack_id: String,
    /// Version of the pack that would be assigned.
    pub pack_version: String,
    /// Checks that the device would receive, in pack order.
    pub compatible_checks: Vec<ResolvedCheck>,
    /// Checks that the device would not receive, with the reasons.
    pub excluded_checks: Vec<Exclusion>,
    /// Policy fingerprint of the compatible checks.
    pub policy_fingerprint: String,
}

/// Effect of one group pack on one member device (`#60`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberPreview {
    /// Member device.
    pub device_id: crate::DeviceId,
    /// Platform of the member device.
    pub platform: Platform,
    /// Number of checks that the member would receive.
    pub compatible_check_count: usize,
    /// Checks that the member would not receive, with the reasons.
    pub excluded_checks: Vec<Exclusion>,
}

/// Effect of a group's pack on every member device (`#60`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAssignmentPreview {
    /// Group that the preview is for.
    pub group_id: String,
    /// Pack that the group assigns, if any.
    pub pack_id: Option<String>,
    /// One entry for each member device, in device identifier order.
    pub members: Vec<GroupMemberPreview>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_capabilities::{AGENT_PROTOCOL_VERSION, CAPABILITY_SESSION_LOCK};
    use chrono::{TimeZone as _, Utc};
    use std::collections::BTreeSet;

    fn check(id: &str, mode: CheckMode) -> ResolvedCheck {
        ResolvedCheck {
            check_id: CheckId::parse(id).expect("valid check id"),
            mode,
            params: std::collections::BTreeMap::new(),
            auto_confirm: false,
            confirmed: false,
            opt_in_fix: false,
            settings_key: None,
            excepted_until: None,
        }
    }

    fn details(edition: &str, build: u32, report: &[&str]) -> AgentDetails {
        AgentDetails {
            protocol_version: AGENT_PROTOCOL_VERSION,
            observed_at: Utc.with_ymd_and_hms(2026, 12, 16, 9, 0, 0).unwrap(),
            edition: Some(edition.to_owned()),
            build: Some(build),
            revision: None,
            architecture: Some("x64".to_owned()),
            report_capabilities: report
                .iter()
                .map(|t| (*t).to_owned())
                .collect::<BTreeSet<_>>(),
            enforcement_capabilities: BTreeSet::new(),
        }
    }

    fn windows(edition: &str, build: u32) -> DeviceFacts {
        DeviceFacts::new(
            Platform::Windows,
            Some(&details(edition, build, &[CAPABILITY_CHECKS_EVALUATE])),
        )
    }

    const FIREWALL: &str = "windows.firewall.enabled";

    #[test]
    fn qualified_windows_pro_receives_the_report_only_baseline() {
        let facts = windows("Professional", 22631);
        let checks = vec![check(FIREWALL, CheckMode::Report)];
        let review = review_checks(&facts, &checks);
        assert_eq!(review.compatible, checks);
        assert_eq!(review.excluded, []);
    }

    #[test]
    fn server_sku_and_lts_editions_are_excluded_with_a_reason() {
        for edition in ["ServerStandard", "EnterpriseS", "Education", "Mystery"] {
            let facts = windows(edition, 22631);
            let review = review_checks(&facts, &[check(FIREWALL, CheckMode::Report)]);
            assert!(review.compatible.is_empty(), "{edition} must not qualify");
            assert_eq!(
                review.excluded[0].reason,
                ExclusionReason::UnqualifiedEdition,
                "{edition}"
            );
        }
    }

    #[test]
    fn windows_10_builds_other_than_22h2_are_excluded() {
        let facts = windows("Professional", 19044);
        let review = review_checks(&facts, &[check(FIREWALL, CheckMode::Report)]);
        assert_eq!(review.excluded[0].reason, ExclusionReason::UnqualifiedBuild);
        let twenty_two_h2 = windows("Professional", 19045);
        assert_eq!(
            review_checks(&twenty_two_h2, &[check(FIREWALL, CheckMode::Report)]).excluded,
            []
        );
    }

    #[test]
    fn windows_device_without_build_identity_receives_no_baseline() {
        let facts = DeviceFacts::new(Platform::Windows, None);
        let review = review_checks(&facts, &[check(FIREWALL, CheckMode::Report)]);
        assert_eq!(
            review.excluded[0].reason,
            ExclusionReason::UnknownBuildIdentity
        );
    }

    #[test]
    fn windows_device_without_checks_evaluate_capability_is_excluded() {
        let facts = DeviceFacts::new(
            Platform::Windows,
            Some(&details("Professional", 22631, &[])),
        );
        let review = review_checks(&facts, &[check(FIREWALL, CheckMode::Report)]);
        assert_eq!(
            review.excluded[0].reason,
            ExclusionReason::CapabilityMissing
        );
    }

    #[test]
    fn incompatible_protocol_version_grants_no_capability() {
        let mut bad = details("Professional", 22631, &[CAPABILITY_CHECKS_EVALUATE]);
        bad.protocol_version = AGENT_PROTOCOL_VERSION + 1;
        let facts = DeviceFacts::new(Platform::Windows, Some(&bad));
        let review = review_checks(&facts, &[check(FIREWALL, CheckMode::Report)]);
        assert_eq!(
            review.excluded[0].reason,
            ExclusionReason::CapabilityMissing
        );
    }

    #[test]
    fn enforcement_is_never_assigned_to_a_windows_baseline_check() {
        let facts = windows("Professional", 22631);
        let review = review_checks(&facts, &[check(FIREWALL, CheckMode::Enforce)]);
        assert_eq!(
            review.excluded[0].reason,
            ExclusionReason::EnforcementUnsupported
        );
    }

    #[test]
    fn unknown_windows_check_is_excluded() {
        let facts = windows("Professional", 22631);
        let review = review_checks(&facts, &[check("windows.made.up", CheckMode::Report)]);
        assert_eq!(review.excluded[0].reason, ExclusionReason::UnknownCheck);
    }

    #[test]
    fn linux_controls_never_reach_a_windows_device() {
        let facts = windows("Professional", 22631);
        let checks = [
            check("packages.repo_signatures", CheckMode::Report),
            check("flatpak.remotes_allowed", CheckMode::Report),
            check("disk.root_encrypted", CheckMode::Report),
            check("ssh.hardened", CheckMode::Report),
        ];
        let review = review_checks(&facts, &checks);
        assert_eq!(review.compatible, []);
        let reasons: Vec<_> = review.excluded.iter().map(|e| e.reason).collect();
        assert_eq!(
            reasons,
            [
                ExclusionReason::LinuxOnlyControl,
                ExclusionReason::LinuxOnlyControl,
                ExclusionReason::LinuxOnlyControl,
                ExclusionReason::PlatformMismatch,
            ]
        );
    }

    #[test]
    fn linux_devices_keep_their_checks_and_never_receive_windows_checks() {
        let facts = DeviceFacts::new(Platform::Fedora, None);
        let checks = [
            check("packages.repo_signatures", CheckMode::Enforce),
            check("disk.root_encrypted", CheckMode::Enforce),
            check(FIREWALL, CheckMode::Report),
        ];
        let review = review_checks(&facts, &checks);
        assert_eq!(review.compatible, checks[..2]);
        assert_eq!(review.excluded.len(), 1);
        assert_eq!(review.excluded[0].reason, ExclusionReason::PlatformMismatch);
    }

    #[test]
    fn legacy_linux_peer_is_unchanged_by_the_check_gate() {
        let facts = DeviceFacts::new(Platform::Hatos, None);
        let checks = [check("ssh.hardened", CheckMode::Enforce)];
        assert_eq!(review_checks(&facts, &checks).compatible, checks);
    }

    #[test]
    fn merge_keeps_unassigned_local_checks_and_replaces_managed_ones() {
        let facts = windows("Professional", 22631);
        let signed = [check(FIREWALL, CheckMode::Report)];
        let local = [
            check(FIREWALL, CheckMode::Off),
            check("windows.disk.protected", CheckMode::Report),
        ];
        let merged = merge_windows_policy(&facts, &signed, &local);
        let ids: Vec<&str> = merged
            .compatible
            .iter()
            .map(|c| c.check_id.as_str())
            .collect();
        assert_eq!(ids, [FIREWALL, "windows.disk.protected"]);
        assert_eq!(merged.compatible[0].mode, CheckMode::Report);
    }

    #[test]
    fn managed_control_that_does_not_apply_never_falls_back_to_a_local_entry() {
        let facts = windows("ServerStandard", 22631);
        let signed = [check(FIREWALL, CheckMode::Report)];
        let local = [check(FIREWALL, CheckMode::Report)];
        let merged = merge_windows_policy(&facts, &signed, &local);
        assert_eq!(merged.compatible, []);
        assert_eq!(merged.excluded.len(), 1);
    }

    #[test]
    fn fingerprint_changes_when_the_compatible_set_changes() {
        let facts = windows("Professional", 22631);
        let all = review_checks(&facts, &[check(FIREWALL, CheckMode::Report)]);
        let none = review_checks(
            &windows("Education", 22631),
            &[check(FIREWALL, CheckMode::Report)],
        );
        assert_ne!(all.fingerprint().unwrap(), none.fingerprint().unwrap());
        let same = review_checks(&facts, &[check(FIREWALL, CheckMode::Report)]);
        assert_eq!(all.fingerprint().unwrap(), same.fingerprint().unwrap());
    }

    #[test]
    fn exclusion_reason_serializes_as_snake_case() {
        let json = serde_json::to_value(ExclusionReason::UnqualifiedBuild).unwrap();
        assert_eq!(json, serde_json::json!("unqualified_build"));
    }

    #[test]
    fn session_lock_token_is_not_a_report_capability() {
        let facts = DeviceFacts::new(
            Platform::Windows,
            Some(&details("Professional", 22631, &[CAPABILITY_SESSION_LOCK])),
        );
        let review = review_checks(&facts, &[check(FIREWALL, CheckMode::Report)]);
        assert_eq!(
            review.excluded[0].reason,
            ExclusionReason::CapabilityMissing
        );
    }
}
