//! Shared Windows baseline definitions and scoring for the client and server.

use crate::{
    CheckDefinition, CheckId, CheckMode, CheckPack, CheckResult, CheckStatus, DeviceState,
    PackEntry, RemediationKind, ResolvedCheck, Severity,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Built-in pack identifier shown by the status view.
pub const PACK_ID: &str = "windows-baseline";
/// Version of the built-in pack.
pub const PACK_VERSION: &str = "1.0.0";
/// Firewall profiles must all be on.
pub const FIREWALL_ENABLED: &str = "windows.firewall.enabled";
/// Defender real-time protection must be on with current signatures.
pub const DEFENDER_REALTIME: &str = "windows.defender.realtime";
/// The system volume must be protected and encrypted.
pub const DISK_PROTECTED: &str = "windows.disk.protected";
/// No restart may be pending for installed updates.
pub const UPDATE_RESTART: &str = "windows.update.restart";

/// Largest signature age, in days, that still counts as current.
pub const MAX_SIGNATURE_AGE_DAYS: u32 = 7;

/// Firewall profile that Windows Firewall keeps separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProfile {
    /// Domain network profile.
    Domain,
    /// Private network profile.
    Private,
    /// Public network profile.
    Public,
}

impl FirewallProfile {
    /// Fixed English name used in summaries.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::Private => "Private",
            Self::Public => "Public",
        }
    }

    /// Bit of the `CurrentProfileTypes` mask that names this profile.
    #[must_use]
    pub const fn profile_bit(self) -> u32 {
        match self {
            Self::Domain => 0x1,
            Self::Private => 0x2,
            Self::Public => 0x4,
        }
    }
}

/// Enabled state of one firewall profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallProfileState {
    /// Profile described by this record.
    pub profile: FirewallProfile,
    /// Whether the profile filters traffic.
    pub enabled: bool,
}

/// Windows editions. Only client editions can be assessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsEdition {
    /// Windows Home.
    Home,
    /// Windows Pro.
    Pro,
    /// Windows Enterprise.
    Enterprise,
    /// Windows Education. Not qualified by this baseline.
    Education,
    /// Windows Server. Excluded from this baseline.
    Server,
    /// Windows in S mode. Excluded from this baseline.
    SMode,
    /// Any edition that the reader does not recognize.
    Unrecognized,
}

impl WindowsEdition {
    /// Maps a Windows `EditionID` (or a label of the same kind) to a typed edition.
    ///
    /// Any label that starts with `Server` is `Server`. A label that this function does not
    /// know is `Unrecognized`, which never qualifies for a check.
    #[must_use]
    pub fn from_edition_id(edition_id: &str) -> Self {
        if edition_id.starts_with("Server") {
            return Self::Server;
        }
        match edition_id {
            "Core" | "CoreN" | "CoreCountrySpecific" | "CoreSingleLanguage" => Self::Home,
            "Professional" | "ProfessionalN" => Self::Pro,
            "Enterprise" | "EnterpriseN" => Self::Enterprise,
            "Education" | "EducationN" => Self::Education,
            // Long-term servicing editions such as EnterpriseS are not qualified.
            _ => Self::Unrecognized,
        }
    }
}

/// Edition and build of the computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsHost {
    /// Windows edition.
    pub edition: WindowsEdition,
    /// Windows build number, for example `19045` or `22631`.
    pub build: u32,
}

/// Inclusive range of Windows build numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildRange {
    /// Lowest build in the range.
    pub min: u32,
    /// Highest build in the range.
    pub max: u32,
}

/// Editions and builds for which a check gives a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applicability {
    /// Client editions that the check qualifies.
    pub editions: &'static [WindowsEdition],
    /// Build ranges that the check qualifies.
    pub builds: &'static [BuildRange],
}

/// Qualified client editions: Home, Pro and Enterprise.
const QUALIFIED_EDITIONS: &[WindowsEdition] = &[
    WindowsEdition::Home,
    WindowsEdition::Pro,
    WindowsEdition::Enterprise,
];

/// Qualified builds: Windows 10 22H2 (19045) and Windows 11 (22000 and later).
const QUALIFIED_BUILDS: &[BuildRange] = &[
    BuildRange {
        min: 19045,
        max: 19045,
    },
    BuildRange {
        min: 22000,
        max: u32::MAX,
    },
];

/// Applicability shared by the four baseline checks.
pub const BASELINE_APPLICABILITY: Applicability = Applicability {
    editions: QUALIFIED_EDITIONS,
    builds: QUALIFIED_BUILDS,
};

/// Static definition of one baseline check.
#[derive(Debug, Clone, Copy)]
pub struct BaselineCheck {
    /// Stable check identifier.
    pub id: &'static str,
    /// Short English title.
    pub title: &'static str,
    /// Check description.
    pub description: &'static str,
    /// Severity of a failure.
    pub severity: Severity,
    /// Editions and builds for which the check gives a result.
    pub applicability: Applicability,
    /// Generic next step shown in the catalog.
    pub remediation: &'static str,
}

/// The four baseline checks. Each one is report-only.
pub const BASELINE_CHECKS: [BaselineCheck; 4] = [
    BaselineCheck {
        id: FIREWALL_ENABLED,
        title: "Windows Firewall is on",
        description: "Every firewall profile (Domain, Private and Public) filters traffic.",
        severity: Severity::High,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Turn on the firewall for each profile in Windows Security.",
    },
    BaselineCheck {
        id: DEFENDER_REALTIME,
        title: "Defender real-time protection is on",
        description: "Microsoft Defender runs real-time protection with current signatures.",
        severity: Severity::High,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Turn on real-time protection and update protection in Windows Security.",
    },
    BaselineCheck {
        id: DISK_PROTECTED,
        title: "System volume is protected",
        description: "The system volume has protection on and encryption has finished.",
        severity: Severity::High,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Turn on device encryption for the system volume in Windows Settings.",
    },
    BaselineCheck {
        id: UPDATE_RESTART,
        title: "No update restart is pending",
        description: "Windows Update reports no restart that finishes installed updates.",
        severity: Severity::Medium,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Restart this computer when Windows Update asks for it.",
    },
];

/// Returns `true` when `id` names one of the four baseline checks.
#[must_use]
pub fn is_baseline_check(id: &CheckId) -> bool {
    BASELINE_CHECKS.iter().any(|check| check.id == id.as_str())
}

/// Returns the catalog definitions of the baseline checks.
#[must_use]
pub fn definitions() -> Vec<CheckDefinition> {
    BASELINE_CHECKS
        .iter()
        .filter_map(|check| {
            Some(CheckDefinition {
                id: CheckId::parse(check.id).ok()?,
                title: check.title.to_owned(),
                description: check.description.to_owned(),
                area: "windows".to_owned(),
                severity: check.severity,
                default_mode: CheckMode::Report,
                remediation_kind: RemediationKind::Manual,
                remediation_hint: check.remediation.to_owned(),
                requires_confirmation: false,
                reboot_required: false,
                params: Vec::new(),
                references: Vec::new(),
            })
        })
        .collect()
}

/// Windows assignments stay separate from the Linux pack list.
#[must_use]
pub fn report_pack() -> CheckPack {
    CheckPack {
        id: PACK_ID.to_owned(),
        name: "Windows baseline".to_owned(),
        description: "Report firewall, antivirus, disk protection and pending restarts.".to_owned(),
        version: PACK_VERSION.to_owned(),
        entries: definitions()
            .into_iter()
            .map(|def| PackEntry {
                check_id: def.id,
                mode: def.default_mode,
                params: BTreeMap::new(),
            })
            .collect(),
    }
}

/// Resolves the built-in report pack for standalone use.
#[must_use]
pub fn default_checks() -> Vec<ResolvedCheck> {
    report_pack()
        .entries
        .into_iter()
        .map(|entry| ResolvedCheck {
            check_id: entry.check_id,
            mode: entry.mode,
            params: entry.params,
            auto_confirm: false,
            confirmed: false,
            opt_in_fix: false,
            settings_key: None,
            excepted_until: None,
        })
        .collect()
}

/// Applies the Windows rules to a computed device state and score.
///
/// The RFC-0002 § 8 scoring gives a 24-hour grace to `Unknown` and `Error`, and
/// gives a score of 100 when there is no weight. Windows does neither:
/// - A check that is not resolved (`Unknown` or `Error`, not excepted) is at risk at once.
/// - With no assessed check (no `Pass` or `Fail`), the device is
///   at risk and its score is 0.
///
/// An exception can excuse a missing result, but cannot supply evidence.
/// Other platforms do not use this function.
#[must_use]
pub fn assess(
    base_state: DeviceState,
    base_score: u8,
    results: &[CheckResult],
    excepted: &BTreeSet<CheckId>,
) -> (DeviceState, u8) {
    let mut assessed = false;
    let mut unresolved = false;
    for result in results.iter().filter(|r| r.mode != CheckMode::Off) {
        match result.status {
            CheckStatus::Pass | CheckStatus::Fail => assessed = true,
            CheckStatus::Unknown | CheckStatus::Error => {
                unresolved |= !excepted.contains(&result.check_id);
            }
            CheckStatus::NotApplicable => {}
        }
    }
    let state = if (!assessed || unresolved) && base_state == DeviceState::Compliant {
        DeviceState::AtRisk
    } else {
        base_state
    };
    (state, if assessed { base_score } else { 0 })
}
