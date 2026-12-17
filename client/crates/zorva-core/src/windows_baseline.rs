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
/// Built-in extended hardening pack identifier for Windows workstations (`#88`).
pub const HARDENING_PACK_ID: &str = "windows-hardening";
/// Version of the built-in Windows hardening pack.
pub const HARDENING_PACK_VERSION: &str = "1.0.0";
/// Firewall profiles must all be on.
pub const FIREWALL_ENABLED: &str = "windows.firewall.enabled";
/// Defender real-time protection must be on with current signatures.
pub const DEFENDER_REALTIME: &str = "windows.defender.realtime";
/// The system volume must be protected and encrypted.
pub const DISK_PROTECTED: &str = "windows.disk.protected";
/// No restart may be pending for installed updates.
pub const UPDATE_RESTART: &str = "windows.update.restart";
/// User Account Control must be enabled with secure desktop prompts.
pub const UAC_ENABLED: &str = "windows.uac.enabled";
/// Legacy `SMBv1` protocol must be disabled.
pub const SMBV1_DISABLED: &str = "windows.smbv1.disabled";
/// SMB client and server packet signing must be required.
pub const SMB_SIGNING_REQUIRED: &str = "windows.smb.signing_required";
/// Remote Desktop must require Network Level Authentication (or be disabled).
pub const RDP_NLA_REQUIRED: &str = "windows.rdp.nla_required";
/// LSA Protection (`RunAsPPL`) must be enabled to protect credentials in memory.
pub const LSASS_PROTECTED: &str = "windows.lsass.protected";
/// Automatic Windows Updates must not be disabled by policy.
pub const UPDATES_AUTOMATIC: &str = "windows.updates.automatic";
/// Windows Security Event Log must be enabled with sufficient retention size.
pub const AUDIT_LOGGING_ENABLED: &str = "windows.audit.logging_enabled";
/// Windows Time service (`W32Time`) must be running for accurate audit timestamps.
pub const TIME_SYNCED: &str = "windows.time.synced";
/// USB mass storage (`USBSTOR`) must be restricted by policy.
pub const USB_STORAGE_RESTRICTED: &str = "windows.usb.storage_restricted";
/// Machine inactivity screen lock timeout must be configured (1–900 seconds).
pub const SCREENLOCK_ENABLED: &str = "windows.screenlock.enabled";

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

/// Ten extended Windows workstation hardening checks (`#88`). Each one is report-only.
pub const HARDENING_CHECKS: [BaselineCheck; 10] = [
    BaselineCheck {
        id: UAC_ENABLED,
        title: "User Account Control is enabled",
        description: "UAC is enabled and prompts administrators on the secure desktop.",
        severity: Severity::High,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Enable User Account Control and secure desktop prompts in Windows Security or Local Security Policy.",
    },
    BaselineCheck {
        id: SMBV1_DISABLED,
        title: "SMBv1 protocol is disabled",
        description: "The deprecated SMBv1 file-sharing protocol is disabled.",
        severity: Severity::High,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Disable SMBv1 in Windows Features or via Set-SmbServerConfiguration -EnableSMB1Protocol $false.",
    },
    BaselineCheck {
        id: SMB_SIGNING_REQUIRED,
        title: "SMB signing is required",
        description: "Both SMB client and SMB server require cryptographic packet signing.",
        severity: Severity::Medium,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Require SMB security signatures for LanmanWorkstation and LanmanServer in Local Security Policy.",
    },
    BaselineCheck {
        id: RDP_NLA_REQUIRED,
        title: "Remote Desktop requires NLA or is disabled",
        description: "Remote Desktop connections are either disabled or require Network Level Authentication.",
        severity: Severity::High,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Disable Remote Desktop or require Network Level Authentication in System Properties.",
    },
    BaselineCheck {
        id: LSASS_PROTECTED,
        title: "LSA Protection is enabled",
        description: "Local Security Authority runs as a protected process (RunAsPPL).",
        severity: Severity::High,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Enable Local Security Authority protection in Windows Security under Core Isolation.",
    },
    BaselineCheck {
        id: UPDATES_AUTOMATIC,
        title: "Automatic Windows Updates are enabled",
        description: "Windows Update policy does not disable automatic updates.",
        severity: Severity::High,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Ensure Windows Update automatic updates are enabled and NoAutoUpdate is not set.",
    },
    BaselineCheck {
        id: AUDIT_LOGGING_ENABLED,
        title: "Security Event Log is enabled",
        description: "The Windows Security Event Log is enabled with at least 32 MiB maximum size.",
        severity: Severity::Medium,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Enable the Security Event Log and set its maximum size to at least 32 MiB.",
    },
    BaselineCheck {
        id: TIME_SYNCED,
        title: "Windows Time service is running",
        description: "The Windows Time service (W32Time) is running to keep logs and certificates synchronized.",
        severity: Severity::Low,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Start the Windows Time service (W32Time) and set its startup type to Automatic.",
    },
    BaselineCheck {
        id: USB_STORAGE_RESTRICTED,
        title: "USB mass storage is restricted",
        description: "The USBSTOR driver is disabled to prevent unauthorized removable storage access.",
        severity: Severity::Medium,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Set USBSTOR Start to 4 (Disabled) or restrict removable storage through policy.",
    },
    BaselineCheck {
        id: SCREENLOCK_ENABLED,
        title: "Inactivity screen lock is configured",
        description: "Machine inactivity limit locks the workstation within 15 minutes (1 to 900 seconds).",
        severity: Severity::Medium,
        applicability: BASELINE_APPLICABILITY,
        remediation: "Set Interactive logon: Machine inactivity limit to 900 seconds or less.",
    },
];

/// Returns `true` when `id` names one of the four baseline checks.
#[must_use]
pub fn is_baseline_check(id: &CheckId) -> bool {
    BASELINE_CHECKS.iter().any(|check| check.id == id.as_str())
}

/// Returns the static definition of any built-in Windows check (baseline or hardening).
#[must_use]
pub fn find_windows_check(id: &str) -> Option<&'static BaselineCheck> {
    BASELINE_CHECKS
        .iter()
        .chain(HARDENING_CHECKS.iter())
        .find(|check| check.id == id)
}

/// Returns `true` when `id` names any built-in Windows check (baseline or hardening).
#[must_use]
pub fn is_known_windows_check(id: &CheckId) -> bool {
    find_windows_check(id.as_str()).is_some()
}

fn build_definitions(checks: &[BaselineCheck]) -> Vec<CheckDefinition> {
    checks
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

/// Returns the catalog definitions of the four baseline checks.
#[must_use]
pub fn definitions() -> Vec<CheckDefinition> {
    build_definitions(&BASELINE_CHECKS)
}

/// Returns the catalog definitions of the ten extended hardening checks.
#[must_use]
pub fn hardening_definitions() -> Vec<CheckDefinition> {
    build_definitions(&HARDENING_CHECKS)
}

/// Returns the catalog definitions of all built-in Windows checks (baseline + hardening).
#[must_use]
pub fn all_definitions() -> Vec<CheckDefinition> {
    let mut defs = definitions();
    defs.extend(hardening_definitions());
    defs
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

/// Built-in Windows hardening pack combining the four baseline checks with ten workstation hardening checks.
#[must_use]
pub fn hardening_pack() -> CheckPack {
    CheckPack {
        id: HARDENING_PACK_ID.to_owned(),
        name: "Windows workstation hardening".to_owned(),
        description: "Report the Windows baseline plus UAC, SMB, RDP, LSASS, updates, audit logging, time sync, USB storage and screen lock."
            .to_owned(),
        version: HARDENING_PACK_VERSION.to_owned(),
        entries: all_definitions()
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
