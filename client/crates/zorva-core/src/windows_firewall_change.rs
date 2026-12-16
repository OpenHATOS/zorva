//! Review and authorization for turning on one Windows Firewall profile.
//!
//! This module decides, from typed facts, whether one profile may be turned on. It then checks
//! that an approval matches the exact change that the administrator reviewed. It changes
//! nothing. The write belongs to a later change (issue #64), which needs a tested rollback first.
//!
//! Rules:
//! - Every fact that the decision uses must be readable. An unreadable fact blocks the change.
//! - The active store and the persistent store must agree. A disagreement blocks the change.
//! - Group Policy, a domain join or another management provider that controls the profile blocks
//!   the change. No approval overrides it.
//! - Only a check in enforce mode can ask for a change. Report mode and off never change anything.
//! - `LocalPolicyModifyState` describes the profile that is current on the computer only. It is one
//!   signal among the others. It is read as a block only for that current profile.
//! - A standalone computer needs local consent. An enrolled computer also needs a managed
//!   authorization that the manager signed for the same review. The two approvals are separate
//!   types. Neither one can stand in for the other.
//! - An approval is valid only for the facts that were reviewed. Any change of a fact makes it stale.

use crate::mtls::sha256_fingerprint_hex;
use crate::windows_baseline::FirewallProfile;
use crate::{CheckMode, DeviceId, PolicyBundleError, PolicyKeyRing, PolicySigningKey};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Domain prefix for the digest of a review. It keeps the digest apart from other signed data.
const REVIEW_DOMAIN: &[u8] = b"zorva-firewall-enable-review-v1\0";
/// Purpose that a managed authorization must carry. It keeps the signature apart from policy signatures.
pub const MANAGED_PURPOSE: &str = "windows-firewall-enable";
/// Lifetime of a review and of its approvals, in seconds.
pub const REVIEW_LIFETIME_SECS: i64 = 300;
/// Tolerance for issuance only. Neither the review nor the signature expiry moves later.
pub const ISSUANCE_SKEW_SECS: i64 = 30;
/// Characters of the review digest that the administrator types to confirm the change.
pub const CONFIRMATION_CHARS: usize = 8;

/// Result of `NET_FW_MODIFY_STATE` for `INetFwPolicy2::LocalPolicyModifyState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalPolicyModify {
    /// Local policy can change the profile.
    Allowed,
    /// Group Policy overrides local changes.
    GroupPolicyOverride,
    /// Inbound traffic is blocked by policy.
    InboundBlocked,
    /// A value that this release does not recognize.
    Unrecognized,
}

/// Facts about one profile. Each field is `None` when its source could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileFacts {
    /// Profile that the facts describe.
    pub profile: FirewallProfile,
    /// Enabled value in the active (effective) store.
    pub active_enabled: Option<bool>,
    /// Enabled value in the persistent local store.
    pub persistent_enabled: Option<bool>,
    /// Whether a Group Policy value controls this profile, or the computer is joined to a domain.
    pub group_policy_controlled: Option<bool>,
    /// Whether another management provider, such as an MDM enrolment, manages this computer.
    pub other_management: Option<bool>,
    /// Whether this profile is one of the profiles that are current on the computer.
    pub is_current_profile: Option<bool>,
    /// Local policy state. Read only when `is_current_profile` is `Some(true)`.
    pub local_policy_modify: Option<LocalPolicyModify>,
    /// Enabled inbound allow rules that apply to this profile.
    pub inbound_allow_rules: Option<u32>,
}

/// Why a change may not be reviewed. The code is stable. The text is fixed English.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Blocker {
    /// The check is not in enforce mode.
    NotEnforcing,
    /// A fact that the decision needs could not be read.
    Unreadable {
        /// Name of the fact, for the administrator.
        fact: String,
    },
    /// The active store and the persistent store disagree.
    StoreConflict,
    /// The profile is already on, so there is nothing to change.
    AlreadyEnabled,
    /// Group Policy or a domain join controls the profile.
    GroupPolicy,
    /// Another management provider controls the computer.
    OtherManagement,
    /// Local policy does not allow the current profile to change.
    LocalPolicyLocked,
}

impl Blocker {
    /// Stable code for the audit log.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotEnforcing => "not_enforcing",
            Self::Unreadable { .. } => "unreadable_fact",
            Self::StoreConflict => "store_conflict",
            Self::AlreadyEnabled => "already_enabled",
            Self::GroupPolicy => "group_policy",
            Self::OtherManagement => "other_management",
            Self::LocalPolicyLocked => "local_policy_locked",
        }
    }

    /// Fixed English reason for the administrator.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::NotEnforcing => {
                "Preview only. Approval requires an eligible device and --request-approval."
                    .to_owned()
            }
            Self::Unreadable { fact } => format!(
                "Zorva could not read the {fact} for this profile. It does not guess the state."
            ),
            Self::StoreConflict => {
                "The active and persistent firewall settings disagree. Another source sets this profile."
                    .to_owned()
            }
            Self::AlreadyEnabled => "This firewall profile is already on.".to_owned(),
            Self::GroupPolicy => {
                "Group Policy or a domain join controls this profile. Change it in that policy."
                    .to_owned()
            }
            Self::OtherManagement => {
                "Another management provider controls this computer. Change it in that provider."
                    .to_owned()
            }
            Self::LocalPolicyLocked => {
                "Local policy does not allow the current profile to change.".to_owned()
            }
        }
    }
}

/// Which approvals the change needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalBasis {
    /// A standalone computer. The elevated administrator gives local consent.
    LocalConsent,
    /// An enrolled computer. Local consent and a matching managed authorization are both needed.
    LocalConsentAndManagedAuthorization,
}

/// Outcome of a review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReviewOutcome {
    /// The change may be confirmed with the listed approvals.
    Ready {
        /// Approvals that the change needs.
        basis: ApprovalBasis,
    },
    /// The change is blocked and cannot be confirmed.
    Blocked {
        /// Why the change is blocked.
        blocker: Blocker,
    },
}

/// A review of one profile change. It shows what would change and what it needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnableReview {
    /// Device that the review belongs to.
    pub device_id: DeviceId,
    /// Whether the device is enrolled with a manager.
    pub enrolled: bool,
    /// Check mode of the firewall check when the review was made.
    pub check_mode: CheckMode,
    /// Facts that the review used.
    pub facts: ProfileFacts,
    /// Digest of the review input. Any change of an input changes the digest.
    pub digest: String,
    /// When the review and its approvals stop being valid.
    pub expires_at: DateTime<Utc>,
    /// Whether the change may be confirmed.
    pub outcome: ReviewOutcome,
}

#[derive(Serialize)]
struct ReviewInput<'a> {
    device_id: DeviceId,
    enrolled: bool,
    check_mode: CheckMode,
    facts: &'a ProfileFacts,
    started_at: DateTime<Utc>,
}

/// Returns the digest of the review input, or `None` when the input cannot be serialized.
fn review_digest(
    device_id: DeviceId,
    enrolled: bool,
    check_mode: CheckMode,
    facts: &ProfileFacts,
    started_at: DateTime<Utc>,
) -> Option<String> {
    let input = ReviewInput {
        device_id,
        enrolled,
        check_mode,
        facts,
        started_at,
    };
    let mut data = REVIEW_DOMAIN.to_vec();
    data.extend(serde_json::to_vec(&input).ok()?);
    Some(sha256_fingerprint_hex(&data))
}

fn required<T: Copy>(value: Option<T>, fact: &str) -> Result<T, Blocker> {
    value.ok_or_else(|| Blocker::Unreadable {
        fact: fact.to_owned(),
    })
}

/// Applies the decision rules to one set of facts.
///
/// # Errors
///
/// Returns the first [`Blocker`] that stops the change.
pub fn decide(check_mode: CheckMode, facts: &ProfileFacts) -> Result<(), Blocker> {
    if check_mode != CheckMode::Enforce {
        return Err(Blocker::NotEnforcing);
    }
    let active = required(facts.active_enabled, "active firewall setting")?;
    let persistent = required(facts.persistent_enabled, "persistent firewall setting")?;
    let group_policy = required(facts.group_policy_controlled, "group policy state")?;
    let other = required(facts.other_management, "management state")?;
    let current = required(facts.is_current_profile, "current profile state")?;
    required(facts.inbound_allow_rules, "inbound rules")?;

    if active != persistent {
        return Err(Blocker::StoreConflict);
    }
    if active {
        return Err(Blocker::AlreadyEnabled);
    }
    if group_policy {
        return Err(Blocker::GroupPolicy);
    }
    if other {
        return Err(Blocker::OtherManagement);
    }
    if current {
        let local = required(facts.local_policy_modify, "local policy state")?;
        if local != LocalPolicyModify::Allowed {
            return Err(Blocker::LocalPolicyLocked);
        }
    }
    Ok(())
}

/// Reviews one profile change from typed facts. It changes nothing.
#[must_use]
pub fn review(
    device_id: DeviceId,
    enrolled: bool,
    check_mode: CheckMode,
    facts: ProfileFacts,
    now: DateTime<Utc>,
) -> EnableReview {
    let digest = review_digest(device_id, enrolled, check_mode, &facts, now);
    let outcome = match (&digest, decide(check_mode, &facts)) {
        (None, _) => ReviewOutcome::Blocked {
            blocker: Blocker::Unreadable {
                fact: "review input".to_owned(),
            },
        },
        (Some(_), Err(blocker)) => ReviewOutcome::Blocked { blocker },
        (Some(_), Ok(())) => ReviewOutcome::Ready {
            basis: if enrolled {
                ApprovalBasis::LocalConsentAndManagedAuthorization
            } else {
                ApprovalBasis::LocalConsent
            },
        },
    };
    EnableReview {
        device_id,
        enrolled,
        check_mode,
        facts,
        digest: digest.unwrap_or_default(),
        expires_at: now + chrono::Duration::seconds(REVIEW_LIFETIME_SECS),
        outcome,
    }
}

/// Fixed text that describes the remote access risk of turning on a profile.
#[must_use]
pub fn remote_access_risk(profile: FirewallProfile, inbound_allow_rules: u32) -> String {
    let label = profile.label();
    let rules = match inbound_allow_rules {
        0 => "No enabled inbound allow rule".to_owned(),
        1 => "One enabled inbound allow rule".to_owned(),
        count => format!("{count} enabled inbound allow rules"),
    };
    format!(
        "Turning on the {label} profile may disconnect remote sessions. {rules} found. Rule counts do not guarantee access. Keep local access available."
    )
}

/// Returns the code that the administrator types to confirm a review digest.
#[must_use]
pub fn confirmation_code(digest: &str) -> String {
    digest
        .chars()
        .take(CONFIRMATION_CHARS)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Local consent given by the elevated administrator on the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalConsent {
    /// Digest of the review that the administrator read.
    pub review_digest: String,
    /// Profile name that the administrator typed.
    pub confirm_profile: String,
    /// Confirmation code that the administrator typed.
    pub confirm_code: String,
}

/// Fields that a manager signs to authorize one review on an enrolled device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedAuthorizationPayload {
    /// Fixed purpose. It must equal [`MANAGED_PURPOSE`].
    pub purpose: String,
    /// Device that the authorization covers.
    pub device_id: DeviceId,
    /// Profile that the authorization covers.
    pub profile: FirewallProfile,
    /// Digest of the review that the authorization covers.
    pub review_digest: String,
    /// When the manager issued the authorization.
    pub issued_at: DateTime<Utc>,
    /// When the authorization stops being valid.
    pub expires_at: DateTime<Utc>,
}

/// Managed authorization with its signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManagedAuthorization {
    /// Signed fields.
    pub payload: ManagedAuthorizationPayload,
    /// Key identifier of the policy signing key.
    pub key_id: String,
    /// Base64 Ed25519 signature over the canonical JSON of `payload`.
    pub signature_b64: String,
}

/// Signs a managed authorization with a policy signing key.
///
/// # Errors
///
/// Returns [`PolicyBundleError::SigningFailed`] when the payload cannot be serialized.
pub fn sign_managed_authorization(
    key: &PolicySigningKey,
    payload: ManagedAuthorizationPayload,
) -> Result<SignedManagedAuthorization, PolicyBundleError> {
    let bytes = serde_json::to_vec(&payload).map_err(|_| PolicyBundleError::SigningFailed)?;
    Ok(SignedManagedAuthorization {
        key_id: key.key_id().to_owned(),
        signature_b64: key.sign_raw(&bytes),
        payload,
    })
}

/// Result of an approval that passed every check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedEnable {
    /// Device that the approval covers.
    pub device_id: DeviceId,
    /// Profile that the approval covers.
    pub profile: FirewallProfile,
    /// Digest of the reviewed input.
    pub review_digest: String,
    /// Approvals that were checked.
    pub basis: ApprovalBasis,
    /// When the approval was checked.
    pub approved_at: DateTime<Utc>,
}

/// Why an approval was refused. Each variant is a stable code and a fixed English reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// The review is blocked.
    Blocked(Blocker),
    /// No review is waiting for this approval. It is unknown, spent or was never made.
    NoReview,
    /// The review expired before the approval.
    ReviewExpired,
    /// The facts changed after the review, or the approval names another review.
    Stale,
    /// No local consent was given.
    ConsentMissing,
    /// The typed profile name or confirmation code does not match.
    ConfirmationMismatch,
    /// A managed authorization was given for a standalone computer.
    ManagedUnexpected,
    /// An enrolled computer has no managed authorization.
    ManagedMissing,
    /// A managed authorization has a bad signature, purpose, device, profile or time.
    ManagedInvalid,
    /// A managed authorization expired.
    ManagedExpired,
}

impl Rejection {
    /// Stable code for the audit log.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Blocked(blocker) => blocker.code(),
            Self::NoReview => "no_review",
            Self::ReviewExpired => "review_expired",
            Self::Stale => "stale_review",
            Self::ConsentMissing => "consent_missing",
            Self::ConfirmationMismatch => "confirmation_mismatch",
            Self::ManagedUnexpected => "managed_unexpected",
            Self::ManagedMissing => "managed_missing",
            Self::ManagedInvalid => "managed_invalid",
            Self::ManagedExpired => "managed_expired",
        }
    }

    /// Fixed English reason for the administrator.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Blocked(blocker) => blocker.message(),
            Self::NoReview => {
                "No review is waiting for this confirmation. Review the change again.".to_owned()
            }
            Self::ReviewExpired => "The review expired. Review the change again.".to_owned(),
            Self::Stale => {
                "The firewall state changed after the review. Review the change again.".to_owned()
            }
            Self::ConsentMissing => "The local confirmation is missing.".to_owned(),
            Self::ConfirmationMismatch => {
                "The profile name or the review code does not match. Type them exactly as shown."
                    .to_owned()
            }
            Self::ManagedUnexpected => {
                "A standalone computer takes no managed authorization. Start a new review without a manager authorization."
                    .to_owned()
            }
            Self::ManagedMissing => {
                "Start a new review and ask the manager to sign that review.".to_owned()
            }
            Self::ManagedInvalid => {
                "Invalid authorization. Start a new review and request a new signature.".to_owned()
            }
            Self::ManagedExpired => {
                "The manager authorization expired. Start a new review and request a new signature.".to_owned()
            }
        }
    }
}

/// Checks an approval against the reviewed change and the fresh facts.
///
/// `reviewed` is the review that the administrator read. `fresh` is a review of the facts read
/// at approval time. Both must name the same device and the same digest.
///
/// # Errors
///
/// Returns the first [`Rejection`] that applies. Nothing in this function changes the computer.
pub fn authorize(
    reviewed: &EnableReview,
    fresh: &EnableReview,
    consent: Option<&LocalConsent>,
    managed: Option<&SignedManagedAuthorization>,
    keyring: &PolicyKeyRing,
    now: DateTime<Utc>,
) -> Result<AuthorizedEnable, Rejection> {
    if now >= reviewed.expires_at {
        return Err(Rejection::ReviewExpired);
    }
    if fresh.digest != reviewed.digest || fresh.device_id != reviewed.device_id {
        return Err(Rejection::Stale);
    }
    let basis = match &fresh.outcome {
        ReviewOutcome::Blocked { blocker } => return Err(Rejection::Blocked(blocker.clone())),
        ReviewOutcome::Ready { basis } => *basis,
    };
    let profile = reviewed.facts.profile;

    let consent = consent.ok_or(Rejection::ConsentMissing)?;
    if consent.review_digest != reviewed.digest {
        return Err(Rejection::Stale);
    }
    let typed_profile = consent.confirm_profile.trim().to_ascii_lowercase();
    let typed_code = consent.confirm_code.trim().to_ascii_lowercase();
    if typed_profile != profile.label().to_ascii_lowercase()
        || typed_code != confirmation_code(&reviewed.digest)
    {
        return Err(Rejection::ConfirmationMismatch);
    }

    match basis {
        ApprovalBasis::LocalConsent => {
            if managed.is_some() {
                return Err(Rejection::ManagedUnexpected);
            }
        }
        ApprovalBasis::LocalConsentAndManagedAuthorization => {
            let managed = managed.ok_or(Rejection::ManagedMissing)?;
            verify_managed(managed, reviewed, keyring, now)?;
        }
    }

    Ok(AuthorizedEnable {
        device_id: reviewed.device_id,
        profile,
        review_digest: reviewed.digest.clone(),
        basis,
        approved_at: now,
    })
}

fn verify_managed(
    managed: &SignedManagedAuthorization,
    reviewed: &EnableReview,
    keyring: &PolicyKeyRing,
    now: DateTime<Utc>,
) -> Result<(), Rejection> {
    let payload = &managed.payload;
    let bytes = serde_json::to_vec(payload).map_err(|_| Rejection::ManagedInvalid)?;
    keyring
        .verify_raw(&managed.key_id, &bytes, &managed.signature_b64)
        .map_err(|_| Rejection::ManagedInvalid)?;
    if payload.purpose != MANAGED_PURPOSE
        || payload.device_id != reviewed.device_id
        || payload.profile != reviewed.facts.profile
        || payload.issued_at > now + chrono::Duration::seconds(ISSUANCE_SKEW_SECS)
    {
        return Err(Rejection::ManagedInvalid);
    }
    if now >= payload.expires_at {
        return Err(Rejection::ManagedExpired);
    }
    if payload.review_digest != reviewed.digest {
        return Err(Rejection::Stale);
    }
    Ok(())
}

/// One line of the approval audit log. It holds codes and digests, never a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnableAuditEvent {
    /// Unique event identifier.
    pub event_id: String,
    /// Device that the event belongs to.
    pub device_id: DeviceId,
    /// Profile that the event names.
    pub profile: FirewallProfile,
    /// Whether the approval was accepted or refused.
    pub outcome: AuditOutcome,
    /// Stable code: the rejection code, or `approved`.
    pub code: String,
    /// Approvals that the event used, when the review was ready.
    pub basis: Option<ApprovalBasis>,
    /// Digest of the review that the event names.
    pub review_digest: String,
    /// When the event happened.
    pub timestamp: DateTime<Utc>,
}

/// Result recorded in the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// The approval was accepted. The firewall was not changed by this release.
    Approved,
    /// The approval was refused.
    Rejected,
}

/// Windows write-through file replacement for a prepared local journal or audit record.
pub const REPLACE_DURABLE: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -Namespace Zorva -Name FileCommit -MemberDefinition @'
[System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
[System.Runtime.InteropServices.DllImport("kernel32.dll", ExactSpelling=true, CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern bool MoveFileExW(string source, string destination, uint flags);
'@
if ($env:ZORVA_TRIAL_END -and [DateTimeOffset]::UtcNow -ge [DateTimeOffset]::Parse($env:ZORVA_TRIAL_END)) { exit 1 }
# MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
if (-not [Zorva.FileCommit]::MoveFileExW($env:ZORVA_TEMP_PATH, $env:ZORVA_FINAL_PATH, 9)) { exit 1 }
'committed'
"#;

/// Read-only profile and ownership probe shared by the service and elevated trial.
pub const FIREWALL_CONTROL_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
function Get-Section([scriptblock]$read) {
    try {
        & $read
    } catch {
        # E_ACCESSDENIED
        if ($_.Exception.HResult -eq -2147024891) {
            return @{ error = 'denied' }
        }
        # REGDB_E_CLASSNOTREG: the COM class is not registered on this computer
        if ($_.Exception.HResult -eq -2147221164) {
            return @{ error = 'missing' }
        }
        return @{ error = 'failed' }
    }
}
$firewallControl = Get-Section {
    # Reads only. It never changes a firewall setting, a rule or a policy.
    $policy = New-Object -ComObject HNetCfg.FwPolicy2
    $initialMask = $policy.CurrentProfileTypes
    $initialState = $policy.LocalPolicyModifyState
    $activeRows = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $persistentRows = @(Get-NetFirewallProfile -PolicyStore PersistentStore)
    $inboundRules = @()
    if (-not $ZorvaRecoveryOnly) {
        $inboundRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop)
    }
    # Windows creates enrollment registry entries even on unmanaged Home computers.
    # Ask only for registration state. Do not request a user principal name.
    Add-Type -Namespace Zorva -Name Management -MemberDefinition @'
[System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
[System.Runtime.InteropServices.DllImport("MDMRegistration.dll", ExactSpelling=true)]
public static extern int IsDeviceRegisteredWithManagement(out int registered, uint length, System.IntPtr upn);
'@
    $registered = 0
    $result = [Zorva.Management]::IsDeviceRegisteredWithManagement([ref]$registered, 0, [IntPtr]::Zero)
    if ($result -ne 0) { throw 'Unknown management state' }
    $mdmEnrolled = ($registered -ne 0)
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem -Property PartOfDomain -ErrorAction Stop
    if ($null -eq $computer.PartOfDomain -or $null -eq $policy.CurrentProfileTypes -or $null -eq $policy.LocalPolicyModifyState) { throw 'Incomplete policy' }
    $gpoNames = @{ Domain = 'DomainProfile'; Private = 'StandardProfile'; Public = 'PublicProfile' }
    $profilesOut = @()
    foreach ($name in @('Domain', 'Private', 'Public')) {
        $activeRow = $activeRows | Where-Object { [string]$_.Name -eq $name } | Select-Object -First 1
        $persistentRow = $persistentRows | Where-Object { [string]$_.Name -eq $name } | Select-Object -First 1
        $activeValue = $null
        if ($activeRow) { $activeValue = [string]$activeRow.Enabled }
        $persistentValue = $null
        if ($persistentRow) { $persistentValue = [string]$persistentRow.Enabled }
        $gpoPath = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\' + $gpoNames[$name]
        $gpoControlled = $false
        if (Test-Path -LiteralPath $gpoPath) {
            $gpoControlled = [bool](@((Get-ItemProperty -LiteralPath $gpoPath).PSObject.Properties.Name) -contains 'EnableFirewall')
        }
        $ruleCount = @($inboundRules | Where-Object { ([string]$_.Profile) -match ('Any|' + $name) }).Count
        $profilesOut += @{
            name = $name
            active = $activeValue
            persistent = $persistentValue
            gpo = $gpoControlled
            inbound_allow_rules = $ruleCount
        }
    }
    if ($null -eq $initialMask -or $null -eq $initialState -or
        $initialState -ne $policy.LocalPolicyModifyState -or $initialMask -ne $policy.CurrentProfileTypes) {
        throw 'Network profile changed during review'
    }
    @{
        current_profile_types = [int]$initialMask
        local_policy_modify = [int]$initialState
        domain_joined = [bool]$computer.PartOfDomain
        other_management = $mdmEnrolled
        profiles = $profilesOut
    }
}
$firewallControl | ConvertTo-Json -Compress -Depth 5
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    const ED25519_SEED: [u8; 32] = [7; 32];

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 9, 0, 0).unwrap()
    }

    fn device() -> DeviceId {
        DeviceId::from_uuid(uuid::Uuid::from_u128(0x63))
    }

    fn ready_facts(profile: FirewallProfile) -> ProfileFacts {
        ProfileFacts {
            profile,
            active_enabled: Some(false),
            persistent_enabled: Some(false),
            group_policy_controlled: Some(false),
            other_management: Some(false),
            is_current_profile: Some(false),
            local_policy_modify: None,
            inbound_allow_rules: Some(2),
        }
    }

    fn review_for(enrolled: bool, facts: ProfileFacts) -> EnableReview {
        review(device(), enrolled, CheckMode::Enforce, facts, now())
    }

    fn keyring_and_key() -> (PolicyKeyRing, PolicySigningKey) {
        let key = PolicySigningKey::from_seed_bytes("manager-63", &ED25519_SEED).expect("key");
        let ring = PolicyKeyRing::from_keys(&[key.public_key()]).expect("ring");
        (ring, key)
    }

    fn consent_for(review: &EnableReview) -> LocalConsent {
        LocalConsent {
            review_digest: review.digest.clone(),
            confirm_profile: review.facts.profile.label().to_owned(),
            confirm_code: confirmation_code(&review.digest),
        }
    }

    fn managed_for(
        key: &PolicySigningKey,
        review: &EnableReview,
        expires_in_secs: i64,
    ) -> SignedManagedAuthorization {
        sign_managed_authorization(
            key,
            ManagedAuthorizationPayload {
                purpose: MANAGED_PURPOSE.to_owned(),
                device_id: review.device_id,
                profile: review.facts.profile,
                review_digest: review.digest.clone(),
                issued_at: now() - chrono::Duration::seconds(10),
                expires_at: now() + chrono::Duration::seconds(expires_in_secs),
            },
        )
        .expect("sign")
    }

    fn blocker_of(review: &EnableReview) -> Blocker {
        match &review.outcome {
            ReviewOutcome::Blocked { blocker } => blocker.clone(),
            ReviewOutcome::Ready { .. } => panic!("expected a blocked review"),
        }
    }

    #[test]
    fn standalone_profile_that_is_off_and_consistent_is_ready_for_local_consent() {
        let review = review_for(false, ready_facts(FirewallProfile::Private));
        assert_eq!(
            review.outcome,
            ReviewOutcome::Ready {
                basis: ApprovalBasis::LocalConsent
            }
        );
        assert_eq!(review.digest.len(), 64);
    }

    #[test]
    fn enrolled_profile_needs_local_consent_and_managed_authorization() {
        let review = review_for(true, ready_facts(FirewallProfile::Public));
        assert_eq!(
            review.outcome,
            ReviewOutcome::Ready {
                basis: ApprovalBasis::LocalConsentAndManagedAuthorization
            }
        );
    }

    #[test]
    fn report_mode_and_off_never_produce_a_ready_review() {
        for mode in [CheckMode::Report, CheckMode::Off] {
            let review = review(
                device(),
                false,
                mode,
                ready_facts(FirewallProfile::Domain),
                now(),
            );
            assert_eq!(blocker_of(&review), Blocker::NotEnforcing);
        }
    }

    #[test]
    fn every_unreadable_fact_blocks_the_review() {
        type Break = fn(&mut ProfileFacts);
        let breaks: [(&str, Break); 6] = [
            ("active firewall setting", |f| f.active_enabled = None),
            ("persistent firewall setting", |f| {
                f.persistent_enabled = None;
            }),
            ("group policy state", |f| f.group_policy_controlled = None),
            ("management state", |f| f.other_management = None),
            ("current profile state", |f| f.is_current_profile = None),
            ("inbound rules", |f| f.inbound_allow_rules = None),
        ];
        for (name, break_fact) in breaks {
            let mut facts = ready_facts(FirewallProfile::Domain);
            break_fact(&mut facts);
            assert_eq!(
                blocker_of(&review_for(false, facts)),
                Blocker::Unreadable {
                    fact: name.to_owned()
                },
                "fact {name} must block"
            );
        }
    }

    #[test]
    fn disagreeing_stores_block_the_change() {
        let mut facts = ready_facts(FirewallProfile::Private);
        facts.persistent_enabled = Some(true);
        assert_eq!(
            blocker_of(&review_for(false, facts)),
            Blocker::StoreConflict
        );
    }

    #[test]
    fn a_profile_that_is_already_on_has_nothing_to_change() {
        let mut facts = ready_facts(FirewallProfile::Private);
        facts.active_enabled = Some(true);
        facts.persistent_enabled = Some(true);
        assert_eq!(
            blocker_of(&review_for(false, facts)),
            Blocker::AlreadyEnabled
        );
    }

    #[test]
    fn group_policy_and_other_management_block_even_when_stores_agree() {
        let mut gp = ready_facts(FirewallProfile::Domain);
        gp.group_policy_controlled = Some(true);
        assert_eq!(blocker_of(&review_for(true, gp)), Blocker::GroupPolicy);

        let mut mdm = ready_facts(FirewallProfile::Domain);
        mdm.other_management = Some(true);
        assert_eq!(blocker_of(&review_for(true, mdm)), Blocker::OtherManagement);
    }

    #[test]
    fn local_policy_state_blocks_only_the_current_profile() {
        let mut current = ready_facts(FirewallProfile::Private);
        current.is_current_profile = Some(true);
        current.local_policy_modify = Some(LocalPolicyModify::GroupPolicyOverride);
        assert_eq!(
            blocker_of(&review_for(false, current.clone())),
            Blocker::LocalPolicyLocked
        );

        // The same value on a profile that is not current is not evidence for this profile.
        let mut other = current;
        other.is_current_profile = Some(false);
        assert!(matches!(
            review_for(false, other).outcome,
            ReviewOutcome::Ready { .. }
        ));
    }

    #[test]
    fn current_profile_with_no_local_policy_value_is_unreadable() {
        let mut facts = ready_facts(FirewallProfile::Private);
        facts.is_current_profile = Some(true);
        facts.local_policy_modify = None;
        assert_eq!(
            blocker_of(&review_for(false, facts)),
            Blocker::Unreadable {
                fact: "local policy state".to_owned()
            }
        );
    }

    #[test]
    fn digest_changes_when_any_fact_or_the_enrolment_changes() {
        let base = review_for(false, ready_facts(FirewallProfile::Private));
        let mut changed = ready_facts(FirewallProfile::Private);
        changed.inbound_allow_rules = Some(3);
        assert_ne!(base.digest, review_for(false, changed).digest);
        assert_ne!(
            base.digest,
            review_for(true, ready_facts(FirewallProfile::Private)).digest
        );
        assert_eq!(
            base.digest,
            review_for(false, ready_facts(FirewallProfile::Private)).digest
        );
    }

    #[test]
    fn risk_text_names_the_profile_and_the_rule_count() {
        assert!(remote_access_risk(FirewallProfile::Public, 0).contains("Public"));
        assert!(remote_access_risk(FirewallProfile::Public, 0).contains("No enabled inbound"));
        assert!(remote_access_risk(FirewallProfile::Public, 1).contains("One enabled"));
        assert!(remote_access_risk(FirewallProfile::Public, 4).contains("4 enabled"));
    }

    #[test]
    fn standalone_local_consent_is_enough_and_rejects_managed_authorization() {
        let (ring, key) = keyring_and_key();
        let reviewed = review_for(false, ready_facts(FirewallProfile::Private));
        let consent = consent_for(&reviewed);
        let approved =
            authorize(&reviewed, &reviewed, Some(&consent), None, &ring, now()).expect("approved");
        assert_eq!(approved.basis, ApprovalBasis::LocalConsent);
        assert_eq!(approved.profile, FirewallProfile::Private);

        let managed = managed_for(&key, &reviewed, 60);
        assert_eq!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&consent),
                Some(&managed),
                &ring,
                now()
            ),
            Err(Rejection::ManagedUnexpected)
        );
    }

    #[test]
    fn enrolled_change_needs_both_local_consent_and_matching_managed_authorization() {
        let (ring, key) = keyring_and_key();
        let reviewed = review_for(true, ready_facts(FirewallProfile::Public));
        let consent = consent_for(&reviewed);
        assert_eq!(
            authorize(&reviewed, &reviewed, Some(&consent), None, &ring, now()),
            Err(Rejection::ManagedMissing)
        );
        let managed = managed_for(&key, &reviewed, 60);
        let approved = authorize(
            &reviewed,
            &reviewed,
            Some(&consent),
            Some(&managed),
            &ring,
            now(),
        )
        .expect("approved");
        assert_eq!(
            approved.basis,
            ApprovalBasis::LocalConsentAndManagedAuthorization
        );
    }

    #[test]
    fn managed_authorization_alone_never_replaces_local_consent() {
        let (ring, key) = keyring_and_key();
        let reviewed = review_for(true, ready_facts(FirewallProfile::Public));
        let managed = managed_for(&key, &reviewed, 60);
        assert_eq!(
            authorize(&reviewed, &reviewed, None, Some(&managed), &ring, now()),
            Err(Rejection::ConsentMissing)
        );
    }

    #[test]
    fn local_consent_must_match_the_profile_and_the_code_exactly() {
        let (ring, _key) = keyring_and_key();
        let reviewed = review_for(false, ready_facts(FirewallProfile::Private));
        let good = consent_for(&reviewed);

        let mut wrong_profile = good.clone();
        wrong_profile.confirm_profile = "Public".to_owned();
        assert_eq!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&wrong_profile),
                None,
                &ring,
                now()
            ),
            Err(Rejection::ConfirmationMismatch)
        );

        let mut wrong_code = good.clone();
        wrong_code.confirm_code = "00000000".to_owned();
        assert_eq!(
            authorize(&reviewed, &reviewed, Some(&wrong_code), None, &ring, now()),
            Err(Rejection::ConfirmationMismatch)
        );

        let mut padded = good;
        padded.confirm_profile = "  private ".to_owned();
        padded.confirm_code = reviewed.digest[..8].to_ascii_uppercase();
        assert!(authorize(&reviewed, &reviewed, Some(&padded), None, &ring, now()).is_ok());
    }

    #[test]
    fn a_changed_fact_makes_the_approval_stale() {
        let (ring, _key) = keyring_and_key();
        let reviewed = review_for(false, ready_facts(FirewallProfile::Private));
        let consent = consent_for(&reviewed);
        let mut moved = ready_facts(FirewallProfile::Private);
        moved.inbound_allow_rules = Some(9);
        let fresh = review_for(false, moved);
        assert_eq!(
            authorize(&reviewed, &fresh, Some(&consent), None, &ring, now()),
            Err(Rejection::Stale)
        );
    }

    #[test]
    fn a_fresh_block_refuses_an_approval_that_was_once_ready() {
        let (ring, _key) = keyring_and_key();
        let reviewed = review_for(false, ready_facts(FirewallProfile::Private));
        let consent = consent_for(&reviewed);
        let mut gp = ready_facts(FirewallProfile::Private);
        gp.group_policy_controlled = Some(true);
        let fresh = review_for(false, gp);
        assert_ne!(fresh.digest, reviewed.digest);
        assert_eq!(
            authorize(&reviewed, &fresh, Some(&consent), None, &ring, now()),
            Err(Rejection::Stale)
        );
    }

    #[test]
    fn consent_for_another_review_is_stale() {
        let (ring, _key) = keyring_and_key();
        let reviewed = review_for(false, ready_facts(FirewallProfile::Private));
        let mut consent = consent_for(&reviewed);
        consent.review_digest = "f".repeat(64);
        assert_eq!(
            authorize(&reviewed, &reviewed, Some(&consent), None, &ring, now()),
            Err(Rejection::Stale)
        );
    }

    #[test]
    fn expired_review_is_refused_before_anything_else() {
        let (ring, _key) = keyring_and_key();
        let reviewed = review_for(false, ready_facts(FirewallProfile::Private));
        let consent = consent_for(&reviewed);
        let late = reviewed.expires_at + chrono::Duration::seconds(1);
        assert_eq!(
            authorize(&reviewed, &reviewed, Some(&consent), None, &ring, late),
            Err(Rejection::ReviewExpired)
        );
    }

    #[test]
    fn managed_authorization_must_be_signed_by_a_trusted_key_and_name_this_change() {
        let (ring, key) = keyring_and_key();
        let reviewed = review_for(true, ready_facts(FirewallProfile::Public));
        let consent = consent_for(&reviewed);

        let mut tampered = managed_for(&key, &reviewed, 60);
        tampered.payload.profile = FirewallProfile::Domain;
        assert_eq!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&consent),
                Some(&tampered),
                &ring,
                now()
            ),
            Err(Rejection::ManagedInvalid)
        );

        let other_key = PolicySigningKey::from_seed_bytes("other-key", &[9; 32]).expect("key");
        let untrusted = managed_for(&other_key, &reviewed, 60);
        assert_eq!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&consent),
                Some(&untrusted),
                &ring,
                now()
            ),
            Err(Rejection::ManagedInvalid)
        );

        let mut wrong_purpose = managed_for(&key, &reviewed, 60);
        wrong_purpose.payload.purpose = "policy-bundle".to_owned();
        let resigned = sign_managed_authorization(&key, wrong_purpose.payload).expect("sign");
        assert_eq!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&consent),
                Some(&resigned),
                &ring,
                now()
            ),
            Err(Rejection::ManagedInvalid)
        );

        let mut other_device = managed_for(&key, &reviewed, 60);
        other_device.payload.device_id = DeviceId::from_uuid(uuid::Uuid::from_u128(0x64));
        let resigned = sign_managed_authorization(&key, other_device.payload).expect("sign");
        assert_eq!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&consent),
                Some(&resigned),
                &ring,
                now()
            ),
            Err(Rejection::ManagedInvalid)
        );
    }

    #[test]
    fn managed_authorization_that_is_expired_or_for_another_review_is_refused() {
        let (ring, key) = keyring_and_key();
        let reviewed = review_for(true, ready_facts(FirewallProfile::Public));
        let consent = consent_for(&reviewed);

        let short = managed_for(&key, &reviewed, 5);
        let later = now() + chrono::Duration::seconds(6);
        assert_eq!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&consent),
                Some(&short),
                &ring,
                later
            ),
            Err(Rejection::ManagedExpired)
        );

        let mut other_review = reviewed.clone();
        other_review.digest = "e".repeat(64);
        let mut stale = managed_for(&key, &other_review, 60);
        stale.payload.review_digest = other_review.digest.clone();
        let resigned = sign_managed_authorization(&key, stale.payload).expect("sign");
        assert_eq!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&consent),
                Some(&resigned),
                &ring,
                now()
            ),
            Err(Rejection::Stale)
        );
    }

    #[test]
    fn managed_authorization_issued_in_the_future_is_invalid() {
        let (ring, key) = keyring_and_key();
        let reviewed = review_for(true, ready_facts(FirewallProfile::Public));
        let consent = consent_for(&reviewed);
        let mut future = managed_for(&key, &reviewed, 60);
        future.payload.issued_at = now() + chrono::Duration::seconds(20);
        let skewed = sign_managed_authorization(&key, future.payload.clone()).unwrap();
        assert!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&consent),
                Some(&skewed),
                &ring,
                now()
            )
            .is_ok()
        );
        future.payload.issued_at = now() + chrono::Duration::seconds(31);
        let resigned = sign_managed_authorization(&key, future.payload).expect("sign");
        assert_eq!(
            authorize(
                &reviewed,
                &reviewed,
                Some(&consent),
                Some(&resigned),
                &ring,
                now()
            ),
            Err(Rejection::ManagedInvalid)
        );
    }

    #[test]
    fn blocker_and_rejection_codes_are_stable_and_distinct() {
        let codes = [
            Blocker::NotEnforcing.code(),
            Blocker::StoreConflict.code(),
            Blocker::AlreadyEnabled.code(),
            Blocker::GroupPolicy.code(),
            Blocker::OtherManagement.code(),
            Blocker::LocalPolicyLocked.code(),
            Rejection::NoReview.code(),
            Rejection::ReviewExpired.code(),
            Rejection::Stale.code(),
            Rejection::ConsentMissing.code(),
            Rejection::ConfirmationMismatch.code(),
            Rejection::ManagedUnexpected.code(),
            Rejection::ManagedMissing.code(),
            Rejection::ManagedInvalid.code(),
            Rejection::ManagedExpired.code(),
        ];
        let unique: std::collections::BTreeSet<_> = codes.iter().collect();
        assert_eq!(unique.len(), codes.len());
    }
}
