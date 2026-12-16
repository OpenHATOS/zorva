//! Native reader for the Windows baseline. It reads the host edition and build,
//! the Windows Firewall profiles, the Defender status, the protection of the
//! operating system volume and the Windows Update restart state. It changes nothing.
//!
//! The reader runs one fixed, read-only Windows PowerShell script with
//! `-EncodedCommand`. No value from the device, the policy or the environment
//! is placed in the script. Firewall profiles come from the `INetFwPolicy2`
//! COM object (`HNetCfg.FwPolicy2`). Defender status comes from
//! `Get-MpComputerStatus`. The volume status comes from the two get methods of
//! `Win32_EncryptableVolume`, for the operating system volume only. The restart
//! flag and the last search time come from the Windows Update Agent COM objects.
//! The edition and build come from the `CurrentVersion` registry key. The process
//! has a deadline and its output has a size limit.
//!
//! Each section of the script output is read on its own. A missing section gives
//! a missing gap, a denied section an access gap, and any other failed section a
//! failed gap, each only for its own probes. Output that does not match the
//! expected shape gives a failed gap for every probe. This module contains no
//! `unsafe` code.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Datelike, Utc};
use serde::Deserialize;
use zorva_core::windows_baseline::{WindowsEdition, WindowsHost};
use zorva_core::windows_firewall_change::{LocalPolicyModify, ProfileFacts};
use zorva_core::{AGENT_PROTOCOL_VERSION, AgentDetails, CAPABILITY_CHECKS_EVALUATE, Platform};

use crate::windows_baseline::{
    DefenderMode, DefenderState, DiskProtection, DiskState, EncryptionProgress, EvidenceGap,
    FirewallProfile, FirewallProfileState, Probe, UpdateState,
};

/// Longest time that one script run may take. The child process is killed after it.
#[cfg(windows)]
const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest output that the reader accepts from the script.
#[cfg(windows)]
const OUTPUT_LIMIT: u64 = 16 * 1024;
/// Time that the reader waits for the output reader after the process ends.
#[cfg(windows)]
const OUTPUT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a snapshot stays valid, so the four checks share one script run.
const SNAPSHOT_TTL: Duration = Duration::from_secs(10);
/// Pause between checks of the process state.
#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Read-only script. It prints one JSON object with one section per probe group.
/// A failed section prints `{"error":"denied"}`, `{"error":"missing"}` or `{"error":"failed"}`.
///
/// The disk section reads only the operating system volume, with the two get methods of
/// `Win32_EncryptableVolume`. It never reads key protectors or recovery keys. The update
/// section reads the restart flag and the last successful search time from the Windows
/// Update Agent. It never starts a search, a download or an installation.
#[cfg(any(windows, test))]
const SCRIPT: &str = r"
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
$hostInfo = Get-Section {
    $v = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    @{
        edition_id = $v.EditionID
        installation_type = $v.InstallationType
        build = $v.CurrentBuildNumber
        ubr = $v.UBR
        architecture = $(if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE })
    }
}
$firewall = Get-Section {
    $policy = New-Object -ComObject HNetCfg.FwPolicy2
    @{
        domain = $policy.FirewallEnabled(1)
        private = $policy.FirewallEnabled(2)
        public = $policy.FirewallEnabled(4)
    }
}
$defender = Get-Section {
    $status = Get-MpComputerStatus
    @{
        mode = $status.AMRunningMode
        realtime = $status.RealTimeProtectionEnabled
        antivirus = $status.AntivirusEnabled
        signature_age_days = $status.AntivirusSignatureAge
    }
}
$disk = Get-Section {
    $encryptionNamespace = @(Get-CimInstance -Namespace 'root\cimv2\security' -ClassName __NAMESPACE -ErrorAction Stop | Where-Object { $_.Name -eq 'microsoftvolumeencryption' })
    if ($encryptionNamespace.Count -eq 0) {
        return @{ error = 'missing' }
    }
    if ($env:SystemDrive -notmatch '^[A-Za-z]:$') {
        return @{ error = 'failed' }
    }
    $filter = 'DriveLetter = ''{0}''' -f $env:SystemDrive
    $volumes = @(Get-CimInstance -Namespace 'root\cimv2\security\microsoftvolumeencryption' -ClassName Win32_EncryptableVolume -Filter $filter -Property DriveLetter -ErrorAction Stop)
    if ($volumes.Count -eq 0) {
        return @{ error = 'missing' }
    }
    if ($volumes.Count -ne 1) {
        return @{ error = 'failed' }
    }
    $protection = Invoke-CimMethod -InputObject $volumes[0] -MethodName GetProtectionStatus -ErrorAction Stop
    $conversion = Invoke-CimMethod -InputObject $volumes[0] -MethodName GetConversionStatus -ErrorAction Stop
    if ($protection.ReturnValue -ne 0 -or $conversion.ReturnValue -ne 0) {
        return @{ error = 'failed' }
    }
    @{
        protection_status = $protection.ProtectionStatus
        conversion_status = $conversion.ConversionStatus
    }
}
$update = Get-Section {
    $system = New-Object -ComObject Microsoft.Update.SystemInfo
    $lastSearch = $null
    try {
        $auto = New-Object -ComObject Microsoft.Update.AutoUpdate
        $searched = $auto.Results.LastSearchSuccessDate
        if ($null -ne $searched) {
            $lastSearch = ([DateTime]$searched).ToUniversalTime().ToString('o')
        }
    } catch {
        # A missing search history must not hide a pending restart.
        $lastSearch = $null
    }
    @{
        reboot_required = $system.RebootRequired
        last_search_utc = $lastSearch
    }
}
@{ host = $hostInfo; firewall = $firewall; defender = $defender; disk = $disk; update = $update } | ConvertTo-Json -Compress -Depth 4
";

/// Read-only script for the firewall enable review. It is separate from [`SCRIPT`], so a
/// slow firewall query never delays or fails the baseline snapshot. It prints only the section
/// object. It changes no firewall setting, rule or policy.
#[cfg(any(windows, test))]
const FIREWALL_CONTROL_SCRIPT: &str = r#"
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
    $inboundRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop)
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

/// Typed result of one reader run. Each probe has its own observation or gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSnapshot {
    /// Edition and build.
    pub host: Probe<WindowsHost>,
    /// Firewall profiles, in the order Domain, Private, Public.
    pub firewall: Probe<Vec<FirewallProfileState>>,
    /// Defender status.
    pub defender: Probe<DefenderState>,
    /// Protection and encryption progress of the operating system volume.
    pub disk: Probe<DiskState>,
    /// Restart state and the time of the last Windows Update assessment.
    pub update: Probe<UpdateState>,
    /// Build identity for the agent details. It does not change the baseline `host` probe.
    /// `None` when the host section did not give a complete identity.
    pub identity: Option<HostIdentity>,
    /// Time at which the reader started the script run. `None` when no script ran.
    pub observed_at: Option<DateTime<Utc>>,
}

/// Build identity of the Windows host, read from the same registry key as the baseline.
///
/// The edition is kept as the raw `EditionID`, for example `EnterpriseS` for LTSC. The
/// baseline maps editions to its own labels, and that mapping is not changed here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIdentity {
    /// Raw `EditionID` from the registry.
    pub edition_id: String,
    /// Build number, from `CurrentBuildNumber`.
    pub build: u32,
    /// Revision within the build, from `UBR`. `None` when the registry has no value.
    pub revision: Option<u32>,
    /// Processor architecture label: `x64`, `arm64` or `x86`. `None` for any other text.
    pub architecture: Option<String>,
}

/// Maps the processor architecture text from the environment to a label.
///
/// Only the three recognized processor types give a label. Any other text gives `None`.
#[must_use]
pub fn architecture_label(text: &str) -> Option<&'static str> {
    match text {
        "AMD64" => Some("x64"),
        "ARM64" => Some("arm64"),
        "x86" => Some("x86"),
        _ => None,
    }
}

impl NativeSnapshot {
    /// Snapshot in which every probe has the same gap.
    #[must_use]
    pub fn all_gaps(gap: EvidenceGap) -> Self {
        Self {
            host: Probe::Gap(gap),
            firewall: Probe::Gap(gap),
            defender: Probe::Gap(gap),
            disk: Probe::Gap(gap),
            update: Probe::Gap(gap),
            identity: None,
            observed_at: None,
        }
    }
}

/// Maps the registry edition ID and installation type to a typed edition.
///
/// Server installations are excluded before any edition ID is read. Edition IDs
/// that this function does not know give `Unrecognized`, which never passes.
#[must_use]
pub fn edition_from(edition_id: &str, installation_type: &str) -> WindowsEdition {
    if installation_type.starts_with("Server") {
        return WindowsEdition::Server;
    }
    // The mapping is shared with the server, so both sides agree on each edition.
    WindowsEdition::from_edition_id(edition_id)
}

/// Maps the `AMRunningMode` text to a Defender mode. Unknown text gives `None`.
///
/// Passive text contains "Passive", for example `Passive Mode` or `SxS Passive Mode`.
#[must_use]
pub fn defender_mode(text: &str) -> Option<DefenderMode> {
    match text {
        "Normal" => Some(DefenderMode::Active),
        // EDR block mode alone does not establish that Defender is the primary antivirus.
        other if other.contains("Passive") => Some(DefenderMode::Passive),
        _ => None,
    }
}

/// Script output in the shape that [`SCRIPT`] prints.
#[derive(Deserialize)]
struct RawSnapshot {
    host: Section<RawHost>,
    firewall: Section<RawFirewall>,
    defender: Section<RawDefender>,
    disk: Section<RawDisk>,
    update: Section<RawUpdate>,
}

/// Read-only facts for the firewall enable review. Every value is optional.
#[derive(Deserialize)]
struct RawFirewallControl {
    /// `CurrentProfileTypes` mask: Domain 0x1, Private 0x2, Public 0x4.
    current_profile_types: Option<u32>,
    /// `LocalPolicyModifyState` value: 0 allowed, 1 Group Policy override, 2 inbound blocked.
    local_policy_modify: Option<u32>,
    domain_joined: Option<bool>,
    other_management: Option<bool>,
    profiles: Option<Vec<RawProfileControl>>,
}

#[derive(Deserialize)]
struct RawProfileControl {
    name: Option<String>,
    /// `Enabled` text of the active store: `True`, `False` or `NotConfigured`.
    active: Option<String>,
    /// `Enabled` text of the persistent store.
    persistent: Option<String>,
    gpo: Option<bool>,
    inbound_allow_rules: Option<u32>,
}

/// One section of the script output: its values, or the error that the script reported.
///
/// `Error` comes first. Every value field is optional, so an error object would
/// otherwise also parse as a `Value` with no fields set.
#[derive(Deserialize)]
#[serde(untagged)]
enum Section<T> {
    Error { error: String },
    Value(T),
}

// Every value is an `Option`. A JSON `null` stays `None` and is never turned into a
// default such as `false` or an empty string. A `None` in a required field is a failed read.

#[derive(Deserialize)]
struct RawHost {
    edition_id: Option<String>,
    installation_type: Option<String>,
    build: Option<String>,
    /// Revision (`UBR`). Optional, so an older registry layout does not fail the baseline.
    #[serde(default)]
    ubr: Option<u32>,
    /// Processor architecture text. Optional, like the revision.
    #[serde(default)]
    architecture: Option<String>,
}

#[derive(Deserialize, Clone, Copy)]
struct RawFirewall {
    domain: Option<bool>,
    private: Option<bool>,
    public: Option<bool>,
}

#[derive(Deserialize)]
struct RawDefender {
    mode: Option<String>,
    realtime: Option<bool>,
    antivirus: Option<bool>,
    /// Not reported is a valid observation, so `null` is `None` and is not a failure.
    signature_age_days: Option<u32>,
}

/// Raw `ProtectionStatus` (0 off, 1 on, 2 unknown) and `ConversionStatus` (0 fully
/// decrypted, 1 fully encrypted, 2 encryption in progress, 3 decryption in progress,
/// 4 encryption paused, 5 decryption paused) of the operating system volume.
#[derive(Deserialize, Clone, Copy)]
struct RawDisk {
    protection_status: Option<u32>,
    conversion_status: Option<u32>,
}

#[derive(Deserialize)]
struct RawUpdate {
    reboot_required: Option<bool>,
    /// UTC time in the RFC 3339 form that the script prints. `null` means no assessment time.
    last_search_utc: Option<String>,
}

/// Turns one section into its probe. A section that reports an error gives a gap.
fn section<T, U>(section: Section<T>, to_probe: impl FnOnce(T) -> Probe<U>) -> Probe<U> {
    match section {
        Section::Value(value) => to_probe(value),
        Section::Error { error } if error == "denied" => Probe::Gap(EvidenceGap::AccessDenied),
        Section::Error { error } if error == "missing" => Probe::Gap(EvidenceGap::Missing),
        Section::Error { .. } => Probe::Gap(EvidenceGap::Failed),
    }
}

/// Maps the volume statuses to a disk probe.
///
/// Windows does not report a suspended state directly. Protection that is off on a
/// fully encrypted volume is reported as suspended.
/// Protection that is off on a volume that is not encrypted is reported as unprotected.
/// Recovery keys are never read.
fn disk_probe(raw: RawDisk) -> Probe<DiskState> {
    let conversion = match raw.conversion_status {
        None => None,
        Some(value @ 0..=5) => Some(value),
        Some(_) => return Probe::Gap(EvidenceGap::Failed),
    };
    let progress = match conversion {
        None | Some(0) => EncryptionProgress::NotReported,
        Some(1) => EncryptionProgress::Complete,
        Some(2) => EncryptionProgress::InProgress,
        Some(4) => EncryptionProgress::Paused,
        Some(_) => EncryptionProgress::Decrypting,
    };
    let protection = match (raw.protection_status, conversion) {
        (None | Some(2), _) | (Some(0), None) => DiskProtection::NotReported,
        (Some(1), _) => DiskProtection::Protected,
        (Some(0), Some(1)) => DiskProtection::Suspended,
        (Some(0), Some(_)) => DiskProtection::Unprotected,
        (Some(_), _) => return Probe::Gap(EvidenceGap::Failed),
    };
    Probe::Observed(DiskState {
        protection,
        progress,
    })
}

/// Maps the restart flag and the assessment time to an update probe.
///
/// A `null` restart flag is a failed read. A `null` assessment time is not reported.
/// Windows reports a date near 1899 when no search has succeeded, so a date before
/// 2000 is also not reported.
fn update_probe(raw: RawUpdate) -> Probe<UpdateState> {
    let Some(restart_required) = raw.reboot_required else {
        return Probe::Gap(EvidenceGap::Failed);
    };
    let assessed_at = match raw.last_search_utc {
        None => None,
        Some(text) => match DateTime::parse_from_rfc3339(&text) {
            Ok(time) => Some(time.with_timezone(&Utc)).filter(|utc| utc.year() >= 2000),
            Err(_) => return Probe::Gap(EvidenceGap::Failed),
        },
    };
    Probe::Observed(UpdateState {
        restart_required,
        assessed_at,
    })
}

fn host_probe(raw: RawHost) -> Probe<WindowsHost> {
    let (Some(edition_id), Some(installation_type), Some(build)) =
        (raw.edition_id, raw.installation_type, raw.build)
    else {
        return Probe::Gap(EvidenceGap::Failed);
    };
    let Ok(build) = build.trim().parse::<u32>() else {
        return Probe::Gap(EvidenceGap::Failed);
    };
    Probe::Observed(WindowsHost {
        edition: edition_from(&edition_id, &installation_type),
        build,
    })
}

/// Build identity from the host section. Any missing required value gives `None`.
fn identity_from(raw: &RawHost) -> Option<HostIdentity> {
    let edition_id = raw.edition_id.clone()?;
    let build = raw.build.as_deref()?.trim().parse::<u32>().ok()?;
    Some(HostIdentity {
        edition_id,
        build,
        revision: raw.ubr,
        architecture: raw
            .architecture
            .as_deref()
            .and_then(architecture_label)
            .map(str::to_owned),
    })
}

fn firewall_probe(raw: RawFirewall) -> Probe<Vec<FirewallProfileState>> {
    let (Some(domain), Some(private), Some(public)) = (raw.domain, raw.private, raw.public) else {
        return Probe::Gap(EvidenceGap::Failed);
    };
    Probe::Observed(vec![
        FirewallProfileState {
            profile: FirewallProfile::Domain,
            enabled: domain,
        },
        FirewallProfileState {
            profile: FirewallProfile::Private,
            enabled: private,
        },
        FirewallProfileState {
            profile: FirewallProfile::Public,
            enabled: public,
        },
    ])
}

/// Parses the output of `FIREWALL_CONTROL_SCRIPT`. Text that is not the expected shape gives
/// a failed gap for every profile.
#[must_use]
pub fn parse_firewall_control(text: &str) -> Probe<Vec<ProfileFacts>> {
    match serde_json::from_str::<Section<RawFirewallControl>>(text) {
        Ok(section_value) => section(section_value, firewall_control_probe),
        Err(_) => Probe::Gap(EvidenceGap::Failed),
    }
}

/// Reads the firewall facts for the enable review. It runs its own script, so it never shares
/// the baseline snapshot and is never cached. Each review and each approval reads again.
#[must_use]
pub fn firewall_control() -> Probe<Vec<ProfileFacts>> {
    read_firewall_control_device()
}

#[cfg(windows)]
fn read_firewall_control_device() -> Probe<Vec<ProfileFacts>> {
    match run_script(FIREWALL_CONTROL_SCRIPT) {
        Ok(text) => parse_firewall_control(&text),
        Err(()) => Probe::Gap(EvidenceGap::Failed),
    }
}

/// This build is not Windows, so no firewall reader exists.
#[cfg(not(windows))]
fn read_firewall_control_device() -> Probe<Vec<ProfileFacts>> {
    Probe::Gap(EvidenceGap::NotImplemented)
}

/// Maps the `Enabled` text of a store. Any other text, including `NotConfigured`, is unknown.
fn stored_enabled(text: Option<&str>) -> Option<bool> {
    match text {
        Some("True") => Some(true),
        Some("False") => Some(false),
        _ => None,
    }
}

fn local_policy_modify_from(value: u32) -> LocalPolicyModify {
    match value {
        0 => LocalPolicyModify::Allowed,
        1 => LocalPolicyModify::GroupPolicyOverride,
        2 => LocalPolicyModify::InboundBlocked,
        _ => LocalPolicyModify::Unrecognized,
    }
}

/// Builds one set of facts per profile. A missing profile row or a missing top-level value
/// fails the whole section, so no profile gets a guessed value.
fn firewall_control_probe(raw: RawFirewallControl) -> Probe<Vec<ProfileFacts>> {
    let (Some(current), Some(domain_joined), Some(other), Some(rows)) = (
        raw.current_profile_types,
        raw.domain_joined,
        raw.other_management,
        raw.profiles,
    ) else {
        return Probe::Gap(EvidenceGap::Failed);
    };
    if rows.len() != 3 || current & !7 != 0 {
        return Probe::Gap(EvidenceGap::Failed);
    }
    let local = raw.local_policy_modify.map(local_policy_modify_from);
    let mut facts = Vec::with_capacity(3);
    for profile in [
        FirewallProfile::Domain,
        FirewallProfile::Private,
        FirewallProfile::Public,
    ] {
        let Some(row) = rows
            .iter()
            .find(|row| row.name.as_deref() == Some(profile.label()))
        else {
            return Probe::Gap(EvidenceGap::Failed);
        };
        facts.push(ProfileFacts {
            profile,
            active_enabled: stored_enabled(row.active.as_deref()),
            persistent_enabled: stored_enabled(row.persistent.as_deref()),
            // A domain join is management by the domain, so it counts as Group Policy control.
            group_policy_controlled: row.gpo.map(|gpo| gpo || domain_joined),
            other_management: Some(other),
            is_current_profile: Some(current & profile.profile_bit() != 0),
            local_policy_modify: local,
            inbound_allow_rules: row.inbound_allow_rules,
        });
    }
    Probe::Observed(facts)
}

fn defender_probe(raw: RawDefender) -> Probe<DefenderState> {
    let (Some(mode), Some(realtime), Some(antivirus)) = (raw.mode, raw.realtime, raw.antivirus)
    else {
        return Probe::Gap(EvidenceGap::Failed);
    };
    match defender_mode(&mode) {
        Some(mode) => Probe::Observed(DefenderState {
            mode,
            realtime_on: realtime,
            antivirus_on: antivirus,
            signature_age_days: raw.signature_age_days,
        }),
        None => Probe::Gap(EvidenceGap::Failed),
    }
}

/// Parses the script output into typed probes.
///
/// Text that is not the expected JSON gives a gap for every probe.
#[must_use]
pub fn parse_snapshot(text: &str) -> NativeSnapshot {
    let Ok(raw) = serde_json::from_str::<RawSnapshot>(text) else {
        return NativeSnapshot::all_gaps(EvidenceGap::Failed);
    };
    let identity = match &raw.host {
        Section::Value(host) => identity_from(host),
        Section::Error { .. } => None,
    };
    NativeSnapshot {
        identity,
        observed_at: None,
        host: section(raw.host, host_probe),
        firewall: section(raw.firewall, firewall_probe),
        defender: section(raw.defender, defender_probe),
        disk: section(raw.disk, disk_probe),
        update: section(raw.update, update_probe),
    }
}

/// Encodes `script` as the UTF-16LE base64 text that `-EncodedCommand` expects.
#[must_use]
pub fn encode_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    STANDARD.encode(bytes)
}

/// Reads at most `limit` bytes from `reader` into `out`.
///
/// # Errors
///
/// Returns an error when the reader has more than `limit` bytes, or when reading fails.
pub fn read_bounded(reader: impl Read, limit: u64, out: &mut Vec<u8>) -> io::Result<()> {
    reader.take(limit.saturating_add(1)).read_to_end(out)?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reader output is longer than the limit",
        ));
    }
    Ok(())
}

/// Cached snapshot and the generation in which it was read.
struct CachedSnapshot {
    generation: u64,
    taken: Instant,
    snapshot: NativeSnapshot,
}

/// Snapshot cache with a generation counter.
///
/// [`SnapshotCache::invalidate`] moves the generation on. A snapshot is stored
/// only when the generation did not change while it was read. So a read that
/// started before a policy change is never reused after it. The lock is held only
/// to read or write the entry, never while the script runs.
pub struct SnapshotCache {
    generation: AtomicU64,
    entry: Mutex<Option<CachedSnapshot>>,
}

impl Default for SnapshotCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotCache {
    /// Creates an empty cache.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            entry: Mutex::new(None),
        }
    }

    /// Drops the cached snapshot and makes every read in progress uncacheable.
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        *self.entry.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Returns the cached snapshot while it is fresh, or runs `read` and caches its result.
    pub fn get_or_read(&self, read: impl FnOnce() -> NativeSnapshot) -> NativeSnapshot {
        let start = self.generation.load(Ordering::SeqCst);
        {
            let entry = self.entry.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = entry.as_ref()
                && cached.generation == start
                && cached.taken.elapsed() < SNAPSHOT_TTL
            {
                return cached.snapshot.clone();
            }
        }
        let snapshot = read();
        if self.generation.load(Ordering::SeqCst) == start {
            *self.entry.lock().unwrap_or_else(PoisonError::into_inner) = Some(CachedSnapshot {
                generation: start,
                taken: Instant::now(),
                snapshot: snapshot.clone(),
            });
        }
        snapshot
    }
}

/// Process-wide snapshot cache, dropped on every policy change.
static SNAPSHOTS: SnapshotCache = SnapshotCache::new();

/// Returns the current snapshot. A cached snapshot is reused for `SNAPSHOT_TTL`
/// until [`invalidate_snapshot`] is called.
#[must_use]
pub fn current() -> NativeSnapshot {
    SNAPSHOTS.get_or_read(read_device)
}

/// Drops the cached snapshot. Call it on every policy change, so the next check reads the device.
pub fn invalidate_snapshot() {
    SNAPSHOTS.invalidate();
}

/// Runs the script on Windows. Any failure gives a gap for every probe.
///
/// The observation time is taken before the script starts, so it is never later than
/// the facts that the script read.
#[cfg(windows)]
fn read_device() -> NativeSnapshot {
    let observed_at = Utc::now();
    let mut snapshot = match run_script(SCRIPT) {
        Ok(text) => parse_snapshot(&text),
        Err(()) => NativeSnapshot::all_gaps(EvidenceGap::Failed),
    };
    snapshot.observed_at = Some(observed_at);
    snapshot
}

/// This build is not Windows, so no reader exists.
#[cfg(not(windows))]
fn read_device() -> NativeSnapshot {
    NativeSnapshot::all_gaps(EvidenceGap::NotImplemented)
}

/// Agent details for a device, from a native snapshot.
///
/// Only a Windows device gets details, and only when the snapshot has a complete host
/// identity and an observation time. The agent reports the checks it evaluates and
/// advertises no enforcement. Without a snapshot, or on any other platform, the result
/// is `None`, and the device is treated as a legacy peer.
///
/// A label that the server would refuse is dropped, and the rest is still sent. A value
/// that fails validation with no label is not sent.
#[must_use]
pub fn agent_details(
    platform: Platform,
    snapshot: Option<&NativeSnapshot>,
) -> Option<AgentDetails> {
    if platform != Platform::Windows {
        return None;
    }
    let snapshot = snapshot?;
    let identity = snapshot.identity.as_ref()?;
    let observed_at = snapshot.observed_at?;
    let mut details = AgentDetails {
        protocol_version: AGENT_PROTOCOL_VERSION,
        observed_at,
        edition: Some(identity.edition_id.clone()),
        build: Some(identity.build),
        revision: identity.revision,
        architecture: identity.architecture.clone(),
        report_capabilities: BTreeSet::from([CAPABILITY_CHECKS_EVALUATE.to_owned()]),
        enforcement_capabilities: BTreeSet::new(),
    };
    if details.validate().is_err() {
        details.edition = None;
    }
    details.validate().ok()?;
    Some(details)
}

/// Runs the fixed script with Windows PowerShell from the system folder.
///
/// The process is killed when it passes `PROBE_TIMEOUT`. Its output is read with
/// a size limit. The console window is hidden.
#[cfg(windows)]
fn run_script(script: &str) -> Result<String, ()> {
    run_with_paths(script, &[])
}

/// Flush the directory operation as well as the contents of a prepared file.
/// Pass paths as data, never as part of the PowerShell source.
#[cfg(windows)]
pub(crate) fn replace_durable(
    temp: tempfile::NamedTempFile,
    path: &std::path::Path,
) -> std::io::Result<()> {
    const REPLACE: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -Namespace Zorva -Name FileCommit -MemberDefinition @'
[System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
[System.Runtime.InteropServices.DllImport("kernel32.dll", ExactSpelling=true, CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern bool MoveFileExW(string source, string destination, uint flags);
'@
# MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
if (-not [Zorva.FileCommit]::MoveFileExW($env:ZORVA_TEMP_PATH, $env:ZORVA_FINAL_PATH, 9)) { exit 1 }
'committed'
"#;
    temp.as_file().sync_all()?;
    let source = temp.into_temp_path();
    let output = run_with_paths(
        REPLACE,
        &[
            ("ZORVA_TEMP_PATH", source.as_ref()),
            ("ZORVA_FINAL_PATH", path),
        ],
    );
    if output.as_ref().is_ok_and(|s| s.trim() == "committed") {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "Windows did not confirm the write-through replacement",
        ))
    }
}

#[cfg(windows)]
fn run_with_paths(script: &str, paths: &[(&str, &std::path::Path)]) -> Result<String, ()> {
    use std::os::windows::process::CommandExt as _;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    /// Process creation flag that gives the process no console window.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let system_root = std::env::var_os("SystemRoot")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let executable = system_root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let encoded = encode_command(script);
    let mut command = Command::new(executable);
    for &(name, path) in paths {
        command.env(name, path);
    }
    let mut child = command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-NoLogo",
            "-EncodedCommand",
            encoded.as_str(),
        ])
        .env_remove("PSModulePath")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|_| ())?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        return Err(());
    };
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let result = read_bounded(stdout, OUTPUT_LIMIT, &mut out).map(|()| out);
        let _ = sender.send(result);
    });

    let deadline = Instant::now() + PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL_INTERVAL),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(());
            }
        }
    };
    if !status.success() {
        return Err(());
    }
    let bytes = receiver
        .recv_timeout(OUTPUT_TIMEOUT)
        .map_err(|_| ())?
        .map_err(|_| ())?;
    String::from_utf8(bytes).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEALTHY: &str = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":1},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;

    #[test]
    fn client_editions_map_to_the_qualified_editions() {
        assert_eq!(edition_from("Core", "Client"), WindowsEdition::Home);
        assert_eq!(edition_from("CoreN", "Client"), WindowsEdition::Home);
        assert_eq!(
            edition_from("CoreCountrySpecific", "Client"),
            WindowsEdition::Home
        );
        assert_eq!(edition_from("Professional", "Client"), WindowsEdition::Pro);
        assert_eq!(edition_from("ProfessionalN", "Client"), WindowsEdition::Pro);
        assert_eq!(
            edition_from("Enterprise", "Client"),
            WindowsEdition::Enterprise
        );
        assert_eq!(
            edition_from("Education", "Client"),
            WindowsEdition::Education
        );
    }

    #[test]
    fn server_installations_are_excluded_whatever_the_edition_id() {
        assert_eq!(
            edition_from("ServerStandard", "Server"),
            WindowsEdition::Server
        );
        assert_eq!(
            edition_from("ServerDatacenter", "Server Core"),
            WindowsEdition::Server
        );
        assert_eq!(
            edition_from("Professional", "Server"),
            WindowsEdition::Server
        );
    }

    #[test]
    fn unknown_edition_ids_are_unrecognized_and_never_pass() {
        assert_eq!(
            edition_from("SomeFutureEdition", "Client"),
            WindowsEdition::Unrecognized
        );
        assert_eq!(edition_from("", ""), WindowsEdition::Unrecognized);
    }

    #[test]
    fn defender_mode_text_maps_to_active_or_passive() {
        assert_eq!(defender_mode("Normal"), Some(DefenderMode::Active));
        assert_eq!(defender_mode("EDR Block Mode"), None);
        assert_eq!(defender_mode("Passive Mode"), Some(DefenderMode::Passive));
        assert_eq!(
            defender_mode("SxS Passive Mode"),
            Some(DefenderMode::Passive)
        );
        assert_eq!(defender_mode("Disabled"), None);
        assert_eq!(defender_mode(""), None);
    }

    #[test]
    fn healthy_output_gives_every_probe_its_value() {
        let snapshot = parse_snapshot(HEALTHY);
        assert_eq!(
            snapshot.host,
            Probe::Observed(WindowsHost {
                edition: WindowsEdition::Pro,
                build: 22631,
            })
        );
        assert_eq!(
            snapshot.defender,
            Probe::Observed(DefenderState {
                mode: DefenderMode::Active,
                realtime_on: true,
                antivirus_on: true,
                signature_age_days: Some(1),
            })
        );
    }

    #[test]
    fn each_firewall_profile_keeps_its_own_state_in_order() {
        let text = r#"{"host":{"edition_id":"Core","installation_type":"Client","build":"19045"},"firewall":{"domain":true,"private":false,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        let snapshot = parse_snapshot(text);
        assert_eq!(
            snapshot.firewall,
            Probe::Observed(vec![
                FirewallProfileState {
                    profile: FirewallProfile::Domain,
                    enabled: true,
                },
                FirewallProfileState {
                    profile: FirewallProfile::Private,
                    enabled: false,
                },
                FirewallProfileState {
                    profile: FirewallProfile::Public,
                    enabled: true,
                },
            ])
        );
    }

    #[test]
    fn a_missing_firewall_profile_key_is_a_failed_read_and_not_a_disabled_profile() {
        let text = r#"{"host":{"edition_id":"Core","installation_type":"Client","build":"19045"},"firewall":{"domain":true,"private":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        let snapshot = parse_snapshot(text);
        assert_eq!(snapshot.firewall, Probe::Gap(EvidenceGap::Failed));
        assert!(matches!(snapshot.host, Probe::Observed(_)));
    }

    #[test]
    fn denied_and_failed_sections_stay_separate() {
        let text = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"error":"denied"},"defender":{"error":"failed"},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        let snapshot = parse_snapshot(text);
        assert!(matches!(snapshot.host, Probe::Observed(_)));
        assert_eq!(snapshot.firewall, Probe::Gap(EvidenceGap::AccessDenied));
        assert_eq!(snapshot.defender, Probe::Gap(EvidenceGap::Failed));
    }

    #[test]
    fn a_null_signature_age_is_not_reported_and_not_zero() {
        let text = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":null},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        let snapshot = parse_snapshot(text);
        assert_eq!(
            snapshot.defender,
            Probe::Observed(DefenderState {
                mode: DefenderMode::Active,
                realtime_on: true,
                antivirus_on: true,
                signature_age_days: None,
            })
        );
    }

    #[test]
    fn unknown_defender_mode_text_is_a_failed_read() {
        let text = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Disabled","realtime":false,"antivirus":true,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        assert_eq!(
            parse_snapshot(text).defender,
            Probe::Gap(EvidenceGap::Failed)
        );
    }

    #[test]
    fn a_build_that_is_not_a_number_is_a_failed_read() {
        let text = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"twenty"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        assert_eq!(parse_snapshot(text).host, Probe::Gap(EvidenceGap::Failed));
    }

    #[test]
    fn malformed_output_fails_every_probe() {
        for text in ["", "not json", "{}", "[1,2,3]"] {
            assert_eq!(
                parse_snapshot(text),
                NativeSnapshot::all_gaps(EvidenceGap::Failed),
                "{text}"
            );
        }
    }

    #[test]
    fn command_encoding_is_utf16_little_endian_base64() {
        assert_eq!(encode_command("A"), "QQA=");
        assert_eq!(encode_command("AB"), "QQBCAA==");
    }

    #[test]
    fn output_at_the_limit_is_accepted_and_one_byte_more_is_refused() {
        let mut out = Vec::new();
        read_bounded(&b"abcd"[..], 4, &mut out).expect("at the limit");
        assert_eq!(out, b"abcd");

        let mut out = Vec::new();
        assert!(read_bounded(&b"abcde"[..], 4, &mut out).is_err());
    }

    #[test]
    fn the_script_contains_no_setting_change_command() {
        let lower = SCRIPT.to_ascii_lowercase();
        for verb in [
            "set-",
            "enable-",
            "disable-",
            "start-",
            "stop-",
            "restart-",
            "remove-",
            "add-",
            "new-item",
            "new-itemproperty",
            "remove-item",
            "invoke-expression",
            "register-",
            "unregister-",
            "install-",
            "uninstall-",
            "update-",
            "clear-",
            "reset-",
            "copy-",
            "move-",
            "rename-",
            "write-",
            "set-mppreference",
            "-verb",
        ] {
            assert!(!lower.contains(verb), "script must not contain {verb}");
        }
    }

    #[test]
    fn the_script_does_not_cast_values_to_bool_or_string() {
        assert!(!SCRIPT.contains("[bool]"), "a null must not become false");
        assert!(
            !SCRIPT.contains("[string]"),
            "a null must not become an empty text"
        );
    }

    #[test]
    fn antivirus_enabled_false_is_observed_as_antivirus_off() {
        let text = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":false,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        assert_eq!(
            parse_snapshot(text).defender,
            Probe::Observed(DefenderState {
                mode: DefenderMode::Active,
                realtime_on: true,
                antivirus_on: false,
                signature_age_days: Some(0),
            })
        );
    }

    #[test]
    fn a_null_antivirus_state_is_a_failed_read_and_not_antivirus_off() {
        let text = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":null,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        assert_eq!(
            parse_snapshot(text).defender,
            Probe::Gap(EvidenceGap::Failed)
        );
    }

    #[test]
    fn a_null_realtime_state_is_a_failed_read_and_not_realtime_off() {
        let text = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":null,"antivirus":true,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        assert_eq!(
            parse_snapshot(text).defender,
            Probe::Gap(EvidenceGap::Failed)
        );
    }

    #[test]
    fn a_null_firewall_state_is_a_failed_read_and_not_a_disabled_profile() {
        let text = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":null},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        assert_eq!(
            parse_snapshot(text).firewall,
            Probe::Gap(EvidenceGap::Failed)
        );
    }

    #[test]
    fn a_null_edition_or_installation_type_is_a_failed_read() {
        let null_installation = r#"{"host":{"edition_id":"Professional","installation_type":null,"build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        assert_eq!(
            parse_snapshot(null_installation).host,
            Probe::Gap(EvidenceGap::Failed)
        );
        let null_edition = r#"{"host":{"edition_id":null,"installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":0},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;
        assert_eq!(
            parse_snapshot(null_edition).host,
            Probe::Gap(EvidenceGap::Failed)
        );
    }

    /// Healthy host, firewall and Defender sections, for tests of the disk and restart sections.
    const HOST_FIREWALL_DEFENDER: &str = r#""host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":1}"#;
    const DISK_ENCRYPTED: &str = r#"{"protection_status":1,"conversion_status":1}"#;
    const CLEAR_UPDATE: &str =
        r#"{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}"#;

    /// Builds script output with the given disk and update sections.
    fn snapshot_with(disk: &str, update: &str) -> NativeSnapshot {
        parse_snapshot(&format!(
            "{{{HOST_FIREWALL_DEFENDER},\"disk\":{disk},\"update\":{update}}}"
        ))
    }

    fn utc(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .expect("a valid RFC 3339 time")
            .with_timezone(&Utc)
    }

    #[test]
    fn the_disk_and_restart_probes_carry_their_observed_values() {
        let snapshot = parse_snapshot(HEALTHY);
        assert_eq!(
            snapshot.disk,
            Probe::Observed(DiskState {
                protection: DiskProtection::Protected,
                progress: EncryptionProgress::Complete,
            })
        );
        assert_eq!(
            snapshot.update,
            Probe::Observed(UpdateState {
                restart_required: false,
                assessed_at: Some(utc("2026-12-14T09:00:00Z")),
            })
        );
    }

    #[test]
    fn disk_protection_and_encryption_states_are_told_apart() {
        // (protection status, conversion status, expected protection, expected progress)
        let cases = [
            (
                "1",
                "1",
                DiskProtection::Protected,
                EncryptionProgress::Complete,
            ),
            (
                "1",
                "2",
                DiskProtection::Protected,
                EncryptionProgress::InProgress,
            ),
            (
                "0",
                "1",
                DiskProtection::Suspended,
                EncryptionProgress::Complete,
            ),
            (
                "0",
                "4",
                DiskProtection::Unprotected,
                EncryptionProgress::Paused,
            ),
            (
                "0",
                "2",
                DiskProtection::Unprotected,
                EncryptionProgress::InProgress,
            ),
            (
                "0",
                "0",
                DiskProtection::Unprotected,
                EncryptionProgress::NotReported,
            ),
            (
                "0",
                "3",
                DiskProtection::Unprotected,
                EncryptionProgress::Decrypting,
            ),
            (
                "2",
                "1",
                DiskProtection::NotReported,
                EncryptionProgress::Complete,
            ),
            (
                "1",
                "null",
                DiskProtection::Protected,
                EncryptionProgress::NotReported,
            ),
            (
                "null",
                "null",
                DiskProtection::NotReported,
                EncryptionProgress::NotReported,
            ),
            (
                "0",
                "null",
                DiskProtection::NotReported,
                EncryptionProgress::NotReported,
            ),
        ];
        for (protection, conversion, expected_protection, expected_progress) in cases {
            let disk =
                format!(r#"{{"protection_status":{protection},"conversion_status":{conversion}}}"#);
            assert_eq!(
                snapshot_with(&disk, CLEAR_UPDATE).disk,
                Probe::Observed(DiskState {
                    protection: expected_protection,
                    progress: expected_progress,
                }),
                "protection {protection}, conversion {conversion}"
            );
        }
    }

    #[test]
    fn a_disk_status_outside_the_documented_range_is_a_failed_read() {
        for disk in [
            r#"{"protection_status":7,"conversion_status":1}"#,
            r#"{"protection_status":1,"conversion_status":9}"#,
        ] {
            assert_eq!(
                snapshot_with(disk, CLEAR_UPDATE).disk,
                Probe::Gap(EvidenceGap::Failed),
                "{disk}"
            );
        }
    }

    #[test]
    fn missing_denied_and_failed_disk_reads_stay_separate() {
        let missing = snapshot_with(r#"{"error":"missing"}"#, CLEAR_UPDATE);
        assert_eq!(
            missing.disk,
            Probe::Gap(EvidenceGap::Missing),
            "no encryption support is missing, not failed"
        );
        assert_eq!(
            snapshot_with(r#"{"error":"denied"}"#, CLEAR_UPDATE).disk,
            Probe::Gap(EvidenceGap::AccessDenied)
        );
        let failed = snapshot_with(r#"{"error":"failed"}"#, CLEAR_UPDATE);
        assert_eq!(failed.disk, Probe::Gap(EvidenceGap::Failed));
        assert!(matches!(failed.host, Probe::Observed(_)));
    }

    #[test]
    fn a_pending_restart_keeps_its_assessment_time() {
        let snapshot = snapshot_with(
            DISK_ENCRYPTED,
            r#"{"reboot_required":true,"last_search_utc":"2026-12-14T09:00:00Z"}"#,
        );
        assert_eq!(
            snapshot.update,
            Probe::Observed(UpdateState {
                restart_required: true,
                assessed_at: Some(utc("2026-12-14T09:00:00Z")),
            })
        );
    }

    #[test]
    fn a_null_restart_flag_is_a_failed_read_and_not_a_clear_restart() {
        let snapshot = snapshot_with(
            DISK_ENCRYPTED,
            r#"{"reboot_required":null,"last_search_utc":"2026-12-14T09:00:00Z"}"#,
        );
        assert_eq!(snapshot.update, Probe::Gap(EvidenceGap::Failed));
    }

    #[test]
    fn a_null_assessment_time_is_not_reported_and_is_not_a_failed_read() {
        let snapshot = snapshot_with(
            DISK_ENCRYPTED,
            r#"{"reboot_required":false,"last_search_utc":null}"#,
        );
        assert_eq!(
            snapshot.update,
            Probe::Observed(UpdateState {
                restart_required: false,
                assessed_at: None,
            })
        );
    }

    #[test]
    fn a_zero_assessment_date_means_that_no_search_has_succeeded() {
        let snapshot = snapshot_with(
            DISK_ENCRYPTED,
            r#"{"reboot_required":false,"last_search_utc":"1899-12-30T00:00:00.0000000Z"}"#,
        );
        assert_eq!(
            snapshot.update,
            Probe::Observed(UpdateState {
                restart_required: false,
                assessed_at: None,
            })
        );
    }

    #[test]
    fn an_assessment_time_with_an_offset_is_kept_in_utc() {
        let snapshot = snapshot_with(
            DISK_ENCRYPTED,
            r#"{"reboot_required":false,"last_search_utc":"2026-12-14T04:00:00-05:00"}"#,
        );
        assert_eq!(
            snapshot.update,
            Probe::Observed(UpdateState {
                restart_required: false,
                assessed_at: Some(utc("2026-12-14T09:00:00Z")),
            })
        );
    }

    #[test]
    fn a_malformed_assessment_time_is_a_failed_read() {
        let snapshot = snapshot_with(
            DISK_ENCRYPTED,
            r#"{"reboot_required":false,"last_search_utc":"yesterday"}"#,
        );
        assert_eq!(snapshot.update, Probe::Gap(EvidenceGap::Failed));
    }

    #[test]
    fn the_script_reads_only_the_operating_system_volume_with_two_get_methods() {
        let methods: Vec<&str> = SCRIPT
            .split("-MethodName ")
            .skip(1)
            .map(|rest| rest.split_whitespace().next().unwrap_or_default())
            .collect();
        assert_eq!(methods, ["GetProtectionStatus", "GetConversionStatus"]);
        assert!(
            SCRIPT.contains("Win32_EncryptableVolume -Filter $filter -Property DriveLetter"),
            "only the operating system volume is read"
        );
    }

    #[test]
    fn the_script_never_reads_recovery_key_material() {
        let lower = SCRIPT.to_ascii_lowercase();
        for term in [
            "keyprotector",
            "recoverypassword",
            "recoverykey",
            "getkeyprotectors",
            "get-bitlockervolume",
            "manage-bde",
            "bitlocker",
        ] {
            assert!(!lower.contains(term), "script must not contain {term}");
        }
    }

    #[test]
    fn the_script_never_starts_an_update_search_or_download() {
        let lower = SCRIPT.to_ascii_lowercase();
        for term in [
            "detectnow",
            ".search(",
            "usoclient",
            "wuauclt",
            "downloadupdate",
            "installupdate",
            "updatesession",
        ] {
            assert!(!lower.contains(term), "script must not contain {term}");
        }
        assert!(SCRIPT.contains("RebootRequired"));
        assert!(SCRIPT.contains("LastSearchSuccessDate"));
        assert!(SCRIPT.contains("Microsoft.Update.SystemInfo"));
        assert!(SCRIPT.contains("Microsoft.Update.AutoUpdate"));
    }

    #[test]
    fn the_script_maps_a_missing_com_class_to_missing_and_not_to_failed() {
        assert!(
            SCRIPT.contains("-2147221164"),
            "REGDB_E_CLASSNOTREG must map to missing"
        );
        assert!(SCRIPT.contains("error = 'missing'"));
        assert!(
            SCRIPT.contains("-2147024891"),
            "access denied must stay denied"
        );
    }

    #[test]
    fn a_snapshot_is_reused_until_it_is_invalidated() {
        let cache = SnapshotCache::new();
        let reads = std::cell::Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            NativeSnapshot::all_gaps(EvidenceGap::Failed)
        };
        cache.get_or_read(read);
        cache.get_or_read(read);
        assert_eq!(reads.get(), 1, "the second check reuses the first read");
        cache.invalidate();
        cache.get_or_read(read);
        assert_eq!(reads.get(), 2, "a policy change must force a new read");
    }

    #[test]
    fn a_read_that_straddles_an_invalidation_is_not_cached() {
        let cache = SnapshotCache::new();
        cache.get_or_read(|| {
            cache.invalidate();
            NativeSnapshot::all_gaps(EvidenceGap::Failed)
        });
        let reads = std::cell::Cell::new(0);
        cache.get_or_read(|| {
            reads.set(reads.get() + 1);
            NativeSnapshot::all_gaps(EvidenceGap::Failed)
        });
        assert_eq!(
            reads.get(),
            1,
            "the earlier read predates the policy change"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn this_build_reports_every_probe_as_not_implemented() {
        assert_eq!(
            current(),
            NativeSnapshot::all_gaps(EvidenceGap::NotImplemented)
        );
    }

    /// Run only by the native Windows CI job, on a runner whose edition and build it knows.
    ///
    /// The job sets `ZORVA_EXPECT_WINDOWS_EDITION` to `Server`, `Home`, `Pro` or `Enterprise`,
    /// and `ZORVA_EXPECT_WINDOWS_BUILD` to the build number that it read from the registry.
    #[cfg(windows)]
    #[test]
    #[ignore = "reads the real Windows state; run only by the native Windows CI job"]
    fn native_reader_matches_the_runner_edition_and_build() {
        let expected_edition = std::env::var("ZORVA_EXPECT_WINDOWS_EDITION")
            .expect("set ZORVA_EXPECT_WINDOWS_EDITION on the native runner");
        let expected_build: u32 = std::env::var("ZORVA_EXPECT_WINDOWS_BUILD")
            .expect("set ZORVA_EXPECT_WINDOWS_BUILD on the native runner")
            .parse()
            .expect("build number");
        let edition = match expected_edition.as_str() {
            "Server" => WindowsEdition::Server,
            "Home" => WindowsEdition::Home,
            "Pro" => WindowsEdition::Pro,
            "Enterprise" => WindowsEdition::Enterprise,
            other => panic!("unknown expected edition {other}"),
        };
        let snapshot = current();
        assert_eq!(
            snapshot.host,
            Probe::Observed(WindowsHost {
                edition,
                build: expected_build,
            }),
            "{snapshot:?}"
        );
        let details = super::agent_details(zorva_core::Platform::Windows, Some(&snapshot))
            .expect("native Windows inventory");
        assert_eq!(details.build, Some(expected_build));
        assert!(details.edition.is_some() && details.revision.is_some());
        assert_eq!(details.architecture.as_deref(), Some("x64"));
        assert!(details.enforcement_capabilities.is_empty());
        // The disk and restart probes must read the runner or give a stated gap. Never NotImplemented.
        assert_ne!(
            snapshot.disk,
            Probe::Gap(EvidenceGap::NotImplemented),
            "{snapshot:?}"
        );
        assert_ne!(
            snapshot.update,
            Probe::Gap(EvidenceGap::NotImplemented),
            "{snapshot:?}"
        );
        if edition == WindowsEdition::Server {
            for check in &zorva_core::windows_baseline::BASELINE_CHECKS {
                let verdict = crate::windows_baseline::evaluate_check(
                    check.id,
                    &crate::windows_baseline::NativeEvidence,
                )
                .expect("baseline check");
                assert_eq!(
                    verdict.status,
                    zorva_core::CheckStatus::NotApplicable,
                    "{}",
                    check.id
                );
            }
        }
    }
}

#[cfg(test)]
mod agent_identity_tests {
    use super::*;
    use chrono::TimeZone as _;
    use zorva_core::{AGENT_PROTOCOL_VERSION, CAPABILITY_CHECKS_EVALUATE, Platform};

    /// Windows 10 Enterprise LTSC 2021 (build 19044). `EnterpriseS` is the raw edition ID.
    const LTSC: &str = r#"{"host":{"edition_id":"EnterpriseS","installation_type":"Client","build":"19044","ubr":4946,"architecture":"AMD64"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":1},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":null}}"#;

    fn observed() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, 9, 0, 0).unwrap()
    }

    fn snapshot_at(text: &str) -> NativeSnapshot {
        let mut snapshot = parse_snapshot(text);
        snapshot.observed_at = Some(observed());
        snapshot
    }

    #[test]
    fn host_identity_keeps_the_raw_edition_id_revision_and_architecture() {
        let snapshot = snapshot_at(LTSC);

        assert_eq!(
            snapshot.identity,
            Some(HostIdentity {
                edition_id: "EnterpriseS".to_owned(),
                build: 19044,
                revision: Some(4946),
                architecture: Some("x64".to_owned()),
            })
        );
    }

    #[test]
    fn baseline_host_probe_is_unchanged_by_the_identity_fields() {
        // EnterpriseS is not a qualified baseline edition, so the baseline still reports it
        // as unrecognized, exactly as before the identity fields existed.
        assert_eq!(
            parse_snapshot(LTSC).host,
            Probe::Observed(WindowsHost {
                edition: WindowsEdition::Unrecognized,
                build: 19044,
            })
        );
    }

    #[test]
    fn missing_revision_and_architecture_stay_absent() {
        let text = LTSC
            .replace(r#""ubr":4946"#, r#""ubr":null"#)
            .replace(r#","architecture":"AMD64""#, "");
        let snapshot = snapshot_at(&text);

        let identity = snapshot.identity.expect("identity still observed");
        assert_eq!(identity.revision, None);
        assert_eq!(identity.architecture, None);
    }

    #[test]
    fn unknown_architecture_text_is_not_reported() {
        let text = LTSC.replace(r#""architecture":"AMD64""#, r#""architecture":"IA64""#);

        assert_eq!(
            snapshot_at(&text).identity.and_then(|i| i.architecture),
            None
        );
    }

    #[test]
    fn architecture_labels_map_the_three_supported_processors() {
        assert_eq!(architecture_label("AMD64"), Some("x64"));
        assert_eq!(architecture_label("ARM64"), Some("arm64"));
        assert_eq!(architecture_label("x86"), Some("x86"));
        assert_eq!(architecture_label("IA64"), None);
        assert_eq!(architecture_label(""), None);
    }

    #[test]
    fn failed_host_section_gives_no_identity() {
        let text = LTSC.replace(
            r#""host":{"edition_id":"EnterpriseS","installation_type":"Client","build":"19044","ubr":4946,"architecture":"AMD64"}"#,
            r#""host":{"error":"failed"}"#,
        );

        assert!(snapshot_at(&text).identity.is_none());
    }

    #[test]
    fn windows_snapshot_becomes_report_only_agent_details_with_the_read_time() {
        let snapshot = snapshot_at(LTSC);

        let details = agent_details(Platform::Windows, Some(&snapshot))
            .expect("a Windows snapshot with a host identity gives details");

        assert_eq!(details.protocol_version, AGENT_PROTOCOL_VERSION);
        assert_eq!(details.observed_at, observed());
        assert_eq!(details.edition.as_deref(), Some("EnterpriseS"));
        assert_eq!(details.build, Some(19044));
        assert_eq!(details.revision, Some(4946));
        assert_eq!(details.architecture.as_deref(), Some("x64"));
        assert_eq!(
            details.report_capabilities,
            BTreeSet::from([CAPABILITY_CHECKS_EVALUATE.to_owned()])
        );
        assert!(
            details.enforcement_capabilities.is_empty(),
            "the Windows agent advertises no enforcement"
        );
        assert_eq!(details.validate(), Ok(()));
    }

    #[test]
    fn non_windows_platform_sends_no_agent_details() {
        let snapshot = snapshot_at(LTSC);

        assert_eq!(agent_details(Platform::Fedora, Some(&snapshot)), None);
        assert_eq!(agent_details(Platform::Hatos, Some(&snapshot)), None);
    }

    #[test]
    fn missing_snapshot_sends_no_agent_details() {
        assert_eq!(agent_details(Platform::Windows, None), None);
    }

    #[test]
    fn missing_observation_time_sends_no_agent_details() {
        let mut snapshot = parse_snapshot(LTSC);
        snapshot.observed_at = None;

        assert_eq!(agent_details(Platform::Windows, Some(&snapshot)), None);
    }

    #[test]
    fn invalid_edition_label_is_omitted_and_the_rest_is_still_sent() {
        let text = LTSC.replace(
            r#""edition_id":"EnterpriseS""#,
            r#""edition_id":"Enter prise!""#,
        );
        let snapshot = snapshot_at(&text);

        let details = agent_details(Platform::Windows, Some(&snapshot))
            .expect("details still sent without the edition label");

        assert_eq!(details.edition, None);
        assert_eq!(details.build, Some(19044));
        assert_eq!(details.validate(), Ok(()));
    }
}

#[cfg(test)]
mod firewall_control_tests {
    use super::*;

    /// Healthy baseline sections. The firewall probe is separate and is not part of them.
    const BASE: &str = r#"{"host":{"edition_id":"Professional","installation_type":"Client","build":"22631"},"firewall":{"domain":true,"private":true,"public":true},"defender":{"mode":"Normal","realtime":true,"antivirus":true,"signature_age_days":1},"disk":{"protection_status":1,"conversion_status":1},"update":{"reboot_required":false,"last_search_utc":"2026-12-14T09:00:00Z"}}"#;

    /// A control section with every profile consistent, Private current and no domain join.
    fn consistent(profiles: &str) -> String {
        format!(
            r#"{{"current_profile_types":2,"local_policy_modify":0,"domain_joined":false,"other_management":false,"profiles":{profiles}}}"#
        )
    }

    fn rows(active: &str, persistent: &str, gpo: &str, rules: u32) -> String {
        format!(
            r#"[{{"name":"Domain","active":{active},"persistent":{persistent},"gpo":{gpo},"inbound_allow_rules":{rules}}},{{"name":"Private","active":{active},"persistent":{persistent},"gpo":{gpo},"inbound_allow_rules":{rules}}},{{"name":"Public","active":{active},"persistent":{persistent},"gpo":{gpo},"inbound_allow_rules":{rules}}}]"#
        )
    }

    fn facts_of(text: &str) -> Vec<ProfileFacts> {
        match parse_firewall_control(text) {
            Probe::Observed(facts) => facts,
            Probe::Gap(gap) => panic!("expected facts, got {gap:?}"),
        }
    }

    #[test]
    fn the_firewall_script_is_read_only_and_the_baseline_script_is_unchanged() {
        for write in [
            "Set-NetFirewall",
            "Enable-NetFirewall",
            "Disable-NetFirewall",
            "New-NetFirewallRule",
            "Remove-NetFirewall",
            "Set-ItemProperty",
            "New-ItemProperty",
            "Remove-Item",
        ] {
            assert!(
                !FIREWALL_CONTROL_SCRIPT.contains(write),
                "{write} must not appear"
            );
        }
        assert!(FIREWALL_CONTROL_SCRIPT.contains("-PolicyStore ActiveStore"));
        assert!(FIREWALL_CONTROL_SCRIPT.contains("-PolicyStore PersistentStore"));
        assert!(
            FIREWALL_CONTROL_SCRIPT
                .contains("IsDeviceRegisteredWithManagement([ref]$registered, 0, [IntPtr]::Zero)")
        );
        assert!(!FIREWALL_CONTROL_SCRIPT.contains("ProviderID"));
        assert!(!SCRIPT.contains("firewall_control"));
        assert!(SCRIPT.ends_with(
            "@{ host = $hostInfo; firewall = $firewall; defender = $defender; disk = $disk; update = $update } | ConvertTo-Json -Compress -Depth 4\n"
        ));
    }

    #[test]
    fn each_profile_gets_its_own_row_and_the_current_profile_bit() {
        let facts = facts_of(&consistent(&rows(r#""False""#, r#""False""#, "false", 3)));
        assert_eq!(
            facts.iter().map(|f| f.profile).collect::<Vec<_>>(),
            vec![
                FirewallProfile::Domain,
                FirewallProfile::Private,
                FirewallProfile::Public
            ]
        );
        assert_eq!(facts[0].is_current_profile, Some(false));
        assert_eq!(facts[1].is_current_profile, Some(true));
        assert_eq!(facts[2].is_current_profile, Some(false));
        assert!(facts.iter().all(|f| f.active_enabled == Some(false)));
        assert!(facts.iter().all(|f| f.persistent_enabled == Some(false)));
        assert!(facts.iter().all(|f| f.inbound_allow_rules == Some(3)));
        assert!(
            facts
                .iter()
                .all(|f| f.local_policy_modify == Some(LocalPolicyModify::Allowed))
        );
        assert!(
            facts
                .iter()
                .all(|f| f.group_policy_controlled == Some(false))
        );
        assert!(facts.iter().all(|f| f.other_management == Some(false)));
    }

    #[test]
    fn a_not_configured_store_value_is_unknown_and_never_off() {
        let facts = facts_of(&consistent(&rows(
            r#""NotConfigured""#,
            r#""False""#,
            "false",
            0,
        )));
        assert!(facts.iter().all(|f| f.active_enabled.is_none()));
        assert!(facts.iter().all(|f| f.persistent_enabled == Some(false)));
    }

    #[test]
    fn a_null_gpo_value_is_unknown_and_a_domain_join_counts_as_group_policy() {
        let unknown = facts_of(&consistent(&rows(r#""False""#, r#""False""#, "null", 0)));
        assert!(unknown.iter().all(|f| f.group_policy_controlled.is_none()));

        let joined = r#"{"current_profile_types":2,"local_policy_modify":0,"domain_joined":true,"other_management":false,"profiles":"#.to_owned()
            + &rows(r#""False""#, r#""False""#, "false", 0)
            + "}";
        let facts = facts_of(&joined);
        assert!(
            facts
                .iter()
                .all(|f| f.group_policy_controlled == Some(true))
        );
    }

    #[test]
    fn local_policy_codes_map_to_typed_values_and_unknown_codes_are_kept() {
        for (code, expected) in [
            (0, LocalPolicyModify::Allowed),
            (1, LocalPolicyModify::GroupPolicyOverride),
            (2, LocalPolicyModify::InboundBlocked),
            (9, LocalPolicyModify::Unrecognized),
        ] {
            let control = format!(
                r#"{{"current_profile_types":2,"local_policy_modify":{code},"domain_joined":false,"other_management":true,"profiles":{}}}"#,
                rows(r#""False""#, r#""False""#, "false", 0)
            );
            let facts = facts_of(&control);
            assert!(
                facts
                    .iter()
                    .all(|f| f.local_policy_modify == Some(expected))
            );
            assert!(facts.iter().all(|f| f.other_management == Some(true)));
        }
    }

    #[test]
    fn a_missing_profile_row_fails_the_whole_section() {
        let partial = r#"[{"name":"Domain","active":"False","persistent":"False","gpo":false,"inbound_allow_rules":0},{"name":"Private","active":"False","persistent":"False","gpo":false,"inbound_allow_rules":0}]"#;
        assert_eq!(
            parse_firewall_control(&consistent(partial)),
            Probe::Gap(EvidenceGap::Failed)
        );
    }

    #[test]
    fn a_missing_top_level_value_fails_the_section_only() {
        let no_profile_types =
            r#"{"local_policy_modify":0,"domain_joined":false,"other_management":false,"profiles":"#
                .to_owned()
                + &rows(r#""False""#, r#""False""#, "false", 0) + "}";
        assert_eq!(
            parse_firewall_control(&no_profile_types),
            Probe::Gap(EvidenceGap::Failed)
        );
    }

    #[test]
    fn a_denied_control_read_is_an_access_gap_and_leaves_the_baseline_observed() {
        assert_eq!(
            parse_firewall_control(r#"{"error":"denied"}"#),
            Probe::Gap(EvidenceGap::AccessDenied)
        );
        let snapshot = parse_snapshot(BASE);
        assert!(matches!(snapshot.firewall, Probe::Observed(_)));
        assert!(matches!(snapshot.update, Probe::Observed(_)));
    }

    #[test]
    fn a_firewall_control_key_in_baseline_output_does_not_change_the_baseline() {
        let open = BASE.strip_suffix('}').expect("object");
        let extra = format!(r#"{open},"firewall_control":{{"error":"denied"}}}}"#);
        let snapshot = parse_snapshot(&extra);
        assert!(matches!(snapshot.firewall, Probe::Observed(_)));
        assert!(matches!(snapshot.defender, Probe::Observed(_)));
        assert_eq!(snapshot, parse_snapshot(BASE));
    }

    #[test]
    fn malformed_control_output_is_a_gap_and_never_a_guess() {
        assert_eq!(
            parse_firewall_control(r#"{"unexpected":true}"#),
            Probe::Gap(EvidenceGap::Failed)
        );
        assert_eq!(
            parse_firewall_control("not json"),
            Probe::Gap(EvidenceGap::Failed)
        );
    }
}
