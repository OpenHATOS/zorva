//! Extended Windows workstation hardening checks in report mode (`windows.*` checks, `#88`).
//!
//! Complements [`crate::windows_baseline`] with ten additional checks covering UAC, `SMBv1`,
//! SMB signing, RDP NLA, LSA Protection (`RunAsPPL`), Windows Update policy, Security Event Log,
//! Windows Time (`W32Time`), USB mass storage (`USBSTOR`), and machine inactivity screen lock.
//!
//! Every check follows the same fail-closed rules as the Windows baseline:
//! - Missing or unreadable evidence yields [`CheckStatus::Unknown`], never [`CheckStatus::Pass`].
//! - Unqualified editions (such as Windows Server) or builds yield [`CheckStatus::NotApplicable`].
//! - Summaries are fixed English strings; localized Windows provider output is never copied.
//! - The probes are strictly read-only and contain no `unsafe` code.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[cfg(any(windows, test))]
use serde::Deserialize;
use zorva_core::windows_baseline::{
    AUDIT_LOGGING_ENABLED, HARDENING_CHECKS, LSASS_PROTECTED, RDP_NLA_REQUIRED, SCREENLOCK_ENABLED,
    SMB_SIGNING_REQUIRED, SMBV1_DISABLED, TIME_SYNCED, UAC_ENABLED, UPDATES_AUTOMATIC,
    USB_STORAGE_RESTRICTED, WindowsEdition, WindowsHost, hardening_definitions,
};
use zorva_core::{
    CheckDefinition, CheckId, CheckMode, CheckResult, CheckStatus, EnforcementOutcome, ParamValue,
};

use crate::checks::{CheckContext, CheckFuture, CheckProvider};
use crate::windows_baseline::{EvidenceGap, Probe};

/// Minimum Security Event Log maximum size in bytes (32 MiB).
pub const MIN_SECURITY_LOG_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum allowed machine inactivity screen lock timeout in seconds (15 minutes).
pub const MAX_SCREENLOCK_TIMEOUT_SECS: u32 = 900;
/// Snapshot cache TTL so all ten checks share one read-only probe run.
const SNAPSHOT_TTL: Duration = Duration::from_secs(10);

/// UAC registry posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UacState {
    /// `EnableLUA` equals 1.
    pub enable_lua: bool,
    /// `ConsentPromptBehaviorAdmin` is non-zero (prompts rather than silently elevating).
    pub consent_prompt_admin: u32,
    /// `PromptOnSecureDesktop` equals 1.
    pub secure_desktop: bool,
}

/// SMB protocol posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmbState {
    /// Whether `SMBv1` is disabled (`SMB1 == 0` or feature/driver absent/disabled).
    pub smbv1_disabled: bool,
    /// Whether SMB server requires security signatures (`RequireSecuritySignature == 1`).
    pub server_signing_required: bool,
    /// Whether SMB client requires security signatures (`RequireSecuritySignature == 1`).
    pub client_signing_required: bool,
}

/// Remote Desktop posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdpState {
    /// `fDenyTSConnections == 1` means RDP is disabled.
    pub rdp_disabled: bool,
    /// `UserAuthentication == 1` means Network Level Authentication is required.
    pub nla_required: bool,
}

/// Windows Security Event Log posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLogState {
    /// Whether the Security log is enabled.
    pub enabled: bool,
    /// Configured maximum log size in bytes.
    pub max_size_bytes: u64,
}

/// Complete snapshot of extended Windows hardening probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardeningSnapshot {
    /// Edition and build of the Windows host.
    pub host: Probe<WindowsHost>,
    /// User Account Control settings.
    pub uac: Probe<UacState>,
    /// `SMBv1` and SMB signing settings.
    pub smb: Probe<SmbState>,
    /// Remote Desktop and NLA settings.
    pub rdp: Probe<RdpState>,
    /// Whether `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL` is 1 or 2.
    pub lsass_ppl: Probe<bool>,
    /// Whether Windows Update policy leaves automatic updates enabled (`NoAutoUpdate != 1`).
    pub auto_updates_enabled: Probe<bool>,
    /// Security Event Log enabled state and maximum size.
    pub audit_log: Probe<AuditLogState>,
    /// Whether the `W32Time` service is running.
    pub time_service_running: Probe<bool>,
    /// Whether `USBSTOR` driver `Start` is 4 (Disabled).
    pub usb_storage_disabled: Probe<bool>,
    /// `InactivityTimeoutSecs` policy value (`None` when unset).
    pub screenlock_timeout_secs: Probe<Option<u32>>,
}

impl HardeningSnapshot {
    /// Returns a snapshot where every probe reports the same [`EvidenceGap`].
    #[must_use]
    pub const fn gap(gap: EvidenceGap) -> Self {
        Self {
            host: Probe::Gap(gap),
            uac: Probe::Gap(gap),
            smb: Probe::Gap(gap),
            rdp: Probe::Gap(gap),
            lsass_ppl: Probe::Gap(gap),
            auto_updates_enabled: Probe::Gap(gap),
            audit_log: Probe::Gap(gap),
            time_service_running: Probe::Gap(gap),
            usb_storage_disabled: Probe::Gap(gap),
            screenlock_timeout_secs: Probe::Gap(gap),
        }
    }
}

/// Source of extended Windows hardening observations.
pub trait HardeningEvidence: Send + Sync {
    /// Captures the current hardening snapshot.
    fn snapshot(&self) -> HardeningSnapshot;
}

/// Live Windows reader for [`HardeningEvidence`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeHardeningEvidence;

impl HardeningEvidence for NativeHardeningEvidence {
    fn snapshot(&self) -> HardeningSnapshot {
        current_snapshot()
    }
}

#[derive(Debug)]
struct CachedSnapshot {
    captured_at: Instant,
    snapshot: HardeningSnapshot,
}

static CACHE: Mutex<Option<CachedSnapshot>> = Mutex::new(None);

fn current_snapshot() -> HardeningSnapshot {
    {
        let guard = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = guard.as_ref()
            && entry.captured_at.elapsed() < SNAPSHOT_TTL
        {
            return entry.snapshot.clone();
        }
    }
    let fresh = read_native_snapshot();
    let mut guard = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    *guard = Some(CachedSnapshot {
        captured_at: Instant::now(),
        snapshot: fresh.clone(),
    });
    fresh
}

#[cfg(not(windows))]
fn read_native_snapshot() -> HardeningSnapshot {
    HardeningSnapshot::gap(EvidenceGap::NotImplemented)
}

#[cfg(windows)]
fn read_native_snapshot() -> HardeningSnapshot {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    let host = crate::windows_native::current().host;
    let utf16: Vec<u8> = HARDENING_SCRIPT
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let encoded = STANDARD.encode(utf16);
    let root = std::env::var_os("SystemRoot")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let ps_path = root
        .join("System32")
        .join(r"WindowsPowerShell\v1.0\powershell.exe");
    let output = Command::new(ps_path)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    let Ok(output) = output else {
        let mut snap = HardeningSnapshot::gap(EvidenceGap::Failed);
        snap.host = host;
        return snap;
    };
    if !output.status.success() {
        let mut snap = HardeningSnapshot::gap(EvidenceGap::Failed);
        snap.host = host;
        return snap;
    }
    let Ok(text) = String::from_utf8(output.stdout) else {
        let mut snap = HardeningSnapshot::gap(EvidenceGap::Failed);
        snap.host = host;
        return snap;
    };
    parse_hardening_json(&text, host)
}

#[cfg(windows)]
const HARDENING_SCRIPT: &str = r"
$ErrorActionPreference = 'Stop'
function Get-Section([scriptblock]$read) {
    try {
        & $read
    } catch {
        if ($_.Exception.HResult -eq -2147024891) { return @{ error = 'denied' } }
        return @{ error = 'failed' }
    }
}
function Get-RegValue([string]$path, [string]$name) {
    if (-not (Test-Path $path)) { return $null }
    $props = Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue
    if ($null -eq $props) { return $null }
    return $props.$name
}
$uac = Get-Section {
    $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    @{
        enable_lua = Get-RegValue $p 'EnableLUA'
        consent_prompt_admin = Get-RegValue $p 'ConsentPromptBehaviorAdmin'
        secure_desktop = Get-RegValue $p 'PromptOnSecureDesktop'
    }
}
$smb = Get-Section {
    $srv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $cli = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    $mrx = 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'
    @{
        smb1_param = Get-RegValue $srv 'SMB1'
        mrxsmb10_start = Get-RegValue $mrx 'Start'
        server_signing = Get-RegValue $srv 'RequireSecuritySignature'
        client_signing = Get-RegValue $cli 'RequireSecuritySignature'
    }
}
$rdp = Get-Section {
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $tcp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    @{
        deny_ts = Get-RegValue $ts 'fDenyTSConnections'
        user_auth = Get-RegValue $tcp 'UserAuthentication'
    }
}
$lsass = Get-Section {
    @{ run_as_ppl = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL' }
}
$updates = Get-Section {
    @{ no_auto_update = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' }
}
$audit = Get-Section {
    $log = Get-WinEvent -ListLog Security -ErrorAction Stop
    @{
        enabled = [bool]$log.IsEnabled
        max_size_bytes = [uint64]$log.MaximumSizeInBytes
    }
}
$time = Get-Section {
    $svc = Get-Service -Name W32Time -ErrorAction Stop
    @{ running = ($svc.Status -eq 'Running') }
}
$usb = Get-Section {
    @{ start = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' 'Start' }
}
$screenlock = Get-Section {
    @{ timeout = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' }
}
@{
    uac = $uac
    smb = $smb
    rdp = $rdp
    lsass = $lsass
    updates = $updates
    audit = $audit
    time = $time
    usb = $usb
    screenlock = $screenlock
} | ConvertTo-Json -Depth 4 -Compress
";

#[cfg(any(windows, test))]
#[derive(Deserialize)]
struct RawHardening {
    uac: Option<serde_json::Value>,
    smb: Option<serde_json::Value>,
    rdp: Option<serde_json::Value>,
    lsass: Option<serde_json::Value>,
    updates: Option<serde_json::Value>,
    audit: Option<serde_json::Value>,
    time: Option<serde_json::Value>,
    usb: Option<serde_json::Value>,
    screenlock: Option<serde_json::Value>,
}

#[cfg(any(windows, test))]
fn section_error(val: &serde_json::Value) -> Option<EvidenceGap> {
    let err = val.get("error")?.as_str()?;
    Some(match err {
        "denied" => EvidenceGap::AccessDenied,
        "missing" => EvidenceGap::Missing,
        _ => EvidenceGap::Failed,
    })
}

#[cfg(any(windows, test))]
fn u32_field(val: &serde_json::Value, key: &str) -> Option<u32> {
    val.get(key)
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

/// Parses the JSON output from the Windows hardening probe script into a typed [`HardeningSnapshot`].
#[cfg(any(windows, test))]
#[expect(
    clippy::too_many_lines,
    reason = "parses all nine independent hardening probe sections in one flat pass"
)]
#[must_use]
pub fn parse_hardening_json(raw: &str, host: Probe<WindowsHost>) -> HardeningSnapshot {
    let Ok(parsed) = serde_json::from_str::<RawHardening>(raw.trim()) else {
        let mut snap = HardeningSnapshot::gap(EvidenceGap::Failed);
        snap.host = host;
        return snap;
    };

    let uac = parsed
        .uac
        .as_ref()
        .map_or(Probe::Gap(EvidenceGap::Failed), |v| {
            if let Some(gap) = section_error(v) {
                return Probe::Gap(gap);
            }
            let (Some(lua), Some(prompt), Some(desk)) = (
                u32_field(v, "enable_lua"),
                u32_field(v, "consent_prompt_admin"),
                u32_field(v, "secure_desktop"),
            ) else {
                return Probe::Gap(EvidenceGap::Failed);
            };
            Probe::Observed(UacState {
                enable_lua: lua == 1,
                consent_prompt_admin: prompt,
                secure_desktop: desk == 1,
            })
        });

    let smb = parsed
        .smb
        .as_ref()
        .map_or(Probe::Gap(EvidenceGap::Failed), |v| {
            if let Some(gap) = section_error(v) {
                return Probe::Gap(gap);
            }
            let smb1_param = u32_field(v, "smb1_param");
            let mrx_start = u32_field(v, "mrxsmb10_start");
            // SMBv1 is disabled when SMB1 == 0 or when mrxsmb10 is absent/disabled (Start == 4).
            let smbv1_disabled =
                smb1_param == Some(0) || mrx_start.is_none() || mrx_start == Some(4);
            let server_signing_required = u32_field(v, "server_signing") == Some(1);
            let client_signing_required = u32_field(v, "client_signing") == Some(1);
            Probe::Observed(SmbState {
                smbv1_disabled,
                server_signing_required,
                client_signing_required,
            })
        });

    let rdp = parsed
        .rdp
        .as_ref()
        .map_or(Probe::Gap(EvidenceGap::Failed), |v| {
            if let Some(gap) = section_error(v) {
                return Probe::Gap(gap);
            }
            let Some(deny) = u32_field(v, "deny_ts") else {
                return Probe::Gap(EvidenceGap::Failed);
            };
            let user_auth = u32_field(v, "user_auth").unwrap_or(0);
            Probe::Observed(RdpState {
                rdp_disabled: deny == 1,
                nla_required: user_auth == 1,
            })
        });

    let lsass_ppl = parsed
        .lsass
        .as_ref()
        .map_or(Probe::Gap(EvidenceGap::Failed), |v| {
            if let Some(gap) = section_error(v) {
                return Probe::Gap(gap);
            }
            let ppl = u32_field(v, "run_as_ppl").unwrap_or(0);
            Probe::Observed(ppl == 1 || ppl == 2)
        });

    let auto_updates_enabled =
        parsed
            .updates
            .as_ref()
            .map_or(Probe::Gap(EvidenceGap::Failed), |v| {
                if let Some(gap) = section_error(v) {
                    return Probe::Gap(gap);
                }
                Probe::Observed(u32_field(v, "no_auto_update") != Some(1))
            });

    let audit_log = parsed
        .audit
        .as_ref()
        .map_or(Probe::Gap(EvidenceGap::Failed), |v| {
            if let Some(gap) = section_error(v) {
                return Probe::Gap(gap);
            }
            let (Some(enabled), Some(max_size_bytes)) = (
                v.get("enabled").and_then(serde_json::Value::as_bool),
                v.get("max_size_bytes").and_then(serde_json::Value::as_u64),
            ) else {
                return Probe::Gap(EvidenceGap::Failed);
            };
            Probe::Observed(AuditLogState {
                enabled,
                max_size_bytes,
            })
        });

    let time_service_running = parsed
        .time
        .as_ref()
        .map_or(Probe::Gap(EvidenceGap::Failed), |v| {
            if let Some(gap) = section_error(v) {
                return Probe::Gap(gap);
            }
            v.get("running")
                .and_then(serde_json::Value::as_bool)
                .map_or(Probe::Gap(EvidenceGap::Failed), Probe::Observed)
        });

    let usb_storage_disabled = parsed
        .usb
        .as_ref()
        .map_or(Probe::Gap(EvidenceGap::Failed), |v| {
            if let Some(gap) = section_error(v) {
                return Probe::Gap(gap);
            }
            Probe::Observed(u32_field(v, "start") == Some(4))
        });

    let screenlock_timeout_secs =
        parsed
            .screenlock
            .as_ref()
            .map_or(Probe::Gap(EvidenceGap::Failed), |v| {
                if let Some(gap) = section_error(v) {
                    return Probe::Gap(gap);
                }
                Probe::Observed(u32_field(v, "timeout"))
            });

    HardeningSnapshot {
        host,
        uac,
        smb,
        rdp,
        lsass_ppl,
        auto_updates_enabled,
        audit_log,
        time_service_running,
        usb_storage_disabled,
        screenlock_timeout_secs,
    }
}

/// Evaluates one extended hardening check against `snapshot`.
#[expect(
    clippy::too_many_lines,
    reason = "single flat dispatch across the ten built-in Windows hardening checks"
)]
#[must_use]
pub fn evaluate_hardening_check(
    id: &str,
    snapshot: &HardeningSnapshot,
) -> Option<(CheckStatus, String)> {
    let def = HARDENING_CHECKS.iter().find(|check| check.id == id)?;
    match snapshot.host {
        Probe::Gap(_) => {
            return Some((
                CheckStatus::Unknown,
                "Windows edition and build could not be read.".to_owned(),
            ));
        }
        Probe::Observed(host) => {
            if matches!(host.edition, WindowsEdition::Server | WindowsEdition::SMode) {
                return Some((
                    CheckStatus::NotApplicable,
                    "This Windows edition is outside the workstation hardening pack.".to_owned(),
                ));
            }
            let edition_ok = def.applicability.editions.contains(&host.edition);
            let build_ok = def
                .applicability
                .builds
                .iter()
                .any(|range| (range.min..=range.max).contains(&host.build));
            if !edition_ok || !build_ok {
                return Some((
                    CheckStatus::Unknown,
                    "This Windows edition or build is not qualified for the hardening pack."
                        .to_owned(),
                ));
            }
        }
    }

    let result = match id {
        UAC_ENABLED => match snapshot.uac {
            Probe::Observed(u)
                if u.enable_lua && u.consent_prompt_admin > 0 && u.secure_desktop =>
            {
                (
                    CheckStatus::Pass,
                    "User Account Control is enabled with secure desktop prompts.".to_owned(),
                )
            }
            Probe::Observed(_) => (
                CheckStatus::Fail,
                "User Account Control or secure desktop prompting is weakened or disabled."
                    .to_owned(),
            ),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "User Account Control settings could not be read.".to_owned(),
            ),
        },
        SMBV1_DISABLED => match snapshot.smb {
            Probe::Observed(s) if s.smbv1_disabled => {
                (CheckStatus::Pass, "SMBv1 protocol is disabled.".to_owned())
            }
            Probe::Observed(_) => (CheckStatus::Fail, "SMBv1 protocol is enabled.".to_owned()),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "SMBv1 configuration could not be read.".to_owned(),
            ),
        },
        SMB_SIGNING_REQUIRED => match snapshot.smb {
            Probe::Observed(s) if s.server_signing_required && s.client_signing_required => (
                CheckStatus::Pass,
                "SMB client and server signing are required.".to_owned(),
            ),
            Probe::Observed(_) => (
                CheckStatus::Fail,
                "SMB signing is not required for both client and server.".to_owned(),
            ),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "SMB signing configuration could not be read.".to_owned(),
            ),
        },
        RDP_NLA_REQUIRED => match snapshot.rdp {
            Probe::Observed(r) if r.rdp_disabled => {
                (CheckStatus::Pass, "Remote Desktop is disabled.".to_owned())
            }
            Probe::Observed(r) if r.nla_required => (
                CheckStatus::Pass,
                "Remote Desktop requires Network Level Authentication.".to_owned(),
            ),
            Probe::Observed(_) => (
                CheckStatus::Fail,
                "Remote Desktop is enabled without Network Level Authentication.".to_owned(),
            ),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "Remote Desktop configuration could not be read.".to_owned(),
            ),
        },
        LSASS_PROTECTED => match snapshot.lsass_ppl {
            Probe::Observed(true) => (
                CheckStatus::Pass,
                "LSA Protection (RunAsPPL) is enabled.".to_owned(),
            ),
            Probe::Observed(false) => (
                CheckStatus::Fail,
                "LSA Protection (RunAsPPL) is not enabled.".to_owned(),
            ),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "LSA Protection status could not be read.".to_owned(),
            ),
        },
        UPDATES_AUTOMATIC => match snapshot.auto_updates_enabled {
            Probe::Observed(true) => (
                CheckStatus::Pass,
                "Automatic Windows Updates are not disabled by policy.".to_owned(),
            ),
            Probe::Observed(false) => (
                CheckStatus::Fail,
                "Automatic Windows Updates are disabled by policy (NoAutoUpdate).".to_owned(),
            ),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "Windows Update policy could not be read.".to_owned(),
            ),
        },
        AUDIT_LOGGING_ENABLED => match snapshot.audit_log {
            Probe::Observed(log)
                if log.enabled && log.max_size_bytes >= MIN_SECURITY_LOG_MAX_BYTES =>
            {
                (
                    CheckStatus::Pass,
                    "Security Event Log is enabled with at least 32 MiB maximum size.".to_owned(),
                )
            }
            Probe::Observed(_) => (
                CheckStatus::Fail,
                "Security Event Log is disabled or below the 32 MiB minimum size.".to_owned(),
            ),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "Security Event Log configuration could not be read.".to_owned(),
            ),
        },
        TIME_SYNCED => match snapshot.time_service_running {
            Probe::Observed(true) => (
                CheckStatus::Pass,
                "Windows Time service (W32Time) is running.".to_owned(),
            ),
            Probe::Observed(false) => (
                CheckStatus::Fail,
                "Windows Time service (W32Time) is not running.".to_owned(),
            ),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "Windows Time service status could not be read.".to_owned(),
            ),
        },
        USB_STORAGE_RESTRICTED => match snapshot.usb_storage_disabled {
            Probe::Observed(true) => (
                CheckStatus::Pass,
                "USB mass storage driver (USBSTOR) is disabled.".to_owned(),
            ),
            Probe::Observed(false) => (
                CheckStatus::Fail,
                "USB mass storage driver (USBSTOR) is enabled.".to_owned(),
            ),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "USB mass storage configuration could not be read.".to_owned(),
            ),
        },
        SCREENLOCK_ENABLED => match snapshot.screenlock_timeout_secs {
            Probe::Observed(Some(secs)) if (1..=MAX_SCREENLOCK_TIMEOUT_SECS).contains(&secs) => (
                CheckStatus::Pass,
                "Machine inactivity screen lock is configured within 15 minutes.".to_owned(),
            ),
            Probe::Observed(_) => (
                CheckStatus::Fail,
                "Machine inactivity screen lock is unset or exceeds 15 minutes.".to_owned(),
            ),
            Probe::Gap(_) => (
                CheckStatus::Unknown,
                "Machine inactivity screen lock policy could not be read.".to_owned(),
            ),
        },
        _ => return None,
    };
    Some(result)
}

/// [`CheckProvider`] implementing the ten extended Windows workstation hardening checks.
pub struct WindowsHardeningProvider {
    evidence: Arc<dyn HardeningEvidence>,
}

impl WindowsHardeningProvider {
    /// Creates a provider backed by `evidence`.
    #[must_use]
    pub fn new(evidence: Arc<dyn HardeningEvidence>) -> Self {
        Self { evidence }
    }
}

impl CheckProvider for WindowsHardeningProvider {
    fn definitions(&self) -> Vec<CheckDefinition> {
        hardening_definitions()
    }

    fn evaluate<'a>(
        &'a self,
        check_id: &'a CheckId,
        _params: &'a BTreeMap<String, ParamValue>,
        ctx: &'a CheckContext,
    ) -> CheckFuture<'a, Result<CheckResult, String>> {
        let evidence = Arc::clone(&self.evidence);
        let id = check_id.clone();
        let now = ctx.now();
        Box::pin(async move {
            let snapshot = tokio::task::spawn_blocking(move || evidence.snapshot())
                .await
                .unwrap_or_else(|_| HardeningSnapshot::gap(EvidenceGap::Failed));
            let (status, summary) = evaluate_hardening_check(id.as_str(), &snapshot)
                .unwrap_or_else(|| {
                    (
                        CheckStatus::Unknown,
                        "Unknown Windows hardening check.".to_owned(),
                    )
                });
            let remediation_hint = HARDENING_CHECKS
                .iter()
                .find(|check| check.id == id.as_str())
                .map(|check| check.remediation.to_owned());
            Ok(CheckResult {
                check_id: id,
                status,
                mode: CheckMode::Report,
                summary,
                details: None,
                remediation_hint,
                enforcement: EnforcementOutcome::NotAttempted,
                evaluated_at: now,
                duration_ms: 0,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pro_host() -> Probe<WindowsHost> {
        Probe::Observed(WindowsHost {
            edition: WindowsEdition::Pro,
            build: 26300,
        })
    }

    fn compliant_json() -> &'static str {
        r#"{
            "uac": {"enable_lua": 1, "consent_prompt_admin": 2, "secure_desktop": 1},
            "smb": {"smb1_param": 0, "mrxsmb10_start": 4, "server_signing": 1, "client_signing": 1},
            "rdp": {"deny_ts": 0, "user_auth": 1},
            "lsass": {"run_as_ppl": 1},
            "updates": {"no_auto_update": 0},
            "audit": {"enabled": true, "max_size_bytes": 67108864},
            "time": {"running": true},
            "usb": {"start": 4},
            "screenlock": {"timeout": 300}
        }"#
    }

    #[test]
    fn compliant_windows_pro_passes_all_ten_hardening_checks() {
        let snap = parse_hardening_json(compliant_json(), pro_host());
        for check in &HARDENING_CHECKS {
            let (status, _) = evaluate_hardening_check(check.id, &snap).expect("known check");
            assert_eq!(status, CheckStatus::Pass, "check {} should pass", check.id);
        }
    }

    #[test]
    fn noncompliant_settings_fail_every_hardening_check() {
        let raw = r#"{
            "uac": {"enable_lua": 0, "consent_prompt_admin": 0, "secure_desktop": 0},
            "smb": {"smb1_param": 1, "mrxsmb10_start": 2, "server_signing": 0, "client_signing": 0},
            "rdp": {"deny_ts": 0, "user_auth": 0},
            "lsass": {"run_as_ppl": 0},
            "updates": {"no_auto_update": 1},
            "audit": {"enabled": true, "max_size_bytes": 1048576},
            "time": {"running": false},
            "usb": {"start": 3},
            "screenlock": {"timeout": 1800}
        }"#;
        let snap = parse_hardening_json(raw, pro_host());
        for check in &HARDENING_CHECKS {
            let (status, _) = evaluate_hardening_check(check.id, &snap).expect("known check");
            assert_eq!(status, CheckStatus::Fail, "check {} should fail", check.id);
        }
    }

    #[test]
    fn gaps_never_pass_and_windows_server_is_not_applicable() {
        let gap_snap = HardeningSnapshot::gap(EvidenceGap::AccessDenied);
        for check in &HARDENING_CHECKS {
            let (status, _) = evaluate_hardening_check(check.id, &gap_snap).expect("known check");
            assert_eq!(status, CheckStatus::Unknown);
        }

        let server_host = Probe::Observed(WindowsHost {
            edition: WindowsEdition::Server,
            build: 26100,
        });
        let server_snap = parse_hardening_json(compliant_json(), server_host);
        for check in &HARDENING_CHECKS {
            let (status, _) =
                evaluate_hardening_check(check.id, &server_snap).expect("known check");
            assert_eq!(status, CheckStatus::NotApplicable);
        }
    }

    #[test]
    fn denied_section_only_affects_its_own_checks() {
        let raw = r#"{
            "uac": {"error": "denied"},
            "smb": {"smb1_param": 0, "mrxsmb10_start": 4, "server_signing": 1, "client_signing": 1},
            "rdp": {"deny_ts": 1, "user_auth": 0},
            "lsass": {"run_as_ppl": 2},
            "updates": {"no_auto_update": null},
            "audit": {"enabled": true, "max_size_bytes": 33554432},
            "time": {"running": true},
            "usb": {"start": 4},
            "screenlock": {"timeout": 900}
        }"#;
        let snap = parse_hardening_json(raw, pro_host());
        assert_eq!(
            evaluate_hardening_check(UAC_ENABLED, &snap).unwrap().0,
            CheckStatus::Unknown
        );
        assert_eq!(
            evaluate_hardening_check(RDP_NLA_REQUIRED, &snap).unwrap().0,
            CheckStatus::Pass
        );
        assert_eq!(
            evaluate_hardening_check(LSASS_PROTECTED, &snap).unwrap().0,
            CheckStatus::Pass
        );
    }
}
