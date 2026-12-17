//! Windows software inventory, pending update advisories (TVM) and patch remediation (`#89`).
//!
//! Collects installed machine-wide Win32/MSI software from the Windows Uninstall registry hives
//! and cached pending updates from the Windows Update Agent COM object (`Online = $false`,
//! strictly read-only). Patch remediation uses `winget.exe` and Windows Update within the
//! configured maintenance window. Contains no `unsafe` code.

use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::BTreeSet;
use zorva_core::{
    AdvisorySeverity, AvailableUpdate, InstalledPackage, PackageInventory, SecurityAdvisory,
};

use crate::package_remediation::PackageExecutor;

/// Maximum number of installed applications recorded in one Windows inventory pass.
pub const MAX_WINDOWS_PACKAGES: usize = 4096;

/// Validates a Windows package identifier (`winget` ID or product token) before passing it
/// to a subprocess. Rejects whitespace, leading dashes, and shell metacharacters.
///
/// # Errors
///
/// Returns an error string when `pkg` is empty, too long, or contains disallowed characters.
pub fn validate_windows_package_id(pkg: &str) -> Result<&str, String> {
    let trimmed = pkg.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 128
        && !trimmed.starts_with('-')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'));
    if valid {
        Ok(trimmed)
    } else {
        Err(format!("invalid Windows package identifier: {trimmed:?}"))
    }
}

#[derive(Deserialize)]
struct RawWindowsInventory {
    #[serde(default)]
    installed: Vec<RawInstalledApp>,
    #[serde(default)]
    updates: Vec<RawWindowsUpdate>,
}

#[derive(Deserialize)]
struct RawInstalledApp {
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    arch: String,
}

#[derive(Deserialize)]
struct RawWindowsUpdate {
    id: String,
    title: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    is_security: bool,
}

/// Parses JSON emitted by the Windows inventory PowerShell probe into a [`PackageInventory`].
#[must_use]
pub fn parse_windows_inventory_json(
    raw: &str,
    collected_at: DateTime<Utc>,
) -> Option<PackageInventory> {
    let parsed: RawWindowsInventory = serde_json::from_str(raw.trim()).ok()?;
    let mut seen = BTreeSet::new();
    let mut installed = Vec::new();
    for app in parsed.installed {
        let name = app.name.trim();
        if name.is_empty() {
            continue;
        }
        let version = app.version.trim();
        let arch = match app.arch.trim() {
            "x86" | "x64" | "arm64" => app.arch.trim().to_owned(),
            _ => "x64".to_owned(),
        };
        let key = (name.to_ascii_lowercase(), version.to_owned(), arch.clone());
        if !seen.insert(key) {
            continue;
        }
        installed.push(InstalledPackage {
            name: name.to_owned(),
            epoch: 0,
            version: if version.is_empty() {
                "unknown".to_owned()
            } else {
                version.to_owned()
            },
            release: "windows".to_owned(),
            arch,
        });
        if installed.len() >= MAX_WINDOWS_PACKAGES {
            break;
        }
    }
    installed.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));

    let mut updates = Vec::new();
    let mut security_advisories = Vec::new();
    for upd in parsed.updates {
        let id = upd.id.trim();
        let title = upd.title.trim();
        if id.is_empty() || title.is_empty() {
            continue;
        }
        let severity = upd
            .severity
            .as_deref()
            .map(AdvisorySeverity::from_label)
            .or_else(|| upd.is_security.then_some(AdvisorySeverity::Important));
        updates.push(AvailableUpdate {
            name: title.to_owned(),
            current_version: None,
            available_version: id.to_owned(),
            arch: "x64".to_owned(),
            repository: "windows-update".to_owned(),
            advisory_id: severity.map(|_| id.to_owned()),
            severity,
        });
        if let Some(sev) = severity {
            security_advisories.push(SecurityAdvisory {
                id: id.to_owned(),
                title: title.to_owned(),
                severity: sev,
                issued_at: None,
                cves: Vec::new(),
                packages: vec![id.to_owned()],
            });
        }
    }

    Some(PackageInventory::from_parts(
        collected_at,
        installed,
        updates,
        security_advisories,
    ))
}

#[cfg(windows)]
const INVENTORY_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$installed = @()
$hives = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; Arch = 'x64' },
    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; Arch = 'x86' }
)
foreach ($hive in $hives) {
    if (Test-Path $hive.Path) {
        foreach ($item in Get-ItemProperty $hive.Path -ErrorAction SilentlyContinue) {
            if ($item.DisplayName -and (-not $item.SystemComponent)) {
                $installed += @{
                    name = [string]$item.DisplayName
                    version = if ($item.DisplayVersion) { [string]$item.DisplayVersion } else { '' }
                    arch = $hive.Arch
                }
            }
        }
    }
}
$updates = @()
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = $false
    $result = $searcher.Search("IsInstalled=0 and Type='Software'")
    foreach ($u in $result.Updates) {
        $kb = if ($u.KBArticleIDs.Count -gt 0) { 'KB' + $u.KBArticleIDs.Item(0) } else { [string]$u.Identity.UpdateID }
        $isSec = $false
        foreach ($cat in $u.Categories) {
            if ($cat.Name -match 'Security') { $isSec = $true }
        }
        $updates += @{
            id = $kb
            title = [string]$u.Title
            severity = if ($u.MsrcSeverity) { [string]$u.MsrcSeverity } else { $null }
            is_security = $isSec
        }
    }
} catch {
    # Offline WUA cache may be unavailable; keep installed inventory intact.
}
@{ installed = $installed; updates = $updates } | ConvertTo-Json -Depth 4 -Compress
"#;

/// Collects installed Windows software and cached pending Windows Updates.
#[must_use]
pub fn collect_windows_inventory() -> PackageInventory {
    #[cfg(windows)]
    {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use std::path::PathBuf;
        use std::process::{Command, Stdio};

        let utf16: Vec<u8> = INVENTORY_SCRIPT
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let encoded = STANDARD.encode(utf16);
        let root = std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let ps_path = root
            .join("System32")
            .join(r"WindowsPowerShell\v1.0\powershell.exe");
        let parsed = Command::new(ps_path)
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
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .and_then(|text| parse_windows_inventory_json(&text, Utc::now()));
        if let Some(inv) = parsed {
            return inv;
        }
    }
    PackageInventory::from_parts(Utc::now(), Vec::new(), Vec::new(), Vec::new())
}

/// Production [`PackageExecutor`] for Windows using `winget.exe` and Windows Update status.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWindowsPackageExecutor;

impl PackageExecutor for SystemWindowsPackageExecutor {
    fn install(&self, pkg_spec: &str) -> Result<(), String> {
        let id = validate_windows_package_id(pkg_spec)?;
        run_winget(&[
            "install",
            "--exact",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
            "--id",
            id,
        ])
    }

    fn remove(&self, pkg_name: &str) -> Result<(), String> {
        let id = validate_windows_package_id(pkg_name)?;
        run_winget(&["uninstall", "--exact", "--silent", "--id", id])
    }

    fn upgrade_security(&self, _offline: bool) -> Result<(), String> {
        run_winget(&[
            "upgrade",
            "--all",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ])
    }

    fn detect_reboot_required(&self) -> bool {
        #[cfg(windows)]
        {
            matches!(
                crate::windows_native::current().update,
                crate::windows_baseline::Probe::Observed(state) if state.restart_required
            )
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

fn run_winget(args: &[&str]) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("winget is a Windows tool and cannot run on this platform".to_owned());
    }
    let output = std::process::Command::new("winget.exe")
        .args(args)
        .output()
        .map_err(|err| format!("failed to invoke winget.exe: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(format!("winget.exe failed ({}): {stderr}", output.status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_windows_package_ids_and_rejects_injection() {
        assert_eq!(
            validate_windows_package_id("Mozilla.Firefox").unwrap(),
            "Mozilla.Firefox"
        );
        assert_eq!(
            validate_windows_package_id("7zip.7zip").unwrap(),
            "7zip.7zip"
        );
        for bad in ["", "-flag", "foo; calc.exe", "foo bar", "a\\b"] {
            assert!(
                validate_windows_package_id(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn parses_windows_installed_apps_and_kb_security_advisories() {
        let raw = r#"{
            "installed": [
                {"name": "Mozilla Firefox", "version": "135.0.1", "arch": "x64"},
                {"name": "Mozilla Firefox", "version": "135.0.1", "arch": "x64"},
                {"name": "7-Zip", "version": "24.09", "arch": "x86"}
            ],
            "updates": [
                {"id": "KB5051987", "title": "2026-12 Cumulative Update for Windows 11", "severity": "Critical", "is_security": true},
                {"id": "KB5050001", "title": "Optional Preview Update", "severity": null, "is_security": false}
            ]
        }"#;
        let inv = parse_windows_inventory_json(raw, Utc::now()).expect("valid json");
        assert_eq!(inv.installed.len(), 2, "duplicate entries are deduplicated");
        assert_eq!(inv.updates.len(), 2);
        assert_eq!(inv.security_advisories.len(), 1);
        assert_eq!(inv.security_advisories[0].id, "KB5051987");
        assert_eq!(
            inv.security_advisories[0].severity,
            AdvisorySeverity::Critical
        );
        assert_eq!(inv.summary.installed_count, 2);
        assert_eq!(inv.summary.security_updates_count, 1);
        assert_eq!(
            inv.summary.highest_severity,
            Some(AdvisorySeverity::Critical)
        );
    }

    #[test]
    fn malformed_inventory_json_returns_none() {
        assert!(parse_windows_inventory_json("not json", Utc::now()).is_none());
    }
}
