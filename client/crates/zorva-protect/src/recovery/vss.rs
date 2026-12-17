//! Windows Volume Shadow Copy Service (VSS) snapshot management (`#91`).
//!
//! Provides the Windows counterpart to [`crate::recovery::btrfs`] for creating, listing,
//! and deleting system-volume restore snapshots via `Win32_ShadowCopy` without `unsafe` code.

use jiff::Timestamp;
use serde::Deserialize;
use zorva_core::protection::SnapshotRecord;

/// Validates a Windows volume root for VSS snapshot creation (e.g., `C:\`).
///
/// # Errors
///
/// Returns an error string when `volume` is not a drive root like `C:\`.
pub fn validate_vss_volume(volume: &str) -> Result<String, String> {
    let trimmed = volume.trim();
    let bytes = trimmed.as_bytes();
    let valid = match bytes {
        [letter, b':'] | [letter, b':', b'\\'] => letter.is_ascii_alphabetic(),
        _ => false,
    };
    if !valid {
        return Err("VSS volume must be a Windows drive root such as C:\\".to_owned());
    }
    Ok(format!("{}:\\", bytes[0].to_ascii_uppercase() as char))
}

/// Validates a Windows VSS `ShadowCopy` GUID (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`).
///
/// # Errors
///
/// Returns an error string when `id` is not a well-formed braced UUID.
pub fn validate_vss_shadow_id(id: &str) -> Result<String, String> {
    let trimmed = id.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| "VSS shadow ID must be a braced GUID".to_owned())?;
    let parsed =
        uuid::Uuid::parse_str(inner).map_err(|_| "VSS shadow ID is not a valid GUID".to_owned())?;
    Ok(format!("{{{parsed}}}"))
}

#[derive(Deserialize)]
struct RawShadowCopy {
    id: String,
    #[serde(default)]
    device_object: String,
    #[serde(default)]
    volume_name: String,
    #[serde(default)]
    created_at: Option<String>,
}

/// Parses JSON emitted by `Get-CimInstance Win32_ShadowCopy` into [`SnapshotRecord`] entries.
#[must_use]
pub fn parse_vss_shadows_json(raw: &str, fallback_now: Timestamp) -> Vec<SnapshotRecord> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let items: Vec<RawShadowCopy> = serde_json::from_str(trimmed)
        .or_else(|_| serde_json::from_str::<RawShadowCopy>(trimmed).map(|one| vec![one]))
        .unwrap_or_default();
    let mut records = Vec::with_capacity(items.len());
    for item in items {
        let Ok(id) = validate_vss_shadow_id(&item.id) else {
            continue;
        };
        let created_at = item
            .created_at
            .as_deref()
            .and_then(|s| s.parse::<Timestamp>().ok())
            .unwrap_or(fallback_now);
        records.push(SnapshotRecord {
            id,
            source_subvolume: item.volume_name.trim().to_owned(),
            snapshot_path: item.device_object.trim().to_owned(),
            created_at,
            read_only: true,
            reason: Some("Windows VSS shadow copy".to_owned()),
        });
    }
    records
}

/// Lists existing Windows VSS shadow copies.
///
/// # Errors
///
/// Returns an error string if PowerShell / `Win32_ShadowCopy` query fails.
#[cfg(windows)]
pub fn list_windows_vss_snapshots() -> Result<Vec<SnapshotRecord>, String> {
    let script = r"
$ErrorActionPreference = 'Stop'
$items = @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop | ForEach-Object {
    @{
        id = [string]$_.ID
        device_object = [string]$_.DeviceObject
        volume_name = [string]$_.VolumeName
        created_at = if ($_.InstallDate) { $_.InstallDate.ToUniversalTime().ToString('o') } else { $null }
    }
})
ConvertTo-Json -InputObject $items -Compress
";
    let stdout = run_vss_ps(script, &[])?;
    Ok(parse_vss_shadows_json(&stdout, Timestamp::now()))
}

/// Creates a new read-only VSS shadow copy on `volume` (e.g., `C:\`).
///
/// # Errors
///
/// Returns an error string if `volume` is invalid or VSS creation fails.
#[cfg(windows)]
pub fn create_windows_vss_snapshot(volume: &str) -> Result<String, String> {
    let vol = validate_vss_volume(volume)?;
    let script = r"
$ErrorActionPreference = 'Stop'
$res = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $env:ZORVA_VSS_VOLUME; Context = 'ClientAccessible' }
if ($res.ReturnValue -ne 0) { throw ('VSS Create failed with code ' + $res.ReturnValue) }
[string]$res.ShadowID
";
    let stdout = run_vss_ps(script, &[("ZORVA_VSS_VOLUME", &vol)])?;
    validate_vss_shadow_id(&stdout)
}

/// Deletes an existing VSS shadow copy by braced GUID.
///
/// # Errors
///
/// Returns an error string if `shadow_id` is invalid or deletion fails.
#[cfg(windows)]
pub fn delete_windows_vss_snapshot(shadow_id: &str) -> Result<(), String> {
    let id = validate_vss_shadow_id(shadow_id)?;
    let script = r"
$ErrorActionPreference = 'Stop'
$target = Get-CimInstance -ClassName Win32_ShadowCopy | Where-Object { $_.ID -eq $env:ZORVA_VSS_ID }
if ($target) { Remove-CimInstance -InputObject $target -ErrorAction Stop }
";
    let _ = run_vss_ps(script, &[("ZORVA_VSS_ID", &id)])?;
    Ok(())
}

#[cfg(windows)]
fn run_vss_ps(script: &str, env_vars: &[(&str, &str)]) -> Result<String, String> {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map_or_else(
            || std::path::PathBuf::from(r"C:\Windows"),
            std::path::PathBuf::from,
        );
    let ps_path = root
        .join("System32")
        .join(r"WindowsPowerShell\v1.0\powershell.exe");
    let mut cmd = std::process::Command::new(ps_path);
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .map_err(|err| format!("failed to invoke PowerShell for VSS: {err}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_vss_volume_and_shadow_guid() {
        assert_eq!(validate_vss_volume("c:").unwrap(), "C:\\");
        assert_eq!(validate_vss_volume("D:\\").unwrap(), "D:\\");
        assert!(validate_vss_volume("C:\\Windows").is_err());

        let guid = "{12345678-1234-1234-1234-1234567890ab}";
        assert_eq!(validate_vss_shadow_id(guid).unwrap(), guid);
        assert!(validate_vss_shadow_id("not-a-guid").is_err());
    }

    #[test]
    fn parses_vss_shadow_copy_json() {
        let raw = r#"[{
            "id": "{12345678-1234-1234-1234-1234567890ab}",
            "device_object": "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1",
            "volume_name": "\\\\?\\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\\",
            "created_at": "2026-12-17T12:00:00Z"
        }]"#;
        let snaps = parse_vss_shadows_json(raw, Timestamp::now());
        assert_eq!(snaps.len(), 1);
        assert!(snaps[0].read_only);
        assert!(snaps[0].snapshot_path.contains("HarddiskVolumeShadowCopy1"));
    }
}
