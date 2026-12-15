//! Hardware firmware inventory, HSI posture, and LVFS update staging via `fwupd`.

use chrono::Utc;
use serde_json::Value;
use std::path::Path;
use std::process::Command;
use zorva_core::{FirmwareDevice, FirmwareInventory};

/// Executes `fwupd` power checks and firmware update staging on Fedora 45.
pub trait FirmwareExecutor: Send + Sync {
    /// Returns `true` when the system is running on AC mains power (or desktop without battery).
    fn is_on_ac_power(&self) -> bool;

    /// Stages/applies an approved firmware update for `device_id`.
    ///
    /// # Errors
    ///
    /// Returns an error description if `fwupdmgr update` fails.
    fn stage_update(&self, device_id: &str) -> Result<(), String>;
}

/// Production [`FirmwareExecutor`] using `/sys/class/power_supply` and `fwupdmgr`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFwupdExecutor;

impl FirmwareExecutor for SystemFwupdExecutor {
    fn is_on_ac_power(&self) -> bool {
        let Ok(entries) = std::fs::read_dir(Path::new("/sys/class/power_supply")) else {
            return true;
        };
        let mut saw_battery = false;
        for entry in entries.flatten() {
            let path = entry.path();
            let kind = std::fs::read_to_string(path.join("type")).unwrap_or_default();
            if kind.trim().eq_ignore_ascii_case("Mains")
                && std::fs::read_to_string(path.join("online"))
                    .unwrap_or_default()
                    .trim()
                    == "1"
            {
                return true;
            }
            if kind.trim().eq_ignore_ascii_case("Battery") {
                saw_battery = true;
            }
        }
        !saw_battery
    }

    fn stage_update(&self, device_id: &str) -> Result<(), String> {
        let output = Command::new("fwupdmgr")
            .args(["update", device_id, "-y", "--no-reboot-check"])
            .output()
            .map_err(|e| format!("failed to invoke fwupdmgr: {e}"))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Err(format!(
                "fwupdmgr update failed ({}): {stderr}",
                output.status
            ))
        }
    }
}

/// Parses `fwupdmgr get-devices --json` output into [`FirmwareDevice`] records.
#[must_use]
pub fn parse_fwupdmgr_devices_json(raw: &str) -> Vec<FirmwareDevice> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(devices) = val.get("Devices").and_then(Value::as_array) else {
        return Vec::new();
    };

    devices
        .iter()
        .filter_map(|d| {
            let device_id = d.get("DeviceId").and_then(Value::as_str)?.to_owned();
            let name = d
                .get("Name")
                .and_then(Value::as_str)
                .unwrap_or("Unknown Device")
                .to_owned();
            let vendor = d
                .get("Vendor")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_owned();
            let current_version = d
                .get("Version")
                .and_then(Value::as_str)
                .unwrap_or("0")
                .to_owned();

            let releases = d.get("Releases").and_then(Value::as_array);
            let first_release = releases.and_then(|arr| arr.first());
            let available_version = first_release
                .and_then(|r| r.get("Version").and_then(Value::as_str))
                .filter(|v| *v != current_version)
                .map(str::to_owned);
            let flags = first_release
                .and_then(|r| r.get("Flags").and_then(Value::as_array))
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            let security_update = flags
                .iter()
                .any(|f| f.contains("is-security") || *f == "security");
            let embargoed = flags.iter().any(|f| f.contains("embargo"));

            Some(FirmwareDevice {
                device_id,
                name,
                vendor,
                current_version,
                available_version,
                security_update,
                embargoed,
            })
        })
        .collect()
}

/// Parses `fwupdmgr security --json` output and extracts the Host Security ID (HSI) level.
#[must_use]
pub fn parse_fwupdmgr_security_json(raw: &str) -> Option<String> {
    let val = serde_json::from_str::<Value>(raw).ok()?;
    val.get("HostSecurityId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Collects a read-only [`FirmwareInventory`] from `fwupdmgr`.
#[must_use]
pub fn collect_local_firmware_inventory() -> FirmwareInventory {
    fn query(args: &[&str]) -> Option<(i32, String)> {
        let output = Command::new("fwupdmgr").args(args).output().ok()?;
        Some((
            output.status.code()?,
            String::from_utf8(output.stdout).ok()?,
        ))
    }
    inventory_from_queries(
        query(&["get-devices", "--json"]).as_ref(),
        query(&[
            "get-updates",
            "--json",
            "--no-metadata-check",
            "--no-remote-check",
        ])
        .as_ref(),
        query(&["security", "--json"]).as_ref(),
    )
}

fn valid_devices(raw: &str) -> Option<Vec<FirmwareDevice>> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let devices = value.get("Devices")?.as_array()?;
    let mut ids = std::collections::HashSet::new();
    if devices.iter().any(|device| {
        device
            .get("DeviceId")
            .and_then(Value::as_str)
            .is_none_or(|id| id.is_empty() || !ids.insert(id))
    }) {
        return None;
    }
    Some(parse_fwupdmgr_devices_json(raw))
}

fn inventory_from_queries(
    device_query: Option<&(i32, String)>,
    update_query: Option<&(i32, String)>,
    hsi_query: Option<&(i32, String)>,
) -> FirmwareInventory {
    let devices = device_query
        .filter(|(code, _)| *code == 0)
        .and_then(|(_, raw)| valid_devices(raw));
    let devices_collected = devices.is_some();
    let mut devices = devices.unwrap_or_default();
    // get-devices is not the update query. Do not infer update availability from it.
    for device in &mut devices {
        device.available_version = None;
        device.security_update = false;
        device.embargoed = false;
    }
    let updates = update_query
        .filter(|(code, _)| *code == 0 || *code == 2)
        .and_then(|(code, raw)| {
            let value: Value = serde_json::from_str(raw).ok()?;
            let entries = value.get("Devices")?.as_array()?;
            if *code == 2 && !entries.is_empty() {
                return None;
            }
            if entries.iter().any(|entry| {
                let id = entry.get("DeviceId").and_then(Value::as_str);
                let release = entry
                    .get("Releases")
                    .and_then(Value::as_array)
                    .and_then(|releases| releases.first())
                    .and_then(|release| release.get("Version"))
                    .and_then(Value::as_str);
                id.is_none_or(str::is_empty) || release.is_none_or(str::is_empty)
            }) {
                return None;
            }
            valid_devices(raw)
        });
    let updates_collected = devices_collected
        && updates.as_ref().is_some_and(|updates| {
            updates.iter().all(|update| {
                devices.iter().any(|device| {
                    device.device_id == update.device_id && update.available_version.is_some()
                })
            })
        });
    if let Some(updates) = updates {
        for update in updates {
            if let Some(device) = devices
                .iter_mut()
                .find(|device| device.device_id == update.device_id)
            {
                device.available_version = update.available_version;
                device.security_update = update.security_update;
                device.embargoed = update.embargoed;
            }
        }
    }
    let hsi = hsi_query
        .filter(|(code, _)| *code == 0)
        .and_then(|(_, raw)| parse_fwupdmgr_security_json(raw));
    let hsi_collected = hsi.is_some();
    let mut inventory = FirmwareInventory::from_parts(Utc::now(), hsi, devices);
    inventory.summary.devices_collected = Some(devices_collected);
    inventory.summary.updates_collected = Some(updates_collected);
    inventory.summary.hsi_collected = Some(hsi_collected);
    inventory
}

/// Stages approved LVFS security firmware updates if the device is on AC power.
///
/// # Errors
///
/// Returns an error if the device is on battery power or any update fails to stage.
pub fn stage_approved_firmware_updates(
    inventory: &FirmwareInventory,
    executor: &dyn FirmwareExecutor,
) -> Result<Vec<String>, String> {
    let pending: Vec<&FirmwareDevice> = inventory
        .devices
        .iter()
        .filter(|d| d.available_version.is_some() && d.security_update && !d.embargoed)
        .collect();
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    if !executor.is_on_ac_power() {
        return Err("refusing to stage firmware update while running on battery power".to_owned());
    }
    let mut staged = Vec::with_capacity(pending.len());
    for dev in pending {
        executor.stage_update(&dev.device_id)?;
        staged.push(dev.device_id.clone());
    }
    Ok(staged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockFirmwareExecutor {
        on_ac: bool,
        staged: Mutex<Vec<String>>,
    }

    impl FirmwareExecutor for MockFirmwareExecutor {
        fn is_on_ac_power(&self) -> bool {
            self.on_ac
        }

        fn stage_update(&self, device_id: &str) -> Result<(), String> {
            self.staged.lock().expect("lock").push(device_id.to_owned());
            Ok(())
        }
    }

    #[test]
    fn collection_distinguishes_devices_updates_and_failed_queries() {
        let devices = r#"{"Devices":[{"DeviceId":"a","Name":"BIOS","Version":"1","Releases":[{"Version":"9"}]}]}"#;
        let updates = r#"{"Devices":[{"DeviceId":"a","Version":"1","Releases":[{"Version":"2","Flags":["is-security"]}]}]}"#;
        let query = |code, raw: &str| Some((code, raw.to_owned()));
        let run = |devices: Option<(i32, String)>,
                   updates: Option<(i32, String)>,
                   hsi: Option<(i32, String)>| {
            inventory_from_queries(devices.as_ref(), updates.as_ref(), hsi.as_ref())
        };
        let result = run(
            query(0, devices),
            query(0, updates),
            query(0, r#"{"HostSecurityId":"HSI:2"}"#),
        );
        assert_eq!(result.summary.devices_collected, Some(true));
        assert_eq!(result.summary.updates_collected, Some(true));
        assert_eq!(result.summary.hsi_collected, Some(true));
        assert_eq!(result.devices[0].available_version.as_deref(), Some("2"));
        assert_eq!(result.summary.pending_security_updates, 1);
        let uncertain = run(query(0, devices), query(2, ""), None);
        assert_eq!(uncertain.summary.devices_collected, Some(true));
        assert_eq!(uncertain.summary.updates_collected, Some(false));
        assert_eq!(uncertain.summary.hsi_collected, Some(false));
        assert!(uncertain.devices[0].available_version.is_none());
        let malformed = run(query(0, "bad"), query(0, updates), None);
        assert_eq!(malformed.summary.devices_collected, Some(false));
        assert_eq!(malformed.summary.updates_collected, Some(false));
        let unmatched = run(
            query(0, devices),
            query(
                0,
                r#"{"Devices":[{"DeviceId":"b","Releases":[{"Version":"2"}]}]}"#,
            ),
            None,
        );
        assert_eq!(unmatched.summary.updates_collected, Some(false));
        let duplicate = run(
            query(0, r#"{"Devices":[{"DeviceId":"a"},{"DeviceId":"a"}]}"#),
            query(0, r#"{"Devices":[]}"#),
            None,
        );
        assert_eq!(duplicate.summary.devices_collected, Some(false));
        let empty = run(
            query(0, r#"{"Devices":[]}"#),
            query(0, r#"{"Devices":[]}"#),
            None,
        );
        assert_eq!(empty.summary.devices_collected, Some(true));
        assert_eq!(empty.summary.updates_collected, Some(true));
        let no_action = run(query(0, devices), query(2, r#"{"Devices":[]}"#), None);
        assert_eq!(no_action.summary.updates_collected, Some(true));
    }

    #[test]
    fn older_firmware_inventory_has_unknown_collection_status() {
        let old = r#"{"collected_at":"2026-01-01T00:00:00Z","summary":{"hsi_level":null,"device_count":0,"pending_updates":0,"pending_security_updates":0},"devices":[]}"#;
        let inventory: FirmwareInventory = serde_json::from_str(old).unwrap();
        assert_eq!(inventory.summary.devices_collected, None);
        assert_eq!(inventory.summary.updates_collected, None);
        assert_eq!(inventory.summary.hsi_collected, None);
    }

    #[test]
    fn parses_fwupdmgr_json_and_enforces_ac_power_before_staging() {
        let devices_json = r#"{
            "Devices": [{
                "DeviceId": "fw-dev-1",
                "Name": "System Firmware",
                "Vendor": "LENOVO",
                "Version": "1.20",
                "Releases": [{
                    "Version": "1.21",
                    "Flags": ["trusted-metadata", "is-security"]
                }]
            }]
        }"#;
        let security_json = r#"{"HostSecurityId": "HSI:2"}"#;

        let devices = parse_fwupdmgr_devices_json(devices_json);
        let hsi = parse_fwupdmgr_security_json(security_json);
        let inv = FirmwareInventory::from_parts(Utc::now(), hsi, devices);

        assert_eq!(inv.summary.hsi_level.as_deref(), Some("HSI:2"));
        assert_eq!(inv.summary.pending_security_updates, 1);

        let battery_exec = MockFirmwareExecutor {
            on_ac: false,
            staged: Mutex::new(Vec::new()),
        };
        assert!(stage_approved_firmware_updates(&inv, &battery_exec).is_err());

        let ac_exec = MockFirmwareExecutor {
            on_ac: true,
            staged: Mutex::new(Vec::new()),
        };
        let staged = stage_approved_firmware_updates(&inv, &ac_exec).expect("stage on AC");
        assert_eq!(staged, vec!["fw-dev-1"]);
    }
}
