//! Hardware firmware inventory, `fwupd` Host Security ID (HSI) posture, and LVFS updates.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A hardware device managed by `fwupd` / LVFS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareDevice {
    /// `fwupd` unique device identifier.
    pub device_id: String,
    /// Human-readable device name (e.g., `System Firmware`).
    pub name: String,
    /// Hardware vendor name.
    pub vendor: String,
    /// Currently installed firmware version.
    pub current_version: String,
    /// Available LVFS update version, if any.
    pub available_version: Option<String>,
    /// Whether the pending update addresses a security vulnerability.
    pub security_update: bool,
    /// Whether the pending update is flagged as embargoed.
    pub embargoed: bool,
}

/// Compact firmware and HSI posture summary embedded in [`crate::DeviceStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareSummary {
    /// Host Security ID level reported by `fwupd` (e.g., `HSI:2`).
    pub hsi_level: Option<String>,
    /// Number of updatable firmware devices discovered.
    pub device_count: usize,
    /// Number of devices with a pending firmware update.
    pub pending_updates: usize,
    /// Number of devices with a pending security firmware update.
    pub pending_security_updates: usize,
    /// Whether device enumeration succeeded; absent on older agents.
    #[serde(default)]
    pub devices_collected: Option<bool>,
    /// Whether an update query produced a complete result; absent on older agents.
    #[serde(default)]
    pub updates_collected: Option<bool>,
    /// Whether the Host Security ID was obtained; absent on older agents.
    #[serde(default)]
    pub hsi_collected: Option<bool>,
}

/// Full hardware firmware inventory collected from `fwupd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareInventory {
    /// Timestamp when the inventory was collected.
    pub collected_at: DateTime<Utc>,
    /// Compact firmware summary and HSI level.
    pub summary: FirmwareSummary,
    /// Discovered firmware devices.
    #[serde(default)]
    pub devices: Vec<FirmwareDevice>,
}

impl FirmwareInventory {
    /// Builds a [`FirmwareInventory`] and computes [`FirmwareSummary`] counts automatically.
    #[must_use]
    pub fn from_parts(
        collected_at: DateTime<Utc>,
        hsi_level: Option<String>,
        devices: Vec<FirmwareDevice>,
    ) -> Self {
        let pending_updates = devices
            .iter()
            .filter(|d| d.available_version.is_some())
            .count();
        let pending_security_updates = devices
            .iter()
            .filter(|d| d.available_version.is_some() && d.security_update)
            .count();
        let summary = FirmwareSummary {
            hsi_level,
            device_count: devices.len(),
            pending_updates,
            pending_security_updates,
            devices_collected: None,
            updates_collected: None,
            hsi_collected: None,
        };
        Self {
            collected_at,
            summary,
            devices,
        }
    }
}
