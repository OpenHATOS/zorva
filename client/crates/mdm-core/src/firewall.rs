use crate::DeviceId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Active emergency Host Isolation state on a workstation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallIsolationState {
    /// Whether emergency host isolation is currently active.
    #[serde(default)]
    pub isolated: bool,
    /// Previous `firewalld` default zone saved prior to lockdown for clean restore.
    #[serde(default)]
    pub previous_default_zone: Option<String>,
    /// Control-plane (`mdm-api`) host allowed during isolation.
    #[serde(default)]
    pub control_plane_host: Option<String>,
    /// Control-plane (`mdm-api`) TCP port allowed during isolation.
    #[serde(default)]
    pub control_plane_port: Option<u16>,
    /// Timestamp when isolation took effect.
    #[serde(default)]
    pub isolated_at: Option<DateTime<Utc>>,
    /// Incident reason recorded when isolation was triggered.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Observed `firewalld` inventory and host isolation status (`RFC-0002`: pass/fail via `CheckResult`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallStatusInventory {
    /// Whether `firewalld` daemon is running.
    #[serde(default)]
    pub running: bool,
    /// Active default zone.
    #[serde(default)]
    pub default_zone: Option<String>,
    /// Allowed services observed in the active zone.
    #[serde(default)]
    pub allowed_services: Vec<String>,
    /// Allowed ports observed in the active zone.
    #[serde(default)]
    pub allowed_ports: Vec<String>,
    /// Whether emergency host isolation is active.
    #[serde(default)]
    pub isolated: bool,
}

/// Administrative request to trigger or release emergency Network Host Isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIsolationRequest {
    /// Ticket or incident justification.
    pub reason: String,
    /// Optional `mdm-api` hostname/IP to preserve during isolation.
    #[serde(default)]
    pub control_plane_host: Option<String>,
    /// Optional `mdm-api` port to preserve during isolation (defaults to `443`).
    #[serde(default)]
    pub control_plane_port: Option<u16>,
}

/// Immutable audit event recorded for every host isolation or release operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIsolationAuditEvent {
    /// Unique audit event identifier.
    pub event_id: String,
    /// Target device identifier.
    pub device_id: DeviceId,
    /// Action taken (`isolate` or `release`).
    pub action: String,
    /// Administrator identity.
    pub actor: String,
    /// Justification recorded at action time.
    pub reason: String,
    /// UTC timestamp of the action.
    pub timestamp: DateTime<Utc>,
}
