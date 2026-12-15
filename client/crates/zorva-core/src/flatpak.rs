//! Flatpak application, remote, update inventory, and declarative policy types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Scope of a Flatpak installation or remote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlatpakInstallation {
    /// System-wide Flatpak installation (`/var/lib/flatpak`).
    System,
    /// Per-user Flatpak installation (`~/.local/share/flatpak`).
    User,
}

/// An installed Flatpak application observed on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakApp {
    /// Reverse-DNS application ID (e.g., `org.gnome.Calculator`).
    pub app_id: String,
    /// Human-readable application name.
    pub name: String,
    /// Application version string.
    pub version: String,
    /// Installed branch (e.g., `stable`).
    pub branch: String,
    /// Remote origin name (e.g., `flathub`).
    pub origin: String,
    /// System or user installation scope.
    pub installation: FlatpakInstallation,
    /// Associated runtime identifier, if reported.
    pub runtime: Option<String>,
}

/// An installed Flatpak runtime observed on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakRuntime {
    /// Runtime identifier.
    pub runtime_id: String,
    /// Human-readable runtime name.
    pub name: String,
    /// Runtime version, if Flatpak reports one.
    pub version: Option<String>,
    /// Installed branch.
    pub branch: String,
    /// Remote origin name.
    pub origin: String,
    /// System or user installation scope.
    pub installation: FlatpakInstallation,
}

/// A configured Flatpak remote observed on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakRemote {
    /// Remote name (e.g., `flathub`, `fedora`).
    pub name: String,
    /// Remote repository URL.
    pub url: String,
    /// System or user scope.
    pub installation: FlatpakInstallation,
    /// Whether the remote uses a subset filter (e.g., `flathub-verified`).
    pub filtered: bool,
    /// Whether the remote is currently disabled.
    pub disabled: bool,
}

/// A pending Flatpak application or runtime update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakUpdate {
    /// Application or runtime ID.
    pub app_id: String,
    /// Target branch.
    pub branch: String,
    /// Source remote name.
    pub origin: String,
    /// Available version, if reported.
    pub version: Option<String>,
}

/// Compact Flatpak posture summary embedded in [`crate::DeviceStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakSummary {
    /// Total number of installed Flatpak applications.
    pub installed_count: usize,
    /// Total number of configured Flatpak remotes.
    pub remotes_count: usize,
    /// Number of pending Flatpak updates.
    pub updates_available_count: usize,
}

/// Inventory submitted by a user-session collector. The agent assigns the UID
/// and timestamp from its Unix peer credentials and local clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserFlatpakInventory {
    /// User ID reported by the operating system for the submitting process.
    pub uid: u32,
    /// Time when the agent received the report.
    pub received_at: DateTime<Utc>,
    /// Whether application enumeration completed successfully.
    pub apps_collected: bool,
    /// User-installed applications.
    pub apps: Vec<FlatpakApp>,
    /// Whether runtime enumeration completed successfully.
    pub runtimes_collected: bool,
    /// User-installed runtimes and extensions.
    pub runtimes: Vec<FlatpakRuntime>,
}

/// User-session report submitted over the agent's Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserFlatpakReport {
    /// Whether application enumeration completed successfully.
    pub apps_collected: bool,
    /// User-installed applications.
    pub apps: Vec<FlatpakApp>,
    /// Whether runtime enumeration completed successfully.
    pub runtimes_collected: bool,
    /// User-installed runtimes and extensions.
    pub runtimes: Vec<FlatpakRuntime>,
}

/// Full Flatpak inventory collected from a managed device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakInventory {
    /// Timestamp when the inventory was collected.
    pub collected_at: DateTime<Utc>,
    /// Compact counts.
    pub summary: FlatpakSummary,
    /// Installed Flatpak applications.
    #[serde(default)]
    pub apps: Vec<FlatpakApp>,
    /// Whether application enumeration succeeded.
    #[serde(default)]
    pub apps_collected: bool,
    /// Installed runtimes observed by the agent.
    #[serde(default)]
    pub runtimes: Vec<FlatpakRuntime>,
    /// Whether runtime enumeration succeeded.
    #[serde(default)]
    pub runtimes_collected: bool,
    /// Configured Flatpak remotes.
    #[serde(default)]
    pub remotes: Vec<FlatpakRemote>,
    /// Whether remote enumeration succeeded; absent in older reports.
    #[serde(default)]
    pub remotes_collected: Option<bool>,
    /// Pending Flatpak updates.
    #[serde(default)]
    pub updates: Vec<FlatpakUpdate>,
    /// Whether update enumeration succeeded; absent in older reports.
    #[serde(default)]
    pub updates_collected: Option<bool>,
    /// Recent user-session reports. Local IPC limits these to the caller's UID.
    #[serde(default)]
    pub user_inventories: Vec<UserFlatpakInventory>,
}

impl FlatpakInventory {
    /// Builds a [`FlatpakInventory`] and computes its [`FlatpakSummary`] automatically.
    #[must_use]
    pub fn from_parts(
        collected_at: DateTime<Utc>,
        apps: Vec<FlatpakApp>,
        remotes: Vec<FlatpakRemote>,
        updates: Vec<FlatpakUpdate>,
    ) -> Self {
        let summary = FlatpakSummary {
            installed_count: apps.len(),
            remotes_count: remotes.len(),
            updates_available_count: updates.len(),
        };
        Self {
            collected_at,
            summary,
            apps,
            apps_collected: true,
            runtimes: Vec::new(),
            runtimes_collected: false,
            remotes,
            remotes_collected: Some(true),
            updates,
            updates_collected: Some(true),
            user_inventories: Vec::new(),
        }
    }
}

/// Declarative Flatpak remote and application policy in [`crate::DeviceSpec`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakPolicySpec {
    /// Allowed Flatpak remote names (empty allows any non-blocked remote).
    #[serde(default)]
    pub allowed_remotes: Vec<String>,
    /// Explicitly prohibited Flatpak remote names.
    #[serde(default)]
    pub blocked_remotes: Vec<String>,
    /// System-wide Flatpak app IDs that must be installed.
    #[serde(default)]
    pub required_apps: Vec<String>,
    /// Flatpak app IDs that must not be installed.
    #[serde(default)]
    pub prohibited_apps: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::FlatpakInventory;

    #[test]
    fn older_inventory_without_runtime_fields_remains_readable() {
        let old = r#"{"collected_at":"2026-01-01T00:00:00Z","summary":{"installed_count":0,"remotes_count":0,"updates_available_count":0},"apps":[],"remotes":[],"updates":[]}"#;
        let inventory: FlatpakInventory = serde_json::from_str(old).unwrap();
        assert_eq!(inventory.runtimes, Vec::new());
        assert!(!inventory.runtimes_collected);
        assert_eq!(inventory.remotes_collected, None);
        assert_eq!(inventory.updates_collected, None);
        assert_eq!(inventory.user_inventories, Vec::new());
    }
}
