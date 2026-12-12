//! USB device policy evaluation and sysfs observation.
//!
//! Devices are read from `/sys/bus/usb/devices`; the policy decides whether a
//! device is permitted, observed, treated as read-only media or blocked.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Policy mode for removable devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbMode {
    /// Report every device without enforcing a decision.
    Audit,
    /// Permit only devices listed in the allowlist.
    Allowlist,
    /// Treat mass-storage class devices as read-only.
    ReadOnly,
}

impl UsbMode {
    /// Parses a mode name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "audit" => Some(Self::Audit),
            "allowlist" => Some(Self::Allowlist),
            "read_only" | "read-only" | "readonly" => Some(Self::ReadOnly),
            _ => None,
        }
    }

    /// Stable mode name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Allowlist => "allowlist",
            Self::ReadOnly => "read_only",
        }
    }
}

/// One USB device discovered in sysfs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDevice {
    /// Vendor ID, for example `8087`.
    pub vid: String,
    /// Product ID, for example `0a2a`.
    pub pid: String,
    /// Serial number, when the device reports one.
    pub serial: Option<String>,
    /// Device class code, for example `08` for mass storage.
    pub class: Option<String>,
}

impl UsbDevice {
    /// `VID:PID` identity used by the allowlist and events.
    #[must_use]
    pub fn identity(&self) -> String {
        format!("{}:{}", self.vid, self.pid)
    }
}

/// Decision produced by the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbDecision {
    /// Device is permitted.
    Allow,
    /// Device is reported only.
    Observe,
    /// Device may be used read-only.
    ReadOnly,
    /// Device is not permitted.
    Block,
}

impl UsbDecision {
    /// Stable decision name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Observe => "observe",
            Self::ReadOnly => "read_only",
            Self::Block => "block",
        }
    }
}

/// Configured device policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbPolicy {
    /// Active mode.
    pub mode: UsbMode,
    /// Permitted `VID:PID` identities.
    pub allowlist: Vec<String>,
}

impl UsbPolicy {
    /// Evaluates one device.
    #[must_use]
    pub fn evaluate(&self, device: &UsbDevice) -> UsbDecision {
        match self.mode {
            UsbMode::Audit => UsbDecision::Observe,
            UsbMode::Allowlist => {
                if self
                    .allowlist
                    .iter()
                    .any(|entry| entry.eq_ignore_ascii_case(&device.identity()))
                {
                    UsbDecision::Allow
                } else {
                    UsbDecision::Block
                }
            }
            UsbMode::ReadOnly => {
                if device.class.as_deref() == Some("08") {
                    UsbDecision::ReadOnly
                } else {
                    UsbDecision::Allow
                }
            }
        }
    }
}

fn read_attr(dir: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(name))
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Scans a sysfs USB device tree.
///
/// # Errors
///
/// Returns an error when the root cannot be read.
pub fn scan_sysfs(root: &Path) -> io::Result<Vec<UsbDevice>> {
    let mut devices = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let dir = entry.path();
        let (Some(vid), Some(pid)) = (read_attr(&dir, "idVendor"), read_attr(&dir, "idProduct"))
        else {
            continue;
        };
        devices.push(UsbDevice {
            vid: vid.to_ascii_lowercase(),
            pid: pid.to_ascii_lowercase(),
            serial: read_attr(&dir, "serial"),
            class: read_attr(&dir, "bDeviceClass"),
        });
    }
    devices.sort_by(|left, right| {
        (left.vid.as_str(), left.pid.as_str()).cmp(&(right.vid.as_str(), right.pid.as_str()))
    });
    Ok(devices)
}

#[cfg(test)]
mod tests {
    use super::{UsbDecision, UsbDevice, UsbMode, UsbPolicy, scan_sysfs};
    use std::fs;
    use std::path::PathBuf;

    fn device(vid: &str, pid: &str, class: Option<&str>) -> UsbDevice {
        UsbDevice {
            vid: vid.to_owned(),
            pid: pid.to_owned(),
            serial: Some("SERIAL".to_owned()),
            class: class.map(str::to_owned),
        }
    }

    #[test]
    fn evaluates_audit_allowlist_and_read_only_modes() {
        let storage = device("058f", "6387", Some("08"));
        let keyboard = device("046d", "c31c", Some("00"));

        let audit = UsbPolicy {
            mode: UsbMode::Audit,
            allowlist: Vec::new(),
        };
        assert_eq!(audit.evaluate(&storage), UsbDecision::Observe);

        let allowlist = UsbPolicy {
            mode: UsbMode::Allowlist,
            allowlist: vec!["046d:c31c".to_owned()],
        };
        assert_eq!(allowlist.evaluate(&keyboard), UsbDecision::Allow);
        assert_eq!(allowlist.evaluate(&storage), UsbDecision::Block);

        let read_only = UsbPolicy {
            mode: UsbMode::ReadOnly,
            allowlist: Vec::new(),
        };
        assert_eq!(read_only.evaluate(&storage), UsbDecision::ReadOnly);
        assert_eq!(read_only.evaluate(&keyboard), UsbDecision::Allow);
    }

    #[test]
    fn parses_mode_names() {
        assert_eq!(UsbMode::parse("AUDIT"), Some(UsbMode::Audit));
        assert_eq!(UsbMode::parse("allowlist"), Some(UsbMode::Allowlist));
        assert_eq!(UsbMode::parse("read-only"), Some(UsbMode::ReadOnly));
        assert_eq!(UsbMode::parse("nonsense"), None);
    }

    #[test]
    fn scans_a_fake_sysfs_tree() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("zorva-usb-sysfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let device_dir = root.join("1-1");
        fs::create_dir_all(&device_dir).expect("create fake device");
        fs::write(device_dir.join("idVendor"), "058F\n").expect("write vendor");
        fs::write(device_dir.join("idProduct"), "6387\n").expect("write product");
        fs::write(device_dir.join("bDeviceClass"), "08\n").expect("write class");
        fs::write(device_dir.join("serial"), "ABC123\n").expect("write serial");

        let devices = scan_sysfs(&root).expect("scan sysfs");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].vid, "058f");
        assert_eq!(devices[0].pid, "6387");
        assert_eq!(devices[0].class.as_deref(), Some("08"));
        assert_eq!(devices[0].serial.as_deref(), Some("ABC123"));

        fs::remove_dir_all(&root).expect("cleanup");
    }
}
