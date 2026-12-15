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
    /// Device location in the sysfs USB tree, such as `1-2.1`.
    #[serde(default)]
    pub location: String,
    /// Vendor ID, for example `8087`.
    pub vid: String,
    /// Product ID, for example `0a2a`.
    pub pid: String,
    /// Serial number, when the device reports one.
    pub serial: Option<String>,
    /// Device class code, for example `08` for mass storage.
    pub class: Option<String>,
    /// USB interface class codes, when exposed by sysfs.
    #[serde(default)]
    pub interface_classes: Vec<String>,
    /// Whether all interfaces reported by the active configuration have a readable class.
    #[serde(default)]
    pub interface_classes_complete: bool,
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
    /// The available class information cannot classify the device.
    Unknown,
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
            Self::Unknown => "unknown",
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
                if device.class.as_deref() == Some("08")
                    || device.interface_classes.iter().any(|class| class == "08")
                {
                    UsbDecision::ReadOnly
                } else if !device.interface_classes_complete {
                    UsbDecision::Unknown
                } else {
                    UsbDecision::Allow
                }
            }
        }
    }
}

/// Validates and normalizes a USB reporting policy update.
///
/// # Errors
///
/// Returns a message if the mode or a VID:PID entry is invalid.
pub fn normalize_policy(
    update: &zorva_core::protection::UsbPolicyUpdate,
) -> Result<zorva_core::protection::UsbPolicyUpdate, String> {
    let mode = if update.mode.trim().eq_ignore_ascii_case("off") {
        "off"
    } else {
        UsbMode::parse(&update.mode)
            .ok_or_else(|| "USB mode must be off, audit, allowlist, or read_only".to_owned())?
            .as_str()
    };
    if update.allowlist.len() > 256 {
        return Err("USB allowlist cannot contain more than 256 entries".to_owned());
    }
    let mut allowlist = std::collections::BTreeSet::new();
    for entry in &update.allowlist {
        let (vid, pid) = entry
            .trim()
            .split_once(':')
            .ok_or_else(|| "USB allowlist entries must have the form VID:PID".to_owned())?;
        if vid.len() != 4
            || pid.len() != 4
            || !vid
                .bytes()
                .chain(pid.bytes())
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(
                "USB allowlist entries must contain two four-digit hexadecimal IDs".to_owned(),
            );
        }
        allowlist.insert(format!(
            "{}:{}",
            vid.to_ascii_lowercase(),
            pid.to_ascii_lowercase()
        ));
    }
    Ok(zorva_core::protection::UsbPolicyUpdate {
        mode: mode.to_owned(),
        allowlist: allowlist.into_iter().collect(),
    })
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
    let entries = std::fs::read_dir(root)?.collect::<io::Result<Vec<_>>>()?;
    for entry in &entries {
        let dir = entry.path();
        let (Some(vid), Some(pid)) = (read_attr(&dir, "idVendor"), read_attr(&dir, "idProduct"))
        else {
            continue;
        };
        let location = entry.file_name().to_string_lossy().into_owned();
        let prefix = format!("{location}:");
        let interfaces: Vec<_> = entries
            .iter()
            .filter(|interface| {
                interface
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(&prefix))
            })
            .collect();
        let expected =
            read_attr(&dir, "bNumInterfaces").and_then(|value| value.parse::<usize>().ok());
        let mut interface_classes: Vec<_> = interfaces
            .iter()
            .filter_map(|interface| {
                read_attr(&interface.path(), "bInterfaceClass")
                    .filter(|class| {
                        class.len() == 2 && class.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                    .map(|class| class.to_ascii_lowercase())
            })
            .collect();
        let interface_classes_complete = expected.is_some_and(|count| {
            count > 0 && interfaces.len() == count && interface_classes.len() == count
        });
        interface_classes.sort();
        interface_classes.dedup();
        devices.push(UsbDevice {
            location,
            vid: vid.to_ascii_lowercase(),
            pid: pid.to_ascii_lowercase(),
            serial: read_attr(&dir, "serial"),
            class: read_attr(&dir, "bDeviceClass"),
            interface_classes,
            interface_classes_complete,
        });
    }
    devices.sort_by(|left, right| {
        (left.vid.as_str(), left.pid.as_str(), left.location.as_str()).cmp(&(
            right.vid.as_str(),
            right.pid.as_str(),
            right.location.as_str(),
        ))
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
            location: "test".into(),
            vid: vid.to_owned(),
            pid: pid.to_owned(),
            serial: Some("SERIAL".to_owned()),
            class: class.map(str::to_owned),
            interface_classes: Vec::new(),
            interface_classes_complete: false,
        }
    }

    #[test]
    fn evaluates_audit_allowlist_and_read_only_modes() {
        let storage = device("058f", "6387", Some("08"));
        let mut keyboard = device("046d", "c31c", Some("00"));
        keyboard.interface_classes = vec!["03".into()];
        keyboard.interface_classes_complete = true;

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
        let unclassified = device("046d", "c31c", Some("00"));
        assert_eq!(read_only.evaluate(&unclassified), UsbDecision::Unknown);
        let missing_class = device("046d", "c31c", None);
        assert_eq!(read_only.evaluate(&missing_class), UsbDecision::Unknown);
        let mut composite = device("058f", "6387", Some("00"));
        composite.interface_classes = vec!["03".into(), "08".into()];
        assert_eq!(read_only.evaluate(&composite), UsbDecision::ReadOnly);
    }

    #[test]
    fn parses_mode_names() {
        assert_eq!(UsbMode::parse("AUDIT"), Some(UsbMode::Audit));
        assert_eq!(UsbMode::parse("allowlist"), Some(UsbMode::Allowlist));
        assert_eq!(UsbMode::parse("read-only"), Some(UsbMode::ReadOnly));
        assert_eq!(UsbMode::parse("nonsense"), None);
    }

    #[test]
    fn incomplete_composite_interface_data_never_reports_allow() {
        let root = std::env::temp_dir().join(format!("zorva-usb-partial-{}", uuid::Uuid::new_v4()));
        let dir = root.join("1-1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("idVendor"), "1234").unwrap();
        fs::write(dir.join("idProduct"), "5678").unwrap();
        fs::write(dir.join("bDeviceClass"), "00").unwrap();
        fs::write(dir.join("bNumInterfaces"), "2").unwrap();
        let first = root.join("1-1:1.0");
        fs::create_dir_all(&first).unwrap();
        fs::write(first.join("bInterfaceClass"), "03").unwrap();
        let policy = UsbPolicy {
            mode: UsbMode::ReadOnly,
            allowlist: vec![],
        };
        assert_eq!(
            policy.evaluate(&scan_sysfs(&root).unwrap()[0]),
            UsbDecision::Unknown
        );
        let second = root.join("1-1:1.1");
        fs::create_dir_all(&second).unwrap();
        fs::write(second.join("bInterfaceClass"), "invalid").unwrap();
        assert_eq!(
            policy.evaluate(&scan_sysfs(&root).unwrap()[0]),
            UsbDecision::Unknown
        );
        fs::write(second.join("bInterfaceClass"), "03").unwrap();
        assert_eq!(
            policy.evaluate(&scan_sysfs(&root).unwrap()[0]),
            UsbDecision::Allow
        );
        fs::write(second.join("bInterfaceClass"), "08").unwrap();
        assert_eq!(
            policy.evaluate(&scan_sysfs(&root).unwrap()[0]),
            UsbDecision::ReadOnly
        );
        fs::remove_dir_all(root).unwrap();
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
        fs::write(device_dir.join("bNumInterfaces"), "1\n").unwrap();
        fs::write(device_dir.join("serial"), "ABC123\n").expect("write serial");
        let interface = root.join("1-1:1.0");
        fs::create_dir_all(&interface).unwrap();
        fs::write(interface.join("bInterfaceClass"), "08\n").unwrap();

        let devices = scan_sysfs(&root).expect("scan sysfs");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].vid, "058f");
        assert_eq!(devices[0].pid, "6387");
        assert_eq!(devices[0].class.as_deref(), Some("08"));
        assert_eq!(devices[0].location, "1-1");
        assert_eq!(devices[0].interface_classes, ["08"]);
        assert!(devices[0].interface_classes_complete);
        assert_eq!(devices[0].serial.as_deref(), Some("ABC123"));

        fs::remove_dir_all(&root).expect("cleanup");
    }
}
