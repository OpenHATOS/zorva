use serde::Deserialize;
use std::process::Command;
use zorva_core::{DiskEncryptionPosture, EncryptionBackend, VolumeEncryptionStatus};

/// Trait abstracting read-only disk encryption inspection commands for unit testing.
pub trait StorageExecutor: Send + Sync {
    /// Runs `lsblk --json -p -o NAME,TYPE,FSTYPE,MOUNTPOINT,PKNAME`.
    ///
    /// # Errors
    ///
    /// Returns an error string if the `lsblk` command cannot be executed or exits non-zero.
    fn lsblk_json(&self) -> Result<String, String>;

    /// Runs `cryptsetup luksDump <device>`.
    ///
    /// # Errors
    ///
    /// Returns an error string if `cryptsetup` fails or exits non-zero.
    fn cryptsetup_luks_dump(&self, device: &str) -> Result<String, String>;

    /// Runs `stratis pool list` (read-only).
    ///
    /// # Errors
    ///
    /// Returns an error string if `stratis` is unavailable or exits non-zero.
    fn stratis_pool_list(&self) -> Result<String, String>;
}

/// Real read-only system storage inspector.
#[derive(Debug, Default)]
pub struct SystemStorageExecutor;

impl StorageExecutor for SystemStorageExecutor {
    fn lsblk_json(&self) -> Result<String, String> {
        run_readonly_cmd(
            "lsblk",
            &["--json", "-p", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT,PKNAME"],
        )
    }

    fn cryptsetup_luks_dump(&self, device: &str) -> Result<String, String> {
        run_readonly_cmd("cryptsetup", &["luksDump", device])
    }

    fn stratis_pool_list(&self) -> Result<String, String> {
        run_readonly_cmd("stratis", &["pool", "list"])
    }
}

fn run_readonly_cmd(bin: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .map_err(|err| format!("failed to execute {bin}: {err}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("{bin} failed: {}", stderr.trim()))
    }
}

#[derive(Debug, Deserialize)]
struct LsblkOutput {
    #[serde(default)]
    blockdevices: Vec<LsblkNode>,
}

#[derive(Debug, Clone, Deserialize)]
struct LsblkNode {
    name: String,
    #[serde(rename = "type", default)]
    dev_type: String,
    #[serde(default)]
    fstype: Option<String>,
    #[serde(default)]
    mountpoint: Option<String>,
    #[serde(default)]
    pkname: Option<String>,
    #[serde(default)]
    children: Vec<LsblkNode>,
}

/// Flattened mount entry discovered from `lsblk --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredMount {
    /// Target mount point (`/` or `/home`).
    pub mount_point: String,
    /// Mounted block/mapper device path.
    pub device_path: String,
    /// Underlying crypto backing device path when inside a LUKS2 chain.
    pub luks_backing_device: Option<String>,
    /// Detected backend before detailed `cryptsetup`/`stratis` inspection.
    pub backend: EncryptionBackend,
    /// Extracted Stratis pool name when path looks like `/dev/mapper/stratis-...` or `/dev/stratis/<pool>/<fs>`.
    pub stratis_pool: Option<String>,
}

/// Parsed summary of `cryptsetup luksDump` output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LuksDumpInfo {
    /// Cipher suite string, if present.
    pub cipher: Option<String>,
    /// Active keyslot count.
    pub keyslot_count: u32,
    /// Whether `systemd-tpm2` token/keyslot is present.
    pub tpm2_bound: bool,
    /// Whether `clevis` token is present.
    pub clevis_bound: bool,
}

/// Parsed summary of a Stratis pool from `stratis pool list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StratisPoolInfo {
    /// Pool name.
    pub name: String,
    /// Whether the pool has encryption enabled.
    pub encrypted: bool,
    /// Whether TPM2/Clevis auto-unlock is indicated in pool properties.
    pub tpm2_bound: bool,
    /// Whether Clevis Tang/TPM binding is indicated.
    pub clevis_bound: bool,
}

/// Parses `lsblk --json` output and extracts `/` and `/home` encryption candidates.
#[must_use]
pub fn parse_lsblk_json(raw: &str) -> Vec<DiscoveredMount> {
    let Ok(parsed) = serde_json::from_str::<LsblkOutput>(raw) else {
        return Vec::new();
    };
    let mut results = Vec::new();
    for node in &parsed.blockdevices {
        visit_lsblk(node, None, &mut results);
    }
    results
}

fn visit_lsblk(node: &LsblkNode, parent_luks: Option<&str>, out: &mut Vec<DiscoveredMount>) {
    let is_luks = node.fstype.as_deref() == Some("crypto_LUKS") || node.dev_type == "crypt";
    let current_luks = if node.fstype.as_deref() == Some("crypto_LUKS") {
        Some(node.name.as_str())
    } else {
        parent_luks
    };

    if let Some(mp) = node.mountpoint.as_deref()
        && (mp == "/" || mp == "/home")
    {
        let stratis_pool = extract_stratis_pool(&node.name);
        let backend = if stratis_pool.is_some() {
            EncryptionBackend::Stratis
        } else if is_luks || current_luks.is_some() {
            EncryptionBackend::Luks2
        } else {
            EncryptionBackend::Unencrypted
        };
        let luks_backing_device = current_luks
            .map(ToOwned::to_owned)
            .or_else(|| node.pkname.clone());

        out.push(DiscoveredMount {
            mount_point: mp.to_owned(),
            device_path: node.name.clone(),
            luks_backing_device,
            backend,
            stratis_pool,
        });
    }

    for child in &node.children {
        visit_lsblk(child, current_luks, out);
    }
}

fn extract_stratis_pool(device_path: &str) -> Option<String> {
    if let Some(rest) = device_path.strip_prefix("/dev/stratis/") {
        return rest
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
    }
    if let Some(rest) = device_path.strip_prefix("/dev/mapper/stratis-") {
        // Format often starts with `/dev/mapper/stratis-<pool-uuid>-...`
        return rest
            .split('-')
            .next()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
    }
    None
}

/// Parses `cryptsetup luksDump` text output for cipher, active keyslots, TPM2, and Clevis tokens.
#[must_use]
pub fn parse_luks_dump(raw: &str) -> LuksDumpInfo {
    let mut info = LuksDumpInfo::default();
    let mut in_keyslots = false;
    let mut in_tokens = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();

        if lower.starts_with("keyslots:") {
            in_keyslots = true;
            in_tokens = false;
            continue;
        }
        if lower.starts_with("tokens:") {
            in_keyslots = false;
            in_tokens = true;
            continue;
        }
        if lower.starts_with("digests:") || lower.starts_with("segments:") {
            in_keyslots = false;
            in_tokens = false;
            continue;
        }

        if info.cipher.is_none()
            && (lower.starts_with("cipher:") || lower.starts_with("cipher name:"))
            && let Some((_, val)) = trimmed.split_once(':')
        {
            let cipher = val.trim();
            if !cipher.is_empty() {
                info.cipher = Some(cipher.to_owned());
            }
        }

        if in_keyslots && trimmed.ends_with(": luks2") {
            info.keyslot_count = info.keyslot_count.saturating_add(1);
        }

        if in_tokens || lower.contains("systemd-tpm2") || lower.contains("clevis") {
            if lower.contains("systemd-tpm2") || lower.contains("tpm2") {
                info.tpm2_bound = true;
            }
            if lower.contains("clevis") {
                info.clevis_bound = true;
            }
        }
    }

    info
}

/// Parses `stratis pool list` tabular output.
#[must_use]
pub fn parse_stratis_pools(raw: &str) -> Vec<StratisPoolInfo> {
    let mut pools = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Name") || trimmed.starts_with("---") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        let Some(name) = cols.first() else {
            continue;
        };
        let lower = trimmed.to_ascii_lowercase();
        let encrypted = lower.contains("key")
            || lower.contains("clevis")
            || lower.contains("encrypted")
            || lower.contains("in-use");
        let tpm2_bound = lower.contains("tpm2");
        let clevis_bound = lower.contains("clevis");
        pools.push(StratisPoolInfo {
            name: (*name).to_owned(),
            encrypted,
            tpm2_bound,
            clevis_bound,
        });
    }
    pools
}

/// Collects and evaluates full-disk encryption posture using `executor`.
#[must_use]
pub fn collect_disk_encryption_posture(
    executor: &dyn StorageExecutor,
    require_disk_encryption: bool,
) -> DiskEncryptionPosture {
    let mut notes = Vec::new();
    let mounts = match executor.lsblk_json() {
        Ok(json) => parse_lsblk_json(&json),
        Err(err) => {
            notes.push(format!("lsblk unavailable: {err}"));
            Vec::new()
        }
    };

    let stratis_pools = match executor.stratis_pool_list() {
        Ok(out) => parse_stratis_pools(&out),
        Err(_) => Vec::new(),
    };

    let mut volumes = Vec::with_capacity(mounts.len());
    for mount in mounts {
        let vol = inspect_mount(&mount, executor, &stratis_pools, &mut notes);
        volumes.push(vol);
    }

    evaluate_disk_encryption_posture(volumes, notes, require_disk_encryption)
}

fn inspect_mount(
    mount: &DiscoveredMount,
    executor: &dyn StorageExecutor,
    stratis_pools: &[StratisPoolInfo],
    notes: &mut Vec<String>,
) -> VolumeEncryptionStatus {
    match mount.backend {
        EncryptionBackend::Luks2 => {
            let target = mount
                .luks_backing_device
                .as_deref()
                .unwrap_or(&mount.device_path);
            let dump = match executor.cryptsetup_luks_dump(target) {
                Ok(raw) => parse_luks_dump(&raw),
                Err(err) => {
                    notes.push(format!("cryptsetup luksDump {target} failed: {err}"));
                    LuksDumpInfo::default()
                }
            };
            VolumeEncryptionStatus {
                mount_point: mount.mount_point.clone(),
                device_path: mount.device_path.clone(),
                backend: EncryptionBackend::Luks2,
                encrypted: true,
                cipher: dump.cipher,
                keyslot_count: Some(dump.keyslot_count),
                tpm2_bound: dump.tpm2_bound,
                clevis_bound: dump.clevis_bound,
                stratis_pool: None,
            }
        }
        EncryptionBackend::Stratis => {
            let pool_info = mount.stratis_pool.as_deref().and_then(|name| {
                stratis_pools
                    .iter()
                    .find(|p| p.name == name || p.name.starts_with(name))
            });
            let (encrypted, tpm2_bound, clevis_bound) = pool_info
                .map_or((false, false, false), |p| {
                    (p.encrypted, p.tpm2_bound, p.clevis_bound)
                });
            VolumeEncryptionStatus {
                mount_point: mount.mount_point.clone(),
                device_path: mount.device_path.clone(),
                backend: EncryptionBackend::Stratis,
                encrypted,
                cipher: encrypted.then(|| "aes-xts-plain64".to_owned()),
                keyslot_count: None,
                tpm2_bound,
                clevis_bound,
                stratis_pool: mount.stratis_pool.clone(),
            }
        }
        EncryptionBackend::Unencrypted | EncryptionBackend::Unknown => VolumeEncryptionStatus {
            mount_point: mount.mount_point.clone(),
            device_path: mount.device_path.clone(),
            backend: mount.backend,
            encrypted: false,
            cipher: None,
            keyslot_count: None,
            tpm2_bound: false,
            clevis_bound: false,
            stratis_pool: None,
        },
    }
}

/// Evaluates compliance from inspected volumes against `require_disk_encryption`.
#[must_use]
pub fn evaluate_disk_encryption_posture(
    volumes: Vec<VolumeEncryptionStatus>,
    mut notes: Vec<String>,
    require_disk_encryption: bool,
) -> DiskEncryptionPosture {
    let root_encrypted = volumes
        .iter()
        .find(|v| v.mount_point == "/")
        .is_some_and(|v| v.encrypted);

    let home_encrypted = volumes
        .iter()
        .find(|v| v.mount_point == "/home")
        .map_or(root_encrypted, |v| v.encrypted);

    let tpm2_auto_unlock = volumes
        .iter()
        .any(|v| v.encrypted && (v.tpm2_bound || v.clevis_bound));

    if require_disk_encryption && (!root_encrypted || !home_encrypted) {
        notes.push("unencrypted root or /home volume violates disk encryption policy".to_owned());
    }

    let compliant = !require_disk_encryption || (root_encrypted && home_encrypted);

    DiskEncryptionPosture {
        root_encrypted,
        home_encrypted,
        tpm2_auto_unlock,
        compliant,
        volumes,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockStorageExecutor {
        lsblk: Result<String, String>,
        luks_dump: Result<String, String>,
        stratis: Result<String, String>,
    }

    impl StorageExecutor for MockStorageExecutor {
        fn lsblk_json(&self) -> Result<String, String> {
            self.lsblk.clone()
        }

        fn cryptsetup_luks_dump(&self, _device: &str) -> Result<String, String> {
            self.luks_dump.clone()
        }

        fn stratis_pool_list(&self) -> Result<String, String> {
            self.stratis.clone()
        }
    }

    #[test]
    fn detects_luks2_with_tpm2_binding() {
        let lsblk = r#"{
          "blockdevices": [
            {
              "name": "/dev/nvme0n1p3",
              "type": "part",
              "fstype": "crypto_LUKS",
              "mountpoint": null,
              "children": [
                {
                  "name": "/dev/mapper/luks-root",
                  "type": "crypt",
                  "fstype": "btrfs",
                  "mountpoint": "/"
                }
              ]
            }
          ]
        }"#;
        let luks_dump = r"
LUKS header information
Version:        2
Cipher:         aes-xts-plain64
Keyslots:
  0: luks2
  1: luks2
Tokens:
  0: systemd-tpm2
";
        let exec = MockStorageExecutor {
            lsblk: Ok(lsblk.to_owned()),
            luks_dump: Ok(luks_dump.to_owned()),
            stratis: Err("not installed".to_owned()),
        };

        let posture = collect_disk_encryption_posture(&exec, true);
        assert!(posture.root_encrypted);
        assert!(posture.home_encrypted);
        assert!(posture.tpm2_auto_unlock);
        assert!(posture.compliant);
        assert_eq!(posture.volumes.len(), 1);
        assert_eq!(posture.volumes[0].keyslot_count, Some(2));
        assert_eq!(
            posture.volumes[0].cipher.as_deref(),
            Some("aes-xts-plain64")
        );
    }

    #[test]
    fn detects_fedora_45_stratis_encrypted_pool() {
        let lsblk = r#"{
          "blockdevices": [
            {
              "name": "/dev/stratis/pool_f45/home_fs",
              "type": "lvm",
              "fstype": "xfs",
              "mountpoint": "/home"
            },
            {
              "name": "/dev/mapper/luks-root",
              "type": "crypt",
              "fstype": "btrfs",
              "mountpoint": "/"
            }
          ]
        }"#;
        let stratis = r"
Name      Total Physical   Properties   UUID   Alerts
pool_f45  500 GiB          ~Ca,~Cr,Key  abcd   -
";
        let exec = MockStorageExecutor {
            lsblk: Ok(lsblk.to_owned()),
            luks_dump: Ok("Cipher: aes-xts-plain64\nKeyslots:\n  0: luks2\n".to_owned()),
            stratis: Ok(stratis.to_owned()),
        };

        let posture = collect_disk_encryption_posture(&exec, true);
        assert!(posture.root_encrypted);
        assert!(posture.home_encrypted);
        assert!(posture.compliant);
        let home = posture
            .volumes
            .iter()
            .find(|v| v.mount_point == "/home")
            .expect("/home volume");
        assert_eq!(home.backend, EncryptionBackend::Stratis);
        assert_eq!(home.stratis_pool.as_deref(), Some("pool_f45"));
    }

    #[test]
    fn unencrypted_root_fails_compliance_when_required() {
        let lsblk = r#"{
          "blockdevices": [
            {
              "name": "/dev/sda2",
              "type": "part",
              "fstype": "btrfs",
              "mountpoint": "/"
            }
          ]
        }"#;
        let exec = MockStorageExecutor {
            lsblk: Ok(lsblk.to_owned()),
            luks_dump: Err("not luks".to_owned()),
            stratis: Err("not installed".to_owned()),
        };

        let posture_required = collect_disk_encryption_posture(&exec, true);
        assert!(!posture_required.root_encrypted);
        assert!(!posture_required.compliant);

        let posture_optional = collect_disk_encryption_posture(&exec, false);
        assert!(posture_optional.compliant);
    }
}
