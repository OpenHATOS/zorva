//! TPM 2.0-backed (with software fallback) device identity and mTLS certificate storage.

use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zorva_core::{ClientCertBundle, DeviceIdentityKey, MtlsError};

const KEY_CRED_FILE: &str = "device-identity.cred";
const CERT_FILE: &str = "client-cert.json";
const TPM_FALLBACK_PREFIX: &str = "mdm-sw-key-v1:";
const TPM_CRED_NAME: &str = "mdm-device-identity";

/// Manages the device's [`DeviceIdentityKey`] and [`ClientCertBundle`] outside `state.json`.
#[derive(Debug, Clone)]
pub struct DeviceIdentityStore {
    key_path: PathBuf,
    cert_path: PathBuf,
}

impl DeviceIdentityStore {
    /// Creates a [`DeviceIdentityStore`] rooted in the same directory as `state_path`.
    #[must_use]
    pub fn from_state_path(state_path: &Path) -> Self {
        let parent = state_path.parent().unwrap_or_else(|| Path::new("."));
        Self {
            key_path: parent.join(KEY_CRED_FILE),
            cert_path: parent.join(CERT_FILE),
        }
    }

    /// Detects whether a TPM 2.0 resource manager device (`/dev/tpmrm0`) is present.
    #[must_use]
    pub fn has_tpm2_device() -> bool {
        // `systemd-creds` and `/dev/tpmrm0` exist only on Linux hosts.
        crate::host::linux_commands_available() && Path::new("/dev/tpmrm0").exists()
    }

    /// Loads an existing [`DeviceIdentityKey`] or generates and seals a new one.
    ///
    /// Uses `systemd-creds encrypt --with-key=tpm2` when `/dev/tpmrm0` and `systemd-creds`
    /// are available, falling back to a `0600` software-sealed key file on VMs without vTPM.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError`] if key generation or deserialization fails.
    pub fn load_or_create_key(&self) -> Result<DeviceIdentityKey, MtlsError> {
        if self.key_path.exists()
            && let Some(key) = self.try_load_key()
        {
            return Ok(key);
        }

        let tpm_available = Self::has_tpm2_device();
        let key = DeviceIdentityKey::generate(tpm_available)?;
        let _ = self.save_key(&key);
        Ok(key)
    }

    /// Checks that the active identity can be recovered from local storage.
    pub(crate) fn contains_key(&self, key: &DeviceIdentityKey) -> bool {
        self.try_load_key()
            .is_some_and(|saved| saved.public_key_b64() == key.public_key_b64())
    }

    /// Loads the persisted [`ClientCertBundle`], if present and valid JSON.
    #[must_use]
    pub fn load_cert(&self) -> Option<ClientCertBundle> {
        let raw = std::fs::read_to_string(&self.cert_path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    /// Persists or clears the [`ClientCertBundle`] with `0600` permissions.
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::Error`] if writing or removing the certificate file fails.
    pub fn store_cert(&self, cert: Option<&ClientCertBundle>) -> std::io::Result<()> {
        let Some(cert) = cert else {
            if self.cert_path.exists() {
                std::fs::remove_file(&self.cert_path)?;
            }
            return Ok(());
        };
        let parent = self.cert_path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let json = serde_json::to_string_pretty(cert).map_err(std::io::Error::other)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(json.as_bytes())?;
        temp.as_file().sync_all()?;
        temp.persist(&self.cert_path).map_err(|error| error.error)?;
        Ok(())
    }

    fn try_load_key(&self) -> Option<DeviceIdentityKey> {
        let raw = std::fs::read(&self.key_path).ok()?;
        if let Ok(text) = std::str::from_utf8(&raw)
            && let Some(seed_b64) = decode_sw_key_envelope(text)
        {
            return DeviceIdentityKey::from_seed_base64(&seed_b64, false).ok();
        }
        let seed_b64 = try_tpm2_decrypt(&self.key_path)?;
        DeviceIdentityKey::from_seed_base64(&seed_b64, true).ok()
    }

    fn save_key(&self, key: &DeviceIdentityKey) -> std::io::Result<()> {
        if let Some(parent) = self.key_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let seed_b64 = key.seed_base64();
        if key.is_tpm_backed() && try_tpm2_encrypt(&seed_b64, &self.key_path)? {
            set_mode_600(&self.key_path)?;
            return Ok(());
        }
        let encoded = encode_sw_key_envelope(&seed_b64);
        std::fs::write(&self.key_path, encoded)?;
        set_mode_600(&self.key_path)?;
        Ok(())
    }
}

fn try_tpm2_encrypt(seed_b64: &str, dest: &Path) -> std::io::Result<bool> {
    let mut child = match Command::new("systemd-creds")
        .args(["encrypt", "--with-key=tpm2", "--name", TPM_CRED_NAME, "-"])
        .arg(dest)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(seed_b64.as_bytes())?;
    }
    let status = child.wait()?;
    Ok(status.success())
}

fn try_tpm2_decrypt(src: &Path) -> Option<String> {
    let output = Command::new("systemd-creds")
        .args(["decrypt", "--name", TPM_CRED_NAME])
        .arg(src)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn set_mode_600(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn encode_sw_key_envelope(seed_b64: &str) -> String {
    let mut hex = String::with_capacity(TPM_FALLBACK_PREFIX.len() + seed_b64.len() * 2);
    hex.push_str(TPM_FALLBACK_PREFIX);
    for b in seed_b64.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b ^ 0xa5);
    }
    hex
}

fn decode_sw_key_envelope(raw: &str) -> Option<String> {
    let hex = raw.trim().strip_prefix(TPM_FALLBACK_PREFIX)?;
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for idx in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[idx..idx + 2], 16).ok()?;
        bytes.push(byte ^ 0xa5);
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zorva_core::DeviceId;

    #[test]
    fn identity_store_persists_key_and_cert_in_software_fallback() {
        let dir = std::env::temp_dir().join(format!("mdm-id-test-{}", DeviceId::new()));
        let state_path = dir.join("state.json");
        let store = DeviceIdentityStore::from_state_path(&state_path);

        let key1 = store.load_or_create_key().expect("create key");
        let key2 = store.load_or_create_key().expect("reload key");
        assert_eq!(key1.seed_base64(), key2.seed_base64());

        let ca = zorva_core::DeviceCa::generate().expect("ca");
        let dev_id = DeviceId::new();
        let pub_bytes = zorva_core::verify_device_csr(&key1.sign_csr(dev_id)).expect("csr");
        let cert = ca
            .issue_client_cert(dev_id, &pub_bytes, 3600)
            .expect("cert");
        store.store_cert(Some(&cert)).expect("store cert");

        let loaded = store.load_cert().expect("load cert");
        assert_eq!(loaded.serial_hex, cert.serial_hex);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
