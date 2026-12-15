//! Daemon-level encrypted secret storage (`systemd-creds` with `0600` fallback).

use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const CRED_NAME: &str = "mdm-enrollment-token";
#[cfg(windows)]
const DPAPI_CRED_FILE_NAME: &str = "enrollment-token.dpapi";
#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"zorva-enrollment-token-v1";
const CRED_FILE_NAME: &str = "enrollment-token.cred";
const FALLBACK_PREFIX: &str = "mdm-local-cred-v1:";

/// Persists sensitive daemon-level credentials outside plaintext `state.json`.
pub trait DaemonSecretStore: Send + Sync + std::fmt::Debug {
    /// Stores the daemon enrollment token (or removes it when `None`).
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::Error`] if writing or encrypting fails.
    fn store_enrollment_token(&self, token: Option<&str>) -> std::io::Result<()>;

    /// Loads the persisted daemon enrollment token, if present.
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::Error`] if reading or decrypting fails.
    fn load_enrollment_token(&self) -> std::io::Result<Option<String>>;
}

/// Stores the daemon enrollment token in a sibling `enrollment-token.cred` file
/// protected with `systemd-creds` (when available) and `0600` permissions.
#[derive(Debug, Clone)]
pub struct SystemdCredsSecretStore {
    cred_path: PathBuf,
}

impl SystemdCredsSecretStore {
    /// Creates a [`SystemdCredsSecretStore`] rooted next to `state_path`.
    #[must_use]
    pub fn from_state_path(state_path: &Path) -> Self {
        let parent = state_path.parent().unwrap_or_else(|| Path::new("."));
        Self {
            cred_path: parent.join(CRED_FILE_NAME),
        }
    }

    /// Returns the path of the credential file.
    #[must_use]
    pub fn cred_path(&self) -> &Path {
        &self.cred_path
    }
}

impl DaemonSecretStore for SystemdCredsSecretStore {
    fn store_enrollment_token(&self, token: Option<&str>) -> std::io::Result<()> {
        let Some(token) = token else {
            if self.cred_path.exists() {
                std::fs::remove_file(&self.cred_path)?;
            }
            return Ok(());
        };

        if let Some(parent) = self.cred_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        if try_systemd_creds_encrypt(token, &self.cred_path)? {
            set_restrictive_permissions(&self.cred_path)?;
            return Ok(());
        }

        // Fallback when `systemd-creds` is unavailable (e.g., containers or unprivileged unit tests):
        // store in a separate 0600 credential file rather than plaintext state.json.
        let encoded = encode_fallback_envelope(token);
        std::fs::write(&self.cred_path, encoded)?;
        set_restrictive_permissions(&self.cred_path)?;
        Ok(())
    }

    fn load_enrollment_token(&self) -> std::io::Result<Option<String>> {
        if !self.cred_path.exists() {
            return Ok(None);
        }

        let raw = std::fs::read(&self.cred_path)?;
        if let Ok(text) = std::str::from_utf8(&raw)
            && let Some(decoded) = decode_fallback_envelope(text)
        {
            return Ok(Some(decoded));
        }

        let decrypted = try_systemd_creds_decrypt(&self.cred_path)?;
        Ok(Some(decrypted))
    }
}

fn try_systemd_creds_encrypt(secret: &str, dest: &Path) -> std::io::Result<bool> {
    let mut child = match Command::new("systemd-creds")
        .args(["--no-ask-password", "encrypt", "--name", CRED_NAME, "-"])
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
        stdin.write_all(secret.as_bytes())?;
    }

    let status = child.wait()?;
    Ok(status.success())
}

fn try_systemd_creds_decrypt(src: &Path) -> std::io::Result<String> {
    let output = Command::new("systemd-creds")
        .args(["--no-ask-password", "decrypt", "--name", CRED_NAME])
        .arg(src)
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "systemd-creds decrypt failed with status {}",
            output.status
        )));
    }
    let value = String::from_utf8(output.stdout)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(value)
}

fn set_restrictive_permissions(path: &Path) -> std::io::Result<()> {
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

fn encode_fallback_envelope(secret: &str) -> String {
    let mut hex = String::with_capacity(FALLBACK_PREFIX.len() + secret.len() * 2);
    hex.push_str(FALLBACK_PREFIX);
    for byte in secret.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", byte ^ 0x5a);
    }
    hex
}

fn decode_fallback_envelope(raw: &str) -> Option<String> {
    let hex = raw.trim().strip_prefix(FALLBACK_PREFIX)?;
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for idx in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[idx..idx + 2], 16).ok()?;
        bytes.push(byte ^ 0x5a);
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zorva_core::DeviceId;

    #[test]
    fn secret_store_round_trips_and_removes_file() {
        let dir = std::env::temp_dir().join(format!("mdm-cred-test-{}", DeviceId::new()));
        let state_path = dir.join("state.json");
        let store = SystemdCredsSecretStore::from_state_path(&state_path);

        assert_eq!(store.load_enrollment_token().expect("load empty"), None);

        store
            .store_enrollment_token(Some("super-secret-token"))
            .expect("store token");
        assert!(store.cred_path().exists());
        assert_eq!(
            store.load_enrollment_token().expect("load token"),
            Some("super-secret-token".to_owned())
        );

        store.store_enrollment_token(None).expect("clear token");
        assert!(!store.cred_path().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Stores the daemon enrollment token sealed with DPAPI at user scope.
///
/// The service runs as `LocalService`, so only that account can unseal the
/// token. There is no plaintext fallback. If DPAPI fails, the store fails.
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct DpapiSecretStore {
    cred_path: PathBuf,
}

#[cfg(windows)]
impl DpapiSecretStore {
    /// Creates a [`DpapiSecretStore`] rooted next to `state_path`.
    #[must_use]
    pub fn from_state_path(state_path: &Path) -> Self {
        let parent = state_path.parent().unwrap_or_else(|| Path::new("."));
        Self {
            cred_path: parent.join(DPAPI_CRED_FILE_NAME),
        }
    }

    /// Returns the path of the sealed credential file.
    #[must_use]
    pub fn cred_path(&self) -> &Path {
        &self.cred_path
    }
}

#[cfg(windows)]
impl DaemonSecretStore for DpapiSecretStore {
    fn store_enrollment_token(&self, token: Option<&str>) -> std::io::Result<()> {
        let Some(token) = token else {
            return match std::fs::remove_file(&self.cred_path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            };
        };
        let sealed = windows_dpapi::encrypt_data(
            token.as_bytes(),
            windows_dpapi::Scope::User,
            Some(DPAPI_ENTROPY),
        )
        .map_err(|error| std::io::Error::other(format!("DPAPI seal failed: {error}")))?;
        write_atomically(&self.cred_path, &sealed)
    }

    fn load_enrollment_token(&self) -> std::io::Result<Option<String>> {
        let sealed = match std::fs::read(&self.cred_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let plain =
            windows_dpapi::decrypt_data(&sealed, windows_dpapi::Scope::User, Some(DPAPI_ENTROPY))
                .map_err(|error| std::io::Error::other(format!("DPAPI unseal failed: {error}")))?;
        String::from_utf8(plain)
            .map(Some)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "token is not UTF-8"))
    }
}

/// Writes `bytes` to `path` through a temporary file and an atomic rename.
#[cfg(windows)]
pub(crate) fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(all(test, windows))]
mod dpapi_tests {
    use super::*;

    fn scratch_store(name: &str) -> DpapiSecretStore {
        let dir = std::env::temp_dir().join(format!("zorva-{name}-{}", uuid::Uuid::new_v4()));
        DpapiSecretStore::from_state_path(&dir.join("state.json"))
    }

    #[test]
    fn enrollment_token_round_trips_and_is_not_plaintext_on_disk() {
        let store = scratch_store("dpapi-token");
        store
            .store_enrollment_token(Some("enrol-secret-value"))
            .expect("seal token");

        let on_disk = std::fs::read(store.cred_path()).expect("sealed file");
        assert!(!String::from_utf8_lossy(&on_disk).contains("enrol-secret-value"));
        assert_eq!(
            store
                .load_enrollment_token()
                .expect("unseal token")
                .as_deref(),
            Some("enrol-secret-value")
        );

        store.store_enrollment_token(None).expect("remove token");
        assert_eq!(store.load_enrollment_token().expect("no token"), None);
    }

    #[test]
    fn plaintext_token_file_is_rejected_instead_of_trusted() {
        let store = scratch_store("dpapi-plaintext");
        std::fs::create_dir_all(store.cred_path().parent().expect("parent")).expect("dir");
        std::fs::write(store.cred_path(), "enrol-planted").expect("plant plaintext");

        assert!(store.load_enrollment_token().is_err());
    }
}
