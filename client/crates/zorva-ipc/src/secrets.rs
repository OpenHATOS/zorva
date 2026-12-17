//! User-session secret storage (`oo7` Secret Service on Linux, DPAPI on Windows)
//! for `zorva-cli` and `zorva`.

use std::collections::BTreeMap;
use std::io::Write as _;
#[cfg(any(windows, test))]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::RwLock;

/// Secret Service attribute key used to namespace `OpenHATOS` MDM user secrets.
pub const SECRET_APP_ATTRIBUTE: &str = "application";
/// Secret Service attribute value for `OpenHATOS` MDM.
pub const SECRET_APP_VALUE: &str = "openhatos-mdm";
/// Secret Service attribute key identifying the secret name.
pub const SECRET_KEY_ATTRIBUTE: &str = "key";

/// Errors returned by [`UserSecretStore`] implementations.
#[derive(Debug, thiserror::Error)]
pub enum SecretStoreError {
    /// No Freedesktop Secret Service (`oo7`) provider or `secret-tool` binary is available.
    #[error("secret service unavailable: {0}")]
    Unavailable(String),

    /// Secret Service command failed.
    #[error("secret service operation failed: {0}")]
    OperationFailed(String),
}

/// Abstraction over user-session secret storage (backed by Fedora 45 `oo7` Secret Service).
pub trait UserSecretStore: Send + Sync {
    /// Retrieves a secret by `key`, returning `Ok(None)` if not present.
    ///
    /// # Errors
    ///
    /// Returns [`SecretStoreError`] if the secret store cannot be queried.
    fn get_secret(&self, key: &str) -> Result<Option<String>, SecretStoreError>;

    /// Stores or updates a secret under `key`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretStoreError`] if the secret cannot be persisted.
    fn set_secret(&self, key: &str, value: &str) -> Result<(), SecretStoreError>;

    /// Deletes a secret by `key`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretStoreError`] if deletion fails.
    fn delete_secret(&self, key: &str) -> Result<(), SecretStoreError>;
}

/// Secret store backed by the Freedesktop Secret Service (`oo7-daemon` on Fedora 45)
/// via `secret-tool`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Oo7SecretServiceStore;

impl UserSecretStore for Oo7SecretServiceStore {
    fn get_secret(&self, key: &str) -> Result<Option<String>, SecretStoreError> {
        let output = Command::new("secret-tool")
            .args([
                "lookup",
                SECRET_APP_ATTRIBUTE,
                SECRET_APP_VALUE,
                SECRET_KEY_ATTRIBUTE,
                key,
            ])
            .output()
            .map_err(|e| SecretStoreError::Unavailable(e.to_string()))?;

        if output.status.success() {
            let value = String::from_utf8_lossy(&output.stdout)
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            if value.is_empty() {
                Ok(None)
            } else {
                Ok(Some(value))
            }
        } else if output.status.code() == Some(1) {
            // `secret-tool lookup` exits with status 1 when no matching secret exists.
            Ok(None)
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Err(SecretStoreError::OperationFailed(stderr))
        }
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<(), SecretStoreError> {
        let label = format!("OpenHATOS MDM ({key})");
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label",
                &label,
                SECRET_APP_ATTRIBUTE,
                SECRET_APP_VALUE,
                SECRET_KEY_ATTRIBUTE,
                key,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| SecretStoreError::Unavailable(e.to_string()))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(value.as_bytes())
                .map_err(|e| SecretStoreError::OperationFailed(e.to_string()))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|e| SecretStoreError::OperationFailed(e.to_string()))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Err(SecretStoreError::OperationFailed(stderr))
        }
    }

    fn delete_secret(&self, key: &str) -> Result<(), SecretStoreError> {
        let output = Command::new("secret-tool")
            .args([
                "clear",
                SECRET_APP_ATTRIBUTE,
                SECRET_APP_VALUE,
                SECRET_KEY_ATTRIBUTE,
                key,
            ])
            .output()
            .map_err(|e| SecretStoreError::Unavailable(e.to_string()))?;

        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Err(SecretStoreError::OperationFailed(stderr))
        }
    }
}

/// Secret store backed by Windows user-scope DPAPI under `%LOCALAPPDATA%\Zorva\secrets`.
///
/// Each key is hashed with SHA-256 to derive the filename and sealed with per-key entropy
/// under `windows_dpapi::Scope::User`, so only the signed-in Windows user can unseal it.
#[cfg(any(windows, test))]
#[derive(Debug, Clone)]
pub struct WindowsUserSecretStore {
    root_dir: PathBuf,
}

#[cfg(any(windows, test))]
impl Default for WindowsUserSecretStore {
    fn default() -> Self {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        Self {
            root_dir: base.join("Zorva").join("secrets"),
        }
    }
}

#[cfg(any(windows, test))]
impl WindowsUserSecretStore {
    /// Creates a [`WindowsUserSecretStore`] storing encrypted blobs in `root_dir`.
    #[must_use]
    pub fn in_dir(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    fn key_path(&self, key: &str) -> PathBuf {
        let digest =
            zorva_core::sha256_fingerprint_hex(format!("{SECRET_APP_VALUE}:{key}").as_bytes());
        self.root_dir.join(format!("{digest}.dpapi"))
    }

    #[cfg(windows)]
    fn entropy(key: &str) -> Vec<u8> {
        format!("zorva-user-secret-v1:{SECRET_APP_VALUE}:{key}").into_bytes()
    }
}

#[cfg(windows)]
impl UserSecretStore for WindowsUserSecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<String>, SecretStoreError> {
        let path = self.key_path(key);
        let raw = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(SecretStoreError::OperationFailed(err.to_string())),
        };
        let entropy = Self::entropy(key);
        let plain = windows_dpapi::decrypt_data(&raw, windows_dpapi::Scope::User, Some(&entropy))
            .map_err(|err| {
            SecretStoreError::OperationFailed(format!("DPAPI decrypt failed: {err}"))
        })?;
        let value = String::from_utf8(plain)
            .map_err(|err| SecretStoreError::OperationFailed(err.to_string()))?;
        if value.is_empty() {
            Ok(None)
        } else {
            Ok(Some(value))
        }
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<(), SecretStoreError> {
        std::fs::create_dir_all(&self.root_dir)
            .map_err(|err| SecretStoreError::OperationFailed(err.to_string()))?;
        let entropy = Self::entropy(key);
        let sealed = windows_dpapi::encrypt_data(
            value.as_bytes(),
            windows_dpapi::Scope::User,
            Some(&entropy),
        )
        .map_err(|err| SecretStoreError::OperationFailed(format!("DPAPI encrypt failed: {err}")))?;
        let path = self.key_path(key);
        let tmp_path = path.with_extension("dpapi.tmp");
        std::fs::write(&tmp_path, &sealed)
            .map_err(|err| SecretStoreError::OperationFailed(err.to_string()))?;
        std::fs::rename(&tmp_path, &path)
            .map_err(|err| SecretStoreError::OperationFailed(err.to_string()))?;
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), SecretStoreError> {
        let path = self.key_path(key);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(SecretStoreError::OperationFailed(err.to_string())),
        }
    }
}

/// Platform-appropriate default [`UserSecretStore`].
#[cfg(windows)]
pub type DefaultUserSecretStore = WindowsUserSecretStore;

/// Platform-appropriate default [`UserSecretStore`].
#[cfg(not(windows))]
pub type DefaultUserSecretStore = Oo7SecretServiceStore;

/// In-memory [`UserSecretStore`] for unit tests.
#[derive(Debug, Default)]
pub struct InMemorySecretStore {
    entries: RwLock<BTreeMap<String, String>>,
}

impl UserSecretStore for InMemorySecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<String>, SecretStoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| SecretStoreError::OperationFailed("lock poisoned".to_owned()))?;
        Ok(guard.get(key).cloned())
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<(), SecretStoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| SecretStoreError::OperationFailed("lock poisoned".to_owned()))?;
        guard.insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), SecretStoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| SecretStoreError::OperationFailed("lock poisoned".to_owned()))?;
        guard.remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_secret_store_round_trips() {
        let store = InMemorySecretStore::default();
        assert_eq!(store.get_secret("enrollment_token").expect("get"), None);

        store
            .set_secret("enrollment_token", "tok-123")
            .expect("set");
        assert_eq!(
            store.get_secret("enrollment_token").expect("get"),
            Some("tok-123".to_owned())
        );

        store.delete_secret("enrollment_token").expect("delete");
        assert_eq!(store.get_secret("enrollment_token").expect("get"), None);
    }

    #[test]
    fn windows_secret_store_hashes_keys_into_safe_filenames() {
        let store = WindowsUserSecretStore::in_dir(PathBuf::from("test-secrets"));
        let p1 = store.key_path("../escape/attempt");
        let p2 = store.key_path("enrollment_token");
        assert_eq!(p1.parent(), Some(std::path::Path::new("test-secrets")));
        assert_ne!(p1, p2);
        assert_eq!(p1.extension().and_then(|e| e.to_str()), Some("dpapi"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_secret_store_round_trips_dpapi_secrets() {
        let dir = std::env::temp_dir().join(format!("zorva-user-secrets-{}", uuid::Uuid::new_v4()));
        let store = WindowsUserSecretStore::in_dir(dir.clone());
        assert_eq!(store.get_secret("enrollment_token").unwrap(), None);

        store
            .set_secret("enrollment_token", "top-secret-value")
            .unwrap();
        let on_disk = std::fs::read(store.key_path("enrollment_token")).unwrap();
        assert!(!String::from_utf8_lossy(&on_disk).contains("top-secret-value"));
        assert_eq!(
            store.get_secret("enrollment_token").unwrap().as_deref(),
            Some("top-secret-value")
        );

        store.delete_secret("enrollment_token").unwrap();
        assert_eq!(store.get_secret("enrollment_token").unwrap(), None);
        let _ = std::fs::remove_dir_all(dir);
    }
}
