//! User-session Secret Service (`oo7`) helper for `zorva-cli` and `mdm-gui`.

use std::collections::BTreeMap;
use std::io::Write as _;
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
}
