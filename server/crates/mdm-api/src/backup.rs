use chrono::{DateTime, Utc};
use mdm_core::{open_recovery_key, seal_recovery_key};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

/// Versioned encrypted snapshot of `mdm-api` keys, config, and optional PostgreSQL dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupBundle {
    /// Snapshot format version.
    pub format_version: u32,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Selected environment secrets/keys (`MDM_POLICY_SIGNING_KEY`, `MDM_CA_KEY`, `MDM_ESCROW_MASTER_KEY`).
    pub keys: BTreeMap<String, String>,
    /// Optional plain SQL dump from `pg_dump`.
    #[serde(default)]
    pub database_sql: Option<String>,
}

/// Seals a [`BackupBundle`] with an AES-256-GCM key using AAD `"mdm-api-backup-v1"`.
///
/// # Errors
///
/// Returns an error string if JSON serialization or encryption fails.
pub fn seal_backup_bundle(key: &[u8; 32], bundle: &BackupBundle) -> Result<String, String> {
    let json = serde_json::to_string(bundle).map_err(|e| format!("serialize backup: {e}"))?;
    seal_recovery_key(key, b"mdm-api-backup-v1", &json).map_err(|e| format!("seal backup: {e}"))
}

/// Decrypts and parses a sealed [`BackupBundle`].
///
/// # Errors
///
/// Returns an error string if decryption or JSON parsing fails.
pub fn open_backup_bundle(key: &[u8; 32], sealed: &str) -> Result<BackupBundle, String> {
    let plain = open_recovery_key(key, b"mdm-api-backup-v1", sealed)
        .map_err(|e| format!("decrypt backup: {e}"))?;
    serde_json::from_str(&plain).map_err(|e| format!("parse backup JSON: {e}"))
}

/// Executes `mdm-api backup` writing an encrypted bundle to `output_path`.
///
/// # Errors
///
/// Returns an error if key loading, `pg_dump` (when `database_url` is set), or file writing fails.
pub fn run_backup(
    output_path: &Path,
    database_url: Option<&str>,
    master_key: &[u8; 32],
) -> Result<(), String> {
    let mut keys = BTreeMap::new();
    for var in [
        "MDM_POLICY_SIGNING_KEY",
        "MDM_CA_KEY",
        "MDM_ESCROW_MASTER_KEY",
    ] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            keys.insert(var.to_owned(), val);
        }
    }

    let database_sql = if let Some(url) = database_url {
        let out = Command::new("pg_dump")
            .arg("--clean")
            .arg("--if-exists")
            .arg(url)
            .output()
            .map_err(|e| format!("failed to execute pg_dump: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "pg_dump failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    };

    let bundle = BackupBundle {
        format_version: 1,
        created_at: Utc::now(),
        keys,
        database_sql,
    };
    let sealed = seal_backup_bundle(master_key, &bundle)?;
    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("create backup dir: {e}"))?;
    }
    std::fs::write(output_path, sealed).map_err(|e| format!("write backup file: {e}"))?;
    Ok(())
}

/// Executes `mdm-api restore` reading an encrypted bundle from `input_path`.
///
/// # Errors
///
/// Returns an error if reading, decrypting, or `psql` restore (when SQL + `database_url` exist) fails.
pub fn run_restore(
    input_path: &Path,
    database_url: Option<&str>,
    master_key: &[u8; 32],
) -> Result<BackupBundle, String> {
    let sealed =
        std::fs::read_to_string(input_path).map_err(|e| format!("read backup file: {e}"))?;
    let bundle = open_backup_bundle(master_key, &sealed)?;

    if let (Some(sql), Some(url)) = (bundle.database_sql.as_deref(), database_url) {
        let mut child = Command::new("psql")
            .arg(url)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn psql: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write as _;
            stdin
                .write_all(sql.as_bytes())
                .map_err(|e| format!("write SQL to psql: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("wait for psql restore: {e}"))?;
        if !status.success() {
            return Err("psql restore exited with non-zero status".to_owned());
        }
    }

    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::generate_escrow_master_key;

    #[test]
    fn backup_and_restore_encrypted_bundle_round_trip() {
        let key = generate_escrow_master_key();
        let bundle = BackupBundle {
            format_version: 1,
            created_at: Utc::now(),
            keys: BTreeMap::from([("MDM_POLICY_SIGNING_KEY".to_owned(), "k1:secret".to_owned())]),
            database_sql: Some("SELECT 1;".to_owned()),
        };

        let sealed = seal_backup_bundle(&key, &bundle).expect("seal");
        assert!(!sealed.contains("k1:secret"));
        let restored = open_backup_bundle(&key, &sealed).expect("open");
        assert_eq!(restored, bundle);

        // Wrong key must fail decryption.
        let other_key = generate_escrow_master_key();
        assert!(open_backup_bundle(&other_key, &sealed).is_err());

        // File write + restore without DB URL succeeds cleanly.
        let path = std::env::temp_dir().join(format!("mdm-backup-{}.enc", uuid::Uuid::new_v4()));
        std::fs::write(&path, &sealed).expect("write");
        let loaded = run_restore(&path, None, &key).expect("restore");
        assert_eq!(loaded, bundle);
        let _ = std::fs::remove_file(&path);
    }
}
