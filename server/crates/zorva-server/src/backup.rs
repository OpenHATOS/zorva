use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;
use zorva_core::{open_recovery_key, seal_recovery_key};

/// Parses a 32-byte master key from a hexadecimal string.
#[must_use]
pub fn parse_master_key(raw: &str) -> Option<[u8; 32]> {
    let bytes = raw.trim().as_bytes();
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() || pairs.len() != 32 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut key = [0_u8; 32];
    for (byte, pair) in key.iter_mut().zip(pairs) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(key)
}

/// Versioned encrypted snapshot of `zorva-server` keys, config, and optional PostgreSQL dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupBundle {
    /// Snapshot format version.
    pub format_version: u32,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Selected environment secrets/keys (`MDM_POLICY_SIGNING_KEY`, `MDM_CA_KEY`, `MDM_ESCROW_MASTER_KEY`, `ZORVA_RELAY_TICKET_KEY`).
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

/// Executes `zorva-server backup` writing an encrypted bundle to `output_path`.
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
        "ZORVA_RELAY_TICKET_KEY",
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
            .args([
                "--if-exists",
                "--no-owner",
                "--no-privileges",
                "--dbname",
                url,
            ])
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
    write_private_file(output_path, sealed.as_bytes())
}

/// Executes `zorva-server restore` reading an encrypted bundle from `input_path`.
///
/// # Errors
///
/// Returns an error if reading, decrypting, or `psql` restore (when SQL + `database_url` exist) fails.
pub fn run_restore(
    input_path: &Path,
    database_url: Option<&str>,
    master_key: &[u8; 32],
) -> Result<BackupBundle, String> {
    let bundle = read_bundle(input_path, master_key)?;
    let Some(sql) = bundle.database_sql.as_deref() else {
        return Ok(bundle);
    };
    let url = database_url.ok_or("a destination database URL is required for this backup")?;
    let mut child = Command::new("psql")
        .args([
            "--no-psqlrc",
            "--quiet",
            "--set=ON_ERROR_STOP=on",
            "--single-transaction",
            "--file=-",
            "--dbname",
            url,
        ])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn psql: {e}"))?;

    let write_result = child
        .stdin
        .take()
        .ok_or("psql stdin is unavailable")
        .and_then(|mut stdin| {
            stdin
                .write_all(sql.as_bytes())
                .map_err(|_| "failed to send SQL to psql")
        });
    let status = child
        .wait()
        .map_err(|e| format!("wait for psql restore: {e}"))?;
    if !status.success() {
        return Err("psql restore failed".to_owned());
    }
    write_result?;
    Ok(bundle)
}

/// Writes recovered server keys as a private JSON file without changing the database.
///
/// # Errors
/// Returns an error on invalid input, a wrong key, or failure to create the output file.
pub fn restore_keys(
    input_path: &Path,
    output_path: &Path,
    master_key: &[u8; 32],
) -> Result<(), String> {
    let bundle = read_bundle(input_path, master_key)?;
    let json =
        serde_json::to_vec_pretty(&bundle.keys).map_err(|e| format!("serialize keys: {e}"))?;
    write_private_file(output_path, &json)
}

fn read_bundle(path: &Path, master_key: &[u8; 32]) -> Result<BackupBundle, String> {
    let sealed = std::fs::read_to_string(path).map_err(|e| format!("read backup file: {e}"))?;
    let bundle = open_backup_bundle(master_key, &sealed)?;
    if bundle.format_version != 1 {
        return Err(format!(
            "unsupported backup format {}",
            bundle.format_version
        ));
    }
    Ok(bundle)
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("create output file: {e}"))?;
    file.write_all(contents)
        .map_err(|e| format!("write output file: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zorva_core::generate_escrow_master_key;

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

        // Extract keys without a database and require a destination for a SQL restore.
        let path = std::env::temp_dir().join(format!("mdm-backup-{}.enc", uuid::Uuid::new_v4()));
        std::fs::write(&path, &sealed).expect("write");
        assert!(run_restore(&path, None, &key).is_err());
        let keys_path = path.with_extension("keys.json");
        restore_keys(&path, &keys_path, &key).expect("extract keys");
        let keys: BTreeMap<String, String> =
            serde_json::from_slice(&std::fs::read(&keys_path).expect("keys file")).expect("keys");
        assert_eq!(keys, bundle.keys);
        assert!(restore_keys(&path, &keys_path, &key).is_err());
        let _ = std::fs::remove_file(&keys_path);
        let _ = std::fs::remove_file(&path);
    }
}
