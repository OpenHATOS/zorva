//! Append-only OCSF JSONL log with single-generation rotation.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Default rotation size for the local OCSF log.
pub(crate) const DEFAULT_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Appends JSONL text to `path`, rotating the previous file to `<path>.1`
/// when it already exceeds `max_bytes`.
///
/// # Errors
///
/// Returns an error if the log cannot be rotated or written.
pub(crate) fn append(path: &Path, text: &str, max_bytes: u64) -> io::Result<()> {
    if fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() >= max_bytes) {
        let rotated = rotated_path(path);
        if rotated.exists() {
            fs::remove_file(&rotated)?;
        }
        fs::rename(path, &rotated)?;
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    // Owner-only permissions apply on Unix. Windows files inherit the ACL of
    // their directory, so the agent's data directory must keep its own ACL.
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.flush()
}

fn rotated_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".1");
    path.with_file_name(name)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn appends_and_rotates_one_generation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("logs/ocsf-events.jsonl");
        append(&path, "{\"a\":1}\n", 64).expect("first");
        append(&path, "{\"a\":2}\n", 64).expect("second");
        assert_eq!(
            fs::read_to_string(&path).expect("log"),
            "{\"a\":1}\n{\"a\":2}\n"
        );

        append(&path, "{\"a\":3}\n", 8).expect("rotating");
        assert_eq!(fs::read_to_string(&path).expect("log"), "{\"a\":3}\n");
        assert_eq!(
            fs::read_to_string(rotated_path(&path)).expect("rotated"),
            "{\"a\":1}\n{\"a\":2}\n"
        );
        append(&path, "{\"a\":4}\n", 8).expect("second rotation");
        assert_eq!(fs::read_to_string(&path).expect("log"), "{\"a\":4}\n");
        assert_eq!(
            fs::read_to_string(rotated_path(&path)).expect("rotated"),
            "{\"a\":3}\n"
        );
        assert_eq!(fs::metadata(&path).expect("mode").mode() & 0o777, 0o600);
    }
}
