//! File integrity baseline and drift detection for critical system paths.
//!
//! The baseline records the SHA-256 and the mode, UID and GID of every regular
//! file below the configured roots. Drift detection reports added, removed and
//! modified files, and marks metadata-only changes separately.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Maximum directory depth captured below a configured root.
pub const MAX_DEPTH: usize = 4;
/// Files larger than this limit are recorded without a digest.
pub const MAX_HASH_BYTES: u64 = 8 * 1024 * 1024;

/// Metadata recorded for one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimMetadata {
    /// Hex-encoded SHA-256, empty when the file exceeds [`MAX_HASH_BYTES`].
    pub sha256: String,
    /// Permission bits including setuid and setgid bits.
    pub mode: u32,
    /// Owning user ID.
    pub uid: u32,
    /// Owning group ID.
    pub gid: u32,
}

/// Baseline keyed by absolute path.
pub type FimBaseline = BTreeMap<String, FimMetadata>;

/// What changed for one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FimChangeKind {
    /// The path did not exist in the baseline.
    Added,
    /// The path existed in both snapshots.
    Modified,
    /// The path existed in the baseline only.
    Removed,
}

/// One drift report entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimChange {
    /// Absolute path.
    pub path: String,
    /// Change category.
    pub kind: FimChangeKind,
    /// Baseline metadata, if any.
    pub previous: Option<FimMetadata>,
    /// Current metadata, if any.
    pub current: Option<FimMetadata>,
    /// True when only mode, UID or GID changed, not the digest.
    pub permission_changed: bool,
}

/// Hashes one regular file.
fn digest(path: &Path, size: u64) -> io::Result<String> {
    if size > MAX_HASH_BYTES {
        return Ok(String::new());
    }
    let bytes = fs::read(path)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn record(path: &Path, out: &mut FimBaseline, depth: usize) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.is_dir() {
        if depth >= MAX_DEPTH {
            return Ok(());
        }
        for entry in fs::read_dir(path)? {
            record(&entry?.path(), out, depth + 1)?;
        }
        return Ok(());
    }
    if !metadata.is_file() {
        return Ok(());
    }
    let Some(path) = path.to_str() else {
        return Ok(());
    };
    out.insert(
        path.to_owned(),
        FimMetadata {
            sha256: digest(path.as_ref(), metadata.len())?,
            mode: metadata.mode() & 0o7777,
            uid: metadata.uid(),
            gid: metadata.gid(),
        },
    );
    Ok(())
}

/// Captures the baseline for the configured roots.
///
/// # Errors
///
/// Returns an error when a configured root cannot be read, except when it does
/// not exist. Missing roots are captured as empty so their removal or later
/// creation can be reported. Symbolic links and
/// non-regular files are skipped, and files beyond [`MAX_HASH_BYTES`] are
/// recorded without a digest.
pub fn capture(roots: &[PathBuf]) -> io::Result<FimBaseline> {
    let mut baseline = FimBaseline::new();
    for root in roots {
        if !root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("FIM path {} is not absolute", root.display()),
            ));
        }
        match record(root, &mut baseline, 0) {
            Ok(()) => {}
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && matches!(fs::symlink_metadata(root), Err(ref root_error) if root_error.kind() == io::ErrorKind::NotFound) =>
                {}
            Err(error) => return Err(error),
        }
    }
    Ok(baseline)
}

/// Compares two baselines and returns the drift.
#[must_use]
pub fn diff(previous: &FimBaseline, current: &FimBaseline) -> Vec<FimChange> {
    let mut changes = Vec::new();
    for (path, old) in previous {
        match current.get(path) {
            None => changes.push(FimChange {
                path: path.clone(),
                kind: FimChangeKind::Removed,
                previous: Some(old.clone()),
                current: None,
                permission_changed: false,
            }),
            Some(new) if new != old => changes.push(FimChange {
                path: path.clone(),
                kind: FimChangeKind::Modified,
                previous: Some(old.clone()),
                current: Some(new.clone()),
                permission_changed: new.sha256 == old.sha256,
            }),
            Some(_) => {}
        }
    }
    for (path, new) in current {
        if !previous.contains_key(path) {
            changes.push(FimChange {
                path: path.clone(),
                kind: FimChangeKind::Added,
                previous: None,
                current: Some(new.clone()),
                permission_changed: false,
            });
        }
    }
    changes.sort_by(|left, right| left.path.cmp(&right.path));
    changes
}

#[cfg(test)]
mod tests {
    use super::{FimChangeKind, capture, diff};
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn scratch(name: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zorva-fim-{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    #[test]
    fn detects_hash_and_permission_drift() {
        let dir = scratch("drift");
        let watched = dir.join("watched");
        fs::create_dir_all(&watched).expect("create watched dir");
        let file = watched.join("sudoers-extra");
        fs::write(&file, b"alice ALL=(ALL) NOPASSWD: ALL\n").expect("write file");

        let baseline = capture(std::slice::from_ref(&watched)).expect("capture baseline");
        assert_eq!(baseline.len(), 1);
        let path = file.to_str().expect("utf8 path").to_owned();
        assert_ne!(baseline[&path].sha256, "");

        fs::set_permissions(&file, fs::Permissions::from_mode(0o4777)).expect("chmod");
        let after_mode = capture(std::slice::from_ref(&watched)).expect("capture after chmod");
        let changes = diff(&baseline, &after_mode);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, FimChangeKind::Modified);
        assert!(changes[0].permission_changed);

        fs::write(&file, b"bob ALL=(ALL) ALL\n").expect("rewrite file");
        let after_content = capture(std::slice::from_ref(&watched)).expect("capture after rewrite");
        let changes = diff(&after_mode, &after_content);
        assert_eq!(changes.len(), 1);
        assert!(!changes[0].permission_changed);
        assert_ne!(
            changes[0].previous.as_ref().expect("previous").sha256,
            changes[0].current.as_ref().expect("current").sha256
        );

        let added = watched.join("new.conf");
        fs::write(&added, b"x").expect("write added file");
        fs::remove_file(&file).expect("remove file");
        let after_tree =
            capture(std::slice::from_ref(&watched)).expect("capture after tree change");
        let changes = diff(&after_content, &after_tree);
        let kinds: Vec<FimChangeKind> = changes.iter().map(|change| change.kind).collect();
        assert!(kinds.contains(&FimChangeKind::Added));
        assert!(kinds.contains(&FimChangeKind::Removed));

        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn rejects_relative_roots() {
        let error = capture(&[PathBuf::from("relative/path")]).expect_err("reject relative root");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn missing_root_can_be_compared_for_removal_and_recreation() {
        let dir = scratch("missing-root");
        let root = dir.join("watched");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("example"), b"content").unwrap();
        let before = capture(std::slice::from_ref(&root)).unwrap();
        fs::remove_dir_all(&root).unwrap();
        let missing = capture(std::slice::from_ref(&root)).unwrap();
        assert_eq!(diff(&before, &missing)[0].kind, FimChangeKind::Removed);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("example"), b"content").unwrap();
        let restored = capture(std::slice::from_ref(&root)).unwrap();
        assert_eq!(diff(&missing, &restored)[0].kind, FimChangeKind::Added);
        fs::remove_dir_all(dir).unwrap();
    }
}
