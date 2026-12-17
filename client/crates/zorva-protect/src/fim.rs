//! File integrity baseline and drift detection for critical system paths.
//!
//! The baseline records the SHA-256 and the mode, UID and GID of every regular
//! file below the configured roots, and the metadata of monitored directories.
//! Drift detection reports additions, removals and modifications.

use std::collections::BTreeMap;
#[cfg(any(unix, windows))]
use std::fs;
use std::io;
#[cfg(any(unix, windows))]
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(all(test, target_os = "linux"))]
use std::os::unix::fs::OpenOptionsExt as _;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt as _;
use std::path::Path;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
#[cfg(any(unix, windows))]
use sha2::{Digest as _, Sha256};

/// Maximum directory depth captured below a configured root.
pub const MAX_DEPTH: usize = 4;
/// Files larger than this limit are recorded without a digest.
pub const MAX_HASH_BYTES: u64 = 8 * 1024 * 1024;

/// Metadata recorded for one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimMetadata {
    /// Hex-encoded SHA-256, empty for directories or files over [`MAX_HASH_BYTES`].
    pub sha256: String,
    /// Whether this entry is a directory rather than a regular file.
    #[serde(default)]
    pub is_directory: bool,
    /// Size and modification timestamps for files that exceed the hash limit.
    #[serde(default)]
    pub unhashed_fingerprint: Option<String>,
    /// Permission bits including setuid and setgid bits.
    pub mode: u32,
    /// Owning user ID.
    pub uid: u32,
    /// Owning group ID.
    pub gid: u32,
}

/// Baseline keyed by an absolute UTF-8 path or `nonutf8-hex:` and the raw path bytes.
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
    /// Absolute UTF-8 path, or `nonutf8-hex:` followed by the raw path bytes in hex.
    pub path: String,
    /// Change category.
    pub kind: FimChangeKind,
    /// Baseline metadata, if any.
    pub previous: Option<FimMetadata>,
    /// Current metadata, if any.
    pub current: Option<FimMetadata>,
    /// True when mode, UID or GID changed, including alongside content changes.
    pub permission_changed: bool,
}

#[cfg(unix)]
fn same_snapshot(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.is_file()
        && right.is_file()
        && left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mode() == right.mode()
        && left.uid() == right.uid()
        && left.gid() == right.gid()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

#[cfg(any(unix, windows))]
fn changed_during_capture() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "file changed during integrity capture",
    )
}

#[cfg(any(unix, windows))]
fn hash_bounded(reader: &mut impl io::Read) -> io::Result<String> {
    let mut reader = reader.take(MAX_HASH_BYTES + 1);
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut total = 0_u64;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += u64::try_from(count).map_err(|_| changed_during_capture())?;
        if total > MAX_HASH_BYTES {
            return Err(changed_during_capture());
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Hashes one regular file.
#[cfg(any(all(unix, not(target_os = "linux")), all(test, target_os = "linux")))]
fn digest(path: &Path, metadata: &fs::Metadata) -> io::Result<String> {
    if metadata.len() > MAX_HASH_BYTES {
        if !same_snapshot(metadata, &fs::symlink_metadata(path)?) {
            return Err(changed_during_capture());
        }
        return Ok(String::new());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let mut file = options.open(path)?;
    if !same_snapshot(metadata, &file.metadata()?) {
        return Err(changed_during_capture());
    }
    let digest = hash_bounded(&mut file)?;
    let after = file.metadata()?;
    if !same_snapshot(metadata, &after) || !same_snapshot(&after, &fs::symlink_metadata(path)?) {
        return Err(changed_during_capture());
    }
    Ok(digest)
}

// Absolute UTF-8 paths start with `/`, so they cannot collide with this prefix.
#[cfg(unix)]
fn path_key(path: &Path) -> String {
    path.to_str().map_or_else(
        || format!("nonutf8-hex:{}", hex::encode(path.as_os_str().as_bytes())),
        str::to_owned,
    )
}

#[cfg(all(unix, not(target_os = "linux")))]
fn record(path: &Path, out: &mut FimBaseline, depth: usize) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.is_dir() {
        if depth >= MAX_DEPTH {
            return Ok(());
        }
        out.insert(
            path_key(path),
            FimMetadata {
                sha256: String::new(),
                is_directory: true,
                unhashed_fingerprint: None,
                mode: metadata.mode() & 0o7777,
                uid: metadata.uid(),
                gid: metadata.gid(),
            },
        );
        for entry in fs::read_dir(path)? {
            record(&entry?.path(), out, depth + 1)?;
        }
        return Ok(());
    }
    if !metadata.is_file() {
        return Ok(());
    }
    out.insert(
        path_key(path),
        FimMetadata {
            sha256: digest(path, &metadata)?,
            is_directory: false,
            unhashed_fingerprint: (metadata.len() > MAX_HASH_BYTES).then(|| {
                format!(
                    "{}:{}:{}:{}:{}",
                    metadata.len(),
                    metadata.mtime(),
                    metadata.mtime_nsec(),
                    metadata.ctime(),
                    metadata.ctime_nsec()
                )
            }),
            mode: metadata.mode() & 0o7777,
            uid: metadata.uid(),
            gid: metadata.gid(),
        },
    );
    Ok(())
}

/// Reject relative paths and symbolic links in configured roots' parent paths.
pub(crate) fn validate_root(root: &Path) -> io::Result<()> {
    if !root.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("FIM path {} is not absolute", root.display()),
        ));
    }
    // Reject a linked parent without advancing the baseline or watching its target.
    for parent in root.ancestors().skip(1) {
        match std::fs::symlink_metadata(parent) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "FIM path {} has a symbolic link in its parent path",
                        root.display()
                    ),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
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
/// recorded without a digest. Non-UTF-8 paths use a reversible hex key.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn capture(roots: &[PathBuf]) -> io::Result<FimBaseline> {
    let mut baseline = FimBaseline::new();
    for root in roots {
        validate_root(root)?;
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

#[cfg(target_os = "linux")]
#[path = "fim_linux.rs"]
mod linux;

/// Captures a Linux baseline with descriptor-relative, no-follow traversal.
///
/// # Errors
///
/// Returns an error if a root cannot be captured safely or changes during capture.
#[cfg(target_os = "linux")]
pub fn capture(roots: &[PathBuf]) -> io::Result<FimBaseline> {
    linux::capture(roots)
}

/// Captures a Windows FIM baseline using bounded SHA-256 digests and Windows file attributes.
///
/// # Errors
///
/// Returns an error if a configured root is invalid, has a symlinked parent, or cannot be read.
#[cfg(windows)]
pub fn capture(roots: &[PathBuf]) -> io::Result<FimBaseline> {
    let mut baseline = FimBaseline::new();
    for root in roots {
        validate_root(root)?;
        match record_windows(root, &mut baseline, 0) {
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

#[cfg(windows)]
fn record_windows(path: &Path, out: &mut FimBaseline, depth: usize) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    let key = path.to_string_lossy().into_owned();
    let attrs = metadata.file_attributes();
    if metadata.is_dir() {
        if depth >= MAX_DEPTH {
            return Ok(());
        }
        out.insert(
            key,
            FimMetadata {
                sha256: String::new(),
                is_directory: true,
                unhashed_fingerprint: None,
                mode: attrs,
                uid: 0,
                gid: 0,
            },
        );
        for entry in fs::read_dir(path)? {
            record_windows(&entry?.path(), out, depth + 1)?;
        }
        return Ok(());
    }
    if !metadata.is_file() {
        return Ok(());
    }
    let (sha256, unhashed_fingerprint) = if metadata.len() > MAX_HASH_BYTES {
        (
            String::new(),
            Some(format!(
                "{}:{}:{}",
                metadata.len(),
                metadata.last_write_time(),
                metadata.creation_time()
            )),
        )
    } else {
        let mut file = fs::File::open(path)?;
        (hash_bounded(&mut file)?, None)
    };
    out.insert(
        key,
        FimMetadata {
            sha256,
            is_directory: false,
            unhashed_fingerprint,
            mode: attrs,
            uid: 0,
            gid: 0,
        },
    );
    Ok(())
}

/// Captures the baseline for the configured roots.
///
/// # Errors
///
/// Always returns [`io::ErrorKind::Unsupported`] on unsupported platforms.
#[cfg(not(any(unix, windows)))]
pub fn capture(_roots: &[PathBuf]) -> io::Result<FimBaseline> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "file integrity baselines are not supported on this platform",
    ))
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
            Some(new)
                if new.is_directory != old.is_directory
                    || new.sha256 != old.sha256
                    || new.mode != old.mode
                    || new.uid != old.uid
                    || new.gid != old.gid
                    || (old.unhashed_fingerprint.is_some()
                        && new.unhashed_fingerprint.is_some()
                        && old.unhashed_fingerprint != new.unhashed_fingerprint) =>
            {
                changes.push(FimChange {
                    path: path.clone(),
                    kind: FimChangeKind::Modified,
                    previous: Some(old.clone()),
                    current: Some(new.clone()),
                    permission_changed: new.mode != old.mode
                        || new.uid != old.uid
                        || new.gid != old.gid,
                });
            }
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

#[cfg(all(test, unix))]
mod tests {
    use super::{FimChangeKind, MAX_HASH_BYTES, capture, diff, digest, hash_bounded};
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
    fn captures_non_utf8_files_and_directories_without_path_collisions() {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let dir = scratch("non-utf8");
        let invalid_dir = dir.join(std::ffi::OsString::from_vec(b"nested-\xff".to_vec()));
        fs::create_dir(&invalid_dir).unwrap();
        let invalid_file = invalid_dir.join(std::ffi::OsString::from_vec(b"config-\xfe".to_vec()));
        let unicode_file = dir.join("config-\u{fffd}");
        fs::write(&invalid_file, b"before").unwrap();
        fs::write(&unicode_file, b"unrelated").unwrap();
        let before = capture(std::slice::from_ref(&dir)).unwrap();
        let dir_key = format!(
            "nonutf8-hex:{}",
            hex::encode(invalid_dir.as_os_str().as_bytes())
        );
        let file_key = format!(
            "nonutf8-hex:{}",
            hex::encode(invalid_file.as_os_str().as_bytes())
        );
        assert!(before[&dir_key].is_directory);
        assert_ne!(before[&file_key].sha256, "");
        assert!(before.contains_key(unicode_file.to_str().unwrap()));
        fs::write(&invalid_file, b"after").unwrap();
        let after = capture(std::slice::from_ref(&dir)).unwrap();
        let changes = diff(&before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, file_key);
        assert_eq!(changes[0].kind, FimChangeKind::Modified);
        fs::remove_file(&invalid_file).unwrap();
        let removed = capture(std::slice::from_ref(&dir)).unwrap();
        assert!(
            diff(&after, &removed)
                .iter()
                .any(|change| change.path == file_key && change.kind == FimChangeKind::Removed)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn detects_hash_and_permission_drift() {
        let dir = scratch("drift");
        let watched = dir.join("watched");
        fs::create_dir_all(&watched).expect("create watched dir");
        let file = watched.join("sudoers-extra");
        fs::write(&file, b"alice ALL=(ALL) NOPASSWD: ALL\n").expect("write file");

        let baseline = capture(std::slice::from_ref(&watched)).expect("capture baseline");
        assert_eq!(baseline.len(), 2);
        let path = file.to_str().expect("utf8 path").to_owned();
        assert_ne!(baseline[&path].sha256, "");

        fs::set_permissions(&file, fs::Permissions::from_mode(0o777)).expect("chmod");
        let after_mode = capture(std::slice::from_ref(&watched)).expect("capture after chmod");
        let changes = diff(&baseline, &after_mode);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, FimChangeKind::Modified);
        assert!(changes[0].permission_changed);

        fs::write(&file, b"bob ALL=(ALL) ALL\n").expect("rewrite file");
        let after_content = capture(std::slice::from_ref(&watched)).expect("capture after rewrite");
        let combined = diff(&baseline, &after_content);
        assert!(combined[0].permission_changed);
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
    fn detects_directory_permission_drift() {
        let dir = scratch("directory-mode");
        let child = dir.join("nested");
        fs::create_dir(&child).unwrap();
        let before = capture(std::slice::from_ref(&dir)).unwrap();
        assert!(before[child.to_str().unwrap()].is_directory);
        fs::set_permissions(&child, fs::Permissions::from_mode(0o777)).unwrap();
        let after = capture(std::slice::from_ref(&dir)).unwrap();
        let changes = diff(&before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, child.to_str().unwrap());
        assert!(changes[0].permission_changed);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_relative_roots() {
        let error = capture(&[PathBuf::from("relative/path")]).expect_err("reject relative root");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn rejects_a_symbolic_link_in_a_configured_roots_parent_path() {
        use std::os::unix::fs::symlink;
        let dir = scratch("linked-parent");
        let actual = dir.join("actual");
        fs::create_dir(&actual).unwrap();
        fs::write(actual.join("config"), b"data").unwrap();
        let link = dir.join("link");
        symlink(&actual, &link).unwrap();
        let error = capture(&[link.join("config")]).expect_err("reject linked parent");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hashing_is_bounded_even_when_a_reader_keeps_growing() {
        let mut infinite = std::io::repeat(0);
        let error = hash_bounded(&mut infinite).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    }

    #[test]
    fn reports_metadata_changes_for_unhashed_files_without_upgrade_noise() {
        use std::io::{Seek as _, Write as _};
        let dir = scratch("large-change");
        let path = dir.join("large");
        let mut file = fs::File::create(&path).unwrap();
        file.set_len(MAX_HASH_BYTES + 1).unwrap();
        let before = capture(std::slice::from_ref(&path)).unwrap();
        let metadata = &before[path.to_str().unwrap()];
        assert_eq!(metadata.sha256, "");
        assert!(metadata.unhashed_fingerprint.is_some());
        let mut legacy = before.clone();
        legacy
            .get_mut(path.to_str().unwrap())
            .unwrap()
            .unhashed_fingerprint = None;
        assert_eq!(diff(&legacy, &before), []);
        file.seek(std::io::SeekFrom::Start(0)).unwrap();
        file.write_all(b"change").unwrap();
        file.sync_all().unwrap();
        let after = capture(std::slice::from_ref(&path)).unwrap();
        let changes = diff(&before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].kind, FimChangeKind::Modified);
        assert_eq!(changes[0].current.as_ref().unwrap().sha256, "");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn changed_or_replaced_files_do_not_produce_a_snapshot() {
        let dir = scratch("racing-file");
        let file = dir.join("watched");
        fs::write(&file, b"original").unwrap();
        let before = fs::symlink_metadata(&file).unwrap();
        let opened = fs::OpenOptions::new().write(true).open(&file).unwrap();
        opened.set_len(MAX_HASH_BYTES + 1).unwrap();
        assert_eq!(
            digest(&file, &before).unwrap_err().kind(),
            std::io::ErrorKind::Interrupted
        );
        let large = fs::symlink_metadata(&file).unwrap();
        assert_eq!(digest(&file, &large).unwrap(), "");
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), &file).unwrap();
        assert!(digest(&file, &before).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replacing_a_file_with_a_fifo_does_not_block_capture() {
        let dir = scratch("racing-fifo");
        let path = dir.join("watched");
        fs::write(&path, b"original").unwrap();
        let before = fs::symlink_metadata(&path).unwrap();
        fs::remove_file(&path).unwrap();
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR).unwrap();
        assert!(digest(&path, &before).is_err());
        fs::remove_dir_all(dir).unwrap();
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

#[cfg(all(test, windows))]
mod windows_fim_tests {
    use super::*;

    #[test]
    fn windows_fim_captures_modifications_additions_and_removals() {
        let dir = std::env::temp_dir().join(format!("zorva-win-fim-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.txt");
        fs::write(&file, b"v1").unwrap();

        let before = capture(std::slice::from_ref(&dir)).unwrap();
        assert!(before.contains_key(&file.to_string_lossy().into_owned()));

        fs::write(&file, b"v2").unwrap();
        let added = dir.join("extra.txt");
        fs::write(&added, b"new").unwrap();
        let after = capture(std::slice::from_ref(&dir)).unwrap();
        let changes = diff(&before, &after);
        assert!(changes.iter().any(|c| c.kind == FimChangeKind::Modified));
        assert!(changes.iter().any(|c| c.kind == FimChangeKind::Added));

        fs::remove_file(&added).unwrap();
        let removed = capture(std::slice::from_ref(&dir)).unwrap();
        assert!(
            diff(&after, &removed)
                .iter()
                .any(|c| c.kind == FimChangeKind::Removed)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, not(any(unix, windows))))]
mod non_unix_tests {
    use super::*;

    #[test]
    fn capture_reports_unsupported_without_placeholder_metadata() {
        let error = capture(&[PathBuf::from(r"C:\Windows")]).expect_err("capture must not succeed");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
