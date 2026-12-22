//! Cross-platform private filesystem helpers for telemetry spool and cursors.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

/// Create a private directory (and parents) with owner-only permissions on Unix.
pub(super) fn create_private_dir_all(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

/// Verify that `directory` is an existing real directory (not a symlink) and,
/// on Unix, owned by the effective user with no group/other permissions.
pub(super) fn check_private_dir(directory: &Path, err_msg: &'static str) -> io::Result<()> {
    let meta = fs::symlink_metadata(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if !meta.file_type().is_dir()
            || meta.uid() != nix::unistd::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, err_msg));
        }
    }
    #[cfg(not(unix))]
    {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, err_msg));
        }
    }
    Ok(())
}

/// Verify that an opened regular file is not unsafe (on Unix: owned by euid,
/// mode `0600` or stricter).
pub(super) fn check_private_file(file: &File, err_msg: &'static str) -> io::Result<()> {
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if !meta.is_file()
            || meta.uid() != nix::unistd::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, err_msg));
        }
    }
    #[cfg(not(unix))]
    {
        if !meta.is_file() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, err_msg));
        }
    }
    Ok(())
}

/// Open an existing regular file for reading without following symbolic links.
pub(super) fn open_nofollow_read(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "telemetry file is not a regular file",
            ));
        }
        OpenOptions::new().read(true).open(path)
    }
}

/// Open and acquire an exclusive non-blocking lock file inside a verified
/// private directory without following symlinks.
pub(super) fn open_private_lock(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    let lock = {
        use std::os::unix::fs::OpenOptionsExt as _;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(path)?
    };
    #[cfg(not(unix))]
    let lock = {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "telemetry lock path is a symbolic link",
            ));
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?
    };
    lock.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => io::ErrorKind::WouldBlock.into(),
        std::fs::TryLockError::Error(error) => error,
    })?;
    Ok(lock)
}

/// Flush directory metadata to disk on platforms that support syncing a
/// directory descriptor.
pub(super) fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Set owner-only permissions on a temporary test directory on Unix.
#[cfg(test)]
pub(super) fn make_test_dir_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}
