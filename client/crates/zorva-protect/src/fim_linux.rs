//! Descriptor-relative Linux file integrity capture.

use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

use nix::dir::Dir;
use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::Mode;

use super::{
    FimBaseline, FimMetadata, MAX_DEPTH, MAX_HASH_BYTES, changed_during_capture, hash_bounded,
    path_key, same_snapshot,
};

fn error(err: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(err as i32)
}

fn open_child(parent: &impl std::os::fd::AsFd, name: &OsStr) -> io::Result<File> {
    openat(
        parent,
        name,
        OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(error)
}

fn open_root(path: &Path) -> io::Result<Option<File>> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FIM path is not absolute",
        ));
    }
    let mut fd = File::from(
        open(
            "/",
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(error)?,
    );
    let mut components = path
        .components()
        .filter(|component| !matches!(component, Component::RootDir | Component::CurDir))
        .peekable();
    while let Some(component) = components.next() {
        let name = match component {
            Component::Normal(name) => name,
            Component::ParentDir => OsStr::new(".."),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid FIM path",
                ));
            }
        };
        fd = match open_child(&fd, name) {
            Ok(fd) => fd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        if fd.metadata()?.file_type().is_symlink() && components.peek().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FIM path has a symbolic link in its parent path",
            ));
        }
    }
    Ok(Some(fd))
}

fn same_identity(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino() && left.mode() == right.mode()
}

fn record(file: &File, path: &Path, out: &mut FimBaseline, depth: usize) -> io::Result<()> {
    let metadata = file.metadata()?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.is_dir() {
        if depth >= MAX_DEPTH {
            return Ok(());
        }
        let dirfd = openat(
            file,
            ".",
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(error)?;
        let mut dir = Dir::from_fd(dirfd).map_err(error)?;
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
        for entry in dir.iter() {
            let entry = entry.map_err(error)?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name == "." || name == ".." {
                continue;
            }
            let child = open_child(file, name)?;
            let before = child.metadata()?;
            record(&child, &path.join(name), out, depth + 1)?;
            if !same_identity(&before, &open_child(file, name)?.metadata()?) {
                return Err(changed_during_capture());
            }
        }
        let after = file.metadata()?;
        if !same_identity(&metadata, &after)
            || metadata.mtime() != after.mtime()
            || metadata.mtime_nsec() != after.mtime_nsec()
            || metadata.ctime() != after.ctime()
            || metadata.ctime_nsec() != after.ctime_nsec()
        {
            return Err(changed_during_capture());
        }
        return Ok(());
    }
    if !metadata.is_file() {
        return Ok(());
    }
    let digest = if metadata.len() > MAX_HASH_BYTES {
        String::new()
    } else {
        // This magic link refers to our already-open descriptor, not an untrusted path.
        let mut readable = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        if !same_snapshot(&metadata, &readable.metadata()?) {
            return Err(changed_during_capture());
        }
        let digest = hash_bounded(&mut readable)?;
        if !same_snapshot(&metadata, &readable.metadata()?) {
            return Err(changed_during_capture());
        }
        digest
    };
    if !same_snapshot(&metadata, &file.metadata()?) {
        return Err(changed_during_capture());
    }
    out.insert(
        path_key(path),
        FimMetadata {
            sha256: digest,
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

pub(super) fn capture(roots: &[PathBuf]) -> io::Result<FimBaseline> {
    let mut baseline = FimBaseline::new();
    for root in roots {
        let Some(file) = open_root(root)? else {
            continue;
        };
        let before = file.metadata()?;
        record(&file, root, &mut baseline, 0)?;
        let current = open_root(root)?.ok_or_else(changed_during_capture)?;
        if !same_identity(&before, &current.metadata()?) {
            return Err(changed_during_capture());
        }
    }
    Ok(baseline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn capture_uses_open_directory_after_its_name_changes() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        let moved = dir.path().join("moved");
        let alternate = dir.path().join("alternate");
        std::fs::create_dir(&original).unwrap();
        std::fs::create_dir(&alternate).unwrap();
        std::fs::write(original.join("config"), b"original").unwrap();
        std::fs::write(alternate.join("config"), b"alternate").unwrap();
        let fd = open_root(&original).unwrap().unwrap();
        std::fs::rename(&original, &moved).unwrap();
        symlink(&alternate, &original).unwrap();
        let mut captured = FimBaseline::new();
        record(&fd, &original, &mut captured, 0).unwrap();
        let expected = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"original"));
        assert_eq!(
            captured[&path_key(&original.join("config"))].sha256,
            expected
        );
        assert!(open_root(&original.join("config")).is_err());
    }
}
