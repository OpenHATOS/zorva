//! Search for new and changed files.

use std::collections::BTreeSet;
use std::fs::{File, Metadata};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use sha2::{Digest as _, Sha256};

use super::payload::contains;
use super::persistence::classify;
use super::results::{ChangedFile, PersistenceKind};
use crate::results::{Limit, LimitHit};
use crate::tools::filetype::ByteCounts;

/// Encrypted data has almost 8 bits for each byte. Text has about 5.
const HIGH_ENTROPY: f64 = 7.5;
const MIN_ENTROPY_BYTES: u64 = 1024;

/// Limits of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    /// Maximum number of files.
    pub files: usize,
    /// Maximum number of bytes that the scan reads.
    pub bytes: u64,
}

/// Result of a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanResult {
    /// New and changed files, in the order of their paths.
    pub files: Vec<ChangedFile>,
    /// Limits that the scan reached.
    pub limits: Vec<LimitHit>,
    /// Paths that the scan could not read.
    pub errors: Vec<String>,
}

/// Finds all files below `upper` with a change time at or after `since`.
///
/// `upper` is the writable directory of an overlay, so it has only files that
/// are new or that changed. Paths in the result start at the root of the guest.
/// The files of `payload` are from the package.
#[must_use]
pub fn changed_files(
    upper: &Path,
    since: SystemTime,
    payload: &BTreeSet<String>,
    limits: ScanLimits,
) -> ScanResult {
    let mut result = ScanResult::default();
    let mut bytes = 0;
    let mut pending = vec![upper.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                result.errors.push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        if metadata.is_dir() {
            match read_sorted(&path) {
                Ok(entries) => pending.extend(entries),
                Err(error) => result.errors.push(format!("{}: {error}", path.display())),
            }
            continue;
        }
        let is_link = metadata.is_symlink();
        // Other types have no content. A character device marks a deleted file.
        if !(metadata.is_file() || is_link) || change_time(&metadata) < since {
            continue;
        }
        let Ok(relative) = path.strip_prefix(upper) else {
            continue;
        };
        let guest_path = format!("/{}", relative.to_string_lossy());
        let limit = if result.files.len() >= limits.files {
            Some(Limit::MaxFiles)
        } else if bytes + metadata.len() > limits.bytes {
            Some(Limit::MaxBytes)
        } else {
            None
        };
        if let Some(limit) = limit {
            result.limits.push(LimitHit {
                limit,
                subject: guest_path,
            });
            break;
        }
        bytes += metadata.len();
        let content = if is_link {
            std::fs::read_link(&path).map(|target| Content::link(&target, &guest_path, payload))
        } else {
            Content::file(&path)
        };
        match content {
            Ok(content) => result.files.push(ChangedFile {
                size: metadata.len(),
                sha256: content.sha256,
                executable: metadata.is_file() && metadata.mode() & 0o111 != 0,
                high_entropy: content.high_entropy,
                from_package: content.from_package || contains(payload, &guest_path),
                path: guest_path,
            }),
            Err(error) => result.errors.push(format!("{guest_path}: {error}")),
        }
    }
    result
}

/// Entries in reverse order, because the scan takes the last one first.
fn read_sorted(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut entries = std::fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by(|a, b| b.cmp(a));
    Ok(entries)
}

fn change_time(metadata: &Metadata) -> SystemTime {
    let seconds = u64::try_from(metadata.ctime()).unwrap_or_default();
    let nanos = u32::try_from(metadata.ctime_nsec()).unwrap_or_default();
    SystemTime::UNIX_EPOCH + Duration::new(seconds, nanos)
}

struct Content {
    sha256: String,
    high_entropy: bool,
    from_package: bool,
}

impl Content {
    fn file(path: &Path) -> std::io::Result<Self> {
        let mut file = File::open(path)?;
        let mut hash = Sha256::new();
        let mut counts = ByteCounts::default();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let length = file.read(&mut buffer)?;
            if length == 0 {
                break;
            }
            hash.update(&buffer[..length]);
            counts.add(&buffer[..length]);
        }
        Ok(Self {
            sha256: hex(&hash.finalize()),
            high_entropy: counts.total() >= MIN_ENTROPY_BYTES && counts.entropy() >= HIGH_ENTROPY,
            from_package: false,
        })
    }

    /// A package script makes a link to a unit file of the package to start it.
    /// All other links count as changes of the sample.
    fn link(target: &Path, link: &str, payload: &BTreeSet<String>) -> Self {
        let is_unit = classify(link) == Some(PersistenceKind::SystemdUnit);
        let absolute = Path::new(link)
            .parent()
            .unwrap_or(Path::new("/"))
            .join(target);
        let mut parts = Vec::new();
        for part in absolute.components() {
            match part {
                Component::Normal(name) => parts.push(name.to_string_lossy()),
                Component::ParentDir => {
                    parts.pop();
                }
                _ => {}
            }
        }
        Self {
            sha256: hex(&Sha256::digest(target.as_os_str().as_encoded_bytes())),
            high_entropy: false,
            from_package: is_unit && contains(payload, &format!("/{}", parts.join("/"))),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        // A write to a string cannot fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: ScanLimits = ScanLimits {
        files: 100,
        bytes: 1 << 20,
    };

    struct Upper(PathBuf);

    impl Upper {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("zorva-scan-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(path.join("home/sample")).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, content: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for Upper {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn paths(result: &ScanResult) -> Vec<&str> {
        result.files.iter().map(|file| file.path.as_str()).collect()
    }

    #[test]
    fn the_change_time_selects_files_and_not_the_modification_time() {
        let upper = Upper::new("time");
        upper.write("etc/before", b"old");
        std::thread::sleep(Duration::from_millis(50));
        let since = SystemTime::now();
        std::thread::sleep(Duration::from_millis(50));
        let new = upper.write("home/sample/tool", b"new");
        let file = std::fs::File::options().write(true).open(new).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH).unwrap();

        let result = changed_files(&upper.0, since, &BTreeSet::new(), LIMITS);
        assert_eq!(paths(&result), ["/home/sample/tool"]);
        assert_eq!(result.files[0].size, 3);
        assert_eq!(
            result.files[0].sha256,
            "11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437"
        );
        assert_eq!((result.limits.len(), result.errors.len()), (0, 0));
    }

    #[test]
    fn each_file_has_its_properties() {
        use std::os::unix::fs::PermissionsExt as _;
        let upper = Upper::new("properties");
        let tool = upper.write("usr/bin/tool", b"x");
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let random: Vec<u8> = (0..=255).cycle().take(4096).collect();
        upper.write("home/sample/a.txt", &random);
        std::os::unix::fs::symlink("/usr/bin/tool", upper.0.join("home/sample/link")).unwrap();
        let unit = upper.write("usr/lib/systemd/system/x.service", b"x");
        std::fs::create_dir_all(upper.0.join("etc/systemd/system")).unwrap();
        for link in ["a.service", "b.service"] {
            let target = if link == "a.service" { "x" } else { "other" };
            std::os::unix::fs::symlink(
                format!("/lib/systemd/system/{target}.service"),
                upper.0.join("etc/systemd/system").join(link),
            )
            .unwrap();
        }
        std::fs::remove_file(unit).unwrap();
        let payload = BTreeSet::from([
            "/usr/bin/tool".to_owned(),
            "/usr/lib/systemd/system/x.service".to_owned(),
        ]);

        let result = changed_files(&upper.0, SystemTime::UNIX_EPOCH, &payload, LIMITS);
        assert_eq!(
            paths(&result),
            [
                "/etc/systemd/system/a.service",
                "/etc/systemd/system/b.service",
                "/home/sample/a.txt",
                "/home/sample/link",
                "/usr/bin/tool"
            ]
        );
        let flags: Vec<_> = result
            .files
            .iter()
            .map(|file| (file.executable, file.high_entropy, file.from_package))
            .collect();
        // Only the link that starts a unit file of the package is from it.
        assert_eq!(
            flags,
            [
                (false, false, true),
                (false, false, false),
                (false, true, false),
                (false, false, false),
                (true, false, true)
            ]
        );
    }

    #[test]
    fn a_limit_stops_the_scan_and_is_in_the_result() {
        let upper = Upper::new("limits");
        for name in ["a", "b", "c"] {
            upper.write(name, b"12345");
        }
        let scan = |files, bytes| {
            let limits = ScanLimits { files, bytes };
            changed_files(&upper.0, SystemTime::UNIX_EPOCH, &BTreeSet::new(), limits)
        };
        let result = scan(2, 1000);
        assert_eq!(
            (result.files.len(), result.limits[0].limit),
            (2, Limit::MaxFiles)
        );
        let result = scan(10, 12);
        assert_eq!(
            (result.files.len(), result.limits[0].limit),
            (2, Limit::MaxBytes)
        );
        assert_eq!(scan(3, 15).limits, []);
    }
}
