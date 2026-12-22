//! Hash lists that permit or block files: the signed list of the server and local files.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use tracing::warn;
use zorva_core::PolicyBundleError;
use zorva_core::deep_scan::{HashListEntry, HashListPayload, ListKind, ListSource, Sha256Hex};

use crate::store::StoreError;

/// Folder with the local list files of the administrator of the device.
pub const DEFAULT_HASH_LIST_DIR: &str = "/etc/zorva/hash-lists.d";
/// Rule name of a file that a hash list blocks.
pub const HASH_LIST_RULE: &str = "DeepScan.HashList";
/// Rule name of a file that a verdict blocks, but that an installed package owns. The
/// verdict of the scan stays clean.
pub const PACKAGE_FILE_RULE: &str = "DeepScan.HashList.PackageFile";
/// Largest local list file.
const MAX_LOCAL_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Error from an update of the signed hash list.
#[derive(Debug, thiserror::Error)]
pub enum HashListError {
    /// The document is not valid, or it is older than the document on the device.
    #[error("the signed hash list is not valid: {0}")]
    Invalid(#[from] PolicyBundleError),
    /// The document cannot be saved.
    #[error("the signed hash list could not be saved: {0}")]
    Store(#[from] StoreError),
}

/// Result of a search in the hash lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListDecision {
    /// An entry blocks the file.
    Deny(ListSource),
    /// An entry permits the file.
    Allow(ListSource),
    /// No entry applies.
    None,
}

/// Tells if an installed package owns a file with this content.
type PackageCheck = fn(&Path, &str) -> bool;

/// Verified server list and local lists. An update makes a new value.
#[derive(Debug, Clone)]
pub struct HashLists {
    entries: HashMap<String, Vec<HashListEntry>>,
    package_check: PackageCheck,
}

impl Default for HashLists {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            package_check: installed_package_owns,
        }
    }
}

/// Position of an entry in the search order. The first entry that applies is the decision.
const fn rank(kind: ListKind, source: ListSource) -> u8 {
    match (source, kind) {
        (ListSource::Local, ListKind::Deny) => 0,
        (ListSource::Admin, ListKind::Deny) => 1,
        (ListSource::Local, ListKind::Allow) => 2,
        (ListSource::Admin, ListKind::Allow) => 3,
        (ListSource::Analysis | ListSource::Lookup, ListKind::Deny) => 4,
        (ListSource::Analysis | ListSource::Lookup, ListKind::Allow) => 5,
    }
}

impl HashLists {
    /// Joins the entries of the verified server document and of the local files.
    #[must_use]
    pub fn new(signed: Option<&HashListPayload>, local: Vec<HashListEntry>) -> Self {
        let mut lists = Self::default();
        // The server cannot add local entries, because these come first.
        let signed = signed
            .into_iter()
            .flat_map(|payload| payload.entries.iter())
            .filter(|entry| entry.source != ListSource::Local)
            .cloned();
        for entry in signed.chain(local) {
            lists
                .entries
                .entry(entry.sha256.to_string())
                .or_default()
                .push(entry);
        }
        for entries in lists.entries.values_mut() {
            entries.sort_by_key(|entry| rank(entry.kind, entry.source));
        }
        lists
    }

    /// Returns the entry that applies to a file at a time.
    #[must_use]
    pub fn entry(&self, sha256: &str, now: DateTime<Utc>) -> Option<&HashListEntry> {
        self.entries
            .get(sha256)
            .into_iter()
            .flatten()
            .find(|entry| entry.expires_at.is_none_or(|end| now < end))
    }

    /// Returns the decision for a file at a time.
    #[must_use]
    pub fn decide(&self, sha256: &str, now: DateTime<Utc>) -> ListDecision {
        self.entry(sha256, now)
            .map_or(ListDecision::None, |entry| match entry.kind {
                ListKind::Deny => ListDecision::Deny(entry.source),
                ListKind::Allow => ListDecision::Allow(entry.source),
            })
    }

    /// Tells if the scan result of this file can change when an entry expires. Such a
    /// result must not go into a cache. `allow` entries from analysis do not change a scan.
    #[must_use]
    pub fn expires(&self, sha256: &str) -> bool {
        self.entries
            .get(sha256)
            .into_iter()
            .flatten()
            .any(|entry| entry.expires_at.is_some() && rank(entry.kind, entry.source) < 5)
    }

    /// Tells if an installed package owns this file and its content did not change.
    pub(crate) fn is_package_file(&self, path: &Path, sha256: &str) -> bool {
        (self.package_check)(path, sha256)
    }

    #[cfg(test)]
    pub(crate) fn with_package_check(mut self, check: PackageCheck) -> Self {
        self.package_check = check;
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalFile {
    #[serde(default)]
    entry: Vec<LocalEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalEntry {
    sha256: Sha256Hex,
    kind: ListKind,
    expires_at: Option<DateTime<Utc>>,
    note: Option<String>,
}

fn read_local_file(path: &Path) -> Result<Vec<HashListEntry>, String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_LOCAL_FILE_BYTES {
        return Err(format!(
            "the file is larger than {MAX_LOCAL_FILE_BYTES} bytes"
        ));
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let file: LocalFile = toml::from_str(&text).map_err(|e| e.to_string())?;
    Ok(file
        .entry
        .into_iter()
        .map(|entry| HashListEntry {
            sha256: entry.sha256,
            kind: entry.kind,
            source: ListSource::Local,
            expires_at: entry.expires_at,
            note: entry.note,
        })
        .collect())
}

/// Reads all `*.toml` files of a folder. A file with an error does not stop the other files.
#[must_use]
pub fn read_local_lists(dir: &Path) -> Vec<HashListEntry> {
    let Ok(files) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = files
        .filter_map(|file| file.ok().map(|file| file.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    paths.sort();
    let mut entries = Vec::new();
    for path in paths {
        match read_local_file(&path) {
            Ok(found) => entries.extend(found),
            Err(error) => warn!(path = %path.display(), %error, "ignored a hash list file"),
        }
    }
    entries
}

fn installed_package_owns(path: &Path, sha256: &str) -> bool {
    std::process::Command::new("/usr/bin/rpm")
        .args(["-qf", "--dump", "--"])
        .arg(path)
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && dump_has_digest(&String::from_utf8_lossy(&output.stdout), path, sha256)
        })
}

/// Searches the output of `rpm --dump`: path, size, time, digest and more fields.
fn dump_has_digest(dump: &str, path: &Path, sha256: &str) -> bool {
    let prefix = format!("{} ", path.display());
    dump.lines()
        .filter_map(|line| line.strip_prefix(&prefix))
        .any(|fields| fields.split(' ').nth(2) == Some(sha256))
}

/// Lists that all copies of a threat index share.
pub(crate) type SharedHashLists = Arc<HashLists>;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn entry(kind: ListKind, source: ListSource) -> HashListEntry {
        HashListEntry {
            sha256: "a".repeat(64).parse().unwrap(),
            kind,
            source,
            expires_at: None,
            note: None,
        }
    }

    fn signed(entries: Vec<HashListEntry>) -> HashListPayload {
        HashListPayload {
            schema_version: 1,
            tenant_id: "default".to_owned(),
            version: 1,
            issued_at: Utc::now(),
            entries,
        }
    }

    #[test]
    fn a_local_deny_entry_comes_before_a_server_allow_entry() {
        use ListKind::{Allow, Deny};
        use ListSource::{Admin, Analysis, Local};
        let sha = "a".repeat(64);
        // Each case adds an entry that comes before all entries of the cases before it.
        let mut server = Vec::new();
        let mut local = Vec::new();
        for (kind, source, expected) in [
            (Allow, Analysis, ListDecision::Allow(Analysis)),
            (Deny, Analysis, ListDecision::Deny(Analysis)),
            (Allow, Admin, ListDecision::Allow(Admin)),
            (Allow, Local, ListDecision::Allow(Local)),
            (Deny, Admin, ListDecision::Deny(Admin)),
            (Deny, Local, ListDecision::Deny(Local)),
        ] {
            if source == Local {
                &mut local
            } else {
                &mut server
            }
            .push(entry(kind, source));
            let lists = HashLists::new(Some(&signed(server.clone())), local.clone());
            assert_eq!(lists.decide(&sha, Utc::now()), expected);
        }
        assert_eq!(
            HashLists::default().decide(&sha, Utc::now()),
            ListDecision::None
        );
    }

    #[test]
    fn the_server_cannot_send_local_entries() {
        let document = signed(vec![entry(ListKind::Allow, ListSource::Local)]);
        let lists = HashLists::new(Some(&document), Vec::new());
        assert_eq!(
            lists.decide(&"a".repeat(64), Utc::now()),
            ListDecision::None
        );
    }

    #[test]
    fn an_expired_allow_entry_has_no_effect() {
        let now = Utc::now();
        let mut allow = entry(ListKind::Allow, ListSource::Admin);
        allow.expires_at = Some(now + Duration::hours(1));
        let lists = HashLists::new(
            Some(&signed(vec![
                allow,
                entry(ListKind::Deny, ListSource::Analysis),
            ])),
            Vec::new(),
        );
        let sha = "a".repeat(64);
        assert_eq!(
            lists.decide(&sha, now),
            ListDecision::Allow(ListSource::Admin)
        );
        assert_eq!(
            lists.decide(&sha, now + Duration::hours(2)),
            ListDecision::Deny(ListSource::Analysis)
        );
        assert!(lists.expires(&sha));
    }

    #[test]
    fn a_file_with_an_error_does_not_stop_the_other_files() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: String| std::fs::write(dir.path().join(name), text).unwrap();
        write(
            "1.toml",
            "[[entry]]\nsha256 = \"short\"\nkind = \"deny\"\n".to_owned(),
        );
        write(
            "2.toml",
            format!(
                "[[entry]]\nsha256 = \"{}\"\nkind = \"deny\"\nexpires_at = \"2030-01-01T00:00:00Z\"\nnote = \"test\"\n",
                "b".repeat(64)
            ),
        );
        write("3.txt", "not a list".to_owned());
        let entries = read_local_lists(dir.path());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].sha256.as_str(), "b".repeat(64));
        assert_eq!(entries[0].source, ListSource::Local);
        assert!(entries[0].expires_at.is_some());
        assert_eq!(read_local_lists(&dir.path().join("missing")), Vec::new());
    }

    #[test]
    fn package_ownership_needs_the_path_and_the_digest() {
        let sha = "6".repeat(64);
        let dump = format!(
            "/usr/bin/true 36424 1785715200 {sha} 0100755 root root 0 0 0 X\n\
             /usr/bin/true x 1 2 {} 0100755 root root 0 0 0 X\n",
            "7".repeat(64)
        );
        assert!(dump_has_digest(&dump, Path::new("/usr/bin/true"), &sha));
        assert!(!dump_has_digest(
            &dump,
            Path::new("/usr/bin/true"),
            &"8".repeat(64)
        ));
        assert!(!dump_has_digest(&dump, Path::new("/usr/bin/false"), &sha));
        assert!(!dump_has_digest(&dump, Path::new("/usr/bin"), &sha));
    }
}
