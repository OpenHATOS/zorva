//! Local queue of files for deep scan, and the capture of unknown executables.
//!
//! This module does not send data. The agent reads the queue and uploads the files that the
//! signed policy permits.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension as _, Row, params};
use zorva_core::deep_scan::{DeepScanPolicy, SubmissionSource};
use zorva_core::protection::QuarantineEntry;

use crate::store::{Store, StoreError};

/// Largest number of captured executables that wait for an upload.
#[cfg(target_os = "linux")]
const MAX_WAITING_COPIES: u32 = 20;
/// Time that a finished entry stays in the queue.
const KEEP_FINISHED: Duration = Duration::days(90);

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS deep_scan_queue (
        sha256 TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        path TEXT NOT NULL,
        file_size INTEGER NOT NULL,
        copy_path TEXT,
        state TEXT NOT NULL,
        requested INTEGER NOT NULL DEFAULT 0,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        submitted_at INTEGER,
        event_recorded INTEGER NOT NULL DEFAULT 0,
        uploaded_at INTEGER,
        error TEXT
    );";

/// State of a file in the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueState {
    /// Not sent.
    New,
    /// The server has the hash. An administrator did not request the file.
    WaitingForAdmin,
    /// An administrator requested the file.
    Requested,
    /// The upload is in progress or waits for the next attempt.
    Uploading,
    /// The server has the file or a verdict.
    Done,
    /// The agent does not try again.
    Failed,
}

impl QueueState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::WaitingForAdmin => "waiting_for_admin",
            Self::Requested => "requested",
            Self::Uploading => "uploading",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        [
            Self::New,
            Self::WaitingForAdmin,
            Self::Requested,
            Self::Uploading,
            Self::Done,
            Self::Failed,
        ]
        .into_iter()
        .find(|state| state.as_str() == value)
    }

    /// Tells if the agent does no more work for the file.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Done | Self::Failed)
    }
}

/// A file in the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedSample {
    /// SHA-256 of the file, in lowercase hexadecimal.
    pub sha256: String,
    /// Reason for the submission.
    pub source: SubmissionSource,
    /// Path of the file on the device.
    pub path: String,
    /// Size of the file in bytes.
    pub file_size: u64,
    /// Private copy of an unknown executable. The queue owns this file.
    pub copy_path: Option<PathBuf>,
    /// Current state.
    pub state: QueueState,
    /// An administrator requested the file.
    pub requested: bool,
    /// Number of failed attempts.
    pub attempts: u32,
    /// Earliest time of the next attempt.
    pub next_attempt: DateTime<Utc>,
    /// Time of the first submission.
    pub submitted_at: Option<DateTime<Utc>>,
    /// The local event log shows the upload.
    pub event_recorded: bool,
    /// Time when the upload was complete.
    pub uploaded_at: Option<DateTime<Utc>>,
    /// Reason for the last failure.
    pub error: Option<String>,
}

const fn source_name(source: SubmissionSource) -> &'static str {
    match source {
        SubmissionSource::Quarantine => "quarantine",
        SubmissionSource::UnknownExecutable => "unknown_executable",
        SubmissionSource::Script => "script",
        SubmissionSource::Manual => "manual",
    }
}

fn parse_source(value: &str) -> Option<SubmissionSource> {
    [
        SubmissionSource::Quarantine,
        SubmissionSource::UnknownExecutable,
        SubmissionSource::Script,
        SubmissionSource::Manual,
    ]
    .into_iter()
    .find(|source| source_name(*source) == value)
}

const COLUMNS: &str = "sha256, source, path, file_size, copy_path, state, requested, attempts, \
                       next_attempt, submitted_at, event_recorded, uploaded_at, error";

fn corrupt(column: usize, what: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        column,
        rusqlite::types::Type::Text,
        format!("invalid {what}").into(),
    )
}

fn from_row(row: &Row<'_>) -> rusqlite::Result<QueuedSample> {
    let time = |column: usize| -> rusqlite::Result<Option<DateTime<Utc>>> {
        row.get::<_, Option<i64>>(column)?
            .map(|secs| DateTime::from_timestamp(secs, 0).ok_or_else(|| corrupt(column, "time")))
            .transpose()
    };
    Ok(QueuedSample {
        sha256: row.get(0)?,
        source: parse_source(&row.get::<_, String>(1)?).ok_or_else(|| corrupt(1, "source"))?,
        path: row.get(2)?,
        file_size: u64::try_from(row.get::<_, i64>(3)?).map_err(|_| corrupt(3, "size"))?,
        copy_path: row.get::<_, Option<String>>(4)?.map(PathBuf::from),
        state: QueueState::parse(&row.get::<_, String>(5)?).ok_or_else(|| corrupt(5, "state"))?,
        requested: row.get(6)?,
        attempts: row.get(7)?,
        next_attempt: time(8)?.unwrap_or_default(),
        submitted_at: time(9)?,
        event_recorded: row.get(10)?,
        uploaded_at: time(11)?,
        error: row.get(12)?,
    })
}

fn size_to_sql(size: u64) -> i64 {
    i64::try_from(size).unwrap_or(i64::MAX)
}

/// Adds a quarantined file to the queue. A failed entry starts again.
pub(crate) fn queue_quarantined(
    conn: &rusqlite::Connection,
    entry: &QuarantineEntry,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO deep_scan_queue (sha256, source, path, file_size, state, created_at)
         VALUES (?1, 'quarantine', ?2, ?3, 'new', ?4)
         ON CONFLICT(sha256) DO UPDATE SET source = 'quarantine', path = ?2, copy_path = NULL,
             state = 'new', requested = 0, attempts = 0, next_attempt = 0, submitted_at = NULL,
             event_recorded = 0, uploaded_at = NULL, error = NULL, created_at = ?4
         WHERE state = 'failed'",
        params![
            entry.sha256,
            entry.original_path,
            size_to_sql(entry.file_size),
            Utc::now().timestamp()
        ],
    )?;
    Ok(())
}

impl Store {
    /// Returns the queue entry of a hash.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn deep_scan_entry(&self, sha256: &str) -> Result<Option<QueuedSample>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        Ok(conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM deep_scan_queue WHERE sha256 = ?1"),
                params![sha256],
                from_row,
            )
            .optional()?)
    }

    /// Returns the entries that need work now. Files that an administrator requested come first.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn deep_scan_due(&self, now: DateTime<Utc>) -> Result<Vec<QueuedSample>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut statement = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM deep_scan_queue
             WHERE state IN ('new', 'requested', 'uploading') AND next_attempt <= ?1
             ORDER BY requested DESC, created_at, sha256"
        ))?;
        let rows = statement.query_map(params![now.timestamp()], from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Saves the progress of an entry. An entry that is not in the queue stays out of it.
    /// A request that arrived after `sample` was read also stays.
    ///
    /// # Errors
    /// Returns an error if the database cannot be changed.
    pub fn update_deep_scan(&self, sample: &QueuedSample) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "UPDATE deep_scan_queue SET copy_path = ?2, state = ?3, requested = ?4,
                 attempts = ?5, next_attempt = ?6, submitted_at = ?7, event_recorded = ?8,
                 uploaded_at = ?9, error = ?10
             WHERE sha256 = ?1 AND requested <= ?4",
            params![
                sample.sha256,
                sample
                    .copy_path
                    .as_ref()
                    .map(|path| path.display().to_string()),
                sample.state.as_str(),
                sample.requested,
                sample.attempts,
                sample.next_attempt.timestamp(),
                sample.submitted_at.map(|time| time.timestamp()),
                sample.event_recorded,
                sample.uploaded_at.map(|time| time.timestamp()),
                sample.error,
            ],
        )?;
        Ok(())
    }

    /// Queues a quarantined file because an administrator requested it.
    ///
    /// # Errors
    /// Returns an error if the database cannot be changed.
    pub fn request_deep_scan(&self, entry: &QuarantineEntry) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO deep_scan_queue
                 (sha256, source, path, file_size, state, requested, created_at)
             VALUES (?1, 'quarantine', ?2, ?3, 'requested', 1, ?4)
             ON CONFLICT(sha256) DO UPDATE SET source = 'quarantine', path = ?2,
                 copy_path = NULL, state = 'requested', requested = 1, attempts = 0,
                 next_attempt = 0, event_recorded = 0, error = NULL",
            params![
                entry.sha256,
                entry.original_path,
                size_to_sql(entry.file_size),
                Utc::now().timestamp()
            ],
        )?;
        Ok(())
    }

    /// Queues the private copy of an executable. Returns `false` if the hash is in the queue.
    ///
    /// # Errors
    /// Returns an error if the database cannot be changed.
    pub fn queue_executable(
        &self,
        sha256: &str,
        path: &str,
        file_size: u64,
        copy: &Path,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let added = conn.execute(
            "INSERT INTO deep_scan_queue
                 (sha256, source, path, file_size, copy_path, state, created_at)
             VALUES (?1, 'unknown_executable', ?2, ?3, ?4, 'new', ?5)
             ON CONFLICT(sha256) DO NOTHING",
            params![
                sha256,
                path,
                size_to_sql(file_size),
                copy.display().to_string(),
                Utc::now().timestamp()
            ],
        )?;
        Ok(added == 1)
    }

    /// Removes the entries of a source that are not complete, because the policy does not
    /// permit uploads for that source.
    ///
    /// # Errors
    /// Returns an error if the database cannot be changed.
    pub fn discard_deep_scan(&self, source: SubmissionSource) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "DELETE FROM deep_scan_queue
             WHERE source = ?1 AND state NOT IN ('done', 'failed')",
            params![source_name(source)],
        )?;
        Ok(())
    }

    /// Removes finished entries that are older than 90 days.
    ///
    /// # Errors
    /// Returns an error if the database cannot be changed.
    pub fn prune_deep_scan(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "DELETE FROM deep_scan_queue WHERE state IN ('done', 'failed') AND created_at < ?1",
            params![(now - KEEP_FINISHED).timestamp()],
        )?;
        Ok(())
    }

    /// Counts the files that the agent submitted without a request since a time.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn automatic_submissions_since(&self, since: DateTime<Utc>) -> Result<u32, StoreError> {
        self.count_deep_scan(
            "requested = 0 AND source <> 'script' AND submitted_at > ?1",
            params![since.timestamp()],
        )
    }

    /// Counts the scripts that the agent submitted since a time.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn script_submissions_since(&self, since: DateTime<Utc>) -> Result<u32, StoreError> {
        self.count_deep_scan(
            "source = 'script' AND submitted_at > ?1",
            params![since.timestamp()],
        )
    }

    /// Records a script that the agent submitted. The queue has no more work for it.
    ///
    /// # Errors
    /// Returns an error if the database cannot be changed.
    pub fn record_script(&self, sample: &QueuedSample) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO deep_scan_queue (sha256, source, path, file_size, state, created_at,
                 submitted_at, event_recorded, uploaded_at)
             VALUES (?1, 'script', ?2, ?3, 'done', ?4, ?4, ?5, ?6)
             ON CONFLICT(sha256) DO UPDATE SET path = ?2, created_at = ?4, submitted_at = ?4,
                 event_recorded = ?5, uploaded_at = coalesce(?6, uploaded_at),
                 state = 'done', error = NULL
             WHERE source = 'script'",
            params![
                sample.sha256,
                sample.path,
                size_to_sql(sample.file_size),
                sample.submitted_at.map(|time| time.timestamp()),
                sample.event_recorded,
                sample.uploaded_at.map(|time| time.timestamp()),
            ],
        )?;
        Ok(())
    }

    /// Counts the entries that are not complete.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn deep_scan_waiting(&self) -> Result<u32, StoreError> {
        self.count_deep_scan("state NOT IN ('done', 'failed')", [])
    }

    /// Returns the entry with the newest complete upload.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn last_deep_scan_upload(&self) -> Result<Option<QueuedSample>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        Ok(conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM deep_scan_queue WHERE uploaded_at IS NOT NULL
                     ORDER BY uploaded_at DESC LIMIT 1"
                ),
                [],
                from_row,
            )
            .optional()?)
    }

    fn waiting_copies(&self) -> Result<Vec<PathBuf>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut statement = conn.prepare(
            "SELECT copy_path FROM deep_scan_queue
             WHERE copy_path IS NOT NULL AND state NOT IN ('done', 'failed')",
        )?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows
            .map(|path| path.map(PathBuf::from))
            .collect::<Result<_, _>>()?)
    }

    fn count_deep_scan(
        &self,
        condition: &str,
        params: impl rusqlite::Params,
    ) -> Result<u32, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        Ok(conn.query_row(
            &format!("SELECT COUNT(*) FROM deep_scan_queue WHERE {condition}"),
            params,
            |row| row.get(0),
        )?)
    }
}

/// Private folder for copies of unknown executables and for encrypted files.
#[derive(Debug)]
pub struct SampleFolder {
    dir: PathBuf,
    capture: AtomicBool,
    max_bytes: AtomicU64,
}

impl SampleFolder {
    pub(crate) const fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            capture: AtomicBool::new(false),
            max_bytes: AtomicU64::new(0),
        }
    }

    /// Sets the policy. Returns `true` if the capture of executables changed.
    pub(crate) fn set_policy(&self, policy: Option<&DeepScanPolicy>) -> bool {
        let max = policy.map_or(0, |policy| u64::from(policy.max_upload_mib) * 1024 * 1024);
        self.max_bytes.store(max, Ordering::Relaxed);
        let capture = policy.is_some_and(|policy| policy.upload_unknown_executables);
        self.capture.swap(capture, Ordering::Relaxed) != capture
    }

    /// Creates the folder, which only the agent can read, and returns its path.
    ///
    /// # Errors
    /// Returns an error if the folder cannot be created or protected.
    pub fn prepare(&self) -> io::Result<&Path> {
        std::fs::create_dir_all(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(&self.dir)
    }

    /// Deletes the files that no queue entry needs. Call this only when no upload is active.
    ///
    /// # Errors
    /// Returns an error if the queue cannot be read.
    pub fn clean(&self, store: &Store) -> Result<(), StoreError> {
        let Ok(files) = std::fs::read_dir(&self.dir) else {
            return Ok(());
        };
        // Read the folder first. A copy that arrives later is not in this list.
        let files: Vec<PathBuf> = files.flatten().map(|file| file.path()).collect();
        let needed = store.waiting_copies()?;
        for path in files {
            if !needed.contains(&path)
                && !is_recent(&path)
                && let Err(error) = std::fs::remove_file(&path)
            {
                tracing::warn!(%error, path = %path.display(), "could not delete a sample copy");
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn captures(&self) -> bool {
        self.capture.load(Ordering::Relaxed)
    }

    /// Copies an executable that no list and no package knows, and adds it to the queue.
    /// `file` is the open file that the scan examined.
    ///
    /// # Errors
    /// Returns an error if the copy or the queue entry cannot be made.
    #[cfg(target_os = "linux")]
    pub(crate) fn capture(
        &self,
        file: &std::fs::File,
        report: &zorva_core::protection::ScanReport,
        lists: &crate::feeds::ThreatIndex,
        store: &Store,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        use crate::hash_lists::ListDecision;

        let sha256 = &report.sha256;
        if !self.captures()
            || report.file_size == 0
            || report.file_size > self.max_bytes.load(Ordering::Relaxed)
            || lists.is_hash_allowlisted(sha256)
            || lists.hash_lists().decide(sha256, Utc::now()) != ListDecision::None
            || store.deep_scan_entry(sha256)?.is_some()
            || store.waiting_copies()?.len() >= MAX_WAITING_COPIES as usize
            || lists
                .hash_lists()
                .is_package_file(Path::new(&report.path), sha256)
        {
            return Ok(false);
        }
        let copy = self.prepare()?.join(format!("{sha256}.sample"));
        let result = copy_verified(file, sha256, &self.dir, &copy)
            .map_err(Into::into)
            .and_then(|()| {
                store
                    .queue_executable(sha256, &report.path, report.file_size, &copy)
                    .map_err(Into::into)
            });
        if result.is_err() {
            let _ = std::fs::remove_file(&copy);
        }
        result
    }
}

/// Tells if a file changed in the last minute, so that its queue entry can be missing.
fn is_recent(path: &Path) -> bool {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .is_ok_and(|time| {
            time.elapsed()
                .is_ok_and(|age| age < std::time::Duration::from_secs(60))
        })
}

/// Copies an open file and keeps the copy only if it has the expected hash.
#[cfg(target_os = "linux")]
fn copy_verified(file: &std::fs::File, sha256: &str, dir: &Path, to: &Path) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::FileExt as _;

    use sha2::{Digest as _, Sha256};

    let mut copy = tempfile::NamedTempFile::new_in(dir)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 65_536];
    let mut offset = 0;
    loop {
        // The scan shares the position of this file, so do not use or change it.
        let read = file.read_at(&mut buffer, offset)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        copy.write_all(&buffer[..read])?;
        offset += read as u64;
    }
    if hex::encode(hasher.finalize()) != sha256 {
        return Err(io::Error::other("the file changed after the scan"));
    }
    copy.persist(to).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::feeds::ThreatIndex;
    use crate::hash_lists::HashLists;
    use sha2::{Digest as _, Sha256};
    use std::os::unix::fs::PermissionsExt as _;
    use zorva_core::deep_scan::{HashListEntry, ListKind, ListSource};
    use zorva_core::protection::{ScanReport, ScanVerdict};

    struct Fixture {
        dir: tempfile::TempDir,
        folder: SampleFolder,
        store: Store,
        index: ThreatIndex,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let folder = SampleFolder::new(dir.path().join("deep-scan"));
        assert!(folder.set_policy(Some(&DeepScanPolicy {
            upload_unknown_executables: true,
            max_upload_mib: 1,
            ..DeepScanPolicy::default()
        })));
        let mut index = ThreatIndex::default();
        index.set_hash_lists(
            HashLists::new(None, Vec::new()).with_package_check(|path, _| path.ends_with("owned")),
        );
        Fixture {
            folder,
            store: Store::open_in_memory().unwrap(),
            index,
            dir,
        }
    }

    impl Fixture {
        fn run(&self, name: &str, content: &[u8]) -> (ScanReport, bool) {
            let path = self.dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            let report = ScanReport {
                path: path.display().to_string(),
                sha256: hex::encode(Sha256::digest(content)),
                file_size: content.len() as u64,
                verdict: ScanVerdict::Clean,
                rule_name: None,
                quarantined_id: None,
            };
            let file = std::fs::File::open(path).unwrap();
            let captured = self
                .folder
                .capture(&file, &report, &self.index, &self.store)
                .unwrap();
            (report, captured)
        }
    }

    #[test]
    fn an_unknown_executable_is_copied_to_a_private_folder_one_time() {
        let f = fixture();
        let (report, captured) = f.run("tool", b"program");
        assert!(captured);
        let entry = f.store.deep_scan_entry(&report.sha256).unwrap().unwrap();
        assert_eq!(entry.source, SubmissionSource::UnknownExecutable);
        assert_eq!(entry.state, QueueState::New);
        assert_eq!(entry.path, report.path);
        let copy = entry.copy_path.unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), b"program");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(copy.parent().unwrap()), 0o700);
        assert_eq!(mode(&copy), 0o600);
        assert!(!f.run("other-name", b"program").1);
    }

    #[test]
    fn known_large_and_packaged_files_are_not_copied() {
        let mut f = fixture();
        assert!(!f.run("owned", b"system").1);
        assert!(!f.run("large", &vec![1; 1024 * 1024 + 1]).1);
        assert!(!f.run("empty", b"").1);
        let sha256 = hex::encode(Sha256::digest(b"listed"));
        f.index.set_hash_lists(HashLists::new(
            None,
            vec![HashListEntry {
                sha256: sha256.parse().unwrap(),
                kind: ListKind::Allow,
                source: ListSource::Local,
                expires_at: None,
                note: None,
            }],
        ));
        assert!(!f.run("listed", b"listed").1);
        assert!(f.folder.set_policy(None));
        assert!(!f.run("off", b"off").1);
        assert_eq!(f.store.deep_scan_waiting().unwrap(), 0);
    }

    #[test]
    fn a_file_that_changed_after_the_scan_leaves_no_copy() {
        let f = fixture();
        let path = f.dir.path().join("tool");
        std::fs::write(&path, b"new content").unwrap();
        let report = ScanReport {
            path: path.display().to_string(),
            sha256: "0".repeat(64),
            file_size: 11,
            verdict: ScanVerdict::Clean,
            rule_name: None,
            quarantined_id: None,
        };
        let file = std::fs::File::open(&path).unwrap();
        f.folder
            .capture(&file, &report, &f.index, &f.store)
            .unwrap_err();
        assert_eq!(std::fs::read_dir(&f.folder.dir).unwrap().count(), 0);
    }

    #[test]
    fn the_folder_keeps_only_files_of_the_queue() {
        let f = fixture();
        let (report, _) = f.run("tool", b"program");
        let stale = f.folder.dir.join("stale.age");
        std::fs::write(&stale, b"left over").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        let copy = f.folder.dir.join(format!("{}.sample", report.sha256));
        for path in [&stale, &copy] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        f.folder.clean(&f.store).unwrap();
        assert!(!stale.exists());
        assert!(copy.exists());
        f.store
            .discard_deep_scan(SubmissionSource::UnknownExecutable)
            .unwrap();
        f.folder.clean(&f.store).unwrap();
        assert!(!copy.exists());
    }

    #[test]
    fn a_request_during_an_attempt_is_not_lost() {
        let store = Store::open_in_memory().unwrap();
        let entry = QuarantineEntry {
            id: uuid::Uuid::new_v4(),
            original_path: "/home/sam/tool".to_owned(),
            quarantine_path: "/vault/a".to_owned(),
            sha256: "a".repeat(64),
            rule_name: "rule".to_owned(),
            file_size: 3,
            quarantined_at: jiff::Timestamp::now(),
        };
        store.insert_quarantine(&entry).unwrap();
        let mut attempt = store.deep_scan_entry(&entry.sha256).unwrap().unwrap();
        store.request_deep_scan(&entry).unwrap();
        attempt.state = QueueState::WaitingForAdmin;
        store.update_deep_scan(&attempt).unwrap();
        let found = store.deep_scan_entry(&entry.sha256).unwrap().unwrap();
        assert_eq!(
            (found.state, found.requested),
            (QueueState::Requested, true)
        );
    }

    #[test]
    fn a_new_quarantine_of_a_failed_file_starts_again_but_not_of_a_sent_file() {
        let store = Store::open_in_memory().unwrap();
        let entry = |id| QuarantineEntry {
            id,
            original_path: "/home/sam/tool".to_owned(),
            quarantine_path: "/vault/a".to_owned(),
            sha256: "a".repeat(64),
            rule_name: "rule".to_owned(),
            file_size: 3,
            quarantined_at: jiff::Timestamp::now(),
        };
        store
            .insert_quarantine(&entry(uuid::Uuid::new_v4()))
            .unwrap();
        let mut sample = store.deep_scan_entry(&"a".repeat(64)).unwrap().unwrap();
        assert_eq!(sample.state, QueueState::New);
        for (state, expected) in [
            (QueueState::Done, QueueState::Done),
            (QueueState::WaitingForAdmin, QueueState::WaitingForAdmin),
            (QueueState::Failed, QueueState::New),
        ] {
            sample.state = state;
            store.update_deep_scan(&sample).unwrap();
            store
                .insert_quarantine(&entry(uuid::Uuid::new_v4()))
                .unwrap();
            let found = store.deep_scan_entry(&"a".repeat(64)).unwrap().unwrap();
            assert_eq!(found.state, expected);
        }
    }
}
