//! Persistent, bounded telemetry queue used by the agent runtime.

use axum::body::Bytes;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

const MANIFEST: &str = "manifest.json";
const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 65_536;
/// Maximum compressed request size accepted by the telemetry ingest API.
pub const MAX_WIRE_BATCH_BYTES: u64 = 4 * 1024 * 1024;

/// Encoded telemetry signal carried by a batch.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Signal {
    Metrics,
    Logs,
}

/// Whether a batch was durably queued or counted as too large.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    /// The batch and manifest were committed.
    Stored,
    /// The batch did not fit and its records were counted as dropped.
    Dropped,
}

/// Device and management trust boundary that owns a queue.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpoolScope {
    device_id: zorva_core::DeviceId,
    metrics_endpoint: String,
    ca_sha256: String,
    identity_sha256: String,
}

impl SpoolScope {
    /// Derive a stable scope from a device, manager URL, CA, and identity key.
    /// Leaf certificate renewals do not change the scope.
    ///
    /// # Errors
    /// Returns an error for an invalid manager, CA encoding, or identity key.
    pub fn new(
        device_id: zorva_core::DeviceId,
        manager: &str,
        ca_pem: &str,
        identity_key_b64: &str,
    ) -> io::Result<Self> {
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidInput, "invalid telemetry spool scope");
        if device_id.as_uuid().is_nil()
            || manager.len() > 8192
            || identity_key_b64.len() > 128
            || !crate::is_https_management_url(manager)
            || ca_pem.len() > 65_536
        {
            return Err(invalid());
        }
        // Use the actual exporter endpoint, including meaningful path slashes.
        let metrics_endpoint = super::exporter::endpoint(manager, Signal::Metrics)
            .ok_or_else(invalid)?
            .to_string();
        let encoded = ca_pem
            .trim()
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .and_then(|value| value.strip_suffix("-----END CERTIFICATE-----"))
            .ok_or_else(invalid)?;
        let der = STANDARD
            .decode(encoded.split_ascii_whitespace().collect::<String>())
            .map_err(|_| invalid())?;
        let identity = STANDARD.decode(identity_key_b64).map_err(|_| invalid())?;
        if der.is_empty() || identity.len() != 32 {
            return Err(invalid());
        }
        Ok(Self {
            device_id,
            metrics_endpoint,
            ca_sha256: zorva_core::sha256_fingerprint_hex(&der),
            identity_sha256: zorva_core::sha256_fingerprint_hex(&identity),
        })
    }
}
impl Signal {
    fn name(self) -> &'static str {
        match self {
            Self::Metrics => "metrics",
            Self::Logs => "logs",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct EntryMeta {
    seq: u64,
    signal: Signal,
    records: u64,
    bytes: u64,
}
impl EntryMeta {
    fn name(&self) -> String {
        format!("{:020}-{}.pb.gz", self.seq, self.signal.name())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    version: u8,
    generation: uuid::Uuid,
    scope: SpoolScope,
    next_seq: u64,
    dropped_records: u64,
    #[serde(default)]
    retry_deadline: Option<RetryDeadline>,
    entries: Vec<EntryMeta>,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub(super) enum RetryDeadline {
    At(chrono::DateTime<chrono::Utc>),
    Unrepresentable,
}
impl Manifest {
    fn new(scope: SpoolScope) -> Self {
        Self {
            version: 3,
            generation: uuid::Uuid::new_v4(),
            scope,
            next_seq: 1,
            dropped_records: 0,
            retry_deadline: None,
            entries: Vec::new(),
        }
    }
    fn bytes(&self) -> u64 {
        self.entries.iter().map(|item| item.bytes).sum()
    }
    fn validate(&self) -> io::Result<()> {
        if self.version != 3
            || self.generation.is_nil()
            || self.next_seq == 0
            || self.entries.len() > MAX_ENTRIES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid spool manifest",
            ));
        }
        let mut previous = 0;
        for entry in &self.entries {
            if entry.seq <= previous
                || entry.seq >= self.next_seq
                || entry.bytes == 0
                || entry.bytes > MAX_WIRE_BATCH_BYTES
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid spool entry",
                ));
            }
            previous = entry.seq;
        }
        self.entries
            .iter()
            .try_fold(0_u64, |total, entry| total.checked_add(entry.bytes))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "spool size overflow"))?;
        Ok(())
    }
}

fn evict_until(state: &mut Manifest, max_bytes: u64, max_entries: usize) {
    let mut bytes = state.bytes();
    let mut count = 0;
    while bytes > max_bytes || state.entries.len() - count > max_entries {
        let lost = &state.entries[count];
        bytes -= lost.bytes;
        state.dropped_records = state.dropped_records.saturating_add(lost.records);
        count += 1;
    }
    state.entries.drain(..count);
}

/// An immutable queued batch. Its sequence identifies it for removal.
#[derive(Debug, Clone)]
pub struct SpoolEntry {
    pub(crate) generation: uuid::Uuid,
    pub(crate) scope: SpoolScope,
    pub sequence: u64,
    pub signal: Signal,
    pub records: u64,
    pub body: Bytes,
}

/// A single-owner spool. The directory and lock are held until this value is dropped.
pub struct Spool {
    directory: PathBuf,
    max_bytes: u64,
    state: Mutex<Manifest>,
    unusable: AtomicBool,
    _lock: File,
}

fn nofollow_read(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
}
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
#[cfg(test)]
fn crash_at(phase: &str) {
    if std::env::var_os("ZORVA_SPOOL_CRASH_WORKER").as_deref() == Some(std::ffi::OsStr::new("1"))
        && std::env::var_os("ZORVA_SPOOL_CRASH_PHASE").as_deref()
            == Some(std::ffi::OsStr::new(phase))
    {
        std::process::exit(86);
    }
}
fn save(directory: &Path, state: &Manifest) -> io::Result<()> {
    let data = serde_json::to_vec(state).map_err(io::Error::other)?;
    if data.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(io::Error::other("spool manifest is too large"));
    }
    let mut temporary = tempfile::Builder::new()
        .prefix(".zorva-spool-tmp-")
        .tempfile_in(directory)?;
    temporary.write_all(&data)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(directory.join(MANIFEST))
        .map_err(|e| e.error)?;
    sync_dir(directory)
}
fn owned_file_name(name: &str) -> bool {
    let Some((sequence, rest)) = name.split_once('-') else {
        return false;
    };
    sequence.len() == 20
        && sequence.bytes().all(|b| b.is_ascii_digit())
        && matches!(rest, "metrics.pb.gz" | "logs.pb.gz")
}
fn cleanup(directory: &Path, state: &Manifest) -> io::Result<()> {
    let keep: std::collections::HashSet<_> = state.entries.iter().map(EntryMeta::name).collect();
    for item in fs::read_dir(directory)? {
        let item = item?;
        let name = item.file_name();
        let Some(name) = name.to_str() else { continue };
        if ((owned_file_name(name) && !keep.contains(name))
            || name.starts_with(".zorva-spool-tmp-"))
            && item.file_type()?.is_file()
        {
            fs::remove_file(item.path())?;
        }
    }
    Ok(())
}

fn lock_private_directory(directory: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(directory)?;
    if !meta.file_type().is_dir()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != nix::unistd::geteuid().as_raw()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "spool directory is not private and owned by this user",
        ));
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(directory.join(".lock"))?;
    lock.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => io::ErrorKind::WouldBlock.into(),
        std::fs::TryLockError::Error(error) => error,
    })?;
    Ok(lock)
}

impl Spool {
    pub(super) fn retry_deadline(&self) -> io::Result<Option<RetryDeadline>> {
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        Ok(state.retry_deadline)
    }

    pub(super) fn set_retry_deadline(
        &self,
        entry: &SpoolEntry,
        deadline: RetryDeadline,
    ) -> io::Result<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        if guard.generation != entry.generation
            || guard.scope != entry.scope
            || guard
                .entries
                .first()
                .is_none_or(|item| item.seq != entry.sequence || item.signal != entry.signal)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "batch is not the current oldest entry",
            ));
        }
        let mut next = guard.clone();
        next.retry_deadline = Some(deadline);
        self.fail_closed(save(&self.directory, &next))?;
        *guard = next;
        Ok(())
    }
    /// Open a private spool directory and obtain its exclusive nonblocking lock.
    ///
    /// # Errors
    /// Returns an error for unsafe permissions, contention, corrupt data, or I/O failure.
    pub fn open(directory: &Path, max_bytes: u64, scope: &SpoolScope) -> io::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        let lock = lock_private_directory(directory)?;
        let manifest_path = directory.join(MANIFEST);
        let mut state = match nofollow_read(&manifest_path) {
            Ok(file) => {
                let mut data = Vec::new();
                file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut data)?;
                if data.len() as u64 > MAX_MANIFEST_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "spool manifest is too large",
                    ));
                }
                serde_json::from_slice::<Manifest>(&data)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                for entry in fs::read_dir(directory)? {
                    let name = entry?.file_name();
                    if name.to_str().is_some_and(owned_file_name) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "spool batches exist without a manifest",
                        ));
                    }
                }
                Manifest::new(scope.clone())
            }
            Err(e) => return Err(e),
        };
        state.validate()?;
        if &state.scope != scope {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "spool belongs to another device or manager",
            ));
        }
        for entry in &state.entries {
            let file = nofollow_read(&directory.join(entry.name()))?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.len() != entry.bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "spool batch does not match manifest",
                ));
            }
        }
        evict_until(&mut state, max_bytes, MAX_ENTRIES);
        save(directory, &state)?;
        cleanup(directory, &state)?;
        Ok(Self {
            directory: directory.to_owned(),
            max_bytes,
            state: Mutex::new(state),
            unusable: AtomicBool::new(false),
            _lock: lock,
        })
    }

    /// Erase spool batches and metadata without reading a possibly corrupt manifest.
    /// Drop every open `Spool` handle before calling this method. Unknown files and
    /// the lock file remain in the directory. Symbolic links are unlinked, never followed.
    ///
    /// # Errors
    /// Returns an error for an unsafe directory, an active owner, unexpected spool
    /// directories, or an I/O failure. A missing spool directory is already clear.
    pub fn purge(directory: &Path) -> io::Result<()> {
        match fs::symlink_metadata(directory) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        let _lock = lock_private_directory(directory)?;
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if owned_file_name(name) || name.starts_with(".zorva-spool-tmp-") {
                let file_type = entry.file_type()?;
                if !file_type.is_file() && !file_type.is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected spool entry type",
                    ));
                }
                fs::remove_file(entry.path())?;
            }
        }
        let manifest = directory.join(MANIFEST);
        match fs::remove_file(manifest) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        sync_dir(directory)
    }

    fn check_usable(&self) -> io::Result<()> {
        if self.unusable.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "spool requires reopen after an I/O failure",
            ));
        }
        Ok(())
    }

    fn fail_closed<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.unusable.store(true, Ordering::Release);
        }
        result
    }

    /// Store a complete gzip batch. Oversized batches are counted as dropped.
    /// After a disk error, reopen and inspect the queue before retrying.
    ///
    /// # Errors
    /// Returns an error for an empty batch, unavailable spool, or I/O failure.
    pub fn push(&self, signal: Signal, records: u64, body: &[u8]) -> io::Result<()> {
        self.push_with_outcome(signal, records, body).map(|_| ())
    }

    /// Store a complete batch and report whether it was queued or dropped.
    ///
    /// # Errors
    /// Returns an error for an empty batch, unavailable spool, or I/O failure.
    pub fn push_with_outcome(
        &self,
        signal: Signal,
        records: u64,
        body: &[u8],
    ) -> io::Result<PushOutcome> {
        self.check_usable()?;
        if body.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty spool batch",
            ));
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        let mut next = guard.clone();
        let len = u64::try_from(body.len()).map_err(io::Error::other)?;
        if len > self.max_bytes || len > MAX_WIRE_BATCH_BYTES {
            next.dropped_records = next.dropped_records.saturating_add(records);
            self.fail_closed(save(&self.directory, &next))?;
            *guard = next;
            return Ok(PushOutcome::Dropped);
        }
        evict_until(&mut next, self.max_bytes - len, MAX_ENTRIES - 1);
        if next.entries.len() != guard.entries.len() {
            // Commit and delete evictions before writing the new batch so the
            // data files do not temporarily exceed the configured byte limit.
            self.fail_closed(save(&self.directory, &next))?;
            *guard = next;
            #[cfg(test)]
            crash_at("eviction-committed");
            self.fail_closed(cleanup(&self.directory, &guard))?;
            next = guard.clone();
        }
        let seq = next.next_seq;
        next.next_seq = seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("spool sequence exhausted"))?;
        let entry = EntryMeta {
            seq,
            signal,
            records,
            bytes: len,
        };
        let mut temporary = tempfile::Builder::new()
            .prefix(".zorva-spool-tmp-")
            .tempfile_in(&self.directory)?;
        temporary.write_all(body)?;
        temporary.as_file().sync_all()?;
        let path = self.directory.join(entry.name());
        temporary.persist_noclobber(&path).map_err(|e| e.error)?;
        self.fail_closed(sync_dir(&self.directory))?;
        #[cfg(test)]
        crash_at("batch-persisted");
        next.entries.push(entry);
        self.fail_closed(save(&self.directory, &next))?;
        *guard = next;
        #[cfg(test)]
        crash_at("batch-committed");
        self.fail_closed(cleanup(&self.directory, &guard))?;
        Ok(PushOutcome::Stored)
    }

    /// Return the oldest batch without removing it.
    ///
    /// # Errors
    /// Returns an error when the spool is unavailable or a batch cannot be read.
    pub fn oldest(&self) -> io::Result<Option<SpoolEntry>> {
        self.check_usable()?;
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        let Some(entry) = state.entries.first() else {
            return Ok(None);
        };
        let file = nofollow_read(&self.directory.join(entry.name()))?;
        if file.metadata()?.len() != entry.bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "spool batch size changed",
            ));
        }
        let mut body = Vec::new();
        file.take(entry.bytes.saturating_add(1))
            .read_to_end(&mut body)?;
        if body.len() as u64 != entry.bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "spool batch size changed",
            ));
        }
        Ok(Some(SpoolEntry {
            generation: state.generation,
            scope: state.scope.clone(),
            sequence: entry.seq,
            signal: entry.signal,
            records: entry.records,
            body: Bytes::from(body),
        }))
    }

    /// Check whether the committed queue contains a signal.
    ///
    /// # Errors
    /// Returns an error if the spool is unavailable or its state is poisoned.
    pub fn contains_signal(&self, signal: Signal) -> io::Result<bool> {
        self.check_usable()?;
        let guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        Ok(guard.entries.iter().any(|entry| entry.signal == signal))
    }

    /// Discard all queued batches for one signal while preserving other signals.
    /// Removed records are counted as dropped. If the oldest batch is removed,
    /// its retry deadline is cleared so it does not delay a different signal.
    /// The caller must first stop and join collectors and the exporter.
    ///
    /// # Errors
    /// Returns an error if the spool is unavailable or persistence fails.
    pub fn discard_signal(&self, signal: Signal) -> io::Result<()> {
        self.check_usable()?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        let mut next = guard.clone();
        let removed_oldest = next
            .entries
            .first()
            .is_some_and(|entry| entry.signal == signal);
        let dropped = next
            .entries
            .iter()
            .filter(|entry| entry.signal == signal)
            .fold(0_u64, |total, entry| total.saturating_add(entry.records));
        if !next.entries.iter().any(|entry| entry.signal == signal) {
            return Ok(());
        }
        next.entries.retain(|entry| entry.signal != signal);
        next.dropped_records = next.dropped_records.saturating_add(dropped);
        if removed_oldest {
            next.retry_deadline = None;
        }
        self.fail_closed(save(&self.directory, &next))?;
        *guard = next;
        #[cfg(test)]
        crash_at("signal-discard-committed");
        self.fail_closed(cleanup(&self.directory, &guard))
    }

    /// Remove the current oldest batch after a successful upload.
    ///
    /// # Errors
    /// Returns an error for a stale batch, unavailable spool, or I/O failure.
    pub fn remove(&self, entry: &SpoolEntry) -> io::Result<()> {
        self.remove_inner(entry, 0)
    }

    /// Discard the current oldest rejected batch and count its records as dropped.
    ///
    /// # Errors
    /// Returns an error for a stale batch, unavailable spool, or I/O failure.
    pub fn discard(&self, entry: &SpoolEntry) -> io::Result<()> {
        self.remove_inner(entry, entry.records)
    }

    /// Remove an acknowledged batch and atomically count rejected records.
    ///
    /// # Errors
    /// Returns an error for an invalid count, stale batch, or I/O failure.
    pub fn acknowledge_partial(&self, entry: &SpoolEntry, rejected: u64) -> io::Result<()> {
        self.remove_inner(entry, rejected)
    }

    /// Count records that could not be encoded into an accepted-size batch.
    ///
    /// # Errors
    /// Returns an error if the spool is unavailable or the count cannot be persisted.
    pub fn record_dropped(&self, records: u64) -> io::Result<()> {
        self.check_usable()?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        let mut next = guard.clone();
        next.dropped_records = next.dropped_records.saturating_add(records);
        self.fail_closed(save(&self.directory, &next))?;
        *guard = next;
        Ok(())
    }

    /// Check whether this live spool belongs to the supplied device and manager.
    ///
    /// # Errors
    /// Returns an error if the spool needs recovery or its lock is poisoned.
    pub fn belongs_to(&self, scope: &SpoolScope) -> io::Result<bool> {
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        Ok(state.scope == *scope)
    }

    fn remove_inner(&self, entry: &SpoolEntry, dropped: u64) -> io::Result<()> {
        self.check_usable()?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        if guard.entries.first().is_none_or(|item| {
            item.seq != entry.sequence
                || item.signal != entry.signal
                || guard.generation != entry.generation
                || guard.scope != entry.scope
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "batch is not the current oldest entry",
            ));
        }
        let mut next = guard.clone();
        let removed = next.entries.remove(0);
        if dropped > removed.records {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rejected count exceeds batch",
            ));
        }
        next.retry_deadline = None;
        next.dropped_records = next.dropped_records.saturating_add(dropped);
        self.fail_closed(save(&self.directory, &next))?;
        *guard = next;
        self.fail_closed(cleanup(&self.directory, &guard))
    }
    /// Drop all batches without treating a deliberate policy change as data loss.
    ///
    /// # Errors
    /// Returns an error if the spool is unavailable or the removal cannot be persisted.
    pub fn clear(&self) -> io::Result<()> {
        self.check_usable()?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("spool state poisoned"))?;
        self.check_usable()?;
        let mut next = guard.clone();
        next.entries.clear();
        self.fail_closed(save(&self.directory, &next))?;
        *guard = next;
        self.fail_closed(cleanup(&self.directory, &guard))
    }
    /// Current bytes in committed batches.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.state.lock().map_or(0, |state| state.bytes())
    }
    /// Records dropped because limits were exceeded.
    #[must_use]
    pub fn dropped_records(&self) -> u64 {
        self.state.lock().map_or(0, |state| state.dropped_records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Other tests can briefly inherit a lock between fork and exec. Retrying
    // only contention keeps these tests independent without changing the
    // production spool's nonblocking lock behavior.
    fn retry_contention<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match operation() {
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < end =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                result => return result,
            }
        }
    }
    fn test_scope() -> SpoolScope {
        SpoolScope::new(
            zorva_core::DeviceId::from_uuid(uuid::Uuid::from_u128(1)),
            "https://manager.example",
            "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----",
            &STANDARD.encode([7_u8; 32]),
        )
        .unwrap()
    }
    fn open(dir: &Path, max: u64) -> io::Result<Spool> {
        retry_contention(|| Spool::open(dir, max, &test_scope()))
    }
    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }
    #[test]
    fn oldest_first_survives_reopen_and_rejects_stale_removal() {
        let dir = private_dir();
        let spool = open(dir.path(), 100).unwrap();
        spool.push(Signal::Metrics, 2, b"first").unwrap();
        spool.push(Signal::Logs, 3, b"second").unwrap();
        let first = spool.oldest().unwrap().unwrap();
        assert_eq!(first.body.as_ref(), b"first");
        drop(spool);
        let spool = open(dir.path(), 100).unwrap();
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"first");
        spool.remove(&first).unwrap();
        assert!(spool.remove(&first).is_err());
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"second");
    }
    #[test]
    fn limit_drops_oldest_and_persists_record_counts() {
        let dir = private_dir();
        let spool = open(dir.path(), 7).unwrap();
        spool.push(Signal::Metrics, 2, b"first").unwrap();
        spool.push(Signal::Logs, 3, b"next").unwrap();
        assert_eq!(spool.bytes(), 4);
        assert_eq!(spool.dropped_records(), 2);
        spool.push(Signal::Logs, 7, b"much too long").unwrap();
        assert_eq!(spool.dropped_records(), 9);
        drop(spool);
        let spool = open(dir.path(), 7).unwrap();
        assert_eq!(spool.dropped_records(), 9);
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"next");
        spool.clear().unwrap();
        assert!(spool.oldest().unwrap().is_none());
        assert_eq!(spool.bytes(), 0);
    }

    #[test]
    fn push_outcome_distinguishes_a_committed_batch_from_a_counted_drop() {
        let dir = private_dir();
        let spool = open(dir.path(), 4).unwrap();
        assert!(!spool.contains_signal(Signal::Logs).unwrap());
        assert_eq!(
            spool.push_with_outcome(Signal::Logs, 1, b"fits").unwrap(),
            PushOutcome::Stored
        );
        assert_eq!(
            spool
                .push_with_outcome(Signal::Logs, 3, b"too large")
                .unwrap(),
            PushOutcome::Dropped
        );
        assert_eq!(spool.dropped_records(), 3);
        assert!(spool.contains_signal(Signal::Logs).unwrap());
        assert!(!spool.contains_signal(Signal::Metrics).unwrap());
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"fits");
    }

    #[test]
    fn discarding_logs_preserves_metrics_and_clears_the_removed_retry() {
        let dir = private_dir();
        let spool = open(dir.path(), 100).unwrap();
        spool.push(Signal::Logs, 2, b"first-log").unwrap();
        spool.push(Signal::Metrics, 1, b"metric").unwrap();
        spool.push(Signal::Logs, 3, b"last-log").unwrap();
        let oldest = spool.oldest().unwrap().unwrap();
        spool
            .set_retry_deadline(&oldest, RetryDeadline::Unrepresentable)
            .unwrap();
        spool.discard_signal(Signal::Logs).unwrap();
        assert_eq!(spool.dropped_records(), 5);
        assert_eq!(spool.oldest().unwrap().unwrap().body.as_ref(), b"metric");
        assert!(spool.retry_deadline().unwrap().is_none());
        drop(spool);
        let reopened = open(dir.path(), 100).unwrap();
        assert_eq!(reopened.dropped_records(), 5);
        assert_eq!(reopened.oldest().unwrap().unwrap().body.as_ref(), b"metric");
        assert!(!reopened.contains_signal(Signal::Logs).unwrap());
    }

    #[test]
    fn discarded_batch_counts_records_but_acknowledged_batch_does_not() {
        let dir = private_dir();
        let spool = open(dir.path(), 100).unwrap();
        spool.push(Signal::Metrics, 2, b"ok").unwrap();
        spool.push(Signal::Logs, 3, b"bad").unwrap();
        spool.remove(&spool.oldest().unwrap().unwrap()).unwrap();
        spool.discard(&spool.oldest().unwrap().unwrap()).unwrap();
        assert_eq!(spool.dropped_records(), 3);
        drop(spool);
        assert_eq!(open(dir.path(), 100).unwrap().dropped_records(), 3);
    }

    #[test]
    fn partial_acknowledgement_persists_count_and_removal_together() {
        let dir = private_dir();
        let spool = open(dir.path(), 100).unwrap();
        spool.push(Signal::Metrics, 3, b"batch").unwrap();
        let entry = spool.oldest().unwrap().unwrap();
        assert!(spool.acknowledge_partial(&entry, 4).is_err());
        assert!(spool.oldest().unwrap().is_some());
        spool.acknowledge_partial(&entry, 2).unwrap();
        drop(spool);
        let reopened = open(dir.path(), 100).unwrap();
        assert_eq!(reopened.dropped_records(), 2);
        assert!(reopened.oldest().unwrap().is_none());
    }

    #[test]
    fn stale_entry_cannot_remove_batch_after_purge_and_recreation() {
        let dir = private_dir();
        let first = open(dir.path(), 100).unwrap();
        first.push(Signal::Metrics, 1, b"old").unwrap();
        let stale = first.oldest().unwrap().unwrap();
        drop(first);
        retry_contention(|| Spool::purge(dir.path())).unwrap();
        let second = open(dir.path(), 100).unwrap();
        second.push(Signal::Metrics, 1, b"new").unwrap();
        assert_eq!(stale.sequence, second.oldest().unwrap().unwrap().sequence);
        assert!(second.remove(&stale).is_err());
        assert_eq!(second.oldest().unwrap().unwrap().body.as_ref(), b"new");
    }

    #[test]
    fn spool_scope_rejects_other_devices_managers_ca_and_identity_without_deleting_data() {
        let dir = private_dir();
        let scope = test_scope();
        let spool = Spool::open(dir.path(), 100, &scope).unwrap();
        spool.push(Signal::Logs, 2, b"private").unwrap();
        drop(spool);
        let id = zorva_core::DeviceId::from_uuid(uuid::Uuid::from_u128(1));
        let ca = "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----";
        let key = STANDARD.encode([7_u8; 32]);
        let equivalent = SpoolScope::new(id, "https://MANAGER.example:443/", ca, &key).unwrap();
        assert_eq!(scope, equivalent);
        let base = SpoolScope::new(id, "https://manager.example/base/", ca, &key).unwrap();
        let doubled = SpoolScope::new(id, "https://manager.example/base//", ca, &key).unwrap();
        assert_ne!(base, doubled);
        for other in [
            SpoolScope::new(
                zorva_core::DeviceId::new(),
                "https://manager.example",
                ca,
                &key,
            )
            .unwrap(),
            SpoolScope::new(id, "https://other.example", ca, &key).unwrap(),
            SpoolScope::new(
                id,
                "https://manager.example",
                "-----BEGIN CERTIFICATE-----\nAg==\n-----END CERTIFICATE-----",
                &key,
            )
            .unwrap(),
            SpoolScope::new(
                id,
                "https://manager.example",
                ca,
                &STANDARD.encode([8_u8; 32]),
            )
            .unwrap(),
        ] {
            assert_eq!(
                retry_contention(|| Spool::open(dir.path(), 100, &other))
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        assert_eq!(
            retry_contention(|| Spool::open(dir.path(), 100, &scope))
                .unwrap()
                .oldest()
                .unwrap()
                .unwrap()
                .body
                .as_ref(),
            b"private"
        );
        assert!(SpoolScope::new(id, "http://manager.example", ca, &key).is_err());
        assert!(SpoolScope::new(id, "https://manager.example", ca, "bad").is_err());
    }

    #[test]
    fn oversize_wire_batch_is_counted_without_writing_and_body_clone_shares_memory() {
        let dir = private_dir();
        let spool = open(dir.path(), MAX_WIRE_BATCH_BYTES * 2).unwrap();
        let too_large = vec![0_u8; usize::try_from(MAX_WIRE_BATCH_BYTES).unwrap() + 1];
        spool.push(Signal::Logs, 7, &too_large).unwrap();
        assert_eq!(spool.bytes(), 0);
        assert_eq!(spool.dropped_records(), 7);
        spool.push(Signal::Metrics, 1, b"small").unwrap();
        let entry = spool.oldest().unwrap().unwrap();
        assert_eq!(entry.body.as_ptr(), entry.body.clone().as_ptr());
    }
    #[test]
    fn exclusive_lock_and_corrupt_manifest_fail_closed() {
        let dir = private_dir();
        let spool = open(dir.path(), 10).unwrap();
        assert_eq!(
            Spool::open(dir.path(), 10, &test_scope())
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(spool);
        fs::write(dir.path().join(MANIFEST), b"not json").unwrap();
        assert!(open(dir.path(), 10).is_err());
        assert_eq!(fs::read(dir.path().join(MANIFEST)).unwrap(), b"not json");
    }
    #[test]
    fn open_cleans_only_own_orphans() {
        let dir = private_dir();
        drop(open(dir.path(), 10).unwrap());
        let orphan = dir.path().join("00000000000000000001-logs.pb.gz");
        let unrelated = dir.path().join("administrator-data");
        fs::write(&orphan, b"orphan").unwrap();
        fs::write(&unrelated, b"preserve").unwrap();
        let _spool = open(dir.path(), 10).unwrap();
        assert!(!orphan.exists());
        assert_eq!(fs::read(unrelated).unwrap(), b"preserve");
    }
    #[test]
    fn missing_manifest_preserves_existing_batches() {
        let dir = private_dir();
        let orphan = dir.path().join("00000000000000000001-logs.pb.gz");
        fs::write(&orphan, b"preserve").unwrap();
        assert!(open(dir.path(), 10).is_err());
        assert_eq!(fs::read(orphan).unwrap(), b"preserve");
    }
    #[test]
    fn io_failure_disables_handle_until_reopened() {
        let dir = private_dir();
        let spool = open(dir.path(), 10).unwrap();
        spool.push(Signal::Metrics, 1, b"first").unwrap();
        assert!(
            spool
                .fail_closed::<()>(Err(io::Error::other("simulated")))
                .is_err()
        );
        assert!(spool.push(Signal::Logs, 1, b"later").is_err());
        assert!(spool.oldest().is_err());
        assert!(spool.belongs_to(&test_scope()).is_err());
        assert!(spool.record_dropped(1).is_err());
        drop(spool);
        let reopened = open(dir.path(), 10).unwrap();
        assert_eq!(reopened.oldest().unwrap().unwrap().body.as_ref(), b"first");
    }

    #[test]
    fn purge_clears_corrupt_spool_without_following_links_or_removing_other_files() {
        let dir = private_dir();
        let spool = open(dir.path(), 100).unwrap();
        spool.push(Signal::Logs, 2, b"private log").unwrap();
        assert!(
            Spool::purge(dir.path()).is_err(),
            "active spool must keep the lock"
        );
        drop(spool);
        fs::write(dir.path().join(MANIFEST), b"corrupt").unwrap();
        let other = dir.path().join("administrator-data");
        fs::write(&other, b"preserve").unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(
            outside.path(),
            dir.path().join("00000000000000000002-logs.pb.gz"),
        )
        .unwrap();
        retry_contention(|| Spool::purge(dir.path())).unwrap();
        assert_eq!(fs::read(other).unwrap(), b"preserve");
        assert!(outside.path().exists());
        assert!(!dir.path().join(MANIFEST).exists());
        assert!(!dir.path().join("00000000000000000001-logs.pb.gz").exists());
        assert!(!dir.path().join("00000000000000000002-logs.pb.gz").exists());
        assert!(open(dir.path(), 100).unwrap().oldest().unwrap().is_none());
    }

    #[test]
    #[ignore = "subprocess fixture for interrupted spool writes"]
    fn crash_worker() {
        let path = std::env::var_os("ZORVA_SPOOL_CRASH_DIR").expect("fixture directory");
        let spool = open(Path::new(&path), 5).unwrap();
        spool.push(Signal::Logs, 4, b"new").unwrap();
        panic!("the requested crash phase was not reached");
    }

    #[test]
    fn interrupted_writes_recover_from_the_committed_manifest() {
        for (phase, expected) in [
            ("eviction-committed", false),
            ("batch-persisted", false),
            ("batch-committed", true),
        ] {
            let dir = private_dir();
            let spool = open(dir.path(), 5).unwrap();
            spool.push(Signal::Metrics, 3, b"old").unwrap();
            drop(spool);
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "telemetry::spool::tests::crash_worker",
                    "--ignored",
                ])
                .env("ZORVA_SPOOL_CRASH_WORKER", "1")
                .env("ZORVA_SPOOL_CRASH_PHASE", phase)
                .env("ZORVA_SPOOL_CRASH_DIR", dir.path())
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(86), "{phase}");
            let recovered = open(dir.path(), 5).unwrap();
            assert_eq!(recovered.dropped_records(), 3, "{phase}");
            assert_eq!(
                recovered.oldest().unwrap().map(|item| item.body.to_vec()),
                expected.then(|| b"new".to_vec()),
                "{phase}"
            );
            assert!(recovered.bytes() <= 5);
        }
    }

    #[test]
    #[ignore = "subprocess fixture for interrupted signal cleanup"]
    fn signal_discard_crash_worker() {
        let path = std::env::var_os("ZORVA_SPOOL_CRASH_DIR").expect("fixture directory");
        let spool = open(Path::new(&path), 100).unwrap();
        spool.discard_signal(Signal::Logs).unwrap();
        panic!("the requested crash phase was not reached");
    }

    #[test]
    fn interrupted_signal_discard_recovers_without_the_removed_logs() {
        let dir = private_dir();
        let spool = open(dir.path(), 100).unwrap();
        spool.push(Signal::Logs, 2, b"private-log").unwrap();
        spool.push(Signal::Metrics, 1, b"metric").unwrap();
        drop(spool);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "telemetry::spool::tests::signal_discard_crash_worker",
                "--ignored",
            ])
            .env("ZORVA_SPOOL_CRASH_WORKER", "1")
            .env("ZORVA_SPOOL_CRASH_PHASE", "signal-discard-committed")
            .env("ZORVA_SPOOL_CRASH_DIR", dir.path())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(86));
        let reopened = open(dir.path(), 100).unwrap();
        assert_eq!(reopened.dropped_records(), 2);
        assert_eq!(reopened.oldest().unwrap().unwrap().body.as_ref(), b"metric");
        assert!(!dir.path().join("00000000000000000001-logs.pb.gz").exists());
    }
    #[test]
    fn rejects_public_directory_and_symlink_lock() {
        let dir = private_dir();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open(dir.path(), 10).is_err());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.path().join(".lock")).unwrap();
        assert!(open(dir.path(), 10).is_err());
    }
}
