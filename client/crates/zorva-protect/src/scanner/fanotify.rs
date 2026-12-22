//! Synchronous on-access execution blocking via Linux `fanotify` (`FAN_OPEN_EXEC_PERM`).

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use thiserror::Error;
use zorva_core::protection::{ScanReport, ScanVerdict};

/// Bounded audit-event queue capacity for `fanotify` denial logging.
#[cfg(target_os = "linux")]
const MAX_PENDING_AUDIT_EVENTS: usize = 256;
/// Maximum concurrent `fanotify` permission-event scans in flight.
#[cfg(target_os = "linux")]
const MAX_CONCURRENT_SCANS: usize = 8;

/// Policy controlling timeout, fail-open/fail-closed behavior, and verdict caching for `fanotify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanotifyPolicy {
    /// When `true`, scanning errors or timeouts deny execution (`FAN_DENY`); when `false`, they allow (`FAN_ALLOW`).
    pub fail_closed: bool,
    /// Maximum time allowed (including queue + lock wait + scan) before applying `fail_closed`.
    pub timeout: Duration,
    /// Maximum number of `(dev, ino, ctime, policy_gen, masquerade_ext)` entries retained in the verdict cache.
    pub cache_capacity: usize,
    /// When `true`, a clean verdict allows execution only when its SHA-256 is allowlisted.
    pub allowlist_required: bool,
    /// When `true`, blocked verdicts are recorded but execution still proceeds.
    pub audit_only: bool,
}

impl Default for FanotifyPolicy {
    fn default() -> Self {
        Self {
            fail_closed: false,
            timeout: Duration::from_millis(2000),
            cache_capacity: 4096,
            allowlist_required: false,
            audit_only: false,
        }
    }
}

/// Cache key uniquely identifying an immutable file version, path extension class, and policy generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Device ID (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// Inode status-change seconds (`st_ctime`).
    pub ctime_sec: i64,
    /// Inode status-change nanoseconds (`st_ctime_nsec`).
    pub ctime_nsec: i64,
    /// Monotonic policy/feed generation counter invalidated on rule or feed updates.
    pub policy_gen: u64,
    /// Whether the invoked path has a non-executable extension (for ELF masquerading heuristics).
    pub masquerade_ext: bool,
}

/// Cached or freshly computed `fanotify` execution verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FanotifyDecision {
    /// Allow binary execution (`FAN_ALLOW`).
    Allow,
    /// Deny binary execution (`FAN_DENY` -> `EPERM` in caller).
    Deny {
        /// Matched rule or heuristic name, if known.
        rule_name: Option<String>,
        /// Hex-encoded SHA-256 digest of the denied binary (empty on fail-closed timeout).
        sha256: String,
    },
}

/// Bounded LRU-like cache of `(dev, ino, ctime, policy_gen, masquerade_ext)` execution scan verdicts.
#[derive(Debug)]
pub struct VerdictCache {
    capacity: usize,
    entries: HashMap<CacheKey, FanotifyDecision>,
    order: VecDeque<CacheKey>,
}

impl VerdictCache {
    /// Creates a new verdict cache holding at most `capacity` entries.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns a cached decision for `key` and promotes it as most recently used.
    pub fn get(&mut self, key: &CacheKey) -> Option<&FanotifyDecision> {
        if self.entries.contains_key(key) {
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                self.order.remove(pos);
            }
            self.order.push_back(*key);
            self.entries.get(key)
        } else {
            None
        }
    }

    /// Inserts or updates a decision for `key`, evicting the oldest entry if at capacity.
    pub fn insert(&mut self, key: CacheKey, decision: FanotifyDecision) {
        if self.entries.contains_key(&key) {
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
        } else if self.entries.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(key);
        self.entries.insert(key, decision);
    }

    /// Returns the number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the cache contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Errors returned when initializing `fanotify` synchronous execution blocking.
#[derive(Debug, Error)]
pub enum FanotifyError {
    /// `fanotify` is only supported on Linux.
    #[error("fanotify execution blocking is only supported on Linux")]
    UnsupportedPlatform,
    /// Failed to initialize the `fanotify` file descriptor (e.g., missing `CAP_SYS_ADMIN`).
    #[error("failed to initialize fanotify: {0}")]
    InitFailed(String),
    /// Failed to mark a target directory for `FAN_OPEN_EXEC_PERM`.
    #[error("failed to mark mountpoint {path}: {reason}")]
    MarkFailed {
        /// Directory whose mountpoint/filesystem could not be marked.
        path: String,
        /// Underlying OS error string.
        reason: String,
    },
}

/// Background handle for the active `fanotify` watcher thread.
pub struct FanotifyHandle {
    shutdown: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    audit_thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for FanotifyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FanotifyHandle")
            .field("shutdown", &self.shutdown.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl FanotifyHandle {
    /// Signals the `fanotify` event loop to exit and waits for the worker thread to finish.
    pub fn shutdown(self) {
        drop(self);
    }
}

impl Drop for FanotifyHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        if let Some(audit_handle) = self.audit_thread.take() {
            let _ = audit_handle.join();
        }
    }
}

/// Returns `true` if `candidate` resides inside any directory in `watch_dirs`.
#[must_use]
pub fn is_within_watched_dirs(candidate: &Path, watch_dirs: &[PathBuf]) -> bool {
    watch_dirs.iter().any(|dir| candidate.starts_with(dir))
}

/// Evaluates a timed scan outcome, returning `(decision, cacheable)`:
/// only completed successful scan reports are marked cacheable so transient timeouts or I/O
/// errors are never persisted into the verdict cache.
#[must_use]
pub fn evaluate_timed_scan(
    result: Option<std::io::Result<ScanReport>>,
    policy: &FanotifyPolicy,
    is_allowlisted: &dyn Fn(&str) -> bool,
) -> (FanotifyDecision, bool) {
    if let Some(Ok(report)) = result {
        let decision = match report.verdict {
            ScanVerdict::Malicious => FanotifyDecision::Deny {
                rule_name: report.rule_name,
                sha256: report.sha256,
            },
            ScanVerdict::Clean if policy.allowlist_required && !is_allowlisted(&report.sha256) => {
                FanotifyDecision::Deny {
                    rule_name: Some("Fanotify.Allowlist".to_owned()),
                    sha256: report.sha256,
                }
            }
            ScanVerdict::Clean => FanotifyDecision::Allow,
        };
        (decision, true)
    } else {
        let decision = if policy.fail_closed {
            FanotifyDecision::Deny {
                rule_name: Some("Fanotify.TimeoutOrScanError".to_owned()),
                sha256: String::new(),
            }
        } else {
            FanotifyDecision::Allow
        };
        (decision, false)
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fmt::Write as _;
    use std::fs::File;
    use std::io::Read as _;
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU64;

    use jiff::Timestamp;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::fanotify::{
        EventFFlags, Fanotify, FanotifyEvent, FanotifyResponse, InitFlags, MarkFlags, MaskFlags,
        Response,
    };
    use notify::{EventKind as NotifyEventKind, RecursiveMode, Watcher as _};
    use tokio::sync::{RwLock, Semaphore};
    use tracing::{debug, info, warn};
    use uuid::Uuid;
    use zorva_core::protection::{
        AlertSeverity, EventKind, ProcessContext, ProcessNode, SecurityEvent,
    };

    use super::{
        Arc, AtomicBool, CacheKey, FanotifyDecision, FanotifyError, FanotifyHandle, FanotifyPolicy,
        MAX_CONCURRENT_SCANS, MAX_PENDING_AUDIT_EVENTS, Ordering, Path, PathBuf, VerdictCache,
        evaluate_timed_scan, is_within_watched_dirs,
    };
    use crate::deep_scan::SampleFolder;
    use crate::feeds::ThreatIndex;
    use crate::hash_lists::HASH_LIST_RULE;
    use crate::scanner::engine::{has_non_exec_extension, scan_reader_with_yara};
    use crate::scanner::quarantine::quarantine_blocked_file;
    use crate::scanner::yara::YaraRuleSet;
    use crate::store::Store;

    pub(crate) async fn scan_with_deadline<T, F, Fut>(
        deadline: tokio::time::Instant,
        threats: &RwLock<ThreatIndex>,
        scan: F,
    ) -> Option<(T, ThreatIndex)>
    where
        F: FnOnce(ThreatIndex) -> Fut,
        Fut: std::future::Future<Output = Option<T>>,
    {
        tokio::time::timeout_at(deadline, async {
            let index = threats.read().await.clone();
            let result = scan(index.clone()).await?;
            Some((result, index))
        })
        .await
        .ok()
        .flatten()
    }

    struct FanotifyCleanupGuard {
        active_flag: Arc<AtomicBool>,
        fanotify: Arc<Fanotify>,
    }

    impl Drop for FanotifyCleanupGuard {
        fn drop(&mut self) {
            let _ = self.fanotify.mark(
                MarkFlags::FAN_MARK_FLUSH | MarkFlags::FAN_MARK_INODE,
                MaskFlags::empty(),
                nix::fcntl::AT_FDCWD,
                None::<&Path>,
            );
            self.active_flag.store(false, Ordering::Relaxed);
        }
    }

    /// Starts the Linux `fanotify` (`FAN_OPEN_EXEC_PERM`) synchronous execution blocker.
    ///
    /// # Errors
    ///
    /// Returns [`FanotifyError`] if `fanotify_init` fails (e.g., missing `CAP_SYS_ADMIN`),
    /// if no watch directories can be marked, or if marking fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "monitor requires explicit policy, threat index, store, health flag, and runtime handle"
    )]
    pub fn start_fanotify_monitor(
        watch_dirs: Vec<PathBuf>,
        policy: FanotifyPolicy,
        threats: Arc<RwLock<ThreatIndex>>,
        yara_rules: Arc<YaraRuleSet>,
        store: Store,
        quarantine_dir: PathBuf,
        samples: Arc<SampleFolder>,
        policy_gen: Arc<AtomicU64>,
        active_flag: &Arc<AtomicBool>,
        coverage_degraded: &Arc<AtomicBool>,
        runtime_handle: tokio::runtime::Handle,
    ) -> Result<FanotifyHandle, FanotifyError> {
        let fanotify = Fanotify::init(
            InitFlags::FAN_CLOEXEC | InitFlags::FAN_CLASS_CONTENT | InitFlags::FAN_NONBLOCK,
            EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
        )
        .map_err(|err| FanotifyError::InitFailed(err.to_string()))?;

        let fanotify = Arc::new(fanotify);
        coverage_degraded.store(false, Ordering::Relaxed);
        let canonical_dirs = canonical_watch_directories(watch_dirs, coverage_degraded);

        if canonical_dirs.is_empty() {
            return Err(FanotifyError::InitFailed(
                "no accessible watch directories could be marked".to_owned(),
            ));
        }

        let watcher = watch_new_directories(&fanotify, &canonical_dirs, coverage_degraded)?;

        let (audit_tx, audit_rx) =
            std::sync::mpsc::sync_channel::<SecurityEvent>(MAX_PENDING_AUDIT_EVENTS);
        let audit_store = store.clone();
        let samples = Arc::new((samples, store));
        let audit_thread = std::thread::Builder::new()
            .name("eep-fanotify-audit".to_owned())
            .spawn(move || {
                for event in audit_rx {
                    if let Err(err) = audit_store.insert_event(&event) {
                        warn!(
                            error = %err,
                            target = %event.target,
                            "failed to persist fanotify execution_blocked event"
                        );
                    }
                    quarantine_listed_file(&quarantine_dir, &event, &audit_store);
                }
            })
            .map_err(|err| {
                active_flag.store(false, Ordering::Relaxed);
                FanotifyError::InitFailed(err.to_string())
            })?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_worker = Arc::clone(&shutdown);
        active_flag.store(true, Ordering::Relaxed);
        let active_guard_flag = Arc::clone(active_flag);
        let fanotify_guard = Arc::clone(&fanotify);

        let thread = std::thread::Builder::new()
            .name("eep-fanotify".to_owned())
            .spawn(move || {
                let _cleanup_guard = FanotifyCleanupGuard {
                    active_flag: active_guard_flag,
                    fanotify: fanotify_guard,
                };
                run_event_loop(
                    &fanotify,
                    &canonical_dirs,
                    policy,
                    &threats,
                    &yara_rules,
                    &audit_tx,
                    &samples,
                    &policy_gen,
                    &runtime_handle,
                    &shutdown_worker,
                );
                drop(watcher);
            })
            .map_err(|err| {
                active_flag.store(false, Ordering::Relaxed);
                FanotifyError::InitFailed(err.to_string())
            })?;

        Ok(FanotifyHandle {
            shutdown,
            thread: Some(thread),
            audit_thread: Some(audit_thread),
        })
    }

    /// Puts a file into quarantine after a hash list stopped its start.
    fn quarantine_listed_file(quarantine_dir: &Path, event: &SecurityEvent, store: &Store) {
        if event.rule_name.as_deref() != Some(HASH_LIST_RULE)
            || event.execution_outcome != Some(zorva_core::protection::ExecutionOutcome::Blocked)
        {
            return;
        }
        let Some(sha256) = &event.file_sha256 else {
            return;
        };
        let path = Path::new(&event.target);
        if let Err(error) = quarantine_blocked_file(quarantine_dir, path, sha256, store) {
            warn!(%error, path = %event.target, "could not quarantine a blocked file");
        }
    }

    fn contains_symlink_component(dir: &Path) -> bool {
        let abs = if dir.is_relative() {
            let Ok(cwd) = std::env::current_dir() else {
                return true;
            };
            cwd.join(dir)
        } else {
            dir.to_path_buf()
        };
        let mut prefix = PathBuf::new();
        for comp in abs.components() {
            prefix.push(comp);
            if matches!(comp, std::path::Component::Normal(_))
                && std::fs::symlink_metadata(&prefix).is_ok_and(|m| m.file_type().is_symlink())
            {
                return true;
            }
        }
        false
    }

    fn canonical_watch_directories(
        watch_dirs: Vec<PathBuf>,
        degraded: &AtomicBool,
    ) -> Vec<PathBuf> {
        let mut canonical_dirs = Vec::new();
        for dir in watch_dirs {
            if contains_symlink_component(&dir) {
                degraded.store(true, Ordering::Relaxed);
                warn!(dir = %dir.display(), "skipping watch directory whose path traverses symlinks");
                continue;
            }
            match dir.canonicalize() {
                Ok(canon) if canon.is_dir() => canonical_dirs.push(canon),
                Ok(_) => {
                    degraded.store(true, Ordering::Relaxed);
                    warn!(dir = %dir.display(), "skipping fanotify watch path because it is not a directory");
                }
                Err(error) => {
                    degraded.store(true, Ordering::Relaxed);
                    warn!(dir = %dir.display(), %error, "skipping inaccessible fanotify watch directory");
                }
            }
        }
        canonical_dirs
    }

    fn watch_new_directories(
        fanotify: &Arc<Fanotify>,
        roots: &[PathBuf],
        degraded: &Arc<AtomicBool>,
    ) -> Result<notify::RecommendedWatcher, FanotifyError> {
        let monitor = Arc::clone(fanotify);
        let watch_roots = roots.to_vec();
        let watcher_degraded = Arc::clone(degraded);
        let mut watcher = notify::recommended_watcher(move |result: notify::Result<notify::Event>| {
            match result {
                Ok(event) if matches!(event.kind, NotifyEventKind::Create(_) | NotifyEventKind::Modify(notify::event::ModifyKind::Name(_))) => {
                    for path in event.paths {
                        if is_within_watched_dirs(&path, &watch_roots)
                            && !contains_symlink_component(&path)
                            && path.is_dir()
                            && let Err(error) = mark_directory_tree(&monitor, &path, &watcher_degraded)
                        {
                            watcher_degraded.store(true, Ordering::Relaxed);
                            warn!(%error, "could not extend fanotify monitoring to a new directory");
                        }
                    }
                }
                Err(error) => {
                    watcher_degraded.store(true, Ordering::Relaxed);
                    warn!(%error, "fanotify directory discovery failed");
                }
                Ok(_) => {}
            }
        })
        .map_err(|error| FanotifyError::InitFailed(error.to_string()))?;

        for root in roots {
            watcher
                .watch(root, RecursiveMode::Recursive)
                .map_err(|error| FanotifyError::InitFailed(error.to_string()))?;
            mark_directory_tree(fanotify, root, degraded)?;
            info!(dir = %root.display(), "fanotify FAN_OPEN_EXEC_PERM enabled");
        }
        Ok(watcher)
    }

    fn mark_directory_tree(
        fanotify: &Fanotify,
        root: &Path,
        degraded: &AtomicBool,
    ) -> Result<(), FanotifyError> {
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            if contains_symlink_component(&dir) {
                continue;
            }
            let is_root = dir == root;
            if let Err(error) = fanotify.mark(
                MarkFlags::FAN_MARK_ADD
                    | MarkFlags::FAN_MARK_ONLYDIR
                    | MarkFlags::FAN_MARK_DONT_FOLLOW,
                MaskFlags::FAN_OPEN_EXEC_PERM | MaskFlags::FAN_EVENT_ON_CHILD,
                nix::fcntl::AT_FDCWD,
                Some(&dir),
            ) {
                if is_root {
                    return Err(FanotifyError::MarkFailed {
                        path: dir.display().to_string(),
                        reason: error.to_string(),
                    });
                }
                // A confined domain can be denied on a nested directory; keep
                // the root and the accessible siblings watched.
                degraded.store(true, Ordering::Relaxed);
                warn!(path = %dir.display(), error = %error, "skipping a fanotify subdirectory");
                continue;
            }
            let entries = match dir.read_dir() {
                Ok(entries) => entries,
                Err(error) if is_root => {
                    return Err(FanotifyError::MarkFailed {
                        path: dir.display().to_string(),
                        reason: error.to_string(),
                    });
                }
                Err(error) => {
                    degraded.store(true, Ordering::Relaxed);
                    warn!(path = %dir.display(), error = %error, "skipping an unreadable fanotify subdirectory");
                    continue;
                }
            };
            for entry in entries {
                match entry {
                    Ok(entry) => match entry.file_type() {
                        Ok(kind) if kind.is_dir() => pending.push(entry.path()),
                        Ok(_) => {}
                        Err(error) => {
                            degraded.store(true, Ordering::Relaxed);
                            warn!(path = %entry.path().display(), %error, "could not inspect a fanotify directory entry");
                        }
                    },
                    Err(error) => {
                        degraded.store(true, Ordering::Relaxed);
                        warn!(path = %dir.display(), %error, "could not read a fanotify directory entry");
                    }
                }
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "fanotify intake loop dispatches cache misses to bounded async workers"
    )]
    fn run_event_loop(
        fanotify: &Arc<Fanotify>,
        watch_dirs: &[PathBuf],
        policy: FanotifyPolicy,
        threats: &Arc<RwLock<ThreatIndex>>,
        yara_rules: &Arc<YaraRuleSet>,
        audit_tx: &std::sync::mpsc::SyncSender<SecurityEvent>,
        samples: &Arc<(Arc<SampleFolder>, Store)>,
        policy_gen: &Arc<AtomicU64>,
        runtime_handle: &tokio::runtime::Handle,
        shutdown: &AtomicBool,
    ) {
        let cache = Arc::new(Mutex::new(VerdictCache::new(policy.cache_capacity)));
        let scan_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_SCANS));
        let self_pid = i32::try_from(std::process::id()).ok();

        while !shutdown.load(Ordering::Relaxed) {
            let mut poll_fds = [PollFd::new(fanotify.as_fd(), PollFlags::POLLIN)];
            match poll(&mut poll_fds, PollTimeout::from(200_u16)) {
                Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
                Ok(_) => {}
                Err(err) => {
                    warn!(error = %err, "fanotify poll error; stopping monitor");
                    break;
                }
            }

            let events = match fanotify.read_events() {
                Ok(events) => events,
                Err(nix::errno::Errno::EAGAIN) => continue,
                Err(err) => {
                    warn!(error = %err, "fanotify read_events failed");
                    continue;
                }
            };

            for event in events {
                dispatch_event(
                    fanotify,
                    event,
                    self_pid,
                    watch_dirs,
                    policy,
                    &cache,
                    &scan_slots,
                    threats,
                    yara_rules,
                    audit_tx,
                    samples,
                    policy_gen,
                    runtime_handle,
                );
            }
        }
    }

    fn respond_to_inspection_error(
        fanotify: &Fanotify,
        event: &FanotifyEvent,
        path: &Path,
        error: &std::io::Error,
        policy: FanotifyPolicy,
        audit_tx: &std::sync::mpsc::SyncSender<SecurityEvent>,
    ) {
        warn!(%error, path = %path.display(), "could not inspect execution event");
        let (decision, _) = evaluate_timed_scan(None, &policy, &|_| false);
        respond_and_record(
            fanotify,
            event,
            path,
            &decision,
            policy.audit_only,
            audit_tx,
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "handles exemptions and cache hits inline while offloading cache misses"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "keeps permission-event failures and dispatch in one control flow"
    )]
    fn dispatch_event(
        fanotify: &Arc<Fanotify>,
        event: FanotifyEvent,
        self_pid: Option<i32>,
        watch_dirs: &[PathBuf],
        policy: FanotifyPolicy,
        cache: &Arc<Mutex<VerdictCache>>,
        scan_slots: &Arc<Semaphore>,
        threats: &Arc<RwLock<ThreatIndex>>,
        yara_rules: &Arc<YaraRuleSet>,
        audit_tx: &std::sync::mpsc::SyncSender<SecurityEvent>,
        samples: &Arc<(Arc<SampleFolder>, Store)>,
        policy_gen: &Arc<AtomicU64>,
        runtime_handle: &tokio::runtime::Handle,
    ) {
        let Some(fd) = event.fd() else {
            return;
        };

        // 1. Always exempt eep-service's own PID immediately.
        if Some(event.pid()) == self_pid {
            let _ = fanotify.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
            return;
        }

        // 2. Scope blocking to watched directories immediately without blocking intake.
        let proc_link = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        let resolved_path = match std::fs::read_link(&proc_link) {
            Ok(path) => path,
            Err(error) => {
                respond_to_inspection_error(
                    fanotify,
                    &event,
                    Path::new("<unresolved>"),
                    &error,
                    policy,
                    audit_tx,
                );
                return;
            }
        };
        if !is_within_watched_dirs(&resolved_path, watch_dirs) {
            let _ = fanotify.write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
            return;
        }

        let owned_fd = match fd.try_clone_to_owned() {
            Ok(fd) => fd,
            Err(error) => {
                respond_to_inspection_error(
                    fanotify,
                    &event,
                    &resolved_path,
                    &error,
                    policy,
                    audit_tx,
                );
                return;
            }
        };
        let file = File::from(owned_fd);
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(error) => {
                respond_to_inspection_error(
                    fanotify,
                    &event,
                    &resolved_path,
                    &error,
                    policy,
                    audit_tx,
                );
                return;
            }
        };

        let cache_key = CacheKey {
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            policy_gen: policy_gen.load(Ordering::Relaxed),
            masquerade_ext: has_non_exec_extension(&resolved_path),
        };
        if let Ok(mut guard) = cache.lock()
            && let Some(cached) = guard.get(&cache_key).cloned()
        {
            respond_and_record(
                fanotify,
                &event,
                &resolved_path,
                &cached,
                policy.audit_only,
                audit_tx,
            );
            return;
        }

        // 3. Dispatch cache miss to bounded async workers under a single deadline covering
        // queue wait, threat read-lock acquisition, and file scanning.
        let fanotify_c = Arc::clone(fanotify);
        let cache_c = Arc::clone(cache);
        let slots_c = Arc::clone(scan_slots);
        let threats_c = Arc::clone(threats);
        let yara_c = Arc::clone(yara_rules);
        let audit_tx_c = audit_tx.clone();
        let samples_c = Arc::clone(samples);
        let sample_file = samples
            .0
            .captures()
            .then(|| file.try_clone().ok())
            .flatten();
        let file_size = meta.len();
        let deadline = tokio::time::Instant::now() + policy.timeout;

        runtime_handle.spawn(async move {
            let scan_path = resolved_path.clone();
            let timed = scan_with_deadline(deadline, &threats_c, |scan_index| async move {
                let permit = slots_c.acquire_owned().await.ok()?;
                let scan_res = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    scan_reader_with_yara(file, file_size, &scan_path, &scan_index, &yara_c)
                })
                .await
                .ok()?;
                Some(scan_res)
            })
            .await;

            let mut sample = None;
            let mut sample_index = None;
            let (decision, cacheable) = match timed {
                Some((result, index)) => {
                    let report = result.as_ref().ok();
                    sample = sample_file.zip(report.cloned());
                    if let Some(event) = report.and_then(crate::scanner::package_exception_event)
                        && let Err(error) = audit_tx_c.try_send(event)
                    {
                        warn!(%error, "dropping a hash list exception event");
                    }
                    let expires =
                        report.is_some_and(|report| index.hash_lists().expires(&report.sha256));
                    let (decision, cacheable) =
                        evaluate_timed_scan(Some(result), &policy, &|sha| {
                            index.is_hash_allowlisted(sha)
                        });
                    if decision == FanotifyDecision::Allow {
                        sample_index = Some(index);
                    }
                    (decision, cacheable && !expires)
                }
                None => evaluate_timed_scan(None, &policy, &|_| false),
            };
            if cacheable && let Ok(mut guard) = cache_c.lock() {
                guard.insert(cache_key, decision.clone());
            }
            respond_and_record(
                &fanotify_c,
                &event,
                &resolved_path,
                &decision,
                policy.audit_only,
                &audit_tx_c,
            );
            // The program has its answer now, so the copy does not delay its start.
            if let (Some((file, report)), Some(index)) = (sample, sample_index) {
                tokio::task::spawn_blocking(move || {
                    let (folder, store) = &*samples_c;
                    if let Err(error) = folder.capture(&file, &report, &index, store) {
                        warn!(%error, path = %report.path, "could not copy an unknown executable");
                    }
                });
            }
        });
    }

    /// Reads one `/proc` node for process lineage.
    fn read_process_node(pid: u32, include_cmdline: bool) -> Option<ProcessNode> {
        let base = PathBuf::from(format!("/proc/{pid}"));
        let comm = std::fs::read_to_string(base.join("comm"))
            .map_err(
                |error| debug!(pid, reader_tid = %nix::unistd::gettid(), %error, "could not read process comm for execution lineage"),
            )
            .ok()?
            .trim()
            .to_owned();
        let stat = std::fs::read_to_string(base.join("stat"))
            .map_err(
                |error| debug!(pid, reader_tid = %nix::unistd::gettid(), %error, "could not read process stat for execution lineage"),
            )
            .ok()?;
        let parent_pid: u32 = stat
            .rsplit_once(')')?
            .1
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()?;
        let uid = std::fs::metadata(&base).ok().map(|meta| meta.uid());
        let exe = std::fs::read_link(base.join("exe"))
            .ok()
            .map(|path| path.display().to_string());
        let cmdline = include_cmdline
            .then(|| File::open(base.join("cmdline")))
            .and_then(Result::ok)
            .and_then(|file| {
                let mut bytes = Vec::new();
                file.take(4096).read_to_end(&mut bytes).ok()?;
                Some(bytes)
            })
            .map(|bytes| {
                bytes
                    .split(|byte| *byte == 0)
                    .filter(|arg| !arg.is_empty())
                    .map(|arg| String::from_utf8_lossy(arg).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .filter(|line| !line.is_empty());
        Some(ProcessNode {
            pid,
            ppid: parent_pid,
            uid,
            comm,
            exe,
            executable_unlinked: None,
            cmdline,
            sha256: None,
            started_at: Timestamp::now(),
        })
    }

    const MAX_BLOCKED_LINEAGE_DEPTH: usize = 64;

    /// Builds the blocked process and its ancestors for an audit event.
    pub(crate) fn process_lineage(pid: u32) -> Option<ProcessContext> {
        let process = read_process_node(pid, true)?;
        Some(build_blocked_lineage(process, |parent| {
            read_process_node(parent, false)
        }))
    }

    pub(crate) fn build_blocked_lineage(
        process: ProcessNode,
        mut read: impl FnMut(u32) -> Option<ProcessNode>,
    ) -> ProcessContext {
        let mut ancestors = Vec::new();
        let mut visited = std::collections::HashSet::new();
        visited.insert(process.pid);
        let mut next = process.ppid;
        while next != 0 && ancestors.len() < MAX_BLOCKED_LINEAGE_DEPTH {
            if !visited.insert(next) {
                break;
            }
            let Some(node) = read(next).filter(|node| node.pid == next) else {
                break;
            };
            next = node.ppid;
            ancestors.push(node);
        }
        let complete = next == 0;
        ancestors.reverse();
        let mut lineage = String::new();
        for node in &ancestors {
            let _ = write!(lineage, "{}({}) -> ", node.comm, node.pid);
        }
        let _ = write!(lineage, "{}({})", process.comm, process.pid);
        ProcessContext {
            process,
            ancestors,
            lineage,
            lineage_complete: Some(complete),
        }
    }

    pub(crate) fn same_file(exe: &str, target: &Path) -> bool {
        let exe = Path::new(exe);
        exe == target
            || (exe.canonicalize().is_ok_and(|path| path == target)
                || target.canonicalize().is_ok_and(|path| exe == path))
    }

    pub(crate) fn denies_execution(decision: &FanotifyDecision, audit_only: bool) -> bool {
        matches!(decision, FanotifyDecision::Deny { .. }) && !audit_only
    }

    pub(crate) fn execution_summary(
        target: &str,
        rule: &str,
        audit_only: bool,
        response_written: bool,
    ) -> String {
        if !response_written {
            format!("Could not confirm execution policy response for `{target}` ({rule})")
        } else if audit_only {
            format!(
                "Observed execution request that would be blocked by policy for `{target}` ({rule}, audit)"
            )
        } else {
            format!("Blocked execution by policy for `{target}` ({rule})")
        }
    }

    fn respond_and_record(
        fanotify: &Fanotify,
        event: &FanotifyEvent,
        resolved_path: &Path,
        decision: &FanotifyDecision,
        audit_only: bool,
        audit_tx: &std::sync::mpsc::SyncSender<SecurityEvent>,
    ) {
        let Some(fd) = event.fd() else {
            return;
        };
        // Read /proc before the response releases the caller, otherwise the process
        // can exit or exec again and the lineage describes something else.
        let mut process = if matches!(decision, FanotifyDecision::Deny { .. }) {
            u32::try_from(event.pid()).ok().and_then(process_lineage)
        } else {
            None
        };
        if let (Some(context), FanotifyDecision::Deny { sha256, .. }) = (process.as_mut(), decision)
            && !sha256.is_empty()
            && context
                .process
                .exe
                .as_deref()
                .is_some_and(|exe| same_file(exe, resolved_path))
        {
            context.process.sha256 = Some(sha256.clone());
        }
        let response = if denies_execution(decision, audit_only) {
            Response::FAN_DENY
        } else {
            Response::FAN_ALLOW
        };
        let response_written = match fanotify.write_response(FanotifyResponse::new(fd, response)) {
            Ok(()) => true,
            Err(err) => {
                warn!(error = %err, path = %resolved_path.display(), "failed to write fanotify response");
                false
            }
        };
        if let FanotifyDecision::Deny { rule_name, sha256 } = decision {
            let target = resolved_path.display().to_string();
            let rule_label = rule_name
                .clone()
                .unwrap_or_else(|| "Fanotify.Policy".to_owned());
            let security_event = SecurityEvent {
                network_src_ip: None,
                // The audit thread needs the hash to put the file into quarantine.
                file_sha256: (rule_label == HASH_LIST_RULE).then(|| sha256.clone()),
                execution_outcome: Some(if !response_written {
                    zorva_core::protection::ExecutionOutcome::Unconfirmed
                } else if audit_only {
                    zorva_core::protection::ExecutionOutcome::Audited
                } else {
                    zorva_core::protection::ExecutionOutcome::Blocked
                }),
                id: Uuid::new_v4(),
                kind: EventKind::ExecutionBlocked,
                mitre_techniques: zorva_core::protection::event_techniques(
                    EventKind::ExecutionBlocked,
                ),
                severity: AlertSeverity::Critical,
                summary: execution_summary(&target, &rule_label, audit_only, response_written),
                target,
                rule_name: Some(rule_label),
                occurred_at: Timestamp::now(),
                process,
            };
            if let Err(err) = audit_tx.try_send(security_event) {
                warn!(error = %err, path = %resolved_path.display(), "dropping fanotify execution_blocked audit event");
            }
            debug!(pid = event.pid(), path = %resolved_path.display(), audit_only, response_written, "recorded execution policy verdict");
        }
    }
    #[cfg(test)]
    mod coverage_tests {
        use super::*;

        #[test]
        fn a_blocked_file_goes_into_quarantine_only_when_it_did_not_change() {
            use sha2::{Digest as _, Sha256};
            use zorva_core::protection::ExecutionOutcome;

            let directory = tempfile::tempdir().unwrap();
            let vault = directory.path().join("vault");
            let store = Store::open_in_memory().unwrap();
            let file = directory.path().join("tool");
            std::fs::write(&file, b"harmless").unwrap();
            let sha256 = hex::encode(Sha256::digest(b"harmless"));
            let event = |outcome, rule: &str, sha256: &str| SecurityEvent {
                network_src_ip: None,
                file_sha256: Some(sha256.to_owned()),
                execution_outcome: Some(outcome),
                id: Uuid::new_v4(),
                kind: EventKind::ExecutionBlocked,
                mitre_techniques: Vec::new(),
                severity: AlertSeverity::Critical,
                summary: String::new(),
                target: file.display().to_string(),
                rule_name: Some(rule.to_owned()),
                occurred_at: Timestamp::now(),
                process: None,
            };
            for kept in [
                event(ExecutionOutcome::Audited, HASH_LIST_RULE, &sha256),
                event(ExecutionOutcome::Blocked, "Other.Rule", &sha256),
                event(ExecutionOutcome::Blocked, HASH_LIST_RULE, &"0".repeat(64)),
            ] {
                quarantine_listed_file(&vault, &kept, &store);
                assert!(file.exists());
            }
            quarantine_listed_file(
                &vault,
                &event(ExecutionOutcome::Blocked, HASH_LIST_RULE, &sha256),
                &store,
            );
            assert!(!file.exists());
            assert_eq!(store.list_quarantine().unwrap()[0].sha256, sha256);
        }

        #[test]
        fn skipped_root_marks_coverage_degraded_without_stopping_valid_root() {
            let directory = tempfile::tempdir().unwrap();
            let valid = directory.path().join("watched");
            std::fs::create_dir(&valid).unwrap();
            let missing = directory.path().join("missing");
            let degraded = AtomicBool::new(false);
            let roots = canonical_watch_directories(vec![valid.clone(), missing], &degraded);
            assert_eq!(roots, vec![valid.canonicalize().unwrap()]);
            assert!(degraded.load(Ordering::Relaxed));
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::start_fanotify_monitor;

/// Non-Linux stub returning [`FanotifyError::UnsupportedPlatform`].
///
/// # Errors
///
/// Always returns [`FanotifyError::UnsupportedPlatform`].
#[cfg(not(target_os = "linux"))]
pub fn start_fanotify_monitor(
    _watch_dirs: Vec<PathBuf>,
    _policy: FanotifyPolicy,
    _threats: Arc<tokio::sync::RwLock<crate::feeds::ThreatIndex>>,
    _yara_rules: Arc<crate::scanner::yara::YaraRuleSet>,
    _store: crate::store::Store,
    _quarantine_dir: PathBuf,
    _samples: Arc<crate::deep_scan::SampleFolder>,
    _policy_gen: Arc<std::sync::atomic::AtomicU64>,
    _active_flag: &Arc<AtomicBool>,
    _coverage_degraded: &Arc<AtomicBool>,
    _runtime_handle: tokio::runtime::Handle,
) -> Result<FanotifyHandle, FanotifyError> {
    Err(FanotifyError::UnsupportedPlatform)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn threat_lock_wait_obeys_scan_deadline() {
        let threats = tokio::sync::RwLock::new(crate::feeds::ThreatIndex::default());
        let guard = threats.write().await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(20);
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            super::linux_impl::scan_with_deadline(deadline, &threats, |_| async { Some(()) }),
        )
        .await
        .expect("deadline must include threat lock wait");
        assert!(result.is_none());
        drop(guard);
        let result = super::linux_impl::scan_with_deadline(
            tokio::time::Instant::now() + Duration::from_secs(2),
            &threats,
            |_| async { Some(()) },
        )
        .await;
        assert!(result.is_some());
    }

    #[test]
    fn verdict_cache_evicts_oldest_and_separates_policy_gen_and_ext() {
        let mut cache = VerdictCache::new(2);
        let k1 = CacheKey {
            dev: 1,
            ino: 10,
            ctime_sec: 100,
            ctime_nsec: 0,
            policy_gen: 1,
            masquerade_ext: false,
        };
        let k2 = CacheKey {
            masquerade_ext: true,
            ..k1
        };
        let k3 = CacheKey {
            policy_gen: 2,
            ..k1
        };

        cache.insert(k1, FanotifyDecision::Allow);
        cache.insert(
            k2,
            FanotifyDecision::Deny {
                rule_name: Some("Heuristic.ELF.MasqueradedExtension".to_owned()),
                sha256: "abc".to_owned(),
            },
        );
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&k1), Some(&FanotifyDecision::Allow));

        // Adding k3 evicts k2 (least recently used since k1 was accessed above).
        cache.insert(k3, FanotifyDecision::Allow);
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&k1).is_some());
        assert!(cache.get(&k2).is_none());
        assert!(cache.get(&k3).is_some());
    }

    #[test]
    fn timed_scan_honors_fail_open_and_fail_closed_without_caching_fallbacks() {
        let fail_open = FanotifyPolicy {
            fail_closed: false,
            ..FanotifyPolicy::default()
        };
        let (decision_open, cacheable_open) = evaluate_timed_scan(None, &fail_open, &|_| false);
        assert_eq!(decision_open, FanotifyDecision::Allow);
        assert!(!cacheable_open);

        let fail_closed = FanotifyPolicy {
            fail_closed: true,
            ..FanotifyPolicy::default()
        };
        let (decision_closed, cacheable_closed) = evaluate_timed_scan(
            Some(Err(std::io::Error::other("transient read failure"))),
            &fail_closed,
            &|_| false,
        );
        assert!(matches!(decision_closed, FanotifyDecision::Deny { .. }));
        assert!(!cacheable_closed);

        let clean_report = ScanReport {
            path: "/home/eep/Downloads/ok".to_owned(),
            sha256: "00".repeat(32),
            file_size: 12,
            verdict: ScanVerdict::Clean,
            rule_name: None,
            quarantined_id: None,
        };
        let (decision_clean, cacheable_clean) =
            evaluate_timed_scan(Some(Ok(clean_report)), &fail_closed, &|_| false);
        assert_eq!(decision_clean, FanotifyDecision::Allow);
        assert!(cacheable_clean);
    }

    #[test]
    fn execution_summaries_distinguish_audit_block_and_response_failure() {
        use super::linux_impl::execution_summary;
        let audit = execution_summary("/tmp/example", "Fanotify.Allowlist", true, true);
        assert!(audit.contains("would be blocked"));
        assert!(audit.contains("audit"));
        assert!(!audit.contains("malicious"));
        let denied = execution_summary("/tmp/example", "Fanotify.Allowlist", false, true);
        assert!(denied.starts_with("Blocked execution by policy"));
        assert!(!denied.contains("malicious"));
        for audit_only in [false, true] {
            let failed = execution_summary("/tmp/example", "Fanotify.Allowlist", audit_only, false);
            assert!(failed.contains("Could not confirm"));
            assert!(!failed.starts_with("Blocked"));
        }
    }

    #[test]
    fn audit_mode_records_but_does_not_deny() {
        let deny = FanotifyDecision::Deny {
            rule_name: Some("Fanotify.Allowlist".to_owned()),
            sha256: "00".repeat(32),
        };
        assert!(super::linux_impl::denies_execution(&deny, false));
        assert!(!super::linux_impl::denies_execution(&deny, true));
        assert!(!super::linux_impl::denies_execution(
            &FanotifyDecision::Allow,
            false
        ));
    }

    #[test]
    fn allowlist_mode_denies_clean_files_that_are_not_allowlisted() {
        let policy = FanotifyPolicy {
            allowlist_required: true,
            ..FanotifyPolicy::default()
        };
        let report = ScanReport {
            path: "/tmp/dropped".to_owned(),
            sha256: "ab".repeat(32),
            file_size: 8,
            verdict: ScanVerdict::Clean,
            rule_name: None,
            quarantined_id: None,
        };
        let (denied, cacheable) =
            evaluate_timed_scan(Some(Ok(report.clone())), &policy, &|_| false);
        assert!(matches!(denied, FanotifyDecision::Deny { .. }));
        assert!(cacheable);

        let (allowed, cacheable) =
            evaluate_timed_scan(Some(Ok(report)), &policy, &|sha| sha == "ab".repeat(32));
        assert_eq!(allowed, FanotifyDecision::Allow);
        assert!(cacheable);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn blocked_lineage_reports_complete_missing_cyclic_and_limited_chains() {
        use super::linux_impl::build_blocked_lineage;
        use zorva_core::protection::ProcessNode;
        let node = |pid, ppid| ProcessNode {
            pid,
            ppid,
            uid: None,
            comm: format!("process-{pid}"),
            exe: None,
            executable_unlinked: None,
            cmdline: None,
            sha256: None,
            started_at: jiff::Timestamp::now(),
        };
        let complete = build_blocked_lineage(node(9, 8), |pid| Some(node(pid, pid - 1)));
        assert_eq!(complete.lineage_complete, Some(true));
        assert_eq!(
            complete
                .ancestors
                .iter()
                .map(|node| node.pid)
                .collect::<Vec<_>>(),
            (1..9).collect::<Vec<_>>()
        );
        let missing =
            build_blocked_lineage(node(9, 8), |pid| (pid != 5).then(|| node(pid, pid - 1)));
        assert_eq!(missing.lineage_complete, Some(false));
        assert_eq!(missing.ancestors.first().unwrap().pid, 6);
        let cyclic = build_blocked_lineage(node(9, 8), |pid| {
            Some(node(pid, if pid == 7 { 8 } else { 7 }))
        });
        assert_eq!(cyclic.lineage_complete, Some(false));
        assert_eq!(cyclic.ancestors.len(), 2);
        let limited = build_blocked_lineage(node(100, 99), |pid| Some(node(pid, pid - 1)));
        assert_eq!(limited.lineage_complete, Some(false));
        assert_eq!(limited.ancestors.len(), 64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn blocked_lineage_walks_more_than_four_real_parents() {
        use std::io::BufRead as _;
        use std::process::{Command, Stdio};
        let mut script = "printf '%s\\n' \"$$\"; sleep 2".to_owned();
        for _ in 0..7 {
            script = format!("sh -c '{}'; :", script.replace('\'', "'\\''"));
        }
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let pid: u32 = line.trim().parse().unwrap();
        let context = super::linux_impl::process_lineage(pid).unwrap();
        assert!(
            context.ancestors.len() >= 7,
            "only {} ancestors observed",
            context.ancestors.len()
        );
        assert!(
            context
                .ancestors
                .iter()
                .all(|ancestor| ancestor.cmdline.is_none())
        );
        assert!(child.wait().unwrap().success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn blocked_execution_carries_process_lineage() {
        let lineage = super::linux_impl::process_lineage(std::process::id()).expect("lineage");
        assert_eq!(lineage.process.pid, std::process::id());
        assert!(lineage.lineage.contains(&std::process::id().to_string()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compares_the_executable_with_the_denied_target() {
        let exe = std::env::current_exe().expect("current exe");
        let text = exe.display().to_string();
        assert!(super::linux_impl::same_file(&text, &exe));
        assert!(!super::linux_impl::same_file(
            &text,
            Path::new("/tmp/other")
        ));
    }

    #[test]
    fn scopes_paths_to_watched_dirs() {
        let dirs = vec![PathBuf::from("/home/eep/Downloads")];
        assert!(is_within_watched_dirs(
            Path::new("/home/eep/Downloads/payload.bin"),
            &dirs
        ));
        assert!(!is_within_watched_dirs(Path::new("/usr/bin/ls"), &dirs));
    }
}
