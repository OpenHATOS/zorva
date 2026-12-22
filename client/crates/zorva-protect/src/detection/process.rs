//! Real-time process execution & parent-child lineage telemetry (`sched_process_*` tracepoints).
//!
//! Correlates `exec`, `fork`, and `exit` events into an in-memory process tree, enriches active
//! processes with `/proc` metadata and bounded executable `SHA-256` digests, and flags suspicious
//! execution chains (such as browsers or office suites spawning shells, or `memfd:` / `/dev/shm/`
//! execution).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::UNIX_EPOCH;

use jiff::Timestamp;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
#[cfg(target_os = "linux")]
use tracing::{info, warn};
#[cfg(target_os = "linux")]
use uuid::Uuid;
use zorva_core::protection::{AlertSeverity, ProcessContext, ProcessNode};
#[cfg(target_os = "linux")]
use zorva_core::protection::{EventKind, SecurityEvent};

use crate::store::Store;

const MAX_ACTIVE_PROCESSES: usize = 8_192;
const MAX_EXITED_PROCESSES: usize = 1_024;
const MAX_HASH_CACHE_ENTRIES: usize = 2_048;
const MAX_MEMFD_RECORDS: usize = 2_048;
const MEMFD_CORRELATION_WINDOW_SECS: i64 = 60;
const MAX_LINEAGE_DEPTH: usize = 8;
const MAX_HASH_FILE_BYTES: u64 = 32 * 1024 * 1024;
const AT_EMPTY_PATH: u64 = 0x1000;

const PTRACE_POKETEXT: i64 = 4;
const PTRACE_POKEDATA: i64 = 5;
const PTRACE_SETREGS: i64 = 13;
const PTRACE_ATTACH: i64 = 16;
const PTRACE_SETREGSET: i64 = 0x4205;
const PTRACE_SEIZE: i64 = 0x4206;

const DEFAULT_DEBUGGER_ALLOWLIST: &[&str] = &[
    "gdb",
    "gdbserver",
    "lldb",
    "lldb-server",
    "strace",
    "ltrace",
    "valgrind",
    "perf",
    "rr",
    "delve",
    "dlv",
    "rust-gdb",
    "systemd-coredump",
];

/// Configurable allowlist of legitimate debuggers and JIT runtimes exempt from
/// process-injection or fileless-execution false positives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InjectionAllowlist {
    extra_entries: Vec<String>,
}

impl InjectionAllowlist {
    /// Builds an allowlist combining the default Linux debuggers with administrator entries.
    ///
    /// Entries may be process basenames (for example `java`, `gdb`, `my-jit`) or absolute
    /// executable paths (for example `/usr/bin/my-debugger`).
    #[must_use]
    pub fn with_extra(entries: &[String]) -> Self {
        let extra_entries = entries
            .iter()
            .map(|entry| entry.trim().to_owned())
            .filter(|entry| !entry.is_empty())
            .collect();
        Self { extra_entries }
    }

    fn matches_extra(&self, node: &ProcessNode) -> bool {
        let exe = node.exe.as_deref().unwrap_or("");
        let base = normalized_name(node);
        let comm = node.comm.to_ascii_lowercase();
        self.extra_entries.iter().any(|entry| {
            if entry.starts_with('/') {
                exe == entry
            } else {
                let lower = entry.to_ascii_lowercase();
                base == lower || comm == lower
            }
        })
    }

    /// Returns `true` if `node` is an allowlisted debugger or runtime permitted to use
    /// `ptrace` or `process_vm_writev`.
    #[must_use]
    pub fn is_debugger_allowed(&self, node: &ProcessNode) -> bool {
        matches_any(node, DEFAULT_DEBUGGER_ALLOWLIST) || self.matches_extra(node)
    }

    /// Returns `true` if `node` is explicitly allowlisted for memory-resident / JIT execution.
    #[must_use]
    pub fn is_fileless_allowed(&self, node: &ProcessNode) -> bool {
        self.matches_extra(node)
    }
}

/// Bounded correlation table tracking recent `memfd_create` invocations per `PID` to
/// detect `memfd_create` + `execveat` fileless execution chains.
#[derive(Debug, Default)]
pub struct SyscallCorrelationState {
    recent_memfd: HashMap<u32, i64>,
    memfd_order: VecDeque<u32>,
}

impl SyscallCorrelationState {
    /// Records a `memfd_create` call for `pid` at Unix timestamp `now_unix`.
    pub fn record_memfd_create(&mut self, pid: u32, now_unix: i64) {
        if !self.recent_memfd.contains_key(&pid) {
            if self.memfd_order.len() >= MAX_MEMFD_RECORDS
                && let Some(evicted) = self.memfd_order.pop_front()
            {
                let _ = self.recent_memfd.remove(&evicted);
            }
            self.memfd_order.push_back(pid);
        }
        self.recent_memfd.insert(pid, now_unix);
    }

    /// Clears state associated with an exited `PID`.
    pub fn on_exit(&mut self, pid: u32) {
        if self.recent_memfd.remove(&pid).is_some() {
            self.memfd_order.retain(|old| *old != pid);
        }
    }

    /// Returns `true` if `pid` or one of its ancestors called `memfd_create` within the
    /// correlation window.
    #[must_use]
    pub fn has_recent_memfd(&self, ctx: &ProcessContext, now_unix: i64) -> bool {
        let is_fresh = |pid: u32| {
            self.recent_memfd
                .get(&pid)
                .is_some_and(|ts| now_unix.saturating_sub(*ts) <= MEMFD_CORRELATION_WINDOW_SECS)
        };
        is_fresh(ctx.process.pid) || ctx.ancestors.iter().any(|anc| is_fresh(anc.pid))
    }

    /// Evaluates an `execveat` syscall for fileless `memfd_create` + `execveat` execution.
    #[must_use]
    pub fn evaluate_execveat(
        &self,
        fd: i64,
        flags: u64,
        ctx: &ProcessContext,
        allowlist: &InjectionAllowlist,
        now_unix: i64,
    ) -> Option<(&'static str, AlertSeverity, String)> {
        if allowlist.is_fileless_allowed(&ctx.process) {
            return None;
        }
        let empty_path = (flags & AT_EMPTY_PATH) != 0;
        let recent_memfd = self.has_recent_memfd(ctx, now_unix);
        if fd >= 0 && (recent_memfd || empty_path) {
            return Some((
                "fileless_memfd_execveat",
                AlertSeverity::Critical,
                format!(
                    "Fileless memfd_create + execveat execution detected (fd={fd}, flags=0x{flags:x}): {}",
                    ctx.lineage
                ),
            ));
        }
        None
    }

    /// Evaluates a `ptrace` syscall for unauthorized process attachment or code injection.
    #[must_use]
    pub fn evaluate_ptrace(
        request: i64,
        target_pid: u32,
        ctx: &ProcessContext,
        allowlist: &InjectionAllowlist,
    ) -> Option<(&'static str, AlertSeverity, String)> {
        if target_pid == 0 || target_pid == ctx.process.pid {
            return None;
        }
        if allowlist.is_debugger_allowed(&ctx.process) {
            return None;
        }
        let (severity, op) = match request {
            PTRACE_POKETEXT => (AlertSeverity::Critical, "PTRACE_POKETEXT"),
            PTRACE_POKEDATA => (AlertSeverity::Critical, "PTRACE_POKEDATA"),
            PTRACE_SETREGS => (AlertSeverity::Critical, "PTRACE_SETREGS"),
            PTRACE_SETREGSET => (AlertSeverity::Critical, "PTRACE_SETREGSET"),
            PTRACE_ATTACH => (AlertSeverity::High, "PTRACE_ATTACH"),
            PTRACE_SEIZE => (AlertSeverity::High, "PTRACE_SEIZE"),
            _ => return None,
        };
        Some((
            "ptrace_process_injection",
            severity,
            format!(
                "Suspicious ptrace ({op}) targeting PID {target_pid}: {}",
                ctx.lineage
            ),
        ))
    }

    /// Evaluates a `process_vm_writev` syscall for cross-process memory injection.
    #[must_use]
    pub fn evaluate_process_vm_writev(
        target_pid: u32,
        ctx: &ProcessContext,
        allowlist: &InjectionAllowlist,
    ) -> Option<(&'static str, AlertSeverity, String)> {
        if target_pid == 0 || target_pid == ctx.process.pid {
            return None;
        }
        if allowlist.is_debugger_allowed(&ctx.process) {
            return None;
        }
        Some((
            "process_vm_writev_injection",
            AlertSeverity::Critical,
            format!(
                "Cross-process memory write (process_vm_writev) targeting PID {target_pid}: {}",
                ctx.lineage
            ),
        ))
    }
}

const BROWSER_NAMES: &[&str] = &[
    "firefox",
    "firefox-bin",
    "chromium",
    "chromium-browser",
    "chrome",
    "google-chrome",
    "brave",
    "brave-browser",
    "epiphany",
    "web content",
    "isolated web co",
];

const OFFICE_NAMES: &[&str] = &[
    "soffice.bin",
    "libreoffice",
    "lowriter",
    "localc",
    "loimpress",
    "evince",
    "okular",
    "papers",
];

const SHELL_OR_NET_NAMES: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "python", "python3", "perl", "nc", "ncat", "socat",
    "curl", "wget",
];

/// Parsed kernel process lifecycle tracepoint event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEvent {
    /// Process executed a new binary (`sched_process_exec`).
    Exec {
        /// Process ID (`PID`).
        pid: u32,
        /// Executed binary path from the tracepoint.
        filename: String,
        /// Task `comm` from the trace header, if present.
        comm: Option<String>,
    },
    /// Parent process forked a child (`sched_process_fork`).
    Fork {
        /// Parent `PID`.
        parent_pid: u32,
        /// Child `PID`.
        child_pid: u32,
        /// Child task `comm`.
        child_comm: String,
    },
    /// Process exited (`sched_process_exit`).
    Exit {
        /// Exiting `PID`.
        pid: u32,
        /// Task `comm`.
        comm: String,
    },
    /// Process created an anonymous in-memory file descriptor (`sys_enter_memfd_create`).
    MemfdCreate {
        /// Calling `PID`.
        pid: u32,
        /// Task `comm` from the trace header, if present.
        comm: Option<String>,
        /// Raw `flags` argument passed to `memfd_create`.
        flags: u64,
    },
    /// Process invoked `execveat` (`sys_enter_execveat`).
    Execveat {
        /// Calling `PID`.
        pid: u32,
        /// Task `comm` from the trace header, if present.
        comm: Option<String>,
        /// Directory or file descriptor passed to `execveat`.
        fd: i64,
        /// Raw `flags` argument (such as `AT_EMPTY_PATH = 0x1000`).
        flags: u64,
    },
    /// Process invoked `ptrace` (`sys_enter_ptrace`).
    Ptrace {
        /// Calling `PID`.
        pid: u32,
        /// Task `comm` from the trace header, if present.
        comm: Option<String>,
        /// Raw `request` code (for example `PTRACE_ATTACH`, `PTRACE_POKETEXT`).
        request: i64,
        /// Target `PID` being traced or modified.
        target_pid: u32,
    },
    /// Process invoked `process_vm_writev` (`sys_enter_process_vm_writev`).
    ProcessVmWritev {
        /// Calling `PID`.
        pid: u32,
        /// Task `comm` from the trace header, if present.
        comm: Option<String>,
        /// Target `PID` whose address space is being written.
        target_pid: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HashCacheKey {
    path: String,
    dev: u64,
    ino: u64,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    #[cfg(unix)]
    ctime_secs: i64,
    #[cfg(unix)]
    ctime_nanos: i64,
}

/// Bounded in-memory process lineage cache correlating `PID`, `PPID`, `UID`, executable path,
/// command line, and `SHA-256`.
#[derive(Debug)]
pub struct ProcessLineageCache {
    active: HashMap<u32, ProcessNode>,
    active_order: VecDeque<u32>,
    exited: HashMap<u32, ProcessNode>,
    exited_order: VecDeque<u32>,
    invalid_parent_links: HashSet<u32>,
    hash_cache: HashMap<HashCacheKey, String>,
    hash_order: VecDeque<HashCacheKey>,
}

impl Default for ProcessLineageCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessLineageCache {
    fn invalidate_children(&mut self, pid: u32) {
        self.invalid_parent_links.extend(
            self.active
                .values()
                .chain(self.exited.values())
                .filter(|child| child.ppid == pid)
                .map(|child| child.pid),
        );
    }

    /// Creates an empty [`ProcessLineageCache`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: HashMap::new(),
            active_order: VecDeque::new(),
            exited: HashMap::new(),
            exited_order: VecDeque::new(),
            invalid_parent_links: HashSet::new(),
            hash_cache: HashMap::new(),
            hash_order: VecDeque::new(),
        }
    }

    /// Inserts or updates a [`ProcessNode`] in the active map.
    pub fn upsert(&mut self, node: ProcessNode) {
        let pid = node.pid;
        if self.exited.remove(&pid).is_some() {
            self.exited_order.retain(|old| *old != pid);
            self.invalidate_children(pid);
        }
        if !self.active.contains_key(&pid) {
            self.invalid_parent_links.remove(&pid);
            if self.active_order.len() >= MAX_ACTIVE_PROCESSES
                && let Some(evicted) = self.active_order.pop_front()
            {
                let _ = self.active.remove(&evicted);
                self.invalid_parent_links.remove(&evicted);
                self.invalidate_children(evicted);
            }
            self.active_order.push_back(pid);
        } else if self
            .active
            .get(&pid)
            .is_some_and(|old| old.ppid != node.ppid)
        {
            self.invalid_parent_links.remove(&pid);
        }
        self.active.insert(pid, node);
    }

    /// Seeds the cache from currently running processes in `/proc` on `Linux`.
    pub fn seed_from_proc(&mut self) {
        #[cfg(target_os = "linux")]
        {
            let Ok(entries) = std::fs::read_dir("/proc") else {
                return;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(pid_str) = name.to_str() else {
                    continue;
                };
                let Ok(pid) = pid_str.parse::<u32>() else {
                    continue;
                };
                if let Some(node) = read_proc_node(pid, None, None, self) {
                    self.upsert(node);
                }
            }
        }
    }

    /// Records a `fork` event, preserving parent linkage for the child `PID`.
    pub fn on_fork(&mut self, parent_pid: u32, child_pid: u32, child_comm: String) {
        let existing_uid = self.lookup_any(parent_pid).and_then(|p| p.uid);
        let node = ProcessNode {
            pid: child_pid,
            ppid: parent_pid,
            uid: existing_uid,
            comm: child_comm,
            exe: None,
            executable_unlinked: None,
            cmdline: None,
            sha256: None,
            started_at: Timestamp::now(),
        };
        self.upsert(node);
    }

    /// Records an `exec` event, enriching from `/proc` when available and returning the correlated
    /// [`ProcessContext`].
    pub fn on_exec(
        &mut self,
        pid: u32,
        filename: Option<&str>,
        comm: Option<&str>,
    ) -> ProcessContext {
        let existing = self.active.get(&pid).cloned();
        let fallback_comm = comm
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                filename.and_then(|f| {
                    Path::new(f)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(ToOwned::to_owned)
                })
            })
            .or_else(|| existing.as_ref().map(|n| n.comm.clone()))
            .unwrap_or_else(|| format!("pid-{pid}"));

        #[cfg(target_os = "linux")]
        let mut node =
            read_proc_node(pid, filename, Some(&fallback_comm), self).unwrap_or_else(|| {
                ProcessNode {
                    pid,
                    ppid: existing.as_ref().map_or(0, |n| n.ppid),
                    uid: existing.as_ref().and_then(|n| n.uid),
                    comm: fallback_comm.clone(),
                    exe: filename.map(ToOwned::to_owned),
                    executable_unlinked: None,
                    cmdline: None,
                    sha256: None,
                    started_at: Timestamp::now(),
                }
            });

        #[cfg(not(target_os = "linux"))]
        let mut node = ProcessNode {
            pid,
            ppid: existing.as_ref().map_or(0, |n| n.ppid),
            uid: existing.as_ref().and_then(|n| n.uid),
            comm: fallback_comm,
            exe: filename.map(ToOwned::to_owned),
            executable_unlinked: None,
            cmdline: None,
            sha256: None,
            started_at: Timestamp::now(),
        };

        if let Some(prev) = existing
            && prev.ppid != 0
            && (node.ppid == 0 || (node.ppid == 1 && prev.ppid != 1))
        {
            node.ppid = prev.ppid;
        }
        if node.exe.is_none()
            && let Some(path) = filename
        {
            node.exe = Some(path.to_owned());
        }
        let fallback_node = node.clone();
        self.upsert(node);
        self.build_context(pid).unwrap_or_else(|| {
            let lineage = format!("{} ({})", fallback_node.comm, fallback_node.pid);
            ProcessContext {
                process: fallback_node,
                ancestors: Vec::new(),
                lineage,
                lineage_complete: None,
            }
        })
    }

    /// Moves an exited process into a bounded `recently_exited` map so short-lived parent lineage
    /// queries still resolve.
    pub fn on_exit(&mut self, pid: u32) {
        if let Some(node) = self.active.remove(&pid) {
            self.active_order.retain(|active_pid| *active_pid != pid);
            if !self.exited.contains_key(&pid) {
                if self.exited_order.len() >= MAX_EXITED_PROCESSES
                    && let Some(evicted) = self.exited_order.pop_front()
                {
                    let _ = self.exited.remove(&evicted);
                    self.invalid_parent_links.remove(&evicted);
                    self.invalidate_children(evicted);
                }
                self.exited_order.push_back(pid);
            }
            self.exited.insert(pid, node);
        }
    }

    /// Builds a correlated [`ProcessContext`] walking `ppid` links up to `MAX_LINEAGE_DEPTH`.
    #[must_use]
    pub fn build_context(&self, pid: u32) -> Option<ProcessContext> {
        let leaf = self.lookup_any(pid)?.clone();
        let mut ancestors_rev = Vec::new();
        let mut visited = HashSet::new();
        visited.insert(leaf.pid);

        let mut cursor = leaf.ppid;
        let mut child_pid = leaf.pid;
        let mut invalid_parent = false;
        for _ in 0..MAX_LINEAGE_DEPTH {
            if self.invalid_parent_links.contains(&child_pid) {
                invalid_parent = true;
                break;
            }
            if cursor == 0 || !visited.insert(cursor) {
                break;
            }
            let Some(parent) = self.lookup_any(cursor) else {
                break;
            };
            ancestors_rev.push(parent.clone());
            child_pid = parent.pid;
            cursor = parent.ppid;
        }

        ancestors_rev.reverse();
        let mut parts: Vec<String> = ancestors_rev
            .iter()
            .map(|n| format!("{} ({})", n.comm, n.pid))
            .collect();
        parts.push(format!("{} ({})", leaf.comm, leaf.pid));
        let lineage = parts.join(" -> ");

        Some(ProcessContext {
            process: leaf,
            ancestors: ancestors_rev,
            lineage,
            lineage_complete: invalid_parent.then_some(false),
        })
    }

    /// Returns up to `limit` most recently recorded active processes.
    #[must_use]
    pub fn snapshot(&self, limit: usize) -> Vec<ProcessNode> {
        let cap = limit.clamp(1, 500);
        self.active_order
            .iter()
            .rev()
            .filter_map(|pid| self.active.get(pid).cloned())
            .take(cap)
            .collect()
    }

    fn lookup_any(&self, pid: u32) -> Option<&ProcessNode> {
        self.active.get(&pid).or_else(|| self.exited.get(&pid))
    }

    fn hash_executable(&mut self, path: &str) -> Option<String> {
        if is_memfd_path(path) {
            return None;
        }
        #[cfg(target_os = "linux")]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NONBLOCK)
                .open(path)
                .ok()?
        };
        #[cfg(not(target_os = "linux"))]
        let mut file = File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > MAX_HASH_FILE_BYTES {
            return None;
        }
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
        #[cfg(unix)]
        let (dev, ino) = (meta.dev(), meta.ino());
        #[cfg(not(unix))]
        let (dev, ino) = (0_u64, 0_u64);
        let key = HashCacheKey {
            path: path.to_owned(),
            dev,
            ino,
            len: meta.len(),
            mtime_secs,
            mtime_nanos,
            #[cfg(unix)]
            ctime_secs: meta.ctime(),
            #[cfg(unix)]
            ctime_nanos: meta.ctime_nsec(),
        };
        if let Some(cached) = self.hash_cache.get(&key) {
            return Some(cached.clone());
        }

        let (digest, bytes_read) = hash_bounded(&mut file, MAX_HASH_FILE_BYTES)?;
        let after = file.metadata().ok()?;
        if bytes_read != meta.len()
            || after.len() != meta.len()
            || after.modified().ok()? != meta.modified().ok()?
        {
            return None;
        }
        #[cfg(unix)]
        if after.ctime() != meta.ctime() || after.ctime_nsec() != meta.ctime_nsec() {
            return None;
        }

        if self.hash_order.len() >= MAX_HASH_CACHE_ENTRIES
            && let Some(evicted) = self.hash_order.pop_front()
        {
            let _ = self.hash_cache.remove(&evicted);
        }
        self.hash_order.push_back(key.clone());
        self.hash_cache.insert(key, digest.clone());
        Some(digest)
    }
}

fn hash_bounded(reader: &mut impl Read, limit: u64) -> Option<(String, u64)> {
    let mut reader = reader.take(limit.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 8192];
    let mut total = 0_u64;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += u64::try_from(n).ok()?;
        if total > limit {
            return None;
        }
        hasher.update(buf.get(..n)?);
    }
    Some((hex_lower(&hasher.finalize()), total))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(target_os = "linux")]
fn read_proc_node(
    pid: u32,
    fallback_exe: Option<&str>,
    fallback_comm: Option<&str>,
    cache: &mut ProcessLineageCache,
) -> Option<ProcessNode> {
    use std::os::unix::fs::MetadataExt as _;

    let proc_dir = format!("/proc/{pid}");
    let status = std::fs::read_to_string(format!("{proc_dir}/status")).ok()?;
    let mut parent_pid = 0_u32;
    let mut uid = None;
    let mut name = None;

    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Name:") {
            name = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            parent_pid = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }

    let comm = name
        .filter(|s| !s.is_empty())
        .or_else(|| fallback_comm.map(ToOwned::to_owned))
        .unwrap_or_else(|| format!("pid-{pid}"));

    let exe = std::fs::read_link(format!("{proc_dir}/exe"))
        .ok()
        .map(|p| {
            let s = p.to_string_lossy().into_owned();
            s.strip_suffix(" (deleted)").unwrap_or(&s).to_owned()
        })
        .or_else(|| fallback_exe.map(ToOwned::to_owned));

    let cmdline = std::fs::read(format!("{proc_dir}/cmdline"))
        .ok()
        .map(|bytes| {
            bytes
                .split(|b| *b == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|s| !s.is_empty());

    let proc_exe_path = format!("{proc_dir}/exe");
    let executable_unlinked = std::fs::metadata(&proc_exe_path)
        .ok()
        .map(|metadata| metadata.nlink() == 0);
    // A pathname may have been replaced after exec. Only hash the executable
    // referenced by the process, and leave the digest unknown if it is gone.
    let sha256 = cache.hash_executable(&proc_exe_path);

    Some(ProcessNode {
        pid,
        ppid: parent_pid,
        uid,
        comm,
        exe,
        executable_unlinked,
        cmdline,
        sha256,
        started_at: Timestamp::now(),
    })
}

/// Parses a single Linux `trace_pipe` line into a [`TraceEvent`].
#[must_use]
pub fn parse_trace_line(line: &str) -> Option<TraceEvent> {
    if let Some((_, body)) = line.split_once("sched_process_exec:") {
        let trimmed = body.trim();
        let before_old = trimmed
            .rsplit_once(" old_pid=")
            .map_or(trimmed, |(left, _)| left);
        let (left, pid_str) = before_old.rsplit_once(" pid=")?;
        let pid = pid_str.split_whitespace().next()?.parse::<u32>().ok()?;
        let filename = left
            .trim_start()
            .strip_prefix("filename=")?
            .trim()
            .to_owned();
        let comm = header_comm(line);
        return Some(TraceEvent::Exec {
            pid,
            filename,
            comm,
        });
    }

    if let Some((_, body)) = line.split_once("sched_process_fork:") {
        let parent_pid = extract_field(body, "pid=")?.parse::<u32>().ok()?;
        let child_pid = extract_field(body, "child_pid=")?.parse::<u32>().ok()?;
        let child_comm = extract_field(body, "child_comm=").unwrap_or("").to_owned();
        return Some(TraceEvent::Fork {
            parent_pid,
            child_pid,
            child_comm,
        });
    }

    if let Some((_, body)) = line.split_once("sched_process_exit:") {
        let pid = extract_field(body, "pid=")?.parse::<u32>().ok()?;
        let comm = extract_field(body, "comm=").unwrap_or("").to_owned();
        return Some(TraceEvent::Exit { pid, comm });
    }

    if let Some((_, body)) = line.split_once("sys_enter_memfd_create:") {
        let pid = header_pid(line)?;
        let flags = extract_syscall_arg(body, "flags:")
            .and_then(parse_u64_radix)
            .unwrap_or(0);
        return Some(TraceEvent::MemfdCreate {
            pid,
            comm: header_comm(line),
            flags,
        });
    }

    if let Some((_, body)) = line.split_once("sys_enter_execveat:") {
        let pid = header_pid(line)?;
        let fd = extract_syscall_arg(body, "fd:").and_then(parse_i64_radix)?;
        let flags = extract_syscall_arg(body, "flags:")
            .and_then(parse_u64_radix)
            .unwrap_or(0);
        return Some(TraceEvent::Execveat {
            pid,
            comm: header_comm(line),
            fd,
            flags,
        });
    }

    if let Some((_, body)) = line.split_once("sys_enter_ptrace:") {
        let pid = header_pid(line)?;
        let request = extract_syscall_arg(body, "request:").and_then(parse_i64_radix)?;
        let target_pid = extract_syscall_arg(body, "pid:")
            .and_then(parse_u64_radix)
            .and_then(|v| u32::try_from(v).ok())?;
        return Some(TraceEvent::Ptrace {
            pid,
            comm: header_comm(line),
            request,
            target_pid,
        });
    }

    if let Some((_, body)) = line.split_once("sys_enter_process_vm_writev:") {
        let pid = header_pid(line)?;
        let target_pid = extract_syscall_arg(body, "pid:")
            .and_then(parse_u64_radix)
            .and_then(|v| u32::try_from(v).ok())?;
        return Some(TraceEvent::ProcessVmWritev {
            pid,
            comm: header_comm(line),
            target_pid,
        });
    }

    None
}

fn header_pid(line: &str) -> Option<u32> {
    let prefix = line.split('[').next()?.trim();
    let (_, pid_part) = prefix.rsplit_once('-')?;
    pid_part.parse::<u32>().ok()
}

fn extract_syscall_arg<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let idx = body.find(key)?;
    let rest = body.get(idx + key.len()..)?.trim_start();
    let token = rest
        .split(|c: char| c.is_whitespace() || c == ',' || c == ')')
        .next()?;
    (!token.is_empty()).then_some(token)
}

fn parse_u64_radix(raw: &str) -> Option<u64> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u64>().ok()
    }
}

fn parse_i64_radix(raw: &str) -> Option<i64> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .ok()
            .and_then(|v| i64::try_from(v).ok())
    } else {
        raw.parse::<i64>().ok()
    }
}

fn header_comm(line: &str) -> Option<String> {
    let prefix = line.split('[').next()?.trim();
    let (comm_part, pid_part) = prefix.rsplit_once('-')?;
    if !pid_part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let candidate = comm_part.trim();
    if candidate.is_empty() {
        None
    } else {
        Some(candidate.to_owned())
    }
}

fn extract_field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let idx = body.find(key)?;
    let rest = body.get(idx + key.len()..)?;
    if key == "filename=" || key == "comm=" || key == "child_comm=" {
        // Values end before the next `<space><ident>=` token or end of line.
        let end = find_next_kv_boundary(rest).unwrap_or(rest.len());
        return rest.get(..end).map(str::trim);
    }
    rest.split_whitespace().next()
}

fn find_next_kv_boundary(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b' ' {
            let after = s.get(i + 1..)?;
            if after.starts_with("pid=")
                || after.starts_with("old_pid=")
                || after.starts_with("child_pid=")
                || after.starts_with("child_comm=")
                || after.starts_with("prio=")
            {
                return Some(i);
            }
        }
    }
    None
}

fn normalized_name(node: &ProcessNode) -> String {
    let base = node
        .exe
        .as_deref()
        .and_then(|p| Path::new(p).file_name().and_then(|n| n.to_str()))
        .unwrap_or(&node.comm);
    base.to_ascii_lowercase()
}

fn is_memfd_path(path: &str) -> bool {
    path.starts_with("memfd:") || path.starts_with("/memfd:")
}

fn is_shell_or_net_tool(node: &ProcessNode) -> bool {
    let name = normalized_name(node);
    let comm_lower = node.comm.to_ascii_lowercase();
    SHELL_OR_NET_NAMES
        .iter()
        .any(|target| name == *target || comm_lower == *target)
}

fn matches_any(node: &ProcessNode, candidates: &[&str]) -> bool {
    let name = normalized_name(node);
    let comm_lower = node.comm.to_ascii_lowercase();
    candidates
        .iter()
        .any(|target| name == *target || comm_lower == *target)
}

/// Evaluates a correlated [`ProcessContext`] against behavioral process-chain rules,
/// respecting an optional [`InjectionAllowlist`].
#[must_use]
pub fn detect_suspicious_chain_with_allowlist(
    ctx: &ProcessContext,
    allowlist: &InjectionAllowlist,
) -> Option<(&'static str, AlertSeverity, String)> {
    let (rule, severity, summary) = detect_suspicious_chain(ctx)?;
    if matches!(rule, "memfd_execution" | "unlinked_executable")
        && allowlist.is_fileless_allowed(&ctx.process)
    {
        return None;
    }
    Some((rule, severity, summary))
}

/// Evaluates a correlated [`ProcessContext`] against behavioral process-chain rules.
///
/// Returns `(rule_name, severity, summary)` when a suspicious execution chain is detected.
#[must_use]
pub fn detect_suspicious_chain(
    ctx: &ProcessContext,
) -> Option<(&'static str, AlertSeverity, String)> {
    let child = &ctx.process;
    let exe = child.exe.as_deref().unwrap_or("");

    if is_memfd_path(exe) && child.executable_unlinked != Some(false) {
        return Some((
            "memfd_execution",
            AlertSeverity::Critical,
            format!("Fileless memfd execution detected: {}", ctx.lineage),
        ));
    }

    if child.executable_unlinked == Some(true) {
        return Some((
            "unlinked_executable",
            AlertSeverity::High,
            format!(
                "Executable had no filesystem links when observed: {}",
                ctx.lineage
            ),
        ));
    }

    if exe.starts_with("/dev/shm/") {
        return Some((
            "dev_shm_execution",
            AlertSeverity::High,
            format!("Executable launched from /dev/shm: {}", ctx.lineage),
        ));
    }

    if is_shell_or_net_tool(child) {
        if ctx
            .ancestors
            .iter()
            .any(|anc| matches_any(anc, BROWSER_NAMES))
        {
            return Some((
                "browser_spawns_shell",
                AlertSeverity::Critical,
                format!("Browser spawned shell/network tool: {}", ctx.lineage),
            ));
        }
        if ctx
            .ancestors
            .iter()
            .any(|anc| matches_any(anc, OFFICE_NAMES))
        {
            return Some((
                "office_spawns_shell",
                AlertSeverity::Critical,
                format!("Office/document reader spawned shell/tool: {}", ctx.lineage),
            ));
        }
    }

    if matches_any(child, &["sh", "bash", "dash", "zsh"])
        && let Some(cmdline) = child.cmdline.as_deref()
    {
        let lower = cmdline.to_ascii_lowercase();
        let has_dev_tcp = lower.contains("/dev/tcp/");
        let has_b64_pipe =
            lower.contains("base64") && (lower.contains("| sh") || lower.contains("| bash"));
        if has_dev_tcp || has_b64_pipe {
            return Some((
                "encoded_shell_command",
                AlertSeverity::High,
                format!("Suspicious encoded/socket shell command: {}", ctx.lineage),
            ));
        }
    }

    None
}

/// Handle controlling the background kernel tracepoint monitor.
pub struct ProcessMonitorHandle {
    stop: Arc<AtomicBool>,
    active: Arc<AtomicBool>,
    #[cfg(target_os = "linux")]
    instance_dir: std::path::PathBuf,
    #[cfg(target_os = "linux")]
    thread: std::thread::JoinHandle<()>,
}

impl ProcessMonitorHandle {
    /// Signals the background process monitor to stop and disables its `tracefs` instance.
    pub fn shutdown(&self) {
        if !self.stop.swap(true, Ordering::AcqRel) {
            self.active.store(false, Ordering::Relaxed);
            #[cfg(target_os = "linux")]
            disable_trace_instance(&self.instance_dir);
        }
    }

    pub(crate) async fn shutdown_and_wait(self) {
        self.shutdown();
        #[cfg(target_os = "linux")]
        {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            while !self.thread.is_finished() {
                if tokio::time::Instant::now() >= deadline {
                    warn!("process monitor did not stop within two seconds");
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            if self.thread.join().is_err() {
                warn!("process monitor reader thread panicked");
            }
        }
    }
}

#[cfg(target_os = "linux")]
const SYSCALL_TRACEPOINTS: &[&str] = &[
    "events/syscalls/sys_enter_memfd_create/enable",
    "events/syscalls/sys_enter_execveat/enable",
    "events/syscalls/sys_enter_ptrace/enable",
    "events/syscalls/sys_enter_process_vm_writev/enable",
];

#[cfg(target_os = "linux")]
fn disable_trace_instance(instance_dir: &Path) {
    let _ = std::fs::write(instance_dir.join("tracing_on"), "0");
    for tp in [
        "events/sched/sched_process_exec/enable",
        "events/sched/sched_process_fork/enable",
        "events/sched/sched_process_exit/enable",
    ]
    .into_iter()
    .chain(SYSCALL_TRACEPOINTS.iter().copied())
    {
        let _ = std::fs::write(instance_dir.join(tp), "0");
    }
}

#[cfg(target_os = "linux")]
fn initialize_trace_instance(instance_dir: &Path) -> Result<File, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut setup = TraceSetup(Some(instance_dir));
    for tp in [
        "events/sched/sched_process_exec/enable",
        "events/sched/sched_process_fork/enable",
        "events/sched/sched_process_exit/enable",
    ] {
        std::fs::write(instance_dir.join(tp), "1")
            .map_err(|error| format!("failed to enable tracepoint {tp}: {error}"))?;
    }
    for tp in SYSCALL_TRACEPOINTS {
        if let Err(error) = std::fs::write(instance_dir.join(tp), "1") {
            warn!(
                tracepoint = tp,
                %error,
                "syscall tracepoint unavailable; fileless/injection coverage degraded"
            );
        }
    }
    std::fs::write(instance_dir.join("tracing_on"), "1")
        .map_err(|error| format!("failed to enable tracing_on: {error}"))?;
    let pipe = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(instance_dir.join("trace_pipe"))
        .map_err(|error| format!("failed to open trace_pipe: {error}"))?;
    setup.0 = None;
    Ok(pipe)
}

#[cfg(target_os = "linux")]
struct TraceSetup<'a>(Option<&'a Path>);

#[cfg(target_os = "linux")]
impl Drop for TraceSetup<'_> {
    fn drop(&mut self) {
        if let Some(instance_dir) = self.0 {
            disable_trace_instance(instance_dir);
        }
    }
}

/// Starts the kernel `sched_process_*` tracepoint monitor on Linux.
///
/// # Errors
///
/// Returns an error if `tracefs` cannot be initialized or on non-Linux platforms.
pub async fn spawn_process_monitor(
    store: Store,
    cache: Arc<RwLock<ProcessLineageCache>>,
) -> Result<ProcessMonitorHandle, String> {
    spawn_process_monitor_with_activity(
        store,
        cache,
        Arc::new(AtomicBool::new(false)),
        InjectionAllowlist::default(),
    )
    .await
}

pub(crate) async fn spawn_process_monitor_with_activity(
    store: Store,
    cache: Arc<RwLock<ProcessLineageCache>>,
    active: Arc<AtomicBool>,
    allowlist: InjectionAllowlist,
) -> Result<ProcessMonitorHandle, String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (store, cache, active, allowlist);
        Err("kernel process tracepoints are only supported on Linux".to_owned())
    }

    #[cfg(target_os = "linux")]
    {
        use std::path::PathBuf;

        let trace_root = [
            Path::new("/sys/kernel/tracing"),
            Path::new("/sys/kernel/debug/tracing"),
        ]
        .into_iter()
        .find(|p| p.join("instances").exists() || p.join("trace_pipe").exists())
        .ok_or_else(|| "tracefs not mounted at /sys/kernel/tracing".to_owned())?;

        let instance_dir: PathBuf = trace_root.join("instances").join("eep");
        std::fs::create_dir_all(&instance_dir).map_err(|e| {
            format!(
                "failed to create tracefs instance {}: {e}",
                instance_dir.display()
            )
        })?;

        let pipe_file = initialize_trace_instance(&instance_dir)?;
        let mut setup = TraceSetup(Some(&instance_dir));

        {
            let mut guard = cache.write().await;
            guard.seed_from_proc();
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let rt_handle = tokio::runtime::Handle::current();
        let active_bg = Arc::clone(&active);
        let instance_bg = instance_dir.clone();
        let activity_stop = Arc::clone(&stop);
        active.store(true, Ordering::Relaxed);

        let thread = match std::thread::Builder::new()
            .name("eep-proc-monitor".to_owned())
            .spawn(move || {
                let _activity = MonitorActivity(active_bg, instance_bg, activity_stop);
                run_trace_loop(pipe_file, &store, &cache, &allowlist, &stop_bg, &rt_handle);
            }) {
            Ok(thread) => thread,
            Err(error) => {
                active.store(false, Ordering::Relaxed);
                disable_trace_instance(&instance_dir);
                return Err(format!("failed to spawn process monitor thread: {error}"));
            }
        };
        setup.0 = None;
        drop(setup);

        info!(instance = %instance_dir.display(), "process execution & lineage monitor active");
        Ok(ProcessMonitorHandle {
            stop,
            active,
            instance_dir,
            thread,
        })
    }
}

#[cfg(target_os = "linux")]
struct MonitorActivity(Arc<AtomicBool>, std::path::PathBuf, Arc<AtomicBool>);

#[cfg(target_os = "linux")]
impl Drop for MonitorActivity {
    fn drop(&mut self) {
        if !self.2.swap(true, Ordering::AcqRel) {
            self.0.store(false, Ordering::Relaxed);
            disable_trace_instance(&self.1);
        }
    }
}

#[cfg(target_os = "linux")]
fn process_trace_event(
    ev: TraceEvent,
    guard: &mut ProcessLineageCache,
    correlation: &mut SyscallCorrelationState,
    allowlist: &InjectionAllowlist,
) -> Option<(ProcessContext, &'static str, AlertSeverity, String)> {
    let now_unix = Timestamp::now().as_second();
    match ev {
        TraceEvent::Fork {
            parent_pid,
            child_pid,
            child_comm,
        } => {
            guard.on_fork(parent_pid, child_pid, child_comm);
            None
        }
        TraceEvent::Exec {
            pid,
            filename,
            comm,
        } => {
            let ctx = guard.on_exec(pid, Some(&filename), comm.as_deref());
            detect_suspicious_chain_with_allowlist(&ctx, allowlist)
                .map(|(rule, sev, summary)| (ctx, rule, sev, summary))
        }
        TraceEvent::Exit { pid, .. } => {
            guard.on_exit(pid);
            correlation.on_exit(pid);
            None
        }
        TraceEvent::MemfdCreate { pid, .. } => {
            correlation.record_memfd_create(pid, now_unix);
            None
        }
        TraceEvent::Execveat {
            pid,
            comm,
            fd,
            flags,
        } => {
            let ctx = guard
                .build_context(pid)
                .unwrap_or_else(|| guard.on_exec(pid, None, comm.as_deref()));
            correlation
                .evaluate_execveat(fd, flags, &ctx, allowlist, now_unix)
                .map(|(rule, sev, summary)| (ctx, rule, sev, summary))
        }
        TraceEvent::Ptrace {
            pid,
            comm,
            request,
            target_pid,
        } => {
            let ctx = guard
                .build_context(pid)
                .unwrap_or_else(|| guard.on_exec(pid, None, comm.as_deref()));
            SyscallCorrelationState::evaluate_ptrace(request, target_pid, &ctx, allowlist)
                .map(|(rule, sev, summary)| (ctx, rule, sev, summary))
        }
        TraceEvent::ProcessVmWritev {
            pid,
            comm,
            target_pid,
        } => {
            let ctx = guard
                .build_context(pid)
                .unwrap_or_else(|| guard.on_exec(pid, None, comm.as_deref()));
            SyscallCorrelationState::evaluate_process_vm_writev(target_pid, &ctx, allowlist)
                .map(|(rule, sev, summary)| (ctx, rule, sev, summary))
        }
    }
}

#[cfg(target_os = "linux")]
fn run_trace_loop(
    pipe_file: File,
    store: &Store,
    cache: &Arc<RwLock<ProcessLineageCache>>,
    allowlist: &InjectionAllowlist,
    stop_bg: &AtomicBool,
    rt_handle: &tokio::runtime::Handle,
) {
    use std::io::{BufRead, BufReader};

    let mut reader = BufReader::new(pipe_file);
    let mut raw_line = Vec::new();
    let mut correlation = SyscallCorrelationState::default();
    while !stop_bg.load(Ordering::Relaxed) {
        match reader.read_until(b'\n', &mut raw_line) {
            Ok(0) => break,
            Ok(_) => {
                let complete_line = std::mem::take(&mut raw_line);
                let line = String::from_utf8_lossy(&complete_line);
                let Some(ev) = parse_trace_line(&line) else {
                    continue;
                };
                let alert = rt_handle.block_on(async {
                    let mut guard = cache.write().await;
                    process_trace_event(ev, &mut guard, &mut correlation, allowlist)
                });

                if let Some((ctx, rule, severity, summary)) = alert {
                    let target = ctx
                        .process
                        .exe
                        .clone()
                        .unwrap_or_else(|| ctx.process.comm.clone());
                    let event = SecurityEvent {
                        network_src_ip: None,
                        file_sha256: None,
                        execution_outcome: None,
                        id: Uuid::new_v4(),
                        kind: EventKind::SuspiciousProcessChain,
                        mitre_techniques: zorva_core::protection::event_techniques(
                            EventKind::SuspiciousProcessChain,
                        ),
                        severity,
                        summary,
                        target,
                        rule_name: Some(rule.to_owned()),
                        occurred_at: Timestamp::now(),
                        process: Some(ctx),
                    };
                    if let Err(err) = store.insert_event(&event) {
                        warn!(error = %err, "failed to record suspicious process event");
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if raw_line.len() > 1024 * 1024 {
                    warn!("discarding oversized process trace record");
                    raw_line.clear();
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(err) => {
                if !stop_bg.load(Ordering::Relaxed) {
                    warn!(error = %err, "trace_pipe read error; stopping process monitor");
                }
                break;
            }
        }
    }
}

/// Parses JSON emitted by `Get-CimInstance Win32_Process` into [`ProcessNode`] entries.
#[must_use]
pub fn parse_windows_processes_json(raw: &str, now: Timestamp) -> Vec<ProcessNode> {
    #[derive(serde::Deserialize)]
    struct RawWinProc {
        pid: u32,
        ppid: u32,
        name: String,
        #[serde(default)]
        exe: Option<String>,
        #[serde(default)]
        cmdline: Option<String>,
    }
    let Ok(items) = serde_json::from_str::<Vec<RawWinProc>>(raw.trim()) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter(|item| !item.name.trim().is_empty())
        .map(|item| ProcessNode {
            pid: item.pid,
            ppid: item.ppid,
            uid: None,
            comm: item.name.trim().to_owned(),
            exe: item
                .exe
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            executable_unlinked: None,
            cmdline: item
                .cmdline
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            sha256: None,
            started_at: now,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_hash_read_is_bounded_and_rejects_oversized_input() {
        let mut exact = std::io::Cursor::new(b"abcd".to_vec());
        let (digest, count) = hash_bounded(&mut exact, 4).unwrap();
        assert_eq!(count, 4);
        assert_eq!(digest, hex_lower(&Sha256::digest(b"abcd")));

        let mut growing = std::io::Cursor::new(b"abcdefghi".to_vec());
        assert!(hash_bounded(&mut growing, 4).is_none());
        assert_eq!(growing.position(), 5);
    }

    #[test]
    fn executable_hash_cache_tracks_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture");
        std::fs::write(&path, b"first").unwrap();
        let mut cache = ProcessLineageCache::new();
        let path = path.to_str().unwrap();
        assert_eq!(
            cache.hash_executable(path),
            Some(hex_lower(&Sha256::digest(b"first")))
        );
        std::fs::write(path, b"second").unwrap();
        assert_eq!(
            cache.hash_executable(path),
            Some(hex_lower(&Sha256::digest(b"second")))
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn trace_reader_exit_clears_active_status() {
        let file = tempfile::tempfile().unwrap();
        let instance = tempfile::tempdir().unwrap();
        let instance_path = instance.path().to_owned();
        let store = Store::open_in_memory().unwrap();
        let cache = Arc::new(RwLock::new(ProcessLineageCache::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicBool::new(true));
        let active_bg = Arc::clone(&active);
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let _activity = MonitorActivity(active_bg, instance_path, Arc::clone(&stop));
            run_trace_loop(
                file,
                &store,
                &cache,
                &InjectionAllowlist::default(),
                &stop,
                &runtime,
            );
        })
        .await
        .unwrap();
        assert!(!active.load(Ordering::Relaxed));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn nonblocking_trace_reader_handles_partial_records_and_idle_shutdown() {
        use std::io::Write as _;
        let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let file = File::from(std::os::fd::OwnedFd::from(reader));
        let store = Store::open_in_memory().unwrap();
        let cache = Arc::new(RwLock::new(ProcessLineageCache::new()));
        let cache_bg = Arc::clone(&cache);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let runtime = tokio::runtime::Handle::current();
        let reader_task = tokio::task::spawn_blocking(move || {
            run_trace_loop(
                file,
                &store,
                &cache_bg,
                &InjectionAllowlist::default(),
                &stop_bg,
                &runtime,
            );
        });

        writer.write_all(b"parent-1 [000] d..1. 1.0: sched_process_fork: comm=parent pid=1 child_comm=child ").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert_eq!(cache.read().await.snapshot(10), []);
        writer.write_all(b"child_pid=12345\n").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while cache.read().await.snapshot(10).is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(cache.read().await.snapshot(10)[0].pid, 12345);

        stop.store(true, Ordering::Relaxed);
        tokio::time::timeout(std::time::Duration::from_secs(2), reader_task)
            .await
            .expect("idle trace reader did not stop")
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn monitor_shutdown_waits_for_reader_cleanup() {
        let instance = tempfile::tempdir().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let finished = Arc::new(AtomicBool::new(false));
        let finished_bg = Arc::clone(&finished);
        let thread = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            finished_bg.store(true, Ordering::Relaxed);
        });
        let handle = ProcessMonitorHandle {
            stop,
            active: Arc::new(AtomicBool::new(true)),
            instance_dir: instance.path().to_owned(),
            thread,
        };
        handle.shutdown_and_wait().await;
        assert!(finished.load(Ordering::Relaxed));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stopped_reader_does_not_clean_up_a_restarted_monitor() {
        let instance = tempfile::tempdir().unwrap();
        let tracing = instance.path().join("tracing_on");
        std::fs::write(&tracing, "1").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicBool::new(true));
        let activity = MonitorActivity(
            Arc::clone(&active),
            instance.path().to_owned(),
            Arc::clone(&stop),
        );
        let handle = ProcessMonitorHandle {
            stop,
            active: Arc::clone(&active),
            instance_dir: instance.path().to_owned(),
            thread: std::thread::spawn(|| {}),
        };
        handle.shutdown();
        std::fs::write(&tracing, "1").unwrap();
        active.store(true, Ordering::Relaxed);
        drop(activity);
        assert_eq!(std::fs::read_to_string(tracing).unwrap(), "1");
        assert!(active.load(Ordering::Relaxed));
        handle.thread.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn monitor_shutdown_does_not_wait_forever_for_stalled_reader() {
        let instance = tempfile::tempdir().unwrap();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ = wait.recv();
        });
        let handle = ProcessMonitorHandle {
            stop: Arc::new(AtomicBool::new(false)),
            active: Arc::new(AtomicBool::new(true)),
            instance_dir: instance.path().to_owned(),
            thread,
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            handle.shutdown_and_wait(),
        )
        .await
        .expect("monitor shutdown exceeded its deadline");
        release.send(()).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_trace_setup_disables_previously_enabled_events() {
        let instance = tempfile::tempdir().unwrap();
        for name in ["sched_process_exec", "sched_process_fork"] {
            let directory = instance.path().join("events/sched").join(name);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("enable"), "0").unwrap();
        }
        std::fs::write(instance.path().join("tracing_on"), "0").unwrap();
        assert!(initialize_trace_instance(instance.path()).is_err());
        for name in ["sched_process_exec", "sched_process_fork"] {
            assert_eq!(
                std::fs::read_to_string(
                    instance
                        .path()
                        .join("events/sched")
                        .join(name)
                        .join("enable")
                )
                .unwrap(),
                "0"
            );
        }
        assert_eq!(
            std::fs::read_to_string(instance.path().join("tracing_on")).unwrap(),
            "0"
        );
    }

    fn node(
        pid: u32,
        parent_pid: u32,
        comm: &str,
        exe: Option<&str>,
        cmdline: Option<&str>,
    ) -> ProcessNode {
        ProcessNode {
            pid,
            ppid: parent_pid,
            uid: Some(1000),
            comm: comm.to_owned(),
            exe: exe.map(ToOwned::to_owned),
            executable_unlinked: None,
            cmdline: cmdline.map(ToOwned::to_owned),
            sha256: None,
            started_at: Timestamp::now(),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn observes_unlinked_executable_without_changing_its_path() {
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("sleep");
        std::fs::copy("/usr/bin/sleep", &binary).unwrap();
        let mut child = std::process::Command::new(&binary)
            .arg("30")
            .spawn()
            .unwrap();
        let mut cache = ProcessLineageCache::new();
        let before = read_proc_node(child.id(), None, None, &mut cache).unwrap();
        std::fs::remove_file(&binary).unwrap();
        let after = read_proc_node(child.id(), None, None, &mut cache).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();

        assert_eq!(before.executable_unlinked, Some(false));
        assert_eq!(after.executable_unlinked, Some(true));
        assert_eq!(after.exe.as_deref(), binary.to_str());
        let ctx = ProcessContext {
            process: after,
            ancestors: Vec::new(),
            lineage: "sleep".to_owned(),
            lineage_complete: None,
        };
        assert_eq!(
            detect_suspicious_chain(&ctx).map(|rule| rule.0),
            Some("unlinked_executable")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exited_process_does_not_borrow_a_digest_from_its_former_path() {
        let mut cache = ProcessLineageCache::new();
        let context = cache.on_exec(u32::MAX, Some("/usr/bin/true"), Some("true"));
        assert_eq!(context.process.exe.as_deref(), Some("/usr/bin/true"));
        assert_eq!(context.process.sha256, None);
    }

    #[test]
    fn parses_sched_tracepoint_lines() {
        let exec_line = "           bash-2145    [002] d..1. 1234.567890: sched_process_exec: filename=/usr/bin/curl pid=2145 old_pid=2145";
        assert_eq!(
            parse_trace_line(exec_line),
            Some(TraceEvent::Exec {
                pid: 2145,
                filename: "/usr/bin/curl".to_owned(),
                comm: Some("bash".to_owned()),
            })
        );

        let fork_line = "        firefox-1050    [000] d..1. 1234.560000: sched_process_fork: comm=firefox pid=1050 child_comm=bash child_pid=2145";
        assert_eq!(
            parse_trace_line(fork_line),
            Some(TraceEvent::Fork {
                parent_pid: 1050,
                child_pid: 2145,
                child_comm: "bash".to_owned(),
            })
        );

        let exit_line = "           curl-2145    [001] d..1. 1234.570000: sched_process_exit: comm=curl pid=2145 prio=120";
        assert_eq!(
            parse_trace_line(exit_line),
            Some(TraceEvent::Exit {
                pid: 2145,
                comm: "curl".to_owned(),
            })
        );

        let spoofed_exec = "   sshd-session-941     [000] d..1. 1234.580000: sched_process_exec: filename=/tmp/evil pid=999 pid=2145 old_pid=2145";
        assert_eq!(
            parse_trace_line(spoofed_exec),
            Some(TraceEvent::Exec {
                pid: 2145,
                filename: "/tmp/evil pid=999".to_owned(),
                comm: Some("sshd-session".to_owned()),
            })
        );
    }

    #[test]
    fn builds_multi_hop_lineage_and_handles_exited_parents() {
        let mut cache = ProcessLineageCache::new();
        cache.upsert(node(
            1,
            0,
            "systemd",
            Some("/usr/lib/systemd/systemd"),
            None,
        ));
        cache.upsert(node(
            1000,
            1,
            "firefox",
            Some("/usr/lib64/firefox/firefox"),
            None,
        ));
        // A PID outside the Linux range exercises the cache fallback without consulting a host process.
        let child_pid = u32::MAX;
        cache.on_fork(1000, child_pid, "sh".to_owned());
        cache.on_exit(1000);
        let ctx = cache.on_exec(child_pid, Some("/usr/bin/bash"), Some("bash"));

        assert_eq!(ctx.ancestors.len(), 2);
        assert_eq!(ctx.ancestors[0].comm, "systemd");
        assert_eq!(ctx.ancestors[1].comm, "firefox");
        assert_eq!(
            ctx.lineage,
            format!("systemd (1) -> firefox (1000) -> bash ({child_pid})")
        );
    }

    #[test]
    fn reused_pid_does_not_leave_stale_cache_entries() {
        let mut cache = ProcessLineageCache::new();
        cache.upsert(node(123, 1, "old", None, None));
        cache.on_exit(123);
        cache.on_fork(1, 123, "new".to_owned());

        assert_eq!(cache.snapshot(10).len(), 1);
        assert_eq!(cache.snapshot(10)[0].comm, "new");
        assert!(!cache.exited.contains_key(&123));
        assert!(!cache.exited_order.contains(&123));

        cache.on_exit(123);
        assert_eq!(cache.snapshot(10), []);
        assert_eq!(cache.lookup_any(123).unwrap().comm, "new");
        assert_eq!(
            cache.exited_order.iter().filter(|pid| **pid == 123).count(),
            1
        );
    }

    #[test]
    fn reused_parent_pid_does_not_attribute_existing_child_to_new_process() {
        let mut cache = ProcessLineageCache::new();
        cache.upsert(node(10, 1, "old-parent", None, None));
        cache.upsert(node(20, 10, "child", None, None));
        cache.upsert(node(30, 20, "grandchild", None, None));
        cache.on_exit(10);
        cache.on_fork(1, 10, "unrelated".to_owned());

        let context = cache.build_context(30).unwrap();
        assert_eq!(context.lineage_complete, Some(false));
        assert_eq!(context.ancestors.len(), 1);
        assert_eq!(context.ancestors[0].comm, "child");

        cache.on_fork(10, 40, "new-child".to_owned());
        let new_context = cache.build_context(40).unwrap();
        assert_eq!(new_context.ancestors[0].comm, "unrelated");
        assert_eq!(new_context.lineage_complete, None);
    }

    #[test]
    fn evicting_a_parent_marks_its_child_lineage_incomplete() {
        let mut cache = ProcessLineageCache::new();
        cache.upsert(node(10, 1, "parent", None, None));
        cache.upsert(node(20, 10, "child", None, None));
        cache.on_exit(10);
        for pid in 1000..1000 + u32::try_from(MAX_EXITED_PROCESSES).unwrap() {
            cache.upsert(node(pid, 0, "other", None, None));
            cache.on_exit(pid);
        }
        cache.upsert(node(10, 1, "replacement", None, None));
        let context = cache.build_context(20).unwrap();
        assert_eq!(context.ancestors, []);
        assert_eq!(context.lineage_complete, Some(false));
    }

    #[test]
    fn detects_suspicious_process_chains_and_ignores_benign() {
        let browser_parent = node(1000, 1, "firefox", Some("/usr/lib64/firefox/firefox"), None);
        let shell_child = node(2000, 1000, "bash", Some("/usr/bin/bash"), Some("bash -i"));
        let ctx_browser = ProcessContext {
            process: shell_child,
            ancestors: vec![browser_parent],
            lineage: "firefox (1000) -> bash (2000)".to_owned(),
            lineage_complete: None,
        };
        let (rule, sev, _) = detect_suspicious_chain(&ctx_browser).expect("browser rule");
        assert_eq!(rule, "browser_spawns_shell");
        assert_eq!(sev, AlertSeverity::Critical);

        let office_parent = node(
            1100,
            1,
            "soffice.bin",
            Some("/usr/lib64/libreoffice/program/soffice.bin"),
            None,
        );
        let curl_child = node(
            2100,
            1100,
            "curl",
            Some("/usr/bin/curl"),
            Some("curl http://x"),
        );
        let ctx_office = ProcessContext {
            process: curl_child,
            ancestors: vec![office_parent],
            lineage: "soffice.bin (1100) -> curl (2100)".to_owned(),
            lineage_complete: None,
        };
        assert_eq!(
            detect_suspicious_chain(&ctx_office).map(|r| r.0),
            Some("office_spawns_shell")
        );

        let memfd_ctx = ProcessContext {
            process: node(3000, 1, "payload", Some("memfd:payload"), None),
            ancestors: Vec::new(),
            lineage: "payload (3000)".to_owned(),
            lineage_complete: None,
        };
        assert_eq!(
            detect_suspicious_chain(&memfd_ctx).map(|r| r.0),
            Some("memfd_execution")
        );

        let shm_ctx = ProcessContext {
            process: node(3001, 1, "dropper", Some("/dev/shm/dropper"), None),
            ancestors: Vec::new(),
            lineage: "dropper (3001)".to_owned(),
            lineage_complete: None,
        };
        assert_eq!(
            detect_suspicious_chain(&shm_ctx).map(|r| r.0),
            Some("dev_shm_execution")
        );

        let encoded_ctx = ProcessContext {
            process: node(
                3002,
                1,
                "bash",
                Some("/usr/bin/bash"),
                Some("bash -c 'echo ZWNobyAx | base64 -d | sh'"),
            ),
            ancestors: Vec::new(),
            lineage: "bash (3002)".to_owned(),
            lineage_complete: None,
        };
        assert_eq!(
            detect_suspicious_chain(&encoded_ctx).map(|r| r.0),
            Some("encoded_shell_command")
        );

        let benign_ctx = ProcessContext {
            process: node(
                4000,
                10,
                "cargo",
                Some("/usr/bin/cargo"),
                Some("cargo test"),
            ),
            ancestors: vec![node(10, 1, "bash", Some("/usr/bin/bash"), None)],
            lineage: "bash (10) -> cargo (4000)".to_owned(),
            lineage_complete: None,
        };
        assert!(detect_suspicious_chain(&benign_ctx).is_none());
    }

    #[test]
    fn memfd_detection_does_not_match_regular_paths() {
        let context = |path: &str, unlinked| {
            let mut process = node(123, 1, "test", Some(path), None);
            process.executable_unlinked = unlinked;
            ProcessContext {
                process,
                ancestors: Vec::new(),
                lineage: "test (123)".to_owned(),
                lineage_complete: None,
            }
        };
        assert_eq!(
            detect_suspicious_chain(&context("/memfd:fixture", Some(true))).map(|rule| rule.0),
            Some("memfd_execution")
        );
        assert!(detect_suspicious_chain(&context("/opt/memfd:fixture", Some(false))).is_none());
        assert!(detect_suspicious_chain(&context("/memfd:fixture", Some(false))).is_none());
    }

    #[test]
    fn parses_windows_process_snapshot_json() {
        let raw = r#"[
            {"pid": 4200, "ppid": 1000, "name": "powershell.exe", "exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "cmdline": "powershell.exe -NoProfile"}
        ]"#;
        let nodes = parse_windows_processes_json(raw, Timestamp::now());
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].pid, 4200);
        assert_eq!(nodes[0].ppid, 1000);
        assert_eq!(nodes[0].comm, "powershell.exe");
        assert!(
            nodes[0]
                .exe
                .as_deref()
                .is_some_and(|e| e.ends_with("powershell.exe"))
        );
    }

    #[test]
    fn parses_fileless_and_injection_syscall_trace_lines() {
        let memfd = "          loader-4321  [001] ..... 123.456: sys_enter_memfd_create: uname_ptr: 0x55a1, flags: 0x00000001";
        assert_eq!(
            parse_trace_line(memfd),
            Some(TraceEvent::MemfdCreate {
                pid: 4321,
                comm: Some("loader".to_owned()),
                flags: 1,
            })
        );

        let execveat = "          loader-4321  [001] ..... 123.457: sys_enter_execveat: fd: 3, filename: 0x55a2, argv: 0x7ff0, envp: 0x7ff1, flags: 0x1000";
        assert_eq!(
            parse_trace_line(execveat),
            Some(TraceEvent::Execveat {
                pid: 4321,
                comm: Some("loader".to_owned()),
                fd: 3,
                flags: 0x1000,
            })
        );

        let ptrace = "         injector-5555  [002] ..... 123.458: sys_enter_ptrace: request: 0x00000004, pid: 1234, addr: 0x0, data: 0x0";
        assert_eq!(
            parse_trace_line(ptrace),
            Some(TraceEvent::Ptrace {
                pid: 5555,
                comm: Some("injector".to_owned()),
                request: PTRACE_POKETEXT,
                target_pid: 1234,
            })
        );

        let vm_write = "         injector-5555  [002] ..... 123.459: sys_enter_process_vm_writev: pid: 1234, lvec: 0x1, liovcnt: 1, rvec: 0x2, riovcnt: 1, flags: 0";
        assert_eq!(
            parse_trace_line(vm_write),
            Some(TraceEvent::ProcessVmWritev {
                pid: 5555,
                comm: Some("injector".to_owned()),
                target_pid: 1234,
            })
        );
    }

    #[test]
    fn correlates_memfd_execveat_and_injection_while_respecting_allowlist() {
        let mut correlation = SyscallCorrelationState::default();
        let allowlist = InjectionAllowlist::with_extra(&[
            "java".to_owned(),
            "/opt/custom/jit-runner".to_owned(),
        ]);
        let now = 1_700_000_000_i64;

        let loader_ctx = ProcessContext {
            process: node(4321, 1000, "loader", Some("/tmp/loader"), None),
            ancestors: vec![node(1000, 1, "bash", Some("/usr/bin/bash"), None)],
            lineage: "bash (1000) -> loader (4321)".to_owned(),
            lineage_complete: None,
        };
        correlation.record_memfd_create(4321, now);
        let fileless = correlation
            .evaluate_execveat(3, AT_EMPTY_PATH, &loader_ctx, &allowlist, now + 2)
            .expect("memfd_create + execveat must alert");
        assert_eq!(fileless.0, "fileless_memfd_execveat");
        assert_eq!(fileless.1, AlertSeverity::Critical);
        assert!(fileless.2.contains("bash (1000) -> loader (4321)"));

        // Allowlisted custom JIT runtime does not trigger false-positive fileless alert.
        let jit_ctx = ProcessContext {
            process: node(6000, 1, "jit-runner", Some("/opt/custom/jit-runner"), None),
            ancestors: vec![],
            lineage: "jit-runner (6000)".to_owned(),
            lineage_complete: None,
        };
        correlation.record_memfd_create(6000, now);
        assert!(
            correlation
                .evaluate_execveat(4, AT_EMPTY_PATH, &jit_ctx, &allowlist, now + 1)
                .is_none()
        );

        // Unauthorized ptrace and process_vm_writev alert with High / Critical severity.
        let attach =
            SyscallCorrelationState::evaluate_ptrace(PTRACE_ATTACH, 9001, &loader_ctx, &allowlist)
                .expect("unauthorized ptrace attach alerts");
        assert_eq!(attach.0, "ptrace_process_injection");
        assert_eq!(attach.1, AlertSeverity::High);

        let poke = SyscallCorrelationState::evaluate_ptrace(
            PTRACE_POKETEXT,
            9001,
            &loader_ctx,
            &allowlist,
        )
        .expect("unauthorized ptrace poketext alerts");
        assert_eq!(poke.1, AlertSeverity::Critical);

        let vmw =
            SyscallCorrelationState::evaluate_process_vm_writev(9001, &loader_ctx, &allowlist)
                .expect("unauthorized process_vm_writev alerts");
        assert_eq!(vmw.0, "process_vm_writev_injection");
        assert_eq!(vmw.1, AlertSeverity::Critical);

        // Legitimate debuggers (gdb, strace) and allowlisted JVM do not trigger injection alerts.
        let gdb_ctx = ProcessContext {
            process: node(7000, 1000, "gdb", Some("/usr/bin/gdb"), None),
            ancestors: vec![],
            lineage: "gdb (7000)".to_owned(),
            lineage_complete: None,
        };
        assert!(
            SyscallCorrelationState::evaluate_ptrace(PTRACE_ATTACH, 9001, &gdb_ctx, &allowlist)
                .is_none()
        );
        assert!(
            SyscallCorrelationState::evaluate_process_vm_writev(9001, &gdb_ctx, &allowlist)
                .is_none()
        );

        let jvm_ctx = ProcessContext {
            process: node(7001, 1000, "java", Some("/usr/bin/java"), None),
            ancestors: vec![],
            lineage: "java (7001)".to_owned(),
            lineage_complete: None,
        };
        assert!(
            SyscallCorrelationState::evaluate_process_vm_writev(9001, &jvm_ctx, &allowlist)
                .is_none()
        );
    }
}
