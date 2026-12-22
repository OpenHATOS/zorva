//! Local per-process outbound network attribution and per-binary egress policy helpers (RFC-0009).
//!
//! Proves socket ownership using Linux kernel socket-to-inode tables (`/proc/net/{tcp,tcp6,udp,udp6}`)
//! paired with `/proc/<pid>/fd` inode inspection and `/proc/<pid>/stat` process start times.
//! Never collects packet payloads or message content (RFC-0009-R9), never guesses attribution
//! when evidence is ambiguous or forwarded (RFC-0009-R2), and never reuses stale identities
//! across PID reuse (RFC-0009-R11).

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use jiff::Timestamp;
use zorva_core::protection::{
    EgressRulePreview, ProcessContext, ProcessNode, RuleAction, RuleKind,
};

const MAX_ATTRIBUTED_CACHE: usize = 4_096;
const CACHE_TTL_SECS: i64 = 15;
const MAX_EXECUTABLE_PATH_BYTES: usize = 4_096;

/// Local DNS forwarder daemons whose sockets do not identify the original requesting client.
const DNS_FORWARDER_NAMES: &[&str] = &["systemd-resolved", "dnsmasq", "unbound", "named"];

/// IP transport protocol for flow attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    /// Outbound TCP socket.
    Tcp,
    /// Outbound UDP socket.
    Udp,
}

/// Verified kernel-level process identity (RFC-0009-R3, R11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    /// Process ID (`PID`).
    pub pid: u32,
    /// Kernel task start time in clock ticks (`/proc/<pid>/stat` field 22) guarding against PID reuse.
    pub start_time_ticks: u64,
    /// Effective user ID (`UID`).
    pub uid: u32,
    /// Short task name (`comm`).
    pub comm: String,
    /// Canonical executable path resolved from `/proc/<pid>/exe`.
    pub exe_path: String,
}

impl ProcessIdentity {
    /// Converts a verified [`ProcessIdentity`] into a [`ProcessContext`] for event enrichment.
    #[must_use]
    pub fn to_process_context(&self) -> ProcessContext {
        let lineage = format!("{} ({})", self.comm, self.pid);
        ProcessContext {
            process: ProcessNode {
                pid: self.pid,
                ppid: 0,
                uid: Some(self.uid),
                comm: self.comm.clone(),
                exe: Some(self.exe_path.clone()),
                executable_unlinked: None,
                cmdline: None,
                sha256: None,
                started_at: Timestamp::now(),
            },
            ancestors: Vec::new(),
            lineage,
            lineage_complete: None,
        }
    }
}

/// Explicit reason why process attribution was left unknown (RFC-0009-R2, R12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributionUnknownReason {
    /// No active kernel socket matched the requested flow.
    NotFound,
    /// Multiple live processes shared the same socket inode; ownership is ambiguous.
    AmbiguousSharedSocket,
    /// The local peer is a DNS forwarder (`systemd-resolved`, etc.), not the original requester.
    ForwardedByResolver,
    /// The cached process exited or its PID was reused with a different start time.
    IdentityExpiredOrReused,
    /// Attribution is unsupported on this platform or protocol path.
    UnsupportedPlatformOrPath,
    /// A `/proc` inspection error prevented proof of ownership.
    CollectorError(String),
}

/// Result of attempting to attribute a network socket to a local process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributionResult {
    /// Process identity was unambiguously proven from kernel socket + `/proc` metadata.
    Proven(ProcessIdentity),
    /// Evidence was incomplete, ambiguous, forwarded, or unavailable; identity remains unknown.
    Unknown(AttributionUnknownReason),
}

/// One parsed socket entry from `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcNetSocket {
    /// Local socket endpoint.
    pub local: SocketAddr,
    /// Remote socket endpoint.
    pub remote: SocketAddr,
    /// Kernel socket inode number.
    pub inode: u64,
}

/// Validates and normalizes an absolute executable path for `RuleKind::Executable`.
///
/// # Errors
///
/// Returns an error if the path is relative, empty, overly long, or contains control characters.
pub fn validate_executable_rule_path(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err("executable rule path must not contain control characters".to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("executable rule path must not be empty".to_owned());
    }
    if trimmed.len() > MAX_EXECUTABLE_PATH_BYTES {
        return Err("executable rule path exceeds 4096 bytes".to_owned());
    }
    if !trimmed.starts_with('/') {
        return Err("executable rule path must be an absolute path starting with `/`".to_owned());
    }
    if trimmed.split('/').any(|segment| segment == "..") {
        return Err("executable rule path must not contain `..` segments".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Builds a read-only preview for a proposed egress or indicator rule (RFC-0009-R13).
#[must_use]
pub fn preview_egress_rule(
    kind: RuleKind,
    normalized_value: &str,
    action: RuleAction,
    active_processes: &[ProcessNode],
) -> EgressRulePreview {
    let affected_active_processes = if kind == RuleKind::Executable {
        active_processes
            .iter()
            .filter(|node| node.exe.as_deref() == Some(normalized_value))
            .map(|node| format!("{} (pid {})", node.comm, node.pid))
            .collect()
    } else {
        Vec::new()
    };
    let (enforcement_scope, coverage_note) = match kind {
        RuleKind::Executable => (
            format!(
                "Local per-application {action:?} rule for executable `{normalized_value}` (offline-capable)"
            ),
            "Applies locally to flows whose initiating process is unambiguously proven by the attribution collector; forwarded or unproven flows report unknown attribution and are not misattributed."
                .to_owned(),
        ),
        _ => (
            format!("Local {action:?} rule for {kind:?} `{normalized_value}`"),
            "Enforced locally without requiring a management server.".to_owned(),
        ),
    };
    EgressRulePreview {
        kind,
        value: normalized_value.to_owned(),
        action,
        affected_active_processes,
        enforcement_scope,
        coverage_note,
    }
}

/// Parses Linux `/proc/net/{tcp,tcp6,udp,udp6}` text into [`ProcNetSocket`] entries.
#[must_use]
pub fn parse_proc_net_sockets(content: &str, ipv6: bool) -> Vec<ProcNetSocket> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some(local) = parse_proc_socket_addr(fields[1], ipv6) else {
            continue;
        };
        let Some(remote) = parse_proc_socket_addr(fields[2], ipv6) else {
            continue;
        };
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        out.push(ProcNetSocket {
            local,
            remote,
            inode,
        });
    }
    out
}

fn parse_proc_socket_addr(raw: &str, ipv6: bool) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if ipv6 {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for word_idx in 0..4 {
            let chunk = ip_hex.get(word_idx * 8..(word_idx + 1) * 8)?;
            let word = u32::from_str_radix(chunk, 16).ok()?;
            let word_bytes = word.to_ne_bytes();
            bytes[word_idx * 4..(word_idx + 1) * 4].copy_from_slice(&word_bytes);
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(ip_hex, 16).ok()?;
        let [a, b, c, d] = word.to_ne_bytes();
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    };
    Some(SocketAddr::new(ip, port))
}

/// Parses task start time in clock ticks (field 22) from `/proc/<pid>/stat`.
///
/// Correctly skips the parenthesized `comm` field even when the process name contains spaces
/// or nested parentheses.
#[must_use]
pub fn parse_proc_stat_start_time(stat_content: &str) -> Option<u64> {
    let rparen = stat_content.rfind(')')?;
    let after_comm = stat_content.get(rparen + 1..)?.trim();
    // After `comm`, field 3 (`state`) is index 0, so field 22 (`starttime`) is index 19.
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

#[derive(Debug, Clone)]
struct CachedIdentity {
    identity: ProcessIdentity,
    recorded_at_unix: i64,
}

/// Bounded local process-to-socket attribution collector (RFC-0009).
#[derive(Debug)]
pub struct NetworkAttributionCollector {
    active: AtomicBool,
    degraded: AtomicBool,
    dropped_or_failed: AtomicU64,
    cache: Mutex<(HashMap<u64, CachedIdentity>, VecDeque<u64>)>,
}

impl Default for NetworkAttributionCollector {
    fn default() -> Self {
        Self::new(false)
    }
}

impl NetworkAttributionCollector {
    /// Creates a new attribution collector.
    #[must_use]
    pub fn new(active: bool) -> Self {
        Self {
            active: AtomicBool::new(active),
            degraded: AtomicBool::new(false),
            dropped_or_failed: AtomicU64::new(0),
            cache: Mutex::new((HashMap::new(), VecDeque::new())),
        }
    }

    /// Returns whether process network attribution is enabled (RFC-0009-R1).
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    /// Enables or disables attribution visibly.
    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Relaxed);
    }

    /// Returns `true` when the collector experienced inspection errors or lost attribution coverage
    /// (RFC-0009-R4).
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::Relaxed)
    }

    /// Marks the collector degraded and increments the failure counter.
    pub fn record_degraded(&self) {
        self.degraded.store(true, Ordering::Relaxed);
        self.dropped_or_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Attributes a local UDP peer socket (for example a local DNS query arriving at the filter).
    ///
    /// Returns [`AttributionResult::Unknown`] if attribution is inactive, the peer is a known DNS
    /// forwarder (`systemd-resolved`), the socket is shared across multiple PIDs, or kernel
    /// identity cannot be verified (RFC-0009-R2, R11, R12).
    #[must_use]
    pub fn attribute_udp_peer(&self, peer: SocketAddr) -> AttributionResult {
        if !self.is_active() {
            return AttributionResult::Unknown(AttributionUnknownReason::UnsupportedPlatformOrPath);
        }
        if !peer.ip().is_loopback() {
            return AttributionResult::Unknown(AttributionUnknownReason::UnsupportedPlatformOrPath);
        }
        self.attribute_linux_socket(TransportProtocol::Udp, peer, None)
    }

    /// Attributes an outbound TCP or UDP connection to its initiating local process.
    #[must_use]
    pub fn attribute_outbound_flow(
        &self,
        proto: TransportProtocol,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> AttributionResult {
        if !self.is_active() {
            return AttributionResult::Unknown(AttributionUnknownReason::UnsupportedPlatformOrPath);
        }
        self.attribute_linux_socket(proto, local, Some(remote))
    }

    /// Resolves a socket inode against a set of candidate owners, verifying uniqueness and
    /// excluding local DNS forwarders.
    #[must_use]
    pub fn resolve_owner_candidates(
        &self,
        inode: u64,
        candidates: Vec<ProcessIdentity>,
        exclude_forwarders: bool,
        now_unix: i64,
    ) -> AttributionResult {
        let mut iter = candidates.into_iter();
        match (iter.next(), iter.next()) {
            (None, _) => AttributionResult::Unknown(AttributionUnknownReason::NotFound),
            (Some(owner), None) => {
                let base = Path::new(&owner.exe_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&owner.comm);
                if exclude_forwarders
                    && DNS_FORWARDER_NAMES.iter().any(|fwd| {
                        base.eq_ignore_ascii_case(fwd) || owner.comm.eq_ignore_ascii_case(fwd)
                    })
                {
                    return AttributionResult::Unknown(
                        AttributionUnknownReason::ForwardedByResolver,
                    );
                }
                self.cache_identity(inode, owner.clone(), now_unix);
                AttributionResult::Proven(owner)
            }
            (Some(_), Some(_)) => {
                AttributionResult::Unknown(AttributionUnknownReason::AmbiguousSharedSocket)
            }
        }
    }

    /// Verifies a previously cached identity against a freshly read `(pid, start_time_ticks)`.
    ///
    /// Rejects reused PIDs whose start time changed or entries past the cache TTL (RFC-0009-R11).
    #[must_use]
    pub fn verify_cached_identity(
        &self,
        inode: u64,
        live_start_time_ticks: Option<u64>,
        now_unix: i64,
    ) -> AttributionResult {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(cached) = guard.0.get(&inode).cloned() else {
            return AttributionResult::Unknown(AttributionUnknownReason::NotFound);
        };
        if now_unix.saturating_sub(cached.recorded_at_unix) > CACHE_TTL_SECS
            || live_start_time_ticks != Some(cached.identity.start_time_ticks)
        {
            let _ = guard.0.remove(&inode);
            guard.1.retain(|existing| *existing != inode);
            return AttributionResult::Unknown(AttributionUnknownReason::IdentityExpiredOrReused);
        }
        AttributionResult::Proven(cached.identity)
    }

    fn cache_identity(&self, inode: u64, identity: ProcessIdentity, now_unix: i64) {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.0.contains_key(&inode) {
            if guard.1.len() >= MAX_ATTRIBUTED_CACHE
                && let Some(evicted) = guard.1.pop_front()
            {
                let _ = guard.0.remove(&evicted);
            }
            guard.1.push_back(inode);
        }
        guard.0.insert(
            inode,
            CachedIdentity {
                identity,
                recorded_at_unix: now_unix,
            },
        );
    }

    #[cfg(not(target_os = "linux"))]
    fn attribute_linux_socket(
        &self,
        _proto: TransportProtocol,
        _local: SocketAddr,
        _remote: Option<SocketAddr>,
    ) -> AttributionResult {
        AttributionResult::Unknown(AttributionUnknownReason::UnsupportedPlatformOrPath)
    }

    #[cfg(target_os = "linux")]
    fn attribute_linux_socket(
        &self,
        proto: TransportProtocol,
        local: SocketAddr,
        remote: Option<SocketAddr>,
    ) -> AttributionResult {
        let ipv6 = local.is_ipv6();
        let proc_table = match (proto, ipv6) {
            (TransportProtocol::Tcp, false) => "/proc/net/tcp",
            (TransportProtocol::Tcp, true) => "/proc/net/tcp6",
            (TransportProtocol::Udp, false) => "/proc/net/udp",
            (TransportProtocol::Udp, true) => "/proc/net/udp6",
        };
        let table_raw = match fs::read_to_string(proc_table) {
            Ok(raw) => raw,
            Err(error) => {
                self.record_degraded();
                return AttributionResult::Unknown(AttributionUnknownReason::CollectorError(
                    format!("could not read {proc_table}: {error}"),
                ));
            }
        };
        let sockets = parse_proc_net_sockets(&table_raw, ipv6);
        let matching_inodes: Vec<u64> = sockets
            .into_iter()
            .filter(|sock| {
                sock.local.port() == local.port()
                    && (sock.local.ip() == local.ip() || sock.local.ip().is_unspecified())
                    && remote.is_none_or(|r| sock.remote == r)
            })
            .map(|sock| sock.inode)
            .collect();
        if matching_inodes.len() != 1 {
            return AttributionResult::Unknown(if matching_inodes.is_empty() {
                AttributionUnknownReason::NotFound
            } else {
                AttributionUnknownReason::AmbiguousSharedSocket
            });
        }
        let inode = matching_inodes[0];
        let now_unix = Timestamp::now().as_second();
        let target_link = format!("socket:[{inode}]");
        let Ok(proc_entries) = fs::read_dir("/proc") else {
            self.record_degraded();
            return AttributionResult::Unknown(AttributionUnknownReason::CollectorError(
                "could not scan /proc".to_owned(),
            ));
        };

        let mut owners = Vec::new();
        for entry in proc_entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let fd_dir = entry.path().join("fd");
            let Ok(fds) = fs::read_dir(&fd_dir) else {
                continue;
            };
            let owns_socket = fds.flatten().any(|fd| {
                fs::read_link(fd.path())
                    .ok()
                    .and_then(|link| link.into_os_string().into_string().ok())
                    .is_some_and(|text| text == target_link)
            });
            if owns_socket && let Some(identity) = read_linux_process_identity(pid) {
                owners.push(identity);
                if owners.len() > 1 {
                    break;
                }
            }
        }

        let exclude_forwarders = proto == TransportProtocol::Udp && remote.is_none();
        self.resolve_owner_candidates(inode, owners, exclude_forwarders, now_unix)
    }
}

#[cfg(target_os = "linux")]
fn read_linux_process_identity(pid: u32) -> Option<ProcessIdentity> {
    let proc_dir = format!("/proc/{pid}");
    let stat = fs::read_to_string(format!("{proc_dir}/stat")).ok()?;
    let start_time_ticks = parse_proc_stat_start_time(&stat)?;
    let status = fs::read_to_string(format!("{proc_dir}/status")).ok()?;
    let mut comm = None;
    let mut uid = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Name:") {
            comm = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().nth(1).and_then(|v| v.parse().ok());
        }
    }
    let exe_path = fs::read_link(format!("{proc_dir}/exe")).ok().map(|p| {
        let s = p.to_string_lossy().into_owned();
        s.strip_suffix(" (deleted)").unwrap_or(&s).to_owned()
    })?;
    Some(ProcessIdentity {
        pid,
        start_time_ticks,
        uid: uid?,
        comm: comm.filter(|s| !s.is_empty())?,
        exe_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_ipv4_and_ipv6_sockets() {
        let v4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:D431 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 987654 2 0000 0\n";
        let parsed = parse_proc_net_sockets(v4, false);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].local.port(), 0xD431);
        assert_eq!(parsed[0].inode, 987_654);

        let v6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 123456 2 0000 0\n";
        let parsed_v6 = parse_proc_net_sockets(v6, true);
        assert_eq!(parsed_v6.len(), 1);
        assert_eq!(parsed_v6[0].local.port(), 53);
        assert_eq!(parsed_v6[0].inode, 123_456);
    }

    #[test]
    fn parses_proc_stat_start_time_with_parentheses_in_comm() {
        let stat = "4242 (weird (app) name) S 1 4242 4242 0 -1 4194304 10 0 0 0 1 0 0 0 20 0 1 0 99887766 1234 56";
        assert_eq!(parse_proc_stat_start_time(stat), Some(99_887_766));
    }

    #[test]
    fn unknown_on_shared_socket_forwarder_and_pid_reuse_and_tracks_degraded() {
        let collector = NetworkAttributionCollector::new(true);
        let now = 1_700_000_000_i64;
        let p1 = ProcessIdentity {
            pid: 100,
            start_time_ticks: 500,
            uid: 1000,
            comm: "curl".to_owned(),
            exe_path: "/usr/bin/curl".to_owned(),
        };
        let p2 = ProcessIdentity {
            pid: 101,
            start_time_ticks: 501,
            uid: 1000,
            comm: "child".to_owned(),
            exe_path: "/usr/bin/curl".to_owned(),
        };
        // Ambiguous shared socket must return Unknown (RFC-0009-R2).
        assert_eq!(
            collector.resolve_owner_candidates(42, vec![p1.clone(), p2], true, now),
            AttributionResult::Unknown(AttributionUnknownReason::AmbiguousSharedSocket)
        );

        // Local DNS forwarder (`systemd-resolved`) must return Unknown (RFC-0009-R2).
        let resolved = ProcessIdentity {
            pid: 55,
            start_time_ticks: 10,
            uid: 999,
            comm: "systemd-resolved".to_owned(),
            exe_path: "/usr/lib/systemd/systemd-resolved".to_owned(),
        };
        assert_eq!(
            collector.resolve_owner_candidates(43, vec![resolved], true, now),
            AttributionResult::Unknown(AttributionUnknownReason::ForwardedByResolver)
        );

        // Single unambiguous owner succeeds, then PID reuse (different start_time_ticks) invalidates it (RFC-0009-R11).
        assert_eq!(
            collector.resolve_owner_candidates(44, vec![p1.clone()], true, now),
            AttributionResult::Proven(p1.clone())
        );
        assert_eq!(
            collector.verify_cached_identity(44, Some(500), now + 2),
            AttributionResult::Proven(p1)
        );
        assert_eq!(
            collector.verify_cached_identity(44, Some(999), now + 3),
            AttributionResult::Unknown(AttributionUnknownReason::IdentityExpiredOrReused)
        );

        assert!(!collector.is_degraded());
        collector.record_degraded();
        assert!(collector.is_degraded());
    }

    #[test]
    fn validates_executable_rule_paths_and_previews_affected_processes() {
        assert_eq!(
            validate_executable_rule_path("/usr/bin/curl").unwrap(),
            "/usr/bin/curl"
        );
        assert!(validate_executable_rule_path("relative/curl").is_err());
        assert!(validate_executable_rule_path("/usr/bin/../bin/curl").is_err());
        assert!(validate_executable_rule_path("/usr/bin/curl\n").is_err());

        let active = vec![ProcessNode {
            pid: 777,
            ppid: 1,
            uid: Some(1000),
            comm: "curl".to_owned(),
            exe: Some("/usr/bin/curl".to_owned()),
            executable_unlinked: Some(false),
            cmdline: None,
            sha256: None,
            started_at: Timestamp::now(),
        }];
        let preview = preview_egress_rule(
            RuleKind::Executable,
            "/usr/bin/curl",
            RuleAction::Block,
            &active,
        );
        assert_eq!(preview.affected_active_processes, vec!["curl (pid 777)"]);
        assert!(preview.enforcement_scope.contains("/usr/bin/curl"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn attributes_real_linux_udp_socket_to_current_process() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind local udp");
        let addr = sock.local_addr().expect("local addr");
        let collector = NetworkAttributionCollector::new(true);
        let result = collector.attribute_udp_peer(addr);
        match result {
            AttributionResult::Proven(identity) => {
                assert_eq!(identity.pid, std::process::id());
                assert_ne!(identity.exe_path, "");
            }
            AttributionResult::Unknown(reason) => {
                panic!("expected proven attribution for own UDP socket, got {reason:?}")
            }
        }
    }
}
