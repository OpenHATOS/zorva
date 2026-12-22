//! Durable overlay address allocation, per-interface host `WireGuard` fencing,
//! startup reconciliation, and challenge-authenticated lost-response recovery (RFC-0007).

use crate::{ApiError, AppState, DeviceStore, PublicEnrollConfig, mesh};
use axum::{Json, extract::State, http::HeaderMap};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

/// Boxed `Send` future returned by [`WireGuardHostBackend`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
use zorva_core::{
    CsrEnrollResponse, DeviceId, MESH_OVERLAY_HOST_COUNT, MeshNodeConfig, allocate_overlay_ips,
    generate_random_token, hash_token_hex, sha256_fingerprint_hex,
};

const RECOVERY_WINDOW_MINS: i64 = 15;
const CHALLENGE_TTL_SECS: i64 = 120;
const RECOVERY_DOMAIN: &str = "zorva-bootstrap-recovery-v1";

/// Lifecycle state of a durable overlay address assignment (RFC-0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapAssignmentState {
    /// Address reserved before host `WireGuard` peer setup is verified.
    Pending,
    /// Host `WireGuard` peer verified against the durable assignment.
    Active,
    /// Unenrollment in progress; address stays reserved until peer absence is verified.
    Removing,
    /// Existing address or host peer conflicts; never silently reassigned.
    Conflict,
}

impl BootstrapAssignmentState {
    /// Stable database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Removing => "removing",
            Self::Conflict => "conflict",
        }
    }

    /// Parses a stored database state.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "active" => Some(Self::Active),
            "removing" => Some(Self::Removing),
            "conflict" => Some(Self::Conflict),
            _ => None,
        }
    }
}

/// Durable overlay address assignment shared by bootstrap enrollment and mesh registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapAssignment {
    /// Device owning this assignment.
    pub device_id: DeviceId,
    /// Canonical CGNAT IPv4 address allocated to the device.
    pub ipv4_cgnat: Ipv4Addr,
    /// Optional ULA IPv6 address.
    pub ipv6_ula: Option<Ipv6Addr>,
    /// Device `WireGuard` public key (base64).
    pub wireguard_pubkey: String,
    /// SHA-256 hex digest of the device's authenticated Ed25519 identity key.
    pub identity_sha256: String,
    /// Hash of the enrollment code used to create this assignment, if any.
    pub code_hash: Option<String>,
    /// Current lifecycle state.
    pub state: BootstrapAssignmentState,
    /// Monotonically increasing fencing generation.
    pub generation: i64,
    /// Operator-visible diagnostic when `state == Conflict`.
    pub conflict_reason: Option<String>,
    /// Public response payload preserved for lost-response recovery (never holds private keys).
    pub recovery_response: Option<CsrEnrollResponse>,
    /// Fixed expiry for lost-response recovery; never extended on retry.
    pub recovery_expires_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Single-use recovery challenge for lost-response retry (RFC-0007-R10).
#[derive(Debug, Clone)]
pub(crate) struct StoredRecoveryChallenge {
    pub challenge_id: String,
    pub device_id: DeviceId,
    pub code_hash: String,
    pub nonce_b64: String,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
}

/// In-memory persistence for bootstrap assignments and recovery challenges.
#[derive(Debug, Default)]
pub(crate) struct MemoryBootstrapState {
    pub assignments: HashMap<DeviceId, BootstrapAssignment>,
    pub challenges: HashMap<String, StoredRecoveryChallenge>,
}

/// Live `WireGuard` peer observed on the host interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPeer {
    /// Peer base64 public key.
    pub public_key: String,
    /// Allowed IP CIDRs configured for this peer.
    pub allowed_ips: Vec<String>,
}

/// Per-interface host fence lock guard held across `WireGuard` operations.
#[derive(Debug)]
pub struct InterfaceFenceGuard {
    _file: Option<std::fs::File>,
    _mem_guard: tokio::sync::OwnedMutexGuard<()>,
}

/// Abstract host `WireGuard` backend (production `wg` CLI + OS file fence, or deterministic fake).
pub trait WireGuardHostBackend: std::fmt::Debug + Send + Sync {
    /// Acquires the exclusive per-interface lock serializing host `wg` operations.
    fn acquire_fence<'a>(
        &'a self,
        interface: &'a str,
    ) -> BoxFuture<'a, Result<InterfaceFenceGuard, String>>;

    /// Lists live peers currently configured on `interface`.
    fn list_peers<'a>(&'a self, interface: &'a str)
    -> BoxFuture<'a, Result<Vec<HostPeer>, String>>;

    /// Provisions or updates `public_key` with `allowed_ip` on `interface`.
    fn set_peer<'a>(
        &'a self,
        interface: &'a str,
        public_key: &'a str,
        allowed_ip: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// Removes `public_key` from `interface`.
    fn remove_peer<'a>(
        &'a self,
        interface: &'a str,
        public_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

/// Production host `WireGuard` backend using per-interface `File::lock()` fencing and `wg`.
#[derive(Debug)]
pub struct SystemWireGuardHostBackend {
    lock_dir: PathBuf,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Default for SystemWireGuardHostBackend {
    fn default() -> Self {
        Self::new(std::env::temp_dir().join("zorva-wg-locks"))
    }
}

impl SystemWireGuardHostBackend {
    /// Creates a host backend storing per-interface OS lock files under `lock_dir`.
    #[must_use]
    pub fn new(lock_dir: PathBuf) -> Self {
        Self {
            lock_dir,
            locks: Mutex::new(HashMap::new()),
        }
    }

    fn iface_mutex(&self, interface: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(interface.to_owned())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }
}

impl WireGuardHostBackend for SystemWireGuardHostBackend {
    fn acquire_fence<'a>(
        &'a self,
        interface: &'a str,
    ) -> BoxFuture<'a, Result<InterfaceFenceGuard, String>> {
        Box::pin(async move {
            let mutex = self.iface_mutex(interface);
            let mem_guard = mutex.lock_owned().await;
            let sanitized: String = interface
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let lock_dir = self.lock_dir.clone();
            let file = tokio::task::spawn_blocking(move || -> Result<std::fs::File, String> {
                std::fs::create_dir_all(&lock_dir)
                    .map_err(|err| format!("could not create wg lock dir: {err}"))?;
                let path = lock_dir.join(format!("{sanitized}.lock"));
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&path)
                    .map_err(|err| {
                        format!("could not open wg lock file {}: {err}", path.display())
                    })?;
                file.lock()
                    .map_err(|err| format!("could not acquire wg interface fence lock: {err}"))?;
                Ok(file)
            })
            .await
            .map_err(|err| format!("wg lock task failed: {err}"))??;
            Ok(InterfaceFenceGuard {
                _file: Some(file),
                _mem_guard: mem_guard,
            })
        })
    }

    fn list_peers<'a>(
        &'a self,
        interface: &'a str,
    ) -> BoxFuture<'a, Result<Vec<HostPeer>, String>> {
        Box::pin(async move {
            use std::process::Stdio;
            let output = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::process::Command::new("wg")
                    .args(["show", interface, "dump"])
                    .stdin(Stdio::null())
                    .output(),
            )
            .await
            .map_err(|_| "wg show dump timed out".to_owned())?
            .map_err(|err| format!("could not run wg show dump: {err}"))?;
            if !output.status.success() {
                return Err(format!(
                    "wg show dump failed ({}): {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            Ok(parse_wg_dump(&String::from_utf8_lossy(&output.stdout)))
        })
    }

    fn set_peer<'a>(
        &'a self,
        interface: &'a str,
        public_key: &'a str,
        allowed_ip: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let args = crate::wireguard_peer_args(interface, public_key, allowed_ip);
            crate::run_peer_command(
                tokio::process::Command::new("wg").args(&args),
                Duration::from_secs(10),
            )
            .await
        })
    }

    fn remove_peer<'a>(
        &'a self,
        interface: &'a str,
        public_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let args = crate::wireguard_peer_remove_args(interface, public_key);
            crate::run_peer_command(
                tokio::process::Command::new("wg").args(&args),
                Duration::from_secs(10),
            )
            .await
        })
    }
}

/// Parses `wg show <iface> dump` output into peer records (skipping the interface header line).
#[must_use]
pub fn parse_wg_dump(output: &str) -> Vec<HostPeer> {
    let mut peers = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 4 {
            continue;
        }
        let pubkey = cols[0].trim();
        if pubkey.is_empty() {
            continue;
        }
        let allowed_ips = cols[3]
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "(none)")
            .map(str::to_owned)
            .collect();
        peers.push(HostPeer {
            public_key: pubkey.to_owned(),
            allowed_ips,
        });
    }
    peers
}

/// IPv4 CIDR prefix parsed from host `WireGuard` `AllowedIPs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Prefix {
    network: u32,
    mask: u32,
}

impl Ipv4Prefix {
    /// Parses an IPv4 address or CIDR prefix (`a.b.c.d` or `a.b.c.d/len`).
    #[must_use]
    pub fn parse(cidr: &str) -> Option<Self> {
        let (ip_str, prefix_len) = match cidr.trim().split_once('/') {
            Some((ip, len_str)) => {
                let len = len_str.parse::<u8>().ok()?;
                if len > 32 {
                    return None;
                }
                (ip, len)
            }
            None => (cidr.trim(), 32),
        };
        let ip = ip_str.parse::<Ipv4Addr>().ok()?;
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        Some(Self {
            network: u32::from(ip) & mask,
            mask,
        })
    }

    /// Returns `true` when `ip` falls inside this prefix.
    #[must_use]
    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        (ip.to_bits() & self.mask) == self.network
    }
}

/// Extracts full IPv4 prefixes reserved by unknown host peers so the allocator never
/// hands out an address contained in an existing peer's `AllowedIPs` (for example `/24`).
#[must_use]
pub fn host_peer_excluded_prefixes<S: std::hash::BuildHasher>(
    peers: &[HostPeer],
    known_pubkeys: &HashSet<String, S>,
) -> Vec<Ipv4Prefix> {
    let mut excluded = Vec::new();
    for peer in peers {
        if known_pubkeys.contains(&peer.public_key) {
            continue;
        }
        for cidr in &peer.allowed_ips {
            if let Some(prefix) = Ipv4Prefix::parse(cidr) {
                excluded.push(prefix);
            }
        }
    }
    excluded
}

/// Selects the next free `(Ipv4Addr, Ipv6Addr)` overlay pair excluding management reservations,
/// all existing mesh/bootstrap assignments (in any state), and unknown host peer prefixes.
///
/// # Errors
///
/// Returns `ApiError::BadRequest` when the overlay address pool is exhausted.
pub(crate) fn select_free_overlay_ips(
    used_v4: &HashSet<Ipv4Addr>,
    used_v6: &HashSet<Ipv6Addr>,
    reserved: &HashSet<IpAddr>,
    host_excluded_prefixes: &[Ipv4Prefix],
) -> Result<(Ipv4Addr, Ipv6Addr), ApiError> {
    (0..MESH_OVERLAY_HOST_COUNT)
        .map(allocate_overlay_ips)
        .find(|(v4, v6)| {
            !used_v4.contains(v4)
                && !used_v6.contains(v6)
                && !reserved.contains(&IpAddr::V4(*v4))
                && !reserved.contains(&IpAddr::V6(*v6))
                && !host_excluded_prefixes
                    .iter()
                    .any(|prefix| prefix.contains(*v4))
        })
        .ok_or_else(|| ApiError::BadRequest("overlay address pool is full".to_owned()))
}

/// Persists a `Pending` durable bootstrap address assignment for `device_id` using the shared
/// allocation authority (RFC-0007-R1 to R5, R14).
///
/// # Errors
///
/// Returns `ApiError::BadRequest` on key/address conflict or pool exhaustion, or `ApiError::Internal`
/// on database failure.
pub(crate) async fn allocate_bootstrap_assignment(
    store: &DeviceStore,
    device_id: DeviceId,
    wireguard_pubkey: &str,
    identity_sha256: &str,
    code_hash: Option<&str>,
    reserved: &HashSet<IpAddr>,
    host_peers: &[HostPeer],
) -> Result<BootstrapAssignment, ApiError> {
    let pubkey = wireguard_pubkey.trim();
    if pubkey.is_empty() {
        return Err(ApiError::BadRequest(
            "wireguard_pubkey_b64 must not be empty".to_owned(),
        ));
    }
    let now = Utc::now();
    let recovery_expires_at = Some(now + ChronoDuration::minutes(RECOVERY_WINDOW_MINS));
    match store {
        DeviceStore::Memory(mem) => {
            allocate_bootstrap_assignment_memory(
                mem,
                device_id,
                pubkey,
                identity_sha256,
                code_hash,
                reserved,
                host_peers,
                now,
                recovery_expires_at,
            )
            .await
        }
        DeviceStore::Postgres(pool) => {
            allocate_bootstrap_assignment_pg(
                pool,
                device_id,
                pubkey,
                identity_sha256,
                code_hash,
                reserved,
                host_peers,
                now,
                recovery_expires_at,
            )
            .await
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "in-memory allocation mirrors PostgreSQL transaction inputs"
)]
async fn allocate_bootstrap_assignment_memory(
    mem: &tokio::sync::RwLock<crate::MemoryStore>,
    device_id: DeviceId,
    pubkey: &str,
    identity_sha256: &str,
    code_hash: Option<&str>,
    reserved: &HashSet<IpAddr>,
    host_peers: &[HostPeer],
    now: DateTime<Utc>,
    recovery_expires_at: Option<DateTime<Utc>>,
) -> Result<BootstrapAssignment, ApiError> {
    let mut guard = mem.write().await;
    let known_pubkeys: HashSet<String> = guard
        .bootstrap
        .assignments
        .values()
        .map(|a| a.wireguard_pubkey.clone())
        .chain(
            guard
                .mesh
                .nodes
                .values()
                .map(|n| n.wireguard_pubkey.clone()),
        )
        .collect();
    let host_excluded = host_peer_excluded_prefixes(host_peers, &known_pubkeys);

    if let Some(existing) = guard.bootstrap.assignments.get_mut(&device_id) {
        let updated = reuse_or_reject_existing(
            existing,
            pubkey,
            identity_sha256,
            code_hash,
            recovery_expires_at,
            now,
            reserved,
        )?;
        *existing = updated.clone();
        return Ok(updated);
    }
    if guard
        .bootstrap
        .assignments
        .values()
        .any(|a| a.wireguard_pubkey == pubkey)
        || guard
            .mesh
            .nodes
            .values()
            .any(|n| n.device_id != device_id && n.wireguard_pubkey == pubkey)
    {
        return Err(ApiError::BadRequest(
            "bootstrap public key conflicts with an existing device".to_owned(),
        ));
    }
    let (ipv4, ipv6) = if let Some(node) = guard.mesh.nodes.get(&device_id) {
        if reserved.contains(&IpAddr::V4(node.ipv4_cgnat)) {
            return Err(ApiError::BadRequest(
                "existing mesh address conflicts with the private management address".to_owned(),
            ));
        }
        if node.wireguard_pubkey != pubkey {
            return Err(ApiError::BadRequest(
                "wireguard public key does not match existing mesh node".to_owned(),
            ));
        }
        (node.ipv4_cgnat, node.ipv6_ula)
    } else {
        let used_v4: HashSet<Ipv4Addr> = guard
            .mesh
            .nodes
            .values()
            .map(|n| n.ipv4_cgnat)
            .chain(guard.bootstrap.assignments.values().map(|a| a.ipv4_cgnat))
            .collect();
        let used_v6: HashSet<Ipv6Addr> = guard
            .mesh
            .nodes
            .values()
            .filter_map(|n| n.ipv6_ula)
            .chain(
                guard
                    .bootstrap
                    .assignments
                    .values()
                    .filter_map(|a| a.ipv6_ula),
            )
            .collect();
        let (v4, v6) = select_free_overlay_ips(&used_v4, &used_v6, reserved, &host_excluded)?;
        (v4, Some(v6))
    };
    let assignment = BootstrapAssignment {
        device_id,
        ipv4_cgnat: ipv4,
        ipv6_ula: ipv6,
        wireguard_pubkey: pubkey.to_owned(),
        identity_sha256: identity_sha256.to_owned(),
        code_hash: code_hash.map(ToOwned::to_owned),
        state: BootstrapAssignmentState::Pending,
        generation: 1,
        conflict_reason: None,
        recovery_response: None,
        recovery_expires_at,
        created_at: now,
        updated_at: now,
    };
    guard
        .bootstrap
        .assignments
        .insert(device_id, assignment.clone());
    Ok(assignment)
}

fn reuse_or_reject_existing(
    existing: &BootstrapAssignment,
    pubkey: &str,
    identity_sha256: &str,
    code_hash: Option<&str>,
    recovery_expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    reserved: &HashSet<IpAddr>,
) -> Result<BootstrapAssignment, ApiError> {
    if existing.state == BootstrapAssignmentState::Conflict {
        return Err(ApiError::BadRequest(format!(
            "bootstrap assignment conflict for device {}: {}",
            existing.device_id,
            existing
                .conflict_reason
                .as_deref()
                .unwrap_or("address conflict")
        )));
    }
    if existing.state == BootstrapAssignmentState::Removing {
        return Err(ApiError::BadRequest(
            "previous bootstrap peer removal is still pending".to_owned(),
        ));
    }
    if reserved.contains(&IpAddr::V4(existing.ipv4_cgnat)) {
        return Err(ApiError::BadRequest(
            "existing bootstrap address conflicts with the private management address".to_owned(),
        ));
    }
    if existing.wireguard_pubkey != pubkey {
        return Err(ApiError::BadRequest(
            "wireguard public key does not match existing bootstrap assignment".to_owned(),
        ));
    }
    if !existing.identity_sha256.is_empty()
        && !identity_sha256.is_empty()
        && existing.identity_sha256 != identity_sha256
    {
        return Err(ApiError::Forbidden(
            "device identity does not match existing bootstrap assignment".to_owned(),
        ));
    }
    let mut updated = existing.clone();
    // Only an uncommitted Pending reservation may refresh its recovery bindings.
    if updated.state == BootstrapAssignmentState::Pending && updated.recovery_response.is_none() {
        if updated.identity_sha256.is_empty() && !identity_sha256.is_empty() {
            identity_sha256.clone_into(&mut updated.identity_sha256);
        }
        if code_hash.is_some() {
            updated.code_hash = code_hash.map(ToOwned::to_owned);
            updated.recovery_expires_at = recovery_expires_at;
        }
        updated.updated_at = now;
    }
    Ok(updated)
}

struct LegacyMeshRow {
    device_id: DeviceId,
    ipv4_cgnat: Ipv4Addr,
    ipv6_ula: Option<Ipv6Addr>,
    wireguard_pubkey: String,
}

async fn load_mesh_rows_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    exclude_revoked: bool,
) -> Result<Vec<LegacyMeshRow>, ApiError> {
    let query = if exclude_revoked {
        "SELECT m.device_id, m.ipv4_cgnat, m.wireguard_pubkey, m.config
         FROM mesh_nodes m
         LEFT JOIN devices d ON d.id = m.device_id
         WHERE d.enrollment IS DISTINCT FROM 'revoked'"
    } else {
        "SELECT device_id, ipv4_cgnat, wireguard_pubkey, config FROM mesh_nodes"
    };
    let rows = sqlx::query(query)
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let raw_id: Uuid = row.try_get("device_id").map_err(|_| ApiError::Internal)?;
        let ipv4_str: String = row.try_get("ipv4_cgnat").map_err(|_| ApiError::Internal)?;
        let ipv4_cgnat = ipv4_str
            .parse::<Ipv4Addr>()
            .map_err(|_| ApiError::Internal)?;
        let wireguard_pubkey: String = row
            .try_get("wireguard_pubkey")
            .map_err(|_| ApiError::Internal)?;
        let config: serde_json::Value = row
            .try_get::<sqlx::types::Json<serde_json::Value>, _>("config")
            .map_or(serde_json::Value::Null, |v| v.0);
        let ipv6_ula = config
            .get("ipv6_ula")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<Ipv6Addr>().ok());
        out.push(LegacyMeshRow {
            device_id: DeviceId::from_uuid(raw_id),
            ipv4_cgnat,
            ipv6_ula,
            wireguard_pubkey,
        });
    }
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "PostgreSQL allocation transaction carries all authoritative inputs"
)]
async fn allocate_bootstrap_assignment_pg(
    pool: &sqlx::PgPool,
    device_id: DeviceId,
    pubkey: &str,
    identity_sha256: &str,
    code_hash: Option<&str>,
    reserved: &HashSet<IpAddr>,
    host_peers: &[HostPeer],
    now: DateTime<Utc>,
    recovery_expires_at: Option<DateTime<Utc>>,
) -> Result<BootstrapAssignment, ApiError> {
    let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
    sqlx::query("LOCK TABLE bootstrap_address_assignments, mesh_nodes IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;

    let existing_assignments = load_all_assignments_pg(&mut tx).await?;
    let existing_nodes = load_mesh_rows_pg(&mut tx, false).await?;

    let known_pubkeys: HashSet<String> = existing_assignments
        .iter()
        .map(|a| a.wireguard_pubkey.clone())
        .chain(existing_nodes.iter().map(|n| n.wireguard_pubkey.clone()))
        .collect();
    let host_excluded = host_peer_excluded_prefixes(host_peers, &known_pubkeys);

    if let Some(existing) = existing_assignments
        .iter()
        .find(|a| a.device_id == device_id)
    {
        let updated = reuse_or_reject_existing(
            existing,
            pubkey,
            identity_sha256,
            code_hash,
            recovery_expires_at,
            now,
            reserved,
        )?;
        if updated.identity_sha256 != existing.identity_sha256
            || updated.code_hash != existing.code_hash
            || updated.recovery_expires_at != existing.recovery_expires_at
        {
            sqlx::query(
                "UPDATE bootstrap_address_assignments
                 SET identity_sha256 = $2, code_hash = $3, recovery_expires_at = $4, updated_at = $5
                 WHERE device_id = $1 AND state = 'pending' AND recovery_response_json IS NULL",
            )
            .bind(device_id.as_uuid())
            .bind(&updated.identity_sha256)
            .bind(&updated.code_hash)
            .bind(updated.recovery_expires_at)
            .bind(updated.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
        return Ok(updated);
    }
    if existing_assignments
        .iter()
        .any(|a| a.wireguard_pubkey == pubkey)
        || existing_nodes
            .iter()
            .any(|n| n.device_id != device_id && n.wireguard_pubkey == pubkey)
    {
        return Err(ApiError::BadRequest(
            "bootstrap public key conflicts with an existing device".to_owned(),
        ));
    }

    let (ipv4, ipv6) = if let Some(node) = existing_nodes.iter().find(|n| n.device_id == device_id)
    {
        if reserved.contains(&IpAddr::V4(node.ipv4_cgnat)) {
            return Err(ApiError::BadRequest(
                "existing mesh address conflicts with the private management address".to_owned(),
            ));
        }
        if node.wireguard_pubkey != pubkey {
            return Err(ApiError::BadRequest(
                "wireguard public key does not match existing mesh node".to_owned(),
            ));
        }
        (node.ipv4_cgnat, node.ipv6_ula)
    } else {
        let used_v4: HashSet<Ipv4Addr> = existing_nodes
            .iter()
            .map(|n| n.ipv4_cgnat)
            .chain(existing_assignments.iter().map(|a| a.ipv4_cgnat))
            .collect();
        let used_v6: HashSet<Ipv6Addr> = existing_nodes
            .iter()
            .filter_map(|n| n.ipv6_ula)
            .chain(existing_assignments.iter().filter_map(|a| a.ipv6_ula))
            .collect();
        let (v4, v6) = select_free_overlay_ips(&used_v4, &used_v6, reserved, &host_excluded)?;
        (v4, Some(v6))
    };

    sqlx::query(
        "INSERT INTO bootstrap_address_assignments
            (device_id, ipv4_cgnat, ipv6_ula, wireguard_pubkey, identity_sha256, code_hash, state, generation, recovery_expires_at, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', 1, $7, $8, $8)",
    )
    .bind(device_id.as_uuid())
    .bind(ipv4.to_string())
    .bind(ipv6.map(|ip| ip.to_string()))
    .bind(pubkey)
    .bind(identity_sha256)
    .bind(code_hash)
    .bind(recovery_expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    Ok(BootstrapAssignment {
        device_id,
        ipv4_cgnat: ipv4,
        ipv6_ula: ipv6,
        wireguard_pubkey: pubkey.to_owned(),
        identity_sha256: identity_sha256.to_owned(),
        code_hash: code_hash.map(ToOwned::to_owned),
        state: BootstrapAssignmentState::Pending,
        generation: 1,
        conflict_reason: None,
        recovery_response: None,
        recovery_expires_at,
        created_at: now,
        updated_at: now,
    })
}

/// Stores the public enrollment response for lost-response recovery (RFC-0007-R10).
#[cfg(test)]
pub(crate) async fn store_recovery_response(
    store: &DeviceStore,
    device_id: DeviceId,
    response: &CsrEnrollResponse,
) -> Result<(), ApiError> {
    let now = Utc::now();
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if let Some(assignment) = guard.bootstrap.assignments.get_mut(&device_id) {
                assignment.recovery_response = Some(response.clone());
                assignment.updated_at = now;
            }
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "UPDATE bootstrap_address_assignments
                 SET recovery_response_json = $2, updated_at = $3
                 WHERE device_id = $1",
            )
            .bind(device_id.as_uuid())
            .bind(sqlx::types::Json(response))
            .bind(now)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(())
}

/// Provisions a host `WireGuard` peer under the per-interface fence lock and promotes the
/// assignment from `Pending` to `Active` ONLY after `list_peers` verifies the peer (RFC-0007-R7, R9).
pub(crate) async fn provision_fenced_assignment(
    store: &DeviceStore,
    backend: &dyn WireGuardHostBackend,
    config: &PublicEnrollConfig,
    device_id: DeviceId,
    expected_generation: i64,
) -> Result<(), String> {
    let Some(interface) = config.wireguard_interface.as_deref() else {
        set_assignment_state(
            store,
            device_id,
            expected_generation,
            BootstrapAssignmentState::Active,
            None,
        )
        .await?;
        return Ok(());
    };
    let _fence = backend.acquire_fence(interface).await?;
    let Some(assignment) = load_assignment(store, device_id).await? else {
        return Err("bootstrap assignment disappeared before peer setup".to_owned());
    };
    if assignment.generation != expected_generation {
        return Err("stale bootstrap worker generation; aborting peer operation".to_owned());
    }
    let allowed = format!("{}/32", assignment.ipv4_cgnat);
    // WireGuard keeps only one peer per allowed IP prefix and silently steals routes on
    // `wg set`. Verify under the fence that no other peer already owns this address.
    let existing_peers = backend.list_peers(interface).await?;
    let conflicting_owner = existing_peers.iter().any(|peer| {
        peer.public_key != assignment.wireguard_pubkey
            && peer.allowed_ips.iter().any(|cidr| {
                Ipv4Prefix::parse(cidr).is_some_and(|prefix| prefix.contains(assignment.ipv4_cgnat))
            })
    });
    if conflicting_owner {
        return Err(
            "host WireGuard interface already routes this address to another peer; keeping assignment pending"
                .to_owned(),
        );
    }
    backend
        .set_peer(interface, &assignment.wireguard_pubkey, &allowed)
        .await?;
    let peers = backend.list_peers(interface).await?;
    let verified = peers.iter().any(|peer| {
        peer.public_key == assignment.wireguard_pubkey
            && peer.allowed_ips.iter().any(|ip| ip == &allowed)
    });
    if !verified {
        return Err(
            "host WireGuard peer verification failed; keeping assignment pending".to_owned(),
        );
    }
    set_assignment_state(
        store,
        device_id,
        expected_generation,
        BootstrapAssignmentState::Active,
        None,
    )
    .await?;
    Ok(())
}

/// Marks a device's bootstrap assignment as `Removing`, removes the host peer under the interface
/// fence, verifies absence via `list_peers`, and only then releases the address (RFC-0007-R9, R15).
pub(crate) async fn begin_device_unenroll_removal(
    store: &DeviceStore,
    backend: &dyn WireGuardHostBackend,
    config: Option<&PublicEnrollConfig>,
    device_id: DeviceId,
) -> Result<(), String> {
    let Some(assignment) = mark_assignment_removing(store, device_id).await? else {
        return Ok(());
    };
    let Some(interface) = config.and_then(|c| c.wireguard_interface.as_deref()) else {
        delete_assignment_if_generation(store, device_id, assignment.generation).await?;
        return Ok(());
    };
    let _fence = backend.acquire_fence(interface).await?;
    backend
        .remove_peer(interface, &assignment.wireguard_pubkey)
        .await?;
    let peers = backend.list_peers(interface).await?;
    if peers
        .iter()
        .any(|peer| peer.public_key == assignment.wireguard_pubkey)
    {
        return Err(
            "peer still present after removal; keeping address reserved in removing state"
                .to_owned(),
        );
    }
    delete_assignment_if_generation(store, device_id, assignment.generation).await?;
    Ok(())
}

/// Summary returned by startup and periodic bootstrap peer reconciliation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconciliationSummary {
    /// Legacy `mesh_nodes` imported into `bootstrap_address_assignments`.
    pub imported: usize,
    /// Pending or active peers verified on the host interface.
    pub verified_active: usize,
    /// `Removing` peers confirmed absent and released for reuse.
    pub released: usize,
    /// Assignments flagged in `Conflict` without silent reassignment.
    pub conflicts: usize,
    /// Operations that failed and kept their address reserved for retry.
    pub deferred: usize,
}

/// Imports legacy `mesh_nodes` without altering their addresses and reconciles all `pending`,
/// `active`, and `removing` assignments against the host `WireGuard` interface (RFC-0007-R5, R7, R9, R11, R15, R17).
pub(crate) async fn reconcile_bootstrap_peers(
    store: &DeviceStore,
    backend: &dyn WireGuardHostBackend,
    config: &PublicEnrollConfig,
) -> Result<ReconciliationSummary, String> {
    let reserved = mesh::management_reservations(Some(config));
    let mut summary = import_legacy_mesh_nodes(store, &reserved).await?;
    let Some(interface) = config.wireguard_interface.as_deref() else {
        return Ok(summary);
    };
    let _fence = backend.acquire_fence(interface).await?;
    let assignments = load_all_assignments(store).await?;
    let mut live_peers = backend.list_peers(interface).await?;

    for assignment in assignments {
        reconcile_one_assignment(
            store,
            backend,
            interface,
            &reserved,
            &assignment,
            &mut live_peers,
            &mut summary,
        )
        .await?;
    }
    Ok(summary)
}

async fn reconcile_one_assignment(
    store: &DeviceStore,
    backend: &dyn WireGuardHostBackend,
    interface: &str,
    reserved: &HashSet<IpAddr>,
    assignment: &BootstrapAssignment,
    live_peers: &mut Vec<HostPeer>,
    summary: &mut ReconciliationSummary,
) -> Result<(), String> {
    let expected_cidr = format!("{}/32", assignment.ipv4_cgnat);
    match assignment.state {
        BootstrapAssignmentState::Conflict => {
            summary.conflicts += 1;
        }
        BootstrapAssignmentState::Pending | BootstrapAssignmentState::Active => {
            reconcile_active_or_pending(
                store,
                backend,
                interface,
                reserved,
                assignment,
                &expected_cidr,
                live_peers,
                summary,
            )
            .await?;
        }
        BootstrapAssignmentState::Removing => {
            let present = live_peers
                .iter()
                .any(|p| p.public_key == assignment.wireguard_pubkey);
            if present
                && backend
                    .remove_peer(interface, &assignment.wireguard_pubkey)
                    .await
                    .is_err()
            {
                summary.deferred += 1;
                return Ok(());
            }
            *live_peers = backend.list_peers(interface).await?;
            if live_peers
                .iter()
                .any(|p| p.public_key == assignment.wireguard_pubkey)
            {
                summary.deferred += 1;
            } else {
                let _ = delete_assignment_if_generation(
                    store,
                    assignment.device_id,
                    assignment.generation,
                )
                .await;
                summary.released += 1;
            }
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "peer reconciliation helper tracks store, backend, reservations, live peers, and summary"
)]
async fn reconcile_active_or_pending(
    store: &DeviceStore,
    backend: &dyn WireGuardHostBackend,
    interface: &str,
    reserved: &HashSet<IpAddr>,
    assignment: &BootstrapAssignment,
    expected_cidr: &str,
    live_peers: &mut Vec<HostPeer>,
    summary: &mut ReconciliationSummary,
) -> Result<(), String> {
    if reserved.contains(&IpAddr::V4(assignment.ipv4_cgnat)) {
        let _ = set_assignment_state(
            store,
            assignment.device_id,
            assignment.generation,
            BootstrapAssignmentState::Conflict,
            Some("assigned address conflicts with reserved private management IP"),
        )
        .await;
        summary.conflicts += 1;
        return Ok(());
    }
    if let Some(peer) = live_peers
        .iter()
        .find(|p| p.public_key == assignment.wireguard_pubkey)
    {
        if peer.allowed_ips.iter().any(|ip| ip == expected_cidr) {
            if assignment.state == BootstrapAssignmentState::Pending {
                let _ = set_assignment_state(
                    store,
                    assignment.device_id,
                    assignment.generation,
                    BootstrapAssignmentState::Active,
                    None,
                )
                .await;
            }
            summary.verified_active += 1;
        } else {
            let _ = set_assignment_state(
                store,
                assignment.device_id,
                assignment.generation,
                BootstrapAssignmentState::Conflict,
                Some("host peer allowed IPs differ from durable assignment"),
            )
            .await;
            summary.conflicts += 1;
        }
        return Ok(());
    }
    if live_peers
        .iter()
        .any(|p| p.allowed_ips.iter().any(|ip| ip == expected_cidr))
    {
        let _ = set_assignment_state(
            store,
            assignment.device_id,
            assignment.generation,
            BootstrapAssignmentState::Conflict,
            Some("assigned address is already held by an unknown host peer"),
        )
        .await;
        summary.conflicts += 1;
        return Ok(());
    }
    if backend
        .set_peer(interface, &assignment.wireguard_pubkey, expected_cidr)
        .await
        .is_ok()
    {
        *live_peers = backend.list_peers(interface).await?;
        if live_peers.iter().any(|p| {
            p.public_key == assignment.wireguard_pubkey
                && p.allowed_ips.iter().any(|ip| ip == expected_cidr)
        }) {
            let _ = set_assignment_state(
                store,
                assignment.device_id,
                assignment.generation,
                BootstrapAssignmentState::Active,
                None,
            )
            .await;
            summary.verified_active += 1;
        } else {
            summary.deferred += 1;
        }
    } else {
        summary.deferred += 1;
    }
    Ok(())
}

async fn import_legacy_mesh_nodes(
    store: &DeviceStore,
    reserved: &HashSet<IpAddr>,
) -> Result<ReconciliationSummary, String> {
    match store {
        DeviceStore::Memory(mem) => import_legacy_mesh_nodes_memory(mem, reserved).await,
        DeviceStore::Postgres(pool) => import_legacy_mesh_nodes_pg(pool, reserved).await,
    }
}

async fn import_legacy_mesh_nodes_memory(
    mem: &tokio::sync::RwLock<crate::MemoryStore>,
    reserved: &HashSet<IpAddr>,
) -> Result<ReconciliationSummary, String> {
    let mut summary = ReconciliationSummary::default();
    let now = Utc::now();
    let mut guard = mem.write().await;
    let nodes: Vec<MeshNodeConfig> = guard.mesh.nodes.values().cloned().collect();
    for node in nodes {
        if guard.bootstrap.assignments.contains_key(&node.device_id) {
            continue;
        }
        if guard
            .devices
            .get(&node.device_id)
            .is_some_and(|d| d.record.enrollment == zorva_core::EnrollmentState::Revoked)
        {
            continue;
        }
        let conflict = if reserved.contains(&IpAddr::V4(node.ipv4_cgnat)) {
            Some("legacy mesh address conflicts with private management reservation")
        } else if guard
            .bootstrap
            .assignments
            .values()
            .any(|a| a.ipv4_cgnat == node.ipv4_cgnat)
        {
            Some("legacy mesh address duplicates another assignment")
        } else if guard
            .bootstrap
            .assignments
            .values()
            .any(|a| a.wireguard_pubkey == node.wireguard_pubkey)
        {
            Some("legacy mesh WireGuard key duplicates another assignment")
        } else {
            None
        };
        let state = if conflict.is_some() {
            summary.conflicts += 1;
            BootstrapAssignmentState::Conflict
        } else {
            summary.imported += 1;
            BootstrapAssignmentState::Active
        };
        guard.bootstrap.assignments.insert(
            node.device_id,
            BootstrapAssignment {
                device_id: node.device_id,
                ipv4_cgnat: node.ipv4_cgnat,
                ipv6_ula: node.ipv6_ula,
                wireguard_pubkey: node.wireguard_pubkey,
                identity_sha256: String::new(),
                code_hash: None,
                state,
                generation: 1,
                conflict_reason: conflict.map(str::to_owned),
                recovery_response: None,
                recovery_expires_at: None,
                created_at: now,
                updated_at: now,
            },
        );
    }
    Ok(summary)
}

async fn import_legacy_mesh_nodes_pg(
    pool: &sqlx::PgPool,
    reserved: &HashSet<IpAddr>,
) -> Result<ReconciliationSummary, String> {
    let mut summary = ReconciliationSummary::default();
    let now = Utc::now();
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    sqlx::query("LOCK TABLE bootstrap_address_assignments, mesh_nodes IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    let existing = load_all_assignments_pg(&mut tx)
        .await
        .map_err(|_| "failed to load bootstrap assignments".to_owned())?;
    let existing_ids: HashSet<DeviceId> = existing.iter().map(|a| a.device_id).collect();
    let mut used_ips: HashSet<Ipv4Addr> = existing.iter().map(|a| a.ipv4_cgnat).collect();
    let mut used_keys: HashSet<String> = existing
        .iter()
        .map(|a| a.wireguard_pubkey.clone())
        .collect();
    let nodes = load_mesh_rows_pg(&mut tx, true)
        .await
        .map_err(|_| "failed to load legacy mesh nodes".to_owned())?;
    for node in nodes {
        if existing_ids.contains(&node.device_id) {
            continue;
        }
        if used_ips.contains(&node.ipv4_cgnat) || used_keys.contains(&node.wireguard_pubkey) {
            summary.conflicts += 1;
            continue;
        }
        let conflict = reserved
            .contains(&IpAddr::V4(node.ipv4_cgnat))
            .then_some("legacy mesh address conflicts with private management reservation");
        let state = if conflict.is_some() {
            summary.conflicts += 1;
            BootstrapAssignmentState::Conflict
        } else {
            summary.imported += 1;
            BootstrapAssignmentState::Active
        };
        sqlx::query(
            "INSERT INTO bootstrap_address_assignments
                (device_id, ipv4_cgnat, ipv6_ula, wireguard_pubkey, identity_sha256, state, generation, conflict_reason, created_at, updated_at)
             VALUES ($1, $2, $3, $4, '', $5, 1, $6, $7, $7)
             ON CONFLICT (device_id) DO NOTHING",
        )
        .bind(node.device_id.as_uuid())
        .bind(node.ipv4_cgnat.to_string())
        .bind(node.ipv6_ula.map(|ip| ip.to_string()))
        .bind(&node.wireguard_pubkey)
        .bind(state.as_str())
        .bind(conflict)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        used_ips.insert(node.ipv4_cgnat);
        used_keys.insert(node.wireguard_pubkey);
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(summary)
}

/// Request for a single-use lost-response recovery challenge (RFC-0007-R10).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryChallengeRequest {
    /// Device ID whose enrollment response was lost.
    pub device_id: DeviceId,
}

/// Response carrying the single-use recovery challenge nonce.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryChallengeResponse {
    /// Challenge identifier.
    pub challenge_id: String,
    /// Base64 random nonce that must be signed by the device identity key.
    pub nonce_b64: String,
    /// Challenge expiry timestamp (bounded by the original fixed recovery interval).
    pub expires_at: DateTime<Utc>,
}

/// Signed challenge completion payload for lost-response recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryCompleteRequest {
    /// Challenge identifier returned by `/api/v1/enroll/recovery/challenge`.
    pub challenge_id: String,
    /// Device ID being recovered.
    pub device_id: DeviceId,
    /// Same `WireGuard` public key from the original enrollment.
    pub wireguard_pubkey_b64: String,
    /// Raw 32-byte Ed25519 device identity public key (base64).
    pub identity_pubkey_b64: String,
    /// Ed25519 signature (base64) over [`recovery_signing_message`].
    pub signature_b64: String,
}

/// Builds the canonical message signed by a device during lost-response recovery.
#[must_use]
pub fn recovery_signing_message(
    origin: &str,
    challenge_id: &str,
    nonce_b64: &str,
    device_id: DeviceId,
    wireguard_pubkey_b64: &str,
) -> Vec<u8> {
    format!(
        "{RECOVERY_DOMAIN}\n{origin}\n{challenge_id}\n{nonce_b64}\n{device_id}\n{}",
        wireguard_pubkey_b64.trim()
    )
    .into_bytes()
}

/// Issues a single-use recovery challenge without extending the fixed recovery interval.
pub(crate) async fn public_recovery_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RecoveryChallengeRequest>,
) -> Result<Json<RecoveryChallengeResponse>, ApiError> {
    if state.public_enroll().is_none() {
        return Err(ApiError::Internal);
    }
    let token = headers
        .get("x-enrollment-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("enrollment code is required".to_owned()))?;
    let challenge = issue_recovery_challenge(&state.store, req.device_id, token).await?;
    Ok(Json(challenge))
}

/// Verifies the signed challenge and returns the stored public enrollment response without
/// creating a second device, certificate, assignment, or host peer (RFC-0007-R10).
pub(crate) async fn public_recovery_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RecoveryCompleteRequest>,
) -> Result<Json<CsrEnrollResponse>, ApiError> {
    let config = state.public_enroll().ok_or(ApiError::Internal)?;
    let token = headers
        .get("x-enrollment-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("enrollment code is required".to_owned()))?;
    let response = complete_recovery_retry(&state.store, &config.origin, token, &req).await?;
    Ok(Json(response))
}

/// Issues a single-use challenge for an unexpired committed bootstrap assignment.
pub(crate) async fn issue_recovery_challenge(
    store: &DeviceStore,
    device_id: DeviceId,
    token: &str,
) -> Result<RecoveryChallengeResponse, ApiError> {
    let now = Utc::now();
    let code_hash = hash_token_hex(token.trim());
    verify_code_not_revoked(store, &code_hash).await?;
    verify_device_not_revoked(store, device_id).await?;
    let assignment = load_assignment(store, device_id)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("no recoverable enrollment found".to_owned()))?;
    if assignment.code_hash.as_deref() != Some(code_hash.as_str()) {
        return Err(ApiError::Forbidden(
            "enrollment code does not match the committed assignment".to_owned(),
        ));
    }
    let recovery_deadline = assignment
        .recovery_expires_at
        .filter(|exp| *exp > now)
        .ok_or_else(|| ApiError::Forbidden("recovery interval has expired".to_owned()))?;
    if assignment.recovery_response.is_none() {
        return Err(ApiError::Forbidden(
            "no recovery response is available for this enrollment".to_owned(),
        ));
    }
    let challenge_id = Uuid::new_v4().to_string();
    let nonce_b64 = generate_random_token().map_err(|_| ApiError::Internal)?;
    let expires_at = (now + ChronoDuration::seconds(CHALLENGE_TTL_SECS)).min(recovery_deadline);
    let stored = StoredRecoveryChallenge {
        challenge_id: challenge_id.clone(),
        device_id,
        code_hash,
        nonce_b64: nonce_b64.clone(),
        expires_at,
        used_at: None,
    };
    match store {
        DeviceStore::Memory(mem) => {
            mem.write()
                .await
                .bootstrap
                .challenges
                .insert(challenge_id.clone(), stored);
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "INSERT INTO bootstrap_recovery_challenges (challenge_id, device_id, code_hash, nonce_b64, expires_at)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(&challenge_id)
            .bind(device_id.as_uuid())
            .bind(&stored.code_hash)
            .bind(&nonce_b64)
            .bind(expires_at)
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(RecoveryChallengeResponse {
        challenge_id,
        nonce_b64,
        expires_at,
    })
}

/// Verifies a signed recovery challenge and returns the stored enrollment response.
pub(crate) async fn complete_recovery_retry(
    store: &DeviceStore,
    origin: &str,
    token: &str,
    req: &RecoveryCompleteRequest,
) -> Result<CsrEnrollResponse, ApiError> {
    let now = Utc::now();
    let code_hash = hash_token_hex(token.trim());
    verify_code_not_revoked(store, &code_hash).await?;
    verify_device_not_revoked(store, req.device_id).await?;

    let pubkey_bytes = STANDARD
        .decode(req.identity_pubkey_b64.trim())
        .map_err(|_| ApiError::BadRequest("invalid identity_pubkey_b64".to_owned()))?;
    if pubkey_bytes.len() != 32 {
        return Err(ApiError::BadRequest(
            "identity public key must be 32 bytes".to_owned(),
        ));
    }
    let sig_bytes = STANDARD
        .decode(req.signature_b64.trim())
        .map_err(|_| ApiError::BadRequest("invalid signature_b64".to_owned()))?;
    if sig_bytes.len() != 64 {
        return Err(ApiError::BadRequest(
            "signature must be 64 bytes".to_owned(),
        ));
    }
    let presented_identity_sha = sha256_fingerprint_hex(&pubkey_bytes);

    let challenge =
        consume_recovery_challenge(store, &req.challenge_id, req.device_id, &code_hash, now)
            .await?;
    let assignment = load_assignment(store, req.device_id)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("no recoverable enrollment found".to_owned()))?;

    if assignment.code_hash.as_deref() != Some(code_hash.as_str())
        || assignment.identity_sha256 != presented_identity_sha
        || assignment.wireguard_pubkey != req.wireguard_pubkey_b64.trim()
    {
        return Err(ApiError::Forbidden(
            "recovery identity, code, or WireGuard key does not match".to_owned(),
        ));
    }
    if assignment.recovery_expires_at.is_none_or(|exp| exp <= now) {
        return Err(ApiError::Forbidden(
            "recovery interval has expired".to_owned(),
        ));
    }

    let message = recovery_signing_message(
        origin,
        &challenge.challenge_id,
        &challenge.nonce_b64,
        req.device_id,
        &req.wireguard_pubkey_b64,
    );
    UnparsedPublicKey::new(&ED25519, &pubkey_bytes)
        .verify(&message, &sig_bytes)
        .map_err(|_| ApiError::Forbidden("invalid recovery challenge signature".to_owned()))?;

    assignment
        .recovery_response
        .ok_or_else(|| ApiError::Forbidden("no stored enrollment response for recovery".to_owned()))
}

async fn verify_code_not_revoked(store: &DeviceStore, code_hash: &str) -> Result<(), ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let code = guard
                .enrollment
                .codes
                .values()
                .find(|c| c.code_hash == code_hash)
                .ok_or_else(|| ApiError::Unauthorized("invalid enrollment code".to_owned()))?;
            if code.view.revoked_at.is_some() {
                return Err(ApiError::Forbidden(
                    "enrollment code has been revoked".to_owned(),
                ));
            }
        }
        DeviceStore::Postgres(pool) => {
            let revoked: Option<Option<DateTime<Utc>>> =
                sqlx::query_scalar("SELECT revoked_at FROM enrollment_codes WHERE code_hash = $1")
                    .bind(code_hash)
                    .fetch_optional(pool)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            let Some(revoked_at) = revoked else {
                return Err(ApiError::Unauthorized("invalid enrollment code".to_owned()));
            };
            if revoked_at.is_some() {
                return Err(ApiError::Forbidden(
                    "enrollment code has been revoked".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

async fn verify_device_not_revoked(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<(), ApiError> {
    let revoked = match store {
        DeviceStore::Memory(mem) => mem
            .read()
            .await
            .devices
            .get(&device_id)
            .is_some_and(|d| d.record.enrollment == zorva_core::EnrollmentState::Revoked),
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar::<_, Option<String>>("SELECT enrollment FROM devices WHERE id = $1")
                .bind(device_id.as_uuid())
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)?
                .flatten()
                .is_some_and(|state| state == "revoked")
        }
    };
    if revoked {
        return Err(ApiError::Forbidden("device has been revoked".to_owned()));
    }
    Ok(())
}

async fn consume_recovery_challenge(
    store: &DeviceStore,
    challenge_id: &str,
    device_id: DeviceId,
    code_hash: &str,
    now: DateTime<Utc>,
) -> Result<StoredRecoveryChallenge, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let challenge = guard
                .bootstrap
                .challenges
                .get_mut(challenge_id)
                .ok_or_else(|| ApiError::Forbidden("unknown recovery challenge".to_owned()))?;
            if challenge.used_at.is_some()
                || challenge.expires_at <= now
                || challenge.device_id != device_id
                || challenge.code_hash != code_hash
            {
                return Err(ApiError::Forbidden(
                    "recovery challenge is expired, already used, or mismatched".to_owned(),
                ));
            }
            challenge.used_at = Some(now);
            Ok(challenge.clone())
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "UPDATE bootstrap_recovery_challenges
                 SET used_at = $4
                 WHERE challenge_id = $1 AND device_id = $2 AND code_hash = $3 AND used_at IS NULL AND expires_at > $4
                 RETURNING challenge_id, device_id, code_hash, nonce_b64, expires_at, used_at",
            )
            .bind(challenge_id)
            .bind(device_id.as_uuid())
            .bind(code_hash)
            .bind(now)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| {
                ApiError::Forbidden(
                    "recovery challenge is expired, already used, or mismatched".to_owned(),
                )
            })?;
            let id_uuid: Uuid = row.try_get("device_id").map_err(|_| ApiError::Internal)?;
            Ok(StoredRecoveryChallenge {
                challenge_id: row
                    .try_get("challenge_id")
                    .map_err(|_| ApiError::Internal)?,
                device_id: DeviceId::from_uuid(id_uuid),
                code_hash: row.try_get("code_hash").map_err(|_| ApiError::Internal)?,
                nonce_b64: row.try_get("nonce_b64").map_err(|_| ApiError::Internal)?,
                expires_at: row.try_get("expires_at").map_err(|_| ApiError::Internal)?,
                used_at: row.try_get("used_at").map_err(|_| ApiError::Internal)?,
            })
        }
    }
}

pub(crate) async fn load_assignment(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<Option<BootstrapAssignment>, String> {
    match store {
        DeviceStore::Memory(mem) => Ok(mem
            .read()
            .await
            .bootstrap
            .assignments
            .get(&device_id)
            .cloned()),
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT device_id, ipv4_cgnat, ipv6_ula, wireguard_pubkey, identity_sha256, code_hash, state, generation, conflict_reason, recovery_response_json, recovery_expires_at, created_at, updated_at
                 FROM bootstrap_address_assignments WHERE device_id = $1",
            )
            .bind(device_id.as_uuid())
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
            row.as_ref().map(decode_pg_assignment).transpose()
        }
    }
}

pub(crate) async fn load_all_assignments(
    store: &DeviceStore,
) -> Result<Vec<BootstrapAssignment>, String> {
    match store {
        DeviceStore::Memory(mem) => Ok(mem
            .read()
            .await
            .bootstrap
            .assignments
            .values()
            .cloned()
            .collect()),
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
            load_all_assignments_pg(&mut tx)
                .await
                .map_err(|_| "failed to load bootstrap assignments".to_owned())
        }
    }
}

async fn load_all_assignments_pg(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<Vec<BootstrapAssignment>, ApiError> {
    let rows = sqlx::query(
        "SELECT device_id, ipv4_cgnat, ipv6_ula, wireguard_pubkey, identity_sha256, code_hash, state, generation, conflict_reason, recovery_response_json, recovery_expires_at, created_at, updated_at
         FROM bootstrap_address_assignments",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    rows.iter()
        .map(|row| decode_pg_assignment(row).map_err(|_| ApiError::Internal))
        .collect()
}

fn decode_pg_assignment(row: &sqlx::postgres::PgRow) -> Result<BootstrapAssignment, String> {
    let device_uuid: Uuid = row.try_get("device_id").map_err(|e| e.to_string())?;
    let ipv4_str: String = row.try_get("ipv4_cgnat").map_err(|e| e.to_string())?;
    let ipv6_str: Option<String> = row.try_get("ipv6_ula").map_err(|e| e.to_string())?;
    let state_str: String = row.try_get("state").map_err(|e| e.to_string())?;
    let resp_json: Option<sqlx::types::Json<CsrEnrollResponse>> = row
        .try_get("recovery_response_json")
        .map_err(|e| e.to_string())?;
    Ok(BootstrapAssignment {
        device_id: DeviceId::from_uuid(device_uuid),
        ipv4_cgnat: ipv4_str
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?,
        ipv6_ula: ipv6_str
            .map(|s| s.parse())
            .transpose()
            .map_err(|e: std::net::AddrParseError| e.to_string())?,
        wireguard_pubkey: row.try_get("wireguard_pubkey").map_err(|e| e.to_string())?,
        identity_sha256: row.try_get("identity_sha256").map_err(|e| e.to_string())?,
        code_hash: row.try_get("code_hash").map_err(|e| e.to_string())?,
        state: BootstrapAssignmentState::parse(&state_str)
            .ok_or_else(|| format!("unknown assignment state `{state_str}`"))?,
        generation: row.try_get("generation").map_err(|e| e.to_string())?,
        conflict_reason: row.try_get("conflict_reason").map_err(|e| e.to_string())?,
        recovery_response: resp_json.map(|j| j.0),
        recovery_expires_at: row
            .try_get("recovery_expires_at")
            .map_err(|e| e.to_string())?,
        created_at: row.try_get("created_at").map_err(|e| e.to_string())?,
        updated_at: row.try_get("updated_at").map_err(|e| e.to_string())?,
    })
}

async fn set_assignment_state(
    store: &DeviceStore,
    device_id: DeviceId,
    expected_generation: i64,
    new_state: BootstrapAssignmentState,
    conflict_reason: Option<&str>,
) -> Result<(), String> {
    let now = Utc::now();
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let entry = guard
                .bootstrap
                .assignments
                .get_mut(&device_id)
                .ok_or_else(|| "bootstrap assignment not found".to_owned())?;
            if entry.generation != expected_generation {
                return Err("stale generation".to_owned());
            }
            entry.state = new_state;
            entry.conflict_reason = conflict_reason.map(str::to_owned);
            entry.updated_at = now;
        }
        DeviceStore::Postgres(pool) => {
            let res = sqlx::query(
                "UPDATE bootstrap_address_assignments
                 SET state = $3, conflict_reason = $4, updated_at = $5
                 WHERE device_id = $1 AND generation = $2",
            )
            .bind(device_id.as_uuid())
            .bind(expected_generation)
            .bind(new_state.as_str())
            .bind(conflict_reason)
            .bind(now)
            .execute(pool)
            .await
            .map_err(|e| e.to_string())?;
            if res.rows_affected() != 1 {
                return Err("stale generation or missing assignment".to_owned());
            }
        }
    }
    Ok(())
}

async fn mark_assignment_removing(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<Option<BootstrapAssignment>, String> {
    let now = Utc::now();
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let Some(entry) = guard.bootstrap.assignments.get_mut(&device_id) else {
                return Ok(None);
            };
            entry.state = BootstrapAssignmentState::Removing;
            entry.generation += 1;
            entry.updated_at = now;
            Ok(Some(entry.clone()))
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "UPDATE bootstrap_address_assignments
                 SET state = 'removing', generation = generation + 1, updated_at = $2
                 WHERE device_id = $1
                 RETURNING device_id, ipv4_cgnat, ipv6_ula, wireguard_pubkey, identity_sha256, code_hash, state, generation, conflict_reason, recovery_response_json, recovery_expires_at, created_at, updated_at",
            )
            .bind(device_id.as_uuid())
            .bind(now)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
            row.as_ref().map(decode_pg_assignment).transpose()
        }
    }
}

async fn delete_assignment_if_generation(
    store: &DeviceStore,
    device_id: DeviceId,
    expected_generation: i64,
) -> Result<(), String> {
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if guard
                .bootstrap
                .assignments
                .get(&device_id)
                .is_some_and(|a| a.generation == expected_generation)
            {
                let _ = guard.bootstrap.assignments.remove(&device_id);
            }
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query(
                "DELETE FROM bootstrap_address_assignments WHERE device_id = $1 AND generation = $2",
            )
            .bind(device_id.as_uuid())
            .bind(expected_generation)
            .execute(pool)
            .await
            .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use tokio::sync::RwLock;

    #[derive(Debug, Default)]
    struct FakeWgBackend {
        fence: Arc<tokio::sync::Mutex<()>>,
        peers: Mutex<Vec<HostPeer>>,
        fail_set: Mutex<bool>,
        fail_remove: Mutex<bool>,
    }

    impl WireGuardHostBackend for FakeWgBackend {
        fn acquire_fence<'a>(
            &'a self,
            _interface: &'a str,
        ) -> BoxFuture<'a, Result<InterfaceFenceGuard, String>> {
            Box::pin(async move {
                let guard = Arc::clone(&self.fence).lock_owned().await;
                Ok(InterfaceFenceGuard {
                    _file: None,
                    _mem_guard: guard,
                })
            })
        }

        fn list_peers<'a>(
            &'a self,
            _interface: &'a str,
        ) -> BoxFuture<'a, Result<Vec<HostPeer>, String>> {
            Box::pin(async move { Ok(self.peers.lock().unwrap().clone()) })
        }

        fn set_peer<'a>(
            &'a self,
            _interface: &'a str,
            public_key: &'a str,
            allowed_ip: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            let public_key = public_key.to_owned();
            let allowed_ip = allowed_ip.to_owned();
            Box::pin(async move {
                if *self.fail_set.lock().unwrap() {
                    return Err("simulated wg set timeout".to_owned());
                }
                let mut guard = self.peers.lock().unwrap();
                guard.retain(|p| p.public_key != public_key);
                guard.push(HostPeer {
                    public_key,
                    allowed_ips: vec![allowed_ip],
                });
                Ok(())
            })
        }

        fn remove_peer<'a>(
            &'a self,
            _interface: &'a str,
            public_key: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            let public_key = public_key.to_owned();
            Box::pin(async move {
                if *self.fail_remove.lock().unwrap() {
                    return Err("simulated wg remove failure".to_owned());
                }
                self.peers
                    .lock()
                    .unwrap()
                    .retain(|p| p.public_key != public_key);
                Ok(())
            })
        }
    }

    fn test_public_config() -> PublicEnrollConfig {
        PublicEnrollConfig {
            bind_addr: "127.0.0.1:8444".parse().unwrap(),
            tls_files: None,
            origin: "https://enroll.example.test".to_owned(),
            endpoint: "198.51.100.10:51820".to_owned(),
            server_public_key_b64: STANDARD.encode([7u8; 32]),
            private_management_url: "https://100.64.0.1:8443".to_owned(),
            private_management_ips: vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))],
            wireguard_interface: Some("wg-test0".to_owned()),
        }
    }

    #[tokio::test]
    async fn concurrent_allocations_are_unique_and_keep_failed_removals_reserved() {
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let config = test_public_config();
        let reserved = mesh::management_reservations(Some(&config));
        let backend = Arc::new(FakeWgBackend::default());

        // Spawn 16 concurrent allocations and verify every device gets a unique IPv4 address
        // excluding the management IP 100.64.0.1 (RFC-0007-R1, R2, R3, R14).
        let mut handles = Vec::new();
        for idx in 0..16_u8 {
            let store = store.clone();
            let reserved = reserved.clone();
            handles.push(tokio::spawn(async move {
                let id = DeviceId::new();
                let key = STANDARD.encode([idx + 1; 32]);
                allocate_bootstrap_assignment(&store, id, &key, "id-sha", None, &reserved, &[])
                    .await
            }));
        }
        let mut assigned_ips = HashSet::new();
        let mut first = None;
        for handle in handles {
            let assignment = handle.await.unwrap().unwrap();
            assert_ne!(assignment.ipv4_cgnat, Ipv4Addr::new(100, 64, 0, 1));
            assert!(assigned_ips.insert(assignment.ipv4_cgnat));
            if first.is_none() {
                first = Some(assignment);
            }
        }
        let first = first.unwrap();

        // Provisioning promotes Pending -> Active once verified on host (RFC-0007-R7).
        provision_fenced_assignment(&store, backend.as_ref(), &config, first.device_id, 1)
            .await
            .unwrap();
        assert_eq!(
            load_assignment(&store, first.device_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            BootstrapAssignmentState::Active
        );

        // Failed unenroll removal keeps the assignment in Removing and the IP reserved (RFC-0007-R9, R15).
        *backend.fail_remove.lock().unwrap() = true;
        assert!(
            begin_device_unenroll_removal(&store, backend.as_ref(), Some(&config), first.device_id)
                .await
                .is_err()
        );
        let still_reserved = load_assignment(&store, first.device_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(still_reserved.state, BootstrapAssignmentState::Removing);

        // A new allocation must NOT reuse the Removing address.
        let extra = allocate_bootstrap_assignment(
            &store,
            DeviceId::new(),
            &STANDARD.encode([99u8; 32]),
            "id-extra",
            None,
            &reserved,
            &[],
        )
        .await
        .unwrap();
        assert_ne!(extra.ipv4_cgnat, first.ipv4_cgnat);

        // Once wg remove succeeds, reconciliation confirms peer absence and releases the address.
        *backend.fail_remove.lock().unwrap() = false;
        let summary = reconcile_bootstrap_peers(&store, backend.as_ref(), &config)
            .await
            .unwrap();
        assert_eq!(summary.released, 1);
        assert!(
            load_assignment(&store, first.device_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn legacy_mesh_import_preserves_addresses_and_flags_conflicts_without_reassignment() {
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let config = test_public_config();
        let backend = FakeWgBackend::default();

        let good_id = DeviceId::new();
        let conflict_id = DeviceId::new();
        {
            let DeviceStore::Memory(mem) = &store else {
                unreachable!();
            };
            let mut guard = mem.write().await;
            guard.mesh.nodes.insert(
                good_id,
                MeshNodeConfig {
                    device_id: good_id,
                    ipv4_cgnat: Ipv4Addr::new(100, 64, 0, 50),
                    ipv6_ula: None,
                    wireguard_pubkey: STANDARD.encode([10u8; 32]),
                    endpoints: vec![],
                    advertised_subnets: vec![],
                    magic_dns_label: "legacy-good".to_owned(),
                },
            );
            guard.mesh.nodes.insert(
                conflict_id,
                MeshNodeConfig {
                    device_id: conflict_id,
                    ipv4_cgnat: Ipv4Addr::new(100, 64, 0, 1), // collides with management IP!
                    ipv6_ula: None,
                    wireguard_pubkey: STANDARD.encode([11u8; 32]),
                    endpoints: vec![],
                    advertised_subnets: vec![],
                    magic_dns_label: "legacy-conflict".to_owned(),
                },
            );
        }

        let summary = reconcile_bootstrap_peers(&store, &backend, &config)
            .await
            .unwrap();
        assert_eq!(summary.imported, 1);
        assert_eq!(summary.conflicts, 2); // counted once on import and once on peer pass
        let good = load_assignment(&store, good_id).await.unwrap().unwrap();
        assert_eq!(good.ipv4_cgnat, Ipv4Addr::new(100, 64, 0, 50));
        assert_eq!(good.state, BootstrapAssignmentState::Active);

        let bad = load_assignment(&store, conflict_id).await.unwrap().unwrap();
        assert_eq!(bad.ipv4_cgnat, Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(bad.state, BootstrapAssignmentState::Conflict);
    }

    fn sign_recovery_request(
        origin: &str,
        challenge: &RecoveryChallengeResponse,
        device_id: DeviceId,
        wg_key: &str,
        key: &Ed25519KeyPair,
    ) -> RecoveryCompleteRequest {
        let msg = recovery_signing_message(
            origin,
            &challenge.challenge_id,
            &challenge.nonce_b64,
            device_id,
            wg_key,
        );
        RecoveryCompleteRequest {
            challenge_id: challenge.challenge_id.clone(),
            device_id,
            wireguard_pubkey_b64: wg_key.to_owned(),
            identity_pubkey_b64: STANDARD.encode(key.public_key().as_ref()),
            signature_b64: STANDARD.encode(key.sign(&msg).as_ref()),
        }
    }

    #[tokio::test]
    async fn challenge_authenticated_recovery_replays_stored_response_once_and_rejects_tampering() {
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let config = test_public_config();
        let reserved = mesh::management_reservations(Some(&config));
        let token = "secret-enroll-token-123";
        let code_hash = hash_token_hex(token);
        let device_id = DeviceId::new();
        let wg_key = STANDARD.encode([22u8; 32]);
        let signing_key = Ed25519KeyPair::from_seed_unchecked(&[33u8; 32]).unwrap();
        let identity_sha = sha256_fingerprint_hex(signing_key.public_key().as_ref());

        let DeviceStore::Memory(mem) = &store else {
            unreachable!();
        };
        mem.write().await.enrollment.codes.insert(
            "code-1".to_owned(),
            crate::enrollment::StoredEnrollmentCode {
                code_hash: code_hash.clone(),
                view: zorva_core::EnrollmentCodeView {
                    code_id: "code-1".to_owned(),
                    max_uses: 1,
                    used_count: 1,
                    default_pack_id: None,
                    created_by: "admin@test".to_owned(),
                    created_at: Utc::now(),
                    expires_at: Utc::now() + ChronoDuration::hours(1),
                    revoked_at: None,
                    compact_code: None,
                },
            },
        );

        let _ = allocate_bootstrap_assignment(
            &store,
            device_id,
            &wg_key,
            &identity_sha,
            Some(&code_hash),
            &reserved,
            &[],
        )
        .await
        .unwrap();

        let stored_resp = CsrEnrollResponse {
            enrollment: zorva_core::EnrollmentState::Enrolled,
            certificate: zorva_core::ClientCertBundle {
                serial_hex: "01".to_owned(),
                cert_pem: "CERT".to_owned(),
                ca_cert_pem: "CA".to_owned(),
                fingerprint_sha256: "ab".repeat(32),
                not_before: Utc::now(),
                not_after: Utc::now() + ChronoDuration::hours(24),
            },
            wireguard_bootstrap: None,
        };
        store_recovery_response(&store, device_id, &stored_resp)
            .await
            .unwrap();

        let ch1 = issue_recovery_challenge(&store, device_id, token)
            .await
            .unwrap();
        let ok_req = sign_recovery_request(&config.origin, &ch1, device_id, &wg_key, &signing_key);
        let recovered = complete_recovery_retry(&store, &config.origin, token, &ok_req)
            .await
            .unwrap();
        assert_eq!(recovered.certificate.fingerprint_sha256, "ab".repeat(32));

        // Replaying the same single-use challenge must fail.
        assert!(
            complete_recovery_retry(&store, &config.origin, token, &ok_req)
                .await
                .is_err()
        );

        // Wrong identity key must fail.
        let ch2 = issue_recovery_challenge(&store, device_id, token)
            .await
            .unwrap();
        let wrong_key = Ed25519KeyPair::from_seed_unchecked(&[44u8; 32]).unwrap();
        let bad_req = sign_recovery_request(&config.origin, &ch2, device_id, &wg_key, &wrong_key);
        assert!(
            complete_recovery_retry(&store, &config.origin, token, &bad_req)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn unknown_host_peer_subnet_and_live_route_conflict_are_rejected() {
        let store = DeviceStore::Memory(Arc::new(RwLock::new(crate::MemoryStore::default())));
        let config = test_public_config();
        let reserved = crate::mesh::management_reservations(Some(&config));
        let backend = Arc::new(FakeWgBackend::default());

        // Unknown peer covers the entire 100.64.0.0/24 subnet; allocator must skip to 100.64.1.0.
        let unknown_peers = vec![HostPeer {
            public_key: STANDARD.encode([99u8; 32]),
            allowed_ips: vec!["100.64.0.0/24".to_owned()],
        }];
        let assigned = allocate_bootstrap_assignment(
            &store,
            DeviceId::new(),
            &STANDARD.encode([10u8; 32]),
            "id-10",
            None,
            &reserved,
            &unknown_peers,
        )
        .await
        .expect("allocate outside /24");
        assert_eq!(assigned.ipv4_cgnat, Ipv4Addr::new(100, 64, 1, 0));

        // If another peer claims the assigned /32 on the host interface before fenced provisioning,
        // `provision_fenced_assignment` must fail without stealing the route.
        let squatter_key = STANDARD.encode([88u8; 32]);
        backend
            .set_peer("wg-test0", &squatter_key, "100.64.1.0/32")
            .await
            .unwrap();
        let err = provision_fenced_assignment(
            &store,
            backend.as_ref(),
            &config,
            assigned.device_id,
            assigned.generation,
        )
        .await
        .expect_err("must refuse overwriting live peer route");
        assert!(err.contains("already routes this address"));
        let host_peers = backend.list_peers("wg-test0").await.unwrap();
        assert!(host_peers.iter().any(|p| p.public_key == squatter_key
            && p.allowed_ips.iter().any(|ip| ip == "100.64.1.0/32")));
        assert!(
            !host_peers
                .iter()
                .any(|p| p.public_key == assigned.wireguard_pubkey)
        );
    }
}
