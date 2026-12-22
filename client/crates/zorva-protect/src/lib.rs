//! Endpoint protection engines shared by the Zorva agent and standalone EEP.
//!
//! Runs locally on Fedora Workstation (no cloud API required), exposing a Unix domain socket
//! control API for `eep-cli` and `eep-gui`, while enforcing:
//! - Malicious IP/CIDR blocking via `nftables` (`table inet eep`)
//! - Malicious FQDN & URL-host blocking via a local DNS filter (`systemd-resolved`)
//! - On-download file scanning (`inotify`) and restricted quarantine vault

pub mod auth;
pub mod deep_scan;
pub mod detection;
pub mod feed_store;
pub mod feeds;
pub mod fim;
pub mod fim_rpm;
pub mod hash_lists;
pub mod network;
pub mod recovery;
pub mod scanner;
pub mod store;
pub mod usb;
pub mod usb_readonly;
pub mod usbguard;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::Request;
use axum::extract::{ConnectInfo, Extension, Path as AxumPath, Query, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use clap::Parser;
use jiff::Timestamp;
use serde::Deserialize;
use tokio::sync::{RwLock, watch};
use tower::ServiceBuilder;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};
use uuid::Uuid;
use zorva_core::deep_scan::{HashListEntry, SignedHashList, verify_hash_list};
use zorva_core::protection::{
    AlertSeverity, CreateRuleRequest, CreateSnapshotRequest, DEFAULT_DATA_DIR,
    DEFAULT_DNS_LISTEN_ADDR, DEFAULT_LOCAL_SOCKET_PATH, DnsBypassProtectionRequest,
    EgressRulePreview, EngineHealth, EventKind, EventPage, FeedStats, IsolationRequest,
    PersistenceEntry, PolicyRule, ProblemDetails, ProcessNode, ProtectionStatus, QuarantineEntry,
    RestoreRequest, RollbackRestoreRequest, RollbackRestoreResponse, RuleAction, RuleKind,
    ScanReport, ScanRequest, ScanVerdict, SecurityEvent, ServiceStatus, SignedFeedBundleRequest,
    SnapshotRecord,
};
use zorva_core::{PolicyBundleError, PolicyKeyRing};
#[cfg(feature = "standalone")]
use zorva_ipc::legacy_protection::ApiClient;

use crate::auth::{AuthPolicy, PeerCreds, PolkitAction};
use crate::feed_store::{FeedStore, parse_verifying_key_hex};
use crate::feeds::{ThreatIndex, extract_url_host, normalize_fqdn, parse_ip_or_cidr};
use crate::hash_lists::{DEFAULT_HASH_LIST_DIR, HashListError, HashLists, read_local_lists};
use crate::network::{dns, nftables};
use crate::scanner::engine::scan_file_with_yara;
use crate::scanner::quarantine::{QuarantineError, delete_entry, quarantine_file, restore_entry};
use crate::scanner::watcher::{discover_download_dirs, run_download_watcher};
use crate::scanner::yara::YaraRuleSet;
use crate::store::{Store, StoreError};

/// Time between two reads of the local hash lists.
const HASH_LIST_RELOAD: Duration = Duration::from_secs(60);

/// Command-line and environment configuration for `eep-service`.
#[derive(Debug, Clone, Parser)]
#[command(version, about = "OpenHATOS EEP local endpoint service daemon")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "CLI feature flags for optional local protection engines"
)]
pub struct ServiceConfig {
    /// Unix domain socket path for local CLI/GUI IPC.
    #[arg(long, env = "EEP_SOCKET_PATH", default_value = DEFAULT_LOCAL_SOCKET_PATH)]
    pub socket: PathBuf,

    /// Octal permissions mode for the Unix domain socket (e.g., `0666` or `0660`).
    #[arg(long, env = "EEP_SOCKET_MODE", default_value = "0666", value_parser = parse_octal_mode)]
    pub socket_mode: u32,

    /// Enforce Polkit (`org.openhatos.eep.*`) authorization for privileged local operations.
    #[arg(long, env = "EEP_ENFORCE_POLKIT", default_value_t = false)]
    pub enforce_polkit: bool,

    /// Optional loopback TCP listen address (if set, listens on TCP instead of Unix socket).
    #[arg(long, env = "EEP_SERVICE_LISTEN")]
    pub listen: Option<SocketAddr>,

    /// Data directory for SQLite DB and quarantine vault.
    #[arg(long, env = "EEP_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
    pub data_dir: PathBuf,

    /// Directories to watch for newly downloaded files (auto-discovers `/home/*/Downloads` if empty).
    #[arg(long = "watch-dir", env = "EEP_WATCH_DIRS", value_delimiter = ',')]
    pub watch_dirs: Vec<PathBuf>,

    /// Folder with local hash lists (`*.toml`).
    #[arg(long, env = "ZORVA_HASH_LIST_DIR", default_value = DEFAULT_HASH_LIST_DIR)]
    pub hash_list_dir: PathBuf,

    /// Enable `nftables` outbound IP/CIDR blocking (`table inet eep`).
    #[arg(long, env = "EEP_ENABLE_NFTABLES", default_value_t = false)]
    pub enable_nftables: bool,

    #[arg(skip)]
    nftables_table: nftables::FirewallTable,

    /// Block direct outbound DNS (port 53), `DoT` (port 853), and public `DoH` (port 443) egress
    /// via `nftables` (exempting `eep-service`).
    #[arg(long, env = "EEP_BLOCK_DNS_BYPASS", default_value_t = false)]
    pub block_dns_bypass: bool,

    /// Enable local UDP DNS FQDN filter.
    #[arg(long, env = "EEP_ENABLE_DNS_FILTER", default_value_t = false)]
    pub enable_dns_filter: bool,

    /// Automatically manage `/etc/systemd/resolved.conf.d/99-eep.conf` when DNS filter is enabled.
    #[arg(long, env = "EEP_MANAGE_RESOLVED", default_value_t = false)]
    pub manage_resolved: bool,

    /// Local UDP address for the DNS filter.
    #[arg(long, env = "EEP_DNS_LISTEN", default_value = DEFAULT_DNS_LISTEN_ADDR)]
    pub dns_listen: SocketAddr,

    /// Upstream DNS resolver used for allowed queries.
    #[arg(long, env = "EEP_UPSTREAM_DNS", default_value = "1.1.1.1:53")]
    pub upstream_dns: SocketAddr,

    /// Enable on-download directory watcher and automatic quarantine.
    #[arg(long, env = "EEP_ENABLE_WATCHER", default_value_t = true)]
    pub enable_watcher: bool,

    /// Enable synchronous `fanotify` (`FAN_OPEN_EXEC_PERM`) on-access execution blocking.
    #[arg(long, env = "EEP_ENABLE_FANOTIFY", default_value_t = false)]
    pub enable_fanotify: bool,

    /// Deny execution when `fanotify` scanning times out or fails (default: fail-open).
    #[arg(long, env = "EEP_FANOTIFY_FAIL_CLOSED", default_value_t = false)]
    pub fanotify_fail_closed: bool,

    /// Allow execution in watched directories only when the SHA-256 is allowlisted.
    #[arg(long, env = "EEP_FANOTIFY_ALLOWLIST_REQUIRED", default_value_t = false)]
    pub fanotify_allowlist_required: bool,

    /// Record blocked verdicts without denying execution.
    #[arg(long, env = "EEP_FANOTIFY_AUDIT_ONLY", default_value_t = false)]
    pub fanotify_audit_only: bool,

    /// Maximum milliseconds allowed per `fanotify` scan before applying fail-open/closed policy.
    #[arg(long, env = "EEP_FANOTIFY_TIMEOUT_MS", default_value_t = 2000)]
    pub fanotify_timeout_ms: u64,

    /// Enable kernel process execution & parent-child lineage telemetry (`sched_process_*`).
    #[arg(long, env = "EEP_ENABLE_PROCESS_MONITOR", default_value_t = false)]
    pub enable_process_monitor: bool,

    /// Enable local per-process outbound network attribution (RFC-0009).
    #[arg(long, env = "EEP_ENABLE_NETWORK_ATTRIBUTION", default_value_t = false)]
    pub enable_network_attribution: bool,

    /// Extra debugger or JIT runtime names/paths exempted from injection/fileless alerts.
    #[arg(
        long = "injection-allowlist",
        env = "EEP_INJECTION_ALLOWLIST",
        value_delimiter = ','
    )]
    pub injection_allowlist: Vec<String>,

    /// Enable ransomware canary decoy files and entropy-burst detection.
    #[arg(long, env = "EEP_ENABLE_RANSOMWARE_GUARD", default_value_t = false)]
    pub enable_ransomware_guard: bool,

    /// Roots monitored for file integrity changes.
    #[arg(long = "fim-path", env = "EEP_FIM_PATHS", value_delimiter = ',')]
    pub fim_paths: Vec<PathBuf>,

    /// File integrity scan interval in seconds.
    #[arg(long, env = "EEP_FIM_INTERVAL_SECS", default_value_t = 60)]
    pub fim_interval_secs: u64,

    /// USB device policy mode (`audit`, `allowlist` or `read_only`).
    #[arg(long, env = "EEP_USB_MODE")]
    pub usb_mode: Option<String>,

    /// Permitted `VID:PID` identities for allowlist mode.
    #[arg(long, env = "EEP_USB_ALLOWLIST", value_delimiter = ',')]
    pub usb_allowlist: Vec<String>,

    /// USB device scan interval in seconds.
    #[arg(long, env = "EEP_USB_INTERVAL_SECS", default_value_t = 5)]
    pub usb_interval_secs: u64,

    /// Enable periodic Linux persistence foothold auditing (`systemd`, autostart, `cron`, `ld.so.preload`, `SSH`, shell profiles).
    #[arg(long, env = "EEP_ENABLE_PERSISTENCE_AUDITOR", default_value_t = false)]
    pub enable_persistence_auditor: bool,

    /// Interval in seconds between Linux persistence audit scans.
    #[arg(long, env = "EEP_PERSISTENCE_INTERVAL_SECS", default_value_t = 60)]
    pub persistence_interval_secs: u64,

    /// Directories in which to deploy ransomware canaries (defaults to `/home/*/{Documents,Desktop}`).
    #[arg(long = "canary-dir")]
    pub canary_dirs: Vec<PathBuf>,

    /// Source filesystem/subvolume path for Btrfs rollback snapshots.
    #[arg(long, env = "EEP_SNAPSHOT_SOURCE", default_value = "/home")]
    pub snapshot_source: PathBuf,

    /// Optional directory for snapshots on the source filesystem.
    #[arg(long, env = "EEP_SNAPSHOT_DIRECTORY")]
    pub snapshot_directory: Option<PathBuf>,

    /// Maximum number of retained Btrfs rollback snapshots.
    #[arg(long, env = "EEP_MAX_SNAPSHOTS", default_value_t = 24)]
    pub max_snapshots: usize,

    /// Allow fetching live online threat feeds (Feodo Tracker, `URLhaus`).
    #[arg(long, env = "EEP_ENABLE_ONLINE_FEEDS", default_value_t = false)]
    pub enable_online_feeds: bool,

    /// Optional hex-encoded 32-byte Ed25519 public key for verifying signed threat feed bundles.
    #[arg(long, env = "EEP_FEED_PUBLIC_KEY")]
    pub feed_public_key: Option<String>,

    /// Optional upstream Web API base URL (omitted in local-only mode).
    #[arg(long, env = "EEP_API_URL")]
    pub api_url: Option<String>,

    /// Interval in seconds between upstream API heartbeats when `api_url` is configured.
    #[arg(long, env = "EEP_SYNC_INTERVAL_SECS", default_value_t = 30)]
    pub sync_interval_secs: u64,

    /// Optional hostname override for this endpoint.
    #[arg(long, env = "EEP_HOSTNAME")]
    pub hostname: Option<String>,
}

impl ServiceConfig {
    /// Local-only settings for a protection engine embedded in another daemon.
    #[must_use]
    pub fn embedded(data_dir: PathBuf, hostname: String) -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_LOCAL_SOCKET_PATH),
            socket_mode: 0o660,
            enforce_polkit: true,
            listen: None,
            data_dir,
            hash_list_dir: PathBuf::from(DEFAULT_HASH_LIST_DIR),
            watch_dirs: Vec::new(),
            enable_nftables: false,
            nftables_table: nftables::FirewallTable::Zorva,
            block_dns_bypass: false,
            enable_dns_filter: false,
            manage_resolved: false,
            dns_listen: SocketAddr::from(([127, 0, 0, 55], 53)),
            upstream_dns: SocketAddr::from(([1, 1, 1, 1], 53)),
            enable_watcher: false,
            enable_fanotify: false,
            fanotify_fail_closed: false,
            fanotify_allowlist_required: false,
            fanotify_audit_only: false,
            fanotify_timeout_ms: 2000,
            enable_process_monitor: false,
            enable_network_attribution: false,
            injection_allowlist: Vec::new(),
            enable_ransomware_guard: false,
            enable_persistence_auditor: false,
            fim_paths: Vec::new(),
            fim_interval_secs: 60,
            usb_mode: None,
            usb_allowlist: Vec::new(),
            usb_interval_secs: 5,
            persistence_interval_secs: 60,
            canary_dirs: Vec::new(),
            snapshot_source: PathBuf::from("/home"),
            snapshot_directory: None,
            max_snapshots: 24,
            enable_online_feeds: false,
            feed_public_key: None,
            api_url: None,
            sync_interval_secs: 30,
            hostname: Some(hostname),
        }
    }
}

/// Structured RFC 9457 error response returned by `eep-service`.
#[derive(Debug)]
pub enum ServiceError {
    /// Invalid client input.
    BadRequest(String),
    /// Caller lacks Polkit or root authorization for the requested operation.
    Forbidden(String),
    /// Requested resource does not exist.
    NotFound(String),
    /// Request conflicts with current device snapshot or external `USBGuard` ownership.
    Conflict(String),
    /// Internal I/O or database failure.
    Internal(String),
}

impl IntoResponse for ServiceError {
    fn into_response(self) -> Response {
        let (status, title, detail) = match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, "Bad Request", msg),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, "Forbidden", msg),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, "Not Found", msg),
            Self::Conflict(msg) => (StatusCode::CONFLICT, "Conflict", msg),
            Self::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                msg,
            ),
        };
        let problem = ProblemDetails::new(status.as_u16(), title, detail);
        (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(problem),
        )
            .into_response()
    }
}

/// Delegates automatic isolation to the daemon that owns management connectivity.
pub trait AutomaticIsolation: std::fmt::Debug + Send + Sync {
    /// Isolates the host through the owning daemon.
    fn isolate<'a>(
        &'a self,
        protection: &'a ServiceState,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), ServiceError>> + Send + 'a>>;
}

/// Shared runtime state of the local endpoint service.
#[derive(Debug, Clone)]
pub struct ServiceState {
    inner: Arc<RwLock<InnerState>>,
    threats: Arc<RwLock<ThreatIndex>>,
    yara_rules: Arc<YaraRuleSet>,
    policy_generation: Arc<AtomicU64>,
    fanotify_active: Arc<AtomicBool>,
    process_monitor_active: Arc<AtomicBool>,
    fanotify_coverage_degraded: Arc<AtomicBool>,
    nftables_sync_lock: Arc<tokio::sync::Mutex<()>>,
    auth: AuthPolicy,
    feed_store: Option<FeedStore>,
    process_cache: Arc<RwLock<detection::process::ProcessLineageCache>>,
    network_attribution: Arc<network::attribution::NetworkAttributionCollector>,
    btrfs: Arc<recovery::btrfs::BtrfsManager>,
    store: Store,
    quarantine_dir: PathBuf,
    sample_folder: Arc<deep_scan::SampleFolder>,
    hash_list_dir: PathBuf,
    /// Local entries in use. The lock also puts all list updates in order.
    local_hash_entries: Arc<tokio::sync::Mutex<Vec<HashListEntry>>>,
    nftables_table: Option<nftables::FirewallTable>,
    automatic_isolation: Option<Arc<dyn AutomaticIsolation>>,
    local_dns_answers: Option<Arc<dyn dns::LocalDnsAnswers>>,
    online_feeds_enabled: bool,
    usb_policy: watch::Sender<Option<zorva_core::protection::UsbPolicyStatus>>,
    usb_policy_update_lock: Arc<tokio::sync::Mutex<()>>,
    usbguard_controller: usbguard::UsbGuardController,
    usbguard_backend: Arc<dyn usbguard::UsbGuardBackend>,
    usb_readonly_controller: usb_readonly::UsbReadOnlyController,
    usb_readonly_backend: Arc<dyn usb_readonly::UsbReadOnlyBackend>,
    usb_sysfs_root: PathBuf,
    #[cfg(feature = "standalone")]
    api_client: Option<ApiClient>,
    api_url: Option<String>,
}

#[derive(Debug)]
struct InnerState {
    endpoint_id: Uuid,
    hostname: String,
    os: String,
    protection_status: ProtectionStatus,
    management_exceptions: Vec<SocketAddr>,
    engine_health: EngineHealth,
    dns_bypass_protection: bool,
    dns_bypass_policy: Option<bool>,
    api_connected: bool,
    last_sync_at: Option<Timestamp>,
}

impl ServiceState {
    /// Initializes runtime state from [`ServiceConfig`].
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be opened or `api_url` is invalid.
    pub fn from_config(config: &ServiceConfig) -> Result<Self, Box<dyn std::error::Error>> {
        let store = Store::open(&config.data_dir.join("eep.db"))?;
        Self::with_store(config, store)
    }

    /// Initializes the protection runtime with the agent's open database.
    ///
    /// # Errors
    /// Returns an error if runtime configuration is invalid.
    pub fn with_store(
        config: &ServiceConfig,
        store: Store,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        #[cfg(feature = "standalone")]
        let api_client = config
            .api_url
            .as_deref()
            .filter(|url| !url.trim().is_empty())
            .map(ApiClient::new)
            .transpose()?;

        let quarantine_dir = config.data_dir.join("quarantine");
        let state = Self::build(config, store, quarantine_dir)?;

        #[cfg(feature = "standalone")]
        let state = Self {
            api_client,
            ..state
        };

        Ok(state)
    }

    /// Installs the unified daemon's automatic isolation handler.
    #[must_use]
    pub fn with_automatic_isolation(mut self, handler: Arc<dyn AutomaticIsolation>) -> Self {
        self.automatic_isolation = Some(handler);
        self
    }

    /// Answers managed local names through the protection filter's existing socket.
    #[must_use]
    pub fn with_local_dns_answers(mut self, answers: Arc<dyn dns::LocalDnsAnswers>) -> Self {
        self.local_dns_answers = Some(answers);
        self
    }

    async fn request_automatic_isolation(&self) {
        if let Some(handler) = &self.automatic_isolation {
            if let Err(error) = handler.isolate(self).await {
                warn!(?error, "automatic host isolation failed");
            }
        } else if matches!(self.nftables_table, Some(nftables::FirewallTable::Eep)) {
            let _ = self.set_isolation(true).await;
        } else {
            warn!("automatic host isolation is unavailable");
        }
    }

    /// Assigns the host daemon's device identity to the embedded engine.
    pub async fn set_endpoint_id(&self, id: Uuid) {
        self.inner.write().await.endpoint_id = id;
    }

    /// Creates an in-memory state backed by an ephemeral SQLite store (for unit tests).
    ///
    /// # Errors
    ///
    /// Returns an error if SQLite initialization fails.
    pub fn in_memory(
        config: &ServiceConfig,
        quarantine_dir: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let store = Store::open_in_memory()?;
        Self::build(config, store, quarantine_dir)
    }

    /// Creates state backed by an explicit store and `USBGuard` backend (for integration tests).
    ///
    /// # Errors
    ///
    /// Returns an error if database or initial policy loading fails.
    pub fn with_store_and_usbguard(
        config: &ServiceConfig,
        store: Store,
        usbguard_backend: Arc<dyn usbguard::UsbGuardBackend>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let quarantine_dir = config.data_dir.join("quarantine");
        Self::build_with_usbguard(config, store, quarantine_dir, usbguard_backend)
    }

    fn build(
        config: &ServiceConfig,
        store: Store,
        quarantine_dir: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::build_with_usbguard(
            config,
            store,
            quarantine_dir,
            Arc::new(usbguard::SystemUsbGuardBackend::default()),
        )
    }

    fn load_threats_and_feed_store(
        config: &ServiceConfig,
        store: &Store,
    ) -> Result<(ThreatIndex, Option<FeedStore>), Box<dyn std::error::Error>> {
        let mut threats = ThreatIndex::with_baseline();
        let existing_rules = store.list_rules()?;
        threats.apply_custom_rules(&existing_rules);

        let feed_store = match &config.feed_public_key {
            Some(hex_key) if !hex_key.trim().is_empty() => {
                let verifying_key = parse_verifying_key_hex(hex_key)?;
                let fs = FeedStore::new(config.data_dir.join("feeds"), verifying_key);
                match fs.load_last_known_good(&existing_rules, store) {
                    Ok(Some((loaded_index, meta))) => {
                        info!(
                            version = meta.active_version,
                            source = %meta.source,
                            "loaded verified threat feed snapshot"
                        );
                        threats = loaded_index;
                    }
                    Ok(None) => {}
                    Err(err) => {
                        warn!(error = %err, "failed to load verified feed snapshot; using baseline");
                    }
                }
                Some(fs)
            }
            _ => None,
        };
        Ok((threats, feed_store))
    }

    fn build_with_usbguard(
        config: &ServiceConfig,
        store: Store,
        quarantine_dir: PathBuf,
        usbguard_backend: Arc<dyn usbguard::UsbGuardBackend>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let hostname = config
            .hostname
            .clone()
            .or_else(|| std::env::var("HOSTNAME").ok())
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(|| "fedora-workstation".to_owned());

        let (mut threats, feed_store) = Self::load_threats_and_feed_store(config, &store)?;
        let local_hash_entries = read_local_lists(&config.hash_list_dir);
        threats.set_hash_lists(load_hash_lists(&store, local_hash_entries.clone()));

        let yara_rules = Arc::new(YaraRuleSet::load_from_dir(
            &config.data_dir.join("rules").join("yara"),
        ));

        let auth = if config.enforce_polkit {
            AuthPolicy::Polkit
        } else {
            AuthPolicy::Disabled
        };

        let btrfs = Arc::new(recovery::btrfs::BtrfsManager::new(
            config.snapshot_source.clone(),
            config
                .snapshot_directory
                .clone()
                .unwrap_or_else(|| config.data_dir.join("snapshots")),
            recovery::btrfs::RetentionPolicy {
                max_snapshots: config.max_snapshots,
                ..recovery::btrfs::RetentionPolicy::default()
            },
        ));
        let engine_health = EngineHealth {
            btrfs_rollback_available: btrfs.is_available(),
            ..EngineHealth::default()
        };

        let (
            usbguard_controller,
            usbguard_backend,
            usb_readonly_controller,
            usb_readonly_backend,
            usb_policy,
        ) = init_usb_enforcement_state(
            config,
            &store,
            usbguard_backend,
            Arc::new(usb_readonly::SystemUsbReadOnlyBackend::default()),
        )?;

        Ok(Self {
            inner: Arc::new(RwLock::new(InnerState {
                endpoint_id: Uuid::new_v4(),
                hostname,
                os: std::env::consts::OS.to_owned(),
                protection_status: ProtectionStatus::Protected,
                management_exceptions: Vec::new(),
                engine_health,
                dns_bypass_protection: config.block_dns_bypass,
                dns_bypass_policy: None,
                api_connected: false,
                last_sync_at: None,
            })),
            threats: Arc::new(RwLock::new(threats)),
            sample_folder: Arc::new(deep_scan::SampleFolder::new(
                config.data_dir.join("deep-scan"),
            )),
            hash_list_dir: config.hash_list_dir.clone(),
            local_hash_entries: Arc::new(tokio::sync::Mutex::new(local_hash_entries)),
            yara_rules,
            policy_generation: Arc::new(AtomicU64::new(1)),
            fanotify_active: Arc::new(AtomicBool::new(false)),
            process_monitor_active: Arc::new(AtomicBool::new(false)),
            fanotify_coverage_degraded: Arc::new(AtomicBool::new(false)),
            nftables_sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            auth,
            feed_store,
            process_cache: Arc::new(RwLock::new(detection::process::ProcessLineageCache::new())),
            network_attribution: Arc::new(network::attribution::NetworkAttributionCollector::new(
                config.enable_network_attribution,
            )),
            btrfs,
            store,
            quarantine_dir,
            nftables_table: config.enable_nftables.then_some(config.nftables_table),
            automatic_isolation: None,
            local_dns_answers: None,
            online_feeds_enabled: config.enable_online_feeds,
            usb_policy,
            usb_policy_update_lock: Arc::new(tokio::sync::Mutex::new(())),
            usbguard_controller,
            usbguard_backend,
            usb_readonly_controller,
            usb_readonly_backend,
            usb_sysfs_root: PathBuf::from("/sys/bus/usb/devices"),
            #[cfg(feature = "standalone")]
            api_client: None,
            api_url: config.api_url.clone().filter(|u| !u.trim().is_empty()),
        })
    }

    /// Overrides the `USBGuard` backend (for deterministic integration tests).
    #[must_use]
    pub fn with_usbguard_backend(mut self, backend: Arc<dyn usbguard::UsbGuardBackend>) -> Self {
        self.usbguard_backend = backend;
        self.reconcile_persisted_usb_policy();
        self
    }

    /// Overrides the USB read-only block-device backend (for deterministic integration tests).
    #[must_use]
    pub fn with_usb_readonly_backend(
        mut self,
        backend: Arc<dyn usb_readonly::UsbReadOnlyBackend>,
    ) -> Self {
        self.usb_readonly_backend = backend;
        self.reconcile_persisted_usb_policy();
        self
    }

    /// Overrides the sysfs USB root directory (for deterministic integration tests).
    #[must_use]
    pub fn with_usb_sysfs_root(mut self, root: PathBuf) -> Self {
        self.usb_sysfs_root = root;
        self.reconcile_persisted_usb_policy();
        self
    }

    fn reconcile_persisted_usb_policy(&self) {
        if let Ok(Some(saved)) = self.store.load_usb_policy()
            && saved.enforce
            && let Ok(normalized) = crate::usb::normalize_policy(&saved)
        {
            let outcome = if normalized.mode == "read_only" {
                let devices = crate::usb::scan_sysfs(&self.usb_sysfs_root).unwrap_or_default();
                self.usb_readonly_controller
                    .reconcile_live_state(self.usb_readonly_backend.as_ref(), &devices)
            } else {
                self.usbguard_controller
                    .reconcile_startup(self.usbguard_backend.as_ref())
            };
            let status = zorva_core::protection::UsbPolicyStatus {
                mode: normalized.mode,
                valid_mode: true,
                allowlist: normalized.allowlist,
                enforcement_active: outcome.active,
                enforcement_requested: true,
                enforcement_state: outcome.state,
                enforcement_note: outcome.note,
            };
            self.usb_policy.send_replace(Some(status));
        }
    }

    /// Authorizes a privileged [`PolkitAction`] for the incoming connection's peer credentials.
    async fn authorize(
        &self,
        action: PolkitAction,
        creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    ) -> Result<(), ServiceError> {
        self.auth
            .authorize(action, creds.map(|Extension(ConnectInfo(c))| c))
            .await
            .map_err(ServiceError::Forbidden)
    }

    /// Returns a snapshot of the current [`ServiceStatus`].
    pub async fn status(&self) -> ServiceStatus {
        let guard = self.inner.read().await;
        let feed_stats = self.threats.read().await.stats();
        let quarantined_count = self.store.quarantined_count().unwrap_or_default();

        let mut engine_health = guard.engine_health.clone();
        engine_health.fanotify_active = self.fanotify_active.load(Ordering::Relaxed);
        engine_health.process_monitor_active = self.process_monitor_active.load(Ordering::Relaxed);
        engine_health.fanotify_coverage_degraded = engine_health
            .fanotify_active
            .then(|| self.fanotify_coverage_degraded.load(Ordering::Relaxed));
        engine_health.network_attribution_active = self.network_attribution.is_active();
        engine_health.network_attribution_degraded = engine_health
            .network_attribution_active
            .then(|| self.network_attribution.is_degraded());

        ServiceStatus {
            endpoint_id: guard.endpoint_id,
            hostname: guard.hostname.clone(),
            os: guard.os.clone(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protection_status: guard.protection_status,
            engine_health,
            feed_stats,
            quarantined_count,
            api_connected: guard.api_connected,
            api_url: self.api_url.clone(),
            last_sync_at: guard.last_sync_at,
            active_alerts: Vec::new(),
            usb_policy: self.usb_policy.borrow().clone(),
        }
    }

    /// Updates local USB policy reporting or opt-in `USBGuard` allowlist enforcement.
    ///
    /// The caller must authorize the requesting local administrator before
    /// calling this method.
    ///
    /// # Errors
    ///
    /// Returns an error if validation, preview confirmation, or persistence fails.
    pub async fn update_usb_policy(
        &self,
        update: zorva_core::protection::UsbPolicyUpdate,
    ) -> Result<zorva_core::protection::UsbPolicyStatus, ServiceError> {
        use zorva_core::protection::{UsbPolicyStatus, UsbPolicyUpdate};
        let update = crate::usb::normalize_policy(&update).map_err(ServiceError::BadRequest)?;
        let _guard = self.usb_policy_update_lock.lock().await;

        let (
            enforcement_active,
            enforcement_requested,
            enforcement_state,
            enforcement_note,
            persist_enforce,
        ) = self.apply_usb_enforcement_transition(&update).await?;

        let stored = UsbPolicyUpdate {
            mode: update.mode.clone(),
            allowlist: update.allowlist.clone(),
            enforce: persist_enforce,
            confirm_snapshot_id: None,
            recovery_method: update.recovery_method,
        };
        self.store
            .save_usb_policy(&stored)
            .map_err(|error| ServiceError::Internal(error.to_string()))?;

        let status = UsbPolicyStatus {
            mode: update.mode,
            valid_mode: true,
            allowlist: update.allowlist,
            enforcement_active,
            enforcement_requested,
            enforcement_state,
            enforcement_note,
        };
        let changed = { self.usb_policy.borrow().as_ref() != Some(&status) };
        if changed {
            self.usb_policy.send_replace(Some(status.clone()));
        }
        Ok(status)
    }

    async fn apply_usb_enforcement_transition(
        &self,
        update: &zorva_core::protection::UsbPolicyUpdate,
    ) -> Result<
        (
            bool,
            bool,
            zorva_core::protection::UsbEnforcementState,
            Option<String>,
            bool,
        ),
        ServiceError,
    > {
        use zorva_core::protection::UsbEnforcementState;
        if update.enforce {
            let confirm_id = update.confirm_snapshot_id.as_deref().ok_or_else(|| {
                ServiceError::Conflict(
                    "enforcing USB policy requires a preview snapshot confirmation".to_owned(),
                )
            })?;
            let fresh_devices = {
                let root = self.usb_sysfs_root.clone();
                tokio::task::spawn_blocking(move || crate::usb::scan_sysfs(&root))
                    .await
                    .map_err(|error| {
                        ServiceError::Internal(format!("USB device scan task failed: {error}"))
                    })?
                    .map_err(|error| {
                        ServiceError::Internal(format!("USB device scan failed: {error}"))
                    })?
            };
            let current = self.usb_policy.borrow().clone();
            let fresh_preview = crate::usb::preview_policy(update, current, fresh_devices.clone())
                .map_err(ServiceError::BadRequest)?;
            if fresh_preview.snapshot_id != confirm_id {
                return Err(ServiceError::Conflict(
                    "USB devices or policy changed since preview; run preview again before confirming".to_owned(),
                ));
            }
            if !fresh_preview.affected_devices.is_empty() && update.recovery_method.is_none() {
                return Err(ServiceError::BadRequest(
                    "specify a recovery_method (such as ssh, serial, or local-console) when connected USB devices would be blocked or restricted".to_owned(),
                ));
            }
            let outcome = self.apply_enforced_mode(update, fresh_devices).await?;
            let persist = outcome.state != UsbEnforcementState::Conflict;
            return Ok((outcome.active, true, outcome.state, outcome.note, persist));
        }

        let was_enforcing = self
            .usb_policy
            .borrow()
            .as_ref()
            .is_some_and(|status| status.enforcement_requested || status.enforcement_active);
        if !was_enforcing {
            return Ok((false, false, UsbEnforcementState::Inactive, None, false));
        }
        let recovery = self.recover_all_usb_backends().await?;
        if recovery.conflict {
            Ok((
                false,
                false,
                UsbEnforcementState::Conflict,
                Some(recovery.message),
                false,
            ))
        } else if !recovery.restored {
            Ok((
                false,
                false,
                UsbEnforcementState::Degraded,
                Some(recovery.message),
                false,
            ))
        } else {
            Ok((false, false, UsbEnforcementState::Inactive, None, false))
        }
    }

    async fn apply_enforced_mode(
        &self,
        update: &zorva_core::protection::UsbPolicyUpdate,
        connected_devices: Vec<crate::usb::UsbDevice>,
    ) -> Result<usbguard::EnforcementOutcome, ServiceError> {
        if update.mode == "read_only" {
            let ug_controller = self.usbguard_controller.clone();
            let ug_backend = Arc::clone(&self.usbguard_backend);
            let _ = tokio::task::spawn_blocking(move || ug_controller.recover(ug_backend.as_ref()))
                .await;
            let ro_controller = self.usb_readonly_controller.clone();
            let ro_backend = Arc::clone(&self.usb_readonly_backend);
            tokio::task::spawn_blocking(move || {
                ro_controller.apply_readonly(ro_backend.as_ref(), &connected_devices)
            })
            .await
            .map_err(|error| {
                ServiceError::Internal(format!("USB read-only apply task failed: {error}"))
            })
        } else {
            let ro_controller = self.usb_readonly_controller.clone();
            let ro_backend = Arc::clone(&self.usb_readonly_backend);
            let _ = tokio::task::spawn_blocking(move || ro_controller.recover(ro_backend.as_ref()))
                .await;
            let controller = self.usbguard_controller.clone();
            let backend = Arc::clone(&self.usbguard_backend);
            let allowlist = update.allowlist.clone();
            tokio::task::spawn_blocking(move || {
                controller.apply_allowlist(backend.as_ref(), &allowlist)
            })
            .await
            .map_err(|error| ServiceError::Internal(format!("USBGuard apply task failed: {error}")))
        }
    }

    async fn recover_all_usb_backends(
        &self,
    ) -> Result<zorva_core::protection::UsbPolicyRecoveryResult, ServiceError> {
        let ug_controller = self.usbguard_controller.clone();
        let ug_backend = Arc::clone(&self.usbguard_backend);
        let ro_controller = self.usb_readonly_controller.clone();
        let ro_backend = Arc::clone(&self.usb_readonly_backend);
        tokio::task::spawn_blocking(move || {
            let ug = ug_controller.recover(ug_backend.as_ref());
            let ro = ro_controller.recover(ro_backend.as_ref());
            combine_usb_recovery(ug, ro)
        })
        .await
        .map_err(|error| ServiceError::Internal(format!("USB recovery task failed: {error}")))
    }

    /// Safely restores Zorva's recorded `USBGuard` state without touching foreign rules.
    ///
    /// # Errors
    ///
    /// Returns an error if persistence or the background recovery worker fails.
    pub async fn recover_usb_policy(
        &self,
    ) -> Result<zorva_core::protection::UsbPolicyRecoveryResult, ServiceError> {
        let _guard = self.usb_policy_update_lock.lock().await;
        let result = self.recover_all_usb_backends().await?;
        let current_status = self.usb_policy.borrow().clone();
        if result.restored
            && let Some(mut status) = current_status
        {
            status.enforcement_active = false;
            status.enforcement_requested = false;
            status.enforcement_state = result.enforcement_state;
            status.enforcement_note = None;
            let stored = zorva_core::protection::UsbPolicyUpdate {
                mode: status.mode.clone(),
                allowlist: status.allowlist.clone(),
                enforce: false,
                confirm_snapshot_id: None,
                recovery_method: None,
            };
            self.store
                .save_usb_policy(&stored)
                .map_err(|error| ServiceError::Internal(error.to_string()))?;
            self.usb_policy.send_replace(Some(status));
        } else if result.conflict
            && let Some(mut status) = current_status
        {
            status.enforcement_active = false;
            status.enforcement_state = zorva_core::protection::UsbEnforcementState::Conflict;
            status.enforcement_note = Some(result.message.clone());
            self.usb_policy.send_replace(Some(status));
        }
        Ok(result)
    }

    /// Previews local USB reporting or enforcement decisions without changing policy.
    ///
    /// # Errors
    ///
    /// Returns an error if the policy is invalid or the USB tree cannot be read.
    pub async fn preview_usb_policy(
        &self,
        update: zorva_core::protection::UsbPolicyUpdate,
    ) -> Result<zorva_core::protection::UsbPolicyPreview, ServiceError> {
        let current = self.usb_policy.borrow().clone();
        let root = self.usb_sysfs_root.clone();
        tokio::task::spawn_blocking(move || {
            let devices = crate::usb::scan_sysfs(&root).map_err(|error| {
                ServiceError::Internal(format!("USB device scan failed: {error}"))
            })?;
            crate::usb::preview_policy(&update, current, devices).map_err(ServiceError::BadRequest)
        })
        .await
        .map_err(|error| ServiceError::Internal(format!("USB preview task failed: {error}")))?
    }

    /// Sets the deep scan policy. The agent uploads nothing without a policy.
    pub fn set_deep_scan_policy(&self, policy: Option<&zorva_core::deep_scan::DeepScanPolicy>) {
        if self.sample_folder.set_policy(policy) {
            // A cached verdict hides the start of a program from the capture.
            self.policy_generation.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns the private folder for deep scan files.
    #[must_use]
    pub fn sample_folder(&self) -> &deep_scan::SampleFolder {
        &self.sample_folder
    }

    /// Returns the local database.
    #[must_use]
    pub const fn store(&self) -> &Store {
        &self.store
    }

    /// Returns the version of the hash list from this server, or 0.
    #[must_use]
    pub fn hash_list_version(&self, server: &str) -> u64 {
        match self.store.signed_hash_list_version(server) {
            Ok(found) => found.map_or(0, |(_, version)| version),
            Err(error) => {
                warn!(%error, "could not read the version of the signed hash list");
                0
            }
        }
    }

    /// Verifies the hash list of a server, saves it and then uses it.
    ///
    /// # Errors
    ///
    /// Returns [`HashListError`] if the document is not valid, is older than the document of
    /// the same server and tenant, or cannot be saved. The device then keeps its lists.
    pub async fn apply_signed_hash_list(
        &self,
        server: &str,
        keyring: &PolicyKeyRing,
        list: &SignedHashList,
    ) -> Result<(), HashListError> {
        let payload = verify_hash_list(keyring, list, 0)?;
        let local = self.local_hash_entries.lock().await;
        if let Some((tenant, last_accepted)) = self.store.signed_hash_list_version(server)?
            && tenant == payload.tenant_id
            && payload.version < last_accepted
        {
            return Err(PolicyBundleError::ReplayedSequence {
                sequence: payload.version,
                last_accepted,
            }
            .into());
        }
        self.store.save_signed_hash_list(server, &payload)?;
        self.use_hash_lists(HashLists::new(Some(&payload), local.clone()))
            .await;
        Ok(())
    }

    /// Deletes the hash list of the server. The local lists stay in effect.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the list cannot be deleted.
    pub async fn clear_signed_hash_list(&self) -> Result<(), StoreError> {
        let local = self.local_hash_entries.lock().await;
        self.store.delete_signed_hash_list()?;
        self.use_hash_lists(HashLists::new(None, local.clone()))
            .await;
        Ok(())
    }

    /// Returns the entry of the hash lists that applies to a hash.
    pub async fn hash_list_entry(
        &self,
        sha256: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<HashListEntry> {
        let threats = self.threats.read().await;
        threats.hash_lists().entry(sha256, now).cloned()
    }

    /// Reads the local list files again and uses their changes.
    async fn reload_local_hash_lists(&self) {
        let dir = self.hash_list_dir.clone();
        if let Ok(entries) = tokio::task::spawn_blocking(move || read_local_lists(&dir)).await {
            self.set_local_hash_entries(entries).await;
        }
    }

    /// Replaces the entries of the local list files.
    pub async fn set_local_hash_entries(&self, entries: Vec<HashListEntry>) {
        let mut local = self.local_hash_entries.lock().await;
        if *local == entries {
            return;
        }
        info!(entries = entries.len(), "local hash lists changed");
        self.use_hash_lists(load_hash_lists(&self.store, entries.clone()))
            .await;
        *local = entries;
    }

    async fn use_hash_lists(&self, lists: HashLists) {
        self.threats.write().await.set_hash_lists(lists);
        // The verdict cache must not keep results from before the change.
        self.policy_generation.fetch_add(1, Ordering::Relaxed);
    }

    /// Reads one page of unacknowledged events for a management server.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the page or cursor cannot be loaded.
    pub fn pending_event_page(
        &self,
        destination: &str,
        limit: usize,
    ) -> Result<EventPage, store::StoreError> {
        let cursor = self.store.event_sync_cursor(destination)?;
        self.store.list_events_after(cursor, limit)
    }

    /// Stores the acknowledged event cursor for a management server.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the cursor cannot be saved.
    pub fn acknowledge_event_page(
        &self,
        destination: &str,
        cursor: u64,
    ) -> Result<(), store::StoreError> {
        self.store.acknowledge_events(destination, cursor)
    }

    /// Synchronizes `nftables` sets with the current [`ThreatIndex`] and isolation state.
    pub async fn sync_nftables(&self) {
        let _ = self.sync_nftables_inner().await;
    }

    async fn sync_nftables_inner(&self) -> Result<(), nftables::NftError> {
        let _sync_guard = self.nftables_sync_lock.lock().await;
        self.sync_nftables_locked().await
    }

    async fn sync_nftables_locked(&self) -> Result<(), nftables::NftError> {
        let Some(table) = self.nftables_table else {
            return Ok(());
        };
        let (isolated, management, dns_bypass_enabled) = {
            let guard = self.inner.read().await;
            (
                guard.protection_status == ProtectionStatus::Isolated,
                guard.management_exceptions.clone(),
                guard
                    .dns_bypass_policy
                    .unwrap_or(guard.dns_bypass_protection),
            )
        };
        let isolation = match (isolated, table) {
            (true, nftables::FirewallTable::Eep) => nftables::IsolationMode::Legacy,
            (true, nftables::FirewallTable::Zorva) => {
                nftables::IsolationMode::Restricted(&management)
            }
            _ => nftables::IsolationMode::Off,
        };
        self.apply_firewall(table, isolation, dns_bypass_enabled)
            .await
    }

    async fn apply_firewall(
        &self,
        table: nftables::FirewallTable,
        isolation: nftables::IsolationMode<'_>,
        dns_bypass_enabled: bool,
    ) -> Result<(), nftables::NftError> {
        let (v4, v6, dns_bypass) = {
            let guard = self.threats.read().await;
            let bypass = dns_bypass_enabled.then(|| nftables::DnsBypassConfig {
                exempt_uid: nftables::current_effective_uid(),
                doh_ipv4: guard.effective_blocked_doh_ipv4(),
                doh_ipv6: guard.effective_blocked_doh_ipv6(),
            });
            (
                guard.effective_blocked_ipv4(),
                guard.effective_blocked_ipv6(),
                bypass,
            )
        };
        match nftables::apply_ruleset(table, &v4, &v6, isolation, dns_bypass.as_ref()).await {
            Ok(()) => {
                let mut guard = self.inner.write().await;
                guard.engine_health.nftables_active = true;
                guard.engine_health.dns_bypass_protection_active = dns_bypass_enabled;
                info!(
                    ipv4_count = v4.len(),
                    ipv6_count = v6.len(),
                    isolated = !matches!(isolation, nftables::IsolationMode::Off),
                    dns_bypass = dns_bypass_enabled,
                    "applied nftables ruleset"
                );
                Ok(())
            }
            Err(err) => {
                self.inner.write().await.engine_health.nftables_active = false;
                warn!(error = %err, "failed to apply nftables ruleset");
                Err(err)
            }
        }
    }

    /// Sends a heartbeat to the configured upstream Web API, if any.
    #[cfg(feature = "standalone")]
    pub async fn sync_once(&self) -> ServiceStatus {
        let Some(client) = &self.api_client else {
            return self.status().await;
        };

        let heartbeat = {
            let guard = self.inner.read().await;
            zorva_core::protection::EndpointHeartbeat {
                endpoint_id: guard.endpoint_id,
                hostname: guard.hostname.clone(),
                os: guard.os.clone(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                protection_status: guard.protection_status,
                active_alert_count: 0,
                reported_at: Timestamp::now(),
            }
        };

        match client.send_heartbeat(&heartbeat).await {
            Ok(_record) => {
                let mut guard = self.inner.write().await;
                guard.api_connected = true;
                guard.last_sync_at = Some(Timestamp::now());
            }
            Err(err) => {
                let mut guard = self.inner.write().await;
                guard.api_connected = false;
                warn!(error = %err, "upstream API heartbeat failed");
            }
        }

        self.status().await
    }

    /// Updates the local host isolation posture and re-applies `nftables`.
    pub async fn set_isolation(&self, isolated: bool) -> ServiceStatus {
        {
            let mut guard = self.inner.write().await;
            guard.protection_status = if isolated {
                ProtectionStatus::Isolated
            } else {
                ProtectionStatus::Protected
            };
        }
        self.sync_nftables().await;
        self.status().await
    }

    /// Changes isolation on the unified table and preserves the selected management endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the unified firewall is disabled or the kernel rejects the update.
    pub async fn set_unified_isolation(
        &self,
        isolated: bool,
        management: &[SocketAddr],
    ) -> Result<ServiceStatus, ServiceError> {
        let Some(table @ nftables::FirewallTable::Zorva) = self.nftables_table else {
            return Err(ServiceError::BadRequest(
                "host isolation requires the unified IP filter".to_owned(),
            ));
        };
        let _sync_guard = self.nftables_sync_lock.lock().await;
        let dns_bypass = {
            let guard = self.inner.read().await;
            guard
                .dns_bypass_policy
                .unwrap_or(guard.dns_bypass_protection)
        };
        let mode = if isolated {
            nftables::IsolationMode::Restricted(management)
        } else {
            nftables::IsolationMode::Off
        };
        self.apply_firewall(table, mode, dns_bypass)
            .await
            .map_err(|err| ServiceError::Internal(err.to_string()))?;
        {
            let mut guard = self.inner.write().await;
            guard.management_exceptions.clear();
            if isolated {
                guard.management_exceptions.extend_from_slice(management);
            }
            guard.protection_status = if isolated {
                ProtectionStatus::Isolated
            } else {
                ProtectionStatus::Protected
            };
        }
        Ok(self.status().await)
    }

    /// Enables or disables `nftables` DNS bypass protection (rogue DNS, `DoT`, and `DoH` blocking).
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::BadRequest`] if `enabled` is `true` while `nftables` is disabled,
    /// or [`ServiceError::Internal`] if applying the updated `nftables` ruleset fails.
    pub async fn set_dns_bypass_protection(
        &self,
        enabled: bool,
    ) -> Result<ServiceStatus, ServiceError> {
        let _sync_guard = self.nftables_sync_lock.lock().await;
        let prev = {
            let mut guard = self.inner.write().await;
            if guard.dns_bypass_policy.is_some() {
                return Err(ServiceError::Forbidden(
                    "DNS bypass protection is set by device policy".to_owned(),
                ));
            }
            if enabled && self.nftables_table.is_none() {
                return Err(ServiceError::BadRequest(
                    "cannot enable DNS bypass protection when nftables is disabled".to_owned(),
                ));
            }
            std::mem::replace(&mut guard.dns_bypass_protection, enabled)
        };
        if let Err(err) = self.sync_nftables_locked().await {
            self.inner.write().await.dns_bypass_protection = prev;
            return Err(ServiceError::Internal(err.to_string()));
        }
        Ok(self.status().await)
    }

    /// Reconciles the device policy for DNS bypass protection. Clearing the policy
    /// restores the local setting.
    ///
    /// # Errors
    /// Returns an error if the setting requires an inactive firewall or cannot be applied.
    pub async fn set_dns_bypass_policy(&self, policy: Option<bool>) -> Result<(), ServiceError> {
        let _sync_guard = self.nftables_sync_lock.lock().await;
        {
            let mut guard = self.inner.write().await;
            if guard.dns_bypass_policy == policy
                && (guard.engine_health.nftables_active || self.nftables_table.is_none())
            {
                return Ok(());
            }
            guard.dns_bypass_policy = policy;
        }
        // Keep the policy in force even if the firewall is temporarily unavailable.
        if policy == Some(true) && self.nftables_table.is_none() {
            return Err(ServiceError::BadRequest(
                "DNS bypass policy requires the unified IP filter".to_owned(),
            ));
        }
        if self.nftables_table.is_some()
            && let Err(err) = self.sync_nftables_locked().await
        {
            // The ruleset update is atomic. Keep the desired policy and retry on reconciliation.
            return Err(ServiceError::Internal(err.to_string()));
        }
        Ok(())
    }

    /// Reloads custom policy rules from SQLite into [`ThreatIndex`] and re-applies `nftables`.
    async fn reload_rules(&self) -> Result<(), ServiceError> {
        let rules = self
            .store
            .list_rules()
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        self.threats.write().await.apply_custom_rules(&rules);
        self.policy_generation.fetch_add(1, Ordering::Relaxed);
        self.sync_nftables().await;
        Ok(())
    }
}

/// Joins the saved server list with local entries.
fn load_hash_lists(store: &Store, local: Vec<HashListEntry>) -> HashLists {
    let signed = store.signed_hash_list().unwrap_or_else(|error| {
        warn!(%error, "could not read the signed hash list");
        None
    });
    HashLists::new(signed.as_ref(), local)
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    #[serde(default = "default_event_limit")]
    limit: usize,
}

#[derive(Debug, Deserialize)]
struct EventFeedQuery {
    #[serde(default)]
    after: Option<u64>,
    #[serde(default = "default_event_limit")]
    limit: usize,
}

const fn default_event_limit() -> usize {
    50
}

/// Builds the Axum router for the local service daemon.
pub fn build_router(state: ServiceState) -> Router {
    let routes = protection_routes()
        .merge(desktop_read_routes())
        .route("/status", get(get_status))
        .route("/isolation", post(post_isolation))
        .route("/network/dns-bypass", post(post_dns_bypass));
    #[cfg(feature = "standalone")]
    let routes = routes.route("/sync", post(post_sync));

    with_protection_limits(
        Router::new()
            .route("/healthz", get(healthz))
            .nest("/api/v1", routes.with_state(state)),
    )
}

/// Returns the base protection router and desktop read router.
/// The host must authorize the desktop read router before mounting it.
pub fn embedded_routers(state: ServiceState) -> (Router, Router) {
    let reads = with_protection_limits(desktop_read_routes().with_state(state.clone()));
    let base = with_protection_limits(
        protection_routes()
            .route("/network/dns-bypass", post(post_dns_bypass))
            .route_layer(middleware::from_fn(require_embedded_root))
            .route("/status", get(get_embedded_status))
            .with_state(state),
    );
    (base, reads)
}

async fn get_embedded_status(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerCreds>>>,
) -> Json<ServiceStatus> {
    let mut status = state.status().await;
    if peer.is_none_or(|Extension(peer)| peer.0.uid != 0) {
        status.active_alerts.clear();
        status.engine_health.watched_dirs.clear();
    }
    Json(status)
}

async fn require_embedded_root(request: Request, next: Next) -> Response {
    if request
        .extensions()
        .get::<ConnectInfo<PeerCreds>>()
        .is_none_or(|peer| peer.0.uid != 0)
    {
        return ServiceError::Forbidden(
            "protection operation requires a root Unix peer".to_owned(),
        )
        .into_response();
    }
    next.run(request).await
}

fn with_protection_limits(router: Router) -> Router {
    router.layer(
        ServiceBuilder::new()
            .layer(TraceLayer::new_for_http())
            .layer(RequestBodyLimitLayer::new(1024 * 1024))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                Duration::from_secs(60),
            )),
    )
}

fn desktop_read_routes() -> Router<ServiceState> {
    Router::new()
        .route("/events", get(get_events))
        .route("/quarantine", get(get_quarantine))
        .route("/rules", get(get_rules))
}

fn protection_routes() -> Router<ServiceState> {
    Router::new()
        .route("/events/feed", get(get_events_feed))
        .route("/processes", get(get_processes))
        .route("/quarantine/{id}/restore", post(post_restore))
        .route("/quarantine/{id}", delete(delete_quarantine))
        .route("/scan", post(post_scan))
        .route("/rules", post(post_rule))
        .route("/rules/preview", post(post_rule_preview))
        .route("/usb-policy", post(post_usb_policy))
        .route("/usb-policy/preview", post(post_usb_policy_preview))
        .route("/usb-policy/recover", post(post_usb_policy_recover))
        .route("/rules/{id}", delete(delete_rule))
        .route("/feeds/update", post(post_feeds_update))
        .route("/feeds/bundle", post(post_feed_bundle))
        .route(
            "/rollback/snapshots",
            get(get_snapshots).post(post_snapshot),
        )
        .route("/rollback/restore", post(post_rollback_restore))
        .route("/persistence", get(get_persistence))
}

async fn healthz() -> &'static str {
    "ok"
}

async fn get_status(State(state): State<ServiceState>) -> Json<ServiceStatus> {
    Json(state.status().await)
}

type UsbEnforcementInitState = (
    usbguard::UsbGuardController,
    Arc<dyn usbguard::UsbGuardBackend>,
    usb_readonly::UsbReadOnlyController,
    Arc<dyn usb_readonly::UsbReadOnlyBackend>,
    watch::Sender<Option<zorva_core::protection::UsbPolicyStatus>>,
);

fn combine_usb_recovery(
    ug: zorva_core::protection::UsbPolicyRecoveryResult,
    ro: zorva_core::protection::UsbPolicyRecoveryResult,
) -> zorva_core::protection::UsbPolicyRecoveryResult {
    use zorva_core::protection::{UsbEnforcementState, UsbPolicyRecoveryResult};
    let conflict = ug.conflict || ro.conflict;
    let restored = ug.restored && ro.restored;
    let enforcement_state = if conflict {
        UsbEnforcementState::Conflict
    } else if !restored {
        UsbEnforcementState::Degraded
    } else {
        UsbEnforcementState::Inactive
    };
    let message = if conflict {
        [
            ug.conflict.then_some(ug.message),
            ro.conflict.then_some(ro.message),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("; ")
    } else if !restored {
        [
            (!ug.restored).then_some(ug.message),
            (!ro.restored).then_some(ro.message),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("; ")
    } else {
        format!("{} {}", ug.message, ro.message)
    };
    UsbPolicyRecoveryResult {
        restored,
        conflict,
        enforcement_state,
        message,
    }
}

fn init_usb_enforcement_state(
    config: &ServiceConfig,
    store: &Store,
    usbguard_backend: Arc<dyn usbguard::UsbGuardBackend>,
    usb_readonly_backend: Arc<dyn usb_readonly::UsbReadOnlyBackend>,
) -> Result<UsbEnforcementInitState, Box<dyn std::error::Error>> {
    let usbguard_controller = usbguard::UsbGuardController::new(config.data_dir.join("usbguard"));
    let usb_readonly_controller =
        usb_readonly::UsbReadOnlyController::new(config.data_dir.join("usb-readonly"));
    let (usb_policy, _) = watch::channel(initial_usb_policy(
        config,
        store,
        &usbguard_controller,
        usbguard_backend.as_ref(),
        &usb_readonly_controller,
        usb_readonly_backend.as_ref(),
    )?);
    Ok((
        usbguard_controller,
        usbguard_backend,
        usb_readonly_controller,
        usb_readonly_backend,
        usb_policy,
    ))
}

fn initial_usb_policy(
    config: &ServiceConfig,
    store: &Store,
    usbguard_controller: &usbguard::UsbGuardController,
    usbguard_backend: &dyn usbguard::UsbGuardBackend,
    usb_readonly_controller: &usb_readonly::UsbReadOnlyController,
    usb_readonly_backend: &dyn usb_readonly::UsbReadOnlyBackend,
) -> Result<Option<zorva_core::protection::UsbPolicyStatus>, Box<dyn std::error::Error>> {
    use zorva_core::protection::{UsbEnforcementState, UsbPolicyStatus};
    if let Some(saved) = store.load_usb_policy()? {
        let saved = crate::usb::normalize_policy(&saved).map_err(std::io::Error::other)?;
        if saved.enforce {
            let outcome = if saved.mode == "read_only" {
                let devices =
                    crate::usb::scan_sysfs(Path::new("/sys/bus/usb/devices")).unwrap_or_default();
                usb_readonly_controller.reconcile_live_state(usb_readonly_backend, &devices)
            } else {
                usbguard_controller.reconcile_startup(usbguard_backend)
            };
            Ok(Some(UsbPolicyStatus {
                mode: saved.mode,
                valid_mode: true,
                allowlist: saved.allowlist,
                enforcement_active: outcome.active,
                enforcement_requested: true,
                enforcement_state: outcome.state,
                enforcement_note: outcome.note,
            }))
        } else {
            Ok(Some(UsbPolicyStatus {
                mode: saved.mode,
                valid_mode: true,
                allowlist: saved.allowlist,
                enforcement_active: false,
                enforcement_requested: false,
                enforcement_state: UsbEnforcementState::Inactive,
                enforcement_note: None,
            }))
        }
    } else {
        Ok(config.usb_mode.as_ref().map(|mode| UsbPolicyStatus {
            mode: mode.clone(),
            valid_mode: mode.trim().eq_ignore_ascii_case("off")
                || crate::usb::UsbMode::parse(mode).is_some(),
            allowlist: config.usb_allowlist.clone(),
            enforcement_active: false,
            enforcement_requested: false,
            enforcement_state: UsbEnforcementState::Inactive,
            enforcement_note: None,
        }))
    }
}

async fn post_usb_policy(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(update): Json<zorva_core::protection::UsbPolicyUpdate>,
) -> Result<Json<zorva_core::protection::UsbPolicyStatus>, ServiceError> {
    if creds.is_none() {
        return Err(ServiceError::Forbidden(
            "USB policy changes require a Unix socket connection".to_owned(),
        ));
    }
    state.authorize(PolkitAction::ManagePolicy, creds).await?;
    state.update_usb_policy(update).await.map(Json)
}

async fn post_usb_policy_preview(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(update): Json<zorva_core::protection::UsbPolicyUpdate>,
) -> Result<Json<zorva_core::protection::UsbPolicyPreview>, ServiceError> {
    if creds.is_none() {
        return Err(ServiceError::Forbidden(
            "USB policy previews require a Unix socket connection".to_owned(),
        ));
    }
    state.authorize(PolkitAction::ManagePolicy, creds).await?;
    state.preview_usb_policy(update).await.map(Json)
}

async fn post_usb_policy_recover(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
) -> Result<Json<zorva_core::protection::UsbPolicyRecoveryResult>, ServiceError> {
    if creds.is_none() {
        return Err(ServiceError::Forbidden(
            "USB policy recovery requires a Unix socket connection".to_owned(),
        ));
    }
    state.authorize(PolkitAction::ManagePolicy, creds).await?;
    state.recover_usb_policy().await.map(Json)
}

#[cfg(feature = "standalone")]
async fn post_sync(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
) -> Result<Json<ServiceStatus>, ServiceError> {
    state.authorize(PolkitAction::TriggerSync, creds).await?;
    Ok(Json(state.sync_once().await))
}

async fn post_isolation(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(payload): Json<IsolationRequest>,
) -> Result<Json<ServiceStatus>, ServiceError> {
    state
        .authorize(PolkitAction::ManageIsolation, creds)
        .await?;
    Ok(Json(state.set_isolation(payload.isolated).await))
}

async fn post_dns_bypass(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(payload): Json<DnsBypassProtectionRequest>,
) -> Result<Json<ServiceStatus>, ServiceError> {
    state.authorize(PolkitAction::ManageNetwork, creds).await?;
    Ok(Json(
        state.set_dns_bypass_protection(payload.enabled).await?,
    ))
}

async fn get_events(
    State(state): State<ServiceState>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<Vec<SecurityEvent>>, ServiceError> {
    let events = state
        .store
        .list_events(query.limit)
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(events))
}

async fn get_events_feed(
    State(state): State<ServiceState>,
    Query(query): Query<EventFeedQuery>,
) -> Result<Json<EventPage>, ServiceError> {
    let page = match query.after {
        Some(after) => state.store.list_events_after(after, query.limit),
        None => Ok(EventPage {
            events: Vec::new(),
            next_cursor: state
                .store
                .latest_event_cursor()
                .map_err(|e| ServiceError::Internal(e.to_string()))?,
        }),
    }
    .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(page))
}

async fn get_processes(
    State(state): State<ServiceState>,
    Query(query): Query<EventsQuery>,
) -> Json<Vec<ProcessNode>> {
    let snapshot = state.process_cache.read().await.snapshot(query.limit);
    Json(snapshot)
}

async fn get_snapshots(
    State(state): State<ServiceState>,
) -> Result<Json<Vec<SnapshotRecord>>, ServiceError> {
    let btrfs = Arc::clone(&state.btrfs);
    let snaps = tokio::task::spawn_blocking(move || btrfs.list_snapshots())
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(ServiceError::Internal)?;
    Ok(Json(snaps))
}

async fn get_persistence(
    State(state): State<ServiceState>,
) -> Result<Json<Vec<PersistenceEntry>>, ServiceError> {
    let entries = state
        .store
        .list_persistence_baseline()
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(entries))
}

async fn post_snapshot(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(payload): Json<CreateSnapshotRequest>,
) -> Result<Json<SnapshotRecord>, ServiceError> {
    state.authorize(PolkitAction::ManageRollback, creds).await?;
    let btrfs = Arc::clone(&state.btrfs);
    let record = tokio::task::spawn_blocking(move || btrfs.create_snapshot(payload.reason))
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(ServiceError::BadRequest)?;
    Ok(Json(record))
}

async fn post_rollback_restore(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(payload): Json<RollbackRestoreRequest>,
) -> Result<Json<RollbackRestoreResponse>, ServiceError> {
    state.authorize(PolkitAction::ManageRollback, creds).await?;
    let btrfs = Arc::clone(&state.btrfs);
    let snapshot_id = payload.snapshot_id.clone();
    let target_path = PathBuf::from(&payload.target_path);
    let res = tokio::task::spawn_blocking(move || btrfs.restore_file(&snapshot_id, &target_path))
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(ServiceError::BadRequest)?;

    let event = SecurityEvent {
        network_src_ip: None,
        file_sha256: None,
        execution_outcome: None,
        id: Uuid::new_v4(),
        kind: EventKind::FileRestored,
        mitre_techniques: zorva_core::protection::event_techniques(EventKind::FileRestored),
        severity: AlertSeverity::Medium,
        summary: format!(
            "Rolled back `{}` from Btrfs snapshot `{}`",
            res.restored_path, res.snapshot_id
        ),
        target: res.restored_path.clone(),
        rule_name: Some("btrfs_rollback".to_owned()),
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = state.store.insert_event(&event);
    Ok(Json(res))
}

async fn get_quarantine(
    State(state): State<ServiceState>,
) -> Result<Json<Vec<QuarantineEntry>>, ServiceError> {
    let entries = state
        .store
        .list_quarantine()
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(entries))
}

async fn post_restore(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    AxumPath(id): AxumPath<Uuid>,
    Json(payload): Json<RestoreRequest>,
) -> Result<Json<QuarantineEntry>, ServiceError> {
    state
        .authorize(PolkitAction::ManageQuarantine, creds)
        .await?;
    let existing = state
        .store
        .get_quarantine(id)
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .ok_or_else(|| ServiceError::NotFound(format!("quarantine entry `{id}` not found")))?;

    // Add SHA-256 allowlist rule BEFORE restoring so the download watcher won't re-quarantine it.
    if payload.allowlist_hash {
        state.authorize(PolkitAction::ManagePolicy, creds).await?;
        let allow_rule = PolicyRule {
            id: Uuid::new_v4(),
            kind: RuleKind::Sha256,
            value: existing.sha256.clone(),
            action: RuleAction::Allow,
            reason: Some(format!("Restored from quarantine ({id})")),
            created_at: Timestamp::now(),
        };
        state
            .store
            .insert_rule(&allow_rule)
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        state.reload_rules().await?;
    }

    let store = state.store.clone();
    let restored = tokio::task::spawn_blocking(move || restore_entry(id, &store))
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(|err| match err {
            QuarantineError::NotFound(missing) => {
                ServiceError::NotFound(format!("quarantine entry `{missing}` not found"))
            }
            other => ServiceError::Internal(other.to_string()),
        })?;

    Ok(Json(restored))
}

async fn delete_quarantine(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    AxumPath(id): AxumPath<Uuid>,
) -> Result<StatusCode, ServiceError> {
    state
        .authorize(PolkitAction::ManageQuarantine, creds)
        .await?;
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || delete_entry(id, &store))
        .await
        .map_err(|e| ServiceError::Internal(e.to_string()))?
        .map_err(|err| match err {
            QuarantineError::NotFound(missing) => {
                ServiceError::NotFound(format!("quarantine entry `{missing}` not found"))
            }
            other => ServiceError::Internal(other.to_string()),
        })?;

    Ok(StatusCode::NO_CONTENT)
}

async fn post_scan(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(req): Json<ScanRequest>,
) -> Result<Json<ScanReport>, ServiceError> {
    if req.quarantine_if_malicious {
        state
            .authorize(PolkitAction::ManageQuarantine, creds)
            .await?;
    }
    let path = PathBuf::from(&req.path);
    if !path.is_file() {
        return Err(ServiceError::BadRequest(format!(
            "path `{}` is not a readable regular file",
            req.path
        )));
    }

    let snapshot = state.threats.read().await.clone();
    let yara = Arc::clone(&state.yara_rules);
    let mut report =
        tokio::task::spawn_blocking(move || scan_file_with_yara(&path, &snapshot, &yara))
            .await
            .map_err(|e| ServiceError::Internal(e.to_string()))?
            .map_err(|e| ServiceError::Internal(format!("scan failed: {e}")))?;

    if let Some(event) = scanner::package_exception_event(&report)
        && let Err(error) = state.store.insert_event(&event)
    {
        warn!(%error, "could not record a hash list exception");
    }
    if report.verdict == ScanVerdict::Malicious {
        scanner::record_detection(&state.store, &report, "on-demand scan").map_err(|error| {
            ServiceError::Internal(format!("could not record scan detection: {error}"))
        })?;
    }

    if report.verdict == ScanVerdict::Malicious && req.quarantine_if_malicious {
        let q_dir = state.quarantine_dir.clone();
        let store = state.store.clone();
        let report_clone = report.clone();
        let entry =
            tokio::task::spawn_blocking(move || quarantine_file(&q_dir, &report_clone, &store))
                .await
                .map_err(|e| ServiceError::Internal(e.to_string()))?
                .map_err(|e| ServiceError::Internal(e.to_string()))?;
        report.quarantined_id = Some(entry.id);
    }

    Ok(Json(report))
}

async fn get_rules(
    State(state): State<ServiceState>,
) -> Result<Json<Vec<PolicyRule>>, ServiceError> {
    let rules = state
        .store
        .list_rules()
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok(Json(rules))
}

async fn post_rule(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(req): Json<CreateRuleRequest>,
) -> Result<(StatusCode, Json<PolicyRule>), ServiceError> {
    state.authorize(PolkitAction::ManagePolicy, creds).await?;
    let normalized = validate_rule_value(req.kind, &req.value)?;
    let rule = PolicyRule {
        id: Uuid::new_v4(),
        kind: req.kind,
        value: normalized,
        action: req.action,
        reason: req.reason,
        created_at: Timestamp::now(),
    };
    state
        .store
        .insert_rule(&rule)
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    state.reload_rules().await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

async fn post_rule_preview(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(req): Json<CreateRuleRequest>,
) -> Result<Json<EgressRulePreview>, ServiceError> {
    state.authorize(PolkitAction::ManagePolicy, creds).await?;
    let normalized = validate_rule_value(req.kind, &req.value)?;
    let active_processes = state.process_cache.read().await.snapshot(256);
    let preview = network::attribution::preview_egress_rule(
        req.kind,
        &normalized,
        req.action,
        &active_processes,
    );
    Ok(Json(preview))
}

async fn delete_rule(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    AxumPath(id): AxumPath<Uuid>,
) -> Result<StatusCode, ServiceError> {
    state.authorize(PolkitAction::ManagePolicy, creds).await?;
    let removed = state
        .store
        .delete_rule(id)
        .map_err(|e| ServiceError::Internal(e.to_string()))?;
    if !removed {
        return Err(ServiceError::NotFound(format!("rule `{id}` not found")));
    }
    state.reload_rules().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn post_feeds_update(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
) -> Result<Json<FeedStats>, ServiceError> {
    state.authorize(PolkitAction::UpdateFeeds, creds).await?;
    let feed_stats = {
        let mut guard = state.threats.write().await;
        guard.load_baseline();
        if state.online_feeds_enabled {
            guard.refresh_online_feeds().await
        } else {
            guard.stats()
        }
    };
    state.policy_generation.fetch_add(1, Ordering::Relaxed);
    state.sync_nftables().await;

    let event = SecurityEvent {
        network_src_ip: None,
        file_sha256: None,
        execution_outcome: None,
        id: Uuid::new_v4(),
        kind: EventKind::FeedUpdated,
        mitre_techniques: zorva_core::protection::event_techniques(EventKind::FeedUpdated),
        severity: AlertSeverity::Low,
        summary: format!(
            "Threat feeds updated ({} IPs, {} FQDNs, {} hashes)",
            feed_stats.blocked_ips, feed_stats.blocked_fqdns, feed_stats.blocked_hashes
        ),
        target: "threat_feeds".to_owned(),
        rule_name: None,
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = state.store.insert_event(&event);
    Ok(Json(feed_stats))
}

async fn post_feed_bundle(
    State(state): State<ServiceState>,
    creds: Option<Extension<ConnectInfo<PeerCreds>>>,
    Json(req): Json<SignedFeedBundleRequest>,
) -> Result<Json<FeedStats>, ServiceError> {
    state.authorize(PolkitAction::UpdateFeeds, creds).await?;
    let Some(feed_store) = &state.feed_store else {
        return Err(ServiceError::BadRequest(
            "signed threat feed verification key is not configured".to_owned(),
        ));
    };

    let (meta, feed_stats) = {
        let mut guard = state.threats.write().await;
        let custom_rules = state
            .store
            .list_rules()
            .map_err(|e| ServiceError::Internal(e.to_string()))?;
        let meta = feed_store
            .apply_signed_bundle(
                req.payload.as_bytes(),
                &req.signature,
                &mut guard,
                &custom_rules,
                &state.store,
            )
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        (meta, guard.stats())
    };
    state.policy_generation.fetch_add(1, Ordering::Relaxed);
    state.sync_nftables().await;
    state.policy_generation.fetch_add(1, Ordering::Relaxed);

    let event = SecurityEvent {
        network_src_ip: None,
        file_sha256: None,
        execution_outcome: None,
        id: Uuid::new_v4(),
        kind: EventKind::FeedUpdated,
        mitre_techniques: zorva_core::protection::event_techniques(EventKind::FeedUpdated),
        severity: AlertSeverity::Low,
        summary: format!(
            "Applied signed feed v{} from `{}` ({} IPs, {} FQDNs, {} hashes)",
            meta.active_version,
            meta.source,
            feed_stats.blocked_ips,
            feed_stats.blocked_fqdns,
            feed_stats.blocked_hashes
        ),
        target: "threat_feeds".to_owned(),
        rule_name: Some(meta.source),
        occurred_at: Timestamp::now(),
        process: None,
    };
    let _ = state.store.insert_event(&event);
    Ok(Json(feed_stats))
}

fn validate_rule_value(kind: RuleKind, raw: &str) -> Result<String, ServiceError> {
    match kind {
        RuleKind::Ip => parse_ip_or_cidr(raw)
            .map(|net| net.to_string())
            .ok_or_else(|| ServiceError::BadRequest(format!("invalid IP or CIDR: `{raw}`"))),
        RuleKind::Fqdn => {
            let domain = normalize_fqdn(raw);
            if domain.is_empty() || domain.contains('/') || domain.contains(' ') {
                return Err(ServiceError::BadRequest(format!("invalid FQDN: `{raw}`")));
            }
            Ok(domain)
        }
        RuleKind::Url => {
            if extract_url_host(raw).is_none() {
                return Err(ServiceError::BadRequest(format!("invalid URL: `{raw}`")));
            }
            Ok(raw.trim().to_owned())
        }
        RuleKind::Sha256 => {
            let digest = raw.trim().to_ascii_lowercase();
            if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(ServiceError::BadRequest(format!(
                    "invalid SHA-256 digest: `{raw}`"
                )));
            }
            Ok(digest)
        }
        RuleKind::Executable => network::attribution::validate_executable_rule_path(raw)
            .map_err(ServiceError::BadRequest),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

/// Starts `eep-service` with all configured local protection engines and IPC listener.
///
/// # Errors
///
/// Returns an error if initialization or binding the control socket fails.
pub async fn run(config: ServiceConfig) -> Result<(), Box<dyn std::error::Error>> {
    let state = ServiceState::from_config(&config)?;
    let runtime = ProtectionRuntime::start(&config, &state).await;
    let result = serve_control_api(&config, state).await;
    runtime.shutdown().await;
    result?;
    if config.listen.is_none() && config.socket.exists() {
        let _ = std::fs::remove_file(&config.socket);
    }
    Ok(())
}

async fn serve_control_api(config: &ServiceConfig, state: ServiceState) -> std::io::Result<()> {
    // 6. Serve control API over Unix domain socket (default) or optional TCP loopback.
    let app = build_router(state);
    if let Some(listen_addr) = config.listen {
        let listener = tokio::net::TcpListener::bind(listen_addr).await?;
        info!(listen = %listen_addr, "eep-service listening on TCP");
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    } else {
        serve_unix_socket(&config.socket, config.socket_mode, app).await?;
    }

    Ok(())
}

/// Background protection engines owned by the host daemon.
pub struct ProtectionRuntime {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    fanotify: Option<scanner::fanotify::FanotifyHandle>,
    process_monitor: Option<detection::process::ProcessMonitorHandle>,
    nftables_table: Option<nftables::FirewallTable>,
    resolved_mode: Option<nftables::FirewallTable>,
}

impl ProtectionRuntime {
    /// Starts the configured protection engines without binding an IPC socket.
    pub async fn start(config: &ServiceConfig, state: &ServiceState) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // 1. Optional online feed refresh on startup.
        if config.enable_online_feeds {
            let _ = state.threats.write().await.refresh_online_feeds().await;
        }

        // 2. Apply nftables IP/CIDR ruleset if enabled.
        if config.enable_nftables {
            state.sync_nftables().await;
        }

        // 3. Start local DNS FQDN filter if enabled.
        let mut bg_tasks = Vec::new();
        let resolved_mode =
            start_dns_filter(config, state, shutdown_rx.clone(), &mut bg_tasks).await;

        // 4. Start on-download file watcher if enabled.
        if config.enable_watcher {
            let dirs = if config.watch_dirs.is_empty() {
                discover_download_dirs()
            } else {
                config.watch_dirs.clone()
            };
            let watched_labels: Vec<String> =
                dirs.iter().map(|p| p.display().to_string()).collect();
            {
                let mut guard = state.inner.write().await;
                guard.engine_health.download_watcher_active = !dirs.is_empty();
                guard.engine_health.watched_dirs = watched_labels;
            }
            if !dirs.is_empty() {
                let q_dir = state.quarantine_dir.clone();
                let threats = Arc::clone(&state.threats);
                let yara = Arc::clone(&state.yara_rules);
                let store = state.store.clone();
                let rx = shutdown_rx.clone();
                bg_tasks.push(tokio::spawn(async move {
                    if let Err(err) =
                        run_download_watcher(dirs, q_dir, threats, yara, store, rx).await
                    {
                        warn!(error = %err, "download watcher stopped with error");
                    }
                }));
            }
        }

        start_hash_list_reload(state, &shutdown_rx, &mut bg_tasks);

        // 4b-d. Start runtime behavioral detection engines if enabled.
        let fanotify_handle = start_fanotify_guard(config, state);
        let proc_monitor_handle = start_process_monitor(config, state).await;
        start_ransomware_guard(config, state, &shutdown_rx, &mut bg_tasks).await;
        start_persistence_auditor(config, state, &shutdown_rx, &mut bg_tasks).await;
        start_fim_monitor(config, state, &shutdown_rx, &mut bg_tasks);
        start_usb_monitor(config, state, &shutdown_rx, &mut bg_tasks);

        // 5. Optional upstream API heartbeat loop (omitted in local-only mode).
        #[cfg(feature = "standalone")]
        start_upstream_sync_loop(config, state, shutdown_rx, &mut bg_tasks);

        Self {
            shutdown_tx,
            tasks: bg_tasks,
            fanotify: fanotify_handle,
            process_monitor: proc_monitor_handle,
            nftables_table: state.nftables_table,
            resolved_mode,
        }
    }

    /// Stops the engine tasks and removes system configuration installed at startup.
    pub async fn shutdown(self) {
        // 7. Graceful teardown of background engines and OS hooks.
        match self.resolved_mode {
            Some(nftables::FirewallTable::Eep) => dns::teardown_systemd_resolved().await,
            Some(nftables::FirewallTable::Zorva) => dns::teardown_zorva_resolved().await,
            None => {}
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.fanotify {
            let _ = tokio::task::spawn_blocking(move || handle.shutdown()).await;
        }
        if let Some(handle) = self.process_monitor {
            handle.shutdown_and_wait().await;
        }
        for handle in self.tasks {
            let _ = handle.await;
        }
        if let Some(table) = self.nftables_table
            && let Err(err) = nftables::teardown(table).await
        {
            warn!(error = %err, ?table, "failed to tear down nftables table");
        }
    }
}

async fn start_dns_filter(
    config: &ServiceConfig,
    state: &ServiceState,
    shutdown_rx: watch::Receiver<bool>,
    tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) -> Option<nftables::FirewallTable> {
    if !config.enable_dns_filter {
        return None;
    }
    let listen = config.dns_listen;
    let socket = match tokio::net::UdpSocket::bind(listen).await {
        Ok(socket) => socket,
        Err(err) => {
            warn!(error = %err, %listen, "could not bind the DNS filter");
            return None;
        }
    };

    let dns_state = state.clone();
    let upstream = config.upstream_dns;
    state.inner.write().await.engine_health.dns_filter_active = true;
    info!(%listen, %upstream, "local DNS filter listening");
    tasks.push(tokio::spawn(async move {
        dns::serve_dns_filter(
            socket,
            upstream,
            Arc::clone(&dns_state.threats),
            dns_state.store.clone(),
            dns_state.local_dns_answers.clone(),
            Some(Arc::clone(&dns_state.network_attribution)),
            shutdown_rx,
        )
        .await;
        dns_state
            .inner
            .write()
            .await
            .engine_health
            .dns_filter_active = false;
    }));

    if !config.manage_resolved {
        return None;
    }
    let result = match config.nftables_table {
        nftables::FirewallTable::Eep => dns::configure_systemd_resolved(listen).await,
        nftables::FirewallTable::Zorva => dns::configure_zorva_resolved().await,
    };
    if let Err(err) = result {
        warn!(error = %err, "failed to configure systemd-resolved drop-in");
        // The compatibility daemon still needs to clean up if it wrote its drop-in.
        return match config.nftables_table {
            nftables::FirewallTable::Eep => Some(nftables::FirewallTable::Eep),
            nftables::FirewallTable::Zorva => None,
        };
    }
    Some(config.nftables_table)
}

/// Reads the local hash lists again each minute, so a change needs no restart.
fn start_hash_list_reload(
    state: &ServiceState,
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    let state = state.clone();
    let mut shutdown = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        while tokio::time::timeout(HASH_LIST_RELOAD, shutdown.wait_for(|stop| *stop))
            .await
            .is_err()
        {
            state.reload_local_hash_lists().await;
        }
    }));
}

fn start_fanotify_guard(
    config: &ServiceConfig,
    state: &ServiceState,
) -> Option<scanner::fanotify::FanotifyHandle> {
    if !config.enable_fanotify {
        return None;
    }
    let watch_dirs = if config.watch_dirs.is_empty() {
        discover_download_dirs()
    } else {
        config.watch_dirs.clone()
    };
    if watch_dirs.is_empty() {
        warn!("fanotify requested but no watch directories were found");
        return None;
    }
    let policy = scanner::fanotify::FanotifyPolicy {
        fail_closed: config.fanotify_fail_closed,
        allowlist_required: config.fanotify_allowlist_required,
        audit_only: config.fanotify_audit_only,
        timeout: Duration::from_millis(config.fanotify_timeout_ms.max(50)),
        ..scanner::fanotify::FanotifyPolicy::default()
    };
    match scanner::fanotify::start_fanotify_monitor(
        watch_dirs,
        policy,
        Arc::clone(&state.threats),
        Arc::clone(&state.yara_rules),
        state.store.clone(),
        state.quarantine_dir.clone(),
        Arc::clone(&state.sample_folder),
        Arc::clone(&state.policy_generation),
        &state.fanotify_active,
        &state.fanotify_coverage_degraded,
        tokio::runtime::Handle::current(),
    ) {
        Ok(handle) => Some(handle),
        Err(err) => {
            warn!(error = %err, "fanotify unavailable; falling back gracefully to inotify");
            None
        }
    }
}

async fn start_process_monitor(
    config: &ServiceConfig,
    state: &ServiceState,
) -> Option<detection::process::ProcessMonitorHandle> {
    if !config.enable_process_monitor {
        return None;
    }
    let allowlist = detection::process::InjectionAllowlist::with_extra(&config.injection_allowlist);
    match detection::process::spawn_process_monitor_with_activity(
        state.store.clone(),
        Arc::clone(&state.process_cache),
        Arc::clone(&state.process_monitor_active),
        allowlist,
    )
    .await
    {
        Ok(handle) => Some(handle),
        Err(err) => {
            warn!(error = %err, "failed to start process lineage monitor");
            None
        }
    }
}

#[cfg(feature = "standalone")]
fn start_upstream_sync_loop(
    config: &ServiceConfig,
    state: &ServiceState,
    mut shutdown: watch::Receiver<bool>,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    if state.api_client.is_some() {
        let sync_state = state.clone();
        let interval = Duration::from_secs(config.sync_interval_secs.max(5));
        bg_tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = ticker.tick() => {
                        tokio::select! {
                            _ = shutdown.changed() => break,
                            _ = sync_state.sync_once() => {}
                        }
                    }
                }
            }
        }));
    } else {
        info!("running in local-only mode (no upstream API configured)");
    }
}

fn start_fim_monitor(
    config: &ServiceConfig,
    state: &ServiceState,
    shutdown_rx: &tokio::sync::watch::Receiver<bool>,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    if config.fim_paths.is_empty() {
        return;
    }
    let roots = config.fim_paths.clone();
    let interval = std::time::Duration::from_secs(config.fim_interval_secs.max(1));
    let store = state.store.clone();
    let evidence_spool_dir = Some(config.data_dir.join("fim-rpm-evidence"));
    let rx = shutdown_rx.clone();
    bg_tasks.push(tokio::spawn(async move {
        detection::fim::run_fim_monitor_with_evidence_dir(
            store,
            roots,
            evidence_spool_dir,
            interval,
            rx,
        )
        .await;
    }));
}

fn start_usb_monitor(
    config: &ServiceConfig,
    state: &ServiceState,
    shutdown_rx: &tokio::sync::watch::Receiver<bool>,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    if let Some(policy) = state
        .usb_policy
        .borrow()
        .as_ref()
        .filter(|policy| !policy.valid_mode)
    {
        tracing::warn!(mode = %policy.mode, "unknown USB policy mode; monitor inactive");
    }
    let store = state.store.clone();
    let interval = std::time::Duration::from_secs(config.usb_interval_secs.max(1));
    let rx = shutdown_rx.clone();
    let policy_updates = state.usb_policy.subscribe();
    bg_tasks.push(tokio::spawn(async move {
        detection::usb::run_usb_monitor(
            store,
            policy_updates,
            PathBuf::from("/sys/bus/usb/devices"),
            interval,
            rx,
        )
        .await;
    }));
}

async fn start_persistence_auditor(
    config: &ServiceConfig,
    state: &ServiceState,
    shutdown_rx: &tokio::sync::watch::Receiver<bool>,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    if !config.enable_persistence_auditor {
        return;
    }
    let interval_secs = config.persistence_interval_secs.max(1);
    {
        let mut inner = state.inner.write().await;
        inner.engine_health.persistence_auditor_active = true;
    }
    let store = state.store.clone();
    let rx = shutdown_rx.clone();
    bg_tasks.push(tokio::spawn(async move {
        detection::persistence::run_persistence_auditor(
            store,
            std::time::Duration::from_secs(interval_secs),
            rx,
        )
        .await;
    }));
}

async fn start_ransomware_guard(
    config: &ServiceConfig,
    state: &ServiceState,
    shutdown_rx: &tokio::sync::watch::Receiver<bool>,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    if !config.enable_ransomware_guard {
        return;
    }
    let dirs = if config.canary_dirs.is_empty() {
        detection::ransomware::discover_canary_dirs()
    } else {
        config.canary_dirs.clone()
    };
    let canaries = detection::ransomware::CanarySet::deploy(&dirs);
    if canaries.watched_dirs().is_empty() {
        warn!("no writable canary directories found; ransomware guard inactive");
        return;
    }
    {
        let mut guard = state.inner.write().await;
        guard.engine_health.ransomware_guard_active = true;
    }
    let guard_state = state.clone();
    let rx = shutdown_rx.clone();
    bg_tasks.push(tokio::spawn(async move {
        if let Err(err) =
            detection::ransomware::run_ransomware_guard(canaries, guard_state, rx).await
        {
            warn!(error = %err, "ransomware guard stopped with error");
        }
    }));
}

fn parse_octal_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim().trim_start_matches("0o");
    u32::from_str_radix(trimmed, 8).map_err(|e| format!("invalid octal socket mode `{raw}`: {e}"))
}

#[cfg(unix)]
async fn serve_unix_socket(
    socket_path: &Path,
    socket_mode: u32,
    app: Router,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = socket_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if socket_path.exists() {
        let _ = tokio::fs::remove_file(socket_path).await;
    }

    let listener = tokio::net::UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(socket_mode))?;
    info!(
        socket = %socket_path.display(),
        mode = format_args!("{socket_mode:04o}"),
        "eep-service listening on Unix socket"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<PeerCreds>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
}

#[cfg(not(unix))]
async fn serve_unix_socket(
    _socket_path: &Path,
    _socket_mode: u32,
    _app: Router,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Unix domain sockets are only supported on Unix platforms; pass --listen",
    ))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tempfile::tempdir;
    use tower::ServiceExt;

    use super::*;
    use crate::scanner::engine::EICAR_SIGNATURE;

    #[tokio::test]
    async fn status_reports_current_process_monitor_activity() {
        let dir = tempdir().unwrap();
        let config = test_config(dir.path().to_path_buf());
        let state = ServiceState::with_store(&config, Store::open_in_memory().unwrap()).unwrap();
        assert!(!state.status().await.engine_health.process_monitor_active);
        state.process_monitor_active.store(true, Ordering::Relaxed);
        assert!(state.status().await.engine_health.process_monitor_active);
        state.process_monitor_active.store(false, Ordering::Relaxed);
        assert!(!state.status().await.engine_health.process_monitor_active);
    }

    #[tokio::test]
    async fn status_reports_fanotify_coverage_only_when_active() {
        let dir = tempdir().unwrap();
        let config = test_config(dir.path().to_path_buf());
        let state = ServiceState::with_store(&config, Store::open_in_memory().unwrap()).unwrap();
        assert_eq!(
            state
                .status()
                .await
                .engine_health
                .fanotify_coverage_degraded,
            None
        );
        state.fanotify_active.store(true, Ordering::Relaxed);
        assert_eq!(
            state
                .status()
                .await
                .engine_health
                .fanotify_coverage_degraded,
            Some(false)
        );
        state
            .fanotify_coverage_degraded
            .store(true, Ordering::Relaxed);
        assert_eq!(
            state
                .status()
                .await
                .engine_health
                .fanotify_coverage_degraded,
            Some(true)
        );
    }

    #[tokio::test]
    async fn status_reports_usb_configuration_without_claiming_enforcement() {
        let dir = tempdir().unwrap();
        let mut config = test_config(dir.path().to_path_buf());
        config.usb_mode = Some("allowlist".into());
        config.usb_allowlist = vec!["1234:5678".into()];
        let state = ServiceState::with_store(&config, Store::open_in_memory().unwrap()).unwrap();
        let policy = state.status().await.usb_policy.unwrap();
        assert_eq!(policy.mode, "allowlist");
        assert!(policy.valid_mode);
        assert_eq!(policy.allowlist, ["1234:5678"]);
        assert!(!policy.enforcement_active);
        config.usb_mode = Some("invalid".into());
        let state = ServiceState::with_store(&config, Store::open_in_memory().unwrap()).unwrap();
        assert!(!state.status().await.usb_policy.unwrap().valid_mode);
    }

    #[tokio::test]
    async fn usb_policy_updates_are_authorized_validated_and_persisted() {
        let dir = tempdir().unwrap();
        let mut config = test_config(dir.path().to_path_buf());
        config.enforce_polkit = true;
        let store = Store::open_in_memory().unwrap();
        let state = ServiceState::with_store(&config, store.clone()).unwrap();
        let app = build_router(state.clone());
        let request = |uid, body: &'static str| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/usb-policy")
                .extension(ConnectInfo(PeerCreds {
                    uid,
                    gid: uid,
                    pid: None,
                }))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };
        let valid = r#"{"mode":"allowlist","allowlist":["ABCD:1234","abcd:1234"]}"#;
        let no_peer = Request::post("/api/v1/usb-policy")
            .header("content-type", "application/json")
            .body(Body::from(valid))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(no_peer).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.clone()
                .oneshot(request(1000, valid))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(store.load_usb_policy().unwrap().is_none());
        assert_eq!(
            app.clone()
                .oneshot(request(0, r#"{"mode":"allowlist","allowlist":["wrong"]}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(store.load_usb_policy().unwrap().is_none());
        assert_eq!(
            app.oneshot(request(0, valid)).await.unwrap().status(),
            StatusCode::OK
        );
        let current = state.status().await.usb_policy.unwrap();
        assert_eq!(current.allowlist, ["abcd:1234"]);
        assert!(!current.enforcement_active);
        let restarted = ServiceState::with_store(&config, store).unwrap();
        assert_eq!(restarted.status().await.usb_policy.unwrap(), current);
        let changes = restarted.usb_policy.subscribe();
        restarted
            .update_usb_policy(zorva_core::protection::UsbPolicyUpdate {
                mode: "allowlist".into(),
                allowlist: vec!["abcd:1234".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!changes.has_changed().unwrap());
        let disabled = restarted
            .update_usb_policy(zorva_core::protection::UsbPolicyUpdate {
                mode: "off".into(),
                allowlist: vec![],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(disabled.mode, "off");
        assert!(disabled.summary().contains("USB reporting is disabled"));
        assert!(changes.has_changed().unwrap());
    }

    #[derive(Debug)]
    struct MemUsbGuard {
        path: PathBuf,
        file: std::sync::Mutex<Option<String>>,
        live: std::sync::Mutex<Vec<String>>,
    }

    impl crate::usbguard::UsbGuardBackend for MemUsbGuard {
        fn rules_path(&self) -> &Path {
            &self.path
        }
        fn is_available(&self) -> Result<(), String> {
            Ok(())
        }
        fn read_rules_file(&self) -> Result<Option<String>, String> {
            Ok(self.file.lock().unwrap().clone())
        }
        fn write_rules_file(&self, content: &str) -> Result<(), String> {
            *self.file.lock().unwrap() = Some(content.to_owned());
            Ok(())
        }
        fn reload_daemon(&self) -> Result<(), String> {
            let text = self.file.lock().unwrap().clone().unwrap_or_default();
            *self.live.lock().unwrap() = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_owned)
                .collect();
            Ok(())
        }
        fn list_live_rules(&self) -> Result<Vec<String>, String> {
            Ok(self.live.lock().unwrap().clone())
        }
    }

    #[tokio::test]
    async fn enforcing_usb_policy_requires_fresh_preview_and_supports_safe_recovery() {
        use std::sync::Mutex;
        use zorva_core::protection::{UsbEnforcementState, UsbPolicyUpdate};

        let dir = tempfile::tempdir().unwrap();
        let sysfs = dir.path().join("sysfs");
        let dev = sysfs.join("1-1");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("idVendor"), "058f").unwrap();
        std::fs::write(dev.join("idProduct"), "6387").unwrap();

        let backend = Arc::new(MemUsbGuard {
            path: dir.path().join("rules.conf"),
            file: Mutex::new(None),
            live: Mutex::new(Vec::new()),
        });
        let config = test_config(dir.path().to_path_buf());
        let store = Store::open_in_memory().unwrap();
        let state = ServiceState::with_store(&config, store.clone())
            .unwrap()
            .with_usbguard_backend(backend.clone())
            .with_usb_sysfs_root(sysfs.clone());

        let proposal = UsbPolicyUpdate {
            mode: "allowlist".into(),
            allowlist: vec!["1d6b:0002".into()],
            enforce: true,
            confirm_snapshot_id: None,
            recovery_method: Some("ssh".into()),
        };

        // 1. Missing snapshot confirmation is rejected (RFC-0005-R2).
        assert!(matches!(
            state.update_usb_policy(proposal.clone()).await,
            Err(ServiceError::Conflict(_))
        ));

        // 2. Preview highlights the affected device that would be blocked (RFC-0005-R7).
        let preview = state.preview_usb_policy(proposal.clone()).await.unwrap();
        assert_eq!(preview.affected_devices.len(), 1);
        assert_eq!(preview.affected_devices[0].vid, "058f");

        // 3. Stale snapshot (after a new device plugs in) is rejected with Conflict.
        let dev2 = sysfs.join("1-2");
        std::fs::create_dir_all(&dev2).unwrap();
        std::fs::write(dev2.join("idVendor"), "1234").unwrap();
        std::fs::write(dev2.join("idProduct"), "5678").unwrap();
        let stale_confirm = UsbPolicyUpdate {
            confirm_snapshot_id: Some(preview.snapshot_id),
            ..proposal.clone()
        };
        assert!(matches!(
            state.update_usb_policy(stale_confirm).await,
            Err(ServiceError::Conflict(_))
        ));

        // 4. Fresh preview + confirmation applies and verifies USBGuard rules (RFC-0005-R3).
        let fresh = state.preview_usb_policy(proposal.clone()).await.unwrap();
        let confirmed = UsbPolicyUpdate {
            confirm_snapshot_id: Some(fresh.snapshot_id),
            ..proposal
        };
        let status = state.update_usb_policy(confirmed).await.unwrap();
        assert!(status.enforcement_active);
        assert_eq!(status.enforcement_state, UsbEnforcementState::Active);

        // 5. Offline restart reconciles the confirmed policy and stays Active (RFC-0005-R8).
        let restarted = ServiceState::with_store_and_usbguard(&config, store, backend.clone())
            .unwrap()
            .with_usb_sysfs_root(sysfs);
        let restarted_status = restarted.status().await.usb_policy.unwrap();
        assert!(restarted_status.enforcement_active);
        assert_eq!(
            restarted_status.enforcement_state,
            UsbEnforcementState::Active
        );

        // 6. Safe recovery restores prior state and clears enforcement (RFC-0005-R10).
        let recovered = restarted.recover_usb_policy().await.unwrap();
        assert!(recovered.restored);
        assert!(!recovered.conflict);
        assert!(
            !restarted
                .status()
                .await
                .usb_policy
                .unwrap()
                .enforcement_active
        );
    }

    #[cfg(unix)]
    #[derive(Debug)]
    struct MemUsbReadOnly {
        path: PathBuf,
        rule: std::sync::Mutex<Option<String>>,
        blocks: std::sync::Mutex<Vec<crate::usb_readonly::UsbBlockDeviceState>>,
    }

    #[cfg(unix)]
    impl crate::usb_readonly::UsbReadOnlyBackend for MemUsbReadOnly {
        fn udev_rule_path(&self) -> &Path {
            &self.path
        }
        fn is_available(&self) -> Result<(), String> {
            Ok(())
        }
        fn read_udev_rule(&self) -> Result<Option<String>, String> {
            Ok(self.rule.lock().unwrap().clone())
        }
        fn write_udev_rule(&self, content: &str) -> Result<(), String> {
            *self.rule.lock().unwrap() = Some(content.to_owned());
            Ok(())
        }
        fn remove_udev_rule(&self) -> Result<(), String> {
            *self.rule.lock().unwrap() = None;
            Ok(())
        }
        fn reload_and_trigger_udev(&self) -> Result<(), String> {
            Ok(())
        }
        fn set_block_device_readonly(&self, dev_path: &str) -> Result<(), String> {
            for b in self.blocks.lock().unwrap().iter_mut() {
                if b.dev_path == dev_path {
                    b.kernel_ro = true;
                }
            }
            Ok(())
        }
        fn discover_usb_block_devices(
            &self,
        ) -> Result<Vec<crate::usb_readonly::UsbBlockDeviceState>, String> {
            Ok(self.blocks.lock().unwrap().clone())
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn enforcing_usb_readonly_policy_requires_preview_verifies_and_recovers() {
        use std::sync::Mutex;
        use zorva_core::protection::{UsbEnforcementState, UsbPolicyUpdate};

        let dir = tempfile::tempdir().unwrap();
        let sysfs = dir.path().join("sysfs");
        let dev = sysfs.join("1-2");
        let iface = sysfs.join("1-2:1.0");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::create_dir_all(&iface).unwrap();
        std::fs::write(dev.join("idVendor"), "0781").unwrap();
        std::fs::write(dev.join("idProduct"), "5581").unwrap();
        std::fs::write(dev.join("bDeviceClass"), "00").unwrap();
        std::fs::write(dev.join("bNumInterfaces"), "1").unwrap();
        std::fs::write(iface.join("bInterfaceClass"), "08").unwrap();

        let ro_backend = Arc::new(MemUsbReadOnly {
            path: dir.path().join("75-zorva-usb-readonly.rules"),
            rule: Mutex::new(None),
            blocks: Mutex::new(vec![
                crate::usb_readonly::UsbBlockDeviceState {
                    dev_path: "/dev/sdb".into(),
                    is_partition: false,
                    usb_location: Some("1-2".into()),
                    kernel_ro: false,
                    writable_mounts: vec![],
                    has_sg_passthrough: false,
                },
                crate::usb_readonly::UsbBlockDeviceState {
                    dev_path: "/dev/sdb1".into(),
                    is_partition: true,
                    usb_location: Some("1-2".into()),
                    kernel_ro: false,
                    writable_mounts: vec![],
                    has_sg_passthrough: false,
                },
            ]),
        });
        let config = test_config(dir.path().to_path_buf());
        let store = Store::open_in_memory().unwrap();
        let state = ServiceState::with_store(&config, store.clone())
            .unwrap()
            .with_usb_readonly_backend(ro_backend.clone())
            .with_usb_sysfs_root(sysfs.clone());

        let proposal = UsbPolicyUpdate {
            mode: "read_only".into(),
            allowlist: vec![],
            enforce: true,
            confirm_snapshot_id: None,
            recovery_method: Some("ssh".into()),
        };
        assert!(matches!(
            state.update_usb_policy(proposal.clone()).await,
            Err(ServiceError::Conflict(_))
        ));

        let preview = state.preview_usb_policy(proposal.clone()).await.unwrap();
        assert_eq!(preview.affected_devices.len(), 1);
        let status = state
            .update_usb_policy(UsbPolicyUpdate {
                confirm_snapshot_id: Some(preview.snapshot_id),
                ..proposal
            })
            .await
            .unwrap();
        assert!(status.enforcement_active);
        assert_eq!(status.enforcement_state, UsbEnforcementState::Active);

        // Offline restart reconciles read-only enforcement cleanly (RFC-0005-R8).
        let restarted = ServiceState::with_store(&config, store)
            .unwrap()
            .with_usb_readonly_backend(ro_backend.clone())
            .with_usb_sysfs_root(sysfs);
        assert_eq!(
            restarted
                .status()
                .await
                .usb_policy
                .unwrap()
                .enforcement_state,
            UsbEnforcementState::Active
        );

        // Recovery removes Zorva's owned udev rule safely (RFC-0005-R10).
        let recovered = restarted.recover_usb_policy().await.unwrap();
        assert!(recovered.restored);
        assert!(!recovered.conflict);
        assert!(ro_backend.rule.lock().unwrap().is_none());
    }

    fn test_config(data_dir: PathBuf) -> ServiceConfig {
        ServiceConfig {
            socket: data_dir.join("eep.sock"),
            socket_mode: 0o666,
            enforce_polkit: false,
            listen: None,
            hash_list_dir: data_dir.join("hash-lists.d"),
            data_dir,
            watch_dirs: Vec::new(),
            enable_nftables: false,
            nftables_table: nftables::FirewallTable::Eep,
            block_dns_bypass: false,
            enable_dns_filter: false,
            manage_resolved: false,
            dns_listen: DEFAULT_DNS_LISTEN_ADDR.parse().expect("valid dns addr"),
            upstream_dns: "1.1.1.1:53".parse().expect("valid upstream"),
            enable_watcher: false,
            enable_fanotify: false,
            fanotify_fail_closed: false,
            fanotify_allowlist_required: false,
            fanotify_audit_only: false,
            fanotify_timeout_ms: 2000,
            enable_process_monitor: false,
            enable_network_attribution: false,
            injection_allowlist: Vec::new(),
            enable_ransomware_guard: false,
            enable_persistence_auditor: false,
            fim_paths: Vec::new(),
            fim_interval_secs: 60,
            usb_mode: None,
            usb_allowlist: Vec::new(),
            usb_interval_secs: 5,
            persistence_interval_secs: 60,
            canary_dirs: Vec::new(),
            snapshot_source: PathBuf::from("/tmp"),
            snapshot_directory: None,
            max_snapshots: 24,
            enable_online_feeds: false,
            feed_public_key: None,
            api_url: None,
            sync_interval_secs: 30,
            hostname: Some("fedora-test".to_owned()),
        }
    }

    mod hash_list_tests {
        use super::*;
        use chrono::Utc;
        use sha2::{Digest as _, Sha256};
        use zorva_core::PolicySigningKey;
        use zorva_core::deep_scan::{HashListPayload, ListKind, ListSource, sign_hash_list};

        const SERVER: &str = "https://zorva.example";

        struct Fixture {
            dir: tempfile::TempDir,
            state: ServiceState,
            key: PolicySigningKey,
            ring: PolicyKeyRing,
        }

        fn fixture() -> Fixture {
            let dir = tempdir().unwrap();
            let config = test_config(dir.path().to_path_buf());
            let key = PolicySigningKey::generate("test").unwrap();
            let ring = PolicyKeyRing::from_keys(&[key.public_key()]).unwrap();
            Fixture {
                state: ServiceState::from_config(&config).unwrap(),
                dir,
                key,
                ring,
            }
        }

        impl Fixture {
            async fn apply(
                &self,
                tenant: &str,
                version: u64,
                entries: &[(&str, ListKind, ListSource)],
            ) -> Result<(), HashListError> {
                let payload = HashListPayload {
                    schema_version: 1,
                    tenant_id: tenant.to_owned(),
                    version,
                    issued_at: Utc::now(),
                    entries: entries
                        .iter()
                        .map(|(sha256, kind, source)| HashListEntry {
                            sha256: sha256.parse().unwrap(),
                            kind: *kind,
                            source: *source,
                            expires_at: None,
                            note: None,
                        })
                        .collect(),
                };
                let list = sign_hash_list(&self.key, &payload).unwrap();
                self.state
                    .apply_signed_hash_list(SERVER, &self.ring, &list)
                    .await
            }

            /// Writes a file and returns its path and its hash.
            fn file(&self, name: &str, content: &[u8]) -> (PathBuf, String) {
                let path = self.dir.path().join(name);
                std::fs::write(&path, content).unwrap();
                (path, hex::encode(Sha256::digest(content)))
            }

            async fn scan(&self, path: &Path) -> ScanReport {
                scan(&self.state, path).await
            }
        }

        async fn scan(state: &ServiceState, path: &Path) -> ScanReport {
            let index = state.threats.read().await.clone();
            scan_file_with_yara(path, &index, &state.yara_rules).unwrap()
        }

        #[tokio::test]
        async fn a_deny_entry_blocks_the_file_and_clears_cached_verdicts() {
            let f = fixture();
            let (path, sha) = f.file("tool", b"harmless");
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Clean);
            let before = f.state.policy_generation.load(Ordering::Relaxed);
            f.apply("t", 1, &[(&sha, ListKind::Deny, ListSource::Admin)])
                .await
                .unwrap();
            let report = f.scan(&path).await;
            assert_eq!(report.verdict, ScanVerdict::Malicious);
            assert_eq!(report.rule_name.as_deref(), Some("DeepScan.HashList"));
            assert!(f.state.policy_generation.load(Ordering::Relaxed) > before);
            f.state.clear_signed_hash_list().await.unwrap();
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Clean);
            assert_eq!(f.state.hash_list_version(SERVER), 0);
        }

        #[tokio::test]
        async fn only_an_administrator_allow_entry_overrides_a_local_detection() {
            let f = fixture();
            let (path, sha) = f.file("eicar", EICAR_SIGNATURE);
            f.apply("t", 1, &[(&sha, ListKind::Allow, ListSource::Analysis)])
                .await
                .unwrap();
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Malicious);
            f.apply("t", 2, &[(&sha, ListKind::Allow, ListSource::Admin)])
                .await
                .unwrap();
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Clean);
        }

        #[tokio::test]
        async fn a_feed_update_keeps_the_hash_lists() {
            let f = fixture();
            let (path, sha) = f.file("tool", b"harmless");
            f.apply("t", 1, &[(&sha, ListKind::Deny, ListSource::Analysis)])
                .await
                .unwrap();
            f.state
                .threats
                .write()
                .await
                .replace_feeds(ThreatIndex::with_baseline());
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Malicious);
        }

        #[tokio::test]
        async fn the_last_signed_list_stays_after_a_restart_without_server() {
            let f = fixture();
            let (path, sha) = f.file("tool", b"harmless");
            f.apply("t", 7, &[(&sha, ListKind::Deny, ListSource::Analysis)])
                .await
                .unwrap();
            let restarted =
                ServiceState::from_config(&test_config(f.dir.path().to_path_buf())).unwrap();
            assert_eq!(
                scan(&restarted, &path).await.verdict,
                ScanVerdict::Malicious
            );
            assert_eq!(restarted.hash_list_version(SERVER), 7);
            // A new server starts its own count.
            assert_eq!(restarted.hash_list_version("https://other.example"), 0);
        }

        #[tokio::test]
        async fn a_bad_signature_or_a_lower_version_keeps_the_list() {
            let mut f = fixture();
            let (path, sha) = f.file("tool", b"harmless");
            f.apply("t", 5, &[(&sha, ListKind::Deny, ListSource::Admin)])
                .await
                .unwrap();
            assert!(matches!(
                f.apply("t", 4, &[]).await,
                Err(HashListError::Invalid(
                    PolicyBundleError::ReplayedSequence { .. }
                ))
            ));
            let key = std::mem::replace(&mut f.key, PolicySigningKey::generate("test").unwrap());
            assert!(matches!(
                f.apply("t", 6, &[]).await,
                Err(HashListError::Invalid(PolicyBundleError::InvalidSignature))
            ));
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Malicious);
            assert_eq!(f.state.hash_list_version(SERVER), 5);
            // Each tenant has its own count.
            f.key = key;
            f.apply("other", 1, &[]).await.unwrap();
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Clean);
        }

        #[tokio::test]
        async fn local_rules_and_administrator_entries_have_a_fixed_order() {
            let f = fixture();
            let (blocked, blocked_sha) = f.file("blocked", b"one");
            let (allowed, allowed_sha) = f.file("allowed", b"two");
            for (value, action) in [
                (&blocked_sha, RuleAction::Block),
                (&allowed_sha, RuleAction::Allow),
            ] {
                f.state
                    .store
                    .insert_rule(&PolicyRule {
                        id: Uuid::new_v4(),
                        kind: RuleKind::Sha256,
                        action,
                        value: value.clone(),
                        reason: None,
                        created_at: Timestamp::now(),
                    })
                    .unwrap();
            }
            f.state.reload_rules().await.unwrap();
            f.apply(
                "t",
                1,
                &[
                    (&blocked_sha, ListKind::Allow, ListSource::Admin),
                    (&allowed_sha, ListKind::Deny, ListSource::Admin),
                ],
            )
            .await
            .unwrap();
            assert_eq!(f.scan(&blocked).await.verdict, ScanVerdict::Malicious);
            assert_eq!(f.scan(&allowed).await.verdict, ScanVerdict::Malicious);
        }

        #[tokio::test]
        async fn a_changed_local_file_needs_no_restart_and_no_server() {
            let f = fixture();
            let (path, sha) = f.file("tool", b"harmless");
            let lists = f.dir.path().join("hash-lists.d");
            std::fs::create_dir(&lists).unwrap();
            std::fs::write(
                lists.join("own.toml"),
                format!("[[entry]]\nsha256 = \"{sha}\"\nkind = \"deny\"\n"),
            )
            .unwrap();
            f.state.reload_local_hash_lists().await;
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Malicious);
            let generation = f.state.policy_generation.load(Ordering::Relaxed);
            f.state.reload_local_hash_lists().await;
            assert_eq!(
                f.state.policy_generation.load(Ordering::Relaxed),
                generation,
                "no change keeps the cache"
            );
            // A new server list does not remove the local entry.
            f.apply("t", 1, &[]).await.unwrap();
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Malicious);
        }

        #[tokio::test]
        async fn a_wrong_verdict_does_not_block_a_file_of_an_installed_package() {
            let f = fixture();
            let (path, sha) = f.file("bash", b"system program");
            let lists = |source| {
                let entry = HashListEntry {
                    sha256: sha.parse().unwrap(),
                    kind: ListKind::Deny,
                    source,
                    expires_at: None,
                    note: None,
                };
                let payload = HashListPayload {
                    schema_version: 1,
                    tenant_id: "t".to_owned(),
                    version: 1,
                    issued_at: Utc::now(),
                    entries: vec![entry],
                };
                HashLists::new(Some(&payload), Vec::new()).with_package_check(|_, _| true)
            };
            f.state.use_hash_lists(lists(ListSource::Analysis)).await;
            let report = f.scan(&path).await;
            assert_eq!(report.verdict, ScanVerdict::Clean);
            let event = scanner::package_exception_event(&report).expect("event");
            assert!(event.summary.contains("installed package"));
            f.state.use_hash_lists(lists(ListSource::Admin)).await;
            assert_eq!(f.scan(&path).await.verdict, ScanVerdict::Malicious);
        }
    }

    #[tokio::test]
    async fn on_demand_malicious_scan_records_detection_without_quarantine() {
        let dir = tempdir().unwrap();
        let config = test_config(dir.path().to_path_buf());
        let state = ServiceState::in_memory(&config, dir.path().join("quarantine")).unwrap();
        let app = build_router(state.clone());
        let file = dir.path().join("sample");
        std::fs::write(&file, EICAR_SIGNATURE).unwrap();
        let scan = |path: &Path| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/scan")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&ScanRequest {
                        path: path.display().to_string(),
                        quarantine_if_malicious: false,
                    })
                    .unwrap(),
                ))
                .unwrap()
        };
        let response = app.clone().oneshot(scan(&file)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(file.exists());
        let events = state.store.list_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::FileMalicious);
        assert_eq!(events[0].target, file.to_string_lossy());
        assert!(events[0].rule_name.is_some());
        assert_eq!(events[0].file_sha256.as_ref().unwrap().len(), 64);
        let pending = state
            .pending_event_page("https://management.example", 10)
            .unwrap();
        assert_eq!(pending.events.len(), 1);
        assert_eq!(pending.events[0].id, events[0].id);
        assert_eq!(pending.events[0].file_sha256, events[0].file_sha256);
        let projected = zorva_core::protection::ocsf::project(&events[0]);
        let projected = serde_json::to_value(projected).unwrap();
        assert_eq!(projected["class_uid"], 2004);
        assert_eq!(
            projected["unmapped"]["file_sha256"],
            events[0].file_sha256.as_ref().unwrap().as_str()
        );

        let clean = dir.path().join("clean");
        std::fs::write(&clean, b"ordinary file").unwrap();
        assert_eq!(
            app.oneshot(scan(&clean)).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(state.store.list_events(10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn local_rules_scan_and_quarantine_endpoints_work_end_to_end() {
        let dir = tempdir().expect("tempdir");
        let config = test_config(dir.path().to_path_buf());
        let state = ServiceState::in_memory(&config, dir.path().join("quarantine"))
            .expect("in-memory state");
        let app = build_router(state);

        // 1. Add a custom blocked FQDN rule.
        let create_rule = CreateRuleRequest {
            kind: RuleKind::Fqdn,
            value: "evil.example.invalid".to_owned(),
            action: RuleAction::Block,
            reason: Some("unit test".to_owned()),
        };
        let rule_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rules")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_string(&create_rule).expect("json"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(rule_res.status(), StatusCode::CREATED);

        // 2. Scan and quarantine an EICAR file.
        let sample = dir.path().join("eicar.com");
        std::fs::write(&sample, EICAR_SIGNATURE).expect("write eicar");

        let scan_req = ScanRequest {
            path: sample.display().to_string(),
            quarantine_if_malicious: true,
        };
        let scan_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/scan")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&scan_req).expect("json")))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(scan_response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(scan_response.into_body(), 64 * 1024)
            .await
            .expect("bytes");
        let report: ScanReport = serde_json::from_slice(&body).expect("report");
        assert_eq!(report.verdict, ScanVerdict::Malicious);
        let q_id = report.quarantined_id.expect("quarantined");
        assert!(!sample.exists());

        // 3. Restore from quarantine with hash allowlisting.
        let restore_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/quarantine/{q_id}/restore"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"allowlist_hash":true}"#))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(restore_res.status(), StatusCode::OK);
        assert!(sample.exists());
    }

    #[tokio::test]
    async fn dns_bypass_endpoint_rejects_enable_when_nftables_disabled() {
        let dir = tempdir().expect("tempdir");
        let config = test_config(dir.path().to_path_buf());
        let state = ServiceState::in_memory(&config, dir.path().join("quarantine"))
            .expect("in-memory state");
        let app = build_router(state);

        let enable_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/network/dns-bypass")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"enabled":true}"#))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(enable_res.status(), StatusCode::BAD_REQUEST);

        let disable_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/network/dns-bypass")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"enabled":false}"#))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(disable_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn polkit_enforcement_allows_reads_and_gates_mutations() {
        let dir = tempdir().expect("tempdir");
        let mut config = test_config(dir.path().to_path_buf());
        config.enforce_polkit = true;
        let state = ServiceState::in_memory(&config, dir.path().join("quarantine"))
            .expect("in-memory state");
        let app = build_router(state);

        let non_root = ConnectInfo(PeerCreds {
            uid: 1000,
            gid: 1000,
            pid: None,
        });
        let root = ConnectInfo(PeerCreds {
            uid: 0,
            gid: 0,
            pid: Some(1),
        });

        // Unprivileged reads succeed.
        let status_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/status")
                    .extension(non_root)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(status_res.status(), StatusCode::OK);

        let events_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/events")
                    .extension(non_root)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(events_res.status(), StatusCode::OK);

        // Unprivileged mutations are rejected with 403 Forbidden (RFC 9457).
        for (uri, body) in [
            ("/api/v1/isolation", r#"{"isolated":true}"#),
            ("/api/v1/network/dns-bypass", r#"{"enabled":false}"#),
            (
                "/api/v1/rules",
                r#"{"kind":"fqdn","value":"blocked.example","action":"block","reason":null}"#,
            ),
            ("/api/v1/feeds/update", ""),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header("content-type", "application/json")
                        .extension(non_root)
                        .body(Body::from(body))
                        .expect("req"),
                )
                .await
                .expect("router");
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for {uri}"
            );
        }

        // Root caller succeeds on mutating endpoints.
        let root_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rules")
                    .header("content-type", "application/json")
                    .extension(root)
                    .body(Body::from(
                        r#"{"kind":"fqdn","value":"blocked.example","action":"block","reason":"root"}"#,
                    ))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(root_res.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn signed_feed_bundle_endpoint_verifies_and_rejects_tampering() {
        use zorva_core::protection::bundle_signature::{Signer as _, SigningKey};

        use crate::feed_store::FeedBundle;

        let dir = tempdir().expect("tempdir");
        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let mut config = test_config(dir.path().to_path_buf());
        config.feed_public_key = Some(hex::encode(signing_key.verifying_key().to_bytes()));

        let state = ServiceState::in_memory(&config, dir.path().join("quarantine"))
            .expect("in-memory state");
        let app = build_router(state);

        let bundle = FeedBundle {
            version: 1,
            published_at: Timestamp::now(),
            source: "router_test_feed".to_owned(),
            blocked_ips: vec!["192.0.2.77/32".to_owned()],
            blocked_fqdns: vec!["signed-c2.eep.example".to_owned()],
            blocked_urls: Vec::new(),
            blocked_hashes: Vec::new(),
        };
        let payload = serde_json::to_string(&bundle).expect("serialize bundle");
        let sig = signing_key.sign(payload.as_bytes());
        let valid_req = SignedFeedBundleRequest {
            payload: payload.clone(),
            signature: hex::encode(sig.to_bytes()),
        };

        let ok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/feeds/bundle")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&valid_req).expect("json")))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(ok_res.status(), StatusCode::OK);

        let tampered_req = SignedFeedBundleRequest {
            payload: format!("{payload} "),
            signature: valid_req.signature,
        };
        let bad_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/feeds/bundle")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_string(&tampered_req).expect("json"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(bad_res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn executable_egress_rule_preview_and_creation_enforce_auth_and_report_health() {
        let dir = tempdir().expect("tempdir");
        let mut config = test_config(dir.path().to_path_buf());
        config.enforce_polkit = true;
        config.enable_network_attribution = true;

        let state = ServiceState::in_memory(&config, dir.path().join("quarantine"))
            .expect("in-memory state");
        let status = state.status().await;
        assert!(status.engine_health.network_attribution_active);
        assert_eq!(
            status.engine_health.network_attribution_degraded,
            Some(false)
        );

        let app = build_router(state.clone());
        let body =
            r#"{"kind":"executable","value":"/usr/bin/curl","action":"block","reason":"test"}"#;
        let non_root = ConnectInfo(PeerCreds {
            uid: 1000,
            gid: 1000,
            pid: None,
        });
        let root = ConnectInfo(PeerCreds {
            uid: 0,
            gid: 0,
            pid: None,
        });

        // Non-root caller is rejected for preview (RFC-0009-R6).
        let denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rules/preview")
                    .header("content-type", "application/json")
                    .extension(non_root)
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        // Authorized preview succeeds and reports scope (RFC-0009-R13).
        let preview_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rules/preview")
                    .header("content-type", "application/json")
                    .extension(root)
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(preview_res.status(), StatusCode::OK);
        let preview_bytes = axum::body::to_bytes(preview_res.into_body(), 64 * 1024)
            .await
            .expect("bytes");
        let preview: EgressRulePreview =
            serde_json::from_slice(&preview_bytes).expect("decode preview");
        assert_eq!(preview.kind, RuleKind::Executable);
        assert_eq!(preview.value, "/usr/bin/curl");

        // Authorized creation persists the offline rule and loads it into ThreatIndex (RFC-0009-R5).
        let created = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rules")
                    .header("content-type", "application/json")
                    .extension(root)
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("router");
        assert_eq!(created.status(), StatusCode::CREATED);
        assert!(
            state
                .threats
                .read()
                .await
                .match_blocked_executable("/usr/bin/curl")
                .is_some()
        );
    }
}
