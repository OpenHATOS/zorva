//! Zorva device daemon (`zorvad`).
//!
//! Exposes a localhost IPC HTTP API for `zorva-cli` and `zorva`, manages local device
//! state and read-only Fedora `dnf5`/`rpm` package inventory, and optionally syncs with
//! a remote `mdm-api` server when configured.

pub mod accounts_provider;
pub mod auth;
pub mod backup_provider;
pub mod browser_provider;
pub mod checks;
mod command_stream;
pub mod commands;
pub mod crypto_provider;
mod deep_scan;
pub mod desktop_provider;
pub mod dns_trust_provider;
mod enrollment_code;
// The mailbox runs only in the Windows service. Its tests still run on every platform.
#[cfg(any(windows, test))]
mod enrollment_mailbox;
// The firewall enable review also runs only in the Windows service, and its tests run everywhere.
pub mod facts;
pub mod fedora_packages;
#[cfg(any(windows, test))]
mod firewall_enable;
pub mod firewall_provider;
pub mod firmware;
pub mod flatpak;
pub mod guardrails;
pub mod host;
pub mod identity;
pub mod integrity_provider;
mod isolation_commands;
pub mod logging_time_provider;
mod mesh_runtime;
pub mod network_provider;
pub mod package_remediation;
pub mod posture_provider;
pub mod providers;
pub mod reconciler;
pub mod repo_audit;
mod report_queue;
pub mod secrets;
mod selinux_audit_provider;
pub mod ssh_provider;
pub mod storage;
pub mod storage_provider;
pub mod surface_provider;
pub mod telemetry;
pub mod updates_auto_provider;
pub mod usb_provider;
mod usbguard_verify;

use auth::{
    DenyAllAuthorizer, LocalAuthorizer, PeerConnectInfo, PeerCredentials, PolkitAction,
    PolkitAuthorizer,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use identity::DeviceIdentityStore;
#[cfg(windows)]
pub mod windows_acl;
pub mod windows_baseline;
pub mod windows_hardening;
#[cfg(windows)]
pub mod windows_host;
pub mod windows_native;
pub mod windows_packages;
#[cfg(windows)]
pub mod windows_sign_in;
pub mod windows_status;
use reconciler::{ReconcileContext, ReconciliationEngine, ReconciliationReport};
use reqwest::{Certificate, Client, ClientBuilder, Identity};
use secrets::DaemonSecretStore;
#[cfg(not(windows))]
use secrets::SystemdCredsSecretStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU64;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};
use zorva_core::{
    CertRenewRequest, CertRenewResponse, CheckDefinition, ClientCertBundle, CsrEnrollRequest,
    CsrEnrollResponse, DeviceId, DeviceIdentityKey, DeviceRecord, DeviceSpec, DeviceState,
    DeviceStatus, EnrollmentState, FirmwareInventory, FlatpakInventory, FormFactor,
    PackageInventory, PackageSummary, Platform, PolicyKeyRing, ProblemDetails, SignedPolicyBundle,
    SyncRequest, SyncResponse, TamperEvent, TamperEventKind, TrustedPolicyKey,
    UnenrollVerifyRequest, compute_device_state,
};
use zorva_ipc::{EnrollRequest, LocalServiceStatus, SyncOutcome, UnenrollOutcome, UnenrollRequest};

/// Configuration for the local MDM service.
#[derive(Debug, Clone)]
#[expect(clippy::struct_excessive_bools, reason = "Independent opt-in features")]
pub struct ServiceConfig {
    /// Local TCP fallback address for CLI/GUI IPC (used when `socket_path` is `None`).
    pub bind_addr: SocketAddr,
    /// Optional Unix domain socket path for local CLI/GUI IPC.
    pub socket_path: Option<PathBuf>,
    /// Optional remote `mdm-api` base URL.
    pub api_url: Option<String>,
    /// Optional shared enrollment token sent to `mdm-api`.
    pub enrollment_token: Option<String>,
    /// Local device hostname.
    pub hostname: String,
    /// Detected or configured OS platform.
    pub platform: Platform,
    /// Device form factor.
    pub form_factor: FormFactor,
    /// Optional path to persist device identity and enrollment configuration.
    pub state_path: Option<PathBuf>,
    /// Whether to invoke read-only `rpm`/`dnf5` commands to collect package inventory.
    pub collect_packages: bool,
    /// Local OSV advisory cache used for vulnerability reports.
    pub advisory_cache_path: PathBuf,
    /// Optional background sync interval in seconds (`0` disables background sync).
    pub sync_interval_secs: u64,
    /// Maximum compressed telemetry queue size in bytes.
    pub telemetry_spool_max_bytes: NonZeroU64,
    /// Trusted Ed25519 public keys used to verify signed policy bundles.
    pub trusted_policy_keys: Vec<TrustedPolicyKey>,
    /// Local offline reconciliation timer interval in seconds (`0` disables timer).
    pub reconcile_interval_secs: u64,
    /// Whether to execute declarative `dnf5` package/patch mutations during reconciliation.
    pub apply_package_remediation: bool,
    /// Private data directory for the embedded endpoint protection engine.
    pub protection_data_dir: Option<PathBuf>,
    /// Enforce outbound protection IP rules through the unified firewall table.
    pub protection_ip_filter: bool,
    /// Upstream DNS address, which enables the local protection DNS filter.
    pub protection_dns_upstream: Option<SocketAddr>,
    /// Route systemd-resolved queries through the local protection DNS filter.
    pub protection_manage_resolved: bool,
    /// Directories where the embedded engine watches completed downloads.
    pub protection_watch_dirs: Vec<PathBuf>,
    /// Enable the execution guard with this scan timeout in milliseconds.
    pub protection_exec_timeout_ms: Option<NonZeroU64>,
    /// Require an allowlisted SHA-256 before execution in the watched directories.
    pub protection_allowlist_required: bool,
    /// Record blocked verdicts without denying execution.
    pub protection_audit_only: bool,
    /// Enable periodic persistence auditing with this interval in seconds.
    pub protection_persistence_interval_secs: Option<NonZeroU64>,
    /// Roots monitored for file integrity changes.
    pub protection_fim_paths: Vec<PathBuf>,
    /// File integrity scan interval in seconds.
    pub protection_fim_interval_secs: Option<NonZeroU64>,
    /// USB device policy mode.
    pub protection_usb_mode: Option<String>,
    /// Permitted USB `VID:PID` identities.
    pub protection_usb_allowlist: Vec<String>,
    /// USB device scan interval in seconds.
    pub protection_usb_interval_secs: Option<NonZeroU64>,
    /// Directories where the ransomware guard places decoys and observes changes.
    pub protection_canary_dirs: Vec<PathBuf>,
    /// Optional Btrfs source subvolume and directory for its rollback snapshots.
    pub protection_snapshot_paths: Option<(PathBuf, PathBuf)>,
    /// Observe local execution and process lineage through Linux tracefs.
    pub protection_process_monitor: bool,
    /// Enable local per-process outbound network attribution (RFC-0009).
    pub protection_network_attribution: bool,
    /// Additional debugger or JIT runtime names/paths allowlisted for injection/fileless alerts.
    pub protection_injection_allowlist: Vec<String>,
    /// Reject direct DNS and known encrypted DNS bypass traffic.
    pub protection_block_dns_bypass: bool,
    /// Hex-encoded Ed25519 public key for signed threat feed bundles.
    pub protection_feed_public_key: Option<String>,
    /// Administrator-selected policy for a standalone device.
    pub local_policy: Option<DeviceSpec>,
    /// Additional trusted CA certificate for a private HTTPS management server.
    pub management_ca: Option<Certificate>,
    /// Send local protection events to the enrolled HTTPS management server.
    pub protection_event_sync: bool,
    /// Advertised UDP endpoint. Enables the mesh when configured.
    pub mesh_endpoint: Option<SocketAddr>,
    /// HTTPS origin for deployments that send mesh traffic through a relay.
    pub mesh_relay_url: Option<reqwest::Url>,
    /// Windows service mode: publish the status snapshot on this named pipe instead of serving
    /// the loopback HTTP API, so local users get read-only status and no change endpoints.
    #[cfg(windows)]
    pub status_pipe: Option<String>,
    /// Windows service mode: folder that receives enrollment requests from an elevated
    /// administrator. The protected data folder grants access only to administrators and the
    /// service account. `None` disables the mailbox.
    pub enrollment_mailbox: Option<PathBuf>,
    /// Windows service mode: folder that receives firewall enable reviews and approvals from an
    /// elevated administrator. It also holds the audit log. `None` disables the mailbox.
    pub firewall_mailbox: Option<PathBuf>,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 47821)),
            socket_path: None,
            api_url: None,
            enrollment_token: None,
            hostname: host::detect_hostname(),
            platform: host::detect_platform(),
            form_factor: FormFactor::Desktop,
            state_path: None,
            collect_packages: false,
            advisory_cache_path: PathBuf::from("/var/lib/zorva/osv.json"),
            sync_interval_secs: 0,
            telemetry_spool_max_bytes: NonZeroU64::new(64 * 1024 * 1024)
                .expect("nonzero spool limit"),
            trusted_policy_keys: Vec::new(),
            reconcile_interval_secs: 0,
            apply_package_remediation: false,
            protection_data_dir: None,
            protection_ip_filter: false,
            protection_dns_upstream: None,
            protection_manage_resolved: false,
            protection_watch_dirs: Vec::new(),
            protection_exec_timeout_ms: None,
            protection_allowlist_required: false,
            protection_audit_only: false,
            protection_persistence_interval_secs: None,
            protection_fim_paths: Vec::new(),
            protection_fim_interval_secs: None,
            protection_usb_mode: None,
            protection_usb_allowlist: Vec::new(),
            protection_usb_interval_secs: None,
            protection_canary_dirs: Vec::new(),
            protection_snapshot_paths: None,
            protection_process_monitor: false,
            protection_network_attribution: false,
            protection_injection_allowlist: Vec::new(),
            protection_block_dns_bypass: false,
            protection_feed_public_key: None,
            local_policy: None,
            management_ca: None,
            protection_event_sync: false,
            mesh_endpoint: None,
            mesh_relay_url: None,
            #[cfg(windows)]
            status_pipe: None,
            enrollment_mailbox: None,
            firewall_mailbox: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedState {
    device_id: DeviceId,
    api_url: Option<String>,
    #[serde(default)]
    active_bundle: Option<SignedPolicyBundle>,
    #[serde(default)]
    last_policy_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_sync: Option<DateTime<Utc>>,
    #[serde(default)]
    revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_management_peer: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    code_policy_keys: Vec<TrustedPolicyKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_bootstrap: Option<zorva_core::enrollment::SignedWireGuardBootstrap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    management_bootstrap: Option<zorva_core::enrollment::SignedWireGuardBootstrap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check_snapshot: Option<CheckSnapshot>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CheckSnapshot {
    configuration: Vec<zorva_core::ResolvedCheck>,
    results: Vec<zorva_core::CheckResult>,
}

impl PersistedState {
    fn initial(device_id: DeviceId, api_url: Option<String>) -> Self {
        Self {
            device_id,
            api_url,
            active_bundle: None,
            last_policy_sequence: 0,
            last_sync: None,
            revoked: false,
            last_management_peer: None,
            code_policy_keys: Vec::new(),
            pending_bootstrap: None,
            management_bootstrap: None,
            check_snapshot: None,
        }
    }
}

#[derive(Debug, Clone)]
struct ManagementPin {
    host: String,
    addresses: Vec<SocketAddr>,
}

#[derive(Debug)]
struct InnerState {
    device: DeviceRecord,
    evaluated_checks: Option<Vec<zorva_core::ResolvedCheck>>,
    check_results_fresh: bool,
    api_url: Option<String>,
    enrollment_token: Option<String>,
    last_sync: Option<DateTime<Utc>>,
    packages: Option<PackageInventory>,
    rpm_inventory_last_refresh_ok: Option<bool>,
    flatpak: Option<FlatpakInventory>,
    user_flatpaks: BTreeMap<u32, zorva_core::UserFlatpakInventory>,
    firmware: Option<FirmwareInventory>,
    active_bundle: Option<SignedPolicyBundle>,
    last_policy_sequence: u64,
    client_cert: Option<ClientCertBundle>,
    isolation_active: bool,
    management_pin: Option<ManagementPin>,
    last_management_peer: Option<SocketAddr>,
    code_policy_keys: Vec<TrustedPolicyKey>,
    pending_bootstrap: Option<zorva_core::enrollment::SignedWireGuardBootstrap>,
    management_bootstrap: Option<zorva_core::enrollment::SignedWireGuardBootstrap>,
    /// Windows only: checks that no signed assignment names. They stay in force (`#60`).
    local_checks: Vec<zorva_core::ResolvedCheck>,
    /// Windows only: signed checks that apply to this computer. The server fingerprint covers them.
    managed_checks: Vec<zorva_core::ResolvedCheck>,
    /// Windows only: signed checks that do not apply to this computer, with the reasons.
    policy_exclusions: Vec<zorva_core::assignment_compat::Exclusion>,
}

impl InnerState {
    fn snapshot(&self, include_checks: bool) -> PersistedState {
        PersistedState {
            device_id: self.device.id,
            api_url: self.api_url.clone(),
            active_bundle: self.active_bundle.clone(),
            last_policy_sequence: self.last_policy_sequence,
            last_sync: self.last_sync,
            revoked: self.device.enrollment == EnrollmentState::Revoked,
            last_management_peer: self.last_management_peer,
            code_policy_keys: self.code_policy_keys.clone(),
            pending_bootstrap: self.pending_bootstrap.clone(),
            management_bootstrap: self.management_bootstrap.clone(),
            check_snapshot: self
                .evaluated_checks
                .as_ref()
                .filter(|checks| include_checks && **checks == self.device.spec.checks)
                .map(|checks| CheckSnapshot {
                    configuration: checks.clone(),
                    results: self.device.status.check_results.clone(),
                }),
        }
    }

    /// Applies a signed policy. Windows checks it against this computer and keeps local checks.
    fn apply_signed_policy(
        &mut self,
        signed: DeviceSpec,
        local_details: Option<&zorva_core::AgentDetails>,
    ) {
        if self.device.platform == Platform::Windows {
            let split = split_windows_policy(&signed.checks, &self.local_checks, local_details);
            self.managed_checks = split.managed;
            self.policy_exclusions = split.excluded;
            let mut spec = signed;
            spec.checks = split.checks;
            self.replace_spec(spec);
        } else {
            self.managed_checks.clear();
            self.policy_exclusions.clear();
            self.replace_spec(signed);
        }
    }

    /// Applies a local spec, such as the standalone baseline or a local policy file.
    fn apply_local_spec(&mut self, spec: DeviceSpec) {
        if self.device.platform == Platform::Windows {
            self.local_checks.clone_from(&spec.checks);
        }
        self.managed_checks.clear();
        self.policy_exclusions.clear();
        self.replace_spec(spec);
    }

    fn replace_spec(&mut self, mut spec: DeviceSpec) {
        discard_invalid_telemetry(&mut spec);
        // Evidence read before a policy change must not answer checks of the new policy.
        windows_native::invalidate_snapshot();
        if self.device.spec.checks != spec.checks {
            self.evaluated_checks = None;
            self.check_results_fresh = false;
            self.device.status.check_results.clear();
            self.device.status.state = DeviceState::Stale;
        }
        self.device.spec = spec;
    }
}

fn discard_invalid_telemetry(spec: &mut DeviceSpec) {
    if let Some(Err(error)) = spec
        .telemetry
        .as_ref()
        .map(zorva_core::TelemetryPolicy::validate)
    {
        tracing::warn!(%error, "ignoring invalid telemetry policy");
        spec.telemetry = None;
    }
}

/// Shared state for the local MDM daemon.
#[derive(Debug, Clone)]
pub struct ServiceState {
    inner: Arc<RwLock<InnerState>>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    telemetry_runtime: Option<Arc<telemetry::runtime::TelemetryRuntime>>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    telemetry_init_error: Option<std::io::ErrorKind>,
    http: Client,
    management_ca: Option<Certificate>,
    protection: Option<zorva_protect::ServiceState>,
    protection_event_sync: bool,
    mesh: Option<Arc<tokio::sync::Mutex<mesh_runtime::MeshRuntime>>>,
    isolation_command_lock: Arc<tokio::sync::Mutex<()>>,
    /// Starts the deep scan queue before its next interval.
    deep_scan_wake: Arc<tokio::sync::Notify>,
    /// Limits for the scripts of `zorva-cli run-script`.
    script_limits: Arc<deep_scan::scripts::Limits>,
    enrollment_lock: Arc<tokio::sync::Mutex<()>>,
    bootstrap_recovery_lock: Arc<tokio::sync::Mutex<()>>,
    state_path: Option<PathBuf>,
    state_db: Option<zorva_protect::store::Store>,
    persistence_lock: Arc<tokio::sync::Mutex<()>>,
    secret_store: Option<Arc<dyn DaemonSecretStore>>,
    identity_store: Option<DeviceIdentityStore>,
    identity_key: Arc<DeviceIdentityKey>,
    collect_packages: bool,
    advisory_cache_path: PathBuf,
    apply_package_remediation: bool,
    policy_keyring: PolicyKeyRing,
    local_policy: Option<DeviceSpec>,
    reconciler: Arc<ReconciliationEngine>,
    check_engine: Arc<checks::CheckEngine>,
    provider_cache: Arc<std::sync::RwLock<providers::ProviderInventoryCache>>,
    disk_posture_cache: Arc<std::sync::RwLock<Option<zorva_core::DiskEncryptionPosture>>>,
    authorizer: Arc<dyn LocalAuthorizer>,
}

struct CollectedInventory {
    packages: Result<zorva_core::PackageInventory, fedora_packages::CollectorError>,
    reboot_required: bool,
    repo_audit: zorva_core::RepoAuditReport,
    flatpak: zorva_core::FlatpakInventory,
    firmware: zorva_core::FirmwareInventory,
    disk_posture: zorva_core::DiskEncryptionPosture,
    facts: BTreeMap<String, String>,
}

impl ServiceState {
    /// Creates a new [`ServiceState`] initialized from [`ServiceConfig`], loading
    /// persisted identity/config if `state_path` exists.
    ///
    /// # Panics
    ///
    /// Panics only if the `rustls` TLS backend fails to initialize.
    #[must_use]
    pub fn new(config: &ServiceConfig) -> Self {
        let persisted = config.state_path.as_deref().and_then(load_persisted_state);
        Self::with_persisted_state(config, persisted.as_ref(), None)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Initializes HTTP client, identity keys, cached bundle, reconciler, and check engine"
    )]
    fn with_persisted_state(
        config: &ServiceConfig,
        persisted: Option<&PersistedState>,
        state_db: Option<zorva_protect::store::Store>,
    ) -> Self {
        let http = management_http_builder(config.management_ca.as_ref())
            .build()
            .expect("initialize rustls HTTP client");

        let secret_store = daemon_secret_store(config.state_path.as_deref(), config.platform);
        let (identity_store, identity_key, client_cert) =
            init_device_identity(config.state_path.as_deref());

        let device_id = persisted.map_or_else(DeviceId::new, |p| p.device_id);
        let api_url = config
            .api_url
            .clone()
            .or_else(|| persisted.and_then(|p| p.api_url.clone()))
            .map(|u| u.trim_end_matches('/').to_owned());
        let last_management_peer = persisted
            .filter(|saved| saved.api_url == api_url)
            .and_then(|saved| saved.last_management_peer);
        let enrollment_token = config.enrollment_token.clone().or_else(|| {
            secret_store
                .as_ref()
                .and_then(|s| s.load_enrollment_token().ok().flatten())
        });

        let policy_keyring =
            PolicyKeyRing::from_keys(&config.trusted_policy_keys).unwrap_or_else(|err| {
                tracing::warn!(%err, "invalid trusted policy key configuration; starting with empty keyring");
                PolicyKeyRing::new()
            });

        let code_policy_keys = persisted
            .filter(|saved| saved.api_url == api_url)
            .map_or_else(Vec::new, |saved| saved.code_policy_keys.clone());
        let pending_bootstrap = persisted
            .filter(|saved| saved.api_url == api_url)
            .and_then(|saved| saved.pending_bootstrap.clone());
        let enrollment = if pending_bootstrap.is_some() && client_cert.is_some() {
            EnrollmentState::Enrolled
        } else if api_url.is_some() {
            EnrollmentState::Pending
        } else {
            EnrollmentState::Standalone
        };
        let code_keyring = PolicyKeyRing::from_keys(&code_policy_keys)
            .ok()
            .filter(|_| policy_keyring.is_empty() && !code_policy_keys.is_empty());
        let saved_management_bootstrap = persisted
            .filter(|saved| saved.api_url == api_url && api_url.is_some())
            .and_then(|saved| saved.management_bootstrap.clone());
        let management_bootstrap = saved_management_bootstrap.clone().filter(|signed| {
            signed.payload.device_id == device_id
                && api_url.as_deref()
                    == Some(signed.payload.private_management_url.trim_end_matches('/'))
                && PolicyKeyRing::from_keys(&code_policy_keys).is_ok_and(|keys| {
                    zorva_core::enrollment::verify_wireguard_bootstrap(&keys, signed).is_ok()
                })
        });
        let (mut initial_spec, active_bundle, last_policy_sequence) = restore_cached_bundle(
            code_keyring.as_ref().unwrap_or(&policy_keyring),
            device_id,
            persisted,
        );
        let last_sync = persisted
            .filter(|saved| {
                api_url.is_some() && saved.api_url == api_url && active_bundle.is_some()
            })
            .and_then(|saved| saved.last_sync);
        let revoked = persisted
            .is_some_and(|saved| saved.revoked && api_url.is_some() && saved.api_url == api_url);
        let enrollment = if revoked {
            EnrollmentState::Revoked
        } else if last_sync.is_some()
            && (config.platform == Platform::Windows || client_cert.is_some())
        {
            EnrollmentState::Enrolled
        } else {
            enrollment
        };
        if api_url.is_none() && active_bundle.is_none() {
            // A local policy file is authoritative. Without one, Windows starts with the baseline.
            initial_spec =
                windows_baseline::standalone_spec(config.local_policy.as_ref(), config.platform);
        }
        discard_invalid_telemetry(&mut initial_spec);

        let (local_checks, managed_checks, policy_exclusions) = if config.platform
            == Platform::Windows
        {
            let local =
                windows_baseline::standalone_spec(config.local_policy.as_ref(), config.platform)
                    .checks;
            if active_bundle.is_some() {
                let details = local_windows_details();
                let split = split_windows_policy(&initial_spec.checks, &local, details.as_ref());
                initial_spec.checks = split.checks;
                (local, split.managed, split.excluded)
            } else {
                (local, Vec::new(), Vec::new())
            }
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };

        let cached_checks = persisted
            .and_then(|saved| saved.check_snapshot.as_ref())
            .filter(|snapshot| snapshot.configuration == initial_spec.checks);
        let evaluated_checks = cached_checks.map(|snapshot| snapshot.configuration.clone());

        // `/etc/os-release` describes Linux only. Other platforms report their platform name.
        let os_version = if host::runs_linux_providers(config.platform) {
            fedora_packages::detect_os_version(env!("CARGO_PKG_VERSION"))
        } else {
            config.platform.to_string()
        };
        let mut facts = build_initial_facts(&identity_key, client_cert.as_ref());
        if pending_bootstrap.is_some() {
            facts.insert(
                "wireguard_bootstrap".to_owned(),
                "pending: private management handoff".to_owned(),
            );
        } else if management_bootstrap.is_some() {
            facts.insert(
                "wireguard_bootstrap".to_owned(),
                "saved: management peer not yet revalidated".to_owned(),
            );
        } else if saved_management_bootstrap.is_some() {
            facts.insert(
                "wireguard_bootstrap".to_owned(),
                "failed: saved management bootstrap is invalid".to_owned(),
            );
        }

        let device = DeviceRecord {
            id: device_id,
            hostname: config.hostname.clone(),
            platform: config.platform,
            form_factor: config.form_factor,
            enrollment,
            spec: initial_spec,
            status: DeviceStatus {
                os_version,
                compliant: false,
                last_seen: Utc::now(),
                last_contact: None,
                package_summary: PackageSummary::default(),
                facts,
                policy_statuses: Vec::new(),
                applied_policy_sequence: active_bundle.as_ref().map(|_| last_policy_sequence),
                tamper_events: Vec::new(),
                reboot_required: false,
                repo_audit: None,
                flatpak_summary: None,
                firmware_summary: None,
                disk_encryption: None,
                check_results_complete: None,
                check_policy_fingerprint: None,
                check_results: cached_checks
                    .map_or_else(Vec::new, |snapshot| snapshot.results.clone()),
                protection_state: None,
                protection_summary: None,
                mesh_state: None,
                agent: None,
                telemetry: None,
                state: DeviceState::Stale,
            },
        };

        let provider_cache = Arc::new(std::sync::RwLock::new(
            providers::ProviderInventoryCache::default(),
        ));
        let disk_posture_cache = Arc::new(std::sync::RwLock::new(None));
        let mut check_engine = checks::CheckEngine::default();
        // Built-in checks read Linux files and tools, so Windows starts with none.
        if host::runs_linux_providers(config.platform) {
            check_engine.register(Arc::new(providers::PackagesCheckProvider::new(Arc::clone(
                &provider_cache,
            ))));
            check_engine.register(Arc::new(providers::FlatpakCheckProvider::new(Arc::clone(
                &provider_cache,
            ))));
            check_engine.register(Arc::new(providers::FirmwareCheckProvider::new(Arc::clone(
                &provider_cache,
            ))));
            check_engine.register(Arc::new(
                storage_provider::DiskEncryptionCheckProvider::new(Arc::clone(&disk_posture_cache)),
            ));
            check_engine.register(Arc::new(posture_provider::PostureCheckProvider));
            check_engine.register(Arc::new(selinux_audit_provider::SelinuxAuditCheckProvider));
            check_engine.register(Arc::new(firewall_provider::FirewallCheckProvider));
            check_engine.register(Arc::new(usb_provider::UsbCheckProvider));
            check_engine.register(Arc::new(desktop_provider::DesktopCheckProvider));
            check_engine.register(Arc::new(network_provider::NetworkCheckProvider));
            check_engine.register(Arc::new(dns_trust_provider::DnsTrustCheckProvider));
            check_engine.register(Arc::new(browser_provider::BrowserCheckProvider));
            check_engine.register(Arc::new(accounts_provider::AccountsCheckProvider));
            check_engine.register(Arc::new(updates_auto_provider::AutoUpdatesCheckProvider));
            check_engine.register(Arc::new(crypto_provider::CryptoCheckProvider));
            check_engine.register(Arc::new(ssh_provider::SshCheckProvider));
            check_engine.register(Arc::new(logging_time_provider::LoggingTimeCheckProvider));
            check_engine.register(Arc::new(surface_provider::SurfaceCheckProvider));
            check_engine.register(Arc::new(backup_provider::BackupCheckProvider));
            check_engine.register(Arc::new(integrity_provider::IntegrityCheckProvider));
        }
        // The Windows baseline is the only provider set that runs on a Windows host.
        if host::runs_windows_baseline(config.platform) {
            check_engine.register(Arc::new(windows_baseline::WindowsBaselineProvider::new(
                Arc::new(windows_baseline::NativeEvidence),
            )));
            check_engine.register(Arc::new(windows_hardening::WindowsHardeningProvider::new(
                Arc::new(windows_hardening::NativeHardeningEvidence),
            )));
        }

        let state = Self {
            inner: Arc::new(RwLock::new(InnerState {
                device,
                evaluated_checks,
                check_results_fresh: false,
                api_url,
                enrollment_token: enrollment_token.clone(),
                last_sync,
                packages: None,
                rpm_inventory_last_refresh_ok: None,
                flatpak: None,
                user_flatpaks: BTreeMap::new(),
                firmware: None,
                active_bundle,
                last_policy_sequence,
                client_cert,
                isolation_active: false,
                management_pin: None,
                last_management_peer,
                code_policy_keys,
                pending_bootstrap,
                management_bootstrap,
                local_checks,
                managed_checks,
                policy_exclusions,
            })),
            http,
            management_ca: config.management_ca.clone(),
            protection: None,
            protection_event_sync: config.protection_event_sync,
            mesh: config
                .mesh_endpoint
                .zip(config.state_path.as_deref())
                .filter(|_| host::runs_linux_providers(config.platform))
                .map(|(endpoint, path)| {
                    Arc::new(tokio::sync::Mutex::new(mesh_runtime::MeshRuntime::new(
                        endpoint,
                        path,
                        config.mesh_relay_url.clone(),
                    )))
                }),
            isolation_command_lock: Arc::new(tokio::sync::Mutex::new(())),
            deep_scan_wake: Arc::new(tokio::sync::Notify::new()),
            script_limits: Arc::default(),
            enrollment_lock: Arc::new(tokio::sync::Mutex::new(())),
            bootstrap_recovery_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            telemetry_runtime: None,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            telemetry_init_error: None,
            state_path: config.state_path.clone(),
            state_db,
            persistence_lock: Arc::new(tokio::sync::Mutex::new(())),
            secret_store,
            identity_store,
            identity_key,
            collect_packages: config.collect_packages
                && (host::runs_linux_providers(config.platform)
                    || host::runs_windows_baseline(config.platform)),
            advisory_cache_path: config.advisory_cache_path.clone(),
            apply_package_remediation: config.apply_package_remediation
                && (host::runs_linux_providers(config.platform)
                    || host::runs_windows_baseline(config.platform)),
            policy_keyring,
            local_policy: config.local_policy.clone(),
            reconciler: Arc::new(ReconciliationEngine::with_defaults()),
            check_engine: Arc::new(check_engine),
            provider_cache,
            disk_posture_cache,
            // Polkit and SO_PEERCRED exist only on Linux. Other platforms deny
            // mutations until their own authorizer exists.
            authorizer: if host::runs_linux_providers(config.platform) {
                Arc::new(PolkitAuthorizer {
                    require_peer_cred: config.socket_path.is_some(),
                })
            } else {
                Arc::new(DenyAllAuthorizer)
            },
        };

        if let Some(path) = &state.state_path {
            persist_initial_state(
                path,
                state.secret_store.as_deref(),
                device_id,
                config.api_url.clone(),
                config.enrollment_token.as_deref(),
                state.state_db.is_none(),
            );
        }

        state
    }

    async fn effective_policy_keyring(&self) -> PolicyKeyRing {
        let guard = self.inner.read().await;
        self.policy_keys_for(&guard)
    }

    fn policy_keys_for(&self, guard: &InnerState) -> PolicyKeyRing {
        if !self.policy_keyring.is_empty() || guard.code_policy_keys.is_empty() {
            return self.policy_keyring.clone();
        }
        PolicyKeyRing::from_keys(&guard.code_policy_keys).unwrap_or_else(|err| {
            tracing::warn!(%err, "invalid policy keys from enrollment code");
            PolicyKeyRing::new()
        })
    }

    /// Overrides the [`LocalAuthorizer`] used for mutating IPC endpoints (primarily for tests).
    #[must_use]
    pub fn with_authorizer(mut self, authorizer: Arc<dyn LocalAuthorizer>) -> Self {
        self.authorizer = authorizer;
        self
    }

    /// Returns the local `WireGuard` public key for enrollment, when the mesh is configured.
    #[must_use]
    pub(crate) fn enrollment_wireguard_public_key(&self) -> Option<String> {
        let path = self.state_path.as_ref()?.with_extension("mesh.key");
        zorva_mesh::wireguard_public_key(&path).ok()
    }

    /// Overrides the [`checks::CheckEngine`] used by the evaluation loop.
    #[must_use]
    pub fn with_check_engine(mut self, engine: checks::CheckEngine) -> Self {
        self.check_engine = Arc::new(engine);
        self
    }

    async fn apply_protection_policy(&self) {
        if let Some(protection) = &self.protection {
            let guard = self.inner.read().await;
            let dns_bypass = guard
                .device
                .spec
                .protection
                .as_ref()
                .and_then(|policy| policy.dns_bypass);
            if let Err(err) = protection.set_dns_bypass_policy(dns_bypass).await {
                tracing::warn!(?err, "could not reconcile DNS bypass protection");
            }
            protection.set_deep_scan_policy(guard.device.spec.deep_scan.as_ref());
        }
    }

    /// Retry a transient identity failure without requiring another server connection.
    async fn retry_windows_identity(&self) {
        use zorva_core::assignment_compat::ExclusionReason;
        let retry = self
            .inner
            .read()
            .await
            .policy_exclusions
            .iter()
            .any(|e| e.reason == ExclusionReason::UnknownBuildIdentity);
        if !retry {
            return;
        }
        if let Ok(Some(details)) = tokio::task::spawn_blocking(local_windows_details).await {
            self.restore_windows_checks(&details).await;
        }
    }

    async fn restore_windows_checks(&self, details: &zorva_core::AgentDetails) {
        if details.build.is_none() || details.edition.is_none() {
            return;
        }
        let keys = self.effective_policy_keyring().await;
        let mut guard = self.inner.write().await;
        // The bundle may have changed while the probe ran. Only use the current one.
        let Some(bundle) = guard.active_bundle.as_ref() else {
            return;
        };
        if let Ok(payload) = keys.verify(bundle, guard.device.id, 0, Utc::now())
            && payload.sequence == guard.last_policy_sequence
        {
            guard.apply_signed_policy(payload.spec, Some(details));
        }
    }

    /// Evaluates all registered policy reconcilers against the active verified [`DeviceSpec`].
    pub async fn reconcile_now(&self) -> ReconciliationReport {
        self.retry_windows_identity().await;
        self.apply_protection_policy().await;
        if self.apply_package_remediation {
            let (platform, spec, packages) = {
                let guard = self.inner.read().await;
                (
                    guard.device.platform,
                    guard.device.spec.clone(),
                    guard.packages.clone(),
                )
            };
            let report = tokio::task::spawn_blocking(move || {
                if platform == Platform::Windows {
                    package_remediation::reconcile_packages_and_patches(
                        &spec,
                        packages.as_ref(),
                        &windows_packages::SystemWindowsPackageExecutor,
                        Utc::now(),
                    )
                } else {
                    package_remediation::reconcile_packages_and_patches(
                        &spec,
                        packages.as_ref(),
                        &package_remediation::SystemDnf5Executor,
                        Utc::now(),
                    )
                }
            })
            .await;
            if let Ok(pkg_report) = report {
                let mut guard = self.inner.write().await;
                guard.device.status.reboot_required = pkg_report.reboot_required;
            }
        }

        let (spec, ctx) = {
            let guard = self.inner.read().await;
            (
                guard.device.spec.clone(),
                ReconcileContext {
                    os_version: guard.device.status.os_version.clone(),
                    facts: guard.device.status.facts.clone(),
                    packages: guard.packages.clone(),
                    now: Utc::now(),
                },
            )
        };

        {
            let guard = self.inner.read().await;
            if let Ok(mut cache) = self.provider_cache.write() {
                cache.packages.clone_from(&guard.packages);
                cache.repo_audit.clone_from(&guard.device.status.repo_audit);
                cache.reboot_required = guard.device.status.reboot_required;
                cache.flatpak.clone_from(&guard.flatpak);
                cache.firmware.clone_from(&guard.firmware);
            }
        }
        let report = self.reconciler.reconcile(&spec, &ctx);
        let check_ctx = checks::CheckContext::system(ctx.facts.clone());
        let check_results = self
            .check_engine
            .evaluate_all(&spec.checks, &check_ctx)
            .await;
        let excepted = active_local_exceptions(&spec.checks, Utc::now());
        let scored_results: Vec<_> = check_results
            .iter()
            .filter(|result| !excepted.contains(&result.check_id))
            .cloned()
            .collect();
        let base_state = compute_device_state(&scored_results);

        let mut guard = self.inner.write().await;
        if guard.device.spec != spec {
            return report;
        }
        let check_state =
            recorded_state(guard.device.platform, base_state, &check_results, &excepted);
        guard.evaluated_checks = Some(spec.checks);
        guard.check_results_fresh = true;
        guard
            .device
            .status
            .policy_statuses
            .clone_from(&report.statuses);
        guard.device.status.check_results = check_results;
        guard.device.status.state = check_state;
        guard.device.status.compliant = check_state == DeviceState::Compliant;
        guard.device.status.last_seen = ctx.now;
        drop(guard);
        if self.state_db.is_some() {
            self.persist_state(false).await;
        }

        report
    }

    /// Records a tamper or failed unenrollment event to be surfaced on the next `mdm-api` sync.
    pub async fn record_tamper_event(&self, kind: TamperEventKind, detail: impl Into<String>) {
        let detail = detail.into();
        tracing::warn!(%kind, %detail, "recording local tamper event");
        let mut guard = self.inner.write().await;
        let events = &mut guard.device.status.tamper_events;
        if events.len() >= 100 {
            events.remove(0);
        }
        events.push(TamperEvent {
            id: DeviceId::new().as_uuid(),
            kind,
            detail,
            occurred_at: Utc::now(),
        });
    }

    /// Refreshes local package inventory when `collect_packages` is enabled.
    pub async fn refresh_packages(&self) {
        if !self.collect_packages {
            return;
        }
        let platform = self.inner.read().await.device.platform;
        if platform == Platform::Windows {
            let collected = tokio::task::spawn_blocking(|| {
                let inv = windows_packages::collect_windows_inventory();
                let reboot = package_remediation::PackageExecutor::detect_reboot_required(
                    &windows_packages::SystemWindowsPackageExecutor,
                );
                (inv, reboot)
            })
            .await;
            if let Ok((inv, reboot)) = collected {
                let mut guard = self.inner.write().await;
                guard.device.status.package_summary = inv.summary.clone();
                guard.device.status.reboot_required = reboot;
                guard.packages = Some(inv);
            }
            return;
        }
        let (require_disk_encryption, fact_categories) = {
            let guard = self.inner.read().await;
            let req_enc = guard.device.spec.require_disk_encryption
                || guard
                    .device
                    .spec
                    .policies
                    .get("security.disk_encryption.required")
                    .is_some_and(|v| v == "true");
            (
                req_enc,
                facts::parse_fact_categories(&guard.device.spec.policies),
            )
        };
        let collected = tokio::task::spawn_blocking(move || {
            let inv = fedora_packages::collect_fedora_inventory();
            let reboot = package_remediation::PackageExecutor::detect_reboot_required(
                &package_remediation::SystemDnf5Executor,
            );
            let repo_audit = repo_audit::collect_local_repo_audit(None);
            let flatpak_inv = flatpak::collect_local_flatpak_inventory();
            let firmware_inv = firmware::collect_local_firmware_inventory();
            let disk_posture = storage::collect_disk_encryption_posture(
                &storage::SystemStorageExecutor,
                require_disk_encryption,
            );
            let runtime_facts = facts::collect_local_facts(fact_categories.as_ref());
            CollectedInventory {
                packages: inv,
                reboot_required: reboot,
                repo_audit,
                flatpak: flatpak_inv,
                firmware: firmware_inv,
                disk_posture,
                facts: runtime_facts,
            }
        })
        .await;
        match collected {
            Ok(inventory) => self.apply_collected_inventory(inventory).await,
            Err(err) => {
                tracing::error!(%err, "package inventory worker panicked");
                self.mark_package_queries_unavailable().await;
            }
        }
    }

    async fn apply_collected_inventory(&self, inventory: CollectedInventory) {
        let CollectedInventory {
            packages,
            reboot_required,
            repo_audit,
            flatpak,
            firmware,
            disk_posture,
            facts,
        } = inventory;
        let mut guard = self.inner.write().await;
        guard.device.status.facts = facts;
        guard.device.status.flatpak_summary = Some(flatpak.summary.clone());
        guard.device.status.firmware_summary = Some(firmware.summary.clone());
        guard.device.status.disk_encryption = Some(disk_posture.clone());
        if let Ok(mut cache) = self.disk_posture_cache.write() {
            *cache = Some(disk_posture);
        }
        guard.flatpak = Some(flatpak.clone());
        guard.firmware = Some(firmware.clone());
        if let Ok(mut cache) = self.provider_cache.write() {
            cache.flatpak = Some(flatpak);
            cache.firmware = Some(firmware);
        }
        match packages {
            Ok(inventory) => {
                guard.device.status.reboot_required = reboot_required;
                guard.device.status.repo_audit = Some(repo_audit.clone());
                guard.device.status.package_summary = inventory.summary.clone();
                guard.device.status.last_seen = inventory.collected_at;
                guard.packages = Some(inventory.clone());
                guard.rpm_inventory_last_refresh_ok = Some(true);
                if let Ok(mut cache) = self.provider_cache.write() {
                    cache.packages = Some(inventory);
                    cache.repo_audit = Some(repo_audit);
                    cache.reboot_required = reboot_required;
                }
            }
            Err(err) => {
                tracing::warn!(%err, "package inventory collection failed");
                self.mark_package_queries_unavailable_locked(&mut guard);
            }
        }
    }

    async fn mark_package_queries_unavailable(&self) {
        let mut guard = self.inner.write().await;
        self.mark_package_queries_unavailable_locked(&mut guard);
    }

    fn mark_package_queries_unavailable_locked(&self, guard: &mut InnerState) {
        use zorva_core::PackageDataStatus;
        guard.rpm_inventory_last_refresh_ok = Some(false);
        guard.device.status.package_summary.updates_status = PackageDataStatus::Unavailable;
        guard
            .device
            .status
            .package_summary
            .security_advisories_status = PackageDataStatus::Unavailable;
        if let Some(inventory) = &mut guard.packages {
            inventory.summary.updates_status = PackageDataStatus::Unavailable;
            inventory.summary.security_advisories_status = PackageDataStatus::Unavailable;
        }
        if let Ok(mut cache) = self.provider_cache.write() {
            cache.packages.clone_from(&guard.packages);
        }
    }

    async fn persist_current(&self) {
        self.persist_state(true).await;
    }

    async fn persist_state(&self, write_token: bool) {
        if self.state_path.is_none() {
            return;
        }
        if let Err(err) = self.persist_state_checked(write_token).await {
            tracing::warn!(%err, "failed to persist agent state");
        }
    }

    fn write_snapshot(&self, path: &Path, snapshot: &PersistedState) -> std::io::Result<()> {
        if let Some(store) = &self.state_db {
            serde_json::to_string(snapshot)
                .map_err(std::io::Error::other)
                .and_then(|snapshot| {
                    store
                        .save_agent_snapshot(&snapshot)
                        .map_err(std::io::Error::other)
                })
        } else {
            save_persisted_state(path, snapshot)
        }
    }

    async fn persist_state_checked(&self, write_token: bool) -> std::io::Result<()> {
        let Some(path) = &self.state_path else {
            return Err(std::io::Error::other("agent state path is not configured"));
        };
        let _persist = self.persistence_lock.lock().await;
        let (snapshot, token) = {
            let guard = self.inner.read().await;
            (
                guard.snapshot(self.state_db.is_some()),
                write_token
                    .then(|| guard.enrollment_token.clone())
                    .flatten(),
            )
        };
        self.write_snapshot(path, &snapshot)?;
        if write_token && let Some(store) = &self.secret_store {
            store.store_enrollment_token(token.as_deref())?;
        }
        Ok(())
    }
}

fn build_initial_facts(
    identity_key: &DeviceIdentityKey,
    client_cert: Option<&ClientCertBundle>,
) -> BTreeMap<String, String> {
    let mut facts = BTreeMap::from([
        ("agent".to_owned(), "zorvad".to_owned()),
        (
            "tpm_backed".to_owned(),
            identity_key.is_tpm_backed().to_string(),
        ),
    ]);
    if let Some(cert) = client_cert {
        facts.insert("cert_serial".to_owned(), cert.serial_hex.clone());
    }
    facts
}

/// Result of checking a signed Windows policy on this computer (`#60`).
struct WindowsPolicySplit {
    /// Checks that run: the signed checks that apply, plus the local checks.
    checks: Vec<zorva_core::ResolvedCheck>,
    /// Signed checks that apply to this computer.
    managed: Vec<zorva_core::ResolvedCheck>,
    /// Signed checks that do not apply to this computer, with the reasons.
    excluded: Vec<zorva_core::assignment_compat::Exclusion>,
}

/// Checks a signed Windows policy against this computer and keeps the local checks (`#60`).
fn split_windows_policy(
    signed: &[zorva_core::ResolvedCheck],
    local: &[zorva_core::ResolvedCheck],
    details: Option<&zorva_core::AgentDetails>,
) -> WindowsPolicySplit {
    use zorva_core::assignment_compat::{DeviceFacts, merge_windows_policy, review_checks};
    let facts = DeviceFacts::new(Platform::Windows, details);
    let merged = merge_windows_policy(&facts, signed, local);
    let managed = review_checks(&facts, signed).compatible;
    WindowsPolicySplit {
        checks: merged.compatible,
        managed,
        excluded: merged.excluded,
    }
}

/// Returns the edition, build and capabilities of this computer, or `None` if it cannot read them.
fn local_windows_details() -> Option<zorva_core::AgentDetails> {
    let snapshot = windows_native::current();
    windows_native::agent_details(Platform::Windows, Some(&snapshot))
}

fn restore_cached_bundle(
    policy_keyring: &PolicyKeyRing,
    device_id: DeviceId,
    persisted: Option<&PersistedState>,
) -> (DeviceSpec, Option<SignedPolicyBundle>, u64) {
    let mut last_policy_sequence = persisted.map_or(0, |p| p.last_policy_sequence);
    if let Some(bundle) = persisted.and_then(|p| p.active_bundle.clone()) {
        match policy_keyring.verify(&bundle, device_id, 0, Utc::now()) {
            Ok(payload) if payload.sequence < last_policy_sequence => {
                tracing::warn!("ignoring cached policy older than the last accepted revision");
            }
            Ok(payload) => {
                last_policy_sequence = payload.sequence;
                return (payload.spec, Some(bundle), last_policy_sequence);
            }
            Err(err) => {
                tracing::warn!(%err, "ignoring cached policy bundle that failed verification");
            }
        }
    }
    (DeviceSpec::default(), None, last_policy_sequence)
}

fn init_device_identity(
    state_path: Option<&Path>,
) -> (
    Option<DeviceIdentityStore>,
    Arc<DeviceIdentityKey>,
    Option<ClientCertBundle>,
) {
    let identity_store = state_path.map(DeviceIdentityStore::from_state_path);
    #[expect(
        clippy::expect_used,
        reason = "system CSPRNG failure during ephemeral device key fallback is unrecoverable"
    )]
    let identity_key = Arc::new(
        identity_store
            .as_ref()
            .and_then(|s| s.load_or_create_key().ok())
            .unwrap_or_else(|| {
                DeviceIdentityKey::generate(false).expect("generate device identity key")
            }),
    );
    let client_cert = identity_store
        .as_ref()
        .and_then(DeviceIdentityStore::load_cert);
    (identity_store, identity_key, client_cert)
}

fn persist_initial_state(
    path: &Path,
    secret_store: Option<&dyn DaemonSecretStore>,
    device_id: DeviceId,
    api_url: Option<String>,
    enrollment_token: Option<&str>,
    write_json: bool,
) {
    let snapshot = PersistedState::initial(device_id, api_url);
    if write_json
        && !path.exists()
        && let Err(err) = save_persisted_state(path, &snapshot)
    {
        tracing::warn!(%err, path = %path.display(), "unable to persist initial state");
    }
    if let Some(store) = secret_store
        && enrollment_token.is_some()
        && let Err(err) = store.store_enrollment_token(enrollment_token)
    {
        tracing::warn!(%err, "unable to persist initial enrollment token");
    }
}

fn load_or_initialize_database_state(
    store: &zorva_protect::store::Store,
    legacy_path: &Path,
    config: &ServiceConfig,
) -> std::io::Result<PersistedState> {
    if let Some(snapshot) = store.agent_snapshot().map_err(std::io::Error::other)? {
        return serde_json::from_str(&snapshot).map_err(std::io::Error::other);
    }

    let snapshot = match std::fs::read_to_string(legacy_path) {
        Ok(json) => serde_json::from_str(&json).map_err(std::io::Error::other)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            PersistedState::initial(DeviceId::new(), config.api_url.clone())
        }
        Err(error) => return Err(error),
    };

    let json = serde_json::to_string(&snapshot).map_err(std::io::Error::other)?;
    store
        .initialize_agent_snapshot(&json)
        .map_err(std::io::Error::other)?;
    let saved = store
        .agent_snapshot()
        .map_err(std::io::Error::other)?
        .ok_or_else(|| std::io::Error::other("missing initialized agent snapshot"))?;
    serde_json::from_str(&saved).map_err(std::io::Error::other)
}

/// Chooses where the daemon enrollment token is stored.
///
/// Windows seals it with DPAPI. Linux uses `systemd-creds` on Linux platforms only.
#[cfg(windows)]
fn daemon_secret_store(
    state_path: Option<&Path>,
    _platform: Platform,
) -> Option<Arc<dyn DaemonSecretStore>> {
    let path = state_path?;
    Some(Arc::new(secrets::DpapiSecretStore::from_state_path(path)))
}

/// Chooses where the daemon enrollment token is stored.
///
/// Linux uses `systemd-creds` on Linux platforms only. Other hosts store no token.
#[cfg(not(windows))]
fn daemon_secret_store(
    state_path: Option<&Path>,
    platform: Platform,
) -> Option<Arc<dyn DaemonSecretStore>> {
    let path = state_path?;
    host::runs_linux_providers(platform).then(|| {
        Arc::new(SystemdCredsSecretStore::from_state_path(path)) as Arc<dyn DaemonSecretStore>
    })
}

fn load_persisted_state(path: &Path) -> Option<PersistedState> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_persisted_state(path: &Path, state: &PersistedState) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let json = serde_json::to_string_pretty(state).map_err(std::io::Error::other)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(json.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// Checks that an existing `state.json` can be read and parsed.
///
/// A missing file is valid, and the agent starts fresh. An unreadable or corrupt
/// file is an error. The file is never moved, deleted or overwritten here, so an
/// administrator can inspect or restore it. Temporary files in the folder are
/// not touched. Saves replace the state atomically, so they leave no partial state.
fn verify_persisted_state(path: &Path) -> std::io::Result<()> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(std::io::Error::other(format!(
                "startup aborted: state file {} cannot be read ({error}); it was not changed",
                path.display()
            )));
        }
    };
    serde_json::from_str::<PersistedState>(&raw)
        .map(|_| ())
        .map_err(|error| {
            std::io::Error::other(format!(
                "startup aborted: state file {} is corrupt ({error}); it was not changed",
                path.display()
            ))
        })
}

#[derive(Debug, Deserialize)]
struct PackagesQuery {
    #[serde(default)]
    security_only: bool,
}

/// Builds the local IPC [`Router`].
pub fn build_router(state: ServiceState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/status", get(get_status))
        .route("/v1/telemetry/metrics", get(get_local_telemetry_metrics))
        .route("/v1/usb-policy", post(update_usb_policy))
        .route("/v1/usb-policy/preview", post(preview_usb_policy))
        .route("/v1/usb-policy/recover", post(recover_usb_policy))
        .route("/v1/mesh/status", get(get_mesh_status))
        .route("/v1/mesh/certs", post(mesh_runtime::issue_certificate))
        .route("/v1/cert/status", get(get_device_certificate_status))
        .route("/v1/packages", get(get_packages))
        .route("/v1/package-advisories", get(get_package_advisories))
        .route("/v1/vulnerabilities", get(get_vulnerabilities))
        .route("/v1/flatpaks", get(get_flatpaks))
        .route("/v1/flatpaks/user", post(report_user_flatpaks))
        .route("/v1/firmware", get(get_firmware))
        .route("/v1/checks", get(get_local_checks))
        .route("/v1/checks/run", post(run_local_checks))
        .route("/v1/checks/catalog", get(get_checks_catalog))
        .route("/v1/enroll", post(enroll))
        .route("/v1/enroll/code", post(enrollment_code::enroll))
        .route("/v1/sync", post(trigger_sync))
        .route("/v1/unenroll", post(unenroll))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(60),
        ))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        // A script is larger than the limit of the other routes.
        .merge(deep_scan::scripts::routes())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn embedded_protection_config(
    config: &ServiceConfig,
    data_dir: &Path,
) -> zorva_protect::ServiceConfig {
    let mut protection =
        zorva_protect::ServiceConfig::embedded(data_dir.to_owned(), config.hostname.clone());
    protection.enable_process_monitor = config.protection_process_monitor;
    protection.enable_network_attribution = config.protection_network_attribution;
    protection
        .injection_allowlist
        .clone_from(&config.protection_injection_allowlist);
    protection
        .fim_paths
        .clone_from(&config.protection_fim_paths);
    if let Some(interval) = config.protection_fim_interval_secs {
        protection.fim_interval_secs = interval.get();
    }
    protection.usb_mode.clone_from(&config.protection_usb_mode);
    protection
        .usb_allowlist
        .clone_from(&config.protection_usb_allowlist);
    if let Some(interval) = config.protection_usb_interval_secs {
        protection.usb_interval_secs = interval.get();
    }
    protection.block_dns_bypass = config.protection_block_dns_bypass;
    protection.fanotify_allowlist_required = config.protection_allowlist_required;
    protection.fanotify_audit_only = config.protection_audit_only;
    protection
        .feed_public_key
        .clone_from(&config.protection_feed_public_key);
    if let Some((source, directory)) = &config.protection_snapshot_paths {
        protection.snapshot_source.clone_from(source);
        protection.snapshot_directory = Some(directory.clone());
    }
    protection
}

fn validate_platform_config(config: &ServiceConfig) -> std::io::Result<()> {
    if host::runs_linux_providers(config.platform) {
        return mesh_runtime::validate_config(config);
    }
    if let Some(state_path) = config.state_path.as_deref().filter(|_| cfg!(windows)) {
        verify_persisted_state(state_path)?;
        verify_device_identity(state_path)?;
    }
    if config.mesh_endpoint.is_some() || config.protection_data_dir.is_some() {
        tracing::warn!(
            platform = %config.platform,
            "mesh and endpoint protection are Linux-only and stay disabled on this platform"
        );
    }
    Ok(())
}

/// Runs the local IPC HTTP server (and optional background sync loop) until shutdown.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if binding or serving fails.
pub async fn serve(config: ServiceConfig) -> std::io::Result<()> {
    serve_until(config, shutdown_signal()).await
}

/// Runs the agent until `shutdown` completes. The Windows service host uses this
/// to stop the agent when the Service Control Manager asks for a stop.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if the configuration is invalid, the device
/// identity cannot be loaded, or the listener fails.
pub async fn serve_until<F>(config: ServiceConfig, shutdown: F) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    validate_platform_config(&config)?;
    let sync_interval = config.sync_interval_secs;
    let reconcile_interval = config.reconcile_interval_secs;
    let protection_store = open_protection_store(&config)?;
    let mut state = if let (Some(store), Some(path)) = (&protection_store, &config.state_path) {
        let saved = load_or_initialize_database_state(store, path, &config)?;
        ServiceState::with_persisted_state(&config, Some(&saved), Some(store.clone()))
    } else {
        ServiceState::new(&config)
    };
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    initialize_telemetry(&mut state, &config).await;
    let device_id = state.inner.read().await.device.id;
    let protection = if let (Some(data_dir), Some(store)) =
        (&config.protection_data_dir, protection_store)
        && host::runs_linux_providers(config.platform)
    {
        let mut protection_config = embedded_protection_config(&config, data_dir);
        protection_config.enable_nftables = config.protection_ip_filter;
        if let Some(upstream) = config.protection_dns_upstream {
            protection_config.enable_dns_filter = true;
            protection_config.upstream_dns = upstream;
            protection_config.manage_resolved = config.protection_manage_resolved;
        }
        protection_config.enable_watcher = !config.protection_watch_dirs.is_empty();
        protection_config
            .watch_dirs
            .clone_from(&config.protection_watch_dirs);
        if let Some(timeout) = config.protection_exec_timeout_ms {
            protection_config.enable_fanotify = true;
            protection_config.fanotify_timeout_ms = timeout.get();
        }
        if let Some(interval) = config.protection_persistence_interval_secs {
            protection_config.enable_persistence_auditor = true;
            protection_config.persistence_interval_secs = interval.get();
        }
        protection_config.enable_ransomware_guard = !config.protection_canary_dirs.is_empty();
        protection_config
            .canary_dirs
            .clone_from(&config.protection_canary_dirs);
        let protection_state = zorva_protect::ServiceState::with_store(&protection_config, store)
            .map_err(|err| std::io::Error::other(err.to_string()))?
            .with_automatic_isolation(Arc::new(ProtectionIsolation(Arc::clone(&state.inner))));
        let protection_state = mesh_runtime::attach_dns(&state, protection_state).await;
        protection_state.set_endpoint_id(device_id.as_uuid()).await;
        state.protection = Some(protection_state.clone());
        Some((protection_config, protection_state))
    } else {
        None
    };

    state.apply_protection_policy().await;

    // Collect an initial package snapshot in the background so IPC is immediately responsive.
    let init_state = state.clone();
    tokio::spawn(async move {
        init_state.refresh_packages().await;
        let _ = init_state.reconcile_now().await;
    });

    if reconcile_interval > 0 {
        let rec_state = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(reconcile_interval));
            interval.tick().await;
            loop {
                interval.tick().await;
                let _ = rec_state.reconcile_now().await;
            }
        });
    }

    let stream_shutdown_tx = spawn_background_sync_and_stream(&state, sync_interval);
    deep_scan::spawn(state.clone());

    let management_state = state.clone();
    let shutdown_state = state.clone();
    let mut app = build_router(state);
    let protection = if let Some((protection_config, protection_state)) = protection {
        let runtime =
            zorva_protect::ProtectionRuntime::start(&protection_config, &protection_state).await;
        app = app.nest(
            "/v1/protect",
            build_protection_router(management_state, protection_state),
        );
        Some(runtime)
    } else {
        None
    };

    let mesh_owns_teardown =
        shutdown_state.mesh.is_some() && (protection.is_none() || !config.protection_ip_filter);
    let result = serve_ipc(config, app, &shutdown_state, shutdown).await;
    let _ = stream_shutdown_tx.send(true);
    shutdown_runtime(&shutdown_state, protection, mesh_owns_teardown).await;
    result
}

fn spawn_background_sync_and_stream(
    state: &ServiceState,
    sync_interval: u64,
) -> tokio::sync::watch::Sender<bool> {
    let (stream_shutdown_tx, stream_shutdown_rx) = tokio::sync::watch::channel(false);
    if sync_interval > 0 {
        let bg_state = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(sync_interval));
            interval.tick().await;
            loop {
                interval.tick().await;
                let _ = perform_sync(&bg_state).await;
            }
        });
        command_stream::spawn_background_stream(state.clone(), stream_shutdown_rx);
    }
    stream_shutdown_tx
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn initialize_telemetry(state: &mut ServiceState, config: &ServiceConfig) {
    if let Some(path) = config.state_path.as_deref().and_then(Path::parent) {
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        if let Err(error) = prepare_telemetry_directory(path) {
            tracing::warn!(%error, "telemetry directory is unavailable or unsafe");
            state.telemetry_init_error = Some(error.kind());
            return;
        }
        state.telemetry_init_error = None;
        let runtime = Arc::new(telemetry::runtime::TelemetryRuntime::new_with_cursor_dir(
            &path.join("telemetry").join("spool"),
            &path.join("telemetry"),
            config.telemetry_spool_max_bytes.get(),
        ));
        if let Err(error) = runtime.refresh(state, false).await {
            tracing::warn!(%error, "could not start telemetry runtime");
        }
        state.telemetry_runtime = Some(runtime);
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn prepare_telemetry_directory(state_dir: &Path) -> std::io::Result<()> {
    let unsafe_directory = || {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "telemetry parent is not safely owned",
        )
    };
    let state_metadata = std::fs::symlink_metadata(state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
        if !state_metadata.file_type().is_dir()
            || state_metadata.uid() != nix::unistd::geteuid().as_raw()
            || state_metadata.mode() & 0o022 != 0
        {
            return Err(unsafe_directory());
        }
        let telemetry = state_dir.join("telemetry");
        match std::fs::DirBuilder::new().mode(0o700).create(&telemetry) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = std::fs::symlink_metadata(telemetry)?;
        if !metadata.file_type().is_dir()
            || metadata.uid() != nix::unistd::geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err(unsafe_directory());
        }
    }
    #[cfg(not(unix))]
    {
        if state_metadata.file_type().is_symlink() || !state_metadata.file_type().is_dir() {
            return Err(unsafe_directory());
        }
        let telemetry = state_dir.join("telemetry");
        match std::fs::create_dir(&telemetry) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = std::fs::symlink_metadata(telemetry)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
            return Err(unsafe_directory());
        }
    }
    Ok(())
}

/// Confirms that the device identity can be loaded before the service accepts requests.
///
/// On Windows, a present key that cannot be read or unsealed stops startup. The key
/// file is left unchanged so an administrator can restore it.
fn verify_device_identity(state_path: &Path) -> std::io::Result<()> {
    DeviceIdentityStore::from_state_path(state_path)
        .load_or_create_key()
        .map(|_| ())
        .map_err(|error| std::io::Error::other(format!("startup aborted: {error}")))
}

fn open_protection_store(
    config: &ServiceConfig,
) -> std::io::Result<Option<zorva_protect::store::Store>> {
    if !host::runs_linux_providers(config.platform) {
        return Ok(None);
    }
    let Some(data_dir) = &config.protection_data_dir else {
        return Ok(None);
    };
    if config.socket_path.is_none() || !cfg!(unix) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "embedded protection requires Unix socket IPC",
        ));
    }
    prepare_protection_dir(data_dir)?;
    zorva_protect::store::Store::open(&data_dir.join("eep.db"))
        .map(Some)
        .map_err(std::io::Error::other)
}

async fn shutdown_runtime(
    state: &ServiceState,
    protection: Option<zorva_protect::ProtectionRuntime>,
    mesh_owns_teardown: bool,
) {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Some(runtime) = &state.telemetry_runtime
        && let Err(error) = runtime.shutdown().await
    {
        tracing::warn!(%error, "could not stop telemetry runtime");
    }
    mesh_runtime::clear(state, true).await;
    if let Some(runtime) = protection {
        runtime.shutdown().await;
    }
    if mesh_owns_teardown {
        use zorva_protect::network::nftables::{FirewallTable, teardown};
        if let Err(error) = teardown(FirewallTable::Zorva).await {
            tracing::warn!(%error, "failed to tear down mesh firewall table");
        }
    }
}

async fn update_unified_isolation(
    State((management, protection)): State<(ServiceState, zorva_protect::ServiceState)>,
    peer: Option<Extension<axum::extract::ConnectInfo<zorva_protect::auth::PeerCreds>>>,
    Json(request): Json<zorva_core::ProtectionIsolationRequest>,
) -> Result<Json<zorva_core::ProtectionServiceStatus>, zorva_protect::ServiceError> {
    use zorva_protect::ServiceError;

    if peer.is_none_or(|Extension(peer)| peer.0.uid != 0) {
        return Err(ServiceError::Forbidden(
            "host isolation requires a root Unix peer".to_owned(),
        ));
    }
    set_protection_isolation(&management.inner, &protection, request.isolated, None)
        .await
        .map(Json)
}

#[derive(Debug)]
struct ProtectionIsolation(Arc<RwLock<InnerState>>);

impl zorva_protect::AutomaticIsolation for ProtectionIsolation {
    fn isolate<'a>(
        &'a self,
        protection: &'a zorva_protect::ServiceState,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), zorva_protect::ServiceError>> + Send + 'a>>
    {
        Box::pin(async move {
            set_protection_isolation(&self.0, protection, true, None)
                .await
                .map(|_| ())
        })
    }
}

async fn set_protection_isolation(
    management: &RwLock<InnerState>,
    protection: &zorva_protect::ServiceState,
    isolated: bool,
    expected_api_url: Option<&str>,
) -> Result<zorva_core::ProtectionServiceStatus, zorva_protect::ServiceError> {
    use zorva_protect::ServiceError;
    let (api_url, existing_pin, verified_peer) = {
        let guard = management.read().await;
        (
            guard.api_url.clone(),
            guard.management_pin.clone(),
            guard.last_management_peer,
        )
    };
    if expected_api_url.is_some() && expected_api_url != api_url.as_deref() {
        return Err(ServiceError::BadRequest(
            "management endpoint changed before command execution".to_owned(),
        ));
    }
    let pin = if isolated {
        if let Some(existing) = existing_pin {
            Some(existing)
        } else if let Some(url) = &api_url {
            Some(resolve_management_pin(url, verified_peer).await?)
        } else {
            None
        }
    } else {
        None
    };

    let mut guard = management.write().await;
    if (isolated || expected_api_url.is_some()) && guard.api_url != api_url {
        return Err(ServiceError::BadRequest(
            "management endpoint changed during isolation setup".to_owned(),
        ));
    }
    let addresses = pin.as_ref().map_or(&[][..], |pin| pin.addresses.as_slice());
    let status = protection
        .set_unified_isolation(isolated, addresses)
        .await?;
    guard.isolation_active = isolated;
    guard.management_pin = pin;
    Ok(status)
}

async fn resolve_management_pin(
    raw: &str,
    verified_peer: Option<SocketAddr>,
) -> Result<ManagementPin, zorva_protect::ServiceError> {
    use zorva_protect::ServiceError;
    let url = reqwest::Url::parse(raw)
        .map_err(|err| ServiceError::BadRequest(format!("invalid management URL: {err}")))?;
    let host = url
        .host_str()
        .filter(|_| matches!(url.scheme(), "http" | "https"))
        .ok_or_else(|| {
            ServiceError::BadRequest(
                "host isolation requires an HTTP or HTTPS management server".to_owned(),
            )
        })?
        .trim_matches(['[', ']']);
    let port = url
        .port_or_known_default()
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            ServiceError::BadRequest("host isolation requires a management server port".to_owned())
        })?;
    let mut addresses = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map_or_else(Vec::new, std::iter::Iterator::collect::<Vec<_>>);
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.is_empty() {
        let Some(peer) =
            verified_peer.filter(|peer| peer.port() == port && url.scheme() == "https")
        else {
            return Err(ServiceError::BadRequest(
                "could not resolve the management server before isolation".to_owned(),
            ));
        };
        tracing::info!(%peer, "using the last verified management address during isolation");
        addresses.push(peer);
    }
    Ok(ManagementPin {
        host: host.to_owned(),
        addresses,
    })
}

fn prepare_protection_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path)?;
    #[cfg(unix)]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn build_protection_router(
    management_state: ServiceState,
    protection_state: zorva_protect::ServiceState,
) -> Router {
    let (protection_routes, desktop_reads) =
        zorva_protect::embedded_routers(protection_state.clone());
    protection_routes
        .merge(
            desktop_reads.route_layer(axum::middleware::from_fn_with_state(
                management_state.clone(),
                authorize_protection_read,
            )),
        )
        .merge(
            Router::new()
                .route("/isolation", post(update_unified_isolation))
                .with_state((management_state, protection_state)),
        )
        .layer(axum::middleware::from_fn(attach_protection_peer))
}

async fn authorize_protection_read(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, (StatusCode, Json<ProblemDetails>)> {
    if peer.as_ref().is_none_or(|peer| peer.0.0.peer.is_none()) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ProblemDetails::new(
                "https://openhatos.org/problems/forbidden",
                "Forbidden",
                StatusCode::FORBIDDEN.as_u16(),
                "Protection details require a Unix socket connection.",
            )),
        ));
    }
    authorize_mutation(&state, peer, PolkitAction::ProtectionRead).await?;
    Ok(next.run(request).await)
}

async fn attach_protection_peer(
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::extract::ConnectInfo;

    let peer = request
        .extensions()
        .get::<ConnectInfo<PeerConnectInfo>>()
        .and_then(|info| info.0.peer);
    if let Some(peer) = peer {
        request
            .extensions_mut()
            .insert(ConnectInfo(zorva_protect::auth::PeerCreds {
                uid: peer.uid,
                gid: peer.gid,
                pid: peer.pid,
            }));
    }
    next.run(request).await
}

async fn serve_ipc<F>(
    config: ServiceConfig,
    app: Router,
    _state: &ServiceState,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    #[cfg(windows)]
    if let Some(pipe) = config.status_pipe {
        let mailbox = config.enrollment_mailbox.clone().map(|dir| {
            std::fs::create_dir_all(&dir)
                .map(|()| tokio::spawn(enrollment_mailbox::run(_state.clone(), dir)))
        });
        let mailbox = match mailbox {
            Some(Err(error)) => return Err(error),
            Some(Ok(task)) => Some(task),
            None => None,
        };
        let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let firewall = config.firewall_mailbox.clone().and_then(|dir| {
            if let Err(error) = std::fs::create_dir_all(&dir) {
                tracing::warn!(%error, "firewall review unavailable");
                return None;
            }
            Some(tokio::spawn(firewall_enable::run(
                _state.clone(),
                dir,
                stopping.clone(),
            )))
        });
        let result = windows_status::serve_status_pipe(&pipe, _state.clone(), shutdown).await;
        if let Some(task) = mailbox {
            task.abort();
        }
        stopping.store(true, std::sync::atomic::Ordering::Release);
        if let Some(task) = firewall {
            task.abort();
        }
        return result;
    }
    let bind_addr = config.bind_addr;
    #[cfg(unix)]
    if let Some(socket_path) = config.socket_path {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if socket_path.exists() {
            std::fs::remove_file(&socket_path)?;
        }
        let listener = tokio::net::UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666))?;
        tracing::info!(
            socket_path = %socket_path.display(),
            api_url = ?config.api_url,
            "starting zorvad on Unix domain socket"
        );
        return axum::serve(
            listener,
            app.into_make_service_with_connect_info::<PeerConnectInfo>(),
        )
        .with_graceful_shutdown(shutdown)
        .await;
    }

    tracing::info!(%bind_addr, api_url = ?config.api_url, "starting zorvad on TCP");
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<PeerConnectInfo>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

async fn health() -> &'static str {
    "ok"
}

async fn get_mesh_status(
    State(state): State<ServiceState>,
) -> Json<zorva_core::MeshDataplaneStatus> {
    Json(mesh_runtime::status(&state).await)
}

async fn get_device_certificate_status(
    State(state): State<ServiceState>,
) -> Json<Option<zorva_ipc::DeviceCertificateStatus>> {
    let guard = state.inner.read().await;
    let now = Utc::now();
    Json(
        guard
            .client_cert
            .as_ref()
            .map(|certificate| zorva_ipc::DeviceCertificateStatus {
                serial_hex: certificate.serial_hex.clone(),
                expires_at: certificate.not_after,
                within_validity_period: certificate.not_before <= now
                    && now < certificate.not_after,
            }),
    )
}

async fn get_status(State(state): State<ServiceState>) -> Json<LocalServiceStatus> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let telemetry_status = if let Some(runtime) = &state.telemetry_runtime {
        Some(runtime.status().await)
    } else {
        None
    };
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let telemetry_status = None;
    let guard = state.inner.read().await;
    let mut device = guard.device.clone();
    device.status.telemetry = if guard.device.enrollment == EnrollmentState::Enrolled
        && guard.device.spec.telemetry.is_some()
    {
        telemetry_status
    } else {
        None
    };
    Json(LocalServiceStatus {
        device,
        api_url: guard.api_url.clone(),
        last_sync: guard.last_sync,
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        telemetry_spool_limit_bytes: state
            .telemetry_runtime
            .as_ref()
            .map(|runtime| runtime.spool_limit_bytes()),
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        telemetry_spool_limit_bytes: None,
        deep_scan: deep_scan::local_status(&state, guard.device.spec.deep_scan.as_ref()),
    })
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn get_local_telemetry_metrics() -> axum::response::Response {
    use telemetry::metrics::HostSource as _;
    static SAMPLER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let Ok(permit) = SAMPLER.try_acquire() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "A local metrics sample is already running.",
        )
            .into_response();
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut source = telemetry::metrics::SysinfoSource::default();
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        let sample = source.sample();
        zorva_ipc::LocalTelemetryMetrics {
            cpu_utilization: sample.cpu_utilization,
            memory_total: sample.memory_total,
            memory_used: sample.memory_used,
            swap_total: sample.swap_total,
            swap_used: sample.swap_used,
            filesystems: sample
                .filesystems
                .into_iter()
                .map(|fs| zorva_ipc::LocalTelemetryFilesystem {
                    device: fs.device,
                    mount: fs.mount,
                    total: fs.total,
                    free: fs.free,
                    available: fs.available,
                })
                .collect(),
            load: sample.load,
            network: sample
                .network
                .into_iter()
                .map(|net| zorva_ipc::LocalTelemetryNetwork {
                    name: net.name,
                    received: net.received,
                    transmitted: net.transmitted,
                })
                .collect(),
            uptime_secs: sample.uptime_secs,
            sampled_at: sample.at.into(),
        }
    })
    .await;
    match result {
        Ok(sample) => Json(sample).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not collect local metrics.",
        )
            .into_response(),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
async fn get_local_telemetry_metrics() -> axum::response::Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        "Local metrics are not available on this platform.",
    )
        .into_response()
}

async fn get_packages(
    State(state): State<ServiceState>,
    Query(query): Query<PackagesQuery>,
) -> Json<zorva_ipc::LocalPackageInventory> {
    let guard = state.inner.read().await;
    let mut inv = guard.packages.clone().unwrap_or_else(|| {
        let mut inventory =
            PackageInventory::from_parts(Utc::now(), Vec::new(), Vec::new(), Vec::new());
        inventory.summary.updates_status = zorva_core::PackageDataStatus::Unknown;
        inventory.summary.security_advisories_status = zorva_core::PackageDataStatus::Unknown;
        inventory
    });

    if query.security_only {
        inv.installed.clear();
        inv.updates.retain(|u| u.advisory_id.is_some());
    }
    Json(zorva_ipc::LocalPackageInventory {
        inventory: inv,
        inventory_reported: Some(guard.packages.is_some()),
        rpm_inventory_last_refresh_ok: guard.rpm_inventory_last_refresh_ok,
    })
}

async fn get_package_advisories(
    State(state): State<ServiceState>,
) -> Result<Json<zorva_ipc::LocalPackageAdvisories>, StatusCode> {
    let inventory = state
        .inner
        .read()
        .await
        .packages
        .clone()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let path = state.advisory_cache_path.with_file_name("kev.json");
    tokio::task::spawn_blocking(move || package_advisory_report(inventory, &path))
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn package_advisory_report(
    inventory: PackageInventory,
    kev_path: &std::path::Path,
) -> zorva_ipc::LocalPackageAdvisories {
    let kev = read_advisory_cache(kev_path)
        .ok()
        .and_then(|(text, updated)| {
            zorva_core::protection::advisories::known_exploited_from_json(&text)
                .ok()
                .map(|known| (known, updated))
        });
    let advisories = inventory
        .security_advisories
        .into_iter()
        .map(|advisory| {
            let known_exploited_cves = kev.as_ref().map_or_else(Vec::new, |(known, _)| {
                advisory
                    .cves
                    .iter()
                    .filter(|cve| {
                        zorva_core::protection::advisories::normalize_cve_id(cve)
                            .is_some_and(|id| known.contains(&id))
                    })
                    .cloned()
                    .collect()
            });
            zorva_ipc::LocalPackageAdvisory {
                advisory,
                known_exploited_cves,
            }
        })
        .collect();
    let now = Utc::now();
    let kev_updated_at = kev.map(|(_, updated)| updated);
    zorva_ipc::LocalPackageAdvisories {
        collected_at: inventory.collected_at,
        inventory_freshness: zorva_ipc::AdvisoryFreshness::from_timestamp(
            Some(inventory.collected_at),
            now,
        ),
        status: inventory.summary.security_advisories_status,
        kev_updated_at,
        kev_freshness: zorva_ipc::AdvisoryFreshness::from_timestamp(kev_updated_at, now),
        advisories,
    }
}

async fn get_vulnerabilities(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
) -> Result<Json<zorva_ipc::LocalVulnerabilities>, StatusCode> {
    let (installed, sources, coverage) = {
        use zorva_core::protection::advisories::{PackageSource, inventory_software, rpm_source};
        let guard = state.inner.read().await;
        let local_flatpak = visible_flatpak_inventory(&guard, peer_uid(peer));
        if guard.packages.is_none() && local_flatpak.is_none() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let source = rpm_source(guard.device.platform, &guard.device.status.os_version);
        let empty = PackageInventory::from_parts(Utc::now(), Vec::new(), Vec::new(), Vec::new());
        let packages = guard.packages.as_ref().unwrap_or(&empty);
        let installed = inventory_software(packages, local_flatpak.as_ref(), &source);
        let mut sources = Vec::new();
        if guard.packages.is_some() {
            sources.push(source);
        }
        if local_flatpak.is_some() {
            sources.push(PackageSource::Flatpak);
        }
        (
            installed,
            sources,
            VulnerabilityInventoryCoverage {
                rpm_inventory_last_refresh_ok: guard.rpm_inventory_last_refresh_ok,
                rpm_inventory_collected_at: guard
                    .packages
                    .as_ref()
                    .map(|inventory| inventory.collected_at),
                flatpak_included: local_flatpak.is_some(),
                flatpak_apps_unversioned: guard
                    .flatpak
                    .as_ref()
                    .filter(|inventory| inventory.apps_collected)
                    .map(|inventory| {
                        inventory
                            .apps
                            .iter()
                            .filter(|app| {
                                !zorva_core::protection::advisories::flatpak_version_known(
                                    &app.version,
                                )
                            })
                            .count()
                    }),
                flatpak_runtimes_included: guard
                    .flatpak
                    .as_ref()
                    .is_some_and(|inventory| inventory.runtimes_collected),
                flatpak_runtimes_unversioned: guard.flatpak.as_ref().map_or(0, |inventory| {
                    inventory
                        .runtimes
                        .iter()
                        .filter(|runtime| {
                            runtime.version.as_deref().is_none_or(|version| {
                                !zorva_core::protection::advisories::flatpak_version_known(version)
                            })
                        })
                        .count()
                }),
                user_flatpak_coverage: local_flatpak.as_ref().map_or_else(Vec::new, |inventory| {
                    inventory.user_inventories.iter().map(|user| zorva_ipc::UserFlatpakCoverage {
                        uid: user.uid,
                        received_at: user.received_at,
                        apps_unversioned: user.apps_collected.then(|| user.apps.iter().filter(|app| !zorva_core::protection::advisories::flatpak_version_known(&app.version)).count()),
                        runtimes_unversioned: user.runtimes_collected.then(|| user.runtimes.iter().filter(|runtime| runtime.version.as_deref().is_none_or(|version| !zorva_core::protection::advisories::flatpak_version_known(version))).count()),
                    }).collect()
                }),
            },
        )
    };
    let path = state.advisory_cache_path.clone();
    tokio::task::spawn_blocking(move || {
        local_vulnerabilities(&path, installed, &sources, &coverage)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map(Json)
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

struct VulnerabilityInventoryCoverage {
    rpm_inventory_last_refresh_ok: Option<bool>,
    rpm_inventory_collected_at: Option<DateTime<Utc>>,
    flatpak_included: bool,
    flatpak_apps_unversioned: Option<usize>,
    flatpak_runtimes_included: bool,
    flatpak_runtimes_unversioned: usize,
    user_flatpak_coverage: Vec<zorva_ipc::UserFlatpakCoverage>,
}

fn local_vulnerabilities(
    path: &std::path::Path,
    installed: Vec<zorva_core::protection::advisories::InstalledSoftware>,
    sources: &[zorva_core::protection::advisories::PackageSource],
    inventory_coverage: &VulnerabilityInventoryCoverage,
) -> Result<zorva_ipc::LocalVulnerabilities, String> {
    use zorva_core::protection::advisories::{
        advisories_from_osv_json, annotate_known_exploited, ecosystem_coverage,
        include_uncheckable_versions, known_exploited_from_json, match_scoped_advisories,
        sources_without_scoped_advisories,
    };
    let (text, updated) = read_advisory_cache(path)?;
    let mut advisories = advisories_from_osv_json(&text)?;
    let kev = read_advisory_cache(&path.with_file_name("kev.json"))
        .ok()
        .and_then(|(text, updated)| {
            known_exploited_from_json(&text)
                .ok()
                .map(|known| (known, updated))
        });
    if let Some((known, _)) = &kev {
        annotate_known_exploited(&mut advisories, known);
    }
    let mut coverage = ecosystem_coverage(&advisories, sources);
    include_uncheckable_versions(&mut coverage, &installed, &advisories);
    let now = Utc::now();
    let kev_updated_at = kev.map(|(_, updated)| updated);
    Ok(zorva_ipc::LocalVulnerabilities {
        cache_updated_at: updated,
        cache_freshness: zorva_ipc::AdvisoryFreshness::from_timestamp(Some(updated), now),
        kev_updated_at,
        kev_freshness: zorva_ipc::AdvisoryFreshness::from_timestamp(kev_updated_at, now),
        rpm_inventory_last_refresh_ok: inventory_coverage.rpm_inventory_last_refresh_ok,
        rpm_inventory_collected_at: inventory_coverage.rpm_inventory_collected_at,
        flatpak_included: inventory_coverage.flatpak_included,
        flatpak_apps_unversioned: inventory_coverage.flatpak_apps_unversioned,
        flatpak_runtimes_included: inventory_coverage.flatpak_runtimes_included,
        flatpak_runtimes_unversioned: inventory_coverage.flatpak_runtimes_unversioned,
        user_flatpak_coverage: inventory_coverage.user_flatpak_coverage.clone(),
        unscoped_advisories: coverage.unscoped_advisories,
        unsupported_range_advisories: coverage.unsupported_range_advisories,
        ignored_ecosystems: coverage.ignored_ecosystems,
        sources_without_scoped_advisories: Some(sources_without_scoped_advisories(
            &advisories,
            sources,
        )),
        findings: match_scoped_advisories(installed, &advisories),
    })
}

fn read_advisory_cache(path: &std::path::Path) -> Result<(String, chrono::DateTime<Utc>), String> {
    use std::io::Read as _;
    const MAX_CACHE_BYTES: u64 = 32 * 1024 * 1024;
    let file = std::fs::File::open(path).map_err(|err| err.to_string())?;
    let updated = file
        .metadata()
        .and_then(|metadata| metadata.modified())
        .map_err(|err| err.to_string())?;
    let mut bytes = Vec::new();
    file.take(MAX_CACHE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| err.to_string())?;
    if bytes.len() as u64 > MAX_CACHE_BYTES {
        return Err("advisory cache is too large".to_owned());
    }
    let text = String::from_utf8(bytes).map_err(|err| err.to_string())?;
    Ok((text, updated.into()))
}

const USER_FLATPAK_MAX_AGE_HOURS: i64 = 24;
const USER_FLATPAK_MAX_USERS: usize = 32;
const USER_FLATPAK_MAX_BYTES: usize = 128 * 1024;

fn peer_uid(peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>) -> Option<u32> {
    peer.and_then(|Extension(ConnectInfo(info))| info.peer.map(|credentials| credentials.uid))
}

fn fresh_user_flatpaks(
    guard: &InnerState,
    uid: Option<u32>,
) -> Vec<zorva_core::UserFlatpakInventory> {
    let cutoff = Utc::now() - chrono::Duration::hours(USER_FLATPAK_MAX_AGE_HOURS);
    guard
        .user_flatpaks
        .values()
        .filter(|report| {
            report.received_at >= cutoff && uid.is_some_and(|uid| uid == 0 || uid == report.uid)
        })
        .cloned()
        .collect()
}

fn visible_flatpak_inventory(guard: &InnerState, uid: Option<u32>) -> Option<FlatpakInventory> {
    let reports = fresh_user_flatpaks(guard, uid);
    if guard.flatpak.is_none() && reports.is_empty() {
        return None;
    }
    let mut inventory = guard.flatpak.clone().unwrap_or_else(|| {
        let mut empty =
            FlatpakInventory::from_parts(Utc::now(), Vec::new(), Vec::new(), Vec::new());
        empty.apps_collected = false;
        empty.remotes_collected = Some(false);
        empty.updates_collected = Some(false);
        empty
    });
    inventory.user_inventories = reports;
    Some(inventory)
}

async fn report_user_flatpaks(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
    Json(mut report): Json<zorva_core::UserFlatpakReport>,
) -> Result<StatusCode, StatusCode> {
    let uid = peer_uid(peer).ok_or(StatusCode::UNAUTHORIZED)?;
    if serde_json::to_vec(&report)
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .len()
        > USER_FLATPAK_MAX_BYTES
        || report.apps.len() > 1024
        || report.runtimes.len() > 1024
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    // The sender cannot attribute its entries to a system installation.
    for app in &mut report.apps {
        app.installation = zorva_core::FlatpakInstallation::User;
    }
    for runtime in &mut report.runtimes {
        runtime.installation = zorva_core::FlatpakInstallation::User;
    }
    let now = Utc::now();
    let mut guard = state.inner.write().await;
    let cutoff = now - chrono::Duration::hours(USER_FLATPAK_MAX_AGE_HOURS);
    guard
        .user_flatpaks
        .retain(|_, item| item.received_at >= cutoff);
    if guard
        .user_flatpaks
        .get(&uid)
        .is_some_and(|previous| now - previous.received_at < chrono::Duration::seconds(10))
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    if !guard.user_flatpaks.contains_key(&uid)
        && guard.user_flatpaks.len() >= USER_FLATPAK_MAX_USERS
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    guard.user_flatpaks.insert(
        uid,
        zorva_core::UserFlatpakInventory {
            uid,
            received_at: now,
            apps_collected: report.apps_collected,
            apps: report.apps,
            runtimes_collected: report.runtimes_collected,
            runtimes: report.runtimes,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn get_flatpaks(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
) -> Json<FlatpakInventory> {
    let guard = state.inner.read().await;
    let inv = visible_flatpak_inventory(&guard, peer_uid(peer)).unwrap_or_else(|| {
        let mut empty =
            FlatpakInventory::from_parts(Utc::now(), Vec::new(), Vec::new(), Vec::new());
        empty.apps_collected = false;
        empty.remotes_collected = Some(false);
        empty.updates_collected = Some(false);
        empty
    });
    Json(inv)
}

async fn get_firmware(State(state): State<ServiceState>) -> Json<FirmwareInventory> {
    let guard = state.inner.read().await;
    let inv = guard
        .firmware
        .clone()
        .unwrap_or_else(|| FirmwareInventory::from_parts(Utc::now(), None, Vec::new()));
    Json(inv)
}

async fn get_checks_catalog(State(state): State<ServiceState>) -> Json<Vec<CheckDefinition>> {
    Json(state.check_engine.catalog().to_vec())
}

fn active_local_exceptions(
    checks: &[zorva_core::ResolvedCheck],
    now: DateTime<Utc>,
) -> std::collections::BTreeSet<zorva_core::CheckId> {
    checks
        .iter()
        .filter(|check| check.excepted_until.is_some_and(|expiry| expiry > now))
        .map(|check| check.check_id.clone())
        .collect()
}

async fn build_local_checks_response(state: &ServiceState) -> zorva_ipc::LocalChecksResponse {
    let guard = state.inner.read().await;
    local_checks_from_state(state, &guard)
}

/// Device state stored for a recorded evaluation. Windows results follow the baseline rules.
fn recorded_state(
    platform: Platform,
    base_state: DeviceState,
    results: &[zorva_core::CheckResult],
    excepted: &std::collections::BTreeSet<zorva_core::CheckId>,
) -> DeviceState {
    if platform == Platform::Windows {
        windows_baseline::assess(base_state, 0, results, excepted).0
    } else {
        base_state
    }
}

fn local_checks_from_state(
    state: &ServiceState,
    guard: &InnerState,
) -> zorva_ipc::LocalChecksResponse {
    let catalog = state.check_engine.catalog().to_vec();
    let severities: BTreeMap<zorva_core::CheckId, zorva_core::Severity> =
        catalog.iter().map(|d| (d.id.clone(), d.severity)).collect();
    let results_ready = guard.evaluated_checks.as_ref() == Some(&guard.device.spec.checks);
    let results = if results_ready {
        guard.device.status.check_results.clone()
    } else {
        Vec::new()
    };
    let evaluated_at = results
        .iter()
        .map(|result| result.evaluated_at)
        .min()
        .unwrap_or(guard.device.status.last_seen);
    let excepted = active_local_exceptions(&guard.device.spec.checks, Utc::now());
    let (computed_state, computed_score) = zorva_core::compute_device_compliance(
        &results,
        &severities,
        &excepted,
        evaluated_at,
        Utc::now(),
        7,
    );
    // Windows results follow the stricter baseline rules. Other platforms keep RFC-0002 § 8.
    let (scored_state, score) = if guard.device.platform == Platform::Windows {
        windows_baseline::assess(computed_state, computed_score, &results, &excepted)
    } else {
        (computed_state, computed_score)
    };
    zorva_ipc::LocalChecksResponse {
        state: if results_ready {
            scored_state
        } else {
            DeviceState::Stale
        },
        score,
        results,
        excepted_checks: Some(excepted.into_iter().collect()),
        catalog,
    }
}

async fn get_local_checks(
    State(state): State<ServiceState>,
) -> Json<zorva_ipc::LocalChecksResponse> {
    Json(build_local_checks_response(&state).await)
}

async fn run_local_checks(
    State(state): State<ServiceState>,
    connect_info: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
) -> Result<Json<zorva_ipc::LocalChecksResponse>, (StatusCode, Json<ProblemDetails>)> {
    authorize_mutation(&state, connect_info, PolkitAction::ChecksRun).await?;
    let _ = state.reconcile_now().await;
    Ok(Json(build_local_checks_response(&state).await))
}

async fn update_usb_policy(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
    Json(update): Json<zorva_core::protection::UsbPolicyUpdate>,
) -> Result<Json<zorva_core::protection::UsbPolicyStatus>, axum::response::Response> {
    use axum::response::IntoResponse as _;
    if peer
        .as_ref()
        .is_none_or(|Extension(ConnectInfo(info))| info.peer.is_none())
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ProblemDetails::new(
                "https://openhatos.org/problems/forbidden",
                "Forbidden",
                StatusCode::FORBIDDEN.as_u16(),
                "USB policy changes require a Unix socket connection.",
            )),
        )
            .into_response());
    }
    authorize_mutation(&state, peer, PolkitAction::ManageUsbPolicy)
        .await
        .map_err(IntoResponse::into_response)?;
    let protection = state
        .protection
        .as_ref()
        .ok_or_else(|| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
    protection
        .update_usb_policy(update)
        .await
        .map(Json)
        .map_err(IntoResponse::into_response)
}

async fn preview_usb_policy(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
    Json(update): Json<zorva_core::protection::UsbPolicyUpdate>,
) -> Result<Json<zorva_core::protection::UsbPolicyPreview>, axum::response::Response> {
    use axum::response::IntoResponse as _;
    if peer
        .as_ref()
        .is_none_or(|Extension(ConnectInfo(info))| info.peer.is_none())
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ProblemDetails::new(
                "https://openhatos.org/problems/forbidden",
                "Forbidden",
                StatusCode::FORBIDDEN.as_u16(),
                "USB policy previews require a Unix socket connection.",
            )),
        )
            .into_response());
    }
    // A preview includes USB serials, which are also present in protected events.
    authorize_mutation(&state, peer, PolkitAction::ManageUsbPolicy)
        .await
        .map_err(IntoResponse::into_response)?;
    authorize_mutation(&state, peer, PolkitAction::ProtectionRead)
        .await
        .map_err(IntoResponse::into_response)?;
    let protection = state
        .protection
        .as_ref()
        // The preview provider enumerates USB devices through Linux sysfs.
        .filter(|_| cfg!(target_os = "linux"))
        .ok_or_else(|| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
    protection
        .preview_usb_policy(update)
        .await
        .map(Json)
        .map_err(IntoResponse::into_response)
}

async fn recover_usb_policy(
    State(state): State<ServiceState>,
    peer: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
) -> Result<Json<zorva_core::protection::UsbPolicyRecoveryResult>, axum::response::Response> {
    use axum::response::IntoResponse as _;
    if peer
        .as_ref()
        .is_none_or(|Extension(ConnectInfo(info))| info.peer.is_none())
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ProblemDetails::new(
                "https://openhatos.org/problems/forbidden",
                "Forbidden",
                StatusCode::FORBIDDEN.as_u16(),
                "USB policy recovery requires a Unix socket connection.",
            )),
        )
            .into_response());
    }
    authorize_mutation(&state, peer, PolkitAction::ManageUsbPolicy)
        .await
        .map_err(IntoResponse::into_response)?;
    let protection = state
        .protection
        .as_ref()
        .filter(|_| cfg!(target_os = "linux"))
        .ok_or_else(|| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
    protection
        .recover_usb_policy()
        .await
        .map(Json)
        .map_err(IntoResponse::into_response)
}

async fn authorize_mutation(
    state: &ServiceState,
    connect_info: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
    action: PolkitAction,
) -> Result<(), (StatusCode, Json<ProblemDetails>)> {
    let peer: Option<PeerCredentials> = connect_info.and_then(|Extension(ConnectInfo(ci))| ci.peer);
    let authorizer = Arc::clone(&state.authorizer);
    let result = tokio::task::spawn_blocking(move || authorizer.authorize(peer, action))
        .await
        .map_err(|err| {
            tracing::error!(%err, "Polkit authorization worker panicked");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ProblemDetails::new(
                    "https://openhatos.org/problems/internal",
                    "Internal Server Error",
                    StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                    "Authorization check failed unexpectedly.",
                )),
            )
        })?;

    result.map_err(|reason| {
        tracing::warn!(action = action.action_id(), %reason, "unauthorized local IPC request");
        (
            StatusCode::FORBIDDEN,
            Json(ProblemDetails::new(
                "https://openhatos.org/problems/forbidden",
                "Forbidden",
                StatusCode::FORBIDDEN.as_u16(),
                reason,
            )),
        )
    })
}

async fn enroll(
    State(state): State<ServiceState>,
    connect_info: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
    Json(req): Json<EnrollRequest>,
) -> impl IntoResponse {
    if let Err(err_resp) = authorize_mutation(&state, connect_info, PolkitAction::Enroll).await {
        return err_resp.into_response();
    }

    let trimmed = req.api_url.trim().trim_end_matches('/');
    if !is_https_management_url(trimmed) {
        let problem = ProblemDetails::new(
            "https://openhatos.org/problems/invalid-api-url",
            "Invalid API URL",
            StatusCode::BAD_REQUEST.as_u16(),
            "Enter an HTTPS management server URL.",
        );
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!(problem))).into_response();
    }

    let _enrollment = state.enrollment_lock.lock().await;
    let (snapshot, endpoint_changed) = {
        let mut guard = state.inner.write().await;
        if guard.isolation_active {
            return isolation_configuration_conflict();
        }
        let endpoint_changed = guard.api_url.as_deref() != Some(trimmed);
        if endpoint_changed {
            guard.code_policy_keys.clear();
            guard.pending_bootstrap = None;
            guard.management_bootstrap = None;
            guard.last_management_peer = None;
        }
        // Enrollment needs a fresh verified policy before telemetry can resume.
        guard.last_sync = None;
        guard.api_url = Some(trimmed.to_owned());
        if req.enrollment_token.is_some() {
            guard.enrollment_token = req.enrollment_token;
        }
        guard.device.enrollment = EnrollmentState::Pending;

        (
            LocalServiceStatus {
                device: guard.device.clone(),
                api_url: guard.api_url.clone(),
                last_sync: guard.last_sync,
                telemetry_spool_limit_bytes: None,
                deep_scan: None,
            },
            endpoint_changed,
        )
    };
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Some(runtime) = &state.telemetry_runtime
        && let Err(error) = runtime.refresh(&state, false).await
    {
        tracing::warn!(%error, "could not stop telemetry during enrollment change");
    }
    if endpoint_changed {
        mesh_runtime::clear(&state, false).await;
    }
    state.persist_current().await;

    (StatusCode::OK, Json(snapshot)).into_response()
}

fn isolation_configuration_conflict() -> axum::response::Response {
    let status = StatusCode::CONFLICT;
    let problem = ProblemDetails::new(
        "https://openhatos.org/problems/host-isolated",
        "Host isolated",
        status.as_u16(),
        "Release host isolation before changing enrollment.",
    );
    (status, Json(problem)).into_response()
}

async fn trigger_sync(
    State(state): State<ServiceState>,
    connect_info: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
) -> impl IntoResponse {
    if let Err(err_resp) = authorize_mutation(&state, connect_info, PolkitAction::Sync).await {
        return err_resp.into_response();
    }

    match perform_sync(&state).await {
        Ok(outcome) => (StatusCode::OK, Json(outcome)).into_response(),
        Err((status, problem)) => (status, Json(problem)).into_response(),
    }
}

async fn unenroll(
    State(state): State<ServiceState>,
    connect_info: Option<Extension<ConnectInfo<PeerConnectInfo>>>,
    Json(req): Json<UnenrollRequest>,
) -> impl IntoResponse {
    if let Err(err_resp) = authorize_mutation(&state, connect_info, PolkitAction::Unenroll).await {
        return err_resp.into_response();
    }

    match perform_unenroll(&state, &req.token).await {
        Ok(outcome) => (StatusCode::OK, Json(outcome)).into_response(),
        Err((status, problem)) => (status, Json(problem)).into_response(),
    }
}

pub(crate) async fn perform_unenroll(
    state: &ServiceState,
    raw_token: &str,
) -> Result<UnenrollOutcome, (StatusCode, ProblemDetails)> {
    let token = raw_token.trim().to_owned();
    if token.is_empty() {
        state
            .record_tamper_event(
                TamperEventKind::InvalidUnenrollToken,
                "local unenrollment attempted with empty token",
            )
            .await;
        let problem = ProblemDetails::new(
            "https://openhatos.org/problems/invalid-unenroll-token",
            "Forbidden",
            StatusCode::FORBIDDEN.as_u16(),
            "A valid server-issued unenrollment token is required.",
        );
        return Err((StatusCode::FORBIDDEN, problem));
    }

    let (device_id, api_url, cert) = {
        let guard = state.inner.read().await;
        if guard.isolation_active {
            let problem = ProblemDetails::new(
                "https://openhatos.org/problems/host-isolated",
                "Conflict",
                StatusCode::CONFLICT.as_u16(),
                "Host is isolated; release isolation before changing management configuration.",
            );
            return Err((StatusCode::CONFLICT, problem));
        }
        (
            guard.device.id,
            guard.api_url.clone(),
            guard.client_cert.clone(),
        )
    };
    let Some(api_url) = api_url else {
        let problem = ProblemDetails::new(
            "https://openhatos.org/problems/not-enrolled",
            "Bad Request",
            StatusCode::BAD_REQUEST.as_u16(),
            "Device is not enrolled with a remote MDM API.",
        );
        return Err((StatusCode::BAD_REQUEST, problem));
    };

    let endpoint = format!("{api_url}/api/v1/devices/{device_id}/unenroll");
    let client = device_http_client(state, cert.as_ref())
        .await
        .unwrap_or_else(|_| state.http.clone());
    let resp = client
        .post(&endpoint)
        .json(&UnenrollVerifyRequest { token })
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => Ok(complete_local_unenroll(state).await.1.0),
        Ok(r) => {
            let status = r.status();
            state
                .record_tamper_event(
                    TamperEventKind::InvalidUnenrollToken,
                    format!("server rejected local unenroll token with HTTP {status}"),
                )
                .await;
            let problem = ProblemDetails::new(
                "https://openhatos.org/problems/invalid-unenroll-token",
                "Forbidden",
                StatusCode::FORBIDDEN.as_u16(),
                "Remote MDM API rejected the unenrollment token.",
            );
            Err((StatusCode::FORBIDDEN, problem))
        }
        Err(err) => {
            state
                .record_tamper_event(
                    TamperEventKind::UnauthorizedUnenrollAttempt,
                    format!("local unenrollment attempted while MDM API unreachable: {err}"),
                )
                .await;
            let problem = ProblemDetails::new(
                "https://openhatos.org/problems/upstream-unreachable",
                "Service Unavailable",
                StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                "Remote MDM API is unreachable to verify the unenrollment token.",
            );
            Err((StatusCode::SERVICE_UNAVAILABLE, problem))
        }
    }
}

async fn complete_local_unenroll(state: &ServiceState) -> (StatusCode, Json<UnenrollOutcome>) {
    let now = Utc::now();
    {
        let mut guard = state.inner.write().await;
        guard.api_url = None;
        guard.last_management_peer = None;
        guard.enrollment_token = None;
        guard.code_policy_keys.clear();
        guard.pending_bootstrap = None;
        guard.management_bootstrap = None;
        guard.active_bundle = None;
        guard.last_sync = None;
        guard.client_cert = None;
        let platform = guard.device.platform;
        guard.apply_local_spec(windows_baseline::standalone_spec(
            state.local_policy.as_ref(),
            platform,
        ));
        guard.device.enrollment = EnrollmentState::Revoked;
        guard.device.status.applied_policy_sequence = None;
        guard.device.status.facts.remove("cert_serial");
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let cleanup_failed = if state.telemetry_init_error.is_some() {
        true
    } else if let Some(runtime) = &state.telemetry_runtime {
        if let Err(error) = runtime.refresh(state, false).await {
            tracing::warn!(%error, "could not delete telemetry during unenrollment");
            true
        } else {
            false
        }
    } else {
        false
    };
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let cleanup_failed = false;
    state.apply_protection_policy().await;
    if let Some(protection) = &state.protection
        && let Err(error) = protection.clear_signed_hash_list().await
    {
        tracing::warn!(%error, "could not delete the hash list of the server");
    }
    mesh_runtime::clear(state, false).await;
    if let Some(ref id_store) = state.identity_store {
        let _ = id_store.store_cert(None);
    }
    state.persist_current().await;

    (
        StatusCode::OK,
        Json(UnenrollOutcome {
            unenrolled: true,
            enrollment: EnrollmentState::Revoked,
            message: if cleanup_failed {
                "Device unenrolled, but queued telemetry could not be deleted. Check the agent log and restart the agent after fixing the storage error.".to_owned()
            } else {
                "Device unenrolled with server authorization.".to_owned()
            },
            timestamp: now,
        }),
    )
}

fn is_https_management_url(value: &str) -> bool {
    reqwest::Url::parse(value).is_ok_and(|url| {
        value.starts_with("https://")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn management_http_builder(ca: Option<&Certificate>) -> ClientBuilder {
    let builder = Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20));
    if let Some(ca) = ca {
        builder.add_root_certificate(ca.clone())
    } else {
        builder
    }
}

async fn device_http_client(
    state: &ServiceState,
    certificate: Option<&ClientCertBundle>,
) -> Result<Client, reqwest::Error> {
    let pin = state.inner.read().await.management_pin.clone();
    if certificate.is_none() && pin.is_none() {
        return Ok(state.http.clone());
    }
    let mut builder = management_http_builder(state.management_ca.as_ref());
    if let Some(pin) = pin {
        builder = builder
            .no_proxy()
            .resolve_to_addrs(&pin.host, &pin.addresses);
    }
    if let Some(cert) = certificate {
        let pem = format!("{}\n{}", cert.cert_pem, state.identity_key.pkcs8_pem());
        builder = builder.identity(Identity::from_pem(pem.as_bytes())?);
    }
    builder.build()
}

pub(crate) async fn device_stream_http_client(
    state: &ServiceState,
    certificate: Option<&ClientCertBundle>,
) -> Result<Client, reqwest::Error> {
    let pin = state.inner.read().await.management_pin.clone();
    let mut builder = Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(45));
    if let Some(ca) = state.management_ca.as_ref() {
        builder = builder.add_root_certificate(ca.clone());
    }
    if let Some(pin) = pin {
        builder = builder
            .no_proxy()
            .resolve_to_addrs(&pin.host, &pin.addresses);
    }
    if let Some(cert) = certificate {
        let pem = format!("{}\n{}", cert.cert_pem, state.identity_key.pkcs8_pem());
        builder = builder.identity(Identity::from_pem(pem.as_bytes())?);
    }
    builder.build()
}

async fn sync_request(
    state: &ServiceState,
    endpoint: &str,
    payload: &SyncRequest,
    cert: &ClientCertBundle,
) -> Result<reqwest::RequestBuilder, (StatusCode, ProblemDetails)> {
    let http = device_http_client(state, Some(cert)).await.map_err(|err| {
        tracing::warn!(%err, "failed to initialize device TLS identity");
        (
            StatusCode::BAD_GATEWAY,
            ProblemDetails::new(
                "https://openhatos.org/problems/device-tls",
                "Bad Gateway",
                StatusCode::BAD_GATEWAY.as_u16(),
                "Unable to initialize the device TLS identity.",
            ),
        )
    })?;
    Ok(http.post(endpoint).json(payload))
}

fn hash_list_version(state: &ServiceState, api_url: &str) -> Option<u64> {
    let protection = state.protection.as_ref()?;
    Some(protection.hash_list_version(api_url))
}

async fn pending_protection_events(
    state: &ServiceState,
    api_url: &str,
) -> Option<zorva_core::ProtectionEventPage> {
    let protection = state
        .protection
        .as_ref()
        .filter(|_| state.protection_event_sync)?;
    if state
        .inner
        .read()
        .await
        .device
        .spec
        .protection
        .as_ref()
        .and_then(|policy| policy.report_events)
        == Some(false)
    {
        return None;
    }
    match protection.pending_event_page(api_url, zorva_core::MAX_SYNC_PROTECTION_EVENTS) {
        Ok(mut page) if !page.events.is_empty() => {
            for event in &mut page.events {
                // Process arguments and lineage can contain sensitive user data.
                event.process = None;
                if event.kind == zorva_core::ProtectionEventKind::PersistenceChanged {
                    // The local summary can contain a line from the audited file.
                    "Linux startup or scheduled configuration changed"
                        .clone_into(&mut event.summary);
                } else if event.kind == zorva_core::ProtectionEventKind::SuspiciousProcessChain {
                    // The detector includes the local lineage in its summary.
                    "Suspicious process execution detected".clone_into(&mut event.summary);
                } else {
                    event.summary = event.summary.chars().take(1024).collect();
                }
                event.target = event.target.chars().take(1024).collect();
            }
            Some(page)
        }
        Ok(_) => None,
        Err(err) => {
            tracing::warn!(%err, "failed to read pending protection events");
            None
        }
    }
}

async fn apply_successful_sync(
    state: &ServiceState,
    api_url: &str,
    payload: &SyncRequest,
    last_seq: u64,
    mut response: SyncResponse,
    verified_peer: Option<SocketAddr>,
    certificate: &ClientCertBundle,
) -> Result<SyncOutcome, (StatusCode, ProblemDetails)> {
    let ack = response.protection_events_ack;
    let commands = std::mem::take(&mut response.pending_commands);
    let hash_list = response.hash_list.take();
    let result = apply_signed_sync_response(
        state,
        api_url,
        payload.device_id,
        last_seq,
        response,
        verified_peer,
    )
    .await?;
    if let (Some(protection), Some(page), Some(ack)) = (
        state
            .protection
            .as_ref()
            .filter(|_| state.protection_event_sync),
        &payload.protection_events,
        ack,
    ) && ack == page.next_cursor
        && let Err(err) = protection.acknowledge_event_page(api_url, ack)
    {
        tracing::warn!(%err, "failed to save acknowledged protection cursor");
    }
    if let (Some(protection), Some(list)) = (&state.protection, hash_list) {
        let keyring = state.effective_policy_keyring().await;
        if let Err(error) = protection
            .apply_signed_hash_list(api_url, &keyring, &list)
            .await
        {
            tracing::warn!(%error, "kept the last hash list");
            if matches!(error, zorva_protect::hash_lists::HashListError::Invalid(_)) {
                state
                    .record_tamper_event(TamperEventKind::PolicyBundleTampered, error.to_string())
                    .await;
            }
        }
    }
    if !commands.is_empty() {
        isolation_commands::process(state, api_url, payload.device_id, certificate, commands).await;
    }
    mesh_runtime::refresh(state, api_url, payload.device_id, certificate).await;
    Ok(result)
}

async fn prepare_sync_certificate(
    state: &ServiceState,
    api_url: &str,
    token: Option<&str>,
    certificate: Option<&ClientCertBundle>,
) {
    if let Some(cert) = certificate {
        enrollment_code::recover_management_bootstrap(state, api_url, cert).await;
        if cert.needs_renewal(Utc::now()) {
            renew_client_cert(state, api_url, cert).await;
        }
    } else {
        ensure_csr_enrolled(state, api_url, token).await;
    }
}

async fn parse_sync_response(
    state: &ServiceState,
    api_url: &str,
    payload: &SyncRequest,
    last_seq: u64,
    cert: &ClientCertBundle,
    resp: reqwest::Response,
) -> Result<SyncOutcome, (StatusCode, ProblemDetails)> {
    let verified_peer = resp
        .remote_addr()
        .filter(|peer| resp.url().port_or_known_default() == Some(peer.port()));
    match resp.json::<SyncResponse>().await {
        Ok(sync_resp) => {
            apply_successful_sync(
                state,
                api_url,
                payload,
                last_seq,
                sync_resp,
                verified_peer,
                cert,
            )
            .await
        }
        Err(err) => {
            tracing::error!(%err, "failed to parse sync response from remote API");
            Err((
                StatusCode::BAD_GATEWAY,
                ProblemDetails::new(
                    "https://openhatos.org/problems/upstream-invalid-response",
                    "Bad Gateway",
                    StatusCode::BAD_GATEWAY.as_u16(),
                    "Remote MDM API returned an unreadable sync response.",
                ),
            ))
        }
    }
}

async fn revoke_current_connection(state: &ServiceState, manager: &str, serial: Option<&str>) {
    let _enrollment = state.enrollment_lock.lock().await;
    {
        let mut guard = state.inner.write().await;
        if guard.api_url.as_deref() != Some(manager)
            || guard
                .client_cert
                .as_ref()
                .map(|cert| cert.serial_hex.as_str())
                != serial
        {
            return;
        }
        guard.device.enrollment = EnrollmentState::Revoked;
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Some(runtime) = &state.telemetry_runtime
        && let Err(error) = runtime.refresh(state, false).await
    {
        tracing::warn!(%error, "could not delete telemetry after management revocation");
    }
    state.persist_state(false).await;
    mesh_runtime::clear(state, false).await;
}

async fn perform_sync(state: &ServiceState) -> Result<SyncOutcome, (StatusCode, ProblemDetails)> {
    sync_with_trial(state, None).await
}

/// A managed trial requires an authenticated round trip after the local change.
/// Only the profile and test state leave the device. Never send the approval ID.
async fn sync_with_trial(
    state: &ServiceState,
    trial: Option<(
        DeviceId,
        &str,
        zorva_core::windows_baseline::FirewallProfile,
    )>,
) -> Result<SyncOutcome, (StatusCode, ProblemDetails)> {
    state.refresh_packages().await;

    let (api_url, token, existing_cert) = {
        let mut guard = state.inner.write().await;
        guard.device.status.last_seen = Utc::now();
        let Some(url) = guard.api_url.clone() else {
            let enrollment = guard.device.enrollment;
            drop(guard);
            let _ = state.reconcile_now().await;
            return Ok(SyncOutcome {
                remote_synced: false,
                enrollment,
                message: "No remote API configured; running in standalone mode.".to_owned(),
                timestamp: Utc::now(),
            });
        };
        (
            url,
            guard.enrollment_token.clone(),
            guard.client_cert.clone(),
        )
    };

    if !is_https_management_url(&api_url) {
        return Err(
            management_unavailable(state, "Configure an HTTPS management server URL.").await,
        );
    }

    prepare_sync_certificate(state, &api_url, token.as_deref(), existing_cert.as_ref()).await;

    let (mut payload, last_seq, cert) = build_sync_payload(state).await;
    if let Some((device, origin, profile)) = trial {
        if payload.device_id != device || origin != api_url || payload.platform != Platform::Windows
        {
            return Err(management_unavailable(state, "The firewall trial manager changed.").await);
        }
        payload.status.facts.insert(
            "windows.firewall.trial".into(),
            format!("{} enabled, awaiting confirmation", profile.label()),
        );
    }
    let Some(cert) = cert else {
        return Err(
            management_unavailable(state, "No enrolled device certificate is available.").await,
        );
    };
    report_queue::deliver_pending_reports(
        state,
        &api_url,
        payload.device_id,
        payload.platform,
        &cert,
    )
    .await;
    payload.protection_events = pending_protection_events(state, &api_url).await;
    payload.hash_list_version = hash_list_version(state, &api_url);

    let endpoint = format!("{api_url}/api/v1/sync");
    let request = sync_request(state, &endpoint, &payload, &cert).await?;

    match request.send().await {
        Ok(resp) if resp.status().is_success() => {
            parse_sync_response(state, &api_url, &payload, last_seq, &cert, resp).await
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            if status == StatusCode::FORBIDDEN.as_u16() {
                revoke_current_connection(state, &api_url, Some(&cert.serial_hex)).await;
            }
            if status >= 500 || status == 408 || status == 429 {
                report_queue::record_undelivered(
                    state.state_path.as_deref(),
                    payload.platform,
                    &api_url,
                    payload.device_id,
                    &payload.status,
                )
                .await;
            }
            tracing::warn!(status, %endpoint, "remote MDM API rejected sync");
            Err((
                StatusCode::BAD_GATEWAY,
                ProblemDetails::new(
                    "https://openhatos.org/problems/upstream-rejected",
                    "Bad Gateway",
                    StatusCode::BAD_GATEWAY.as_u16(),
                    format!("Remote MDM API returned HTTP {status}."),
                ),
            ))
        }
        Err(err) => {
            report_queue::record_undelivered(
                state.state_path.as_deref(),
                payload.platform,
                &api_url,
                payload.device_id,
                &payload.status,
            )
            .await;
            tracing::warn!(%err, %endpoint, "failed to reach remote MDM API");
            Err(management_unavailable(state, "Remote MDM API is unreachable.").await)
        }
    }
}

async fn management_unavailable(
    state: &ServiceState,
    detail: &str,
) -> (StatusCode, ProblemDetails) {
    let _ = state.reconcile_now().await;
    (
        StatusCode::SERVICE_UNAVAILABLE,
        ProblemDetails::new(
            "https://openhatos.org/problems/upstream-unreachable",
            "Service Unavailable",
            StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            detail,
        ),
    )
}

async fn build_sync_payload(state: &ServiceState) -> (SyncRequest, u64, Option<ClientCertBundle>) {
    // The native reader runs PowerShell and can block for seconds. It runs off the async
    // runtime and before any lock is taken. Only Windows builds have a reader.
    let windows_snapshot = if cfg!(windows) {
        tokio::task::spawn_blocking(windows_native::current)
            .await
            .ok()
    } else {
        None
    };
    let (protection_state, protection_summary) = match &state.protection {
        Some(protection) => {
            let status = protection.status().await;
            (
                Some(status.protection_status),
                Some(zorva_core::ProtectionSummary {
                    quarantined_count: status.quarantined_count,
                    signed_feed_version: status.feed_stats.signed_feed_version,
                }),
            )
        }
        None => (None, None),
    };
    let mesh_state = mesh_runtime::configuration_state(state).await;
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let telemetry_status = if let Some(runtime) = &state.telemetry_runtime {
        Some(runtime.status().await)
    } else {
        None
    };
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let telemetry_status = None;
    let guard = state.inner.read().await;
    let fresh = guard.check_results_fresh
        && guard.evaluated_checks.as_ref() == Some(&guard.device.spec.checks);
    let windows = guard.device.platform == Platform::Windows;
    let assigned = if windows {
        &guard.managed_checks
    } else {
        &guard.device.spec.checks
    };
    // The server validates the result set against the same checks as the fingerprint.
    // Unassigned Windows checks stay on the computer.
    let mut check_results = if fresh {
        guard.device.status.check_results.clone()
    } else {
        Vec::new()
    };
    if windows {
        check_results.retain(|result| {
            assigned
                .iter()
                .any(|check| check.check_id == result.check_id)
        });
    }
    let payload = SyncRequest {
        device_id: guard.device.id,
        hostname: guard.device.hostname.clone(),
        platform: guard.device.platform,
        form_factor: guard.device.form_factor,
        status: DeviceStatus {
            protection_state,
            protection_summary,
            mesh_state: Some(mesh_state),
            telemetry: if guard.device.enrollment == EnrollmentState::Enrolled
                && guard.device.spec.telemetry.is_some()
            {
                telemetry_status
            } else {
                None
            },
            agent: windows_native::agent_details(guard.device.platform, windows_snapshot.as_ref())
                .or_else(|| deep_scan::linux_details(state, guard.device.platform)),
            // A Windows evaluation with no results is not a complete assessment.
            check_results_complete: Some(fresh && (!windows || !check_results.is_empty())),
            check_policy_fingerprint: if fresh {
                zorva_core::check_policy_fingerprint(assigned).ok()
            } else {
                None
            },
            check_results,
            ..guard.device.status.clone()
        },
        check_catalog: state.check_engine.catalog().to_vec(),
        packages: guard.packages.clone(),
        tamper_events: guard.device.status.tamper_events.clone(),
        flatpak: visible_flatpak_inventory(&guard, Some(0)),
        firmware: guard.firmware.clone(),
        protection_events: None,
        hash_list_version: None,
    };
    (
        payload,
        guard.last_policy_sequence,
        guard.client_cert.clone(),
    )
}

async fn ensure_csr_enrolled(state: &ServiceState, api_url: &str, token: Option<&str>) {
    let (device_id, hostname, platform, form_factor) = {
        let guard = state.inner.read().await;
        (
            guard.device.id,
            guard.device.hostname.clone(),
            guard.device.platform,
            guard.device.form_factor,
        )
    };
    let req_body = CsrEnrollRequest {
        hostname,
        platform,
        form_factor,
        csr: state.identity_key.sign_csr(device_id),
        wireguard_pubkey_b64: None,
        wireguard_key_signature_b64: None,
    };
    let Ok(http) = device_http_client(state, None).await else {
        return;
    };
    let mut req = http
        .post(format!("{api_url}/api/v1/enroll/csr"))
        .json(&req_body);
    if let Some(tok) = token {
        req = req.header("x-enrollment-token", tok);
    }
    if let Ok(resp) = req.send().await
        && resp.status().is_success()
        && let Ok(enrolled) = resp.json::<CsrEnrollResponse>().await
    {
        save_client_cert_state(
            state,
            api_url,
            None,
            enrolled.certificate,
            enrolled.enrollment,
        )
        .await;
    }
}

async fn renew_client_cert(state: &ServiceState, api_url: &str, cert: &ClientCertBundle) {
    let http = match device_http_client(state, Some(cert)).await {
        Ok(http) => http,
        Err(err) => {
            tracing::warn!(%err, "failed to initialize TLS for certificate renewal");
            return;
        }
    };
    let device_id = state.inner.read().await.device.id;
    let req_body = CertRenewRequest {
        current_fingerprint_sha256: cert.fingerprint_sha256.clone(),
        csr: state.identity_key.sign_csr(device_id),
    };
    if let Ok(resp) = http
        .post(format!("{api_url}/api/v1/enroll/renew"))
        .json(&req_body)
        .send()
        .await
        && resp.status().is_success()
        && let Ok(renewed) = resp.json::<CertRenewResponse>().await
    {
        save_client_cert_state(
            state,
            api_url,
            Some(&cert.fingerprint_sha256),
            renewed.certificate,
            renewed.enrollment,
        )
        .await;
    }
}

async fn save_client_cert_state(
    state: &ServiceState,
    api_url: &str,
    expected_fingerprint: Option<&str>,
    cert: ClientCertBundle,
    enrollment: EnrollmentState,
) {
    // A recovery can replace the identity certificate while the HTTP request is in flight.
    // Compare under the recovery lock before touching either the identity store or memory.
    let _enrollment = state.enrollment_lock.lock().await;
    let mut guard = state.inner.write().await;
    if guard.api_url.as_deref() != Some(api_url)
        || guard
            .client_cert
            .as_ref()
            .map(|c| c.fingerprint_sha256.as_str())
            != expected_fingerprint
    {
        return;
    }
    if let Some(ref id_store) = state.identity_store
        && let Err(err) = id_store.store_cert(Some(&cert))
    {
        tracing::warn!(%err, "failed to persist client certificate bundle");
    }
    guard.device.enrollment = enrollment;
    guard
        .device
        .status
        .facts
        .insert("cert_serial".to_owned(), cert.serial_hex.clone());
    guard.client_cert = Some(cert);
}

fn persist_verified_policy(
    state: &ServiceState,
    guard: &InnerState,
    api_url: &str,
    bundle: &SignedPolicyBundle,
    sequence: u64,
    synced_at: DateTime<Utc>,
    verified_peer: Option<SocketAddr>,
) -> Result<(), (StatusCode, ProblemDetails)> {
    if sequence <= guard.last_policy_sequence || guard.api_url.as_deref() != Some(api_url) {
        return Err((
            StatusCode::CONFLICT,
            ProblemDetails::new(
                "https://openhatos.org/problems/stale-policy-response",
                "Conflict",
                StatusCode::CONFLICT.as_u16(),
                "A newer policy or a different management connection is active.",
            ),
        ));
    }
    if let Some(path) = &state.state_path {
        let mut snapshot = guard.snapshot(false);
        snapshot.active_bundle = Some(bundle.clone());
        snapshot.last_policy_sequence = sequence;
        snapshot.last_sync = Some(synced_at);
        snapshot.revoked = false;
        snapshot.last_management_peer = verified_peer.or(guard.last_management_peer);
        state.write_snapshot(path, &snapshot).map_err(|error| {
            tracing::warn!(%error, "could not save the verified policy");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                ProblemDetails::new(
                    "https://openhatos.org/problems/policy-storage",
                    "Policy storage error",
                    StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                    "Could not save the verified policy. The previous policy remains active.",
                ),
            )
        })?;
    }
    Ok(())
}

async fn apply_signed_sync_response(
    state: &ServiceState,
    api_url: &str,
    device_id: DeviceId,
    last_seq: u64,
    sync_resp: SyncResponse,
    verified_peer: Option<SocketAddr>,
) -> Result<SyncOutcome, (StatusCode, ProblemDetails)> {
    let endpoint = format!("{api_url}/api/v1/sync");
    let Some(bundle) = sync_resp.signed_bundle else {
        tracing::warn!(%endpoint, "remote MDM API returned unsigned sync response");
        state
            .record_tamper_event(
                TamperEventKind::PolicyBundleTampered,
                "remote MDM API returned an unsigned sync response",
            )
            .await;
        return Err((
            StatusCode::BAD_GATEWAY,
            ProblemDetails::new(
                "https://openhatos.org/problems/unsigned-policy-bundle",
                "Bad Gateway",
                StatusCode::BAD_GATEWAY.as_u16(),
                "Remote MDM API response did not include a signed policy bundle.",
            ),
        ));
    };

    let verified = match state.effective_policy_keyring().await.verify(
        &bundle,
        device_id,
        last_seq,
        Utc::now(),
    ) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(%err, %endpoint, "rejected invalid or replayed policy bundle");
            state
                .record_tamper_event(
                    TamperEventKind::PolicyBundleTampered,
                    format!("policy bundle verification failed: {err}"),
                )
                .await;
            return Err((
                StatusCode::BAD_GATEWAY,
                ProblemDetails::new(
                    "https://openhatos.org/problems/invalid-policy-bundle",
                    "Bad Gateway",
                    StatusCode::BAD_GATEWAY.as_u16(),
                    format!("Policy bundle verification failed: {err}"),
                ),
            ));
        }
    };

    let local_details = if state.inner.read().await.device.platform == Platform::Windows {
        tokio::task::spawn_blocking(local_windows_details)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    {
        // Serialize with all snapshot writers. Do not expose the new policy until the
        // signed bytes and their sequence have been committed together.
        let _persist = state.persistence_lock.lock().await;
        let mut guard = state.inner.write().await;
        persist_verified_policy(
            state,
            &guard,
            api_url,
            &bundle,
            verified.sequence,
            sync_resp.synced_at,
            verified_peer,
        )?;
        guard.device.enrollment = sync_resp.enrollment;
        guard.apply_signed_policy(verified.spec, local_details.as_ref());
        guard.device.status.applied_policy_sequence = Some(verified.sequence);
        guard.device.status.tamper_events.clear();
        guard.active_bundle = Some(bundle);
        guard.last_policy_sequence = verified.sequence;
        guard.last_sync = Some(sync_resp.synced_at);
        if verified_peer.is_some() && guard.api_url.as_deref() == Some(api_url) {
            guard.last_management_peer = verified_peer;
        }
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if let Some(runtime) = &state.telemetry_runtime
        && let Err(error) = runtime.refresh(state, true).await
    {
        tracing::warn!(%error, "could not apply telemetry policy");
    }
    let _ = state.reconcile_now().await;

    Ok(SyncOutcome {
        remote_synced: true,
        enrollment: sync_resp.enrollment,
        message: "Synced with remote MDM API.".to_owned(),
        timestamp: sync_resp.synced_at,
    })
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

#[cfg(test)]
mod tests {
    /// Builds state that allows every mutation, so each test checks its own logic.
    /// Authorization denial has its own tests.
    fn test_state(config: &ServiceConfig) -> ServiceState {
        ServiceState::new(config).with_authorizer(Arc::new(auth::AllowAllAuthorizer))
    }

    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn synced_dns_source_survives_privacy_filter_without_process_details() {
        let directory =
            std::env::temp_dir().join(format!("zorva-sync-test-{}", uuid::Uuid::new_v4()));
        let config = ServiceConfig {
            protection_event_sync: true,
            ..ServiceConfig::default()
        };
        let protection_config = embedded_protection_config(&config, &directory);
        let store = zorva_protect::store::Store::open_in_memory().unwrap();
        let protection = zorva_protect::ServiceState::with_store(&protection_config, store.clone())
            .expect("build protection state");
        let mut state = ServiceState::new(&config);
        state.protection = Some(protection);
        let event: zorva_core::ProtectionEvent = serde_json::from_value(serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000007",
            "kind": "network_fqdn_blocked", "severity": "high",
            "summary": "Blocked DNS query", "target": "example.invalid", "rule_name": null,
            "occurred_at": "2026-01-01T00:00:00Z", "network_src_ip": "2001:db8::20",
            "process": {"process": {"pid": 42, "ppid": 1, "comm": "synthetic",
                "cmdline": "private argument", "started_at": "2026-01-01T00:00:00Z"},
                "ancestors": [], "lineage": "private lineage"}
        }))
        .unwrap();
        store.insert_event(&event).unwrap();
        let page = pending_protection_events(&state, "https://example.invalid")
            .await
            .expect("pending event");
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].network_src_ip, event.network_src_ip);
        assert!(page.events[0].process.is_none());
        assert!(store.list_events(1).unwrap()[0].process.is_some());
        let wire = serde_json::to_string(&page).unwrap();
        assert!(!wire.contains("private argument"));
        assert!(!wire.contains("private lineage"));
        assert!(wire.contains("2001:db8::20"));
        state.inner.write().await.device.spec.protection = Some(zorva_core::ProtectionPolicy {
            report_events: Some(false),
            ..Default::default()
        });
        assert!(
            pending_protection_events(&state, "https://example.invalid")
                .await
                .is_none()
        );
        assert_eq!(
            store.list_events(1).unwrap()[0].network_src_ip,
            event.network_src_ip
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn user_flatpak_reports_are_scoped_to_socket_credentials() {
        let state = ServiceState::new(&ServiceConfig::default());
        let app = build_router(state.clone());
        let peer = |uid| {
            ConnectInfo(PeerConnectInfo {
                peer: Some(PeerCredentials {
                    uid,
                    gid: uid,
                    pid: Some(123),
                    start_time: Some(456),
                }),
            })
        };
        let body = serde_json::json!({
            "uid": 9999, "apps_collected": true,
            "apps": [{"app_id":"org.example.App", "name":"App", "version":"1.0", "branch":"stable", "origin":"remote", "installation":"system", "runtime":null}],
            "runtimes_collected": true, "runtimes": []
        }).to_string();
        let request = || {
            Request::post("/v1/flatpaks/user")
                .header("content-type", "application/json")
                .body(Body::from(body.clone()))
                .unwrap()
        };
        assert_eq!(
            app.clone().oneshot(request()).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        for uid in [1000, 1001] {
            let mut req = request();
            req.extensions_mut().insert(peer(uid));
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::NO_CONTENT
            );
        }
        let mut repeated = request();
        repeated.extensions_mut().insert(peer(1000));
        assert_eq!(
            app.clone().oneshot(repeated).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        let read = |uid| {
            Request::get("/v1/flatpaks")
                .extension(peer(uid))
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(read(1000)).await.unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let inventory: FlatpakInventory = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(inventory.user_inventories.len(), 1);
        assert_eq!(inventory.user_inventories[0].uid, 1000);
        assert_eq!(
            inventory.user_inventories[0].apps[0].installation,
            zorva_core::FlatpakInstallation::User
        );
        let response = app.clone().oneshot(read(0)).await.unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let inventory: FlatpakInventory = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(inventory.user_inventories.len(), 2);
        let response = app
            .oneshot(Request::get("/v1/flatpaks").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<FlatpakInventory>(&bytes)
                .unwrap()
                .user_inventories,
            Vec::new()
        );
        let (sync, _, _) = build_sync_payload(&state).await;
        assert_eq!(sync.flatpak.unwrap().user_inventories.len(), 2);
        state
            .inner
            .write()
            .await
            .user_flatpaks
            .get_mut(&1000)
            .unwrap()
            .received_at = Utc::now() - chrono::Duration::hours(25);
        let guard = state.inner.read().await;
        assert_eq!(fresh_user_flatpaks(&guard, Some(1000)), Vec::new());
        assert_eq!(fresh_user_flatpaks(&guard, Some(0)).len(), 1);
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn user_flatpak_vulnerabilities_are_private_to_the_reporting_user() {
        let dir = std::env::temp_dir().join(format!("zorva-user-osv-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("osv.json");
        std::fs::write(&path, r#"{"id":"CVE-2026-12345","affected":[{"package":{"name":"org.example.App","ecosystem":"Flatpak"},"versions":["1.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}"#).unwrap();
        let state = ServiceState::new(&ServiceConfig {
            advisory_cache_path: path,
            ..ServiceConfig::default()
        });
        state.inner.write().await.flatpak = Some(FlatpakInventory::from_parts(
            Utc::now(),
            vec![],
            vec![],
            vec![],
        ));
        let peer = |uid| {
            Some(Extension(ConnectInfo(PeerConnectInfo {
                peer: Some(PeerCredentials {
                    uid,
                    gid: uid,
                    pid: None,
                    start_time: None,
                }),
            })))
        };
        let report = zorva_core::UserFlatpakReport {
            apps_collected: true,
            apps: vec![zorva_core::FlatpakApp {
                app_id: "org.example.App".into(),
                name: "App".into(),
                version: "1.0".into(),
                branch: "stable".into(),
                origin: "remote".into(),
                installation: zorva_core::FlatpakInstallation::User,
                runtime: None,
            }],
            runtimes_collected: false,
            runtimes: vec![],
        };
        report_user_flatpaks(State(state.clone()), peer(1000), Json(report))
            .await
            .unwrap();
        let Json(owner) = get_vulnerabilities(State(state.clone()), peer(1000))
            .await
            .unwrap();
        assert_eq!(owner.findings.len(), 1);
        assert_eq!(owner.user_flatpak_coverage[0].uid, 1000);
        assert_eq!(owner.user_flatpak_coverage[0].runtimes_unversioned, None);
        let Json(other) = get_vulnerabilities(State(state), peer(1001)).await.unwrap();
        assert_eq!(other.findings, Vec::new());
        assert_eq!(other.user_flatpak_coverage.len(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn user_flatpak_report_uses_real_unix_peer_credentials() {
        let directory =
            std::env::temp_dir().join(format!("zorva-user-peer-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let app = build_router(ServiceState::new(&ServiceConfig::default()));
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<PeerConnectInfo>(),
            )
            .await
            .unwrap();
        });
        let client =
            zorva_ipc::LocalServiceClient::new(format!("unix://{}", path.display())).unwrap();
        let report = zorva_core::UserFlatpakReport {
            apps_collected: true,
            apps: vec![],
            runtimes_collected: true,
            runtimes: vec![],
        };
        client.report_user_flatpaks(&report).await.unwrap();
        let inventory = client.flatpaks().await.unwrap();
        let output = std::process::Command::new("id").arg("-u").output().unwrap();
        let uid: u32 = std::str::from_utf8(&output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(inventory.user_inventories.len(), 1);
        assert_eq!(inventory.user_inventories[0].uid, uid);
        server.abort();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn user_flatpak_report_size_is_bounded() {
        let state = ServiceState::new(&ServiceConfig::default());
        let peer = Some(Extension(ConnectInfo(PeerConnectInfo {
            peer: Some(PeerCredentials {
                uid: 1000,
                gid: 1000,
                pid: None,
                start_time: None,
            }),
        })));
        let report = zorva_core::UserFlatpakReport {
            apps_collected: true,
            apps: vec![zorva_core::FlatpakApp {
                app_id: "x".repeat(USER_FLATPAK_MAX_BYTES),
                name: String::new(),
                version: "1".into(),
                branch: String::new(),
                origin: String::new(),
                installation: zorva_core::FlatpakInstallation::User,
                runtime: None,
            }],
            runtimes_collected: true,
            runtimes: vec![],
        };
        assert_eq!(
            report_user_flatpaks(State(state), peer, Json(report))
                .await
                .unwrap_err(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[tokio::test]
    async fn usb_preview_requires_authorization_and_does_not_save_policy() {
        #[derive(Debug)]
        struct DenyAction(PolkitAction);
        impl auth::LocalAuthorizer for DenyAction {
            fn authorize(
                &self,
                _peer: Option<PeerCredentials>,
                action: PolkitAction,
            ) -> Result<(), String> {
                if action == self.0 {
                    Err("not authorized".into())
                } else {
                    Ok(())
                }
            }
        }
        let dir = std::env::temp_dir().join(format!("zorva-usb-preview-{}", uuid::Uuid::new_v4()));
        let config = embedded_protection_config(&ServiceConfig::default(), &dir);
        let store = zorva_protect::store::Store::open_in_memory().unwrap();
        let protection = zorva_protect::ServiceState::with_store(&config, store.clone()).unwrap();
        let mut state = ServiceState::new(&ServiceConfig::default());
        state.protection = Some(protection);
        let allowed = build_router(
            state
                .clone()
                .with_authorizer(Arc::new(auth::AllowAllAuthorizer)),
        );
        let denied = build_router(
            state
                .clone()
                .with_authorizer(Arc::new(auth::DenyAllAuthorizer)),
        );
        let no_policy = build_router(
            state
                .clone()
                .with_authorizer(Arc::new(DenyAction(PolkitAction::ManageUsbPolicy))),
        );
        let no_read =
            build_router(state.with_authorizer(Arc::new(DenyAction(PolkitAction::ProtectionRead))));
        let peer = ConnectInfo(PeerConnectInfo {
            peer: Some(PeerCredentials {
                uid: 1000,
                gid: 1000,
                pid: Some(123),
                start_time: Some(456),
            }),
        });
        let request = |with_peer: bool| {
            let mut request =
                Request::post("/v1/usb-policy/preview").header("content-type", "application/json");
            if with_peer {
                request = request.extension(peer);
            }
            request
                .body(Body::from(r#"{"mode":"audit","allowlist":[]}"#))
                .unwrap()
        };
        assert_eq!(
            allowed
                .clone()
                .oneshot(request(false))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            denied.oneshot(request(true)).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        for app in [no_policy, no_read] {
            let response = app.oneshot(request(true)).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        assert_eq!(
            allowed.oneshot(request(true)).await.unwrap().status(),
            if cfg!(target_os = "linux") {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            }
        );
        assert!(store.load_usb_policy().unwrap().is_none());
    }

    #[tokio::test]
    async fn usb_policy_changes_require_unix_peer_and_authorization() {
        let dir = std::env::temp_dir().join(format!("zorva-usb-auth-{}", uuid::Uuid::new_v4()));
        let config = embedded_protection_config(&ServiceConfig::default(), &dir);
        let store = zorva_protect::store::Store::open_in_memory().unwrap();
        let protection = zorva_protect::ServiceState::with_store(&config, store.clone()).unwrap();
        let mut state = ServiceState::new(&ServiceConfig::default());
        state.protection = Some(protection);
        let allowed = build_router(
            state
                .clone()
                .with_authorizer(Arc::new(auth::AllowAllAuthorizer)),
        );
        let denied = build_router(state.with_authorizer(Arc::new(auth::DenyAllAuthorizer)));
        let peer = ConnectInfo(PeerConnectInfo {
            peer: Some(PeerCredentials {
                uid: 1000,
                gid: 1000,
                pid: Some(123),
                start_time: Some(456),
            }),
        });
        let request = |with_peer: bool| {
            let mut request =
                Request::post("/v1/usb-policy").header("content-type", "application/json");
            if with_peer {
                request = request.extension(peer);
            }
            request
                .body(Body::from(
                    r#"{"mode":"allowlist","allowlist":["1234:5678"]}"#,
                ))
                .unwrap()
        };
        assert_eq!(
            allowed
                .clone()
                .oneshot(request(false))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            denied.oneshot(request(true)).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert!(store.load_usb_policy().unwrap().is_none());
        assert_eq!(
            allowed.oneshot(request(true)).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            store.load_usb_policy().unwrap().unwrap().allowlist,
            ["1234:5678"]
        );
    }

    #[tokio::test]
    async fn protection_reads_require_authorization_and_do_not_grant_mutations() {
        let dir = std::env::temp_dir().join(format!("zorva-protection-{}", uuid::Uuid::new_v4()));
        let config = embedded_protection_config(&ServiceConfig::default(), &dir);
        let store = zorva_protect::store::Store::open_in_memory().expect("open protection store");
        let protection = zorva_protect::ServiceState::with_store(&config, store)
            .expect("build protection state");
        let state = ServiceState::new(&ServiceConfig::default());
        let peer = ConnectInfo(PeerConnectInfo {
            peer: Some(PeerCredentials {
                uid: 1000,
                gid: 1000,
                pid: Some(123),
                start_time: Some(456),
            }),
        });
        let allowed = build_protection_router(
            state
                .clone()
                .with_authorizer(Arc::new(auth::AllowAllAuthorizer)),
            protection.clone(),
        );
        let denied = build_protection_router(
            state.with_authorizer(Arc::new(auth::DenyAllAuthorizer)),
            protection,
        );
        for path in ["/events", "/quarantine", "/rules"] {
            let request = || {
                Request::get(path)
                    .extension(peer)
                    .body(Body::empty())
                    .unwrap()
            };
            assert_eq!(
                allowed.clone().oneshot(request()).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(
                denied.clone().oneshot(request()).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
        let mutation = Request::post("/rules")
            .extension(peer)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            allowed.clone().oneshot(mutation).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let usb_mutation = Request::post("/usb-policy")
            .extension(peer)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"mode":"audit","allowlist":[]}"#))
            .unwrap();
        assert_eq!(
            allowed
                .clone()
                .oneshot(usb_mutation)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let no_peer = Request::get("/events").body(Body::empty()).unwrap();
        assert_eq!(
            allowed.oneshot(no_peer).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn imports_json_once_and_then_prefers_the_sqlite_snapshot() {
        let dir = std::env::temp_dir().join(format!("zorva-state-import-{}", uuid::Uuid::new_v4()));
        let legacy = dir.join("state.json");
        let config = ServiceConfig::default();
        let store = zorva_protect::store::Store::open_in_memory().expect("open database");
        let old_id = DeviceId::new();
        let mut old = PersistedState::initial(old_id, None);
        old.last_policy_sequence = 4;
        save_persisted_state(&legacy, &old).expect("write legacy state");

        let mut imported =
            load_or_initialize_database_state(&store, &legacy, &config).expect("import JSON");
        assert_eq!(imported.device_id, old_id);
        assert_eq!(imported.last_policy_sequence, 4);
        imported.last_policy_sequence = 5;
        store
            .save_agent_snapshot(&serde_json::to_string(&imported).expect("encode state"))
            .expect("save updated state");

        let reloaded =
            load_or_initialize_database_state(&store, &legacy, &config).expect("reload database");
        assert_eq!(reloaded.device_id, old_id);
        assert_eq!(reloaded.last_policy_sequence, 5);
        assert_eq!(
            load_persisted_state(&legacy)
                .expect("legacy file")
                .last_policy_sequence,
            4
        );
        std::fs::remove_dir_all(dir).expect("remove test files");
    }

    #[tokio::test]
    async fn sqlite_restores_matching_check_results_before_a_fresh_evaluation() {
        let dir = std::env::temp_dir().join(format!("zorva-check-cache-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create test directory");
        let path = dir.join("state.json");
        let config = ServiceConfig {
            // This test checks the Linux cache rules, where an empty evaluation is complete.
            platform: Platform::Fedora,
            state_path: Some(path.clone()),
            local_policy: Some(
                serde_json::from_str(
                    r#"{"checks":[{"check_id":"updates.reboot_pending","mode":"report"}]}"#,
                )
                .expect("check policy"),
            ),
            ..ServiceConfig::default()
        };
        let store = zorva_protect::store::Store::open_in_memory().expect("open database");
        let saved = load_or_initialize_database_state(&store, &path, &config).expect("initialize");
        let state = ServiceState::with_persisted_state(&config, Some(&saved), Some(store.clone()));
        state.reconcile_now().await;
        let results = build_local_checks_response(&state).await.results;
        assert_eq!(results.len(), 1);
        assert_eq!(
            build_sync_payload(&state)
                .await
                .0
                .status
                .check_results_complete,
            Some(true)
        );

        let expected =
            zorva_core::check_policy_fingerprint(&state.inner.read().await.device.spec.checks)
                .unwrap();
        assert_eq!(
            build_sync_payload(&state)
                .await
                .0
                .status
                .check_policy_fingerprint,
            Some(expected)
        );
        let saved = load_or_initialize_database_state(&store, &path, &config).expect("read cache");
        let restarted = ServiceState::with_persisted_state(&config, Some(&saved), Some(store));
        assert_eq!(
            build_local_checks_response(&restarted).await.results,
            results
        );
        assert_eq!(
            build_sync_payload(&restarted).await.0.status.check_results,
            []
        );
        assert_eq!(
            build_sync_payload(&restarted)
                .await
                .0
                .status
                .check_results_complete,
            Some(false)
        );
        assert_eq!(
            build_sync_payload(&restarted)
                .await
                .0
                .status
                .check_policy_fingerprint,
            None
        );

        let changed = ServiceState::with_persisted_state(
            &ServiceConfig {
                local_policy: Some(DeviceSpec::default()),
                ..config
            },
            Some(&saved),
            None,
        );
        assert_eq!(build_local_checks_response(&changed).await.results, []);
        changed.reconcile_now().await;
        let complete_empty = build_sync_payload(&changed).await.0.status;
        assert_eq!(complete_empty.check_results_complete, Some(true));
        assert_eq!(
            complete_empty.check_policy_fingerprint,
            Some(zorva_core::check_policy_fingerprint(&[]).unwrap())
        );
        assert_eq!(
            complete_empty.check_results,
            Vec::<zorva_core::CheckResult>::new()
        );
        std::fs::remove_dir_all(dir).expect("remove test files");
    }

    #[test]
    fn the_embedded_protection_config_carries_the_allowlist_requirement() {
        let config = ServiceConfig {
            protection_exec_timeout_ms: std::num::NonZeroU64::new(2000),
            protection_allowlist_required: true,
            ..ServiceConfig::default()
        };
        let protection =
            embedded_protection_config(&config, std::path::Path::new("/var/lib/zorva"));
        assert!(protection.fanotify_allowlist_required);
    }

    #[tokio::test]
    async fn standalone_device_exposes_its_local_policy() {
        let policy = DeviceSpec {
            policies: BTreeMap::from([("test.policy".to_owned(), "local".to_owned())]),
            ..DeviceSpec::default()
        };
        let state = ServiceState::new(&ServiceConfig {
            local_policy: Some(policy.clone()),
            ..ServiceConfig::default()
        });

        let Json(status) = get_status(State(state)).await;
        assert_eq!(status.device.enrollment, EnrollmentState::Standalone);
        assert_eq!(status.device.spec, policy);
        assert_eq!(status.device.status.applied_policy_sequence, None);
    }

    #[tokio::test]
    async fn invalid_telemetry_is_disabled_without_discarding_other_policy() {
        let mut policy = DeviceSpec {
            policies: BTreeMap::from([("keep".to_owned(), "enabled".to_owned())]),
            telemetry: Some(zorva_core::TelemetryPolicy {
                metrics: Some(zorva_core::MetricsPolicy { interval_secs: 14 }),
                logs: None,
            }),
            ..DeviceSpec::default()
        };
        let state = ServiceState::new(&ServiceConfig {
            local_policy: Some(policy.clone()),
            ..ServiceConfig::default()
        });
        {
            let mut guard = state.inner.write().await;
            assert!(guard.device.spec.telemetry.is_none());
            assert_eq!(
                guard.device.spec.policies.get("keep").map(String::as_str),
                Some("enabled")
            );
            guard.apply_signed_policy(policy.clone(), None);
            assert!(guard.device.spec.telemetry.is_none());
            policy
                .telemetry
                .as_mut()
                .unwrap()
                .metrics
                .as_mut()
                .unwrap()
                .interval_secs = 60;
            guard.apply_signed_policy(policy.clone(), None);
            assert_eq!(guard.device.spec.telemetry, policy.telemetry);
        }
    }

    #[tokio::test]
    async fn standalone_sync_succeeds_without_remote_api() {
        let state = test_state(&ServiceConfig::default());
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sync")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("send request");

        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .expect("read body");
        let outcome: SyncOutcome = serde_json::from_slice(&bytes).expect("parse outcome");
        assert!(!outcome.remote_synced);
        assert_eq!(outcome.enrollment, EnrollmentState::Standalone);
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[tokio::test]
    async fn local_telemetry_metrics_work_without_enrollment() {
        let state = test_state(&ServiceConfig::default());
        assert_eq!(
            state.inner.read().await.device.enrollment,
            EnrollmentState::Standalone
        );
        let response = build_router(state)
            .oneshot(
                Request::builder()
                    .uri("/v1/telemetry/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let sample: zorva_ipc::LocalTelemetryMetrics = serde_json::from_slice(&body).unwrap();
        assert!(sample.memory_total > 0);
        assert!(sample.memory_used <= sample.memory_total);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn local_status_reports_queue_limit_and_accepts_older_status() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = ServiceConfig {
            state_path: Some(dir.path().join("state.json")),
            telemetry_spool_max_bytes: NonZeroU64::new(8192).unwrap(),
            ..Default::default()
        };
        let mut state = test_state(&config);
        initialize_telemetry(&mut state, &config).await;
        assert!(
            state.telemetry_runtime.is_some(),
            "telemetry init: {:?}",
            state.telemetry_init_error
        );
        let status = get_status(State(state)).await.0;
        assert_eq!(status.telemetry_spool_limit_bytes, Some(8192));
        let mut legacy = serde_json::to_value(&status).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("telemetry_spool_limit_bytes");
        let decoded: LocalServiceStatus = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.telemetry_spool_limit_bytes, None);
    }

    #[tokio::test]
    async fn enroll_rejects_empty_api_url() {
        let state = test_state(&ServiceConfig::default());
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"api_url":"   ","enrollment_token":null}"#))
                    .expect("build request"),
            )
            .await
            .expect("send request");

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn re_enrollment_with_same_manager_requires_fresh_sync() {
        let state = test_state(&ServiceConfig {
            api_url: Some("https://manager.example".into()),
            ..Default::default()
        });
        state.inner.write().await.last_sync = Some(Utc::now());
        let response = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"api_url":"https://manager.example","enrollment_token":null}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let guard = state.inner.read().await;
        assert_eq!(guard.device.enrollment, EnrollmentState::Pending);
        assert!(guard.last_sync.is_none());
    }

    #[tokio::test]
    async fn saved_http_management_url_cannot_send_device_data() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind HTTP fixture");
        let url = format!("http://{}", listener.local_addr().expect("fixture address"));
        let state = ServiceState::new(&ServiceConfig {
            api_url: Some(url.clone()),
            enrollment_token: Some("test-token".to_owned()),
            ..ServiceConfig::default()
        });

        let (status, problem) = perform_sync(&state).await.expect_err("HTTP sync must fail");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(problem.detail, "Configure an HTTPS management server URL.");
        assert_eq!(
            state.inner.read().await.api_url.as_deref(),
            Some(url.as_str())
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(25), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn packages_endpoint_returns_inventory() {
        let state = ServiceState::new(&ServiceConfig::default());
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v1/packages")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("send request");

        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .expect("read body");
        let inv: PackageInventory = serde_json::from_slice(&bytes).expect("parse inventory");
        assert_eq!(inv.summary.installed_count, 0);
        let report: zorva_ipc::LocalPackageInventory = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(report.inventory_reported, Some(false));
        assert_eq!(report.rpm_inventory_last_refresh_ok, None);
    }

    #[tokio::test]
    async fn package_endpoint_reports_cached_inventory_refresh_state() {
        let state = ServiceState::new(&ServiceConfig::default());
        let inventory = PackageInventory::from_parts(Utc::now(), vec![], vec![], vec![]);
        {
            let mut guard = state.inner.write().await;
            guard.packages = Some(inventory.clone());
            guard.rpm_inventory_last_refresh_ok = Some(true);
        }
        let app = build_router(state.clone());
        let request = || {
            Request::builder()
                .uri("/v1/packages?security_only=true")
                .body(Body::empty())
                .unwrap()
        };
        for expected in [true, false] {
            if !expected {
                state.mark_package_queries_unavailable().await;
            }
            let response = app.clone().oneshot(request()).await.unwrap();
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            let report: zorva_ipc::LocalPackageInventory = serde_json::from_slice(&body).unwrap();
            assert_eq!(report.inventory_reported, Some(true));
            assert_eq!(report.rpm_inventory_last_refresh_ok, Some(expected));
            assert_eq!(report.inventory.collected_at, inventory.collected_at);
            serde_json::from_slice::<PackageInventory>(&body).unwrap();
        }
        let old: zorva_ipc::LocalPackageInventory =
            serde_json::from_value(serde_json::to_value(inventory).unwrap()).unwrap();
        assert_eq!(old.inventory_reported, None);
        assert_eq!(old.rpm_inventory_last_refresh_ok, None);
    }

    #[tokio::test]
    async fn rpm_failure_does_not_discard_independent_inventory() {
        let state = ServiceState::new(&ServiceConfig::default());
        let previous = PackageInventory::from_parts(Utc::now(), vec![], vec![], vec![]);
        {
            let mut guard = state.inner.write().await;
            guard.device.status.package_summary = previous.summary.clone();
            guard.packages = Some(previous.clone());
        }
        let flatpak = zorva_core::FlatpakInventory::from_parts(
            Utc::now(),
            vec![zorva_core::FlatpakApp {
                app_id: "org.example.App".into(),
                name: "App".into(),
                version: "1".into(),
                branch: "stable".into(),
                origin: "remote".into(),
                installation: zorva_core::FlatpakInstallation::System,
                runtime: None,
            }],
            vec![],
            vec![],
        );
        let firmware =
            zorva_core::FirmwareInventory::from_parts(Utc::now(), Some("HSI:2".into()), vec![]);
        let repo_audit = zorva_core::RepoAuditReport {
            repos: vec![],
            trusted_keys: vec![],
            unsigned_packages: vec![],
            violations: vec![],
            compliant: true,
        };
        let disk_posture = zorva_core::DiskEncryptionPosture {
            root_encrypted: true,
            ..Default::default()
        };
        let facts = BTreeMap::from([("source".into(), "fresh".into())]);
        state
            .apply_collected_inventory(CollectedInventory {
                packages: Err(fedora_packages::parse_rpm_qa("pkg\tbad\t1\t1\tx86_64").unwrap_err()),
                reboot_required: true,
                repo_audit,
                flatpak: flatpak.clone(),
                firmware: firmware.clone(),
                disk_posture: disk_posture.clone(),
                facts: facts.clone(),
            })
            .await;
        {
            let guard = state.inner.read().await;
            assert_eq!(guard.flatpak.as_ref(), Some(&flatpak));
            assert_eq!(guard.firmware.as_ref(), Some(&firmware));
            assert_eq!(guard.device.status.facts, facts);
            assert_eq!(
                guard.device.status.disk_encryption.as_ref(),
                Some(&disk_posture)
            );
            assert!(!guard.device.status.reboot_required);
            assert!(guard.device.status.repo_audit.is_none());
            assert_eq!(
                guard.packages.as_ref().unwrap().collected_at,
                previous.collected_at
            );
            assert_eq!(
                guard.packages.as_ref().unwrap().summary.updates_status,
                zorva_core::PackageDataStatus::Unavailable
            );
            let cache = state.provider_cache.read().unwrap();
            assert_eq!(cache.flatpak.as_ref(), Some(&flatpak));
            assert_eq!(cache.firmware.as_ref(), Some(&firmware));
            assert_eq!(
                cache
                    .packages
                    .as_ref()
                    .unwrap()
                    .summary
                    .security_advisories_status,
                zorva_core::PackageDataStatus::Unavailable
            );
            assert_eq!(guard.rpm_inventory_last_refresh_ok, Some(false));
        }
        let fresh = PackageInventory::from_parts(Utc::now(), vec![], vec![], vec![]);
        state
            .apply_collected_inventory(CollectedInventory {
                packages: Ok(fresh.clone()),
                reboot_required: false,
                repo_audit: zorva_core::RepoAuditReport {
                    repos: vec![],
                    trusted_keys: vec![],
                    unsigned_packages: vec![],
                    violations: vec![],
                    compliant: true,
                },
                flatpak,
                firmware,
                disk_posture,
                facts: BTreeMap::new(),
            })
            .await;
        let guard = state.inner.read().await;
        assert_eq!(guard.rpm_inventory_last_refresh_ok, Some(true));
        assert_eq!(guard.packages.as_ref(), Some(&fresh));
    }

    #[tokio::test]
    async fn failed_inventory_refresh_marks_cached_queries_unavailable() {
        let state = ServiceState::new(&ServiceConfig::default());
        let inventory = PackageInventory::from_parts(Utc::now(), vec![], vec![], vec![]);
        {
            let mut guard = state.inner.write().await;
            guard.device.status.package_summary = inventory.summary.clone();
            guard.packages = Some(inventory);
        }
        state.mark_package_queries_unavailable().await;
        let guard = state.inner.read().await;
        assert_eq!(
            guard
                .device
                .status
                .package_summary
                .security_advisories_status,
            zorva_core::PackageDataStatus::Unavailable
        );
        assert_eq!(
            guard.packages.as_ref().unwrap().summary.updates_status,
            zorva_core::PackageDataStatus::Unavailable
        );
        assert_eq!(
            state
                .provider_cache
                .read()
                .unwrap()
                .packages
                .as_ref()
                .unwrap()
                .summary
                .security_advisories_status,
            zorva_core::PackageDataStatus::Unavailable
        );
    }

    #[tokio::test]
    async fn package_advisories_report_cached_known_exploitation() {
        let dir = std::env::temp_dir().join(format!("zorva-kev-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = ServiceConfig {
            advisory_cache_path: dir.join("osv.json"),
            ..ServiceConfig::default()
        };
        let state = ServiceState::new(&config);
        let advisory = zorva_core::SecurityAdvisory {
            id: "FEDORA-TEST".into(),
            title: "Security update".into(),
            severity: zorva_core::AdvisorySeverity::Important,
            cves: vec!["cve-2026-12345".into(), "CVE-2026-54321".into()],
            packages: vec!["example".into()],
            issued_at: None,
        };
        state.inner.write().await.packages = Some(PackageInventory::from_parts(
            Utc::now(),
            vec![],
            vec![],
            vec![advisory],
        ));
        let app = build_router(state);
        let request = || {
            Request::builder()
                .uri("/v1/package-advisories")
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalPackageAdvisories = serde_json::from_slice(&body).unwrap();
        assert!(report.kev_updated_at.is_none());
        assert_eq!(report.kev_freshness, zorva_ipc::AdvisoryFreshness::Unknown);
        assert_eq!(
            report.inventory_freshness,
            zorva_ipc::AdvisoryFreshness::Recent
        );
        assert_eq!(
            report.advisories[0].known_exploited_cves,
            Vec::<String>::new()
        );
        std::fs::write(
            dir.join("kev.json"),
            r#"{"vulnerabilities":[{"cveID":"CVE-2026-12345"}]}"#,
        )
        .unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalPackageAdvisories = serde_json::from_slice(&body).unwrap();
        assert!(report.kev_updated_at.is_some());
        assert_eq!(
            report.advisories[0].known_exploited_cves,
            ["cve-2026-12345"]
        );
        assert_eq!(report.kev_freshness, zorva_ipc::AdvisoryFreshness::Recent);
        std::fs::File::options()
            .write(true)
            .open(dir.join("kev.json"))
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_hours(49))
            .unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let old_report: zorva_ipc::LocalPackageAdvisories = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            old_report.kev_freshness,
            zorva_ipc::AdvisoryFreshness::Stale
        );
        assert_eq!(
            old_report.advisories[0].known_exploited_cves,
            ["cve-2026-12345"]
        );
        std::fs::write(
            dir.join("kev.json"),
            r#"{"count":2,"vulnerabilities":[{"cveID":"CVE-2026-12345"}]}"#,
        )
        .unwrap();
        let response = app.oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalPackageAdvisories = serde_json::from_slice(&body).unwrap();
        assert!(report.kev_updated_at.is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn old_vulnerability_report_marks_app_version_coverage_unknown() {
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_value(serde_json::json!({
            "cache_updated_at": "2026-12-15T00:00:00Z", "flatpak_included": true, "findings": []
        }))
        .unwrap();
        assert_eq!(
            report.cache_freshness,
            zorva_ipc::AdvisoryFreshness::Unknown
        );
        assert_eq!(report.kev_freshness, zorva_ipc::AdvisoryFreshness::Unknown);
        assert_eq!(report.flatpak_apps_unversioned, None);
        assert_eq!(report.rpm_inventory_last_refresh_ok, None);
        assert_eq!(report.rpm_inventory_collected_at, None);
        let mut wire = serde_json::to_value(report).unwrap();
        wire["flatpak_apps_unversioned"] = serde_json::json!(2);
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_value(wire).unwrap();
        assert_eq!(report.flatpak_apps_unversioned, Some(2));
    }

    #[tokio::test]
    async fn flatpak_vulnerabilities_remain_available_when_rpm_is_unavailable() {
        let dir = std::env::temp_dir().join(format!("zorva-flatpak-only-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("osv.json");
        std::fs::write(&path, r#"{"id":"CVE-2026-12345","affected":[{"package":{"name":"org.example.App","ecosystem":"Flatpak"},"versions":["1.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}"#).unwrap();
        let state = ServiceState::new(&ServiceConfig {
            advisory_cache_path: path,
            ..ServiceConfig::default()
        });
        let flatpak = FlatpakInventory::from_parts(
            Utc::now(),
            vec![zorva_core::FlatpakApp {
                app_id: "org.example.App".into(),
                name: "App".into(),
                version: "1.0".into(),
                branch: "stable".into(),
                origin: "remote".into(),
                installation: zorva_core::FlatpakInstallation::System,
                runtime: None,
            }],
            vec![],
            vec![],
        );
        {
            let mut guard = state.inner.write().await;
            guard.flatpak = Some(flatpak);
            guard.rpm_inventory_last_refresh_ok = Some(false);
        }
        let app = build_router(state.clone());
        let request = || {
            Request::builder()
                .uri("/v1/vulnerabilities")
                .body(Body::empty())
                .unwrap()
        };
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_slice(&body).unwrap();
        assert_eq!(report.rpm_inventory_last_refresh_ok, Some(false));
        assert_eq!(report.rpm_inventory_collected_at, None);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.package == "org.example.App")
        );
        {
            let mut guard = state.inner.write().await;
            guard.packages = Some(PackageInventory::from_parts(
                Utc::now(),
                vec![],
                vec![],
                vec![],
            ));
        }
        let response = app.oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_slice(&body).unwrap();
        assert_eq!(report.rpm_inventory_last_refresh_ok, Some(false));
        assert!(report.rpm_inventory_collected_at.is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn vulnerability_report_discloses_uncomparable_rpm_versions() {
        let dir = std::env::temp_dir().join(format!("zorva-rpm-coverage-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("osv.json");
        let config = ServiceConfig {
            advisory_cache_path: path.clone(),
            ..ServiceConfig::default()
        };
        let state = ServiceState::new(&config);
        {
            let mut guard = state.inner.write().await;
            guard.device.platform = zorva_core::Platform::Fedora;
            guard.device.status.os_version = "Fedora Linux 45".into();
            guard.packages = Some(PackageInventory::from_parts(
                Utc::now(),
                vec![zorva_core::InstalledPackage {
                    name: "example".into(),
                    epoch: 0,
                    version: "bad:1.0".into(),
                    release: "1.fc45".into(),
                    arch: "x86_64".into(),
                }],
                vec![],
                vec![],
            ));
        }
        let app = build_router(state.clone());
        let request = || {
            Request::get("/v1/vulnerabilities")
                .body(Body::empty())
                .unwrap()
        };
        let record = |fixed: &str| {
            serde_json::json!({
                "id": "CVE-2026-12347", "affected": [{
                    "package": {"name": "example", "ecosystem": "Fedora:45"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [
                        {"introduced": "0"}, {"fixed": fixed}
                    ]}]
                }]
            })
            .to_string()
        };
        std::fs::write(&path, record("2.0-1.fc45")).unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            report.findings,
            Vec::<zorva_core::protection::advisories::VulnerablePackage>::new()
        );
        assert_eq!(
            report.unsupported_range_advisories,
            ["CVE-2026-12347:example"]
        );

        state
            .inner
            .write()
            .await
            .packages
            .as_mut()
            .unwrap()
            .installed[0]
            .version = "1.0".into();
        std::fs::write(&path, record("bad:2.0-1.fc45")).unwrap();
        let response = app.oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            report.findings,
            Vec::<zorva_core::protection::advisories::VulnerablePackage>::new()
        );
        assert_eq!(
            report.unsupported_range_advisories,
            ["CVE-2026-12347:example"]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers cache, ecosystem, Flatpak coverage, and known-exploited data"
    )]
    async fn vulnerability_endpoint_reads_cache_and_reports_missing_data() {
        let dir = std::env::temp_dir().join(format!("zorva-osv-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("osv.json");
        let config = ServiceConfig {
            advisory_cache_path: path.clone(),
            ..ServiceConfig::default()
        };
        let state = ServiceState::new(&config);
        let app = build_router(state.clone());
        let request = || {
            Request::builder()
                .uri("/v1/vulnerabilities")
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            app.clone().oneshot(request()).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let package = zorva_core::InstalledPackage {
            name: "example".to_owned(),
            epoch: 0,
            version: "1.0".to_owned(),
            release: "1".to_owned(),
            arch: "x86_64".to_owned(),
        };
        state.inner.write().await.packages = Some(PackageInventory::from_parts(
            Utc::now(),
            vec![package],
            vec![],
            vec![],
        ));
        assert_eq!(
            app.clone().oneshot(request()).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        std::fs::write(&path, r#"{"id":"CVE-2026-12345","affected":[{"package":{"name":"example","ecosystem":"Fedora"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}"#).unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_slice(&body).unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].package, "example");
        assert_eq!(report.cache_freshness, zorva_ipc::AdvisoryFreshness::Recent);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_hours(49))
            .unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let old_report: zorva_ipc::LocalVulnerabilities = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            old_report.cache_freshness,
            zorva_ipc::AdvisoryFreshness::Stale
        );
        assert_eq!(old_report.findings.len(), 1);
        assert!(!report.flatpak_included);
        assert_eq!(report.flatpak_apps_unversioned, None);
        assert!(report.kev_updated_at.is_none());
        let mut flatpaks = FlatpakInventory::from_parts(Utc::now(), vec![], vec![], vec![]);
        flatpaks.apps = vec![zorva_core::FlatpakApp {
            app_id: "org.example.Unknown".to_owned(),
            name: "Unknown".to_owned(),
            version: "-".to_owned(),
            branch: "stable".to_owned(),
            origin: "flathub".to_owned(),
            installation: zorva_core::FlatpakInstallation::System,
            runtime: None,
        }];
        flatpaks.runtimes_collected = true;
        flatpaks.runtimes = vec![
            zorva_core::FlatpakRuntime {
                runtime_id: "org.example.Platform".to_owned(),
                name: "Platform".to_owned(),
                version: Some("1.0".to_owned()),
                branch: "stable".to_owned(),
                origin: "flathub".to_owned(),
                installation: zorva_core::FlatpakInstallation::System,
            },
            zorva_core::FlatpakRuntime {
                runtime_id: "org.example.Extension".to_owned(),
                name: "Extension".to_owned(),
                version: None,
                branch: "23.08".to_owned(),
                origin: "flathub".to_owned(),
                installation: zorva_core::FlatpakInstallation::System,
            },
        ];
        state.inner.write().await.flatpak = Some(flatpaks);
        std::fs::write(&path, r#"{"id":"CVE-2026-12345","affected":[{"package":{"name":"example","ecosystem":"Fedora"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]},{"package":{"name":"example","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]},{"package":{"name":"org.example.Platform","ecosystem":"Flatpak"},"versions":["1.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]},{"package":{"name":"org.example.Unknown","ecosystem":"Flatpak"},"versions":["1.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}"#).unwrap();
        std::fs::write(
            dir.join("kev.json"),
            r#"{"vulnerabilities":[{"cveID":"CVE-2026-12345"}]}"#,
        )
        .unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_slice(&body).unwrap();
        assert!(report.kev_updated_at.is_some());
        assert!(report.findings[0].advisory.known_exploited);
        assert_eq!(
            report.findings[0].advisory.known_exploited_cves,
            ["CVE-2026-12345"]
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.package == "org.example.Platform")
        );
        assert_eq!(report.flatpak_apps_unversioned, Some(1));
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.package == "org.example.Unknown")
        );
        assert!(report.flatpak_runtimes_included);
        assert_eq!(report.flatpak_runtimes_unversioned, 1);
        assert_eq!(report.ignored_ecosystems, ["Debian:12"]);
        assert_eq!(report.sources_without_scoped_advisories, Some(vec![]));
        assert_eq!(report.unscoped_advisories, 0);
        assert_eq!(report.findings.len(), 2);
        std::fs::write(&path, r#"{"id":"CVE-2026-12345","affected":[{"package":{"name":"example","ecosystem":"Fedora"},"versions":["1.0"]}]}"#).unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            report.sources_without_scoped_advisories,
            Some(vec!["Flatpak".into()])
        );
        state
            .inner
            .write()
            .await
            .flatpak
            .as_mut()
            .unwrap()
            .apps_collected = false;
        let response = app.oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let report: zorva_ipc::LocalVulnerabilities = serde_json::from_slice(&body).unwrap();
        assert!(report.flatpak_included);
        assert_eq!(report.flatpak_apps_unversioned, None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    struct TestTlsListener {
        tcp: tokio::net::TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
    }

    impl axum::serve::Listener for TestTlsListener {
        type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
        type Addr = SocketAddr;

        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            loop {
                let (stream, address) = axum::serve::Listener::accept(&mut self.tcp).await;
                if let Ok(tls) = self.acceptor.accept(stream).await {
                    return (tls, address);
                }
            }
        }

        fn local_addr(&self) -> std::io::Result<Self::Addr> {
            self.tcp.local_addr()
        }
    }

    pub(crate) async fn spawn_https_mock(
        app: Router,
        ca: &zorva_core::DeviceCa,
    ) -> (String, Certificate, tokio::task::JoinHandle<()>) {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use tokio_rustls::rustls::{
            self,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        };

        let identity = DeviceIdentityKey::generate(false).expect("server identity");
        let public_key = STANDARD
            .decode(identity.public_key_b64())
            .expect("public key");
        let leaf = ca
            .issue_localhost_server_cert(&public_key)
            .expect("server certificate");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.ca_cert_der().to_vec()))
            .expect("client CA");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .allow_unauthenticated()
        .build()
        .expect("test client verifier");
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(leaf.as_bytes()).expect("leaf PEM")],
                PrivateKeyDer::from_pem_slice(identity.pkcs8_pem().as_bytes()).expect("key PEM"),
            )
            .expect("test TLS config");
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock TLS");
        let port = tcp.local_addr().expect("mock address").port();
        let listener = TestTlsListener {
            tcp,
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        };
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve mock HTTPS");
        });
        (
            format!("https://127.0.0.1:{port}"),
            Certificate::from_pem(ca.ca_cert_pem().as_bytes()).expect("trusted CA"),
            server,
        )
    }

    #[tokio::test]
    async fn bootstrap_probe_checks_private_readiness_and_tls() {
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let app = Router::new().route("/readyz", get(|| async { "ready" }));
        let (origin, root, server) = spawn_https_mock(app, &ca).await;
        let trusted = management_http_builder(Some(&root))
            .no_proxy()
            .build()
            .unwrap();
        assert!(
            enrollment_code::probe_private_with_client(&trusted, &origin)
                .await
                .is_ok()
        );
        assert!(
            enrollment_code::probe_private_with_client(&trusted, &format!("{origin}/other"))
                .await
                .is_err()
        );
        let untrusted = management_http_builder(None).no_proxy().build().unwrap();
        assert!(
            enrollment_code::probe_private_with_client(&untrusted, &origin)
                .await
                .is_err()
        );
        server.abort();

        let app = Router::new().route("/readyz", get(|| async { StatusCode::SERVICE_UNAVAILABLE }));
        let (origin, root, server) = spawn_https_mock(app, &ca).await;
        let trusted = management_http_builder(Some(&root))
            .no_proxy()
            .build()
            .unwrap();
        assert!(
            enrollment_code::probe_private_with_client(&trusted, &origin)
                .await
                .is_err()
        );
        server.abort();
    }

    pub(crate) fn mock_csr_route(ca: Arc<zorva_core::DeviceCa>) -> axum::routing::MethodRouter {
        post(move |Json(req): Json<CsrEnrollRequest>| {
            let ca = Arc::clone(&ca);
            async move {
                let pubkey = zorva_core::verify_device_csr(&req.csr).expect("verify csr");
                let cert = ca
                    .issue_client_cert(req.csr.device_id, &pubkey, 3600)
                    .expect("issue cert");
                (
                    StatusCode::CREATED,
                    Json(CsrEnrollResponse {
                        enrollment: EnrollmentState::Enrolled,
                        certificate: cert,
                        wireguard_bootstrap: None,
                    }),
                )
            }
        })
    }

    async fn spawn_mock_sync_server(
        responses: Vec<SyncResponse>,
    ) -> (String, Certificate, tokio::task::JoinHandle<()>) {
        let queue = Arc::new(tokio::sync::Mutex::new(std::collections::VecDeque::from(
            responses,
        )));
        let app = Router::new().route(
            "/api/v1/sync",
            post({
                let queue = Arc::clone(&queue);
                move || {
                    let queue = Arc::clone(&queue);
                    async move {
                        let next = queue
                            .lock()
                            .await
                            .pop_front()
                            .expect("mock sync response available");
                        Json(next)
                    }
                }
            }),
        );

        let ca = Arc::new(zorva_core::DeviceCa::generate().expect("mock CA"));
        let app = app.route("/api/v1/enroll/csr", mock_csr_route(Arc::clone(&ca)));
        spawn_https_mock(app, &ca).await
    }

    #[tokio::test]
    async fn rejects_unsigned_policy_bundle_from_remote_api() {
        let signing_key = zorva_core::PolicySigningKey::generate("k1").expect("generate key");
        let (api_url, management_ca, _server) = spawn_mock_sync_server(vec![SyncResponse {
            enrollment: EnrollmentState::Enrolled,
            spec: DeviceSpec::default(),
            synced_at: Utc::now(),
            signed_bundle: None,
            pending_commands: Vec::new(),
            protection_events_ack: None,
            hash_list: None,
        }])
        .await;

        let state = test_state(&ServiceConfig {
            api_url: Some(api_url),
            management_ca: Some(management_ca),
            trusted_policy_keys: vec![signing_key.public_key()],
            ..ServiceConfig::default()
        });
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sync")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("call sync");
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn sync_applies_the_signed_hash_list_and_reports_an_old_one() {
        use zorva_core::deep_scan::{HashListPayload, sign_hash_list};

        let signing_key = zorva_core::PolicySigningKey::generate("k1").unwrap();
        let config = ServiceConfig::default();
        let probe = test_state(&config);
        let device_id = probe.inner.read().await.device.id;
        let response = |sequence, list_version| SyncResponse {
            enrollment: EnrollmentState::Enrolled,
            spec: DeviceSpec::default(),
            synced_at: Utc::now(),
            signed_bundle: Some(sign_test_bundle(
                &signing_key,
                device_id,
                sequence,
                DeviceSpec::default(),
            )),
            pending_commands: Vec::new(),
            protection_events_ack: None,
            hash_list: Some(
                sign_hash_list(
                    &signing_key,
                    &HashListPayload {
                        schema_version: 1,
                        tenant_id: "default".to_owned(),
                        version: list_version,
                        issued_at: Utc::now(),
                        entries: Vec::new(),
                    },
                )
                .unwrap(),
            ),
        };
        let (api_url, management_ca, _server) =
            spawn_mock_sync_server(vec![response(1, 5), response(2, 4)]).await;
        let config = ServiceConfig {
            api_url: Some(api_url.clone()),
            management_ca: Some(management_ca),
            trusted_policy_keys: vec![signing_key.public_key()],
            ..ServiceConfig::default()
        };
        let directory = tempfile::tempdir().unwrap();
        let protection = zorva_protect::ServiceState::with_store(
            &embedded_protection_config(&config, directory.path()),
            zorva_protect::store::Store::open_in_memory().unwrap(),
        )
        .unwrap();
        let mut state = test_state(&config);
        state.protection = Some(protection.clone());
        state.inner.write().await.device.id = device_id;

        assert!(perform_sync(&state).await.is_ok());
        assert_eq!(protection.hash_list_version(&api_url), 5);
        assert_eq!(
            state.inner.read().await.device.status.tamper_events,
            Vec::new()
        );

        assert!(
            perform_sync(&state).await.is_ok(),
            "the policy still applies"
        );
        assert_eq!(protection.hash_list_version(&api_url), 5);
        assert_eq!(
            state.inner.read().await.device.status.tamper_events.len(),
            1
        );
    }

    pub(super) fn sign_test_bundle(
        signing_key: &zorva_core::PolicySigningKey,
        device_id: DeviceId,
        sequence: u64,
        spec: DeviceSpec,
    ) -> SignedPolicyBundle {
        signing_key
            .sign(&zorva_core::PolicyBundlePayload {
                version: zorva_core::POLICY_BUNDLE_SCHEMA_VERSION,
                device_id,
                sequence,
                issued_at: Utc::now(),
                expires_at: None,
                spec,
            })
            .expect("sign test bundle")
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn verified_sync_alone_controls_telemetry_runtime_and_queue() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};

        let directory = tempfile::tempdir().unwrap();
        let queue = directory.path().join("telemetry");
        let signing = zorva_core::PolicySigningKey::generate("telemetry-sync").unwrap();
        let url = "https://manager.example";
        let mut state = test_state(&ServiceConfig {
            platform: Platform::Fedora,
            api_url: Some(url.to_owned()),
            trusted_policy_keys: vec![signing.public_key()],
            ..Default::default()
        });
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let device = {
            let mut guard = state.inner.write().await;
            let device = guard.device.id;
            guard.client_cert = Some(ca.issue_client_cert(device, &public, 3600).unwrap());
            device
        };
        let runtime = Arc::new(telemetry::runtime::TelemetryRuntime::new(
            &queue,
            64 * 1024 * 1024,
        ));
        state.telemetry_runtime = Some(Arc::clone(&runtime));
        let enabled = DeviceSpec {
            telemetry: Some(zorva_core::TelemetryPolicy {
                metrics: Some(zorva_core::MetricsPolicy::default()),
                logs: None,
            }),
            ..Default::default()
        };
        let response = |bundle: SignedPolicyBundle, spec: DeviceSpec| SyncResponse {
            enrollment: EnrollmentState::Enrolled,
            spec,
            synced_at: Utc::now(),
            signed_bundle: Some(bundle),
            pending_commands: Vec::new(),
            protection_events_ack: None,
            hash_list: None,
        };
        let mut invalid = sign_test_bundle(&signing, device, 1, enabled.clone());
        invalid.signature_b64 = "AAAA".to_owned();
        assert!(
            apply_signed_sync_response(
                &state,
                url,
                device,
                0,
                response(invalid, enabled.clone()),
                None
            )
            .await
            .is_err()
        );
        assert!(!queue.exists());
        let bundle = sign_test_bundle(&signing, device, 1, enabled.clone());
        apply_signed_sync_response(&state, url, device, 0, response(bundle, enabled), None)
            .await
            .unwrap();
        assert!(queue.join("manifest.json").exists());
        assert!(
            build_sync_payload(&state)
                .await
                .0
                .status
                .telemetry
                .is_some()
        );
        let disabled = DeviceSpec::default();
        let bundle = sign_test_bundle(&signing, device, 2, disabled.clone());
        apply_signed_sync_response(&state, url, device, 1, response(bundle, disabled), None)
            .await
            .unwrap();
        assert!(!queue.join("manifest.json").exists());
        assert!(
            build_sync_payload(&state)
                .await
                .0
                .status
                .telemetry
                .is_none()
        );
        runtime.shutdown().await.unwrap();
    }

    #[test]
    fn cached_policy_below_saved_revision_is_not_restored() {
        let key = zorva_core::PolicySigningKey::generate("revision").unwrap();
        let ring = PolicyKeyRing::from_keys(&[key.public_key()]).unwrap();
        let device = DeviceId::new();
        let mut saved = PersistedState::initial(device, None);
        saved.last_policy_sequence = 9;
        saved.active_bundle = Some(sign_test_bundle(&key, device, 8, DeviceSpec::default()));
        let (_, bundle, sequence) = restore_cached_bundle(&ring, device, Some(&saved));
        assert!(bundle.is_none());
        assert_eq!(sequence, 9);
    }

    #[tokio::test]
    async fn windows_policy_storage_failure_and_late_response_keep_previous_revision() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let key = zorva_core::PolicySigningKey::generate("atomic").unwrap();
        let url = "https://manager.example";
        let config = ServiceConfig {
            platform: Platform::Windows,
            state_path: Some(path.clone()),
            trusted_policy_keys: vec![key.public_key()],
            api_url: Some(url.to_owned()),
            ..ServiceConfig::default()
        };
        let mut state = test_state(&config);
        let device = state.inner.read().await.device.id;
        let response = |sequence| {
            let mut spec = DeviceSpec::default();
            spec.policies
                .insert("revision".to_owned(), format!("{sequence}"));
            SyncResponse {
                enrollment: EnrollmentState::Enrolled,
                signed_bundle: Some(sign_test_bundle(&key, device, sequence, spec.clone())),
                spec,
                synced_at: Utc::now(),
                pending_commands: Vec::new(),
                protection_events_ack: None,
                hash_list: None,
            }
        };
        apply_signed_sync_response(&state, url, device, 0, response(3), None)
            .await
            .unwrap();
        let last_sync = state.inner.read().await.last_sync.unwrap();
        // Both requests started before revision 3 committed.
        let late = apply_signed_sync_response(&state, url, device, 0, response(2), None).await;
        assert_eq!(late.unwrap_err().0, StatusCode::CONFLICT);
        // A regular file cannot serve as the parent of a new snapshot.
        state.state_path = Some(path.join("invalid"));
        let failed = apply_signed_sync_response(&state, url, device, 3, response(4), None).await;
        assert_eq!(failed.unwrap_err().0, StatusCode::INTERNAL_SERVER_ERROR);
        for current in [&state, &test_state(&config)] {
            let guard = current.inner.read().await;
            assert_eq!(guard.last_policy_sequence, 3);
            assert_eq!(guard.last_sync, Some(last_sync));
            assert_eq!(guard.device.enrollment, EnrollmentState::Enrolled);
            assert_eq!(guard.device.spec.policies["revision"], "3");
        }
        state.state_path = Some(path);
        revoke_current_connection(&state, "https://previous.example", None).await;
        revoke_current_connection(&state, url, Some("previous-certificate")).await;
        assert_eq!(
            state.inner.read().await.device.enrollment,
            EnrollmentState::Enrolled
        );
        revoke_current_connection(&state, url, None).await;
        assert_eq!(
            test_state(&config).inner.read().await.device.enrollment,
            EnrollmentState::Revoked
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Tests tampered bundle, replayed sequence, and state persistence"
    )]
    async fn rejects_tampered_and_replayed_bundles_and_preserves_active_spec() {
        let signing_key = zorva_core::PolicySigningKey::generate("k1").expect("generate key");
        let temp_dir = std::env::temp_dir().join(format!("mdm-svc-test-{}", DeviceId::new()));
        let state_path = temp_dir.join("state.json");

        let pre_state = test_state(&ServiceConfig {
            state_path: Some(state_path.clone()),
            trusted_policy_keys: vec![signing_key.public_key()],
            ..ServiceConfig::default()
        });
        let device_id = pre_state.inner.read().await.device.id;

        let valid_spec = DeviceSpec {
            deep_scan: None,
            target_os_version: None,
            policies: BTreeMap::from([("agent".to_owned(), "zorvad".to_owned())]),
            packages: Vec::new(),
            managed_repos: Vec::new(),
            flatpak: None,
            require_disk_encryption: false,
            checks: Vec::new(),
            protection: None,
            host_isolation: None,
            telemetry: None,
        };
        let valid_bundle = sign_test_bundle(&signing_key, device_id, 2, valid_spec.clone());

        let mut tampered_bundle = valid_bundle.clone();
        tampered_bundle.signature_b64 = "AAAA".to_owned();

        let replayed_bundle = sign_test_bundle(
            &signing_key,
            device_id,
            1,
            DeviceSpec {
                deep_scan: None,
                target_os_version: Some("evil-os".to_owned()),
                policies: BTreeMap::new(),
                packages: Vec::new(),
                managed_repos: Vec::new(),
                flatpak: None,
                require_disk_encryption: false,
                checks: Vec::new(),
                protection: None,
                host_isolation: None,
                telemetry: None,
            },
        );

        let (api_url, management_ca, _server) = spawn_mock_sync_server(vec![
            SyncResponse {
                enrollment: EnrollmentState::Enrolled,
                spec: valid_spec.clone(),
                synced_at: Utc::now(),
                signed_bundle: Some(valid_bundle.clone()),
                pending_commands: Vec::new(),
                protection_events_ack: None,
                hash_list: None,
            },
            SyncResponse {
                enrollment: EnrollmentState::Enrolled,
                spec: DeviceSpec::default(),
                synced_at: Utc::now(),
                signed_bundle: Some(tampered_bundle),
                pending_commands: Vec::new(),
                protection_events_ack: None,
                hash_list: None,
            },
            SyncResponse {
                enrollment: EnrollmentState::Enrolled,
                spec: DeviceSpec::default(),
                synced_at: Utc::now(),
                signed_bundle: Some(replayed_bundle),
                pending_commands: Vec::new(),
                protection_events_ack: None,
                hash_list: None,
            },
        ])
        .await;

        let state = test_state(&ServiceConfig {
            api_url: Some(api_url),
            management_ca: Some(management_ca),
            state_path: Some(state_path.clone()),
            trusted_policy_keys: vec![signing_key.public_key()],
            ..ServiceConfig::default()
        });
        let app = build_router(state.clone());

        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sync")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("sync 1");
        assert_eq!(ok_resp.status(), StatusCode::OK);

        for _ in 0..2 {
            let err_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/sync")
                        .body(Body::empty())
                        .expect("build request"),
                )
                .await
                .expect("sync err");
            assert_eq!(err_resp.status(), StatusCode::BAD_GATEWAY);
        }

        // The signed bundle is unchanged. The empty assignment retains local Windows checks.
        let mut effective = valid_spec;
        let platform = state.inner.read().await.device.platform;
        if platform == Platform::Windows {
            effective.checks = windows_baseline::standalone_spec(None, platform).checks;
        }
        {
            let guard = state.inner.read().await;
            assert_eq!(guard.active_bundle.as_ref(), Some(&valid_bundle));
            assert_eq!(guard.device.spec, effective);
            assert_eq!(guard.last_policy_sequence, 2);
        }

        let reloaded = test_state(&ServiceConfig {
            state_path: Some(state_path),
            trusted_policy_keys: vec![signing_key.public_key()],
            ..ServiceConfig::default()
        });
        let restored = reloaded.inner.read().await;
        assert_eq!(restored.active_bundle.as_ref(), Some(&valid_bundle));
        assert_eq!(restored.device.spec, effective);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn offline_reconciliation_detects_drift_when_api_unreachable() {
        let signing_key = zorva_core::PolicySigningKey::generate("k1").expect("generate key");
        let temp_dir = std::env::temp_dir().join(format!("mdm-svc-offline-{}", DeviceId::new()));
        let state_path = temp_dir.join("state.json");

        let pre_state = test_state(&ServiceConfig {
            platform: Platform::Fedora,
            state_path: Some(state_path.clone()),
            trusted_policy_keys: vec![signing_key.public_key()],
            ..ServiceConfig::default()
        });
        let device_id = pre_state.inner.read().await.device.id;

        let drifted_spec = DeviceSpec {
            deep_scan: None,
            target_os_version: None,
            policies: BTreeMap::from([("firewall".to_owned(), "enabled".to_owned())]),
            packages: Vec::new(),
            managed_repos: Vec::new(),
            flatpak: None,
            require_disk_encryption: false,
            checks: Vec::new(),
            protection: None,
            host_isolation: None,
            telemetry: None,
        };
        let bundle = signing_key
            .sign(&zorva_core::PolicyBundlePayload {
                version: zorva_core::POLICY_BUNDLE_SCHEMA_VERSION,
                device_id,
                sequence: 1,
                issued_at: Utc::now(),
                expires_at: None,
                spec: drifted_spec.clone(),
            })
            .expect("sign bundle");

        let (api_url, management_ca, server_handle) = spawn_mock_sync_server(vec![SyncResponse {
            enrollment: EnrollmentState::Enrolled,
            spec: drifted_spec,
            synced_at: Utc::now(),
            signed_bundle: Some(bundle),
            pending_commands: Vec::new(),
            protection_events_ack: None,
            hash_list: None,
        }])
        .await;

        let state = test_state(&ServiceConfig {
            platform: Platform::Fedora,
            api_url: Some(api_url),
            management_ca: Some(management_ca),
            state_path: Some(state_path),
            trusted_policy_keys: vec![signing_key.public_key()],
            ..ServiceConfig::default()
        });
        {
            let initial = state.inner.read().await;
            assert_eq!(initial.device.status.state, DeviceState::Stale);
            assert!(!initial.device.status.compliant);
        }
        let app = build_router(state.clone());

        let sync_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sync")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("sync ok");
        assert_eq!(sync_ok.status(), StatusCode::OK);

        // Shut down mock API so next sync is offline/unreachable.
        server_handle.abort();

        let sync_offline = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sync")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("sync offline");
        assert_eq!(sync_offline.status(), StatusCode::SERVICE_UNAVAILABLE);

        let guard = state.inner.read().await;
        assert!(guard.device.status.compliant);
        assert_eq!(guard.device.status.state, DeviceState::Compliant);
        assert_eq!(guard.device.status.policy_statuses.len(), 1);
        assert!(guard.device.status.policy_statuses[0].drifted);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_ipc_allows_status_and_enforces_authorizer_on_mutations() {
        let dir = std::env::temp_dir().join(format!("mdm-uds-test-{}", DeviceId::new()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock_path = dir.join("ipc.sock");

        let state = ServiceState::new(&ServiceConfig {
            socket_path: Some(sock_path.clone()),
            ..ServiceConfig::default()
        })
        .with_authorizer(Arc::new(auth::DenyAllAuthorizer));

        let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind uds");
        let app = build_router(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<PeerConnectInfo>(),
            )
            .await;
        });

        let client = zorva_ipc::LocalServiceClient::new(format!("unix://{}", sock_path.display()))
            .expect("build uds client");

        let status = client.status().await.expect("unprivileged status");
        assert_eq!(status.device.enrollment, EnrollmentState::Standalone);
        let packages = client.packages(false).await.expect("unprivileged packages");
        assert_eq!(packages.summary.installed_count, 0);

        let enroll_err = client
            .enroll(&EnrollRequest {
                api_url: "https://mdm.example.com".to_owned(),
                enrollment_token: Some("tok".to_owned()),
            })
            .await
            .expect_err("deny enroll");
        assert!(matches!(
            enroll_err,
            zorva_ipc::IpcError::ServiceRejected { status: 403, .. }
        ));

        let sync_err = client.sync().await.expect_err("deny sync");
        assert!(matches!(
            sync_err,
            zorva_ipc::IpcError::ServiceRejected { status: 403, .. }
        ));

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn state_json_never_persists_plaintext_enrollment_token() {
        let dir = std::env::temp_dir().join(format!("mdm-secret-test-{}", DeviceId::new()));
        let state_path = dir.join("state.json");
        let secret = "very-sensitive-enrollment-token";

        let state = ServiceState::new(&ServiceConfig {
            state_path: Some(state_path.clone()),
            ..ServiceConfig::default()
        })
        .with_authorizer(Arc::new(auth::AllowAllAuthorizer));
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        r#"{{"api_url":"https://mdm.example.com","enrollment_token":"{secret}"}}"#
                    )))
                    .expect("build enroll"),
            )
            .await
            .expect("call enroll");
        assert_eq!(resp.status(), StatusCode::OK);

        let state_json = std::fs::read_to_string(&state_path).expect("read state.json");
        assert!(!state_json.contains(secret));
        assert!(!state_json.contains("enrollment_token"));

        // The enrollment token is restored from its sealed store: `systemd-creds` on
        // Linux and DPAPI on Windows. Only the sealed file, never state.json, holds it.
        let reloaded = ServiceState::new(&ServiceConfig {
            state_path: Some(state_path),
            ..ServiceConfig::default()
        });
        let restored = reloaded.inner.read().await.enrollment_token.clone();
        if cfg!(any(target_os = "linux", windows)) {
            assert_eq!(restored.as_deref(), Some(secret));
        } else {
            assert_eq!(restored, None);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unenroll_rejects_invalid_token_records_tamper_and_accepts_valid_server_token() {
        let mock_app = Router::new().route(
            "/api/v1/devices/{id}/unenroll",
            post(|Json(req): Json<UnenrollVerifyRequest>| async move {
                if req.token == "valid-server-token" {
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "device_id": DeviceId::new(),
                            "enrollment": EnrollmentState::Revoked,
                            "unenrolled_at": Utc::now(),
                        })),
                    )
                } else {
                    (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({"title": "Forbidden"})),
                    )
                }
            }),
        );
        let ca = zorva_core::DeviceCa::generate().expect("CA");
        let (api_url, management_ca, server) = spawn_https_mock(mock_app, &ca).await;

        let state = ServiceState::new(&ServiceConfig {
            api_url: Some(api_url),
            management_ca: Some(management_ca),
            ..ServiceConfig::default()
        })
        .with_authorizer(Arc::new(auth::AllowAllAuthorizer));
        let app = build_router(state.clone());

        // Empty token -> 403 + tamper event
        let empty_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/unenroll")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"token":"   "}"#))
                    .expect("build empty unenroll"),
            )
            .await
            .expect("call empty unenroll");
        assert_eq!(empty_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            state.inner.read().await.device.status.tamper_events.len(),
            1
        );

        // Invalid server token -> 403 + second tamper event
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/unenroll")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"token":"bogus"}"#))
                    .expect("build bad unenroll"),
            )
            .await
            .expect("call bad unenroll");
        assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            state.inner.read().await.device.status.tamper_events.len(),
            2
        );

        // Valid server token -> 200 OK and state becomes Revoked
        let ok_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/unenroll")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"token":"valid-server-token"}"#))
                    .expect("build ok unenroll"),
            )
            .await
            .expect("call ok unenroll");
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let guard = state.inner.read().await;
        assert_eq!(guard.device.enrollment, EnrollmentState::Revoked);
        assert!(guard.api_url.is_none());

        server.abort();
    }

    async fn spawn_mock_csr_api() -> (String, Certificate, tokio::task::JoinHandle<()>) {
        let ca = Arc::new(zorva_core::DeviceCa::generate().expect("ca"));
        let mock_app = Router::new()
            .route("/api/v1/enroll/csr", mock_csr_route(Arc::clone(&ca)))
            .route(
                "/api/v1/enroll/renew",
                post({
                    let ca = Arc::clone(&ca);
                    move |Json(req): Json<CertRenewRequest>| {
                        let ca = Arc::clone(&ca);
                        async move {
                            let pubkey =
                                zorva_core::verify_device_csr(&req.csr).expect("verify csr");
                            let cert = ca
                                .issue_client_cert(req.csr.device_id, &pubkey, 3600)
                                .expect("issue rotated cert");
                            Json(CertRenewResponse {
                                enrollment: EnrollmentState::Enrolled,
                                certificate: cert,
                            })
                        }
                    }
                }),
            )
            .route(
                "/api/v1/sync",
                post(
                    move |headers: axum::http::HeaderMap, Json(req): Json<SyncRequest>| async move {
                        assert!(headers.get("x-client-cert-fingerprint").is_none());
                        assert!(headers.get("x-enrollment-token").is_none());
                        let key = zorva_core::PolicySigningKey::from_seed_bytes("k1", &[42u8; 32])
                            .expect("deterministic key");
                        let bundle = key
                            .sign(&zorva_core::PolicyBundlePayload {
                                version: zorva_core::POLICY_BUNDLE_SCHEMA_VERSION,
                                device_id: req.device_id,
                                sequence: 1,
                                issued_at: Utc::now(),
                                expires_at: None,
                                spec: DeviceSpec::default(),
                            })
                            .expect("sign");
                        Json(SyncResponse {
                            enrollment: EnrollmentState::Enrolled,
                            spec: DeviceSpec::default(),
                            synced_at: Utc::now(),
                            signed_bundle: Some(bundle),
                            pending_commands: Vec::new(),
                            protection_events_ack: None,
                            hash_list: None,
                        })
                    },
                ),
            );

        spawn_https_mock(mock_app, &ca).await
    }

    #[tokio::test]
    async fn csr_enroll_and_cert_rotation_before_expiry() {
        let dir = std::env::temp_dir().join(format!("mdm-csr-svc-{}", DeviceId::new()));
        let state_path = dir.join("state.json");
        let signing_key =
            zorva_core::PolicySigningKey::from_seed_bytes("k1", &[42u8; 32]).expect("key");
        let (api_url, management_ca, server) = spawn_mock_csr_api().await;

        let state = ServiceState::new(&ServiceConfig {
            api_url: Some(api_url),
            management_ca: Some(management_ca),
            state_path: Some(state_path),
            trusted_policy_keys: vec![signing_key.public_key()],
            ..ServiceConfig::default()
        })
        .with_authorizer(Arc::new(auth::AllowAllAuthorizer));
        let app = build_router(state.clone());

        let sync_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sync")
                    .body(Body::empty())
                    .expect("build sync"),
            )
            .await
            .expect("call sync");
        assert_eq!(sync_resp.status(), StatusCode::OK);
        let initial_serial = state
            .inner
            .read()
            .await
            .client_cert
            .as_ref()
            .expect("client cert issued")
            .serial_hex
            .clone();

        // Force near-expiry to trigger automatic rotation on next sync
        {
            let mut guard = state.inner.write().await;
            if let Some(ref mut cert) = guard.client_cert {
                cert.not_after = Utc::now() - chrono::Duration::seconds(5);
            }
        }
        let _ = perform_sync(&state).await;
        let rotated_serial = state
            .inner
            .read()
            .await
            .client_cert
            .as_ref()
            .expect("rotated cert")
            .serial_hex
            .clone();
        assert_ne!(initial_serial, rotated_serial);

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn delayed_renewal_cannot_replace_a_recovered_certificate() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let dir = tempfile::tempdir().unwrap();
        let url = "https://manager.example";
        let state = ServiceState::new(&ServiceConfig {
            api_url: Some(url.into()),
            state_path: Some(dir.path().join("state.json")),
            ..ServiceConfig::default()
        });
        let device = state.inner.read().await.device.id;
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let recovered = ca.issue_client_cert(device, &public, 3600).unwrap();
        let late = ca.issue_client_cert(device, &public, 3600).unwrap();
        save_client_cert_state(
            &state,
            url,
            None,
            recovered.clone(),
            EnrollmentState::Enrolled,
        )
        .await;
        save_client_cert_state(
            &state,
            url,
            Some("previous"),
            late,
            EnrollmentState::Enrolled,
        )
        .await;
        assert_eq!(
            state.inner.read().await.client_cert.as_ref(),
            Some(&recovered)
        );
        assert_eq!(
            state.identity_store.as_ref().unwrap().load_cert(),
            Some(recovered)
        );
    }

    #[test]
    fn older_check_responses_leave_exception_information_unknown() {
        let response: zorva_ipc::LocalChecksResponse =
            serde_json::from_str(r#"{"state":"stale","score":100,"results":[],"catalog":[]}"#)
                .unwrap();
        assert_eq!(response.excepted_checks, None);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers evaluation, exceptions, expiry and catalog"
    )]
    async fn reconcile_now_runs_check_providers_and_serves_catalog() {
        struct StubProvider;
        impl checks::CheckProvider for StubProvider {
            fn definitions(&self) -> Vec<CheckDefinition> {
                vec![zorva_core::CheckDefinition {
                    id: zorva_core::CheckId::parse("stub.check").expect("id"),
                    title: "Stub Check".to_owned(),
                    description: "Stub".to_owned(),
                    area: "stub".to_owned(),
                    severity: zorva_core::Severity::Medium,
                    default_mode: zorva_core::CheckMode::Report,
                    remediation_kind: zorva_core::RemediationKind::Manual,
                    remediation_hint: "Fix manually".to_owned(),
                    requires_confirmation: false,
                    reboot_required: false,
                    params: Vec::new(),
                    references: Vec::new(),
                }]
            }

            fn evaluate<'a>(
                &'a self,
                check_id: &'a zorva_core::CheckId,
                _params: &'a BTreeMap<String, zorva_core::ParamValue>,
                ctx: &'a checks::CheckContext,
            ) -> checks::CheckFuture<'a, Result<zorva_core::CheckResult, String>> {
                Box::pin(async move {
                    Ok(zorva_core::CheckResult {
                        check_id: check_id.clone(),
                        status: zorva_core::CheckStatus::Fail,
                        mode: zorva_core::CheckMode::Report,
                        enforcement: zorva_core::EnforcementOutcome::NotAttempted,
                        summary: "drifted".to_owned(),
                        details: None,
                        remediation_hint: None,
                        evaluated_at: ctx.now(),
                        duration_ms: 0,
                    })
                })
            }
        }

        let mut engine = checks::CheckEngine::default();
        engine.register(Arc::new(StubProvider));
        let state = ServiceState::new(&ServiceConfig {
            platform: Platform::Fedora,
            ..ServiceConfig::default()
        })
        .with_check_engine(engine);
        {
            let mut guard = state.inner.write().await;
            guard.device.spec.checks.push(zorva_core::ResolvedCheck {
                check_id: zorva_core::CheckId::parse("stub.check").expect("id"),
                mode: zorva_core::CheckMode::Report,
                params: BTreeMap::new(),
                auto_confirm: false,
                confirmed: false,
                opt_in_fix: false,
                settings_key: None,
                excepted_until: None,
            });
        }

        assert_eq!(
            build_local_checks_response(&state).await.state,
            DeviceState::Stale
        );
        let _ = state.reconcile_now().await;
        {
            let guard = state.inner.read().await;
            assert_eq!(guard.device.status.check_results.len(), 1);
            assert_eq!(guard.device.status.state, DeviceState::AtRisk);
            assert!(!guard.device.status.compliant);
        }
        {
            let mut guard = state.inner.write().await;
            guard.device.spec.checks[0].excepted_until =
                Some(Utc::now() + chrono::Duration::hours(1));
        }
        let _ = state.reconcile_now().await;
        let report = build_local_checks_response(&state).await;
        assert_eq!(report.state, DeviceState::Compliant);
        assert_eq!(report.score, 100);
        assert_eq!(
            report.excepted_checks,
            Some(vec![zorva_core::CheckId::parse("stub.check").unwrap()])
        );
        assert_eq!(report.results[0].status, zorva_core::CheckStatus::Fail);
        assert!(state.inner.read().await.device.status.compliant);
        {
            let mut guard = state.inner.write().await;
            guard.device.spec.checks[0].excepted_until =
                Some(Utc::now() - chrono::Duration::seconds(1));
        }
        let _ = state.reconcile_now().await;
        let report = build_local_checks_response(&state).await;
        assert_eq!(report.state, DeviceState::AtRisk);
        assert_eq!(
            report.excepted_checks,
            Some(Vec::<zorva_core::CheckId>::new())
        );
        assert!(!state.inner.read().await.device.status.compliant);

        let app = build_router(state);
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/checks/catalog")
                    .body(axum::body::Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .expect("bytes");
        let defs: Vec<CheckDefinition> = serde_json::from_slice(&bytes).expect("catalog json");
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].id.as_str(), "stub.check");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn builtin_packs_match_registered_catalog_and_validate_params() {
        let state = ServiceState::new(&ServiceConfig::default());
        let catalog = state.check_engine.catalog();
        for pack in zorva_core::builtin_check_packs() {
            for entry in &pack.pack.entries {
                let def = catalog
                    .iter()
                    .find(|d| d.id == entry.check_id)
                    .unwrap_or_else(|| {
                        panic!(
                            "pack '{}' references unknown check '{}'",
                            pack.pack.id, entry.check_id
                        )
                    });
                for (param_name, param_val) in &entry.params {
                    let spec = def
                        .params
                        .iter()
                        .find(|p| &p.name == param_name)
                        .unwrap_or_else(|| {
                            panic!(
                                "pack '{}' check '{}' sets unknown param '{}'",
                                pack.pack.id, entry.check_id, param_name
                            )
                        });
                    spec.validate(param_val).unwrap_or_else(|e| {
                        panic!(
                            "pack '{}' check '{}' param '{}' failed validation: {e}",
                            pack.pack.id, entry.check_id, param_name
                        )
                    });
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn local_checks_read_works_offline_and_run_triggers_evaluation() {
        let state = ServiceState::new(&ServiceConfig::default());
        let app = build_router(state);

        let read_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/checks")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(read_resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(read_resp.into_body(), 1024 * 64)
            .await
            .expect("bytes");
        let checks: zorva_ipc::LocalChecksResponse = serde_json::from_slice(&bytes).expect("json");
        assert_ne!(checks.catalog.len(), 0);

        let run_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/checks/run")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(run_resp.status(), StatusCode::OK);
    }

    pub(super) fn test_signed_bootstrap(
        device_id: DeviceId,
    ) -> zorva_core::enrollment::SignedWireGuardBootstrap {
        zorva_core::enrollment::SignedWireGuardBootstrap {
            payload: zorva_core::enrollment::WireGuardBootstrap {
                device_id,
                device_public_key_b64: "device-key".to_owned(),
                address: "100.64.0.2/32".to_owned(),
                server_public_key_b64: "server-key".to_owned(),
                endpoint: "203.0.113.5:51820".to_owned(),
                private_management_url: "https://10.9.0.1".to_owned(),
                issued_at: Utc::now(),
            },
            key_id: "key".to_owned(),
            signature_b64: "signature".to_owned(),
        }
    }

    #[tokio::test]
    async fn pending_bootstrap_and_certificate_survive_restart_before_handoff() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let dir = std::env::temp_dir().join(format!("zorva-pending-{}", uuid::Uuid::new_v4()));
        let state_path = dir.join("state.json");
        let config = ServiceConfig {
            state_path: Some(state_path),
            ..ServiceConfig::default()
        };
        let state = ServiceState::new(&config);
        let device_id = state.inner.read().await.device.id;
        let key = zorva_core::PolicySigningKey::generate("pending").unwrap();
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let certificate = ca.issue_client_cert(device_id, &public, 3600).unwrap();
        let signed = zorva_core::enrollment::sign_wireguard_bootstrap(
            &key,
            test_signed_bootstrap(device_id).payload,
        )
        .unwrap();
        let enrolled = CsrEnrollResponse {
            enrollment: EnrollmentState::Enrolled,
            certificate: certificate.clone(),
            wireguard_bootstrap: Some(signed.clone()),
        };
        let bundle = zorva_core::EnrollmentCodeBundle {
            api_url: "https://enroll.example".into(),
            ca_fingerprint_sha256: "unused".into(),
            trusted_policy_keys: vec![key.public_key()],
            token: "unused".into(),
        };
        state.inner.write().await.last_sync = Some(Utc::now());
        enrollment_code::stage_pending_bootstrap(&state, &bundle, &enrolled)
            .await
            .unwrap();
        assert!(state.inner.read().await.last_sync.is_none());
        drop(state);

        let reloaded = ServiceState::new(&config);
        let guard = reloaded.inner.read().await;
        assert_eq!(guard.pending_bootstrap.as_ref(), Some(&signed));
        assert_eq!(
            guard.client_cert.as_ref().map(|cert| &cert.serial_hex),
            Some(&certificate.serial_hex)
        );
        assert_eq!(guard.code_policy_keys, bundle.trusted_policy_keys);
        assert!(guard.api_url.is_none());
        assert_eq!(guard.device.enrollment, EnrollmentState::Enrolled);
        assert!(guard.device.status.facts["wireguard_bootstrap"].starts_with("pending:"));
        drop(guard);
        let mut failed = reloaded.clone();
        let invalid_path = dir.join("state-is-a-directory");
        std::fs::create_dir(&invalid_path).unwrap();
        failed.state_path = Some(invalid_path);
        assert!(
            enrollment_code::stage_pending_bootstrap(&failed, &bundle, &enrolled)
                .await
                .is_err()
        );
        assert!(failed.inner.read().await.pending_bootstrap.is_some());
        std::fs::remove_file(dir.join("device-identity.cred")).unwrap();
        assert!(
            enrollment_code::stage_pending_bootstrap(&reloaded, &bundle, &enrolled)
                .await
                .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn management_recovery_does_not_replace_a_missing_private_key() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let dir = std::env::temp_dir().join(format!("zorva-recovery-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let config = ServiceConfig {
            state_path: Some(path.clone()),
            ..ServiceConfig::default()
        };
        let state = ServiceState::new(&config);
        let device = state.inner.read().await.device.id;
        let policy_key = zorva_core::PolicySigningKey::generate("recovery").unwrap();
        let signed = zorva_core::enrollment::sign_wireguard_bootstrap(
            &policy_key,
            test_signed_bootstrap(device).payload,
        )
        .unwrap();
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let cert = ca.issue_client_cert(device, &public, 3600).unwrap();
        let origin = signed.payload.private_management_url.clone();
        {
            let mut guard = state.inner.write().await;
            guard.api_url = Some(origin.clone());
            guard.code_policy_keys = vec![policy_key.public_key()];
            guard.management_bootstrap = Some(signed);
        }
        enrollment_code::recover_management_bootstrap(&state, &origin, &cert).await;
        assert!(!path.with_extension("mesh.key").exists());
        assert!(
            state.inner.read().await.device.status.facts["wireguard_bootstrap"]
                .starts_with("failed:")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn initial_failed_handoff_reports_failure_and_remains_retryable_after_restart() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let dir = tempfile::tempdir().unwrap();
        let config = ServiceConfig {
            state_path: Some(dir.path().join("state.json")),
            ..ServiceConfig::default()
        };
        let state = ServiceState::new(&config);
        let device_id = state.inner.read().await.device.id;
        let signing_key = zorva_core::PolicySigningKey::generate("handoff").unwrap();
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let certificate = ca.issue_client_cert(device_id, &public, 3600).unwrap();
        let signed = zorva_core::enrollment::sign_wireguard_bootstrap(
            &signing_key,
            test_signed_bootstrap(device_id).payload,
        )
        .unwrap();
        let bundle = zorva_core::EnrollmentCodeBundle {
            api_url: "https://enroll.example".into(),
            ca_fingerprint_sha256: "unused".into(),
            trusted_policy_keys: vec![signing_key.public_key()],
            token: "unused".into(),
        };
        let enrolled = CsrEnrollResponse {
            enrollment: EnrollmentState::Enrolled,
            certificate,
            wireguard_bootstrap: Some(signed.clone()),
        };
        enrollment_code::stage_pending_bootstrap(&state, &bundle, &enrolled)
            .await
            .unwrap();
        state.inner.write().await.last_sync = Some(Utc::now());
        let response = enrollment_code::finish_enrollment(
            &state,
            bundle,
            enrolled,
            Err("private endpoint unavailable".into()),
            "https://enroll.example",
        )
        .await;
        assert!(state.inner.read().await.last_sync.is_none());
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(
            state.inner.read().await.device.status.facts["wireguard_bootstrap"]
                .starts_with("failed:")
        );
        drop(state);
        let reloaded = ServiceState::new(&config);
        let guard = reloaded.inner.read().await;
        assert_eq!(guard.pending_bootstrap.as_ref(), Some(&signed));
        assert!(guard.api_url.is_none());
    }

    #[tokio::test]
    async fn unsaved_successful_handoff_returns_error_and_keeps_retry_state() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("state");
        std::fs::create_dir(&parent).unwrap();
        let config = ServiceConfig {
            state_path: Some(parent.join("state.json")),
            ..ServiceConfig::default()
        };
        let state = ServiceState::new(&config);
        let device_id = state.inner.read().await.device.id;
        let key = zorva_core::PolicySigningKey::generate("handoff-save").unwrap();
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let certificate = ca.issue_client_cert(device_id, &public, 3600).unwrap();
        let signed = zorva_core::enrollment::sign_wireguard_bootstrap(
            &key,
            test_signed_bootstrap(device_id).payload,
        )
        .unwrap();
        let bundle = zorva_core::EnrollmentCodeBundle {
            api_url: "https://enroll.example".into(),
            ca_fingerprint_sha256: "unused".into(),
            trusted_policy_keys: vec![key.public_key()],
            token: "unused".into(),
        };
        let enrolled = CsrEnrollResponse {
            enrollment: EnrollmentState::Enrolled,
            certificate,
            wireguard_bootstrap: Some(signed.clone()),
        };
        enrollment_code::stage_pending_bootstrap(&state, &bundle, &enrolled)
            .await
            .unwrap();
        let saved_parent = dir.path().join("saved");
        std::fs::rename(&parent, &saved_parent).unwrap();
        std::fs::write(&parent, b"not a directory").unwrap();
        let response = enrollment_code::finish_enrollment(
            &state,
            bundle,
            enrolled,
            Ok(Some(signed.payload.private_management_url.clone())),
            "https://enroll.example",
        )
        .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        {
            let guard = state.inner.read().await;
            assert_eq!(guard.pending_bootstrap.as_ref(), Some(&signed));
            assert!(guard.api_url.is_none());
        }
        std::fs::remove_file(&parent).unwrap();
        std::fs::rename(&saved_parent, &parent).unwrap();
        drop(state);
        let reloaded = ServiceState::new(&config);
        let guard = reloaded.inner.read().await;
        assert_eq!(guard.pending_bootstrap.as_ref(), Some(&signed));
        assert!(guard.api_url.is_none());
    }

    #[tokio::test]
    async fn successful_management_bootstrap_survives_restart_and_rejects_tampering() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let dir = std::env::temp_dir().join(format!("zorva-management-{}", uuid::Uuid::new_v4()));
        let path = dir.join("state.json");
        let config = ServiceConfig {
            state_path: Some(path.clone()),
            ..ServiceConfig::default()
        };
        let state = ServiceState::new(&config);
        let device_id = state.inner.read().await.device.id;
        let signing_key = zorva_core::PolicySigningKey::generate("management").unwrap();
        let ca = zorva_core::DeviceCa::generate().unwrap();
        let public = STANDARD
            .decode(state.identity_key.public_key_b64())
            .unwrap();
        let certificate = ca.issue_client_cert(device_id, &public, 3600).unwrap();
        let signed = zorva_core::enrollment::sign_wireguard_bootstrap(
            &signing_key,
            test_signed_bootstrap(device_id).payload,
        )
        .unwrap();
        let bundle = zorva_core::EnrollmentCodeBundle {
            api_url: "https://enroll.example".into(),
            ca_fingerprint_sha256: "unused".into(),
            trusted_policy_keys: vec![signing_key.public_key()],
            token: "unused".into(),
        };
        let enrolled = CsrEnrollResponse {
            enrollment: EnrollmentState::Enrolled,
            certificate,
            wireguard_bootstrap: Some(signed.clone()),
        };
        enrollment_code::stage_pending_bootstrap(&state, &bundle, &enrolled)
            .await
            .unwrap();
        let response = enrollment_code::finish_enrollment(
            &state,
            bundle,
            enrolled,
            Ok(Some(signed.payload.private_management_url.clone())),
            "https://enroll.example",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        drop(state);
        let reloaded = ServiceState::new(&config);
        let guard = reloaded.inner.read().await;
        assert_eq!(guard.management_bootstrap.as_ref(), Some(&signed));
        assert!(guard.pending_bootstrap.is_none());
        assert_eq!(
            guard.device.status.facts["wireguard_bootstrap"],
            "saved: management peer not yet revalidated"
        );
        drop(guard);
        drop(reloaded);

        let mut saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        saved["management_bootstrap"]["payload"]["endpoint"] =
            serde_json::json!("tampered.example:51820");
        std::fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
        let rejected = ServiceState::new(&config);
        let guard = rejected.inner.read().await;
        assert!(guard.management_bootstrap.is_none());
        assert_eq!(
            guard.device.status.facts["wireguard_bootstrap"],
            "failed: saved management bootstrap is invalid"
        );
        drop(guard);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_new_endpoint_clears_a_pending_bootstrap() {
        let state = test_state(&ServiceConfig::default());
        let device_id = state.inner.read().await.device.id;
        {
            let mut guard = state.inner.write().await;
            guard.pending_bootstrap = Some(test_signed_bootstrap(device_id));
            guard.management_bootstrap = Some(test_signed_bootstrap(device_id));
        }

        let _response = build_router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "api_url": "https://new.example.invalid",
                            "enrollment_token": null,
                        })
                        .to_string(),
                    ))
                    .expect("build request"),
            )
            .await
            .expect("send request");

        let guard = state.inner.read().await;
        assert!(guard.pending_bootstrap.is_none());
        assert!(guard.management_bootstrap.is_none());
        assert_eq!(
            guard.api_url.as_deref(),
            Some("https://new.example.invalid")
        );
    }

    #[tokio::test]
    async fn unenroll_clears_a_pending_bootstrap() {
        let state = ServiceState::new(&ServiceConfig::default());
        let device_id = state.inner.read().await.device.id;
        {
            let mut guard = state.inner.write().await;
            guard.pending_bootstrap = Some(test_signed_bootstrap(device_id));
            guard.management_bootstrap = Some(test_signed_bootstrap(device_id));
        }

        let _ = complete_local_unenroll(&state).await;

        let guard = state.inner.read().await;
        assert!(guard.pending_bootstrap.is_none());
        assert!(guard.management_bootstrap.is_none());
    }
}

#[cfg(test)]
mod platform_gate_tests {
    use super::*;

    fn config_for(platform: Platform, state_path: Option<PathBuf>) -> ServiceConfig {
        ServiceConfig {
            platform,
            state_path,
            collect_packages: true,
            apply_package_remediation: true,
            mesh_endpoint: Some(SocketAddr::from(([100, 64, 0, 10], 51820))),
            ..ServiceConfig::default()
        }
    }

    fn scratch_state_path(name: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!("zorva-{name}-{}", uuid::Uuid::new_v4()))
            .join("state.json")
    }

    #[tokio::test]
    async fn windows_config_starts_without_linux_checks_mesh_or_package_collection() {
        let state_path = scratch_state_path("windows-gates");
        let mut config = config_for(Platform::Windows, Some(state_path.clone()));
        config.protection_data_dir = Some(state_path.with_extension("db"));
        assert!(open_protection_store(&config).unwrap().is_none());
        let state = ServiceState::new(&config);

        // Windows registers the built-in baseline (4) + hardening (10) checks and never a Linux check.
        let expected = if cfg!(windows) { 14 } else { 0 };
        assert_eq!(state.check_engine.catalog().len(), expected);
        assert!(
            state
                .check_engine
                .catalog()
                .iter()
                .all(|d| d.area == "windows")
        );
        assert!(state.mesh.is_none());
        assert_eq!(state.collect_packages, cfg!(windows));
        assert_eq!(state.apply_package_remediation, cfg!(windows));
        // Windows seals the enrollment token with DPAPI. Other hosts store none here.
        assert_eq!(state.secret_store.is_some(), cfg!(windows));

        if !cfg!(windows) {
            state.refresh_packages().await;
            assert!(state.inner.read().await.packages.is_none());
        }

        if let Some(dir) = state_path.parent() {
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[tokio::test]
    async fn windows_config_denies_every_mutation_without_polkit() {
        let state = ServiceState::new(&config_for(Platform::Windows, None));

        for action in [
            PolkitAction::Enroll,
            PolkitAction::Sync,
            PolkitAction::Unenroll,
            PolkitAction::ChecksRun,
        ] {
            assert!(
                state.authorizer.authorize(None, action).is_err(),
                "mutation must be denied on Windows"
            );
        }
    }

    #[tokio::test]
    async fn linux_checks_follow_the_host_operating_system() {
        let state = ServiceState::new(&config_for(Platform::Fedora, None));

        assert_eq!(
            !state.check_engine.catalog().is_empty(),
            cfg!(target_os = "linux")
        );
    }
}

#[cfg(test)]
mod persisted_state_guard_tests {
    use super::*;

    fn scratch_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("zorva-{name}-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn unrelated_temp_files_in_the_state_folder_are_left_untouched() {
        let dir = scratch_dir("guard-temp");
        std::fs::create_dir_all(&dir).expect("create state dir");
        let state_path = dir.join("state.json");
        save_persisted_state(&state_path, &PersistedState::initial(DeviceId::new(), None))
            .expect("save state");
        std::fs::write(dir.join(".tmpUnrelated"), "another writer's data").expect("temp file");

        verify_persisted_state(&state_path).expect("valid state passes");

        assert_eq!(
            std::fs::read_to_string(dir.join(".tmpUnrelated")).expect("temp file kept"),
            "another writer's data"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn unreadable_state_fails_startup_and_is_kept_in_place() {
        let dir = scratch_dir("guard-corrupt");
        std::fs::create_dir_all(&dir).expect("create state dir");
        let state_path = dir.join("state.json");
        std::fs::write(&state_path, "{ truncated").expect("corrupt state");

        let error = verify_persisted_state(&state_path).expect_err("corrupt state must fail");

        assert!(error.to_string().contains("it was not changed"));
        assert_eq!(
            std::fs::read_to_string(&state_path).expect("state kept in place"),
            "{ truncated"
        );
        assert!(!dir.join("state.json.corrupt").exists());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn missing_state_starts_fresh_without_creating_files() {
        let dir = scratch_dir("guard-missing");
        std::fs::create_dir_all(&dir).expect("create state dir");

        verify_persisted_state(&dir.join("state.json")).expect("missing state is valid");

        assert_eq!(std::fs::read_dir(&dir).expect("list").count(), 0);
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(all(test, windows))]
mod startup_identity_tests {
    use super::*;

    #[tokio::test]
    async fn startup_aborts_on_unreadable_identity_and_keeps_the_key_file() {
        let dir = std::env::temp_dir().join(format!("zorva-startup-key-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create state dir");
        let state_path = dir.join("state.json");
        let key_path = DeviceIdentityStore::from_state_path(&state_path)
            .key_path()
            .to_path_buf();
        std::fs::write(&key_path, "not-a-sealed-key").expect("corrupt key file");

        let config = ServiceConfig {
            state_path: Some(state_path),
            socket_path: None,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..ServiceConfig::default()
        };
        let error = serve(config)
            .await
            .expect_err("startup must abort before serving");

        assert!(error.to_string().contains("startup aborted"));
        assert_eq!(
            std::fs::read_to_string(&key_path).expect("key file kept"),
            "not-a-sealed-key"
        );
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(test)]
mod windows_rules_tests {
    use super::*;
    use zorva_core::CheckStatus;

    fn checks_policy(ids: &[&str]) -> DeviceSpec {
        let checks: Vec<serde_json::Value> = ids
            .iter()
            .map(|id| serde_json::json!({"check_id": id, "mode": "report"}))
            .collect();
        serde_json::from_value(serde_json::json!({ "checks": checks })).expect("check policy")
    }

    fn state_for(platform: Platform, policy: Option<DeviceSpec>) -> ServiceState {
        ServiceState::new(&ServiceConfig {
            platform,
            local_policy: policy,
            ..ServiceConfig::default()
        })
    }

    #[tokio::test]
    async fn linux_unknown_check_keeps_the_rfc_grace_period() {
        // Linux is unchanged: a fresh Unknown result is still within the 24-hour grace period.
        let state = state_for(
            Platform::Fedora,
            Some(checks_policy(&["windows.firewall.enabled"])),
        );
        state.reconcile_now().await;
        let response = build_local_checks_response(&state).await;
        assert_eq!(response.results[0].status, CheckStatus::Unknown);
        assert_eq!(response.state, DeviceState::Compliant);
    }

    #[tokio::test]
    async fn windows_unknown_check_is_at_risk_in_the_status_and_the_record() {
        let state = state_for(
            Platform::Windows,
            Some(checks_policy(&["windows.unsupported.fixture"])),
        );
        state.reconcile_now().await;
        let response = build_local_checks_response(&state).await;
        assert_eq!(response.results[0].status, CheckStatus::Unknown);
        assert_eq!(
            response.state,
            DeviceState::AtRisk,
            "an unresolved Windows check gets no grace period"
        );
        assert_eq!(response.score, 0);

        let guard = state.inner.read().await;
        assert_eq!(guard.device.status.state, DeviceState::AtRisk);
        assert!(!guard.device.status.compliant);
    }

    #[tokio::test]
    async fn windows_sync_only_sends_results_for_assigned_checks() {
        let managed = checks_policy(&["windows.firewall.enabled"]).checks;
        let state = state_for(
            Platform::Windows,
            Some(checks_policy(&[
                "windows.firewall.enabled",
                "windows.disk.protected",
            ])),
        );
        state
            .inner
            .write()
            .await
            .managed_checks
            .clone_from(&managed);
        state.reconcile_now().await;
        let status = build_sync_payload(&state).await.0.status;
        assert_eq!(status.check_results_complete, Some(true));
        assert_eq!(status.check_results.len(), 1);
        assert_eq!(status.check_results[0].check_id, managed[0].check_id);
        assert_eq!(
            status.check_policy_fingerprint,
            Some(zorva_core::check_policy_fingerprint(&managed).unwrap())
        );
        assert_eq!(build_local_checks_response(&state).await.results.len(), 2);
    }

    #[tokio::test]
    async fn windows_empty_assessment_is_not_compliant_and_scores_zero() {
        let state = state_for(Platform::Windows, Some(DeviceSpec::default()));
        state.reconcile_now().await;
        let response = build_local_checks_response(&state).await;
        assert_eq!(response.results.len(), 0);
        assert_eq!(response.state, DeviceState::AtRisk);
        assert_eq!(response.score, 0, "RFC scoring gives 100 for no weight");

        let (payload, _, _) = build_sync_payload(&state).await;
        assert!(!payload.status.compliant);
        assert_eq!(
            payload.status.check_results_complete,
            Some(false),
            "an empty Windows evaluation is not sent as a complete assessment"
        );
    }

    #[tokio::test]
    async fn linux_empty_assessment_keeps_the_rfc_scoring() {
        let state = state_for(Platform::Fedora, None);
        state.reconcile_now().await;
        let response = build_local_checks_response(&state).await;
        assert_eq!(response.state, DeviceState::Compliant);
        assert_eq!(response.score, 100);
        let (payload, _, _) = build_sync_payload(&state).await;
        assert!(payload.status.compliant);
        assert_eq!(payload.status.check_results_complete, Some(true));
    }

    #[tokio::test]
    async fn status_view_shows_results_and_next_steps_without_provider_text() {
        let state = state_for(
            Platform::Windows,
            Some(checks_policy(&[
                "windows.unsupported.fixture",
                "updates.automatic_enabled",
            ])),
        );
        state.reconcile_now().await;
        let snapshot = windows_status::snapshot(&state).await;
        assert_eq!(snapshot.results.state, DeviceState::AtRisk);
        assert_eq!(snapshot.results.checks.total, 2);
        let lines = &snapshot.results.checks.items;
        assert!(
            lines.iter().all(|line| line.next_step.is_some()),
            "every result has a local next step: {lines:?}"
        );
        // Only built-in checks show a summary. The other check has no summary text.
        let other = lines
            .iter()
            .find(|line| line.check_id.as_str() == "updates.automatic_enabled")
            .expect("line for the other check");
        assert_eq!(other.summary, None);
        assert_eq!(other.status, CheckStatus::Unknown);
    }
}

#[cfg(test)]
mod windows_policy_split_tests {
    use super::*;
    use std::collections::BTreeSet;
    use zorva_core::{
        AGENT_PROTOCOL_VERSION, AgentDetails, CAPABILITY_CHECKS_EVALUATE, CheckId, CheckMode,
        ResolvedCheck,
    };

    fn check(id: &str, mode: CheckMode) -> ResolvedCheck {
        ResolvedCheck {
            check_id: CheckId::parse(id).expect("valid check id"),
            mode,
            params: std::collections::BTreeMap::new(),
            auto_confirm: false,
            confirmed: false,
            opt_in_fix: false,
            settings_key: None,
            excepted_until: None,
        }
    }

    fn details(edition: &str, build: u32) -> AgentDetails {
        AgentDetails {
            protocol_version: AGENT_PROTOCOL_VERSION,
            observed_at: Utc::now(),
            edition: Some(edition.to_owned()),
            build: Some(build),
            revision: None,
            architecture: Some("x64".to_owned()),
            report_capabilities: BTreeSet::from([CAPABILITY_CHECKS_EVALUATE.to_owned()]),
            enforcement_capabilities: BTreeSet::new(),
        }
    }

    const FIREWALL: &str = "windows.firewall.enabled";
    const DEFENDER: &str = "windows.defender.realtime";
    const DISK: &str = "windows.disk.protected";

    #[tokio::test]
    async fn windows_identity_recovery_restores_verified_checks_offline() {
        let key = zorva_core::PolicySigningKey::generate("recovery").unwrap();
        let state = ServiceState::new(&ServiceConfig {
            platform: Platform::Windows,
            trusted_policy_keys: vec![key.public_key()],
            ..ServiceConfig::default()
        });
        let spec = DeviceSpec {
            checks: vec![check(FIREWALL, CheckMode::Report)],
            ..DeviceSpec::default()
        };
        {
            let mut guard = state.inner.write().await;
            guard.last_policy_sequence = 2;
            guard.active_bundle = Some(super::tests::sign_test_bundle(
                &key,
                guard.device.id,
                2,
                spec.clone(),
            ));
            guard.apply_signed_policy(spec.clone(), None);
            assert_eq!(guard.managed_checks, []);
        }
        state
            .restore_windows_checks(&details("Professional", 22631))
            .await;
        assert_eq!(state.inner.read().await.managed_checks, spec.checks);
    }

    fn ids(checks: &[ResolvedCheck]) -> Vec<&str> {
        checks.iter().map(|c| c.check_id.as_str()).collect()
    }

    #[test]
    fn signed_checks_replace_local_ones_and_unassigned_local_checks_stay() {
        let signed = [
            check(FIREWALL, CheckMode::Report),
            check(DISK, CheckMode::Report),
            check("packages.repo_signatures", CheckMode::Report),
        ];
        let local = [
            check(FIREWALL, CheckMode::Off),
            check(DEFENDER, CheckMode::Report),
        ];
        let split = split_windows_policy(&signed, &local, Some(&details("Professional", 22631)));
        // The signed firewall entry replaces the local one. The Linux control is excluded.
        assert_eq!(ids(&split.checks), [FIREWALL, DISK, DEFENDER]);
        assert_eq!(split.checks[0].mode, CheckMode::Report);
        assert_eq!(ids(&split.managed), [FIREWALL, DISK]);
        assert_eq!(split.excluded.len(), 1);
        assert_eq!(
            split.excluded[0].reason,
            zorva_core::assignment_compat::ExclusionReason::LinuxOnlyControl
        );
    }

    #[test]
    fn managed_control_for_an_unqualified_edition_never_falls_back_to_local() {
        let signed = [check(FIREWALL, CheckMode::Report)];
        let local = [check(FIREWALL, CheckMode::Report)];
        let split = split_windows_policy(&signed, &local, Some(&details("ServerStandard", 22631)));
        assert_eq!(split.managed, []);
        assert_eq!(split.checks, []);
        assert_eq!(
            split.excluded[0].reason,
            zorva_core::assignment_compat::ExclusionReason::UnqualifiedEdition
        );
    }

    #[test]
    fn missing_build_identity_excludes_the_signed_baseline_and_keeps_local_checks() {
        let signed = [check(FIREWALL, CheckMode::Report)];
        let local = [check(DEFENDER, CheckMode::Report)];
        let split = split_windows_policy(&signed, &local, None);
        assert_eq!(split.managed, []);
        assert_eq!(ids(&split.checks), [DEFENDER]);
        assert_eq!(
            split.excluded[0].reason,
            zorva_core::assignment_compat::ExclusionReason::UnknownBuildIdentity
        );
    }

    #[test]
    fn managed_fingerprint_covers_only_the_signed_compatible_checks() {
        let signed = [check(FIREWALL, CheckMode::Report)];
        let local = [check(DEFENDER, CheckMode::Report)];
        let split = split_windows_policy(&signed, &local, Some(&details("Professional", 22631)));
        let server_view = zorva_core::assignment_compat::review_checks(
            &zorva_core::assignment_compat::DeviceFacts::new(
                Platform::Windows,
                Some(&details("Professional", 22631)),
            ),
            &signed,
        );
        assert_eq!(
            zorva_core::check_policy_fingerprint(&split.managed).unwrap(),
            server_view.fingerprint().unwrap()
        );
        assert_ne!(
            zorva_core::check_policy_fingerprint(&split.checks).unwrap(),
            server_view.fingerprint().unwrap(),
            "local checks are not part of the managed fingerprint"
        );
    }
}
